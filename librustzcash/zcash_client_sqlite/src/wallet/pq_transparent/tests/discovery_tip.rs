//! Discovery reads every key at the tip it starts from, against an in-process index server.

use super::*;
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};
use tonic::{
    Request, Response, Status,
    body::Body,
    codegen::{BoxFuture, BoxStream, Context, Poll, Service, http, tokio_stream},
    server::{Grpc, NamedService, ServerStreamingService, UnaryService},
};
use zakura_pq_keys::SeedPqSigner;
use zcash_client_backend::{
    data_api::transparent_ledger::TransparentLedgerMode,
    proto::service::{
        BlockId, ChainSpec, Empty, LightdInfo, PqReceiverHistoryRequest, RawTransaction,
        compact_tx_streamer_client::CompactTxStreamerClient,
    },
};

const TIP: u32 = 20;

fn block(height: u32, hash: u8) -> BlockId {
    BlockId {
        height: height.into(),
        hash: vec![hash; 32],
    }
}

/// What the index server has answered so far.
struct Index {
    /// The tip `GetLatestBlock` reports. The first history request moves it one block on.
    tip: BlockId,
    info_calls: usize,
    tip_calls: usize,
    history_ends: Vec<BlockId>,
    /// The tip that a history request moves the index to, if any.
    arrival: Option<BlockId>,
    /// The transactions the index returns, each with the commitment of the receiver it pays.
    payments: Vec<(Vec<u8>, RawTransaction)>,
}

#[derive(Clone)]
struct Server(Arc<Mutex<Index>>);

impl NamedService for Server {
    const NAME: &'static str = "cash.z.wallet.sdk.rpc.CompactTxStreamer";
}

impl Service<http::Request<Body>> for Server {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        let server = self.clone();
        Box::pin(async move {
            Ok(match req.uri().path().rsplit('/').next() {
                Some("GetLightdInfo") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Info(server), req)
                        .await
                }
                Some("GetLatestBlock") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .unary(Latest(server), req)
                        .await
                }
                Some("GetPqReceiverHistory") => {
                    Grpc::new(tonic_prost::ProstCodec::default())
                        .server_streaming(History(server), req)
                        .await
                }
                _ => Status::unimplemented("not served by this test").into_http(),
            })
        })
    }
}

struct Info(Server);

impl UnaryService<Empty> for Info {
    type Response = LightdInfo;
    type Future = BoxFuture<Response<LightdInfo>, Status>;

    fn call(&mut self, _: Request<Empty>) -> Self::Future {
        self.0.0.lock().unwrap().info_calls += 1;
        Box::pin(async {
            Ok(Response::new(LightdInfo {
                chain_name: "regtest".into(),
                pq_transparent_support: true,
                pq_receiver_history_support: true,
                ..Default::default()
            }))
        })
    }
}

struct Latest(Server);

impl UnaryService<ChainSpec> for Latest {
    type Response = BlockId;
    type Future = BoxFuture<Response<BlockId>, Status>;

    fn call(&mut self, _: Request<ChainSpec>) -> Self::Future {
        let mut index = self.0.0.lock().unwrap();
        index.tip_calls += 1;
        let tip = index.tip.clone();
        Box::pin(async { Ok(Response::new(tip)) })
    }
}

struct History(Server);

impl ServerStreamingService<PqReceiverHistoryRequest> for History {
    type Response = RawTransaction;
    type ResponseStream = BoxStream<RawTransaction>;
    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;

    fn call(&mut self, req: Request<PqReceiverHistoryRequest>) -> Self::Future {
        let req = req.into_inner();
        let mut index = self.0.0.lock().unwrap();
        let end = req.range.unwrap().end.unwrap();
        index.history_ends.push(end);
        if let Some(arrival) = index.arrival.clone() {
            index.tip = arrival;
        }
        let commitment = req.receiver.unwrap().commitment;
        let paid: Vec<_> = index
            .payments
            .iter()
            .filter(|(to, _)| *to == commitment)
            .map(|(_, raw)| Ok(raw.clone()))
            .collect();
        Box::pin(async {
            Ok(Response::new(
                Box::pin(tokio_stream::iter(paid)) as Self::ResponseStream
            ))
        })
    }
}

#[tokio::test]
async fn discovery_keeps_a_finished_scan_when_a_block_arrives_mid_scan() {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account("Discovery", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(TIP.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let window = PqKeyIndex::ZERO..PqPoolState::new().discovery_end();
    db.provision_pq_transparent_keys(account, &mut signer, window.clone())
        .unwrap();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;

    let index = Arc::new(Mutex::new(Index {
        tip: block(TIP, 7),
        info_calls: 0,
        tip_calls: 0,
        history_ends: vec![],
        // A block arrives on top of the requested one, which stays on the chain.
        arrival: Some(block(TIP + 1, 8)),
        payments: vec![],
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
        Server(index.clone()),
        tokio_stream::wrappers::TcpListenerStream::new(listener),
    ));
    let mut client = CompactTxStreamerClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // Block 21 arrives after the first key is read. The scan still completes at block 20,
    // with every key read there, after one capability check and one tip read.
    let PqTransparentSync::Complete(balance) = db
        .sync_pq_transparent_account(&mut client, account)
        .await
        .unwrap()
    else {
        panic!("discovery should complete");
    };
    assert_eq!(balance.tip, block(TIP, 7));
    {
        let index = index.lock().unwrap();
        assert_eq!(
            index.history_ends.len(),
            usize::try_from(window.end.index()).unwrap()
        );
        assert!(index.history_ends.iter().all(|end| *end == block(TIP, 7)));
        assert_eq!((index.info_calls, index.tip_calls), (1, 1));
    }

    // Spending needs discovery at the index's current tip, so a payment can't be sent on
    // the result at block 20 once the index has moved to block 21.
    let target = BlockHeight::from(TIP + 1);
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP, 7)).is_ok());
    assert!(checked_discovery(&db.conn, id, &network, target, &block(TIP + 1, 8)).is_err());
}

// wallet-testing-53: zips#45 settlement-1. A sync at the index's tip T before the wallet has
// scanned any block cannot settle the coinbase payment to key 8. Once the wallet has scanned
// the linked chain from the payment's block to T, a sync at the same T must settle it:
// highest_settled is at least 8, and the window ends at 8 + 1 + 10 = 19.
#[tokio::test]
async fn a_sync_after_the_chain_is_scanned_settles_a_payment_read_before() {
    const MINED: u32 = 12;
    let top = MINED + PQ_TRANSPARENT_SETTLEMENT_DEPTH as u32;
    let hash = |height: u32| {
        let mut hash = [0xa; 32];
        hash[..4].copy_from_slice(&height.to_le_bytes());
        hash
    };
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng())
        .unwrap()
        .with_transparent_ledger_mode(TransparentLedgerMode::Public);
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db.create_account("PQ", &seed, &birthday, None).unwrap();
    db.update_chain_tip(top.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, (top + 1).into()).unwrap();
    db.provision_pq_transparent_keys(
        account,
        &mut signer,
        PqKeyIndex::ZERO..PqPoolState::new().discovery_end(),
    )
    .unwrap();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;

    // The index server, not the database, holds the payment.
    let txid = index_payment(&db.conn, id, 8, 1_000_000_000, MINED.into(), true);
    let (commitment, raw): (Vec<u8>, Vec<u8>) = db
        .conn
        .query_row(
            "SELECT k.commitment, t.raw FROM pq_transparent_keys k
             JOIN pq_transparent_transactions t ON t.account_id = k.account_id
             AND t.key_index = k.key_index
             WHERE k.account_id = ?1 AND k.key_index = 8 AND t.txid = ?2",
            params![id, txid.as_ref()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    db.conn
        .execute_batch(
            "DELETE FROM pq_transparent_receipts; DELETE FROM pq_transparent_transactions;",
        )
        .unwrap();

    let tip = BlockId {
        height: top.into(),
        hash: hash(top).to_vec(),
    };
    let index = Arc::new(Mutex::new(Index {
        tip: tip.clone(),
        info_calls: 0,
        tip_calls: 0,
        history_ends: vec![],
        arrival: None,
        payments: vec![(
            commitment,
            RawTransaction {
                data: raw,
                height: MINED.into(),
            },
        )],
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
        Server(index.clone()),
        tokio_stream::wrappers::TcpListenerStream::new(listener),
    ));
    let mut client = CompactTxStreamerClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    db.sync_pq_transparent_account(&mut client, account)
        .await
        .unwrap();
    let pool = load_pool(&db.conn, id, network.network_type()).unwrap();
    assert_eq!(pool.highest_used(), Some(PqKeyIndex::new(8).unwrap()));
    assert_eq!(
        pool.highest_settled(),
        None,
        "settled before any block was scanned"
    );

    // The wallet scans every block from the payment's to T, each naming the one below.
    {
        let tx = db.conn.unchecked_transaction().unwrap();
        for height in MINED..=top {
            tx.execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree) VALUES (?1, ?2, 0, x'00')",
                params![height, hash(height)],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO block_parents (height, prev_hash) VALUES (?1, ?2)",
                params![height, hash(height - 1)],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    // The scanned chain now meets the rule on its own.
    assert_eq!(settlement(&db.conn, &tip, MINED.into()).unwrap(), Ok(()));

    db.sync_pq_transparent_account(&mut client, account)
        .await
        .unwrap();
    let pool = load_pool(&db.conn, id, network.network_type()).unwrap();
    assert!(
        pool.highest_settled() >= Some(PqKeyIndex::new(8).unwrap()),
        "a sync at T after the chain was scanned left highest_settled at {:?}",
        pool.highest_settled()
    );
    assert_eq!(pool.discovery_end().index(), 19);
}

/// The scheduled tier of the window: model-based sequences of issue, payment, settlement,
/// reorganization and reuse, each step followed by a seed restore into a new database
/// (wallet-testing-62). The `pq-transparent-scheduled` workflow runs this ignored test.
mod scheduled {
    use super::*;
    use crate::util::testing::FixedClock;
    use proptest::{
        prop_oneof,
        strategy::{Just, Strategy},
        test_runner::{Config, TestRunner},
    };
    use std::{collections::BTreeSet, path::Path};
    use tonic::transport::Channel;
    use zcash_client_backend::data_api::testing::TestRng;

    type Db = WalletDb<Connection, LocalNetwork, FixedClock, TestRng>;
    type Client = CompactTxStreamerClient<Channel>;

    const DEPTH: u32 = PQ_TRANSPARENT_SETTLEMENT_DEPTH as u32;
    /// NU8 activates at 12, so the model's chain starts there.
    const FIRST: u32 = 12;

    #[derive(Clone, Debug)]
    enum Step {
        /// The wallet issues a receiver.
        Issue,
        /// The next block pays one of the issued receivers, chosen by the value.
        Pay(usize),
        /// The chain grows by this many blocks.
        Advance(u32),
        /// A reorganization replaces this many blocks at the tip, and drops their payments.
        Reorg(u32),
    }

    /// The chain the index server reports, as a fork label for each height from `FIRST`.
    struct Chain(Vec<u8>);

    impl Chain {
        fn tip(&self) -> u32 {
            FIRST + self.0.len() as u32 - 1
        }

        fn hash(&self, height: u32) -> [u8; 32] {
            let label = height
                .checked_sub(FIRST)
                .map_or(0, |offset| self.0[offset as usize]);
            let mut hash = [label; 32];
            hash[..4].copy_from_slice(&height.to_le_bytes());
            hash
        }

        fn block(&self) -> BlockId {
            BlockId {
                height: self.tip().into(),
                hash: self.hash(self.tip()).to_vec(),
            }
        }
    }

    /// Stores blocks `from..=to` of `chain`, each naming the block below it, as the
    /// scanner does.
    fn scan(conn: &Connection, chain: &Chain, from: u32, to: u32) {
        let tx = conn.unchecked_transaction().unwrap();
        for height in from..=to {
            tx.execute(
                "INSERT INTO blocks (height, hash, time, sapling_tree,
                 sapling_commitment_tree_size, orchard_commitment_tree_size,
                 ironwood_commitment_tree_size) VALUES (?1, ?2, 0, x'00', 0, 0, 0)
                 ON CONFLICT (height) DO UPDATE SET hash = excluded.hash",
                params![height, chain.hash(height)],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO block_parents (height, prev_hash) VALUES (?1, ?2)
                 ON CONFLICT (height) DO UPDATE SET prev_hash = excluded.prev_hash",
                params![height, chain.hash(height - 1)],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    fn open(path: &Path) -> Db {
        WalletDb::for_path(path, network(), test_clock(), test_rng())
            .unwrap()
            .with_transparent_ledger_mode(TransparentLedgerMode::Public)
    }

    /// Syncs at the index server's tip, provisioning each range the wallet asks for, and
    /// returns the key pool.
    async fn sync(
        db: &mut Db,
        client: &mut Client,
        account: AccountUuid,
        seed: &SecretVec<u8>,
        tip: u32,
    ) -> PqPoolState {
        for _ in 0..1000 {
            let range = match db.pq_transparent_refill_range(account).unwrap() {
                Some(range) => range,
                None => match db
                    .sync_pq_transparent_account(client, account)
                    .await
                    .unwrap()
                {
                    PqTransparentSync::Complete(_) => {
                        let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
                        return load_pool(&db.conn, id, network().network_type()).unwrap();
                    }
                    PqTransparentSync::Provision(range) => range,
                },
            };
            let mut signer = SeedPqSigner::new(seed, &network(), (tip + 1).into()).unwrap();
            db.provision_pq_transparent_keys(account, &mut signer, range)
                .unwrap();
        }
        panic!("discovery did not finish");
    }

    /// The end of the window of zips#45 "Window" for the payments on `chain`: one past the
    /// highest index with a payment at least `DEPTH` blocks below the tip, plus W.
    fn window_end(chain: &Chain, payments: &[(u32, u32)]) -> (Option<u32>, u32) {
        let settled = payments
            .iter()
            .filter(|&&(_, mined)| mined + DEPTH <= chain.tip())
            .map(|&(key, _)| key)
            .max();
        (settled, settled.map_or(0, |h| h + 1) + PQ_KEY_WINDOW)
    }

    /// The key index of the PQ receiver in `address`.
    fn key_of(db: &Db, address: &str) -> u32 {
        let address = zcash_keys::address::UnifiedAddress::decode(&network(), address).unwrap();
        let (_, commitment) = address.pq_transparent().unwrap();
        db.conn
            .query_row(
                "SELECT key_index FROM pq_transparent_keys WHERE commitment = ?1",
                [commitment.as_slice()],
                |row| row.get(0),
            )
            .unwrap()
    }

    /// Runs `steps` against a wallet made from `template`. After each step a wallet
    /// restored from the seed into a new database must watch every issued index, and find
    /// the window that the payments on the chain give.
    fn run(template: &Path, account: AccountUuid, seed: &SecretVec<u8>, steps: &[Step]) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut chain = Chain(vec![0xa; 9]);
            let index = Arc::new(Mutex::new(Index {
                tip: chain.block(),
                info_calls: 0,
                tip_calls: 0,
                history_ends: vec![],
                arrival: None,
                payments: vec![],
            }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
                Server(index.clone()),
                tokio_stream::wrappers::TcpListenerStream::new(listener),
            ));
            let mut client = CompactTxStreamerClient::connect(format!("http://{addr}"))
                .await
                .unwrap();

            let file = tempfile::NamedTempFile::new().unwrap();
            std::fs::copy(template, file.path()).unwrap();
            let mut db = open(file.path());
            let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
            db.update_chain_tip(chain.tip().into()).unwrap();
            scan(&db.conn, &chain, FIRST, chain.tip());
            sync(&mut db, &mut client, account, seed, chain.tip()).await;
            let mut issued = BTreeSet::new();
            // Each payment's key index, height and transaction.
            let mut payments: Vec<(u32, u32, Vec<u8>)> = vec![];
            let mut next_label = 0xb;
            for step in steps {
                match *step {
                    Step::Issue => {
                        let pool = sync(&mut db, &mut client, account, seed, chain.tip()).await;
                        match db.issue_pq_transparent_receiver(account).unwrap() {
                            IssuedReceiver::Fresh(address) => {
                                let key = key_of(&db, &address);
                                assert!(issued.insert(key), "key {key} was issued fresh twice");
                                // No issued index reaches the end of the window.
                                assert!(key < pool.discovery_end().index());
                                let paid: Vec<u32> = payments.iter().map(|p| p.0).collect();
                                assert!(!paid.contains(&key), "a paid key {key} was issued fresh");
                            }
                            IssuedReceiver::Reused(address) => {
                                let key = key_of(&db, &address);
                                assert!(issued.contains(&key), "key {key} was reused unissued");
                            }
                            IssuedReceiver::AwaitingSettlement => {}
                            other => panic!("issuance after a complete sync: {other:?}"),
                        }
                    }
                    Step::Pay(choice) => {
                        let Some(&key) = issued.iter().nth(choice % issued.len().max(1)) else {
                            continue;
                        };
                        chain.0.push(*chain.0.last().unwrap());
                        let mined = chain.tip();
                        let txid = index_payment(&db.conn, id, key, 1_000_000, mined.into(), false);
                        // The index server, not the database, holds the payment.
                        let (commitment, raw): (Vec<u8>, Vec<u8>) = db
                            .conn
                            .query_row(
                                "SELECT k.commitment, t.raw FROM pq_transparent_keys k,
                                 pq_transparent_transactions t
                                 WHERE k.account_id = ?1 AND k.key_index = ?2 AND t.txid = ?3",
                                params![id, key, txid.as_ref()],
                                |row| Ok((row.get(0)?, row.get(1)?)),
                            )
                            .unwrap();
                        db.conn
                            .execute(
                                "DELETE FROM pq_transparent_receipts WHERE txid = ?1",
                                [txid.as_ref()],
                            )
                            .unwrap();
                        db.conn
                            .execute(
                                "DELETE FROM pq_transparent_transactions WHERE txid = ?1",
                                [txid.as_ref()],
                            )
                            .unwrap();
                        index.lock().unwrap().payments.push((
                            commitment,
                            RawTransaction {
                                data: raw.clone(),
                                height: mined.into(),
                            },
                        ));
                        payments.push((key, mined, raw));
                        db.update_chain_tip(mined.into()).unwrap();
                        scan(&db.conn, &chain, mined, mined);
                    }
                    Step::Advance(blocks) => {
                        let from = chain.tip() + 1;
                        let label = *chain.0.last().unwrap();
                        chain.0.extend(std::iter::repeat_n(label, blocks as usize));
                        db.update_chain_tip(chain.tip().into()).unwrap();
                        scan(&db.conn, &chain, from, chain.tip());
                    }
                    Step::Reorg(blocks) => {
                        let fork = chain.tip() + 1 - blocks;
                        if fork <= FIRST {
                            continue;
                        }
                        for height in fork..=chain.tip() {
                            chain.0[(height - FIRST) as usize] = next_label;
                        }
                        next_label = next_label.wrapping_add(1).max(0xb);
                        let dropped: Vec<Vec<u8>> = payments
                            .iter()
                            .filter(|p| p.1 >= fork)
                            .map(|p| p.2.clone())
                            .collect();
                        payments.retain(|p| p.1 < fork);
                        index
                            .lock()
                            .unwrap()
                            .payments
                            .retain(|(_, raw)| !dropped.contains(&raw.data));
                        db.rewind_to_chain_state(
                            ChainState::empty((fork - 1).into(), BlockHash(chain.hash(fork - 1))),
                            Default::default(),
                        )
                        .unwrap();
                        db.update_chain_tip(chain.tip().into()).unwrap();
                        scan(&db.conn, &chain, fork, chain.tip());
                    }
                }
                index.lock().unwrap().tip = chain.block();
                let keys: Vec<(u32, u32)> = payments.iter().map(|p| (p.0, p.1)).collect();
                let (settled, end) = window_end(&chain, &keys);

                // The wallet's own window never passes the reference window.
                let pool = sync(&mut db, &mut client, account, seed, chain.tip()).await;
                assert!(pool.discovery_end().index() <= end);
                assert!(issued.iter().all(|&key| key < end));

                // A wallet restored from the seed into a new database, after a scan of
                // the chain.
                let restored_file = tempfile::NamedTempFile::new().unwrap();
                std::fs::copy(template, restored_file.path()).unwrap();
                let mut restored = open(restored_file.path());
                restored.update_chain_tip(chain.tip().into()).unwrap();
                scan(&restored.conn, &chain, FIRST, chain.tip());
                let pool = sync(&mut restored, &mut client, account, seed, chain.tip()).await;
                assert_eq!(pool.highest_settled().map(|i| i.index()), settled);
                assert_eq!(
                    pool.highest_used().map(|i| i.index()),
                    keys.iter().map(|&(key, _)| key).max()
                );
                assert_eq!(pool.discovery_end().index(), end);
                for &key in &issued {
                    let watched: bool = restored
                        .conn
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM pq_transparent_keys WHERE key_index = ?1)",
                            [key],
                            |row| row.get(0),
                        )
                        .unwrap();
                    assert!(watched, "the restore does not watch issued key {key}");
                }
            }
        });
    }

    /// A template wallet: one account from the seed `[42; 32]`, before any key exists.
    fn template(file: &tempfile::NamedTempFile, seed: &SecretVec<u8>) -> AccountUuid {
        let mut db = open(file.path());
        WalletMigrator::new().init_or_migrate(&mut db).unwrap();
        let birthday =
            AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
        db.create_account("PQ", seed, &birthday, None).unwrap().0
    }

    // wallet-testing-62, negative control of zips#45 settlement-3: key 0 is paid, the wallet
    // issues eleven more receivers, and a reorganization drops the payment. A pool that
    // moved the window on the unsettled payment would have issued key 10, which the restore
    // does not watch.
    #[test]
    #[ignore = "scheduled tier (pq-transparent-scheduled workflow): restores a wallet after every step"]
    fn a_payment_dropped_by_a_reorganization_leaves_no_unwatched_receiver() {
        let seed = SecretVec::new(vec![42; 32]);
        let file = tempfile::NamedTempFile::new().unwrap();
        let account = template(&file, &seed);
        let steps: Vec<Step> = [Step::Issue, Step::Pay(0)]
            .into_iter()
            .chain(std::iter::repeat_n(Step::Issue, 11))
            .chain([Step::Reorg(3)])
            .collect();
        run(file.path(), account, &seed, &steps);
    }

    // wallet-testing-62: zips#45 settlement-3. Random sequences of issue, payment,
    // settlement on the scanned chain, a reorganization that drops payments, and reuse
    // keep every issued index below the end of the window. After every step a wallet
    // restored from the seed into a new database watches every issued index and finds the
    // reference window of the payments on the chain.
    #[test]
    #[ignore = "scheduled tier (pq-transparent-scheduled workflow): restores a wallet after every step"]
    fn a_restore_after_every_step_watches_every_issued_index() {
        let seed = SecretVec::new(vec![42; 32]);
        let file = tempfile::NamedTempFile::new().unwrap();
        let account = template(&file, &seed);
        let step = prop_oneof![
            4 => Just(Step::Issue),
            3 => (0usize..32).prop_map(Step::Pay),
            1 => (1u32..20).prop_map(Step::Advance),
            1 => (DEPTH - 5..DEPTH + 5).prop_map(Step::Advance),
            1 => (1u32..20).prop_map(Step::Reorg),
        ];
        let cases = std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|cases| cases.parse().ok())
            .unwrap_or(16);
        TestRunner::new(Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        })
        .run(&proptest::collection::vec(step, 1..24), |steps| {
            run(file.path(), account, &seed, &steps);
            Ok(())
        })
        .unwrap();
    }
}
