//! The signing-budget ledger across the payment paths that the pre-deployment audit traced
//! (BF-S06), and the share of each copy (WD-4): a revised proposal, partial approval,
//! cancellation, expiry, a lost reply, a failed broadcast, a cached retry, a restored copy,
//! the share boundary and two requests for a key's last signature.
use super::*;
use pczt::v3::{BonsaiSigningError, Pczt};
use transparent::address::TransparentAddress;
use zakura_pq_keys::{
    PqKeyIndex, PqKeyPolicy, PqProfile, PqPublicKeyRecord, PqSignRequest, PqSignature,
    PqSignerCapabilities, PqSignerError,
};
use zcash_client_backend::{
    data_api::testing::TestRng,
    pq_transparent::payment::{Destination, PaymentAmount},
    proto::service::BlockId,
};
use zcash_primitives::transaction::{Transaction, fees::zip317::FeeRule, pq::pczt::SignerError};
use zcash_protocol::consensus::BranchId;

use super::super::budget::charge_signature;

type Db = WalletDb<Connection, LocalNetwork, crate::util::testing::FixedClock, TestRng>;
type Refusal = PqSigningError<PqSignerError>;

/// The software signer, observed: before each signature it reads the key's charge through a
/// separate connection, so it sees only charges that committed.
struct Observed<'a> {
    inner: SeedPqSigner<'a>,
    ledger: Connection,
    /// The key index and its committed charge at each signer call.
    calls: Vec<(u32, u64)>,
    /// Fails every call, as a device that disconnects after the wallet charged the key.
    fail: bool,
    /// Returns no signature, as a faulty device does.
    empty: bool,
}

impl<'a> Observed<'a> {
    fn new(seed: &'a SecretVec<u8>, file: &tempfile::NamedTempFile) -> Self {
        Self {
            inner: SeedPqSigner::new(seed, &network(), 12.into()).unwrap(),
            ledger: Connection::open(file.path()).unwrap(),
            calls: vec![],
            fail: false,
            empty: false,
        }
    }
}

impl PqSigner for Observed<'_> {
    type Error = PqSignerError;
    fn capabilities(&self) -> PqSignerCapabilities {
        self.inner.capabilities()
    }
    fn keygen_public(
        &mut self,
        account: zip32::AccountId,
        policy: PqKeyPolicy,
        indices: std::ops::Range<PqKeyIndex>,
    ) -> Result<Vec<PqPublicKeyRecord>, PqSignerError> {
        self.inner.keygen_public(account, policy, indices)
    }
    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, PqSignerError> {
        for request in requests {
            let index = request.origin.index.index();
            self.calls.push((index, charged(&self.ledger, index)));
        }
        if self.fail {
            return Err(PqSignerError::InvalidRange);
        }
        if self.empty {
            return Ok(vec![]);
        }
        self.inner.sign(requests)
    }
}

fn charged(conn: &Connection, index: u32) -> u64 {
    conn.query_row(
        "SELECT signatures_charged FROM pq_transparent_keys WHERE key_index = ?1",
        [index],
        |row| row.get(0),
    )
    .unwrap()
}

/// Sets the count of key `index`, as if this copy had made that many signatures.
fn set_charged(conn: &Connection, index: u32, count: u64) {
    conn.execute(
        "UPDATE pq_transparent_keys SET signatures_charged = ?2 WHERE key_index = ?1",
        params![index, count],
    )
    .unwrap();
}

fn public_key(conn: &Connection, index: u32) -> Vec<u8> {
    conn.query_row(
        "SELECT public_key FROM pq_transparent_keys WHERE key_index = ?1",
        [index],
        |row| row.get(0),
    )
    .unwrap()
}

/// Marks every key scanned at `height`, the wallet's chain tip, so the wallet can propose.
fn scan_at(db: &mut Db, account: i64, height: u32) -> BlockId {
    db.update_chain_tip(height.into()).unwrap();
    let tip = BlockId {
        height: height.into(),
        hash: vec![7; 32],
    };
    let scan = coverage::Scan::begin(&db.conn, &network(), account, &tip).unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3",
            params![tip.height, &tip.hash, u32::from(scan.start)],
        )
        .unwrap();
    tip
}

/// A new wallet whose first `coins` keys each hold one confirmed coin.
fn wallet(
    file: &tempfile::NamedTempFile,
    seed: &SecretVec<u8>,
    coins: u32,
) -> (Db, AccountUuid, i64, Vec<Transaction>, BlockId) {
    let mut db = WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account_from_new_seed("Budget", seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(11.into()).unwrap();
    let mut signer = SeedPqSigner::new(seed, &network(), 12.into()).unwrap();
    let window = PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, window)
        .unwrap();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let funding = (0..coins)
        .map(|key| {
            let txid = index_payment(&db.conn, id, key, 1_000_000, 11.into(), false);
            let raw: Vec<u8> = db
                .conn
                .query_row(
                    "SELECT raw FROM pq_transparent_transactions WHERE txid=?1",
                    [txid.as_ref()],
                    |row| row.get(0),
                )
                .unwrap();
            Transaction::read(&raw[..], BranchId::Nu8).unwrap()
        })
        .collect();
    let tip = scan_at(&mut db, id, 11);
    (db, account, id, funding, tip)
}

/// Proposes sending every spendable coin to the legacy address `[to; 20]`.
fn propose(db: &mut Db, account: AccountUuid, tip: &BlockId, to: u8) -> (uuid::Uuid, Vec<u8>) {
    let (id, quote) = db
        .propose_pq_transparent_spend(
            account,
            tip,
            vec![],
            &Destination::Legacy {
                network: network().network_type(),
                address: TransparentAddress::PublicKeyHash([to; 20]),
            },
            PaymentAmount::Max,
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard(),
        )
        .unwrap();
    (id, quote.pczt.serialize())
}

/// Signs the inputs of `envelope` that key `only` spends, or every input, through the
/// ledger. Returns the signed envelope and the digests that the signer signed.
fn sign(
    db: &mut Db,
    signer: &mut impl PqSigner<Error = PqSignerError>,
    envelope: &[u8],
    funding: &[Transaction],
    only: Option<u32>,
) -> Result<(Vec<u8>, Vec<[u8; 32]>), Refusal> {
    let target = wallet::chain_tip_height(&db.conn).unwrap().unwrap() + 1;
    let mut pczt = Pczt::parse(envelope, &network(), target).unwrap();
    let mut digests = vec![];
    pczt.sign_bonsai(funding, |request| {
        if only.is_some_and(|index| request.public_key() != public_key(&db.conn, index)) {
            return Ok(None);
        }
        digests.push(*request.digest());
        db.sign_pq_transparent_input(signer, request).map(Some)
    })
    .map_err(|error| match error {
        BonsaiSigningError::Signing(SignerError::Signer(refusal)) => refusal,
        other => panic!("unexpected signing error: {other:?}"),
    })?;
    Ok((pczt.serialize(), digests))
}

fn reopen(file: &tempfile::NamedTempFile) -> Db {
    WalletDb::for_path(file.path(), network(), test_clock(), test_rng()).unwrap()
}

/// The charge commits before the signer runs. A signer failure after the commit keeps it,
/// as a crash between the commit and the signature does, and so does a signer that returns
/// no signature.
#[test]
fn the_charge_commits_before_the_signer_runs() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(signer.calls, [(0, 1)]);

    signer.fail = true;
    assert!(matches!(
        sign(&mut db, &mut signer, &envelope, &funding, None),
        Err(PqSigningError::Signer(PqSignerError::InvalidRange))
    ));
    signer.fail = false;
    signer.empty = true;
    assert!(matches!(
        sign(&mut db, &mut signer, &envelope, &funding, None),
        Err(PqSigningError::SignatureCount(0))
    ));
    assert_eq!(signer.calls, [(0, 1), (0, 2), (0, 3)]);
    drop(db);
    assert_eq!(charged(&reopen(&file).conn, 0), 3);
}

/// A revised proposal signs the same coin again over a new digest, and the ledger charges
/// a new unit. Cancelling the first proposal keeps its charge. Signing a payment again
/// computes its signature again, so it charges again.
#[test]
fn a_revised_transaction_charges_a_new_unit() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (first, envelope) = propose(&mut db, account, &tip, 1);
    let (_, first_digests) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert!(db.cancel_pq_transparent_payment(first).unwrap());
    assert_eq!(charged(&db.conn, 0), 1);

    let (_, envelope) = propose(&mut db, account, &tip, 2);
    let (_, second_digests) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_ne!(first_digests, second_digests);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(signer.calls, [(0, 1), (0, 2), (0, 3)]);
}

/// A retried store reuses the stored reply, before and after the wallet reopens. It calls
/// no signer and charges nothing.
#[test]
fn a_retried_store_reuses_the_stored_reply_without_charging() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (payment, envelope) = propose(&mut db, account, &tip, 1);
    let (reply, _) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    drop(db);
    let mut db = reopen(&file);
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    assert_eq!(charged(&db.conn, 0), 1);
    assert_eq!(signer.calls, [(0, 1)]);
}

/// No event after the charge lowers the count: a reply that never reaches the wallet, a
/// broadcast that fails, a second hand-out of the stored bytes, and a payment that is never
/// mined.
#[test]
fn a_lost_reply_a_failed_broadcast_and_an_unmined_payment_keep_every_charge() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, id, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);

    // The signer's reply is lost on its way back. The wallet never stores it, and the user
    // cancels the payment.
    let (lost, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert!(db.cancel_pq_transparent_payment(lost).unwrap());
    assert_eq!(charged(&db.conn, 0), 1);

    // The wallet stores the next reply and hands out its bytes, and the broadcast fails.
    // Handing out the stored bytes again returns the same bytes and calls no signer.
    let (payment, envelope) = propose(&mut db, account, &tip, 2);
    let (reply, _) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    let (_, sent) = db.broadcast_candidate(payment, &tip, true).unwrap();
    let (_, sent_again) = db.broadcast_candidate(payment, &tip, true).unwrap();
    assert_eq!(sent, sent_again);
    assert_eq!(charged(&db.conn, 0), 2);

    // The payment is never mined. Past its expiry and the rewind window, the next proposal
    // takes its coin, and the count stays.
    let expiry: u32 = db
        .conn
        .query_row(
            "SELECT expiry_height FROM pq_transparent_proposals WHERE id=?1",
            [payment],
            |row| row.get(0),
        )
        .unwrap();
    let later = scan_at(&mut db, id, expiry + 1000);
    let (replacement, envelope) = propose(&mut db, account, &later, 3);
    assert_ne!(replacement, payment);
    assert_eq!(charged(&db.conn, 0), 2);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(signer.calls, [(0, 1), (0, 2), (0, 3)]);
}

/// A partially approved payment keeps the charge of the signature it released, through a
/// failed store and a reopen. The charges outlive the payment's expiry and the
/// reassignment of its coins.
#[test]
fn partial_approval_and_expiry_keep_every_charge() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, id, funding, tip) = wallet(&file, &seed, 2);
    let mut signer = Observed::new(&seed, &file);
    let (payment, envelope) = propose(&mut db, account, &tip, 1);
    let (partial, _) = sign(&mut db, &mut signer, &envelope, &funding, Some(0)).unwrap();
    assert!(
        db.store_signed_pq_transparent_payment(payment, &partial, &funding)
            .is_err()
    );
    drop(db);
    let mut db = reopen(&file);
    assert_eq!((charged(&db.conn, 0), charged(&db.conn, 1)), (1, 0));
    let (reply, _) = sign(&mut db, &mut signer, &partial, &funding, Some(1)).unwrap();
    db.store_signed_pq_transparent_payment(payment, &reply, &funding)
        .unwrap();
    assert_eq!(signer.calls, [(0, 1), (1, 1)]);

    // Past its expiry and the rewind window, the wallet deletes the signed payment and
    // offers its coins to the next proposal.
    let expiry: u32 = db
        .conn
        .query_row(
            "SELECT expiry_height FROM pq_transparent_proposals WHERE id=?1",
            [payment],
            |row| row.get(0),
        )
        .unwrap();
    let later = scan_at(&mut db, id, expiry + 1000);
    let (replacement, envelope) = propose(&mut db, account, &later, 2);
    assert_ne!(replacement, payment);
    let kept: bool = db
        .conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pq_transparent_proposals WHERE id=?1)",
            [payment],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!kept);
    assert_eq!((charged(&db.conn, 0), charged(&db.conn, 1)), (1, 1));
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!((charged(&db.conn, 0), charged(&db.conn, 1)), (2, 2));
}

/// A copy charges each signature until it has used its share. Then it refuses before the
/// signer runs and keeps its count. An unknown key is refused without a charge.
#[test]
fn a_copy_reaches_its_share_and_then_refuses() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, _, _, _, _) = wallet(&file, &seed, 0);
    let network = network().network_type();
    let key = public_key(&db.conn, 1);
    let small = |_: PqProfile| 3;
    for count in 1..=3 {
        charge_signature::<PqSignerError>(&mut db.conn, network, &key, small).unwrap();
        assert_eq!(charged(&db.conn, 1), count);
    }
    for _ in 0..2 {
        assert!(matches!(
            charge_signature::<PqSignerError>(&mut db.conn, network, &key, small),
            Err(PqSigningError::ShareExhausted {
                charged: 3,
                share: 3
            })
        ));
    }
    assert_eq!((charged(&db.conn, 0), charged(&db.conn, 1)), (0, 3));
    assert!(matches!(
        charge_signature::<PqSignerError>(&mut db.conn, network, &[0; 40], small),
        Err(PqSigningError::UnknownKey)
    ));
}

/// At the Regular profile's share, a copy with share − 1 signatures signs once. A copy at
/// the share, or at share + 1, is refused before the signer runs, and its count stays.
#[test]
fn the_share_boundary() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let share = PqProfile::Regular.copy_share();
    set_charged(&db.conn, 0, share - 1);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(charged(&db.conn, 0), share);
    for count in [share, share + 1] {
        set_charged(&db.conn, 0, count);
        assert!(matches!(
            sign(&mut db, &mut signer, &envelope, &funding, None),
            Err(PqSigningError::ShareExhausted { charged: c, share: s })
                if c == count && s == share
        ));
        assert_eq!(charged(&db.conn, 0), count);
    }
    assert_eq!(signer.calls, [(0, share)]);
}

/// A wallet restored from the seed is a new copy with a fresh share. The first copy has
/// used its whole share of key 0 and has spent two coins of that key. The restored copy's
/// discovery finds those spent coins. The restored copy still signs with key 0 and counts
/// only its own signature, and the first copy still refuses.
#[test]
fn a_restored_copy_gets_a_fresh_share() {
    let seed = SecretVec::new(vec![42; 32]);
    let share = PqProfile::Regular.copy_share();
    let first_file = tempfile::NamedTempFile::new().unwrap();
    let (mut first, first_account, _, funding, tip) = wallet(&first_file, &seed, 1);
    set_charged(&first.conn, 0, share);
    let mut first_signer = Observed::new(&seed, &first_file);
    let (_, envelope) = propose(&mut first, first_account, &tip, 1);
    assert!(matches!(
        sign(&mut first, &mut first_signer, &envelope, &funding, None),
        Err(PqSigningError::ShareExhausted { .. })
    ));

    let file = tempfile::NamedTempFile::new().unwrap();
    let (mut db, account, id, funding, _) = wallet(&file, &seed, 1);
    assert_eq!(public_key(&db.conn, 0), public_key(&first.conn, 0));
    for value in [2_000_000, 3_000_000] {
        index_payment(&db.conn, id, 0, value, 11.into(), false);
    }
    db.conn
        .execute(
            "UPDATE pq_transparent_receipts SET spent_by = zeroblob(32)
             WHERE key_index = 0 AND value_zat > 1000000",
            [],
        )
        .unwrap();
    let tip = scan_at(&mut db, id, 11);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(signer.calls, [(0, 1)]);
    assert_eq!(charged(&first.conn, 0), share);
    assert!(first_signer.calls.is_empty());
}

/// Two handles request a key's last signature, and the second asks while the first holds its
/// transaction between reading the charge and writing it. The second waits for the first
/// commit and is refused, so only one signer call can follow.
#[test]
fn a_second_request_waits_for_the_first_charge_to_commit() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (db, _, _, _, _) = wallet(&file, &seed, 0);
    let key = &public_key(&db.conn, 0);
    let path = file.path();
    let network = network().network_type();
    let (read, first_has_read) = std::sync::mpsc::channel();
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            let mut conn = Connection::open(path).unwrap();
            // The ledger asks for the budget after it reads the charge and before it writes
            // the new one. The first handle pauses there.
            charge_signature::<PqSignerError>(&mut conn, network, key, |_| {
                read.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(300));
                1
            })
        });
        let second = scope.spawn(move || {
            first_has_read.recv().unwrap();
            let mut conn = Connection::open(path).unwrap();
            charge_signature::<PqSignerError>(&mut conn, network, key, |_| 1)
        });
        (first.join().unwrap(), second.join().unwrap())
    });
    assert!(first.is_ok());
    assert!(matches!(
        second,
        Err(PqSigningError::ShareExhausted {
            charged: 1,
            share: 1
        })
    ));
    assert_eq!(charged(&db.conn, 0), 1);
}

/// The signatures that each PQ input of `envelope` carries.
fn signatures(envelope: &[u8]) -> Vec<Option<Vec<u8>>> {
    Pczt::parse(envelope, &network(), 12.into())
        .unwrap()
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| input.signature().map(<[u8]>::to_vec))
        .collect()
}

// wallet-testing-26: zips#45 "Counting" ("a wallet that cannot read or update the count MUST
// NOT sign"). With the store read-only, or the key unknown, signing makes no signer call,
// leaves every count unchanged and returns a `Wallet` or `UnknownKey` error.
#[test]
fn an_unwritable_count_or_an_unknown_key_signs_nothing() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    db.conn.execute_batch("PRAGMA query_only = ON").unwrap();
    assert!(matches!(
        sign(&mut db, &mut signer, &envelope, &funding, None),
        Err(PqSigningError::Wallet(_))
    ));
    db.conn.execute_batch("PRAGMA query_only = OFF").unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET public_key = zeroblob(40) WHERE key_index = 0",
            [],
        )
        .unwrap();
    assert!(matches!(
        sign(&mut db, &mut signer, &envelope, &funding, None),
        Err(PqSigningError::UnknownKey)
    ));
    assert!(signer.calls.is_empty());
    assert_eq!(charged(&db.conn, 0), 0);
}

// wallet-testing-28: zips#45 "Counting" (a wallet MUST NOT lower a count) and "Copies and
// restores" (a kept database is the same copy). Deleting the account and importing the
// same seed into the same database keeps key 3's count.
#[test]
fn deleting_and_reimporting_an_account_keeps_its_counts() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 4);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    sign(&mut db, &mut signer, &envelope, &funding, Some(3)).unwrap();
    assert_eq!(charged(&db.conn, 3), 1);
    let key = public_key(&db.conn, 3);

    db.delete_account(account).unwrap();
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (reimported, _) = db
        .import_account_hd("Budget", &seed, zip32::AccountId::ZERO, &birthday, None)
        .unwrap();
    let mut provisioner = SeedPqSigner::new(&seed, &network(), 12.into()).unwrap();
    db.provision_pq_transparent_keys(
        zcash_client_backend::data_api::Account::id(&reimported),
        &mut provisioner,
        PqKeyIndex::ZERO..PqKeyIndex::new(PQ_KEY_WINDOW).unwrap(),
    )
    .unwrap();
    assert_eq!(public_key(&db.conn, 3), key);
    assert!(
        charged(&db.conn, 3) >= 1,
        "the reimported key 3 starts its count again at {}",
        charged(&db.conn, 3)
    );
}

// wallet-testing-30: zips#45 "Saved replies". An unchanged retry of a completed signature,
// for the same public key and M through a re-parsed request, returns the saved bytes with
// no signer call and no new charge.
#[test]
fn an_unchanged_retry_returns_the_saved_signature() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    let (first, digests) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    let (again, digests_again) = sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
    assert_eq!(digests, digests_again, "the retry has the same M");
    assert_eq!(signer.calls, [(0, 1)], "the retry computed again");
    assert_eq!(charged(&db.conn, 0), 1);
    assert_eq!(signatures(&again), signatures(&first));
}

// wallet-testing-33: zips#45 "Counting" for an all-or-nothing batch. A request whose second
// input's key has no unit left is refused before any input signs, with
// `ShareExhausted { 131072, 131072 }`, no signer call, unchanged counts and no signature.
#[test]
fn a_batch_with_an_exhausted_key_signs_no_input() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, funding, tip) = wallet(&file, &seed, 2);
    let share = PqProfile::Regular.copy_share();
    let mut signer = Observed::new(&seed, &file);
    let (_, envelope) = propose(&mut db, account, &tip, 1);
    let order: Vec<u32> = Pczt::parse(&envelope, &network(), 12.into())
        .unwrap()
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| {
            (0..2)
                .find(|&index| input.body()[1..41] == public_key(&db.conn, index)[..])
                .unwrap()
        })
        .collect();
    assert_eq!(order.len(), 2);
    set_charged(&db.conn, order[1], share);
    let target = wallet::chain_tip_height(&db.conn).unwrap().unwrap() + 1;
    let mut pczt = Pczt::parse(&envelope, &network(), target).unwrap();
    let result = pczt.sign_bonsai(&funding, |request| {
        db.sign_pq_transparent_input(&mut signer, request).map(Some)
    });
    assert!(matches!(
        result,
        Err(BonsaiSigningError::Signing(SignerError::Signer(
            PqSigningError::ShareExhausted { charged, share: s }
        ))) if charged == share && s == share
    ));
    assert_eq!(signer.calls, [], "an input signed before the refusal");
    assert_eq!(
        (charged(&db.conn, order[0]), charged(&db.conn, order[1])),
        (0, share)
    );
    assert!(signatures(&pczt.serialize()).iter().all(Option::is_none));
}

// wallet-testing-35: zips#45 "Exit reserve" (SHOULD). A key with no unit left is not issued
// as a receiver and does not receive change.
#[test]
fn an_exhausted_key_is_not_issued_and_gets_no_change() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let (mut db, account, _, _, tip) = wallet(&file, &seed, 1);
    let share = PqProfile::Regular.copy_share();
    for index in 1..PQ_KEY_WINDOW {
        if index != 5 {
            set_charged(&db.conn, index, share);
        }
    }
    let exhausted: Vec<Vec<u8>> = (1..PQ_KEY_WINDOW)
        .filter(|&index| index != 5)
        .map(|index| public_key(&db.conn, index))
        .collect();
    let (_, quote) = db
        .propose_pq_transparent_spend(
            account,
            &tip,
            vec![],
            &Destination::Legacy {
                network: network().network_type(),
                address: TransparentAddress::PublicKeyHash([1; 20]),
            },
            PaymentAmount::Exact(zcash_protocol::value::Zatoshis::const_from_u64(100_000)),
            crate::wallet::pq_transparent::one_confirmation(),
            &FeeRule::standard(),
        )
        .unwrap();
    let change = quote
        .pczt
        .pq_transparent()
        .outputs()
        .iter()
        .find_map(|output| output.key_origin())
        .unwrap()
        .key_index();
    assert_eq!(change, 5, "change went to an exhausted key {change}");
    let issued = db.issue_pq_transparent_receiver(account).unwrap();
    if let IssuedReceiver::Fresh(address) | IssuedReceiver::Reused(address) = issued {
        let address = zcash_keys::address::UnifiedAddress::decode(&network(), &address).unwrap();
        let (_, commitment) = address.pq_transparent().unwrap();
        for key in &exhausted {
            let mut body = vec![0x28];
            body.extend_from_slice(key);
            body.push(0xba);
            let issued_exhausted: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&body).into();
            assert_ne!(commitment, &issued_exhausted, "an exhausted key was issued");
        }
    }
}

/// The scheduled tier of the signing budget: the SQLite crash points (wallet-testing-39) and
/// the copy-share reference model (wallet-testing-40). The `pq-transparent-scheduled`
/// workflow runs these ignored tests.
mod scheduled {
    use super::*;
    use proptest::{
        prop_oneof,
        strategy::{Just, Strategy},
        test_runner::{Config, TestRunner},
    };
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::path::{Path, PathBuf};

    /// Computes each signature and then stops the process, as a wallet that crashes during
    /// signing. No signature leaves it.
    struct Crashing<'s, 'a>(&'s mut Observed<'a>);

    impl PqSigner for Crashing<'_, '_> {
        type Error = PqSignerError;
        fn capabilities(&self) -> PqSignerCapabilities {
            self.0.capabilities()
        }
        fn keygen_public(
            &mut self,
            account: zip32::AccountId,
            policy: PqKeyPolicy,
            indices: std::ops::Range<PqKeyIndex>,
        ) -> Result<Vec<PqPublicKeyRecord>, PqSignerError> {
            self.0.keygen_public(account, policy, indices)
        }
        fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, PqSignerError> {
            drop(self.0.sign(requests)?);
            panic!("the wallet process stops during signing");
        }
    }

    /// Signs `envelope` through a signer that crashes. A refusal before the signer runs
    /// returns its error.
    fn sign_and_crash(
        db: &mut Db,
        signer: &mut Observed<'_>,
        envelope: &[u8],
        funding: &[Transaction],
    ) -> Result<(), Refusal> {
        let calls = signer.calls.len();
        match catch_unwind(AssertUnwindSafe(|| {
            sign(db, &mut Crashing(signer), envelope, funding, None)
        })) {
            Ok(Ok(_)) => panic!("a signature left a crashing signer"),
            Ok(Err(refusal)) => Err(refusal),
            Err(_) => {
                assert_eq!(signer.calls.len(), calls + 1);
                Ok(())
            }
        }
    }

    fn wal(path: &Path) -> PathBuf {
        format!("{}-wal", path.display()).into()
    }

    /// The files that a crash leaves on disk: the database file, and its write-ahead log if
    /// `keep_wal`.
    fn crash_image(file: &tempfile::NamedTempFile, keep_wal: bool) -> tempfile::NamedTempFile {
        let image = tempfile::NamedTempFile::new().unwrap();
        std::fs::copy(file.path(), image.path()).unwrap();
        if keep_wal {
            std::fs::copy(wal(file.path()), wal(image.path())).unwrap();
        }
        image
    }

    /// The length of every signed transaction that the wallet stored.
    fn stored_bytes(conn: &Connection) -> i64 {
        conn.query_row(
            "SELECT COALESCE(SUM(length(signed_tx)), 0) FROM pq_transparent_proposals",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// A copy of the database, as a backup or a copy to another device makes.
    fn snapshot(db: &Db) -> tempfile::NamedTempFile {
        let copy = tempfile::NamedTempFile::new().unwrap();
        db.conn
            .execute("VACUUM INTO ?1", [copy.path().to_str().unwrap()])
            .unwrap();
        copy
    }

    /// Charges key 0 in `journal` mode, then stops the process during signing. The disk
    /// keeps the write-ahead log if `keep_wal`. Checks that no signature left and that a
    /// retry signs with the unit after the recovered count, and returns that count.
    fn crash_during_signing(seed: &SecretVec<u8>, journal: &str, keep_wal: bool) -> u64 {
        let file = tempfile::NamedTempFile::new().unwrap();
        let (mut db, account, _, funding, tip) = wallet(&file, seed, 1);
        let mode: String = db
            .conn
            .query_row(&format!("PRAGMA journal_mode = {journal}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(mode, journal);
        let (_, envelope) = propose(&mut db, account, &tip, 1);
        if journal == "wal" {
            // Every earlier write moves into the database file, so the log holds only the
            // charge.
            db.conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
        }
        let mut signer = Observed::new(seed, &file);
        sign_and_crash(&mut db, &mut signer, &envelope, &funding).unwrap();
        assert_eq!(signer.calls, [(0, 1)]);
        let image = crash_image(&file, keep_wal);
        drop(signer);
        // The process stops: nothing closes the database or checkpoints its log.
        std::mem::forget(db);
        let mut db = reopen(&image);
        assert_eq!(
            stored_bytes(&db.conn),
            0,
            "a signature left the crashed wallet"
        );
        let recovered = charged(&db.conn, 0);
        let mut signer = Observed::new(seed, &image);
        sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
        assert_eq!(signer.calls, [(0, recovered + 1)]);
        for leftover in [
            wal(file.path()),
            format!("{}-shm", file.path().display()).into(),
        ] {
            let _ = std::fs::remove_file(leftover);
        }
        recovered
    }

    // wallet-testing-39: zips#45 budget-3 at the crash points of the signing-budget
    // contract that apply to copy shares: before the charge commits, after it commits, a
    // crash in WAL mode, a lost WAL, and SQLITE_BUSY and SQLITE_FULL. At each point no
    // signature byte leaves the wallet, and the recovered count is the count before the
    // attempt or one more. A retry then charges the unit after the recovered count.
    #[test]
    #[ignore = "scheduled tier (pq-transparent-scheduled workflow): crashes SQLite at each crash point"]
    fn a_crash_at_each_point_exports_nothing_and_lowers_no_count() {
        let seed = SecretVec::new(vec![42; 32]);

        // Before the charge commits: the update fails inside the charge's transaction.
        let file = tempfile::NamedTempFile::new().unwrap();
        let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
        let mut signer = Observed::new(&seed, &file);
        let (_, envelope) = propose(&mut db, account, &tip, 1);
        db.conn
            .execute_batch(
                "CREATE TEMP TRIGGER crash BEFORE UPDATE OF signatures_charged
                 ON pq_transparent_keys BEGIN SELECT RAISE(ABORT, 'crash'); END;",
            )
            .unwrap();
        assert!(matches!(
            sign(&mut db, &mut signer, &envelope, &funding, None),
            Err(PqSigningError::Wallet(_))
        ));
        assert_eq!((signer.calls.len(), charged(&db.conn, 0)), (0, 0));
        assert_eq!(stored_bytes(&db.conn), 0);
        db.conn.execute_batch("DROP TRIGGER temp.crash").unwrap();
        sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
        assert_eq!(signer.calls, [(0, 1)]);

        // After the charge commits, with a rollback journal and in WAL mode: the unit stays
        // consumed.
        assert_eq!(crash_during_signing(&seed, "delete", false), 1);
        assert_eq!(crash_during_signing(&seed, "wal", true), 1);
        // The disk loses the log that holds the charge. zips#45 "Copies and restores" makes
        // the remaining file a copy of the wallet's database, a new signing copy. The lost
        // unit computed one signature, and none of its bytes left.
        assert!(crash_during_signing(&seed, "wal", false) <= 1);

        // SQLITE_BUSY: another connection holds the write lock past the busy timeout.
        let file = tempfile::NamedTempFile::new().unwrap();
        let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
        let mut signer = Observed::new(&seed, &file);
        let (_, envelope) = propose(&mut db, account, &tip, 1);
        let holder = Connection::open(file.path()).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        db.conn
            .busy_timeout(std::time::Duration::from_millis(50))
            .unwrap();
        assert!(matches!(
            sign(&mut db, &mut signer, &envelope, &funding, None),
            Err(PqSigningError::Wallet(_))
        ));
        holder.execute_batch("ROLLBACK").unwrap();
        assert_eq!((signer.calls.len(), charged(&db.conn, 0)), (0, 0));
        sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
        assert_eq!(signer.calls, [(0, 1)]);

        // SQLITE_FULL: the charge's transaction needs more pages than the database may have.
        let file = tempfile::NamedTempFile::new().unwrap();
        let (mut db, account, _, funding, tip) = wallet(&file, &seed, 1);
        let mut signer = Observed::new(&seed, &file);
        let (_, envelope) = propose(&mut db, account, &tip, 1);
        db.conn
            .execute_batch("CREATE TABLE ballast (b BLOB)")
            .unwrap();
        let (pages, free, page_size): (u64, u64, u64) = db
            .conn
            .query_row(
                "SELECT * FROM pragma_page_count, pragma_freelist_count, pragma_page_size",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let limit: u64 = db
            .conn
            .query_row(&format!("PRAGMA max_page_count = {pages}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(limit, pages);
        db.conn
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER fill AFTER UPDATE OF signatures_charged
                 ON pq_transparent_keys BEGIN
                 INSERT INTO ballast VALUES (zeroblob({})); END;",
                (free + 16) * page_size
            ))
            .unwrap();
        let full = sign(&mut db, &mut signer, &envelope, &funding, None);
        assert!(
            matches!(&full, Err(PqSigningError::Wallet(e)) if format!("{e:?}").contains("DiskFull")),
            "{full:?}"
        );
        assert_eq!((signer.calls.len(), charged(&db.conn, 0)), (0, 0));
        db.conn
            .execute_batch("DROP TRIGGER temp.fill; PRAGMA max_page_count = 1073741823;")
            .unwrap();
        sign(&mut db, &mut signer, &envelope, &funding, None).unwrap();
        assert_eq!(signer.calls, [(0, 1)]);
        assert_eq!(stored_bytes(&db.conn), 0);
    }

    /// One step of the copy-share model.
    #[derive(Clone, Debug)]
    enum Step {
        /// A new transaction: the wallet charges a unit, and the signer signs.
        Sign,
        /// As `Sign`, and the signer's reply never reaches the wallet.
        LoseReply,
        /// The same request again, while the wallet holds its reply.
        Retry,
        /// The wallet stores the reply twice, and the payment is never mined.
        Store,
        /// The signer fails after the charge.
        SignerFails,
        /// The charge fails before it commits.
        CrashBeforeCharge,
        /// The process stops during signing, and the wallet reopens.
        CrashDuringSigning,
        /// The user saves a backup of the database.
        Backup,
        /// The user restores the last backup in place of the database: a new signing copy.
        RestoreBackup,
        /// The user copies the database to another device: a new signing copy.
        CopyDatabase,
        /// The next steps act on another live copy.
        Switch(usize),
    }

    /// A signing copy: one wallet database and the count of key 0 that the model expects.
    struct SigningCopy<'a> {
        file: tempfile::NamedTempFile,
        db: Db,
        signer: Observed<'a>,
        start: u64,
        count: u64,
        /// The pending proposal, its envelope, and the reply the wallet holds for it.
        pending: Option<(uuid::Uuid, Vec<u8>, Option<Vec<u8>>)>,
        tip: BlockId,
        live: bool,
    }

    impl<'a> SigningCopy<'a> {
        fn open(
            seed: &'a SecretVec<u8>,
            file: tempfile::NamedTempFile,
            count: u64,
            pending: Option<(uuid::Uuid, Vec<u8>, Option<Vec<u8>>)>,
            tip: BlockId,
        ) -> Self {
            Self {
                db: reopen(&file),
                signer: Observed::new(seed, &file),
                file,
                start: count,
                count,
                pending: pending.map(|(id, envelope, _)| (id, envelope, None)),
                tip,
                live: true,
            }
        }

        /// Cancels the pending proposal and proposes a new transaction.
        fn propose_new(&mut self, account: AccountUuid, to: u8) -> Vec<u8> {
            if let Some((id, _, _)) = self.pending.take() {
                assert!(self.db.cancel_pq_transparent_payment(id).unwrap());
            }
            let (id, envelope) = propose(&mut self.db, account, &self.tip, to);
            self.pending = Some((id, envelope.clone(), None));
            envelope
        }

        /// Checks a signing result against the model and advances the model's count.
        /// Returns the reply.
        fn charge(
            &mut self,
            share: u64,
            calls: usize,
            result: Result<Option<Vec<u8>>, Refusal>,
        ) -> Option<Vec<u8>> {
            let new_calls = &self.signer.calls[calls..];
            if self.count == share {
                assert!(
                    matches!(result, Err(PqSigningError::ShareExhausted { charged, share: s })
                        if charged == share && s == share),
                    "a copy signed beyond its share: {result:?}"
                );
                assert!(new_calls.is_empty());
                return None;
            }
            // A computation starts only after its own charge commits.
            self.count += 1;
            assert_eq!(new_calls, [(0, self.count)]);
            match result {
                Ok(reply) => reply,
                Err(PqSigningError::Signer(_)) => None,
                Err(other) => panic!("unexpected refusal {other:?}"),
            }
        }
    }

    /// Runs `steps` on a copy of `template` and checks the zips#45 "Reference model"
    /// invariants that apply to copy shares after every step. Returns the copies.
    fn run<'a>(
        seed: &'a SecretVec<u8>,
        template: &(Db, AccountUuid, i64, Vec<Transaction>, BlockId),
        steps: &[Step],
    ) -> Vec<SigningCopy<'a>> {
        let (template_db, account, id, funding, tip) = template;
        let share = PqProfile::Regular.copy_share();
        let mut copies = vec![SigningCopy::open(
            seed,
            snapshot(template_db),
            share - 4,
            None,
            tip.clone(),
        )];
        let mut active = 0;
        let mut backup: Option<(tempfile::NamedTempFile, u64, _, BlockId)> = None;
        let mut to = 0u8;
        for step in steps {
            to = to % 250 + 1;
            let copy = &mut copies[active];
            let calls = copy.signer.calls.len();
            let stored = stored_bytes(&copy.db.conn);
            match step {
                Step::Sign | Step::LoseReply | Step::SignerFails => {
                    let envelope = copy.propose_new(*account, to);
                    copy.signer.fail = matches!(step, Step::SignerFails);
                    let result = sign(&mut copy.db, &mut copy.signer, &envelope, funding, None);
                    copy.signer.fail = false;
                    let reply = copy.charge(share, calls, result.map(|(reply, _)| Some(reply)));
                    if matches!(step, Step::Sign) {
                        copy.pending.as_mut().unwrap().2 = reply;
                    }
                }
                Step::Retry => {
                    let Some((_, envelope, Some(saved))) = copy.pending.clone() else {
                        continue;
                    };
                    let result = sign(&mut copy.db, &mut copy.signer, &envelope, funding, None);
                    if copy.signer.calls.len() == calls {
                        // A retry that starts no computation returns the saved signature.
                        let (reply, _) = result.unwrap();
                        assert_eq!(signatures(&reply), signatures(&saved));
                    } else {
                        // A retry that computes again reserves a new unit. wallet-testing-30
                        // checks the stricter rule that such a retry computes nothing.
                        let reply = copy.charge(share, calls, result.map(|(r, _)| Some(r)));
                        copy.pending.as_mut().unwrap().2 = reply;
                    }
                }
                Step::Store => {
                    let Some((payment, _, Some(reply))) = copy.pending.clone() else {
                        continue;
                    };
                    copy.db
                        .store_signed_pq_transparent_payment(payment, &reply, funding)
                        .unwrap();
                    let first = stored_bytes(&copy.db.conn);
                    copy.db
                        .store_signed_pq_transparent_payment(payment, &reply, funding)
                        .unwrap();
                    assert_eq!(stored_bytes(&copy.db.conn), first);
                    assert_eq!(copy.signer.calls.len(), calls);
                    // The payment is never mined. Past its expiry and the rewind window, the
                    // coin is free for the next transaction.
                    let expiry: u32 = copy
                        .db
                        .conn
                        .query_row(
                            "SELECT expiry_height FROM pq_transparent_proposals WHERE id=?1",
                            [payment],
                            |row| row.get(0),
                        )
                        .unwrap();
                    copy.tip = scan_at(&mut copy.db, *id, expiry + 1000);
                    copy.pending = None;
                }
                Step::CrashBeforeCharge => {
                    let envelope = match &copy.pending {
                        Some((_, envelope, _)) => envelope.clone(),
                        None => copy.propose_new(*account, to),
                    };
                    copy.db
                        .conn
                        .execute_batch(
                            "CREATE TEMP TRIGGER crash BEFORE UPDATE OF signatures_charged
                             ON pq_transparent_keys BEGIN SELECT RAISE(ABORT, 'crash'); END;",
                        )
                        .unwrap();
                    let result = sign(&mut copy.db, &mut copy.signer, &envelope, funding, None);
                    copy.db
                        .conn
                        .execute_batch("DROP TRIGGER temp.crash")
                        .unwrap();
                    assert!(matches!(
                        result,
                        Err(PqSigningError::Wallet(_) | PqSigningError::ShareExhausted { .. })
                    ));
                    assert_eq!(copy.signer.calls.len(), calls);
                }
                Step::CrashDuringSigning => {
                    let envelope = copy.propose_new(*account, to);
                    let result = sign_and_crash(&mut copy.db, &mut copy.signer, &envelope, funding);
                    copy.charge(share, calls, result.map(|()| None));
                    // The process stops, and the wallet reopens its database.
                    std::mem::forget(std::mem::replace(&mut copy.db, reopen(&copy.file)));
                }
                Step::Backup => {
                    backup = Some((
                        snapshot(&copy.db),
                        copy.count,
                        copy.pending.clone(),
                        copy.tip.clone(),
                    ));
                }
                Step::RestoreBackup => {
                    let Some((file, count, pending, tip)) = &backup else {
                        continue;
                    };
                    let restored = tempfile::NamedTempFile::new().unwrap();
                    std::fs::copy(file.path(), restored.path()).unwrap();
                    copy.live = false;
                    copies.push(SigningCopy::open(
                        seed,
                        restored,
                        *count,
                        pending.clone(),
                        tip.clone(),
                    ));
                    active = copies.len() - 1;
                }
                Step::CopyDatabase => {
                    let file = snapshot(&copy.db);
                    let (count, pending, tip) =
                        (copy.count, copy.pending.clone(), copy.tip.clone());
                    copies.push(SigningCopy::open(seed, file, count, pending, tip));
                }
                Step::Switch(n) => {
                    let live: Vec<usize> = (0..copies.len()).filter(|&c| copies[c].live).collect();
                    active = live[n % live.len()];
                }
            }
            // A step that stores no reply adds no stored bytes, whether it fails or not. A new
            // proposal may delete a stored payment that can no longer be mined.
            if !matches!(step, Step::Store | Step::RestoreBackup | Step::Switch(_)) {
                assert!(stored_bytes(&copies[active].db.conn) <= stored);
            }
            for copy in &copies {
                // No report, timeout, crash or lost reply lowers a count, and a failure after
                // a charge never returns its unit.
                assert_eq!(charged(&copy.db.conn, 0), copy.count);
                // No signing copy reserves more than its copy share.
                assert!(copy.count <= share);
                // Each computation of a copy has its own unit, committed before it started.
                let units: Vec<u64> = copy.signer.calls.iter().map(|&(_, unit)| unit).collect();
                assert!(
                    units
                        .iter()
                        .copied()
                        .eq(copy.start + 1..=copy.start + units.len() as u64)
                );
                assert!(units.len() as u64 <= copy.count - copy.start);
            }
        }
        copies
    }

    fn template(
        file: &tempfile::NamedTempFile,
        seed: &SecretVec<u8>,
    ) -> (Db, AccountUuid, i64, Vec<Transaction>, BlockId) {
        let template = wallet(file, seed, 1);
        // A test share of 4: each copy starts with four units of key 0 left.
        set_charged(&template.0.conn, 0, PqProfile::Regular.copy_share() - 4);
        template
    }

    // wallet-testing-40: zips#45 "Reference model" for copy shares, with a test share of 4.
    // Random sequences of signing, lost replies, retries, stored replies, signer failures,
    // crashes, backups, restores and database copies keep every invariant that applies to
    // copy shares after every step.
    #[test]
    #[ignore = "scheduled tier (pq-transparent-scheduled workflow): signs through SQLite copies"]
    fn copy_share_sequences_keep_the_reference_model_invariants() {
        let seed = SecretVec::new(vec![42; 32]);
        let file = tempfile::NamedTempFile::new().unwrap();
        let template = template(&file, &seed);
        let step = prop_oneof![
            4 => Just(Step::Sign),
            1 => Just(Step::LoseReply),
            2 => Just(Step::Retry),
            1 => Just(Step::Store),
            1 => Just(Step::SignerFails),
            1 => Just(Step::CrashBeforeCharge),
            1 => Just(Step::CrashDuringSigning),
            1 => Just(Step::Backup),
            1 => Just(Step::RestoreBackup),
            1 => Just(Step::CopyDatabase),
            1 => (0usize..4).prop_map(Step::Switch),
        ];
        let cases = std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|cases| cases.parse().ok())
            .unwrap_or(32);
        TestRunner::new(Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        })
        .run(&proptest::collection::vec(step, 1..16), |steps| {
            run(&seed, &template, &steps);
            Ok(())
        })
        .unwrap();
    }

    // wallet-testing-40, negative control of zips#45 "Reference model": reserve slot 0;
    // sign; restore backup; reserve slot 0; sign. A restored backup is a new signing copy,
    // so it reuses unit numbers in a share of its own: the accepted cost of one share per
    // rollback. Each copy stops at its share of 4.
    #[test]
    #[ignore = "scheduled tier (pq-transparent-scheduled workflow): signs through SQLite copies"]
    fn each_restored_backup_signs_at_most_one_more_share() {
        let seed = SecretVec::new(vec![42; 32]);
        let file = tempfile::NamedTempFile::new().unwrap();
        let template = template(&file, &seed);
        let share = PqProfile::Regular.copy_share();
        let steps: Vec<Step> = [Step::Backup]
            .into_iter()
            .chain(std::iter::repeat_n(Step::Sign, 5))
            .chain([Step::RestoreBackup])
            .chain(std::iter::repeat_n(Step::Sign, 5))
            .collect();
        let copies = run(&seed, &template, &steps);
        let units: Vec<Vec<u64>> = copies
            .iter()
            .map(|copy| copy.signer.calls.iter().map(|&(_, unit)| unit).collect())
            .collect();
        let expected: Vec<u64> = (share - 3..=share).collect();
        assert_eq!(units, [expected.clone(), expected]);
    }
}
