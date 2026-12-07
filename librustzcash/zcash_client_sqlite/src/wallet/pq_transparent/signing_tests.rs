//! The wallet's signing path for a PQ transparent payment: Common's checked Signer with the
//! account's watched keys as its key material, the quote as its approval rule, and the seed
//! signer. A host that substitutes or splits the change, labels change with a key the wallet
//! does not watch, or redirects a shielding gets no signature (BF-S02 in the pre-deployment
//! audit).

use super::*;
use crate::{
    testing::db::{test_clock, test_rng},
    util::testing::FixedClock,
    wallet::init::WalletMigrator,
};
use core::convert::Infallible;
use pczt::v3::{BonsaiSigningError, Pczt};
use secrecy::SecretVec;
use std::collections::BTreeMap;
use zakura_pq_keys::{PqProfile, PqSignRequest, PqSigner, PqSignerError, SeedPqSigner};
use zcash_client_backend::{
    data_api::{AccountBirthday, WalletWrite, chain::ChainState, testing::TestRng},
    pq_transparent::payment::{Destination, PaymentAmount, QuotedPayment},
    proto::service::BlockId,
};
use zcash_primitives::{
    block::BlockHash,
    transaction::{
        Transaction, TxVersion, builder::PcztParts, fees::zip317::FeeRule, pq::pczt as section,
    },
};
use zcash_protocol::{consensus::BranchId, local_consensus::LocalNetwork, value::Zatoshis};

/// The value of the account's one coin, at key index 0.
const COIN: u64 = 4_000_000;
/// What the payment sends to another wallet.
const PAYMENT: u64 = 1_000_000;

fn network() -> LocalNetwork {
    let first = Some(1.into());
    LocalNetwork {
        overwinter: first,
        sapling: first,
        blossom: first,
        heartwood: first,
        canopy: first,
        nu5: first,
        nu6: first,
        nu6_1: first,
        nu6_2: first,
        nu6_3: first,
        nu7: first,
        nu8: Some(12.into()),
    }
}

type Db = WalletDb<rusqlite::Connection, LocalNetwork, FixedClock, TestRng>;

/// A wallet with one PQ transparent coin, the payment it quoted from that coin, and the
/// request it sends to its signer.
struct Quoted {
    _file: tempfile::NamedTempFile,
    db: Db,
    seed: SecretVec<u8>,
    account: AccountUuid,
    proposal: uuid::Uuid,
    quote: QuotedPayment,
    funding: [Transaction; 1],
    envelope: Vec<u8>,
}

/// The wallet's payment from its one coin to another wallet, with change to a fresh key.
fn quoted() -> Quoted {
    quoted_with(|db, account, tip| {
        let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
            NetworkType::Regtest,
            zcash_address::unified::PqScheme::Bonsai,
            [9; 32],
        ));
        db.propose_pq_transparent_spend(
            account,
            tip,
            vec![],
            &recipient,
            PaymentAmount::Exact(Zatoshis::const_from_u64(PAYMENT)),
            &FeeRule::standard(),
        )
        .unwrap()
    })
}

/// A wallet with one PQ transparent coin at key index 0, and the quote that `propose` makes
/// from that coin.
fn quoted_with(
    propose: impl FnOnce(&mut Db, AccountUuid, &BlockId) -> (uuid::Uuid, QuotedPayment),
) -> Quoted {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account("Signing", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(11.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let index = |n| PqKeyIndex::new(n).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(10))
        .unwrap();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let txid = super::tests::index_payment(&db.conn, id, 0, COIN, 11.into(), false);
    let raw: Vec<u8> = db
        .conn
        .query_row(
            "SELECT raw FROM pq_transparent_transactions WHERE txid=?1",
            [txid.as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    let funding = [Transaction::read(&raw[..], BranchId::Nu8).unwrap()];
    let tip = BlockId {
        height: 11,
        hash: vec![7; 32],
    };
    let scan = coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3",
            params![tip.height, &tip.hash, u32::from(scan.start)],
        )
        .unwrap();
    let (proposal, quote) = propose(&mut db, account, &tip);
    let envelope = quote.pczt.serialize();
    Quoted {
        _file: file,
        db,
        seed,
        account,
        proposal,
        quote,
        funding,
        envelope,
    }
}

/// Why the wallet's signer made no signature.
#[derive(Debug)]
enum Refusal {
    /// Common's checked Signer refused the request.
    Checked(BonsaiSigningError<Infallible>),
    /// The request is not the transaction that the wallet quoted.
    Quote,
}

/// Signs `envelope` through the wallet's signing path. Returns the request, the result and
/// the number of signatures that the seed signer made.
fn sign(wallet: &Quoted, envelope: &[u8]) -> (Pczt, Result<(), Refusal>, usize) {
    let mut request = Pczt::parse(envelope, &network(), 12.into()).unwrap();
    let keys = wallet
        .db
        .pq_transparent_watched_keys(wallet.account)
        .unwrap();
    let mut signer = SeedPqSigner::new(&wallet.seed, &network(), 12.into()).unwrap();
    let mut signatures = 0;
    // The checked Signer borrows the request, so the approval rule runs first. Common's
    // refusal still takes precedence, so each test records which side refused.
    let approved = wallet.quote.matches_request(&request);
    let result = request
        .checked_bonsai_signer(&wallet.funding, |origin, parameters| {
            Ok(keys.public_key(origin, parameters))
        })
        .map_err(Refusal::Checked)
        .and_then(|checked| {
            if !approved {
                return Err(Refusal::Quote);
            }
            checked
                .sign(|request| {
                    let origin = keys.signing_origin(request).expect("a watched key");
                    let signed = signer.sign(&[PqSignRequest {
                        origin,
                        message: request.digest().to_vec(),
                        ctx: request.signing_context().into(),
                    }])?;
                    signatures += 1;
                    Ok::<_, PqSignerError>(Some(signed.into_iter().next().unwrap().0))
                })
                .unwrap();
            Ok(())
        });
    (request, result, signatures)
}

/// The host's copy of `envelope` with the PQ outputs that `edit` returns, re-encoded with
/// the wallet's inputs and their labels.
fn host_edit(
    envelope: &[u8],
    edit: impl FnOnce(&[section::Output]) -> Vec<section::Output>,
) -> Vec<u8> {
    let request = Pczt::parse(envelope, &network(), 12.into()).unwrap();
    let section = request.pq_transparent();
    let edited =
        section::Bundle::parse(section.inputs().to_vec(), edit(section.outputs())).unwrap();
    Pczt::from_parts(
        PcztParts {
            params: network(),
            version: TxVersion::V7,
            consensus_branch_id: BranchId::Nu8,
            lock_time: 0,
            expiry_height: request.expiry_height(),
            transparent: None,
            sapling: None,
            orchard: None,
            ironwood: None,
            pq_transparent: Some(edited),
        },
        12.into(),
    )
    .unwrap()
    .serialize()
}

/// A PQ output of the Bonsai scheme.
fn output(
    value: u64,
    commitment: [u8; 32],
    origin: Option<&section::KeyOrigin>,
) -> section::Output {
    section::Output::parse(value, 0, 1, commitment, origin.cloned(), BTreeMap::new()).unwrap()
}

/// Output 0 pays the recipient. Output 1 is the change with its label. Returns the change
/// value and label.
fn change(outputs: &[section::Output]) -> (u64, section::KeyOrigin) {
    assert_eq!(outputs.len(), 2);
    assert!(outputs[0].key_origin().is_none());
    (
        outputs[1].txout().value().into_u64(),
        outputs[1].key_origin().unwrap().clone(),
    )
}

/// The commitment of the host's own key.
const HOST: [u8; 32] = [0xaa; 32];

#[test]
fn genuine_change_to_a_fresh_key_signs_and_extracts() {
    let mut wallet = quoted();
    // The host re-encodes the request unchanged, so the edits below change only outputs.
    assert_eq!(host_edit(&wallet.envelope, <[_]>::to_vec), wallet.envelope);
    let outputs = wallet.quote.pczt.pq_transparent().outputs();
    let (value, label) = change(outputs);
    assert_eq!(
        value,
        COIN - PAYMENT - wallet.quote.fee.into_u64(),
        "change takes the rest"
    );
    // The change key is fresh: discovery recorded the payment to key 0.
    assert_ne!(label.key_index(), 0);
    let keys = wallet
        .db
        .pq_transparent_watched_keys(wallet.account)
        .unwrap();
    assert!(
        outputs[1].is_single_key_output_of(
            &keys
                .public_key(&label, transparent::pq::ParameterSet::Bonsai)
                .unwrap()
        )
    );

    let (signed, result, signatures) = sign(&wallet, &wallet.envelope);
    result.unwrap();
    assert_eq!(signatures, 1);
    // Storing extracts the transaction and verifies its PQ spend against the coin.
    let reply = signed.serialize();
    let funding = wallet.funding.clone();
    wallet
        .db
        .store_signed_pq_transparent_payment(wallet.proposal, &reply, &funding)
        .unwrap();
}

/// Asserts that the wallet's signer refused `request` before the seed signer made any
/// signature, and that the request carries none.
fn assert_unsigned(request: &Pczt, signatures: usize) {
    assert_eq!(signatures, 0);
    assert!(
        request
            .pq_transparent()
            .inputs()
            .iter()
            .all(|input| input.signature().is_none() && input.script_sig().is_none())
    );
}

#[test]
fn a_substituted_change_commitment_under_the_kept_label_gets_no_signature() {
    let wallet = quoted();
    let forged = host_edit(&wallet.envelope, |outputs| {
        let (value, label) = change(outputs);
        vec![outputs[0].clone(), output(value, HOST, Some(&label))]
    });
    let (request, result, signatures) = sign(&wallet, &forged);
    assert!(matches!(
        result,
        Err(Refusal::Checked(BonsaiSigningError::Signing(
            section::SignerError::ForgedChange(1)
        )))
    ));
    assert_unsigned(&request, signatures);
}

#[test]
fn a_split_change_gets_no_signature() {
    let wallet = quoted();
    let forged = host_edit(&wallet.envelope, |outputs| {
        let (value, label) = change(outputs);
        let genuine = *outputs[1].txout().commitment();
        vec![
            outputs[0].clone(),
            output(1_000, genuine, Some(&label)),
            output(value - 1_000, HOST, Some(&label)),
        ]
    });
    let (request, result, signatures) = sign(&wallet, &forged);
    assert!(matches!(
        result,
        Err(Refusal::Checked(BonsaiSigningError::Signing(
            section::SignerError::ForgedChange(2)
        )))
    ));
    assert_unsigned(&request, signatures);
}

/// The host pays the change to a key of the wallet's seed that the wallet does not watch,
/// and labels it with that key's origin. The signer derives the key, so the commitment
/// matches, but discovery would never find the coin. The checked Signer shows the output
/// as a payment, and the request is no longer the quoted transaction.
#[test]
fn change_labelled_with_an_unwatched_key_gets_no_signature() {
    let wallet = quoted();
    let mut signer = SeedPqSigner::new(&wallet.seed, &network(), 12.into()).unwrap();
    let (_, label) = change(wallet.quote.pczt.pq_transparent().outputs());
    let first_slice = PqKeyPolicy::first_slice();
    let high_volume = PqKeyPolicy {
        profile: PqProfile::HighVolume,
        ..first_slice
    };
    // Index 10 is the first index past the provisioned window. The high-volume key has the
    // change key's index and another profile.
    for (policy, index) in [(first_slice, 10), (high_volume, label.key_index())] {
        let index = PqKeyIndex::new(index).unwrap();
        let key = signer
            .keygen_public(
                zip32::AccountId::ZERO,
                policy,
                index..index.saturating_add(1),
            )
            .unwrap()[0];
        let commitment = transparent::pq::single_key::commitment(
            transparent::pq::ParameterSet::Bonsai,
            &key.public_key,
        )
        .unwrap();
        let origin = section::KeyOrigin::new(
            *label.seed_fingerprint(),
            label.account(),
            index.index(),
            policy.profile.code(),
            policy.derivation_version,
        );
        let edited = host_edit(&wallet.envelope, |outputs| {
            let (value, _) = change(outputs);
            vec![outputs[0].clone(), output(value, commitment, Some(&origin))]
        });
        let (request, result, signatures) = sign(&wallet, &edited);
        assert!(matches!(result, Err(Refusal::Quote)));
        assert_unsigned(&request, signatures);
    }
}

/// The host replaces the change with its own output and drops the label. Common's checked
/// Signer cannot tell that output from a payment, so it accepts the request. The wallet's
/// approval rule refuses it, because the request is not the quoted transaction.
#[test]
fn an_unlabelled_substitute_for_the_change_gets_no_signature() {
    let wallet = quoted();
    let edited = host_edit(&wallet.envelope, |outputs| {
        let (value, _) = change(outputs);
        vec![outputs[0].clone(), output(value, HOST, None)]
    });
    let (request, result, signatures) = sign(&wallet, &edited);
    assert!(matches!(result, Err(Refusal::Quote)));
    assert_unsigned(&request, signatures);
}

/// The wallet quotes a shielding of its coin into its own Ironwood address. The host builds
/// a request that spends the same coin, with the same labels and fee, into the host's
/// Ironwood address. The request has no PQ or legacy output, so Common's checked Signer
/// accepts it and its review shows only the fee. Only the Ironwood output differs from the
/// quote.
#[cfg(feature = "orchard")]
#[test]
fn a_substituted_shielding_recipient_gets_no_signature() {
    use orchard::keys::{FullViewingKey, Scope, SpendingKey};
    use transparent::bundle::OutPoint;
    use zcash_client_backend::pq_transparent::payment::{self, SelectedCoin};

    let wallet = quoted_with(|db, account, tip| {
        db.propose_pq_transparent_shielding(account, tip, &FeeRule::standard())
            .unwrap()
    });
    let keys = wallet
        .db
        .pq_transparent_watched_keys(wallet.account)
        .unwrap();
    let coins: Vec<SelectedCoin> = wallet
        .quote
        .pczt
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| {
            let origin = input.key_origin().unwrap().clone();
            SelectedCoin::PqTransparent {
                outpoint: OutPoint::new(*input.prevout_txid().as_ref(), input.prevout_index()),
                coin: *input.coin(),
                public_key: keys
                    .key(&origin, transparent::pq::ParameterSet::Bonsai)
                    .unwrap()
                    .public_key,
                origin,
            }
        })
        .collect();
    let host = FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap());
    let hostile = payment::propose(
        &network(),
        12.into(),
        &coins,
        &Destination::Ironwood {
            network: NetworkType::Regtest,
            address: host.address_at(0u32, Scope::External),
            ovk: None,
        },
        PaymentAmount::Max,
        None,
        &FeeRule::standard(),
    )
    .unwrap();
    assert_eq!(hostile.fee, wallet.quote.fee);
    let (request, result, signatures) = sign(&wallet, &hostile.pczt.serialize());
    assert!(matches!(result, Err(Refusal::Quote)));
    assert_unsigned(&request, signatures);
}

// zips#45 conformance of the checked route: the inventory's wallet-testing-11 and 41 to 48,
// on the checked Signer and the quote rule.

/// Why the checked route made no signature, or which signature it refused.
#[derive(Debug)]
enum Route {
    /// Common's checked Signer refused the request.
    Checked,
    /// The request is not the transaction that the wallet quoted.
    Quote,
    /// Common refused a signature that the device returned.
    Signature(section::SignerError<PqSignerError>),
}

/// A wallet with one coin per value at keys 0, 1, ..., and its send-max quote to another
/// wallet's PQ receiver.
struct Many {
    _file: tempfile::NamedTempFile,
    db: Db,
    seed: SecretVec<u8>,
    account: AccountUuid,
    quote: QuotedPayment,
    funding: Vec<Transaction>,
    envelope: Vec<u8>,
}

fn many(values: &[u64], amount: PaymentAmount) -> Many {
    let network = network();
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut db = WalletDb::for_path(file.path(), network, test_clock(), test_rng()).unwrap();
    WalletMigrator::new().init_or_migrate(&mut db).unwrap();
    let seed = SecretVec::new(vec![42; 32]);
    let birthday =
        AccountBirthday::from_parts(ChainState::empty(1.into(), BlockHash([0; 32])), None);
    let (account, _) = db
        .create_account("Signing", &seed, &birthday, None)
        .unwrap();
    db.update_chain_tip(11.into()).unwrap();
    let mut signer = SeedPqSigner::new(&seed, &network, 12.into()).unwrap();
    let index = |n| PqKeyIndex::new(n).unwrap();
    db.provision_pq_transparent_keys(account, &mut signer, index(0)..index(10))
        .unwrap();
    let id = wallet::get_account_ref(&db.conn, account).unwrap().0;
    let funding = values
        .iter()
        .enumerate()
        .map(|(key, &value)| {
            let txid =
                super::tests::index_payment(&db.conn, id, key as u32, value, 11.into(), false);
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
    let tip = BlockId {
        height: 11,
        hash: vec![7; 32],
    };
    let scan = coverage::Scan::begin(&db.conn, &network, id, &tip).unwrap();
    db.conn
        .execute(
            "UPDATE pq_transparent_keys SET scanned_height=?1,scanned_hash=?2,scanned_start=?3",
            params![tip.height, &tip.hash, u32::from(scan.start)],
        )
        .unwrap();
    let recipient = Destination::PqTransparent(PqTransparentReceiver::from_commitment(
        NetworkType::Regtest,
        zcash_address::unified::PqScheme::Bonsai,
        [9; 32],
    ));
    let (_, quote) = db
        .propose_pq_transparent_spend(
            account,
            &tip,
            vec![],
            &recipient,
            amount,
            &FeeRule::standard(),
        )
        .unwrap();
    let envelope = quote.pczt.serialize();
    assert_eq!(
        host_edit_all(&envelope, |_, _| {}).as_ref(),
        Some(&envelope),
        "the host's re-encoding of an unchanged request is exact"
    );
    Many {
        _file: file,
        db,
        seed,
        account,
        quote,
        funding,
        envelope,
    }
}

impl Many {
    /// Signs `envelope` through the checked route. `device` sees each signature and may
    /// replace it. Returns the request, the result and the number of signatures that the
    /// seed signer made.
    fn sign_with(
        &self,
        envelope: &[u8],
        mut device: impl FnMut(
            &zcash_primitives::transaction::builder::PqSigningRequest,
            Vec<u8>,
        ) -> Vec<u8>,
    ) -> (Pczt, Result<(), Route>, usize) {
        let mut request = Pczt::parse(envelope, &network(), 12.into()).unwrap();
        let keys = self.db.pq_transparent_watched_keys(self.account).unwrap();
        let mut signer = SeedPqSigner::new(&self.seed, &network(), 12.into()).unwrap();
        let mut signatures = 0;
        let approved = self.quote.matches_request(&request);
        let result = request
            .checked_bonsai_signer(&self.funding, |origin, parameters| {
                Ok(keys.public_key(origin, parameters))
            })
            .map_err(|_: BonsaiSigningError<Infallible>| Route::Checked)
            .and_then(|checked| {
                if !approved {
                    return Err(Route::Quote);
                }
                checked
                    .sign(|request| {
                        let origin = keys.signing_origin(request).expect("a watched key");
                        let signed = signer.sign(&[PqSignRequest {
                            origin,
                            message: request.digest().to_vec(),
                            ctx: request.signing_context().into(),
                        }])?;
                        signatures += 1;
                        Ok::<_, PqSignerError>(Some(device(
                            request,
                            signed.into_iter().next().unwrap().0,
                        )))
                    })
                    .map_err(Route::Signature)
            });
        (request, result, signatures)
    }

    fn sign(&self, envelope: &[u8]) -> (Pczt, Result<(), Route>, usize) {
        self.sign_with(envelope, |_, signature| signature)
    }

    /// Asserts that the route refused `envelope` before the seed signer made any signature,
    /// and that no input other than `planted` carries a signature or an input script.
    fn assert_refused(&self, envelope: &[u8], planted: Option<usize>, case: &str) {
        let (request, result, signatures) = self.sign(envelope);
        assert_eq!(
            signatures, 0,
            "{case}: the seed signer made {signatures} signatures"
        );
        assert!(result.is_err(), "{case}: the route accepted the request");
        for (index, input) in request.pq_transparent().inputs().iter().enumerate() {
            if Some(index) != planted {
                assert!(
                    input.signature().is_none() && input.script_sig().is_none(),
                    "{case}: input {index} carries a signature"
                );
            }
        }
    }
}

/// The fields of one PCZT input, which a host can change before it sends the request.
#[derive(Clone)]
struct InputFields {
    txid: [u8; 32],
    index: u32,
    sequence: Option<u32>,
    value: u64,
    commitment: [u8; 32],
    body: Vec<u8>,
    origin: Option<section::KeyOrigin>,
    signature: Option<Vec<u8>>,
    script_sig: Option<Vec<u8>>,
}

/// The fields of one PCZT output.
#[derive(Clone)]
struct OutputFields {
    value: u64,
    commitment: [u8; 32],
    origin: Option<section::KeyOrigin>,
}

/// The host's copy of a PQ-only `envelope` after `edit` changes its inputs and outputs,
/// re-encoded through the PCZT constructors. `None` if a constructor refuses it.
fn host_edit_all(
    envelope: &[u8],
    edit: impl FnOnce(&mut Vec<InputFields>, &mut Vec<OutputFields>),
) -> Option<Vec<u8>> {
    let request = Pczt::parse(envelope, &network(), 12.into()).unwrap();
    let section = request.pq_transparent();
    let mut inputs: Vec<_> = section
        .inputs()
        .iter()
        .map(|input| InputFields {
            txid: *input.prevout_txid().as_ref(),
            index: input.prevout_index(),
            sequence: input.sequence(),
            value: input.coin().value().into_u64(),
            commitment: *input.coin().commitment(),
            body: input.body().to_vec(),
            origin: input.key_origin().cloned(),
            signature: input.signature().map(<[u8]>::to_vec),
            script_sig: input.script_sig().map(|script| script.0.0.clone()),
        })
        .collect();
    let mut outputs: Vec<_> = section
        .outputs()
        .iter()
        .map(|output| OutputFields {
            value: output.txout().value().into_u64(),
            commitment: *output.txout().commitment(),
            origin: output.key_origin().cloned(),
        })
        .collect();
    edit(&mut inputs, &mut outputs);
    let inputs = inputs
        .into_iter()
        .map(|f| {
            section::Input::parse(
                f.txid,
                f.index,
                f.sequence,
                f.value,
                0,
                1,
                f.commitment,
                f.body,
                f.origin,
                f.signature,
                f.script_sig,
                BTreeMap::new(),
            )
            .ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let outputs = outputs
        .into_iter()
        .map(|f| {
            section::Output::parse(f.value, 0, 1, f.commitment, f.origin, BTreeMap::new()).ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let edited = section::Bundle::parse(inputs, outputs).ok()?;
    Pczt::from_parts(
        PcztParts {
            params: network(),
            version: TxVersion::V7,
            consensus_branch_id: BranchId::Nu8,
            lock_time: 0,
            expiry_height: request.expiry_height(),
            transparent: None,
            sapling: None,
            orchard: None,
            ironwood: None,
            pq_transparent: Some(edited),
        },
        12.into(),
    )
    .ok()
    .map(|request| request.serialize())
}

fn relabel(origin: &section::KeyOrigin, account: u32, index: u32) -> section::KeyOrigin {
    section::KeyOrigin::new(
        *origin.seed_fingerprint(),
        account,
        index,
        origin.profile(),
        origin.derivation_version(),
    )
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// What another wallet's receiver commits to.
const STRANGER: [u8; 32] = [9; 32];

// wallet-testing-11 (route): the checked route signs under the Regtest context row of
// zips#45 "Signing contexts".
#[test]
fn the_checked_route_signs_under_its_own_networks_context() {
    let wallet = many(
        &[COIN],
        PaymentAmount::Exact(Zatoshis::const_from_u64(PAYMENT)),
    );
    let mut contexts = vec![];
    let (_, result, signatures) = wallet.sign_with(&wallet.envelope, |request, signature| {
        contexts.push(request.signing_context().to_vec());
        signature
    });
    result.unwrap();
    assert_eq!(signatures, 1);
    let expected = hex::decode("165a434153482f50512f4f55542f726567746573740001").unwrap();
    for context in contexts {
        assert_eq!([&[context.len() as u8][..], &context].concat(), expected);
    }
}

// wallet-testing-41 and wallet-testing-43: a payment lowered by one zatoshi, and an input
// labelled with key 1's origin over key 0's coin, get no signature.
#[test]
fn the_checked_route_refuses_host_edits_of_payments_and_input_labels() {
    let wallet = many(
        &[COIN],
        PaymentAmount::Exact(Zatoshis::const_from_u64(PAYMENT)),
    );
    let lowered = host_edit_all(&wallet.envelope, |_, outputs| {
        let recipient = outputs
            .iter_mut()
            .find(|o| o.commitment == STRANGER)
            .unwrap();
        recipient.value -= 1;
    })
    .unwrap();
    wallet.assert_refused(&lowered, None, "recipient value lowered by one");
    let relabelled = host_edit_all(&wallet.envelope, |inputs, _| {
        let origin = inputs[0].origin.clone().unwrap();
        assert_eq!(origin.key_index(), 0);
        inputs[0].origin = Some(relabel(&origin, origin.account(), 1));
    })
    .unwrap();
    wallet.assert_refused(&relabelled, None, "input labelled with key 1");
}

// wallet-testing-41: a bad input at any index of a three-input request stops every
// signature: a coin that is not single-key, an existing signature that does not verify,
// and an existing input script that is `OP_1`, not push-only, or whose last push is not
// the body.
#[test]
fn the_checked_route_refuses_a_bad_input_at_any_index() {
    let wallet = many(&[3_000_000, 2_000_000, 1_000_000], PaymentAmount::Max);
    assert_eq!(wallet.quote.pczt.pq_transparent().inputs().len(), 3);
    type Plant = fn(&mut InputFields);
    let plants: [(&str, bool, Plant); 6] = [
        ("an OP_1 body", false, |input| {
            input.body = vec![0x51];
            input.commitment = sha256(&input.body);
        }),
        ("a two-key body", false, |input| {
            let key = input.body[1..41].to_vec();
            input.body = [&[0x28][..], &key, &[0x28], &key, &[0xba]].concat();
            input.commitment = sha256(&input.body);
        }),
        ("a random signature", true, |input| {
            input.signature = Some(vec![0x5a; 7812])
        }),
        ("an OP_1 input script", true, |input| {
            input.script_sig = Some(vec![0x51])
        }),
        ("a non-push input script", true, |input| {
            input.script_sig = Some(vec![0x76])
        }),
        ("a last push that is not the body", true, |input| {
            input.script_sig = Some(vec![0x03, 0xaa, 0xbb, 0xcc])
        }),
    ];
    for (name, leaves, plant) in plants {
        for index in 0..3 {
            let case = format!("{name} at input {index}");
            if let Some(edited) =
                host_edit_all(&wallet.envelope, |inputs, _| plant(&mut inputs[index]))
            {
                wallet.assert_refused(&edited, leaves.then_some(index), &case);
            }
        }
    }
}

// wallet-testing-42: two PQ inputs at one outpoint, and a PQ input at the null outpoint,
// are refused before any signature.
#[test]
fn the_checked_route_refuses_outpoints_spent_twice() {
    let wallet = many(&[3_000_000, 2_000_000], PaymentAmount::Max);
    let txids: Vec<[u8; 32]> = wallet
        .quote
        .pczt
        .pq_transparent()
        .inputs()
        .iter()
        .map(|input| *input.prevout_txid().as_ref())
        .collect();
    let at: Vec<_> = wallet
        .envelope
        .windows(32)
        .enumerate()
        .filter(|(_, w)| *w == txids[1])
        .map(|(at, _)| at)
        .collect();
    assert_eq!(at.len(), 1);
    let mut twice = wallet.envelope.clone();
    twice[at[0]..at[0] + 32].copy_from_slice(&txids[0]);
    assert!(Pczt::parse(&twice, &network(), 12.into()).is_err());

    // A P2PKH input at another outpoint of the same index, rewritten onto the first PQ
    // input's outpoint.
    use transparent::bundle::{OutPoint, TxOut};
    use zcash_client_backend::pq_transparent::payment::{self, SelectedCoin};
    let input = &wallet.quote.pczt.pq_transparent().inputs()[0];
    let pq = SelectedCoin::PqTransparent {
        outpoint: OutPoint::new(txids[0], input.prevout_index()),
        coin: *input.coin(),
        public_key: input.body()[1..41].try_into().unwrap(),
        origin: input.key_origin().unwrap().clone(),
    };
    let secret = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
    let legacy_key = secp256k1::PublicKey::from_secret_key(&secret);
    let mut other = txids[0];
    other[0] ^= 1;
    let legacy = SelectedCoin::Legacy {
        outpoint: OutPoint::new(other, input.prevout_index()),
        coin: TxOut::new(
            input.coin().value(),
            transparent::address::Script::from(
                &transparent::address::TransparentAddress::from_pubkey(&legacy_key).script(),
            ),
        ),
        public_key: legacy_key,
    };
    let recipient = Destination::Legacy {
        network: NetworkType::Regtest,
        address: transparent::address::TransparentAddress::PublicKeyHash([2; 20]),
    };
    for (case, inputs) in [
        ("P2PKH then PQ", [legacy.clone(), pq.clone()]),
        ("PQ then P2PKH", [pq, legacy]),
    ] {
        let mixed = payment::propose(
            &network(),
            12.into(),
            &inputs,
            &recipient,
            PaymentAmount::Max,
            None,
            &FeeRule::standard(),
        )
        .unwrap()
        .pczt
        .serialize();
        let at: Vec<_> = mixed
            .windows(32)
            .enumerate()
            .filter(|(_, w)| *w == other)
            .map(|(at, _)| at)
            .collect();
        assert_eq!(at.len(), 1);
        let mut mixed = mixed;
        mixed[at[0]..at[0] + 32].copy_from_slice(&txids[0]);
        assert!(
            Pczt::parse(&mixed, &network(), 12.into()).is_err(),
            "{case}: Pczt::parse accepted a P2PKH and a PQ input at one outpoint"
        );
    }
    if let Some(null) = host_edit_all(&wallet.envelope, |inputs, _| {
        inputs[0].txid = [0; 32];
        inputs[0].index = u32::MAX;
    }) {
        wallet.assert_refused(&null, None, "a PQ input at the null outpoint");
    }
}

// wallet-testing-43: a claimed coin value one zatoshi off gets no signature.
#[test]
fn the_checked_route_refuses_a_claimed_coin_value_off_by_one() {
    let wallet = many(
        &[COIN],
        PaymentAmount::Exact(Zatoshis::const_from_u64(PAYMENT)),
    );
    for delta in [1i64, -1] {
        if let Some(edited) = host_edit_all(&wallet.envelope, |inputs, _| {
            inputs[0].value = inputs[0].value.checked_add_signed(delta).unwrap();
        }) {
            wallet.assert_refused(&edited, None, &format!("coin value {delta:+}"));
        }
    }
}

// wallet-testing-44: a key origin at 2^31 on an input or the change output is refused by the
// constructor or the parser, and 2^31 − 1 is accepted by the constructor.
#[test]
fn the_checked_route_refuses_a_key_origin_at_2_31() {
    let wallet = many(
        &[COIN],
        PaymentAmount::Exact(Zatoshis::const_from_u64(PAYMENT)),
    );
    for (account, index) in [(0x8000_0000, 1), (0, 0x8000_0000)] {
        for place in ["input", "change output"] {
            let edited = host_edit_all(&wallet.envelope, |inputs, outputs| {
                let origin = if place == "input" {
                    &mut inputs[0].origin
                } else {
                    &mut outputs
                        .iter_mut()
                        .find(|o| o.origin.is_some())
                        .unwrap()
                        .origin
                };
                *origin = Some(relabel(origin.as_ref().unwrap(), account, index));
            });
            if let Some(edited) = edited {
                assert!(
                    Pczt::parse(&edited, &network(), 12.into()).is_err(),
                    "account {account:#x}, index {index:#x} on the {place} is accepted"
                );
            }
        }
    }
    for (account, index) in [(0x7fff_ffff, 1), (0, 0x7fff_ffff)] {
        assert!(
            host_edit_all(&wallet.envelope, |inputs, _| {
                let origin = inputs[0].origin.as_ref().unwrap();
                inputs[0].origin = Some(relabel(origin, account, index));
            })
            .is_some()
        );
    }
}

// wallet-testing-45: zips#45 transaction-5. A change label whose origin and commitment name
// two different watched keys, in either pairing, and a non-single-key body labelled as
// change, refuse the whole request.
#[test]
fn the_checked_route_refuses_change_labels_that_name_two_keys() {
    let wallet = many(
        &[COIN],
        PaymentAmount::Exact(Zatoshis::const_from_u64(PAYMENT)),
    );
    let keys = wallet
        .db
        .pq_transparent_watched_keys(wallet.account)
        .unwrap();
    let (_, label) = change(wallet.quote.pczt.pq_transparent().outputs());
    let other_index = if label.key_index() == 5 { 6 } else { 5 };
    let other = relabel(&label, label.account(), other_index);
    let commitment_of = |origin: &section::KeyOrigin| {
        let key = keys
            .public_key(origin, transparent::pq::ParameterSet::Bonsai)
            .unwrap();
        transparent::pq::single_key::commitment(transparent::pq::ParameterSet::Bonsai, &key)
            .unwrap()
    };
    let own = commitment_of(&label);
    let two_key = {
        let key = keys
            .public_key(&label, transparent::pq::ParameterSet::Bonsai)
            .unwrap();
        sha256(&[&[0x28][..], &key, &[0x28], &key, &[0xba]].concat())
    };
    for (case, origin, commitment) in [
        (
            "change origin with the other key's commitment",
            &label,
            commitment_of(&other),
        ),
        (
            "the other key's origin with the change commitment",
            &other,
            own,
        ),
        ("a two-key body labelled as change", &label, two_key),
    ] {
        let edited = host_edit_all(&wallet.envelope, |_, outputs| {
            let change = outputs.iter_mut().find(|o| o.origin.is_some()).unwrap();
            change.origin = Some(origin.clone());
            change.commitment = commitment;
        })
        .unwrap();
        wallet.assert_refused(&edited, None, case);
    }
}

// wallet-testing-48: zips#45 device-2. A device reply that does not verify, or is one byte
// short or long, leaves no byte of it in the request, and the error names the input.
#[test]
fn the_checked_route_keeps_no_byte_of_a_reply_that_does_not_verify() {
    use zcash_primitives::transaction::builder::PqSignatureError;
    let wallet = many(&[3_000_000, 2_000_000], PaymentAmount::Max);
    type Corrupt = fn(&mut Vec<u8>);
    let corruptions: [(&str, Corrupt); 3] = [
        ("a flipped byte", |s| s[100] ^= 1),
        ("a truncated signature", |s| {
            s.pop();
        }),
        ("a hash-type byte appended", |s| s.push(1)),
    ];
    for (case, corrupt) in corruptions {
        for bad in 0..2 {
            let mut named = None;
            let (request, result, _) =
                wallet.sign_with(&wallet.envelope, |request, mut signature| {
                    if request.pq_input() == bad {
                        named = Some(request.id());
                        corrupt(&mut signature);
                    }
                    signature
                });
            let id = match result {
                Err(Route::Signature(section::SignerError::Signature(
                    PqSignatureError::Invalid(id) | PqSignatureError::Length { id, .. },
                ))) => id,
                other => panic!("{case} at input {bad}: {other:?}"),
            };
            assert_eq!(Some(id), named, "{case}: the error names another input");
            let input = &request.pq_transparent().inputs()[bad];
            assert!(
                input.signature().is_none() && input.script_sig().is_none(),
                "{case}: input {bad} kept the bad signature"
            );
        }
    }
}
