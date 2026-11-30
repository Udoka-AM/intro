//! End-to-end tests of operator-signed fetch receipts (SPEC § 10, § 12,
//! § 15): real servers on loopback, a signed operator list with real
//! operator keys, the wallet client. A malicious operator is simulated by a
//! transport in front of an honest server that answers as the operator
//! would if it kept a copy of an entry.

mod common;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use common::*;
use intro_client::{Client, RecipientState};
use intro_core::kem::first_contact;
use intro_core::params::SEALED_LEN;
use intro_core::receipt::{entry_digest, Receipt};
use intro_core::recovery::{reconcile, FirstContact, FirstContactDb};
use intro_core::wire::{ErrorCode, Request, Response, Upload};
use intro_core::IntroKeys;
use intro_server::ManualClock;
use rand::rngs::StdRng;
use rand::SeedableRng;
use zunker_client::transport::RequestFuture;
use zunker_client::{OnionAddr, Transport};
use zunker_core::signed_list::SigningKey;

const BOB_SEED: [u8; 32] = [0xb0; 32];
const EXPIRY: u32 = NOW_H + 24 * 30;

/// How a fetch is answered in front of an honest server.
#[derive(Clone, Copy)]
enum Mode {
    /// Pass everything through.
    Honest,
    /// Remember the first entry served and, from then on, answer every
    /// fetch with a copy of it, signing a fresh receipt with the
    /// operator's own key (the operator is the attacker).
    KeepCopy,
    /// Answer fetches with the honest entry but a receipt signed by
    /// another key.
    WrongKey,
    /// Answer fetches with the honest entry and a receipt with one bit
    /// of the signature flipped.
    Garble,
}

#[derive(Debug)]
struct Operator {
    inner: Box<dyn Transport>,
    key: SigningKey,
    mode: Mutex<(Mode, Option<Vec<u8>>)>,
}

impl std::fmt::Debug for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mode")
    }
}

impl Transport for Operator {
    fn request<'a>(
        &'a self,
        to: &'a OnionAddr,
        request: &'a [u8],
        expect_response: bool,
    ) -> RequestFuture<'a> {
        Box::pin(async move {
            let mode = self.mode.lock().unwrap().0;
            let Some(Request::Fetch(f)) = Request::decode(request) else {
                return self.inner.request(to, request, expect_response).await;
            };
            let kept = self.mode.lock().unwrap().1.clone();
            if let (Mode::KeepCopy, Some(copy)) = (mode, kept) {
                let sealed: Box<[u8; SEALED_LEN]> = Box::new(copy.try_into().unwrap());
                let r = Receipt::sign(
                    &self.key,
                    server_id(0),
                    f.handle_id,
                    f.hour,
                    f.nonce,
                    &sealed[..],
                );
                let receipt_sig = r.sig;
                return Ok(Some(
                    Response::Address {
                        sealed,
                        receipt_sig,
                    }
                    .encode(),
                ));
            }
            let resp = self.inner.request(to, request, expect_response).await?;
            let Some(Response::Address {
                sealed,
                mut receipt_sig,
            }) = resp.as_deref().and_then(Response::decode)
            else {
                return Ok(resp);
            };
            match mode {
                Mode::Honest => {}
                Mode::KeepCopy => self.mode.lock().unwrap().1 = Some(sealed.to_vec()),
                Mode::WrongKey => {
                    let wrong = SigningKey::from_bytes(&[0x99; 32]);
                    let r = Receipt::sign(
                        &wrong,
                        server_id(0),
                        f.handle_id,
                        f.hour,
                        f.nonce,
                        &sealed[..],
                    );
                    receipt_sig = r.sig;
                }
                Mode::Garble => receipt_sig[3] ^= 1,
            }
            Ok(Some(
                Response::Address {
                    sealed,
                    receipt_sig,
                }
                .encode(),
            ))
        })
    }

    fn is_tor(&self) -> bool {
        false
    }
}

fn through(op: &Running, list: &zunker_client::ServerList, mode: Mode, keyed: bool) -> Client {
    let t = Operator {
        inner: Box::new(loopback(&[op])),
        key: op_key(0),
        mode: Mutex::new((mode, None)),
    };
    let c = Client::new(Box::new(t), list.clone(), POW_BITS);
    if keyed {
        c.with_operator_keys(operator_pubkeys(list))
    } else {
        c
    }
}

#[derive(Default)]
struct Chain(HashMap<[u8; 32], Vec<FirstContact>>);
impl FirstContactDb for Chain {
    fn lookup(&self, tag: &[u8; 32]) -> Vec<FirstContact> {
        self.0.get(tag).cloned().unwrap_or_default()
    }
}

/// An honest fetch returns a receipt that verifies under the operator's
/// key, binds this fetch and this entry, and is different for each fetch.
#[tokio::test]
async fn honest_fetch_is_receipted() {
    let dir = tmp("receipt-honest");
    let clock = Arc::new(ManualClock::new(NOW));
    let op = start(0, 100, ":memory:", clock).await;
    let list = operators(1, &dir);
    let c = client(&[&op], list.clone());
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let mut st = RecipientState::default();
    c.publish(&bob, &mut st, 3, 1, EXPIRY, NOW_H).await.unwrap();
    let pubkey = op_key(0).verifying_key().to_bytes();

    let mut digests = HashSet::new();
    let mut sigs = HashSet::new();
    for i in 0..3 {
        let f = c.fetch_address(&bob.handle(), NOW).await.unwrap();
        let r = f.receipt;
        assert!(r.verify(&pubkey));
        assert_eq!(r.server_id, server_id(0));
        assert_eq!(r.handle_id, bob.handle().id());
        assert_eq!(r.hour, NOW_H);
        // The receipt covers exactly the entry the sender got.
        assert_eq!(r.entry_digest, entry_digest(&bob.sealed_entry(i, EXPIRY)));
        assert_eq!(Receipt::from_bytes(&r.to_bytes()), r);
        digests.insert(r.entry_digest);
        sigs.insert(r.sig);
    }
    assert_eq!((digests.len(), sigs.len()), (3, 3));
}

/// An operator that keeps a copy of an entry and serves it to a second
/// sender hands over a valid receipt each time, because the receipt is
/// all the sender checks. The two receipts, carried in the senders' first
/// contacts, are evidence anyone can check against the signed list alone;
/// they say nothing against another operator.
#[tokio::test]
async fn double_serving_is_provable() {
    let dir = tmp("receipt-double");
    let clock = Arc::new(ManualClock::new(NOW));
    let op = start(0, 100, ":memory:", clock).await;
    let list = operators(1, &dir);
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let mut st = RecipientState::default();
    client(&[&op], list.clone())
        .publish(&bob, &mut st, 4, 1, EXPIRY, NOW_H)
        .await
        .unwrap();

    let malicious = through(&op, &list, Mode::KeepCopy, true);
    let h = bob.handle();
    let alice = malicious.fetch_address(&h, NOW).await.unwrap();
    let carol = malicious.fetch_address(&h, NOW).await.unwrap();
    // Both got the same address, each with a receipt that verified.
    assert!(alice.entry.entry.ek == carol.entry.entry.ek);
    assert_ne!(alice.receipt.sig, carol.receipt.sig);
    assert_eq!(alice.receipt.entry_digest, carol.receipt.entry_digest);
    assert_ne!(
        (alice.receipt.hour, alice.receipt.nonce),
        (carol.receipt.hour, carol.receipt.nonce)
    );

    // Both pay, and put their receipts in the memo. A third sender, served
    // honestly afterwards, gets index 1.
    let mut rng = StdRng::seed_from_u64(3);
    let mut chain = Chain::default();
    for (n, f) in [&alice, &carol].into_iter().enumerate() {
        let fc = first_contact(&f.entry.entry.ek, &mut rng).unwrap();
        chain.0.entry(fc.tag0).or_default().push(FirstContact {
            c: fc.c,
            memo: vec![],
            height: 3_000_000 + n as u32,
            receipt: Some(f.receipt),
        });
    }
    let dave = client(&[&op], list.clone())
        .fetch_address(&h, NOW)
        .await
        .unwrap();
    assert!(dave.entry.entry.ek == bob.address(1).ek);

    // Bob restores from the seed alone and finds the double serving, with
    // evidence.
    let restored = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let c = client(&[&op], list.clone());
    let (served, hw, failed) = c.served_everywhere(&restored, NOW_H).await;
    assert!(failed.is_empty());
    let r = reconcile(&restored, hw, 0, &served, &chain);
    assert_eq!(r.double_served, vec![0]);
    assert_eq!(r.evidence.len(), 1);
    let (index, ev) = r.evidence[0];
    assert_eq!(index, 0);
    // Checked with nothing but the operator's key from the signed list.
    let keys = operator_pubkeys(&list);
    assert!(ev.verify(&keys[&server_id(0)]));
    assert_eq!(ev.first.server_id, server_id(0));
    // It proves nothing against another operator.
    assert!(!ev.verify(
        &SigningKey::from_bytes(&[0x61; 32])
            .verifying_key()
            .to_bytes()
    ));
}

/// If the second sender colludes with the operator and leaves its receipt
/// out, the index is still seen as double-served, but nothing attributes
/// it: receipts catch double-serving to honest senders only (SPEC § 10).
#[tokio::test]
async fn colluding_sender_leaves_it_unattributed() {
    let dir = tmp("receipt-collude");
    let clock = Arc::new(ManualClock::new(NOW));
    let op = start(0, 100, ":memory:", clock).await;
    let list = operators(1, &dir);
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let mut st = RecipientState::default();
    client(&[&op], list.clone())
        .publish(&bob, &mut st, 2, 1, EXPIRY, NOW_H)
        .await
        .unwrap();
    let malicious = through(&op, &list, Mode::KeepCopy, true);
    let h = bob.handle();
    let honest = malicious.fetch_address(&h, NOW).await.unwrap();
    let colluder = malicious.fetch_address(&h, NOW).await.unwrap();
    let mut rng = StdRng::seed_from_u64(4);
    let mut chain = Chain::default();
    for (f, receipt) in [(&honest, Some(honest.receipt)), (&colluder, None)] {
        let fc = first_contact(&f.entry.entry.ek, &mut rng).unwrap();
        chain.0.entry(fc.tag0).or_default().push(FirstContact {
            c: fc.c,
            memo: vec![],
            height: 1,
            receipt,
        });
    }
    let restored = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let (served, hw, _) = client(&[&op], list)
        .served_everywhere(&restored, NOW_H)
        .await;
    let r = reconcile(&restored, hw, 0, &served, &chain);
    assert_eq!(r.double_served, vec![0]);
    assert!(r.evidence.is_empty());
}

/// A sender accepts an address only with a valid receipt from the serving
/// operator's listed key: a receipt signed by another key or with a flipped
/// bit is rejected, and so is an operator without a listed key, which the
/// sender does not even contact. Rejected fetches fail over.
#[tokio::test]
async fn senders_reject_bad_receipts() {
    let dir = tmp("receipt-bad");
    let clock = Arc::new(ManualClock::new(NOW));
    let op = start(0, 100, ":memory:", clock).await;
    let list = operators(1, &dir);
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let mut st = RecipientState::default();
    client(&[&op], list.clone())
        .publish(&bob, &mut st, 3, 1, EXPIRY, NOW_H)
        .await
        .unwrap();
    let h = bob.handle();

    for (mode, why) in [
        (Mode::WrongKey, "invalid receipt"),
        (Mode::Garble, "invalid receipt"),
    ] {
        let e = through(&op, &list, mode, true)
            .fetch_address(&h, NOW)
            .await
            .err()
            .unwrap();
        assert!(e.attempts[0].1.contains(why), "{e}");
    }
    // Each of those fetches consumed an entry at the operator (a bad
    // receipt is reported to the maintainers, SPEC § 10). With no key in
    // the list, the sender never contacts the operator, so index 2 is left.
    let e = through(&op, &list, Mode::Honest, false)
        .fetch_address(&h, NOW)
        .await
        .err()
        .unwrap();
    assert!(e.attempts[0].1.contains("no operator key"), "{e}");
    let ok = client(&[&op], list).fetch_address(&h, NOW).await.unwrap();
    assert!(ok.entry.entry.ek == bob.address(2).ek);
}

/// A recipient cannot frame an operator: uploading one entry at two
/// indices, in one upload or two, is refused, so two receipts for one
/// entry digest can only come from the operator (SPEC § 10).
#[tokio::test]
async fn recipient_cannot_frame_an_operator() {
    let clock = Arc::new(ManualClock::new(NOW));
    let op = start(0, 100, ":memory:", clock).await;
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let send = |first: u32, entries| {
        let u = Upload::sign(bob.signing_key(), server_id(0), first, NOW_H, entries);
        op.server.handle(&Request::Upload(u).encode())
    };
    let e = |i| bob.sealed_entry(i, EXPIRY);
    assert!(matches!(
        send(0, vec![e(0), e(1)]),
        Response::Uploaded { .. }
    ));
    assert_eq!(send(2, vec![e(0)]), Response::Error(ErrorCode::EntryReused));
    assert_eq!(
        send(2, vec![e(7), e(7)]),
        Response::Error(ErrorCode::EntryReused)
    );
    // A refused upload changes nothing, and honest uploads of new entries
    // go on being accepted.
    assert!(matches!(
        send(2, vec![e(2), e(3)]),
        Response::Uploaded { .. }
    ));
}
