//! End-to-end tests of the introduction service: real servers on loopback,
//! a signed operator list, the wallet client. SPEC § Single serving,
//! § Fetch, § Denial of service, § Operators, § Refill, § Recovery.

mod common;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use common::*;
use intro_client::{ClientError, RecipientState};
use intro_core::derive::tag0;
use intro_core::entry::seal;
use intro_core::kem::first_contact;
use intro_core::recovery::{high_water, reconcile, FirstContact, FirstContactDb};
use intro_core::wire::{ErrorCode, Upload};
use intro_core::IntroKeys;
use intro_server::ManualClock;
use rand::rngs::StdRng;
use rand::SeedableRng;

const BOB_SEED: [u8; 32] = [0xb0; 32];
const EXPIRY: u32 = NOW_H + 24 * 30;

/// Single-serve guarantee: 10 entries, 30 concurrent senders. Exactly 10
/// get an address, all distinct; the rest see the batch exhausted. A served
/// entry is never served again, including after the server restarts on
/// the same database.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_serve_under_concurrency() {
    let dir = tmp("single");
    let db = dir.join("op0.sqlite").to_str().unwrap().to_owned();
    let clock = Arc::new(ManualClock::new(NOW));
    let op = start(0, 1000, &db, clock.clone()).await;
    let list = operators(1, &dir);
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let c = Arc::new(client(&[&op], list.clone()));
    let mut st = RecipientState::default();
    c.publish(&bob, &mut st, 10, 1, EXPIRY, NOW_H)
        .await
        .unwrap();

    let h = bob.handle();
    let tasks: Vec<_> = (0..30)
        .map(|_| {
            let (c, h) = (c.clone(), h.clone());
            tokio::spawn(async move { c.fetch_address(&h, NOW).await })
        })
        .collect();
    let mut eks = HashSet::new();
    let mut exhausted = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(f) => assert!(
                eks.insert(f.entry.entry.ek.to_vec()),
                "an entry was served twice"
            ),
            Err(e) => {
                assert!(e.attempts[0].1.contains("Exhausted"), "{e}");
                exhausted += 1;
            }
        }
    }
    assert_eq!(eks.len(), 10);
    assert_eq!(exhausted, 20);
    // Every served ek is one of Bob's indices 0..10.
    let expected: HashSet<Vec<u8>> = (0..10).map(|i| bob.address(i).ek.to_vec()).collect();
    assert_eq!(eks, expected);
    let s = c.status(&bob, &list.entries()[0], NOW_H).await.unwrap();
    assert_eq!(s.remaining, 0);
    assert_eq!(
        s.served.iter().copied().collect::<BTreeSet<_>>(),
        (0..10).collect()
    );

    // Restart on the same database: still nothing to serve, and a new
    // upload continues after the old indices.
    op.task.abort();
    let op = start(0, 1000, &db, clock).await;
    let c = client(&[&op], list);
    assert!(c.fetch_address(&h, NOW).await.is_err());
    let p = c.publish(&bob, &mut st, 2, 1, EXPIRY, NOW_H).await.unwrap();
    assert_eq!(p[0].first, 10);
    let f = c.fetch_address(&h, NOW).await.unwrap();
    assert!(f.entry.entry.ek == bob.address(10).ek);
}

/// Authenticity failure: a malicious operator that knows Bob's handle
/// serves an address of its own, sealed correctly for Bob's handle, and
/// another serves Bob's entry tampered with. The sender rejects both
/// (signature) and falls over to an honest operator. An upload signed by
/// the wrong key never gets in.
#[tokio::test]
async fn authenticity_failure() {
    let dir = tmp("auth");
    let clock = Arc::new(ManualClock::new(NOW));
    let ops = [
        start(0, 100, ":memory:", clock.clone()).await,
        start(1, 100, ":memory:", clock.clone()).await,
        start(2, 100, ":memory:", clock.clone()).await,
    ];
    let list = operators(3, &dir);
    let c = client(&[&ops[0], &ops[1], &ops[2]], list.clone());
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let mallory = IntroKeys::from_seed(&[0x66; 32]).unwrap();
    let h = bob.handle();
    let ranked: Vec<[u8; 32]> = c
        .operators_for(&h.id())
        .iter()
        .map(|e| e.server_id)
        .collect();
    let by_id = |id: [u8; 32]| ops.iter().find(|o| o.server.server_id() == id).unwrap();

    // The two best-ranked operators are malicious: they write entries for
    // Bob's handle straight into their stores, bypassing the upload check.
    let forged = seal(&h.seal_key(), &mallory.signed_entry(0, EXPIRY).to_bytes());
    // A second, different forgery: an operator refuses to store one entry
    // twice for a handle (SPEC § 10).
    let forged2 = seal(&h.seal_key(), &mallory.signed_entry(1, EXPIRY).to_bytes());
    let mut tampered = bob.signed_entry(0, EXPIRY).to_bytes();
    tampered[100] ^= 1; // inside ek
    let tampered = seal(&h.seal_key(), &tampered);
    for (id, entries) in [
        (ranked[0], vec![forged, forged2]),
        (ranked[1], vec![tampered]),
    ] {
        let u = Upload::sign(bob.signing_key(), id, 0, NOW_H, entries);
        by_id(id).server.store().upload(&u, 100).unwrap();
    }
    // The third is honest.
    let honest = by_id(ranked[2]);
    let only_honest = client(&[honest], list.clone());
    let mut st = RecipientState {
        next_index: 50,
        ..Default::default()
    };
    let p = only_honest
        .publish(&bob, &mut st, 1, 1, EXPIRY, NOW_H)
        .await
        .unwrap();
    // Publishing through a client that only reaches the honest operator
    // skips the other two (unreachable) and lands on it. The indices of
    // the two failed attempts (50, 51) are burnt, never reused.
    assert_eq!(p[0].server_id, ranked[2]);
    assert_eq!(p[0].first, 52);

    let f = c.fetch_address(&h, NOW).await.unwrap();
    assert_eq!(f.server_id, ranked[2]);
    assert!(
        f.entry.entry.ek == bob.address(52).ek,
        "served Bob's genuine index 52"
    );
    // The sender's fetch consumed one forged entry at each malicious
    // operator. Fetching again from the first alone fails on the signature.
    let only_bad = client(&[by_id(ranked[0])], list.clone());
    let e = only_bad.fetch_address(&h, NOW).await.err().unwrap();
    assert!(e.attempts[0].1.contains("signature"), "{e}");

    // An upload signed by Mallory for Bob's handle is impossible: the
    // operator keys entries by handle_id(vk) of the signer, so Mallory's
    // upload lands under Mallory's own handle, and an upload claiming Bob's
    // vk with Mallory's signature is refused.
    let mut u = Upload::sign(mallory.signing_key(), ranked[2], 0, NOW_H, vec![forged]);
    u.vk = h.vk;
    let r = honest
        .server
        .handle(&intro_core::wire::Request::Upload(u).encode());
    assert_eq!(
        r,
        intro_core::wire::Response::Error(ErrorCode::BadSignature)
    );
}

/// Rate limit: an operator allows `capacity` fetches per handle and then
/// refuses; the sender moves to the next operator; after the bucket
/// refills, the first serves again.
#[tokio::test]
async fn rate_limit() {
    let dir = tmp("rate");
    let clock = Arc::new(ManualClock::new(NOW));
    let ops = [
        start(0, 2, ":memory:", clock.clone()).await,
        start(1, 2, ":memory:", clock.clone()).await,
    ];
    let list = operators(2, &dir);
    let c = client(&[&ops[0], &ops[1]], list);
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let mut st = RecipientState::default();
    let p = c
        .publish(&bob, &mut st, 10, 2, EXPIRY, NOW_H)
        .await
        .unwrap();
    let (first, second) = (p[0].server_id, p[1].server_id);
    let h = bob.handle();
    let mut from = Vec::new();
    for _ in 0..5 {
        match c.fetch_address(&h, NOW).await {
            Ok(f) => from.push(f.server_id),
            Err(e) => {
                assert!(
                    e.attempts.iter().all(|(_, w)| w.contains("RateLimited")),
                    "{e}"
                );
                from.push([0u8; 32]);
            }
        }
    }
    assert_eq!(from, vec![first, first, second, second, [0u8; 32]]);
    // Two per hour: half an hour later, one more from the first.
    clock.advance(1800);
    assert_eq!(
        c.fetch_address(&h, NOW + 1800).await.unwrap().server_id,
        first
    );
}

/// Operator failover: entries go to the two best-ranked of three
/// operators. With the best one down, senders get an address from the
/// second; with both down, the third holds nothing and the fetch fails,
/// listing every attempt. Publishing with the best operator down skips to
/// the next in rank.
#[tokio::test]
async fn operator_failover() {
    let dir = tmp("failover");
    let clock = Arc::new(ManualClock::new(NOW));
    let ops = [
        start(0, 100, ":memory:", clock.clone()).await,
        start(1, 100, ":memory:", clock.clone()).await,
        start(2, 100, ":memory:", clock.clone()).await,
    ];
    let list = operators(3, &dir);
    let c = client(&[&ops[0], &ops[1], &ops[2]], list.clone());
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let h = bob.handle();
    let ranked: Vec<[u8; 32]> = c
        .operators_for(&h.id())
        .iter()
        .map(|e| e.server_id)
        .collect();
    let idx = |id: [u8; 32]| ops.iter().position(|o| o.server.server_id() == id).unwrap();
    let mut st = RecipientState::default();
    let p = c.publish(&bob, &mut st, 3, 2, EXPIRY, NOW_H).await.unwrap();
    assert_eq!(
        p.iter().map(|x| x.server_id).collect::<Vec<_>>(),
        ranked[..2].to_vec()
    );
    assert_eq!((p[0].first, p[1].first), (0, 3), "disjoint ranges");

    ops[idx(ranked[0])].task.abort();
    tokio::task::yield_now().await;
    let f = c.fetch_address(&h, NOW).await.unwrap();
    assert_eq!(f.server_id, ranked[1]);
    assert!(f.entry.entry.ek == bob.address(3).ek);

    ops[idx(ranked[1])].task.abort();
    tokio::task::yield_now().await;
    let e = c.fetch_address(&h, NOW).await.err().unwrap();
    assert_eq!(e.attempts.len(), 3);
    assert!(e.attempts[2].1.contains("UnknownHandle"), "{e}");

    // A new recipient publishing now: the best two of its ranking may be
    // down; it skips to reachable operators.
    let carol = IntroKeys::from_seed(&[0xca; 32]).unwrap();
    let mut st = RecipientState::default();
    let r = c
        .publish(&carol, &mut st, 2, 1, EXPIRY, NOW_H)
        .await
        .unwrap();
    assert_eq!(r[0].server_id, ops[idx(ranked[2])].server.server_id());
    let r2 = c.publish(&carol, &mut st, 2, 2, EXPIRY, NOW_H).await;
    assert!(matches!(r2, Err(ClientError::NotEnoughOperators)));
}

/// Refill: when fewer than the low-water mark remain at an operator, the
/// recipient uploads new indices after every index used so far.
#[tokio::test]
async fn refill_tops_up() {
    let dir = tmp("refill");
    let clock = Arc::new(ManualClock::new(NOW));
    let ops = [
        start(0, 100, ":memory:", clock.clone()).await,
        start(1, 100, ":memory:", clock.clone()).await,
    ];
    let list = operators(2, &dir);
    let c = client(&[&ops[0], &ops[1]], list);
    let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let mut st = RecipientState::default();
    let p = c.publish(&bob, &mut st, 3, 2, EXPIRY, NOW_H).await.unwrap();
    for _ in 0..2 {
        c.fetch_address(&bob.handle(), NOW).await.unwrap();
    }
    let r = c.refill(&bob, &mut st, 2, 4, EXPIRY, NOW_H).await;
    let done: Vec<_> = r.into_iter().map(Result::unwrap).collect();
    // The first operator had 1 left: refilled with 6..10. The second had 3.
    let refilled = done.iter().flatten().collect::<Vec<_>>();
    assert_eq!(refilled.len(), 1);
    assert_eq!(refilled[0].server_id, p[0].server_id);
    assert_eq!(
        (refilled[0].first, refilled[0].count, refilled[0].remaining),
        (6, 4, 5)
    );
    assert_eq!(st.next_index, 10);
}

#[derive(Default)]
struct Chain(HashMap<[u8; 32], Vec<FirstContact>>);
impl FirstContactDb for Chain {
    fn lookup(&self, tag: &[u8; 32]) -> Vec<FirstContact> {
        self.0.get(tag).cloned().unwrap_or_default()
    }
}

/// Recovery reconciliation: Bob publishes to two operators, five senders
/// fetch, four make first contact on chain (tag_0 = H(ek)), and one
/// served entry is handed to a second sender (double serving by a
/// malicious operator). Bob restores from the seed alone, asks operators
/// what they served, scans tag_0 for every index up to the high-water
/// mark plus a gap, and recovers every channel's K, the unpaid address and
/// the double serving.
#[tokio::test]
async fn recovery_reconciliation() {
    let dir = tmp("recovery");
    let clock = Arc::new(ManualClock::new(NOW));
    let ops = [
        start(0, 100, ":memory:", clock.clone()).await,
        start(1, 100, ":memory:", clock.clone()).await,
    ];
    let list = operators(2, &dir);
    let c = client(&[&ops[0], &ops[1]], list);
    {
        let bob = IntroKeys::from_seed(&BOB_SEED).unwrap();
        let mut st = RecipientState::default();
        c.publish(&bob, &mut st, 4, 2, EXPIRY, NOW_H).await.unwrap();
        // Bob's device is lost here, with its state.
    }
    let h = IntroKeys::from_seed(&BOB_SEED).unwrap().handle(); // published earlier
    let mut rng = StdRng::seed_from_u64(7);
    let mut chain = Chain::default();
    let mut secrets: HashMap<u32, Vec<[u8; 32]>> = HashMap::new();
    let bob_view = IntroKeys::from_seed(&BOB_SEED).unwrap(); // only to map ek -> index in asserts
    let index_of = |ek: &[u8]| (0..8).find(|i| &bob_view.address(*i).ek[..] == ek).unwrap();
    let mut fetched = Vec::new();
    for _ in 0..5 {
        fetched.push(c.fetch_address(&h, NOW).await.unwrap().entry);
    }
    // Senders 0..4 pay; sender 4 has not paid yet. A sixth sender receives
    // sender 0's entry again (double serving) and pays too.
    let mut payers: Vec<_> = fetched[..4].iter().collect();
    payers.push(&fetched[0]);
    for (n, e) in payers.into_iter().enumerate() {
        let fc = first_contact(&e.entry.ek, &mut rng).unwrap();
        assert_eq!(fc.tag0, tag0(&e.entry.ek));
        secrets
            .entry(index_of(&e.entry.ek[..]))
            .or_default()
            .push(*fc.shared_secret);
        chain.0.entry(fc.tag0).or_default().push(FirstContact {
            c: fc.c,
            memo: vec![],
            height: 3_000_000 + n as u32,
            receipt: None,
        });
    }
    let unpaid = index_of(&fetched[4].entry.ek[..]);
    let doubled = index_of(&fetched[0].entry.ek[..]);

    // Restore from the seed alone.
    let restored = IntroKeys::from_seed(&BOB_SEED).unwrap();
    let (served, hw_ops, failed) = c.served_everywhere(&restored, NOW_H).await;
    assert!(failed.is_empty());
    assert_eq!(hw_ops, 8);
    assert_eq!(served.len(), 5);
    let r = reconcile(&restored, high_water([hw_ops]), 4, &served, &chain);
    assert_eq!(r.scanned, 12);
    assert_eq!(r.pending, vec![unpaid]);
    assert_eq!(r.double_served, vec![doubled]);
    assert!(r.unreported.is_empty());
    assert_eq!(r.channels.len(), 5);
    for ch in &r.channels {
        assert!(
            secrets[&ch.index].contains(&*ch.shared_secret),
            "K for index {}",
            ch.index
        );
    }
}
