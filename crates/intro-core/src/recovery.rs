//! Reconciling handed-out indices with first-contact lookups after a
//! restore from seed. SPEC § Recovery.
//!
//! For every index below the high-water mark (plus a gap), the wallet
//! recomputes `ek_i` and queries the first-contact memo DB at
//! `tag_0 = H(ek_i)` (by PIR in production). Comparing hits with what the
//! operators report as served sorts every index into one of:
//!
//! - **channel**: served and hit once; decapsulate `c` to recover `K`;
//! - **pending**: served, no hit yet (the sender has not paid; keep watching);
//! - **double-served**: two or more hits on one `tag_0`; one `ek` reached
//!   several senders, so some operator served it twice (or a sender shared
//!   it). Every hit still opens a channel. When the senders' fetch receipts
//!   came with the memos, the pair is also returned as signed evidence
//!   (SPEC § 10, § 15);
//! - **unreported**: hit, but no operator reports the index as served
//!   (an operator lost its records or lies; or the address went out of band);
//! - otherwise unused.

use std::collections::BTreeSet;

use zeroize::Zeroizing;

use crate::derive::{tag0, IntroKeys};
use crate::kem::decapsulate;
use crate::params::CT_LEN;
use crate::receipt::{DoubleServeEvidence, Receipt};

/// One first-contact memo DB record: `tag => KEM.c ‖ memo`.
#[derive(Clone, Debug)]
pub struct FirstContact {
    /// KEM ciphertext.
    pub c: Box<[u8; CT_LEN]>,
    /// Encrypted memo (opaque here).
    pub memo: Vec<u8>,
    /// Block height of the first-contact transaction (`blk_fc`).
    pub height: u32,
    /// The sender's fetch receipt, taken out of the memo once the wallet
    /// has decrypted it (the payment protocol's call; SPEC § 17 Q10).
    /// `None` if the memo carried none.
    pub receipt: Option<Receipt>,
}

/// Lookups in the first-contact memo DB (PIR in production).
pub trait FirstContactDb {
    /// All records under `tag`.
    fn lookup(&self, tag: &[u8; 32]) -> Vec<FirstContact>;
}

/// A recovered channel: `(idx_ek, blk_fc)` plus the shared secret `K`.
pub struct Channel {
    /// HD index of the channel's `ek`.
    pub index: u32,
    /// First-contact block.
    pub height: u32,
    /// Shared secret `K` from `KEM.Decaps(dk, c)`.
    pub shared_secret: Zeroizing<[u8; 32]>,
}

/// The result of reconciliation. SPEC § Recovery.
#[derive(Default)]
pub struct Reconciliation {
    /// Channels found (one per hit).
    pub channels: Vec<Channel>,
    /// Served, no hit yet.
    pub pending: Vec<u32>,
    /// Two or more hits under one `tag_0`.
    pub double_served: Vec<u32>,
    /// For a double-served index, two receipts of one operator for one
    /// entry, when the memos carried them. Check each with
    /// [`DoubleServeEvidence::verify`] against the operator's key from the
    /// signed list. A double-served index without a pair here is
    /// unattributed: a sender left its receipt out, perhaps in collusion
    /// with the operator (SPEC § 10).
    pub evidence: Vec<(u32, DoubleServeEvidence)>,
    /// Hit, but not reported as served by any operator.
    pub unreported: Vec<u32>,
    /// How many indices were queried.
    pub scanned: u32,
}

/// The index to scan up to: the highest of the local record, every
/// operator's `next_index` and the wallet-state ciphertext's record, so an
/// index handed out anywhere is covered. SPEC § Recovery.
pub fn high_water(sources: impl IntoIterator<Item = u32>) -> u32 {
    sources.into_iter().max().unwrap_or(0)
}

/// Reconciles indices `0..high_water + gap` with first-contact lookups and
/// the union of indices operators report as served. SPEC § Recovery.
pub fn reconcile(
    keys: &IntroKeys,
    high_water: u32,
    gap: u32,
    served: &BTreeSet<u32>,
    db: &impl FirstContactDb,
) -> Reconciliation {
    let mut out = Reconciliation::default();
    let end = high_water.saturating_add(gap);
    for i in 0..end {
        out.scanned += 1;
        let hits = db.lookup(&tag0(&keys.address(i).ek));
        if hits.is_empty() {
            if served.contains(&i) {
                out.pending.push(i);
            }
            continue;
        }
        if hits.len() > 1 {
            out.double_served.push(i);
            let receipts: Vec<Receipt> = hits.iter().filter_map(|h| h.receipt).collect();
            if let Some(ev) = DoubleServeEvidence::from_receipts(&receipts) {
                out.evidence.push((i, ev));
            }
        }
        if !served.contains(&i) {
            out.unreported.push(i);
        }
        for h in hits {
            out.channels.push(Channel {
                index: i,
                height: h.height,
                shared_secret: decapsulate(keys, i, &h.c),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::first_contact;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Db(HashMap<[u8; 32], Vec<FirstContact>>);
    impl FirstContactDb for Db {
        fn lookup(&self, tag: &[u8; 32]) -> Vec<FirstContact> {
            self.0.get(tag).cloned().unwrap_or_default()
        }
    }

    /// Every category, from a restored wallet's point of view.
    #[test]
    fn categories() {
        let bob = IntroKeys::from_seed(&[5u8; 32]).unwrap();
        let mut rng = StdRng::seed_from_u64(2);
        let mut db = Db::default();
        let mut secrets = HashMap::new();
        // 0, 1: served and paid. 2: served, unpaid. 3: served twice, both paid.
        // 5: paid but not reported as served. 6 (in the gap): paid.
        for (i, times) in [(0u32, 1), (1, 1), (3, 2), (5, 1), (6, 1)] {
            for t in 0..times {
                let fc = first_contact(&bob.address(i).ek, &mut rng).unwrap();
                secrets.insert((i, t), *fc.shared_secret);
                db.0.entry(fc.tag0).or_default().push(FirstContact {
                    c: fc.c,
                    memo: vec![],
                    height: 100 + i,
                    receipt: None,
                });
            }
        }
        let served: BTreeSet<u32> = [0, 1, 2, 3].into();
        let r = reconcile(&bob, high_water([4, 3]), 3, &served, &db);
        assert_eq!(r.scanned, 7);
        assert_eq!(r.pending, vec![2]);
        assert_eq!(r.double_served, vec![3]);
        assert_eq!(r.unreported, vec![5, 6]);
        let idx: Vec<u32> = r.channels.iter().map(|c| c.index).collect();
        assert_eq!(idx, vec![0, 1, 3, 3, 5, 6]);
        assert_eq!(*r.channels[0].shared_secret, secrets[&(0, 0)]);
        assert_eq!(*r.channels[2].shared_secret, secrets[&(3, 0)]);
        assert_eq!(*r.channels[3].shared_secret, secrets[&(3, 1)]);
        // Without the gap, index 6 would be missed.
        let r = reconcile(&bob, 4, 0, &served, &db);
        assert!(!r.channels.iter().any(|c| c.index == 6));
    }
    /// A double-served index yields signed evidence when the memos carry the
    /// senders' receipts, and none when one sender left its receipt out.
    #[test]
    fn evidence_from_memos() {
        use crate::receipt::Receipt;
        use ed25519_dalek::SigningKey;
        let bob = IntroKeys::from_seed(&[5u8; 32]).unwrap();
        let hid = bob.handle().id();
        let op = SigningKey::from_bytes(&[0x61; 32]);
        let op_pub = op.verifying_key().to_bytes();
        let sid = [0x11; 32];
        let sealed = bob.sealed_entry(3, 500_100);
        let mut rng = StdRng::seed_from_u64(9);
        let mut db = Db::default();
        let mut add = |db: &mut Db, nonce: u64, with_receipt: bool| {
            let fc = first_contact(&bob.address(3).ek, &mut rng).unwrap();
            db.0.entry(fc.tag0).or_default().push(FirstContact {
                c: fc.c,
                memo: vec![],
                height: 10,
                receipt: with_receipt
                    .then(|| Receipt::sign(&op, sid, hid, 500_000, nonce, &sealed)),
            });
        };
        add(&mut db, 1, true);
        add(&mut db, 2, true);
        let served: BTreeSet<u32> = [3].into();
        let r = reconcile(&bob, 4, 0, &served, &db);
        assert_eq!(r.double_served, vec![3]);
        assert_eq!(r.evidence.len(), 1);
        assert_eq!(r.evidence[0].0, 3);
        assert!(r.evidence[0].1.verify(&op_pub));

        // Three senders, one of which kept quiet: the other two still prove it.
        add(&mut db, 3, false);
        let r = reconcile(&bob, 4, 0, &served, &db);
        assert_eq!(r.evidence.len(), 1);
        assert!(r.evidence[0].1.verify(&op_pub));

        // Only one receipt among the hits: double-served but unattributed.
        let mut db2 = Db::default();
        let mut rng = StdRng::seed_from_u64(10);
        for (n, with) in [(1u64, true), (2, false)] {
            let fc = first_contact(&bob.address(3).ek, &mut rng).unwrap();
            db2.0.entry(fc.tag0).or_default().push(FirstContact {
                c: fc.c,
                memo: vec![],
                height: 10,
                receipt: with.then(|| Receipt::sign(&op, sid, hid, 500_000, n, &sealed)),
            });
        }
        let r = reconcile(&bob, 4, 0, &served, &db2);
        assert_eq!(r.double_served, vec![3]);
        assert!(r.evidence.is_empty());
    }
}
