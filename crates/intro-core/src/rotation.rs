//! Handle rotation. SPEC § 22.
//!
//! Handles are derived from the seed by a **handle index** `h`:
//!
//! ```text
//! root_0 = root                                                  (SPEC § 6; v0 handles are handle 0)
//! root_h = BLAKE2b-512("TachyonIntroHRot", root ‖ I2LEOSP_32(h))  for h ≥ 1
//! ```
//!
//! and everything else (handle key, seal secret, address indices, split
//! masks, epoch keys) is derived from `root_h` exactly as from `root`.
//! Rotating moves the recipient to handle `h + 1`. A wallet restored from
//! the seed scans handle indices upward and stops after `gap` consecutive
//! unused ones ([`HandleScan`]), the way BIP 44 wallets scan accounts.
//!
//! Proposed in answer to ZEC.Guide's question on the forum thread. Needs
//! human crypto review.

use crate::derive::IntroKeys;
use crate::recovery::FirstContactDb;

/// Personalization of the per-handle root: `root_h` for `h ≥ 1`.
pub const HANDLE_ROTATE: &[u8; 16] = b"TachyonIntroHRot";

/// Default number of consecutive unused handle indices after which a
/// restore stops scanning. SPEC § 22.
pub const DEFAULT_HANDLE_GAP: u32 = 3;

/// Default number of address indices probed in the first-contact DB to
/// decide whether a handle was ever used, when no operator remembers it.
/// SPEC § 22.
pub const DEFAULT_PROBE_INDICES: u32 = 8;

/// Walks handle indices `0, 1, 2, …` and stops after `gap` consecutive
/// handles reported unused. SPEC § 22.
///
/// ```text
/// let mut scan = HandleScan::new(gap);
/// while let Some(h) = scan.next_index() {
///     let used = /* any operator knows handle h, or a first contact hits */;
///     scan.record(used);
/// }
/// scan.used()   // every used handle index, ascending
/// ```
#[derive(Clone, Debug)]
pub struct HandleScan {
    gap: u32,
    next: u32,
    misses: u32,
    used: Vec<u32>,
}

impl HandleScan {
    /// A scan that stops after `gap` consecutive unused handles. A gap of
    /// 0 is treated as 1 (handle 0 is always probed). SPEC § 22.
    pub fn new(gap: u32) -> Self {
        HandleScan {
            gap: gap.max(1),
            next: 0,
            misses: 0,
            used: Vec::new(),
        }
    }

    /// The handle index to probe next, or `None` when the scan is over.
    /// SPEC § 22.
    pub fn next_index(&self) -> Option<u32> {
        (self.misses < self.gap).then_some(self.next)
    }

    /// Records whether the handle returned by [`HandleScan::next_index`]
    /// was used. SPEC § 22.
    pub fn record(&mut self, used: bool) {
        if used {
            self.used.push(self.next);
            self.misses = 0;
        } else {
            self.misses += 1;
        }
        self.next = self.next.saturating_add(1);
    }

    /// Every handle index found used so far, ascending. SPEC § 22.
    pub fn used(&self) -> &[u32] {
        &self.used
    }

    /// How many handle indices were probed. SPEC § 22.
    pub fn probed(&self) -> u32 {
        self.next
    }
}

/// Whether any of the handle's first `probe` addresses has a first-contact
/// record: the fallback usage test for a handle no operator remembers.
/// SPEC § 22.
pub fn has_first_contact(keys: &IntroKeys, probe: u32, db: &impl FirstContactDb) -> bool {
    (0..probe).any(|i| {
        !db.lookup(&crate::derive::tag0(&keys.address(i).ek))
            .is_empty()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::blake2b_512;
    use crate::params::personalization as p;

    const SEED: [u8; 32] = [9u8; 32];

    /// Handle 0 is the v0 handle; later handles are independent of it and
    /// of each other, and follow the documented derivation.
    #[test]
    fn derivation() {
        let h0 = IntroKeys::from_seed_at(&SEED, 0).unwrap();
        let v0 = IntroKeys::from_seed(&SEED).unwrap();
        assert_eq!(h0.handle(), v0.handle());
        assert_eq!(h0.address(3), v0.address(3));
        let h1 = IntroKeys::from_seed_at(&SEED, 1).unwrap();
        let h2 = IntroKeys::from_seed_at(&SEED, 2).unwrap();
        assert_eq!((h1.handle_index(), h2.handle_index()), (1, 2));
        for (a, b) in [(&h0, &h1), (&h1, &h2), (&h0, &h2)] {
            assert_ne!(a.handle().vk, b.handle().vk);
            assert_ne!(a.handle().seal_secret, b.handle().seal_secret);
            assert_ne!(a.address(0).ek, b.address(0).ek);
        }
        let root = blake2b_512(p::ROOT, &[&SEED]);
        let root1 = blake2b_512(HANDLE_ROTATE, &[&root, &1u32.to_le_bytes()]);
        assert_eq!(h1.root(), &root1);
    }

    /// The scan stops after `gap` consecutive unused handles, so a used
    /// handle beyond a longer hole is missed and a larger gap finds it.
    #[test]
    fn gap_limit() {
        let run = |gap: u32, used: &[u32]| {
            let mut s = HandleScan::new(gap);
            while let Some(h) = s.next_index() {
                s.record(used.contains(&h));
            }
            (s.used().to_vec(), s.probed())
        };
        assert_eq!(run(2, &[0, 2, 5]), (vec![0, 2], 5));
        assert_eq!(run(3, &[0, 2, 5]), (vec![0, 2, 5], 9));
        assert_eq!(run(3, &[]), (vec![], 3));
        assert_eq!(run(0, &[]), (vec![], 1));
    }
}
