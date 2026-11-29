//! Choosing operators for a handle from the signed Server List.
//! SPEC § Operators.
//!
//! Rendezvous ranking from Zunker Post (`zunker_core::server_select`), keyed
//! by `handle_id` under this protocol's own personalization: every sender
//! and the recipient compute the same order, and adding or removing an
//! operator moves only the handles it wins or held.

use zunker_core::server_select::rank_by_key;

use crate::params::personalization as p;

/// Every entry ranked for `handle_id`, best first. The recipient uploads to
/// the first `replicas`; senders try them in this order. SPEC § Operators.
pub fn rank<'a, T>(
    entries: &'a [T],
    server_id: impl Fn(&T) -> &[u8; 32],
    handle_id: &[u8; 32],
) -> Vec<&'a T> {
    rank_by_key(entries, server_id, p::SELECT, handle_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic, total, and different handles spread over operators.
    #[test]
    fn ranking() {
        let ops: Vec<[u8; 32]> = (0u8..5).map(|i| [i; 32]).collect();
        let r1 = rank(&ops, |s| s, &[1u8; 32]);
        assert_eq!(r1, rank(&ops, |s| s, &[1u8; 32]));
        assert_eq!(r1.len(), 5);
        let firsts: std::collections::HashSet<_> =
            (0u8..40).map(|h| *rank(&ops, |s| s, &[h; 32])[0]).collect();
        assert!(firsts.len() >= 3, "handles spread over operators");
    }
}
