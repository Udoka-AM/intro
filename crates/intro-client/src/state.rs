//! What a recipient remembers locally: the next index to hand out and
//! which operator holds which index range. SPEC § Upload, § Recovery.
//!
//! This is the *local* record. Recovery does not depend on it: the
//! high-water mark is also reported by every operator and, in the payment
//! protocol, kept in the on-chain wallet-state ciphertext.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// One uploaded range.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    /// Operator `server_id`, hex.
    pub server_id: String,
    /// First index.
    pub first: u32,
    /// Number of entries.
    pub count: u32,
}

/// One split-mode upload: the same indices at both operators of a pair.
/// SPEC § 20.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitRange {
    /// Operator 1 (`share_1`, issues tickets), `server_id` hex.
    pub first_op: String,
    /// Operator 2 (`share_2`, redeems tickets), `server_id` hex.
    pub second_op: String,
    /// First index.
    pub first: u32,
    /// Number of entries.
    pub count: u32,
}

/// The recipient's local state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientState {
    /// The next index never uploaded anywhere.
    pub next_index: u32,
    /// Every upload, oldest first.
    pub ranges: Vec<Range>,
    /// Every split-mode upload, oldest first. SPEC § 20.
    #[serde(default)]
    pub split_ranges: Vec<SplitRange>,
    /// The handle in use (SPEC § 22); `next_index` and the ranges are this
    /// handle's.
    #[serde(default)]
    pub handle_index: u32,
}

impl RecipientState {
    /// Loads the state (empty if the file does not exist). Spec: none.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(t) => serde_json::from_str(&t).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Saves the state. Spec: none.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).expect("serializable");
        zunker_client::signed_list::write_atomic(path, &text, true).map_err(|e| e.to_string())
    }

    /// Moves to the next handle (SPEC § 22): the new handle starts at index
    /// 0 with no uploads. The old handle's entries stay where they are until
    /// served or expired; recovery finds both by scanning handle indices.
    /// Returns the new handle index.
    pub fn rotate(&mut self) -> u32 {
        *self = RecipientState {
            handle_index: self.handle_index + 1,
            ..Default::default()
        };
        self.handle_index
    }

    /// Indices uploaded to `server_id`. Spec: SPEC § Refill.
    pub fn ranges_at(&self, server_id: &[u8; 32]) -> impl Iterator<Item = &Range> {
        let id = hex::encode(server_id);
        self.ranges.iter().filter(move |r| r.server_id == id)
    }
}
