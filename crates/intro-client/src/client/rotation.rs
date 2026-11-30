//! Handle rotation on the wallet side: finding every handle a restored
//! wallet used. SPEC § 22.

use std::collections::BTreeSet;

use intro_core::recovery::FirstContactDb;
use intro_core::rotation::{has_first_contact, HandleScan};
use intro_core::split::DEFAULT_SLOT_GAP;
use intro_core::wire::ErrorCode;
use intro_core::{IntroKeys, SeedError};

use super::{Client, ClientError};

/// What operators report about a handle in split mode, mapped to indices.
#[derive(Debug, Default)]
pub struct SplitServed {
    /// Whether any operator holds split-mode shares for the handle.
    pub known: bool,
    /// Indices of the served slots.
    pub served: BTreeSet<u32>,
    /// One past the highest served index found.
    pub high_water: u32,
    /// Served slots that matched no index (another handle's, a lying
    /// operator, or beyond the search).
    pub unmatched: Vec<[u8; 32]>,
    /// Operators that could not be asked.
    pub failed: Vec<([u8; 32], ClientError)>,
}

/// A handle found used during a restore, with what operators report for it.
pub struct UsedHandle {
    /// The handle's keys.
    pub keys: IntroKeys,
    /// The union of indices operators report as served (v0 and split mode).
    pub served: BTreeSet<u32>,
    /// The highest `next_index` any operator reports.
    pub high_water: u32,
    /// Operators that could not be asked.
    pub unreachable: usize,
}

impl Client {
    /// Split-mode counterpart of [`Client::served_everywhere`]. Operators
    /// report served *slots*; they are mapped back to indices locally
    /// ([`IntroKeys::locate_slots`], searching every index below `scan_to`
    /// and then up to `DEFAULT_SLOT_GAP` past the last match). SPEC § 20.
    pub async fn split_served_everywhere(
        &self,
        keys: &IntroKeys,
        scan_to: u32,
        now_hours: u32,
    ) -> SplitServed {
        let mut out = SplitServed::default();
        let mut slots = Vec::new();
        for op in self.operators.entries() {
            match self.split_status(keys, op, now_hours).await {
                Ok(s) => {
                    out.known = true;
                    slots.extend(s.served);
                }
                Err(ClientError::Refused(ErrorCode::UnknownHandle)) => {}
                Err(e) => out.failed.push((op.server_id, e)),
            }
        }
        let (found, unmatched) = keys.locate_slots(&slots, scan_to, DEFAULT_SLOT_GAP);
        out.served = found.values().copied().collect();
        out.high_water = out.served.last().map_or(0, |i| i + 1);
        out.unmatched = unmatched;
        out
    }

    /// Finds every handle the seed has used: scans handle indices from 0
    /// and stops after `gap` consecutive unused ones. A handle is used if
    /// any operator knows it (v0 or split mode), or if one of its first
    /// `probe` addresses has a first-contact record, for when operators
    /// have forgotten it. SPEC § 22.
    pub async fn scan_handles(
        &self,
        seed: &[u8],
        gap: u32,
        probe: u32,
        db: &impl FirstContactDb,
        now_hours: u32,
    ) -> Result<Vec<UsedHandle>, SeedError> {
        let mut scan = HandleScan::new(gap);
        let mut out = Vec::new();
        while let Some(h) = scan.next_index() {
            let keys = IntroKeys::from_seed_at(seed, h)?;
            let (mut served, hw, failed) = self.served_everywhere(&keys, now_hours).await;
            let split = self.split_served_everywhere(&keys, hw, now_hours).await;
            served.extend(&split.served);
            let high_water = hw.max(split.high_water);
            let used = high_water > 0 || split.known || has_first_contact(&keys, probe, db);
            scan.record(used);
            if used {
                out.push(UsedHandle {
                    keys,
                    served,
                    high_water,
                    unreachable: failed.len().max(split.failed.len()),
                });
            }
        }
        Ok(out)
    }
}
