//! The operator set: a signed Server List in Zunker Post's format, checked
//! against a maintainers file and kept as the last good list.
//! SPEC § Operators.

use std::path::Path;

use zunker_client::signed_list::{maintainers_from_json, signed_from_json, ListStore, Offer};
use zunker_client::{ServerEntry, ServerList};
use zunker_core::signed_list::Network;

use crate::client::{operator_keys, OperatorKeys};

/// Loads the operator set: offers `list_json` to the list store at
/// `store_path` (adopted if newer and valid; otherwise the last good list is
/// kept) and returns the current list. Testnet only. SPEC § Operators.
pub fn load_operators(
    list_json: &str,
    maintainers_json: &str,
    store_path: &Path,
    now_hours: u32,
) -> Result<ServerList, String> {
    load_operators_with_keys(list_json, maintainers_json, store_path, now_hours).map(|(l, _)| l)
}

/// [`load_operators`], and the operators' `operator_pubkey`s from the same
/// list, for [`crate::Client::with_operator_keys`]. SPEC § 10.
pub fn load_operators_with_keys(
    list_json: &str,
    maintainers_json: &str,
    store_path: &Path,
    now_hours: u32,
) -> Result<(ServerList, OperatorKeys), String> {
    let set = maintainers_from_json(maintainers_json, None).map_err(|e| e.to_string())?;
    let candidate = signed_from_json(list_json).map_err(|e| e.to_string())?;
    let mut store = ListStore::open(store_path).map_err(|e| e.to_string())?;
    match store
        .offer(candidate, &set, Network::Testnet, now_hours)
        .map_err(|e| e.to_string())?
    {
        Offer::Rejected(e) if store.current().is_none() => {
            return Err(format!("operator list rejected: {e}"))
        }
        Offer::Rejected(e) => {
            tracing::warn!("operator list rejected ({e}); keeping the last good one")
        }
        Offer::Adopted { .. } | Offer::Unchanged => {}
    }
    if store.is_expired(now_hours) {
        tracing::warn!("the operator list in use has expired; get a newer signed list");
    }
    let keys = store.current().map(operator_keys).unwrap_or_default();
    store
        .directory(now_hours)
        .map(|d| (d.current().clone(), keys))
        .ok_or_else(|| "no usable operator list".to_owned())
}

/// Operators for `handle_id`, best first. SPEC § Operators.
pub fn ranked<'a>(list: &'a ServerList, handle_id: &[u8; 32]) -> Vec<&'a ServerEntry> {
    intro_core::select::rank(list.entries(), |e| &e.server_id, handle_id)
}
