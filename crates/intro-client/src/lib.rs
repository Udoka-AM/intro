//! Tachyon Introduction Service v0: the wallet side.
//!
//! - the operator set comes from a signed Server List, verified and kept
//!   with Zunker Post's `zunker_client::signed_list` (last good list,
//!   rollback protection);
//! - operators for a handle are ranked with Zunker Post's rendezvous
//!   selection (`intro_core::select`);
//! - every request goes over Zunker Post's `Transport` (Tor; loopback only
//!   in tests), one stream per request.
//!
//! Testnet prototype; needs review before any real use. Spec: `SPEC.md`.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod client;
pub mod list;
pub mod state;

pub use client::{
    operator_keys, OperatorKeys, SplitFetchError, SplitFetched, SplitPublished, SplitServed,
    UsedHandle,
};
pub use client::{Client, ClientError, FetchError, Fetched};
pub use state::{RecipientState, SplitRange};
