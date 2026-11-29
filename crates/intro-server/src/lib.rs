//! Tachyon Introduction Service v0: the operator server.
//!
//! Stores sealed address entries per handle and serves each **at most
//! once** (SPEC § Single serving), behind a per-handle rate limit and a
//! proof-of-work gate (SPEC § Denial of service). Framing and the clock come
//! from Zunker Post (`zunker_wire`, `zunker_server::Clock`).
//!
//! Testnet prototype; needs review before any real use.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod config;
pub mod limiter;
pub mod server;
pub mod store;

pub use config::Config;
pub use server::Server;
pub use store::Store;
pub use zunker_server::{Clock, ManualClock, SystemClock};
