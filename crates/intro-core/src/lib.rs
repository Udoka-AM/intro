//! Tachyon Introduction Service v0: the shared core.
//!
//! An introduction service hands each tentative sender a *fresh* Tachyon
//! payment address `addr = (pk, ek)` from a batch the recipient uploaded in
//! advance, each entry signed under the recipient's long-term handle key
//! (Tachyon book, "Note Discovery", footnote on the introduction service).
//! Specification: `SPEC.md` ("SPEC §" below). Alignment with the book and
//! the shielded-protocol ZIP draft: `docs/alignment.md`.
//!
//! **Testnet prototype. Every cryptographic choice here needs human review**;
//! personalizations marked *placeholder* stand in for values the Tachyon
//! payment protocol has not fixed yet (SPEC § Open questions).
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod derive;
pub mod entry;
pub mod epoch;
pub mod handle;
pub mod hash;
pub mod kem;
pub mod params;
pub mod pow;
pub mod receipt;
pub mod recovery;
pub mod rotation;
pub mod select;
pub mod split;
pub mod wire;
pub mod wire_ext;

pub use derive::{Address, IntroKeys, SeedError};
pub use entry::{AddressEntry, EntryError, SignedEntry};
pub use handle::{Handle, HandleError};
