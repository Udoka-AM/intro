//! Operator-signed fetch receipts. SPEC § 10 (Fetch receipts), § 12, § 15.
//!
//! An operator signs one receipt per fetch, under the Ed25519
//! `operator_pubkey` its entry in the signed Server List carries:
//!
//! ```text
//! entry_digest = BLAKE2b-256("TachyonIntro_RcD", bytes the operator served)
//! msg          = "TachyonIntro_Rct" ‖ VERSION ‖ NETWORK ‖ server_id ‖ handle_id
//!                ‖ I2LEOSP_32(hour) ‖ I2LEOSP_64(nonce) ‖ entry_digest
//! ```
//!
//! Only the signature travels in the Address response, because the sender
//! already knows every other field. The receipt a sender keeps is 172
//! bytes: `server_id ‖ handle_id ‖ hour ‖ nonce ‖ entry_digest ‖ sig`.
//!
//! Each fetch's `(hour, nonce)` is a single-use proof-of-work solution
//! (SPEC § 11), so every receipt is unique. Two valid receipts from one
//! operator over one `entry_digest` with different `(hour, nonce)` can only
//! mean that the operator served the same bytes to two fetches, since an
//! operator refuses an upload that repeats an entry digest (SPEC § 10).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::hash::blake2b_256;
use crate::params::{personalization as p, NETWORK_TESTNET, SIG_LEN, VERSION};

/// A receipt as a sender keeps it: `server_id ‖ handle_id ‖ hour ‖ nonce ‖
/// entry_digest ‖ sig`.
pub const RECEIPT_LEN: usize = 32 + 32 + 4 + 8 + 32 + SIG_LEN;

/// `BLAKE2b-256("TachyonIntro_RcD", served)`, over the bytes an operator
/// served. In v0 these are the sealed entry. SPEC § 10.
pub fn entry_digest(served: &[u8]) -> [u8; 32] {
    blake2b_256(p::RECEIPT_DIGEST, &[served])
}

/// One operator-signed receipt for one fetch. SPEC § 10.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The operator that served the fetch.
    pub server_id: [u8; 32],
    /// The handle fetched from.
    pub handle_id: [u8; 32],
    /// The hour of the fetch's proof of work.
    pub hour: u32,
    /// The fetch's proof-of-work nonce.
    pub nonce: u64,
    /// Digest of the bytes served.
    pub entry_digest: [u8; 32],
    /// Ed25519 signature under the operator's `operator_pubkey`.
    pub sig: [u8; SIG_LEN],
}

impl Receipt {
    /// The message the operator signs. SPEC § 10.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(16 + 2 + 32 + 32 + 4 + 8 + 32);
        m.extend_from_slice(p::RECEIPT_SIG);
        m.push(VERSION);
        m.push(NETWORK_TESTNET);
        m.extend_from_slice(&self.server_id);
        m.extend_from_slice(&self.handle_id);
        m.extend_from_slice(&self.hour.to_le_bytes());
        m.extend_from_slice(&self.nonce.to_le_bytes());
        m.extend_from_slice(&self.entry_digest);
        m
    }

    /// Signs a receipt for a fetch `(hour, nonce)` that was answered with
    /// `served`. `key` is the operator's key. SPEC § 10.
    pub fn sign(
        key: &SigningKey,
        server_id: [u8; 32],
        handle_id: [u8; 32],
        hour: u32,
        nonce: u64,
        served: &[u8],
    ) -> Self {
        let mut r = Receipt::from_fetch(server_id, handle_id, hour, nonce, served, [0u8; SIG_LEN]);
        r.sig = key.sign(&r.signed_message()).to_bytes();
        r
    }

    /// The receipt a sender holds after a fetch: every field it already
    /// knows, the digest of what it was served, and the signature from the
    /// Address response. Not checked. SPEC § 10.
    pub fn from_fetch(
        server_id: [u8; 32],
        handle_id: [u8; 32],
        hour: u32,
        nonce: u64,
        served: &[u8],
        sig: [u8; SIG_LEN],
    ) -> Self {
        Receipt {
            server_id,
            handle_id,
            hour,
            nonce,
            entry_digest: entry_digest(served),
            sig,
        }
    }

    /// Whether the signature verifies, strictly, under `operator_pubkey`
    /// (from the signed Server List). A legacy all-zero key never verifies.
    /// SPEC § 10.
    pub fn verify(&self, operator_pubkey: &[u8; 32]) -> bool {
        *operator_pubkey != [0u8; 32]
            && VerifyingKey::from_bytes(operator_pubkey).is_ok_and(|k| {
                k.verify_strict(&self.signed_message(), &Signature::from_bytes(&self.sig))
                    .is_ok()
            })
    }

    /// `server_id ‖ handle_id ‖ hour ‖ nonce ‖ entry_digest ‖ sig`.
    /// SPEC § 10.
    pub fn to_bytes(&self) -> [u8; RECEIPT_LEN] {
        let mut out = [0u8; RECEIPT_LEN];
        out[..32].copy_from_slice(&self.server_id);
        out[32..64].copy_from_slice(&self.handle_id);
        out[64..68].copy_from_slice(&self.hour.to_le_bytes());
        out[68..76].copy_from_slice(&self.nonce.to_le_bytes());
        out[76..108].copy_from_slice(&self.entry_digest);
        out[108..].copy_from_slice(&self.sig);
        out
    }

    /// Inverse of [`Receipt::to_bytes`]. SPEC § 10.
    pub fn from_bytes(b: &[u8; RECEIPT_LEN]) -> Self {
        let a32 = |r: std::ops::Range<usize>| -> [u8; 32] { b[r].try_into().expect("32 bytes") };
        Receipt {
            server_id: a32(0..32),
            handle_id: a32(32..64),
            hour: u32::from_le_bytes(b[64..68].try_into().expect("4 bytes")),
            nonce: u64::from_le_bytes(b[68..76].try_into().expect("8 bytes")),
            entry_digest: a32(76..108),
            sig: b[108..].try_into().expect("64 bytes"),
        }
    }
}

/// Two receipts from one operator for one handle and one entry digest,
/// issued for different fetches. Anyone holding the operator's
/// `operator_pubkey` (from the signed Server List) can check that the
/// operator served the same bytes twice. SPEC § 10, § 15.
///
/// Not to be confused with [`crate::split::DoubleServeEvidence`], which is
/// two tickets for one split-mode slot (SPEC § 20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DoubleServeEvidence {
    /// One receipt.
    pub first: Receipt,
    /// A second receipt for the same entry digest, from a different fetch.
    pub second: Receipt,
}

impl DoubleServeEvidence {
    /// The first pair among `receipts` that names the same operator,
    /// handle and entry digest and differs in `(hour, nonce)`, if any.
    /// Signatures are not checked here: [`DoubleServeEvidence::verify`]
    /// does that. SPEC § 15.
    pub fn from_receipts(receipts: &[Receipt]) -> Option<Self> {
        for (i, a) in receipts.iter().enumerate() {
            for b in &receipts[i + 1..] {
                let pair = DoubleServeEvidence {
                    first: *a,
                    second: *b,
                };
                if pair.same_entry() {
                    return Some(pair);
                }
            }
        }
        None
    }

    fn same_entry(&self) -> bool {
        let (a, b) = (&self.first, &self.second);
        a.server_id == b.server_id
            && a.handle_id == b.handle_id
            && a.entry_digest == b.entry_digest
            && (a.hour, a.nonce) != (b.hour, b.nonce)
    }

    /// Checks the evidence against the operator's `operator_pubkey`: both
    /// receipts verify, and they name the same operator, handle and entry
    /// digest for different fetches. SPEC § 10.
    pub fn verify(&self, operator_pubkey: &[u8; 32]) -> bool {
        self.same_entry()
            && self.first.verify(operator_pubkey)
            && self.second.verify(operator_pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: [u8; 32] = [0x11; 32];
    const HID: [u8; 32] = [0x22; 32];

    fn op() -> SigningKey {
        SigningKey::from_bytes(&[0x61; 32])
    }
    fn pubkey() -> [u8; 32] {
        op().verifying_key().to_bytes()
    }

    /// A receipt verifies under the operator's key and under no other,
    /// and its signature binds every field.
    #[test]
    fn sign_verify_and_binding() {
        let r = Receipt::sign(&op(), SID, HID, 500_000, 7, b"entry");
        assert!(r.verify(&pubkey()));
        assert!(!r.verify(
            &SigningKey::from_bytes(&[0x62; 32])
                .verifying_key()
                .to_bytes()
        ));
        assert!(!r.verify(&[0u8; 32]), "a legacy key cannot sign receipts");
        for mutate in [
            |r: &mut Receipt| r.server_id[0] ^= 1,
            |r: &mut Receipt| r.handle_id[0] ^= 1,
            |r: &mut Receipt| r.hour += 1,
            |r: &mut Receipt| r.nonce += 1,
            |r: &mut Receipt| r.entry_digest[0] ^= 1,
            |r: &mut Receipt| r.sig[0] ^= 1,
        ] {
            let mut bad = r;
            mutate(&mut bad);
            assert!(!bad.verify(&pubkey()));
        }
        // The sender rebuilds the same receipt from what it knows.
        let rebuilt = Receipt::from_fetch(SID, HID, 500_000, 7, b"entry", r.sig);
        assert_eq!(rebuilt, r);
        assert_ne!(
            Receipt::from_fetch(SID, HID, 500_000, 7, b"other", r.sig).entry_digest,
            r.entry_digest
        );
    }

    /// The kept receipt is 172 bytes and round-trips.
    #[test]
    fn encoding() {
        assert_eq!(RECEIPT_LEN, 172);
        let r = Receipt::sign(&op(), SID, HID, 500_000, 7, b"entry");
        assert_eq!(Receipt::from_bytes(&r.to_bytes()), r);
    }

    /// Two receipts for one entry from different fetches are evidence;
    /// a replayed receipt, a different entry, operator or handle are not.
    #[test]
    fn double_serve_evidence() {
        let a = Receipt::sign(&op(), SID, HID, 500_000, 7, b"entry");
        let b = Receipt::sign(&op(), SID, HID, 500_000, 8, b"entry");
        let ev = DoubleServeEvidence::from_receipts(&[a, b]).unwrap();
        assert!(ev.verify(&pubkey()));
        assert!(!ev.verify(
            &SigningKey::from_bytes(&[0x62; 32])
                .verifying_key()
                .to_bytes()
        ));

        // The same receipt twice is a replay, not a second fetch.
        assert!(DoubleServeEvidence::from_receipts(&[a, a]).is_none());
        let replay = DoubleServeEvidence {
            first: a,
            second: a,
        };
        assert!(!replay.verify(&pubkey()));
        // Different entries, handles or operators.
        let other_entry = Receipt::sign(&op(), SID, HID, 500_000, 9, b"entry two");
        assert!(DoubleServeEvidence::from_receipts(&[a, other_entry]).is_none());
        let other_handle = Receipt::sign(&op(), SID, [0x23; 32], 500_000, 9, b"entry");
        assert!(DoubleServeEvidence::from_receipts(&[a, other_handle]).is_none());
        let other_op = Receipt::sign(&op(), [0x12; 32], HID, 500_000, 9, b"entry");
        assert!(DoubleServeEvidence::from_receipts(&[a, other_op]).is_none());
        // A forged second receipt is found as a pair but does not verify.
        let mut forged = b;
        forged.sig[5] ^= 1;
        let ev = DoubleServeEvidence::from_receipts(&[a, forged]).unwrap();
        assert!(!ev.verify(&pubkey()));
        // The pair is found among unrelated receipts.
        let c = Receipt::sign(&op(), SID, HID, 500_001, 1, b"another");
        let ev = DoubleServeEvidence::from_receipts(&[c, a, other_op, b]).unwrap();
        assert!(ev.verify(&pubkey()));
    }
}
