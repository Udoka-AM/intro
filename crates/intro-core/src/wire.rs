//! Requests and responses between wallets and an introduction server.
//! SPEC § Wire format.
//!
//! Each is one frame, length-prefixed with Zunker Post's framing
//! (`zunker_wire::{read_frame, write_frame}`), on its own Tor stream. All
//! integers are little-endian.
//!
//! ```text
//! Upload   = 0x01 ‖ version ‖ vk[32] ‖ server_id[32] ‖ first_index u32 ‖ issued_hours u32
//!            ‖ count u16 ‖ sealed[count][1312] ‖ sig[64]
//! Fetch    = 0x02 ‖ version ‖ handle_id[32] ‖ hour u32 ‖ nonce u64
//! Status   = 0x03 ‖ version ‖ vk[32] ‖ server_id[32] ‖ issued_hours u32 ‖ sig[64]
//!
//! Uploaded = 0x10 ‖ remaining u32
//! Address  = 0x11 ‖ sealed[1312] ‖ receipt_sig[64]
//! Status   = 0x12 ‖ next_index u32 ‖ remaining u32 ‖ n u32 ‖ served[n] u32
//! Error    = 0x1f ‖ code u8
//! ```
//!
//! Upload and Status signatures are Ed25519 under the handle key over
//! `context ‖ (the request up to the signature)`, with contexts
//! `"TachyonIntro_Upl"` and `"TachyonIntro_Sta"`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::params::{personalization as p, MAX_BATCH, SEALED_LEN, SIG_LEN, VERSION};

/// Largest request frame. SPEC § Wire format.
pub const MAX_REQUEST_LEN: usize = 2 + 32 + 32 + 4 + 4 + 2 + MAX_BATCH * SEALED_LEN + SIG_LEN;
/// Largest response frame (a Status listing up to this many served indices).
pub const MAX_RESPONSE_LEN: usize = 1 + 12 + 4 * MAX_SERVED_LISTED;
/// Most served indices a Status lists (the most recent ones).
pub const MAX_SERVED_LISTED: usize = 65_536;

/// A recipient's upload of sealed entries for consecutive indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload {
    /// Handle verification key.
    pub vk: [u8; 32],
    /// The operator this upload is for.
    pub server_id: [u8; 32],
    /// Index of the first entry; entries cover `first_index..first_index+count`.
    pub first_index: u32,
    /// When it was signed, in hours.
    pub issued_hours: u32,
    /// Sealed entries.
    pub entries: Vec<[u8; SEALED_LEN]>,
    /// Signature under `vk`.
    pub sig: [u8; SIG_LEN],
}

/// A sender's request for one fresh address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fetch {
    /// The recipient's `handle_id`.
    pub handle_id: [u8; 32],
    /// The hour the proof of work is for.
    pub hour: u32,
    /// Proof-of-work nonce.
    pub nonce: u64,
}

/// A recipient's request for its state at an operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusRequest {
    /// Handle verification key.
    pub vk: [u8; 32],
    /// The operator asked.
    pub server_id: [u8; 32],
    /// When it was signed, in hours.
    pub issued_hours: u32,
    /// Signature under `vk`.
    pub sig: [u8; SIG_LEN],
}

/// A request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// See [`Upload`].
    Upload(Upload),
    /// See [`Fetch`].
    Fetch(Fetch),
    /// See [`StatusRequest`].
    Status(StatusRequest),
}

/// What an operator reports to the recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusInfo {
    /// One past the highest index ever uploaded here (0 if none).
    pub next_index: u32,
    /// Entries not yet served.
    pub remaining: u32,
    /// Indices served so far (at most [`MAX_SERVED_LISTED`], most recent).
    pub served: Vec<u32>,
}

/// Error codes. SPEC § Wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    /// No unserved entry is left for the handle.
    Exhausted = 1,
    /// The handle's fetch rate limit is reached.
    RateLimited = 2,
    /// Missing, wrong or reused proof of work, or a stale hour.
    BadPow = 3,
    /// The operator holds nothing for this handle.
    UnknownHandle = 4,
    /// The request signature does not verify.
    BadSignature = 5,
    /// Malformed request.
    BadRequest = 6,
    /// `issued_hours` is too far from the server's clock.
    StaleTime = 7,
    /// The upload overlaps indices already uploaded here.
    IndexOverlap = 8,
    /// The handle would exceed the operator's per-handle entry cap.
    TooMany = 9,
    /// The server failed internally.
    Internal = 10,
    /// The upload repeats an entry this operator already holds or has
    /// served for the handle, which would let a recipient frame an operator
    /// for double-serving (SPEC § 10).
    EntryReused = 11,
    /// Split mode: the upload repeats a slot already held here, which
    /// would reuse a mask (SPEC § 20).
    SlotReused = 12,
}

impl ErrorCode {
    /// From the wire byte. Spec: SPEC § Wire format.
    pub fn from_byte(b: u8) -> Option<Self> {
        use ErrorCode::*;
        Some(match b {
            1 => Exhausted,
            2 => RateLimited,
            3 => BadPow,
            4 => UnknownHandle,
            5 => BadSignature,
            6 => BadRequest,
            7 => StaleTime,
            8 => IndexOverlap,
            9 => TooMany,
            10 => Internal,
            11 => EntryReused,
            12 => SlotReused,
            _ => return None,
        })
    }
}

/// A response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// Upload accepted; entries now unserved for the handle.
    Uploaded {
        /// Unserved entries after the upload.
        remaining: u32,
    },
    /// A fresh sealed entry, never served before, and the operator's
    /// signature on the fetch receipt (SPEC § 10).
    Address {
        /// The sealed entry.
        sealed: Box<[u8; SEALED_LEN]>,
        /// Ed25519 signature of the fetch receipt under the operator's
        /// `operator_pubkey` ([`crate::receipt::Receipt`]).
        receipt_sig: [u8; SIG_LEN],
    },
    /// The recipient's state.
    Status(StatusInfo),
    /// Refused.
    Error(ErrorCode),
}

/// A little reader over a byte slice.
struct R<'a>(&'a [u8]);

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.arr()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.arr()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.arr()?))
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

impl Upload {
    /// Builds and signs an upload. SPEC § Upload.
    pub fn sign(
        key: &SigningKey,
        server_id: [u8; 32],
        first_index: u32,
        issued_hours: u32,
        entries: Vec<[u8; SEALED_LEN]>,
    ) -> Self {
        let mut u = Upload {
            vk: key.verifying_key().to_bytes(),
            server_id,
            first_index,
            issued_hours,
            entries,
            sig: [0u8; SIG_LEN],
        };
        u.sig = key.sign(&u.signed_bytes()).to_bytes();
        u
    }

    /// `"TachyonIntro_Upl" ‖ (the encoding without the signature)`.
    fn signed_bytes(&self) -> Vec<u8> {
        let mut m = p::UPLOAD_SIG.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    fn body(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(80 + self.entries.len() * SEALED_LEN);
        m.push(0x01);
        m.push(VERSION);
        m.extend_from_slice(&self.vk);
        m.extend_from_slice(&self.server_id);
        m.extend_from_slice(&self.first_index.to_le_bytes());
        m.extend_from_slice(&self.issued_hours.to_le_bytes());
        m.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        for e in &self.entries {
            m.extend_from_slice(e);
        }
        m
    }

    /// Whether the signature verifies under `vk` (strict). SPEC § Upload.
    pub fn verify(&self) -> bool {
        VerifyingKey::from_bytes(&self.vk).is_ok_and(|k| {
            k.verify_strict(&self.signed_bytes(), &Signature::from_bytes(&self.sig))
                .is_ok()
        })
    }
}

impl StatusRequest {
    /// Builds and signs a status request. SPEC § Refill.
    pub fn sign(key: &SigningKey, server_id: [u8; 32], issued_hours: u32) -> Self {
        let mut s = StatusRequest {
            vk: key.verifying_key().to_bytes(),
            server_id,
            issued_hours,
            sig: [0u8; SIG_LEN],
        };
        s.sig = key.sign(&s.signed_bytes()).to_bytes();
        s
    }

    fn body(&self) -> Vec<u8> {
        let mut m = vec![0x03, VERSION];
        m.extend_from_slice(&self.vk);
        m.extend_from_slice(&self.server_id);
        m.extend_from_slice(&self.issued_hours.to_le_bytes());
        m
    }

    fn signed_bytes(&self) -> Vec<u8> {
        let mut m = p::STATUS_SIG.to_vec();
        m.extend_from_slice(&self.body());
        m
    }

    /// Whether the signature verifies under `vk` (strict). SPEC § Refill.
    pub fn verify(&self) -> bool {
        VerifyingKey::from_bytes(&self.vk).is_ok_and(|k| {
            k.verify_strict(&self.signed_bytes(), &Signature::from_bytes(&self.sig))
                .is_ok()
        })
    }
}

impl Request {
    /// Encodes the request frame body. SPEC § Wire format.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Request::Upload(u) => {
                let mut m = u.body();
                m.extend_from_slice(&u.sig);
                m
            }
            Request::Fetch(f) => {
                let mut m = vec![0x02, VERSION];
                m.extend_from_slice(&f.handle_id);
                m.extend_from_slice(&f.hour.to_le_bytes());
                m.extend_from_slice(&f.nonce.to_le_bytes());
                m
            }
            Request::Status(s) => {
                let mut m = s.body();
                m.extend_from_slice(&s.sig);
                m
            }
        }
    }

    /// Decodes a request frame body; `None` if malformed or of another
    /// version. Signatures are not checked here. SPEC § Wire format.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = R(b);
        let kind = r.u8()?;
        if r.u8()? != VERSION {
            return None;
        }
        let req = match kind {
            0x01 => {
                let vk = r.arr()?;
                let server_id = r.arr()?;
                let first_index = r.u32()?;
                let issued_hours = r.u32()?;
                let count = r.u16()? as usize;
                if count == 0 || count > MAX_BATCH {
                    return None;
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(r.arr::<SEALED_LEN>()?);
                }
                Request::Upload(Upload {
                    vk,
                    server_id,
                    first_index,
                    issued_hours,
                    entries,
                    sig: r.arr()?,
                })
            }
            0x02 => Request::Fetch(Fetch {
                handle_id: r.arr()?,
                hour: r.u32()?,
                nonce: r.u64()?,
            }),
            0x03 => Request::Status(StatusRequest {
                vk: r.arr()?,
                server_id: r.arr()?,
                issued_hours: r.u32()?,
                sig: r.arr()?,
            }),
            _ => return None,
        };
        r.done().then_some(req)
    }
}

impl Response {
    /// Encodes the response frame body. SPEC § Wire format.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Response::Uploaded { remaining } => {
                let mut m = vec![0x10];
                m.extend_from_slice(&remaining.to_le_bytes());
                m
            }
            Response::Address {
                sealed,
                receipt_sig,
            } => {
                let mut m = vec![0x11];
                m.extend_from_slice(&sealed[..]);
                m.extend_from_slice(receipt_sig);
                m
            }
            Response::Status(s) => {
                let mut m = vec![0x12];
                m.extend_from_slice(&s.next_index.to_le_bytes());
                m.extend_from_slice(&s.remaining.to_le_bytes());
                let listed = &s.served[s.served.len().saturating_sub(MAX_SERVED_LISTED)..];
                m.extend_from_slice(&(listed.len() as u32).to_le_bytes());
                for i in listed {
                    m.extend_from_slice(&i.to_le_bytes());
                }
                m
            }
            Response::Error(c) => vec![0x1f, *c as u8],
        }
    }

    /// Decodes a response frame body. SPEC § Wire format.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = R(b);
        let resp = match r.u8()? {
            0x10 => Response::Uploaded {
                remaining: r.u32()?,
            },
            0x11 => Response::Address {
                sealed: Box::new(r.arr()?),
                receipt_sig: r.arr()?,
            },
            0x12 => {
                let next_index = r.u32()?;
                let remaining = r.u32()?;
                let n = r.u32()? as usize;
                if n > MAX_SERVED_LISTED {
                    return None;
                }
                let mut served = Vec::with_capacity(n);
                for _ in 0..n {
                    served.push(r.u32()?);
                }
                Response::Status(StatusInfo {
                    next_index,
                    remaining,
                    served,
                })
            }
            0x1f => Response::Error(ErrorCode::from_byte(r.u8()?)?),
            _ => return None,
        };
        r.done().then_some(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IntroKeys;

    /// Requests and responses round-trip; signatures bind every field;
    /// truncated, padded or other-version frames are rejected.
    #[test]
    fn round_trip_and_binding() {
        let k = IntroKeys::from_seed(&[3u8; 32]).unwrap();
        let entries = vec![k.sealed_entry(0, 9), k.sealed_entry(1, 9)];
        let up = Upload::sign(k.signing_key(), [5u8; 32], 0, 77, entries);
        assert!(up.verify());
        let enc = Request::Upload(up.clone()).encode();
        assert_eq!(enc.len(), 2 + 32 + 32 + 4 + 4 + 2 + 2 * SEALED_LEN + 64);
        assert_eq!(Request::decode(&enc), Some(Request::Upload(up.clone())));
        for mutate in [
            |u: &mut Upload| u.server_id[0] ^= 1,
            |u: &mut Upload| u.first_index += 1,
            |u: &mut Upload| u.issued_hours += 1,
            |u: &mut Upload| u.entries[1][7] ^= 1,
        ] {
            let mut bad = up.clone();
            mutate(&mut bad);
            assert!(!bad.verify());
        }
        assert!(Request::decode(&enc[..enc.len() - 1]).is_none());
        let mut padded = enc.clone();
        padded.push(0);
        assert!(Request::decode(&padded).is_none());
        let mut v1 = enc.clone();
        v1[1] = 1;
        assert!(Request::decode(&v1).is_none());

        let st = StatusRequest::sign(k.signing_key(), [5u8; 32], 77);
        assert!(st.verify());
        assert_eq!(
            Request::decode(&Request::Status(st.clone()).encode()),
            Some(Request::Status(st))
        );
        let f = Fetch {
            handle_id: [1u8; 32],
            hour: 2,
            nonce: 3,
        };
        assert_eq!(
            Request::decode(&Request::Fetch(f).encode()),
            Some(Request::Fetch(f))
        );
        for resp in [
            Response::Uploaded { remaining: 4 },
            Response::Address {
                sealed: Box::new(k.sealed_entry(0, 9)),
                receipt_sig: [7u8; SIG_LEN],
            },
            Response::Status(StatusInfo {
                next_index: 8,
                remaining: 3,
                served: vec![0, 2, 5],
            }),
            Response::Error(ErrorCode::Exhausted),
        ] {
            assert_eq!(Response::decode(&resp.encode()), Some(resp));
        }
        assert!(Request::Upload(up).encode().len() <= MAX_REQUEST_LEN);
    }
}
