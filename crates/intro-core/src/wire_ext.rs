//! Requests and responses of the optional modes: split mode (SPEC § 20)
//! and epoch subkeys (SPEC § 21).
//!
//! Same framing and conventions as [`crate::wire`] (one frame per
//! request, little-endian integers, the version byte after the kind). Kind
//! bytes `0x08..=0x0d` (requests) and `0x18..=0x1d` (responses) are used
//! here; `0x10` (Uploaded) and `0x1f` (Error) are shared with v0.
//!
//! ```text
//! SplitUpload  = 0x08 ‖ version ‖ vk[32] ‖ server_id[32] ‖ role u8 ‖ peer_id[32] ‖ peer_pubkey[32]
//!                ‖ issued_hours u32 ‖ count u16 ‖ (slot[32] ‖ share[1312])[count] ‖ sig[64]
//! SplitFetch   = 0x09 ‖ version ‖ handle_id[32] ‖ hour u32 ‖ nonce u64
//! SplitRedeem  = 0x0a ‖ version ‖ ticket[208]
//! SplitStatus  = 0x0b ‖ version ‖ vk[32] ‖ server_id[32] ‖ issued_hours u32 ‖ sig[64]
//! EpochPublish = 0x0c ‖ version ‖ vk[32] ‖ server_id[32] ‖ issued_hours u32 ‖ cert[100]
//!                ‖ has_secret u8 ‖ [epoch_secret[32]] ‖ sig[64]
//! EpochQuery   = 0x0d ‖ version ‖ handle_id[32]
//!
//! Uploaded       = 0x10 ‖ remaining u32
//! Share1         = 0x18 ‖ share[1312] ‖ ticket[208]
//! Share2         = 0x19 ‖ share[1312]
//! TicketUsed     = 0x1a ‖ earlier_ticket[208]
//! SplitStatusOK  = 0x1b ‖ role u8 ‖ held u32 ‖ remaining u32 ‖ n u32 ‖ served_slot[n][32]
//!                  ‖ m u16 ‖ (first_ticket ‖ second_ticket)[m]
//! EpochInfo      = 0x1c ‖ n u16 ‖ (cert[100] ‖ released u8 ‖ [epoch_secret[32]])[n]
//! EpochAccepted  = 0x1d ‖ released u8
//! Error          = 0x1f ‖ code u8
//! ```

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::epoch::{EpochCert, EpochStatus, CERT_LEN, EPOCH_PUBLISH_SIG, MAX_EPOCHS_LISTED};
use crate::params::{MAX_BATCH, SEALED_LEN, SIG_LEN, VERSION};
use crate::split::{
    DoubleServeEvidence, Role, Share, Ticket, SPLIT_STATUS_SIG, SPLIT_UPLOAD_SIG, TICKET_LEN,
};
use crate::wire::{ErrorCode, Fetch, MAX_SERVED_LISTED};

/// Largest request frame of this module (a full SplitUpload).
pub const MAX_EXT_REQUEST_LEN: usize =
    2 + 32 + 32 + 1 + 32 + 32 + 4 + 2 + MAX_BATCH * (32 + SEALED_LEN) + SIG_LEN;
/// Most double-serve conflicts a SplitStatusOK lists.
pub const MAX_CONFLICTS_LISTED: usize = 1024;

/// Whether a request frame belongs to this module (by its kind byte).
pub fn is_ext_request(frame: &[u8]) -> bool {
    matches!(frame.first(), Some(0x08..=0x0d))
}

/// A recipient's upload of one role's shares for consecutive indices.
/// SPEC § 20.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitUpload {
    /// Handle verification key.
    pub vk: [u8; 32],
    /// The operator this upload is for.
    pub server_id: [u8; 32],
    /// The share this operator holds.
    pub role: Role,
    /// The other operator of the pair: the redeemer (for role 1) or the
    /// ticket issuer (for role 2).
    pub peer_id: [u8; 32],
    /// The other operator's `operator_pubkey`, as the recipient read it from
    /// the signed Server List. Operator 2 checks tickets against it.
    pub peer_pubkey: [u8; 32],
    /// When it was signed, in hours.
    pub issued_hours: u32,
    /// `(slot, share)` pairs, served in this order. Slots are opaque to the
    /// operator (SPEC § 20).
    pub shares: Vec<([u8; 32], Share)>,
    /// Signature under `vk`.
    pub sig: [u8; SIG_LEN],
}

/// A recipient's request for its split-mode state at an operator.
/// SPEC § 20.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitStatusRequest {
    /// Handle verification key.
    pub vk: [u8; 32],
    /// The operator asked.
    pub server_id: [u8; 32],
    /// When it was signed, in hours.
    pub issued_hours: u32,
    /// Signature under `vk`.
    pub sig: [u8; SIG_LEN],
}

/// A recipient's publication of an epoch certificate, and optionally the
/// epoch's released secret. SPEC § 21.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochPublish {
    /// Handle verification key.
    pub vk: [u8; 32],
    /// The operator this is for.
    pub server_id: [u8; 32],
    /// When it was signed, in hours.
    pub issued_hours: u32,
    /// The certificate.
    pub cert: EpochCert,
    /// The epoch key's seed, when releasing.
    pub secret: Option<[u8; 32]>,
    /// Signature under `vk`.
    pub sig: [u8; SIG_LEN],
}

/// A request of the optional modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtRequest {
    /// See [`SplitUpload`].
    SplitUpload(SplitUpload),
    /// Operator 1's share and a ticket, after proof of work as for Fetch.
    SplitFetch(Fetch),
    /// Operator 2's share, against a ticket.
    SplitRedeem(Ticket),
    /// See [`SplitStatusRequest`].
    SplitStatus(SplitStatusRequest),
    /// See [`EpochPublish`].
    EpochPublish(EpochPublish),
    /// Public: a handle's epoch certificates and released secrets.
    EpochQuery([u8; 32]),
}

/// A recipient's split-mode state at one operator. SPEC § 20.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitStatusInfo {
    /// The share this operator holds.
    pub role: Role,
    /// Shares ever uploaded here for the handle.
    pub held: u32,
    /// Shares not yet served.
    pub remaining: u32,
    /// Slots served, in serving order (the most recent
    /// [`MAX_SERVED_LISTED`]). The recipient maps them to indices.
    pub served: Vec<[u8; 32]>,
    /// Double-serve evidence operator 2 collected (empty at operator 1).
    pub conflicts: Vec<DoubleServeEvidence>,
}

/// A response of the optional modes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtResponse {
    /// Upload accepted; shares now unserved for the handle.
    Uploaded {
        /// Unserved shares after the upload.
        remaining: u32,
    },
    /// Operator 1's share and its ticket.
    Share1(Box<Share>, Ticket),
    /// Operator 2's share.
    Share2(Box<Share>),
    /// The ticket's slot was already redeemed, with the ticket that
    /// redeemed it. If it differs from the one presented, operator 2 keeps
    /// both as evidence.
    TicketUsed(Ticket),
    /// See [`SplitStatusInfo`].
    SplitStatus(SplitStatusInfo),
    /// A handle's epochs, oldest first.
    EpochInfo(Vec<EpochStatus>),
    /// EpochPublish accepted; whether the epoch is now released.
    EpochAccepted {
        /// Whether the operator now publishes the epoch's secret.
        released: bool,
    },
    /// Refused.
    Error(ErrorCode),
}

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
    fn ticket(&mut self) -> Option<Ticket> {
        Some(Ticket::from_bytes(&self.arr::<TICKET_LEN>()?))
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

fn verify_under(vk: &[u8; 32], msg: &[u8], sig: &[u8; SIG_LEN]) -> bool {
    VerifyingKey::from_bytes(vk)
        .is_ok_and(|k| k.verify_strict(msg, &Signature::from_bytes(sig)).is_ok())
}

fn signed(context: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let mut m = context.to_vec();
    m.extend_from_slice(body);
    m
}

impl SplitUpload {
    /// Builds and signs a split upload. SPEC § 20.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        key: &SigningKey,
        server_id: [u8; 32],
        role: Role,
        peer_id: [u8; 32],
        peer_pubkey: [u8; 32],
        issued_hours: u32,
        shares: Vec<([u8; 32], Share)>,
    ) -> Self {
        let mut u = SplitUpload {
            vk: key.verifying_key().to_bytes(),
            server_id,
            role,
            peer_id,
            peer_pubkey,
            issued_hours,
            shares,
            sig: [0u8; SIG_LEN],
        };
        u.sig = key.sign(&signed(SPLIT_UPLOAD_SIG, &u.body())).to_bytes();
        u
    }

    fn body(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(150 + self.shares.len() * (32 + SEALED_LEN));
        m.push(0x08);
        m.push(VERSION);
        m.extend_from_slice(&self.vk);
        m.extend_from_slice(&self.server_id);
        m.push(self.role as u8);
        m.extend_from_slice(&self.peer_id);
        m.extend_from_slice(&self.peer_pubkey);
        m.extend_from_slice(&self.issued_hours.to_le_bytes());
        m.extend_from_slice(&(self.shares.len() as u16).to_le_bytes());
        for (slot, s) in &self.shares {
            m.extend_from_slice(slot);
            m.extend_from_slice(s);
        }
        m
    }

    /// Whether the signature verifies under `vk` (strict). SPEC § 20.
    pub fn verify(&self) -> bool {
        verify_under(&self.vk, &signed(SPLIT_UPLOAD_SIG, &self.body()), &self.sig)
    }
}

impl SplitStatusRequest {
    /// Builds and signs a split status request. SPEC § 20.
    pub fn sign(key: &SigningKey, server_id: [u8; 32], issued_hours: u32) -> Self {
        let mut s = SplitStatusRequest {
            vk: key.verifying_key().to_bytes(),
            server_id,
            issued_hours,
            sig: [0u8; SIG_LEN],
        };
        s.sig = key.sign(&signed(SPLIT_STATUS_SIG, &s.body())).to_bytes();
        s
    }

    fn body(&self) -> Vec<u8> {
        let mut m = vec![0x0b, VERSION];
        m.extend_from_slice(&self.vk);
        m.extend_from_slice(&self.server_id);
        m.extend_from_slice(&self.issued_hours.to_le_bytes());
        m
    }

    /// Whether the signature verifies under `vk` (strict). SPEC § 20.
    pub fn verify(&self) -> bool {
        verify_under(&self.vk, &signed(SPLIT_STATUS_SIG, &self.body()), &self.sig)
    }
}

impl EpochPublish {
    /// Builds and signs an epoch publication. SPEC § 21.
    pub fn sign(
        key: &SigningKey,
        server_id: [u8; 32],
        issued_hours: u32,
        cert: EpochCert,
        secret: Option<[u8; 32]>,
    ) -> Self {
        let mut p = EpochPublish {
            vk: key.verifying_key().to_bytes(),
            server_id,
            issued_hours,
            cert,
            secret,
            sig: [0u8; SIG_LEN],
        };
        p.sig = key.sign(&signed(EPOCH_PUBLISH_SIG, &p.body())).to_bytes();
        p
    }

    fn body(&self) -> Vec<u8> {
        let mut m = vec![0x0c, VERSION];
        m.extend_from_slice(&self.vk);
        m.extend_from_slice(&self.server_id);
        m.extend_from_slice(&self.issued_hours.to_le_bytes());
        m.extend_from_slice(&self.cert.to_bytes());
        match &self.secret {
            None => m.push(0),
            Some(s) => {
                m.push(1);
                m.extend_from_slice(s);
            }
        }
        m
    }

    /// Whether the request signature verifies under `vk` (strict). The
    /// certificate is checked separately. SPEC § 21.
    pub fn verify(&self) -> bool {
        verify_under(
            &self.vk,
            &signed(EPOCH_PUBLISH_SIG, &self.body()),
            &self.sig,
        )
    }
}

impl ExtRequest {
    /// Encodes the request frame body. SPEC § 20, § 21.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            ExtRequest::SplitUpload(u) => {
                let mut m = u.body();
                m.extend_from_slice(&u.sig);
                m
            }
            ExtRequest::SplitFetch(f) => {
                let mut m = vec![0x09, VERSION];
                m.extend_from_slice(&f.handle_id);
                m.extend_from_slice(&f.hour.to_le_bytes());
                m.extend_from_slice(&f.nonce.to_le_bytes());
                m
            }
            ExtRequest::SplitRedeem(t) => {
                let mut m = vec![0x0a, VERSION];
                m.extend_from_slice(&t.to_bytes());
                m
            }
            ExtRequest::SplitStatus(s) => {
                let mut m = s.body();
                m.extend_from_slice(&s.sig);
                m
            }
            ExtRequest::EpochPublish(p) => {
                let mut m = p.body();
                m.extend_from_slice(&p.sig);
                m
            }
            ExtRequest::EpochQuery(hid) => {
                let mut m = vec![0x0d, VERSION];
                m.extend_from_slice(hid);
                m
            }
        }
    }

    /// Decodes a request frame body; `None` if malformed or of another
    /// version. Signatures are not checked here. SPEC § 20, § 21.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = R(b);
        let kind = r.u8()?;
        if r.u8()? != VERSION {
            return None;
        }
        let req = match kind {
            0x08 => {
                let vk = r.arr()?;
                let server_id = r.arr()?;
                let role = Role::from_byte(r.u8()?)?;
                let peer_id = r.arr()?;
                let peer_pubkey = r.arr()?;
                let issued_hours = r.u32()?;
                let count = r.u16()? as usize;
                if count == 0 || count > MAX_BATCH {
                    return None;
                }
                let mut shares = Vec::with_capacity(count);
                for _ in 0..count {
                    let slot = r.arr::<32>()?;
                    shares.push((slot, r.arr::<SEALED_LEN>()?));
                }
                ExtRequest::SplitUpload(SplitUpload {
                    vk,
                    server_id,
                    role,
                    peer_id,
                    peer_pubkey,
                    issued_hours,
                    shares,
                    sig: r.arr()?,
                })
            }
            0x09 => ExtRequest::SplitFetch(Fetch {
                handle_id: r.arr()?,
                hour: r.u32()?,
                nonce: r.u64()?,
            }),
            0x0a => ExtRequest::SplitRedeem(r.ticket()?),
            0x0b => ExtRequest::SplitStatus(SplitStatusRequest {
                vk: r.arr()?,
                server_id: r.arr()?,
                issued_hours: r.u32()?,
                sig: r.arr()?,
            }),
            0x0c => {
                let vk = r.arr()?;
                let server_id = r.arr()?;
                let issued_hours = r.u32()?;
                let cert = EpochCert::from_bytes(&r.arr::<CERT_LEN>()?);
                let secret = match r.u8()? {
                    0 => None,
                    1 => Some(r.arr()?),
                    _ => return None,
                };
                ExtRequest::EpochPublish(EpochPublish {
                    vk,
                    server_id,
                    issued_hours,
                    cert,
                    secret,
                    sig: r.arr()?,
                })
            }
            0x0d => ExtRequest::EpochQuery(r.arr()?),
            _ => return None,
        };
        r.done().then_some(req)
    }
}

impl ExtResponse {
    /// Encodes the response frame body. SPEC § 20, § 21.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            ExtResponse::Uploaded { remaining } => {
                let mut m = vec![0x10];
                m.extend_from_slice(&remaining.to_le_bytes());
                m
            }
            ExtResponse::Share1(s, t) => {
                let mut m = vec![0x18];
                m.extend_from_slice(&s[..]);
                m.extend_from_slice(&t.to_bytes());
                m
            }
            ExtResponse::Share2(s) => {
                let mut m = vec![0x19];
                m.extend_from_slice(&s[..]);
                m
            }
            ExtResponse::TicketUsed(t) => {
                let mut m = vec![0x1a];
                m.extend_from_slice(&t.to_bytes());
                m
            }
            ExtResponse::SplitStatus(s) => {
                let mut m = vec![0x1b, s.role as u8];
                m.extend_from_slice(&s.held.to_le_bytes());
                m.extend_from_slice(&s.remaining.to_le_bytes());
                let listed = &s.served[s.served.len().saturating_sub(MAX_SERVED_LISTED)..];
                m.extend_from_slice(&(listed.len() as u32).to_le_bytes());
                for slot in listed {
                    m.extend_from_slice(slot);
                }
                let conflicts =
                    &s.conflicts[s.conflicts.len().saturating_sub(MAX_CONFLICTS_LISTED)..];
                m.extend_from_slice(&(conflicts.len() as u16).to_le_bytes());
                for c in conflicts {
                    m.extend_from_slice(&c.first.to_bytes());
                    m.extend_from_slice(&c.second.to_bytes());
                }
                m
            }
            ExtResponse::EpochInfo(list) => {
                let listed = &list[list.len().saturating_sub(MAX_EPOCHS_LISTED)..];
                let mut m = vec![0x1c];
                m.extend_from_slice(&(listed.len() as u16).to_le_bytes());
                for e in listed {
                    m.extend_from_slice(&e.cert.to_bytes());
                    match &e.released {
                        None => m.push(0),
                        Some(s) => {
                            m.push(1);
                            m.extend_from_slice(s);
                        }
                    }
                }
                m
            }
            ExtResponse::EpochAccepted { released } => vec![0x1d, u8::from(*released)],
            ExtResponse::Error(c) => vec![0x1f, *c as u8],
        }
    }

    /// Decodes a response frame body. SPEC § 20, § 21.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = R(b);
        let resp = match r.u8()? {
            0x10 => ExtResponse::Uploaded {
                remaining: r.u32()?,
            },
            0x18 => {
                let s = Box::new(r.arr()?);
                ExtResponse::Share1(s, r.ticket()?)
            }
            0x19 => ExtResponse::Share2(Box::new(r.arr()?)),
            0x1a => ExtResponse::TicketUsed(r.ticket()?),
            0x1b => {
                let role = Role::from_byte(r.u8()?)?;
                let held = r.u32()?;
                let remaining = r.u32()?;
                let n = r.u32()? as usize;
                if n > MAX_SERVED_LISTED {
                    return None;
                }
                let mut served = Vec::with_capacity(n);
                for _ in 0..n {
                    served.push(r.arr::<32>()?);
                }
                let m = r.u16()? as usize;
                if m > MAX_CONFLICTS_LISTED {
                    return None;
                }
                let mut conflicts = Vec::with_capacity(m);
                for _ in 0..m {
                    conflicts.push(DoubleServeEvidence {
                        first: r.ticket()?,
                        second: r.ticket()?,
                    });
                }
                ExtResponse::SplitStatus(SplitStatusInfo {
                    role,
                    held,
                    remaining,
                    served,
                    conflicts,
                })
            }
            0x1c => {
                let n = r.u16()? as usize;
                if n > MAX_EPOCHS_LISTED {
                    return None;
                }
                let mut list = Vec::with_capacity(n);
                for _ in 0..n {
                    let cert = EpochCert::from_bytes(&r.arr::<CERT_LEN>()?);
                    let released = match r.u8()? {
                        0 => None,
                        1 => Some(r.arr()?),
                        _ => return None,
                    };
                    list.push(EpochStatus { cert, released });
                }
                ExtResponse::EpochInfo(list)
            }
            0x1d => ExtResponse::EpochAccepted {
                released: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
            },
            0x1f => ExtResponse::Error(ErrorCode::from_byte(r.u8()?)?),
            _ => return None,
        };
        r.done().then_some(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IntroKeys;

    /// Every message round-trips; signatures bind every field; truncated,
    /// padded or other-version frames are rejected.
    #[test]
    fn round_trip_and_binding() {
        let k = IntroKeys::from_seed(&[3u8; 32]).unwrap();
        let sealed = k.sealed_entry(0, 9);
        let [s1, s2] = k.split_shares(0, &sealed);
        let up = SplitUpload::sign(
            k.signing_key(),
            [5; 32],
            Role::Second,
            [6; 32],
            [7; 32],
            77,
            vec![(k.slot(0), s2), (k.slot(1), s2)],
        );
        assert!(up.verify());
        let enc = ExtRequest::SplitUpload(up.clone()).encode();
        assert_eq!(enc.len(), MAX_EXT_REQUEST_LEN - 254 * (32 + SEALED_LEN));
        assert_eq!(
            ExtRequest::decode(&enc),
            Some(ExtRequest::SplitUpload(up.clone()))
        );
        for mutate in [
            |u: &mut SplitUpload| u.server_id[0] ^= 1,
            |u: &mut SplitUpload| u.role = Role::First,
            |u: &mut SplitUpload| u.peer_id[0] ^= 1,
            |u: &mut SplitUpload| u.peer_pubkey[0] ^= 1,
            |u: &mut SplitUpload| u.shares[0].0[3] ^= 1,
            |u: &mut SplitUpload| u.shares[1].1[9] ^= 1,
        ] {
            let mut bad = up.clone();
            mutate(&mut bad);
            assert!(!bad.verify());
        }
        assert!(ExtRequest::decode(&enc[..enc.len() - 1]).is_none());
        let mut padded = enc.clone();
        padded.push(0);
        assert!(ExtRequest::decode(&padded).is_none());
        let mut v1 = enc.clone();
        v1[1] = 1;
        assert!(ExtRequest::decode(&v1).is_none());
        assert!(is_ext_request(&enc) && !is_ext_request(&[0x02]));

        let st = SplitStatusRequest::sign(k.signing_key(), [5; 32], 77);
        assert!(st.verify());
        // A v0 Status signature is not a SplitStatus signature.
        let v0 = crate::wire::StatusRequest::sign(k.signing_key(), [5; 32], 77);
        assert_ne!(v0.sig, st.sig);
        let cert = k.epoch_cert(10);
        let rel = EpochPublish::sign(
            k.signing_key(),
            [5; 32],
            77,
            cert,
            Some(k.epoch_key(10).to_bytes()),
        );
        assert!(rel.verify());
        let mut bad = rel.clone();
        bad.secret = None;
        assert!(!bad.verify());
        let op = SigningKey::from_bytes(&[0x61; 32]);
        let t = Ticket::sign(&op, [1; 32], [2; 32], [3; 32], [4; 32], [5; 16]);
        let t2 = Ticket::sign(&op, [1; 32], [2; 32], [3; 32], [4; 32], [6; 16]);
        for req in [
            ExtRequest::SplitFetch(Fetch {
                handle_id: [1; 32],
                hour: 2,
                nonce: 3,
            }),
            ExtRequest::SplitRedeem(t),
            ExtRequest::SplitStatus(st),
            ExtRequest::EpochPublish(rel),
            ExtRequest::EpochPublish(EpochPublish::sign(k.signing_key(), [5; 32], 77, cert, None)),
            ExtRequest::EpochQuery([8; 32]),
        ] {
            assert_eq!(ExtRequest::decode(&req.encode()), Some(req));
        }
        for resp in [
            ExtResponse::Uploaded { remaining: 4 },
            ExtResponse::Share1(Box::new(s1), t),
            ExtResponse::Share2(Box::new(s2)),
            ExtResponse::TicketUsed(t),
            ExtResponse::SplitStatus(SplitStatusInfo {
                role: Role::Second,
                held: 8,
                remaining: 3,
                served: vec![k.slot(0), k.slot(2)],
                conflicts: vec![DoubleServeEvidence {
                    first: t,
                    second: t2,
                }],
            }),
            ExtResponse::EpochInfo(vec![
                EpochStatus {
                    cert,
                    released: None,
                },
                EpochStatus {
                    cert: k.epoch_cert(9),
                    released: Some(k.epoch_key(9).to_bytes()),
                },
            ]),
            ExtResponse::EpochAccepted { released: true },
            ExtResponse::Error(ErrorCode::Exhausted),
        ] {
            assert_eq!(ExtResponse::decode(&resp.encode()), Some(resp));
        }
    }
}
