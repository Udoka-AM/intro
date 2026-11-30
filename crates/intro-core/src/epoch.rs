//! Epoch subkeys for deniability. SPEC § 21.
//!
//! Proposed by Phantom (Udoka-AM) on the forum thread, after OTR's
//! published MAC keys. Entries are signed by a per-epoch subkey that the
//! handle key certifies. Once the epoch is over, the recipient publishes
//! the subkey's secret, so anyone can forge entries for that epoch, and an
//! old entry stops being evidence that an address belonged to the handle.
//!
//! ```text
//! epoch(hour)   = hour / EPOCH_HOURS                     end(e) = (e + 1) · EPOCH_HOURS
//! epoch_sk_e    = Ed25519 key with seed BLAKE2b-256("TachyonIntro_EpK", root ‖ I2LEOSP_32(e))
//! cert_e        = Sign(handle_sk, "TachyonIntro_EpC" ‖ VERSION ‖ NETWORK ‖ handle_id ‖ I2LEOSP_32(e) ‖ epoch_vk_e)
//! entry epoch   = epoch(expiry_hours − 1)                 so expiry ≤ end(e) always
//! entry sig     = Sign(epoch_sk_e, "TachyonIntro_EpE" ‖ VERSION ‖ NETWORK ‖ handle_id ‖ I2LEOSP_32(e) ‖ pk ‖ ek ‖ I2LEOSP_32(expiry_hours))
//! release       : epoch_sk_e published by operators from end(e) + RELEASE_DELAY_HOURS
//! ```
//!
//! The entry layout and size are unchanged (§ 7); only the signer and the
//! signed message differ. A sender MUST verify within the epoch: the
//! expiry check `now < expiry_hours ≤ end(e)` already implies it, and the
//! sender also refuses an entry whose epoch secret is reported released.
//! Needs human crypto review.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_kem::{EncapsulationKey, MlKem768};
use zeroize::Zeroizing;

use crate::derive::IntroKeys;
use crate::entry::{open_sealed, seal, AddressEntry, EntryError, SignedEntry};
use crate::handle::{handle_id, Handle};
use crate::hash::blake2b_256;
use crate::params::{EK_LEN, NETWORK_TESTNET, PK_LEN, SEALED_LEN, SIG_LEN, VERSION};

/// Epoch length in hours (one week). SPEC § 21.
pub const EPOCH_HOURS: u32 = 168;
/// Hours after an epoch's end before operators accept and publish its
/// secret: more than the allowed clock skew, so no sender whose clock is
/// within [`crate::params::MAX_SKEW_HOURS`] still accepts the epoch's
/// entries. SPEC § 21.
pub const RELEASE_DELAY_HOURS: u32 = 2;
/// How far ahead of the current epoch a certificate may be published.
pub const MAX_EPOCHS_AHEAD: u32 = 4;
/// Most epochs an operator lists in one EpochInfo (the most recent).
pub const MAX_EPOCHS_LISTED: usize = 64;

/// Personalization of the epoch key seed.
pub const EPOCH_KEY: &[u8; 16] = b"TachyonIntro_EpK";
/// Context prefix of the certificate (handle key).
pub const EPOCH_CERT: &[u8; 16] = b"TachyonIntro_EpC";
/// Context prefix of an epoch-signed entry (epoch key).
pub const EPOCH_ENTRY: &[u8; 16] = b"TachyonIntro_EpE";
/// Context prefix of the EpochPublish request signature (handle key).
pub const EPOCH_PUBLISH_SIG: &[u8; 16] = b"TachyonIntro_EpP";

/// The epoch containing `hour`. SPEC § 21.
pub fn epoch_of(hour: u32) -> u32 {
    hour / EPOCH_HOURS
}

/// The first hour after epoch `e`. SPEC § 21.
pub fn epoch_end(e: u32) -> u32 {
    e.saturating_add(1).saturating_mul(EPOCH_HOURS)
}

/// The first hour at which epoch `e`'s secret may be released. SPEC § 21.
pub fn release_from(e: u32) -> u32 {
    epoch_end(e).saturating_add(RELEASE_DELAY_HOURS)
}

/// The epoch an entry with this expiry belongs to: the one containing its
/// last valid hour. `None` for `expiry_hours == 0`. SPEC § 21.
pub fn entry_epoch(expiry_hours: u32) -> Option<u32> {
    expiry_hours.checked_sub(1).map(epoch_of)
}

/// The handle key's certificate of one epoch key. SPEC § 21.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochCert {
    /// The epoch.
    pub epoch: u32,
    /// The epoch's verification key.
    pub epoch_vk: [u8; 32],
    /// Signature under the handle key.
    pub sig: [u8; SIG_LEN],
}

/// Length of an encoded certificate.
pub const CERT_LEN: usize = 4 + 32 + SIG_LEN;

impl EpochCert {
    /// The message the handle key signs. SPEC § 21.
    pub fn signed_message(handle_id: &[u8; 32], epoch: u32, epoch_vk: &[u8; 32]) -> Vec<u8> {
        let mut m = Vec::with_capacity(16 + 2 + 32 + 4 + 32);
        m.extend_from_slice(EPOCH_CERT);
        m.push(VERSION);
        m.push(NETWORK_TESTNET);
        m.extend_from_slice(handle_id);
        m.extend_from_slice(&epoch.to_le_bytes());
        m.extend_from_slice(epoch_vk);
        m
    }

    /// Whether the certificate verifies, strictly, under the handle's `vk`.
    /// SPEC § 21.
    pub fn verify(&self, vk: &[u8; 32]) -> bool {
        VerifyingKey::from_bytes(&self.epoch_vk).is_ok()
            && VerifyingKey::from_bytes(vk).is_ok_and(|k| {
                k.verify_strict(
                    &Self::signed_message(&handle_id(vk), self.epoch, &self.epoch_vk),
                    &Signature::from_bytes(&self.sig),
                )
                .is_ok()
            })
    }

    /// `I2LEOSP_32(epoch) ‖ epoch_vk ‖ sig`. SPEC § 21.
    pub fn to_bytes(&self) -> [u8; CERT_LEN] {
        let mut out = [0u8; CERT_LEN];
        out[..4].copy_from_slice(&self.epoch.to_le_bytes());
        out[4..36].copy_from_slice(&self.epoch_vk);
        out[36..].copy_from_slice(&self.sig);
        out
    }

    /// Inverse of [`EpochCert::to_bytes`]. SPEC § 21.
    pub fn from_bytes(b: &[u8; CERT_LEN]) -> Self {
        EpochCert {
            epoch: u32::from_le_bytes(b[..4].try_into().expect("4 bytes")),
            epoch_vk: b[4..36].try_into().expect("32 bytes"),
            sig: b[36..].try_into().expect("64 bytes"),
        }
    }
}

/// What an operator publishes for one epoch of a handle: the certificate
/// and, once released, the epoch secret. SPEC § 21.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStatus {
    /// The certificate.
    pub cert: EpochCert,
    /// The epoch key's 32-byte Ed25519 seed, once released.
    pub released: Option<[u8; 32]>,
}

impl EpochStatus {
    /// Whether `secret` is the seed of the certified epoch key. SPEC § 21.
    pub fn secret_matches(cert: &EpochCert, secret: &[u8; 32]) -> bool {
        SigningKey::from_bytes(secret).verifying_key().to_bytes() == cert.epoch_vk
    }
}

/// The message an epoch key signs for an entry. SPEC § 21.
pub fn epoch_signed_message(handle_id: &[u8; 32], epoch: u32, e: &AddressEntry) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + 2 + 32 + 4 + PK_LEN + EK_LEN + 4);
    m.extend_from_slice(EPOCH_ENTRY);
    m.push(VERSION);
    m.push(NETWORK_TESTNET);
    m.extend_from_slice(handle_id);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&e.pk);
    m.extend_from_slice(&e.ek[..]);
    m.extend_from_slice(&e.expiry_hours.to_le_bytes());
    m
}

/// Signs an entry with an epoch key: the entry's epoch comes from its
/// expiry, so its expiry cannot exceed the epoch. `None` if `key` is not
/// for that epoch's certificate or the expiry is 0. SPEC § 21.
pub fn sign_epoch_entry(
    epoch_key: &SigningKey,
    cert: &EpochCert,
    handle_id: &[u8; 32],
    entry: AddressEntry,
) -> Option<SignedEntry> {
    if entry_epoch(entry.expiry_hours)? != cert.epoch
        || epoch_key.verifying_key().to_bytes() != cert.epoch_vk
    {
        return None;
    }
    let sig = epoch_key
        .sign(&epoch_signed_message(handle_id, cert.epoch, &entry))
        .to_bytes();
    Some(SignedEntry { entry, sig })
}

/// Why a sender rejects an epoch-signed entry. SPEC § 21.
#[derive(Debug, PartialEq, Eq)]
pub enum EpochError {
    /// A § 7 check failed (seal, expiry, `ek`).
    Entry(EntryError),
    /// The certificate is for another epoch than the entry's expiry says.
    WrongEpoch,
    /// The certificate does not verify under the handle.
    BadCert,
    /// The entry signature does not verify under the certified epoch key.
    Signature,
    /// The epoch's secret has been released: the entry proves nothing.
    Released,
}

impl std::fmt::Display for EpochError {
    /// Spec: none (diagnostics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EpochError::Entry(e) => e.fmt(f),
            EpochError::WrongEpoch => f.write_str("certificate is for another epoch"),
            EpochError::BadCert => f.write_str("epoch certificate does not verify"),
            EpochError::Signature => {
                f.write_str("entry signature does not verify under the epoch key")
            }
            EpochError::Released => f.write_str("the epoch's secret is released"),
        }
    }
}

impl std::error::Error for EpochError {}

/// Whether `entry`'s signature verifies under the certified epoch key.
/// This is the purely cryptographic check, true for genuine entries and for
/// anything forged with a released secret. SPEC § 21.
pub fn epoch_signature_valid(handle: &Handle, cert: &EpochCert, entry: &SignedEntry) -> bool {
    VerifyingKey::from_bytes(&cert.epoch_vk).is_ok_and(|k| {
        k.verify_strict(
            &epoch_signed_message(&handle.id(), cert.epoch, &entry.entry),
            &Signature::from_bytes(&entry.sig),
        )
        .is_ok()
    })
}

/// What a sender checks before using an epoch-signed entry. SPEC § 21:
///
/// 1. `now < expiry_hours` (so `now < end(e)`: verification is in-epoch);
/// 2. the certificate is for `e = epoch(expiry_hours − 1)` and verifies
///    under the handle's `vk`;
/// 3. the epoch's secret is not reported released;
/// 4. the entry signature verifies strictly under the certified key;
/// 5. `ek` passes the FIPS 203 modulus check.
pub fn verify_epoch_entry(
    handle: &Handle,
    entry: &SignedEntry,
    status: &EpochStatus,
    now_hours: u32,
) -> Result<(), EpochError> {
    if now_hours >= entry.entry.expiry_hours {
        return Err(EpochError::Entry(EntryError::Expired));
    }
    if entry_epoch(entry.entry.expiry_hours) != Some(status.cert.epoch) {
        return Err(EpochError::WrongEpoch);
    }
    if !status.cert.verify(&handle.vk) {
        return Err(EpochError::BadCert);
    }
    if status.released.is_some() {
        return Err(EpochError::Released);
    }
    if !epoch_signature_valid(handle, &status.cert, entry) {
        return Err(EpochError::Signature);
    }
    EncapsulationKey::<MlKem768>::new(&(*entry.entry.ek).into())
        .map_err(|_| EpochError::Entry(EntryError::BadKey))?;
    Ok(())
}

/// Opens a sealed entry with the handle's seal key, without verifying its
/// signature: the caller picks the handle-key (§ 7) or epoch (§ 21) check.
pub fn open_unverified(
    handle: &Handle,
    sealed: &[u8; SEALED_LEN],
) -> Result<SignedEntry, EntryError> {
    let plain = open_sealed(&handle.seal_key(), sealed).ok_or(EntryError::Unseal)?;
    Ok(SignedEntry::from_bytes(&plain))
}

impl IntroKeys {
    /// The epoch key for epoch `e`. Secret until released. SPEC § 21.
    pub fn epoch_key(&self, epoch: u32) -> SigningKey {
        let seed = Zeroizing::new(blake2b_256(
            EPOCH_KEY,
            &[&self.root()[..], &epoch.to_le_bytes()],
        ));
        SigningKey::from_bytes(&seed)
    }

    /// The certificate of epoch `e`'s key. SPEC § 21.
    pub fn epoch_cert(&self, epoch: u32) -> EpochCert {
        let epoch_vk = self.epoch_key(epoch).verifying_key().to_bytes();
        let sig = self
            .signing_key()
            .sign(&EpochCert::signed_message(
                &self.handle().id(),
                epoch,
                &epoch_vk,
            ))
            .to_bytes();
        EpochCert {
            epoch,
            epoch_vk,
            sig,
        }
    }

    /// The entry for index `i`, signed by the epoch key of the epoch its
    /// expiry falls in. `None` for `expiry_hours == 0`. SPEC § 21.
    pub fn epoch_signed_entry(&self, index: u32, expiry_hours: u32) -> Option<SignedEntry> {
        let e = entry_epoch(expiry_hours)?;
        let a = self.address(index);
        sign_epoch_entry(
            &self.epoch_key(e),
            &self.epoch_cert(e),
            &self.handle().id(),
            AddressEntry {
                pk: a.pk,
                ek: a.ek,
                expiry_hours,
            },
        )
    }

    /// The sealed epoch-signed entry for index `i`. SPEC § 21.
    pub fn sealed_epoch_entry(&self, index: u32, expiry_hours: u32) -> Option<[u8; SEALED_LEN]> {
        let e = self.epoch_signed_entry(index, expiry_hours)?;
        Some(seal(&self.handle().seal_key(), &e.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const E: u32 = 3000;

    fn in_epoch(e: u32, offset: u32) -> u32 {
        e * EPOCH_HOURS + offset
    }

    /// Epoch arithmetic: an entry's epoch is the one its last valid hour is
    /// in, so expiry never passes the epoch's end.
    #[test]
    fn epochs() {
        assert_eq!(epoch_of(in_epoch(E, 0)), E);
        assert_eq!(epoch_of(in_epoch(E, EPOCH_HOURS - 1)), E);
        assert_eq!(epoch_end(E), in_epoch(E + 1, 0));
        assert_eq!(entry_epoch(epoch_end(E)), Some(E));
        assert_eq!(entry_epoch(epoch_end(E) + 1), Some(E + 1));
        assert_eq!(entry_epoch(0), None);
        assert!(release_from(E) > epoch_end(E) + crate::params::MAX_SKEW_HOURS);
    }

    /// In-epoch, a sender accepts a genuine entry, and rejects a forged,
    /// mis-certified, released, expired or handle-key-mismatched one.
    #[test]
    fn verification_in_epoch() {
        let bob = IntroKeys::from_seed(&[4u8; 32]).unwrap();
        let mallory = IntroKeys::from_seed(&[5u8; 32]).unwrap();
        let h = bob.handle();
        let expiry = epoch_end(E);
        let now = in_epoch(E, 10);
        let st = EpochStatus {
            cert: bob.epoch_cert(E),
            released: None,
        };
        assert!(st.cert.verify(&h.vk));
        let sealed = bob.sealed_epoch_entry(2, expiry).unwrap();
        let e = open_unverified(&h, &sealed).unwrap();
        assert_eq!(e.entry.ek, bob.address(2).ek);
        assert_eq!(verify_epoch_entry(&h, &e, &st, now), Ok(()));
        // The handle-key check of § 7 does not accept it, and vice versa.
        assert_eq!(e.verify(&h, now), Err(EntryError::Signature));
        let plain = bob.signed_entry(2, expiry);
        assert_eq!(
            verify_epoch_entry(&h, &plain, &st, now),
            Err(EpochError::Signature)
        );
        // Mallory's certificate, or Mallory's epoch key under Bob's cert.
        let mst = EpochStatus {
            cert: mallory.epoch_cert(E),
            released: None,
        };
        assert_eq!(
            verify_epoch_entry(&h, &e, &mst, now),
            Err(EpochError::BadCert)
        );
        let me = mallory.epoch_signed_entry(2, expiry).unwrap();
        assert_eq!(
            verify_epoch_entry(&h, &me, &st, now),
            Err(EpochError::Signature)
        );
        // An entry expiring in the next epoch needs the next certificate.
        let next = bob.epoch_signed_entry(2, expiry + 1).unwrap();
        assert_eq!(
            verify_epoch_entry(&h, &next, &st, now),
            Err(EpochError::WrongEpoch)
        );
        let st_next = EpochStatus {
            cert: bob.epoch_cert(E + 1),
            released: None,
        };
        assert_eq!(verify_epoch_entry(&h, &next, &st_next, now), Ok(()));
        // Expired: at the epoch's end the entry is no longer usable.
        assert_eq!(
            verify_epoch_entry(&h, &e, &st, expiry),
            Err(EpochError::Entry(EntryError::Expired))
        );
        // Released.
        let rel = EpochStatus {
            cert: st.cert,
            released: Some(bob.epoch_key(E).to_bytes()),
        };
        assert!(EpochStatus::secret_matches(
            &rel.cert,
            &rel.released.unwrap()
        ));
        assert_eq!(
            verify_epoch_entry(&h, &e, &rel, now),
            Err(EpochError::Released)
        );
        // Signing refuses a key or cert for another epoch.
        let a = bob.address(0);
        let entry = AddressEntry {
            pk: a.pk,
            ek: a.ek,
            expiry_hours: expiry + 1,
        };
        assert!(sign_epoch_entry(&bob.epoch_key(E), &st.cert, &h.id(), entry).is_none());
    }

    /// After release, anyone can forge an entry for that epoch that
    /// verifies under the certified epoch key exactly like a genuine one,
    /// so an old entry no longer proves the address was Bob's. Senders
    /// still reject the forgery, because the epoch is over.
    #[test]
    fn forgery_after_release() {
        let bob = IntroKeys::from_seed(&[4u8; 32]).unwrap();
        let h = bob.handle();
        let cert = bob.epoch_cert(E);
        let released = bob.epoch_key(E).to_bytes();
        // Eve has only the handle, the public certificate and the released
        // secret. She makes up an address that was never Bob's.
        let eve = IntroKeys::from_seed(&[0xee; 32]).unwrap();
        let fake = eve.address(0);
        let forged = sign_epoch_entry(
            &SigningKey::from_bytes(&released),
            &cert,
            &h.id(),
            AddressEntry {
                pk: fake.pk,
                ek: fake.ek,
                expiry_hours: epoch_end(E),
            },
        )
        .unwrap();
        let genuine = bob.epoch_signed_entry(0, epoch_end(E)).unwrap();
        assert!(epoch_signature_valid(&h, &cert, &forged));
        assert!(epoch_signature_valid(&h, &cert, &genuine));
        // The forgery would have passed in-epoch, had the secret been out:
        // that is what makes old entries deniable.
        let unreleased = EpochStatus {
            cert,
            released: None,
        };
        assert_eq!(
            verify_epoch_entry(&h, &forged, &unreleased, in_epoch(E, 1)),
            Ok(())
        );
        // At release time a sender rejects it on both counts.
        let status = EpochStatus {
            cert,
            released: Some(released),
        };
        assert_eq!(
            verify_epoch_entry(&h, &forged, &status, release_from(E)),
            Err(EpochError::Entry(EntryError::Expired))
        );
        assert_eq!(
            verify_epoch_entry(&h, &forged, &status, in_epoch(E, 1)),
            Err(EpochError::Released)
        );
    }

    /// Certificates round-trip and bind the epoch and key.
    #[test]
    fn cert_encoding() {
        let bob = IntroKeys::from_seed(&[4u8; 32]).unwrap();
        let c = bob.epoch_cert(E);
        assert_eq!(EpochCert::from_bytes(&c.to_bytes()), c);
        let mut b = c;
        b.epoch += 1;
        assert!(!b.verify(&bob.handle().vk));
        let mut b = c;
        b.epoch_vk = bob.epoch_key(E + 1).verifying_key().to_bytes();
        assert!(!b.verify(&bob.handle().vk));
    }
}
