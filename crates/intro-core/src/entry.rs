//! Batch entries: signing under the handle key, and sealing. SPEC § Batch
//! entries, § Sealing.
//!
//! ```text
//! msg    = "TachyonIntro_Ent" ‖ version ‖ network ‖ handle_id ‖ pk ‖ ek ‖ I2LEOSP_32(expiry_hours)
//! sig    = Ed25519.Sign(handle_sk, msg)                      (verified strictly)
//! entry  = pk ‖ ek ‖ I2LEOSP_32(expiry_hours) ‖ sig           (1284 bytes)
//! K_seal = BLAKE2b-256("TachyonIntroSKey", seal_secret)
//! nonce  = BLAKE2b-256("TachyonIntroNonc", K_seal ‖ entry)[..12]
//! sealed = nonce ‖ ChaCha20Poly1305(K_seal, nonce, entry)     (1312 bytes)
//! ```
//!
//! The signature and the seal never appear on chain. Needs human crypto
//! review.

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ml_kem::{EncapsulationKey, MlKem768};

use crate::handle::{handle_id, Handle};
use crate::hash::blake2b_256;
use crate::params::{
    personalization as p, EK_LEN, ENTRY_LEN, NETWORK_TESTNET, NONCE_LEN, PK_LEN, SEALED_LEN,
    SIG_LEN, TAG_LEN, VERSION,
};

/// An unsigned address entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressEntry {
    /// Payment key `pk`.
    pub pk: [u8; PK_LEN],
    /// ML-KEM-768 encapsulation key `ek`.
    pub ek: Box<[u8; EK_LEN]>,
    /// The hour (since the Unix epoch) from which senders must not use it.
    pub expiry_hours: u32,
}

/// An entry with its handle signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedEntry {
    /// The address and expiry.
    pub entry: AddressEntry,
    /// Ed25519 signature over [`signed_message`].
    pub sig: [u8; SIG_LEN],
}

/// Why a sender rejects an entry.
#[derive(Debug, PartialEq, Eq)]
pub enum EntryError {
    /// The sealed blob does not open under the handle's seal key.
    Unseal,
    /// The signature does not verify under the handle's `vk` for this
    /// `handle_id`.
    Signature,
    /// The entry has expired.
    Expired,
    /// `ek` is not a valid ML-KEM-768 encapsulation key.
    BadKey,
}

impl std::fmt::Display for EntryError {
    /// Spec: none (diagnostics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            EntryError::Unseal => "entry does not open under the handle's seal key",
            EntryError::Signature => "entry signature does not verify under the handle",
            EntryError::Expired => "entry has expired",
            EntryError::BadKey => "entry ek is not a valid ML-KEM-768 key",
        })
    }
}

impl std::error::Error for EntryError {}

/// The message the handle key signs. SPEC § Batch entries.
pub fn signed_message(handle_id: &[u8; 32], e: &AddressEntry) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + 2 + 32 + PK_LEN + EK_LEN + 4);
    m.extend_from_slice(p::ENTRY_SIG);
    m.push(VERSION);
    m.push(NETWORK_TESTNET);
    m.extend_from_slice(handle_id);
    m.extend_from_slice(&e.pk);
    m.extend_from_slice(&e.ek[..]);
    m.extend_from_slice(&e.expiry_hours.to_le_bytes());
    m
}

impl SignedEntry {
    /// Signs `entry` for `handle_id`. SPEC § Batch entries.
    pub fn sign(key: &SigningKey, handle_id: &[u8; 32], entry: AddressEntry) -> Self {
        let sig = key.sign(&signed_message(handle_id, &entry)).to_bytes();
        SignedEntry { entry, sig }
    }

    /// What a sender checks before using an address: the signature under
    /// the handle (strict Ed25519), expiry, and that `ek` passes FIPS 203's
    /// encapsulation-key check. SPEC § Fetch.
    pub fn verify(&self, handle: &Handle, now_hours: u32) -> Result<(), EntryError> {
        let vk = VerifyingKey::from_bytes(&handle.vk).map_err(|_| EntryError::Signature)?;
        vk.verify_strict(
            &signed_message(&handle_id(&handle.vk), &self.entry),
            &Signature::from_bytes(&self.sig),
        )
        .map_err(|_| EntryError::Signature)?;
        if now_hours >= self.entry.expiry_hours {
            return Err(EntryError::Expired);
        }
        EncapsulationKey::<MlKem768>::new(&(*self.entry.ek).into())
            .map_err(|_| EntryError::BadKey)?;
        Ok(())
    }

    /// `pk ‖ ek ‖ expiry ‖ sig`. SPEC § Batch entries.
    pub fn to_bytes(&self) -> [u8; ENTRY_LEN] {
        let mut out = [0u8; ENTRY_LEN];
        out[..PK_LEN].copy_from_slice(&self.entry.pk);
        out[PK_LEN..PK_LEN + EK_LEN].copy_from_slice(&self.entry.ek[..]);
        out[PK_LEN + EK_LEN..PK_LEN + EK_LEN + 4]
            .copy_from_slice(&self.entry.expiry_hours.to_le_bytes());
        out[PK_LEN + EK_LEN + 4..].copy_from_slice(&self.sig);
        out
    }

    /// Inverse of [`SignedEntry::to_bytes`]. SPEC § Batch entries.
    pub fn from_bytes(b: &[u8; ENTRY_LEN]) -> Self {
        let mut pk = [0u8; PK_LEN];
        pk.copy_from_slice(&b[..PK_LEN]);
        let mut ek = Box::new([0u8; EK_LEN]);
        ek.copy_from_slice(&b[PK_LEN..PK_LEN + EK_LEN]);
        let mut exp = [0u8; 4];
        exp.copy_from_slice(&b[PK_LEN + EK_LEN..PK_LEN + EK_LEN + 4]);
        let mut sig = [0u8; SIG_LEN];
        sig.copy_from_slice(&b[PK_LEN + EK_LEN + 4..]);
        SignedEntry {
            entry: AddressEntry {
                pk,
                ek,
                expiry_hours: u32::from_le_bytes(exp),
            },
            sig,
        }
    }

    /// Opens a sealed entry with the handle's seal key and verifies it.
    /// SPEC § Fetch.
    pub fn open(
        handle: &Handle,
        sealed: &[u8; SEALED_LEN],
        now_hours: u32,
    ) -> Result<Self, EntryError> {
        let plain = open_sealed(&handle.seal_key(), sealed).ok_or(EntryError::Unseal)?;
        let e = SignedEntry::from_bytes(&plain);
        e.verify(handle, now_hours)?;
        Ok(e)
    }
}

/// Seals an entry. The nonce is synthetic (derived from the key and the
/// plaintext), so re-sealing the same entry gives the same bytes and two
/// different entries never share a nonce in practice. SPEC § Sealing.
pub fn seal(seal_key: &[u8; 32], entry: &[u8; ENTRY_LEN]) -> [u8; SEALED_LEN] {
    let h = blake2b_256(p::NONCE, &[seal_key, entry]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&h[..NONCE_LEN]);
    let mut out = [0u8; SEALED_LEN];
    out[..NONCE_LEN].copy_from_slice(&nonce);
    let (body, tag_out) = out[NONCE_LEN..].split_at_mut(ENTRY_LEN);
    body.copy_from_slice(entry);
    let tag = ChaCha20Poly1305::new(seal_key.into())
        .encrypt_inout_detached(&Nonce::from(nonce), &[], body.into())
        .expect("entry length is within the AEAD limit");
    tag_out.copy_from_slice(&tag);
    out
}

/// Opens a sealed entry; `None` if the tag does not verify. SPEC § Sealing.
pub fn open_sealed(seal_key: &[u8; 32], sealed: &[u8; SEALED_LEN]) -> Option<[u8; ENTRY_LEN]> {
    let mut body = [0u8; ENTRY_LEN];
    body.copy_from_slice(&sealed[NONCE_LEN..NONCE_LEN + ENTRY_LEN]);
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&sealed[NONCE_LEN + ENTRY_LEN..]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&sealed[..NONCE_LEN]);
    ChaCha20Poly1305::new(seal_key.into())
        .decrypt_inout_detached(
            &Nonce::from(nonce),
            &[],
            (&mut body[..]).into(),
            &Tag::from(tag),
        )
        .ok()?;
    Some(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IntroKeys;

    const NOW: u32 = 500_000;

    /// A sender accepts a genuine entry and rejects every kind of forgery:
    /// another key, another handle, a tampered `ek` or `pk`, a bad seal,
    /// expiry.
    #[test]
    fn authenticity() {
        let bob = IntroKeys::from_seed(&[1u8; 32]).unwrap();
        let mallory = IntroKeys::from_seed(&[2u8; 32]).unwrap();
        let h = bob.handle();
        let sealed = bob.sealed_entry(0, NOW + 24);
        let e = SignedEntry::open(&h, &sealed, NOW).unwrap();
        assert_eq!(e.entry.ek, bob.address(0).ek);

        // Mallory's own valid entry, sealed for Bob's handle: wrong signer.
        let forged = seal(&h.seal_key(), &mallory.signed_entry(0, NOW + 24).to_bytes());
        assert_eq!(
            SignedEntry::open(&h, &forged, NOW),
            Err(EntryError::Signature)
        );
        // Bob's entry sealed for Mallory's handle: the seal opens, but the
        // signature binds Bob's handle_id and key.
        let m = mallory.handle();
        let moved = seal(&m.seal_key(), &bob.signed_entry(0, NOW + 24).to_bytes());
        assert_eq!(
            SignedEntry::open(&m, &moved, NOW),
            Err(EntryError::Signature)
        );
        // Tampering with ek, pk or expiry under a valid seal.
        for at in [0usize, PK_LEN + 5, PK_LEN + EK_LEN] {
            let mut plain = bob.signed_entry(0, NOW + 24).to_bytes();
            plain[at] ^= 1;
            let s = seal(&h.seal_key(), &plain);
            assert_eq!(SignedEntry::open(&h, &s, NOW), Err(EntryError::Signature));
        }
        // A flipped ciphertext bit, or the wrong seal key.
        let mut bad = sealed;
        bad[NONCE_LEN + 10] ^= 1;
        assert_eq!(SignedEntry::open(&h, &bad, NOW), Err(EntryError::Unseal));
        let mut wrong = h.clone();
        wrong.seal_secret[0] ^= 1;
        assert_eq!(
            SignedEntry::open(&wrong, &sealed, NOW),
            Err(EntryError::Unseal)
        );
        // Expired.
        assert_eq!(
            SignedEntry::open(&h, &sealed, NOW + 24),
            Err(EntryError::Expired)
        );
    }

    /// Sealing is deterministic, and entries round-trip.
    #[test]
    fn seal_round_trip() {
        let bob = IntroKeys::from_seed(&[1u8; 32]).unwrap();
        let e = bob.signed_entry(4, NOW);
        assert_eq!(SignedEntry::from_bytes(&e.to_bytes()), e);
        let k = bob.handle().seal_key();
        assert_eq!(seal(&k, &e.to_bytes()), seal(&k, &e.to_bytes()));
        assert_eq!(
            open_sealed(&k, &seal(&k, &e.to_bytes())).unwrap(),
            e.to_bytes()
        );
        assert_ne!(
            bob.sealed_entry(4, NOW)[..NONCE_LEN],
            bob.sealed_entry(5, NOW)[..NONCE_LEN]
        );
    }
}
