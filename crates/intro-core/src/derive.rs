//! Deterministic address derivation from the wallet seed. SPEC § Address
//! derivation.
//!
//! ```text
//! root        = BLAKE2b-512("TachyonIntroRoot", seed)
//! (d ‖ z)_i   = BLAKE2b-512("TachyonIntro_Ek_", root ‖ I2LEOSP_32(i))
//! (ek_i, dk_i) = ML-KEM-768.KeyGen_internal(d_i, z_i)          (FIPS 203)
//! pk_i        = BLAKE2b-256("TachyonIntro_Pk_", root ‖ I2LEOSP_32(i))  (placeholder)
//! handle key  = Ed25519 key from BLAKE2b-256("TachyonIntro_Hdl", root)
//! seal secret = BLAKE2b-256("TachyonIntroSeal", root)
//! ```
//!
//! Index-based and deterministic, so a wallet restored from the seed can
//! recompute every address it may have handed out (SPEC § Recovery). Needs
//! human crypto review.

use ed25519_dalek::SigningKey;
use ml_kem::{DecapsulationKey, KeyExport, MlKem768, Seed};
use zeroize::Zeroizing;

use crate::entry::{seal, AddressEntry, SignedEntry};
use crate::handle::Handle;
use crate::hash::{blake2b_256, blake2b_512};
use crate::params::{personalization as p, EK_LEN, PK_LEN, SEALED_LEN};

/// A seed outside the accepted length range.
#[derive(Debug, PartialEq, Eq)]
pub struct SeedError;

impl std::fmt::Display for SeedError {
    /// Spec: none (diagnostics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("seed must be 32 to 252 bytes (as in ZIP 32)")
    }
}

impl std::error::Error for SeedError {}

/// One derived payment address `addr = (pk, ek)` and its index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// The HD index `idx_ek`.
    pub index: u32,
    /// Payment key `pk` (placeholder derivation, SPEC § Address derivation).
    pub pk: [u8; PK_LEN],
    /// ML-KEM-768 encapsulation key `ek`.
    pub ek: Box<[u8; EK_LEN]>,
}

/// The recipient's introduction-service keys, all derived from the seed.
pub struct IntroKeys {
    root: Zeroizing<[u8; 64]>,
    handle_key: SigningKey,
    seal_secret: Zeroizing<[u8; 32]>,
    handle_index: u32,
}

impl IntroKeys {
    /// Derives the keys from a wallet seed (32 to 252 bytes, as ZIP 32
    /// allows). SPEC § Address derivation.
    pub fn from_seed(seed: &[u8]) -> Result<Self, SeedError> {
        Self::from_seed_at(seed, 0)
    }

    /// The keys of handle `handle_index` (SPEC § 22, Handle rotation).
    /// Handle 0 is [`IntroKeys::from_seed`]; handle `h ≥ 1` replaces `root`
    /// with `BLAKE2b-512("TachyonIntroHRot", root ‖ I2LEOSP_32(h))`, so it
    /// has its own handle key, seal secret and address indices.
    pub fn from_seed_at(seed: &[u8], handle_index: u32) -> Result<Self, SeedError> {
        if !(32..=252).contains(&seed.len()) {
            return Err(SeedError);
        }
        let mut root = Zeroizing::new(blake2b_512(p::ROOT, &[seed]));
        if handle_index != 0 {
            root = Zeroizing::new(blake2b_512(
                crate::rotation::HANDLE_ROTATE,
                &[&root[..], &handle_index.to_le_bytes()],
            ));
        }
        let hk = Zeroizing::new(blake2b_256(p::HANDLE_KEY, &[&root[..]]));
        let seal_secret = Zeroizing::new(blake2b_256(p::SEAL_SECRET, &[&root[..]]));
        Ok(IntroKeys {
            handle_key: SigningKey::from_bytes(&hk),
            root,
            seal_secret,
            handle_index,
        })
    }

    /// Which handle these keys belong to (0 unless rotated). SPEC § 22.
    pub fn handle_index(&self) -> u32 {
        self.handle_index
    }

    /// This handle's `root`, for the optional modes' derivations (split
    /// masks, epoch keys). Secret.
    pub(crate) fn root(&self) -> &[u8; 64] {
        &self.root
    }

    /// The public handle: verification key and seal secret.
    /// SPEC § Handles.
    pub fn handle(&self) -> Handle {
        Handle {
            vk: self.handle_key.verifying_key().to_bytes(),
            seal_secret: *self.seal_secret,
        }
    }

    /// The handle signing key. SPEC § Handles.
    pub fn signing_key(&self) -> &SigningKey {
        &self.handle_key
    }

    /// The FIPS 203 seed `d ‖ z` for index `i`. Secret.
    /// SPEC § Address derivation.
    pub fn kem_seed(&self, index: u32) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(blake2b_512(
            p::EK_SEED,
            &[&self.root[..], &index.to_le_bytes()],
        ))
    }

    /// The decapsulation key `dk_i` (`KeyGen_internal(d, z)`).
    /// SPEC § Address derivation.
    pub fn decapsulation_key(&self, index: u32) -> DecapsulationKey<MlKem768> {
        let s = Zeroizing::new(Seed::from(*self.kem_seed(index)));
        DecapsulationKey::<MlKem768>::from_seed(*s)
    }

    /// The placeholder payment key `pk_i`. SPEC § Address derivation.
    pub fn payment_key(&self, index: u32) -> [u8; PK_LEN] {
        blake2b_256(p::PK_PLACEHOLDER, &[&self.root[..], &index.to_le_bytes()])
    }

    /// The address at index `i`. SPEC § Address derivation.
    pub fn address(&self, index: u32) -> Address {
        let ek = self.decapsulation_key(index).encapsulation_key().to_bytes();
        let mut out = Box::new([0u8; EK_LEN]);
        out.copy_from_slice(ek.as_slice());
        Address {
            index,
            pk: self.payment_key(index),
            ek: out,
        }
    }

    /// The signed entry for index `i`, valid until `expiry_hours`.
    /// SPEC § Batch entries.
    pub fn signed_entry(&self, index: u32, expiry_hours: u32) -> SignedEntry {
        let a = self.address(index);
        SignedEntry::sign(
            &self.handle_key,
            &self.handle().id(),
            AddressEntry {
                pk: a.pk,
                ek: a.ek,
                expiry_hours,
            },
        )
    }

    /// The sealed entry for index `i`, as uploaded. SPEC § Sealing.
    pub fn sealed_entry(&self, index: u32, expiry_hours: u32) -> [u8; SEALED_LEN] {
        seal(
            &self.handle().seal_key(),
            &self.signed_entry(index, expiry_hours).to_bytes(),
        )
    }
}

/// The first-contact tag `tag_0 = H(ek)`, under which the sender's opening
/// transaction appears in the first-contact memo DB (Tachyon book, "Note
/// Discovery"). `H` is BLAKE2b-256 with a placeholder personalization.
/// SPEC § Recovery.
pub fn tag0(ek: &[u8; EK_LEN]) -> [u8; 32] {
    blake2b_256(p::TAG0, &[ek])
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];

    /// Deterministic: the same seed gives the same keys and addresses;
    /// indices and seeds give distinct ones.
    #[test]
    fn deterministic_and_distinct() {
        let a = IntroKeys::from_seed(&SEED).unwrap();
        let b = IntroKeys::from_seed(&SEED).unwrap();
        assert_eq!(a.address(3), b.address(3));
        assert_eq!(a.handle(), b.handle());
        assert_ne!(a.address(3).ek, a.address(4).ek);
        assert_ne!(a.address(3).pk, a.address(4).pk);
        let c = IntroKeys::from_seed(&[8u8; 32]).unwrap();
        assert_ne!(a.address(3).ek, c.address(3).ek);
        assert_ne!(a.handle().vk, c.handle().vk);
        assert_ne!(tag0(&a.address(0).ek), tag0(&a.address(1).ek));
    }

    /// ZIP 32 seed lengths only.
    #[test]
    fn seed_length() {
        assert!(IntroKeys::from_seed(&[0u8; 31]).is_err());
        assert!(IntroKeys::from_seed(&[0u8; 253]).is_err());
        assert!(IntroKeys::from_seed(&[0u8; 64]).is_ok());
    }

    /// The derivation is `KeyGen_internal(d, z)` with `d ‖ z` from the
    /// documented hash, so another implementation can reproduce `ek`.
    #[test]
    fn kem_seed_is_documented_hash() {
        let k = IntroKeys::from_seed(&SEED).unwrap();
        let root = blake2b_512(p::ROOT, &[&SEED]);
        let expected = blake2b_512(p::EK_SEED, &[&root, &5u32.to_le_bytes()]);
        assert_eq!(*k.kem_seed(5), expected);
        let dk = DecapsulationKey::<MlKem768>::from_seed(Seed::from(expected));
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            &k.address(5).ek[..]
        );
    }
}
