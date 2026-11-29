//! The recipient's public handle. SPEC § Handles.
//!
//! A handle is the long-term Ed25519 verification key `vk` plus a 32-byte
//! seal secret. Senders get it the way they would get any contact (a
//! website, a QR code, a profile). Operators see only
//! `handle_id = BLAKE2b-256("TachyonIntro_Hid", vk)` and `vk`, never the
//! seal secret, so they store and serve entries they cannot read.

use ed25519_dalek::VerifyingKey;
use zeroize::Zeroizing;

use crate::hash::blake2b_256;
use crate::params::personalization as p;

/// Prefix of the text encoding (`v0`, testnet).
pub const HANDLE_PREFIX: &str = "tintro0test:";

/// A recipient handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handle {
    /// Long-term Ed25519 verification key.
    pub vk: [u8; 32],
    /// Secret from which the seal key is derived; known to senders, not to
    /// operators (unless the handle is public, SPEC § Privacy).
    pub seal_secret: [u8; 32],
}

/// Why a handle string was rejected.
#[derive(Debug, PartialEq, Eq)]
pub enum HandleError {
    /// Wrong prefix (not a v0 testnet handle).
    Prefix,
    /// Not 128 hex characters after the prefix.
    Encoding,
    /// `vk` is not a valid Ed25519 point.
    BadKey,
}

impl std::fmt::Display for HandleError {
    /// Spec: none (diagnostics).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HandleError::Prefix => "not a v0 testnet handle (expected tintro0test:)",
            HandleError::Encoding => "handle must be 128 hex characters after the prefix",
            HandleError::BadKey => "handle verification key is not a valid Ed25519 key",
        })
    }
}

impl std::error::Error for HandleError {}

/// `handle_id = BLAKE2b-256("TachyonIntro_Hid", vk)`. SPEC § Handles.
pub fn handle_id(vk: &[u8; 32]) -> [u8; 32] {
    blake2b_256(p::HANDLE_ID, &[vk])
}

impl Handle {
    /// The handle's identifier at operators. SPEC § Handles.
    pub fn id(&self) -> [u8; 32] {
        handle_id(&self.vk)
    }

    /// The key entries are sealed under:
    /// `BLAKE2b-256("TachyonIntroSKey", seal_secret)`. SPEC § Sealing.
    pub fn seal_key(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake2b_256(p::SEAL_KEY, &[&self.seal_secret]))
    }

    /// `tintro0test:` followed by `hex(vk ‖ seal_secret)`. SPEC § Handles.
    pub fn encode(&self) -> String {
        format!(
            "{HANDLE_PREFIX}{}{}",
            hex::encode(self.vk),
            hex::encode(self.seal_secret)
        )
    }

    /// Parses [`Handle::encode`]'s output and checks `vk`. SPEC § Handles.
    pub fn parse(s: &str) -> Result<Self, HandleError> {
        let rest = s
            .trim()
            .strip_prefix(HANDLE_PREFIX)
            .ok_or(HandleError::Prefix)?;
        let bytes = hex::decode(rest).map_err(|_| HandleError::Encoding)?;
        let bytes: [u8; 64] = bytes.try_into().map_err(|_| HandleError::Encoding)?;
        let mut vk = [0u8; 32];
        let mut seal_secret = [0u8; 32];
        vk.copy_from_slice(&bytes[..32]);
        seal_secret.copy_from_slice(&bytes[32..]);
        VerifyingKey::from_bytes(&vk).map_err(|_| HandleError::BadKey)?;
        Ok(Handle { vk, seal_secret })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IntroKeys;

    /// Round trip, and rejection of other prefixes, lengths and bad keys.
    #[test]
    fn encoding() {
        let h = IntroKeys::from_seed(&[1u8; 32]).unwrap().handle();
        let s = h.encode();
        assert_eq!(Handle::parse(&s).unwrap(), h);
        assert_eq!(
            Handle::parse(&s.replace("tintro0test:", "tintro0main:")),
            Err(HandleError::Prefix)
        );
        assert_eq!(Handle::parse(&s[..s.len() - 2]), Err(HandleError::Encoding));
        // Some small y values are not on the curve.
        let mut bad = h.clone();
        bad.vk = (2u8..=255)
            .map(|y| {
                let mut k = [0u8; 32];
                k[0] = y;
                k
            })
            .find(|k| VerifyingKey::from_bytes(k).is_err())
            .unwrap();
        assert_eq!(Handle::parse(&bad.encode()), Err(HandleError::BadKey));
    }
}
