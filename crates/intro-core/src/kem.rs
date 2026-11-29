//! The sender's first contact, for tests and simulation: encapsulate to the
//! fetched `ek` and compute `tag_0`. The payment protocol owns the real
//! first-contact transaction (Tachyon book, "Note Discovery"); this module
//! exists so the prototype can check recovery end to end.

use ml_kem::{Decapsulate, Encapsulate, EncapsulationKey, MlKem768};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::derive::{tag0, IntroKeys};
use crate::params::{CT_LEN, EK_LEN};

/// What a sender publishes at first contact (`tag_0`, KEM ciphertext `c`)
/// and the shared secret `K` it keeps.
pub struct FirstContactOut {
    /// `tag_0 = H(ek)`.
    pub tag0: [u8; 32],
    /// ML-KEM-768 ciphertext `c`.
    pub c: Box<[u8; CT_LEN]>,
    /// Shared secret `K`.
    pub shared_secret: Zeroizing<[u8; 32]>,
}

/// `KEM.Encaps(ek)` plus `tag_0`; `None` if `ek` is invalid.
pub fn first_contact<R: CryptoRng + ?Sized>(
    ek: &[u8; EK_LEN],
    rng: &mut R,
) -> Option<FirstContactOut> {
    let key = EncapsulationKey::<MlKem768>::new(&(*ek).into()).ok()?;
    let (c, k) = key.encapsulate_with_rng(rng);
    let mut ct = Box::new([0u8; CT_LEN]);
    ct.copy_from_slice(c.as_slice());
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(k.as_slice());
    Some(FirstContactOut {
        tag0: tag0(ek),
        c: ct,
        shared_secret: ss,
    })
}

/// `KEM.Decaps(dk_index, c)`: the recipient's side. ML-KEM rejects
/// implicitly, so a wrong `c` gives an unrelated `K`; the memo's AEAD (the
/// payment protocol's) is what detects it.
pub fn decapsulate(keys: &IntroKeys, index: u32, c: &[u8; CT_LEN]) -> Zeroizing<[u8; 32]> {
    let k = keys.decapsulation_key(index).decapsulate(&(*c).into());
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(k.as_slice());
    ss
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    /// The recipient recovers the sender's `K` from the seed alone.
    #[test]
    fn shared_secret_agrees() {
        let bob = IntroKeys::from_seed(&[4u8; 32]).unwrap();
        let mut rng = StdRng::seed_from_u64(1);
        let fc = first_contact(&bob.address(9).ek, &mut rng).unwrap();
        assert_eq!(fc.tag0, tag0(&bob.address(9).ek));
        assert_eq!(*decapsulate(&bob, 9, &fc.c), *fc.shared_secret);
        assert_ne!(*decapsulate(&bob, 8, &fc.c), *fc.shared_secret);
    }
}
