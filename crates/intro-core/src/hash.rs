//! BLAKE2b with personalization. SPEC § Parameters.

/// `BLAKE2b-256(personalization, parts[0] ‖ parts[1] ‖ …)`.
pub fn blake2b_256(personalization: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut s = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personalization)
        .to_state();
    for p in parts {
        s.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(s.finalize().as_bytes());
    out
}

/// `BLAKE2b-512(personalization, parts[0] ‖ parts[1] ‖ …)`.
pub fn blake2b_512(personalization: &[u8; 16], parts: &[&[u8]]) -> [u8; 64] {
    let mut s = blake2b_simd::Params::new()
        .hash_length(64)
        .personal(personalization)
        .to_state();
    for p in parts {
        s.update(p);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(s.finalize().as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parts are concatenated; the personalization separates domains.
    #[test]
    fn concatenation_and_separation() {
        assert_eq!(
            blake2b_256(b"TachyonIntroTest", &[b"ab", b"c"]),
            blake2b_256(b"TachyonIntroTest", &[b"abc"])
        );
        assert_ne!(
            blake2b_256(b"TachyonIntroTest", &[b"abc"]),
            blake2b_256(b"TachyonIntroTesu", &[b"abc"])
        );
        let reference = blake2b_simd::Params::new()
            .hash_length(64)
            .personal(b"TachyonIntroTest")
            .hash(b"abc");
        assert_eq!(
            &blake2b_512(b"TachyonIntroTest", &[b"abc"])[..],
            reference.as_bytes()
        );
    }
}
