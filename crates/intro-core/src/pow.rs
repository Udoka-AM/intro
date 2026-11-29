//! Fetch proof of work. SPEC § Denial of service.
//!
//! `BLAKE2b-256("TachyonIntro_PoW", server_id ‖ handle_id ‖ I2LEOSP_32(hour) ‖ I2LEOSP_64(nonce))`
//! must start with `bits` zero bits. Binding `server_id` stops a solution
//! from being spent at another operator; binding `hour` bounds how long the
//! server must remember used nonces.

use crate::hash::blake2b_256;
use crate::params::personalization as p;

/// The proof-of-work hash. SPEC § Denial of service.
pub fn pow_hash(server_id: &[u8; 32], handle_id: &[u8; 32], hour: u32, nonce: u64) -> [u8; 32] {
    blake2b_256(
        p::POW,
        &[
            server_id,
            handle_id,
            &hour.to_le_bytes(),
            &nonce.to_le_bytes(),
        ],
    )
}

/// Leading zero bits of `h`, most significant bit of byte 0 first.
pub fn leading_zero_bits(h: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// Whether `nonce` is a valid solution. SPEC § Denial of service.
pub fn check(server_id: &[u8; 32], handle_id: &[u8; 32], hour: u32, nonce: u64, bits: u32) -> bool {
    leading_zero_bits(&pow_hash(server_id, handle_id, hour, nonce)) >= bits
}

/// Searches for a solution from `start` upward. Senders pick a random
/// `start`, so their nonces do not collide (a server refuses a nonce it has
/// already seen). SPEC § Denial of service.
pub fn solve(server_id: &[u8; 32], handle_id: &[u8; 32], hour: u32, bits: u32, start: u64) -> u64 {
    let mut n = start;
    while !check(server_id, handle_id, hour, n, bits) {
        n = n.wrapping_add(1);
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A solution checks; it is bound to the server, handle and hour.
    #[test]
    fn solve_and_bind() {
        let (s, h) = ([1u8; 32], [2u8; 32]);
        let n = solve(&s, &h, 100, 10, 0);
        assert!(check(&s, &h, 100, n, 10));
        let mut x = [0u8; 32];
        x[1] = 0x10;
        assert_eq!(leading_zero_bits(&x), 11);
        assert_eq!(leading_zero_bits(&[0u8; 32]), 256);
        let others = [
            check(&[9u8; 32], &h, 100, n, 10),
            check(&s, &[9u8; 32], 100, n, 10),
            check(&s, &h, 101, n, 10),
        ];
        // Each fails except with probability 2^-10.
        assert!(others.iter().filter(|x| **x).count() <= 1);
    }
}
