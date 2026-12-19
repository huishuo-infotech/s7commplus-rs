//! Multiplication in `GF(2)[x]` modulo `x^128 + x^32 + x^15 + x^2 + 1` for V1 SessionKey blobs.
//!
//! Adapted from the MIT-licensed `s7commplus-rust` / `bonk-dev/HarpoS7` protocol implementation.

const REDUCTION: u128 = (1 << 32) | (1 << 15) | (1 << 2) | 1;

/// Compute `a * b` in `GF(2)[x]` modulo `x^128 + x^32 + x^15 + x^2 + 1`.
pub fn multiply(mut a: u128, mut b: u128) -> u128 {
    let mut product = 0u128;
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        b >>= 1;
        let carry = a >> 127;
        a <<= 1;
        if carry == 1 {
            a ^= REDUCTION;
        }
    }
    product
}
