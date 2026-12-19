//! X-only Montgomery ladder on `y^2 = x^3 - x + B` over `GF(2^160 - 47)` for S7-1200/1500
//! V1 SessionKey ECDH (families `00` and `01`).
//!
//! Adapted from the MIT-licensed `s7commplus-rust` / `bonk-dev/HarpoS7` implementation,
//! using `num-bigint-dig` (already locked in workspace) for zero extra crate dependencies.

use num_bigint_dig::{BigInt, Sign};
use num_traits::{One, Zero};

const B_HEX: &[u8] = b"fdec56a0f1a148a7ca6f04463a24f5f56c3f3a4f";
const GENERATOR_X_HEX: &[u8] = b"7d2ed8e2846e58d74a7a613285471707a39d0c8e";
const SCALAR_MASK_HEX: &[u8] = b"f8e62e8673b79ca477a1d36333b1c0de6c706448";

fn constant(hex: &[u8]) -> BigInt {
    BigInt::parse_bytes(hex, 16).expect("valid curve constant hex")
}

fn field_prime() -> BigInt {
    (BigInt::one() << 160usize) - BigInt::from(47u32)
}

fn reduce(value: &BigInt, p: &BigInt) -> BigInt {
    let r = value % p;
    if r.sign() == Sign::Minus {
        r + p
    } else {
        r
    }
}

fn double(x: &BigInt, z: &BigInt, b: &BigInt, p: &BigInt) -> (BigInt, BigInt) {
    let xx = reduce(&(x * x), p);
    let zz = reduce(&(z * z), p);
    let s = &xx + &zz;
    let num = &s * &s - BigInt::from(8u32) * b * x * z * &zz;
    let den = BigInt::from(4u32) * z * (x * &xx - x * &zz + b * z * &zz);
    (num, den)
}

fn add(
    x1: &BigInt,
    z1: &BigInt,
    x2: &BigInt,
    z2: &BigInt,
    difference: &BigInt,
    b: &BigInt,
) -> (BigInt, BigInt) {
    let cross = x1 * z2 - x2 * z1;
    let zz = z1 * z2;
    let num = BigInt::from(2u32) * (x1 * z2 + x2 * z1) * (x1 * x2 - &zz)
        + BigInt::from(4u32) * b * &zz * &zz
        - difference * &cross * &cross;
    let den = &cross * &cross;
    (num, den)
}

/// Affine `x(scalar * Q)` for a point `Q` with x-coordinate `x`, or all-zero for infinity
/// (both encoded as 20-byte little-endian values).
pub fn x_multiply(scalar: &[u8; 20], x: &[u8; 20]) -> [u8; 20] {
    let p = field_prime();
    let b = constant(B_HEX);
    let scalar_int = BigInt::from_bytes_le(Sign::Plus, scalar);
    let x_int = reduce(&BigInt::from_bytes_le(Sign::Plus, x), &p);
    let mut low = (BigInt::one(), BigInt::zero());
    let mut high = (x_int.clone(), BigInt::one());

    let bits = scalar_int.bits();
    for bit_idx in (0..bits).rev() {
        let byte_idx = bit_idx / 8;
        let bit_set = ((scalar[byte_idx] >> (bit_idx % 8)) & 1) == 1;
        let total = add(&low.0, &low.1, &high.0, &high.1, &x_int, &b);
        if bit_set {
            low = total;
            high = double(&high.0, &high.1, &b, &p);
        } else {
            high = total;
            low = double(&low.0, &low.1, &b, &p);
        }
        low = (reduce(&low.0, &p), reduce(&low.1, &p));
        high = (reduce(&high.0, &p), reduce(&high.1, &p));
    }

    let result = if low.1.is_zero() {
        BigInt::zero()
    } else {
        let exp = &p - BigInt::from(2u32);
        let inverse = low.1.modpow(&exp, &p);
        reduce(&(&low.0 * inverse), &p)
    };
    to_bytes20(&result)
}

fn to_bytes20(value: &BigInt) -> [u8; 20] {
    let (_, bytes) = value.to_bytes_le();
    let mut out = [0u8; 20];
    let n = bytes.len().min(20);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// The curve generator's x-coordinate (20-byte little-endian).
pub fn generator_x() -> [u8; 20] {
    to_bytes20(&constant(GENERATOR_X_HEX))
}

/// Mask `prng2` to obtain the ladder scalar (20-byte little-endian).
pub fn ladder_scalar(prng2: &[u8]) -> [u8; 20] {
    let mask = to_bytes20(&constant(SCALAR_MASK_HEX));
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = prng2[i] ^ mask[i];
    }
    out
}
