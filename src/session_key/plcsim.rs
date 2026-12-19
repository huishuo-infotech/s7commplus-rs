//! V1 SessionKey handshake & password legitimation for S7-PLCSIM (key family `03`).
//!
//! Uses pure-Rust NIST P-256 (secp256r1) over `num-bigint-dig` (zero extra crate deps) and
//! HarpoS7's `AesGcm24` (AES-128-GCM with 24-bit wrapping counter in the final 3 bytes).
//! Adapted from MIT-licensed `s7commplus-rust` / `bonk-dev/HarpoS7`.

use super::{
    derive_legitimation_challenge_key, derive_session_key, fragment_metadata, key_id, random_bytes,
    BlobError, DEADBEEF,
};
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use num_bigint_dig::{BigUint, ModInverse};
use num_traits::{One, Zero};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const PUBLIC_KEY_LENGTH: usize = 64;
pub const BLOB_LENGTH: usize = 216;
pub const LEGITIMATION_BLOB_LENGTH: usize = 284;
pub const SEED_LENGTH: usize = 96;

const METADATA_LENGTH: usize = 48;
const BEEF_SEED_METADATA_LENGTH: usize = 0x40;
const SYMMETRIC_FLAGS: u32 = 0x301;
const PUBLIC_FLAGS: u32 = 0x310;

// NIST P-256 (secp256r1) curve constants
const P256_P_HEX: &[u8] = b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";
const P256_B_HEX: &[u8] = b"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
const P256_N_HEX: &[u8] = b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P256_GX_HEX: &[u8] = b"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
const P256_GY_HEX: &[u8] = b"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";

fn p256_const(hex: &[u8]) -> BigUint {
    BigUint::parse_bytes(hex, 16).expect("valid P-256 constant")
}

fn mod_sub(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    if a >= b {
        (a - b) % p
    } else {
        (p - ((b - a) % p)) % p
    }
}

fn mod_add(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a + b) % p
}

fn mod_mul(a: &BigUint, b: &BigUint, p: &BigUint) -> BigUint {
    (a * b) % p
}

#[derive(Clone)]
struct AffineP256 {
    x: BigUint,
    y: BigUint,
}

fn p256_point_on_curve(pt: &AffineP256, p: &BigUint, b: &BigUint) -> bool {
    if &pt.x >= p || &pt.y >= p {
        return false;
    }
    let lhs = mod_mul(&pt.y, &pt.y, p);
    let x2 = mod_mul(&pt.x, &pt.x, p);
    let x3 = mod_mul(&x2, &pt.x, p);
    let three_x = mod_mul(&BigUint::from(3u32), &pt.x, p);
    let rhs = mod_add(&mod_sub(&x3, &three_x, p), b, p);
    lhs == rhs
}

fn p256_double(pt: Option<&AffineP256>, p: &BigUint) -> Option<AffineP256> {
    let pt = pt?;
    if pt.y.is_zero() {
        return None;
    }
    let x2 = mod_mul(&pt.x, &pt.x, p);
    let num = mod_sub(
        &mod_mul(&BigUint::from(3u32), &x2, p),
        &BigUint::from(3u32),
        p,
    );
    let den = mod_mul(&BigUint::from(2u32), &pt.y, p);
    let inv = den.mod_inverse(p)?.to_biguint()?;
    let lambda = mod_mul(&num, &inv, p);
    let x3 = mod_sub(
        &mod_mul(&lambda, &lambda, p),
        &mod_mul(&BigUint::from(2u32), &pt.x, p),
        p,
    );
    let y3 = mod_sub(&mod_mul(&lambda, &mod_sub(&pt.x, &x3, p), p), &pt.y, p);
    Some(AffineP256 { x: x3, y: y3 })
}

fn p256_add(a: Option<&AffineP256>, b: Option<&AffineP256>, p: &BigUint) -> Option<AffineP256> {
    match (a, b) {
        (None, None) => None,
        (Some(p1), None) => Some(p1.clone()),
        (None, Some(p2)) => Some(p2.clone()),
        (Some(p1), Some(p2)) => {
            if p1.x == p2.x {
                if p1.y == p2.y {
                    return p256_double(Some(p1), p);
                }
                return None;
            }
            let num = mod_sub(&p2.y, &p1.y, p);
            let den = mod_sub(&p2.x, &p1.x, p);
            let inv = den.mod_inverse(p)?.to_biguint()?;
            let lambda = mod_mul(&num, &inv, p);
            let x3 = mod_sub(&mod_sub(&mod_mul(&lambda, &lambda, p), &p1.x, p), &p2.x, p);
            let y3 = mod_sub(&mod_mul(&lambda, &mod_sub(&p1.x, &x3, p), p), &p1.y, p);
            Some(AffineP256 { x: x3, y: y3 })
        }
    }
}

fn p256_scalar_mul(scalar: &[u8; 32], base: &AffineP256, p: &BigUint) -> Option<AffineP256> {
    let mut acc: Option<AffineP256> = None;
    let mut addend = Some(base.clone());
    for byte in scalar.iter().rev() {
        for bit in 0..8 {
            if (byte >> bit) & 1 == 1 {
                acc = p256_add(acc.as_ref(), addend.as_ref(), p);
            }
            addend = p256_double(addend.as_ref(), p);
        }
    }
    acc
}

fn to_be32(v: &BigUint) -> [u8; 32] {
    let raw = v.to_bytes_be();
    let mut out = [0u8; 32];
    let n = raw.len().min(32);
    out[32 - n..].copy_from_slice(&raw[raw.len() - n..]);
    out
}

/// Validate a 32-byte big-endian P-256 scalar (`1 <= k < n`).
pub fn valid_scalar(bytes: &[u8; 32]) -> bool {
    let k = BigUint::from_bytes_be(bytes);
    let n = p256_const(P256_N_HEX);
    k >= BigUint::one() && k < n
}

/// GCM multiplication in GF(2^128) (big-endian blocks).
fn gf_multiply(a: u128, b: u128) -> u128 {
    const R: u128 = 0xe1 << 120;
    let mut product = 0;
    let mut v = b;
    for bit in (0..128).rev() {
        if (a >> bit) & 1 == 1 {
            product ^= v;
        }
        v = if v & 1 == 1 { (v >> 1) ^ R } else { v >> 1 };
    }
    product
}

/// HarpoS7's AES-128-GCM variant whose counter increments only its final 3 bytes.
struct AesGcm24 {
    aes: Aes128,
    h: u128,
    j0: [u8; 16],
    counter: [u8; 16],
    keystream: [u8; 16],
    ghash: [u8; 16],
    length: usize,
}

impl AesGcm24 {
    fn new(key: &[u8; 16], iv: &[u8]) -> Self {
        debug_assert!(!iv.is_empty() && iv.len() % 16 == 0);
        let aes = Aes128::new(key.into());
        let mut gcm = Self {
            h: 0,
            j0: [0; 16],
            counter: [0; 16],
            keystream: [0; 16],
            ghash: [0; 16],
            length: 0,
            aes,
        };
        gcm.h = u128::from_be_bytes(gcm.encrypt_block([0; 16]));
        for block in iv.chunks_exact(16) {
            let b: [u8; 16] = block.try_into().unwrap();
            gcm.fold(&b);
        }
        gcm.fold(&(8 * iv.len() as u128).to_be_bytes());
        gcm.j0 = gcm.ghash;
        gcm.counter = gcm.j0;
        gcm.ghash = [0; 16];
        gcm
    }

    fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        let mut arr = aes::Block::from(block);
        self.aes.encrypt_block(&mut arr);
        arr.into()
    }

    fn multiply_ghash(&mut self) {
        self.ghash = gf_multiply(u128::from_be_bytes(self.ghash), self.h).to_be_bytes();
    }

    fn fold(&mut self, block: &[u8; 16]) {
        for (g, b) in self.ghash.iter_mut().zip(block) {
            *g ^= b;
        }
        self.multiply_ghash();
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len());
        for &byte in plaintext {
            let position = self.length % 16;
            if position == 0 {
                let value =
                    (u32::from_be_bytes([0, self.counter[13], self.counter[14], self.counter[15]])
                        + 1)
                        & 0x00FF_FFFF;
                self.counter[13..].copy_from_slice(&value.to_be_bytes()[1..]);
                self.keystream = self.encrypt_block(self.counter);
            }
            let sealed = byte ^ self.keystream[position];
            out.push(sealed);
            self.ghash[position] ^= sealed;
            self.length += 1;
            if position == 15 {
                self.multiply_ghash();
            }
        }
        out
    }

    fn tag(mut self) -> [u8; 16] {
        if self.length % 16 != 0 {
            self.multiply_ghash();
        }
        self.fold(&(8 * self.length as u128).to_be_bytes());
        let mask = self.encrypt_block(self.j0);
        let mut tag = self.ghash;
        for (t, m) in tag.iter_mut().zip(mask) {
            *t ^= m;
        }
        tag
    }
}

pub fn gcm24_encrypt(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let mut gcm = AesGcm24::new(key, iv);
    let sealed = gcm.encrypt(plaintext);
    (sealed, gcm.tag())
}

pub fn derive_challenge_encryption_key(key: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(&key[..24]);
    hasher.update([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0]);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn derive_seed_key_and_iv(shared_x: &[u8; 32], ephemeral: &[u8]) -> ([u8; 16], [u8; 16]) {
    let block = |counter: u8| {
        let mut hasher = Sha256::new();
        hasher.update(shared_x);
        hasher.update(&ephemeral[..64]);
        hasher.update([counter]);
        hasher.finalize()
    };
    let first = block(0);
    let second = block(32);
    let mut key = [0u8; 16];
    key.copy_from_slice(&first[..16]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&second[..16]);
    (key, iv)
}

fn encrypt_seed(
    public_key: &[u8],
    challenge_key: &[u8; 16],
    ephemeral_scalar: &[u8; 32],
) -> Result<[u8; SEED_LENGTH], BlobError> {
    if public_key.len() != PUBLIC_KEY_LENGTH {
        return Err(BlobError::ShortInput);
    }
    if !valid_scalar(ephemeral_scalar) {
        return Err(BlobError::Infinity);
    }
    let p = p256_const(P256_P_HEX);
    let b = p256_const(P256_B_HEX);
    let peer = AffineP256 {
        x: BigUint::from_bytes_be(&public_key[..32]),
        y: BigUint::from_bytes_be(&public_key[32..64]),
    };
    if !p256_point_on_curve(&peer, &p, &b) {
        return Err(BlobError::BadPublicKey);
    }
    let generator = AffineP256 {
        x: p256_const(P256_GX_HEX),
        y: p256_const(P256_GY_HEX),
    };
    let ephemeral = p256_scalar_mul(ephemeral_scalar, &generator, &p).ok_or(BlobError::Infinity)?;
    let shared = p256_scalar_mul(ephemeral_scalar, &peer, &p).ok_or(BlobError::Infinity)?;

    let mut seed = [0u8; SEED_LENGTH];
    seed[..32].copy_from_slice(&to_be32(&ephemeral.x));
    seed[32..64].copy_from_slice(&to_be32(&ephemeral.y));
    let shared_x = to_be32(&shared.x);
    let (key, iv) = derive_seed_key_and_iv(&shared_x, &seed[..64]);
    let mut gcm = AesGcm24::new(&key, &iv);
    seed[64..80].copy_from_slice(&gcm.encrypt(challenge_key));
    seed[80..].copy_from_slice(&gcm.tag());
    Ok(seed)
}

fn random_scalar() -> [u8; 32] {
    loop {
        let candidate: [u8; 32] = random_bytes();
        if valid_scalar(&candidate) {
            return candidate;
        }
    }
}

#[derive(Debug, Clone)]
pub struct PlcsimDraws {
    pub key1: [u8; 24],
    pub key2: [u8; 24],
    pub iv: [u8; 16],
    pub scalar: [u8; 32],
}

impl PlcsimDraws {
    pub fn random() -> Self {
        Self {
            key1: random_bytes(),
            key2: random_bytes(),
            iv: random_bytes(),
            scalar: random_scalar(),
        }
    }
}

pub fn build_blob(
    public_key: &[u8],
    challenge: &[u8],
    draws: &PlcsimDraws,
) -> Result<(Vec<u8>, [u8; 24]), BlobError> {
    if public_key.len() != PUBLIC_KEY_LENGTH || challenge.len() < 18 {
        return Err(BlobError::ShortInput);
    }
    let challenge_key = derive_challenge_encryption_key(&draws.key2);
    let mut blob = Vec::with_capacity(BLOB_LENGTH);
    blob.extend_from_slice(&0xFEE1_DEADu32.to_le_bytes());
    blob.extend_from_slice(&(BLOB_LENGTH as u32).to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&key_id(&draws.key1));
    blob.extend_from_slice(&SYMMETRIC_FLAGS.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&key_id(public_key));
    blob.extend_from_slice(&PUBLIC_FLAGS.to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    debug_assert_eq!(blob.len(), METADATA_LENGTH);
    blob.extend_from_slice(&encrypt_seed(public_key, &challenge_key, &draws.scalar)?);
    blob.extend_from_slice(&draws.iv);
    let mut gcm = AesGcm24::new(&challenge_key, &draws.iv);
    blob.extend_from_slice(&gcm.encrypt(&challenge[2..18]));
    blob.extend_from_slice(&gcm.encrypt(&draws.key1));
    blob.extend_from_slice(&gcm.tag());
    debug_assert_eq!(blob.len(), BLOB_LENGTH);
    Ok((blob, derive_session_key(&draws.key1, challenge)))
}

#[derive(Debug, Clone)]
pub struct PlcsimLegitimationDraws {
    pub scalar: [u8; 32],
    pub iv: [u8; 16],
}

impl PlcsimLegitimationDraws {
    pub fn random() -> Self {
        Self {
            scalar: random_scalar(),
            iv: random_bytes(),
        }
    }
}

pub fn legitimation_blob(
    public_key: &[u8],
    challenge: &[u8],
    session_key: &[u8],
    password: &str,
    draws: &PlcsimLegitimationDraws,
) -> Result<Vec<u8>, BlobError> {
    if public_key.len() != PUBLIC_KEY_LENGTH || challenge.len() < 20 || session_key.len() < 24 {
        return Err(BlobError::ShortInput);
    }
    let symmetric_key = derive_legitimation_challenge_key(session_key);
    let challenge_key = derive_challenge_encryption_key(&symmetric_key);

    let mut header = [0u8; BEEF_SEED_METADATA_LENGTH];
    header[0..4].copy_from_slice(&DEADBEEF.to_le_bytes());
    header[4..8].copy_from_slice(&((BEEF_SEED_METADATA_LENGTH + SEED_LENGTH) as u32).to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    header[12..16].copy_from_slice(&2u32.to_le_bytes());
    header[0x15] = 0x04;
    header[0x1c..0x24].copy_from_slice(&key_id(public_key));
    header[0x24..0x28].copy_from_slice(&PUBLIC_FLAGS.to_le_bytes());
    header[0x2c..0x34].copy_from_slice(&key_id(&symmetric_key));
    header[0x34..0x38].copy_from_slice(&SYMMETRIC_FLAGS.to_le_bytes());
    header[0x3c..0x40].copy_from_slice(&(SEED_LENGTH as u32).to_le_bytes());

    let mut blob = Vec::with_capacity(LEGITIMATION_BLOB_LENGTH);
    blob.extend_from_slice(&header);
    blob.extend_from_slice(&encrypt_seed(public_key, &challenge_key, &draws.scalar)?);
    fragment_metadata(&mut blob, 0, 0x40);
    blob.extend_from_slice(&draws.iv);
    let mut gcm = AesGcm24::new(&challenge_key, &draws.iv);
    blob.extend_from_slice(&gcm.encrypt(&[0u8; 16]));
    let mut secret = Sha1::digest(password.as_bytes()).to_vec();
    secret.extend_from_slice(&challenge[..12]);
    blob.extend_from_slice(&gcm.encrypt(&secret));
    fragment_metadata(&mut blob, 1, 0x18);
    blob.extend_from_slice(&gcm.encrypt(&challenge[12..20]));
    blob.extend_from_slice(&gcm.tag());
    fragment_metadata(&mut blob, 2, 0);
    debug_assert_eq!(blob.len(), LEGITIMATION_BLOB_LENGTH);
    Ok(blob)
}
