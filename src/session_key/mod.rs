//! V1 SessionKey / V3 CSI Non-TLS cryptographic handshake for S7-1200, S7-1500, and S7-PLCSIM.
//!
//! Supports key families `00` (S7-1500), `01` (S7-1200), and `03` (PLCSIM), building the
//! 180-byte / 216-byte `0xFEE1DEAD` SecurityKey blobs, 24-byte HMAC session keys, and
//! 248-byte / 284-byte `0xDEADBEEF` V1 password legitimation blobs.
//!
//! Adapted from the MIT-licensed `s7commplus-rust` & `bonk-dev/HarpoS7` protocol implementations.

pub mod checksum;
pub mod curve;
pub mod fingerprint;
pub mod keys;
pub mod plcsim;
pub mod present;

use aes::cipher::{BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFamily {
    /// `00`: S7-1500
    S71500,
    /// `01`: S7-1200
    S71200,
    /// `03`: S7-PLCSIM
    Plcsim,
}

impl KeyFamily {
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::S71500),
            0x01 => Some(Self::S71200),
            0x03 => Some(Self::Plcsim),
            _ => None,
        }
    }

    pub fn family_byte(self) -> u8 {
        match self {
            Self::S71500 => 0x00,
            Self::S71200 => 0x01,
            Self::Plcsim => 0x03,
        }
    }

    pub fn symmetric_key_flags(self) -> u32 {
        match self {
            Self::S71500 => 0x001,
            Self::S71200 => 0x101,
            Self::Plcsim => 0x301,
        }
    }

    pub fn public_key_flags(self) -> u32 {
        match self {
            Self::S71500 => 0x010,
            Self::S71200 => 0x110,
            Self::Plcsim => 0x310,
        }
    }
}

pub const BLOB_LENGTH: usize = 180;
pub const LEGITIMATION_BLOB_LENGTH: usize = 248;
const SEED_LENGTH: usize = 60;
pub(crate) const DEADBEEF: u32 = 0xDEAD_BEEF;

pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).expect("OS CSPRNG unavailable");
    out
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Parse a fingerprint `FF:HHHHHHHHHHHHHHHH` into `(KeyFamily, uppercase_key_id)`.
pub fn parse_fingerprint(fingerprint: &str) -> Option<(KeyFamily, String)> {
    let bytes = fingerprint.as_bytes();
    if bytes.len() != 19 || bytes[2] != b':' {
        return None;
    }
    let family = KeyFamily::from_byte(hex_bytes(fingerprint.get(..2)?)?[0])?;
    let key_id = fingerprint.get(3..)?.to_ascii_uppercase();
    hex_bytes(&key_id)?;
    Some((family, key_id))
}

/// Look up a bundled controller public key by fingerprint (`FF:HHHHHHHHHHHHHHHH`).
pub fn public_key(fingerprint: &str) -> Option<Vec<u8>> {
    let (family, key_id) = parse_fingerprint(fingerprint)?;
    let wanted = format!("{:02X}:{key_id}", family.family_byte());
    keys::PUBLIC_KEYS
        .iter()
        .find(|(name, _)| *name == wanted)
        .and_then(|(_, hex)| hex_bytes(hex))
}

/// Return all bundled fingerprints belonging to a 2-hex-digit family prefix (`"00"`, `"01"`, `"03"`).
pub fn family_fingerprints(family_hex: &str) -> Vec<&'static str> {
    let prefix = format!("{}:", family_hex.to_ascii_uppercase());
    keys::PUBLIC_KEYS
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| name.starts_with(&prefix))
        .collect()
}

/// `DeriveKeyId`: first 8 bytes of `SHA-256(key[..24] || "DERIVE")`.
pub fn key_id(key: &[u8]) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(&key[..24]);
    hasher.update(b"DERIVE");
    let digest = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// Derive the 24-byte V3 HMAC session key from `key2` (or `key1` on PLCSIM) and server `challenge`.
pub fn derive_session_key(key2: &[u8], challenge: &[u8]) -> [u8; 24] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key2[..24]).expect("valid HMAC key");
    mac.update(&fingerprint::fingerprint_challenge(challenge));
    mac.update(&challenge[2..18]);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 24];
    out.copy_from_slice(&digest[..24]);
    out
}

/// Derive the 24-byte V1 legitimation challenge key: `SHA-256(session_key[..24] || "MISTRUST")[4..28]`.
pub fn derive_legitimation_challenge_key(session_key: &[u8]) -> [u8; 24] {
    let mut hasher = Sha256::new();
    hasher.update(&session_key[..24]);
    hasher.update(b"MISTRUST");
    let digest = hasher.finalize();
    let mut out = [0u8; 24];
    out.copy_from_slice(&digest[4..28]);
    out
}

const PRE_SEED_KEY: u128 = 0xa98d_e7c5_164a_d032_538f;
const KEY_PLAINTEXTS: [u64; 6] = [
    0xeffc_b975_bc88_64fd,
    0x20b6_407a_f043_3f14,
    0x6108_06ef_e035_8644,
    0xff78_c6d5_c660_cedc,
    0xc5e8_8fdb_01af_4ae1,
    0x2ae2_ba51_7c0d_93f6,
];
const SEED_MASK_PLAINTEXTS: [u64; 3] = [
    0xf5ea_1e69_cbdf_8ef1,
    0xf4c5_2feb_c1c0_1d1a,
    0xadf3_6021_56a7_24de,
];

fn le_u64(data: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[..8]);
    u64::from_le_bytes(b)
}

fn le_u128(data: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b.copy_from_slice(&data[..16]);
    u128::from_le_bytes(b)
}

fn pre_seed(key1: &[u8]) -> [u8; 20] {
    present::encrypt_blocks(
        [le_u64(&key1[0..]), le_u64(&key1[8..]), le_u64(&key1[16..])],
        [PRE_SEED_KEY; 3],
    )
}

fn write_seed(
    public_key: &[u8],
    pre_seed: &[u8; 20],
    blinding: &[u8],
    prng2: &[u8],
) -> Option<[u8; SEED_LENGTH]> {
    let scalar = curve::ladder_scalar(prng2);
    let ephemeral = curve::x_multiply(&scalar, &curve::generator_x());
    if ephemeral == [0u8; 20] {
        return None;
    }
    let mut public_x = [0u8; 20];
    public_x.copy_from_slice(&public_key[..20]);
    let shared = curve::x_multiply(&scalar, &public_x);
    let (low, high) = present::key_halves(&shared);
    let mask = present::encrypt_blocks(SEED_MASK_PLAINTEXTS, [low, low, high]);
    let mut seed = [0u8; SEED_LENGTH];
    for i in 0..20 {
        seed[i] = pre_seed[i] ^ mask[i];
    }
    seed[20..40].copy_from_slice(&ephemeral);
    seed[40..60].copy_from_slice(&blinding[..20]);
    Some(seed)
}

struct BlobKeys {
    challenge_key: [u8; 16],
    checksum_key: [u8; 16],
    hash_key: u128,
}

fn derive_keys(pre_seed: &[u8; 20]) -> BlobKeys {
    let (low, high) = present::key_halves(pre_seed);
    let mut derived = [0u8; 48];
    for (index, &block) in KEY_PLAINTEXTS.iter().enumerate() {
        let key = if index < 3 { low } else { high };
        derived[8 * index..8 * index + 8]
            .copy_from_slice(&present::encrypt(block, key).to_le_bytes());
    }
    let mut challenge_key = [0u8; 16];
    let mut checksum_key = [0u8; 16];
    challenge_key.copy_from_slice(&derived[..16]);
    checksum_key.copy_from_slice(&derived[16..32]);
    BlobKeys {
        challenge_key,
        checksum_key,
        hash_key: le_u128(&derived[32..48]),
    }
}

fn aes128(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = aes::Aes128::new(key.into());
    let mut out = aes::Block::from(*block);
    cipher.encrypt_block(&mut out);
    out.into()
}

fn advance_counter(counter: u128) -> u128 {
    (counter >> 1) ^ if counter & 1 == 1 { 0xE1 << 120 } else { 0 }
}

fn encrypt_challenge_and_key2(
    keys: &BlobKeys,
    iv: &[u8],
    challenge: &[u8],
    key2: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let aes = |counter: u128| aes128(&keys.challenge_key, &counter.to_le_bytes());
    let fold =
        |checksum: u128, block: &[u8]| checksum::multiply(checksum ^ le_u128(block), keys.hash_key);
    let xor = |a: &[u8], b: &[u8]| a.iter().zip(b).map(|(x, y)| x ^ y).collect::<Vec<u8>>();
    let mut counter = le_u128(iv);
    let mut checksum = checksum::multiply(counter, keys.hash_key);
    let challenge_block = xor(&aes(counter), &challenge[2..18]);
    let mut full = iv[..16].to_vec();
    full.extend_from_slice(&challenge_block);
    counter = advance_counter(counter);
    checksum = fold(checksum, &challenge_block);

    for chunk in key2.chunks_exact(16) {
        let block = xor(&aes(counter), chunk);
        full.extend_from_slice(&block);
        counter = advance_counter(counter);
        checksum = fold(checksum, &block);
    }

    let leftover_length = key2.len() % 16;
    let leftover = xor(
        &aes(counter)[..leftover_length],
        &key2[key2.len() - leftover_length..],
    );
    let mut padded = [0u8; 16];
    padded[..leftover_length].copy_from_slice(&leftover);
    checksum = fold(checksum, &padded);
    let final_checksum = checksum::multiply(
        checksum ^ (((16 + key2.len()) as u128) << 96),
        keys.hash_key,
    );
    let mut tail = leftover;
    tail.extend_from_slice(&aes128(&keys.checksum_key, &final_checksum.to_le_bytes()));
    (full, tail)
}

#[derive(Debug, Clone)]
pub struct BlobDraws {
    pub key1: [u8; 24],
    pub key2: [u8; 24],
    pub iv: [u8; 16],
    pub blinding: [u8; 20],
    pub prng2: [u8; 20],
}

impl BlobDraws {
    pub fn random() -> Self {
        Self {
            key1: random_bytes(),
            key2: random_bytes(),
            iv: random_bytes(),
            blinding: random_bytes(),
            prng2: random_bytes(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlobError {
    UnsupportedFamily,
    BadPublicKey,
    ShortInput,
    Infinity,
}

/// Build the 180-byte SecurityKey blob and 24-byte session key for real S7-1200 / S7-1500 PLCs.
pub fn build_blob(
    family: KeyFamily,
    public_key: &[u8],
    challenge: &[u8],
    draws: &BlobDraws,
) -> Result<(Vec<u8>, [u8; 24]), BlobError> {
    if family == KeyFamily::Plcsim {
        return Err(BlobError::UnsupportedFamily);
    }
    if public_key.len() < 40 || challenge.len() < 18 {
        return Err(BlobError::ShortInput);
    }
    let pre = pre_seed(&draws.key1);
    let seed =
        write_seed(public_key, &pre, &draws.blinding, &draws.prng2).ok_or(BlobError::Infinity)?;
    let keys = derive_keys(&pre);
    let (full, tail) = encrypt_challenge_and_key2(&keys, &draws.iv, challenge, &draws.key2);
    let mut blob = Vec::with_capacity(BLOB_LENGTH);
    blob.extend_from_slice(&0xFEE1_DEADu32.to_le_bytes());
    blob.extend_from_slice(&(BLOB_LENGTH as u32).to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&1u32.to_le_bytes());
    blob.extend_from_slice(&key_id(&draws.key2));
    blob.extend_from_slice(&family.symmetric_key_flags().to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&key_id(public_key));
    blob.extend_from_slice(&family.public_key_flags().to_le_bytes());
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&seed);
    blob.extend_from_slice(&full);
    blob.extend_from_slice(&tail);
    debug_assert_eq!(blob.len(), BLOB_LENGTH);
    Ok((blob, derive_session_key(&draws.key2, challenge)))
}

#[derive(Debug, Clone)]
pub struct LegitimationDraws {
    pub iv: [u8; 16],
    pub blinding: [u8; 20],
    pub prng2: [u8; 20],
}

impl LegitimationDraws {
    pub fn random() -> Self {
        Self {
            iv: random_bytes(),
            blinding: random_bytes(),
            prng2: random_bytes(),
        }
    }
}

pub(crate) fn fragment_metadata(out: &mut Vec<u8>, index: u32, length: u32) {
    out.extend_from_slice(&DEADBEEF.to_le_bytes());
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
}

/// Build the 248-byte V1 password legitimation answer blob for real S7-1200 / S7-1500 PLCs.
pub fn legitimation_blob(
    family: KeyFamily,
    public_key: &[u8],
    challenge: &[u8],
    session_key: &[u8],
    password: &str,
    draws: &LegitimationDraws,
) -> Result<Vec<u8>, BlobError> {
    if family == KeyFamily::Plcsim {
        return Err(BlobError::UnsupportedFamily);
    }
    if public_key.len() < 40 || challenge.len() < 20 || session_key.len() < 24 {
        return Err(BlobError::ShortInput);
    }
    let challenge_key = derive_legitimation_challenge_key(session_key);
    let mut key2 = Sha1::digest(password.as_bytes()).to_vec();
    key2.extend_from_slice(&challenge[..20]);

    let mut blob = Vec::with_capacity(LEGITIMATION_BLOB_LENGTH);
    let mut header = [0u8; 0x40];
    header[0..4].copy_from_slice(&DEADBEEF.to_le_bytes());
    header[4..8].copy_from_slice(&((0x40 + SEED_LENGTH) as u32).to_le_bytes());
    header[8..12].copy_from_slice(&1u32.to_le_bytes());
    header[12..16].copy_from_slice(&2u32.to_le_bytes());
    header[0x15] = 0x04;
    header[0x1c..0x24].copy_from_slice(&key_id(public_key));
    header[0x24..0x28].copy_from_slice(&family.public_key_flags().to_le_bytes());
    header[0x2c..0x34].copy_from_slice(&key_id(&challenge_key));
    header[0x34..0x38].copy_from_slice(&1u32.to_le_bytes());
    header[0x3c..0x40].copy_from_slice(&(SEED_LENGTH as u32).to_le_bytes());
    blob.extend_from_slice(&header);

    let pre = pre_seed(&challenge_key);
    let seed =
        write_seed(public_key, &pre, &draws.blinding, &draws.prng2).ok_or(BlobError::Infinity)?;
    blob.extend_from_slice(&seed);
    let keys = derive_keys(&pre);
    let (full, tail) = encrypt_challenge_and_key2(&keys, &draws.iv, &[0u8; 20], &key2);
    fragment_metadata(&mut blob, 0, full.len() as u32);
    blob.extend_from_slice(&full);
    fragment_metadata(&mut blob, 1, tail.len() as u32);
    blob.extend_from_slice(&tail);
    fragment_metadata(&mut blob, 2, 0);
    debug_assert_eq!(blob.len(), LEGITIMATION_BLOB_LENGTH);
    Ok(blob)
}
