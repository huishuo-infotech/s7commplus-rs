//! V1 SessionKey / V3 CSI non-TLS wire layer:
//! - V3 frame sealing (`0x20` + 32-byte HMAC-SHA256 + plaintext PDU)
//! - Multi-fragment `FragmentVerifier` auto-detecting all 3 real-hardware HMAC chains
//!   (`Independent`, real S7-1200/1500 `StateResume`, and PLCSIM `FeedForward`)
//! - `StructSecurityKey (1800)` encoding, `strip_paom_string`, PLCSIM 315..318 echo patch
//! - Hardware-accurate reply `IntegrityId` placement (`id_follows_body` / `reply_body`)
//! - V1 password legitimation outcome classification.

use crate::codec::{
    encode_single_frame, put_u32_vlq, put_u64_vlq, BlobValue, PValue, Reader, StructValue,
};
use crate::consts::{datatype, function_code, ids, protocol_version};
use crate::session_key::{self, KeyFamily};
use bytes::BytesMut;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// Accepted V1 SessionKey state for a non-TLS V3 CSI session.
#[derive(Clone)]
pub struct SessionKey {
    pub key: [u8; 24],
    pub family: KeyFamily,
    pub public_key: Vec<u8>,
    pub fingerprint: String,
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKey")
            .field("family", &self.family)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any HMAC key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Constant-time digest comparison.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Seal a plaintext S7CommPlus request body inside a V3 HMAC-protected frame (`72 03 ... 72 03 00 00`).
pub fn seal_v3_frame(key: &[u8; 24], message: &[u8]) -> BytesMut {
    let mut data = Vec::with_capacity(33 + message.len());
    data.push(0x20);
    data.extend_from_slice(&hmac_sha256(key, &[message]));
    data.extend_from_slice(message);
    encode_single_frame(protocol_version::V3, &data)
}

/// Seal a single raw fragment payload (`0x20` + 32-byte HMAC + data), without outer `72 03` header.
pub fn seal_v3_payload(key: &[u8; 24], message: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(33 + message.len());
    data.push(0x20);
    data.extend_from_slice(&hmac_sha256(key, &[message]));
    data.extend_from_slice(message);
    data
}

/// Standard FIPS 180-4 SHA-256 single-block compression function (pure Rust, zero unsafe).
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Resume SHA-256 compression from a finalized 32-byte digest with cumulative message length `total`.
pub(crate) fn continue_sha256(digest: &[u8; 32], data: &[u8], total: u64) -> [u8; 32] {
    let mut state = [0u32; 8];
    for (i, word) in state.iter_mut().enumerate() {
        *word = u32::from_be_bytes([
            digest[4 * i],
            digest[4 * i + 1],
            digest[4 * i + 2],
            digest[4 * i + 3],
        ]);
    }
    let mut raw = data.to_vec();
    raw.push(0x80);
    let pad = (55i64 - data.len() as i64).rem_euclid(64) as usize;
    raw.resize(raw.len() + pad, 0);
    raw.extend_from_slice(&(total * 8).to_be_bytes());
    for chunk in raw.chunks_exact(64) {
        let block: [u8; 64] = chunk.try_into().unwrap();
        sha256_compress_block(&mut state, &block);
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntegrityError(pub &'static str);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chain {
    Independent,
    StateResume,
    FeedForward,
}

/// Verifies every fragment of one V3 SessionKey reply across all three Siemens chaining modes:
/// 1. `Independent` (plain per-fragment HMAC-SHA256)
/// 2. `StateResume` (real S7-1200/1500 firmware SHA-256 mid-state continuation)
/// 3. `FeedForward` (S7-PLCSIM `HMAC(key, prev_mac || data)`)
pub struct FragmentVerifier {
    key: [u8; 24],
    inner: Option<[u8; 32]>,
    outer: [u8; 32],
    inner_count: u64,
    outer_count: u64,
    last: [u8; 32],
    chain: Option<Chain>,
}

impl FragmentVerifier {
    pub fn new(key: &[u8; 24]) -> Self {
        Self {
            key: *key,
            inner: None,
            outer: [0; 32],
            inner_count: 64,
            outer_count: 64,
            last: [0; 32],
            chain: None,
        }
    }

    pub fn open<'a>(&mut self, protected: &'a [u8]) -> Result<&'a [u8], IntegrityError> {
        if protected.len() < 33 || protected[0] != 32 {
            return Err(IntegrityError("invalid V3 HMAC prefix"));
        }
        let received = &protected[1..33];
        let data = &protected[33..];
        let independent = hmac_sha256(&self.key, &[data]);

        let Some(inner) = self.inner else {
            if !constant_time_eq(received, &independent) {
                return Err(IntegrityError("invalid V3 HMAC on first fragment"));
            }
            let mut ipad = [0x36u8; 64];
            for (pad, key) in ipad.iter_mut().zip(self.key.iter()) {
                *pad ^= key;
            }
            let mut hasher = Sha256::new();
            hasher.update(ipad);
            hasher.update(data);
            self.inner = Some(hasher.finalize().into());
            self.outer = independent;
            self.inner_count += data.len() as u64;
            self.outer_count += 32;
            self.last.copy_from_slice(received);
            return Ok(data);
        };

        let feed_forward = || hmac_sha256(&self.key, &[&self.last, data]);
        let inner_count = self.inner_count + data.len() as u64;
        let outer_count = self.outer_count + 32;
        let resumed = || {
            let next_inner = continue_sha256(&inner, data, inner_count);
            (
                next_inner,
                continue_sha256(&self.outer, &next_inner, outer_count),
            )
        };

        let chain = match self.chain {
            Some(c) => c,
            None => {
                if constant_time_eq(received, &independent) {
                    Chain::Independent
                } else if constant_time_eq(received, &resumed().1) {
                    Chain::StateResume
                } else if constant_time_eq(received, &feed_forward()) {
                    Chain::FeedForward
                } else {
                    return Err(IntegrityError("invalid V3 continuation HMAC"));
                }
            }
        };

        let ok = match chain {
            Chain::Independent => constant_time_eq(received, &independent),
            Chain::FeedForward => constant_time_eq(received, &feed_forward()),
            Chain::StateResume => {
                let (next_inner, next_outer) = resumed();
                let matched = constant_time_eq(received, &next_outer);
                if matched {
                    self.inner = Some(next_inner);
                    self.outer = next_outer;
                    self.inner_count = inner_count;
                    self.outer_count = outer_count;
                }
                matched
            }
        };
        if !ok {
            return Err(IntegrityError("invalid V3 continuation HMAC"));
        }
        self.chain = Some(chain);
        self.last.copy_from_slice(received);
        Ok(data)
    }
}

/// Build the `StructSecurityKey (1800)` `PValue` carrying the encrypted CSI SessionKey blob.
pub fn build_security_key_pvalue(
    family: KeyFamily,
    public_key: &[u8],
    session_key: &[u8],
    blob: &[u8],
) -> PValue {
    let make_desc = |kid: [u8; 8], flags: u32| {
        let mut desc = StructValue::new(ids::STRUCT_SECURITY_KEY_ID);
        desc.push(1826, PValue::ULInt(u64::from_le_bytes(kid)));
        desc.push(1827, PValue::UDInt(flags));
        desc.push(1828, PValue::UDInt(0));
        PValue::Struct {
            flags: 0x00,
            value: desc,
        }
    };

    let mut sk = StructValue::new(ids::STRUCT_SECURITY_KEY);
    sk.push(ids::SECURITY_KEY_VERSION, PValue::UDInt(0));
    sk.push(ids::SECURITY_KEY_LEVEL, PValue::USInt(0));
    sk.push(
        ids::SECURITY_KEY_ID,
        make_desc(session_key::key_id(public_key), family.public_key_flags()),
    );
    sk.push(
        ids::SECURITY_KEY_SYMMETRIC_ID,
        make_desc(
            session_key::key_id(session_key),
            family.symmetric_key_flags() | 0x10000,
        ),
    );
    sk.push(
        ids::SECURITY_KEY_ENCRYPTED_KEY,
        PValue::Blob(BlobValue {
            root_id: 0,
            has_blob_type: false,
            blob_type: 0,
            data: blob.to_vec(),
        }),
    );

    PValue::Struct {
        flags: 0x00,
        value: sk,
    }
}

/// Empty element `319` (PAOM string) inside a `ServerSessionVersion` `PValue` for non-TLS echo.
///
/// Real V1 SessionKey controllers refuse the `SessionSetup` echo if element 319 still holds the
/// PLC's device string.
pub fn strip_paom_from_pvalue(version: &PValue) -> PValue {
    let mut cloned = version.clone();
    if let PValue::Struct { value, .. } = &mut cloned {
        for (k, v) in &mut value.fields {
            if *k == ids::LID_SESSION_VERSION_SYSTEM_PAOM_STRING {
                if let PValue::WString(s) = v {
                    s.clear();
                }
            }
        }
    }
    cloned
}

/// Rewrite elements `315..=318` of `ServerSessionVersion` to S7-1500 values (`512, 512, 0x2041, 0x2041`)
/// for S7-PLCSIM (`family 03`) so PLCSIM Advanced accepts subsequent password legitimation.
pub fn patch_plcsim_session_version(version: &PValue) -> PValue {
    let mut cloned = version.clone();
    if let PValue::Struct { value, .. } = &mut cloned {
        for (k, v) in &mut value.fields {
            match *k {
                315 | 316 => *v = PValue::UDInt(512),
                317 | 318 => *v = PValue::UDInt(0x2041),
                _ => {}
            }
        }
    }
    cloned
}

/// Whether the PLC's `ServerSessionVersion` names an S7-1500 (`6ES7 51x-` or `6AG1 51x-`).
/// S7-1500 FW V1.8 omits the public-key fingerprint in `CreateObjectResponse`, so this triggers
/// automatic family-`00` key probing.
pub fn names_s7_1500(version: &PValue) -> bool {
    let Some(sv) = version.as_struct() else {
        return false;
    };
    let Some(paom) = sv
        .get(ids::LID_SESSION_VERSION_SYSTEM_PAOM_STRING)
        .and_then(PValue::as_wstring)
    else {
        return false;
    };
    let bytes = paom.as_bytes();
    [b"6ES7 51", b"6AG1 51"].iter().any(|pattern| {
        bytes.windows(pattern.len() + 2).any(|w| {
            &w[..pattern.len()] == *pattern
                && w[pattern.len()].is_ascii_digit()
                && w[pattern.len() + 1] == b'-'
        })
    })
}

/// Whether this key family sends the address-323 `SetVariable(USInt(5))` activation after `SessionSetup`.
pub fn sends_activation(family: KeyFamily) -> bool {
    family == KeyFamily::S71500
}

/// Whether this key family supports 25-minute SessionKey renewal (`SetVariable` attr 1830).
/// PLCSIM Advanced resets the connection on renewal.
pub fn renews_session_key(family: KeyFamily) -> bool {
    matches!(family, KeyFamily::S71200 | KeyFamily::S71500)
}

/// Whether a V1 SessionKey reply places its `IntegrityId` AFTER the body (rather than leading it).
pub fn id_follows_body(family: KeyFamily, fc: u16) -> bool {
    if family == KeyFamily::Plcsim
        || matches!(
            fc,
            function_code::GET_MULTI_VARIABLES
                | function_code::EXPLORE
                | function_code::GET_VAR_SUB_STREAMED
        )
    {
        return true;
    }
    match family {
        KeyFamily::S71500 => matches!(
            fc,
            function_code::SET_MULTI_VARIABLES
                | function_code::SET_VARIABLE
                | function_code::CREATE_OBJECT
                | function_code::DELETE_OBJECT
        ),
        _ => matches!(
            fc,
            function_code::CREATE_OBJECT
                | function_code::SET_MULTI_VARIABLES
                | function_code::SET_VARIABLE
        ),
    }
}

/// Strip a leading VLQ `IntegrityId` from a V1 SessionKey response body (after the 10-byte response header)
/// when the PLC places it before the return value.
pub fn strip_leading_integrity_id(family: KeyFamily, fc: u16, after_header: &[u8]) -> &[u8] {
    if id_follows_body(family, fc) || after_header.len() <= 1 {
        return after_header;
    }
    let mut r = Reader::new(after_header);
    if r.read_u32_vlq().is_ok() {
        &after_header[r.pos()..]
    } else {
        after_header
    }
}

/// Decode the `(source, generic, signed_code)` fields of a 64-bit OMS return value.
pub fn decode_return_value(value: u64) -> (u8, u8, i64) {
    let source = (value >> 32) as u8;
    let generic = ((value >> 40) & 0x7F) as u8;
    let code = if source == 0 {
        i64::from(value as u16 as i16)
    } else {
        i64::from(value as u32 as i32)
    };
    (source, generic, code)
}

const DELEGITIMATED: [i64; 2] = [22, -118];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegitimationOutcome {
    Accepted,
    WrongPassword(u64),
    Refused(u64),
}

/// Classify a V1 SessionKey `SetVarSubstreamed` legitimation reply (checking both raw and stripped forms).
pub fn classify_v1_legitimation_outcome(raw: &[u8], stripped: &[u8]) -> LegitimationOutcome {
    let mut stripped_reading = None;
    for (candidate, is_stripped) in [(raw, false), (stripped, true)] {
        if candidate.is_empty() {
            continue;
        }
        let mut r = Reader::new(candidate);
        let Ok(value) = r.read_u64_vlq() else {
            continue;
        };
        let signed = value as i64;
        if is_stripped {
            stripped_reading = Some((signed, value));
        }
        let (source, generic, code) = decode_return_value(value);
        if source == 0 && generic == 25 && DELEGITIMATED.contains(&code) {
            return LegitimationOutcome::WrongPassword(value);
        }
        if signed < 0 {
            let low = i64::from(signed as u16 as i16);
            return if DELEGITIMATED.contains(&low) {
                LegitimationOutcome::WrongPassword(value)
            } else {
                LegitimationOutcome::Refused(value)
            };
        }
    }
    match stripped_reading {
        Some((signed, value)) if DELEGITIMATED.contains(&signed) => {
            LegitimationOutcome::WrongPassword(value)
        }
        _ => LegitimationOutcome::Accepted,
    }
}

/// Encode raw `SecurityKey` struct bytes (useful for conformance vector checks).
pub fn encode_security_key_bytes(
    family: KeyFamily,
    public_key: &[u8],
    session_key: &[u8],
    blob: &[u8],
) -> Vec<u8> {
    let mut out = vec![0x00, datatype::STRUCT];
    out.extend_from_slice(&ids::STRUCT_SECURITY_KEY.to_be_bytes());
    put_u32_vlq(&mut out, ids::SECURITY_KEY_VERSION);
    out.extend_from_slice(&[0x00, datatype::UDINT, 0x00]);
    put_u32_vlq(&mut out, ids::SECURITY_KEY_LEVEL);
    out.extend_from_slice(&[0x00, datatype::USINT, 0x00]);
    let put_desc = |buf: &mut Vec<u8>, attr: u32, kid: [u8; 8], flags: u32| {
        put_u32_vlq(buf, attr);
        buf.extend_from_slice(&[0x00, datatype::STRUCT]);
        buf.extend_from_slice(&ids::STRUCT_SECURITY_KEY_ID.to_be_bytes());
        put_u32_vlq(buf, 1826);
        buf.extend_from_slice(&[0x00, datatype::ULINT]);
        put_u64_vlq(buf, u64::from_le_bytes(kid));
        put_u32_vlq(buf, 1827);
        buf.extend_from_slice(&[0x00, datatype::UDINT]);
        put_u32_vlq(buf, flags);
        put_u32_vlq(buf, 1828);
        buf.extend_from_slice(&[0x00, datatype::UDINT, 0x00]);
        buf.push(0x00);
    };
    put_desc(
        &mut out,
        ids::SECURITY_KEY_ID,
        session_key::key_id(public_key),
        family.public_key_flags(),
    );
    put_desc(
        &mut out,
        ids::SECURITY_KEY_SYMMETRIC_ID,
        session_key::key_id(session_key),
        family.symmetric_key_flags() | 0x10000,
    );
    put_u32_vlq(&mut out, ids::SECURITY_KEY_ENCRYPTED_KEY);
    out.extend_from_slice(&[0x00, datatype::BLOB, 0x00]);
    put_u32_vlq(&mut out, blob.len() as u32);
    out.extend_from_slice(blob);
    out.push(0x00);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continue_sha256_matches_standard_two_block_hash() {
        let first = [0x61u8; 64];
        let mut state: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        sha256_compress_block(&mut state, &first);
        let mut digest = [0u8; 32];
        for (i, w) in state.iter().enumerate() {
            digest[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        for len in [0usize, 1, 55, 56, 64, 100] {
            let data = vec![0x62u8; len];
            let mut whole = first.to_vec();
            whole.extend_from_slice(&data);
            let expected: [u8; 32] = Sha256::digest(&whole).into();
            assert_eq!(continue_sha256(&digest, &data, 64 + len as u64), expected);
        }
    }

    #[test]
    fn fragment_verifier_handles_all_three_chains_and_rejects_tampering() {
        let key = [0x42u8; 24];

        // 1. Single fragment + tampering check
        let f1 = seal_v3_payload(&key, b"hello");
        assert_eq!(FragmentVerifier::new(&key).open(&f1).unwrap(), b"hello");
        let mut bad = f1.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(FragmentVerifier::new(&key).open(&bad).is_err());

        // 2. Independent chain
        let f2 = seal_v3_payload(&key, b"world");
        let mut v_ind = FragmentVerifier::new(&key);
        assert_eq!(v_ind.open(&f1).unwrap(), b"hello");
        assert_eq!(v_ind.open(&f2).unwrap(), b"world");

        // 3. FeedForward chain (PLCSIM)
        let mut ff2 = vec![0x20];
        ff2.extend_from_slice(&hmac_sha256(&key, &[&f1[1..33], b"two"]));
        ff2.extend_from_slice(b"two");
        let mut ff3 = vec![0x20];
        ff3.extend_from_slice(&hmac_sha256(&key, &[&ff2[1..33], b"three"]));
        ff3.extend_from_slice(b"three");
        let mut v_ff = FragmentVerifier::new(&key);
        assert_eq!(v_ff.open(&f1).unwrap(), b"hello");
        assert_eq!(v_ff.open(&ff2).unwrap(), b"two");
        assert_eq!(v_ff.open(&ff3).unwrap(), b"three");

        // 4. StateResume chain (real S7-1200/1500 firmware)
        let mut ipad = [0x36u8; 64];
        for (p, k) in ipad.iter_mut().zip(key.iter()) {
            *p ^= k;
        }
        let mut h = Sha256::new();
        h.update(ipad);
        h.update(b"hello");
        let inner1: [u8; 32] = h.finalize().into();
        let outer1: [u8; 32] = f1[1..33].try_into().unwrap();
        let inner2 = continue_sha256(&inner1, b"part2", 64 + 5 + 5);
        let outer2 = continue_sha256(&outer1, &inner2, 64 + 32 + 32);
        let mut sr2 = vec![0x20];
        sr2.extend_from_slice(&outer2);
        sr2.extend_from_slice(b"part2");
        let mut v_sr = FragmentVerifier::new(&key);
        assert_eq!(v_sr.open(&f1).unwrap(), b"hello");
        assert_eq!(v_sr.open(&sr2).unwrap(), b"part2");
    }

    #[test]
    fn security_key_pvalue_matches_wire_bytes() {
        let pk = [0x11u8; 40];
        let sk = [0x22u8; 24];
        let blob = [0x33u8; 180];
        let pv = build_security_key_pvalue(KeyFamily::S71500, &pk, &sk, &blob);
        let mut buf = BytesMut::new();
        pv.encode(&mut buf);
        assert_eq!(
            &buf[..],
            &encode_security_key_bytes(KeyFamily::S71500, &pk, &sk, &blob)[..]
        );
    }
}
