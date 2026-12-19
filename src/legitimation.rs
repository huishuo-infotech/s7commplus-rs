//! S7CommPlus TLS password/UMAC legitimation (Legacy SHA-1 XOR & New AES-256-CBC + OMS secret).
//!
//! Includes firmware/order-number mode detection for S7-1500, S7-1200, S7-1200 G2, SIPLUS RAIL,
//! and SINUMERIK ONE (`s7commplus-lean` `Legitimation.lean` / `TlsLegitimation.lean`).

use crate::codec::{BlobValue, PValue, StructValue};
use crate::consts::ids;
use bytes::BytesMut;
use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegitimationMode {
    /// SHA-1(password) XOR challenge written as USIntArray to `SERVER_SESSION_RESPONSE (304)`.
    Legacy,
    /// AES-256-CBC/PKCS7 encrypted `Struct(40400)` keyed by `SHA-256(EXPERIMENTAL_OMS)` written
    /// as `Blob` to `LEGITIMATE (1846)`. Supports both legacy password (`type=1`) and UMAC
    /// username+password (`type=2`).
    New,
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Legacy TLS legitimation response: `SHA-1(password) XOR challenge[..20]`.
pub fn legacy_response(password: &str, challenge: &[u8]) -> Vec<u8> {
    let hash: [u8; 20] = Sha1::digest(password.as_bytes()).into();
    hash.iter()
        .zip(challenge.iter())
        .map(|(h, c)| h ^ c)
        .collect()
}

/// Build the inner plaintext `Struct(40400)` for TLS 1.3 New Legitimation.
pub fn build_new_legitimation_plaintext(password: &str, username: &str) -> Vec<u8> {
    let (type_id, secret) = if username.is_empty() {
        (1u32, Sha1::digest(password.as_bytes()).to_vec())
    } else {
        (2u32, password.as_bytes().to_vec())
    };
    let mut sv = StructValue::new(ids::LID_LEGITIMATION_PAYLOAD_STRUCT);
    sv.push(ids::LID_LEGITIMATION_PAYLOAD_TYPE, PValue::UDInt(type_id));
    sv.push(
        ids::LID_LEGITIMATION_PAYLOAD_USERNAME,
        PValue::Blob(BlobValue {
            root_id: 0,
            has_blob_type: false,
            blob_type: 0,
            data: username.as_bytes().to_vec(),
        }),
    );
    sv.push(
        ids::LID_LEGITIMATION_PAYLOAD_PASSWORD,
        PValue::Blob(BlobValue {
            root_id: 0,
            has_blob_type: false,
            blob_type: 0,
            data: secret,
        }),
    );
    let mut out = BytesMut::with_capacity(96);
    PValue::Struct {
        flags: 0x00,
        value: sv,
    }
    .encode(&mut out);
    out.to_vec()
}

/// Compute the AES-256-CBC/PKCS7 ciphertext for TLS 1.3 New Legitimation.
pub fn new_response(
    password: &str,
    username: &str,
    challenge: &[u8],
    oms_secret: &[u8; 32],
) -> Vec<u8> {
    let key = sha256(oms_secret);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&challenge[..16]);
    let plaintext = build_new_legitimation_plaintext(password, username);
    cbc::Encryptor::<aes::Aes256>::new(&key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(&plaintext)
}

/// Whether a TLS legitimation return value indicates rejected credentials
/// (`SessionDelegitimated` 22 / -118, or security subsystem `source=24, generic=3`).
pub fn credentials_refused(value: u64) -> bool {
    let source = (value >> 32) & 0xFF;
    let generic = (value >> 40) & 0x7F;
    let delegitimated = if source == 0 {
        (value & 0xFFFF) == 22 || (value & 0xFFFF) == 0xFF8A
    } else {
        (value & 0xFFFF_FFFF) == 22 || (value & 0xFFFF_FFFF) == 0xFFFF_FF8A
    };
    delegitimated || (source == 24 && generic == 3)
}

fn is_ascii_space(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1f'
    )
}

fn trim_spaces(field: &[char]) -> &[char] {
    let n = field.iter().take_while(|&&c| is_ascii_space(c)).count();
    &field[n..]
}

fn drop_prefix_any_case<'a>(field: &'a [char], prefix: &str) -> Option<&'a [char]> {
    let n = prefix.len();
    if field.len() < n
        || !field[..n]
            .iter()
            .zip(prefix.chars())
            .all(|(c, p)| c.to_ascii_uppercase() == p)
    {
        return None;
    }
    Some(&field[n..])
}

fn model_series(field: &[char]) -> Option<char> {
    let mut found = None;
    for (i, &c) in field.iter().enumerate() {
        if c == '1' || c == '7' {
            let rest: Vec<char> = field[i + 1..]
                .iter()
                .copied()
                .skip_while(|&c| is_ascii_space(c))
                .collect();
            if rest.len() >= 3 && rest[..3].iter().all(|c| c.is_ascii_digit()) {
                found = Some(rest[0]);
            }
        }
    }
    found
}

fn order_number_series(field: &[char]) -> Option<char> {
    if let Some(rest) = drop_prefix_any_case(field, "6FC5") {
        let rest = trim_spaces(rest);
        let sinumerik = rest.len() >= 3
            && ((rest[0] == '5' && rest[1].is_ascii_digit() && rest[2].is_ascii_digit())
                || rest[..3] == ['3', '1', '7']);
        if sinumerik {
            return Some('5');
        }
    }
    if let Some(rest) = drop_prefix_any_case(trim_spaces(field), "6AG2") {
        let rest = trim_spaces(rest);
        if rest.len() >= 3
            && matches!(rest[0], '2' | '5')
            && rest[1].is_ascii_digit()
            && rest[2].is_ascii_digit()
        {
            return Some(rest[0]);
        }
    }
    model_series(field)
}

fn is_s7_1200_g2(field: &[char]) -> bool {
    let field = trim_spaces(field);
    let Some((&'6', rest)) = field.split_first() else {
        return false;
    };
    let rest = match drop_prefix_any_case(rest, "ES7") {
        Some(rest) => rest,
        None => match drop_prefix_any_case(rest, "AG") {
            Some([d, rest @ ..]) if d.is_ascii_digit() => rest,
            _ => return false,
        },
    };
    let p = trim_spaces(rest);
    p.len() >= 10
        && p[0] == '2'
        && p[1] == '1'
        && p[2].is_ascii_digit()
        && p[3] == '-'
        && p[4].is_ascii_digit()
        && p[5].is_ascii_alphabetic()
        && p[6].is_ascii_alphabetic()
        && p[7] == '5'
        && p[8].is_ascii_digit()
        && p[9] == '-'
}

fn firmware_number(field: &[char]) -> Option<u32> {
    let (&letter, rest) = field.split_first()?;
    if !matches!(letter, 'V' | 'v' | 'S' | 's') {
        return None;
    }
    let major_len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
    let (major, rest) = rest.split_at(major_len);
    let (&dot, minor) = rest.split_first()?;
    if dot != '.'
        || !(1..=2).contains(&major.len())
        || !(1..=4).contains(&minor.len())
        || !minor.iter().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let parse_digits = |digits: &[char]| {
        digits
            .iter()
            .fold(0u32, |v, c| 10 * v + (*c as u32 - '0' as u32))
    };
    Some(parse_digits(major) * 100 + parse_digits(minor))
}

/// Decide the TLS legitimation protocol expected by a PLC's PAOM version string
/// (e.g., `"1;6ES7 515-2AM02-0AB0;V3.1"`).
pub fn decide_mode(paom: &str) -> Option<LegitimationMode> {
    if paom.contains('\n') {
        return None;
    }
    let fields: Vec<&str> = paom.split(';').collect();
    if fields.len() < 3 {
        return None;
    }
    let model: Vec<char> = fields[1].chars().collect();
    let fw_chars: Vec<char> = fields[fields.len() - 1].chars().collect();
    let series = order_number_series(&model)?;
    let firmware = firmware_number(&fw_chars)?;
    match series {
        '5' if firmware < 209 => None,
        '5' => Some(if firmware < 301 {
            LegitimationMode::Legacy
        } else {
            LegitimationMode::New
        }),
        '2' if is_s7_1200_g2(&model) => Some(LegitimationMode::New),
        '2' if firmware < 403 => None,
        '2' => Some(if firmware < 407 {
            LegitimationMode::Legacy
        } else {
            LegitimationMode::New
        }),
        '6' if firmware < 2109 => None,
        '6' => Some(LegitimationMode::Legacy),
        _ => None,
    }
}

/// Decide the TLS legitimation mode from a `ServerSessionVersion` `PValue`.
pub fn mode_of_session_version(version: &PValue) -> Option<LegitimationMode> {
    let paom = version
        .as_struct()?
        .get(ids::LID_SESSION_VERSION_SYSTEM_PAOM_STRING)?
        .as_wstring()?;
    decide_mode(paom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decides_firmware_legitimation_modes() {
        assert_eq!(
            decide_mode("1;6ES7 512-1CK01-0AB0;V2.9"),
            Some(LegitimationMode::Legacy)
        );
        assert_eq!(
            decide_mode("1;6ES7 512-1CK01-0AB0;V3.1"),
            Some(LegitimationMode::New)
        );
        assert_eq!(
            decide_mode("1;6ES7 214-1AH50-0XB0;V1.0"),
            Some(LegitimationMode::New)
        );
        assert_eq!(
            decide_mode("1;6ES7 214-1AG40-0XB0;V4.5"),
            Some(LegitimationMode::Legacy)
        );
        assert_eq!(
            decide_mode("1;6ES7 214-1AG40-0XB0;V4.7"),
            Some(LegitimationMode::New)
        );
        assert_eq!(decide_mode("1;6ES7 214-1AG40-0XB0;V4.2"), None);
        assert_eq!(
            decide_mode("1;6FC5 518-4FP00-5AB1;V3.1"),
            Some(LegitimationMode::New)
        );
    }

    #[test]
    fn legacy_and_new_responses_work() {
        let challenge = [0x5Au8; 20];
        let leg = legacy_response("secret", &challenge);
        assert_eq!(leg.len(), 20);

        let ct = new_response("secret", "admin", &challenge, &[0x11u8; 32]);
        assert_eq!(ct.len() % 16, 0);
        assert!(ct.len() >= 32);
    }
}
