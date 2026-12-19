//! Zero-copy byte reader/writer and S7CommPlus Variable-Length Quantity (VLQ) codec.
//!
//! Conformance-hardened against `s7commplus-lean` (`Vlq.lean` / `VlqSigned.lean`):
//! - 32-bit VLQ rejects >5 continuation groups and out-of-range values.
//! - 64-bit VLQ uses 1..=8 seven-bit groups plus an optional full 8-bit 9th byte.
//! - Signed VLQ uses two's complement over the exact decoded group bit-width.

use crate::consts::ids;
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

/// How the `KeyQualifier` of an `ObjectQualifier` is encoded on the wire:
/// - `Fixed`: big-endian `u32` without trailing `0x00` (plain V1 data requests, V1 SessionKey setup/activation/legitimation).
/// - `Vlq`: VLQ `u32` followed by `0x00` (V2 TLS sessions and V1 SessionKey data requests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum QualifierForm {
    Fixed,
    #[default]
    Vlq,
}

/// Lightweight borrowed cursor for zero-copy decoding of S7CommPlus payloads.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub const fn buf(&self) -> &'a [u8] {
        self.buf
    }

    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    #[inline]
    pub fn peek_u8(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    #[inline]
    pub fn peek_u8_pair(&self) -> Option<(u8, u8)> {
        if self.remaining() < 2 {
            return None;
        }
        Some((self.buf[self.pos], self.buf[self.pos + 1]))
    }

    #[inline]
    pub fn peek_u32_be(&self) -> Option<u32> {
        if self.remaining() < 4 {
            return None;
        }
        Some(u32::from_be_bytes(
            self.buf[self.pos..self.pos + 4].try_into().ok()?,
        ))
    }

    #[inline]
    pub fn read_u8(&mut self) -> Result<u8> {
        if self.pos >= self.buf.len() {
            return Err(S7Error::UnexpectedEof("u8"));
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    #[inline]
    pub fn read_i8(&mut self) -> Result<i8> {
        Ok(self.read_u8()? as i8)
    }

    #[inline]
    pub fn read_u16_be(&mut self) -> Result<u16> {
        let slice = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    #[inline]
    pub fn read_u16_le(&mut self) -> Result<u16> {
        let slice = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    #[inline]
    pub fn read_i16_be(&mut self) -> Result<i16> {
        Ok(self.read_u16_be()? as i16)
    }

    #[inline]
    pub fn read_u32_be(&mut self) -> Result<u32> {
        let slice = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    #[inline]
    pub fn read_u32_le(&mut self) -> Result<u32> {
        let slice = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    #[inline]
    pub fn read_i32_be(&mut self) -> Result<i32> {
        Ok(self.read_u32_be()? as i32)
    }

    #[inline]
    pub fn read_i32_le(&mut self) -> Result<i32> {
        Ok(self.read_u32_le()? as i32)
    }

    #[inline]
    pub fn read_u64_be(&mut self) -> Result<u64> {
        let slice = self.read_bytes(8)?;
        Ok(u64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    #[inline]
    pub fn read_i64_be(&mut self) -> Result<i64> {
        Ok(self.read_u64_be()? as i64)
    }

    #[inline]
    pub fn read_f32_be(&mut self) -> Result<f32> {
        Ok(f32::from_bits(self.read_u32_be()?))
    }

    #[inline]
    pub fn read_f64_be(&mut self) -> Result<f64> {
        Ok(f64::from_bits(self.read_u64_be()?))
    }

    #[inline]
    pub fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.remaining() < len {
            return Err(S7Error::UnexpectedEof("byte slice"));
        }
        let s = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    #[inline]
    pub fn read_remaining(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }

    pub fn read_utf8(&mut self, len: usize) -> Result<String> {
        let raw = self.read_bytes(len)?;
        Ok(String::from_utf8(raw.to_vec())?)
    }

    /// Decode S7CommPlus unsigned 32-bit VLQ (1..=5 bytes, MSB continuation bit `0x80`).
    ///
    /// Rejects >5-byte sequences and values exceeding `u32::MAX`.
    pub fn read_u32_vlq(&mut self) -> Result<u32> {
        let mut raw: u64 = 0;
        for _ in 0..5 {
            let octet = self.read_u8()?;
            raw = (raw << 7) | u64::from(octet & 0x7F);
            if (octet & 0x80) == 0 {
                return u32::try_from(raw)
                    .map_err(|_| S7Error::InvalidFrame(format!("u32 VLQ overflow: 0x{raw:X}")));
            }
        }
        Err(S7Error::InvalidFrame(
            "u32 VLQ exceeded 5 continuation bytes".into(),
        ))
    }

    /// Decode S7CommPlus signed 32-bit VLQ (1..=5 bytes, two's complement over group width).
    ///
    /// Rejects >5-byte sequences and values outside `i32::MIN..=i32::MAX`.
    pub fn read_i32_vlq(&mut self) -> Result<i32> {
        let mut raw: u64 = 0;
        for groups in 1..=5u32 {
            let octet = self.read_u8()?;
            raw = (raw << 7) | u64::from(octet & 0x7F);
            if (octet & 0x80) == 0 {
                let signed = signed_over_groups(raw, groups);
                return i32::try_from(signed)
                    .map_err(|_| S7Error::InvalidFrame(format!("i32 VLQ out of range: {signed}")));
            }
        }
        Err(S7Error::InvalidFrame(
            "i32 VLQ exceeded 5 continuation bytes".into(),
        ))
    }

    /// Decode S7CommPlus unsigned 64-bit VLQ (1..=9 bytes; 9th byte carries full 8 bits).
    pub fn read_u64_vlq(&mut self) -> Result<u64> {
        let mut val: u64 = 0;
        let mut cont = 0u8;
        for _ in 0..8 {
            let octet = self.read_u8()?;
            val = (val << 7) | u64::from(octet & 0x7F);
            cont = octet & 0x80;
            if cont == 0 {
                return Ok(val);
            }
        }
        if cont != 0 {
            let octet = self.read_u8()?;
            val = (val << 8) | u64::from(octet);
        }
        Ok(val)
    }

    /// Decode S7CommPlus signed 64-bit VLQ (1..=9 bytes; 9th byte carries full 8 bits).
    pub fn read_i64_vlq(&mut self) -> Result<i64> {
        let mut raw: u64 = 0;
        let mut cont = 0u8;
        for groups in 1..=8u32 {
            let octet = self.read_u8()?;
            raw = (raw << 7) | u64::from(octet & 0x7F);
            cont = octet & 0x80;
            if cont == 0 {
                return Ok(signed_over_groups(raw, groups) as i64);
            }
        }
        if cont != 0 {
            let octet = self.read_u8()?;
            raw = (raw << 8) | u64::from(octet);
        }
        Ok(raw as i64)
    }
}

/// Interpret `raw` as a two's-complement signed integer of `7 * groups` bits (`groups` in 1..=8).
#[inline]
fn signed_over_groups(raw: u64, groups: u32) -> i128 {
    let width = 1i128 << (7 * groups);
    let v = i128::from(raw);
    if v * 2 >= width {
        v - width
    } else {
        v
    }
}

/// Encode S7CommPlus unsigned 32-bit VLQ into `out`.
pub fn encode_u32_vlq(out: &mut BytesMut, value: u32) {
    let mut bytes = [0u8; 5];
    let mut top = 4usize;
    while top > 0 {
        if (value & (0x7Fu32.wrapping_shl((top * 7) as u32))) > 0 {
            break;
        }
        top -= 1;
    }
    for (j, byte) in bytes.iter_mut().enumerate().take(top + 1) {
        *byte = (((value >> ((top - j) * 7)) & 0x7F) as u8) | 0x80;
    }
    bytes[top] ^= 0x80;
    out.put_slice(&bytes[..=top]);
}

/// Encode S7CommPlus unsigned 32-bit VLQ into a `Vec<u8>`.
pub fn put_u32_vlq(out: &mut Vec<u8>, value: u32) {
    let mut tmp = BytesMut::with_capacity(5);
    encode_u32_vlq(&mut tmp, value);
    out.extend_from_slice(&tmp);
}

/// Encode S7CommPlus signed 32-bit VLQ (compact Siemens PLC form) into `out`.
pub fn encode_i32_vlq(out: &mut BytesMut, value: i32) {
    let mut b = [0u8; 5];
    let mut mag: u64 = if value < 0 {
        !(i64::from(value)) as u64
    } else {
        value as u64
    };
    let mut count = 1usize;
    while count < 5 && mag >= 64 {
        mag >>= 7;
        count += 1;
    }
    let pattern = value as u64;
    for (i, slot) in b.iter_mut().enumerate().take(count) {
        let shift = 7 * (count - 1 - i);
        let cont = if i + 1 < count { 0x80 } else { 0x00 };
        *slot = (((pattern >> shift) & 0x7F) as u8) | cont;
    }
    out.put_slice(&b[..count]);
}

/// Encode S7CommPlus unsigned 64-bit VLQ (including 9-byte Siemens PLC special case).
pub fn encode_u64_vlq(out: &mut BytesMut, value: u64) {
    if value < (1u64 << 56) {
        let mut b = [0u8; 8];
        let mut count = 1usize;
        let mut v = value;
        while v >= 0x80 {
            v >>= 7;
            count += 1;
        }
        for (i, slot) in b.iter_mut().enumerate().take(count) {
            let shift = 7 * (count - 1 - i);
            let cont = if i + 1 < count { 0x80 } else { 0x00 };
            *slot = (((value >> shift) & 0x7F) as u8) | cont;
        }
        out.put_slice(&b[..count]);
    } else {
        // 9-byte Siemens form: 8 continuation bytes carry top 56 bits (`value >> 8`),
        // 9th byte carries all 8 low bits.
        let top = value >> 8;
        let mut b = [0u8; 9];
        for (i, slot) in b.iter_mut().enumerate().take(8) {
            let shift = 7 * (7 - i);
            *slot = (((top >> shift) & 0x7F) as u8) | 0x80;
        }
        b[8] = (value & 0xFF) as u8;
        out.put_slice(&b);
    }
}

/// Encode S7CommPlus unsigned 64-bit VLQ into a `Vec<u8>`.
pub fn put_u64_vlq(out: &mut Vec<u8>, value: u64) {
    let mut tmp = BytesMut::with_capacity(9);
    encode_u64_vlq(&mut tmp, value);
    out.extend_from_slice(&tmp);
}

/// Encode S7CommPlus signed 64-bit VLQ (including 9-byte Siemens PLC special case).
pub fn encode_i64_vlq(out: &mut BytesMut, value: i64) {
    let mag: u64 = if value < 0 {
        !value as u64
    } else {
        value as u64
    };
    let pattern = value as u64;
    if mag < (1u64 << 55) {
        let mut b = [0u8; 8];
        let mut count = 1usize;
        let mut m = mag;
        while count < 8 && m >= 64 {
            m >>= 7;
            count += 1;
        }
        for (i, slot) in b.iter_mut().enumerate().take(count) {
            let shift = 7 * (count - 1 - i);
            let cont = if i + 1 < count { 0x80 } else { 0x00 };
            *slot = (((pattern >> shift) & 0x7F) as u8) | cont;
        }
        out.put_slice(&b[..count]);
    } else {
        let top = pattern >> 8;
        let mut b = [0u8; 9];
        for (i, slot) in b.iter_mut().enumerate().take(8) {
            let shift = 7 * (7 - i);
            *slot = (((top >> shift) & 0x7F) as u8) | 0x80;
        }
        b[8] = (pattern & 0xFF) as u8;
        out.put_slice(&b);
    }
}

/// Encode an S7CommPlus `ObjectQualifier` trailer block with explicit [`QualifierForm`] and `key_qualifier`.
pub fn encode_object_qualifier_with_form(
    out: &mut BytesMut,
    form: QualifierForm,
    key_qualifier: u32,
) {
    use crate::consts::datatype;
    out.put_u32(ids::OBJECT_QUALIFIER);

    // ParentRID = ValueRID(0)
    encode_u32_vlq(out, ids::PARENT_RID);
    out.put_u8(0x00);
    out.put_u8(datatype::RID);
    out.put_u32(0);

    // CompositionAID = ValueAID(0)
    encode_u32_vlq(out, ids::COMPOSITION_AID);
    out.put_u8(0x00);
    out.put_u8(datatype::AID);
    encode_u32_vlq(out, 0);

    // KeyQualifier = ValueUDInt(key_qualifier)
    encode_u32_vlq(out, ids::KEY_QUALIFIER);
    out.put_u8(0x00);
    out.put_u8(datatype::UDINT);
    match form {
        QualifierForm::Fixed => out.put_u32(key_qualifier),
        QualifierForm::Vlq => {
            encode_u32_vlq(out, key_qualifier);
            out.put_u8(0x00);
        }
    }
}

/// Encode standard empty V2/VLQ S7CommPlus `ObjectQualifier` trailer block.
pub fn encode_object_qualifier(out: &mut BytesMut) {
    encode_object_qualifier_with_form(out, QualifierForm::Vlq, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u32_vlq_roundtrip_and_overflow_rejection() {
        let cases = [
            0u32,
            1,
            127,
            128,
            255,
            288,
            16383,
            16384,
            0x7000_0E4E,
            0x8A0E_0001,
            u32::MAX,
        ];
        for v in cases {
            let mut buf = BytesMut::new();
            encode_u32_vlq(&mut buf, v);
            let mut r = Reader::new(&buf);
            assert_eq!(r.read_u32_vlq().unwrap(), v);
            assert!(r.is_empty());
        }

        // Reject >5 continuation bytes
        let too_long = [0x81, 0x80, 0x80, 0x80, 0x80, 0x00];
        assert!(Reader::new(&too_long).read_u32_vlq().is_err());

        // Reject 35-bit overflow (> u32::MAX)
        let overflow = [0x90, 0x80, 0x80, 0x80, 0x00];
        assert!(Reader::new(&overflow).read_u32_vlq().is_err());
    }

    #[test]
    fn i32_vlq_roundtrip_and_siemens_examples() {
        let mut buf = BytesMut::new();
        encode_i32_vlq(&mut buf, -64);
        assert_eq!(&buf[..], &[0x40]);

        buf.clear();
        encode_i32_vlq(&mut buf, -255);
        assert_eq!(&buf[..], &[0xFE, 0x01]);

        buf.clear();
        encode_i32_vlq(&mut buf, -1_234_567);
        assert_eq!(&buf[..], &[0xFF, 0xB4, 0xD2, 0x79]);

        for v in [
            i32::MIN,
            -1_234_567,
            -255,
            -65,
            -64,
            -1,
            0,
            1,
            63,
            64,
            128,
            i32::MAX,
        ] {
            let mut b = BytesMut::new();
            encode_i32_vlq(&mut b, v);
            let mut r = Reader::new(&b);
            assert_eq!(r.read_i32_vlq().unwrap(), v, "failed for i32={v}");
            assert!(r.is_empty());
        }

        // Reject 5-byte out-of-range signed value
        let too_big = [0x88, 0x80, 0x80, 0x80, 0x00]; // +2^31
        assert!(Reader::new(&too_big).read_i32_vlq().is_err());
    }

    #[test]
    fn u64_and_i64_vlq_special_9_byte_boundary() {
        let u64_cases = [
            0u64,
            127,
            128,
            0x00FF_FFFF_FFFF_FFFF,
            0x00FF_FFFF_FFFF_FFFF + 1,
            123_456_789_012_345_678,
            u64::MAX,
        ];
        for v in u64_cases {
            let mut b = BytesMut::new();
            encode_u64_vlq(&mut b, v);
            if v > 0x00FF_FFFF_FFFF_FFFF {
                assert_eq!(b.len(), 9, "must use 9-byte Siemens form for u64={v:#x}");
            }
            let mut r = Reader::new(&b);
            assert_eq!(r.read_u64_vlq().unwrap(), v, "failed for u64={v:#x}");
            assert!(r.is_empty());
        }

        let i64_cases = [
            i64::MIN,
            -0x0080_0000_0000_0000,
            -0x007F_FFFF_FFFF_FFFF,
            -64,
            -1,
            0,
            63,
            0x007F_FFFF_FFFF_FFFF,
            0x007F_FFFF_FFFF_FFFF + 1,
            i64::MAX,
        ];
        for v in i64_cases {
            let mut b = BytesMut::new();
            encode_i64_vlq(&mut b, v);
            let mut r = Reader::new(&b);
            assert_eq!(r.read_i64_vlq().unwrap(), v, "failed for i64={v}");
            assert!(r.is_empty());
        }

        // Conformance check: 9 bytes of 0xFF decodes to -1i64
        assert_eq!(Reader::new(&[0xFF; 9]).read_i64_vlq().unwrap(), -1);
    }

    #[test]
    fn qualifier_fixed_vs_vlq_encoding() {
        let mut fixed = BytesMut::new();
        encode_object_qualifier_with_form(&mut fixed, QualifierForm::Fixed, 5);
        assert_eq!(&fixed[fixed.len() - 4..], &5u32.to_be_bytes());

        let mut vlq = BytesMut::new();
        encode_object_qualifier_with_form(&mut vlq, QualifierForm::Vlq, 5);
        assert_eq!(&vlq[vlq.len() - 2..], &[5, 0]);
    }
}
