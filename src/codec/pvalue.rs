//! Strongly-typed S7CommPlus `PValue` wire encoder/decoder (replaces ~3,300 lines of C# boilerplate).

use crate::codec::vlq::{encode_i32_vlq, encode_i64_vlq, encode_u32_vlq, encode_u64_vlq, Reader};
use crate::consts::{datatype, datatype_flags};
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq)]
pub struct BlobValue {
    pub root_id: u32,
    pub has_blob_type: bool,
    pub blob_type: u8,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StructValue {
    pub struct_id: u32,
    /// When `is_packed` is true (ID in `0x9000_0001..0x9FFF_FFFF` or `0x0200_0001..0x02FF_FFFF`),
    /// the PLC transmits raw packed bytes with an interface timestamp & transport flags.
    pub packed_interface_timestamp: Option<u64>,
    pub packed_transport_flags: u32,
    pub fields: Vec<(u32, PValue)>,
}

impl StructValue {
    pub fn new(struct_id: u32) -> Self {
        Self {
            struct_id,
            packed_interface_timestamp: None,
            packed_transport_flags: 2,
            fields: Vec::new(),
        }
    }

    pub fn is_packed_id(id: u32) -> bool {
        (id > 0x9000_0000 && id < 0x9FFF_FFFF) || (id > 0x0200_0000 && id < 0x02FF_FFFF)
    }

    pub fn get(&self, id: u32) -> Option<&PValue> {
        self.fields.iter().find(|(k, _)| *k == id).map(|(_, v)| v)
    }

    pub fn push(&mut self, id: u32, val: PValue) {
        self.fields.push((id, val));
    }
}

/// Complete S7CommPlus tagged protocol value.
///
/// `flags` (first wire byte) is preserved on array/sparse/struct variants when round-tripping.
#[derive(Clone, Debug, PartialEq)]
pub enum PValue {
    Null,
    Bool(bool),
    USInt(u8),
    UInt(u16),
    UDInt(u32),
    ULInt(u64),
    SInt(i8),
    Int(i16),
    DInt(i32),
    LInt(i64),
    Byte(u8),
    Word(u16),
    DWord(u32),
    LWord(u64),
    Real(f32),
    LReal(f64),
    Timestamp(u64),
    Timespan(i64),
    Rid(u32),
    Aid(u32),
    Blob(BlobValue),
    WString(String),
    S7String(String),
    Struct { flags: u8, value: StructValue },

    // Dense & Address Arrays (`flags` = 0x10 or 0x20)
    BoolArray { flags: u8, values: Vec<bool> },
    USIntArray { flags: u8, values: Vec<u8> },
    UIntArray { flags: u8, values: Vec<u16> },
    UDIntArray { flags: u8, values: Vec<u32> },
    ULIntArray { flags: u8, values: Vec<u64> },
    SIntArray { flags: u8, values: Vec<i8> },
    IntArray { flags: u8, values: Vec<i16> },
    DIntArray { flags: u8, values: Vec<i32> },
    LIntArray { flags: u8, values: Vec<i64> },
    ByteArray { flags: u8, values: Vec<u8> },
    WordArray { flags: u8, values: Vec<u16> },
    DWordArray { flags: u8, values: Vec<u32> },
    LWordArray { flags: u8, values: Vec<u64> },
    RealArray { flags: u8, values: Vec<f32> },
    LRealArray { flags: u8, values: Vec<f64> },
    TimestampArray { flags: u8, values: Vec<u64> },
    TimespanArray { flags: u8, values: Vec<i64> },
    RidArray { flags: u8, values: Vec<u32> },
    AidArray { flags: u8, values: Vec<u32> },
    BlobArray { flags: u8, values: Vec<BlobValue> },
    WStringArray { flags: u8, values: Vec<String> },

    // Sparse Arrays (`flags` = 0x40), terminated by key == 0
    DIntSparseArray(Vec<(u32, i32)>),
    UDIntSparseArray(Vec<(u32, u32)>),
    BlobSparseArray(Vec<(u32, BlobValue)>),
    WStringSparseArray(Vec<(u32, String)>),
}

impl PValue {
    pub fn as_dint(&self) -> Option<i32> {
        match self {
            Self::DInt(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_udint(&self) -> Option<u32> {
        match self {
            Self::UDInt(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_rid(&self) -> Option<u32> {
        match self {
            Self::Rid(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_wstring(&self) -> Option<&str> {
        match self {
            Self::WString(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_s7string(&self) -> Option<&str> {
        match self {
            Self::S7String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_struct(&self) -> Option<&StructValue> {
        match self {
            Self::Struct { value, .. } => Some(value),
            _ => None,
        }
    }

    /// Return the integer value as `i128` for any scalar integer/bit-string variant.
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Self::Bool(v) => Some(i128::from(*v)),
            Self::USInt(v) | Self::Byte(v) => Some(i128::from(*v)),
            Self::UInt(v) | Self::Word(v) => Some(i128::from(*v)),
            Self::UDInt(v) | Self::DWord(v) | Self::Rid(v) | Self::Aid(v) => Some(i128::from(*v)),
            Self::ULInt(v) | Self::LWord(v) | Self::Timestamp(v) => Some(i128::from(*v)),
            Self::SInt(v) => Some(i128::from(*v)),
            Self::Int(v) => Some(i128::from(*v)),
            Self::DInt(v) => Some(i128::from(*v)),
            Self::LInt(v) | Self::Timespan(v) => Some(i128::from(*v)),
            _ => None,
        }
    }

    /// Extract big-endian raw payload bytes for Siemens `Softdatatype` typed decoding.
    pub fn raw_bytes(&self) -> Vec<u8> {
        match self {
            Self::Null => Vec::new(),
            Self::Bool(b) => vec![u8::from(*b)],
            Self::USInt(v) | Self::Byte(v) => vec![*v],
            Self::SInt(v) => vec![*v as u8],
            Self::UInt(v) | Self::Word(v) => v.to_be_bytes().to_vec(),
            Self::Int(v) => v.to_be_bytes().to_vec(),
            Self::UDInt(v) | Self::DWord(v) | Self::Rid(v) | Self::Aid(v) => {
                v.to_be_bytes().to_vec()
            }
            Self::DInt(v) => v.to_be_bytes().to_vec(),
            Self::Real(v) => v.to_bits().to_be_bytes().to_vec(),
            Self::ULInt(v) | Self::LWord(v) | Self::Timestamp(v) => v.to_be_bytes().to_vec(),
            Self::LInt(v) | Self::Timespan(v) => v.to_be_bytes().to_vec(),
            Self::LReal(v) => v.to_bits().to_be_bytes().to_vec(),
            Self::Blob(b) => b.data.clone(),
            Self::WString(s) => s.as_bytes().to_vec(),
            Self::S7String(s) => {
                let raw = s.as_bytes();
                let cur = raw.len().min(254);
                let mut out = Vec::with_capacity(2 + cur);
                out.push(254);
                out.push(cur as u8);
                out.extend_from_slice(&raw[..cur]);
                out
            }
            Self::BoolArray { values, .. } => values.iter().map(|b| u8::from(*b)).collect(),
            Self::USIntArray { values, .. } | Self::ByteArray { values, .. } => values.clone(),
            Self::SIntArray { values, .. } => values.iter().map(|v| *v as u8).collect(),
            Self::UIntArray { values, .. } | Self::WordArray { values, .. } => {
                values.iter().flat_map(|v| v.to_be_bytes()).collect()
            }
            Self::IntArray { values, .. } => values.iter().flat_map(|v| v.to_be_bytes()).collect(),
            Self::UDIntArray { values, .. }
            | Self::DWordArray { values, .. }
            | Self::RidArray { values, .. }
            | Self::AidArray { values, .. } => {
                values.iter().flat_map(|v| v.to_be_bytes()).collect()
            }
            Self::DIntArray { values, .. } => values.iter().flat_map(|v| v.to_be_bytes()).collect(),
            Self::RealArray { values, .. } => values
                .iter()
                .flat_map(|v| v.to_bits().to_be_bytes())
                .collect(),
            Self::ULIntArray { values, .. }
            | Self::LWordArray { values, .. }
            | Self::TimestampArray { values, .. } => {
                values.iter().flat_map(|v| v.to_be_bytes()).collect()
            }
            Self::LIntArray { values, .. } | Self::TimespanArray { values, .. } => {
                values.iter().flat_map(|v| v.to_be_bytes()).collect()
            }
            Self::LRealArray { values, .. } => values
                .iter()
                .flat_map(|v| v.to_bits().to_be_bytes())
                .collect(),
            Self::Struct { value, .. } => {
                if StructValue::is_packed_id(value.struct_id) {
                    if let Some((_, Self::ByteArray { values: b, .. })) = value.fields.first() {
                        return b.clone();
                    }
                }
                let mut buf = BytesMut::new();
                self.encode(&mut buf);
                buf.to_vec()
            }
            _ => {
                let mut buf = BytesMut::new();
                self.encode(&mut buf);
                buf.to_vec()
            }
        }
    }

    /// Encode this `PValue` into S7CommPlus wire format.
    pub fn encode(&self, out: &mut BytesMut) {
        match self {
            Self::Null => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::NULL);
            }
            Self::Bool(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::BOOL);
                out.put_u8(u8::from(*v));
            }
            Self::USInt(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::USINT);
                out.put_u8(*v);
            }
            Self::UInt(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::UINT);
                out.put_u16(*v);
            }
            Self::UDInt(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::UDINT);
                encode_u32_vlq(out, *v);
            }
            Self::ULInt(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::ULINT);
                encode_u64_vlq(out, *v);
            }
            Self::SInt(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::SINT);
                out.put_i8(*v);
            }
            Self::Int(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::INT);
                out.put_i16(*v);
            }
            Self::DInt(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::DINT);
                encode_i32_vlq(out, *v);
            }
            Self::LInt(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::LINT);
                encode_i64_vlq(out, *v);
            }
            Self::Byte(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::BYTE);
                out.put_u8(*v);
            }
            Self::Word(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::WORD);
                out.put_u16(*v);
            }
            Self::DWord(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::DWORD);
                out.put_u32(*v);
            }
            Self::LWord(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::LWORD);
                out.put_u64(*v);
            }
            Self::Real(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::REAL);
                out.put_f32(*v);
            }
            Self::LReal(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::LREAL);
                out.put_f64(*v);
            }
            Self::Timestamp(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::TIMESTAMP);
                out.put_u64(*v);
            }
            Self::Timespan(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::TIMESPAN);
                encode_i64_vlq(out, *v);
            }
            Self::Rid(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::RID);
                out.put_u32(*v);
            }
            Self::Aid(v) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::AID);
                encode_u32_vlq(out, *v);
            }
            Self::Blob(b) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::BLOB);
                encode_u32_vlq(out, b.root_id);
                encode_u32_vlq(out, b.data.len() as u32);
                out.put_slice(&b.data);
            }
            Self::WString(s) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::WSTRING);
                encode_u32_vlq(out, s.len() as u32);
                out.put_slice(s.as_bytes());
            }
            Self::S7String(s) => {
                out.put_u8(datatype_flags::NONE);
                out.put_u8(datatype::S7STRING);
                let raw = s.as_bytes();
                let cur_len = raw.len().min(254);
                let max_len: u8 = 254;
                out.put_u8(max_len);
                out.put_u8(cur_len as u8);
                out.put_slice(&raw[..cur_len]);
            }
            Self::Struct { flags, value } => {
                out.put_u8(*flags);
                out.put_u8(datatype::STRUCT);
                out.put_u32(value.struct_id);
                if StructValue::is_packed_id(value.struct_id) {
                    if let Some((_, Self::ByteArray { values: barr, .. })) = value.fields.first() {
                        out.put_u64(value.packed_interface_timestamp.unwrap_or(0));
                        encode_u32_vlq(out, value.packed_transport_flags);
                        encode_u32_vlq(out, barr.len() as u32);
                        out.put_slice(barr);
                    }
                } else {
                    for (k, v) in &value.fields {
                        encode_u32_vlq(out, *k);
                        v.encode(out);
                    }
                    out.put_u8(0);
                }
            }

            // Dense / Address Arrays
            Self::BoolArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::BOOL);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_u8(u8::from(v));
                }
            }
            Self::USIntArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::USINT);
                encode_u32_vlq(out, values.len() as u32);
                out.put_slice(values);
            }
            Self::UIntArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::UINT);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_u16(v);
                }
            }
            Self::UDIntArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::UDINT);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    encode_u32_vlq(out, v);
                }
            }
            Self::ULIntArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::ULINT);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    encode_u64_vlq(out, v);
                }
            }
            Self::SIntArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::SINT);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_i8(v);
                }
            }
            Self::IntArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::INT);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_i16(v);
                }
            }
            Self::DIntArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::DINT);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    encode_i32_vlq(out, v);
                }
            }
            Self::LIntArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::LINT);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    encode_i64_vlq(out, v);
                }
            }
            Self::ByteArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::BYTE);
                encode_u32_vlq(out, values.len() as u32);
                out.put_slice(values);
            }
            Self::WordArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::WORD);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_u16(v);
                }
            }
            Self::DWordArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::DWORD);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_u32(v);
                }
            }
            Self::LWordArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::LWORD);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_u64(v);
                }
            }
            Self::RealArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::REAL);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_f32(v);
                }
            }
            Self::LRealArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::LREAL);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_f64(v);
                }
            }
            Self::TimestampArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::TIMESTAMP);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_u64(v);
                }
            }
            Self::TimespanArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::TIMESPAN);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    encode_i64_vlq(out, v);
                }
            }
            Self::RidArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::RID);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    out.put_u32(v);
                }
            }
            Self::AidArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::AID);
                encode_u32_vlq(out, values.len() as u32);
                for &v in values {
                    encode_u32_vlq(out, v);
                }
            }
            Self::BlobArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::BLOB);
                encode_u32_vlq(out, values.len() as u32);
                for b in values {
                    encode_u32_vlq(out, b.root_id);
                    encode_u32_vlq(out, b.data.len() as u32);
                    out.put_slice(&b.data);
                }
            }
            Self::WStringArray { flags, values } => {
                out.put_u8(*flags);
                out.put_u8(datatype::WSTRING);
                encode_u32_vlq(out, values.len() as u32);
                for s in values {
                    encode_u32_vlq(out, s.len() as u32);
                    out.put_slice(s.as_bytes());
                }
            }

            // Sparse Arrays
            Self::DIntSparseArray(entries) => {
                out.put_u8(datatype_flags::SPARSE_ARRAY);
                out.put_u8(datatype::DINT);
                for &(k, v) in entries {
                    encode_u32_vlq(out, k);
                    encode_i32_vlq(out, v);
                }
                out.put_u8(0);
            }
            Self::UDIntSparseArray(entries) => {
                out.put_u8(datatype_flags::SPARSE_ARRAY);
                out.put_u8(datatype::UDINT);
                for &(k, v) in entries {
                    encode_u32_vlq(out, k);
                    encode_u32_vlq(out, v);
                }
                out.put_u8(0);
            }
            Self::BlobSparseArray(entries) => {
                out.put_u8(datatype_flags::SPARSE_ARRAY);
                out.put_u8(datatype::BLOB);
                for (k, b) in entries {
                    encode_u32_vlq(out, *k);
                    encode_u32_vlq(out, b.root_id);
                    encode_u32_vlq(out, b.data.len() as u32);
                    out.put_slice(&b.data);
                }
                out.put_u8(0);
            }
            Self::WStringSparseArray(entries) => {
                out.put_u8(datatype_flags::SPARSE_ARRAY);
                out.put_u8(datatype::WSTRING);
                for (k, s) in entries {
                    encode_u32_vlq(out, *k);
                    encode_u32_vlq(out, s.len() as u32);
                    out.put_slice(s.as_bytes());
                }
                out.put_u8(0);
            }
        }
    }

    /// Decode a `PValue` from `reader` (set `disable_vlq = true` only for `SystemEvent`).
    pub fn decode(reader: &mut Reader<'_>, disable_vlq: bool) -> Result<Self> {
        let (flags, dt) = if !disable_vlq {
            (reader.read_u8()?, reader.read_u8()?)
        } else {
            let _ = reader.read_u8()?;
            let f = reader.read_u8()?;
            let _ = reader.read_u8()?;
            let d = reader.read_u8()?;
            (f, d)
        };

        let read_u32_var = |r: &mut Reader<'_>| -> Result<u32> {
            if disable_vlq {
                r.read_u32_be()
            } else {
                r.read_u32_vlq()
            }
        };
        let read_i32_var = |r: &mut Reader<'_>| -> Result<i32> {
            if disable_vlq {
                r.read_i32_be()
            } else {
                r.read_i32_vlq()
            }
        };
        let read_u64_var = |r: &mut Reader<'_>| -> Result<u64> {
            if disable_vlq {
                r.read_u64_be()
            } else {
                r.read_u64_vlq()
            }
        };
        let read_i64_var = |r: &mut Reader<'_>| -> Result<i64> {
            if disable_vlq {
                r.read_i64_be()
            } else {
                r.read_i64_vlq()
            }
        };

        // Strip the extended high bit (0x80) observed on real S7-1500 FW V1.8.4 read replies
        // (`0x80` scalar / `0x90` array) while preserving the original `flags` byte on decoded values.
        let base_flags = flags & !datatype_flags::EXTENDED_MASK;

        if base_flags == datatype_flags::ARRAY || base_flags == datatype_flags::ADDRESS_ARRAY {
            let size = read_u32_var(reader)? as usize;
            let min_elem_bytes: usize = match dt {
                datatype::BOOL | datatype::USINT | datatype::SINT | datatype::BYTE => 1,
                datatype::UINT | datatype::INT | datatype::WORD => 2,
                datatype::DWORD | datatype::REAL | datatype::RID => 4,
                datatype::LWORD | datatype::LREAL | datatype::TIMESTAMP => 8,
                _ => 1,
            };
            let needed = size.checked_mul(min_elem_bytes).ok_or_else(|| {
                S7Error::InvalidFrame(format!("array size overflow: {size} * {min_elem_bytes}"))
            })?;
            if needed > reader.remaining() {
                return Err(S7Error::UnexpectedEof("PValue array elements"));
            }
            return match dt {
                datatype::BOOL => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_u8()? != 0);
                    }
                    Ok(Self::BoolArray { flags, values })
                }
                datatype::USINT => Ok(Self::USIntArray {
                    flags,
                    values: reader.read_bytes(size)?.to_vec(),
                }),
                datatype::UINT => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_u16_be()?);
                    }
                    Ok(Self::UIntArray { flags, values })
                }
                datatype::UDINT => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(read_u32_var(reader)?);
                    }
                    Ok(Self::UDIntArray { flags, values })
                }
                datatype::ULINT => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(read_u64_var(reader)?);
                    }
                    Ok(Self::ULIntArray { flags, values })
                }
                datatype::SINT => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_i8()?);
                    }
                    Ok(Self::SIntArray { flags, values })
                }
                datatype::INT => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_i16_be()?);
                    }
                    Ok(Self::IntArray { flags, values })
                }
                datatype::DINT => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(read_i32_var(reader)?);
                    }
                    Ok(Self::DIntArray { flags, values })
                }
                datatype::LINT => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(read_i64_var(reader)?);
                    }
                    Ok(Self::LIntArray { flags, values })
                }
                datatype::BYTE => Ok(Self::ByteArray {
                    flags,
                    values: reader.read_bytes(size)?.to_vec(),
                }),
                datatype::WORD => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_u16_be()?);
                    }
                    Ok(Self::WordArray { flags, values })
                }
                datatype::DWORD => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_u32_be()?);
                    }
                    Ok(Self::DWordArray { flags, values })
                }
                datatype::LWORD => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_u64_be()?);
                    }
                    Ok(Self::LWordArray { flags, values })
                }
                datatype::REAL => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_f32_be()?);
                    }
                    Ok(Self::RealArray { flags, values })
                }
                datatype::LREAL => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_f64_be()?);
                    }
                    Ok(Self::LRealArray { flags, values })
                }
                datatype::TIMESTAMP => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_u64_be()?);
                    }
                    Ok(Self::TimestampArray { flags, values })
                }
                datatype::TIMESPAN => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(read_i64_var(reader)?);
                    }
                    Ok(Self::TimespanArray { flags, values })
                }
                datatype::RID => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(reader.read_u32_be()?);
                    }
                    Ok(Self::RidArray { flags, values })
                }
                datatype::AID => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(read_u32_var(reader)?);
                    }
                    Ok(Self::AidArray { flags, values })
                }
                datatype::BLOB => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        values.push(decode_blob_body(reader, disable_vlq)?);
                    }
                    Ok(Self::BlobArray { flags, values })
                }
                datatype::WSTRING => {
                    let mut values = Vec::with_capacity(size);
                    for _ in 0..size {
                        let slen = read_u32_var(reader)? as usize;
                        values.push(reader.read_utf8(slen)?);
                    }
                    Ok(Self::WStringArray { flags, values })
                }
                _ => Err(S7Error::UnsupportedDatatype {
                    flags,
                    datatype: dt,
                }),
            };
        }

        if base_flags == datatype_flags::SPARSE_ARRAY {
            return match dt {
                datatype::DINT => {
                    let mut entries = Vec::new();
                    loop {
                        let k = read_u32_var(reader)?;
                        if k == 0 {
                            break;
                        }
                        entries.push((k, read_i32_var(reader)?));
                    }
                    Ok(Self::DIntSparseArray(entries))
                }
                datatype::UDINT => {
                    let mut entries = Vec::new();
                    loop {
                        let k = read_u32_var(reader)?;
                        if k == 0 {
                            break;
                        }
                        entries.push((k, read_u32_var(reader)?));
                    }
                    Ok(Self::UDIntSparseArray(entries))
                }
                datatype::BLOB => {
                    let mut entries = Vec::new();
                    loop {
                        let k = read_u32_var(reader)?;
                        if k == 0 {
                            break;
                        }
                        let root_id = read_u32_var(reader)?;
                        let bsize = read_u32_var(reader)? as usize;
                        let data = reader.read_bytes(bsize)?.to_vec();
                        entries.push((
                            k,
                            BlobValue {
                                root_id,
                                has_blob_type: false,
                                blob_type: 0,
                                data,
                            },
                        ));
                    }
                    Ok(Self::BlobSparseArray(entries))
                }
                datatype::WSTRING => {
                    let mut entries = Vec::new();
                    loop {
                        let k = read_u32_var(reader)?;
                        if k == 0 {
                            break;
                        }
                        let slen = read_u32_var(reader)? as usize;
                        entries.push((k, reader.read_utf8(slen)?));
                    }
                    Ok(Self::WStringSparseArray(entries))
                }
                _ => Err(S7Error::UnsupportedDatatype {
                    flags,
                    datatype: dt,
                }),
            };
        }

        if base_flags != datatype_flags::NONE {
            return Err(S7Error::UnsupportedDatatype {
                flags,
                datatype: dt,
            });
        }

        match dt {
            datatype::NULL => Ok(Self::Null),
            datatype::BOOL => Ok(Self::Bool(reader.read_u8()? != 0)),
            datatype::USINT => Ok(Self::USInt(reader.read_u8()?)),
            datatype::UINT => Ok(Self::UInt(reader.read_u16_be()?)),
            datatype::UDINT => Ok(Self::UDInt(read_u32_var(reader)?)),
            datatype::ULINT => Ok(Self::ULInt(read_u64_var(reader)?)),
            datatype::SINT => Ok(Self::SInt(reader.read_i8()?)),
            datatype::INT => Ok(Self::Int(reader.read_i16_be()?)),
            datatype::DINT => Ok(Self::DInt(read_i32_var(reader)?)),
            datatype::LINT => Ok(Self::LInt(read_i64_var(reader)?)),
            datatype::BYTE => Ok(Self::Byte(reader.read_u8()?)),
            datatype::WORD => Ok(Self::Word(reader.read_u16_be()?)),
            datatype::DWORD => Ok(Self::DWord(reader.read_u32_be()?)),
            datatype::LWORD => Ok(Self::LWord(reader.read_u64_be()?)),
            datatype::REAL => Ok(Self::Real(reader.read_f32_be()?)),
            datatype::LREAL => Ok(Self::LReal(reader.read_f64_be()?)),
            datatype::TIMESTAMP => Ok(Self::Timestamp(reader.read_u64_be()?)),
            datatype::TIMESPAN => Ok(Self::Timespan(read_i64_var(reader)?)),
            datatype::RID => Ok(Self::Rid(reader.read_u32_be()?)),
            datatype::AID => Ok(Self::Aid(read_u32_var(reader)?)),
            datatype::BLOB => Ok(Self::Blob(decode_blob_body(reader, disable_vlq)?)),
            datatype::WSTRING => {
                let slen = read_u32_var(reader)? as usize;
                Ok(Self::WString(reader.read_utf8(slen)?))
            }
            datatype::S7STRING => {
                let max_len = reader.read_u8()? as usize;
                let cur_len = reader.read_u8()? as usize;
                if cur_len > max_len {
                    return Err(S7Error::Protocol(format!(
                        "invalid S7String header: cur_len ({cur_len}) exceeds max_len ({max_len})"
                    )));
                }
                let raw = reader.read_bytes(cur_len)?;
                let s = match std::str::from_utf8(raw) {
                    Ok(valid) => valid.to_owned(),
                    Err(_) => String::from_utf8_lossy(raw).into_owned(),
                };
                Ok(Self::S7String(s))
            }
            datatype::STRUCT => {
                let struct_id = reader.read_u32_be()?;
                let mut sv = StructValue::new(struct_id);
                if StructValue::is_packed_id(struct_id) {
                    sv.packed_interface_timestamp = Some(reader.read_u64_be()?);
                    let tflags = read_u32_var(reader)?;
                    let mut count = read_u32_var(reader)?;
                    if (tflags & (1 << 10)) != 0 {
                        count = read_u32_var(reader)?;
                    }
                    sv.packed_transport_flags = tflags;
                    let bytes = reader.read_bytes(count as usize)?.to_vec();
                    sv.fields.push((
                        struct_id,
                        Self::ByteArray {
                            flags: datatype_flags::ARRAY,
                            values: bytes,
                        },
                    ));
                } else {
                    loop {
                        let k = read_u32_var(reader)?;
                        if k == 0 {
                            break;
                        }
                        let elem = Self::decode(reader, disable_vlq)?;
                        sv.fields.push((k, elem));
                    }
                }
                Ok(Self::Struct { flags, value: sv })
            }
            _ => Err(S7Error::UnsupportedDatatype {
                flags,
                datatype: dt,
            }),
        }
    }
}

fn decode_blob_body(reader: &mut Reader<'_>, disable_vlq: bool) -> Result<BlobValue> {
    let root_id = if disable_vlq {
        reader.read_u32_be()?
    } else {
        reader.read_u32_vlq()?
    };
    let mut has_blob_type = false;
    let mut blob_type = 0u8;
    if root_id > 1 {
        has_blob_type = true;
        let _ = reader.read_u64_be()?;
        blob_type = reader.read_u8()?;
        if !matches!(blob_type, 0x02 | 0x03 | 0x83) {
            return Err(S7Error::Protocol(format!(
                "unsupported extended blob_type 0x{blob_type:02X}"
            )));
        }
    }
    let bsize = if disable_vlq {
        reader.read_u32_be()?
    } else {
        reader.read_u32_vlq()?
    } as usize;
    let data = reader.read_bytes(bsize)?.to_vec();
    Ok(BlobValue {
        root_id,
        has_blob_type,
        blob_type,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s7string_encode_decode_roundtrip_and_validation() {
        let val = PValue::S7String("MOTOR_OK".to_string());
        let mut buf = BytesMut::new();
        val.encode(&mut buf);

        // Wire format: flags=0x00, datatype=0x19, max_len=254, cur_len=8, b"MOTOR_OK"
        assert_eq!(
            &buf[..],
            &[
                datatype_flags::NONE,
                datatype::S7STRING,
                254,
                8,
                b'M',
                b'O',
                b'T',
                b'O',
                b'R',
                b'_',
                b'O',
                b'K',
            ]
        );

        let mut r = Reader::new(&buf);
        let decoded = PValue::decode(&mut r, false).unwrap();
        assert_eq!(decoded, val);
        assert_eq!(decoded.as_s7string(), Some("MOTOR_OK"));
        assert!(r.is_empty());

        // Empty S7String with explicit max_len=32, cur_len=0
        let empty_wire = [datatype_flags::NONE, datatype::S7STRING, 32, 0];
        let mut r_empty = Reader::new(&empty_wire);
        assert_eq!(
            PValue::decode(&mut r_empty, false).unwrap(),
            PValue::S7String(String::new())
        );

        // Truncation of strings longer than 254 bytes on encode
        let long = "A".repeat(300);
        let mut long_buf = BytesMut::new();
        PValue::S7String(long).encode(&mut long_buf);
        assert_eq!(long_buf[2], 254);
        assert_eq!(long_buf[3], 254);
        let mut r_long = Reader::new(&long_buf);
        let decoded_long = PValue::decode(&mut r_long, false).unwrap();
        assert_eq!(decoded_long.as_s7string().map(str::len), Some(254));

        // Reject malformed cur_len > max_len
        let bad_wire = [datatype_flags::NONE, datatype::S7STRING, 4, 10, b'x', b'y'];
        let mut r_bad = Reader::new(&bad_wire);
        assert!(matches!(
            PValue::decode(&mut r_bad, false),
            Err(S7Error::Protocol(_))
        ));
    }
}
