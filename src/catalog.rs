//! Indexed symbolic PLC tag catalog (`SymbolCatalog` + `SymbolicTag`) with hardware-accurate
//! `WriteForm` encoding (`CHAR -> USInt`, `STRING/DATE_AND_TIME -> USIntArray`, `WSTRING -> UIntArray`).

use crate::browse::VarInfo;
use crate::codec::PValue;
use crate::consts::{datatype as dt, datatype_flags, softdatatype as sdt};
use crate::pdu::ItemAddress;
use crate::values::{decode_tag_value, encode_tag_value, S7TagValue, ValueError};
use std::collections::BTreeMap;

/// Hardware-accepted wire encoding form when writing a symbolic tag (`SetMultiVariables`).
///
/// Verified against S7-1500 FW V2.9+ and PLCSIM Advanced V8 (`s7commplus-rust` `catalog.rs`):
/// - `CHAR` writes as scalar `USInt`
/// - `STRING` & `DATE_AND_TIME` write as `USIntArray`
/// - `WSTRING` writes as `UIntArray`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteForm {
    Scalar(u8),
    Array(u8),
}

/// Map a Siemens `softdatatype` to its read/scalar wire `PValue` datatype code.
pub fn wire_type(softdatatype: u8) -> Option<u8> {
    Some(match softdatatype {
        sdt::BOOL | sdt::BBOOL => dt::BOOL,
        sdt::BYTE | sdt::CHAR | 200 => dt::BYTE,
        sdt::WORD | sdt::S5TIME | 144..=156 | 168..=170 => dt::WORD,
        sdt::INT | 160..=164 | 192 | 193 | 195..=197 => dt::INT,
        sdt::DWORD | 128..=130 | 134 | 171 => dt::DWORD,
        sdt::DINT | sdt::TIME => dt::DINT,
        sdt::REAL => dt::REAL,
        sdt::DATE | sdt::UINT | sdt::WCHAR | 173..=175 | 208..=210 => dt::UINT,
        sdt::TIMEOFDAY | sdt::UDINT | 201 => dt::UDINT,
        sdt::DATEANDTIME | sdt::LDT => dt::TIMESTAMP,
        sdt::STRING => dt::S7STRING,
        sdt::LREAL => dt::LREAL,
        sdt::ULINT | sdt::LTOD => dt::ULINT,
        sdt::LINT => dt::LINT,
        sdt::LWORD => dt::LWORD,
        sdt::USINT => dt::USINT,
        sdt::SINT => dt::SINT,
        sdt::WSTRING => dt::WSTRING,
        sdt::LTIME => dt::TIMESPAN,
        _ => return None,
    })
}

/// Map a Siemens `softdatatype` to the hardware-accepted `WriteForm`.
pub fn write_form(softdatatype: u8) -> Option<WriteForm> {
    Some(match softdatatype {
        sdt::CHAR => WriteForm::Scalar(dt::USINT),
        sdt::STRING | sdt::DATEANDTIME => WriteForm::Array(dt::USINT),
        sdt::WSTRING => WriteForm::Array(dt::UINT),
        other => WriteForm::Scalar(wire_type(other)?),
    })
}

fn be_u64_exact(raw: &[u8], expected: usize) -> Result<u64, ValueError> {
    if raw.len() != expected {
        return Err(ValueError::Range(format!(
            "expected {expected} big-endian bytes, got {}",
            raw.len()
        )));
    }
    Ok(raw.iter().fold(0, |acc, &b| (acc << 8) | u64::from(b)))
}

/// Convert raw big-endian encoded bytes into a wire [`PValue`] matching `form`.
pub fn raw_to_write_pvalue(form: WriteForm, raw: &[u8]) -> Result<PValue, ValueError> {
    match form {
        WriteForm::Array(dt::USINT) => Ok(PValue::USIntArray {
            flags: datatype_flags::ARRAY,
            values: raw.to_vec(),
        }),
        WriteForm::Array(dt::BYTE) => Ok(PValue::ByteArray {
            flags: datatype_flags::ARRAY,
            values: raw.to_vec(),
        }),
        WriteForm::Array(dt::UINT) => {
            if raw.len() % 2 != 0 {
                return Err(ValueError::Range(format!(
                    "UIntArray byte length must be even, got {}",
                    raw.len()
                )));
            }
            let values = raw
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            Ok(PValue::UIntArray {
                flags: datatype_flags::ARRAY,
                values,
            })
        }
        WriteForm::Array(other) => Err(ValueError::Type(format!(
            "unsupported array WriteForm datatype 0x{other:02X}"
        ))),
        WriteForm::Scalar(datatype) => match datatype {
            dt::BOOL => Ok(PValue::Bool(be_u64_exact(raw, 1)? != 0)),
            dt::USINT => Ok(PValue::USInt(be_u64_exact(raw, 1)? as u8)),
            dt::BYTE => Ok(PValue::Byte(be_u64_exact(raw, 1)? as u8)),
            dt::SINT => Ok(PValue::SInt(be_u64_exact(raw, 1)? as u8 as i8)),
            dt::UINT => Ok(PValue::UInt(be_u64_exact(raw, 2)? as u16)),
            dt::WORD => Ok(PValue::Word(be_u64_exact(raw, 2)? as u16)),
            dt::INT => Ok(PValue::Int(be_u64_exact(raw, 2)? as u16 as i16)),
            dt::UDINT => Ok(PValue::UDInt(be_u64_exact(raw, 4)? as u32)),
            dt::DWORD => Ok(PValue::DWord(be_u64_exact(raw, 4)? as u32)),
            dt::DINT => Ok(PValue::DInt(be_u64_exact(raw, 4)? as u32 as i32)),
            dt::REAL => Ok(PValue::Real(f32::from_bits(be_u64_exact(raw, 4)? as u32))),
            dt::ULINT => Ok(PValue::ULInt(be_u64_exact(raw, 8)?)),
            dt::LWORD => Ok(PValue::LWord(be_u64_exact(raw, 8)?)),
            dt::LINT => Ok(PValue::LInt(be_u64_exact(raw, 8)? as i64)),
            dt::LREAL => Ok(PValue::LReal(f64::from_bits(be_u64_exact(raw, 8)?))),
            dt::TIMESTAMP => Ok(PValue::Timestamp(be_u64_exact(raw, 8)?)),
            dt::TIMESPAN => Ok(PValue::Timespan(be_u64_exact(raw, 8)? as i64)),
            other => Err(ValueError::Type(format!(
                "unsupported scalar WriteForm datatype 0x{other:02X}"
            ))),
        },
    }
}

/// One browsed symbolic PLC variable with its wire address and type metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolicTag {
    pub name: String,
    pub access_area: u32,
    pub lids: Vec<u32>,
    pub softdatatype: u8,
    pub symbol_crc: u32,
    pub array_dimensions: Vec<(i32, u32)>,
    pub string_length: u32,
    pub opt_address: u32,
    pub opt_bitoffset: u8,
    pub nonopt_address: u32,
    pub nonopt_bitoffset: u8,
    pub hmi_accessible: bool,
    pub hmi_readonly: bool,
    pub hmi_visible: bool,
}

impl SymbolicTag {
    pub fn from_var_info(item: &VarInfo) -> Option<Self> {
        let (access_area, lids) = item.address()?;
        if lids.is_empty() {
            return None;
        }
        Some(Self {
            name: item.name.clone(),
            access_area,
            lids,
            softdatatype: item.softdatatype,
            symbol_crc: item.symbol_crc,
            array_dimensions: item.array_dimensions.clone(),
            string_length: item.string_length,
            opt_address: item.opt_address,
            opt_bitoffset: item.opt_bitoffset,
            nonopt_address: item.nonopt_address,
            nonopt_bitoffset: item.nonopt_bitoffset,
            hmi_accessible: item.hmi_accessible,
            hmi_readonly: item.hmi_readonly,
            hmi_visible: item.hmi_visible,
        })
    }

    /// Build the wire `ItemAddress` (always with `symbol_crc = 0` for real-PLC compatibility).
    pub fn address(&self) -> ItemAddress {
        ItemAddress::symbolic(self.access_area, self.lids.clone())
    }

    /// Decode a received `PValue` using this tag's Siemens `softdatatype`.
    pub fn decode_pvalue(&self, pval: &PValue) -> S7TagValue {
        // Handle direct WString / S7String PValues transparently as well as raw byte arrays.
        match (self.softdatatype, pval) {
            (sdt::STRING, PValue::S7String(s)) | (sdt::WSTRING, PValue::WString(s)) => {
                S7TagValue::String(s.clone())
            }
            _ => decode_tag_value(self.softdatatype, &pval.raw_bytes()),
        }
    }

    /// Encode a high-level `S7TagValue` into the hardware-accepted `PValue` for writing.
    pub fn encode_write_pvalue(&self, value: &S7TagValue) -> Result<PValue, ValueError> {
        let form = write_form(self.softdatatype).ok_or_else(|| {
            ValueError::Type(format!(
                "no S7CommPlus write form for `{}` (softdatatype={})",
                self.name, self.softdatatype
            ))
        })?;
        let raw = encode_tag_value(self.softdatatype, value, self.string_length)?;
        raw_to_write_pvalue(form, &raw)
    }
}

/// Whether `candidate` is a descendant member of struct/array prefix `parent`
/// (`"DB1.Motor.Speed"` matches `"DB1.Motor"`, `"DB1.Arr[0]"` matches `"DB1.Arr"`,
/// while `"DB1.Motor2"` does NOT match `"DB1.Motor"`).
pub fn is_symbol_member(parent: &str, candidate: &str) -> bool {
    let Some(rest) = candidate.strip_prefix(parent) else {
        return false;
    };
    rest.starts_with('.') || rest.starts_with('[')
}

/// Normalize a TIA Portal / OPC-UA style quoted symbolic path (`"DB1_Demo"."Motor"."Speed"`)
/// into canonical dot-path form (`DB1_Demo.Motor.Speed`).
pub fn normalize_symbol_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if ch != '"' {
            out.push(ch);
        }
    }
    out
}

/// Name-indexed snapshot of all browsed symbolic PLC variables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolCatalog {
    tags: Vec<SymbolicTag>,
    index: BTreeMap<String, usize>,
}

impl SymbolCatalog {
    pub fn from_var_infos(vars: &[VarInfo]) -> Self {
        let mut tags = Vec::with_capacity(vars.len());
        let mut index = BTreeMap::new();
        for v in vars {
            if let Some(tag) = SymbolicTag::from_var_info(v) {
                if !index.contains_key(&tag.name) {
                    let pos = tags.len();
                    index.insert(tag.name.clone(), pos);
                    tags.push(tag);
                }
            }
        }
        Self { tags, index }
    }

    /// Resolve a symbolic tag by exact or quoted path (e.g. `DB1.Motor.Speed` or `"DB1"."Motor"."Speed"`).
    pub fn resolve(&self, name: &str) -> Option<&SymbolicTag> {
        if let Some(&idx) = self.index.get(name) {
            return Some(&self.tags[idx]);
        }
        let norm = normalize_symbol_path(name);
        self.index.get(&norm).map(|&idx| &self.tags[idx])
    }

    /// Return all leaf tags beneath a struct/UDT/array/DB prefix `parent`.
    pub fn members(&self, parent: &str) -> Vec<&SymbolicTag> {
        let norm = normalize_symbol_path(parent);
        self.tags
            .iter()
            .filter(|t| is_symbol_member(&norm, &t.name))
            .collect()
    }

    /// Return immediate hierarchical child entries (either direct leaf tags or child containers)
    /// under `prefix` (e.g. `"DB1_Demo"` or `"DB1_Demo.Motor"`), suitable for tree browsers.
    pub fn direct_children(&self, prefix: &str) -> Vec<CatalogChild<'_>> {
        let norm = normalize_symbol_path(prefix);
        let mut folders: BTreeMap<String, String> = BTreeMap::new();
        let mut leaves: Vec<(&str, &SymbolicTag)> = Vec::new();

        for tag in &self.tags {
            let Some(rest) = tag.name.strip_prefix(&norm) else {
                continue;
            };
            let trimmed = if let Some(after_dot) = rest.strip_prefix('.') {
                after_dot
            } else if rest.starts_with('[') {
                rest
            } else {
                continue;
            };

            // Split the next path segment (up to `.` or non-leading `[`)
            let next_sep = trimmed
                .char_indices()
                .skip(1)
                .find(|&(_, c)| c == '.' || c == '[')
                .map(|(i, _)| i);

            match next_sep {
                None => leaves.push((trimmed, tag)),
                Some(sep_idx) => {
                    let seg = &trimmed[..sep_idx];
                    let full_child = if seg.starts_with('[') {
                        format!("{norm}{seg}")
                    } else {
                        format!("{norm}.{seg}")
                    };
                    folders.entry(full_child).or_insert_with(|| seg.to_owned());
                }
            }
        }

        let mut out = Vec::with_capacity(folders.len() + leaves.len());
        for (full_path, seg_name) in folders {
            out.push(CatalogChild::Container {
                segment: seg_name,
                full_path,
            });
        }
        for (seg_name, tag) in leaves {
            out.push(CatalogChild::Leaf {
                segment: seg_name.to_owned(),
                tag,
            });
        }
        out
    }

    pub fn len(&self) -> usize {
        self.tags.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, SymbolicTag> {
        self.tags.iter()
    }
}

/// One immediate child returned by [`SymbolCatalog::direct_children`].
#[derive(Debug, Clone)]
pub enum CatalogChild<'a> {
    Container {
        segment: String,
        full_path: String,
    },
    Leaf {
        segment: String,
        tag: &'a SymbolicTag,
    },
}
