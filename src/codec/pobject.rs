//! S7CommPlus `PObject` hierarchy, `PVarnameList`, `PVartypeList`, and `POffsetInfoType`.

use crate::codec::pvalue::PValue;
use crate::codec::vlq::{encode_u32_vlq, Reader};
use crate::consts::element_id;
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

/// Variable name table embedded inside `ExploreResponse` TypeInfo objects (`0xAC`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PVarnameList {
    pub names: Vec<String>,
}

impl PVarnameList {
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let mut names = Vec::new();
        let mut block_len = reader.read_u16_be()? as usize;
        while block_len > 0 {
            let block_end = reader.pos() + block_len;
            while reader.pos() < block_end {
                let name_len = reader.read_u8()? as usize;
                let name = reader.read_utf8(name_len)?;
                let _null_sep = reader.read_u8()?;
                names.push(name);
            }
            block_len = reader.read_u16_be()? as usize;
        }
        Ok(Self { names })
    }
}

/// All 9 Siemens S7-1200/1500 `POffsetInfoType` binary layouts inside `PVartypeListElement`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OffsetInfo {
    Std {
        optimized_addr: u32,
        non_optimized_addr: u32,
    },
    String {
        max_len: u16,
        total_len: u16,
        optimized_addr: u32,
        non_optimized_addr: u32,
    },
    Array1Dim {
        unspec1: u16,
        unspec2: u16,
        optimized_addr: u32,
        non_optimized_addr: u32,
        lower_bound: i32,
        element_count: u32,
    },
    ArrayMDim {
        unspec1: u16,
        unspec2: u16,
        optimized_addr: u32,
        non_optimized_addr: u32,
        lower_bound: i32,
        element_count: u32,
        mdim_lower_bounds: [i32; 6],
        mdim_element_counts: [u32; 6],
    },
    Struct {
        unspec1: u16,
        unspec2: u16,
        optimized_addr: u32,
        non_optimized_addr: u32,
        relation_id: u32,
        info: [u32; 4],
    },
    Struct1Dim {
        unspec1: u16,
        unspec2: u16,
        optimized_addr: u32,
        non_optimized_addr: u32,
        lower_bound: i32,
        element_count: u32,
        non_opt_struct_size: u32,
        opt_struct_size: u32,
        relation_id: u32,
        info: [u32; 4],
    },
    StructMDim {
        unspec1: u16,
        unspec2: u16,
        optimized_addr: u32,
        non_optimized_addr: u32,
        lower_bound: i32,
        element_count: u32,
        mdim_lower_bounds: [i32; 6],
        mdim_element_counts: [u32; 6],
        non_opt_struct_size: u32,
        opt_struct_size: u32,
        relation_id: u32,
        info: [u32; 4],
    },
    FbSfb {
        unspec1: u16,
        unspec2: u16,
        optimized_addr: u32,
        non_optimized_addr: u32,
        relation_id: u32,
        info: [u32; 4],
        retain_offset: u32,
        volatile_offset: u32,
    },
    FbArray {
        unspec1: u16,
        unspec2: u16,
        optimized_addr: u32,
        non_optimized_addr: u32,
        relation_id: u32,
        info: [u32; 4],
        retain_offset: u32,
        volatile_offset: u32,
        element_count: u32,
        classic_size: u32,
        retain_size: u32,
        volatile_size: u32,
        mdim_lower_bounds: [i32; 6],
        mdim_element_counts: [u32; 6],
    },
}

impl OffsetInfo {
    pub fn relation_id(&self) -> Option<u32> {
        match self {
            Self::Struct { relation_id, .. }
            | Self::Struct1Dim { relation_id, .. }
            | Self::StructMDim { relation_id, .. }
            | Self::FbSfb { relation_id, .. }
            | Self::FbArray { relation_id, .. } => Some(*relation_id),
            _ => None,
        }
    }

    pub fn opt_addr(&self) -> u32 {
        match self {
            Self::Std { optimized_addr, .. }
            | Self::String { optimized_addr, .. }
            | Self::Array1Dim { optimized_addr, .. }
            | Self::ArrayMDim { optimized_addr, .. }
            | Self::Struct { optimized_addr, .. }
            | Self::Struct1Dim { optimized_addr, .. }
            | Self::StructMDim { optimized_addr, .. }
            | Self::FbSfb { optimized_addr, .. }
            | Self::FbArray { optimized_addr, .. } => *optimized_addr,
        }
    }

    pub fn nonopt_addr(&self) -> u32 {
        match self {
            Self::Std {
                non_optimized_addr, ..
            }
            | Self::String {
                non_optimized_addr, ..
            }
            | Self::Array1Dim {
                non_optimized_addr, ..
            }
            | Self::ArrayMDim {
                non_optimized_addr, ..
            }
            | Self::Struct {
                non_optimized_addr, ..
            }
            | Self::Struct1Dim {
                non_optimized_addr, ..
            }
            | Self::StructMDim {
                non_optimized_addr, ..
            }
            | Self::FbSfb {
                non_optimized_addr, ..
            }
            | Self::FbArray {
                non_optimized_addr, ..
            } => *non_optimized_addr,
        }
    }

    /// Declared max length for STRING/WSTRING (`unspecified1` on non-String kinds).
    pub fn string_max_len(&self) -> u32 {
        match self {
            Self::String { max_len, .. } => u32::from(*max_len),
            Self::Array1Dim { unspec1, .. }
            | Self::ArrayMDim { unspec1, .. }
            | Self::Struct { unspec1, .. }
            | Self::Struct1Dim { unspec1, .. }
            | Self::StructMDim { unspec1, .. }
            | Self::FbSfb { unspec1, .. }
            | Self::FbArray { unspec1, .. } => u32::from(*unspec1),
            Self::Std { .. } => 0,
        }
    }

    pub fn decode(reader: &mut Reader<'_>, kind: u8) -> Result<Self> {
        match kind {
            0 => {
                let unspec1 = reader.read_u16_le()?;
                let unspec2 = reader.read_u16_le()?;
                let optimized_addr = reader.read_u32_le()?;
                let non_optimized_addr = reader.read_u32_le()?;
                let relation_id = reader.read_u32_le()?;
                let info = [
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                ];
                let retain_offset = reader.read_u32_le()?;
                let volatile_offset = reader.read_u32_le()?;
                let element_count = reader.read_u32_le()?;
                let classic_size = reader.read_u32_le()?;
                let retain_size = reader.read_u32_le()?;
                let volatile_size = reader.read_u32_le()?;
                let mut mdim_lower_bounds = [0i32; 6];
                for v in &mut mdim_lower_bounds {
                    *v = reader.read_i32_le()?;
                }
                let mut mdim_element_counts = [0u32; 6];
                for v in &mut mdim_element_counts {
                    *v = reader.read_u32_le()?;
                }
                Ok(Self::FbArray {
                    unspec1,
                    unspec2,
                    optimized_addr,
                    non_optimized_addr,
                    relation_id,
                    info,
                    retain_offset,
                    volatile_offset,
                    element_count,
                    classic_size,
                    retain_size,
                    volatile_size,
                    mdim_lower_bounds,
                    mdim_element_counts,
                })
            }
            1 | 8 => {
                let a = u32::from(reader.read_u16_le()?);
                let b = u32::from(reader.read_u16_le()?);
                let (optimized_addr, non_optimized_addr) = if kind == 8 { (a, b) } else { (b, a) };
                Ok(Self::Std {
                    optimized_addr,
                    non_optimized_addr,
                })
            }
            2 | 9 => {
                // Struct-member form (kind 2) sends `max_len` and `total_len` swapped vs top-level (kind 9).
                let a = reader.read_u16_le()?;
                let b = reader.read_u16_le()?;
                let (max_len, total_len) = if kind == 2 { (b, a) } else { (a, b) };
                Ok(Self::String {
                    max_len,
                    total_len,
                    optimized_addr: reader.read_u32_le()?,
                    non_optimized_addr: reader.read_u32_le()?,
                })
            }
            3 | 10 => Ok(Self::Array1Dim {
                unspec1: reader.read_u16_le()?,
                unspec2: reader.read_u16_le()?,
                optimized_addr: reader.read_u32_le()?,
                non_optimized_addr: reader.read_u32_le()?,
                lower_bound: reader.read_i32_le()?,
                element_count: reader.read_u32_le()?,
            }),
            4 | 11 => {
                let unspec1 = reader.read_u16_le()?;
                let unspec2 = reader.read_u16_le()?;
                let optimized_addr = reader.read_u32_le()?;
                let non_optimized_addr = reader.read_u32_le()?;
                let lower_bound = reader.read_i32_le()?;
                let element_count = reader.read_u32_le()?;
                let mut mdim_lower_bounds = [0i32; 6];
                for v in &mut mdim_lower_bounds {
                    *v = reader.read_i32_le()?;
                }
                let mut mdim_element_counts = [0u32; 6];
                for v in &mut mdim_element_counts {
                    *v = reader.read_u32_le()?;
                }
                Ok(Self::ArrayMDim {
                    unspec1,
                    unspec2,
                    optimized_addr,
                    non_optimized_addr,
                    lower_bound,
                    element_count,
                    mdim_lower_bounds,
                    mdim_element_counts,
                })
            }
            5 | 12 => Ok(Self::Struct {
                unspec1: reader.read_u16_le()?,
                unspec2: reader.read_u16_le()?,
                optimized_addr: reader.read_u32_le()?,
                non_optimized_addr: reader.read_u32_le()?,
                relation_id: reader.read_u32_le()?,
                info: [
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                ],
            }),
            6 | 13 => Ok(Self::Struct1Dim {
                unspec1: reader.read_u16_le()?,
                unspec2: reader.read_u16_le()?,
                optimized_addr: reader.read_u32_le()?,
                non_optimized_addr: reader.read_u32_le()?,
                lower_bound: reader.read_i32_le()?,
                element_count: reader.read_u32_le()?,
                non_opt_struct_size: reader.read_u32_le()?,
                opt_struct_size: reader.read_u32_le()?,
                relation_id: reader.read_u32_le()?,
                info: [
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                ],
            }),
            7 | 14 => {
                let unspec1 = reader.read_u16_le()?;
                let unspec2 = reader.read_u16_le()?;
                let optimized_addr = reader.read_u32_le()?;
                let non_optimized_addr = reader.read_u32_le()?;
                let lower_bound = reader.read_i32_le()?;
                let element_count = reader.read_u32_le()?;
                let mut mdim_lower_bounds = [0i32; 6];
                for v in &mut mdim_lower_bounds {
                    *v = reader.read_i32_le()?;
                }
                let mut mdim_element_counts = [0u32; 6];
                for v in &mut mdim_element_counts {
                    *v = reader.read_u32_le()?;
                }
                Ok(Self::StructMDim {
                    unspec1,
                    unspec2,
                    optimized_addr,
                    non_optimized_addr,
                    lower_bound,
                    element_count,
                    mdim_lower_bounds,
                    mdim_element_counts,
                    non_opt_struct_size: reader.read_u32_le()?,
                    opt_struct_size: reader.read_u32_le()?,
                    relation_id: reader.read_u32_le()?,
                    info: [
                        reader.read_u32_le()?,
                        reader.read_u32_le()?,
                        reader.read_u32_le()?,
                        reader.read_u32_le()?,
                    ],
                })
            }
            15 => Ok(Self::FbSfb {
                unspec1: reader.read_u16_le()?,
                unspec2: reader.read_u16_le()?,
                optimized_addr: reader.read_u32_le()?,
                non_optimized_addr: reader.read_u32_le()?,
                relation_id: reader.read_u32_le()?,
                info: [
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                    reader.read_u32_le()?,
                ],
                retain_offset: reader.read_u32_le()?,
                volatile_offset: reader.read_u32_le()?,
            }),
            other => Err(S7Error::Protocol(format!(
                "unknown POffsetInfoType kind {other}"
            ))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PVartypeListElement {
    pub lid: u32,
    pub symbol_crc: u32,
    pub soft_datatype: u8,
    pub attribute_flags: u16,
    pub bitoffset_info_flags: u8,
    pub offset_info: OffsetInfo,
}

impl PVartypeListElement {
    pub fn hmi_visible(&self) -> bool {
        (self.attribute_flags & 0x0800) != 0
    }

    pub fn hmi_accessible(&self) -> bool {
        (self.attribute_flags & 0x0200) != 0
    }

    pub fn hmi_readonly(&self) -> bool {
        (self.attribute_flags & 0x0400) != 0
    }

    pub fn offset_kind(&self) -> u8 {
        ((self.attribute_flags & 0xF000) >> 12) as u8
    }

    pub fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let lid = reader.read_u32_le()?;
        let symbol_crc = reader.read_u32_le()?;
        let soft_datatype = reader.read_u8()?;
        let attribute_flags = reader.read_u16_be()?;
        let offset_kind = ((attribute_flags & 0xF000) >> 12) as u8;
        let bitoffset_info_flags = reader.read_u8()?;
        let offset_info = OffsetInfo::decode(reader, offset_kind)?;
        Ok(Self {
            lid,
            symbol_crc,
            soft_datatype,
            attribute_flags,
            bitoffset_info_flags,
            offset_info,
        })
    }
}

/// Variable type table embedded inside `ExploreResponse` TypeInfo objects (`0xAB`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PVartypeList {
    pub first_id: u32,
    pub elements: Vec<PVartypeListElement>,
}

impl PVartypeList {
    pub fn decode(reader: &mut Reader<'_>) -> Result<Self> {
        let mut block_len = reader.read_u16_be()? as usize;
        let mut block_end = reader.pos() + block_len;
        let first_id = reader.read_u32_le()?;
        let mut elements = Vec::new();

        while block_len > 0 {
            while reader.pos() < block_end {
                elements.push(PVartypeListElement::decode(reader)?);
            }
            block_len = reader.read_u16_be()? as usize;
            block_end = reader.pos() + block_len;
        }
        Ok(Self { first_id, elements })
    }
}

/// Hierarchical S7CommPlus protocol object (`0xA1 ... 0xA2`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PObject {
    pub relation_id: u32,
    pub class_id: u32,
    pub class_flags: u32,
    pub attribute_id: u32,
    /// Present on the wire only when `attribute_id != 0` (`s7commplus-lean` `Tree.lean`).
    pub attribute_flags: u32,
    pub attributes: Vec<(u32, PValue)>,
    pub children: Vec<PObject>,
    pub relations: Vec<(u32, u32)>,
    pub vartype_list: Option<PVartypeList>,
    pub varname_list: Option<PVarnameList>,
}

impl PObject {
    pub fn new(relation_id: u32, class_id: u32, attribute_id: u32) -> Self {
        Self {
            relation_id,
            class_id,
            class_flags: 0,
            attribute_id,
            attribute_flags: 0,
            ..Default::default()
        }
    }

    /// TCOM (standard non-optimized) struct size carried in attribute `1502`, if any.
    pub fn tcom_size(&self) -> u32 {
        self.get_attribute(crate::consts::ids::TI_TCOM_SIZE)
            .and_then(PValue::as_i128)
            .map(|v| v as u32)
            .unwrap_or(0)
    }

    /// TypeInfo modification timestamp bytes carried in attribute `529`, if any.
    pub fn modification_time(&self) -> Option<Vec<u8>> {
        self.get_attribute(crate::consts::ids::VARIABLE_TYPE_STRUCT_MODIFICATION_TIME)
            .map(PValue::raw_bytes)
    }

    pub fn add_attribute(&mut self, id: u32, value: PValue) {
        self.attributes.push((id, value));
    }

    pub fn get_attribute(&self, id: u32) -> Option<&PValue> {
        self.attributes
            .iter()
            .find(|(k, _)| *k == id)
            .map(|(_, v)| v)
    }

    pub fn add_child(&mut self, child: PObject) {
        self.children.push(child);
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(element_id::START_OF_OBJECT);
        out.put_u32(self.relation_id);
        encode_u32_vlq(out, self.class_id);
        encode_u32_vlq(out, self.class_flags);
        encode_u32_vlq(out, self.attribute_id);
        if self.attribute_id != 0 {
            encode_u32_vlq(out, self.attribute_flags);
        }
        for (k, v) in &self.attributes {
            out.put_u8(element_id::ATTRIBUTE);
            encode_u32_vlq(out, *k);
            v.encode(out);
        }
        for child in &self.children {
            child.encode(out);
        }
        for &(k, v) in &self.relations {
            out.put_u8(element_id::RELATION);
            encode_u32_vlq(out, k);
            out.put_u32(v);
        }
        out.put_u8(element_id::TERMINATING_OBJECT);
    }

    /// Decode a single `PObject` starting at `0xA1`.
    pub fn decode_single(reader: &mut Reader<'_>) -> Result<Self> {
        let tag = reader.read_u8()?;
        if tag != element_id::START_OF_OBJECT {
            return Err(S7Error::InvalidFrame(format!(
                "expected StartOfObject (0xA1), got 0x{tag:02X}"
            )));
        }
        Self::decode_body(reader)
    }

    /// Decode a sequence of sibling `PObject`s (used by `ExploreResponse`).
    pub fn decode_list(reader: &mut Reader<'_>) -> Result<Vec<Self>> {
        let mut list = Vec::new();
        while reader.peek_u8() == Some(element_id::START_OF_OBJECT) {
            list.push(Self::decode_single(reader)?);
        }
        Ok(list)
    }

    fn decode_body(reader: &mut Reader<'_>) -> Result<Self> {
        let relation_id = reader.read_u32_be()?;
        let class_id = reader.read_u32_vlq()?;
        let class_flags = reader.read_u32_vlq()?;
        let attribute_id = reader.read_u32_vlq()?;
        let attribute_flags = if attribute_id != 0 {
            reader.read_u32_vlq()?
        } else {
            0
        };
        let mut obj = Self {
            relation_id,
            class_id,
            class_flags,
            attribute_id,
            attribute_flags,
            ..Default::default()
        };

        loop {
            let tag = reader.read_u8()?;
            match tag {
                element_id::START_OF_OBJECT => {
                    let child = Self::decode_body(reader)?;
                    obj.children.push(child);
                }
                element_id::TERMINATING_OBJECT => break,
                element_id::ATTRIBUTE => {
                    let id = reader.read_u32_vlq()?;
                    let val = PValue::decode(reader, false)?;
                    obj.attributes.push((id, val));
                }
                element_id::RELATION => {
                    let id = reader.read_u32_vlq()?;
                    let val = reader.read_u32_be()?;
                    obj.relations.push((id, val));
                }
                element_id::START_OF_TAG_DESCRIPTION | element_id::TERMINATING_TAG_DESCRIPTION => {
                    // Legacy S7-1200 FW2 marker; ignored.
                }
                element_id::VARTYPE_LIST => {
                    obj.vartype_list = Some(PVartypeList::decode(reader)?);
                }
                element_id::VARNAME_LIST => {
                    obj.varname_list = Some(PVarnameList::decode(reader)?);
                }
                _ => break,
            }
        }
        Ok(obj)
    }
}
