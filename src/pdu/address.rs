//! S7CommPlus symbolic `ItemAddress` encoding, classic non-optimized DB/area helpers, and access-string parser.

use crate::codec::vlq::encode_u32_vlq;
use crate::consts::ids;
use crate::error::{Result, S7Error};
use bytes::BytesMut;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemAddress {
    pub symbol_crc: u32,
    pub access_area: u32,
    pub access_sub_area: u32,
    pub lids: Vec<u32>,
}

impl ItemAddress {
    pub fn new(access_area: u32, access_sub_area: u32, lids: Vec<u32>) -> Self {
        Self {
            symbol_crc: 0,
            access_area,
            access_sub_area,
            lids,
        }
    }

    pub fn for_datablock(db_number: u16, lids: Vec<u32>) -> Self {
        Self {
            symbol_crc: 0,
            access_area: ids::DB_ACCESS_AREA_BASE + u32::from(db_number),
            access_sub_area: ids::DB_VALUE_ACTUAL,
            lids,
        }
    }

    /// Build a symbolic variable address from its access area and LID chain (`symbol_crc = 0`).
    ///
    /// Note: Real S7-1200/1500 CPUs reject the browsed `symbol_crc` on read/write; `0` disables layout check.
    pub fn symbolic(access_area: u32, lids: Vec<u32>) -> Self {
        let access_sub_area = if access_area >= ids::DB_ACCESS_AREA_BASE {
            ids::DB_VALUE_ACTUAL
        } else {
            ids::CONTROLLER_AREA_VALUE_ACTUAL
        };
        Self {
            symbol_crc: 0,
            access_area,
            access_sub_area,
            lids,
        }
    }

    /// Non-optimized classic DB raw byte-range address (`LID = [3, start_offset, byte_len]`).
    pub fn classic_db(db_number: u16, start_offset: u32, byte_len: u32) -> Self {
        Self::for_datablock(
            db_number,
            vec![ids::LID_OMS_STB_CLASSIC_BLOB, start_offset, byte_len],
        )
    }

    /// Non-optimized controller area (`I=80`, `Q=81`, `M=82`) raw byte-range address (`LID = [3, start, size]`).
    pub fn classic_area(area_rid: u32, start_offset: u32, byte_len: u32) -> Self {
        Self {
            symbol_crc: 0,
            access_area: area_rid,
            access_sub_area: ids::CONTROLLER_AREA_VALUE_ACTUAL,
            lids: vec![ids::LID_OMS_STB_CLASSIC_BLOB, start_offset, byte_len],
        }
    }

    /// Parse dot-separated hex access string such as `"8A0E0001.A"` or `"52.A"`.
    pub fn from_access_string(access: &str) -> Result<Self> {
        let mut parts = Vec::new();
        for seg in access.split('.') {
            let v = u32::from_str_radix(seg.trim(), 16)
                .map_err(|_| S7Error::InvalidAddress(access.to_owned()))?;
            parts.push(v);
        }
        if parts.len() < 2 {
            return Err(S7Error::InvalidAddress(format!(
                "expected at least 2 hex segments in `{access}`"
            )));
        }
        let access_area = parts[0];
        let access_sub_area = if access_area >= ids::DB_ACCESS_AREA_BASE {
            ids::DB_VALUE_ACTUAL
        } else if matches!(
            access_area,
            ids::NATIVE_OBJECTS_THE_S7_TIMERS_RID
                | ids::NATIVE_OBJECTS_THE_S7_COUNTERS_RID
                | ids::NATIVE_OBJECTS_THE_I_AREA_RID
                | ids::NATIVE_OBJECTS_THE_Q_AREA_RID
                | ids::NATIVE_OBJECTS_THE_M_AREA_RID
        ) {
            ids::CONTROLLER_AREA_VALUE_ACTUAL
        } else {
            0
        };
        Ok(Self {
            symbol_crc: 0,
            access_area,
            access_sub_area,
            lids: parts[1..].to_vec(),
        })
    }

    pub fn to_access_string(&self) -> String {
        let mut s = format!("{:X}", self.access_area);
        for lid in &self.lids {
            s.push_str(&format!(".{lid:X}"));
        }
        s
    }

    pub fn field_count(&self) -> u32 {
        4 + self.lids.len() as u32
    }

    pub fn encode(&self, out: &mut BytesMut) {
        encode_u32_vlq(out, self.symbol_crc);
        encode_u32_vlq(out, self.access_area);
        encode_u32_vlq(out, (self.lids.len() as u32) + 1);
        encode_u32_vlq(out, self.access_sub_area);
        for &lid in &self.lids {
            encode_u32_vlq(out, lid);
        }
    }
}
