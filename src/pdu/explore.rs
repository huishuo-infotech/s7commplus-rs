//! `Explore` (`0x04BB`) request and response (PLC block discovery, filtered lazy DB browse, & TypeInfo browsing).

use crate::codec::{encode_u32_vlq, PObject, PValue, Reader, StructValue};
use crate::consts::{element_id, function_code, ids, opcode, protocol_version};
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq)]
pub struct ExploreRequest {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub session_id: u32,
    pub transport_flags: u8,
    pub explore_id: u32,
    pub explore_request_id: u32,
    pub explore_children_recursive: u8,
    pub explore_parents: u8,
    pub filter_data: Option<PValue>,
    pub address_list: Vec<u32>,
    pub integrity_id: Option<u32>,
}

impl ExploreRequest {
    pub fn new(
        session_id: u32,
        sequence_number: u16,
        explore_id: u32,
        address_list: Vec<u32>,
        integrity_id: u32,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V2,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            explore_id,
            explore_request_id: 0,
            explore_children_recursive: 1,
            explore_parents: 0,
            filter_data: None,
            address_list,
            integrity_id: Some(integrity_id),
        }
    }

    pub fn with_mode(
        proto_version: u8,
        session_id: u32,
        sequence_number: u16,
        explore_id: u32,
        address_list: Vec<u32>,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: proto_version,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            explore_id,
            explore_request_id: 0,
            explore_children_recursive: 1,
            explore_parents: 0,
            filter_data: None,
            address_list,
            integrity_id,
        }
    }

    /// Attach an `InstanceOf` class filter (e.g., `ids::DB_CLASS_RID`) for lazy/filtered browsing.
    pub fn with_instance_of_filter(mut self, class_rid: u32) -> Self {
        let mut filter = StructValue::new(ids::FILTER);
        filter.push(ids::FILTER_OPERATION, PValue::DInt(8)); // InstanceOf
        filter.push(ids::ADDRESS_COUNT, PValue::UDInt(0));
        filter.push(
            ids::ADDRESS,
            PValue::UDIntArray {
                flags: crate::consts::datatype_flags::ARRAY,
                values: Vec::new(),
            },
        );
        filter.push(ids::FILTER_VALUE, PValue::Rid(class_rid));
        self.filter_data = Some(PValue::Struct {
            flags: 0x00,
            value: filter,
        });
        self
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::EXPLORE);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);

        out.put_u32(self.explore_id);
        encode_u32_vlq(out, self.explore_request_id);
        out.put_u8(self.explore_children_recursive);
        out.put_u8(1);
        out.put_u8(self.explore_parents);

        if let Some(filter) = &self.filter_data {
            out.put_u8(1);
            filter.encode(out);
        }
        out.put_u8(0);

        encode_u32_vlq(out, self.address_list.len() as u32);
        for &aid in &self.address_list {
            encode_u32_vlq(out, aid);
        }
        if let Some(iid) = self.integrity_id {
            encode_u32_vlq(out, iid);
        }
        // 5 trailing zero bytes (required by PLCSIM & real S7-1200/1500 with IntegrityId).
        out.put_u32(0);
        out.put_u8(0);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExploreResponse {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub transport_flags: u8,
    pub return_value: u64,
    pub explore_id: u32,
    pub integrity_id: Option<u32>,
    pub objects: Vec<PObject>,
}

impl ExploreResponse {
    pub fn decode(proto_version: u8, body: &[u8], with_integrity_id: bool) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        let _res1 = r.read_u16_be()?;
        let fc = r.read_u16_be()?;
        let _res2 = r.read_u16_be()?;
        if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2) || fc != function_code::EXPLORE {
            return Err(S7Error::UnexpectedResponse {
                expected_op: opcode::RESPONSE,
                expected_fc: function_code::EXPLORE,
                got_op: op,
                got_fc: fc,
            });
        }
        let sequence_number = r.read_u16_be()?;
        let transport_flags = r.read_u8()?;
        let return_value = r.read_u64_vlq()?;

        // Some plain V1 / emulator responses start `0xA1` directly after `return_value`,
        // while real PLCs follow with `explore_id` (u32 BE) and optional `integrity_id` (VLQ u32).
        let (explore_id, integrity_id) =
            if r.peek_u8() == Some(element_id::START_OF_OBJECT) || r.is_empty() {
                (0, None)
            } else {
                let eid = r.read_u32_be()?;
                let iid = if with_integrity_id
                    && !r.is_empty()
                    && r.peek_u8() != Some(element_id::START_OF_OBJECT)
                {
                    Some(r.read_u32_vlq()?)
                } else {
                    None
                };
                (eid, iid)
            };
        let objects = PObject::decode_list(&mut r)?;
        Ok(Self {
            protocol_version: proto_version,
            sequence_number,
            transport_flags,
            return_value,
            explore_id,
            integrity_id,
            objects,
        })
    }
}
