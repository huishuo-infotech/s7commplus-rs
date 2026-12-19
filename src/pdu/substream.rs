//! `GetVarSubstreamed` (`0x0586`) and `SetVarSubstreamed` (`0x057C`) requests and responses
//! (protection level, legitimation challenges, PLC clock, and V1 SessionKey password legitimation).

use crate::codec::{
    encode_object_qualifier_with_form, encode_u32_vlq, PValue, QualifierForm, Reader,
};
use crate::consts::{datatype, datatype_flags, function_code, opcode, protocol_version};
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetVarSubstreamedRequest {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub session_id: u32,
    pub transport_flags: u8,
    pub in_object_id: u32,
    pub address: u16,
    pub qualifier_form: QualifierForm,
    pub key_qualifier: u32,
    pub integrity_id: Option<u32>,
    pub trailing_zeros: usize,
    pub use_vlq_request_flag: bool,
}

impl GetVarSubstreamedRequest {
    pub fn new(
        session_id: u32,
        sequence_number: u16,
        in_object_id: u32,
        address: u16,
        integrity_id: u32,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V2,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            in_object_id,
            address,
            qualifier_form: QualifierForm::Vlq,
            key_qualifier: 0,
            integrity_id: Some(integrity_id),
            trailing_zeros: 4,
            use_vlq_request_flag: false,
        }
    }

    pub fn with_mode(
        proto_version: u8,
        session_id: u32,
        sequence_number: u16,
        in_object_id: u32,
        address: u16,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: proto_version,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            in_object_id,
            address,
            qualifier_form: QualifierForm::Vlq,
            key_qualifier: 0,
            integrity_id,
            trailing_zeros: 4,
            use_vlq_request_flag: false,
        }
    }

    /// S7-1200 V1 SessionKey challenge read (fixed KeyQualifier = seq, VLQ 1 request field, 3 trailing zeros).
    pub fn s7_1200_challenge_read(
        session_id: u32,
        sequence_number: u16,
        address: u16,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V3,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            in_object_id: session_id,
            address,
            qualifier_form: QualifierForm::Fixed,
            key_qualifier: u32::from(sequence_number),
            integrity_id,
            trailing_zeros: 3,
            use_vlq_request_flag: true,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::GET_VAR_SUB_STREAMED);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);

        out.put_u32(self.in_object_id);
        out.put_u8(datatype_flags::ADDRESS_ARRAY);
        out.put_u8(datatype::UDINT);
        out.put_u8(1);
        encode_u32_vlq(out, u32::from(self.address));

        encode_object_qualifier_with_form(out, self.qualifier_form, self.key_qualifier);
        if self.use_vlq_request_flag {
            encode_u32_vlq(out, 1);
        } else {
            out.put_u16(0x0001);
        }
        if let Some(iid) = self.integrity_id {
            encode_u32_vlq(out, iid);
        }
        for _ in 0..self.trailing_zeros {
            out.put_u8(0);
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GetVarSubstreamedResponse {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub transport_flags: u8,
    pub return_value: u64,
    pub value: PValue,
    pub integrity_id: u32,
}

impl GetVarSubstreamedResponse {
    pub fn decode(proto_version: u8, body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        let _res1 = r.read_u16_be()?;
        let fc = r.read_u16_be()?;
        let _res2 = r.read_u16_be()?;
        if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2)
            || fc != function_code::GET_VAR_SUB_STREAMED
        {
            return Err(S7Error::UnexpectedResponse {
                expected_op: opcode::RESPONSE,
                expected_fc: function_code::GET_VAR_SUB_STREAMED,
                got_op: op,
                got_fc: fc,
            });
        }
        let sequence_number = r.read_u16_be()?;
        let transport_flags = r.read_u8()?;
        let return_value = r.read_u64_vlq()?;
        // Some PLCs insert a 1-byte marker (`0x00` or `0x01`) before the PValue, while others
        // start the PValue immediately when `flags != 0` or `dt` is a valid datatype.
        let value = if r.is_empty() {
            PValue::Null
        } else {
            // Try with the standard 1-byte marker skip first when remaining starts with 0x00/0x01
            // and the byte after looks like a PValue flags+dt pair, otherwise fall back directly.
            let saved_pos = r.pos();
            let first = r.read_u8()?;
            if matches!(first, 0x00 | 0x01) {
                match PValue::decode(&mut r, false) {
                    Ok(v) => v,
                    Err(_) => {
                        let mut direct = Reader::new(&body[saved_pos..]);
                        let v = PValue::decode(&mut direct, false)?;
                        // Advance `r` by the bytes consumed by `direct`
                        let consumed = direct.pos();
                        let _ = r.read_bytes(consumed.saturating_sub(1));
                        v
                    }
                }
            } else {
                let mut direct = Reader::new(&body[saved_pos..]);
                let v = PValue::decode(&mut direct, false)?;
                let consumed = direct.pos();
                let _ = r.read_bytes(consumed.saturating_sub(1));
                v
            }
        };
        let integrity_id = if !r.is_empty() {
            r.read_u32_vlq().unwrap_or(0)
        } else {
            0
        };
        Ok(Self {
            protocol_version: proto_version,
            sequence_number,
            transport_flags,
            return_value,
            value,
            integrity_id,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SetVarSubstreamedRequest {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub session_id: u32,
    pub transport_flags: u8,
    pub in_object_id: u32,
    pub address: u32,
    pub value: PValue,
    pub qualifier_form: QualifierForm,
    pub key_qualifier: u32,
    pub integrity_id: Option<u32>,
}

impl SetVarSubstreamedRequest {
    /// Build a V1 SessionKey password legitimation write (`SetVarSubstreamed` to attr `1846`).
    pub fn v1_legitimation(
        session_id: u32,
        sequence_number: u16,
        blob: Vec<u8>,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V3,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            in_object_id: session_id,
            address: crate::consts::ids::LEGITIMATE,
            value: PValue::Blob(crate::codec::BlobValue {
                root_id: 0,
                has_blob_type: false,
                blob_type: 0,
                data: blob,
            }),
            qualifier_form: QualifierForm::Fixed,
            key_qualifier: 1,
            integrity_id,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::SET_VAR_SUB_STREAMED);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);

        out.put_u32(self.in_object_id);
        out.put_u8(datatype_flags::ADDRESS_ARRAY);
        out.put_u8(datatype::UDINT);
        out.put_u8(1);
        encode_u32_vlq(out, self.address);

        encode_object_qualifier_with_form(out, self.qualifier_form, self.key_qualifier);
        self.value.encode(out);
        if let Some(iid) = self.integrity_id {
            encode_u32_vlq(out, iid);
        }
        out.put_u32(0);
    }
}
