//! `DeleteObject` (`0x04D4`) request and response (clean session teardown / object removal).

use crate::codec::{
    encode_object_qualifier_with_form, encode_u32_vlq, PObject, QualifierForm, Reader,
};
use crate::consts::{function_code, opcode, protocol_version};
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteObjectRequest {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub session_id: u32,
    pub transport_flags: u8,
    pub delete_object_id: u32,
    pub qualifier_form: QualifierForm,
    pub integrity_id: Option<u32>,
}

impl DeleteObjectRequest {
    pub fn new(
        session_id: u32,
        sequence_number: u16,
        delete_object_id: u32,
        integrity_id: u32,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V2,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            delete_object_id,
            qualifier_form: QualifierForm::Vlq,
            integrity_id: Some(integrity_id),
        }
    }

    pub fn with_mode(
        proto_version: u8,
        session_id: u32,
        sequence_number: u16,
        delete_object_id: u32,
        qualifier_form: QualifierForm,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: proto_version,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            delete_object_id,
            qualifier_form,
            integrity_id,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::DELETE_OBJECT);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);
        out.put_u32(self.delete_object_id);
        out.put_u8(0x00);
        encode_object_qualifier_with_form(out, self.qualifier_form, 0);
        if let Some(iid) = self.integrity_id {
            encode_u32_vlq(out, iid);
        }
        out.put_u32(0);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DeleteObjectResponse {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub transport_flags: u8,
    pub return_value: u64,
    pub delete_object_id: u32,
    pub error_object: Option<PObject>,
    pub integrity_id: Option<u32>,
}

impl DeleteObjectResponse {
    pub fn decode(proto_version: u8, body: &[u8], with_integrity_id: bool) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        let _res1 = r.read_u16_be()?;
        let fc = r.read_u16_be()?;
        let _res2 = r.read_u16_be()?;
        if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2) || fc != function_code::DELETE_OBJECT
        {
            return Err(S7Error::UnexpectedResponse {
                expected_op: opcode::RESPONSE,
                expected_fc: function_code::DELETE_OBJECT,
                got_op: op,
                got_fc: fc,
            });
        }
        let sequence_number = r.read_u16_be()?;
        let transport_flags = r.read_u8()?;
        let return_value = r.read_u64_vlq()?;
        let delete_object_id = if r.remaining() >= 4 {
            r.read_u32_be()?
        } else {
            0
        };
        let error_object = if (return_value & 0x4000_0000_0000_0000) != 0 && !r.is_empty() {
            Some(PObject::decode_single(&mut r)?)
        } else {
            None
        };
        let integrity_id = if with_integrity_id && !r.is_empty() {
            Some(r.read_u32_vlq()?)
        } else {
            None
        };
        Ok(Self {
            protocol_version: proto_version,
            sequence_number,
            transport_flags,
            return_value,
            delete_object_id,
            error_object,
            integrity_id,
        })
    }
}
