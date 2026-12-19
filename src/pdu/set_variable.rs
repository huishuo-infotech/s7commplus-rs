//! `SetVariable` (`0x04F2`) request and response (TLS legitimation, V1 SessionKey renewal &
//! S7-1500 activation, CPU operating state, and PLC clock writes).

use crate::codec::{
    encode_object_qualifier_with_form, encode_u32_vlq, PValue, QualifierForm, Reader,
};
use crate::consts::{function_code, opcode, protocol_version};
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq)]
pub struct SetVariableRequest {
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
    /// Number of trailing zero fill bytes (4 for standard `SetVariable`, 3 for S7-1500 activation).
    pub trailing_zeros: usize,
    /// Emit `0x00` separator between ObjectQualifier and IntegrityId (standard `SetVariable` yes, activation no).
    pub qualifier_zero_pad: bool,
}

impl SetVariableRequest {
    pub fn new(
        proto_version: u8,
        session_id: u32,
        sequence_number: u16,
        in_object_id: u32,
        address: u32,
        value: PValue,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: proto_version,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            in_object_id,
            address,
            value,
            qualifier_form: QualifierForm::Vlq,
            key_qualifier: 0,
            integrity_id,
            trailing_zeros: 4,
            qualifier_zero_pad: true,
        }
    }

    /// S7-1500 V1 SessionKey activation (`SetVariable` of `USInt(5)` to attr `323`,
    /// fixed `KeyQualifier = sequence_number`, 3 trailing fill bytes).
    pub fn session_activation(
        session_id: u32,
        sequence_number: u16,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V3,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            in_object_id: session_id,
            address: crate::consts::ids::SESSION_ACTIVATION,
            value: PValue::USInt(5),
            qualifier_form: QualifierForm::Fixed,
            key_qualifier: u32::from(sequence_number),
            integrity_id,
            trailing_zeros: 3,
            qualifier_zero_pad: false,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::SET_VARIABLE);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);

        out.put_u32(self.in_object_id);
        encode_u32_vlq(out, 1);
        encode_u32_vlq(out, self.address);
        self.value.encode(out);
        encode_object_qualifier_with_form(out, self.qualifier_form, self.key_qualifier);
        if self.qualifier_zero_pad {
            out.put_u8(0);
        }
        if let Some(iid) = self.integrity_id {
            encode_u32_vlq(out, iid);
        }
        for _ in 0..self.trailing_zeros {
            out.put_u8(0);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetVariableResponse {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub transport_flags: u8,
    pub return_value: u64,
    pub integrity_id: Option<u32>,
}

impl SetVariableResponse {
    pub fn decode(proto_version: u8, body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        let _res1 = r.read_u16_be()?;
        let fc = r.read_u16_be()?;
        let _res2 = r.read_u16_be()?;
        if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2) || fc != function_code::SET_VARIABLE
        {
            return Err(S7Error::UnexpectedResponse {
                expected_op: opcode::RESPONSE,
                expected_fc: function_code::SET_VARIABLE,
                got_op: op,
                got_fc: fc,
            });
        }
        let sequence_number = r.read_u16_be()?;
        let transport_flags = r.read_u8()?;
        let return_value = if !r.is_empty() { r.read_u64_vlq()? } else { 0 };
        let integrity_id = if !r.is_empty() {
            r.read_u32_vlq().ok()
        } else {
            None
        };
        Ok(Self {
            protocol_version: proto_version,
            sequence_number,
            transport_flags,
            return_value,
            integrity_id,
        })
    }
}
