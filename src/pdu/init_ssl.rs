//! `InitSsl` (`0x05B3`) request and response (unencrypted pre-TLS V1 handshake).

use crate::codec::{PObject, Reader};
use crate::consts::{function_code, opcode, protocol_version};
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitSslRequest {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub session_id: u32,
    pub transport_flags: u8,
}

impl InitSslRequest {
    pub fn new(sequence_number: u16, session_id: u32) -> Self {
        Self {
            protocol_version: protocol_version::V1,
            sequence_number,
            session_id,
            transport_flags: 0x30,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::INIT_SSL);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);
        out.put_u32(0);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct InitSslResponse {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub transport_flags: u8,
    pub return_value: u64,
    pub error_object: Option<PObject>,
}

impl InitSslResponse {
    pub fn decode(proto_version: u8, body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        let _res1 = r.read_u16_be()?;
        let fc = r.read_u16_be()?;
        let _res2 = r.read_u16_be()?;
        if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2) || fc != function_code::INIT_SSL {
            return Err(S7Error::UnexpectedResponse {
                expected_op: opcode::RESPONSE,
                expected_fc: function_code::INIT_SSL,
                got_op: op,
                got_fc: fc,
            });
        }
        let sequence_number = r.read_u16_be()?;
        let transport_flags = r.read_u8()?;
        let return_value = r.read_u64_vlq()?;
        let error_object = if (return_value & 0x4000_0000_0000_0000) != 0 {
            Some(PObject::decode_single(&mut r)?)
        } else {
            None
        };
        Ok(Self {
            protocol_version: proto_version,
            sequence_number,
            transport_flags,
            return_value,
            error_object,
        })
    }
}
