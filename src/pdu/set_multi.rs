//! `SetMultiVariables` (`0x0542`) request and response (session version setup, V1 SessionKey
//! security key delivery, and batch variable writes).

use crate::codec::{
    encode_object_qualifier_with_form, encode_u32_vlq, PValue, QualifierForm, Reader,
};
use crate::consts::{function_code, ids, opcode, protocol_version};
use crate::error::{Result, S7Error};
use crate::pdu::ItemAddress;
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq)]
pub enum SetTarget {
    /// Write attribute IDs inside an object (e.g. `in_object_id = session_id` during setup).
    ObjectAttributes {
        in_object_id: u32,
        attribute_ids: Vec<u32>,
    },
    /// Write symbolic PLC variables (`in_object_id = 0`).
    Variables(Vec<ItemAddress>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct SetMultiVariablesRequest {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub session_id: u32,
    pub transport_flags: u8,
    pub target: SetTarget,
    pub values: Vec<PValue>,
    pub qualifier_form: QualifierForm,
    pub integrity_id: Option<u32>,
}

impl SetMultiVariablesRequest {
    /// Build the V2 session version confirmation request right after `CreateObjectResponse` (TLS / V2).
    pub fn session_setup(
        session_id: u32,
        sequence_number: u16,
        server_session_version: PValue,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V2,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            target: SetTarget::ObjectAttributes {
                in_object_id: session_id,
                attribute_ids: vec![ids::SERVER_SESSION_VERSION],
            },
            values: vec![server_session_version],
            qualifier_form: QualifierForm::Vlq,
            integrity_id: None,
        }
    }

    /// Build a session setup request with explicit [`QualifierForm`] (use `QualifierForm::Fixed` on plain V1).
    pub fn session_setup_with_form(
        session_id: u32,
        sequence_number: u16,
        server_session_version: PValue,
        qualifier_form: QualifierForm,
    ) -> Self {
        Self {
            qualifier_form,
            ..Self::session_setup(session_id, sequence_number, server_session_version)
        }
    }

    pub fn write_variables(
        session_id: u32,
        sequence_number: u16,
        addresses: Vec<ItemAddress>,
        values: Vec<PValue>,
        integrity_id: u32,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V2,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            target: SetTarget::Variables(addresses),
            values,
            qualifier_form: QualifierForm::Vlq,
            integrity_id: Some(integrity_id),
        }
    }

    pub fn write_variables_with_mode(
        proto_version: u8,
        session_id: u32,
        sequence_number: u16,
        addresses: Vec<ItemAddress>,
        values: Vec<PValue>,
        qualifier_form: QualifierForm,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: proto_version,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            target: SetTarget::Variables(addresses),
            values,
            qualifier_form,
            integrity_id,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::SET_MULTI_VARIABLES);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);

        match &self.target {
            SetTarget::ObjectAttributes {
                in_object_id,
                attribute_ids,
            } => {
                out.put_u32(*in_object_id);
                encode_u32_vlq(out, self.values.len() as u32);
                encode_u32_vlq(out, attribute_ids.len() as u32);
                for &aid in attribute_ids {
                    encode_u32_vlq(out, aid);
                }
            }
            SetTarget::Variables(addrs) => {
                out.put_u32(0);
                encode_u32_vlq(out, self.values.len() as u32);
                let field_count: u32 = addrs.iter().map(ItemAddress::field_count).sum();
                encode_u32_vlq(out, field_count);
                for addr in addrs {
                    addr.encode(out);
                }
            }
        }

        for (idx, val) in self.values.iter().enumerate() {
            encode_u32_vlq(out, (idx + 1) as u32);
            val.encode(out);
        }
        out.put_u8(0x00);
        encode_object_qualifier_with_form(out, self.qualifier_form, 0);
        if let Some(iid) = self.integrity_id {
            encode_u32_vlq(out, iid);
        }
        out.put_u32(0);
    }
}

/// `SERVICE_EXECUTED_WITH_PARTIAL_ERROR`: source byte 0 and code 19.
#[inline]
pub fn is_partial_error(return_value: u64) -> bool {
    ((return_value >> 32) & 0xFF) == 0 && (return_value & 0xFFFF) == 19
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetMultiVariablesResponse {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub transport_flags: u8,
    pub return_value: u64,
    pub errors: Vec<(u32, u64)>,
    pub integrity_id: u32,
}

impl SetMultiVariablesResponse {
    pub fn decode(proto_version: u8, body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        let _res1 = r.read_u16_be()?;
        let fc = r.read_u16_be()?;
        let _res2 = r.read_u16_be()?;
        if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2)
            || fc != function_code::SET_MULTI_VARIABLES
        {
            return Err(S7Error::UnexpectedResponse {
                expected_op: opcode::RESPONSE,
                expected_fc: function_code::SET_MULTI_VARIABLES,
                got_op: op,
                got_fc: fc,
            });
        }
        let sequence_number = r.read_u16_be()?;
        let transport_flags = r.read_u8()?;
        let return_value = r.read_u64_vlq()?;
        let mut errors = Vec::new();
        if !r.is_empty() {
            loop {
                let item_nr = r.read_u32_vlq()?;
                if item_nr == 0 {
                    break;
                }
                let err_code = r.read_u64_vlq()?;
                errors.push((item_nr, err_code));
            }
        }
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
            errors,
            integrity_id,
        })
    }

    /// Map the response into per-item error codes (`0` = accepted) following `s7commplus-lean`
    /// `WriteReply.itemErrors`: if `return_value != 0` and not a populated `partial_error` (19)
    /// or explicit item error list, every item fails with `return_value`.
    pub fn item_errors(&self, count: usize) -> Result<Vec<u64>> {
        let per_item = self.return_value == 0
            || (is_partial_error(self.return_value) && !self.errors.is_empty())
            || (!self.errors.is_empty());
        if !per_item {
            return Ok(vec![self.return_value; count]);
        }
        let mut out = vec![0u64; count];
        let mut seen = vec![false; count];
        for &(item_nr, err_code) in &self.errors {
            let Some(idx) = (item_nr as usize).checked_sub(1) else {
                return Err(S7Error::InvalidFrame(
                    "SetMultiVariablesResponse referenced item 0".into(),
                ));
            };
            if idx >= count || std::mem::replace(&mut seen[idx], true) {
                return Err(S7Error::InvalidFrame(format!(
                    "SetMultiVariablesResponse has duplicate or out-of-range item {item_nr} (count={count})"
                )));
            }
            out[idx] = err_code;
        }
        Ok(out)
    }
}
