//! `GetMultiVariables` (`0x054C`) request and response (high-throughput batch variable reads).

use crate::codec::{
    encode_object_qualifier_with_form, encode_u32_vlq, PValue, QualifierForm, Reader,
};
use crate::consts::{function_code, opcode, protocol_version};
use crate::error::{Result, S7Error};
use crate::pdu::ItemAddress;
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetMultiVariablesRequest {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub session_id: u32,
    pub transport_flags: u8,
    pub link_id: u32,
    pub addresses: Vec<ItemAddress>,
    pub qualifier_form: QualifierForm,
    pub integrity_id: Option<u32>,
}

impl GetMultiVariablesRequest {
    pub fn new(
        session_id: u32,
        sequence_number: u16,
        addresses: Vec<ItemAddress>,
        integrity_id: u32,
    ) -> Self {
        Self {
            protocol_version: protocol_version::V2,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            link_id: 0,
            addresses,
            qualifier_form: QualifierForm::Vlq,
            integrity_id: Some(integrity_id),
        }
    }

    pub fn with_mode(
        proto_version: u8,
        session_id: u32,
        sequence_number: u16,
        addresses: Vec<ItemAddress>,
        qualifier_form: QualifierForm,
        integrity_id: Option<u32>,
    ) -> Self {
        Self {
            protocol_version: proto_version,
            sequence_number,
            session_id,
            transport_flags: 0x34,
            link_id: 0,
            addresses,
            qualifier_form,
            integrity_id,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::GET_MULTI_VARIABLES);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);

        out.put_u32(self.link_id);
        encode_u32_vlq(out, self.addresses.len() as u32);
        let field_count: u32 = self.addresses.iter().map(ItemAddress::field_count).sum();
        encode_u32_vlq(out, field_count);

        for addr in &self.addresses {
            addr.encode(out);
        }
        encode_object_qualifier_with_form(out, self.qualifier_form, 0);
        if let Some(iid) = self.integrity_id {
            encode_u32_vlq(out, iid);
        }
        out.put_u32(0);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct GetMultiVariablesResponse {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub transport_flags: u8,
    pub return_value: u64,
    /// `(1-based item_nr, decoded value)`
    pub values: Vec<(u32, PValue)>,
    /// `(1-based item_nr, PLC error code)`
    pub errors: Vec<(u32, u64)>,
    pub integrity_id: u32,
}

impl GetMultiVariablesResponse {
    pub fn decode(proto_version: u8, body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        let _res1 = r.read_u16_be()?;
        let fc = r.read_u16_be()?;
        let _res2 = r.read_u16_be()?;
        if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2)
            || fc != function_code::GET_MULTI_VARIABLES
        {
            return Err(S7Error::UnexpectedResponse {
                expected_op: opcode::RESPONSE,
                expected_fc: function_code::GET_MULTI_VARIABLES,
                got_op: op,
                got_fc: fc,
            });
        }
        let sequence_number = r.read_u16_be()?;
        let transport_flags = r.read_u8()?;
        let return_value = r.read_u64_vlq()?;

        let mut values = Vec::new();
        if !r.is_empty() {
            loop {
                let item_nr = r.read_u32_vlq()?;
                if item_nr == 0 {
                    break;
                }
                let val = PValue::decode(&mut r, false)?;
                values.push((item_nr, val));
            }
        }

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
            values,
            errors,
            integrity_id,
        })
    }

    /// Whether the PLC refused the entire request (non-zero return value with no per-item errors).
    pub fn refused(&self) -> bool {
        self.return_value != 0 && self.errors.is_empty() && self.values.is_empty()
    }

    /// Validate and map the reply into exactly `count` ordered per-item results (`s7commplus-lean`
    /// `ReadReply.itemResults` invariant: rejects duplicates, out-of-range indices, or unanswered items).
    pub fn item_results(&self, count: usize) -> Result<Vec<std::result::Result<PValue, u64>>> {
        if self.refused() {
            return Ok(vec![Err(self.return_value); count]);
        }
        let mut seen_v = vec![false; count + 1];
        let mut seen_e = vec![false; count + 1];
        for (nr, _) in &self.values {
            let idx = *nr as usize;
            if idx == 0 || idx > count || std::mem::replace(&mut seen_v[idx], true) {
                return Err(S7Error::InvalidFrame(format!(
                    "GetMultiVariablesResponse has duplicate or out-of-range value item {nr} (count={count})"
                )));
            }
        }
        for (nr, _) in &self.errors {
            let idx = *nr as usize;
            if idx == 0 || idx > count || std::mem::replace(&mut seen_e[idx], true) {
                return Err(S7Error::InvalidFrame(format!(
                    "GetMultiVariablesResponse has duplicate or out-of-range error item {nr} (count={count})"
                )));
            }
        }

        let mut out = Vec::with_capacity(count);
        for item_nr in 1..=(count as u32) {
            let val = self
                .values
                .iter()
                .find(|(i, _)| *i == item_nr)
                .map(|(_, v)| v);
            let err = self
                .errors
                .iter()
                .find(|(i, _)| *i == item_nr)
                .map(|(_, e)| *e);
            match (val, err) {
                (None, Some(code)) | (Some(PValue::Null), Some(code)) => out.push(Err(code)),
                (Some(v), None) => out.push(Ok(v.clone())),
                (None, None) if self.return_value != 0 => out.push(Err(self.return_value)),
                _ => {
                    return Err(S7Error::InvalidFrame(format!(
                        "GetMultiVariablesResponse did not answer item {item_nr} unambiguously"
                    )));
                }
            }
        }
        Ok(out)
    }
}
