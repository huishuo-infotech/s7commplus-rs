//! `CreateObject` (`0x04CA`) request and response (NullServerSession establishment, V1 SessionKey
//! challenge/fingerprint extraction, and subscription container creation).

use crate::codec::{encode_u32_vlq, PObject, PValue, Reader};
use crate::consts::{function_code, ids, opcode, protocol_version};
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

#[derive(Clone, Debug, PartialEq)]
pub struct CreateObjectRequest {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub session_id: u32,
    pub transport_flags: u8,
    pub request_id: u32,
    pub request_value: PValue,
    pub integrity_id: Option<u32>,
    pub request_object: PObject,
}

impl CreateObjectRequest {
    /// Minimal initial session creation request (byte-exact with `s7_1500_golden.json`).
    pub fn null_server_session(sequence_number: u16) -> Self {
        let mut obj = PObject::new(
            ids::GET_NEW_RID_ON_SERVER,
            ids::CLASS_SERVER_SESSION,
            ids::NONE,
        );
        obj.add_attribute(ids::SERVER_SESSION_CLIENT_RID, PValue::Rid(0x80C3_C901));
        obj.add_child(PObject::new(
            ids::GET_NEW_RID_ON_SERVER,
            ids::CLASS_SUBSCRIPTIONS,
            ids::NONE,
        ));
        Self {
            protocol_version: protocol_version::V1,
            sequence_number,
            session_id: ids::OBJECT_NULL_SERVER_SESSION,
            transport_flags: 0x36,
            request_id: ids::OBJECT_SERVER_SESSION_CONTAINER,
            request_value: PValue::UDInt(0),
            integrity_id: None,
            request_object: obj,
        }
    }

    /// Extended initial session creation request carrying client identity attributes
    /// (used by TIA Portal / `s7commplus-rust` for broad S7-1200/1500/PLCSIM compatibility).
    pub fn null_server_session_with_identity(sequence_number: u16, client_name: &str) -> Self {
        let mut obj = PObject::new(
            ids::GET_NEW_RID_ON_SERVER,
            ids::CLASS_SERVER_SESSION,
            ids::NONE,
        );
        obj.add_attribute(
            ids::OBJECT_VARIABLE_TYPE_NAME,
            PValue::WString(client_name.to_owned()),
        );
        obj.add_attribute(289, PValue::WString(format!("1:::6.0::{client_name}")));
        obj.add_attribute(296, PValue::WString(client_name.to_owned()));
        obj.add_attribute(297, PValue::WString(String::new()));
        obj.add_attribute(298, PValue::WString(client_name.to_owned()));
        obj.add_attribute(ids::SERVER_SESSION_ROLE, PValue::UDInt(1));
        obj.add_attribute(ids::SERVER_SESSION_CLIENT_RID, PValue::Rid(0x80C3_C901));
        obj.add_attribute(301, PValue::WString(String::new()));

        let mut subs = PObject::new(
            ids::GET_NEW_RID_ON_SERVER,
            ids::CLASS_SUBSCRIPTIONS,
            ids::NONE,
        );
        subs.add_attribute(
            ids::OBJECT_VARIABLE_TYPE_NAME,
            PValue::WString("SubscriptionContainer".to_owned()),
        );
        obj.add_child(subs);

        Self {
            protocol_version: protocol_version::V1,
            sequence_number,
            session_id: ids::OBJECT_NULL_SERVER_SESSION,
            transport_flags: 0x36,
            request_id: ids::OBJECT_SERVER_SESSION_CONTAINER,
            request_value: PValue::UDInt(0),
            integrity_id: None,
            request_object: obj,
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::REQUEST);
        out.put_u16(0);
        out.put_u16(function_code::CREATE_OBJECT);
        out.put_u16(0);
        out.put_u16(self.sequence_number);
        out.put_u32(self.session_id);
        out.put_u8(self.transport_flags);

        out.put_u32(self.request_id);
        self.request_value.encode(out);
        out.put_u32(0);
        if let Some(iid) = self.integrity_id {
            encode_u32_vlq(out, iid);
        }
        self.request_object.encode(out);
        out.put_u32(0);
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct CreateObjectResponse {
    pub protocol_version: u8,
    pub sequence_number: u16,
    pub transport_flags: u8,
    pub return_value: u64,
    pub object_ids: Vec<u32>,
    pub response_object: PObject,
}

impl CreateObjectResponse {
    pub fn decode(proto_version: u8, body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        let _res1 = r.read_u16_be()?;
        let fc = r.read_u16_be()?;
        let _res2 = r.read_u16_be()?;
        if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2) || fc != function_code::CREATE_OBJECT
        {
            return Err(S7Error::UnexpectedResponse {
                expected_op: opcode::RESPONSE,
                expected_fc: function_code::CREATE_OBJECT,
                got_op: op,
                got_fc: fc,
            });
        }
        let sequence_number = r.read_u16_be()?;
        let transport_flags = r.read_u8()?;
        let return_value = r.read_u64_vlq()?;
        let count = r.read_u8()? as usize;
        let mut object_ids = Vec::with_capacity(count);
        for _ in 0..count {
            object_ids.push(r.read_u32_vlq()?);
        }
        let response_object =
            if !r.is_empty() && r.peek_u8() == Some(crate::consts::element_id::START_OF_OBJECT) {
                PObject::decode_single(&mut r)?
            } else {
                PObject::default()
            };
        Ok(Self {
            protocol_version: proto_version,
            sequence_number,
            transport_flags,
            return_value,
            object_ids,
            response_object,
        })
    }

    /// Recursively extract the V1 SessionKey challenge (`ServerSessionRequest`, attr `303`), if present.
    pub fn challenge(&self) -> Option<Vec<u8>> {
        find_challenge(&self.response_object)
    }

    /// Recursively extract the PLC public-key fingerprint (`FF:HHHHHHHHHHHHHHHH` or family-only `FF`)
    /// carried in attribute `233` (`OBJECT_VARIABLE_TYPE_NAME`).
    pub fn fingerprint(&self) -> Option<String> {
        find_fingerprint(&self.response_object)
    }

    /// Extract the `ServerSessionVersion` (`306`) attribute, searching root and child objects.
    pub fn server_session_version(&self) -> Option<&PValue> {
        find_attr_recursive(&self.response_object, ids::SERVER_SESSION_VERSION)
    }

    /// Extract `ServerSession.Role` (attribute `299`).
    pub fn role(&self) -> Option<u32> {
        find_attr_recursive(&self.response_object, ids::SERVER_SESSION_ROLE)
            .and_then(PValue::as_udint)
    }

    /// Extract `ServerSession.Roles` (attribute `305`).
    pub fn roles(&self) -> Option<u32> {
        find_attr_recursive(&self.response_object, ids::SERVER_SESSION_ROLES)
            .and_then(PValue::as_udint)
    }
}

fn find_attr_recursive(obj: &PObject, attr_id: u32) -> Option<&PValue> {
    if let Some(v) = obj.get_attribute(attr_id) {
        return Some(v);
    }
    for child in &obj.children {
        if let Some(v) = find_attr_recursive(child, attr_id) {
            return Some(v);
        }
    }
    None
}

fn find_challenge(obj: &PObject) -> Option<Vec<u8>> {
    for (id, val) in &obj.attributes {
        if *id == ids::SERVER_SESSION_REQUEST {
            match val {
                PValue::USIntArray { values, .. } | PValue::ByteArray { values, .. } => {
                    return Some(values.clone());
                }
                PValue::Blob(b) => return Some(b.data.clone()),
                _ => {}
            }
        }
    }
    for child in &obj.children {
        if let Some(c) = find_challenge(child) {
            return Some(c);
        }
    }
    None
}

fn is_fingerprint_str(text: &str) -> bool {
    let full = text.len() == 19
        && text.as_bytes()[2] == b':'
        && text[..2].bytes().all(|b| b.is_ascii_hexdigit())
        && text[3..].bytes().all(|b| b.is_ascii_hexdigit());
    let family_only = text.len() == 2 && text.bytes().all(|b| b.is_ascii_hexdigit());
    full || family_only
}

fn find_fingerprint(obj: &PObject) -> Option<String> {
    for (id, val) in &obj.attributes {
        if *id == ids::OBJECT_VARIABLE_TYPE_NAME {
            if let Some(s) = val.as_wstring() {
                if is_fingerprint_str(s) {
                    return Some(s.to_owned());
                }
            }
        }
    }
    for child in &obj.children {
        if let Some(fp) = find_fingerprint(child) {
            return Some(fp);
        }
    }
    None
}
