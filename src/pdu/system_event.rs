//! `SystemEvent` (`0xFE`) keepalive / fatal protocol error telegrams.

use crate::codec::{PValue, Reader};
use crate::consts::{datatype, ids};
use crate::error::Result;

#[derive(Clone, Debug, PartialEq)]
pub struct SystemEvent {
    pub reserved1: u32,
    pub confirmed_bytes: u32,
    pub reserved2: u32,
    pub reserved3: u32,
    pub data: Option<PValue>,
    pub message: Option<String>,
}

impl SystemEvent {
    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let reserved1 = r.read_u32_be()?;
        let confirmed_bytes = r.read_u32_be()?;
        let reserved2 = r.read_u32_be()?;
        let reserved3 = r.read_u32_be()?;

        let mut data = None;
        let mut message = None;

        if r.remaining() >= 4 && r.peek_u32_be() == Some(u32::from(datatype::STRUCT)) {
            data = Some(PValue::decode(&mut r, true)?);
        } else if r.remaining() > 0 {
            let rem = r.read_remaining();
            message = Some(String::from_utf8_lossy(rem).into_owned());
        }

        Ok(Self {
            reserved1,
            confirmed_bytes,
            reserved2,
            reserved3,
            data,
            message,
        })
    }

    pub fn is_fatal_error(&self) -> bool {
        let Some(PValue::Struct { value, .. }) = &self.data else {
            return false;
        };
        match value.get(ids::RETURN_VALUE) {
            Some(PValue::LInt(v)) => *v < 0,
            Some(_) => true,
            None => false,
        }
    }
}
