//! S7CommPlus PDU framing (`0x72` header, trailer, fragmentation, multi-fragment reassembly,
//! and interleaved `SystemEvent` `0xFE` handling).

use crate::consts::{datatype, protocol_version, PROTOCOL_ID};
use crate::error::{Result, S7Error};
use bytes::{BufMut, BytesMut};

/// Default maximum S7CommPlus payload bytes per single COTP/TLS fragment
/// (`1024 - 4 TPKT - 3 COTP - 5 TLS hdr - 17 TLS GCM overhead - 4 S7p hdr - 4 S7p trailer = 987`).
pub const DEFAULT_MAX_FRAGMENT_PAYLOAD: usize = 987;

/// Upper bound on fragments in a single message (guards against hostile/broken streams).
pub const MAX_FRAGMENTS: usize = 4096;

/// Upper bound on consecutive skippable `SystemEvent` frames before aborting.
pub const MAX_SYSTEM_EVENTS: usize = 16;

/// Encode a single complete S7CommPlus frame with trailer (`72 <ver> <len_be16> <data> 72 <ver> 00 00`).
pub fn encode_single_frame(proto_version: u8, data: &[u8]) -> BytesMut {
    let mut frame = BytesMut::with_capacity(4 + data.len() + 4);
    frame.put_u8(PROTOCOL_ID);
    frame.put_u8(proto_version);
    frame.put_u16(data.len() as u16);
    frame.put_slice(data);
    frame.put_u8(PROTOCOL_ID);
    frame.put_u8(proto_version);
    frame.put_u16(0);
    frame
}

/// Fragment an encoded S7CommPlus body into one or more wire frames (`0x72 <ver> <len_u16> <payload> [0x72 <ver> 00 00]`).
pub fn fragment_pdu(proto_version: u8, body: &[u8], max_fragment_payload: usize) -> Vec<BytesMut> {
    let chunk_max = max_fragment_payload.max(64);
    let mut frames = Vec::new();
    let mut offset = 0usize;

    while offset < body.len() {
        let remaining = body.len() - offset;
        let take = remaining.min(chunk_max);
        let is_last = offset + take == body.len();

        let cap = 4 + take + if is_last { 4 } else { 0 };
        let mut frame = BytesMut::with_capacity(cap);
        frame.put_u8(PROTOCOL_ID);
        frame.put_u8(proto_version);
        frame.put_u16(take as u16);
        frame.put_slice(&body[offset..offset + take]);

        if is_last {
            frame.put_u8(PROTOCOL_ID);
            frame.put_u8(proto_version);
            frame.put_u16(0);
        }

        frames.push(frame);
        offset += take;
    }

    frames
}

/// Complete reassembled S7CommPlus PDU ready for function-level deserialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledPdu {
    pub protocol_version: u8,
    /// Full body bytes (WITHOUT the `0x72 <ver> <len>` header or trailing `0x72 <ver> 00 00`).
    pub payload: Vec<u8>,
    /// Individual fragment payload lengths in order (used by V3 SessionKey `FragmentVerifier`).
    pub fragments: Vec<usize>,
}

/// Stream assembly outcome for raw byte buffers arriving over COTP or TLS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamAssembly {
    Incomplete,
    Complete { pdu: AssembledPdu, consumed: usize },
}

/// Whether a `SystemEvent` (`0xFE`) payload is informational/skippable (non-fatal).
///
/// Mirrors `s7commplus-lean`: 16..19 byte events or non-Struct events are skippable;
/// a 20+ byte event carrying `[0, 0, 0, 0x17]` at bytes `16..20` is a fatal error struct.
pub fn system_event_is_skippable(payload: &[u8]) -> bool {
    payload.len() >= 16 && (payload.len() < 20 || payload[16..20] != [0, 0, 0, datatype::STRUCT])
}

/// Strip an unverified V3 envelope (`[len_u8][len bytes]`) when no SessionKey is active.
pub fn strip_unverified_v3_envelope(proto_version: u8, data: &[u8]) -> Result<&[u8]> {
    if proto_version != protocol_version::V3 {
        return Ok(data);
    }
    let Some(&digest_len) = data.first() else {
        return Err(S7Error::UnexpectedEof("V3 integrity length"));
    };
    let start = 1 + usize::from(digest_len);
    if data.len() < start {
        return Err(S7Error::UnexpectedEof("V3 integrity digest"));
    }
    Ok(&data[start..])
}

/// Assemble the next complete S7CommPlus PDU from a contiguous receive stream buffer.
///
/// Handles:
/// - Standalone `SystemEvent` (`0xFE`) frames (with or without `72 fe 00 00` trailer).
/// - Non-fatal `SystemEvent` (`0xFE`) frames **interleaved between fragments** of a reply.
/// - Multi-fragment messages recording individual fragment sizes in `AssembledPdu::fragments`.
pub fn assemble_from_stream(stream: &[u8]) -> Result<StreamAssembly> {
    if stream.len() < 4 {
        return Ok(StreamAssembly::Incomplete);
    }
    if stream[0] != PROTOCOL_ID {
        return Err(S7Error::InvalidFrame(format!(
            "expected protocol id 0x72, got 0x{:02X}",
            stream[0]
        )));
    }
    let first_ver = stream[1];
    if !matches!(
        first_ver,
        protocol_version::V1
            | protocol_version::V2
            | protocol_version::V3
            | protocol_version::SYSTEM_EVENT
    ) {
        return Err(S7Error::InvalidFrame(format!(
            "unsupported protocol version 0x{first_ver:02X}"
        )));
    }

    // Standalone SystemEvent (0xFE)
    if first_ver == protocol_version::SYSTEM_EVENT {
        let len = u16::from_be_bytes([stream[2], stream[3]]) as usize;
        let end = 4 + len;
        if stream.len() < end {
            return Ok(StreamAssembly::Incomplete);
        }
        let mut consumed = end;
        // Consume optional 4-byte `72 fe 00 00` trailer if present.
        if stream.len() >= end + 4
            && stream[end] == PROTOCOL_ID
            && stream[end + 1] == protocol_version::SYSTEM_EVENT
            && stream[end + 2] == 0
            && stream[end + 3] == 0
        {
            consumed += 4;
        }
        return Ok(StreamAssembly::Complete {
            pdu: AssembledPdu {
                protocol_version: protocol_version::SYSTEM_EVENT,
                payload: stream[4..end].to_vec(),
                fragments: vec![len],
            },
            consumed,
        });
    }

    let mut pos = 0usize;
    let mut payload = Vec::new();
    let mut fragments = Vec::new();
    let mut skipped_events = 0usize;

    loop {
        if stream.len() - pos < 4 {
            return Ok(StreamAssembly::Incomplete);
        }
        if stream[pos] != PROTOCOL_ID {
            return Err(S7Error::InvalidFrame(format!(
                "expected 0x72 fragment header at offset {pos}, got 0x{:02X}",
                stream[pos]
            )));
        }
        let ver = stream[pos + 1];
        let len = u16::from_be_bytes([stream[pos + 2], stream[pos + 3]]) as usize;

        // Interleaved SystemEvent (0xFE) between fragments
        if ver == protocol_version::SYSTEM_EVENT {
            if stream.len() - pos < 4 + len {
                return Ok(StreamAssembly::Incomplete);
            }
            let ev_body = &stream[pos + 4..pos + 4 + len];
            skipped_events += 1;
            if !system_event_is_skippable(ev_body) || skipped_events > MAX_SYSTEM_EVENTS {
                return Err(S7Error::FatalSystemEvent(format!(
                    "fatal or excessive interleaved SystemEvent ({len} bytes)"
                )));
            }
            pos += 4 + len;
            if stream.len() - pos >= 4
                && stream[pos] == PROTOCOL_ID
                && stream[pos + 1] == protocol_version::SYSTEM_EVENT
                && stream[pos + 2] == 0
                && stream[pos + 3] == 0
            {
                pos += 4;
            }
            continue;
        }

        if ver != first_ver {
            return Err(S7Error::InvalidFrame(format!(
                "fragment protocol version mismatch: started with 0x{first_ver:02X}, got 0x{ver:02X}"
            )));
        }

        if len == 0 {
            if fragments.is_empty() {
                return Err(S7Error::InvalidFrame(
                    "empty S7CommPlus message (trailer with no data fragments)".into(),
                ));
            }
            pos += 4;
            return Ok(StreamAssembly::Complete {
                pdu: AssembledPdu {
                    protocol_version: first_ver,
                    payload,
                    fragments,
                },
                consumed: pos,
            });
        }

        if fragments.len() >= MAX_FRAGMENTS {
            return Err(S7Error::InvalidFrame(format!(
                "S7CommPlus PDU exceeded MAX_FRAGMENTS ({MAX_FRAGMENTS})"
            )));
        }
        if stream.len() - pos < 4 + len {
            return Ok(StreamAssembly::Incomplete);
        }
        payload.extend_from_slice(&stream[pos + 4..pos + 4 + len]);
        fragments.push(len);
        pos += 4 + len;
    }
}

/// Stateful reassembler for fragmented S7CommPlus PDUs arriving from COTP or TLS.
#[derive(Default)]
pub struct PduReassembler {
    in_progress_version: Option<u8>,
    buf: Vec<u8>,
    fragments: Vec<usize>,
}

impl PduReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one S7CommPlus frame (after stripping TPKT+COTP and optional TLS).
    ///
    /// Returns `Ok(Some(AssembledPdu))` when a complete PDU (or SystemEvent `0xFE`) is ready,
    /// or `Ok(None)` when waiting for subsequent fragments.
    pub fn feed_frame(&mut self, frame: &[u8]) -> Result<Option<AssembledPdu>> {
        if frame.len() < 4 {
            return Err(S7Error::InvalidFrame(format!(
                "frame too short: {} bytes",
                frame.len()
            )));
        }
        if frame[0] != PROTOCOL_ID {
            return Err(S7Error::InvalidFrame(format!(
                "expected protocol id 0x72, got 0x{:02X}",
                frame[0]
            )));
        }
        let ver = frame[1];
        if !matches!(
            ver,
            protocol_version::V1
                | protocol_version::V2
                | protocol_version::V3
                | protocol_version::SYSTEM_EVENT
        ) {
            return Err(S7Error::InvalidFrame(format!(
                "unsupported protocol version 0x{ver:02X}"
            )));
        }

        let data_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
        if frame.len() < 4 + data_len {
            return Err(S7Error::InvalidFrame(format!(
                "frame length {} smaller than header+data_len ({})",
                frame.len(),
                4 + data_len
            )));
        }

        let data = &frame[4..4 + data_len];

        // SystemEvent (0xFE) never has a trailer and is never fragmented.
        if ver == protocol_version::SYSTEM_EVENT {
            return Ok(Some(AssembledPdu {
                protocol_version: ver,
                payload: data.to_vec(),
                fragments: vec![data_len],
            }));
        }

        if let Some(expected) = self.in_progress_version {
            if expected != ver {
                return Err(S7Error::InvalidFrame(format!(
                    "fragment version mismatch: expected 0x{expected:02X}, got 0x{ver:02X}"
                )));
            }
        } else {
            self.in_progress_version = Some(ver);
            self.buf.clear();
            self.fragments.clear();
        }
        if self.fragments.len() >= MAX_FRAGMENTS {
            return Err(S7Error::InvalidFrame(format!(
                "PDU exceeded MAX_FRAGMENTS ({MAX_FRAGMENTS})"
            )));
        }
        self.buf.extend_from_slice(data);
        self.fragments.push(data_len);

        // Non-fragmented or final fragment carries a 4-byte trailer (`0x72 <ver> 0x00 0x00`).
        let has_trailer = frame.len() == 4 + data_len + 4 && frame[4 + data_len] == PROTOCOL_ID;
        if has_trailer {
            let assembled_ver = self.in_progress_version.take().unwrap_or(ver);
            let payload = std::mem::take(&mut self.buf);
            let fragments = std::mem::take(&mut self.fragments);
            Ok(Some(AssembledPdu {
                protocol_version: assembled_ver,
                payload,
                fragments,
            }))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_and_reassembles_large_pdu() {
        let payload: Vec<u8> = (0..2500).map(|i| (i % 251) as u8).collect();
        let frames = fragment_pdu(protocol_version::V2, &payload, DEFAULT_MAX_FRAGMENT_PAYLOAD);
        assert_eq!(frames.len(), 3);

        let mut reasm = PduReassembler::new();
        assert!(reasm.feed_frame(&frames[0]).unwrap().is_none());
        assert!(reasm.feed_frame(&frames[1]).unwrap().is_none());
        let pdu = reasm.feed_frame(&frames[2]).unwrap().unwrap();
        assert_eq!(pdu.protocol_version, protocol_version::V2);
        assert_eq!(pdu.payload, payload);
        assert_eq!(pdu.fragments, vec![987, 987, 526]);
    }

    #[test]
    fn stream_assembly_skips_interleaved_system_events() {
        let mut stream = vec![0x72, 0x03, 0x00, 0x02, 0xAA, 0xBB];
        // Interleaved non-fatal SystemEvent (16 zero bytes)
        stream.extend_from_slice(&[0x72, 0xFE, 0x00, 0x10]);
        stream.extend_from_slice(&[0u8; 16]);
        // Second fragment + trailer + trailing next byte
        stream.extend_from_slice(&[0x72, 0x03, 0x00, 0x01, 0xCC, 0x72, 0x03, 0x00, 0x00, 0x72]);

        match assemble_from_stream(&stream).unwrap() {
            StreamAssembly::Complete { pdu, consumed } => {
                assert_eq!(pdu.protocol_version, 0x03);
                assert_eq!(pdu.payload, vec![0xAA, 0xBB, 0xCC]);
                assert_eq!(pdu.fragments, vec![2, 1]);
                assert_eq!(consumed, stream.len() - 1);
            }
            StreamAssembly::Incomplete => panic!("expected complete PDU"),
        }
    }
}
