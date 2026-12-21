//! Native S7CommPlus hardware push subscriptions (`CreateObject(CLASS_SUBSCRIPTION = 1001)`,
//! `SubscriptionReferenceList` address array, `SubscriptionCreditLimit` renewal, and
//! asynchronous `opcode::NOTIFICATION = 0x33` value delta decoding).

use crate::codec::{encode_u32_vlq, PObject, PValue, Reader};
use crate::consts::{datatype_flags, ids, opcode};
use crate::error::{Result, S7Error};
use crate::pdu::{CreateObjectRequest, ItemAddress};
use bytes::{BufMut, BytesMut};

/// S7CommPlus `SubscriptionRouteMode` values verified on Siemens S7-1200 / S7-1500 CPUs.
pub mod subscription_route_mode {
    /// Push all initial values on create, then push changed values plus an empty heartbeat
    /// notification on cycles where no subscribed variable changed.
    pub const CYCLIC_HEARTBEAT: u8 = 0x14;
    /// Push all initial values on create, then push ONLY when at least one subscribed
    /// variable changes (true report-by-exception hardware push).
    pub const ON_CHANGE_ONLY: u8 = 0x20;
}

/// Configuration for creating a native S7CommPlus hardware push subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionOptions {
    /// Requested PLC evaluation/publishing cycle time in milliseconds.
    ///
    /// Note: The CPU firmware may clamp very small values to its hardware minimum.
    pub cycle_time_ms: u32,
    /// `SubscriptionRouteMode` attribute (`1040`). Defaults to [`subscription_route_mode::ON_CHANGE_ONLY`] (`0x20`).
    pub route_mode: u8,
    /// `SubscriptionCreditLimit` attribute (`1053`).
    ///
    /// - `-1` (default): unlimited notifications without periodic credit-limit retriggering.
    /// - `1..=255`: flow-controlled credit window; refresh via `set_subscription_credit_limit`.
    pub credit_limit: i16,
    /// Optional delay time (`1050`) in milliseconds.
    pub delay_time_ms: Option<u32>,
    /// Optional subscription object name (defaults to `Subscription_<relation_id>`).
    pub name: Option<String>,
}

impl Default for SubscriptionOptions {
    fn default() -> Self {
        Self {
            cycle_time_ms: 100,
            route_mode: subscription_route_mode::ON_CHANGE_ONLY,
            credit_limit: -1,
            delay_time_ms: None,
            name: None,
        }
    }
}

impl SubscriptionOptions {
    pub fn with_cycle_ms(cycle_time_ms: u32) -> Self {
        Self {
            cycle_time_ms: cycle_time_ms.max(1),
            ..Self::default()
        }
    }
}

/// Active native S7CommPlus subscription handle returned by `create_subscription`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionHandle {
    /// Server-assigned `SubscriptionObjectId` (`CreateObjectResponse.object_ids[0]`).
    /// Matches `NotificationPdu::subscription_object_id` on every pushed notification.
    pub object_id: u32,
    /// Client-assigned relation ID (`0x7FFF_C001 + N`).
    pub relation_id: u32,
    /// Cycle time requested in `CreateObject`.
    pub cycle_time_ms: u32,
    /// Cycle time echoed by the PLC inside `CreateObjectResponse`, if present.
    pub negotiated_cycle_time_ms: Option<u32>,
    /// Route mode configured on the PLC.
    pub route_mode: u8,
    /// Initial credit limit configured on the PLC (`-1` = unlimited).
    pub credit_limit: i16,
    /// Number of subscribed items (`item_ref_id` is 1-based: `1..=item_count`).
    pub item_count: usize,
}

/// Encode a `SubscriptionReferenceList` (`ids::SUBSCRIPTION_REFERENCE_LIST = 1048`)
/// as a `PValue::UDIntArray` with `datatype_flags::ADDRESS_ARRAY (0x20)`.
///
/// Each item in `items` is assigned a 1-based `item_ref_id` (`1..=items.len()`) which the PLC
/// echoes back in every `0x33` [`NotificationPdu`] entry.
pub fn encode_subscription_reference_list(items: &[ItemAddress], change_counter: u8) -> PValue {
    let mut list = Vec::with_capacity(3 + items.len() * 8);
    // 0x8000_0000 = CreateNew flag, bits 16..23 = subscription change counter
    list.push(0x8000_0000 | (u32::from(change_counter) << 16));
    list.push(0); // number of items to unsubscribe
    list.push(items.len() as u32); // number of items to subscribe

    for (idx, addr) in items.iter().enumerate() {
        let item_ref_id = (idx + 1) as u32;
        // 0x8004_0000 | (1 [AccessSubArea] + LID count)
        let head = 0x8004_0000 | (1 + addr.lids.len() as u32);
        list.push(head);
        list.push(item_ref_id);
        list.push(0);
        list.push(addr.access_area);
        list.push(addr.symbol_crc);
        list.push(addr.access_sub_area);
        list.extend_from_slice(&addr.lids);
    }

    PValue::UDIntArray {
        flags: datatype_flags::ADDRESS_ARRAY,
        values: list,
    }
}

/// Build a `CreateObjectRequest` (`0x04CA`) to instantiate a `CLASS_SUBSCRIPTION (1001)`
/// inside the session's `SubscriptionContainer` (`session_id2`).
#[allow(clippy::too_many_arguments)]
pub fn build_create_subscription_request(
    protocol_version: u8,
    session_id: u32,
    session_id2: u32,
    sequence_number: u16,
    integrity_id: Option<u32>,
    relation_id: u32,
    change_counter: u8,
    items: &[ItemAddress],
    opts: &SubscriptionOptions,
) -> CreateObjectRequest {
    let sub_name = opts
        .name
        .clone()
        .unwrap_or_else(|| format!("Subscription_{relation_id}"));

    let mut obj = PObject::new(relation_id, ids::CLASS_SUBSCRIPTION, ids::NONE);
    obj.add_attribute(ids::OBJECT_VARIABLE_TYPE_NAME, PValue::WString(sub_name));
    obj.add_attribute(ids::SUBSCRIPTION_FUNCTION_CLASS_ID, PValue::USInt(0));
    obj.add_attribute(ids::SUBSCRIPTION_MISSED_SENDINGS, PValue::UInt(0));
    obj.add_attribute(ids::SUBSCRIPTION_SUBSYSTEM_ERROR, PValue::LInt(0));
    obj.add_attribute(ids::SUBSCRIPTION_ROUTE_MODE, PValue::USInt(opts.route_mode));
    obj.add_attribute(ids::SUBSCRIPTION_ACTIVE, PValue::Bool(true));
    obj.add_attribute(
        ids::SUBSCRIPTION_REFERENCE_LIST,
        encode_subscription_reference_list(items, change_counter),
    );
    obj.add_attribute(
        ids::SUBSCRIPTION_CYCLE_TIME,
        PValue::UDInt(opts.cycle_time_ms),
    );
    if let Some(delay) = opts.delay_time_ms {
        obj.add_attribute(ids::SUBSCRIPTION_DELAY_TIME, PValue::UDInt(delay));
    }
    obj.add_attribute(ids::SUBSCRIPTION_DISABLED, PValue::USInt(0));
    obj.add_attribute(ids::SUBSCRIPTION_COUNT, PValue::USInt(0));
    obj.add_attribute(
        ids::SUBSCRIPTION_CREDIT_LIMIT,
        PValue::Int(opts.credit_limit),
    );
    obj.add_attribute(ids::SUBSCRIPTION_TICKS, PValue::UInt(65535));
    obj.add_attribute(ids::SUBSCRIPTION_UNKNOWN_1055, PValue::USInt(0));

    CreateObjectRequest {
        protocol_version,
        sequence_number,
        session_id,
        transport_flags: 0x34,
        request_id: session_id2,
        request_value: PValue::UDInt(0),
        integrity_id,
        request_object: obj,
    }
}

/// Decoded asynchronous S7CommPlus `Notification` PDU (`opcode::NOTIFICATION = 0x33`).
#[derive(Clone, Debug, PartialEq)]
pub struct NotificationPdu {
    pub protocol_version: u8,
    /// Server-assigned `SubscriptionObjectId` (`SubscriptionHandle::object_id`).
    pub subscription_object_id: u32,
    pub unknown2: u16,
    pub unknown3: u16,
    pub unknown4: u16,
    /// Monotonic 8-bit credit tick (always `0` when `credit_limit == -1`).
    pub credit_tick: u8,
    /// Server-assigned notification sequence counter.
    pub sequence_number: u32,
    /// PLC UTC source timestamp in microseconds since Unix epoch (when reported by S7-1500).
    pub timestamp_us: Option<u64>,
    /// Subscription change counter echoed by the PLC.
    pub change_counter: u8,
    /// Decoded `(item_ref_id [1-based], value)` updates included in this notification.
    pub values: Vec<(u32, PValue)>,
    /// Per-item access/addressing errors `(item_ref_id [1-based], raw_tag_byte)`.
    pub item_errors: Vec<(u32, u8)>,
    /// Optional Part-2 alarm objects (if present).
    pub alarm_objects: Vec<PObject>,
}

impl NotificationPdu {
    /// Convert PLC microsecond timestamp to Unix milliseconds, if present and non-zero.
    pub fn timestamp_ms(&self) -> Option<i64> {
        self.timestamp_us
            .filter(|&us| us > 0)
            .map(|us| (us / 1_000) as i64)
    }

    /// Decode an assembled S7CommPlus `Notification` (`0x33`) PDU payload.
    pub fn decode(proto_version: u8, body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let op = r.read_u8()?;
        if op != opcode::NOTIFICATION {
            return Err(S7Error::InvalidFrame(format!(
                "expected Notification opcode 0x33, got 0x{op:02X}"
            )));
        }

        let subscription_object_id = r.read_u32_be()?;
        let unknown2 = r.read_u16_be()?;
        let unknown3 = r.read_u16_be()?;
        let unknown4 = r.read_u16_be()?;
        let credit_tick = r.read_u8()?;
        let sequence_number = r.read_u32_vlq()?;

        // Modern S7-1500 firmware emits a leading 0x00 byte followed by a 64-bit big-endian
        // UTC timestamp in microseconds (high byte == 0x00 for centuries around 2026),
        // followed by the 1-byte SubscriptionChangeCounter. Older firmware emits just the
        // non-zero 1-byte SubscriptionChangeCounter directly.
        let (timestamp_us, change_counter) = match r.peek_u8() {
            Some(0) if r.remaining() >= 9 => {
                let ts = r.read_u64_be()?;
                let cc = r.read_u8()?;
                (Some(ts), cc)
            }
            Some(_) => (None, r.read_u8()?),
            None => {
                return Err(S7Error::UnexpectedEof("Notification change_counter"));
            }
        };

        let mut values = Vec::new();
        let mut item_errors = Vec::new();

        while !r.is_empty() {
            let item_tag = r.read_u8()?;
            match item_tag {
                0x00 => break,
                // Fixed big-endian u32 ItemRefId + PValue (S7-1200)
                0x92 => {
                    let item_ref = r.read_u32_be()?;
                    let val = PValue::decode(&mut r, false)?;
                    values.push((item_ref, val));
                }
                // VLQ u32 ItemRefId + PValue (S7-1500 & S7-1200)
                0x9B => {
                    let item_ref = r.read_u32_vlq()?;
                    let val = PValue::decode(&mut r, false)?;
                    values.push((item_ref, val));
                }
                // Online variable status table marker (skip 4-byte handle)
                0x9C => {
                    let _dummy = r.read_u32_be()?;
                }
                // Per-item addressing error (fixed u32 ItemRefId)
                0x03 | 0x13 => {
                    let item_ref = r.read_u32_be()?;
                    item_errors.push((item_ref, item_tag));
                }
                // Per-item addressing error (VLQ u32 ItemRefId)
                0x0B | 0x1B => {
                    let item_ref = r.read_u32_vlq()?;
                    item_errors.push((item_ref, item_tag));
                }
                other => {
                    let pos = r.pos().saturating_sub(1);
                    let preview_end = body.len().min(pos + 32);
                    return Err(S7Error::InvalidFrame(format!(
                        "unsupported Notification item tag 0x{other:02X} at offset {pos} (preview {:02X?})",
                        &body[pos..preview_end]
                    )));
                }
            }
        }

        // Optional Part-2 alarm objects (if next byte is non-zero and enough bytes remain).
        let mut alarm_objects = Vec::new();
        if r.remaining() >= 7 && r.peek_u8() != Some(0) {
            let _p2_sub_id = r.read_u32_be()?;
            let _p2_unk1 = r.read_u16_be()?;
            let p2_rv = r.read_u8()?;
            if p2_rv == 0x81 {
                alarm_objects = PObject::decode_list(&mut r)?;
            }
        }

        Ok(Self {
            protocol_version: proto_version,
            subscription_object_id,
            unknown2,
            unknown3,
            unknown4,
            credit_tick,
            sequence_number,
            timestamp_us,
            change_counter,
            values,
            item_errors,
            alarm_objects,
        })
    }

    /// Encode this `NotificationPdu` into S7CommPlus wire format (S7-1500 `0x9B` VLQ form).
    pub fn encode(&self, out: &mut BytesMut) {
        out.put_u8(opcode::NOTIFICATION);
        out.put_u32(self.subscription_object_id);
        out.put_u16(self.unknown2);
        out.put_u16(self.unknown3);
        out.put_u16(self.unknown4);
        out.put_u8(self.credit_tick);
        encode_u32_vlq(out, self.sequence_number);

        if let Some(ts) = self.timestamp_us {
            out.put_u64(ts);
            out.put_u8(self.change_counter);
        } else {
            out.put_u8(self.change_counter.max(1));
        }

        for (item_ref, val) in &self.values {
            out.put_u8(0x9B);
            encode_u32_vlq(out, *item_ref);
            val.encode(out);
        }
        for &(item_ref, code) in &self.item_errors {
            out.put_u8(code);
            match code {
                0x0B | 0x1B => encode_u32_vlq(out, item_ref),
                _ => out.put_u32(item_ref),
            }
        }
        // Terminator + trailing 0x00 (no Part-2 alarm objects)
        out.put_u8(0x00);
        if !self.alarm_objects.is_empty() {
            out.put_u32(self.subscription_object_id);
            out.put_u16(0);
            out.put_u8(0x81);
            for obj in &self.alarm_objects {
                obj.encode(out);
            }
        } else {
            out.put_u8(0x00);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::protocol_version;

    #[test]
    fn encodes_subscription_reference_list_address_array() {
        let addrs = vec![
            ItemAddress::symbolic(0x8A0E_0005, vec![0x0A, 0x02]),
            ItemAddress::symbolic(ids::NATIVE_OBJECTS_THE_M_AREA_RID, vec![0x01]),
        ];
        let pval = encode_subscription_reference_list(&addrs, 1);
        match pval {
            PValue::UDIntArray { flags, values } => {
                assert_eq!(flags, datatype_flags::ADDRESS_ARRAY);
                assert_eq!(
                    values,
                    vec![
                        0x8001_0000, // CreateNew | change_counter=1
                        0,           // unsubscribe count
                        2,           // subscribe count
                        // Item 1: DB5.0xA.0x2
                        0x8004_0003, // 1 + 2 LIDs
                        1,           // item_ref_id
                        0,
                        0x8A0E_0005,
                        0,
                        ids::DB_VALUE_ACTUAL,
                        0x0A,
                        0x02,
                        // Item 2: MArea.0x1
                        0x8004_0002, // 1 + 1 LID
                        2,           // item_ref_id
                        0,
                        ids::NATIVE_OBJECTS_THE_M_AREA_RID,
                        0,
                        ids::CONTROLLER_AREA_VALUE_ACTUAL,
                        0x01,
                    ]
                );
            }
            other => panic!("expected UDIntArray, got {other:?}"),
        }
    }

    #[test]
    fn roundtrips_s7_1500_notification_with_timestamp_values_and_errors() {
        let orig = NotificationPdu {
            protocol_version: protocol_version::V2,
            subscription_object_id: 0x0002_0001,
            unknown2: 0,
            unknown3: 0,
            unknown4: 0,
            credit_tick: 0,
            sequence_number: 42,
            timestamp_us: Some(1_766_300_000_123_456),
            change_counter: 1,
            values: vec![
                (1, PValue::Bool(true)),
                (2, PValue::Word(0x1234)),
                (3, PValue::S7String("WO-999".to_string())),
            ],
            item_errors: vec![(4, 0x13)],
            alarm_objects: Vec::new(),
        };
        let mut buf = BytesMut::new();
        orig.encode(&mut buf);

        let decoded = NotificationPdu::decode(protocol_version::V2, &buf).unwrap();
        assert_eq!(decoded, orig);
        assert_eq!(decoded.timestamp_ms(), Some(1_766_300_000_123));
    }

    #[test]
    fn decodes_legacy_s7_1200_0x92_notification_without_timestamp() {
        let mut buf = BytesMut::new();
        buf.put_u8(opcode::NOTIFICATION);
        buf.put_u32(0x0001_0005); // sub id
        buf.put_u16(0);
        buf.put_u16(0);
        buf.put_u16(0);
        buf.put_u8(3); // credit tick
        encode_u32_vlq(&mut buf, 7); // seq
        buf.put_u8(1); // non-zero change_counter (no 8-byte timestamp)
        buf.put_u8(0x92); // fixed u32 item ref
        buf.put_u32(1);
        PValue::DInt(-42).encode(&mut buf);
        buf.put_u8(0x00); // terminator
        buf.put_u8(0x00); // no P2

        let decoded = NotificationPdu::decode(protocol_version::V2, &buf).unwrap();
        assert_eq!(decoded.subscription_object_id, 0x0001_0005);
        assert_eq!(decoded.credit_tick, 3);
        assert_eq!(decoded.sequence_number, 7);
        assert_eq!(decoded.timestamp_us, None);
        assert_eq!(decoded.change_counter, 1);
        assert_eq!(decoded.values, vec![(1, PValue::DInt(-42))]);
    }
}
