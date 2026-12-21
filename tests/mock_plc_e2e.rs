//! End-to-end async mock-PLC integration tests over `tokio::io::duplex` covering:
//! 1. Plain V1 Non-TLS (skips `InitSsl`, `QualifierForm::Fixed`, symbolic browse + R/W + classic DB).
//! 2. V3 CSI Non-TLS S7-1500 (family `00`): HarpoS7 SessionKey blob, activation (`SetVariable(323)`),
//!    2-fragment `StateResume` HMAC reply, interleaved `SystemEvent`, interleaved `0x33` notification,
//!    and `renew_session_key()`.
//! 3. V3 CSI Non-TLS S7-1200 (family `01`): V1 password legitimation (248B blob via `SetVarSubstreamed`),
//!    leading IntegrityId stripping, and `max_request_bytes` dual batch chunking.
//! 4. V3 CSI Non-TLS S7-PLCSIM (family `03`): P-256 ECIES blob, PLCSIM 315..318 echo patch check,
//!    and 2-fragment `FeedForward` HMAC verification.

use bytes::{BufMut, BytesMut};
use s7commplus_rs::codec::{
    encode_single_frame, encode_u32_vlq, encode_u64_vlq, PObject, PValue, StructValue,
};
use s7commplus_rs::consts::{
    datatype, datatype_flags, element_id, function_code, ids, opcode, protocol_version,
    softdatatype as sdt, PROTOCOL_ID,
};
use s7commplus_rs::keyed::{hmac_sha256, seal_v3_payload};
use s7commplus_rs::session_key::{self, KeyFamily};
use s7commplus_rs::transport::wrap_cotp_dt;
use s7commplus_rs::{
    subscription_route_mode, ActiveSecurityMode, ConnectOptions, ItemAddress, NotificationPdu,
    S7CommPlusClient, S7TagValue, SubscriptionOptions, TransportMode,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const MOCK_SESSION_ID: u32 = 0x7000_0500;
const MOCK_SESSION_ID2: u32 = 0x7000_0501;
const MOCK_CHALLENGE: [u8; 20] = [
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
    0x11, 0x22, 0x33, 0x44,
];
const TEST_KEY_SEED: [u8; 24] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
    0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
];

async fn read_tpkt(stream: &mut DuplexStream) -> Vec<u8> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[0], 0x03);
    let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body).await.unwrap();
    body
}

async fn send_cotp_cc(stream: &mut DuplexStream) {
    let cc: &[u8] = &[
        0x03, 0x00, 0x00, 0x16, // TPKT len=22
        0x11, 0xD0, 0x00, 0x01, 0x00, 0x31, 0x00, // COTP CC
        0xC0, 0x01, 0x0A, // TPDU 1024
        0xC1, 0x02, 0x06, 0x00, // Src TSAP
        0xC2, 0x02, 0x01, 0x00, // Dst TSAP
    ];
    stream.write_all(cc).await.unwrap();
    stream.flush().await.unwrap();
}

async fn recv_s7_frame(stream: &mut DuplexStream) -> (u8, Vec<u8>) {
    let cotp = read_tpkt(stream).await;
    assert_eq!(&cotp[..3], &[0x02, 0xF0, 0x80]);
    let s7 = &cotp[3..];
    assert_eq!(s7[0], PROTOCOL_ID);
    let ver = s7[1];
    let len = u16::from_be_bytes([s7[2], s7[3]]) as usize;
    (ver, s7[4..4 + len].to_vec())
}

async fn send_s7_plain(stream: &mut DuplexStream, ver: u8, body: &[u8]) {
    let frame = encode_single_frame(ver, body);
    let tpkt = wrap_cotp_dt(&frame);
    stream.write_all(&tpkt).await.unwrap();
    stream.flush().await.unwrap();
}

async fn send_s7_v3_single(stream: &mut DuplexStream, key: &[u8; 24], body: &[u8]) {
    let sealed = seal_v3_payload(key, body);
    let frame = encode_single_frame(protocol_version::V3, &sealed);
    let tpkt = wrap_cotp_dt(&frame);
    stream.write_all(&tpkt).await.unwrap();
    stream.flush().await.unwrap();
}

async fn send_s7_v3_feed_forward_2frag(
    stream: &mut DuplexStream,
    key: &[u8; 24],
    body: &[u8],
    split_at: usize,
) {
    let p1 = &body[..split_at];
    let p2 = &body[split_at..];
    let f1 = seal_v3_payload(key, p1);
    let mut f2 = Vec::with_capacity(33 + p2.len());
    f2.push(0x20);
    f2.extend_from_slice(&hmac_sha256(key, &[&f1[1..33], p2]));
    f2.extend_from_slice(p2);

    let mut wire = BytesMut::new();
    wire.put_u8(PROTOCOL_ID);
    wire.put_u8(protocol_version::V3);
    wire.put_u16(f1.len() as u16);
    wire.put_slice(&f1);
    wire.put_u8(PROTOCOL_ID);
    wire.put_u8(protocol_version::V3);
    wire.put_u16(f2.len() as u16);
    wire.put_slice(&f2);
    wire.put_u8(PROTOCOL_ID);
    wire.put_u8(protocol_version::V3);
    wire.put_u16(0);

    let tpkt = wrap_cotp_dt(&wire);
    stream.write_all(&tpkt).await.unwrap();
    stream.flush().await.unwrap();
}

fn sha256_continue_for_test(digest: &[u8; 32], data: &[u8], total: u64) -> [u8; 32] {
    // Minimal inline FIPS 180-4 test helper to synthesize real S7-1500 StateResume fragments.
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut s = [0u32; 8];
    for (i, w) in s.iter_mut().enumerate() {
        *w = u32::from_be_bytes(digest[4 * i..4 * i + 4].try_into().unwrap());
    }
    let mut raw = data.to_vec();
    raw.push(0x80);
    let pad = (55i64 - data.len() as i64).rem_euclid(64) as usize;
    raw.resize(raw.len() + pad, 0);
    raw.extend_from_slice(&(total * 8).to_be_bytes());
    for block in raw.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = s;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        s[0] = s[0].wrapping_add(a);
        s[1] = s[1].wrapping_add(b);
        s[2] = s[2].wrapping_add(c);
        s[3] = s[3].wrapping_add(d);
        s[4] = s[4].wrapping_add(e);
        s[5] = s[5].wrapping_add(f);
        s[6] = s[6].wrapping_add(g);
        s[7] = s[7].wrapping_add(h);
    }
    let mut out = [0u8; 32];
    for (i, w) in s.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

async fn send_s7_v3_state_resume_2frag_with_interleaved_event(
    stream: &mut DuplexStream,
    key: &[u8; 24],
    body: &[u8],
    split_at: usize,
) {
    let p1 = &body[..split_at];
    let p2 = &body[split_at..];
    let f1 = seal_v3_payload(key, p1);

    let mut ipad = [0x36u8; 64];
    for (p, k) in ipad.iter_mut().zip(key.iter()) {
        *p ^= k;
    }
    let mut h = Sha256::new();
    h.update(ipad);
    h.update(p1);
    let inner1: [u8; 32] = h.finalize().into();
    let outer1: [u8; 32] = f1[1..33].try_into().unwrap();
    let inner2 = sha256_continue_for_test(&inner1, p2, 64 + p1.len() as u64 + p2.len() as u64);
    let outer2 = sha256_continue_for_test(&outer1, &inner2, 64 + 32 + 32);

    let mut f2 = Vec::with_capacity(33 + p2.len());
    f2.push(0x20);
    f2.extend_from_slice(&outer2);
    f2.extend_from_slice(p2);

    let mut wire = BytesMut::new();
    wire.put_u8(PROTOCOL_ID);
    wire.put_u8(protocol_version::V3);
    wire.put_u16(f1.len() as u16);
    wire.put_slice(&f1);
    // Interleave a non-fatal 16-byte SystemEvent between fragment 1 and fragment 2!
    wire.put_u8(PROTOCOL_ID);
    wire.put_u8(protocol_version::SYSTEM_EVENT);
    wire.put_u16(16);
    wire.put_slice(&[0u8; 16]);
    wire.put_u8(PROTOCOL_ID);
    wire.put_u8(protocol_version::V3);
    wire.put_u16(f2.len() as u16);
    wire.put_slice(&f2);
    wire.put_u8(PROTOCOL_ID);
    wire.put_u8(protocol_version::V3);
    wire.put_u16(0);

    let tpkt = wrap_cotp_dt(&wire);
    stream.write_all(&tpkt).await.unwrap();
    stream.flush().await.unwrap();
}

fn build_response_header(out: &mut BytesMut, fc: u16, seq: u16) {
    out.put_u8(opcode::RESPONSE);
    out.put_u16(0);
    out.put_u16(fc);
    out.put_u16(0);
    out.put_u16(seq);
    out.put_u8(0x34);
}

fn build_create_object_response(
    seq: u16,
    paom: &str,
    fingerprint: Option<&str>,
    challenge: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = BytesMut::new();
    build_response_header(&mut body, function_code::CREATE_OBJECT, seq);
    body.put_u8(0); // return_value = 0
    body.put_u8(2); // 2 object ids
    encode_u32_vlq(&mut body, MOCK_SESSION_ID);
    encode_u32_vlq(&mut body, MOCK_SESSION_ID2);

    let mut obj = PObject::new(MOCK_SESSION_ID, ids::CLASS_SERVER_SESSION, 0);
    let mut ver_struct = StructValue::new(0x013A);
    ver_struct.push(315, PValue::UDInt(320));
    ver_struct.push(316, PValue::UDInt(0));
    ver_struct.push(317, PValue::UDInt(1));
    ver_struct.push(318, PValue::UDInt(1));
    ver_struct.push(
        ids::LID_SESSION_VERSION_SYSTEM_PAOM_STRING,
        PValue::WString(paom.to_owned()),
    );
    obj.add_attribute(
        ids::SERVER_SESSION_VERSION,
        PValue::Struct {
            flags: 0x00,
            value: ver_struct,
        },
    );
    if let Some(fp) = fingerprint {
        obj.add_attribute(
            ids::OBJECT_VARIABLE_TYPE_NAME,
            PValue::WString(fp.to_owned()),
        );
    }
    if let Some(ch) = challenge {
        obj.add_attribute(
            ids::SERVER_SESSION_REQUEST,
            PValue::USIntArray {
                flags: datatype_flags::ARRAY,
                values: ch.to_vec(),
            },
        );
    }
    obj.encode(&mut body);
    body.to_vec()
}

fn build_simple_set_multi_ok(seq: u16, integrity_id: Option<u32>) -> Vec<u8> {
    let mut body = BytesMut::new();
    build_response_header(&mut body, function_code::SET_MULTI_VARIABLES, seq);
    body.put_u8(0); // return_value = 0
    body.put_u8(0); // end of errors
    if let Some(iid) = integrity_id {
        encode_u32_vlq(&mut body, iid);
    }
    body.to_vec()
}

fn build_get_multi_response(
    seq: u16,
    values: &[(u32, PValue)],
    integrity_id: Option<u32>,
) -> Vec<u8> {
    let mut body = BytesMut::new();
    build_response_header(&mut body, function_code::GET_MULTI_VARIABLES, seq);
    body.put_u8(0); // return_value = 0
    for (nr, v) in values {
        encode_u32_vlq(&mut body, *nr);
        v.encode(&mut body);
    }
    body.put_u8(0); // end values
    body.put_u8(0); // end errors
    if let Some(iid) = integrity_id {
        encode_u32_vlq(&mut body, iid);
    }
    body.to_vec()
}

fn build_substreamed_response(seq: u16, val: PValue, integrity_id: Option<u32>) -> Vec<u8> {
    let mut body = BytesMut::new();
    build_response_header(&mut body, function_code::GET_VAR_SUB_STREAMED, seq);
    body.put_u8(0); // return_value = 0
    body.put_u8(0); // 1-byte marker
    val.encode(&mut body);
    if let Some(iid) = integrity_id {
        encode_u32_vlq(&mut body, iid);
    }
    body.to_vec()
}

fn build_mock_db_list_explore(seq: u16, with_iid: bool) -> Vec<u8> {
    let mut body = BytesMut::new();
    build_response_header(&mut body, function_code::EXPLORE, seq);
    body.put_u8(0);
    body.put_u32(ids::NATIVE_OBJECTS_THE_PLC_PROGRAM_RID);
    if with_iid {
        encode_u32_vlq(&mut body, 1);
    }
    let mut root = PObject::new(
        ids::NATIVE_OBJECTS_THE_PLC_PROGRAM_RID,
        ids::PLC_PROGRAM_CLASS_RID,
        0,
    );
    let mut db1 = PObject::new(0x8A0E_0001, ids::DB_CLASS_RID, 0);
    db1.add_attribute(
        ids::OBJECT_VARIABLE_TYPE_NAME,
        PValue::WString("MotorCtrl".into()),
    );
    db1.add_attribute(ids::BLOCK_NUMBER, PValue::UInt(1));
    root.add_child(db1);
    root.encode(&mut body);
    body.to_vec()
}

fn build_mock_typeinfo_explore(seq: u16, with_iid: bool) -> Vec<u8> {
    let mut body = BytesMut::new();
    build_response_header(&mut body, function_code::EXPLORE, seq);
    body.put_u8(0);
    body.put_u32(ids::OBJECT_OMS_TYPE_INFO_CONTAINER);
    if with_iid {
        encode_u32_vlq(&mut body, 2);
    }

    // Build a synthetic TypeInfo PObject (0x9200_0001) with two members:
    // - LID 10: Speed (REAL, softdatatype=8, offset_kind=8 Std)
    // - LID 11: Label (STRING[16], softdatatype=19, offset_kind=9 String)
    body.put_u8(element_id::START_OF_OBJECT);
    body.put_u32(ids::OBJECT_OMS_TYPE_INFO_CONTAINER);
    encode_u32_vlq(&mut body, ids::CLASS_OMS_TYPE_INFO_CONTAINER);
    encode_u32_vlq(&mut body, 0);
    encode_u32_vlq(&mut body, 0);

    body.put_u8(element_id::START_OF_OBJECT);
    body.put_u32(0x9200_0001);
    encode_u32_vlq(&mut body, ids::CLASS_TYPE_INFO);
    encode_u32_vlq(&mut body, 0);
    encode_u32_vlq(&mut body, 0);

    // 0xAB VartypeList
    let mut vt = BytesMut::new();
    vt.put_u32_le(0x0000_0001); // first_id
                                // Elem 1: Speed (REAL)
    vt.put_u32_le(10); // lid
    vt.put_u32_le(0x1111_2222); // symbol_crc
    vt.put_u8(sdt::REAL);
    vt.put_u16(0x8A00); // kind=8 (Std), HMI visible+accessible
    vt.put_u8(0);
    vt.put_u16_le(0); // opt_addr
    vt.put_u16_le(0); // nonopt_addr
                      // Elem 2: Label (STRING[16])
    vt.put_u32_le(11); // lid
    vt.put_u32_le(0x3333_4444); // symbol_crc
    vt.put_u8(sdt::STRING);
    vt.put_u16(0x9A00); // kind=9 (String), HMI visible+accessible
    vt.put_u8(0);
    vt.put_u16_le(16); // max_len
    vt.put_u16_le(18); // total_len
    vt.put_u32_le(4); // opt_addr
    vt.put_u32_le(4); // nonopt_addr

    body.put_u8(element_id::VARTYPE_LIST);
    body.put_u16(vt.len() as u16);
    body.put_slice(&vt);
    body.put_u16(0); // terminator

    // 0xAC VarnameList
    let mut vn = BytesMut::new();
    vn.put_u8(5);
    vn.put_slice(b"Speed");
    vn.put_u8(0);
    vn.put_u8(5);
    vn.put_slice(b"Label");
    vn.put_u8(0);

    body.put_u8(element_id::VARNAME_LIST);
    body.put_u16(vn.len() as u16);
    body.put_slice(&vn);
    body.put_u16(0);

    body.put_u8(element_id::TERMINATING_OBJECT);
    body.put_u8(element_id::TERMINATING_OBJECT);
    body.to_vec()
}

#[tokio::test]
async fn e2e_plain_v1_nontls_browse_symbolic_rw_and_classic_db() {
    let (client_io, mut plc_io) = tokio::io::duplex(65_536);

    let plc_task = tokio::spawn(async move {
        // 1. COTP CR -> CC
        let cr = read_tpkt(&mut plc_io).await;
        assert_eq!(cr[1], 0xE0);
        send_cotp_cc(&mut plc_io).await;

        // 2. Expect CreateObject directly (NO InitSsl!)
        let (ver, req) = recv_s7_frame(&mut plc_io).await;
        assert_eq!(ver, protocol_version::V1);
        assert_eq!(
            u16::from_be_bytes([req[3], req[4]]),
            function_code::CREATE_OBJECT
        );
        let seq = u16::from_be_bytes([req[7], req[8]]);
        let res = build_create_object_response(seq, "1;6ES7 512-1CK01-0AB0;V2.6", None, None);
        send_s7_plain(&mut plc_io, protocol_version::V1, &res).await;

        // 3. SessionSetup (V2)
        let (ver, req) = recv_s7_frame(&mut plc_io).await;
        assert_eq!(ver, protocol_version::V2);
        assert_eq!(
            u16::from_be_bytes([req[3], req[4]]),
            function_code::SET_MULTI_VARIABLES
        );
        let seq = u16::from_be_bytes([req[7], req[8]]);
        send_s7_plain(
            &mut plc_io,
            protocol_version::V2,
            &build_simple_set_multi_ok(seq, None),
        )
        .await;

        // 4. SystemLimits (V1)
        let (ver, req) = recv_s7_frame(&mut plc_io).await;
        assert_eq!(ver, protocol_version::V1);
        let seq = u16::from_be_bytes([req[7], req[8]]);
        let limits = build_get_multi_response(
            seq,
            &[
                (1, PValue::DInt(40)),
                (2, PValue::DInt(40)),
                (3, PValue::DInt(100)),
                (4, PValue::DInt(1000)),
                (5, PValue::DInt(65536)),
            ],
            None,
        );
        send_s7_plain(&mut plc_io, protocol_version::V1, &limits).await;

        // 5. browse_symbols: Explore(PLCProgram) -> GetMulti(LID=1) -> Explore(TypeInfoContainer)
        let (_, req) = recv_s7_frame(&mut plc_io).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        send_s7_plain(
            &mut plc_io,
            protocol_version::V1,
            &build_mock_db_list_explore(seq, false),
        )
        .await;

        let (_, req) = recv_s7_frame(&mut plc_io).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        send_s7_plain(
            &mut plc_io,
            protocol_version::V1,
            &build_get_multi_response(seq, &[(1, PValue::Rid(0x9200_0001))], None),
        )
        .await;

        let (_, req) = recv_s7_frame(&mut plc_io).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        send_s7_plain(
            &mut plc_io,
            protocol_version::V1,
            &build_mock_typeinfo_explore(seq, false),
        )
        .await;

        // 6. read_symbolic_tags(["MotorCtrl.Speed", "MotorCtrl.Label"])
        let (_, req) = recv_s7_frame(&mut plc_io).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        let s7str_bytes = vec![16, 4, b'R', b'U', b'N', b'1'];
        send_s7_plain(
            &mut plc_io,
            protocol_version::V1,
            &build_get_multi_response(
                seq,
                &[
                    (1, PValue::Real(1480.5)),
                    (
                        2,
                        PValue::USIntArray {
                            flags: datatype_flags::ARRAY,
                            values: s7str_bytes,
                        },
                    ),
                ],
                None,
            ),
        )
        .await;

        // 7. write_symbolic_tags([("MotorCtrl.Label", "OK")]) — verifies WriteForm USIntArray!
        let (_, req) = recv_s7_frame(&mut plc_io).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        assert_eq!(
            u16::from_be_bytes([req[3], req[4]]),
            function_code::SET_MULTI_VARIABLES
        );
        // Verify payload contains `0x10 0x02 0x12 0x10 0x02 'O' 'K'` (USIntArray of len 18)
        assert!(req
            .windows(7)
            .any(|w| w == [0x10, datatype::USINT, 18, 16, 2, b'O', b'K']));
        send_s7_plain(
            &mut plc_io,
            protocol_version::V1,
            &build_simple_set_multi_ok(seq, None),
        )
        .await;

        // 8. read_classic_db(10, 4, 8)
        let (_, req) = recv_s7_frame(&mut plc_io).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        send_s7_plain(
            &mut plc_io,
            protocol_version::V1,
            &build_get_multi_response(
                seq,
                &[(
                    1,
                    PValue::ByteArray {
                        flags: datatype_flags::ARRAY,
                        values: vec![1, 2, 3, 4, 5, 6, 7, 8],
                    },
                )],
                None,
            ),
        )
        .await;

        // 9. DeleteObject disconnect
        let (_, req) = recv_s7_frame(&mut plc_io).await;
        assert_eq!(
            u16::from_be_bytes([req[3], req[4]]),
            function_code::DELETE_OBJECT
        );
    });

    let opts = ConnectOptions {
        transport_mode: TransportMode::NonTls,
        ..ConnectOptions::default()
    };
    let mut client = S7CommPlusClient::connect_with_stream(client_io, "127.0.0.1", opts)
        .await
        .unwrap();
    assert_eq!(client.active_security_mode(), ActiveSecurityMode::PlainV1);
    assert_eq!(client.resources().tags_per_read_max, 40);

    let catalog = client.browse_symbols().await.unwrap();
    assert_eq!(catalog.len(), 2);
    assert!(catalog.resolve("\"MotorCtrl\".\"Speed\"").is_some());

    let vals = client
        .read_symbolic_tags(&["MotorCtrl.Speed", "MotorCtrl.Label"])
        .await
        .unwrap();
    assert_eq!(vals[0], Ok(S7TagValue::Float(1480.5)));
    assert_eq!(vals[1], Ok(S7TagValue::String("RUN1".into())));

    let errs = client
        .write_symbolic_tags(&[("MotorCtrl.Label", S7TagValue::String("OK".into()))])
        .await
        .unwrap();
    assert_eq!(errs, vec![0]);

    let raw = client.read_classic_db(10, 4, 8).await.unwrap();
    assert_eq!(raw, vec![1, 2, 3, 4, 5, 6, 7, 8]);

    client.disconnect().await.unwrap();
    plc_task.await.unwrap();
}

#[tokio::test]
async fn e2e_v3_csi_s7_1500_state_resume_hmac_notification_and_renewal() {
    let (client_io, mut plc_io) = tokio::io::duplex(65_536);
    let fp = "00:0448ACCBD5A0BFD2";
    let expected_key = session_key::derive_session_key(&TEST_KEY_SEED, &MOCK_CHALLENGE);

    let plc_task = tokio::spawn(async move {
        let _cr = read_tpkt(&mut plc_io).await;
        send_cotp_cc(&mut plc_io).await;

        // 1. CreateObject -> reply with S7-1500 fingerprint & 20B challenge
        let (ver, req) = recv_s7_frame(&mut plc_io).await;
        assert_eq!(ver, protocol_version::V1);
        let seq = u16::from_be_bytes([req[7], req[8]]);
        let res = build_create_object_response(
            seq,
            "1;6ES7 515-2AM02-0AB0;V2.9",
            Some(fp),
            Some(&MOCK_CHALLENGE),
        );
        send_s7_plain(&mut plc_io, protocol_version::V1, &res).await;

        // 2. SessionSetup (V2) carrying SecurityKey (1830) + stripped ServerSessionVersion (306)
        let (ver, req) = recv_s7_frame(&mut plc_io).await;
        assert_eq!(ver, protocol_version::V2);
        let seq = u16::from_be_bytes([req[7], req[8]]);
        // Confirm PAOM string was stripped (empty) on wire
        assert!(!req.windows(9).any(|w| w == b"6ES7 515-"));
        send_s7_plain(
            &mut plc_io,
            protocol_version::V2,
            &build_simple_set_multi_ok(seq, None),
        )
        .await;

        // 3. S7-1500 Activation SetVariable(323) in sealed V3 frame!
        let (ver, sealed) = recv_s7_frame(&mut plc_io).await;
        assert_eq!(ver, protocol_version::V3);
        assert_eq!(sealed[0], 0x20);
        let body = &sealed[33..];
        assert_eq!(&sealed[1..33], &hmac_sha256(&expected_key, &[body]));
        assert_eq!(
            u16::from_be_bytes([body[3], body[4]]),
            function_code::SET_VARIABLE
        );
        let seq = u16::from_be_bytes([body[7], body[8]]);
        let mut act_res = BytesMut::new();
        build_response_header(&mut act_res, function_code::SET_VARIABLE, seq);
        act_res.put_u8(0);
        send_s7_v3_single(&mut plc_io, &expected_key, &act_res).await;

        // 4. Protection level read (GetVarSubstreamed 1842)
        let (_, sealed) = recv_s7_frame(&mut plc_io).await;
        let body = &sealed[33..];
        assert_eq!(&sealed[1..33], &hmac_sha256(&expected_key, &[body]));
        let seq = u16::from_be_bytes([body[7], body[8]]);
        send_s7_v3_single(
            &mut plc_io,
            &expected_key,
            &build_substreamed_response(seq, PValue::UDInt(1), Some(seq as u32)),
        )
        .await;

        // 5. SystemLimits read — send an async 0x33 notification FIRST, then a 2-fragment
        //    StateResume HMAC reply WITH an interleaved SystemEvent (0xFE) between fragments!
        let (_, sealed) = recv_s7_frame(&mut plc_io).await;
        let body = &sealed[33..];
        let seq = u16::from_be_bytes([body[7], body[8]]);
        let async_notif = vec![opcode::NOTIFICATION, 0x00, 0x01, 0x02, 0x03, 0xAA, 0xBB];
        send_s7_v3_single(&mut plc_io, &expected_key, &async_notif).await;

        let limits = build_get_multi_response(
            seq,
            &[
                (1, PValue::DInt(50)),
                (2, PValue::DInt(50)),
                (3, PValue::DInt(200)),
                (4, PValue::DInt(2000)),
                (5, PValue::DInt(131072)),
            ],
            Some(seq as u32 + 1),
        );
        send_s7_v3_state_resume_2frag_with_interleaved_event(
            &mut plc_io,
            &expected_key,
            &limits,
            14,
        )
        .await;

        // 6. SessionKey renewal: GetVarSubstreamed(303) -> SetVariable(1830) -> next read uses NEW key!
        let (_, sealed) = recv_s7_frame(&mut plc_io).await;
        let body = &sealed[33..];
        let seq = u16::from_be_bytes([body[7], body[8]]);
        let new_challenge = [0x77u8; 20];
        send_s7_v3_single(
            &mut plc_io,
            &expected_key,
            &build_substreamed_response(
                seq,
                PValue::USIntArray {
                    flags: datatype_flags::ARRAY,
                    values: new_challenge.to_vec(),
                },
                Some(seq as u32 + 2),
            ),
        )
        .await;

        let (_, sealed) = recv_s7_frame(&mut plc_io).await;
        let body = &sealed[33..];
        assert_eq!(&sealed[1..33], &hmac_sha256(&expected_key, &[body]));
        let seq = u16::from_be_bytes([body[7], body[8]]);
        let mut renew_res = BytesMut::new();
        build_response_header(&mut renew_res, function_code::SET_VARIABLE, seq);
        renew_res.put_u8(0);
        send_s7_v3_single(&mut plc_io, &expected_key, &renew_res).await;

        // Next read MUST be sealed under the renewed session key!
        let renewed_key = session_key::derive_session_key(&TEST_KEY_SEED, &new_challenge);
        let (_, sealed) = recv_s7_frame(&mut plc_io).await;
        let body = &sealed[33..];
        assert_eq!(&sealed[1..33], &hmac_sha256(&renewed_key, &[body]));
        let seq = u16::from_be_bytes([body[7], body[8]]);
        send_s7_v3_single(
            &mut plc_io,
            &renewed_key,
            &build_get_multi_response(seq, &[(1, PValue::DInt(999))], Some(99)),
        )
        .await;
    });

    let opts = ConnectOptions {
        transport_mode: TransportMode::NonTls,
        test_key_seed: Some(TEST_KEY_SEED),
        ..ConnectOptions::default()
    };
    let mut client = S7CommPlusClient::connect_with_stream(client_io, "127.0.0.1", opts)
        .await
        .unwrap();
    assert_eq!(
        client.active_security_mode(),
        ActiveSecurityMode::V3SessionKey {
            family: KeyFamily::S71500,
            fingerprint: fp.to_owned(),
        }
    );
    assert_eq!(client.protection_level(), Some(1));
    assert_eq!(client.resources().tags_per_read_max, 50);
    // Async 0x33 notification that arrived mid-handshake was cleanly buffered!
    let notif = client.take_notification().expect("buffered notification");
    assert_eq!(notif[0], opcode::NOTIFICATION);

    client.renew_session_key().await.unwrap();
    let (vals, errs) = client
        .read_multi(&[ItemAddress::for_datablock(1, vec![10])])
        .await
        .unwrap();
    assert_eq!(errs, vec![0]);
    assert_eq!(vals, vec![Some(PValue::DInt(999))]);

    plc_task.await.unwrap();
}

#[tokio::test]
async fn e2e_v3_csi_plcsim_feed_forward_and_s7_1200_v1_legitimation() {
    // Part A: S7-PLCSIM (family 03) with FeedForward 2-fragment HMAC + PLCSIM 315..318 echo patch
    let (client_io, mut plc_io) = tokio::io::duplex(65_536);
    let plcsim_fp = "03:09013727CCBFBF3C";
    let plcsim_key = session_key::derive_session_key(&TEST_KEY_SEED, &MOCK_CHALLENGE);

    let plcsim_task = tokio::spawn(async move {
        let _cr = read_tpkt(&mut plc_io).await;
        send_cotp_cc(&mut plc_io).await;

        let (_, req) = recv_s7_frame(&mut plc_io).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        let res = build_create_object_response(
            seq,
            "1;6ES7 511-1AK02-0AB0;V2.9",
            Some(plcsim_fp),
            Some(&MOCK_CHALLENGE),
        );
        send_s7_plain(&mut plc_io, protocol_version::V1, &res).await;

        // SessionSetup (V2): verify PLCSIM echo rewrote 315/316 to 512 (VLQ 0x84 0x00)
        let (_, req) = recv_s7_frame(&mut plc_io).await;
        assert!(req.windows(2).any(|w| w == [0x84, 0x00]));
        let seq = u16::from_be_bytes([req[7], req[8]]);
        send_s7_plain(
            &mut plc_io,
            protocol_version::V2,
            &build_simple_set_multi_ok(seq, None),
        )
        .await;

        // Protection level via FeedForward 2-fragment HMAC!
        let (_, sealed) = recv_s7_frame(&mut plc_io).await;
        let body = &sealed[33..];
        let seq = u16::from_be_bytes([body[7], body[8]]);
        let prot = build_substreamed_response(seq, PValue::UDInt(0), Some(1));
        send_s7_v3_feed_forward_2frag(&mut plc_io, &plcsim_key, &prot, 12).await;

        // SystemLimits
        let (_, sealed) = recv_s7_frame(&mut plc_io).await;
        let body = &sealed[33..];
        let seq = u16::from_be_bytes([body[7], body[8]]);
        let limits = build_get_multi_response(
            seq,
            &[
                (1, PValue::DInt(20)),
                (2, PValue::DInt(20)),
                (3, PValue::DInt(10)),
                (4, PValue::DInt(100)),
                (5, PValue::DInt(4096)),
            ],
            Some(2),
        );
        send_s7_v3_single(&mut plc_io, &plcsim_key, &limits).await;

        // Expect 2 separate read chunks due to max_request_bytes=120!
        for expected_val in [101i32, 202i32] {
            let (_, sealed) = recv_s7_frame(&mut plc_io).await;
            let body = &sealed[33..];
            let seq = u16::from_be_bytes([body[7], body[8]]);
            send_s7_v3_single(
                &mut plc_io,
                &plcsim_key,
                &build_get_multi_response(seq, &[(1, PValue::DInt(expected_val))], Some(3)),
            )
            .await;
        }
    });

    let opts = ConnectOptions {
        transport_mode: TransportMode::NonTls,
        test_key_seed: Some(TEST_KEY_SEED),
        max_request_bytes: 95,
        ..ConnectOptions::default()
    };
    let mut client = S7CommPlusClient::connect_with_stream(client_io, "127.0.0.1", opts)
        .await
        .unwrap();
    assert_eq!(
        client.active_security_mode(),
        ActiveSecurityMode::V3SessionKey {
            family: KeyFamily::Plcsim,
            fingerprint: plcsim_fp.to_owned(),
        }
    );
    let (vals, errs) = client
        .read_multi(&[
            ItemAddress::for_datablock(1, vec![1, 2, 3, 4, 5]),
            ItemAddress::for_datablock(1, vec![6, 7, 8, 9, 10]),
        ])
        .await
        .unwrap();
    assert_eq!(errs, vec![0, 0]);
    assert_eq!(vals, vec![Some(PValue::DInt(101)), Some(PValue::DInt(202))]);
    plcsim_task.await.unwrap();

    // Part B: S7-1200 (family 01) with V1 password legitimation (248B blob)
    let (c2, mut p2) = tokio::io::duplex(65_536);
    let s1200_fp = "01:A95850575DF7B3DE";
    let s1200_key = session_key::derive_session_key(&TEST_KEY_SEED, &MOCK_CHALLENGE);

    let s1200_task = tokio::spawn(async move {
        let _cr = read_tpkt(&mut p2).await;
        send_cotp_cc(&mut p2).await;

        let (_, req) = recv_s7_frame(&mut p2).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        send_s7_plain(
            &mut p2,
            protocol_version::V1,
            &build_create_object_response(
                seq,
                "1;6ES7 214-1AG40-0XB0;V4.5",
                Some(s1200_fp),
                Some(&MOCK_CHALLENGE),
            ),
        )
        .await;

        let (_, req) = recv_s7_frame(&mut p2).await;
        let seq = u16::from_be_bytes([req[7], req[8]]);
        send_s7_plain(
            &mut p2,
            protocol_version::V2,
            &build_simple_set_multi_ok(seq, None),
        )
        .await;

        // S7-1200 skips activation and goes straight to V1 challenge read (GetVarSubstreamed 303)
        let (_, sealed) = recv_s7_frame(&mut p2).await;
        let body = &sealed[33..];
        assert_eq!(
            u16::from_be_bytes([body[3], body[4]]),
            function_code::GET_VAR_SUB_STREAMED
        );
        let seq = u16::from_be_bytes([body[7], body[8]]);
        send_s7_v3_single(
            &mut p2,
            &s1200_key,
            &build_substreamed_response(
                seq,
                PValue::USIntArray {
                    flags: datatype_flags::ARRAY,
                    values: MOCK_CHALLENGE.to_vec(),
                },
                Some(1),
            ),
        )
        .await;

        // SetVarSubstreamed (1846) carrying 248-byte legitimation blob!
        let (_, sealed) = recv_s7_frame(&mut p2).await;
        let body = &sealed[33..];
        assert_eq!(
            u16::from_be_bytes([body[3], body[4]]),
            function_code::SET_VAR_SUB_STREAMED
        );
        // Verify 0xDEADBEEF header appears inside the 248B blob
        assert!(body.windows(4).any(|w| w == 0xDEAD_BEEFu32.to_le_bytes()));
        let seq = u16::from_be_bytes([body[7], body[8]]);
        let mut legit_reply = BytesMut::new();
        build_response_header(&mut legit_reply, function_code::SET_VAR_SUB_STREAMED, seq);
        encode_u32_vlq(&mut legit_reply, 7); // leading IntegrityId on S7-1200!
        encode_u64_vlq(&mut legit_reply, 0x2605_8000_0653_0019); // accepted code
        send_s7_v3_single(&mut p2, &s1200_key, &legit_reply).await;

        // Protection level read
        let (_, sealed) = recv_s7_frame(&mut p2).await;
        let body = &sealed[33..];
        let seq = u16::from_be_bytes([body[7], body[8]]);
        send_s7_v3_single(
            &mut p2,
            &s1200_key,
            &build_substreamed_response(seq, PValue::UDInt(1), Some(2)),
        )
        .await;

        // SystemLimits
        let (_, sealed) = recv_s7_frame(&mut p2).await;
        let body = &sealed[33..];
        let seq = u16::from_be_bytes([body[7], body[8]]);
        send_s7_v3_single(
            &mut p2,
            &s1200_key,
            &build_get_multi_response(
                seq,
                &[
                    (1, PValue::DInt(25)),
                    (2, PValue::DInt(25)),
                    (3, PValue::DInt(10)),
                    (4, PValue::DInt(100)),
                    (5, PValue::DInt(4096)),
                ],
                Some(3),
            ),
        )
        .await;
    });

    let opts2 = ConnectOptions {
        transport_mode: TransportMode::NonTls,
        password: Some("plc-pass-123".into()),
        test_key_seed: Some(TEST_KEY_SEED),
        ..ConnectOptions::default()
    };
    let c1200 = S7CommPlusClient::connect_with_stream(c2, "127.0.0.1", opts2)
        .await
        .unwrap();
    assert_eq!(c1200.protection_level(), Some(1));
    assert_eq!(c1200.resources().tags_per_read_max, 25);
    s1200_task.await.unwrap();
}

#[tokio::test]
async fn e2e_native_subscription_push_credit_refresh_and_cancel_safe_select() {
    use std::time::Duration;

    let (client_stream, mut plc) = tokio::io::duplex(64 * 1024);
    const SUB_OBJ_ID: u32 = 0x7000_0502;

    let plc_task = tokio::spawn(async move {
        // COTP CR/CC
        let _cr = read_tpkt(&mut plc).await;
        send_cotp_cc(&mut plc).await;

        // CreateObject (NullServerSession) -> Plain V1
        let (_, create_req) = recv_s7_frame(&mut plc).await;
        let seq = u16::from_be_bytes([create_req[7], create_req[8]]);
        send_s7_plain(
            &mut plc,
            protocol_version::V1,
            &build_create_object_response(seq, "6ES7 516-3AN02-0AB0", None, None),
        )
        .await;

        // SessionSetup
        let (_, setup_req) = recv_s7_frame(&mut plc).await;
        let seq = u16::from_be_bytes([setup_req[7], setup_req[8]]);
        send_s7_plain(
            &mut plc,
            protocol_version::V2,
            &build_simple_set_multi_ok(seq, None),
        )
        .await;

        // SystemLimits
        let (_, lim_req) = recv_s7_frame(&mut plc).await;
        let seq = u16::from_be_bytes([lim_req[7], lim_req[8]]);
        send_s7_plain(
            &mut plc,
            protocol_version::V1,
            &build_get_multi_response(
                seq,
                &[
                    (1, PValue::DInt(100)),
                    (2, PValue::DInt(100)),
                    (3, PValue::DInt(500)),
                    (4, PValue::DInt(8000)),
                    (5, PValue::DInt(1_048_576)),
                ],
                None,
            ),
        )
        .await;

        // CreateObject (CLASS_SUBSCRIPTION = 1001)
        let (_, sub_req) = recv_s7_frame(&mut plc).await;
        assert_eq!(
            u16::from_be_bytes([sub_req[3], sub_req[4]]),
            function_code::CREATE_OBJECT
        );
        let seq = u16::from_be_bytes([sub_req[7], sub_req[8]]);
        let req_id = u32::from_be_bytes([sub_req[14], sub_req[15], sub_req[16], sub_req[17]]);
        assert_eq!(req_id, MOCK_SESSION_ID2);

        let mut sub_res = BytesMut::new();
        build_response_header(&mut sub_res, function_code::CREATE_OBJECT, seq);
        encode_u64_vlq(&mut sub_res, 0);
        sub_res.put_u8(1);
        encode_u32_vlq(&mut sub_res, SUB_OBJ_ID);
        send_s7_plain(&mut plc, protocol_version::V1, &sub_res).await;

        // Push initial notification #1 — deliberately split mid-TPKT header across a delay
        // so the client's first short timeout cancels recv_notification mid-frame!
        let n1 = NotificationPdu {
            protocol_version: protocol_version::V1,
            subscription_object_id: SUB_OBJ_ID,
            unknown2: 0,
            unknown3: 0,
            unknown4: 0,
            credit_tick: 1,
            sequence_number: 1,
            timestamp_us: Some(1_766_300_000_000_000),
            change_counter: 1,
            values: vec![(1, PValue::Bool(true)), (2, PValue::Word(100))],
            item_errors: Vec::new(),
            alarm_objects: Vec::new(),
        };
        let mut n1_body = BytesMut::new();
        n1.encode(&mut n1_body);
        let n1_wire = wrap_cotp_dt(&encode_single_frame(protocol_version::V1, &n1_body));
        // Send first 5 bytes (partial TPKT+COTP header), wait 40ms so client timeout fires, then send rest!
        plc.write_all(&n1_wire[..5]).await.unwrap();
        plc.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        plc.write_all(&n1_wire[5..]).await.unwrap();
        plc.flush().await.unwrap();

        // Expect fire-and-forget SetVariable(1053 = SubscriptionCreditLimit) with transport_flags=0x74
        let (_, credit_req) = recv_s7_frame(&mut plc).await;
        assert_eq!(
            u16::from_be_bytes([credit_req[3], credit_req[4]]),
            function_code::SET_VARIABLE
        );
        assert_eq!(credit_req[13], 0x74);

        // Interleaved: send notification #2 BEFORE replying to GetMultiVariables!
        let (_, read_req) = recv_s7_frame(&mut plc).await;
        assert_eq!(
            u16::from_be_bytes([read_req[3], read_req[4]]),
            function_code::GET_MULTI_VARIABLES
        );
        let read_seq = u16::from_be_bytes([read_req[7], read_req[8]]);
        let n2 = NotificationPdu {
            protocol_version: protocol_version::V1,
            subscription_object_id: SUB_OBJ_ID,
            unknown2: 0,
            unknown3: 0,
            unknown4: 0,
            credit_tick: 2,
            sequence_number: 2,
            timestamp_us: Some(1_766_300_000_100_000),
            change_counter: 1,
            values: vec![(2, PValue::Word(200))],
            item_errors: Vec::new(),
            alarm_objects: Vec::new(),
        };
        let mut n2_body = BytesMut::new();
        n2.encode(&mut n2_body);
        send_s7_plain(&mut plc, protocol_version::V1, &n2_body).await;
        send_s7_plain(
            &mut plc,
            protocol_version::V1,
            &build_get_multi_response(read_seq, &[(1, PValue::Word(200))], None),
        )
        .await;

        // DeleteObject(SUB_OBJ_ID)
        let (_, del_req) = recv_s7_frame(&mut plc).await;
        assert_eq!(
            u16::from_be_bytes([del_req[3], del_req[4]]),
            function_code::DELETE_OBJECT
        );
        let del_seq = u16::from_be_bytes([del_req[7], del_req[8]]);
        let del_obj = u32::from_be_bytes([del_req[14], del_req[15], del_req[16], del_req[17]]);
        assert_eq!(del_obj, SUB_OBJ_ID);
        let mut del_res = BytesMut::new();
        build_response_header(&mut del_res, function_code::DELETE_OBJECT, del_seq);
        encode_u64_vlq(&mut del_res, 0);
        del_res.put_u32(SUB_OBJ_ID);
        send_s7_plain(&mut plc, protocol_version::V1, &del_res).await;
    });

    let opts = ConnectOptions {
        transport_mode: TransportMode::NonTls,
        ..ConnectOptions::default()
    };
    let mut client = S7CommPlusClient::connect_with_stream(client_stream, "127.0.0.1", opts)
        .await
        .unwrap();

    let items = vec![
        ItemAddress::symbolic(ids::NATIVE_OBJECTS_THE_M_AREA_RID, vec![1]),
        ItemAddress::symbolic(0x8A0E_0005, vec![2]),
    ];
    let handle = client
        .create_subscription(
            &items,
            SubscriptionOptions {
                cycle_time_ms: 100,
                route_mode: subscription_route_mode::ON_CHANGE_ONLY,
                credit_limit: 5,
                delay_time_ms: None,
                name: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(handle.object_id, SUB_OBJ_ID);

    // First short timeout MUST cancel cleanly mid-TPKT header and return Ok(None) without losing bytes!
    let early = client
        .recv_notification_timeout(Duration::from_millis(15))
        .await
        .unwrap();
    assert!(early.is_none());

    // Subsequent recv_notification MUST reassemble the complete split notification intact!
    let got1 = client
        .recv_notification_timeout(Duration::from_millis(500))
        .await
        .unwrap()
        .expect("notification #1");
    assert_eq!(got1.subscription_object_id, SUB_OBJ_ID);
    assert_eq!(
        got1.values,
        vec![(1, PValue::Bool(true)), (2, PValue::Word(100))]
    );

    // Fire-and-forget credit refresh
    client
        .set_subscription_credit_limit(SUB_OBJ_ID, 10, false)
        .await
        .unwrap();

    // Interleaved read_multi must buffer notification #2 and return the read reply cleanly
    let (vals, errs) = client.read_multi(&[items[1].clone()]).await.unwrap();
    assert_eq!(errs, vec![0]);
    assert_eq!(vals, vec![Some(PValue::Word(200))]);

    let got2 = client
        .try_recv_notification()
        .unwrap()
        .expect("buffered notification #2");
    assert_eq!(got2.values, vec![(2, PValue::Word(200))]);

    client.delete_subscription(SUB_OBJ_ID).await.unwrap();
    plc_task.await.unwrap();
}
