//! Synthetic wire-frame and protocol roundtrip golden tests for `s7commplus-rs`.
//!
//! All fixtures in `tests/fixtures/s7_1500_golden.json` are clean, self-contained
//! synthetic S7CommPlus wire vectors generated solely from protocol specifications.

use bytes::{BufMut, BytesMut};
use s7commplus_rs::codec::{
    encode_u32_vlq, fragment_pdu, PduReassembler, DEFAULT_MAX_FRAGMENT_PAYLOAD,
};
use s7commplus_rs::consts::{
    datatype, datatype_flags, function_code, ids, opcode, protocol_version,
};
use s7commplus_rs::transport::{build_cotp_cr, parse_cotp_cc};
use s7commplus_rs::{
    CreateObjectRequest, CreateObjectResponse, DeleteObjectRequest, DeleteObjectResponse,
    ExploreRequest, ExploreResponse, GetMultiVariablesRequest, GetMultiVariablesResponse,
    GetVarSubstreamedRequest, GetVarSubstreamedResponse, InitSslRequest, InitSslResponse,
    ItemAddress, PValue, SetMultiVariablesRequest, SetMultiVariablesResponse, SetTarget,
    StructValue, SystemEvent,
};
use serde::Deserialize;

const SYNTHETIC_SESSION_ID: u32 = 0x7000_0100;
const SYNTHETIC_SESSION_ID2: u32 = 0x7000_0101;

#[derive(Deserialize)]
struct GoldenFixtures {
    cotp_cr: String,
    cotp_cc: String,
    init_ssl_req: String,
    init_ssl_res: String,
    create_obj_req_frame: String,
    create_obj_res_frame: String,
    set_multi_setup_req_frame: String,
    set_multi_setup_res_frame: String,
    get_limits_req_frame: String,
    get_limits_res_frame: String,
    get_substreamed_req_frame: String,
    get_substreamed_res_frame: String,
    explore_plc_req_frame: String,
    explore_plc_res_fragments: Vec<String>,
    get_db_typeids_res_frame: String,
    get_multi_vars_res_fragments: Vec<String>,
    set_multi_vars_req_frame: String,
    set_multi_vars_res_frame: String,
    set_multi_vars_partial_err_res_frame: String,
}

fn load_fixtures() -> GoldenFixtures {
    let raw = include_str!("fixtures/s7_1500_golden.json");
    serde_json::from_str(raw).expect("valid synthetic golden fixture json")
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn frame_single(proto_ver: u8, body: &[u8]) -> Vec<u8> {
    let frames = fragment_pdu(proto_ver, body, DEFAULT_MAX_FRAGMENT_PAYLOAD);
    assert_eq!(frames.len(), 1);
    frames[0].to_vec()
}

#[test]
fn golden_cotp_cr_and_cc_exact_match() {
    let f = load_fixtures();
    let cr = build_cotp_cr(0x0600, b"SIMATIC-ROOT-HMI");
    assert_eq!(&cr[..], &hex_decode(&f.cotp_cr)[..]);

    let cc_bytes = hex_decode(&f.cotp_cc);
    let (src_ref, dst_ref) = parse_cotp_cc(&cc_bytes).unwrap();
    assert_eq!(src_ref, 0x0031);
    assert_eq!(dst_ref, 0x0001);
}

#[test]
fn golden_init_ssl_request_and_response() {
    let f = load_fixtures();
    let req = InitSslRequest::new(1, ids::OBJECT_NULL_SERVER_SESSION);
    let mut body = BytesMut::new();
    req.encode(&mut body);
    let wire = frame_single(req.protocol_version, &body);
    assert_eq!(wire, hex_decode(&f.init_ssl_req));

    let mut reasm = PduReassembler::new();
    let pdu = reasm
        .feed_frame(&hex_decode(&f.init_ssl_res))
        .unwrap()
        .unwrap();
    let res = InitSslResponse::decode(pdu.protocol_version, &pdu.payload).unwrap();
    assert_eq!(res.sequence_number, 1);
    assert_eq!(res.return_value, 0);
    assert!(res.error_object.is_none());
}

#[test]
fn golden_create_object_and_session_setup_byte_exact() {
    let f = load_fixtures();

    // 1. CreateObjectRequest (NullServerSession) wire-frame exact match
    let create_req = CreateObjectRequest::null_server_session(2);
    let mut create_body = BytesMut::new();
    create_req.encode(&mut create_body);
    let create_wire = frame_single(create_req.protocol_version, &create_body);
    assert_eq!(create_wire, hex_decode(&f.create_obj_req_frame));

    // 2. Decode synthetic PLC CreateObjectResponse with generic S7-1500 version metadata
    let mut reasm = PduReassembler::new();
    let pdu = reasm
        .feed_frame(&hex_decode(&f.create_obj_res_frame))
        .unwrap()
        .unwrap();
    let create_res = CreateObjectResponse::decode(pdu.protocol_version, &pdu.payload).unwrap();
    assert_eq!(create_res.sequence_number, 2);
    assert_eq!(create_res.return_value, 0);
    assert_eq!(
        create_res.object_ids,
        vec![SYNTHETIC_SESSION_ID, SYNTHETIC_SESSION_ID2]
    );

    let server_session_version = create_res
        .response_object
        .get_attribute(ids::SERVER_SESSION_VERSION)
        .expect("ServerSessionVersion present")
        .clone();
    let version_struct = server_session_version
        .as_struct()
        .expect("ServerSessionVersion is a Struct");
    assert_eq!(
        version_struct
            .get(ids::LID_SESSION_VERSION_SYSTEM_PAOM_STRING)
            .and_then(PValue::as_wstring),
        Some("1;6ES7 515-2AM02-0AB0;V2.9")
    );
    assert_eq!(
        version_struct.get(320).and_then(PValue::as_wstring),
        Some("2;000001")
    );

    // 3. Echo ServerSessionVersion back in SetMultiVariablesRequest — must match byte-for-byte
    let setup_req =
        SetMultiVariablesRequest::session_setup(SYNTHETIC_SESSION_ID, 3, server_session_version);
    assert!(matches!(
        setup_req.target,
        SetTarget::ObjectAttributes {
            in_object_id: SYNTHETIC_SESSION_ID,
            ..
        }
    ));
    let mut setup_body = BytesMut::new();
    setup_req.encode(&mut setup_body);
    let setup_wire = frame_single(setup_req.protocol_version, &setup_body);
    assert_eq!(setup_wire, hex_decode(&f.set_multi_setup_req_frame));

    // 4. Decode SetMultiVariablesResponse
    let pdu2 = reasm
        .feed_frame(&hex_decode(&f.set_multi_setup_res_frame))
        .unwrap()
        .unwrap();
    let setup_res =
        SetMultiVariablesResponse::decode(pdu2.protocol_version, &pdu2.payload).unwrap();
    assert_eq!(setup_res.sequence_number, 3);
    assert_eq!(setup_res.return_value, 0);
    assert!(setup_res.errors.is_empty());
}

#[test]
fn golden_system_limits_and_substreamed_byte_exact() {
    let f = load_fixtures();

    let addrs = vec![
        ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![1000]),
        ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![1001]),
        ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![0]),
        ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![1]),
        ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![2]),
    ];
    let req = GetMultiVariablesRequest::new(SYNTHETIC_SESSION_ID, 4, addrs, 1);
    let mut body = BytesMut::new();
    req.encode(&mut body);
    assert_eq!(
        frame_single(req.protocol_version, &body),
        hex_decode(&f.get_limits_req_frame)
    );

    let mut reasm = PduReassembler::new();
    let pdu = reasm
        .feed_frame(&hex_decode(&f.get_limits_res_frame))
        .unwrap()
        .unwrap();
    let res = GetMultiVariablesResponse::decode(pdu.protocol_version, &pdu.payload).unwrap();
    assert_eq!(res.sequence_number, 4);
    assert_eq!(res.return_value, 0);
    assert_eq!(res.integrity_id, 5); // seq(4) + integrity(1)
    assert_eq!(res.values.len(), 5);
    assert_eq!(res.values[0], (1, PValue::DInt(100)));
    assert_eq!(res.values[1], (2, PValue::DInt(100)));
    assert_eq!(res.values[2], (3, PValue::DInt(500)));
    assert_eq!(res.values[3], (4, PValue::DInt(8000)));
    assert_eq!(res.values[4], (5, PValue::DInt(1_048_576)));

    // GetVarSubstreamed (Effective protection level = 1842)
    let sub_req = GetVarSubstreamedRequest::new(
        SYNTHETIC_SESSION_ID,
        5,
        SYNTHETIC_SESSION_ID,
        ids::EFFECTIVE_PROTECTION_LEVEL as u16,
        2,
    );
    let mut sub_body = BytesMut::new();
    sub_req.encode(&mut sub_body);
    assert_eq!(
        frame_single(sub_req.protocol_version, &sub_body),
        hex_decode(&f.get_substreamed_req_frame)
    );

    let sub_pdu = reasm
        .feed_frame(&hex_decode(&f.get_substreamed_res_frame))
        .unwrap()
        .unwrap();
    let sub_res =
        GetVarSubstreamedResponse::decode(sub_pdu.protocol_version, &sub_pdu.payload).unwrap();
    assert_eq!(sub_res.sequence_number, 5);
    assert_eq!(sub_res.return_value, 0);
    assert_eq!(sub_res.value, PValue::UDInt(1));
    assert_eq!(sub_res.integrity_id, 7); // seq(5) + integrity(2)
}

#[test]
fn golden_explore_plc_program_6_fragment_reassembly_and_decode() {
    let f = load_fixtures();

    let req = ExploreRequest::new(
        SYNTHETIC_SESSION_ID,
        6,
        ids::NATIVE_OBJECTS_THE_PLC_PROGRAM_RID,
        vec![
            ids::OBJECT_VARIABLE_TYPE_NAME,
            ids::BLOCK_NUMBER,
            ids::AS_OBJECT_ES_COMMENT,
        ],
        3,
    );
    let mut body = BytesMut::new();
    req.encode(&mut body);
    assert_eq!(
        frame_single(req.protocol_version, &body),
        hex_decode(&f.explore_plc_req_frame)
    );

    // Feed all 6 fragmented S7CommPlus PDUs into PduReassembler
    assert_eq!(f.explore_plc_res_fragments.len(), 6);
    let mut reasm = PduReassembler::new();
    let mut assembled = None;
    for (idx, frag_hex) in f.explore_plc_res_fragments.iter().enumerate() {
        let out = reasm.feed_frame(&hex_decode(frag_hex)).unwrap();
        if idx < 5 {
            assert!(out.is_none(), "fragment {idx} should not complete PDU yet");
        } else {
            assembled = out;
        }
    }

    let pdu = assembled.expect("final 6th fragment completes ExploreResponse");
    let res = ExploreResponse::decode(pdu.protocol_version, &pdu.payload, true).unwrap();
    assert_eq!(res.sequence_number, 6);
    assert_eq!(res.return_value, 0);
    assert_eq!(res.integrity_id, Some(9)); // seq(6) + integrity(3)
    assert_eq!(res.objects.len(), 1);

    let plc_program = &res.objects[0];
    assert_eq!(
        plc_program
            .get_attribute(ids::OBJECT_VARIABLE_TYPE_NAME)
            .and_then(PValue::as_wstring),
        Some("PLCProgram")
    );
    assert!(
        plc_program.children.len() >= 45,
        "expected synthetic DB tree spanning 6 fragments, got {}",
        plc_program.children.len()
    );

    let db_names: Vec<&str> = plc_program
        .children
        .iter()
        .filter_map(|c| {
            c.get_attribute(ids::OBJECT_VARIABLE_TYPE_NAME)
                .and_then(PValue::as_wstring)
        })
        .collect();
    assert!(db_names.contains(&"DB1_Demo"));
    assert!(db_names.contains(&"DB2_MotorCtrl"));
    assert!(db_names.contains(&"DB3_SensorArray"));
}

#[test]
fn golden_batch_100_tag_read_response_decode() {
    let f = load_fixtures();

    let mut reasm = PduReassembler::new();
    // 1. DB TypeInfo RID batch response
    let pdu_ids = reasm
        .feed_frame(&hex_decode(&f.get_db_typeids_res_frame))
        .unwrap()
        .unwrap();
    let res_ids =
        GetMultiVariablesResponse::decode(pdu_ids.protocol_version, &pdu_ids.payload).unwrap();
    assert_eq!(res_ids.sequence_number, 7);
    assert_eq!(res_ids.return_value, 0);
    assert_eq!(res_ids.values.len(), 14);
    assert_eq!(res_ids.values[0], (1, PValue::Rid(0x8A0E_0001)));

    // 2. Full 100-tag batch variable read response (seq=9)
    let mut assembled_100 = None;
    for frag_hex in &f.get_multi_vars_res_fragments {
        if let Some(pdu) = reasm.feed_frame(&hex_decode(frag_hex)).unwrap() {
            assembled_100 = Some(pdu);
        }
    }
    let pdu_100 = assembled_100.expect("100-tag batch response reassembled");
    let res_100 =
        GetMultiVariablesResponse::decode(pdu_100.protocol_version, &pdu_100.payload).unwrap();
    assert_eq!(res_100.sequence_number, 9);
    assert_eq!(res_100.return_value, 0);
    assert_eq!(res_100.values.len(), 100);
    assert!(res_100.errors.is_empty());

    // Spot-check diverse decoded types including WString, S7String, and DIntArray
    assert_eq!(res_100.values[0], (1, PValue::Bool(true)));
    assert_eq!(res_100.values[5], (6, PValue::Real(21.5)));
    assert_eq!(res_100.values[7], (8, PValue::WString("TAG_008".into())));
    assert_eq!(res_100.values[8], (9, PValue::S7String("S7_009".into())));
    assert_eq!(
        res_100.values[9],
        (
            10,
            PValue::DIntArray {
                flags: datatype_flags::ARRAY,
                values: vec![10, 11, 12],
            }
        )
    );
}

#[test]
fn golden_set_multi_variables_batch_write_encode_and_decode() {
    let f = load_fixtures();

    let addrs = vec![
        ItemAddress::for_datablock(1, vec![1]),
        ItemAddress::for_datablock(1, vec![2]),
        ItemAddress::for_datablock(1, vec![3]),
        ItemAddress::for_datablock(2, vec![1]),
        ItemAddress::for_datablock(2, vec![2]),
        ItemAddress::for_datablock(2, vec![3]),
    ];
    let values = vec![
        PValue::Bool(true),
        PValue::Int(-120),
        PValue::DInt(42_000),
        PValue::Real(1450.5),
        PValue::WString("AUTO_MODE".to_string()),
        PValue::S7String("BATCH_001".to_string()),
    ];

    let req = SetMultiVariablesRequest::write_variables(SYNTHETIC_SESSION_ID, 10, addrs, values, 1);
    assert!(matches!(req.target, SetTarget::Variables(_)));

    let mut body = BytesMut::new();
    req.encode(&mut body);
    let wire = frame_single(req.protocol_version, &body);
    assert_eq!(wire, hex_decode(&f.set_multi_vars_req_frame));

    // All-success batch write response
    let mut reasm = PduReassembler::new();
    let ok_pdu = reasm
        .feed_frame(&hex_decode(&f.set_multi_vars_res_frame))
        .unwrap()
        .unwrap();
    let ok_res =
        SetMultiVariablesResponse::decode(ok_pdu.protocol_version, &ok_pdu.payload).unwrap();
    assert_eq!(ok_res.sequence_number, 10);
    assert_eq!(ok_res.return_value, 0);
    assert!(ok_res.errors.is_empty());
    assert_eq!(ok_res.integrity_id, 11);

    // Partial error batch write response (item #4 rejected with status 0x0005)
    let err_pdu = reasm
        .feed_frame(&hex_decode(&f.set_multi_vars_partial_err_res_frame))
        .unwrap()
        .unwrap();
    let err_res =
        SetMultiVariablesResponse::decode(err_pdu.protocol_version, &err_pdu.payload).unwrap();
    assert_eq!(err_res.sequence_number, 11);
    assert_eq!(err_res.return_value, 1);
    assert_eq!(err_res.errors, vec![(4, 0x0005)]);
    assert_eq!(err_res.integrity_id, 13);
}

#[test]
fn synthetic_delete_object_and_system_event_roundtrip() {
    // DeleteObjectRequest encode + DeleteObjectResponse decode
    let del_req = DeleteObjectRequest::new(SYNTHETIC_SESSION_ID, 12, SYNTHETIC_SESSION_ID, 2);
    let mut req_body = BytesMut::new();
    del_req.encode(&mut req_body);
    assert_eq!(req_body[0], opcode::REQUEST);
    assert_eq!(
        u16::from_be_bytes([req_body[3], req_body[4]]),
        function_code::DELETE_OBJECT
    );

    let mut res_body = BytesMut::new();
    res_body.put_u8(opcode::RESPONSE);
    res_body.put_u16(0);
    res_body.put_u16(function_code::DELETE_OBJECT);
    res_body.put_u16(0);
    res_body.put_u16(12);
    res_body.put_u8(0x34);
    res_body.put_u8(0); // return_value = 0
    res_body.put_u32(SYNTHETIC_SESSION_ID);
    encode_u32_vlq(&mut res_body, 14); // integrity_id
    let del_res = DeleteObjectResponse::decode(protocol_version::V2, &res_body, true).unwrap();
    assert_eq!(del_res.sequence_number, 12);
    assert_eq!(del_res.return_value, 0);
    assert_eq!(del_res.delete_object_id, SYNTHETIC_SESSION_ID);
    assert_eq!(del_res.integrity_id, Some(14));

    // Non-fatal keepalive SystemEvent
    let mut keepalive = BytesMut::new();
    keepalive.put_u32(0);
    keepalive.put_u32(1024);
    keepalive.put_u32(0);
    keepalive.put_u32(0);
    let ev_ok = SystemEvent::decode(&keepalive).unwrap();
    assert_eq!(ev_ok.confirmed_bytes, 1024);
    assert!(!ev_ok.is_fatal_error());

    // Fatal SystemEvent (disable_vlq=true struct carrying negative RETURN_VALUE)
    let mut fatal = BytesMut::new();
    fatal.put_u32(0);
    fatal.put_u32(0);
    fatal.put_u32(0);
    fatal.put_u32(0);
    // disable_vlq header: 00 <flags=00> 00 <dt=STRUCT(0x17)>
    fatal.put_u32(u32::from(datatype::STRUCT));
    fatal.put_u32(0x0000_0001); // struct_id
    fatal.put_u32(ids::RETURN_VALUE); // field key (be32 when disable_vlq=true)
    fatal.put_u8(0);
    fatal.put_u8(datatype_flags::NONE);
    fatal.put_u8(0);
    fatal.put_u8(datatype::LINT);
    fatal.put_i64(-1);
    fatal.put_u32(0); // end of struct fields
    let ev_fatal = SystemEvent::decode(&fatal).unwrap();
    assert!(ev_fatal.is_fatal_error());
    assert!(matches!(
        ev_fatal.data,
        Some(PValue::Struct {
            value: StructValue { .. },
            ..
        })
    ));
}
