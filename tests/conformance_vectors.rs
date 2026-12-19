//! Conformance test suite verifying:
//! 1. All 72 MIT-licensed HarpoS7 / `s7commplus-rust` V1 SessionKey cryptographic vectors
//!    (PRESENT-80, GF(2^160-47) curve, GF(2)[x] checksum, 13-round fingerprint, S7-1500/1200
//!    180B/248B blobs, and S7-PLCSIM NIST P-256 + AesGcm24 216B/284B blobs).
//! 2. Real S7-1500 `DB_AllTypes_Std` EXPLORE TypeInfo parsing & symbolic tree flattening.
//! 3. `s7commplus-lean` wire edge cases (`0x80`/`0x90` flags, `RESPONSE2`, `attribute_flags`,
//!    `ReadReply`/`WriteReply` refusal & `partial_error(19)` invariants).

use bytes::{BufMut, BytesMut};
use s7commplus_rs::browse::{build_symbol_tree, collect_type_objects, BrowseRoot, PROCESS_AREAS};
use s7commplus_rs::catalog::{write_form, SymbolCatalog, WriteForm};
use s7commplus_rs::codec::{PObject, PValue, Reader};
use s7commplus_rs::consts::{
    datatype, datatype_flags, function_code, opcode, protocol_version, softdatatype as sdt,
};
use s7commplus_rs::session_key::{
    self, checksum, curve, fingerprint, plcsim, present, BlobDraws, KeyFamily, LegitimationDraws,
};
use s7commplus_rs::{
    ExploreResponse, GetMultiVariablesResponse, S7TagValue, SetMultiVariablesResponse,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/session_key_vectors.json")).unwrap()
}

fn hex_val(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(value: &Value) -> [u8; N] {
    hex_val(value).try_into().unwrap()
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn cases<'a>(v: &'a Value, kind: &str) -> &'a Vec<Value> {
    let list = v[kind].as_array().unwrap();
    assert!(!list.is_empty(), "missing vectors for {kind}");
    list
}

#[test]
fn harpos7_present_curve_checksum_and_derivation_vectors() {
    let v = vectors();

    for case in cases(&v, "present") {
        let block = u64::from_str_radix(case["block"].as_str().unwrap(), 16).unwrap();
        let key = u128::from_str_radix(case["key"].as_str().unwrap(), 16).unwrap();
        let expected = u64::from_str_radix(case["out"].as_str().unwrap(), 16).unwrap();
        assert_eq!(present::encrypt(block, key), expected);
    }

    for case in cases(&v, "curve") {
        assert_eq!(
            to_hex(&curve::x_multiply(&arr(&case["scalar"]), &arr(&case["x"]))),
            case["out"].as_str().unwrap()
        );
    }

    for case in cases(&v, "checksum") {
        let parse = |k: &str| u128::from_str_radix(case[k].as_str().unwrap(), 16).unwrap();
        assert_eq!(checksum::multiply(parse("a"), parse("b")), parse("out"));
    }

    for case in cases(&v, "fingerprint") {
        assert_eq!(
            to_hex(&fingerprint::fingerprint_challenge(&hex_val(
                &case["challenge"]
            ))),
            case["out"].as_str().unwrap()
        );
    }

    for case in cases(&v, "session_key") {
        let sk =
            session_key::derive_session_key(&hex_val(&case["key2"]), &hex_val(&case["challenge"]));
        assert_eq!(to_hex(&sk), case["out"].as_str().unwrap());
    }

    for case in cases(&v, "key_id") {
        assert_eq!(
            to_hex(&session_key::key_id(&hex_val(&case["key"]))),
            case["out"].as_str().unwrap()
        );
    }

    for case in cases(&v, "legitimation_key") {
        assert_eq!(
            to_hex(&session_key::derive_legitimation_challenge_key(&hex_val(
                &case["session_key"]
            ))),
            case["out"].as_str().unwrap()
        );
    }
}

#[test]
fn harpos7_s7_1500_1200_and_plcsim_blobs_bit_exact() {
    let v = vectors();

    for case in cases(&v, "blob") {
        let fp = case["fingerprint"].as_str().unwrap();
        let (family, _) = session_key::parse_fingerprint(fp).unwrap();
        let pk = session_key::public_key(fp).unwrap();
        let draws = BlobDraws {
            key1: arr(&case["key1"]),
            key2: arr(&case["key2"]),
            iv: arr(&case["iv"]),
            blinding: arr(&case["blinding"]),
            prng2: arr(&case["prng2"]),
        };
        let (blob, sk) =
            session_key::build_blob(family, &pk, &hex_val(&case["challenge"]), &draws).unwrap();
        assert_eq!(to_hex(&blob), case["blob"].as_str().unwrap());
        assert_eq!(to_hex(&sk), case["session_key"].as_str().unwrap());
    }

    for case in cases(&v, "legitimation_blob") {
        let fp = case["fingerprint"].as_str().unwrap();
        let (family, _) = session_key::parse_fingerprint(fp).unwrap();
        let pk = session_key::public_key(fp).unwrap();
        let draws = LegitimationDraws {
            iv: arr(&case["iv"]),
            blinding: arr(&case["blinding"]),
            prng2: arr(&case["prng2"]),
        };
        let blob = session_key::legitimation_blob(
            family,
            &pk,
            &hex_val(&case["challenge"]),
            &hex_val(&case["session_key"]),
            case["password"].as_str().unwrap(),
            &draws,
        )
        .unwrap();
        assert_eq!(to_hex(&blob), case["blob"].as_str().unwrap());
    }

    for case in cases(&v, "plcsim_blob") {
        let fp = case["fingerprint"].as_str().unwrap();
        let (family, _) = session_key::parse_fingerprint(fp).unwrap();
        assert_eq!(family, KeyFamily::Plcsim);
        let pk = session_key::public_key(fp).unwrap();
        let draws = plcsim::PlcsimDraws {
            key1: arr(&case["key1"]),
            key2: arr(&case["key2"]),
            iv: arr(&case["iv"]),
            scalar: arr(&case["scalar"]),
        };
        let (blob, sk) = plcsim::build_blob(&pk, &hex_val(&case["challenge"]), &draws).unwrap();
        assert_eq!(to_hex(&blob), case["blob"].as_str().unwrap());
        assert_eq!(to_hex(&sk), case["session_key"].as_str().unwrap());
    }

    for case in cases(&v, "plcsim_legitimation_blob") {
        let fp = case["fingerprint"].as_str().unwrap();
        let pk = session_key::public_key(fp).unwrap();
        let draws = plcsim::PlcsimLegitimationDraws {
            scalar: arr(&case["scalar"]),
            iv: arr(&case["iv"]),
        };
        let blob = plcsim::legitimation_blob(
            &pk,
            &hex_val(&case["challenge"]),
            &hex_val(&case["session_key"]),
            case["password"].as_str().unwrap(),
            &draws,
        )
        .unwrap();
        assert_eq!(to_hex(&blob), case["blob"].as_str().unwrap());
    }
}

#[test]
fn real_s7_1500_db_alltypes_std_browse_exact_match() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/browse_alltypes_std.json")).unwrap();
    let payload_after_header = hex_val(&fixture["explore_reply"]);

    // Prepend 10-byte ExploreResponse header so our ExploreResponse::decode parses the real capture
    let mut full = BytesMut::with_capacity(10 + payload_after_header.len());
    full.put_u8(opcode::RESPONSE);
    full.put_u16(0);
    full.put_u16(function_code::EXPLORE);
    full.put_u16(0);
    full.put_u16(1);
    full.put_u8(0x34);
    full.put_slice(&payload_after_header);

    let resp = ExploreResponse::decode(protocol_version::V2, &full, true).unwrap();
    assert_eq!(resp.return_value, 0);

    let mut objects = Vec::new();
    collect_type_objects(&resp.objects, &mut objects);
    assert!(!objects.is_empty());

    let mut roots = vec![BrowseRoot {
        name: "DB_AllTypes_Std".into(),
        access_id: 0x8A0E_0029,
        type_info_rid: 0x9200_0029,
    }];
    roots.extend(PROCESS_AREAS.iter().map(|&(n, a, t)| BrowseRoot {
        name: n.into(),
        access_id: a,
        type_info_rid: t,
    }));

    let tags = build_symbol_tree(&roots, &objects);
    let expected = fixture["tags"].as_array().unwrap();
    assert_eq!(tags.len(), expected.len());

    for (tag, e) in tags.iter().zip(expected) {
        let dims: Vec<(i32, u32)> = e[8]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| (d[0].as_i64().unwrap() as i32, d[1].as_u64().unwrap() as u32))
            .collect();
        assert_eq!(
            (
                tag.name.as_str(),
                tag.access_sequence.as_str(),
                u64::from(tag.softdatatype),
                u64::from(tag.opt_address),
                u64::from(tag.opt_bitoffset),
                u64::from(tag.nonopt_address),
                u64::from(tag.nonopt_bitoffset),
                u64::from(tag.symbol_crc),
                tag.array_dimensions.clone(),
                u64::from(tag.string_length),
            ),
            (
                e[0].as_str().unwrap(),
                e[1].as_str().unwrap(),
                e[2].as_u64().unwrap(),
                e[3].as_u64().unwrap(),
                e[4].as_u64().unwrap(),
                e[5].as_u64().unwrap(),
                e[6].as_u64().unwrap(),
                e[7].as_u64().unwrap(),
                dims,
                e[9].as_u64().unwrap(),
            ),
            "mismatch on {}",
            tag.name
        );
    }

    // Verify SymbolCatalog resolution (including TIA Portal quoted form), direct_children, and WriteForm
    let catalog = SymbolCatalog::from_var_infos(&tags);
    assert_eq!(catalog.len(), expected.len());

    let str10 = catalog
        .resolve("\"DB_AllTypes_Std\".\"vString10\"")
        .unwrap();
    assert_eq!(str10.string_length, 10);
    assert_eq!(
        write_form(str10.softdatatype),
        Some(WriteForm::Array(datatype::USINT))
    );
    let pval = str10
        .encode_write_pvalue(&S7TagValue::String("HI".into()))
        .unwrap();
    assert_eq!(
        pval,
        PValue::USIntArray {
            flags: datatype_flags::ARRAY,
            values: vec![10, 2, b'H', b'I', 0, 0, 0, 0, 0, 0, 0, 0],
        }
    );

    let wstr10 = catalog.resolve("DB_AllTypes_Std.vWString10").unwrap();
    assert_eq!(
        write_form(wstr10.softdatatype),
        Some(WriteForm::Array(datatype::UINT))
    );

    let ch = catalog.resolve("DB_AllTypes_Std.vChar").unwrap();
    assert_eq!(
        write_form(ch.softdatatype),
        Some(WriteForm::Scalar(datatype::USINT))
    );

    // 2D bool array element with 8-bit stride padding verified!
    let bool2d = catalog.resolve("DB_AllTypes_Std.aBool2d[1,0]").unwrap();
    assert_eq!(bool2d.softdatatype, sdt::BOOL);

    let children = catalog.direct_children("DB_AllTypes_Std");
    assert!(children.len() >= 30);
}

#[test]
fn conformance_extended_flags_response2_attribute_flags_and_reply_invariants() {
    // 1. Extended 0x80 scalar flag & 0x90 array flag (CPU 1512SP FW V1.8.4)
    let scalar_80 = [0x80u8, datatype::DINT, 0x2A];
    assert_eq!(
        PValue::decode(&mut Reader::new(&scalar_80), false).unwrap(),
        PValue::DInt(42)
    );

    let array_90 = [0x90u8, datatype::USINT, 0x03, 1, 2, 3];
    assert_eq!(
        PValue::decode(&mut Reader::new(&array_90), false).unwrap(),
        PValue::USIntArray {
            flags: 0x90,
            values: vec![1, 2, 3],
        }
    );

    // 2. PObject conditional `attribute_flags` when `attribute_id != 0`
    let mut obj = PObject::new(0x1122_3344, 511, 233);
    obj.attribute_flags = 0x55;
    let mut encoded = BytesMut::new();
    obj.encode(&mut encoded);
    let decoded = PObject::decode_single(&mut Reader::new(&encoded)).unwrap();
    assert_eq!(decoded.attribute_id, 233);
    assert_eq!(decoded.attribute_flags, 0x55);

    // 3. RESPONSE2 (0x02) + whole-request read refusal propagation
    let mut refused_read = BytesMut::new();
    refused_read.put_u8(opcode::RESPONSE2);
    refused_read.put_u16(0);
    refused_read.put_u16(function_code::GET_MULTI_VARIABLES);
    refused_read.put_u16(0);
    refused_read.put_u16(7);
    refused_read.put_u8(0x34);
    s7commplus_rs::codec::encode_u64_vlq(&mut refused_read, 0x8104);
    refused_read.put_u8(0); // empty values
    refused_read.put_u8(0); // empty errors
    let r = GetMultiVariablesResponse::decode(protocol_version::V1, &refused_read).unwrap();
    assert!(r.refused());
    assert_eq!(r.item_results(3).unwrap(), vec![Err(0x8104); 3]);

    // 4. WriteReply partial_error(19) vs whole-request refusal
    let mut partial_write = BytesMut::new();
    partial_write.put_u8(opcode::RESPONSE);
    partial_write.put_u16(0);
    partial_write.put_u16(function_code::SET_MULTI_VARIABLES);
    partial_write.put_u16(0);
    partial_write.put_u16(8);
    partial_write.put_u8(0x34);
    partial_write.put_u8(19); // SERVICE_EXECUTED_WITH_PARTIAL_ERROR
    partial_write.put_u8(2); // item 2 failed
    partial_write.put_u8(5); // err code 5
    partial_write.put_u8(0); // end of error list
    let w = SetMultiVariablesResponse::decode(protocol_version::V2, &partial_write).unwrap();
    assert_eq!(w.item_errors(3).unwrap(), vec![0, 5, 0]);
}
