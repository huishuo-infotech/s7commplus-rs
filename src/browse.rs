//! Online global symbolic variable tree builder for Siemens S7-1200 / S7-1500.
//!
//! Expands `TypeObject`s returned from `Explore(OBJECT_OMS_TYPE_INFO_CONTAINER = 537)` or
//! lazy per-block `Explore(type_info_rid)` across DataBlocks and the 5 controller areas
//! (`IArea`, `QArea`, `MArea`, `S7Timers`, `S7Counters`), handling:
//! - Nested Structs / UDTs / FBs (`relation_id` recursion capped at `MAX_DEPTH = 32`)
//! - 1D arrays & multi-dimensional arrays (right-to-left dimension order, arbitrary signed lower bounds)
//! - `BBOOL` / `BOOL` 8-bit stride padding in multi-dimensional arrays
//! - Mandatory `.1` LID insertion between struct-array element indices and member LIDs
//! - Top-level vs struct-member `BOOL` bit-offset decoding (`POffsetInfoType` kind 8 vs 1).

use crate::codec::{OffsetInfo, PObject, PVartypeListElement};
use crate::consts::{ids, softdatatype as sdt};
use std::collections::HashMap;

const MAX_DEPTH: usize = 32;
const MAX_TAGS: usize = 1_000_000;

/// Fixed Siemens controller process areas: `(name, access_area_rid, synthetic_type_info_rid)`.
pub const PROCESS_AREAS: [(&str, u32, u32); 5] = [
    (
        "IArea",
        ids::NATIVE_OBJECTS_THE_I_AREA_RID,
        ids::TI_RID_I_AREA,
    ),
    (
        "QArea",
        ids::NATIVE_OBJECTS_THE_Q_AREA_RID,
        ids::TI_RID_Q_AREA,
    ),
    (
        "MArea",
        ids::NATIVE_OBJECTS_THE_M_AREA_RID,
        ids::TI_RID_M_AREA,
    ),
    (
        "S7Timers",
        ids::NATIVE_OBJECTS_THE_S7_TIMERS_RID,
        ids::TI_RID_S7_TIMERS,
    ),
    (
        "S7Counters",
        ids::NATIVE_OBJECTS_THE_S7_COUNTERS_RID,
        ids::TI_RID_S7_COUNTERS,
    ),
];

/// Human-readable name for a Siemens `softdatatype` code.
pub fn softdatatype_name(code: u8) -> &'static str {
    match code {
        sdt::VOID => "VOID",
        sdt::BOOL => "BOOL",
        sdt::BYTE => "BYTE",
        sdt::CHAR => "CHAR",
        sdt::WORD => "WORD",
        sdt::INT => "INT",
        sdt::DWORD => "DWORD",
        sdt::DINT => "DINT",
        sdt::REAL => "REAL",
        sdt::DATE => "DATE",
        sdt::TIMEOFDAY => "TIMEOFDAY",
        sdt::TIME => "TIME",
        sdt::S5TIME => "S5TIME",
        sdt::DATEANDTIME => "DATEANDTIME",
        sdt::INTERNETTIME => "INTERNETTIME",
        sdt::ARRAY => "ARRAY",
        sdt::STRUCT => "STRUCT",
        sdt::ENDSTRUCT => "ENDSTRUCT",
        sdt::STRING => "STRING",
        sdt::POINTER => "POINTER",
        sdt::MULTIFB => "MULTIFB",
        sdt::ANY => "ANY",
        sdt::BLOCKFB => "BLOCKFB",
        sdt::BLOCKFC => "BLOCKFC",
        sdt::BLOCKDB => "BLOCKDB",
        sdt::BLOCKSDB => "BLOCKSDB",
        sdt::COUNTER => "COUNTER",
        sdt::TIMER => "TIMER",
        sdt::BBOOL => "BBOOL",
        sdt::LREAL => "LREAL",
        sdt::ULINT => "ULINT",
        sdt::LINT => "LINT",
        sdt::LWORD => "LWORD",
        sdt::USINT => "USINT",
        sdt::UINT => "UINT",
        sdt::UDINT => "UDINT",
        sdt::SINT => "SINT",
        sdt::WCHAR => "WCHAR",
        sdt::WSTRING => "WSTRING",
        sdt::VARIANT => "VARIANT",
        sdt::LTIME => "LTIME",
        sdt::LTOD => "LTOD",
        sdt::LDT => "LDT",
        sdt::DTL => "DTL",
        sdt::REMOTE => "REMOTE",
        128 => "AOMIDENT",
        129 => "EVENT_ANY",
        130 => "EVENT_ATT",
        134 => "EVENT_HWINT",
        144 => "HW_ANY",
        145 => "HW_IOSYSTEM",
        146 => "HW_DPMASTER",
        147 => "HW_DEVICE",
        148 => "HW_DPSLAVE",
        149 => "HW_IO",
        150 => "HW_MODULE",
        151 => "HW_SUBMODULE",
        152 => "HW_HSC",
        153 => "HW_PWM",
        154 => "HW_PTO",
        155 => "HW_INTERFACE",
        156 => "HW_IEPORT",
        160 => "OB_ANY",
        161 => "OB_DELAY",
        162 => "OB_TOD",
        163 => "OB_CYCLIC",
        164 => "OB_ATT",
        168 => "CONN_ANY",
        169 => "CONN_PRG",
        170 => "CONN_OUC",
        171 => "CONN_R_ID",
        173 => "PORT",
        174 => "RTM",
        175 => "PIP",
        192 => "OB_PCYCLE",
        193 => "OB_HWINT",
        195 => "OB_DIAG",
        196 => "OB_TIMEERROR",
        197 => "OB_STARTUP",
        200 => "OPC_UA_LOCALIZEDTEXTENCODINGMASK",
        201 => "OPC_UA_BYTESTRINGACTUALLENGTH",
        208 => "DB_ANY",
        209 => "DB_WWW",
        210 => "DB_DYN",
        _ => "UNKNOWN",
    }
}

/// Whether `browse` emits a leaf of this software datatype as a readable symbolic tag.
pub fn is_supported_leaf_datatype(code: u8) -> bool {
    matches!(
        code,
        1..=14
            | 19
            | 20
            | 22
            | 40
            | 48..=55
            | 61
            | 62
            | 64..=66
            | 128..=130
            | 134
            | 144..=156
            | 160..=164
            | 168..=171
            | 173..=175
            | 192
            | 193
            | 195..=197
            | 200
            | 201
            | 208..=210
    ) && code != 13
}

/// Byte stride of a software datatype (`string_len` is declared STRING/WSTRING max length).
pub fn datatype_size(code: u8, string_len: u32) -> u32 {
    match code {
        1 | 2 | 3 | 52 | 55 | 40 | 200 => 1,
        4
        | 5
        | 53
        | 9
        | 12
        | 61
        | 144..=156
        | 160..=164
        | 168..=170
        | 173..=175
        | 192
        | 193
        | 195..=197
        | 208..=210 => 2,
        6 | 7 | 8 | 10 | 11 | 54 | 128..=130 | 134 | 171 | 201 => 4,
        48..=51 | 14 | 64..=66 => 8,
        sdt::DTL => 12,
        sdt::POINTER => 6,
        sdt::ANY | sdt::REMOTE => 10,
        sdt::STRING => string_len + 2,
        sdt::WSTRING => 2 * (string_len + 2),
        _ => 0,
    }
}

/// Decoded PLC TypeInfo object (class `511` / child of `OBJECT_OMS_TYPE_INFO_CONTAINER = 537`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TypeObject {
    pub relation_id: u32,
    pub vartypes: Vec<PVartypeListElement>,
    pub names: Vec<String>,
    pub tcom_size: u32,
    pub modification_time: Option<Vec<u8>>,
}

/// Collect all `TypeObject`s from decoded `ExploreResponse::objects`.
pub fn collect_type_objects(objects: &[PObject], out: &mut Vec<TypeObject>) {
    for obj in objects {
        let vartypes = obj
            .vartype_list
            .as_ref()
            .map(|l| l.elements.clone())
            .unwrap_or_default();
        let names = obj
            .varname_list
            .as_ref()
            .map(|l| l.names.clone())
            .unwrap_or_default();
        let tcom_size = obj.tcom_size();
        let modification_time = obj.modification_time();
        if !vartypes.is_empty() || tcom_size != 0 {
            out.push(TypeObject {
                relation_id: obj.relation_id,
                vartypes,
                names,
                tcom_size,
                modification_time,
            });
        }
        collect_type_objects(&obj.children, out);
    }
}

/// A browse root: DataBlock or controller area mapped to its resolved `TypeInfo` RID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowseRoot {
    pub name: String,
    pub access_id: u32,
    pub type_info_rid: u32,
}

/// Flattened readable symbolic variable discovered by `browse_symbols`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VarInfo {
    pub name: String,
    /// Dot-separated hex access sequence (`AREA.LID.LID...`).
    pub access_sequence: String,
    pub softdatatype: u8,
    pub opt_address: u32,
    pub opt_bitoffset: u8,
    pub nonopt_address: u32,
    pub nonopt_bitoffset: u8,
    pub symbol_crc: u32,
    /// `(lower_bound, count)` per array dimension along the path.
    pub array_dimensions: Vec<(i32, u32)>,
    pub string_length: u32,
    pub hmi_accessible: bool,
    pub hmi_readonly: bool,
    pub hmi_visible: bool,
}

impl VarInfo {
    /// Parse `access_sequence` into `(access_area, lids)`.
    pub fn address(&self) -> Option<(u32, Vec<u32>)> {
        let mut parts = self.access_sequence.split('.');
        let area = u32::from_str_radix(parts.next()?, 16).ok()?;
        let lids = parts
            .map(|p| u32::from_str_radix(p, 16).ok())
            .collect::<Option<Vec<_>>>()?;
        Some((area, lids))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Root,
    Member,
    Array,
    StructArray,
}

#[derive(Debug, Clone)]
struct TreeNode {
    kind: NodeKind,
    name: String,
    access_id: u32,
    softdatatype: u8,
    vte: Option<PVartypeListElement>,
    offset_opt: u32,
    offset_nonopt: u32,
    bit_nonopt: u8,
    children: Vec<TreeNode>,
}

impl TreeNode {
    fn new(kind: NodeKind, name: String, access_id: u32, softdatatype: u8) -> Self {
        Self {
            kind,
            name,
            access_id,
            softdatatype,
            vte: None,
            offset_opt: 0,
            offset_nonopt: 0,
            bit_nonopt: 0,
            children: Vec::new(),
        }
    }
}

fn nonopt_element(vte: &PVartypeListElement, access_id: u32, offset: u32) -> (u32, u8) {
    if vte.soft_datatype == sdt::BOOL {
        (access_id / 8, (access_id % 8) as u8)
    } else {
        (offset, 0)
    }
}

struct TreeBuilder<'a> {
    by_rid: HashMap<u32, &'a TypeObject>,
    nodes: usize,
}

impl<'a> TreeBuilder<'a> {
    fn new(objects: &'a [TypeObject]) -> Self {
        let mut by_rid = HashMap::with_capacity(objects.len());
        for obj in objects {
            by_rid.entry(obj.relation_id).or_insert(obj);
        }
        Self { by_rid, nodes: 0 }
    }

    fn add_subnodes(&mut self, node: &mut TreeNode, object: &TypeObject, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        for (i, vte) in object.vartypes.iter().enumerate() {
            if self.nodes > MAX_TAGS {
                return;
            }
            let name = object.names.get(i).cloned().unwrap_or_default();
            let mut sub = TreeNode::new(NodeKind::Member, name, vte.lid, vte.soft_datatype);
            sub.vte = Some(vte.clone());
            self.nodes += 1;

            match &vte.offset_info {
                OffsetInfo::Array1Dim {
                    lower_bound,
                    element_count,
                    ..
                } => {
                    let stride = datatype_size(vte.soft_datatype, vte.offset_info.string_max_len());
                    for elem in 0..*element_count {
                        if self.nodes > MAX_TAGS {
                            break;
                        }
                        self.nodes += 1;
                        let label = format!("[{}]", i64::from(elem) + i64::from(*lower_bound));
                        let (off, bit) = nonopt_element(vte, elem, elem.wrapping_mul(stride));
                        let mut a = TreeNode::new(NodeKind::Array, label, elem, vte.soft_datatype);
                        a.vte = sub.vte.clone();
                        a.offset_opt = elem.wrapping_mul(stride);
                        a.offset_nonopt = off;
                        a.bit_nonopt = bit;
                        sub.children.push(a);
                    }
                }
                OffsetInfo::Struct1Dim {
                    lower_bound,
                    element_count,
                    opt_struct_size,
                    relation_id,
                    ..
                } => {
                    let struct_type = self.by_rid.get(relation_id).copied();
                    let stride = struct_type.map_or(0, |t| t.tcom_size);
                    for elem in 0..*element_count {
                        if self.nodes > MAX_TAGS {
                            break;
                        }
                        self.nodes += 1;
                        let label = format!("[{}]", i64::from(elem) + i64::from(*lower_bound));
                        let mut a =
                            TreeNode::new(NodeKind::StructArray, label, elem, vte.soft_datatype);
                        a.vte = sub.vte.clone();
                        a.offset_opt = elem.wrapping_mul(*opt_struct_size);
                        a.offset_nonopt = elem.wrapping_mul(stride);
                        if let Some(t) = struct_type {
                            self.add_subnodes(&mut a, t, depth + 1);
                        }
                        sub.children.push(a);
                    }
                }
                OffsetInfo::ArrayMDim {
                    element_count,
                    mdim_lower_bounds,
                    mdim_element_counts,
                    ..
                } => {
                    self.add_mdim(
                        &mut sub,
                        vte,
                        *element_count,
                        *mdim_lower_bounds,
                        *mdim_element_counts,
                        None,
                        0,
                        depth,
                    );
                }
                OffsetInfo::StructMDim {
                    element_count,
                    mdim_lower_bounds,
                    mdim_element_counts,
                    opt_struct_size,
                    relation_id,
                    ..
                } => {
                    self.add_mdim(
                        &mut sub,
                        vte,
                        *element_count,
                        *mdim_lower_bounds,
                        *mdim_element_counts,
                        Some(*relation_id),
                        *opt_struct_size,
                        depth,
                    );
                }
                OffsetInfo::Struct { relation_id, .. } | OffsetInfo::FbSfb { relation_id, .. } => {
                    if let Some(t) = self.by_rid.get(relation_id).copied() {
                        self.add_subnodes(&mut sub, t, depth + 1);
                    }
                }
                OffsetInfo::FbArray {
                    relation_id,
                    element_count,
                    mdim_lower_bounds,
                    mdim_element_counts,
                    ..
                } => {
                    if *element_count > 0 && mdim_element_counts.iter().any(|&c| c > 0) {
                        self.add_mdim(
                            &mut sub,
                            vte,
                            *element_count,
                            *mdim_lower_bounds,
                            *mdim_element_counts,
                            Some(*relation_id),
                            0,
                            depth,
                        );
                    } else if let Some(t) = self.by_rid.get(relation_id).copied() {
                        self.add_subnodes(&mut sub, t, depth + 1);
                    }
                }
                OffsetInfo::Std { .. } | OffsetInfo::String { .. } => {}
            }
            node.children.push(sub);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_mdim(
        &mut self,
        sub: &mut TreeNode,
        vte: &PVartypeListElement,
        element_count: u32,
        lowers: [i32; 6],
        counts: [u32; 6],
        relation_id: Option<u32>,
        opt_struct_size: u32,
        depth: usize,
    ) {
        let dims = counts.iter().filter(|&&c| c > 0).count();
        if dims == 0 {
            return;
        }
        let struct_type = relation_id.and_then(|rid| self.by_rid.get(&rid).copied());
        let stride = if relation_id.is_some() {
            struct_type.map_or(0, |t| t.tcom_size)
        } else {
            datatype_size(vte.soft_datatype, vte.offset_info.string_max_len())
        };
        let mut xx = [0u32; 6];
        let mut arr_id: u32 = 0;

        for n in 1..=element_count {
            if self.nodes > MAX_TAGS {
                break;
            }
            self.nodes += 1;
            let indices: Vec<String> = (0..dims)
                .rev()
                .map(|j| format!("{}", i64::from(xx[j]) + i64::from(lowers[j])))
                .collect();
            let label = format!("[{}]", indices.join(","));
            let elem_off = (n - 1).wrapping_mul(stride);

            if relation_id.is_some() {
                let mut a = TreeNode::new(NodeKind::StructArray, label, arr_id, vte.soft_datatype);
                a.vte = sub.vte.clone();
                a.offset_opt = (n - 1).wrapping_mul(opt_struct_size);
                a.offset_nonopt = elem_off;
                if let Some(t) = struct_type {
                    self.add_subnodes(&mut a, t, depth + 1);
                }
                sub.children.push(a);
            } else {
                let (off, bit) = nonopt_element(vte, arr_id, elem_off);
                let mut a = TreeNode::new(NodeKind::Array, label, arr_id, vte.soft_datatype);
                a.vte = sub.vte.clone();
                a.offset_opt = elem_off;
                a.offset_nonopt = off;
                a.bit_nonopt = bit;
                sub.children.push(a);
            }

            xx[0] += 1;
            // S7CommPlus pads the innermost dimension of multi-dim BOOL/BBOOL arrays to 8-bit boundaries.
            if matches!(vte.soft_datatype, sdt::BOOL | sdt::BBOOL)
                && xx[0] >= counts[0]
                && counts[0] % 8 != 0
            {
                arr_id = arr_id.wrapping_add(8 - (xx[0] % 8));
            }
            for dim in 0..5 {
                if xx[dim] >= counts[dim] {
                    xx[dim] = 0;
                    xx[dim + 1] += 1;
                }
            }
            arr_id = arr_id.wrapping_add(1);
        }
    }
}

fn offset_dimensions(oi: &OffsetInfo) -> Vec<(i32, u32)> {
    match oi {
        OffsetInfo::Array1Dim {
            lower_bound,
            element_count,
            ..
        }
        | OffsetInfo::Struct1Dim {
            lower_bound,
            element_count,
            ..
        } => vec![(*lower_bound, *element_count)],
        OffsetInfo::ArrayMDim {
            mdim_lower_bounds,
            mdim_element_counts,
            ..
        }
        | OffsetInfo::StructMDim {
            mdim_lower_bounds,
            mdim_element_counts,
            ..
        }
        | OffsetInfo::FbArray {
            mdim_lower_bounds,
            mdim_element_counts,
            ..
        } => mdim_lower_bounds
            .iter()
            .zip(mdim_element_counts.iter())
            .filter(|(_, &c)| c > 0)
            .map(|(&l, &c)| (l, c))
            .collect(),
        _ => Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn walk(
    node: &TreeNode,
    names: &str,
    access: &str,
    mut opt: u32,
    mut nonopt: u32,
    dims: &[(i32, u32)],
    out: &mut Vec<VarInfo>,
) {
    let (names, access) = match node.kind {
        NodeKind::Root => (
            format!("{names}{}", node.name),
            format!("{access}{:X}", node.access_id),
        ),
        NodeKind::Array => (
            format!("{names}{}", node.name),
            format!("{access}.{:X}", node.access_id),
        ),
        NodeKind::StructArray => (
            format!("{names}{}", node.name),
            // Mandatory `.1` LID between struct array element index and child field LID.
            format!("{access}.{:X}.1", node.access_id),
        ),
        NodeKind::Member => (
            format!("{names}.{}", node.name),
            format!("{access}.{:X}", node.access_id),
        ),
    };

    let mut dims = dims.to_vec();
    if matches!(node.kind, NodeKind::Array | NodeKind::StructArray) {
        if let Some(vte) = &node.vte {
            dims.extend(offset_dimensions(&vte.offset_info));
        }
    }

    if !node.children.is_empty() {
        match (node.kind, &node.vte) {
            (NodeKind::Array, Some(vte)) => {
                opt = vte.offset_info.opt_addr();
                nonopt = vte.offset_info.nonopt_addr();
            }
            (NodeKind::StructArray, _) => {
                opt = opt.wrapping_add(node.offset_opt);
                nonopt = nonopt.wrapping_add(node.offset_nonopt);
            }
            (_, Some(vte)) => {
                opt = opt.wrapping_add(vte.offset_info.opt_addr());
                nonopt = nonopt.wrapping_add(vte.offset_info.nonopt_addr());
            }
            _ => {}
        }
        for child in &node.children {
            let (mut co, mut cn) = (opt, nonopt);
            if child.kind == NodeKind::Array {
                co = co.wrapping_add(child.offset_opt);
                cn = cn.wrapping_add(child.offset_nonopt);
            }
            walk(child, &names, &access, co, cn, &dims, out);
        }
        return;
    }

    if !is_supported_leaf_datatype(node.softdatatype) || out.len() >= MAX_TAGS {
        return;
    }

    let mut info = VarInfo {
        name: names,
        access_sequence: access,
        softdatatype: node.softdatatype,
        array_dimensions: dims,
        ..VarInfo::default()
    };

    if let Some(vte) = &node.vte {
        info.symbol_crc = vte.symbol_crc;
        info.string_length = vte.offset_info.string_max_len();
        info.hmi_accessible = vte.hmi_accessible();
        info.hmi_readonly = vte.hmi_readonly();
        info.hmi_visible = vte.hmi_visible();
        if node.kind == NodeKind::Array {
            info.opt_address = opt;
            info.nonopt_address = nonopt;
        } else {
            info.opt_address = opt.wrapping_add(vte.offset_info.opt_addr());
            info.nonopt_address = nonopt.wrapping_add(vte.offset_info.nonopt_addr());
        }
        let flags = vte.attribute_flags;
        let bits = vte.bitoffset_info_flags;
        let attribute_bit = (flags & 0x07) as u8;
        if node.softdatatype == sdt::BOOL {
            let top_level = (flags >> 12) == 8;
            info.opt_bitoffset = if top_level {
                bits & 0x07
            } else {
                attribute_bit
            };
            info.nonopt_bitoffset = if top_level || (bits & 0x08) != 0 {
                (bits & 0x70) >> 4
            } else {
                attribute_bit
            };
        } else if node.softdatatype == sdt::BBOOL {
            info.opt_bitoffset = bits & 0x07;
        }
        if node.kind == NodeKind::Array && node.softdatatype == sdt::BOOL {
            info.nonopt_bitoffset = node.bit_nonopt;
        }
    }
    out.push(info);
}

/// Expand every root (`DataBlock` or controller process area) against `objects` into flat `VarInfo` tags.
pub fn build_symbol_tree(roots: &[BrowseRoot], objects: &[TypeObject]) -> Vec<VarInfo> {
    let mut builder = TreeBuilder::new(objects);
    let mut out = Vec::new();
    for root in roots {
        let mut node = TreeNode::new(NodeKind::Root, root.name.clone(), root.access_id, 0);
        if let Some(obj) = builder.by_rid.get(&root.type_info_rid).copied() {
            builder.add_subnodes(&mut node, obj, 0);
        }
        if !node.children.is_empty() {
            walk(&node, "", "", 0, 0, &[], &mut out);
        }
    }
    out
}

/// Decode a block or object name from raw `WString` bytes: handles UTF-16BE (if NUL bytes present),
/// UTF-8, and Latin-1 fallback.
pub fn decode_plc_object_name(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw.len() % 2 == 0 && raw.contains(&0) {
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&units) {
            return s.trim_end_matches('\0').to_owned();
        }
    }
    match std::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        Err(_) => raw.iter().map(|&b| char::from(b)).collect(),
    }
}
