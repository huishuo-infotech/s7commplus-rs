//! S7CommPlus protocol constants: versions, opcodes, function codes, element IDs, datatypes,
//! softdatatypes, access levels, and known object/attribute IDs.

pub const PROTOCOL_ID: u8 = 0x72;

pub mod protocol_version {
    pub const V1: u8 = 0x01;
    pub const V2: u8 = 0x02;
    pub const V3: u8 = 0x03;
    pub const SYSTEM_EVENT: u8 = 0xFE;
}

pub mod opcode {
    pub const REQUEST: u8 = 0x31;
    pub const RESPONSE: u8 = 0x32;
    pub const NOTIFICATION: u8 = 0x33;
    pub const RESPONSE2: u8 = 0x02;
}

pub mod function_code {
    pub const ERROR: u16 = 0x04B1;
    pub const EXPLORE: u16 = 0x04BB;
    pub const CREATE_OBJECT: u16 = 0x04CA;
    pub const DELETE_OBJECT: u16 = 0x04D4;
    pub const SET_VARIABLE: u16 = 0x04F2;
    pub const GET_VARIABLE: u16 = 0x04FC;
    pub const ADD_LINK: u16 = 0x0506;
    pub const REMOVE_LINK: u16 = 0x051A;
    pub const GET_LINK: u16 = 0x0524;
    pub const SET_MULTI_VARIABLES: u16 = 0x0542;
    pub const GET_MULTI_VARIABLES: u16 = 0x054C;
    pub const BEGIN_SEQUENCE: u16 = 0x0556;
    pub const END_SEQUENCE: u16 = 0x0560;
    pub const INVOKE: u16 = 0x056B;
    pub const SET_VAR_SUB_STREAMED: u16 = 0x057C;
    pub const GET_VAR_SUB_STREAMED: u16 = 0x0586;
    pub const GET_VARIABLES_ADDRESS: u16 = 0x0590;
    pub const ABORT: u16 = 0x059A;
    pub const ERROR2: u16 = 0x05A9;
    pub const INIT_SSL: u16 = 0x05B3;
}

pub mod element_id {
    pub const START_OF_OBJECT: u8 = 0xA1;
    pub const TERMINATING_OBJECT: u8 = 0xA2;
    pub const ATTRIBUTE: u8 = 0xA3;
    pub const RELATION: u8 = 0xA4;
    pub const START_OF_TAG_DESCRIPTION: u8 = 0xA7;
    pub const TERMINATING_TAG_DESCRIPTION: u8 = 0xA8;
    pub const VARTYPE_LIST: u8 = 0xAB;
    pub const VARNAME_LIST: u8 = 0xAC;
}

pub mod datatype {
    pub const NULL: u8 = 0x00;
    pub const BOOL: u8 = 0x01;
    pub const USINT: u8 = 0x02;
    pub const UINT: u8 = 0x03;
    pub const UDINT: u8 = 0x04;
    pub const ULINT: u8 = 0x05;
    pub const SINT: u8 = 0x06;
    pub const INT: u8 = 0x07;
    pub const DINT: u8 = 0x08;
    pub const LINT: u8 = 0x09;
    pub const BYTE: u8 = 0x0A;
    pub const WORD: u8 = 0x0B;
    pub const DWORD: u8 = 0x0C;
    pub const LWORD: u8 = 0x0D;
    pub const REAL: u8 = 0x0E;
    pub const LREAL: u8 = 0x0F;
    pub const TIMESTAMP: u8 = 0x10;
    pub const TIMESPAN: u8 = 0x11;
    pub const RID: u8 = 0x12;
    pub const AID: u8 = 0x13;
    pub const BLOB: u8 = 0x14;
    pub const WSTRING: u8 = 0x15;
    pub const VARIANT: u8 = 0x16;
    pub const STRUCT: u8 = 0x17;
    pub const S7STRING: u8 = 0x19;
}

pub mod datatype_flags {
    pub const NONE: u8 = 0x00;
    pub const ARRAY: u8 = 0x10;
    pub const ADDRESS_ARRAY: u8 = 0x20;
    pub const SPARSE_ARRAY: u8 = 0x40;
    /// High bit observed on read replies from real S7-1500 FW V1.8.4 PLCs (`0x80` scalar / `0x90` array).
    pub const EXTENDED_MASK: u8 = 0x80;
}

/// PLC software datatype codes carried inside `PVartypeListElement::soft_datatype`.
pub mod softdatatype {
    pub const VOID: u8 = 0;
    pub const BOOL: u8 = 1;
    pub const BYTE: u8 = 2;
    pub const CHAR: u8 = 3;
    pub const WORD: u8 = 4;
    pub const INT: u8 = 5;
    pub const DWORD: u8 = 6;
    pub const DINT: u8 = 7;
    pub const REAL: u8 = 8;
    pub const DATE: u8 = 9;
    pub const TIMEOFDAY: u8 = 10;
    pub const TIME: u8 = 11;
    pub const S5TIME: u8 = 12;
    pub const DATEANDTIME: u8 = 14;
    pub const INTERNETTIME: u8 = 15;
    pub const ARRAY: u8 = 16;
    pub const STRUCT: u8 = 17;
    pub const ENDSTRUCT: u8 = 18;
    pub const STRING: u8 = 19;
    pub const POINTER: u8 = 20;
    pub const MULTIFB: u8 = 21;
    pub const ANY: u8 = 22;
    pub const BLOCKFB: u8 = 23;
    pub const BLOCKFC: u8 = 24;
    pub const BLOCKDB: u8 = 25;
    pub const BLOCKSDB: u8 = 26;
    pub const COUNTER: u8 = 28;
    pub const TIMER: u8 = 29;
    pub const BBOOL: u8 = 40;
    pub const LREAL: u8 = 48;
    pub const ULINT: u8 = 49;
    pub const LINT: u8 = 50;
    pub const LWORD: u8 = 51;
    pub const USINT: u8 = 52;
    pub const UINT: u8 = 53;
    pub const UDINT: u8 = 54;
    pub const SINT: u8 = 55;
    pub const WCHAR: u8 = 61;
    pub const WSTRING: u8 = 62;
    pub const VARIANT: u8 = 63;
    pub const LTIME: u8 = 64;
    pub const LTOD: u8 = 65;
    pub const LDT: u8 = 66;
    pub const DTL: u8 = 67;
    pub const REMOTE: u8 = 96;
}

/// PLC effective protection levels reported by `EFFECTIVE_PROTECTION_LEVEL` (1842).
pub mod access_level {
    pub const NO_PROTECTION: u32 = 0;
    pub const FULL_ACCESS: u32 = 1;
    pub const READ_ACCESS: u32 = 2;
    pub const HMI_ACCESS: u32 = 3;
    pub const NO_ACCESS: u32 = 4;
}

pub mod ids {
    pub const NONE: u32 = 0;
    pub const NATIVE_OBJECTS_THE_PLC_PROGRAM_RID: u32 = 3;
    pub const NATIVE_OBJECTS_THE_ALARM_SUBSYSTEM_RID: u32 = 8;
    pub const NATIVE_OBJECTS_THE_SYSTEM_TIME_RID: u32 = 50;
    pub const NATIVE_OBJECTS_THE_CPU_EXEC_UNIT_RID: u32 = 52;
    pub const NATIVE_OBJECTS_THE_I_AREA_RID: u32 = 80;
    pub const NATIVE_OBJECTS_THE_Q_AREA_RID: u32 = 81;
    pub const NATIVE_OBJECTS_THE_M_AREA_RID: u32 = 82;
    pub const NATIVE_OBJECTS_THE_S7_COUNTERS_RID: u32 = 83;
    pub const NATIVE_OBJECTS_THE_S7_TIMERS_RID: u32 = 84;
    pub const OBJECT_ROOT: u32 = 201;
    pub const GET_NEW_RID_ON_SERVER: u32 = 211;
    pub const OBJECT_VARIABLE_TYPE_PARENT_OBJECT: u32 = 229;
    pub const OBJECT_VARIABLE_TYPE_NAME: u32 = 233;
    pub const CLASS_SUBSCRIPTIONS: u32 = 255;
    pub const CLASS_SERVER_SESSION_CONTAINER: u32 = 284;
    pub const OBJECT_SERVER_SESSION_CONTAINER: u32 = 285;
    pub const CLASS_SERVER_SESSION: u32 = 287;
    pub const OBJECT_NULL_SERVER_SESSION: u32 = 288;
    pub const SERVER_SESSION_ROLE: u32 = 299;
    pub const SERVER_SESSION_CLIENT_RID: u32 = 300;
    pub const SERVER_SESSION_REQUEST: u32 = 303;
    pub const SERVER_SESSION_RESPONSE: u32 = 304;
    pub const SERVER_SESSION_ROLES: u32 = 305;
    pub const SERVER_SESSION_VERSION: u32 = 306;
    pub const LID_SESSION_VERSION_SYSTEM_PAOM_STRING: u32 = 319;
    pub const SESSION_ACTIVATION: u32 = 323;
    pub const CLASS_TYPE_INFO: u32 = 511;
    pub const VARIABLE_TYPE_STRUCT_MODIFICATION_TIME: u32 = 529;
    pub const CLASS_OMS_TYPE_INFO_CONTAINER: u32 = 534;
    pub const OBJECT_OMS_TYPE_INFO_CONTAINER: u32 = 537;
    pub const CLASS_SUBSCRIPTION: u32 = 1001;
    pub const SUBSCRIPTION_MISSED_SENDINGS: u32 = 1002;
    pub const SUBSCRIPTION_SUBSYSTEM_ERROR: u32 = 1003;
    pub const SUBSCRIPTION_REFERENCE_TRIGGER_AND_TRANSMIT_MODE: u32 = 1005;
    pub const SYSTEM_LIMITS: u32 = 1037;
    pub const SUBSCRIPTION_ROUTE_MODE: u32 = 1040;
    pub const SUBSCRIPTION_ACTIVE: u32 = 1041;
    pub const SUBSCRIPTION_REFERENCE_LIST: u32 = 1048;
    pub const SUBSCRIPTION_CYCLE_TIME: u32 = 1049;
    pub const SUBSCRIPTION_DELAY_TIME: u32 = 1050;
    pub const SUBSCRIPTION_DISABLED: u32 = 1051;
    pub const SUBSCRIPTION_COUNT: u32 = 1052;
    pub const SUBSCRIPTION_CREDIT_LIMIT: u32 = 1053;
    pub const SUBSCRIPTION_TICKS: u32 = 1054;
    pub const SUBSCRIPTION_UNKNOWN_1055: u32 = 1055;
    pub const FREE_ITEMS: u32 = 1081;
    pub const SUBSCRIPTION_FUNCTION_CLASS_ID: u32 = 1082;
    pub const FILTER: u32 = 1246;
    pub const FILTER_OPERATION: u32 = 1247;
    pub const ADDRESS_COUNT: u32 = 1249;
    pub const ADDRESS: u32 = 1250;
    pub const FILTER_VALUE: u32 = 1251;
    pub const OBJECT_QUALIFIER: u32 = 1256;
    pub const PARENT_RID: u32 = 1257;
    pub const COMPOSITION_AID: u32 = 1258;
    pub const KEY_QUALIFIER: u32 = 1259;
    pub const TI_TCOM_SIZE: u32 = 1502;
    pub const STRUCT_SECURITY_KEY: u32 = 1800;
    pub const SECURITY_KEY_VERSION: u32 = 1801;
    pub const SECURITY_KEY_LEVEL: u32 = 1802;
    pub const SECURITY_KEY_ID: u32 = 1803;
    pub const SECURITY_KEY_SYMMETRIC_ID: u32 = 1804;
    pub const SECURITY_KEY_ENCRYPTED_KEY: u32 = 1805;
    pub const STRUCT_SECURITY_KEY_ID: u32 = 1825;
    pub const SESSION_SETUP_LEGITIMATION: u32 = 1830;
    pub const EFFECTIVE_PROTECTION_LEVEL: u32 = 1842;
    pub const ACTIVE_PROTECTION_LEVEL: u32 = 1843;
    pub const LEGITIMATE: u32 = 1846;
    pub const CPU_OPERATING_STATE: u32 = 0x0877;
    pub const SYSTEM_TIME_CURRENT: u32 = 2421;
    pub const PLC_PROGRAM_CLASS_RID: u32 = 2520;
    pub const BLOCK_NUMBER: u32 = 2521;
    pub const DATA_INTERFACE_DESCRIPTION: u32 = 2544;
    pub const DB_VALUE_INITIAL: u32 = 2548;
    pub const DB_VALUE_ACTUAL: u32 = 2550;
    pub const DB_CLASS_RID: u32 = 2574;
    pub const CONTROLLER_AREA_VALUE_INITIAL: u32 = 3735;
    pub const CONTROLLER_AREA_VALUE_ACTUAL: u32 = 3736;
    pub const AS_OBJECT_ES_COMMENT: u32 = 4288;
    pub const RETURN_VALUE: u32 = 40305;
    pub const LID_LEGITIMATION_PAYLOAD_STRUCT: u32 = 40400;
    pub const LID_LEGITIMATION_PAYLOAD_TYPE: u32 = 40401;
    pub const LID_LEGITIMATION_PAYLOAD_USERNAME: u32 = 40402;
    pub const LID_LEGITIMATION_PAYLOAD_PASSWORD: u32 = 40403;

    pub const DB_ACCESS_AREA_BASE: u32 = 0x8A0E_0000;
    pub const TI_RID_I_AREA: u32 = 0x9001_0000;
    pub const TI_RID_Q_AREA: u32 = 0x9002_0000;
    pub const TI_RID_M_AREA: u32 = 0x9003_0000;
    pub const TI_RID_S7_TIMERS: u32 = 0x9005_0000;
    pub const TI_RID_S7_COUNTERS: u32 = 0x9006_0000;
    /// LID for non-optimized classic DB / area raw byte-slice access (`LID = [3, start, size]`).
    pub const LID_OMS_STB_CLASSIC_BLOB: u32 = 3;
}
