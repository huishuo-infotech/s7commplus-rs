//! Pure Rust asynchronous Siemens S7CommPlus (`S7-1200` / `S7-1500` / `S7-PLCSIM`) protocol stack.
//!
//! Zero C/FFI/OpenSSL dependencies (`#![forbid(unsafe_code)]`), implementing:
//! - RFC 1006 TPKT + ISO 8073 COTP framing over generic `AsyncRead + AsyncWrite`
//! - Pure-Rust `rustls` TLS 1.3/1.2 over COTP (X25519 KX, self-signed PLC CA & SHA-256 pinning,
//!   `EXPERIMENTAL_OMS` keying material export, Legacy & New UMAC password legitimation)
//! - Non-TLS **V3 CSI (V1 SessionKey)** over COTP (HarpoS7 pure-Rust crypto for S7-1500/1200/PLCSIM,
//!   3-mode multi-fragment HMAC verification, family key probing, V1 password legitimation, auto-renewal)
//! - Non-TLS **Plain V1**
//! - Full online global symbolic variable tree browsing, `SymbolCatalog`, and typed Siemens codecs.

#![forbid(unsafe_code)]

pub mod browse;
pub mod catalog;
pub mod client;
pub mod codec;
pub mod consts;
pub mod error;
pub mod keyed;
pub mod legitimation;
pub mod pdu;
pub mod session_key;
pub mod transport;
pub mod values;

pub use browse::{
    build_symbol_tree, collect_type_objects, decode_plc_object_name, softdatatype_name, BrowseRoot,
    TypeObject, VarInfo, PROCESS_AREAS,
};
pub use catalog::{
    is_symbol_member, normalize_symbol_path, wire_type, write_form, CatalogChild, SymbolCatalog,
    SymbolicTag, WriteForm,
};
pub use client::{
    ActiveSecurityMode, CommResources, ConnectOptions, DataBlockInfo, S7CommPlusClient,
    TransportMode,
};
pub use codec::{
    assemble_from_stream, fragment_pdu, AssembledPdu, BlobValue, OffsetInfo, PObject, PValue,
    PVarnameList, PVartypeList, PduReassembler, QualifierForm, StreamAssembly, StructValue,
};
pub use error::{Result, S7Error};
pub use legitimation::LegitimationMode;
pub use pdu::{
    build_create_subscription_request, encode_subscription_reference_list, subscription_route_mode,
    CreateObjectRequest, CreateObjectResponse, DeleteObjectRequest, DeleteObjectResponse,
    ExploreRequest, ExploreResponse, GetMultiVariablesRequest, GetMultiVariablesResponse,
    GetVarSubstreamedRequest, GetVarSubstreamedResponse, InitSslRequest, InitSslResponse,
    ItemAddress, NotificationPdu, SetMultiVariablesRequest, SetMultiVariablesResponse, SetTarget,
    SetVarSubstreamedRequest, SetVariableRequest, SetVariableResponse, SubscriptionHandle,
    SubscriptionOptions, SystemEvent,
};
pub use session_key::KeyFamily;
pub use transport::TlsVerifyMode;
pub use values::{decode_tag_value, encode_tag_value, S7Date, S7DateTime, S7TagValue, ValueError};
