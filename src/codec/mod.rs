//! Binary codecs for S7CommPlus VLQ primitives, values, objects, and PDU fragmentation.

pub mod frame;
pub mod pobject;
pub mod pvalue;
pub mod vlq;

pub use frame::{
    assemble_from_stream, encode_single_frame, fragment_pdu, strip_unverified_v3_envelope,
    system_event_is_skippable, AssembledPdu, PduReassembler, StreamAssembly,
    DEFAULT_MAX_FRAGMENT_PAYLOAD, MAX_FRAGMENTS, MAX_SYSTEM_EVENTS,
};
pub use pobject::{OffsetInfo, PObject, PVarnameList, PVartypeList, PVartypeListElement};
pub use pvalue::{BlobValue, PValue, StructValue};
pub use vlq::{
    encode_i32_vlq, encode_i64_vlq, encode_object_qualifier, encode_object_qualifier_with_form,
    encode_u32_vlq, encode_u64_vlq, put_u32_vlq, put_u64_vlq, QualifierForm, Reader,
};
