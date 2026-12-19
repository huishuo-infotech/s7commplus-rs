//! Structured error types for `s7commplus-rs`.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, S7Error>;

#[derive(Debug, Error)]
pub enum S7Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("COTP framing error: {0}")]
    Cotp(String),

    #[error("invalid S7CommPlus frame: {0}")]
    InvalidFrame(String),

    #[error("unexpected end of buffer while decoding {0}")]
    UnexpectedEof(&'static str),

    #[error("unsupported or unknown datatype: flags=0x{flags:02X}, datatype=0x{datatype:02X}")]
    UnsupportedDatatype { flags: u8, datatype: u8 },

    #[error("invalid UTF-8 string in PLC payload: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),

    #[error("unexpected response: expected opcode=0x{expected_op:02X} fc=0x{expected_fc:04X}, got opcode=0x{got_op:02X} fc=0x{got_fc:04X}")]
    UnexpectedResponse {
        expected_op: u8,
        expected_fc: u16,
        got_op: u8,
        got_fc: u16,
    },

    #[error("sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch { expected: u16, got: u16 },

    #[error("PLC returned non-zero status code 0x{code:016X} in {operation}")]
    PlcStatus { operation: &'static str, code: u64 },

    #[error("PLC fatal system event: {0}")]
    FatalSystemEvent(String),

    #[error("authentication / legitimation failed: {0}")]
    Authentication(String),

    #[error("V3 SessionKey HMAC integrity verification failed: {0}")]
    Integrity(String),

    #[error("invalid argument: {0}")]
    Argument(String),

    #[error("request timed out after {0} ms")]
    Timeout(u64),

    #[error("invalid address string: {0}")]
    InvalidAddress(String),

    #[error("protocol error: {0}")]
    Protocol(String),
}
