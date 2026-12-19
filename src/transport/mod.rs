//! Transport layers: TPKT + ISO 8073 COTP and pure-Rust TLS 1.3/1.2 over COTP.

pub mod cotp;
pub mod tls;

pub use cotp::{
    build_cotp_cr, parse_cotp_cc, parse_cotp_cc_info, wrap_cotp_dt, CotpConnectConfirm, CotpStream,
};
pub use tls::{build_tls_client_config, S7TlsStream, TlsVerifyMode};
