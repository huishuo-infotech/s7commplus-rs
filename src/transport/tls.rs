//! Pure-Rust TLS 1.3/1.2 tunnel layered over `CotpStream` via `rustls` (`ring`).
//!
//! Zero C / OpenSSL dependency. Mirrors real Siemens S7-1200/1500 quirks verified in
//! `s7commplus-rust`:
//! - Restricts key exchange to **X25519** (Siemens PLCs reset connections on unknown KX groups).
//! - Disables TLS session resumption.
//! - Uses `CaOrListed` verifier so self-signed TIA Portal PLC CA certificates verify cleanly
//!   without tripping `webpki::CaUsedAsEndEntity`.
//! - Supports exact SHA-256 certificate pinning (`TlsVerifyMode::VerifySha256Pin`).
//! - Exports the 32-byte RFC 5705 `EXPERIMENTAL_OMS` secret needed for TLS 1.3 new legitimation.

use crate::error::{Result, S7Error};
use crate::transport::cotp::CotpStream;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, ProtocolVersion, RootCertStore,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

const OMS_EXPORTER_LABEL: &[u8] = b"EXPERIMENTAL_OMS";
const MAX_COTP_TLS_CHUNK: usize = 65_000;

/// TLS server certificate verification policy for S7CommPlus connections.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TlsVerifyMode {
    /// Skip certificate chain verification (default for TIA Portal self-signed PLC certificates).
    #[default]
    InsecureSkipVerify,
    /// Verify the PLC certificate against a specific PEM-encoded CA certificate file
    /// (also accepts self-signed PLC CA certificates directly via `CaOrListed`).
    VerifyWithCaPem(PathBuf),
    /// Pin the PLC's exact DER certificate SHA-256 fingerprint (ideal for self-signed PLCs).
    VerifySha256Pin([u8; 32]),
    /// Verify the PLC certificate using bundled WebPKI root certificates.
    SystemDefault,
}

#[allow(deprecated)] // ring builds everywhere without cmake/C toolchain; Siemens PLCs use X25519
fn s7_crypto_provider() -> CryptoProvider {
    let mut provider = ring::default_provider();
    // Siemens S7-1200/1500 PLCs reset the connection on KX groups they do not recognize;
    // X25519 is the canonical group negotiated by S7-1200/1500 TLS 1.3 firmware.
    provider.kx_groups = vec![ring::kx_group::X25519];
    provider
}

#[derive(Debug)]
struct PinnedOrAny {
    pin: Option<[u8; 32]>,
    provider: CryptoProvider,
}

impl ServerCertVerifier for PinnedOrAny {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Some(expected) = self.pin {
            let observed: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            if observed != expected {
                let obs_hex: String = observed.iter().map(|b| format!("{b:02x}")).collect();
                return Err(rustls::Error::General(format!(
                    "PLC TLS certificate SHA-256 mismatch (got {obs_hex})"
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifies against a CA bundle while also accepting a self-signed certificate that is
/// itself listed in the PEM bundle (avoids `webpki::CaUsedAsEndEntity` on TIA Portal certs).
#[derive(Debug)]
struct CaOrListed {
    inner: Arc<dyn ServerCertVerifier>,
    listed: Vec<CertificateDer<'static>>,
}

impl ServerCertVerifier for CaOrListed {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(_)
                if self
                    .listed
                    .iter()
                    .any(|c| c.as_ref() == end_entity.as_ref()) =>
            {
                Ok(ServerCertVerified::assertion())
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn build_tls_client_config(verify: &TlsVerifyMode) -> Result<ClientConfig> {
    let provider = s7_crypto_provider();
    let builder = ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| S7Error::Tls(e.to_string()))?;

    let mut cfg = match verify {
        TlsVerifyMode::InsecureSkipVerify => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedOrAny {
                pin: None,
                provider,
            }))
            .with_no_client_auth(),
        TlsVerifyMode::VerifySha256Pin(pin) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedOrAny {
                pin: Some(*pin),
                provider,
            }))
            .with_no_client_auth(),
        TlsVerifyMode::VerifyWithCaPem(ca_path) => {
            let listed: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
                .map_err(|e| {
                    S7Error::Tls(format!(
                        "failed to load TLS CA PEM `{}`: {e}",
                        ca_path.display()
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| {
                    S7Error::Tls(format!(
                        "failed to parse TLS CA PEM `{}`: {e}",
                        ca_path.display()
                    ))
                })?;
            let mut roots = RootCertStore::empty();
            for cert in &listed {
                roots
                    .add(cert.clone())
                    .map_err(|e| S7Error::Tls(e.to_string()))?;
            }
            let inner =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(provider))
                    .build()
                    .map_err(|e| S7Error::Tls(e.to_string()))?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(CaOrListed { inner, listed }))
                .with_no_client_auth()
        }
        TlsVerifyMode::SystemDefault => {
            let roots = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let inner =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(provider))
                    .build()
                    .map_err(|e| S7Error::Tls(e.to_string()))?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(inner)
                .with_no_client_auth()
        }
    };

    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(cfg)
}

/// TLS 1.3/1.2 encrypted channel whose TLS records travel inside COTP DT frames.
pub struct S7TlsStream<S = TcpStream> {
    cotp: CotpStream<S>,
    conn: ClientConnection,
}

impl<S: AsyncRead + AsyncWrite + Unpin> S7TlsStream<S> {
    /// Upgrade an established `CotpStream` (immediately after `InitSslResponse`) to TLS.
    pub async fn connect(
        mut cotp: CotpStream<S>,
        server_host: &str,
        verify: &TlsVerifyMode,
    ) -> Result<Self> {
        let cfg = build_tls_client_config(verify)?;
        let sni = ServerName::try_from(server_host.to_string())
            .or_else(|_| ServerName::try_from("siemens-plc.local".to_string()))
            .map_err(|e| S7Error::Tls(format!("invalid TLS server name `{server_host}`: {e}")))?;

        let mut conn =
            ClientConnection::new(Arc::new(cfg), sni).map_err(|e| S7Error::Tls(e.to_string()))?;

        while conn.is_handshaking() {
            if conn.wants_write() {
                flush_tls(&mut conn, &mut cotp).await?;
            } else if conn.wants_read() {
                feed_tls(&mut conn, &mut cotp).await?;
            }
        }
        flush_tls(&mut conn, &mut cotp).await?;

        Ok(Self { cotp, conn })
    }

    /// Export the 32-byte RFC 5705 `EXPERIMENTAL_OMS` secret required for TLS 1.3 New Legitimation.
    /// Returns `None` if TLS 1.2 was negotiated instead of TLS 1.3.
    pub fn export_oms_secret(&self) -> Result<Option<[u8; 32]>> {
        if self.conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Ok(None);
        }
        let secret = self
            .conn
            .export_keying_material([0u8; 32], OMS_EXPORTER_LABEL, Some(&[]))
            .map_err(|e| S7Error::Tls(format!("export_keying_material failed: {e}")))?;
        Ok(Some(secret))
    }

    /// SHA-256 fingerprint of the PLC's leaf certificate, if presented.
    pub fn peer_certificate_sha256(&self) -> Option<[u8; 32]> {
        let certs = self.conn.peer_certificates()?;
        Some(Sha256::digest(certs.first()?.as_ref()).into())
    }

    /// Encrypt and transmit application bytes inside COTP DT frames.
    pub async fn send_bytes(&mut self, data: &[u8]) -> Result<()> {
        self.conn
            .writer()
            .write_all(data)
            .map_err(|e| S7Error::Tls(e.to_string()))?;
        flush_tls(&mut self.conn, &mut self.cotp).await
    }

    /// Receive the next chunk of decrypted application bytes.
    pub async fn recv_bytes(&mut self) -> Result<Vec<u8>> {
        loop {
            let mut buf = vec![0u8; 65_536];
            match self.conn.reader().read(&mut buf) {
                Ok(0) => {
                    return Err(S7Error::Protocol("PLC closed the TLS session".into()));
                }
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    feed_tls(&mut self.conn, &mut self.cotp).await?;
                }
                Err(e) => return Err(S7Error::Io(e)),
            }
        }
    }
}

async fn flush_tls<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut ClientConnection,
    cotp: &mut CotpStream<S>,
) -> Result<()> {
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out)
            .map_err(|e| S7Error::Tls(e.to_string()))?;
    }
    for chunk in out.chunks(MAX_COTP_TLS_CHUNK) {
        cotp.send_dt(chunk).await?;
    }
    Ok(())
}

async fn feed_tls<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut ClientConnection,
    cotp: &mut CotpStream<S>,
) -> Result<()> {
    let data = cotp.recv_dt().await?;
    let mut slice = data.as_slice();
    while !slice.is_empty() {
        conn.read_tls(&mut slice)
            .map_err(|e| S7Error::Tls(e.to_string()))?;
        if let Err(e) = conn.process_new_packets() {
            let _ = flush_tls(conn, cotp).await;
            return Err(S7Error::Tls(e.to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_config_supports_all_verify_modes() {
        assert!(build_tls_client_config(&TlsVerifyMode::InsecureSkipVerify).is_ok());
        assert!(build_tls_client_config(&TlsVerifyMode::SystemDefault).is_ok());
        assert!(build_tls_client_config(&TlsVerifyMode::VerifySha256Pin([0xAB; 32])).is_ok());

        let err = build_tls_client_config(&TlsVerifyMode::VerifyWithCaPem(PathBuf::from(
            "/nonexistent/path/to/plc-ca.pem",
        )))
        .unwrap_err();
        assert!(matches!(err, S7Error::Tls(_)));
    }
}
