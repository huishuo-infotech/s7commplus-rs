//! Async Siemens S7CommPlus client (`S7-1200` / `S7-1500` / `S7-PLCSIM`) over pure Rust
//! TPKT/COTP supporting:
//! - **TLS 1.3/1.2 (`rustls`)** with Legacy (SHA-1 XOR) & New (AES-256-CBC + `EXPERIMENTAL_OMS`) legitimation
//! - **Non-TLS V3 CSI (SessionKey)** with pure-Rust HarpoS7 crypto (`S7-1500`, `S7-1200`, `PLCSIM`),
//!   3-mode multi-fragment HMAC verification, family key probing, V1 password legitimation, and 25-min auto-renewal
//! - **Non-TLS Plain V1** (legacy S7-1200/1500 without TLS or SessionKey)
//! - **Online global symbolic browsing** (bulk + lazy per-block TypeInfo) & typed Siemens tag R/W.

use crate::browse::{
    build_symbol_tree, collect_type_objects, decode_plc_object_name, BrowseRoot, TypeObject,
    PROCESS_AREAS,
};
use crate::catalog::SymbolCatalog;
use crate::codec::{
    assemble_from_stream, fragment_pdu, strip_unverified_v3_envelope, system_event_is_skippable,
    AssembledPdu, BlobValue, PValue, QualifierForm, Reader, StreamAssembly,
    DEFAULT_MAX_FRAGMENT_PAYLOAD, MAX_SYSTEM_EVENTS,
};
use crate::consts::{access_level, datatype_flags, function_code, ids, opcode, protocol_version};
use crate::error::{Result, S7Error};
use crate::keyed::{
    self, build_security_key_pvalue, classify_v1_legitimation_outcome,
    patch_plcsim_session_version, seal_v3_frame, strip_leading_integrity_id,
    strip_paom_from_pvalue, FragmentVerifier, LegitimationOutcome, SessionKey,
};
use crate::legitimation::{self, LegitimationMode};
use crate::pdu::{
    build_create_subscription_request, CreateObjectRequest, CreateObjectResponse,
    DeleteObjectRequest, DeleteObjectResponse, ExploreRequest, ExploreResponse,
    GetMultiVariablesRequest, GetMultiVariablesResponse, GetVarSubstreamedRequest,
    GetVarSubstreamedResponse, InitSslRequest, InitSslResponse, ItemAddress, NotificationPdu,
    SetMultiVariablesRequest, SetMultiVariablesResponse, SetTarget, SetVarSubstreamedRequest,
    SetVariableRequest, SetVariableResponse, SubscriptionHandle, SubscriptionOptions, SystemEvent,
};
use crate::session_key::plcsim::{PlcsimDraws, PlcsimLegitimationDraws};
use crate::session_key::{self, BlobDraws, BlobError, KeyFamily, LegitimationDraws};
use crate::transport::{CotpStream, S7TlsStream, TlsVerifyMode};
use crate::values::S7TagValue;
use bytes::BytesMut;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info, warn};

const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_STALE_REPLIES: usize = 16;

/// Transport security mode for `S7CommPlusClient::connect`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportMode {
    /// Require TLS 1.3/1.2 over COTP (`InitSsl` + `rustls`), default for TIA V17+ secure PLCs.
    #[default]
    Tls,
    /// Non-TLS mode: skips `InitSsl` and automatically negotiates either **V3 CSI (SessionKey)**
    /// (S7-1200/1500/PLCSIM with secure PG/PC communication disabled) or **Plain V1**.
    NonTls,
    /// Try TLS first; if the PLC refuses `InitSsl` or TLS upgrade, reconnect in `NonTls` mode.
    Auto,
}

/// Active wire security mode negotiated by the connected session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveSecurityMode {
    TlsV2,
    V3SessionKey {
        family: KeyFamily,
        fingerprint: String,
    },
    PlainV1,
}

/// Connection options for `S7CommPlusClient::connect`.
#[derive(Clone, Debug)]
pub struct ConnectOptions {
    pub local_tsap: u16,
    pub remote_tsap: Vec<u8>,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub max_fragment_payload: usize,
    pub tls_verify: TlsVerifyMode,
    /// Transport security strategy (`Tls`, `NonTls`, or `Auto`).
    pub transport_mode: TransportMode,
    /// Optional PLC access password (used for TLS Legacy/New legitimation or V1 SessionKey legitimation).
    pub password: Option<String>,
    /// Optional UMAC username (TLS 1.3 New Legitimation on S7-1500 FW >= V3.1 / S7-1200 G2).
    pub username: Option<String>,
    /// Explicit public-key fingerprint (`FF:HHHHHHHHHHHHHHHH`) for V1 SessionKey when the PLC
    /// advertises only its family or omits it (leave `None` to auto-probe bundled keys).
    pub session_key_fingerprint: Option<String>,
    /// Automatic V1 SessionKey renewal interval (default 25 minutes; `None` disables auto-renewal).
    pub session_key_renewal: Option<Duration>,
    /// Optional soft byte cap for multi-variable batch requests (`0` = rely only on `tags_per_read_max`).
    pub max_request_bytes: usize,
    /// Optional deterministic test session key seed (`key2` on S7-1200/1500, `key1` on PLCSIM)
    /// for in-process mock PLC tests ONLY.
    #[doc(hidden)]
    pub test_key_seed: Option<[u8; 24]>,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            local_tsap: 0x0600,
            remote_tsap: b"SIMATIC-ROOT-HMI".to_vec(),
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(15),
            max_fragment_payload: DEFAULT_MAX_FRAGMENT_PAYLOAD,
            tls_verify: TlsVerifyMode::default(),
            transport_mode: TransportMode::Tls,
            password: None,
            username: None,
            session_key_fingerprint: None,
            session_key_renewal: Some(Duration::from_secs(25 * 60)),
            max_request_bytes: 0,
            test_key_seed: None,
        }
    }
}

/// Negotiated PLC communication resource limits read from `ObjectRoot / SystemLimits`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommResources {
    pub tags_per_read_max: usize,
    pub tags_per_write_max: usize,
    pub subscriptions_max: i32,
    pub attributes_max: i32,
    pub subscription_memory_max: i32,
}

/// Discovered PLC DataBlock summary returned by `explore_datablocks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataBlockInfo {
    pub relation_id: u32,
    pub block_number: u16,
    pub name: String,
}

/// Underlying async transport channel (either plain COTP DT or pure-Rust TLS over COTP DT).
enum Channel<S> {
    Plain(CotpStream<S>),
    Tls(Box<S7TlsStream<S>>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    async fn send_raw(&mut self, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Plain(cotp) => cotp.send_dt(bytes).await,
            Self::Tls(tls) => tls.send_bytes(bytes).await,
        }
    }

    async fn recv_raw(&mut self) -> Result<Vec<u8>> {
        match self {
            Self::Plain(cotp) => cotp.recv_dt().await,
            Self::Tls(tls) => tls.recv_bytes().await,
        }
    }

    fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    fn peer_certificate_sha256(&self) -> Option<[u8; 32]> {
        match self {
            Self::Tls(tls) => tls.peer_certificate_sha256(),
            Self::Plain(_) => None,
        }
    }
}

struct HandshakeFailure {
    error: S7Error,
    probe_family: Option<String>,
    candidate_rejected: bool,
}

/// Async pure-Rust S7CommPlus V1 / V2 (TLS) / V3 (CSI Non-TLS) client.
pub struct S7CommPlusClient<S = TcpStream> {
    channel: Channel<S>,
    rx_stream: Vec<u8>,
    session_id: u32,
    session_id2: u32,
    protocol_version: u8,
    with_integrity_id: bool,
    seq: u16,
    integrity_read: u32,
    integrity_write: u32,
    io_timeout: Duration,
    max_fragment_payload: usize,
    max_request_bytes: usize,
    resources: CommResources,
    oms_secret: [u8; 32],
    has_oms_secret: bool,
    server_session_version: Option<PValue>,
    protection_level: Option<u32>,
    session_key: Option<SessionKey>,
    session_key_since: Instant,
    session_key_renewal: Option<Duration>,
    test_key_seed: Option<[u8; 24]>,
    renewing: bool,
    pre_legitimized: bool,
    notifications: VecDeque<(u8, Vec<u8>)>,
    next_subscription_rid: u32,
    subscription_change_counter: u8,
    type_info_cache: HashMap<u32, TypeObject>,
    symbol_catalog: Option<SymbolCatalog>,
}

impl S7CommPlusClient<TcpStream> {
    /// Establish an S7CommPlus session over TCP according to `opts.transport_mode`
    /// (`Tls`, `NonTls`, or `Auto` with TLS -> Non-TLS fallback and automatic key probing).
    pub async fn connect(addr: &str, opts: ConnectOptions) -> Result<Self> {
        let host = extract_host_for_sni(addr);
        match opts.transport_mode {
            TransportMode::Tls => Self::connect_tcp_single_mode(addr, &host, opts, true).await,
            TransportMode::NonTls => Self::connect_tcp_nontls_with_probe(addr, &host, opts).await,
            TransportMode::Auto => {
                match Self::connect_tcp_single_mode(addr, &host, opts.clone(), true).await {
                    Ok(client) => Ok(client),
                    Err(tls_err) if is_tls_fallback_eligible(&tls_err) => {
                        info!(
                            addr,
                            tls_error = %tls_err,
                            "S7CommPlus TLS handshake declined; falling back to Non-TLS V3 CSI / V1"
                        );
                        let mut nontls_opts = opts;
                        nontls_opts.transport_mode = TransportMode::NonTls;
                        Self::connect_tcp_nontls_with_probe(addr, &host, nontls_opts).await
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }

    async fn connect_tcp_single_mode(
        addr: &str,
        host: &str,
        opts: ConnectOptions,
        use_tls: bool,
    ) -> Result<Self> {
        let tcp = timeout(opts.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| S7Error::Timeout(opts.connect_timeout.as_millis() as u64))??;
        tcp.set_nodelay(true)?;
        Self::handshake_stream(tcp, host, opts, use_tls)
            .await
            .map_err(|f| f.error)
    }

    async fn connect_tcp_nontls_with_probe(
        addr: &str,
        host: &str,
        opts: ConnectOptions,
    ) -> Result<Self> {
        let tcp = timeout(opts.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| S7Error::Timeout(opts.connect_timeout.as_millis() as u64))??;
        tcp.set_nodelay(true)?;

        let first_err = match Self::handshake_stream(tcp, host, opts.clone(), false).await {
            Ok(client) => return Ok(client),
            Err(f) => f,
        };

        let Some(family) = first_err
            .probe_family
            .filter(|_| opts.session_key_fingerprint.is_none())
        else {
            return Err(first_err.error);
        };

        let mut last_err = first_err.error;
        for candidate in session_key::family_fingerprints(&family) {
            debug!(
                addr,
                family, candidate, "probing bundled V1 SessionKey public key"
            );
            let mut attempt_opts = opts.clone();
            attempt_opts.session_key_fingerprint = Some(candidate.to_owned());
            let tcp = timeout(attempt_opts.connect_timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| S7Error::Timeout(attempt_opts.connect_timeout.as_millis() as u64))??;
            tcp.set_nodelay(true)?;
            match Self::handshake_stream(tcp, host, attempt_opts, false).await {
                Ok(client) => return Ok(client),
                Err(f) if f.candidate_rejected => last_err = f.error,
                Err(f) => return Err(f.error),
            }
        }
        Err(last_err)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> S7CommPlusClient<S> {
    /// Establish an S7CommPlus session over any `AsyncRead + AsyncWrite` stream
    /// (enables zero-network `tokio::io::duplex` mock PLC tests for TLS, V3 CSI, and Plain V1).
    pub async fn connect_with_stream(
        stream: S,
        server_host: &str,
        opts: ConnectOptions,
    ) -> Result<Self> {
        let use_tls = matches!(
            opts.transport_mode,
            TransportMode::Tls | TransportMode::Auto
        );
        Self::handshake_stream(stream, server_host, opts, use_tls)
            .await
            .map_err(|f| f.error)
    }

    async fn handshake_stream(
        stream: S,
        server_host: &str,
        opts: ConnectOptions,
        use_tls: bool,
    ) -> std::result::Result<Self, HandshakeFailure> {
        let fail = |error: S7Error| HandshakeFailure {
            error,
            probe_family: None,
            candidate_rejected: false,
        };

        let mut cotp = CotpStream::new(stream);
        timeout(
            opts.io_timeout,
            cotp.handshake(opts.local_tsap, &opts.remote_tsap),
        )
        .await
        .map_err(|_| fail(S7Error::Timeout(opts.io_timeout.as_millis() as u64)))?
        .map_err(fail)?;

        let mut seq: u16 = 0;
        let (channel, oms_secret, has_oms_secret) = if use_tls {
            // Step 1 (TLS only): Unencrypted V1 InitSslRequest / InitSslResponse.
            // Never sent in NonTls mode (S7-1500 FW V2.9+ drops plain sessions if InitSsl is sent).
            seq = 1;
            let init_req = InitSslRequest::new(seq, ids::OBJECT_NULL_SERVER_SESSION);
            let mut body = BytesMut::with_capacity(32);
            init_req.encode(&mut body);
            for frame in fragment_pdu(init_req.protocol_version, &body, opts.max_fragment_payload) {
                timeout(opts.io_timeout, cotp.send_dt(&frame))
                    .await
                    .map_err(|_| fail(S7Error::Timeout(opts.io_timeout.as_millis() as u64)))?
                    .map_err(fail)?;
            }

            let raw_init_res = timeout(opts.io_timeout, cotp.recv_dt())
                .await
                .map_err(|_| fail(S7Error::Timeout(opts.io_timeout.as_millis() as u64)))?
                .map_err(fail)?;
            let mut reasm = crate::codec::PduReassembler::new();
            let init_pdu = reasm
                .feed_frame(&raw_init_res)
                .map_err(fail)?
                .ok_or_else(|| fail(S7Error::InvalidFrame("incomplete InitSslResponse".into())))?;
            let init_res = InitSslResponse::decode(init_pdu.protocol_version, &init_pdu.payload)
                .map_err(fail)?;
            if init_res.return_value != 0 {
                return Err(fail(S7Error::PlcStatus {
                    operation: "InitSsl",
                    code: init_res.return_value,
                }));
            }

            // Step 2: Upgrade COTP stream to pure-Rust TLS 1.3/1.2 (X25519).
            let tls = timeout(
                opts.io_timeout,
                S7TlsStream::connect(cotp, server_host, &opts.tls_verify),
            )
            .await
            .map_err(|_| fail(S7Error::Timeout(opts.io_timeout.as_millis() as u64)))?
            .map_err(fail)?;

            let oms_opt = tls.export_oms_secret().map_err(fail)?;
            let (oms, has_oms) = match oms_opt {
                Some(s) => (s, true),
                None => ([0u8; 32], false),
            };
            (Channel::Tls(Box::new(tls)), oms, has_oms)
        } else {
            (Channel::Plain(cotp), [0u8; 32], false)
        };

        let mut client = Self {
            channel,
            rx_stream: Vec::with_capacity(4096),
            session_id: 0,
            session_id2: 0,
            protocol_version: if use_tls {
                protocol_version::V2
            } else {
                protocol_version::V1
            },
            with_integrity_id: use_tls,
            seq,
            integrity_read: 0,
            integrity_write: 0,
            io_timeout: opts.io_timeout,
            max_fragment_payload: opts.max_fragment_payload,
            max_request_bytes: opts.max_request_bytes,
            resources: CommResources {
                tags_per_read_max: 20,
                tags_per_write_max: 20,
                ..Default::default()
            },
            oms_secret,
            has_oms_secret,
            server_session_version: None,
            protection_level: None,
            session_key: None,
            session_key_since: Instant::now(),
            session_key_renewal: opts.session_key_renewal,
            test_key_seed: opts.test_key_seed,
            renewing: false,
            pre_legitimized: false,
            notifications: VecDeque::new(),
            next_subscription_rid: 0x7FFF_C001,
            subscription_change_counter: 1,
            type_info_cache: HashMap::new(),
            symbol_catalog: None,
        };

        // Step 3: CreateObject (NullServerSession), always in a V1 frame.
        let create_seq = client.next_seq();
        let create_req = if use_tls {
            CreateObjectRequest::null_server_session(create_seq)
        } else {
            CreateObjectRequest::null_server_session_with_identity(create_seq, "s7commplus")
        };
        let mut create_body = BytesMut::with_capacity(160);
        create_req.encode(&mut create_body);
        client
            .send_pdu_raw(create_req.protocol_version, &create_body)
            .await
            .map_err(fail)?;

        let create_pdu = client.recv_pdu_filtered().await.map_err(fail)?;
        let create_res =
            CreateObjectResponse::decode(create_pdu.protocol_version, &create_pdu.payload)
                .map_err(fail)?;
        if create_res.object_ids.is_empty() {
            return Err(fail(S7Error::PlcStatus {
                operation: "CreateObject(NullServerSession)",
                code: create_res.return_value,
            }));
        }
        let (_, _, create_code) = keyed::decode_return_value(create_res.return_value);
        client.pre_legitimized = create_res.return_value != 0 && create_code == 17;
        if create_res.return_value != 0 && !client.pre_legitimized {
            return Err(fail(S7Error::PlcStatus {
                operation: "CreateObject(NullServerSession)",
                code: create_res.return_value,
            }));
        }

        client.session_id = create_res.object_ids[0];
        client.session_id2 = create_res.object_ids.get(1).copied().unwrap_or(0);

        let server_session_version =
            create_res
                .server_session_version()
                .cloned()
                .ok_or_else(|| {
                    fail(S7Error::Protocol(
                        "missing ServerSessionVersion in CreateObjectResponse".into(),
                    ))
                })?;
        client.server_session_version = Some(server_session_version.clone());

        // Detect whether Non-TLS PLC requires V1 SessionKey (V3 CSI) handshake.
        let pending_session_key = if !use_tls {
            if let Some(challenge) = create_res.challenge() {
                let advertised = create_res.fingerprint().or_else(|| {
                    keyed::names_s7_1500(&server_session_version).then(|| "00".to_string())
                });
                match prepare_session_key(
                    &challenge,
                    advertised.as_deref(),
                    opts.session_key_fingerprint.as_deref(),
                    opts.test_key_seed,
                ) {
                    Ok(pair) => Some(pair),
                    Err(prep_fail) => return Err(prep_fail),
                }
            } else {
                if create_pdu.protocol_version == protocol_version::V2 {
                    return Err(fail(S7Error::Tls(
                        "PLC negotiated protocol V2 which requires TLS".into(),
                    )));
                }
                None
            }
        } else {
            None
        };

        // Step 4: SessionSetup via SetMultiVariables (always V2 frame, no IntegrityId).
        let setup_seq = client.next_seq();
        let setup_req = match &pending_session_key {
            Some((skey, security_key_val)) => {
                let echoed_ver = if skey.family == KeyFamily::Plcsim {
                    strip_paom_from_pvalue(&patch_plcsim_session_version(&server_session_version))
                } else {
                    strip_paom_from_pvalue(&server_session_version)
                };
                SetMultiVariablesRequest {
                    protocol_version: protocol_version::V2,
                    sequence_number: setup_seq,
                    session_id: client.session_id,
                    transport_flags: 0x34,
                    target: SetTarget::ObjectAttributes {
                        in_object_id: client.session_id,
                        attribute_ids: vec![
                            ids::SESSION_SETUP_LEGITIMATION,
                            ids::SERVER_SESSION_VERSION,
                        ],
                    },
                    values: vec![security_key_val.clone(), echoed_ver],
                    qualifier_form: QualifierForm::Fixed,
                    integrity_id: None,
                }
            }
            None => {
                let (echoed_ver, qform) = if use_tls {
                    (server_session_version.clone(), QualifierForm::Vlq)
                } else {
                    (
                        strip_paom_from_pvalue(&server_session_version),
                        QualifierForm::Fixed,
                    )
                };
                SetMultiVariablesRequest::session_setup_with_form(
                    client.session_id,
                    setup_seq,
                    echoed_ver,
                    qform,
                )
            }
        };

        let mut setup_body = BytesMut::with_capacity(384);
        setup_req.encode(&mut setup_body);
        client
            .send_pdu_raw(setup_req.protocol_version, &setup_body)
            .await
            .map_err(|e| HandshakeFailure {
                error: e,
                probe_family: None,
                candidate_rejected: pending_session_key.is_some(),
            })?;

        let setup_pdu = client
            .recv_pdu_filtered()
            .await
            .map_err(|e| HandshakeFailure {
                error: e,
                probe_family: None,
                candidate_rejected: pending_session_key.is_some(),
            })?;
        let setup_res =
            SetMultiVariablesResponse::decode(setup_pdu.protocol_version, &setup_pdu.payload)
                .map_err(|e| HandshakeFailure {
                    error: e,
                    probe_family: None,
                    candidate_rejected: pending_session_key.is_some(),
                })?;
        if setup_res.return_value != 0 {
            return Err(HandshakeFailure {
                error: S7Error::PlcStatus {
                    operation: if pending_session_key.is_some() {
                        "SetMultiVariables(SessionSetup/SecurityKey)"
                    } else {
                        "SetMultiVariables(SessionSetup)"
                    },
                    code: setup_res.return_value,
                },
                probe_family: None,
                candidate_rejected: pending_session_key.is_some(),
            });
        }

        // Activate V3 CSI SessionKey framing if negotiated.
        if let Some((skey, _)) = pending_session_key {
            let family = skey.family;
            info!(
                session_id = format_args!("0x{:08X}", client.session_id),
                fingerprint = %skey.fingerprint,
                ?family,
                "S7CommPlus V3 non-TLS CSI SessionKey established"
            );
            client.session_key = Some(skey);
            client.session_key_since = Instant::now();
            client.protocol_version = protocol_version::V3;
            client.with_integrity_id = true;
            client.integrity_read = 0;
            client.integrity_write = 0;

            client
                .post_session_key_init(opts.password.as_deref().unwrap_or(""))
                .await
                .map_err(fail)?;

            // Verify protection level (also proves our first sealed V3 HMAC reply verifies).
            match client.read_protection_level().await {
                Ok(lvl) => client.protection_level = Some(lvl),
                Err(e @ (S7Error::Integrity(_) | S7Error::Io(_) | S7Error::Timeout(_))) => {
                    return Err(fail(e));
                }
                Err(_) => {}
            }
        } else if use_tls {
            info!(
                session_id = format_args!("0x{:08X}", client.session_id),
                session_id2 = format_args!("0x{:08X}", client.session_id2),
                "S7CommPlus TLS session established"
            );
            client.protocol_version = protocol_version::V2;
            client.with_integrity_id = true;
            client.integrity_read = 0;
            client.integrity_write = 0;

            // Optional password / UMAC authentication over TLS
            if let Some(password) = opts.password.as_deref().filter(|p| !p.is_empty()) {
                client.protection_level = client.read_protection_level().await.ok();
                client
                    .authenticate(password, opts.username.as_deref().unwrap_or(""))
                    .await
                    .map_err(fail)?;
            }
        } else {
            info!(
                session_id = format_args!("0x{:08X}", client.session_id),
                "S7CommPlus Plain V1 non-TLS session established"
            );
            client.protocol_version = protocol_version::V1;
            client.with_integrity_id = false;
        }

        // Step 5: Negotiate PLC SystemLimits (fall back gracefully to 20 if PLC does not expose it).
        if let Err(e) = client.read_system_limits().await {
            debug!(error = %e, "SystemLimits read failed; keeping safe default limits (20)");
        }

        Ok(client)
    }

    pub fn session_id(&self) -> u32 {
        self.session_id
    }

    pub fn session_id2(&self) -> u32 {
        self.session_id2
    }

    pub fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    pub fn active_security_mode(&self) -> ActiveSecurityMode {
        if let Some(sk) = &self.session_key {
            ActiveSecurityMode::V3SessionKey {
                family: sk.family,
                fingerprint: sk.fingerprint.clone(),
            }
        } else if self.channel.is_tls() {
            ActiveSecurityMode::TlsV2
        } else {
            ActiveSecurityMode::PlainV1
        }
    }

    pub fn peer_certificate_sha256(&self) -> Option<[u8; 32]> {
        self.channel.peer_certificate_sha256()
    }

    pub fn protection_level(&self) -> Option<u32> {
        self.protection_level
    }

    pub fn resources(&self) -> &CommResources {
        &self.resources
    }

    pub fn oms_secret(&self) -> &[u8; 32] {
        &self.oms_secret
    }

    pub fn symbol_catalog(&self) -> Option<&SymbolCatalog> {
        self.symbol_catalog.as_ref()
    }

    /// Pop the next buffered raw asynchronous notification (`opcode::NOTIFICATION = 0x33`), if any.
    pub fn take_notification(&mut self) -> Option<Vec<u8>> {
        self.notifications.pop_front().map(|(_, payload)| payload)
    }

    /// Decode and pop the next buffered [`NotificationPdu`] without performing network I/O.
    pub fn try_recv_notification(&mut self) -> Result<Option<NotificationPdu>> {
        match self.notifications.pop_front() {
            Some((proto_ver, payload)) => Ok(Some(NotificationPdu::decode(proto_ver, &payload)?)),
            None => Ok(None),
        }
    }

    /// Await the next native S7CommPlus push notification (`opcode::NOTIFICATION = 0x33`).
    ///
    /// First drains any notifications buffered during interleaved request/response RPCs,
    /// then waits indefinitely on the underlying transport without firing `io_timeout`.
    ///
    /// **Cancel-safe**: safe to drive inside `tokio::select!` alongside concurrent RPCs.
    pub async fn recv_notification(&mut self) -> Result<NotificationPdu> {
        if let Some((proto_ver, payload)) = self.notifications.pop_front() {
            return NotificationPdu::decode(proto_ver, &payload);
        }
        loop {
            let pdu = self.recv_pdu_filtered_unbounded().await?;
            match pdu.payload.first().copied() {
                Some(opcode::NOTIFICATION) => {
                    return NotificationPdu::decode(pdu.protocol_version, &pdu.payload);
                }
                Some(other_op) => {
                    debug!(
                        opcode = format_args!("0x{other_op:02X}"),
                        len = pdu.payload.len(),
                        "ignoring non-notification PDU while awaiting subscription push"
                    );
                }
                None => {}
            }
        }
    }

    /// Await the next native S7CommPlus push notification up to `wait`.
    ///
    /// Returns `Ok(None)` if no notification arrives before `wait` elapses.
    /// **Cancel-safe**: partial TCP/TLS reads are preserved across timeout cancellation.
    pub async fn recv_notification_timeout(
        &mut self,
        wait: Duration,
    ) -> Result<Option<NotificationPdu>> {
        if let Some((proto_ver, payload)) = self.notifications.pop_front() {
            return Ok(Some(NotificationPdu::decode(proto_ver, &payload)?));
        }
        match timeout(wait, self.recv_notification()).await {
            Ok(res) => res.map(Some),
            Err(_) => Ok(None),
        }
    }

    /// Data request `QualifierForm`: `Fixed` on plain V1, `Vlq` on TLS V2 and V1 SessionKey V3.
    pub fn data_qualifier_form(&self) -> QualifierForm {
        if self.protocol_version == protocol_version::V1 && self.session_key.is_none() {
            QualifierForm::Fixed
        } else {
            QualifierForm::Vlq
        }
    }

    fn next_seq(&mut self) -> u16 {
        self.seq = if self.seq == u16::MAX {
            1
        } else {
            self.seq + 1
        };
        self.seq
    }

    fn next_integrity_id(&mut self, fc: u16) -> Option<u32> {
        if !self.with_integrity_id {
            return None;
        }
        let is_write = matches!(
            fc,
            function_code::SET_MULTI_VARIABLES
                | function_code::SET_VARIABLE
                | function_code::SET_VAR_SUB_STREAMED
                | function_code::DELETE_OBJECT
                | function_code::CREATE_OBJECT
        );
        if self.session_key.is_some() {
            // V1 SessionKey counters are 0-based pre-incremented (matching s7commplus-rust).
            let current = if is_write {
                let c = self.integrity_write;
                self.integrity_write = self.integrity_write.wrapping_add(1);
                c
            } else {
                let c = self.integrity_read;
                self.integrity_read = self.integrity_read.wrapping_add(1);
                c
            };
            Some(current)
        } else if is_write {
            self.integrity_write = self.integrity_write.wrapping_add(1);
            Some(self.integrity_write)
        } else {
            self.integrity_read = self.integrity_read.wrapping_add(1);
            Some(self.integrity_read)
        }
    }

    async fn maybe_renew_session_key(&mut self) -> Result<()> {
        if let (Some(sk), Some(interval)) = (&self.session_key, self.session_key_renewal) {
            if !self.renewing
                && keyed::renews_session_key(sk.family)
                && self.session_key_since.elapsed() >= interval
            {
                self.renew_session_key().await?;
            }
        }
        Ok(())
    }

    /// Send an unsealed PDU fragmented at `max_fragment_payload` (used for pre-key handshake & TLS/Plain V1).
    async fn send_pdu_raw(&mut self, proto_version: u8, body: &[u8]) -> Result<()> {
        let frames = fragment_pdu(proto_version, body, self.max_fragment_payload);
        let fut = async {
            for frame in frames {
                self.channel.send_raw(&frame).await?;
            }
            Ok::<_, S7Error>(())
        };
        timeout(self.io_timeout, fut)
            .await
            .map_err(|_| S7Error::Timeout(self.io_timeout.as_millis() as u64))?
    }

    /// Send a session PDU: wraps in sealed V3 HMAC-SHA256 when a SessionKey is active,
    /// otherwise sends using `proto_version` directly over TLS or plain COTP.
    async fn send_session_pdu(&mut self, proto_version: u8, body: &[u8]) -> Result<()> {
        if let Some(sk) = &self.session_key {
            let key = sk.key;
            let frame = seal_v3_frame(&key, body);
            timeout(self.io_timeout, self.channel.send_raw(&frame))
                .await
                .map_err(|_| S7Error::Timeout(self.io_timeout.as_millis() as u64))?
        } else {
            self.send_pdu_raw(proto_version, body).await
        }
    }

    /// Receive one complete assembled PDU from `rx_stream`, verifying V3 HMAC fragments when
    /// a SessionKey is active and consuming non-fatal `SystemEvent` (`0xFE`) frames.
    async fn recv_pdu_filtered(&mut self) -> Result<AssembledPdu> {
        self.recv_pdu_filtered_inner(true).await
    }

    /// Unbounded (no `io_timeout`) variant of `recv_pdu_filtered` for idle notification listening.
    async fn recv_pdu_filtered_unbounded(&mut self) -> Result<AssembledPdu> {
        self.recv_pdu_filtered_inner(false).await
    }

    async fn recv_pdu_filtered_inner(&mut self, bounded: bool) -> Result<AssembledPdu> {
        let mut system_events = 0usize;
        loop {
            let pdu = if bounded {
                self.recv_pdu_raw().await?
            } else {
                self.recv_pdu_raw_unbounded().await?
            };
            if pdu.protocol_version == protocol_version::SYSTEM_EVENT {
                system_events += 1;
                if system_events > MAX_SYSTEM_EVENTS {
                    return Err(S7Error::FatalSystemEvent(
                        "exceeded maximum consecutive SystemEvent frames".into(),
                    ));
                }
                if !system_event_is_skippable(&pdu.payload) {
                    let ev = SystemEvent::decode(&pdu.payload)?;
                    return Err(S7Error::FatalSystemEvent(format!("{ev:?}")));
                }
                debug!("skipping non-fatal S7CommPlus SystemEvent");
                continue;
            }

            if let Some(sk) = &self.session_key {
                if pdu.protocol_version != protocol_version::V3 {
                    return Err(S7Error::Integrity(format!(
                        "V3 SessionKey session received unsealed V{} frame",
                        pdu.protocol_version
                    )));
                }
                let mut verifier = FragmentVerifier::new(&sk.key);
                let mut opened = Vec::with_capacity(pdu.payload.len());
                let mut offset = 0usize;
                for &frag_len in &pdu.fragments {
                    let part = verifier
                        .open(&pdu.payload[offset..offset + frag_len])
                        .map_err(|e| S7Error::Integrity(e.0.to_string()))?;
                    opened.extend_from_slice(part);
                    offset += frag_len;
                }
                return Ok(AssembledPdu {
                    protocol_version: pdu.protocol_version,
                    payload: opened,
                    fragments: pdu.fragments,
                });
            }

            if pdu.protocol_version == protocol_version::V3 {
                let stripped = strip_unverified_v3_envelope(pdu.protocol_version, &pdu.payload)?;
                return Ok(AssembledPdu {
                    protocol_version: pdu.protocol_version,
                    payload: stripped.to_vec(),
                    fragments: pdu.fragments,
                });
            }

            return Ok(pdu);
        }
    }

    async fn recv_pdu_raw_unbounded(&mut self) -> Result<AssembledPdu> {
        loop {
            match assemble_from_stream(&self.rx_stream)? {
                StreamAssembly::Complete { pdu, consumed } => {
                    self.rx_stream.drain(..consumed);
                    return Ok(pdu);
                }
                StreamAssembly::Incomplete => {
                    if self.rx_stream.len() > MAX_MESSAGE_BYTES {
                        return Err(S7Error::Protocol(
                            "S7CommPlus reply exceeded 16 MiB limit".into(),
                        ));
                    }
                    let chunk = self.channel.recv_raw().await?;
                    self.rx_stream.extend_from_slice(&chunk);
                }
            }
        }
    }

    async fn recv_pdu_raw(&mut self) -> Result<AssembledPdu> {
        timeout(self.io_timeout, self.recv_pdu_raw_unbounded())
            .await
            .map_err(|_| S7Error::Timeout(self.io_timeout.as_millis() as u64))?
    }

    /// Receive the response matching `(expected_fc, expected_seq)`, buffering interleaved
    /// `0x33` notifications and discarding stale replies (modular 16-bit sequence distance).
    async fn recv_response_for(
        &mut self,
        expected_fc: u16,
        expected_seq: u16,
    ) -> Result<AssembledPdu> {
        let mut stale_count = 0usize;
        loop {
            let mut pdu = self.recv_pdu_filtered().await?;
            let Some(&op) = pdu.payload.first() else {
                return Err(S7Error::InvalidFrame(
                    "empty S7CommPlus response payload".into(),
                ));
            };
            if op == opcode::NOTIFICATION {
                if self.notifications.len() >= 4096 {
                    self.notifications.pop_front();
                }
                self.notifications
                    .push_back((pdu.protocol_version, pdu.payload));
                continue;
            }
            if !matches!(op, opcode::RESPONSE | opcode::RESPONSE2) || pdu.payload.len() < 10 {
                return Err(S7Error::InvalidFrame(format!(
                    "unexpected response opcode=0x{op:02X} len={}",
                    pdu.payload.len()
                )));
            }
            let fc = u16::from_be_bytes([pdu.payload[3], pdu.payload[4]]);
            let seq = u16::from_be_bytes([pdu.payload[7], pdu.payload[8]]);
            if seq != expected_seq {
                let behind = expected_seq.wrapping_sub(seq);
                if behind > 0 && behind < 0x8000 && stale_count < MAX_STALE_REPLIES {
                    stale_count += 1;
                    debug!(
                        expected_seq,
                        got_seq = seq,
                        "skipping stale S7CommPlus reply"
                    );
                    continue;
                }
                return Err(S7Error::SequenceMismatch {
                    expected: expected_seq,
                    got: seq,
                });
            }

            // On V1 SessionKey sessions, normalize replies whose IntegrityId leads the body
            // so standard PDU decoders always see `return_value` immediately at byte 10.
            if let Some(sk) = &self.session_key {
                if !keyed::id_follows_body(sk.family, fc) && pdu.payload.len() > 11 {
                    let body_after = strip_leading_integrity_id(sk.family, fc, &pdu.payload[10..]);
                    let mut normalized = Vec::with_capacity(10 + body_after.len());
                    normalized.extend_from_slice(&pdu.payload[..10]);
                    normalized.extend_from_slice(body_after);
                    pdu.payload = normalized;
                }
            }

            if fc == function_code::ERROR {
                let rv = if pdu.payload.len() > 10 {
                    Reader::new(&pdu.payload[10..]).read_u64_vlq().unwrap_or(0)
                } else {
                    0
                };
                return Err(S7Error::PlcStatus {
                    operation: "S7CommPlus generic error",
                    code: rv,
                });
            }
            if fc != expected_fc {
                return Err(S7Error::UnexpectedResponse {
                    expected_op: opcode::RESPONSE,
                    expected_fc,
                    got_op: op,
                    got_fc: fc,
                });
            }
            return Ok(pdu);
        }
    }

    /// Post-SessionKey S7-1500 activation, optional V1 password legitimation, and S7-1200 counter step.
    async fn post_session_key_init(&mut self, password: &str) -> Result<()> {
        let family = self
            .session_key
            .as_ref()
            .map(|s| s.family)
            .ok_or_else(|| S7Error::Protocol("missing SessionKey".into()))?;

        if keyed::sends_activation(family) {
            let seq = self.next_seq();
            let iid = self.next_integrity_id(function_code::SET_VARIABLE);
            let req = SetVariableRequest::session_activation(self.session_id, seq, iid);
            let mut body = BytesMut::with_capacity(64);
            req.encode(&mut body);
            self.send_session_pdu(req.protocol_version, &body).await?;
            match self
                .recv_response_for(function_code::SET_VARIABLE, seq)
                .await
            {
                Ok(_) | Err(S7Error::PlcStatus { .. }) => {}
                Err(e) => return Err(e),
            }
            // S7-1500 expects next write IntegrityId to follow activation's key qualifier (`seq + 1`).
            self.integrity_write = u32::from(seq).wrapping_add(1);
        }

        let legitimate = !password.is_empty() && !self.pre_legitimized;
        if legitimate {
            self.legitimate_v1(password).await?;
        }

        if family == KeyFamily::S71200 {
            self.integrity_read = self.integrity_read.wrapping_add(1);
            if !legitimate {
                self.integrity_write = self.integrity_write.wrapping_add(1);
            }
        }
        Ok(())
    }

    /// V1 SessionKey password legitimation (`GetVarSubstreamed(303)` + `SetVarSubstreamed(1846)`).
    async fn legitimate_v1(&mut self, password: &str) -> Result<()> {
        let sk = self
            .session_key
            .clone()
            .ok_or_else(|| S7Error::Protocol("not a V1 SessionKey session".into()))?;

        let seq = self.next_seq();
        let iid = self.next_integrity_id(function_code::GET_VAR_SUB_STREAMED);
        let challenge_req = if sk.family == KeyFamily::S71200 {
            GetVarSubstreamedRequest::s7_1200_challenge_read(
                self.session_id,
                seq,
                ids::SERVER_SESSION_REQUEST as u16,
                iid,
            )
        } else {
            GetVarSubstreamedRequest::with_mode(
                self.protocol_version,
                self.session_id,
                seq,
                self.session_id,
                ids::SERVER_SESSION_REQUEST as u16,
                iid,
            )
        };
        let mut req_body = BytesMut::with_capacity(64);
        challenge_req.encode(&mut req_body);
        self.send_session_pdu(challenge_req.protocol_version, &req_body)
            .await?;
        let pdu = self
            .recv_response_for(function_code::GET_VAR_SUB_STREAMED, seq)
            .await?;
        let res = GetVarSubstreamedResponse::decode(pdu.protocol_version, &pdu.payload)?;
        if res.return_value != 0 {
            return Err(S7Error::PlcStatus {
                operation: "V1LegitimationChallenge",
                code: res.return_value,
            });
        }
        let challenge = extract_challenge_bytes(&res.value)?;
        if challenge.len() != 20 {
            return Err(S7Error::Protocol(format!(
                "expected 20-byte V1 legitimation challenge, got {}",
                challenge.len()
            )));
        }

        let blob = loop {
            let built = if sk.family == KeyFamily::Plcsim {
                session_key::plcsim::legitimation_blob(
                    &sk.public_key,
                    &challenge,
                    &sk.key,
                    password,
                    &PlcsimLegitimationDraws::random(),
                )
            } else {
                session_key::legitimation_blob(
                    sk.family,
                    &sk.public_key,
                    &challenge,
                    &sk.key,
                    password,
                    &LegitimationDraws::random(),
                )
            };
            match built {
                Ok(b) => break b,
                Err(BlobError::Infinity) => continue,
                Err(e) => {
                    return Err(S7Error::Protocol(format!(
                        "failed to build V1 legitimation blob: {e:?}"
                    )));
                }
            }
        };

        let seq2 = self.next_seq();
        let iid2 = self.next_integrity_id(function_code::SET_VAR_SUB_STREAMED);
        let write_req =
            SetVarSubstreamedRequest::v1_legitimation(self.session_id, seq2, blob, iid2);
        let mut wbody = BytesMut::with_capacity(340);
        write_req.encode(&mut wbody);
        self.send_session_pdu(write_req.protocol_version, &wbody)
            .await?;

        // Read raw reply before stripping so both raw & stripped readings can be checked.
        let raw_pdu = self.recv_pdu_filtered().await?;
        if raw_pdu.payload.len() < 10 {
            return Err(S7Error::InvalidFrame(
                "V1 legitimation reply too short".into(),
            ));
        }
        let raw_after = &raw_pdu.payload[10..];
        let stripped =
            strip_leading_integrity_id(sk.family, function_code::SET_VAR_SUB_STREAMED, raw_after);
        match classify_v1_legitimation_outcome(raw_after, stripped) {
            LegitimationOutcome::Accepted => Ok(()),
            LegitimationOutcome::WrongPassword(v) => Err(S7Error::Authentication(format!(
                "PLC refused V1 password (status 0x{v:016X})"
            ))),
            LegitimationOutcome::Refused(v) => Err(S7Error::PlcStatus {
                operation: "V1Legitimation",
                code: v,
            }),
        }
    }

    /// Renew the active V1 SessionKey (TIA Portal renews every 25–30 minutes).
    pub async fn renew_session_key(&mut self) -> Result<()> {
        let Some(current) = self.session_key.clone() else {
            return Err(S7Error::Argument("not a V1 SessionKey session".into()));
        };
        if !keyed::renews_session_key(current.family) {
            return Err(S7Error::Argument(
                "S7-PLCSIM (family 03) does not support SessionKey renewal".into(),
            ));
        }

        self.renewing = true;
        let result = self.renew_session_key_inner(&current).await;
        self.renewing = false;
        if result.is_err() {
            self.session_key_renewal = None;
        }
        result
    }

    async fn renew_session_key_inner(&mut self, current: &SessionKey) -> Result<()> {
        let ch_res = self
            .get_var_substreamed_internal(self.session_id, ids::SERVER_SESSION_REQUEST as u16)
            .await?;
        if ch_res.return_value != 0 {
            return Err(S7Error::PlcStatus {
                operation: "SessionKeyRenewalChallenge",
                code: ch_res.return_value,
            });
        }
        let challenge = extract_challenge_bytes(&ch_res.value)?;
        if challenge.len() != 20 {
            return Err(S7Error::Protocol(format!(
                "expected 20-byte renewal challenge, got {}",
                challenge.len()
            )));
        }

        let (new_key, sk_val) = build_security_key_pair(
            current.family,
            &current.public_key,
            &challenge,
            self.test_key_seed,
        )?;
        let seq = self.next_seq();
        let iid = self.next_integrity_id(function_code::SET_VARIABLE);
        let req = SetVariableRequest::new(
            self.protocol_version,
            self.session_id,
            seq,
            self.session_id,
            ids::SESSION_SETUP_LEGITIMATION,
            sk_val,
            iid,
        );
        let mut body = BytesMut::with_capacity(280);
        req.encode(&mut body);
        self.send_session_pdu(req.protocol_version, &body).await?;
        let pdu = self
            .recv_response_for(function_code::SET_VARIABLE, seq)
            .await?;
        let res = SetVariableResponse::decode(pdu.protocol_version, &pdu.payload)?;
        if (res.return_value & 0x8000) != 0 {
            return Err(S7Error::PlcStatus {
                operation: "SessionKeyRenewal",
                code: res.return_value,
            });
        }
        if let Some(installed) = &mut self.session_key {
            installed.key = new_key;
        }
        self.session_key_since = Instant::now();
        debug!("S7CommPlus V3 SessionKey renewed successfully");
        Ok(())
    }

    /// Read the PLC's effective protection level (`0` = NoProtection .. `4` = NoAccess).
    pub async fn read_protection_level(&mut self) -> Result<u32> {
        let res = self
            .get_var_substreamed(self.session_id, ids::EFFECTIVE_PROTECTION_LEVEL as u16)
            .await?;
        if res.return_value != 0 {
            return Err(S7Error::PlcStatus {
                operation: "ReadProtectionLevel",
                code: res.return_value,
            });
        }
        let level = res.value.as_udint().ok_or_else(|| {
            S7Error::Protocol(format!(
                "expected UDInt protection level, got {:?}",
                res.value
            ))
        })?;
        self.protection_level = Some(level);
        Ok(level)
    }

    /// Authenticate the session with a password (and optional UMAC username on TLS 1.3 FW >= 3.1).
    pub async fn authenticate(&mut self, password: &str, username: &str) -> Result<()> {
        if self.session_key.is_some() {
            if !username.is_empty() {
                return Err(S7Error::Argument(
                    "V1 SessionKey legitimation does not support UMAC usernames".into(),
                ));
            }
            self.legitimate_v1(password).await?;
            self.protection_level = self.read_protection_level().await.ok();
            return Ok(());
        }
        if !self.channel.is_tls() {
            return Err(S7Error::Tls(
                "password/UMAC legitimation requires TLS or V1 SessionKey".into(),
            ));
        }

        let level_before = match self.protection_level {
            Some(l) => l,
            None => self.read_protection_level().await?,
        };
        if level_before <= access_level::FULL_ACCESS || password.is_empty() {
            return Ok(());
        }

        let mode = self
            .server_session_version
            .as_ref()
            .and_then(legitimation::mode_of_session_version)
            .ok_or_else(|| {
                S7Error::Protocol(
                    "PLC firmware string did not match any supported TLS legitimation mode".into(),
                )
            })?;

        if !username.is_empty() && mode == LegitimationMode::Legacy {
            return Err(S7Error::Argument(
                "PLC firmware only supports Legacy password legitimation (no username)".into(),
            ));
        }

        let ch_res = self
            .get_var_substreamed(self.session_id, ids::SERVER_SESSION_REQUEST as u16)
            .await?;
        if ch_res.return_value != 0 {
            return Err(S7Error::PlcStatus {
                operation: "TlsLegitimationChallenge",
                code: ch_res.return_value,
            });
        }
        let challenge = extract_challenge_bytes(&ch_res.value)?;

        let (addr_id, payload_val) = match mode {
            LegitimationMode::Legacy => {
                if challenge.len() != 20 {
                    return Err(S7Error::Protocol(format!(
                        "expected 20-byte legacy challenge, got {}",
                        challenge.len()
                    )));
                }
                let resp = legitimation::legacy_response(password, &challenge);
                (
                    ids::SERVER_SESSION_RESPONSE,
                    PValue::USIntArray {
                        flags: datatype_flags::ARRAY,
                        values: resp,
                    },
                )
            }
            LegitimationMode::New => {
                if !self.has_oms_secret {
                    return Err(S7Error::Tls(
                        "TLS 1.3 New Legitimation requires EXPERIMENTAL_OMS secret".into(),
                    ));
                }
                if challenge.len() < 16 {
                    return Err(S7Error::Protocol(format!(
                        "expected >=16-byte new legitimation challenge, got {}",
                        challenge.len()
                    )));
                }
                let resp =
                    legitimation::new_response(password, username, &challenge, &self.oms_secret);
                // PLC rolls the OMS secret after every attempt.
                self.oms_secret = legitimation::sha256(&self.oms_secret);
                (
                    ids::LEGITIMATE,
                    PValue::Blob(BlobValue {
                        root_id: 0,
                        has_blob_type: false,
                        blob_type: 0,
                        data: resp,
                    }),
                )
            }
        };

        let seq = self.next_seq();
        let iid = self.next_integrity_id(function_code::SET_VARIABLE);
        let req = SetVariableRequest::new(
            self.protocol_version,
            self.session_id,
            seq,
            self.session_id,
            addr_id,
            payload_val,
            iid,
        );
        let mut body = BytesMut::with_capacity(192);
        req.encode(&mut body);
        self.send_session_pdu(req.protocol_version, &body).await?;
        let pdu = self
            .recv_response_for(function_code::SET_VARIABLE, seq)
            .await?;
        let res = SetVariableResponse::decode(pdu.protocol_version, &pdu.payload)?;
        if legitimation::credentials_refused(res.return_value) {
            return Err(S7Error::Authentication(format!(
                "PLC refused credentials (status 0x{:016X})",
                res.return_value
            )));
        }
        if res.return_value != 0 && (res.return_value & 0x8000_0000_0000_0000) != 0 {
            return Err(S7Error::PlcStatus {
                operation: "TlsLegitimation",
                code: res.return_value,
            });
        }

        let level_after = self.read_protection_level().await?;
        if level_after >= level_before {
            return Err(S7Error::Authentication(format!(
                "protection level unchanged at {level_after}: credentials rejected"
            )));
        }
        Ok(())
    }

    /// Query `ObjectRoot / SystemLimits` to configure max tags per read/write PDU.
    pub async fn read_system_limits(&mut self) -> Result<CommResources> {
        let addrs = vec![
            ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![1000]),
            ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![1001]),
            ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![0]),
            ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![1]),
            ItemAddress::new(ids::OBJECT_ROOT, ids::SYSTEM_LIMITS, vec![2]),
        ];
        let (values, _errors) = self.read_multi(&addrs).await?;
        if let Some(Some(v)) = values.first() {
            if let Some(n) = v.as_dint() {
                if n > 0 {
                    self.resources.tags_per_read_max = n as usize;
                }
            }
        }
        if let Some(Some(v)) = values.get(1) {
            if let Some(n) = v.as_dint() {
                if n > 0 {
                    self.resources.tags_per_write_max = n as usize;
                }
            }
        }
        if let Some(Some(v)) = values.get(2) {
            self.resources.subscriptions_max = v.as_dint().unwrap_or(0);
        }
        if let Some(Some(v)) = values.get(3) {
            self.resources.attributes_max = v.as_dint().unwrap_or(0);
        }
        if let Some(Some(v)) = values.get(4) {
            self.resources.subscription_memory_max = v.as_dint().unwrap_or(0);
        }
        Ok(self.resources.clone())
    }

    /// Read a substreamed attribute (e.g. `ids::EFFECTIVE_PROTECTION_LEVEL` on `session_id`).
    pub async fn get_var_substreamed(
        &mut self,
        in_object_id: u32,
        address: u16,
    ) -> Result<GetVarSubstreamedResponse> {
        self.maybe_renew_session_key().await?;
        self.get_var_substreamed_internal(in_object_id, address)
            .await
    }

    async fn get_var_substreamed_internal(
        &mut self,
        in_object_id: u32,
        address: u16,
    ) -> Result<GetVarSubstreamedResponse> {
        let seq = self.next_seq();
        let iid = self.next_integrity_id(function_code::GET_VAR_SUB_STREAMED);
        let req = GetVarSubstreamedRequest::with_mode(
            self.protocol_version,
            self.session_id,
            seq,
            in_object_id,
            address,
            iid,
        );
        let mut body = BytesMut::with_capacity(64);
        req.encode(&mut body);
        self.send_session_pdu(req.protocol_version, &body).await?;
        let pdu = self
            .recv_response_for(function_code::GET_VAR_SUB_STREAMED, seq)
            .await?;
        GetVarSubstreamedResponse::decode(pdu.protocol_version, &pdu.payload)
    }

    /// Read the PLC system clock (`NATIVE_OBJECTS_THE_SYSTEM_TIME_RID = 50`, attr `2421`), returning Unix nanoseconds.
    pub async fn read_plc_clock(&mut self) -> Result<u64> {
        let res = self
            .get_var_substreamed(
                ids::NATIVE_OBJECTS_THE_SYSTEM_TIME_RID,
                ids::SYSTEM_TIME_CURRENT as u16,
            )
            .await?;
        if res.return_value != 0 {
            return Err(S7Error::PlcStatus {
                operation: "ReadPlcClock",
                code: res.return_value,
            });
        }
        match res.value {
            PValue::Timestamp(ns) => Ok(ns),
            other => Err(S7Error::Protocol(format!(
                "expected Timestamp from PLC clock, got {other:?}"
            ))),
        }
    }

    /// Read CPU operating state (`NATIVE_OBJECTS_THE_CPU_EXEC_UNIT_RID = 52`, attr `0x0877`).
    /// Standard values: `4` = STOP, `8` = RUN.
    pub async fn get_cpu_state(&mut self) -> Result<i32> {
        let resp = self
            .explore(
                ids::NATIVE_OBJECTS_THE_CPU_EXEC_UNIT_RID,
                vec![ids::CPU_OPERATING_STATE],
            )
            .await?;
        for obj in &resp.objects {
            if let Some(v) = obj
                .get_attribute(ids::CPU_OPERATING_STATE)
                .and_then(PValue::as_i128)
            {
                return Ok(v as i32);
            }
        }
        Err(S7Error::Protocol(
            "CPU operating state attribute (0x0877) absent in ExploreResponse".into(),
        ))
    }

    /// Explore a PLC object subtree (e.g. `ids::NATIVE_OBJECTS_THE_PLC_PROGRAM_RID` or
    /// `ids::OBJECT_OMS_TYPE_INFO_CONTAINER`).
    pub async fn explore(
        &mut self,
        explore_id: u32,
        address_list: Vec<u32>,
    ) -> Result<ExploreResponse> {
        self.explore_with_request(ExploreRequest::with_mode(
            self.protocol_version,
            self.session_id,
            0,
            explore_id,
            address_list,
            None,
        ))
        .await
    }

    async fn explore_with_request(&mut self, mut req: ExploreRequest) -> Result<ExploreResponse> {
        self.maybe_renew_session_key().await?;
        let seq = self.next_seq();
        req.sequence_number = seq;
        req.session_id = self.session_id;
        req.protocol_version = self.protocol_version;
        req.integrity_id = self.next_integrity_id(function_code::EXPLORE);
        let mut body = BytesMut::with_capacity(96);
        req.encode(&mut body);
        self.send_session_pdu(req.protocol_version, &body).await?;
        let pdu = self.recv_response_for(function_code::EXPLORE, seq).await?;
        ExploreResponse::decode(pdu.protocol_version, &pdu.payload, self.with_integrity_id)
    }

    /// Discover all DataBlocks in the PLC program (`RID = 3`).
    pub async fn explore_datablocks(&mut self) -> Result<Vec<DataBlockInfo>> {
        let resp = self
            .explore(
                ids::NATIVE_OBJECTS_THE_PLC_PROGRAM_RID,
                vec![
                    ids::OBJECT_VARIABLE_TYPE_NAME,
                    ids::BLOCK_NUMBER,
                    ids::AS_OBJECT_ES_COMMENT,
                ],
            )
            .await?;
        Ok(extract_datablocks_from_explore(&resp))
    }

    /// Discover DataBlocks using a server-side `InstanceOf(DB_CLASS_RID)` filter (lower wire traffic on large PLCs).
    pub async fn explore_datablocks_filtered(&mut self) -> Result<Vec<DataBlockInfo>> {
        let req = ExploreRequest::with_mode(
            self.protocol_version,
            self.session_id,
            0,
            ids::NATIVE_OBJECTS_THE_PLC_PROGRAM_RID,
            vec![ids::OBJECT_VARIABLE_TYPE_NAME, ids::BLOCK_NUMBER],
            None,
        )
        .with_instance_of_filter(ids::DB_CLASS_RID);
        let resp = self.explore_with_request(req).await?;
        Ok(extract_datablocks_from_explore(&resp))
    }

    /// Resolve a DataBlock's `TypeInfo` RID by reading `LID = [1]` via `GetMultiVariables`.
    /// Returns `Ok(None)` for load-memory-only DBs that have no runtime TypeInfo.
    pub async fn resolve_datablock_type_info(
        &mut self,
        db_relation_id: u32,
    ) -> Result<Option<u32>> {
        let addr = ItemAddress::symbolic(db_relation_id, vec![1]);
        let (vals, errs) = self.read_multi(&[addr]).await?;
        if errs.first().copied().unwrap_or(u64::MAX) != 0 {
            return Ok(None);
        }
        match vals.first().and_then(|v| v.as_ref()) {
            Some(PValue::Rid(rid)) if *rid != 0 => Ok(Some(*rid)),
            Some(val) => {
                let raw = val.raw_bytes();
                if raw.len() >= 4 {
                    let rid = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    Ok((rid != 0).then_some(rid))
                } else {
                    Ok(None)
                }
            }
            None => Ok(None),
        }
    }

    /// Lazily fetch and cache a single `TypeObject` by its `TypeInfo` RID (`Explore(ti_rid)`).
    pub async fn explore_type_info(&mut self, ti_rid: u32) -> Result<Option<TypeObject>> {
        if let Some(cached) = self.type_info_cache.get(&ti_rid) {
            return Ok(Some(cached.clone()));
        }
        let resp = self.explore(ti_rid, Vec::new()).await?;
        let mut collected = Vec::new();
        collect_type_objects(&resp.objects, &mut collected);
        for obj in collected {
            self.type_info_cache.insert(obj.relation_id, obj);
        }
        Ok(self.type_info_cache.get(&ti_rid).cloned())
    }

    /// Fetch the entire PLC `OBJECT_OMS_TYPE_INFO_CONTAINER (537)` and populate `type_info_cache`.
    pub async fn explore_all_type_info(&mut self) -> Result<Vec<TypeObject>> {
        let resp = self
            .explore(ids::OBJECT_OMS_TYPE_INFO_CONTAINER, Vec::new())
            .await?;
        let mut collected = Vec::new();
        collect_type_objects(&resp.objects, &mut collected);
        for obj in &collected {
            self.type_info_cache.insert(obj.relation_id, obj.clone());
        }
        Ok(collected)
    }

    /// Perform a full online global symbolic browse across all accessible DataBlocks and all 5
    /// controller areas (`IArea`, `QArea`, `MArea`, `S7Timers`, `S7Counters`), caching and
    /// returning the indexed [`SymbolCatalog`].
    pub async fn browse_symbols(&mut self) -> Result<SymbolCatalog> {
        let dbs = self.explore_datablocks().await?;
        let mut roots = Vec::with_capacity(dbs.len() + PROCESS_AREAS.len());

        // Batch-resolve TypeInfo RIDs (`LID = [1]`) for all discovered DataBlocks in one chunked read.
        let valid_dbs: Vec<DataBlockInfo> = dbs
            .into_iter()
            .filter(|db| db.block_number != 0 && db.relation_id != 0)
            .collect();
        if !valid_dbs.is_empty() {
            let ti_addrs: Vec<ItemAddress> = valid_dbs
                .iter()
                .map(|db| ItemAddress::symbolic(db.relation_id, vec![1]))
                .collect();
            let (vals, errs) = self.read_multi(&ti_addrs).await?;
            for (idx, db) in valid_dbs.into_iter().enumerate() {
                if errs.get(idx).copied().unwrap_or(u64::MAX) != 0 {
                    continue;
                }
                let ti_rid = match vals.get(idx).and_then(|v| v.as_ref()) {
                    Some(PValue::Rid(r)) => *r,
                    Some(v) => {
                        let raw = v.raw_bytes();
                        if raw.len() >= 4 {
                            u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])
                        } else {
                            0
                        }
                    }
                    None => 0,
                };
                if ti_rid != 0 {
                    let name = if db.name.is_empty() {
                        format!("DB{}", db.block_number)
                    } else {
                        db.name
                    };
                    roots.push(BrowseRoot {
                        name,
                        access_id: db.relation_id,
                        type_info_rid: ti_rid,
                    });
                }
            }
        }

        for &(name, access_id, type_info_rid) in &PROCESS_AREAS {
            roots.push(BrowseRoot {
                name: name.to_owned(),
                access_id,
                type_info_rid,
            });
        }

        let type_objects = self.explore_all_type_info().await?;
        let vars = build_symbol_tree(&roots, &type_objects);
        let catalog = SymbolCatalog::from_var_infos(&vars);
        self.symbol_catalog = Some(catalog.clone());
        Ok(catalog)
    }

    /// Batch-read variables by symbolic name (auto-browses the PLC catalog if not yet populated).
    pub async fn read_symbolic_tags(
        &mut self,
        names: &[&str],
    ) -> Result<Vec<std::result::Result<S7TagValue, u64>>> {
        if self.symbol_catalog.is_none() {
            self.browse_symbols().await?;
        }
        let catalog = self.symbol_catalog.as_ref().unwrap();
        let mut tags = Vec::with_capacity(names.len());
        let mut addrs = Vec::with_capacity(names.len());
        for &name in names {
            let tag = catalog
                .resolve(name)
                .ok_or_else(|| S7Error::InvalidAddress(format!("unknown symbolic tag `{name}`")))?
                .clone();
            addrs.push(tag.address());
            tags.push(tag);
        }
        let (vals, errs) = self.read_multi(&addrs).await?;
        let mut out = Vec::with_capacity(tags.len());
        for (idx, tag) in tags.iter().enumerate() {
            let err = errs.get(idx).copied().unwrap_or(u64::MAX);
            if err == 0 {
                if let Some(pval) = vals.get(idx).and_then(|v| v.as_ref()) {
                    out.push(Ok(tag.decode_pvalue(pval)));
                    continue;
                }
            }
            out.push(Err(err));
        }
        Ok(out)
    }

    /// Batch-write variables by symbolic name using hardware-accurate [`crate::WriteForm`] encoding.
    pub async fn write_symbolic_tags(&mut self, items: &[(&str, S7TagValue)]) -> Result<Vec<u64>> {
        if self.symbol_catalog.is_none() {
            self.browse_symbols().await?;
        }
        let catalog = self.symbol_catalog.as_ref().unwrap();
        let mut encoded = Vec::with_capacity(items.len());
        for (name, val) in items {
            let tag = catalog
                .resolve(name)
                .ok_or_else(|| S7Error::InvalidAddress(format!("unknown symbolic tag `{name}`")))?;
            let pval = tag
                .encode_write_pvalue(val)
                .map_err(|e| S7Error::Argument(format!("symbolic write `{name}`: {e}")))?;
            encoded.push((tag.address(), pval));
        }
        self.write_multi(&encoded).await
    }

    /// Read raw bytes from a non-optimized classic DataBlock (`LID = [3, start_offset, byte_len]`).
    pub async fn read_classic_db(
        &mut self,
        db_number: u16,
        start_offset: u32,
        byte_len: u32,
    ) -> Result<Vec<u8>> {
        let addr = ItemAddress::classic_db(db_number, start_offset, byte_len);
        let (vals, errs) = self.read_multi(&[addr]).await?;
        let err = errs.first().copied().unwrap_or(u64::MAX);
        if err != 0 {
            return Err(S7Error::PlcStatus {
                operation: "ReadClassicDb",
                code: err,
            });
        }
        vals.first()
            .and_then(|v| v.as_ref())
            .map(PValue::raw_bytes)
            .ok_or_else(|| S7Error::Protocol("classic DB read returned no value".into()))
    }

    /// Write raw bytes to a non-optimized classic DataBlock (`LID = [3, start_offset, byte_len]`).
    pub async fn write_classic_db(
        &mut self,
        db_number: u16,
        start_offset: u32,
        data: &[u8],
    ) -> Result<()> {
        let addr = ItemAddress::classic_db(db_number, start_offset, data.len() as u32);
        let val = PValue::Blob(BlobValue {
            root_id: 0,
            has_blob_type: false,
            blob_type: 0,
            data: data.to_vec(),
        });
        let errs = self.write_multi(&[(addr, val)]).await?;
        let err = errs.first().copied().unwrap_or(0);
        if err != 0 {
            return Err(S7Error::PlcStatus {
                operation: "WriteClassicDb",
                code: err,
            });
        }
        Ok(())
    }

    /// Batch-read arbitrary number of symbolic PLC addresses, auto-chunked by BOTH negotiated
    /// `tags_per_read_max` and optional `max_request_bytes`.
    pub async fn read_multi(
        &mut self,
        addresses: &[ItemAddress],
    ) -> Result<(Vec<Option<PValue>>, Vec<u64>)> {
        if addresses.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        self.maybe_renew_session_key().await?;

        let mut out_vals = vec![None; addresses.len()];
        let mut out_errs = vec![u64::MAX; addresses.len()];
        let chunk_max = self.resources.tags_per_read_max.max(1);
        let qform = self.data_qualifier_form();

        let mut start = 0usize;
        while start < addresses.len() {
            let end = self.plan_read_chunk_end(addresses, start, chunk_max, qform);
            let chunk_len = end - start;
            let chunk = addresses[start..end].to_vec();

            let seq = self.next_seq();
            let iid = self.next_integrity_id(function_code::GET_MULTI_VARIABLES);
            let req = GetMultiVariablesRequest::with_mode(
                self.protocol_version,
                self.session_id,
                seq,
                chunk,
                qform,
                iid,
            );
            let mut body = BytesMut::with_capacity(64 + chunk_len * 16);
            req.encode(&mut body);
            self.send_session_pdu(req.protocol_version, &body).await?;

            let pdu = self
                .recv_response_for(function_code::GET_MULTI_VARIABLES, seq)
                .await?;
            let res = GetMultiVariablesResponse::decode(pdu.protocol_version, &pdu.payload)?;
            if res.return_value != 0 {
                warn!(
                    return_value = format_args!("0x{:X}", res.return_value),
                    "GetMultiVariablesResponse returned partial/non-zero status"
                );
            }

            let per_item = res.item_results(chunk_len)?;
            for (offset, item_res) in per_item.into_iter().enumerate() {
                let idx = start + offset;
                match item_res {
                    Ok(v) => {
                        out_vals[idx] = Some(v);
                        out_errs[idx] = 0;
                    }
                    Err(code) => {
                        out_vals[idx] = None;
                        out_errs[idx] = code;
                    }
                }
            }
            start = end;
        }

        Ok((out_vals, out_errs))
    }

    fn plan_read_chunk_end(
        &self,
        addresses: &[ItemAddress],
        start: usize,
        chunk_max: usize,
        qform: QualifierForm,
    ) -> usize {
        let hard_end = (start + chunk_max).min(addresses.len());
        if self.max_request_bytes == 0 || hard_end - start <= 1 {
            return hard_end;
        }
        let framing_overhead = 8 + if self.session_key.is_some() { 33 } else { 0 };
        let mut end = start + 1;
        while end < hard_end {
            let probe = GetMultiVariablesRequest::with_mode(
                self.protocol_version,
                self.session_id,
                1,
                addresses[start..=end].to_vec(),
                qform,
                self.with_integrity_id.then_some(1),
            );
            let mut buf = BytesMut::new();
            probe.encode(&mut buf);
            if buf.len() + framing_overhead > self.max_request_bytes {
                break;
            }
            end += 1;
        }
        end
    }

    /// Batch-write symbolic PLC variables, auto-chunked by negotiated `tags_per_write_max`
    /// and optional `max_request_bytes`.
    pub async fn write_multi(&mut self, items: &[(ItemAddress, PValue)]) -> Result<Vec<u64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        self.maybe_renew_session_key().await?;

        let mut out_errs = vec![0u64; items.len()];
        let chunk_max = self.resources.tags_per_write_max.max(1);
        let qform = self.data_qualifier_form();

        let mut start = 0usize;
        while start < items.len() {
            let end = self.plan_write_chunk_end(items, start, chunk_max, qform);
            let chunk_len = end - start;
            let addrs: Vec<ItemAddress> =
                items[start..end].iter().map(|(a, _)| a.clone()).collect();
            let vals: Vec<PValue> = items[start..end].iter().map(|(_, v)| v.clone()).collect();

            let seq = self.next_seq();
            let iid = self.next_integrity_id(function_code::SET_MULTI_VARIABLES);
            let req = SetMultiVariablesRequest::write_variables_with_mode(
                self.protocol_version,
                self.session_id,
                seq,
                addrs,
                vals,
                qform,
                iid,
            );
            let mut body = BytesMut::with_capacity(64 + chunk_len * 24);
            req.encode(&mut body);
            self.send_session_pdu(req.protocol_version, &body).await?;

            let pdu = self
                .recv_response_for(function_code::SET_MULTI_VARIABLES, seq)
                .await?;
            let res = SetMultiVariablesResponse::decode(pdu.protocol_version, &pdu.payload)?;
            let per_item = res.item_errors(chunk_len)?;
            for (offset, code) in per_item.into_iter().enumerate() {
                out_errs[start + offset] = code;
            }
            start = end;
        }
        Ok(out_errs)
    }

    fn plan_write_chunk_end(
        &self,
        items: &[(ItemAddress, PValue)],
        start: usize,
        chunk_max: usize,
        qform: QualifierForm,
    ) -> usize {
        let hard_end = (start + chunk_max).min(items.len());
        if self.max_request_bytes == 0 || hard_end - start <= 1 {
            return hard_end;
        }
        let framing_overhead = 8 + if self.session_key.is_some() { 33 } else { 0 };
        let mut end = start + 1;
        while end < hard_end {
            let addrs: Vec<ItemAddress> =
                items[start..=end].iter().map(|(a, _)| a.clone()).collect();
            let vals: Vec<PValue> = items[start..=end].iter().map(|(_, v)| v.clone()).collect();
            let probe = SetMultiVariablesRequest::write_variables_with_mode(
                self.protocol_version,
                self.session_id,
                1,
                addrs,
                vals,
                qform,
                self.with_integrity_id.then_some(1),
            );
            let mut buf = BytesMut::new();
            probe.encode(&mut buf);
            if buf.len() + framing_overhead > self.max_request_bytes {
                break;
            }
            end += 1;
        }
        end
    }

    /// Create a native S7CommPlus hardware push subscription (`CLASS_SUBSCRIPTION = 1001`)
    /// inside the session's `SubscriptionContainer` (`session_id2`).
    ///
    /// Items in `items` are assigned 1-based `item_ref_id`s (`1..=items.len()`) echoed in every
    /// incoming [`NotificationPdu`]. Multiple concurrent subscriptions on the same session are
    /// demultiplexed by [`SubscriptionHandle::object_id`] == [`NotificationPdu::subscription_object_id`].
    pub async fn create_subscription(
        &mut self,
        items: &[ItemAddress],
        opts: SubscriptionOptions,
    ) -> Result<SubscriptionHandle> {
        if items.is_empty() {
            return Err(S7Error::Argument(
                "create_subscription requires at least one item address".into(),
            ));
        }
        if self.session_id2 == 0 {
            return Err(S7Error::Protocol(
                "PLC session did not allocate a SubscriptionContainer (session_id2 == 0)".into(),
            ));
        }
        self.maybe_renew_session_key().await?;

        let relation_id = self.next_subscription_rid;
        self.next_subscription_rid = self.next_subscription_rid.wrapping_add(1);
        let change_counter = self.subscription_change_counter;
        self.subscription_change_counter = self.subscription_change_counter.wrapping_add(1).max(1);

        let seq = self.next_seq();
        let iid = self.next_integrity_id(function_code::CREATE_OBJECT);
        let req = build_create_subscription_request(
            self.protocol_version,
            self.session_id,
            self.session_id2,
            seq,
            iid,
            relation_id,
            change_counter,
            items,
            &opts,
        );
        let mut body = BytesMut::with_capacity(192 + items.len() * 32);
        req.encode(&mut body);
        self.send_session_pdu(req.protocol_version, &body).await?;

        let pdu = self
            .recv_response_for(function_code::CREATE_OBJECT, seq)
            .await?;
        let res = CreateObjectResponse::decode(pdu.protocol_version, &pdu.payload)?;
        if res.return_value != 0 {
            if let Some(&leaked_id) = res.object_ids.first().filter(|&&id| id != 0) {
                let _ = self.delete_subscription(leaked_id).await;
            }
            return Err(S7Error::PlcStatus {
                operation: "CreateObject(Subscription)",
                code: res.return_value,
            });
        }

        let object_id = res.object_ids.first().copied().ok_or_else(|| {
            S7Error::Protocol("CreateObject(Subscription) returned no SubscriptionObjectId".into())
        })?;
        let negotiated_cycle_time_ms = res
            .response_object
            .get_attribute(ids::SUBSCRIPTION_CYCLE_TIME)
            .and_then(PValue::as_udint);

        debug!(
            subscription_object_id = format_args!("0x{object_id:08X}"),
            relation_id = format_args!("0x{relation_id:08X}"),
            item_count = items.len(),
            requested_cycle_ms = opts.cycle_time_ms,
            negotiated_cycle_ms = ?negotiated_cycle_time_ms,
            route_mode = format_args!("0x{:02X}", opts.route_mode),
            credit_limit = opts.credit_limit,
            "S7CommPlus native subscription created"
        );

        Ok(SubscriptionHandle {
            object_id,
            relation_id,
            cycle_time_ms: opts.cycle_time_ms,
            negotiated_cycle_time_ms,
            route_mode: opts.route_mode,
            credit_limit: opts.credit_limit,
            item_count: items.len(),
        })
    }

    /// Update `SubscriptionCreditLimit` (`1053`) on an active native subscription.
    ///
    /// When `wait_response` is `false`, sets `transport_flags = 0x74` (fire-and-forget,
    /// matching TIA Portal / `S7CommPlusDriver` flow control).
    pub async fn set_subscription_credit_limit(
        &mut self,
        subscription_object_id: u32,
        credit_limit: i16,
        wait_response: bool,
    ) -> Result<()> {
        self.maybe_renew_session_key().await?;
        let seq = self.next_seq();
        let iid = self.next_integrity_id(function_code::SET_VARIABLE);
        let mut req = SetVariableRequest::new(
            self.protocol_version,
            self.session_id,
            seq,
            subscription_object_id,
            ids::SUBSCRIPTION_CREDIT_LIMIT,
            PValue::Int(credit_limit),
            iid,
        );
        req.qualifier_form = self.data_qualifier_form();
        if !wait_response {
            req.transport_flags = 0x74;
        }
        let mut body = BytesMut::with_capacity(64);
        req.encode(&mut body);
        self.send_session_pdu(req.protocol_version, &body).await?;

        if wait_response {
            let pdu = self
                .recv_response_for(function_code::SET_VARIABLE, seq)
                .await?;
            let res = SetVariableResponse::decode(pdu.protocol_version, &pdu.payload)?;
            if res.return_value != 0 {
                return Err(S7Error::PlcStatus {
                    operation: "SetVariable(SubscriptionCreditLimit)",
                    code: res.return_value,
                });
            }
        }
        Ok(())
    }

    /// Delete an active native subscription object (`DeleteObject(subscription_object_id)`).
    pub async fn delete_subscription(&mut self, subscription_object_id: u32) -> Result<()> {
        self.maybe_renew_session_key().await?;
        let seq = self.next_seq();
        let iid = self.next_integrity_id(function_code::DELETE_OBJECT);
        let req = DeleteObjectRequest::with_mode(
            self.protocol_version,
            self.session_id,
            seq,
            subscription_object_id,
            self.data_qualifier_form(),
            iid,
        );
        let mut body = BytesMut::with_capacity(64);
        req.encode(&mut body);
        self.send_session_pdu(req.protocol_version, &body).await?;
        let pdu = self
            .recv_response_for(function_code::DELETE_OBJECT, seq)
            .await?;
        let res = DeleteObjectResponse::decode(
            pdu.protocol_version,
            &pdu.payload,
            self.with_integrity_id,
        )?;
        if res.return_value != 0 {
            return Err(S7Error::PlcStatus {
                operation: "DeleteObject(Subscription)",
                code: res.return_value,
            });
        }
        Ok(())
    }

    /// Cleanly delete the server session object on the PLC.
    pub async fn disconnect(mut self) -> Result<()> {
        if self.session_id != 0 {
            let seq = self.next_seq();
            let iid = self.next_integrity_id(function_code::DELETE_OBJECT);
            let req = DeleteObjectRequest::with_mode(
                self.protocol_version,
                self.session_id,
                seq,
                self.session_id,
                self.data_qualifier_form(),
                iid,
            );
            let mut body = BytesMut::with_capacity(64);
            req.encode(&mut body);
            let _ = self.send_session_pdu(req.protocol_version, &body).await;
            if let Ok(pdu) = self
                .recv_response_for(function_code::DELETE_OBJECT, seq)
                .await
            {
                let _ = DeleteObjectResponse::decode(pdu.protocol_version, &pdu.payload, false);
            }
        }
        Ok(())
    }
}

fn extract_host_for_sni(addr: &str) -> String {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_owned();
        }
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        if !host.contains(':') {
            return host.to_owned();
        }
    }
    trimmed.to_owned()
}

fn is_tls_fallback_eligible(err: &S7Error) -> bool {
    matches!(
        err,
        S7Error::PlcStatus {
            operation: "InitSsl",
            ..
        } | S7Error::Tls(_)
            | S7Error::UnexpectedResponse { .. }
            | S7Error::InvalidFrame(_)
            | S7Error::Cotp(_)
            | S7Error::Protocol(_)
    )
}

fn extract_challenge_bytes(val: &PValue) -> Result<Vec<u8>> {
    match val {
        PValue::Blob(b) => Ok(b.data.clone()),
        PValue::USIntArray { values, .. } | PValue::ByteArray { values, .. } => Ok(values.clone()),
        other => Err(S7Error::Protocol(format!(
            "unexpected legitimation challenge value: {other:?}"
        ))),
    }
}

fn build_security_key_pair(
    family: KeyFamily,
    public_key: &[u8],
    challenge: &[u8],
    test_key_seed: Option<[u8; 24]>,
) -> Result<([u8; 24], PValue)> {
    let (blob, session_key) = loop {
        let built = if family == KeyFamily::Plcsim {
            let mut draws = PlcsimDraws::random();
            if let Some(seed) = test_key_seed {
                draws.key1 = seed;
            }
            session_key::plcsim::build_blob(public_key, challenge, &draws)
        } else {
            let mut draws = BlobDraws::random();
            if let Some(seed) = test_key_seed {
                draws.key2 = seed;
            }
            session_key::build_blob(family, public_key, challenge, &draws)
        };
        match built {
            Ok(pair) => break pair,
            Err(BlobError::Infinity) => continue,
            Err(e) => {
                return Err(S7Error::Protocol(format!(
                    "failed to build V1 SessionKey blob: {e:?}"
                )));
            }
        }
    };
    let sk_val = build_security_key_pvalue(family, public_key, &session_key, &blob);
    Ok((session_key, sk_val))
}

fn prepare_session_key(
    challenge: &[u8],
    advertised: Option<&str>,
    configured: Option<&str>,
    test_key_seed: Option<[u8; 24]>,
) -> std::result::Result<(SessionKey, PValue), HandshakeFailure> {
    let fail = |error: S7Error, probe_family: Option<String>| HandshakeFailure {
        error,
        probe_family,
        candidate_rejected: false,
    };

    let fingerprint = match (advertised, configured) {
        (Some(adv), _) if adv.contains(':') => adv.to_owned(),
        (Some(family), Some(cfg)) => {
            let wanted = u8::from_str_radix(family, 16)
                .ok()
                .and_then(KeyFamily::from_byte);
            let given = session_key::parse_fingerprint(cfg).map(|(f, _)| f);
            if wanted.is_none() || wanted != given {
                return Err(fail(
                    S7Error::Argument(format!(
                        "configured SessionKey fingerprint `{cfg}` does not match PLC key family `{family}`"
                    )),
                    None,
                ));
            }
            cfg.to_owned()
        }
        (None, Some(cfg)) => cfg.to_owned(),
        (Some(family), None) => {
            return Err(fail(
                S7Error::Argument(format!(
                    "PLC advertised key family `{family}` without key id; available bundled keys: {}",
                    session_key::family_fingerprints(family).join(", ")
                )),
                Some(family.to_owned()),
            ));
        }
        (None, None) => {
            return Err(fail(
                S7Error::Argument(
                    "PLC requested V1 SessionKey handshake without naming a public key; set session_key_fingerprint".into(),
                ),
                None,
            ));
        }
    };

    let (family, _) = session_key::parse_fingerprint(&fingerprint).ok_or_else(|| {
        fail(
            S7Error::Protocol(format!("malformed public key fingerprint `{fingerprint}`")),
            None,
        )
    })?;
    let public_key = session_key::public_key(&fingerprint).ok_or_else(|| {
        fail(
            S7Error::Protocol(format!(
                "no bundled public key for fingerprint `{fingerprint}`"
            )),
            None,
        )
    })?;
    let (key, sk_val) = build_security_key_pair(family, &public_key, challenge, test_key_seed)
        .map_err(|e| fail(e, None))?;

    Ok((
        SessionKey {
            key,
            family,
            public_key,
            fingerprint,
        },
        sk_val,
    ))
}

fn extract_datablocks_from_explore(resp: &ExploreResponse) -> Vec<DataBlockInfo> {
    let mut dbs = Vec::new();
    fn walk_obj(obj: &crate::codec::PObject, out: &mut Vec<DataBlockInfo>) {
        if obj.class_id == ids::DB_CLASS_RID {
            let name = obj
                .get_attribute(ids::OBJECT_VARIABLE_TYPE_NAME)
                .map(|v| decode_plc_object_name(&v.raw_bytes()))
                .unwrap_or_default();
            let block_number = match obj.get_attribute(ids::BLOCK_NUMBER) {
                Some(PValue::UInt(n)) => *n,
                Some(PValue::UDInt(n)) => *n as u16,
                _ => (obj.relation_id & 0xFFFF) as u16,
            };
            out.push(DataBlockInfo {
                relation_id: obj.relation_id,
                block_number,
                name,
            });
        }
        for child in &obj.children {
            walk_obj(child, out);
        }
    }
    for root in &resp.objects {
        walk_obj(root, &mut dbs);
    }
    dbs
}
