# Changelog

All notable changes to `s7commplus-rs` are documented in this file.

## [0.2.0] - 2026-12-20

### Added
- **Zero-OpenSSL Pure-Rust TLS (`rustls 0.23` + `ring`)**: Replaced `openssl` / `tokio-openssl` C dependencies with `#![forbid(unsafe_code)]` pure-Rust TLS 1.3/1.2 over COTP (`X25519` key exchange for Siemens PLC compatibility, `CaOrListed` self-signed PLC CA verification, `TlsVerifyMode::VerifySha256Pin`, and `EXPERIMENTAL_OMS` keying material export).
- **Non-TLS V3 CSI (V1 SessionKey) & Plain V1 Support**:
  - `TransportMode::{Tls, NonTls, Auto}` (automatic TLS-to-Non-TLS fallback when secure PG/PC communication is disabled on the PLC).
  - Pure-Rust HarpoS7 cryptographic handshake (`src/session_key/`) supporting S7-1500 (`00`), S7-1200 (`01`), and S7-PLCSIM (`03`) with automatic family public-key probing and 25-minute automatic `renew_session_key()`.
  - V3 HMAC-SHA256 framing & 3-mode multi-fragment `FragmentVerifier` (`Independent`, firmware `StateResume`, PLCSIM `FeedForward`).
- **Password & UMAC Legitimation (`src/legitimation.rs`)**:
  - Firmware-aware `decide_mode` for S7-1500, S7-1200, S7-1200 G2, SIPLUS RAIL, and SINUMERIK ONE.
  - TLS Legacy (SHA-1 XOR), TLS 1.3 New UMAC (AES-256-CBC/PKCS7 + rolling `EXPERIMENTAL_OMS`), and V1 SessionKey (248B / 284B) password legitimation.
- **Online Global Symbolic Browsing & Full Siemens Datatypes (`src/browse.rs`, `src/catalog.rs`, `src/values.rs`)**:
  - `browse_symbols()`, `explore_datablocks_filtered()`, `resolve_datablock_type_info()`, and lazy `explore_type_info()` covering DataBlocks and all 5 controller areas (`IArea`, `QArea`, `MArea`, `S7Timers`, `S7Counters`).
  - Full recursive Struct / UDT / FB / 1D & multi-dim array expansion (including `BBOOL` 8-bit stride padding and `.1` struct-array LID insertion).
  - Nanosecond-precision Siemens datatype codecs (`STRING`, `WSTRING`, `DATE`, `TIMEOFDAY`, `TIME`, `S5TIME`, `DATE_AND_TIME`, `LTIME`, `LTOD`, `LDT`, `DTL`) and hardware-accurate `WriteForm` encoding.
  - Classic non-optimized DB / area raw byte access (`read_classic_db`, `write_classic_db`, `ItemAddress::classic_db`).
- **Device Helpers & Testing**:
  - `read_protection_level()`, `authenticate()`, `get_cpu_state()`, `read_plc_clock()`.
  - Generic `CotpStream<S>` & `S7CommPlusClient<S>` supporting `connect_with_stream` over `tokio::io::duplex`.
  - 72 HarpoS7 known-answer cryptographic vectors, real S7-1500 `DB_AllTypes_Std` browse conformance suite, and 3 async mock-PLC E2E tests.

### Fixed
- Strict 5-byte max & overflow rejection in 32-bit VLQ decoding.
- Accepted real-hardware `0x80` scalar / `0x90` array flags and legacy `opcode::RESPONSE2 (0x02)`.
- Conditionally decoded `PObject::attribute_flags` when `attribute_id != 0`.
- Fixed `OffsetInfo::String` kind `2` vs `9` `max_len`/`total_len` byte order.
- Supported `SystemEvent (0xFE)` interleaved between reply fragments, async `0x33` notification buffering, stale reply skipping, and `ReadReply` / `WriteReply` `partial_error(19)` & whole-request refusal propagation.

## [0.1.0] - 2026-12-18

### Added
- Initial pure-Rust async S7CommPlus V1/V2 client over TPKT/COTP + TLS 1.3 (OpenSSL), VLQ / `PValue` / `PObject` codecs, `SystemLimits` negotiation, DataBlock discovery, batch `read_multi` / `write_multi`, and golden wire-frame tests.
