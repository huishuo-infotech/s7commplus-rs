# `s7commplus-rs`

**English** | [简体中文](README.zh-CN.md)

[![Crates.io](https://img.shields.io/crates/v/s7commplus-rs.svg)](https://crates.io/crates/s7commplus-rs)
[![Docs.rs](https://docs.rs/s7commplus-rs/badge.svg)](https://docs.rs/s7commplus-rs)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](#license--attribution)
[![Rust 1.82+](https://img.shields.io/badge/rust-1.82%2B-orange.svg)](#installation)
[![Unsafe: Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](#)

**Pure-Rust asynchronous Siemens S7CommPlus (`S7-1200` / `S7-1500` / `S7-PLCSIM`) protocol library** — `#![forbid(unsafe_code)]`, zero OpenSSL / C / FFI dependencies.

Supports pure-Rust TLS 1.3/1.2 (`rustls`), Non-TLS V3 CSI (`SessionKey`), Plain V1, password/UMAC legitimation, online global symbolic browsing, and native hardware push subscriptions.

---

## Key Capabilities

- **Three Wire Transport Modes (`TransportMode`)**:
  - **TLS 1.3 / 1.2 (`TransportMode::Tls`)**: Pure-Rust `rustls` (`ring`) encrypted tunnel over TPKT + ISO 8073 COTP; constrains key exchange to `X25519` for Siemens PLC firmware compatibility; supports TIA Portal self-signed PLC CA verification (`CaOrListed`), SHA-256 certificate fingerprint pinning (`TlsVerifyMode::VerifySha256Pin`), RFC 5705 `EXPERIMENTAL_OMS` keying material export, and both **Legacy (SHA-1 XOR)** and **New UMAC (AES-256-CBC/PKCS7)** password legitimation.
  - **Non-TLS V3 CSI / SessionKey (`TransportMode::NonTls`)**: Skips `InitSsl` with built-in pure-Rust HarpoS7 handshake cryptography covering **S7-1500 (`00`)**, **S7-1200 (`01`)**, and **S7-PLCSIM (`03`)** (byte-exact verified against all 72 known-answer vectors); supports all three V3 HMAC-SHA256 fragmentation modes (`Independent` / firmware `StateResume` / PLCSIM `FeedForward`), automatic family public-key detection, V1 password legitimation, and automatic 25-minute `SessionKey` renewal.
  - **Plain V1 & Auto-Negotiation (`TransportMode::Auto`)**: Attempts TLS first and automatically falls back to Non-TLS V3 CSI or Plain V1 when Secure PG/PC communication is disabled on the target PLC.
- **Online Global Symbolic Browsing & Typed Codecs**:
  - Full browsing (`browse_symbols`) and per-block lazy loading (`explore_datablocks_filtered` + `resolve_datablock_type_info` + `explore_type_info`) across all global Data Blocks (DBs) and the 5 process areas (`IArea`, `QArea`, `MArea`, `S7Timers`, `S7Counters`).
  - Complete recursive expansion of nested `Struct` / `UDT` / `FB` definitions and 1D/multi-dimensional arrays (automatically handling `BBOOL` 8-bit stride alignment and `.1` LID insertion for struct arrays).
  - Nanosecond-precision Siemens `Softdatatype` codecs (`STRING`, `WSTRING`, `DATE`, `TIMEOFDAY`, `TIME`, `S5TIME`, `DATE_AND_TIME`, `LTIME`, `LTOD`, `LDT`, `DTL`, scalars, and arrays) with hardware-accurate `WriteForm` encoding.
  - Classic non-optimized DB raw byte range reads and writes (`read_classic_db` / `write_classic_db`, `LID = [3, offset, len]`).
- **Native Hardware Push Subscriptions (`CLASS_SUBSCRIPTION = 1001` & `0x33 Notification`)**:
  - Creates native PLC push subscriptions inside the session `SubscriptionContainer` (`create_subscription`), supporting **`RouteMode = 0x20` (on-change-only RBE hardware push)** and **`0x14` (periodic heartbeat)**, plus **`CreditLimit = -1` (unlimited push without retriggering)** and finite credit flow control (`set_subscription_credit_limit`).
  - Full decoding of `opcode::NOTIFICATION (0x33)` (including S7-1500 microsecond PLC UTC timestamps, `0x9B` VLQ / S7-1200 `0x92` item references, per-item error codes, and optional alarm objects), supporting multi-subscription multiplexing by `subscription_object_id` on a single connection and slot reclamation via `delete_subscription`.
  - Both `CotpStream::recv_dt` and `recv_notification()` are **100% cancel-safe** and can be driven concurrently inside `tokio::select!` alongside `read_multi` / `write_multi`.
- **Protocol Conformance & Testability**:
  - Aligns with `s7commplus-lean` wire invariants and real S7-1500 `DB_AllTypes_Std` browse captures: supports `0x80`/`0x90` flags, `opcode::RESPONSE2`, conditional `PObject::attribute_flags`, interleaved `SystemEvent (0xFE)` and asynchronous `0x33` notification buffering between request/response exchanges, strict VLQ overflow checks, and dual-constraint automatic batch chunking (`tags_per_read_max` + `max_request_bytes`).
  - Both `CotpStream<S>` and `S7CommPlusClient<S>` are generic over any `AsyncRead + AsyncWrite + Unpin`, enabling zero-network end-to-end mock PLC testing via `tokio::io::duplex`.

---

## Protocol & Controller Matrix

| Transport / Security Mode | Target Controllers | Wire Version | Auth / Legitimation |
| :--- | :--- | :--- | :--- |
| `TransportMode::Tls` | S7-1200 (FW ≥ V4.5), S7-1500 (FW ≥ V2.9), S7-1200 G2, S7-PLCSIM Advanced | V2 over TLS 1.3 / 1.2 | TLS Legacy (SHA-1 XOR) & TLS 1.3 New UMAC (AES-256-CBC + `EXPERIMENTAL_OMS`) |
| `TransportMode::NonTls` (V3 CSI) | S7-1500, S7-1200, S7-PLCSIM (Secure PG/PC disabled) | V3 (HMAC-SHA256 + SessionKey) | V1 SessionKey Password Legitimation (248B / 284B) + 25 min auto-renewal |
| `TransportMode::NonTls` (Plain) | Legacy S7-1200 / S7-1500 without TLS or SessionKey | V1 | None |
| `TransportMode::Auto` | Mixed shop-floor fleets | TLS → V3 CSI / Plain V1 fallback | Automatic per negotiated security mode |

---

## Installation

Add `s7commplus-rs` from [crates.io](https://crates.io/crates/s7commplus-rs):

```bash
cargo add s7commplus-rs
```

Or add it to your `Cargo.toml`:

```toml
[dependencies]
s7commplus-rs = "0.3"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Minimum Supported Rust Version (MSRV): **Rust 1.82** (`edition = "2021"`).

---

## Quick Start

### 1. Auto-Negotiate, Browse Symbols, and Read/Write Typed Tags

```rust,no_run
use s7commplus_rs::{ConnectOptions, S7CommPlusClient, S7TagValue, TransportMode};

#[tokio::main]
async fn main() -> s7commplus_rs::Result<()> {
    let opts = ConnectOptions {
        transport_mode: TransportMode::Auto,
        password: None, // Set Some("secret".into()) if PLC access protection is enabled
        ..ConnectOptions::default()
    };

    let mut client = S7CommPlusClient::connect("10.10.10.10:102", opts).await?;
    println!(
        "Connected: session=0x{:08X}, mode={:?}",
        client.session_id(),
        client.active_security_mode()
    );

    // Online global symbolic variable tree browsing (DBs + I/Q/M/Timers/Counters)
    let catalog = client.browse_symbols().await?;
    println!("Discovered {} symbolic tags", catalog.len());

    // Batch-read by symbolic path
    let values = client
        .read_symbolic_tags(&["MotorCtrl.Speed", "MotorCtrl.Running"])
        .await?;
    println!("Read results: {:?}", values);

    // Batch-write with hardware-accurate WriteForm encoding
    client
        .write_symbolic_tags(&[
            ("MotorCtrl.Speed", S7TagValue::Real(1450.5)),
            ("MotorCtrl.Label", S7TagValue::String("AUTO".into())),
        ])
        .await?;

    // Non-optimized classic DB raw byte access
    let raw = client.read_classic_db(10, 0, 16).await?;
    println!("DB10[0..16] = {:02X?}", raw);

    client.disconnect().await?;
    Ok(())
}
```

### 2. Native Hardware Push Subscriptions (`0x33 Notification`, Zero Polling)

```rust,no_run
use s7commplus_rs::{ConnectOptions, S7CommPlusClient, SubscriptionOptions, TransportMode};
use std::time::Duration;

# async fn native_push_example() -> s7commplus_rs::Result<()> {
let mut client = S7CommPlusClient::connect(
    "10.10.10.10:102",
    ConnectOptions {
        transport_mode: TransportMode::Auto,
        ..ConnectOptions::default()
    },
)
.await?;

let catalog = client.browse_symbols().await?;
let speed = catalog.resolve("MotorCtrl.Speed").unwrap().clone();

// RouteMode = 0x20 (ON_CHANGE_ONLY RBE) + CreditLimit = -1 (unlimited, zero retriggering)
let sub = client
    .create_subscription(&[speed.address()], SubscriptionOptions::with_cycle_ms(100))
    .await?;

while let Some(noti) = client.recv_notification_timeout(Duration::from_secs(5)).await? {
    if noti.subscription_object_id == sub.object_id {
        for (item_ref, pval) in &noti.values {
            println!("item#{item_ref} = {:?}", speed.decode_pvalue(pval));
        }
    }
}

client.delete_subscription(sub.object_id).await?;
client.disconnect().await?;
# Ok(())
# }
```

### 3. Certificate Pinning or TIA Portal CA Verification (TLS Mode)

```rust,no_run
use s7commplus_rs::{ConnectOptions, S7CommPlusClient, TlsVerifyMode, TransportMode};
use std::path::PathBuf;

# async fn connect_tls() -> s7commplus_rs::Result<()> {
let opts = ConnectOptions {
    transport_mode: TransportMode::Tls,
    tls_verify: TlsVerifyMode::VerifyWithCaPem(PathBuf::from("plc-ca.pem")),
    // Or pin the exact PLC certificate SHA-256 fingerprint:
    // tls_verify: TlsVerifyMode::VerifySha256Pin([0u8; 32]),
    username: Some("operator".into()),
    password: Some("plc-password".into()),
    ..ConnectOptions::default()
};

let mut client = S7CommPlusClient::connect("10.10.10.10:102", opts).await?;
let cpu_state = client.get_cpu_state().await?;
println!("CPU operating state: {cpu_state}");
client.disconnect().await?;
# Ok(())
# }
```

### 4. CLI Example

```bash
# Default TLS mode — list DataBlocks and read sample items
cargo run --example read_datablocks -- 10.10.10.10:102

# Auto-negotiate (TLS with Non-TLS V3 CSI / Plain V1 fallback) and browse full symbolic tree
cargo run --example read_datablocks -- 10.10.10.10:102 --auto --browse-symbols

# Explicit Non-TLS V3 CSI mode with PLC password
cargo run --example read_datablocks -- 10.10.10.10:102 --non-tls --password mypass --browse-symbols

# TLS with exported TIA Portal CA PEM certificate
cargo run --example read_datablocks -- 10.10.10.10:102 --ca-pem /path/to/plc-ca.pem
```

---

## Crate Architecture

```text
src/
├── lib.rs             # Crate root (#![forbid(unsafe_code)]) & public re-exports
├── client.rs          # Async S7CommPlusClient<S>: connect, Auto/TLS/NonTls, browse, R/W, renewal
├── transport/
│   ├── cotp.rs        # RFC 1006 TPKT + ISO 8073 COTP framing over generic AsyncRead + AsyncWrite
│   └── tls.rs         # Pure-Rust rustls (ring, X25519, CaOrListed, SHA-256 pin, EXPERIMENTAL_OMS)
├── session_key/       # Pure-Rust HarpoS7 crypto (PRESENT-80, GF(2^160-47), PLCSIM P-256, keys)
├── keyed.rs           # V3 HMAC-SHA256 framing, 3-mode FragmentVerifier, SessionKey & PAOM helpers
├── legitimation.rs    # Firmware-aware TLS Legacy (SHA-1 XOR) & TLS 1.3 New UMAC (AES-256-CBC)
├── codec/             # VLQ, PValue, PObject, PDU fragmentation & reassembly
├── pdu/               # CreateObject, InitSsl, Explore, Get/SetMultiVariables, Subscription, Substreamed, SystemEvent
├── browse.rs          # Global symbolic tree & TypeInfo/UDT/Array/BBOOL recursive resolution
├── catalog.rs         # SymbolCatalog, path normalization, wire_type & WriteForm rules
├── values.rs          # Typed S7TagValue codecs (Strings, Date/Time, LTIME/LDT/DTL, arrays)
├── consts.rs          # Protocol opcodes, function codes, datatype IDs, error & access constants
└── error.rs           # Structured S7Error & Result<T>
```

---

## Testing & Verification

Run the full test suite (no physical PLC required):

```bash
RUSTFLAGS="-D warnings" cargo test --all-targets
```

> **Windows Build Note**: On Windows, use the default **`x86_64-pc-windows-msvc`** toolchain (verified in CI). If you build with **`x86_64-pc-windows-gnu`** (MinGW), pass `-j 1` (e.g., `cargo build -j 1` / `cargo test -j 1`) to avoid the Windows GNU Cargo jobserver named-pipe deadlock when compiling `windows-sys` and `cc` (`ring`) in parallel.

Included test suites:
- **`tests/conformance_vectors.rs`**: Verifies all **72 HarpoS7 SessionKey known-answer vectors** (S7-1500, S7-1200, S7-PLCSIM), real S7-1500 **`DB_AllTypes_Std`** symbolic browse expansion, `s7commplus-lean` wire codec invariants, and `WriteForm` / `Softdatatype` roundtrips.
- **`tests/golden_capture.rs`**: Verifies wire-exact TPKT/COTP framing, VLQ/PValue encoding, `InitSsl`, `CreateObject`, `Explore`, `GetMultiVariables`, and `SetMultiVariables` PDU byte layouts.
- **`tests/mock_plc_e2e.rs`**: In-process `tokio::io::duplex` end-to-end tests exercising Plain V1, Non-TLS V3 CSI (S7-1500 & PLCSIM `FeedForward` multi-fragment HMAC + auto SessionKey renewal), TLS fallback, interleaved `SystemEvent`, symbolic browsing, typed R/W, and dual-constraint batch chunking.

---

## Disclaimer & Safety Notice

- **Unofficial Implementation**: Siemens, SIMATIC, S7-1200, S7-1500, S7-PLCSIM, and TIA Portal are registered trademarks of Siemens AG. This project is an independent, unofficial implementation of the S7CommPlus protocol maintained by **Huishuo Tech** and contributors, and is **not affiliated with, endorsed by, or supported by Siemens AG**.
- **Industrial Safety**: Always validate read/write behavior against isolated test controllers or PLCSIM before connecting to production equipment. Never rely on unofficial protocol libraries for safety-critical (SIL / Fail-Safe) control loops.

---

## License & Attribution

Dual-licensed under either of:

- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))
- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))

at your option. This repository contains **zero GPL or LGPL code, binaries, or dictionary files**.

See [`NOTICE`](NOTICE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for Apache-2.0 §4(d) attributions and full verbatim MIT copyright notices for protocol insights and conformance fixtures adapted from:
- [`gijzelaerr/s7commplus-rust`](https://github.com/gijzelaerr/s7commplus-rust) (MIT License)
- [`bonk-dev/HarpoS7`](https://github.com/bonk-dev/HarpoS7) (MIT License)

See [`CHANGELOG.md`](CHANGELOG.md) for version history.
