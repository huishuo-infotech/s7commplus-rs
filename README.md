# `s7commplus-rs`

[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](#license--attribution)
[![Rust 1.82+](https://img.shields.io/badge/rust-1.82%2B-orange.svg)](#)
[![Unsafe: Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](#)

**Pure-Rust asynchronous Siemens S7CommPlus (`S7-1200` / `S7-1500` / `S7-PLCSIM`) protocol library** — `#![forbid(unsafe_code)]`, zero OpenSSL / C / FFI dependencies.

纯 Rust 异步西门子 **S7CommPlus（S7-1200 / S7-1500 / S7-PLCSIM）** 协议栈：`#![forbid(unsafe_code)]`，零 OpenSSL / C / FFI 依赖，支持纯 Rust TLS 1.3/1.2、非 TLS V3 CSI（SessionKey）、Plain V1、密码/UMAC 认证与在线全局符号变量树浏览。

---

## Key Capabilities / 核心能力

- **Three Wire Transport Modes (`TransportMode`) / 三种传输模式**：
  - **TLS 1.3 / 1.2 (`TransportMode::Tls`)**：基于纯 Rust `rustls`（`ring`）在 TPKT + ISO 8073 COTP 之上建立加密隧道；限定 `X25519` 密钥交换以适配西门子 PLC 固件，支持 TIA Portal 自签 PLC CA 校验（`CaOrListed`）、证书 SHA-256 指纹固定（`TlsVerifyMode::VerifySha256Pin`）、RFC 5705 `EXPERIMENTAL_OMS` 密钥材料导出，以及 **Legacy（SHA-1 XOR）** 与 **New UMAC（AES-256-CBC/PKCS7）** 密码认证。
  - **Non-TLS V3 CSI / SessionKey (`TransportMode::NonTls`)**：跳过 `InitSsl`，完整内置纯 Rust HarpoS7 握手密码学，覆盖 **S7-1500 (`00`)**、**S7-1200 (`01`)** 与 **S7-PLCSIM (`03`)**（通过全部 72 组已知答案向量逐字节验证）；支持 V3 HMAC-SHA256 三模式分片校验（`Independent` / 固件 `StateResume` / PLCSIM `FeedForward`）、家族公钥自动探测、V1 密码认证与 25 分钟自动 `SessionKey` 续期。
  - **Plain V1 & Auto-Negotiation (`TransportMode::Auto`)**：优先尝试 TLS，若目标 PLC 未启用安全 PG/PC 通信则自动回退至 Non-TLS V3 CSI 或 Plain V1。
- **Online Global Symbolic Browsing & Typed Codecs / 在线全局符号浏览与全量数据类型**：
  - 全量浏览（`browse_symbols`）与按块懒加载（`explore_datablocks_filtered` + `resolve_datablock_type_info` + `explore_type_info`），覆盖全部全局数据块（DB）及 5 大过程区（`IArea`、`QArea`、`MArea`、`S7Timers`、`S7Counters`）。
  - 完整递归展开嵌套 `Struct` / `UDT` / `FB` 及一维/多维数组（自动处理 `BBOOL` 8-bit 步长对齐与结构体数组 `.1` LID 插入）。
  - 纳秒级精度西门子 `Softdatatype` 编解码（`STRING`、`WSTRING`、`DATE`、`TIMEOFDAY`、`TIME`、`S5TIME`、`DATE_AND_TIME`、`LTIME`、`LTOD`、`LDT`、`DTL`、标量与数组），并按硬件写入规范（`WriteForm`）精确编码。
  - 经典非优化 DB 原始字节区间读写（`read_classic_db` / `write_classic_db`，`LID = [3, offset, len]`）。
- **Native Hardware Push Subscriptions (`CLASS_SUBSCRIPTION = 1001` & `0x33 Notification`) / 原生硬件推送订阅**：
  - 支持在会话 `SubscriptionContainer` 内创建原生推送订阅（`create_subscription`），支持 **`RouteMode = 0x20`（纯变更 RBE 硬件推送）** 与 **`0x14`（周期心跳）**，支持 **`CreditLimit = -1`（无限推送免续约）** 及有限额度流控（`set_subscription_credit_limit`）。
  - 完整解码 `opcode::NOTIFICATION (0x33)`（含 S7-1500 微秒级 PLC UTC 时间戳、`0x9B` VLQ / S7-1200 `0x92` 项引用、逐点错误码与可选报警对象），支持单条连接内多订阅按 `subscription_object_id` 多路复用与 `delete_subscription` 槽位回收。
  - `CotpStream::recv_dt` 与 `recv_notification()` 均实现 **100% Cancel-Safe**，可直接放入 `tokio::select!` 与并发 `read_multi` / `write_multi` 无锁共存。
- **Protocol Conformance & Testability / 协议一致性与可测试性**：
  - 对齐 `s7commplus-lean` 线协议不变量与真实 S7-1500 `DB_AllTypes_Std` 浏览样本：支持 `0x80`/`0x90` 标志位、`opcode::RESPONSE2`、条件 `PObject::attribute_flags`、请求响应间交错 `SystemEvent (0xFE)` 与异步 `0x33` 通知缓存、严格 VLQ 溢出校验，以及按协商 `tags_per_read_max` + `max_request_bytes` 双约束自动分批。
  - `CotpStream<S>` 与 `S7CommPlusClient<S>` 均泛型化支持任意 `AsyncRead + AsyncWrite + Unpin`，支持基于 `tokio::io::duplex` 的零网络端到端仿真 PLC 测试。

---

## Protocol & Controller Matrix / 协议与控制器支持矩阵

| Transport / Security Mode | Target Controllers | Wire Version | Auth / Legitimation |
| :--- | :--- | :--- | :--- |
| `TransportMode::Tls` | S7-1200 (FW ≥ V4.5), S7-1500 (FW ≥ V2.9), S7-1200 G2, S7-PLCSIM Advanced | V2 over TLS 1.3 / 1.2 | TLS Legacy (SHA-1 XOR) & TLS 1.3 New UMAC (AES-256-CBC + `EXPERIMENTAL_OMS`) |
| `TransportMode::NonTls` (V3 CSI) | S7-1500, S7-1200, S7-PLCSIM (Secure PG/PC disabled) | V3 (HMAC-SHA256 + SessionKey) | V1 SessionKey Password Legitimation (248B / 284B) + 25 min auto-renewal |
| `TransportMode::NonTls` (Plain) | Legacy S7-1200 / S7-1500 without TLS or SessionKey | V1 | None |
| `TransportMode::Auto` | Mixed shop-floor fleets | TLS → V3 CSI / Plain V1 fallback | Automatic per negotiated security mode |

---

## Installation / 安装使用

Add `s7commplus-rs` to your `Cargo.toml` directly from GitHub:

```toml
[dependencies]
s7commplus-rs = { git = "https://github.com/huishuo-infotech/s7commplus-rs.git", tag = "v0.3.0" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Minimum Supported Rust Version (MSRV): **Rust 1.82** (`edition = "2021"`).

---

## Quick Start / 快速上手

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

### 4. CLI Example / 命令行示例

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

## Crate Architecture / 模块结构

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

## Testing & Verification / 测试与验证

Run the full test suite (no physical PLC required):

```bash
RUSTFLAGS="-D warnings" cargo test --all-targets
```

Included test suites:
- **`tests/conformance_vectors.rs`**: Verifies all **72 HarpoS7 SessionKey known-answer vectors** (S7-1500, S7-1200, S7-PLCSIM), real S7-1500 **`DB_AllTypes_Std`** symbolic browse expansion, `s7commplus-lean` wire codec invariants, and `WriteForm` / `Softdatatype` roundtrips.
- **`tests/golden_capture.rs`**: Verifies wire-exact TPKT/COTP framing, VLQ/PValue encoding, `InitSsl`, `CreateObject`, `Explore`, `GetMultiVariables`, and `SetMultiVariables` PDU byte layouts.
- **`tests/mock_plc_e2e.rs`**: In-process `tokio::io::duplex` end-to-end tests exercising Plain V1, Non-TLS V3 CSI (S7-1500 & PLCSIM `FeedForward` multi-fragment HMAC + auto SessionKey renewal), TLS fallback, interleaved `SystemEvent`, symbolic browsing, typed R/W, and dual-constraint batch chunking.

---

## Disclaimer & Safety Notice / 免责声明与安全提示

- **Unofficial Implementation**: Siemens, SIMATIC, S7-1200, S7-1500, S7-PLCSIM, and TIA Portal are registered trademarks of Siemens AG. This project is an independent, unofficial implementation of the S7CommPlus protocol maintained by **Huishuo Tech (辉烁科技)** and contributors, and is **not affiliated with, endorsed by, or supported by Siemens AG**.
- **Industrial Safety**: Always validate read/write behavior against isolated test controllers or PLCSIM before connecting to production equipment. Never rely on unofficial protocol libraries for safety-critical (SIL / Fail-Safe) control loops.

---

## License & Attribution / 开源许可与致谢

Dual-licensed under either of:

- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))
- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))

at your option. This repository contains **zero GPL or LGPL code, binaries, or dictionary files**.

See [`NOTICE`](NOTICE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for Apache-2.0 §4(d) attributions and full verbatim MIT copyright notices for protocol insights and conformance fixtures adapted from:
- [`gijzelaerr/s7commplus-rust`](https://github.com/gijzelaerr/s7commplus-rust) (MIT License)
- [`bonk-dev/HarpoS7`](https://github.com/bonk-dev/HarpoS7) (MIT License)

See [`CHANGELOG.md`](CHANGELOG.md) for version history.
