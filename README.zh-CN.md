# `s7commplus-rs`

[English](README.md) | **简体中文**

[![Crates.io](https://img.shields.io/crates/v/s7commplus-rs.svg)](https://crates.io/crates/s7commplus-rs)
[![Docs.rs](https://docs.rs/s7commplus-rs/badge.svg)](https://docs.rs/s7commplus-rs)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](#开源许可与致谢)
[![Rust 1.82+](https://img.shields.io/badge/rust-1.82%2B-orange.svg)](#安装使用)
[![Unsafe: Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](#)

纯 Rust 异步西门子 **S7CommPlus（`S7-1200` / `S7-1500` / `S7-PLCSIM`）** 协议栈：`#![forbid(unsafe_code)]`，零 OpenSSL / C / FFI 依赖。

完整支持纯 Rust TLS 1.3/1.2（`rustls`）、非 TLS V3 CSI（`SessionKey`）、Plain V1、密码/UMAC 认证、在线全局符号变量树浏览与原生硬件推送订阅。

---

## 核心能力

- **三种传输模式（`TransportMode`）**：
  - **TLS 1.3 / 1.2（`TransportMode::Tls`）**：基于纯 Rust `rustls`（`ring`）在 TPKT + ISO 8073 COTP 之上建立加密隧道；限定 `X25519` 密钥交换以适配西门子 PLC 固件，支持 TIA Portal 自签 PLC CA 校验（`CaOrListed`）、证书 SHA-256 指纹固定（`TlsVerifyMode::VerifySha256Pin`）、RFC 5705 `EXPERIMENTAL_OMS` 密钥材料导出，以及 **Legacy（SHA-1 XOR）** 与 **New UMAC（AES-256-CBC/PKCS7）** 密码认证。
  - **非 TLS V3 CSI / SessionKey（`TransportMode::NonTls`）**：跳过 `InitSsl`，完整内置纯 Rust HarpoS7 握手密码学，覆盖 **S7-1500（`00`）**、**S7-1200（`01`）** 与 **S7-PLCSIM（`03`）**（通过全部 72 组已知答案向量逐字节验证）；支持 V3 HMAC-SHA256 三模式分片校验（`Independent` / 固件 `StateResume` / PLCSIM `FeedForward`）、家族公钥自动探测、V1 密码认证与 25 分钟自动 `SessionKey` 续期。
  - **Plain V1 与自动协商（`TransportMode::Auto`）**：优先尝试 TLS，若目标 PLC 未启用安全 PG/PC 通信则自动回退至非 TLS V3 CSI 或 Plain V1。
- **在线全局符号浏览与全量数据类型编解码**：
  - 全量浏览（`browse_symbols`）与按块懒加载（`explore_datablocks_filtered` + `resolve_datablock_type_info` + `explore_type_info`），覆盖全部全局数据块（DB）及 5 大过程区（`IArea`、`QArea`、`MArea`、`S7Timers`、`S7Counters`）。
  - 完整递归展开嵌套 `Struct` / `UDT` / `FB` 及一维/多维数组（自动处理 `BBOOL` 8-bit 步长对齐与结构体数组 `.1` LID 插入）。
  - 纳秒级精度西门子 `Softdatatype` 编解码（`STRING`、`WSTRING`、`DATE`、`TIMEOFDAY`、`TIME`、`S5TIME`、`DATE_AND_TIME`、`LTIME`、`LTOD`、`LDT`、`DTL`、标量与数组），并按硬件写入规范（`WriteForm`）精确编码。
  - 经典非优化 DB 原始字节区间读写（`read_classic_db` / `write_classic_db`，`LID = [3, offset, len]`）。
- **原生硬件推送订阅（`CLASS_SUBSCRIPTION = 1001` 与 `0x33 Notification`）**：
  - 支持在会话 `SubscriptionContainer` 内创建原生推送订阅（`create_subscription`），支持 **`RouteMode = 0x20`（纯变更 RBE 硬件推送）** 与 **`0x14`（周期心跳）**，支持 **`CreditLimit = -1`（无限推送免续约）** 及有限额度流控（`set_subscription_credit_limit`）。
  - 完整解码 `opcode::NOTIFICATION (0x33)`（含 S7-1500 微秒级 PLC UTC 时间戳、`0x9B` VLQ / S7-1200 `0x92` 项引用、逐点错误码与可选报警对象），支持单条连接内多订阅按 `subscription_object_id` 多路复用与 `delete_subscription` 槽位回收。
  - `CotpStream::recv_dt` 与 `recv_notification()` 均实现 **100% Cancel-Safe**，可直接放入 `tokio::select!` 与并发 `read_multi` / `write_multi` 无锁共存。
- **协议一致性与可测试性**：
  - 对齐 `s7commplus-lean` 线协议不变量与真实 S7-1500 `DB_AllTypes_Std` 浏览样本：支持 `0x80`/`0x90` 标志位、`opcode::RESPONSE2`、条件 `PObject::attribute_flags`、请求响应间交错 `SystemEvent (0xFE)` 与异步 `0x33` 通知缓存、严格 VLQ 溢出校验，以及按协商 `tags_per_read_max` + `max_request_bytes` 双约束自动分批。
  - `CotpStream<S>` 与 `S7CommPlusClient<S>` 均泛型化支持任意 `AsyncRead + AsyncWrite + Unpin`，支持基于 `tokio::io::duplex` 的零网络端到端仿真 PLC 测试。

---

## 协议与控制器支持矩阵

| 传输 / 安全模式 | 适用控制器 | 协议版本 | 认证 / Legitimation |
| :--- | :--- | :--- | :--- |
| `TransportMode::Tls` | S7-1200（FW ≥ V4.5）、S7-1500（FW ≥ V2.9）、S7-1200 G2、S7-PLCSIM Advanced | 基于 TLS 1.3 / 1.2 的 V2 | TLS Legacy（SHA-1 XOR）与 TLS 1.3 New UMAC（AES-256-CBC + `EXPERIMENTAL_OMS`） |
| `TransportMode::NonTls`（V3 CSI） | S7-1500、S7-1200、S7-PLCSIM（关闭安全 PG/PC 通信） | V3（HMAC-SHA256 + SessionKey） | V1 SessionKey 密码认证（248B / 284B）+ 25 分钟自动续期 |
| `TransportMode::NonTls`（Plain） | 未启用 TLS 或 SessionKey 的旧版 S7-1200 / S7-1500 | V1 | 无 |
| `TransportMode::Auto` | 混合车间控制器集群 | TLS → V3 CSI / Plain V1 自动回退 | 按协商结果自动匹配 |

---

## 安装使用

直接从 [crates.io](https://crates.io/crates/s7commplus-rs) 添加依赖：

```bash
cargo add s7commplus-rs
```

或在 `Cargo.toml` 中声明：

```toml
[dependencies]
s7commplus-rs = "0.3"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

最低支持 Rust 版本（MSRV）：**Rust 1.82**（`edition = "2021"`）。

---

## 快速上手

### 1. 自动协商、符号浏览与强类型标签读写

```rust,no_run
use s7commplus_rs::{ConnectOptions, S7CommPlusClient, S7TagValue, TransportMode};

#[tokio::main]
async fn main() -> s7commplus_rs::Result<()> {
    let opts = ConnectOptions {
        transport_mode: TransportMode::Auto,
        password: None, // 若 PLC 启用了访问保护，填写 Some("secret".into())
        ..ConnectOptions::default()
    };

    let mut client = S7CommPlusClient::connect("10.10.10.10:102", opts).await?;
    println!(
        "Connected: session=0x{:08X}, mode={:?}",
        client.session_id(),
        client.active_security_mode()
    );

    // 在线浏览全局符号变量树（DB 及 I/Q/M/定时器/计数器）
    let catalog = client.browse_symbols().await?;
    println!("Discovered {} symbolic tags", catalog.len());

    // 按符号路径批量读取
    let values = client
        .read_symbolic_tags(&["MotorCtrl.Speed", "MotorCtrl.Running"])
        .await?;
    println!("Read results: {:?}", values);

    // 按硬件规范 WriteForm 批量写入
    client
        .write_symbolic_tags(&[
            ("MotorCtrl.Speed", S7TagValue::Real(1450.5)),
            ("MotorCtrl.Label", S7TagValue::String("AUTO".into())),
        ])
        .await?;

    // 非优化经典 DB 原始字节区间读取
    let raw = client.read_classic_db(10, 0, 16).await?;
    println!("DB10[0..16] = {:02X?}", raw);

    client.disconnect().await?;
    Ok(())
}
```

### 2. 原生硬件推送订阅（`0x33 Notification`，零轮询）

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

// RouteMode = 0x20（纯变更 RBE 推送）+ CreditLimit = -1（无限额度免续约）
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

### 3. 证书指纹固定或 TIA Portal CA 校验（TLS 模式）

```rust,no_run
use s7commplus_rs::{ConnectOptions, S7CommPlusClient, TlsVerifyMode, TransportMode};
use std::path::PathBuf;

# async fn connect_tls() -> s7commplus_rs::Result<()> {
let opts = ConnectOptions {
    transport_mode: TransportMode::Tls,
    tls_verify: TlsVerifyMode::VerifyWithCaPem(PathBuf::from("plc-ca.pem")),
    // 或直接固定 PLC 证书 SHA-256 指纹：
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

### 4. 命令行示例

```bash
# 默认 TLS 模式：列出数据块并读取示例点位
cargo run --example read_datablocks -- 10.10.10.10:102

# 自动协商（TLS 优先，自动回退非 TLS V3 CSI / Plain V1）并浏览完整符号树
cargo run --example read_datablocks -- 10.10.10.10:102 --auto --browse-symbols

# 显式指定非 TLS V3 CSI 模式并附带 PLC 密码
cargo run --example read_datablocks -- 10.10.10.10:102 --non-tls --password mypass --browse-symbols

# 使用导出的 TIA Portal CA PEM 证书进行 TLS 校验
cargo run --example read_datablocks -- 10.10.10.10:102 --ca-pem /path/to/plc-ca.pem
```

---

## 模块结构

```text
src/
├── lib.rs             # Crate 入口（#![forbid(unsafe_code)]）与公开重导出
├── client.rs          # 异步 S7CommPlusClient<S>：连接、Auto/TLS/NonTls、浏览、读写与续期
├── transport/
│   ├── cotp.rs        # 基于泛型 AsyncRead + AsyncWrite 的 RFC 1006 TPKT + ISO 8073 COTP 组帧
│   └── tls.rs         # 纯 Rust rustls（ring、X25519、CaOrListed、SHA-256 指纹、EXPERIMENTAL_OMS）
├── session_key/       # 纯 Rust HarpoS7 密码学（PRESENT-80、GF(2^160-47)、PLCSIM P-256、公钥）
├── keyed.rs           # V3 HMAC-SHA256 组帧、三模式分片校验、SessionKey 与 PAOM 辅助
├── legitimation.rs    # 固件感知 TLS Legacy（SHA-1 XOR）与 TLS 1.3 New UMAC（AES-256-CBC）
├── codec/             # VLQ、PValue、PObject 与 PDU 分片重组
├── pdu/               # CreateObject、InitSsl、Explore、Get/SetMultiVariables、Subscription、Substreamed、SystemEvent
├── browse.rs          # 全局符号树与 TypeInfo/UDT/Array/BBOOL 递归展开
├── catalog.rs         # SymbolCatalog、路径规范化、wire_type 与 WriteForm 规则
├── values.rs          # 强类型 S7TagValue 编解码（字符串、日期时间、LTIME/LDT/DTL、数组）
├── consts.rs          # 协议操作码、功能码、数据类型 ID、错误与访问常量
└── error.rs           # 结构化 S7Error 与 Result<T>
```

---

## 测试与验证

运行全套测试（无需真实物理 PLC）：

```bash
RUSTFLAGS="-D warnings" cargo test --all-targets
```

> **Windows 构建提示**：在 Windows 下推荐使用默认的 **`x86_64-pc-windows-msvc`** 工具链（CI 已覆盖验证）。若受限必须使用 **`x86_64-pc-windows-gnu`**（MinGW）工具链，请添加 `-j 1`（例如 `cargo build -j 1` / `cargo test -j 1`），以规避并行编译 `windows-sys` 及 `cc`（`ring`）时的 Windows GNU jobserver 命名管道死锁问题。

包含的测试套件：
- **`tests/conformance_vectors.rs`**：验证全部 **72 组 HarpoS7 SessionKey 已知答案向量**（S7-1500、S7-1200、S7-PLCSIM）、真实 S7-1500 **`DB_AllTypes_Std`** 符号浏览展开、`s7commplus-lean` 线协议编解码不变量及 `WriteForm` / `Softdatatype` 往返测试。
- **`tests/golden_capture.rs`**：验证 TPKT/COTP 帧、VLQ/PValue 编码以及 `InitSsl`、`CreateObject`、`Explore`、`GetMultiVariables`、`SetMultiVariables` PDU 字节级布局。
- **`tests/mock_plc_e2e.rs`**：进程内 `tokio::io::duplex` 端到端测试，覆盖 Plain V1、非 TLS V3 CSI（S7-1500 与 PLCSIM `FeedForward` 多分片 HMAC + 自动 SessionKey 续期）、TLS 回退、交错 `SystemEvent`、符号浏览、强类型读写与双约束自动分批。

---

## 免责声明与安全提示

- **非官方实现**：Siemens、SIMATIC、S7-1200、S7-1500、S7-PLCSIM 与 TIA Portal 为 Siemens AG 注册商标。本项目为 **辉烁科技（Huishuo Tech）** 与社区贡献者维护的独立非官方 S7CommPlus 协议实现，与 Siemens AG **无隶属、背书或支持关系**。
- **工业安全**：接入生产设备前请务必先在隔离测试控制器或 PLCSIM 上充分验证读写行为。切勿将非官方协议库用于安全关键（SIL / 故障安全 Fail-Safe）控制回路。

---

## 开源许可与致谢

本项目采用双重开源许可，你可任选其一遵守：

- **Apache License, Version 2.0**（[`LICENSE-APACHE`](LICENSE-APACHE)）
- **MIT License**（[`LICENSE-MIT`](LICENSE-MIT)）

本仓库**不包含任何 GPL 或 LGPL 代码、二进制文件或字典文件**。

有关 Apache-2.0 §4(d) 归属声明及所借鉴协议细节与一致性测试样本的完整 MIT 版权原文，请参阅 [`NOTICE`](NOTICE) 与 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)：
- [`gijzelaerr/s7commplus-rust`](https://github.com/gijzelaerr/s7commplus-rust)（MIT License）
- [`bonk-dev/HarpoS7`](https://github.com/bonk-dev/HarpoS7)（MIT License）

版本演进记录详见 [`CHANGELOG.md`](CHANGELOG.md)。
