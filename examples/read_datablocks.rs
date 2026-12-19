//! Connect to an S7-1200/1500/PLCSIM PLC over TLS 1.3 or Non-TLS V3 CSI / Plain V1,
//! discover DataBlocks & symbolic tags, and batch-read sample variables.
//!
//! Usage:
//!   cargo run --example read_datablocks -- 10.10.10.10:102
//!   cargo run --example read_datablocks -- 10.10.10.10:102 --non-tls --browse-symbols
//!   cargo run --example read_datablocks -- 10.10.10.10:102 --auto --password mypass
//!   cargo run --example read_datablocks -- 10.10.10.10:102 --ca-pem /path/to/plc-ca.pem

use s7commplus_rs::{ConnectOptions, ItemAddress, S7CommPlusClient, TlsVerifyMode, TransportMode};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let mut args = std::env::args().skip(1);
    let addr = args
        .next()
        .or_else(|| std::env::var("S7_PLC_ADDR").ok())
        .unwrap_or_else(|| "10.10.10.10:102".to_string());

    let mut opts = ConnectOptions::default();
    let mut browse_symbols = false;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--non-tls" | "--nontls" => opts.transport_mode = TransportMode::NonTls,
            "--auto" => opts.transport_mode = TransportMode::Auto,
            "--ca-pem" => {
                let path = args.next().ok_or("expected path argument after --ca-pem")?;
                opts.tls_verify = TlsVerifyMode::VerifyWithCaPem(PathBuf::from(path));
            }
            "--verify-system" => {
                opts.tls_verify = TlsVerifyMode::SystemDefault;
            }
            "--password" => {
                opts.password = Some(args.next().ok_or("expected password after --password")?);
            }
            "--username" => {
                opts.username = Some(args.next().ok_or("expected username after --username")?);
            }
            "--browse-symbols" => browse_symbols = true,
            other => {
                return Err(format!("unknown argument `{other}`").into());
            }
        }
    }

    println!(
        "Connecting to S7CommPlus PLC at {addr} (mode={:?}, tls_verify={:?})...",
        opts.transport_mode, opts.tls_verify
    );
    let mut client = S7CommPlusClient::connect(&addr, opts).await?;

    let limits = client.resources();
    println!(
        "Session 0x{:08X} established via {:?} (max read tags={}, max write tags={})",
        client.session_id(),
        client.active_security_mode(),
        limits.tags_per_read_max,
        limits.tags_per_write_max
    );

    if browse_symbols {
        let catalog = client.browse_symbols().await?;
        println!(
            "Browsed {} symbolic tags (showing first 20):",
            catalog.len()
        );
        for tag in catalog.iter().take(20) {
            println!(
                "  {:<40} {:<12} area=0x{:08X} lids={:?}",
                tag.name,
                s7commplus_rs::softdatatype_name(tag.softdatatype),
                tag.access_area,
                tag.lids
            );
        }
    } else {
        let dbs = client.explore_datablocks().await?;
        println!("Discovered {} DataBlocks:", dbs.len());
        for db in &dbs {
            println!(
                "  DB{:<5} {:<32} RID=0x{:08X}",
                db.block_number, db.name, db.relation_id
            );
        }

        if let Some(first_db) = dbs.first() {
            let sample_addrs = vec![
                ItemAddress::for_datablock(first_db.block_number, vec![1]),
                ItemAddress::for_datablock(first_db.block_number, vec![2]),
            ];
            let (values, errors) = client.read_multi(&sample_addrs).await?;
            println!(
                "Sample reads from DB{} ({}):",
                first_db.block_number, first_db.name
            );
            for ((item, val), err) in sample_addrs.iter().zip(values).zip(errors) {
                println!(
                    "  {} => {:?} (status=0x{err:X})",
                    item.to_access_string(),
                    val
                );
            }
        }
    }

    client.disconnect().await?;
    println!("Disconnected cleanly.");
    Ok(())
}
