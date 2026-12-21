//! Live Siemens S7-1200 / S7-1500 hardware verification for native S7CommPlus push subscriptions.
//!
//! Run against a real PLC:
//!   S7PLUS_ADDR=<plc-ip>:102 cargo test --test live_subscription -- --ignored --nocapture

use s7commplus_rs::{
    subscription_route_mode, ConnectOptions, S7CommPlusClient, SubscriptionOptions, TransportMode,
};
use std::time::{Duration, Instant};

fn plc_addr() -> String {
    std::env::var("S7PLUS_ADDR").unwrap_or_else(|_| "127.0.0.1:102".to_string())
}

#[tokio::test]
#[ignore = "requires physical Siemens S7-1200/1500 PLC reachable at S7PLUS_ADDR"]
async fn live_native_subscription_push_cycle_and_demux() {
    let addr = plc_addr();
    let opts = ConnectOptions {
        transport_mode: TransportMode::Auto,
        connect_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(10),
        ..ConnectOptions::default()
    };

    let mut client = S7CommPlusClient::connect(&addr, opts)
        .await
        .expect("connect to PLC");
    println!(
        "[LIVE-SUB] Connected: mode={:?}, session_id=0x{:08X}, session_id2=0x{:08X}, resources={:?}",
        client.active_security_mode(),
        client.session_id(),
        client.session_id2(),
        client.resources()
    );

    let catalog = client.browse_symbols().await.expect("browse symbols");
    println!("[LIVE-SUB] Catalog loaded: {} tags", catalog.len());

    // Pick a hardware-ticking clock tag if present, plus any available tags
    let clock_candidates = [
        "MArea.Clock_Byte",
        "MArea.Clock_10Hz",
        "MArea.Clock_5Hz",
        "MArea.Clock_2Hz",
    ];
    let clock_tag = clock_candidates
        .iter()
        .find_map(|name| catalog.resolve(name).cloned())
        .expect("PLC must expose MArea.Clock_Byte or MArea.Clock_10Hz for live clock push test");
    println!(
        "[LIVE-SUB] Using clock tag: {} (addr={})",
        clock_tag.name,
        clock_tag.address().to_access_string()
    );

    // 1. Probe exact hardware minimum cycle time accepted by S7-1516 firmware
    for cycle_ms in [0u32, 10, 20, 50, 75, 90, 99, 100] {
        let sub_opts = SubscriptionOptions {
            cycle_time_ms: cycle_ms,
            route_mode: subscription_route_mode::ON_CHANGE_ONLY,
            credit_limit: -1,
            delay_time_ms: None,
            name: Some(format!("MinCycleProbe_{cycle_ms}")),
        };
        match client
            .create_subscription(&[clock_tag.address()], sub_opts)
            .await
        {
            Ok(h) => {
                println!("[LIVE-SUB] cycle={cycle_ms}ms -> ACCEPTED (object_id=0x{:08X}, negotiated={:?})", h.object_id, h.negotiated_cycle_time_ms);
                // Measure 5 pushes if accepted
                let mut ts = Vec::new();
                for _ in 0..6 {
                    if let Some(n) = client
                        .recv_notification_timeout(Duration::from_millis(500))
                        .await
                        .unwrap()
                    {
                        if n.subscription_object_id == h.object_id {
                            if let Some(t) = n.timestamp_us {
                                ts.push(t);
                            }
                        }
                    }
                }
                let deltas: Vec<f64> = ts
                    .windows(2)
                    .map(|w| (w[1] - w[0]) as f64 / 1000.0)
                    .collect();
                println!("  -> sample plc_ts deltas (ms): {deltas:?}");
                client
                    .delete_subscription(h.object_id)
                    .await
                    .expect("delete");
                while client.try_recv_notification().unwrap().is_some() {}
            }
            Err(e) => {
                println!("[LIVE-SUB] cycle={cycle_ms}ms -> REJECTED ({e})");
            }
        }
    }

    // 2. Test exact Subscription.cs defaults (100ms, route_mode=0x14, credit=10) AND route_mode=0x20, credit=-1
    for (label, cycle_ms, route_mode, credit_limit) in [
        (
            "compat_100ms_0x14_c10",
            100u32,
            subscription_route_mode::CYCLIC_HEARTBEAT,
            10i16,
        ),
        (
            "rbe_100ms_0x20_c-1",
            100u32,
            subscription_route_mode::ON_CHANGE_ONLY,
            -1i16,
        ),
    ] {
        let sub_opts = SubscriptionOptions {
            cycle_time_ms: cycle_ms,
            route_mode,
            credit_limit,
            delay_time_ms: None,
            name: Some(format!("SubProbe_{label}")),
        };
        let handle = match client
            .create_subscription(&[clock_tag.address()], sub_opts)
            .await
        {
            Ok(h) => h,
            Err(e) => {
                println!("[LIVE-SUB] {label} (cycle={cycle_ms}ms, route=0x{route_mode:02X}, credit={credit_limit}) -> REJECTED: {e}");
                continue;
            }
        };
        println!(
            "[LIVE-SUB] Created {label} -> object_id=0x{:08X}, negotiated={:?}",
            handle.object_id, handle.negotiated_cycle_time_ms
        );

        let mut intervals_ms = Vec::new();
        let mut last_rx: Option<Instant> = None;
        let mut last_plc_ts: Option<u64> = None;
        let mut plc_deltas_ms = Vec::new();
        let mut received = 0usize;
        let mut next_credit = credit_limit;
        let target = 20usize;
        let deadline = Instant::now() + Duration::from_secs(4);

        while received < target && Instant::now() < deadline {
            match client
                .recv_notification_timeout(Duration::from_millis(500))
                .await
                .expect("recv_notification_timeout")
            {
                Some(noti) => {
                    if noti.subscription_object_id != handle.object_id {
                        continue;
                    }
                    let now = Instant::now();
                    if let Some(prev) = last_rx {
                        intervals_ms.push(now.duration_since(prev).as_secs_f64() * 1000.0);
                    }
                    last_rx = Some(now);
                    if let (Some(prev_ts), Some(cur_ts)) = (last_plc_ts, noti.timestamp_us) {
                        if cur_ts >= prev_ts {
                            plc_deltas_ms.push((cur_ts - prev_ts) as f64 / 1000.0);
                        }
                    }
                    last_plc_ts = noti.timestamp_us;
                    if received < 3 {
                        let decoded: Vec<_> = noti
                            .values
                            .iter()
                            .map(|(k, v)| (*k, clock_tag.decode_pvalue(v)))
                            .collect();
                        println!(
                            "  noti #{received}: seq={} tick={} ts_us={:?} cc={} vals={:?} errs={:?}",
                            noti.sequence_number,
                            noti.credit_tick,
                            noti.timestamp_us,
                            noti.change_counter,
                            decoded,
                            noti.item_errors
                        );
                    }
                    received += 1;
                    if credit_limit > 0 && i16::from(noti.credit_tick) >= next_credit - 1 {
                        next_credit = (next_credit + 5) % 255;
                        if next_credit == 0 {
                            next_credit = 5;
                        }
                        client
                            .set_subscription_credit_limit(handle.object_id, next_credit, false)
                            .await
                            .expect("refresh credit");
                    }
                }
                None => {
                    println!("  [timeout waiting for noti #{received} for {label}]");
                    break;
                }
            }
        }

        intervals_ms.sort_by(|a, b| a.total_cmp(b));
        plc_deltas_ms.sort_by(|a, b| a.total_cmp(b));
        let p50_wall = intervals_ms
            .get(intervals_ms.len() / 2)
            .copied()
            .unwrap_or(0.0);
        let min_wall = intervals_ms.first().copied().unwrap_or(0.0);
        let p50_plc = plc_deltas_ms
            .get(plc_deltas_ms.len() / 2)
            .copied()
            .unwrap_or(0.0);
        let min_plc = plc_deltas_ms.first().copied().unwrap_or(0.0);
        println!(
            "[LIVE-SUB] {label}: received={received}/{target}, wall_delta min={min_wall:.2}ms p50={p50_wall:.2}ms | plc_ts_delta min={min_plc:.2}ms p50={p50_plc:.2}ms"
        );

        client
            .delete_subscription(handle.object_id)
            .await
            .expect("delete_subscription");
        while client.try_recv_notification().unwrap().is_some() {}
    }

    // 3. Test credit-limited mode (credit_limit = 5) with live credit refresh at 100ms
    let h_credit = client
        .create_subscription(
            &[clock_tag.address()],
            SubscriptionOptions {
                cycle_time_ms: 100,
                route_mode: subscription_route_mode::ON_CHANGE_ONLY,
                credit_limit: 5,
                delay_time_ms: None,
                name: Some("SubCreditTest".into()),
            },
        )
        .await
        .expect("create credit-limited subscription");

    let mut next_credit: i16 = 5;
    let mut credit_notis = 0usize;
    let mut credit_refreshes = 0usize;
    let deadline = Instant::now() + Duration::from_secs(3);
    while credit_notis < 18 && Instant::now() < deadline {
        if let Some(noti) = client
            .recv_notification_timeout(Duration::from_millis(500))
            .await
            .expect("recv credit noti")
        {
            if noti.subscription_object_id != h_credit.object_id {
                continue;
            }
            credit_notis += 1;
            if i16::from(noti.credit_tick) >= next_credit - 1 {
                next_credit = (next_credit + 5) % 255;
                if next_credit == 0 {
                    next_credit = 5;
                }
                client
                    .set_subscription_credit_limit(h_credit.object_id, next_credit, false)
                    .await
                    .expect("refresh credit limit");
                credit_refreshes += 1;
            }
        }
    }
    println!(
        "[LIVE-SUB] Credit-limited mode: received={credit_notis}/18, refreshes={credit_refreshes}"
    );
    assert!(
        credit_notis >= 15,
        "credit refresh should sustain >15 notifications past initial limit 5, got {credit_notis}"
    );
    client
        .delete_subscription(h_credit.object_id)
        .await
        .expect("delete credit sub");
    while client.try_recv_notification().unwrap().is_some() {}

    // 4. Test 2 simultaneous subscriptions + interleaved active read_multi on the SAME session
    //    (use 250ms on Clock_Byte for sub2 so it doesn't phase-lock onto 10Hz 100ms period!)
    let clock_2hz = catalog
        .resolve("MArea.Clock_2Hz")
        .or_else(|| catalog.resolve("MArea.Clock_Byte"))
        .cloned()
        .unwrap_or_else(|| clock_tag.clone());
    let h1 = client
        .create_subscription(
            &[clock_tag.address()],
            SubscriptionOptions::with_cycle_ms(100),
        )
        .await
        .expect("sub 1");
    let h2 = client
        .create_subscription(
            &[clock_2hz.address()],
            SubscriptionOptions::with_cycle_ms(150),
        )
        .await
        .expect("sub 2");
    println!(
        "[LIVE-SUB] Concurrent subs created: sub1=0x{:08X} ({}, 100ms), sub2=0x{:08X} ({}, 150ms)",
        h1.object_id, clock_tag.name, h2.object_id, clock_2hz.name
    );

    let mut c1 = 0usize;
    let mut c2 = 0usize;
    for round in 0..6 {
        // Perform interleaved active read_multi while BOTH push subscriptions are firing
        let (vals, errs) = client
            .read_multi(&[clock_tag.address(), clock_2hz.address()])
            .await
            .expect("interleaved read_multi");
        assert_eq!(errs, vec![0, 0]);
        assert!(vals[0].is_some() && vals[1].is_some());

        // Drain notifications for 250ms
        let end = Instant::now() + Duration::from_millis(250);
        while Instant::now() < end {
            if let Some(noti) = client
                .recv_notification_timeout(Duration::from_millis(40))
                .await
                .expect("recv demux noti")
            {
                if noti.subscription_object_id == h1.object_id {
                    c1 += 1;
                } else if noti.subscription_object_id == h2.object_id {
                    c2 += 1;
                }
            }
        }
        if round == 5 {
            println!("[LIVE-SUB] Concurrent 2-sub + interleaved read_multi: sub1_notis={c1}, sub2_notis={c2}");
        }
    }
    assert!(
        c1 >= 5 && c2 >= 3,
        "both concurrent subscriptions should deliver pushes (c1={c1}, c2={c2})"
    );

    client
        .delete_subscription(h1.object_id)
        .await
        .expect("del h1");
    client
        .delete_subscription(h2.object_id)
        .await
        .expect("del h2");
    while client.try_recv_notification().unwrap().is_some() {}

    // 5. Large-scale 500-tag single native subscription (multi-fragment CreateObject + initial push + RBE delta!)
    let mut big_addrs = vec![clock_tag.address()];
    for tag in catalog.iter() {
        if big_addrs.len() >= 500 {
            break;
        }
        if tag.name != clock_tag.name && tag.hmi_accessible {
            big_addrs.push(tag.address());
        }
    }
    let t_create = Instant::now();
    let h_big = client
        .create_subscription(&big_addrs, SubscriptionOptions::with_cycle_ms(100))
        .await
        .expect("500-tag native subscription");
    let create_ms = t_create.elapsed().as_secs_f64() * 1000.0;
    let init_noti = client
        .recv_notification_timeout(Duration::from_secs(3))
        .await
        .expect("500-tag initial noti")
        .expect("expected initial 500-tag push");
    let init_ms = t_create.elapsed().as_secs_f64() * 1000.0;
    let delta_noti = client
        .recv_notification_timeout(Duration::from_secs(1))
        .await
        .expect("500-tag delta noti")
        .expect("expected 500-tag RBE delta push");
    println!(
        "[LIVE-SUB] 500-tag native sub: create={create_ms:.1}ms, initial_push={init_ms:.1}ms (vals={}, errs={}) | next RBE delta: vals={} (only changed tags!)",
        init_noti.values.len(),
        init_noti.item_errors.len(),
        delta_noti.values.len()
    );
    assert!(
        init_noti.values.len() >= 450,
        "expected ~500 initial values, got {}",
        init_noti.values.len()
    );
    assert!(
        delta_noti.values.len() < 50,
        "expected tiny RBE delta notification, got {} values",
        delta_noti.values.len()
    );
    client
        .delete_subscription(h_big.object_id)
        .await
        .expect("del h_big");

    client.disconnect().await.expect("disconnect");
    println!("[LIVE-SUB] ALL LIVE NATIVE SUBSCRIPTION PROBES PASSED!");
}
