//! Network-wide step convergence and managed-state ordering across steps.

use super::*;

/// The field fault both ways (+3 h 49 min, then -4 h), clean and with 30% loss
/// on the radio: every board, including those behind a relay, follows the
/// station within seconds; nobody is left seconds-to-hours apart.
#[test]
fn hours_long_station_steps_converge_network_wide_in_seconds() {
    for (loss, limit_ms) in [(0.0, 5_000), (0.3, 15_000)] {
        for seed in [1u64, 0x5eed] {
            let label = format!("loss {loss} seed {seed}");
            let mut net = synced_on_stale_station(loss, seed);
            assert_locked_together(&net, &label);
            assert_eq!(net.epochs(), vec![0; 5], "{label}: no step yet");

            // The operator sets real UTC: 3 h 49 min forward.
            net.station_sets(UTC + net.mono());
            let station = net.nodes[GS].timesync_status().unwrap();
            let step = station.last_step.unwrap();
            assert_eq!(step.reason, TimeSyncStepReason::LocalSource, "{label}");
            assert!(
                step.delta_ns.abs_diff(FIELD_OFFSET as i64 * 1_000_000) < 50_000_000,
                "{label}: {step:?}"
            );
            assert_eq!((step.from_epoch, step.to_epoch), (0, 1), "{label}");
            let coarse = net.converge(&BOARDS, 50, 3_000);
            let took = coarse + net.converge(&BOARDS, 2, limit_ms);
            println!(
                "{label}: +{FIELD_OFFSET} ms step: every board within 50 ms after {coarse} ms, 2 ms after {took} ms"
            );
            net.run(30_000);
            assert_locked_together(&net, &label);
            assert_eq!(net.epochs(), vec![1; 5], "{label}");
            for &n in &BOARDS {
                let st = net.nodes[n].timesync_status().unwrap();
                assert_eq!(
                    st.last_step.unwrap().reason,
                    TimeSyncStepReason::SourceEpoch,
                    "{label}"
                );
            }

            // And four hours back (a wrong correction undone).
            net.station_sets(UTC + net.mono() - 4 * HOUR);
            let coarse = net.converge(&BOARDS, 50, 3_000);
            let took = coarse + net.converge(&BOARDS, 2, limit_ms);
            println!(
                "{label}: -4 h step: every board within 50 ms after {coarse} ms, 2 ms after {took} ms"
            );
            net.run(30_000);
            assert_locked_together(&net, &label);
            assert_eq!(net.epochs(), vec![2; 5], "{label}");
        }
    }
}

/// Below the step threshold a correction is slewed at the reference rate,
/// which followers track as a frequency change: they stay locked and within
/// milliseconds of the station the whole time, and no epoch starts. Above it,
/// the station steps. With steps inhibited (flight), even hours are slewed
/// and the network still stays together.
#[test]
fn slew_below_the_step_threshold_step_above_and_inhibited_steps_slew() {
    let mut net = synced_on_stale_station(0.3, 7);
    // 900 ms off: slewed at 20 ppm.
    net.station_sets(net.nodes[GS].network_time_ms().unwrap() + 900);
    let st = net.nodes[GS].timesync_status().unwrap();
    assert_eq!(st.steps, 0, "{st:?}");
    let gs_before = net.nodes[GS].network_time_ms().unwrap();
    let mut worst = 0u64;
    for _ in 0..60 {
        net.run(1_000);
        for &n in &BOARDS {
            worst = worst.max(net.offset_ms(n).unwrap().unsigned_abs());
        }
    }
    let gs_after = net.nodes[GS].network_time_ms().unwrap();
    // 60 s at 20 ppm moves the station 1.2 ms beyond real time, no more.
    let slewed = (gs_after - gs_before) as i64 - 60_000;
    assert!((1..=2).contains(&slewed), "slewed {slewed} ms in 60 s");
    assert!(
        worst <= 3,
        "a board fell {worst} ms behind the slewing station"
    );
    assert_locked_together(&net, "while slewing");
    assert_eq!(net.epochs(), vec![0; 5]);

    // 1100 ms off: stepped, a new epoch.
    let gs_now = net.nodes[GS].network_time_ms().unwrap();
    net.station_sets(gs_now + 1_100);
    let st = net.nodes[GS].timesync_status().unwrap();
    assert_eq!(st.epoch, 1);
    assert!(st.last_step.unwrap().delta_ns.abs_diff(1_100_000_000) < 20_000_000);
    net.converge(&BOARDS, 20, 10_000);
    net.run(20_000);
    assert_locked_together(&net, "after the 1.1 s step");

    // Flight: steps inhibited. Four hours are slewed; the network stays together.
    net.nodes[GS].set_timesync_steps_allowed(false);
    let gs_now = net.nodes[GS].network_time_ms().unwrap();
    net.station_sets(gs_now + 4 * HOUR);
    assert!(!net.nodes[GS].step_local_network_time_ns(((gs_now + 4 * HOUR) * 1_000_000) as i64));
    let mut worst = 0u64;
    for _ in 0..60 {
        net.run(1_000);
        for &n in &BOARDS {
            worst = worst.max(net.offset_ms(n).unwrap().unsigned_abs());
        }
    }
    assert!(worst <= 3, "a board fell {worst} ms behind");
    assert_eq!(net.epochs(), vec![1; 5]);
    let st = net.nodes[GS].timesync_status().unwrap();
    assert!(!st.steps_allowed);
    assert!(
        st.offset_ns > 3 * HOUR as i64 * 1_000_000,
        "the rest is still being slewed: {st:?}"
    );
}

/// The step threshold is configurable: a station configured with 5 s slews a
/// 3 s correction and steps a 6 s one.
#[test]
fn step_threshold_is_configurable() {
    let cfg = TimeSyncConfig {
        step_threshold_ms: 5_000,
        ..station()
    };
    let now = Arc::new(AtomicU64::new(1_000));
    let gs = router("GS", cfg, &now);
    gs.try_set_local_network_time(PartialNetworkTime::from_unix_ms(UTC))
        .unwrap();
    gs.try_set_local_network_time(PartialNetworkTime::from_unix_ms(UTC + 3_000))
        .unwrap();
    assert_eq!(gs.network_time_epoch(), 0);
    assert_eq!(gs.network_time_ms(), Some(UTC));
    gs.try_set_local_network_time(PartialNetworkTime::from_unix_ms(UTC + 6_000))
        .unwrap();
    assert_eq!(gs.network_time_epoch(), 1);
    assert_eq!(gs.network_time_ms(), Some(UTC + 6_000));
}

// ---------------------------------------------------------------------------
// Ordering across a step: the managed FLIGHT_STATE cache.
// ---------------------------------------------------------------------------

const IDLE: u8 = 1;

const LAUNCH: u8 = 3;

const ABORT: u8 = 15;

fn cached(router: &Router, ty: DataType) -> Option<u8> {
    router.cached_managed_variable(ty).map(|p| p.payload()[0])
}

/// The station writes a state stamped with its network time, as the GS does.
fn station_writes(net: &Net, ty: DataType, ep: DataEndpoint, value: u8) -> Packet {
    let (ms, _) = net.nodes[GS].network_time_ms_with_epoch().unwrap();
    let pkt = Packet::new(ty, &[ep], "GS", ms, Arc::<[u8]>::from([value])).unwrap();
    net.nodes[GS].set_network_variable(pkt.clone()).unwrap();
    net.nodes[GS].own_network_variable(ty).unwrap_or(pkt)
}

/// After a 4 h step back, a write made after the step reaches every board and
/// supersedes the pre-step state (before: refused for 4 h as "older"); a late
/// copy of the pre-step Launch never re-applies; Abort always gets through.
#[test]
fn managed_state_orders_across_a_backward_step_and_refuses_pre_step_replays() {
    let (ty, ep) = flight_state();
    let mut net = synced_on_stale_station(0.0, 3);
    net.nodes[GS]
        .enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    for &n in &BOARDS {
        net.nodes[n]
            .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
            .unwrap();
    }
    // The station's clock is ahead this time: corrected 4 h back.
    let ahead = net.nodes[GS].network_time_ms().unwrap() + 4 * HOUR;
    net.station_sets(ahead);
    net.converge(&BOARDS, 20, 5_000);
    net.run(5_000);
    let launch = station_writes(&net, ty, ep, LAUNCH);
    net.run(1_000);
    for &n in &[AB, FC] {
        assert_eq!(cached(&net.nodes[n], ty), Some(LAUNCH));
    }
    let launch_epoch = launch.time_epoch();
    assert_eq!(launch_epoch, 1);

    let now = net.nodes[GS].network_time_ms().unwrap();
    net.station_sets(now - 4 * HOUR);
    net.converge(&BOARDS, 20, 5_000);
    let idle = station_writes(&net, ty, ep, IDLE);
    assert!(
        idle.timestamp() < launch.timestamp(),
        "the later write is stamped hours earlier"
    );
    assert_eq!(idle.time_epoch(), 2);
    assert_eq!(
        cached(&net.nodes[GS], ty),
        Some(IDLE),
        "the writer's own cache took its write"
    );
    net.run(1_000);
    for &n in &[GW, AB, RF, FC] {
        assert_eq!(cached(&net.nodes[n], ty), Some(IDLE), "{}", net.names[n]);
    }

    // A stale copy of the pre-step Launch (a late relay retransmission; a new
    // nonce so receipt dedupe cannot be what stops it) arrives everywhere.
    let replay = Packet::new_with_nonce(
        ty,
        &[ep],
        "GS",
        launch.timestamp(),
        launch.nonce() ^ 0x55,
        Arc::<[u8]>::from([LAUNCH]),
    )
    .unwrap()
    .with_time_epoch(launch_epoch);
    for &n in &[AB, FC] {
        let bytes = crate::wire_format::pack_packet(&replay);
        let side = net.links.iter().find(|l| l.b == n).unwrap().side_b;
        net.nodes[n].rx_packed_from_side(&bytes, side).unwrap();
        net.nodes[n].drain_queues_with_timeout(0).unwrap();
        assert_eq!(
            cached(&net.nodes[n], ty),
            Some(IDLE),
            "{}: the pre-step Launch re-applied",
            net.names[n]
        );
    }

    // Abort, written after the step, always gets through.
    station_writes(&net, ty, ep, ABORT);
    net.run(1_000);
    for &n in &BOARDS {
        assert_eq!(cached(&net.nodes[n], ty), Some(ABORT), "{}", net.names[n]);
    }
}

/// A board judges a command's freshness through `network_stamp_age_ms`: a
/// command stamped 2 s before a 4 h step back is 2 s old (not 4 h in the
/// future), a stamp from a newer epoch than the board's clock is reported as
/// such, and stamps older than the remembered steps are stale.
#[test]
fn stamp_age_translates_across_remembered_steps() {
    let mut net = synced_on_stale_station(0.3, 11);
    let (before, epoch0) = net.nodes[GS].network_time_ms_with_epoch().unwrap();
    net.run(2_000);
    net.station_sets(net.nodes[GS].network_time_ms().unwrap() - 4 * HOUR);
    net.converge(&BOARDS, 20, 10_000);
    for &n in &BOARDS {
        match net.nodes[n].network_stamp_age_ms(epoch0, before) {
            NetworkStampAge::Age(age) => assert!(
                (2_000..=12_500).contains(&age),
                "{}: a 2 s old command aged {age} ms",
                net.names[n]
            ),
            other => panic!("{}: {other:?}", net.names[n]),
        }
        let (now, epoch) = net.nodes[GS].network_time_ms_with_epoch().unwrap();
        match net.nodes[n].network_stamp_age_ms(epoch, now) {
            NetworkStampAge::Age(age) => assert!(age.abs() <= 20, "{}: {age}", net.names[n]),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            net.nodes[n].network_stamp_age_ms(epoch + 1, now),
            NetworkStampAge::NewerEpoch { .. }
        ));
    }
    // Five more steps: the first is no longer remembered.
    for _ in 0..5 {
        net.station_sets(net.nodes[GS].network_time_ms().unwrap() + 2 * HOUR);
        net.converge(&BOARDS, 20, 10_000);
    }
    assert_eq!(
        net.nodes[FC].network_stamp_age_ms(epoch0, before),
        NetworkStampAge::OlderEpoch
    );
}

/// A station restarts (epoch 0) while the boards are in epoch 1. Its own
/// clock agrees with the network: it adopts the network's epoch from the
/// first requests, the boards never step, and its writes are accepted. A
/// restart with a clock 10 s off names a newer epoch and the boards follow.
#[test]
fn restarted_station_adopts_the_network_epoch() {
    let (ty, ep) = flight_state();
    let mut net = synced_on_stale_station(0.0, 5);
    net.station_sets(UTC + net.mono());
    net.converge(&BOARDS, 20, 5_000);
    net.run(10_000);
    assert_eq!(net.epochs(), vec![1; 5]);
    for &n in &BOARDS {
        net.nodes[n]
            .enable_network_variable(ty, NetworkVariablePermissions::READ_ONLY)
            .unwrap();
    }
    let steps: Vec<u32> = BOARDS
        .iter()
        .map(|&n| net.nodes[n].timesync_status().unwrap().steps)
        .collect();

    net.restart(GS);
    net.nodes[GS]
        .enable_network_variable(ty, NetworkVariablePermissions::READ_WRITE)
        .unwrap();
    net.station_sets(UTC + net.mono());
    assert_eq!(net.nodes[GS].network_time_epoch(), 0);
    net.run(3_000);
    assert_eq!(
        net.epochs(),
        vec![1; 5],
        "the station adopted the network's epoch"
    );
    let after: Vec<u32> = BOARDS
        .iter()
        .map(|&n| net.nodes[n].timesync_status().unwrap().steps)
        .collect();
    assert_eq!(steps, after, "no board stepped");
    station_writes(&net, ty, ep, IDLE);
    net.run(1_000);
    for &n in &BOARDS {
        assert_eq!(cached(&net.nodes[n], ty), Some(IDLE));
    }

    net.restart(GS);
    net.station_sets(UTC + net.mono() + 10_000);
    net.run(3_000);
    assert_eq!(
        net.nodes[GS].network_time_epoch(),
        2,
        "a different base under a newer epoch"
    );
    net.converge(&BOARDS, 20, 10_000);
    net.run(20_000);
    assert_locked_together(&net, "after the second restart");
    assert_eq!(net.epochs(), vec![2; 5]);
}

/// The radio is down while both sides step on their own: the station 4 h
/// back (epoch 1), and RF, leading the vehicle meanwhile, onto its own time
/// (also epoch 1, a different base). When the radio returns RF must not step
/// back inside epoch 1 (its later stamps would sort before its earlier ones):
/// it names epoch 2, the station adopts a newer epoch from RF's requests, and
/// RF and FC step onto the station's time in that epoch.
#[test]
fn partitioned_steps_under_one_epoch_number_reconcile() {
    let mut net = Net::new(
        &[
            ("GS", station()),
            (
                "RF",
                TimeSyncConfig {
                    role: TimeSyncRole::Auto,
                    priority: 60,
                    ..board()
                },
            ),
            ("FC", board()),
        ],
        9,
    );
    let radio = net.link(
        0,
        1,
        LinkSpec {
            delay_ms: 25,
            loss: 0.2,
        },
    );
    net.link(1, 2, CAN);
    net.station_sets(UTC + net.mono());
    net.converge(&[1, 2], 5, 30_000);
    net.run(10_000);
    net.links[radio].up = false;
    net.run(8_000);
    net.station_sets(UTC + net.mono() - 4 * HOUR);
    assert_eq!(net.nodes[0].network_time_epoch(), 1);
    // RF leads the vehicle now and gets a local fix of its own.
    net.nodes[1]
        .try_set_local_network_time(PartialNetworkTime::from_unix_ms(UTC + net.mono() + 30_000))
        .unwrap();
    net.run(5_000);
    assert_eq!(net.nodes[1].network_time_epoch(), 1);
    assert!(
        net.offset_ms(2).unwrap() > 3 * HOUR as i64,
        "FC follows RF's base"
    );

    net.links[radio].up = true;
    net.converge(&[1, 2], 20, 15_000);
    net.run(20_000);
    let epochs = net.epochs();
    assert!(
        epochs.iter().all(|&e| e == epochs[0] && e >= 3),
        "epochs {epochs:?}"
    );
    for n in [1, 2] {
        let st = net.nodes[n].timesync_status().unwrap();
        assert_eq!(st.state, SyncState::Locked, "{st:?}");
        assert!(net.offset_ms(n).unwrap().unsigned_abs() <= 5);
    }
}

/// A board that hears a packet from a newer epoch asks its source at once
/// instead of waiting for its (relaxed) request interval.
#[test]
fn a_newer_epoch_on_any_packet_triggers_a_prompt_request() {
    let (ty, ep) = flight_state();
    let mut net = synced_on_stale_station(0.0, 13);
    net.run(30_000);
    let st = net.nodes[GW].timesync_status().unwrap();
    assert_eq!(st.newest_seen_epoch, 0);
    let gw_requested = |net: &Net| {
        net.tapped.lock().unwrap().iter().any(|(from, bytes)| {
            *from == GW
                && crate::wire_format::unpack_packet(bytes)
                    .is_ok_and(|p| p.data_type() == DataType::TimeSyncRequest)
        })
    };
    // Start right after a quiet tick: the relaxed interval is seconds long.
    loop {
        net.tapped.lock().unwrap().clear();
        net.tick();
        if !gw_requested(&net) {
            break;
        }
    }
    net.tapped.lock().unwrap().clear();
    let telemetry = Packet::new(ty, &[ep], "SOMEONE", UTC, Arc::<[u8]>::from([0]))
        .unwrap()
        .with_time_epoch(4);
    let side = net.links[1].side_a;
    net.nodes[GW]
        .rx_packed_from_side(&crate::wire_format::pack_packet(&telemetry), side)
        .unwrap();
    net.nodes[GW].drain_queues_with_timeout(0).unwrap();
    assert_eq!(
        net.nodes[GW].timesync_status().unwrap().newest_seen_epoch,
        4
    );
    net.tick();
    assert!(gw_requested(&net), "no prompt request");
}
