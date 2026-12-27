//! Delta batch benchmark report (feature `batch-delta`).
//!
//! `cargo test --release --features batch-delta batch_delta_report -- --ignored --nocapture`
//!
//! Synthetic streams shaped like board telemetry (no recorded data): ADC- and
//! IMU-count-quantised floats with a few counts of noise, timestamps with
//! scheduling jitter, one origin counter per source router across all of its
//! types, hop sequence numbers on the reliable stream.
use super::batch_delta::bd_type;
use crate::config::DataEndpoint;
use crate::packet::Packet;
use crate::wire_bundle::batch::{BatchOptions, BatchWriter, OuterCodec, pack_batch, unpack_batch};
use crate::wire_format::{self, ReliableHeader, ReliableOrigin};
use crate::{DataType, MessageClass, MessageDataType, MessageElement, ReliableMode};
use alloc::sync::Arc;
use alloc::vec::Vec;
use std::collections::BTreeMap;
use std::time::Instant;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// Integer noise in -k..=k.
    fn noise(&mut self, k: i64) -> i64 {
        (self.next() % (2 * k as u64 + 1)) as i64 - k
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.next() % 100 < pct
    }
}

type Sampler = Box<dyn FnMut(&mut Rng, u64) -> Vec<u8>>;

struct Stream {
    ty: DataType,
    src: &'static str,
    period_ms: u64,
    reliable: bool,
    /// Payload for sample `i`.
    sample: Sampler,
}

fn f32s(n: usize) -> MessageElement {
    MessageElement::Static(n, MessageDataType::Float32, MessageClass::Data)
}

fn le(vals: &[f32]) -> Vec<u8> {
    vals.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn imu_stream(src: &'static str) -> Stream {
    let ty = bd_type("BD_R_IMU", f32s(6), ReliableMode::None);
    Stream {
        ty,
        src,
        period_ms: 10,
        reliable: false,
        sample: Box::new(|r, _| {
            let a = 9.80665 / 2048.0;
            let g = 1.0 / 16.4;
            le(&[
                r.noise(4) as f32 * a,
                r.noise(4) as f32 * a,
                (2048 + r.noise(4)) as f32 * a,
                r.noise(3) as f32 * g,
                r.noise(3) as f32 * g,
                r.noise(3) as f32 * g,
            ])
        }),
    }
}

fn baro_stream(src: &'static str) -> Stream {
    let ty = bd_type("BD_R_BARO", f32s(3), ReliableMode::None);
    Stream {
        ty,
        src,
        period_ms: 20,
        reliable: false,
        sample: Box::new(|r, _| {
            let p = (101_325 + r.noise(3)) as f32;
            let t = (2150 + r.noise(1)) as f32 * 0.01;
            let alt = 44_330.0 * (1.0 - (p / 101_325.0).powf(0.1903));
            le(&[p, t, alt])
        }),
    }
}

fn gps_stream(src: &'static str) -> Stream {
    let ty = bd_type("BD_R_GPS", f32s(3), ReliableMode::Ordered);
    Stream {
        ty,
        src,
        period_ms: 100,
        reliable: true,
        sample: Box::new(|r, i| {
            let lat = 42.0 + (i / 50) as f32 * 1e-5;
            let lon = -78.0 - (i / 70) as f32 * 1e-5;
            le(&[lat, lon, 180.0 + r.noise(5) as f32 * 0.1])
        }),
    }
}

fn pt_stream(src: &'static str, name: &str, base: i64) -> Stream {
    let ty = bd_type(name, f32s(1), ReliableMode::None);
    Stream {
        ty,
        src,
        period_ms: 10,
        reliable: false,
        sample: Box::new(move |r, _| le(&[(base + r.noise(3)) as f32 * (1000.0 / 65535.0)])),
    }
}

fn valve_stream(src: &'static str) -> Stream {
    let ty = bd_type(
        "BD_R_VALVES",
        MessageElement::Static(8, MessageDataType::UInt8, MessageClass::Data),
        ReliableMode::None,
    );
    let mut state = [0u8, 1, 0, 0, 1, 0, 0, 0];
    Stream {
        ty,
        src,
        period_ms: 100,
        reliable: false,
        sample: Box::new(move |r, _| {
            if r.chance(5) {
                let k = (r.next() % 8) as usize;
                state[k] ^= 1;
            }
            state.to_vec()
        }),
    }
}

fn battery_stream(src: &'static str) -> Stream {
    let ty = bd_type("BD_R_BATT", f32s(2), ReliableMode::None);
    Stream {
        ty,
        src,
        period_ms: 100,
        reliable: false,
        sample: Box::new(|r, _| {
            le(&[
                (12_600 + r.noise(3)) as f32 * 0.001,
                (850 + r.noise(5)) as f32 * 0.001,
            ])
        }),
    }
}

fn loadcell_stream(src: &'static str) -> Stream {
    let ty = bd_type("BD_R_LOAD", f32s(2), ReliableMode::None);
    Stream {
        ty,
        src,
        period_ms: 10,
        reliable: false,
        sample: Box::new(|r, _| {
            let k = 0.000_731;
            le(&[
                (81_000 + r.noise(12)) as f32 * k,
                (2_400 + r.noise(12)) as f32 * k,
            ])
        }),
    }
}

/// One scenario's frames in send order (time order, streams interleaved).
fn frames(mut streams: Vec<Stream>, duration_ms: u64, seed: u64) -> (Vec<Vec<u8>>, usize) {
    let mut r = Rng(seed);
    let t0 = 1_767_225_607_000u64;
    let mut events: Vec<(u64, usize, u64)> = Vec::new();
    for (s, st) in streams.iter().enumerate() {
        let mut i = 0;
        while i * st.period_ms < duration_ms {
            // Scheduling jitter: a third of samples land a millisecond late.
            let jitter = u64::from(r.chance(30));
            events.push((t0 + i * st.period_ms + jitter, s, i));
            i += 1;
        }
    }
    events.sort();
    let mut origin: BTreeMap<&str, u16> = BTreeMap::new();
    let mut last_ts: BTreeMap<&str, (u64, u16)> = BTreeMap::new();
    let mut hop_seq = 0u32;
    let mut payload_total = 0;
    let mut out = Vec::new();
    for (ts, s, i) in events {
        let st = &mut streams[s];
        let payload = (st.sample)(&mut r, i);
        payload_total += payload.len();
        // A packet stamped in the same millisecond as its source's previous
        // one takes a nonce (each source is its own process).
        let (lt, ln) = last_ts.get(st.src).copied().unwrap_or((0, 0));
        let nonce = if ts > lt {
            0
        } else {
            ln.wrapping_add(1).max(1)
        };
        last_ts.insert(st.src, (ts.max(lt), if nonce == 0 { 0 } else { nonce }));
        let mut p = Packet::new_with_nonce(
            st.ty,
            &[DataEndpoint::named("RADIO")],
            st.src,
            ts,
            nonce,
            Arc::<[u8]>::from(payload),
        )
        .unwrap();
        let seq = origin.entry(st.src).or_insert(0);
        *seq = seq.wrapping_add(1).max(1);
        p.set_reliable_origin(Some(ReliableOrigin {
            epoch: 0x2A17,
            seq: *seq,
        }));
        let f = if st.reliable {
            hop_seq += 1;
            wire_format::pack_packet_with_reliable(
                &p,
                ReliableHeader {
                    flags: 0,
                    seq: hop_seq,
                    ack: 0,
                },
            )
        } else {
            wire_format::pack_packet(&p)
        };
        out.push(f.to_vec());
    }
    (out, payload_total)
}

fn payload_len(f: &[u8]) -> usize {
    wire_format::unpack_packet(f)
        .map(|p| p.payload().len())
        .unwrap_or(0)
}

/// Today's per-frame payload compression (what `payload_compress_threshold`
/// = 0 would do): zstd on each payload alone, used only when smaller.
fn per_frame_zstd_len(f: &[u8]) -> usize {
    let n = payload_len(f);
    if n == 0 {
        return f.len();
    }
    let p = wire_format::unpack_packet(f).unwrap();
    let mut out = vec![0u8; n];
    match zstd_safe::compress(&mut out[..], p.payload(), 1) {
        // The flag costs nothing, the logical size costs a ULEB128.
        Ok(c) if c + crate::wire_format::uleb128_size(n as u64) < n => {
            f.len() - n + c + crate::wire_format::uleb128_size(n as u64)
        }
        _ => f.len(),
    }
}

/// Today's vehicle downlink (RF radio side, `ipv6_like` header templates):
/// per stream a FULL frame first and every ninth frame, COMPACT frames in
/// between; reliable frames stay canonical. Modelled from the documented
/// layouts (see Technical-Wire-Format, "Header templates"), whole stream.
fn template_total(fr: &[Vec<u8>]) -> usize {
    let uleb = |v: u64| crate::wire_format::uleb128_size(v);
    let zz = |d: i64| ((d << 1) ^ (d >> 63)) as u64;
    let mut state: BTreeMap<(u32, u32), (u64, u32)> = BTreeMap::new();
    let mut total = 0;
    for f in fr {
        let info = wire_format::peek_frame_info(f).unwrap();
        if info.reliable.is_some() {
            total += f.len();
            continue;
        }
        let ts = info.envelope.timestamp_ms;
        let key = (info.envelope.ty.as_u32(), info.envelope.source_address);
        let n = state.len() as u64;
        let e = state.entry(key).or_insert((ts, 0));
        let tid = uleb(n << 3);
        if e.1.is_multiple_of(9) {
            total += 1 + tid + uleb(zz(e.0 as i64 - ts as i64)) + f.len();
        } else {
            let nonce = if f[0] & 0x08 != 0 { 2 } else { 0 };
            total += 1 + tid + uleb(zz(ts as i64 - e.0 as i64)) + nonce + 4 + payload_len(f) + 4;
        }
        e.1 += 1;
    }
    total
}

#[derive(Clone, Copy, PartialEq)]
enum Method {
    Templates,
    Canonical,
    PerFrameZstd,
    Bundle,
    Batch(OuterCodec),
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::Templates => "today: header templates (downlink)",
            Self::Canonical => "today: canonical frames",
            Self::PerFrameZstd => "today + per-frame zstd payloads",
            Self::Bundle => "today: compact bundle (radio)",
            Self::Batch(OuterCodec::None) => "inner only (delta batch)",
            Self::Batch(OuterCodec::LzLite) => "inner + outer lz-lite",
            Self::Batch(OuterCodec::Zstd) => "inner + outer zstd",
        }
    }
}

const METHODS: [Method; 7] = [
    Method::Canonical,
    Method::Templates,
    Method::PerFrameZstd,
    Method::Bundle,
    Method::Batch(OuterCodec::None),
    Method::Batch(OuterCodec::LzLite),
    Method::Batch(OuterCodec::Zstd),
];

fn opts(codec: OuterCodec) -> BatchOptions {
    BatchOptions {
        codec,
        ..BatchOptions::default()
    }
}

fn wire_len(m: Method, group: &[&[u8]]) -> usize {
    match m {
        Method::Templates => unreachable!("whole-stream model"),
        Method::Canonical => group.iter().map(|f| f.len()).sum(),
        Method::PerFrameZstd => group.iter().map(|f| per_frame_zstd_len(f)).sum(),
        Method::Bundle => {
            if group.len() == 1 {
                group[0].len()
            } else {
                group
                    .chunks(crate::wire_bundle::MAX_BUNDLE_RECORDS)
                    .map(|c| crate::wire_bundle::pack_bundle(c).unwrap().len())
                    .sum()
            }
        }
        Method::Batch(codec) => {
            if group.len() == 1 {
                return group[0].len();
            }
            group
                .chunks(crate::wire_bundle::batch::MAX_BATCH_ITEMS)
                .map(|c| pack_batch(c, opts(codec)).unwrap().len())
                .sum()
        }
    }
}

/// Bytes on the wire per item when the stream is cut into batches of `n`.
fn per_item_fixed(m: Method, fr: &[Vec<u8>], n: usize) -> f64 {
    if m == Method::Templates {
        return template_total(fr) as f64 / fr.len() as f64;
    }
    let refs: Vec<&[u8]> = fr.iter().map(Vec::as_slice).collect();
    let total: usize = refs.chunks(n).map(|g| wire_len(m, g)).sum();
    total as f64 / fr.len() as f64
}

/// The same, cutting the stream every `window_ms` (a flush timer).
fn per_item_window(m: Method, fr: &[Vec<u8>], window_ms: u64) -> (f64, f64) {
    if m == Method::Templates {
        return (per_item_fixed(m, fr, 1), 1.0);
    }
    let ts = |f: &[u8]| {
        wire_format::peek_frame_info(f)
            .unwrap()
            .envelope
            .timestamp_ms
    };
    let t0 = ts(&fr[0]);
    let mut groups: BTreeMap<u64, Vec<&[u8]>> = BTreeMap::new();
    for f in fr {
        groups.entry((ts(f) - t0) / window_ms).or_default().push(f);
    }
    let total: usize = groups.values().map(|g| wire_len(m, g)).sum();
    let items = fr.len() as f64 / groups.len() as f64;
    (total as f64 / fr.len() as f64, items)
}

/// Greedy radio packing: as many items per batch as fit `budget` bytes on
/// the wire (the station and RF use 160 B; a collision loses the whole
/// frame). Returns (bytes per item, items per frame).
fn per_item_budget(m: Method, fr: &[Vec<u8>], budget: usize) -> (f64, f64) {
    if matches!(
        m,
        Method::Canonical | Method::PerFrameZstd | Method::Templates
    ) {
        return (per_item_fixed(m, fr, 1), 1.0);
    }
    let refs: Vec<&[u8]> = fr.iter().map(Vec::as_slice).collect();
    let (mut i, mut total, mut frames) = (0usize, 0usize, 0usize);
    while i < refs.len() {
        let mut n = 1;
        while i + n < refs.len() && n < 64 && wire_len(m, &refs[i..i + n + 1]) <= budget {
            n += 1;
        }
        total += wire_len(m, &refs[i..i + n]);
        frames += 1;
        i += n;
    }
    (
        total as f64 / fr.len() as f64,
        fr.len() as f64 / frames as f64,
    )
}

/// Host nanoseconds per item to encode and to decode a batch of `n`.
fn cpu_per_item(codec: OuterCodec, fr: &[Vec<u8>], n: usize) -> (f64, f64) {
    let refs: Vec<&[u8]> = fr.iter().map(Vec::as_slice).collect();
    let groups: Vec<&[&[u8]]> = refs.chunks(n).filter(|g| g.len() == n).collect();
    let reps = (20_000 / fr.len()).max(3);
    let mut sink = 0usize;
    let t = Instant::now();
    let mut batches = Vec::new();
    for _ in 0..reps {
        batches.clear();
        for g in &groups {
            let mut w = BatchWriter::new(opts(codec));
            for f in g.iter() {
                w.try_push(f).unwrap();
            }
            batches.push(w.finish().unwrap());
        }
    }
    let enc = t.elapsed().as_nanos() as f64 / (reps * groups.len() * n) as f64;
    let t = Instant::now();
    for _ in 0..reps {
        for b in &batches {
            sink += unpack_batch(b, &mut |f| {
                core::hint::black_box(f);
                Ok(())
            })
            .unwrap();
        }
    }
    let dec = t.elapsed().as_nanos() as f64 / (reps * groups.len() * n) as f64;
    core::hint::black_box(sink);
    (enc, dec)
}

fn bundle_cpu_per_item(fr: &[Vec<u8>], n: usize) -> (f64, f64) {
    let refs: Vec<&[u8]> = fr.iter().map(Vec::as_slice).collect();
    let groups: Vec<&[&[u8]]> = refs.chunks(n).filter(|g| g.len() == n).collect();
    let reps = (20_000 / fr.len()).max(3);
    let t = Instant::now();
    let mut out = Vec::new();
    for _ in 0..reps {
        out.clear();
        for g in &groups {
            out.push(crate::wire_bundle::pack_bundle(g).unwrap());
        }
    }
    let enc = t.elapsed().as_nanos() as f64 / (reps * groups.len() * n) as f64;
    let t = Instant::now();
    for _ in 0..reps {
        for b in &out {
            crate::wire_bundle::unpack_bundle(b, &mut |f| {
                core::hint::black_box(f);
                Ok(())
            })
            .unwrap();
        }
    }
    let dec = t.elapsed().as_nanos() as f64 / (reps * groups.len() * n) as f64;
    (enc, dec)
}

fn scenario(name: &str, streams: Vec<Stream>, seed: u64) {
    let (fr, payload) = frames(streams, 10_000, seed);
    let canonical: usize = fr.iter().map(Vec::len).sum();
    let pay = payload as f64 / fr.len() as f64;
    println!(
        "\n### {name}: {} frames in 10 s, {:.1} payload B/item, {:.1} canonical B/item\n",
        fr.len(),
        pay,
        canonical as f64 / fr.len() as f64
    );
    println!("Bytes on the wire per item (lower is better), by fixed batch size:\n");
    println!("| method | n=1 | n=2 | n=4 | n=8 | n=16 | n=32 | n=64 | payload share at n=16 |");
    println!("|---|---|---|---|---|---|---|---|---|");
    for m in METHODS {
        let v: Vec<f64> = [1, 2, 4, 8, 16, 32, 64]
            .iter()
            .map(|&n| per_item_fixed(m, &fr, n))
            .collect();
        println!(
            "| {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.0}% |",
            m.name(),
            v[0],
            v[1],
            v[2],
            v[3],
            v[4],
            v[5],
            v[6],
            100.0 * pay / v[4]
        );
    }
    println!(
        "\nBy flush interval (all of the interval's items in one batch; avg items per batch in brackets):\n"
    );
    println!("| method | 10 ms | 20 ms | 50 ms | 100 ms | 250 ms |");
    println!("|---|---|---|---|---|---|");
    for m in METHODS {
        let cells: Vec<String> = [10, 20, 50, 100, 250]
            .iter()
            .map(|&w| {
                let (b, n) = per_item_window(m, &fr, w);
                format!("{b:.1} ({n:.1})")
            })
            .collect();
        println!("| {} | {} |", m.name(), cells.join(" | "));
    }
    println!("\nRadio frames capped at 160 B (bytes per item, items per frame):\n");
    println!("| method | B/item | items/frame | vs canonical |");
    println!("|---|---|---|---|");
    let base = canonical as f64 / fr.len() as f64;
    for m in METHODS {
        let (b, n) = per_item_budget(m, &fr, 160);
        println!(
            "| {} | {:.1} | {:.1} | {:.0}% |",
            m.name(),
            b,
            n,
            100.0 * b / base
        );
    }
    println!("\nMemory at n=16 (writer heap while building, decoder body buffer):\n");
    println!("| method | writer heap avg / max B | body before codec avg / max B |");
    println!("|---|---|---|");
    for codec in [OuterCodec::None, OuterCodec::LzLite, OuterCodec::Zstd] {
        let refs: Vec<&[u8]> = fr.iter().map(Vec::as_slice).collect();
        let (mut heap, mut heap_max, mut raw, mut raw_max, mut k) = (0, 0, 0, 0, 0);
        for g in refs.chunks(16).filter(|g| g.len() == 16) {
            let mut w = BatchWriter::new(opts(codec));
            for f in g {
                w.try_push(f).unwrap();
            }
            heap += w.heap_bytes();
            heap_max = heap_max.max(w.heap_bytes());
            raw += w.raw_len();
            raw_max = raw_max.max(w.raw_len());
            k += 1;
        }
        println!(
            "| {} | {} / {} | {} / {} |",
            Method::Batch(codec).name(),
            heap / k,
            heap_max,
            raw / k,
            raw_max
        );
    }
    if let Some(dir) = std::env::var_os("BATCH_FRAMES_OUT") {
        // Frames for tools/mcu-icount-batch: u16 LE length, bytes.
        let mut out = Vec::new();
        for f in fr.iter().take(256) {
            out.extend_from_slice(&(f.len() as u16).to_le_bytes());
            out.extend_from_slice(f);
        }
        let path = std::path::Path::new(&dir).join(format!("frames-{seed}.bin"));
        std::fs::write(path, out).unwrap();
    }
    println!("\nHost CPU per item, ns (encode / decode), Ryzen 9 7900X, release build:\n");
    println!("| method | n=4 | n=16 | n=32 |");
    println!("|---|---|---|---|");
    let cells: Vec<String> = [4, 16, 32]
        .iter()
        .map(|&n| {
            let (e, d) = bundle_cpu_per_item(&fr, n);
            format!("{e:.0} / {d:.0}")
        })
        .collect();
    println!("| compact bundle | {} |", cells.join(" | "));
    for codec in [OuterCodec::None, OuterCodec::LzLite, OuterCodec::Zstd] {
        let cells: Vec<String> = [4, 16, 32]
            .iter()
            .map(|&n| {
                let (e, d) = cpu_per_item(codec, &fr, n);
                format!("{e:.0} / {d:.0}")
            })
            .collect();
        println!(
            "| {} | {} |",
            Method::Batch(codec).name(),
            cells.join(" | ")
        );
    }
}

#[test]
#[ignore = "benchmark report; run with --release --ignored --nocapture"]
fn batch_delta_report() {
    crate::tests::ensure_common_test_schema();
    println!("## Delta batch report (synthetic board-shaped telemetry)");
    scenario(
        "FC flight mix (IMU 100 Hz f32x6, baro 50 Hz f32x3, GPS 10 Hz f32x3 reliable)",
        vec![imu_stream("FC"), baro_stream("FC"), gps_stream("FC")],
        1,
    );
    scenario(
        "Pad mix, five sources (FC IMU+baro, VB 2 PTs + valves, DAQ load cell, PB battery)",
        vec![
            imu_stream("FC"),
            baro_stream("FC"),
            pt_stream("VB", "BD_R_PT_TANK", 48_000),
            pt_stream("VB", "BD_R_PT_LINE", 31_000),
            valve_stream("VB"),
            loadcell_stream("DAQ"),
            battery_stream("PB"),
        ],
        2,
    );
    // The radio links set a shared node table: sources become 1-byte indices.
    crate::wire_bundle::set_node_table(&["FC", "VB", "DAQ", "PB", "GS"]);
    scenario(
        "Pad mix with the node table set (as on the radio link)",
        vec![
            imu_stream("FC"),
            baro_stream("FC"),
            pt_stream("VB", "BD_R_PT_TANK", 48_000),
            pt_stream("VB", "BD_R_PT_LINE", 31_000),
            valve_stream("VB"),
            loadcell_stream("DAQ"),
            battery_stream("PB"),
        ],
        4,
    );
    crate::wire_bundle::set_node_table(&[]);
    scenario(
        "Slow single stream (PB battery 10 Hz f32x2)",
        vec![battery_stream("PB")],
        3,
    );
}
