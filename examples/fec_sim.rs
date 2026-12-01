//! Loss simulation for packet-level FEC versus per-hop ARQ on a radio-like
//! link, using SEDSnet's own `fec` codec for every repair and recovery.
//!
//! Link model (defaults follow the deployed RFD900x ASYNC profile): one FIFO
//! transmitter at `AIR_BPS` usable bytes/s with `OVERHEAD` air bytes per
//! frame, a source frame every `PERIOD_MS`, frame sizes 24..=190 bytes
//! (mean about 95). Losses are whole-frame erasures (the modem and SEDSnet
//! both drop a frame with a bad CRC): i.i.d., Gilbert-Elliott bursts, or a
//! bit error rate over the frame's air bytes. ACKs travel the reverse link
//! (same loss process, independent draw) after `ACK_DELAY_MS`.
//!
//! FEC protects first transmissions only, as SEDSnet does (hop-reliable
//! retransmissions are not protected); the "retx protected" rows show why.
//! The "adaptive" rows run `fec::adapt_repairs` on the receiver's own loss
//! estimate, as a radio side with `FecParams::RADIO` does on a symmetric link.
//!
//! Run: `cargo run --release --example fec_sim` (variable frames) or
//! `SIM_UNIFORM=160 cargo run --release --example fec_sim` (one 160-byte radio
//! bundle per turn). `SIM_MODES=ARQ,adaptive` keeps the schemes whose names
//! contain one of the comma-separated words.

use sedsnet::crc32::crc32;
use sedsnet::fec::{FecDecoder, FecEncoder, FecParams, adapt_repairs, is_repair};
use std::collections::{BTreeMap, VecDeque};

const FRAMES: usize = 20_000;
const PERIOD_MS: f64 = 200.0;
const AIR_BPS: f64 = 3750.0; // 30 kbit/s usable
const OVERHEAD: usize = 16;
const ACK_DELAY_MS: f64 = 60.0;
const RTO_MS: f64 = 550.0;
const MAX_RETRIES: u32 = 8;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Clone, Copy)]
enum Loss {
    Iid(f64),
    /// Mean loss, mean burst length (frames).
    Burst(f64, f64),
    Ber(f64),
}

struct Channel {
    loss: Loss,
    bad: bool,
    rng: Rng,
}
impl Channel {
    fn new(loss: Loss, seed: u64) -> Self {
        Self {
            loss,
            bad: false,
            rng: Rng(seed),
        }
    }
    fn lost(&mut self, air_bytes: usize) -> bool {
        match self.loss {
            Loss::Iid(p) => self.rng.unit() < p,
            Loss::Burst(p, b) => {
                if p <= 0.0 {
                    return false;
                }
                let to_good = 1.0 / b;
                let to_bad = p / (1.0 - p) * to_good;
                let u = self.rng.unit();
                self.bad = if self.bad { u >= to_good } else { u < to_bad };
                self.bad
            }
            Loss::Ber(ber) => self.rng.unit() >= (1.0 - ber).powi(8 * air_bytes as i32),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    None,
    Arq,
    /// k, r, flush deadline (ms).
    Fec(u8, u8, u32),
    FecArq(u8, u8, u32),
    /// FEC + ARQ, retransmissions protected as well.
    FecArqRetx(u8, u8, u32),
    /// FEC + ARQ with the adaptive repair policy (`FecParams::RADIO`).
    FecArqAdaptive(u8, u8, u32),
}

#[derive(Default, Debug)]
struct Stats {
    delivered: usize,
    air_bytes: usize,
    retransmits: usize,
    latencies: Vec<f64>,
    recovered: usize,
}

fn make_frame(i: usize, rng: &mut Rng) -> Vec<u8> {
    // SIM_UNIFORM=<bytes>: every frame that size (a radio turn bundle).
    let len = match std::env::var("SIM_UNIFORM")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
    {
        Some(n) => n.saturating_sub(4).max(8),
        None => 20 + (rng.next() % 167) as usize,
    };
    let mut f: Vec<u8> = Vec::with_capacity(len + 6);
    f.push(0x10);
    f.extend_from_slice(&(i as u32).to_le_bytes());
    while f.len() < len {
        f.push(rng.next() as u8 & 0x7F);
    }
    let crc = crc32(&f);
    f.extend_from_slice(&crc.to_le_bytes());
    f
}

fn id_of(frame: &[u8]) -> usize {
    u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize
}

fn run(mode: Mode, loss: Loss, seed: u64) -> Stats {
    let mut rng = Rng(seed);
    let frames: Vec<Vec<u8>> = (0..FRAMES).map(|i| make_frame(i, &mut rng)).collect();
    let mut fwd = Channel::new(loss, seed ^ 0xA5A5);
    let mut rev = Channel::new(loss, seed ^ 0x5A5A);
    let (k, r, flush) = match mode {
        Mode::Fec(k, r, f)
        | Mode::FecArq(k, r, f)
        | Mode::FecArqRetx(k, r, f)
        | Mode::FecArqAdaptive(k, r, f) => (k, r, f),
        _ => (0, 0, 0),
    };
    let arq = matches!(
        mode,
        Mode::Arq | Mode::FecArq(..) | Mode::FecArqRetx(..) | Mode::FecArqAdaptive(..)
    );
    let adaptive = matches!(mode, Mode::FecArqAdaptive(..));
    let protect_retx = matches!(mode, Mode::FecArqRetx(..));
    let mut enc = FecEncoder::new(FecParams::new(k, r, flush));
    let mut dec = FecDecoder::new(k.saturating_add(4).max(1));
    let mut st = Stats::default();
    let mut delivered_at: Vec<Option<f64>> = vec![None; FRAMES];
    let mut acked: Vec<bool> = vec![false; FRAMES];
    // (time to transmit, frame bytes, attempt)
    let mut queue: VecDeque<(f64, Vec<u8>, u32)> = VecDeque::new();
    // Retransmission timers: time -> (frame id, attempt)
    let mut timers: BTreeMap<(u64, usize), u32> = BTreeMap::new();
    let mut ack_events: BTreeMap<(u64, usize), ()> = BTreeMap::new();
    let mut tx_free = 0.0f64;
    let mut next_new = 0usize;
    let key = |t: f64| (t * 1000.0) as u64;
    let deliver =
        |id: usize, t: f64, delivered_at: &mut Vec<Option<f64>>, st: &mut Stats| -> bool {
            if delivered_at[id].is_none() {
                delivered_at[id] = Some(t);
                st.delivered += 1;
                st.latencies.push(t - id as f64 * PERIOD_MS);
                true
            } else {
                false
            }
        };
    loop {
        // Next event: new frame, queued transmission, timer.
        let t_new = (next_new < FRAMES).then_some(next_new as f64 * PERIOD_MS);
        let t_q = queue.front().map(|q| q.0.max(tx_free));
        let t_timer = timers.keys().next().map(|k| k.0 as f64 / 1000.0);
        let t_ack = ack_events.keys().next().map(|k| k.0 as f64 / 1000.0);
        let t_flush = (enc.pending() > 0).then(|| tx_free.max(0.0));
        let candidates = [t_new, t_q, t_timer, t_ack];
        let Some(now) = candidates.iter().flatten().copied().reduce(f64::min) else {
            if t_flush.is_some() {
                // Close the last block.
                let mut reps = Vec::new();
                let _ = enc.emit_repairs(|b| {
                    reps.push(b.to_vec());
                    Ok::<(), ()>(())
                });
                for b in reps {
                    queue.push_back((tx_free, b, 0));
                }
                continue;
            }
            break;
        };
        if t_ack == Some(now) {
            let (&kk, _) = ack_events.iter().next().unwrap();
            ack_events.remove(&kk);
            acked[kk.1] = true;
            continue;
        }
        if t_timer == Some(now) {
            let (&kk, &attempt) = timers.iter().next().unwrap();
            timers.remove(&kk);
            let id = kk.1;
            if !acked[id] && attempt < MAX_RETRIES {
                st.retransmits += 1;
                queue.push_back((now, frames[id].clone(), attempt + 1));
            }
            continue;
        }
        if t_new == Some(now) {
            queue.push_back((now, frames[next_new].clone(), 0));
            next_new += 1;
            continue;
        }
        // Transmit the head of the queue.
        let (_, bytes, attempt) = queue.pop_front().unwrap();
        let air = bytes.len() + OVERHEAD;
        let start = now;
        let end = start + air as f64 / AIR_BPS * 1000.0;
        tx_free = end;
        st.air_bytes += air;
        let repair = is_repair(&bytes);
        let lost = fwd.lost(air);
        let mut got: Vec<Vec<u8>> = Vec::new();
        if !lost {
            if repair {
                dec.accept_repair(&bytes, |f| got.push(f.to_vec()));
                st.recovered += got.len();
            } else {
                if k > 0 {
                    dec.accept_source(&bytes);
                }
                got.push(bytes.clone());
            }
        }
        for f in got {
            let id = id_of(&f);
            deliver(id, end, &mut delivered_at, &mut st);
            if arq && !rev.lost(8 + OVERHEAD) {
                ack_events.insert((key(end + ACK_DELAY_MS), id), ());
            }
        }
        if !repair {
            if arq {
                timers.insert((key(end + RTO_MS), id_of(&bytes)), attempt);
            }
            // Retransmissions are protected only in the FecArqRetx mode.
            if adaptive && enc.pending() == 0 {
                let r_next = adapt_repairs(r, enc.active_repairs(), dec.loss_permille());
                enc.set_active_repairs(r_next);
            }
            if k > 0 && (attempt == 0 || protect_retx) && enc.protect(&bytes, start as u64) {
                let _ = enc.emit_repairs(|b| {
                    queue.push_front((end, b.to_vec(), 0));
                    Ok::<(), ()>(())
                });
            }
        }
        // Partial block: flush once the open block is older than a period
        // and nothing new is waiting (idle link).
        if k > 0 && enc.due(end as u64) {
            let _ = enc.emit_repairs(|b| {
                queue.push_front((end, b.to_vec(), 0));
                Ok::<(), ()>(())
            });
        }
    }
    st
}

fn pct(v: &mut [f64], q: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() - 1) as f64 * q) as usize]
}

fn main() {
    let modes: [(&str, Mode); 15] = [
        ("none", Mode::None),
        ("ARQ", Mode::Arq),
        ("dup (k1 r1)", Mode::Fec(1, 1, 0)),
        ("FEC k2 r2 /0.4 s", Mode::Fec(2, 2, 400)),
        ("FEC k4 r4 /0.8 s", Mode::Fec(4, 4, 800)),
        ("FEC k4 r1 /0.8 s", Mode::Fec(4, 1, 800)),
        ("FEC k8 r2 /1.6 s", Mode::Fec(8, 2, 1600)),
        ("FEC k16 r4 /3.2 s", Mode::Fec(16, 4, 3200)),
        ("FEC k4 r1 + ARQ", Mode::FecArq(4, 1, 800)),
        ("FEC k8 r2 + ARQ", Mode::FecArq(8, 2, 1600)),
        ("FEC k2 r1 /0.4 s + ARQ", Mode::FecArq(2, 1, 400)),
        ("FEC k2 r2 /0.4 s + ARQ", Mode::FecArq(2, 2, 400)),
        (
            "FEC k2 r1 /0.4 s + ARQ, retx protected",
            Mode::FecArqRetx(2, 1, 400),
        ),
        (
            "FEC k2 r2 /0.4 s + ARQ, retx protected",
            Mode::FecArqRetx(2, 2, 400),
        ),
        (
            "FEC k2 r1 /0.4 s adaptive + ARQ",
            Mode::FecArqAdaptive(2, 1, 400),
        ),
    ];
    let losses: Vec<(String, Loss)> = vec![
        ("iid 0%".into(), Loss::Iid(0.0)),
        ("iid 5%".into(), Loss::Iid(0.05)),
        ("iid 20%".into(), Loss::Iid(0.20)),
        ("iid 50%".into(), Loss::Iid(0.50)),
        ("burst 5% (b=4)".into(), Loss::Burst(0.05, 4.0)),
        ("burst 20% (b=4)".into(), Loss::Burst(0.20, 4.0)),
        ("burst 50% (b=4)".into(), Loss::Burst(0.50, 4.0)),
        ("BER 1e-5".into(), Loss::Ber(1e-5)),
        ("BER 1e-4".into(), Loss::Ber(1e-4)),
        ("BER 3e-4".into(), Loss::Ber(3e-4)),
        ("BER 1e-3".into(), Loss::Ber(1e-3)),
    ];
    println!(
        "| loss | scheme | delivered % | air bytes / delivered frame | retransmits / frame | recovered by FEC % | latency p50 ms | p95 ms | p99 ms |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for (lname, loss) in &losses {
        for (mname, mode) in &modes {
            if std::env::var("SIM_MODES").is_ok_and(|f| !f.split(',').any(|m| mname.contains(m))) {
                continue;
            }
            let mut st = run(*mode, *loss, 0x9E37_79B9_7F4A_7C15);
            let d = st.delivered.max(1) as f64;
            let (p50, p95, p99) = (
                pct(&mut st.latencies, 0.50),
                pct(&mut st.latencies, 0.95),
                pct(&mut st.latencies, 0.99),
            );
            println!(
                "| {lname} | {mname} | {:.2} | {:.1} | {:.3} | {:.2} | {:.0} | {:.0} | {:.0} |",
                100.0 * st.delivered as f64 / FRAMES as f64,
                st.air_bytes as f64 / d,
                st.retransmits as f64 / FRAMES as f64,
                100.0 * st.recovered as f64 / FRAMES as f64,
                p50,
                p95,
                p99
            );
        }
    }
}
