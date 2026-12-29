use super::*;
use alloc::vec;

fn frame(seed: u32, len: usize) -> Vec<u8> {
    let mut f: Vec<u8> = (0..len)
        .map(|i| (seed.wrapping_mul(2654435761).wrapping_add(i as u32 * 7919) >> 8) as u8)
        .collect();
    f[0] &= 0x1F; // never a marker byte
    let crc = crc32(&f);
    f.extend_from_slice(&crc.to_le_bytes());
    f
}

fn encode_split(params: FecParams, mtu: usize, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut enc = FecEncoder::new(params);
    let mut wire = Vec::new();
    let push = |wire: &mut Vec<Vec<u8>>, enc: &mut FecEncoder| {
        enc.emit_repairs_split(mtu, |b| {
            wire.push(b.to_vec());
            Ok::<(), ()>(())
        })
        .unwrap();
    };
    for f in frames {
        wire.push(f.clone());
        if enc.protect(f, 0) {
            push(&mut wire, &mut enc);
        }
    }
    push(&mut wire, &mut enc);
    wire
}

fn encode(params: FecParams, frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    encode_split(params, 0, frames)
}

fn decode(window: u8, wire: &[Vec<u8>], lost: &[usize]) -> (Vec<Vec<u8>>, FecDecoder) {
    let mut dec = FecDecoder::new(window);
    let mut got = Vec::new();
    for (n, f) in wire.iter().enumerate() {
        if lost.contains(&n) {
            continue;
        }
        if is_repair(f) {
            dec.accept_repair(f, |r| got.push(r.to_vec()));
        } else {
            dec.accept_source(f);
            got.push(f.clone());
        }
    }
    (got, dec)
}

#[test]
fn xor_parity_recovers_one_loss_of_variable_length_frames() {
    let frames: Vec<_> = (0..8).map(|s| frame(s, 10 + 13 * s as usize)).collect();
    let wire = encode(FecParams::new(8, 1, 0), &frames);
    assert_eq!(wire.len(), 9);
    #[allow(clippy::needless_range_loop)]
    for lost in 0..8 {
        let (got, dec) = decode(8, &wire, &[lost]);
        assert_eq!(dec.recovered(), 1);
        assert!(got.contains(&frames[lost]));
    }
}

#[test]
fn too_many_losses_recover_nothing_wrong() {
    // Two losses in the second block (the first one primes the receiver).
    let frames: Vec<_> = (0..12).map(|s| frame(7 + s, 40)).collect();
    let wire = encode(FecParams::new(6, 1, 0), &frames);
    let (got, dec) = decode(8, &wire, &[7, 8]);
    assert_eq!(dec.recovered(), 0);
    assert_eq!(dec.unrecoverable(), 1);
    assert_eq!(got.len(), 10);
}

#[test]
fn partial_blocks_flush_and_repairs_are_crc_checked() {
    let frames: Vec<_> = (0..3).map(|s| frame(50 + s, 20)).collect();
    let mut enc = FecEncoder::new(FecParams::new(8, 1, 30));
    for f in &frames {
        assert!(!enc.protect(f, 5));
    }
    assert!(!enc.due(20));
    assert!(enc.due(35));
    let mut rep = Vec::new();
    enc.emit_repairs(|b| {
        rep = b.to_vec();
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(rep[2], 3);
    let mut dec = FecDecoder::new(8);
    dec.accept_source(&frames[0]);
    dec.accept_source(&frames[2]);
    let mut bad = rep.clone();
    bad[10] ^= 1;
    let mut out = Vec::new();
    dec.accept_repair(&bad, |f| out.push(f.to_vec()));
    assert!(out.is_empty());
    dec.accept_repair(&rep, |f| out.push(f.to_vec()));
    assert_eq!(out, vec![frames[1].clone()]);
}

#[test]
fn split_repairs_fit_the_link_and_recover() {
    let frames: Vec<_> = (0..4)
        .map(|s| frame(300 + s, 40 + 5 * s as usize))
        .collect();
    for mtu in [16usize, 24, 40, 64] {
        let wire = encode_split(FecParams::new(4, 1, 0), mtu, &frames);
        let pieces: Vec<_> = wire.iter().filter(|f| is_repair(f)).collect();
        assert!(pieces.len() > 1, "mtu {mtu} splits");
        for p in &pieces {
            assert_eq!(p[0], FEC_REPAIR_PIECE_MARKER);
            assert!(p.len() <= mtu, "mtu {mtu}: piece of {}", p.len());
        }
        for (lost, frame) in frames.iter().enumerate() {
            let (got, dec) = decode(0, &wire, &[lost]);
            assert_eq!(dec.recovered(), 1, "mtu {mtu} lost {lost}");
            assert!(got.contains(frame));
        }
        // A lost piece loses the repair, never yields a wrong frame.
        let first_piece = wire.iter().position(|f| is_repair(f)).unwrap();
        for gone in first_piece..wire.len() {
            let (got, dec) = decode(0, &wire, &[1, gone]);
            assert_eq!(dec.recovered(), 0);
            assert_eq!(got.len(), 3);
        }
    }
    // Big enough links get whole repairs.
    let wire = encode_split(FecParams::new(4, 1, 0), 1024, &frames);
    assert!(
        wire.iter()
            .filter(|f| is_repair(f))
            .all(|f| f[0] == FEC_REPAIR_MARKER)
    );
}

#[test]
fn repeated_and_reordered_pieces_are_harmless() {
    let frames: Vec<_> = (0..2).map(|s| frame(900 + s, 60)).collect();
    let wire = encode_split(FecParams::new(2, 1, 0), 24, &frames);
    let mut dec = FecDecoder::new(0);
    dec.accept_source(&frames[0]);
    let pieces: Vec<_> = wire.iter().filter(|f| is_repair(f)).cloned().collect();
    let mut out = Vec::new();
    // A later piece before the first one is dropped; then the full set,
    // with one piece repeated, rebuilds the frame once.
    dec.accept_repair(&pieces[1], |f| out.push(f.to_vec()));
    for (i, p) in pieces.iter().enumerate() {
        dec.accept_repair(p, |f| out.push(f.to_vec()));
        if i == 0 {
            dec.accept_repair(p, |f| out.push(f.to_vec()));
        }
    }
    assert_eq!(out, vec![frames[1].clone()]);
}

#[test]
fn repair_overhead_matches_format() {
    let frames: Vec<_> = (0..4).map(|s| frame(s, 60)).collect();
    let wire = encode(FecParams::new(4, 1, 0), &frames);
    // header 4 + tags 2k + symbol (2 + 64) + crc 4
    assert_eq!(wire[4].len(), 4 + 8 + 66 + 4);
    assert_eq!(wire.len(), 5);
}

#[test]
fn adaptive_policy_has_hysteresis() {
    assert_eq!(adapt_repairs(1, 1, None), 1);
    assert_eq!(adapt_repairs(1, 1, Some(10)), 0);
    assert_eq!(adapt_repairs(1, 0, Some(25)), 0, "stays off until 3 %");
    assert_eq!(adapt_repairs(1, 0, Some(30)), 1);
    assert_eq!(adapt_repairs(1, 1, Some(25)), 1);
    assert_eq!(adapt_repairs(0, 0, Some(200)), 0, "never above the base 0");
    assert_eq!(adapt_repairs(1, 1, Some(400)), 0, "saturated: ARQ only");
    assert_eq!(adapt_repairs(1, 0, Some(320)), 0, "stays off until 30 %");
    assert_eq!(adapt_repairs(1, 0, Some(290)), FEC_MAX_R.min(2));
    if FEC_MAX_R > 1 {
        assert_eq!(adapt_repairs(1, 1, Some(150)), 2);
        assert_eq!(
            adapt_repairs(1, 2, Some(130)),
            2,
            "keeps the extra repair to 12 %"
        );
        assert_eq!(adapt_repairs(1, 2, Some(110)), 1);
    } else {
        assert_eq!(adapt_repairs(1, 1, Some(300)), 1);
    }
}

/// Probe repairs an adaptive sender with repairs off sends over `frames`
/// frames, `gap_ms` apart, `k` frames per block.
fn probes(k: u8, frames: u32, gap_ms: u64) -> u32 {
    let mut enc = FecEncoder::new(FecParams::new(k, 1, 0).with_adaptive(true));
    enc.set_active_repairs(0);
    let mut repairs = 0;
    for i in 0..frames {
        if enc.protect(&frame(i, 30), u64::from(i) * gap_ms) {
            enc.emit_repairs(|_| {
                repairs += 1;
                Ok::<(), ()>(())
            })
            .unwrap();
        }
    }
    repairs
}

#[test]
fn adaptive_sender_probes_while_off() {
    let blocks = 4 * u32::from(FEC_PROBE_BLOCKS);
    // A slow link (radio, k = 2, 200 ms per frame: 8 blocks take 3.2 s):
    // one probe every FEC_PROBE_BLOCKS blocks, none in the first ones.
    assert_eq!(probes(2, 2 * blocks, 200), 3);
    // A fast link (CAN FD, k = 16, 1 ms per frame): at most one probe per
    // FEC_PROBE_INTERVAL_MS however many blocks go by.
    let frames = 20_000u32;
    let got = probes(16, frames, 1);
    let bound = (u64::from(frames) / FEC_PROBE_INTERVAL_MS) as u32;
    assert!(
        (bound - 1..=bound).contains(&got),
        "{got} probes in {frames} ms"
    );
    // Without a clock (now = 0) a stopped sender does not probe.
    assert_eq!(probes(2, 2 * blocks, 0), 0);
    // A non-adaptive sender set to 0 sends nothing.
    let mut enc = FecEncoder::new(FecParams::new(2, 1, 0));
    enc.set_active_repairs(0);
    for i in 0..32 {
        if enc.protect(&frame(i, 30), 0) {
            enc.emit_repairs(|_| Err(())).unwrap();
        }
    }
}

#[test]
fn receiver_measures_the_senders_loss() {
    let frames: Vec<_> = (0..400).map(|s| frame(5000 + s, 30)).collect();
    let wire = encode(FecParams::new(2, 1, 0), &frames);
    // Lose every tenth source frame: 10 %.
    let lost: Vec<usize> = wire
        .iter()
        .enumerate()
        .filter(|(_, f)| !is_repair(f))
        .map(|(n, _)| n)
        .step_by(10)
        .collect();
    let (_, dec) = decode(0, &wire, &lost);
    let loss = dec.loss_permille().unwrap();
    assert!((60..=140).contains(&loss), "{loss}");
    assert_eq!(dec.stats().recovered_frames, lost.len() as u32);
    assert_eq!(FecDecoder::new(0).loss_permille(), None);
}

#[test]
fn window_follows_the_senders_block() {
    let frames: Vec<_> = (0..32).map(|s| frame(77 + s, 30)).collect();
    let (_, dec) = decode(0, &encode(FecParams::new(16, 1, 0), &frames), &[]);
    assert_eq!(dec.window(), 20);
    let (_, dec) = decode(0, &encode(FecParams::new(2, 1, 0), &frames), &[]);
    assert_eq!(dec.window(), 6);
    // A partial block (a flush) never shrinks the window below a full one.
    let (_, dec) = decode(0, &encode(FecParams::new(12, 1, 0), &frames[..20]), &[]);
    assert_eq!(dec.window(), 16);
    let (_, dec) = decode(12, &encode(FecParams::new(2, 1, 0), &frames), &[]);
    assert_eq!(dec.window(), 12);
}

#[test]
fn encoder_counts_what_it_sends() {
    let frames: Vec<_> = (0..4).map(|s| frame(s, 20)).collect();
    let mut enc = FecEncoder::new(FecParams::new(2, 1, 0));
    let mut bytes = 0;
    for f in &frames {
        if enc.protect(f, 0) {
            enc.emit_repairs(|b| {
                bytes += b.len();
                Ok::<(), ()>(())
            })
            .unwrap();
        }
    }
    let s = enc.stats();
    assert_eq!(s.protected_frames, 4);
    assert_eq!(s.repair_frames_sent, 2);
    assert_eq!(s.repair_bytes_sent as usize, bytes);
    assert_eq!(s.active_repairs, 1);
}

#[cfg(not(feature = "fec-xor"))]
mod reed_solomon {
    use super::*;

    #[test]
    fn cauchy_rows_are_mds_for_all_small_patterns() {
        for k in 1..=FEC_MAX_K {
            for i0 in 0..k {
                for i1 in (i0 + 1)..k {
                    let det =
                        gf_mul(coeff(0, i0), coeff(1, i1)) ^ gf_mul(coeff(0, i1), coeff(1, i0));
                    assert_ne!(det, 0, "k={k} cols {i0},{i1}");
                    let det =
                        gf_mul(coeff(2, i0), coeff(3, i1)) ^ gf_mul(coeff(2, i1), coeff(3, i0));
                    assert_ne!(det, 0);
                }
            }
        }
    }

    fn invertible(rows: &[u8], cols: &[u8]) -> bool {
        let m = rows.len();
        let mut a: Vec<Vec<u8>> = rows
            .iter()
            .map(|&j| cols.iter().map(|&i| coeff(j, i)).collect())
            .collect();
        for c in 0..m {
            let Some(p) = (c..m).find(|&t| a[t][c] != 0) else {
                return false;
            };
            a.swap(c, p);
            let inv = gf_inv(a[c][c]);
            let pr: Vec<u8> = a[c].iter().map(|v| gf_mul(*v, inv)).collect();
            for (t, row) in a.iter_mut().enumerate() {
                if t != c {
                    let f = row[c];
                    for (x, y) in row.iter_mut().zip(&pr) {
                        *x ^= gf_mul(f, *y);
                    }
                }
            }
            a[c] = pr;
        }
        true
    }

    #[test]
    fn every_square_submatrix_up_to_4_is_invertible() {
        let k = FEC_MAX_K;
        let all_rows = [0u8, 1, 2, 3];
        for m in 1..=4usize {
            let mut cols: Vec<u8> = (0..m as u8).collect();
            loop {
                for rmask in 0u8..16 {
                    if rmask.count_ones() as usize != m {
                        continue;
                    }
                    let rows: Vec<u8> = all_rows
                        .iter()
                        .copied()
                        .filter(|j| rmask & (1 << j) != 0)
                        .collect();
                    assert!(invertible(&rows, &cols), "rows {rows:?} cols {cols:?}");
                }
                let mut i = m;
                while i > 0 && cols[i - 1] as usize == k as usize - m + i - 1 {
                    i -= 1;
                }
                if i == 0 {
                    break;
                }
                cols[i - 1] += 1;
                for t in i..m {
                    cols[t] = cols[t - 1] + 1;
                }
            }
        }
    }

    #[test]
    fn rs_recovers_up_to_r_losses_in_any_pattern() {
        let frames: Vec<_> = (0..10)
            .map(|s| frame(100 + s, 5 + (s as usize * 37) % 90))
            .collect();
        for r in 1..=4u8 {
            let wire = encode(FecParams::new(10, r, 0), &frames);
            let n = wire.len();
            for a in 0..n {
                for b in a..n {
                    let lost: Vec<usize> = if a == b { vec![a] } else { vec![a, b] };
                    if lost.len() > r as usize {
                        continue;
                    }
                    let (got, _) = decode(16, &wire, &lost);
                    for f in &frames {
                        assert!(got.contains(f), "r={r} lost={lost:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn rs_split_repairs_recover_two_losses() {
        let frames: Vec<_> = (0..6).map(|s| frame(700 + s, 30 + s as usize)).collect();
        let wire = encode_split(FecParams::new(6, 2, 0), 20, &frames);
        let (got, dec) = decode(0, &wire, &[1, 4]);
        assert_eq!(dec.recovered(), 2);
        assert!(got.contains(&frames[1]) && got.contains(&frames[4]));
    }

    #[test]
    fn row_zero_alone_is_xor_parity() {
        // An XOR-only receiver uses row 0 of a Reed-Solomon sender's repairs.
        let frames: Vec<_> = (0..5).map(|s| frame(40 + s, 33)).collect();
        let rs = encode(FecParams::new(5, 3, 0), &frames);
        let xor = encode(FecParams::new(5, 1, 0), &frames);
        assert_eq!(rs[5][4..rs[5].len() - 4], xor[5][4..xor[5].len() - 4]);
    }

    #[test]
    fn adaptive_sender_adds_a_repair_at_high_loss() {
        let mut enc = FecEncoder::new(FecParams::RADIO);
        enc.set_active_repairs(adapt_repairs(1, 1, Some(200)));
        let mut n = 0;
        for i in 0..2 {
            if enc.protect(&frame(i, 30), 0) {
                enc.emit_repairs(|_| {
                    n += 1;
                    Ok::<(), ()>(())
                })
                .unwrap();
            }
        }
        assert_eq!(n, 2);
    }
}

#[test]
fn auto_parameters_fit_the_link() {
    assert_eq!(FecParams::default(), FecParams::AUTO);
    assert!(FecParams::AUTO.is_auto() && FecParams::AUTO.validate());
    assert!(!FecParams::OFF.sends_repairs() && !FecParams::RADIO.is_auto());
    assert_eq!(FecParams::for_link(0, true), FecParams::RADIO);
    let ip = FecParams::for_link(0, false);
    assert_eq!(
        (ip.k, ip.r, ip.flush_ms, ip.adaptive),
        (FEC_LINK_MAX_K, 1, FEC_LINK_FLUSH_MS, true)
    );
    assert_eq!(FecParams::for_link(64, false).k, 16);
    assert_eq!(FecParams::for_link(48, false).k, 13);
    assert_eq!(FecParams::for_link(32, false).k, 5);
    assert_eq!(FecParams::for_link(29, false).k, FEC_LINK_MIN_K);
    assert_eq!(FecParams::for_link(28, false), FecParams::OFF);
    assert_eq!(FecParams::for_link(8, false), FecParams::OFF, "classic CAN");
    // A full block's repair is at most two frames of the link.
    for mtu in [29usize, 32, 48, 52, 53, 64, 128] {
        let p = FecParams::for_link(mtu, false);
        let frames: Vec<_> = (0..p.k)
            .map(|s| frame(900 + u32::from(s), mtu - 4))
            .collect();
        let wire = encode_split(p, mtu, &frames);
        let pieces = wire.iter().filter(|f| is_repair(f)).count();
        assert!(pieces <= 2, "mtu {mtu}: {pieces} pieces");
        assert!(wire.iter().all(|f| f.len() <= mtu), "mtu {mtu}");
    }
    // AUTO's own flush and window override the link default's.
    let p = FecParams {
        flush_ms: 30,
        window: 24,
        ..FecParams::AUTO
    }
    .resolve(64, false);
    assert_eq!((p.k, p.r, p.flush_ms, p.window), (16, 1, 30, 24));
    assert_eq!(FecParams::AUTO.resolve(8, false), FecParams::OFF);
    let fixed = FecParams::new(4, 1, 0);
    assert_eq!(fixed.resolve(8, false), fixed);
}

#[test]
fn block_that_started_before_the_receiver_is_not_a_loss_sample() {
    let frames: Vec<_> = (0..200).map(|s| frame(7000 + s, 30)).collect();
    let wire = encode(FecParams::new(4, 1, 0), &frames);
    // The receiver starts mid-block: it never saw frames 0 and 1.
    let mut dec = FecDecoder::new(0);
    for f in &wire[2..] {
        if is_repair(f) {
            dec.accept_repair(f, |_| {});
        } else {
            dec.accept_source(f);
        }
    }
    assert_eq!(dec.loss_permille(), Some(0));
    assert_eq!(dec.recent_loss_permille(), Some(0));
}

#[test]
fn recent_loss_estimate_rises_within_a_few_blocks() {
    // 400 clean frames, then three blocks with every fifth frame lost: the
    // long estimate is still below the 3 % turn-on level when the short one
    // is well above.
    let frames: Vec<_> = (0..448).map(|s| frame(8000 + s, 30)).collect();
    let wire = encode(FecParams::new(16, 1, 0), &frames);
    let mut dec = FecDecoder::new(0);
    let mut sources = 0;
    for f in &wire {
        if is_repair(f) {
            dec.accept_repair(f, |_| {});
        } else {
            sources += 1;
            if sources <= 400 || sources % 5 != 0 {
                dec.accept_source(f);
            }
        }
    }
    let long = dec.loss_permille().unwrap();
    let recent = dec.recent_loss_permille().unwrap();
    assert!(long < FEC_ADAPT_ON_PERMILLE, "{long}");
    assert!(recent >= 100, "{recent}");
}

/// A split repair's announced body length is a wire field: one above the
/// largest body a sender builds (32 tags, a length and a 64 KiB symbol) is
/// ignored before anything is reserved for it (a 12-byte piece could
/// reserve 256 MiB, an abort on a board).
#[test]
fn split_repair_total_is_bounded_before_reserving() {
    let piece = |total: u32| {
        let mut p = vec![FEC_REPAIR_PIECE_MARKER, 1, 4, 0x10, 0];
        let mut t = total;
        loop {
            let b = (t & 0x7F) as u8;
            t >>= 7;
            p.push(if t == 0 { b } else { b | 0x80 });
            if t == 0 {
                break;
            }
        }
        p.extend_from_slice(&[1, 2, 3]);
        let crc = crc32(&p);
        p.extend_from_slice(&crc.to_le_bytes());
        p
    };
    let mut dec = FecDecoder::new(FEC_DEFAULT_WINDOW);
    dec.accept_repair(&piece(0x0FFF_FFFF), |_| panic!("nothing to rebuild"));
    assert!(dec.pieces.is_none(), "an impossible body length is dropped");
    let largest = usize::from(FEC_MAX_K) * TAG_BYTES + LEN_BYTES + usize::from(u16::MAX);
    dec.accept_repair(&piece(largest as u32 + 1), |_| panic!("nothing to rebuild"));
    assert!(dec.pieces.is_none());
    dec.accept_repair(&piece(largest as u32), |_| panic!("nothing to rebuild"));
    assert!(
        dec.pieces
            .as_ref()
            .is_some_and(|p| p.body.capacity() <= largest)
    );
}
