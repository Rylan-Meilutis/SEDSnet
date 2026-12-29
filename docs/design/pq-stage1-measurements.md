# PQ stage 1: measurements and per-part findings

Stage 1 of `pq-crypto-implementation-plan.md` closes these open planning
numbers: code size, stack and speed of mlkem-native and mldsa-native on the
board cores; the SLH-DSA verifier's size and RAM; the boot-time cost of the
every-boot image hash with the HASH peripheral; and, per part, which option
bytes and sticky locks software can clear (design note 15.5).

How the numbers were obtained:

- **Measured (QEMU):** `tools/pq-measure/measure.sh`, vendored sources as
  pinned in `vendor/pq/README.md`, arm-none-eabi-gcc `-Os` with section GC,
  newlib-nano. QEMU MPS2 boards stand in for the cores: Cortex-M4 (G491),
  Cortex-M33 (H523, U585), Cortex-M7 (H735). Counts are **instructions**, not
  cycles (see "From instructions to time"). Nothing was flashed and no
  hardware was used.
- **Computed:** HASH-peripheral costs from the reference-manual figures
  (RM0481, RM0456, RM0468), stated as such.
- **Read from the reference manuals:** the option-byte table (RM0440 Rev 9,
  RM0481 Rev 6, RM0456 Rev 7, RM0468 Rev 3).

## Results at a glance

- **Every vendored operation passes its ACVP case on all three cores**
  (`KAT ok` for ML-KEM-768 keyGen, encaps, decaps and implicit rejection,
  ML-DSA-44 verify and rejection), and the host suite passes the full ACVP
  extracts on every back end (section "Tests").
- **Code size** (flash, `-Os`): ML-KEM-768 about 10.6 KB; ML-DSA-44 full
  about 14 KB, verify only about 9.1 KB; SLH-DSA-SHA2-128s verify about
  14.7 KB. Static RAM: none beyond the caller's buffers.
- **Stack is the constraint, not flash:** ML-DSA-44 signing needs 49.6 KB
  of stack in the default build, 11.5 KB with `REDUCE_RAM` (at twice the
  signing time); ML-KEM-768 needs 14-18 KB.
- **The C-only libraries are slower than pqm4's assembly** quoted in 13.2,
  as the plan expected (L7): see the time table.
- **Hardware HASH makes the every-boot hash negligible** on H5, U5 and H7
  (1-3 ms per 256 KiB, computed); the G4 has no HASH and pays about
  0.1 s per 256 KiB in portable C.
- **Zero cost when off:** a `release-embedded` thumbv7em staticlib with the
  `embedded` feature only is byte-identical in size on this branch and on
  dev (1,250,672 B both).

## Code size and RAM (measured)

Image size minus the `EMPTY` image of the same core, minus test vectors
linked into the image (the 11,847 B ACVP case of `DSA_VERIFY`, the 7,952 B
signature and key of `SLH_VERIFY`, the 64 KiB image of `SHA256`). `.data`
is 8 B for KEM and DSA, 0 otherwise; `.bss` beyond the harness's own
buffers is under 16 B in every group.

| Group | Cortex-M4 | Cortex-M33 | Cortex-M7 | Peak stack |
|---|---|---|---|---|
| ML-KEM-768 keypair + encaps + decaps | 10,608 B | 10,620 B | 10,704 B | keypair 13,964 B, encaps 17,100 B, decaps 18,156 B |
| ML-DSA-44 keypair + sign + verify | 13,920 B | 14,124 B | 14,256 B | keypair 28,028 B, sign 49,644 B, verify 29,964 B |
| ML-DSA-44, `MLD_CONFIG_REDUCE_RAM` | 13,560 B | 13,756 B | 13,888 B | keypair 9,220 B, sign 11,508 B, verify 11,156 B |
| ML-DSA-44 verify only (bootloader) | 9,049 B | 9,117 B | 9,153 B | 29,964 B (default; the `REDUCE_RAM` verify needs 11,156 B) |
| SLH-DSA-SHA2-128s verify | 14,664 B | 14,652 B | 14,672 B | 4,048 B, plus the 7,856 B signature buffer |
| SHA-256, portable C (slhdsa-c) | 3,160 B | 3,156 B | 3,160 B | 584 B |

SLH-DSA verify RAM for the bootloader (15.5): about 4 KB of stack, plus
the signature, which is 7,856 B if it is copied to RAM, or nothing if the
verifier reads it in place from flash (the library takes a pointer; the
image's signature block is memory-mapped). So the bootloader needs no
7,856 B buffer when the signature sits in flash.

## Instructions and time (measured instructions, estimated time)

Instruction counts are the same on the three cores to within 0.01 %
(same Thumb-2 code); the table gives the M4 count. Time is an estimate:
1.2-1.6 cycles per instruction on the M4/M33 parts (flash with the ART /
instruction cache), 0.7-1.2 on the M7 (dual issue, caches), at each
part's maximum clock. Signing is one run (it varies with rejection
sampling). The SysTick resolution under QEMU is 40 instructions (M4, M7)
or 50 (M33).

| Operation | Instructions | G491 M4 170 MHz | H523 M33 250 MHz | U585 M33 160 MHz | H735 M7 550 MHz |
|---|---|---|---|---|---|
| ML-KEM-768 keypair | 0.97 M | 6.9-9.2 ms | 4.7-6.2 ms | 7.3-9.7 ms | 1.2-2.1 ms |
| ML-KEM-768 encaps | 1.10 M | 7.8-10.4 ms | 5.3-7.0 ms | 8.3-11.0 ms | 1.4-2.4 ms |
| ML-KEM-768 decaps | 1.34 M | 9.4-12.6 ms | 6.4-8.6 ms | 10.0-13.4 ms | 1.7-2.9 ms |
| ML-DSA-44 keypair | 2.11 M | 15-20 ms | 10.1-13.5 ms | 16-21 ms | 2.7-4.6 ms |
| ML-DSA-44 sign | 8.09 M | 57-76 ms | 39-52 ms | 61-81 ms | 10-18 ms |
| ML-DSA-44 sign (`REDUCE_RAM`) | 16.06 M | 113-151 ms | 77-103 ms | 120-161 ms | 20-35 ms |
| ML-DSA-44 verify (64 B message) | 2.16 M | 15-20 ms | 10.3-13.8 ms | 16-22 ms | 2.7-4.7 ms |
| SLH-DSA-SHA2-128s verify | 9.29 M | 66-87 ms | 45-59 ms | 70-93 ms | 12-20 ms |
| SHA-256 over 256 KiB, portable C | 14.28 M | 101-134 ms | 69-91 ms | 107-143 ms | 18-31 ms |

The verify-only build verifying the ACVP case (7,872 B message, 243 B
context) takes 2.99 M instructions; the extra 0.84 M is hashing the longer
message.

Consequences for the planning numbers of 13.2-13.5 (L7), against the note's
pqm4 table: ML-KEM-768 takes about 1.2-2.1 M cycles per operation against
pqm4's 0.64-0.71 M (2-3 times), with 14-18 KB of stack against 2.8-6.5 KB,
in less code (10.6 KB against 13.3-16 KB); ML-DSA-44 verify about 2.6-3.4 M
cycles against 1.42 M (`m4f`) or 2.87 M (`m4fstack`), with 11-30 KB of stack
against 2.6-8.9 KB; SLH-DSA verify about 11-15 M cycles against 7.5 M, in
14.7 KB of code against 5.3 KB. Stack is the binding limit on the small
boards. mlkem-native has two options not measured here that should cut its
stack: `MLK_CONFIG_SERIAL_FIPS202_ONLY` (no four-way batched Keccak state)
and `MLK_CONFIG_CUSTOM_ALLOC_FREE` (large buffers from a caller-owned
area); they are the first thing to try in the stage that puts ML-KEM on a
board (stage 7). Every budget that used pqm4 figures
should use the table above. In particular a board that signs (none does in
the plan except the station and authorities) needs `REDUCE_RAM` on
anything smaller than the H7, and a bootloader verifying ML-DSA-44 should
build with `REDUCE_RAM` (11.2 KB stack).

## Constant-time check (measured)

On each core the harness decapsulates a valid ciphertext and the same
ciphertext with one bit flipped (implicit rejection). The instruction
counts are equal (1,337,120 and 1,337,120 on the M4; equal on the M33 and
M7) and the tampered one is rejected. On these in-order cores without data
caches (M4, M33) an equal instruction count over the rejection path is
strong evidence of no secret-dependent branch in decapsulation; it is not a
full constant-time proof (memory-access timing on the M7's caches is not
covered). The vendored libraries' own constant-time CI (valgrind-based,
upstream) remains the primary evidence; valgrind is not installed here, so
the host-side constant-time check of the symmetric paths named in the plan
is left for the stage-1 review to decide (RustCrypto's AEAD and HMAC
crates are written to be constant-time; SEDSnet adds no comparison of its
own).

## Tests

- Host (`cargo test --lib pq::`): FIPS 180-4, RFC 4231, RFC 5869,
  RFC 8439 and the GCM specification inline; NIST CAVP HMAC-DRBG (32
  SHA-256 cases); NIST ACVP ML-KEM-768 keyGen (5), encapsulation (5),
  decapsulation (10, five of them implicit rejection), ML-DSA-44 keyGen
  (5), sigGen (8, deterministic and hedged), sigVer (15, 12 failing),
  SLH-DSA-SHA2-128s sigVer (14, 12 failing). Every back end: `BoardBackend`
  (45 tests with all board features), and an aws-lc-rs reference back end
  compiled into the tests only (including aws-lc's ML-DSA keyGen against
  the ACVP vectors; aws-lc-rs is a dev-dependency since msg571/579). Interoperability with RustCrypto `ml-kem` 0.3.8
  and `ml-dsa` 0.1.3 (byte-identical keys, ciphertexts and deterministic
  signatures) and with aws-lc (each verifies or decapsulates the other's).
- TRNG error paths: seed error, clock error, peripheral failure, stuck
  output (repetition test), single bad draw, re-init failure, recovery after
  failure, reseed interval, oversized request, C callback mapping, the C
  libraries' randomness hook; after the stage-1 review also: callbacks run
  without the RNG lock, a seed drawn from a source replaced meanwhile is
  discarded, the repetition test spans consecutive draws, a repeated (stale)
  seed fails, a biased source fails the adaptive proportion test (and a good
  one passes 200 reseeds), and the personalisation separates streams from
  equal TRNG bytes. Fail-first evidence: deliberately naive variants of
  `rng.rs` each fail at least one of these tests (no repetition test, error
  flags ignored, no retry, output not zeroed on failure, DRBG not wiped after
  a failed reseed; then callbacks under the lock, no carry across draws, no
  stale-seed check, no proportion test, personalisation ignored, seed from a
  replaced source kept), and an HKDF that keeps partial output on a HASH
  error fails its test.
- Symbols: `tests/test_pq_symbols.py` compiles the vendored C as build.rs
  does and finds no defined global without the `seds_` prefix.
- Hardware callbacks (fakes): HASH used and HMAC composed on it (RFC 4231
  vectors), errors reported and never replaced by software, AES-GCM
  dispatch and its failure codes wiping the buffer.
- Target models: one ACVP case per operation on M4, M33 and M7 (QEMU).
- Builds: `thumbv7em-none-eabihf` and `thumbv8m.main-none-eabihf`
  (`no_std`, `embedded`) with the board features.

## Per part: what software can clear

"Software" means any code running on the part (bootloader or application)
with the documented unlock sequences (`FLASH_OPTKEYR` and friends). None of
these parts lets software clear a protection without either the documented
condition below or a mass erase. RDP level 2 (or the H5 Closed/Locked
states) would freeze most of it, and is excluded by Q6.

| Part | Sticky per-reset protection for the bootloader | Software can still change at the planned level (RDP 1, H5 Open/Provisioned) | Needs a regression with erase (bench step) |
|---|---|---|---|
| STM32G491 (RM0440 ch. 4, category 4) | Securable memory area: `SEC_PROT1` set at the jump hides pages `0..SEC_SIZE1` until the next reset (read, write, erase refused). | WRP areas A/B (`WRP1A/B_STRT/END`), `nBOOT0`/`nSWBOOT0`/`nBOOT1`, BOR, watchdog options, raising RDP, enlarging a PCROP area. | `SEC_SIZE1` (RDP 0 only: "Any attempt to modify in RDP level 1 silently fails"); `BOOT_LOCK` (RDP 0, or the RDP 1 to 0 regression with full mass erase); removing or shrinking PCROP (only during the 1 to 0 regression); `PCROP_RDP` (set only). |
| STM32H523 (RM0481) | HDP area: hidden after `HDPL` is raised, until reset; the TrustZone variant adds `SECBOOT_LOCK`. AES/SAES are absent on the H523 (H533 only), HASH is present. | In the Open product state: every option byte, including WRP (32 KiB pages), `NSBOOTADD`, `NSBOOT_LOCK`, `TZEN`, `PRODUCT_STATE` (towards closing only). WRP can be changed "only until PRODUCT_STATE = Provisioned"; HDP "only in HDPL1" (that is, by boot code before it raises the level). `LOCKBL` is a one-way switch. | Opening a Provisioned/Closed product: only through the debug interface after signature verification, and it erases the protected content. |
| STM32U585 (RM0456) | TrustZone with `SECBOOTADD0` and `BOOT_LOCK`; HDP with `HDPx_ACCDIS` per reset; WRP area lock (`UNLOCK` bit cleared). | `BOOT_LOCK` can be set at any time; WRP areas whose `UNLOCK` bit is still 1; non-secure option bytes not covered by `BOOT_LOCK`. Not: `SECBOOTADD0`, `SWAP_BANK`, `DUALBANK` while `BOOT_LOCK` (and `TZEN`) is set; WRP areas with `UNLOCK` = 0; secure watermark and HDP option bytes while `HDPx_ACCDIS` is set. | `BOOT_LOCK` clear (RDP 0 only); WRP `UNLOCK` back to 1 (only during the RDP 1 to 0 regression); `TZEN` off (regression to RDP 0, erases flash and SRAM2). With an `OEM1KEY` provisioned, the regression needs the key. |
| STM32H735 (RM0468) | Secure-only area (`SEC_AREA_START/END`, `SECURITY` option) when the secure access mode is used, otherwise none. | WRP (`WRPSn`, "without any restriction when the RDP protection level is different from level 2"), `BOOT_ADD0/1`, raising RDP, enlarging PCROP, setting `DMEP`/`DMES`. The secure-only area size "can be changed without any restriction by the user secure application". | Removing or shrinking PCROP or the secure-only area (bank erase with protection removal or RDP 1 to 0 regression with `DMEP`/`DMES` set); clearing `SECURITY` while such an area exists. |

Consequences for 15.5 (confirming the pessimistic rows of the note):

- **G4:** the note's pessimistic row is right for WRP and the boot pin
  options: at RDP 1 code running from flash ("user mode") can program every
  option byte except the ones below (RM0440 4.5.1, level 1). It is too
  pessimistic for two items: `SEC_SIZE1` cannot be changed at RDP 1, and
  `BOOT_LOCK` cannot be cleared at RDP 1 without the 1 to 0 regression,
  which mass-erases the flash. So at RDP 1 with `BOOT_LOCK` = 1 and the
  bootloader inside the securable area, an application cannot change the
  bootloader's pages (hidden after the jump), cannot shrink the area, and
  cannot make the part boot from anywhere but main flash (the boot pin
  options it can still change have no effect while `BOOT_LOCK` = 1). It can
  still clear WRP over the application slots and lower RDP (which erases
  everything, its own code included). The every-boot option-byte check stays
  useful for WRP and for detecting the changes, and `BOOT_LOCK` plus the
  securable area become the G4's sticky protection.
- **H5:** in the Open state nothing is sticky except HDP per reset; moving
  to Provisioned freezes WRP, which conflicts with bench reflashing only if
  the bench needs to change WRP (it needs the debug-authenticated regression
  then). Decision for a later stage; the every-boot check covers Open.
- **U5:** matches the note: `BOOT_LOCK` plus WRP `UNLOCK` = 0 make the
  secure boot address and the bootloader pages immutable until a bench
  regression to RDP 0.
- **H7:** matches the note: without the secure access mode only the
  every-boot check protects WRP and the boot address.

## Every-boot image hash with the HASH peripheral (computed)

RM0481 (H5), RM0456 (U5) and RM0468 (H7) give the same HASH core: "66
clock cycles for processing one 512-bit block" for SHA-256, that is 1.03
cycles per byte of the HASH clock (the AHB clock). Feeding the 16 words of
each block costs extra, by DMA or by CPU writes overlapping the previous
block; the range below takes 1.03 cycles per byte (DMA, fully overlapped)
to 2 cycles per byte (CPU writes, no overlap):

| Part | HASH clock | Per 256 KiB | Per 1 MiB |
|---|---|---|---|
| H523 | 250 MHz | 1.1-2.1 ms | 4.3-8.4 ms |
| U585 | 160 MHz | 1.7-3.3 ms | 6.8-13.1 ms |
| H735 | 275 MHz (AHB) | 1.0-1.9 ms | 3.9-7.6 ms |
| G491 | no HASH | 101-134 ms in portable C (measured instructions, above) | 0.4-0.5 s |

So the every-boot hash costs 1-3 ms per 256 KiB where a HASH exists. On
the G491 the portable C SHA-256 measured here (54.5 instructions per byte)
is slower than the plan's "about 30 ms" estimate; a faster software
SHA-256 (RustCrypto's `sha2`, already linked by `pq-symmetric`) was not
measured on the target and may halve it. The G491's boot hash budget
should be set from a hardware measurement in the bootloader stage.

The N1 critical-frame check (stage 4's `perf_smoke` budget) is one HMAC
over a frame of at most a few hundred bytes: 4-6 HASH blocks, about
0.3-0.6 us of HASH time at 250 MHz plus register access, well under the
plan's 50 us target, to be confirmed in stage 4.

## Not done in stage 1 (for the review)

- Renode: the plan named Renode target models; QEMU MPS2 models were used
  (Renode is not installed). They run the same cores; peripheral models
  (HASH, RNG) are not exercised by either.
- Host constant-time checks with valgrind (not installed), see above.
- Cycle counts on hardware: none (no hardware is used); the time columns
  are estimates from instruction counts.
- aws-lc licence: decided (msg571/579). AWS-LC contains Apache-2.0-only and
  OpenSSL-licensed code that cannot ship with GPL-2.0-only SEDSnet, so the
  `crypto-aws-lc` feature was removed and aws-lc-rs is a dev-dependency for
  test cross-checks only (vendor/pq/README.md).
