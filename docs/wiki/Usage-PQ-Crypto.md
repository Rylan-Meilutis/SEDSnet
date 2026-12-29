# Post-quantum crypto back ends

Status: **stage 1 of the plan in `docs/design/pq-crypto-implementation-plan.md`.**
This adds the primitives and their tests only. Nothing in the router, the wire
format or the existing E2E cipher uses them yet, and every feature below is off
by default: a build that enables none of them links none of this code.

## Features

| Cargo feature | CMake option | What it adds |
|---|---|---|
| `pq-symmetric` | `SEDSNET_PQ_SYMMETRIC` | SHA-256, HMAC-SHA-256, HKDF (RFC 5869), ChaCha20-Poly1305, the health-checked RNG (`sedsnet::pq::rng`) |
| `pq-aes-gcm-soft` | (none) | Software AES-256-GCM (hosts and tests; boards use `crypto-hw-aes`) |
| `pq-kem` | `SEDSNET_PQ_KEM` | ML-KEM-768 (FIPS 203), vendored mlkem-native |
| `pq-dsa` | `SEDSNET_PQ_DSA` | ML-DSA-44 (FIPS 204) key generation, signing, verification, vendored mldsa-native |
| `pq-dsa-verify` | `SEDSNET_PQ_DSA_VERIFY` | ML-DSA-44 verification only (bootloaders) |
| `pq-dsa-reduce-ram` | (none) | mldsa-native's smaller-stack variant |
| `pq-slh-verify` | `SEDSNET_PQ_SLH_VERIFY` | SLH-DSA-SHA2-128s (FIPS 205) verification, vendored slhdsa-c |
| `crypto-hw-hash` | `SEDSNET_CRYPTO_HW_HASH` | SHA-256 / HMAC through the firmware's HASH peripheral callbacks |
| `crypto-hw-aes`, `crypto-hw-cryp` | `SEDSNET_CRYPTO_HW_AES` | AES-256-GCM through the firmware's AES / SAES / CRYP callbacks |

The CMake options also define `SEDS_ENABLE_PQ` (and `SEDS_ENABLE_CRYPTO_HW_HASH`,
`SEDS_ENABLE_CRYPTO_HW_AES`) for the C header.

## Rust

```rust
use sedsnet::pq::{AeadAlg, BoardBackend, SymmetricBackend, kdf, rng};

fn trng_fill(out: &mut [u8]) -> rng::TrngStatus {
    // Read the RNG peripheral; report its seed/clock error flags.
    rng::TrngStatus::Ok
}

rng::register_trng(trng_fill, None);
let backend = BoardBackend::new();
let mut key = [0u8; 32];
kdf::hkdf(&backend, b"salt", b"input key material", b"info", &mut key)?;
let mut buf = *b"payload";
let tag = backend.aead_seal(AeadAlg::ChaCha20Poly1305, &key, &[0; 12], b"aad", &mut buf)?;
```

The traits are `SymmetricBackend`, `KemBackend` and `SignatureBackend`
(together `CryptoBackend`). `BoardBackend` works on every target, boards and
hosts alike. An operation the build does not include returns
`PqError::Unsupported`.

There is no aws-lc back end in the library: AWS-LC's Apache-2.0-only and
OpenSSL-licensed parts cannot ship in a GPL-2.0-only build, so aws-lc-rs is a
dev-dependency used only by the tests (licence note in `vendor/pq/README.md`).

## The RNG

SEDSnet never uses TRNG output directly. `rng::fill`:

1. draws a 64-byte seed from the registered TRNG. The TRNG must deliver at
   least 4 bits of min-entropy per byte, so the 64 bytes carry 256 bits (a
   full-entropy source would need 48). The G4 and H7 RNGs are not specified
   as full entropy per bit but are well above 4 bits per byte;
2. discards any draw the TRNG flags (seed error, clock error, failure) or that
   fails a health test, calls the re-init callback and tries again, at most 3
   times. The health tests: a repetition test on 32-bit words carried across
   draws, an adaptive proportion test in the style of SP 800-90B 4.4.2 (a
   64-byte window, tuned to pass any source with at least 2 bits per byte),
   and a check that the draw is not the previous seed again (a stale buffer;
   only a 16-byte keyed tag of the previous seed is kept). They catch gross
   failures only; the 4-bit requirement above is an assumption about the
   part that they do not enforce;
3. seeds an HMAC-DRBG (SHA-256, SP 800-90A), which produces the output and is
   reseeded every 1,024 requests.

The TRNG callbacks run with no SEDSnet lock held, so a slow TRNG delays only
the caller that needs a seed. They must not call into SEDSnet. Because they run
unlocked, a callback of the old source may still be running in another caller
when `register_trng` / `clear_trng` (C: `seds_pq_register_trng` /
`seds_pq_clear_trng`) returns; do not free or reuse its `user` context until no
draw can be in progress (replace the source only at start-up, or from the one
task that asks for random bytes).

The health tests compare draws within one boot. Firmware should also call
`rng::set_personalization` (C: `seds_pq_set_personalization`) at start-up with
the device UID and a boot counter, so that two boots, or two devices, produce
different streams even if a faulty TRNG returned the same bytes.

If no good seed is obtained the request fails, the output buffer is zeroed and
the DRBG state is wiped, so stale state is never used after a failed reseed.
`rng::stats()` returns the counters (seed and clock errors, health failures,
re-inits, reseeds, failed requests). Without a registered TRNG, `fill` returns
`RngError::NoSource` on every target, std hosts included: there is no
built-in operating-system fallback, so a host that forgets to register a
source fails its first key generation clearly instead of running on some
other generator.

### Seeding on a std host

A host registers the operating system's generator as its entropy source once
at start-up, before anything asks for random bytes. With the `getrandom` crate
(a dependency of the host application, not of SEDSnet):

```rust
use sedsnet::pq::rng::{self, TrngStatus};

fn os_entropy(out: &mut [u8]) -> TrngStatus {
    match getrandom::fill(out) {
        Ok(()) => TrngStatus::Ok,
        Err(_) => TrngStatus::Failed,
    }
}

fn main() {
    rng::register_trng(os_entropy, None);
    // ... start the router, generate keys, etc.
}
```

The output still goes through the health tests and the HMAC-DRBG. A C host
does the same with `seds_pq_register_trng` and a callback that reads
`getrandom(2)` / `getentropy` / `BCryptGenRandom`.

The vendored C libraries take their randomness from the same DRBG; key
generation, encapsulation and signing fail with `PqError::Rng` when it fails.

## C

```c
#include "sedsnet.h"

static int32_t trng_fill(uint8_t *out, size_t len, void *user) {
    /* fill `out`; return 0 ok, 1 seed error, 2 clock error, other: failure */
    return 0;
}
static int32_t trng_reinit(void *user) { /* restart the peripheral */ return 0; }

seds_pq_register_trng(trng_fill, trng_reinit, NULL);
seds_pq_set_personalization(uid_and_boot_counter, sizeof uid_and_boot_counter);
uint8_t nonce[12];
if (seds_pq_random(nonce, sizeof nonce) != SEDS_OK) { /* TRNG failed */ }
```

Hardware hash and AES callbacks (`seds_pq_register_hw_hash`,
`seds_pq_register_hw_aes`, `seds_pq_clear_hw`) are declared in
`C-Headers/sedsnet.h` with their contracts. Until a callback is registered the
software primitive is used; once registered, a peripheral error is reported as
an error and never silently replaced by software. The AES `open` callback must
compare the tag in constant time and return 0 only after the comparison; on
any other return SEDSnet wipes the buffer.

Python wheels do not include these features in stage 1.

## Tests and measurements

- `cargo test --lib --features pq-symmetric,pq-aes-gcm-soft,pq-kem,pq-dsa,pq-slh-verify,crypto-hw-hash,crypto-hw-aes pq::`
  runs the known-answer tests (FIPS 180-4, RFC 4231, RFC 5869, RFC 8439, the
  GCM specification, NIST CAVP HMAC-DRBG and NIST ACVP ML-KEM / ML-DSA /
  SLH-DSA vectors in `src/pq/vectors/`), the TRNG error paths, the hardware
  callback dispatch and interoperability with RustCrypto `ml-kem` / `ml-dsa`
  and aws-lc-rs (a dev-dependency; no feature needed).
- `tools/pq-measure/` measures code size, stack and instruction counts of the
  vendored libraries on Cortex-M4, M33 and M7 under QEMU; results are in
  `docs/design/pq-stage1-measurements.md`.
