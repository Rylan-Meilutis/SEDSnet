# Vendored post-quantum libraries

These sources back the `pq-kem`, `pq-dsa`, `pq-dsa-verify` and
`pq-slh-verify` Cargo features (design note `docs/design/pq-crypto.md`,
implementation plan stage 1). build.rs compiles them only when one of those
features is on, so a build without them links none of this code.

| Directory | Upstream | Version | Commit | Licence used |
|---|---|---|---|---|
| `mlkem-native/` | https://github.com/pq-code-package/mlkem-native | v2.1.0 | `4d69d6b0358e678e3a694ea1bb8404a41770f68e` | MIT |
| `mldsa-native/` | https://github.com/pq-code-package/mldsa-native | v2.1.0 | `c9999d77599a9f0f0281ad745ad59a83f177b22c` | MIT |
| `slhdsa-c/` | https://github.com/pq-code-package/slhdsa-c | no tags; pinned commit | `4d41884ab277ad7511fdc54123744a565b79b9a1` | MIT |

## Licences

All three projects offer their code under `Apache-2.0 OR ISC OR MIT` (the
SPDX line at the top of every file; full texts in each directory's
`LICENSE`). SEDSnet is `GPL-2.0-only`, and Apache-2.0 is not compatible with
GPL-2.0, so SEDSnet uses the code under the **MIT** option. The upstream
licence files and file headers are kept unchanged, as MIT requires.

aws-lc-rs (not vendored here) is different: AWS-LC includes code that is
under Apache-2.0 only, and the `aws-lc-sys` crate also carries code inherited
from OpenSSL and SSLeay under the original OpenSSL and SSLeay licences (their
advertising clauses are generally held to be GPL-incompatible too). It cannot
ship in a GPL-2.0-only build, so SEDSnet uses it **for tests only**: it is a
dev-dependency, the unit tests cross-check the board back end against it, and
no Cargo feature, CMake option or Python build links it into the library.
`cargo tree -e normal` shows no aws-lc crate for any feature set. Hosts seed
the RNG by registering an entropy source, like boards
(`docs/wiki/Usage-PQ-Crypto.md`); there is no operating-system fallback.

## What was copied

- mlkem-native: the upstream `mlkem/` directory (single-compilation-unit
  file `mlkem_native.c`, its headers and `src/`) and `LICENSE`.
- mldsa-native: the upstream `mldsa/` directory and `LICENSE`.
- slhdsa-c: the top-level `*.c` / `*.h` files and `LICENSE`. build.rs compiles
  only the verification path (`slh_dsa.c`, the SHA-2 / SHAKE hash files).

Removed from the copies: the assembly back ends for other architectures
(`native/aarch64`, `native/x86_64`, `native/ppc64le`, `native/riscv64`,
`native/rv32im`, `fips202/native/aarch64`, `fips202/native/armv81m`,
`fips202/native/x86_64` and the `*_asm.S` files). The portable C code is what
every SEDSnet target builds; the Cortex-M boards have no supported assembly
back end in these releases except the Armv8.1-M (Helium) Keccak, which none of
the boards has.

No upstream file is edited. SEDSnet's settings live in two config files that
include the upstream defaults:

- `seds_mlkem_config.h`: ML-KEM-768 only, symbols prefixed `seds_mlkem768_`,
  randomness from `seds_pq_randombytes` (SEDSnet's health-checked DRBG).
- `seds_mldsa_config.h`: ML-DSA-44 only, symbols prefixed `seds_mldsa44_`,
  same randomness hook; `SEDS_MLDSA_REDUCE_RAM` (feature `pq-dsa-reduce-ram`)
  selects upstream's smaller-stack variant.

slhdsa-c has no namespace option. Its global symbols (`slh_*`, the
`slh_dsa_*` parameter sets, `sha2_*`, `sha3*`, `shake*`, `keccak_f1600*`) are
listed in `seds_slhdsa_symbols.txt`, and build.rs renames each one to
`seds_slh_<name>` with a `-D` define, so the upstream files stay unedited and
a firmware function of the same name cannot replace the verifier's hash at
link time. `tests/test_pq_symbols.py` compiles all three libraries the way
build.rs does and fails if any defined global lacks the `seds_` prefix or if
the list names a symbol that no longer exists. On Mach-O (macOS), whose C
symbols carry one extra leading underscore, the test removes that underscore
before comparing.

## Updating

1. Check out the new upstream tag (or commit for slhdsa-c) and repeat the copy
   and removals above.
2. Update the table above and the comments in build.rs, and run
   `python3 -m unittest tests/test_pq_symbols.py` (a new slhdsa-c global must
   be added to `seds_slhdsa_symbols.txt`).
3. Run the known-answer tests (`cargo test --lib --features
   pq-kem,pq-dsa,pq-slh-verify pq::`) and the size and speed measurement
   (`tools/pq-measure/`), and record any change in
   `docs/design/pq-stage1-measurements.md`.
