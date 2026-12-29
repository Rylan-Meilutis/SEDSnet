# pq-measure

Code size, peak stack and instruction counts of the vendored post-quantum
libraries (`vendor/pq/`) on Cortex-M4, Cortex-M33 and Cortex-M7, plus a
known-answer and a constant-time check on the same targets. Measurement only:
everything runs under QEMU, nothing is flashed and no hardware is touched.

```
tools/pq-measure/measure.sh OUT_DIR
```

Needs `arm-none-eabi-gcc` (newlib-nano), `qemu-system-arm`, a host C compiler
and Python 3.

## What it does

For each CPU (QEMU board: M4 `mps2-an386`, M33 `mps2-an505`, M7
`mps2-an500`) and each operation group it links one bare-metal image with
`-Os -ffunction-sections -fdata-sections -Wl,--gc-sections` and prints:

- `SIZE cpu op text=… data=… bss=…`: the image size. Subtract the `EMPTY`
  build of the same CPU to get what the group adds.
- `RESULT name insns=… stack=…`: instructions executed (QEMU `-icount
  shift=0`, read through SysTick and calibrated against a two-instruction
  loop) and peak stack (stack painting).
- `CT mlkem768_dec valid=… tampered=…`: instruction counts of decapsulating a
  valid and a tampered ciphertext; they must be equal (implicit rejection
  without a secret-dependent branch).
- `KAT ok name`: one NIST ACVP case per operation, checked on the target
  (`gen_kat.py` takes the cases from `src/pq/vectors/`).

Groups: `EMPTY` (harness only), `KAT`, `KEM` (ML-KEM-768 keypair, encaps,
decaps), `DSA` and `DSA_RR` (ML-DSA-44 keypair, sign, verify; `_RR` with
`MLD_CONFIG_REDUCE_RAM`), `DSA_VERIFY` (verify-only build, valid ACVP
signature), `SLH_VERIFY` (SLH-DSA-SHA2-128s verify of a signature made on the
host by `gen_slh.c`) and `SHA256` (64 KiB from flash, portable C).

## Reading the numbers

Instruction counts are not cycles. On a Cortex-M4/M33 without wait states
cycles are roughly 1.1-1.5 times the instruction count for this kind of code;
on an M7 (dual issue, caches) often fewer cycles than instructions; flash wait
states and cache misses on real parts add to all of them. Use the counts to
compare and to bound, and confirm the tight budgets on hardware before relying
on them. Signing time varies with the message (rejection sampling); the figure
is one run.
