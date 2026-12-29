#!/bin/bash
# pq-measure: builds the harness for Cortex-M4 (mps2-an386), Cortex-M33
# (mps2-an505) and Cortex-M7 (mps2-an500), runs each build under QEMU with
# -icount and prints instruction counts, peak stack and flash/RAM per
# operation group. Measurement only: nothing is flashed, no hardware.
# Usage: tools/pq-measure/measure.sh OUT_DIR
# Needs: arm-none-eabi-gcc, qemu-system-arm, a host C compiler.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
V="$HERE/../../vendor/pq"
OUT="${1:?usage: measure.sh OUT_DIR}"
mkdir -p "$OUT"
cc -O2 -I"$V" -o "$OUT/gen_slh" "$HERE/gen_slh.c" "$V"/slhdsa-c/*.c
"$OUT/gen_slh" >"$OUT/slh_vec.h"
python3 "$HERE/gen_kat.py" "$HERE/../../src/pq/vectors" >"$OUT/kat_vec.h"

COMMON="-Os -g0 -std=c99 -ffunction-sections -fdata-sections -fno-common -Wall -Wno-unused-function -I$V -I$OUT -I$HERE"
LDF="-nostartfiles -Wl,--gc-sections -specs=nano.specs -specs=nosys.specs"
declare -A CPU=(
  [m4]="an386|-mcpu=cortex-m4 -mthumb -mfloat-abi=hard -mfpu=fpv4-sp-d16"
  [m33]="an505|-mcpu=cortex-m33 -mthumb -mfloat-abi=hard -mfpu=fpv5-sp-d16"
  [m7]="an500|-mcpu=cortex-m7 -mthumb -mfloat-abi=hard -mfpu=fpv5-d16"
)
srcs() {
  case "$1" in
    KEM) echo "$V/mlkem-native/mlkem_native.c" ;;
    KAT) echo "$V/mlkem-native/mlkem_native.c $V/mldsa-native/mldsa_native.c" ;;
    DSA|DSA_VERIFY|DSA_RR) echo "$V/mldsa-native/mldsa_native.c" ;;
    SLH_VERIFY|SHA256) echo "$V/slhdsa-c/slh_dsa.c $V/slhdsa-c/slh_sha2.c $V/slhdsa-c/slh_shake.c $V/slhdsa-c/sha2_256.c $V/slhdsa-c/sha2_512.c $V/slhdsa-c/sha3_api.c $V/slhdsa-c/sha3_f1600.c" ;;
    *) echo "" ;;
  esac
}
defs() {
  case "$1" in
    KEM) echo "-DOP_KEM -DMLK_CONFIG_FILE='\"seds_mlkem_config.h\"'" ;;
    DSA) echo "-DOP_DSA -DMLD_CONFIG_FILE='\"seds_mldsa_config.h\"'" ;;
    DSA_RR) echo "-DOP_DSA -DSEDS_MLDSA_REDUCE_RAM -DMLD_CONFIG_FILE='\"seds_mldsa_config.h\"'" ;;
    DSA_VERIFY) echo "-DOP_DSA_VERIFY -DMLD_CONFIG_NO_KEYPAIR_API -DMLD_CONFIG_NO_SIGN_API -DMLD_CONFIG_FILE='\"seds_mldsa_config.h\"'" ;;
    SLH_VERIFY) echo "-DOP_SLH_VERIFY" ;;
    KAT) echo "-DOP_KAT -DMLK_CONFIG_FILE='\"seds_mlkem_config.h\"' -DMLD_CONFIG_NO_KEYPAIR_API -DMLD_CONFIG_NO_SIGN_API -DMLD_CONFIG_FILE='\"seds_mldsa_config.h\"'" ;;
    SHA256) echo "-DOP_SHA256" ;;
    *) echo "" ;;
  esac
}
for cpu in m4 m33 m7; do
  IFS='|' read -r board flags <<<"${CPU[$cpu]}"
  for op in EMPTY KAT KEM DSA DSA_RR DSA_VERIFY SLH_VERIFY SHA256; do
    elf="$OUT/$cpu-$op.elf"
    # shellcheck disable=SC2046
    eval arm-none-eabi-gcc $flags $COMMON $(defs $op) $LDF -T"$HERE/link-$board.ld" \
      -o "$elf" "$HERE/startup.c" "$HERE/harness.c" $(srcs $op) ||
      { echo "BUILD $cpu $op FAILED"; continue; }
    read -r text data bss _ < <(arm-none-eabi-size "$elf" | tail -1)
    echo "SIZE $cpu $op text=$text data=$data bss=$bss"
    timeout 900 qemu-system-arm -M "mps2-$board" -nographic -semihosting \
      -icount shift=0,align=off -kernel "$elf" 2>&1 </dev/null |
      sed "s/^/RUN $cpu $op /" || echo "RUN $cpu $op FAILED rc=$?"
  done
done
