#!/bin/bash
# Per-item Cortex-M4 instruction counts of compact bundles and delta batches
# (pack and unpack of 8 batches of 16 frames), built with the firmware
# profile (opt-level "z", fat LTO) and run under QEMU mps2-an386 with one
# instruction per translation block. Also prints the flash of each variant.
# Needs: rustup target thumbv7em-none-eabihf, qemu-system-arm, arm-none-eabi-nm/size.
# Usage: count.sh FRAMES_FILE   (from the host report with BATCH_FRAMES_OUT set)
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
export BATCH_FRAMES="$(realpath "$1")"
TD="${CARGO_TARGET_DIR:-$HERE/target}/mcu-icount-batch"
# zstd's C code with the flags SEDSnet's embedded builds use (build.py
# embedded defaults), so context sizes and flash match the boards.
export CFLAGS_thumbv7em_none_eabihf="-Oz -ffunction-sections -fdata-sections -DZSTD_DISABLE_ASM=1 \
 -DZSTD_LEGACY_SUPPORT=0 -DZSTD_EXCLUDE_DFAST_BLOCK_COMPRESSOR -DZSTD_EXCLUDE_GREEDY_BLOCK_COMPRESSOR \
 -DZSTD_EXCLUDE_LAZY_BLOCK_COMPRESSOR -DZSTD_EXCLUDE_LAZY2_BLOCK_COMPRESSOR \
 -DZSTD_EXCLUDE_BTLAZY2_BLOCK_COMPRESSOR -DZSTD_EXCLUDE_BTOPT_BLOCK_COMPRESSOR \
 -DZSTD_EXCLUDE_BTULTRA_BLOCK_COMPRESSOR -DHUF_FORCE_DECOMPRESS_X1=1 \
 -DZSTD_FORCE_DECOMPRESS_SEQUENCES_SHORT=1 -DZSTD_DECODER_INTERNAL_BUFFER=1024 -DZSTD_NO_INLINE=1 \
 -DZSTD_STRIP_ERROR_STRINGS=1 -DDYNAMIC_BMI2=0"
run() { # features label
  (cd / && CARGO_TARGET_THUMBV7EM_NONE_EABIHF_RUSTFLAGS="-C link-arg=-Tlink.x" \
    cargo build --release --offline -q --manifest-path "$HERE/Cargo.toml" \
    --target thumbv7em-none-eabihf --target-dir "$TD-$2" $1)
  ELF="$TD-$2/thumbv7em-none-eabihf/release/mcu-icount-batch"
  echo "== $2: $(arm-none-eabi-size "$ELF" | tail -1 | awk '{print "text " $1 " data " $2 " bss " $3}')"
  M=$(arm-none-eabi-nm "$ELF" | awk '$3=="marker"{print $1}')
  M=$(printf '%x' $((16#$M & ~1)))
  LOG=$(mktemp)
  qemu-system-arm -M mps2-an386 -nographic -semihosting -kernel "$ELF" \
    -accel tcg,one-insn-per-tb=on -d exec,nochain -D "$LOG" >/dev/null 2>&1 || true
  # The workspace variant prints its zstd context sizes and batch bytes; it
  # exits with 9 if zstd ever called malloc or calloc.
  if [ "$2" = workspace ]; then
    OUT=$(mktemp)
    status=0
    timeout 300 qemu-system-arm -M mps2-an386 -nographic -semihosting \
      -kernel "$ELF" >"$OUT" 2>&1 || status=$?
    grep -a zstd "$OUT" || true
    rm -f "$OUT"
    if [ "$status" -ne 0 ]; then
      echo "workspace run failed with status $status (9: zstd called malloc)" >&2
      exit 1
    fi
  fi
  python3 - "$LOG" "$M" "$2" <<'PY'
import sys,re
log,marker,label=sys.argv[1],int(sys.argv[2],16),sys.argv[3]
n=0; marks=[]
for line in open(log):
    m=re.search(r'Trace .*?\[[0-9a-f/]+?([0-9a-f]{8})/',line)
    if not m: continue
    pc=int(m.group(1),16)
    n+=1
    if pc==marker: marks.append(n)
items=8*16
d=[marks[i+1]-marks[i] for i in range(len(marks)-1)]
names=['bundle pack','bundle unpack']
if label!='bundle':
    names+=['batch none pack','batch none unpack','batch lz-lite pack','batch lz-lite unpack']
    if label in ('zstd','workspace'): names+=['batch zstd pack','batch zstd unpack']
# d[0] empty loop; d[1..] cases in order; packing of batch cases happens
# before its marker pair, so pack counts are the gap between pairs.
print(f'markers: {len(marks)}')
base=d[0]
vals={'bundle pack':d[1],'bundle unpack':d[2]}
j=3
for c in (['none','lz-lite']+(['zstd'] if label in ('zstd','workspace') else []) if label!='bundle' else []):
    vals[f'batch {c} pack']=d[j]; vals[f'batch {c} unpack']=d[j+1]; j+=2
for k,v in vals.items():
    print(f'{k}: {(v-base)/items:.0f} instructions/item')
PY
  rm -f "$LOG"
}
run "--no-default-features" bundle
run "" batch
run "--features zstd" zstd
run "--features workspace" workspace
