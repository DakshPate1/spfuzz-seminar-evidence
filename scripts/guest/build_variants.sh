#!/bin/bash
# Run INSIDE the guest. Builds the ablation variants of SPFuzz++ (and a matching spc_probe) from a patched working copy.
# Each variant differs only by -D switches; "base" must have .text identical to the archived afl-fuzz.
H=$HOME/spfuzz-research
W=$H/worktrees/ablation
mkdir -p $W $H/bin
: > $H/bin/variants.txt
if [ ! -d $W/SPFuzz++ ]; then
  cp -a $H/src/SPFuzz++ $W/ && python3 $H/scripts/patch_ablation.py || exit 1
fi
cd $W/SPFuzz++
build() {
  id=$1; flags=$2
  make clean > $W/clean-$id.log 2>&1
  CFLAGS_OPT="$flags" make afl-fuzz -j2 > $W/build-$id.log 2>&1 || { echo BUILD_FAIL $id; return 1; }
  cp afl-fuzz $H/bin/afl-fuzz-$id
  cc -O2 -Wno-pointer-sign -I include $flags $H/scripts/spc_probe.c src/afl-performance.o -o $H/bin/spc_probe-$id > $W/probe-$id.log 2>&1 || echo PROBE_FAIL $id
  objcopy -O binary --only-section=.text $H/bin/afl-fuzz-$id /tmp/t-$id.bin
  echo "$id|$flags|$(sha256sum $H/bin/afl-fuzz-$id | cut -c1-64)" >> $H/bin/variants.txt
  echo $id "[$flags]" bin=$(sha256sum $H/bin/afl-fuzz-$id | cut -c1-16) text=$(sha256sum /tmp/t-$id.bin | cut -c1-16)
}
build base ""
build A1 "-DSPC_USE_FULL=0"
build A2 "-DGRAMS_N=256 -DSPC_USE_FULL=0"
build A3 "-DSPC_USE_WINDOW=0"
build A0c "-DSPC_USE_FULL=2"
build A3c "-DSPC_USE_WINDOW=0 -DSPC_USE_FULL=2"
objcopy -O binary --only-section=.text $H/src/SPFuzz++/afl-fuzz /tmp/t-archived.bin
echo archived text=$(sha256sum /tmp/t-archived.bin | cut -c1-16)
