#!/bin/bash
# m1b.sh (run INSIDE the guest, unprivileged, 2026-11-22): M1 map-size check, second attempt.
# Attempt 1 (m1-readelf-qemu18-r1..3, preserved) aborted at start: in QEMU mode AFL++ 4.10c ignores AFL_MAP_SIZE and resets
# the map to the compiled MAP_SIZE (src/afl-fuzz.c:2220-2225), so afl-fuzz itself must be built with MAP_SIZE_POW2 18.
# Here: afl-fuzz rebuilt from a copy of the vanilla 4.10c tree (worktrees/aflpp-m18b-src, only config.h MAP_SIZE_POW2 16 -> 18,
# same gcc 7.5.0, make afl-fuzz) next to the m18 afl-qemu-trace (c66861fd...). 30 s smoke first (within the 120 s guard),
# then readelf 600 s x 3, otherwise identical to P1 (no sampler).
H=$HOME/spfuzz-research; cd $H
D=$H/worktrees/aflpp-m18b; MQ=$D/afl-fuzz; COMMIT=775861ea94d00672c9e868db329073afd699b994
BASE=configs/readelf-original-smoke-r1.json; LOG=$H/results/m1b.log
mkdir -p $D && cp worktrees/aflpp-m18b-src/afl-fuzz $MQ && cp worktrees/aflpp-m18/afl-qemu-trace $D/afl-qemu-trace || { echo PREP_FAIL >> $LOG; exit 1; }
echo "M1B start $(date -u +%FT%TZ) fuzz $(sha256sum $MQ | cut -c1-16) trace $(sha256sum $D/afl-qemu-trace | cut -c1-16)" >> $LOG
COMMON="--benchmark readelf --seeds $H/targets/readelf/seeds --target $H/targets/readelf-q/readelf --fuzzer $MQ --implementation AFL++QEMU --fuzzer-commit $COMMIT --map-size 262144"
id=s-m1b-smoke
python3 scripts/derive_config.py $BASE $id --replicate 1 --seconds 30 --argv-json '["-a", "@@"]' $COMMON --question M1b-smoke > /dev/null || { echo "CONFIG_FAIL $id" >> $LOG; exit 1; }
python3 scripts/experiments/run.py configs/$id.json > results/$id.runner.txt 2>&1
RC=$?
EX=$(grep execs_done results/raw/$id/afl/default/fuzzer_stats 2>/dev/null | tr -s ' ' | cut -d' ' -f3)
echo "SMOKE $id exit $RC execs $EX $(grep -a -m 1 -o 'Target map size: [0-9]*' results/raw/$id/console.log)" >> $LOG
if [ "$RC" != 0 ] || [ -z "$EX" ] || [ "$EX" = 0 ]; then echo "M1B_STOPPED smoke failed" >> $LOG; exit 1; fi
for r in 1 2 3; do
  id=m1b-readelf-qemu18-r$r
  python3 scripts/derive_config.py $BASE $id --replicate $r --seconds 600 --duration-approval M1-mapsize-2026-11-22 --argv-json '["-a", "@@"]' $COMMON --question M1-mapsize > /dev/null || { echo "CONFIG_FAIL $id" >> $LOG; continue; }
  python3 scripts/experiments/run.py configs/$id.json > results/$id.runner.txt 2>&1
  echo "RUN $id exit $? $(date -u +%H:%M:%S) $(grep -a -m 1 -o 'Target map size: [0-9]*' results/raw/$id/console.log)" >> $LOG
done
python3 scripts/analysis/p1_speed.py results/raw m1b- --output results/m1b-speed.json >> $LOG 2>&1
echo "M1B_DONE $(date -u +%FT%TZ)" >> $LOG
