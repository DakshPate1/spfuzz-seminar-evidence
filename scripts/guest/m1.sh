#!/bin/bash
# m1.sh (run INSIDE the guest, unprivileged, 2026-11-22): M1 map-size check. Vanilla AFL++ 4.10c -Q with a 2^18 map
# (afl-qemu-trace built with MAP_SIZE_POW2 18, AFL_MAP_SIZE=262144; same afl-fuzz binary as P1), readelf, 600 s x 3,
# otherwise identical to P1 (no sampler). Compare with P1 AFL++QEMU (2^16 map) and P1 SPFuzz++ (2^18 map).
H=$HOME/spfuzz-research; cd $H
MQ=$H/worktrees/aflpp-m18/afl-fuzz; COMMIT=775861ea94d00672c9e868db329073afd699b994
BASE=configs/readelf-original-smoke-r1.json; LOG=$H/results/p2.log
echo "M1 start $(date -u +%FT%TZ) trace $(sha256sum $H/worktrees/aflpp-m18/afl-qemu-trace | cut -c1-16)" >> $LOG
for r in 1 2 3; do
  id=m1-readelf-qemu18-r$r
  python3 scripts/derive_config.py $BASE $id --replicate $r --seconds 600 --duration-approval M1-mapsize-2026-11-22 --benchmark readelf --seeds $H/targets/readelf/seeds --argv-json '["-a", "@@"]' --target $H/targets/readelf-q/readelf --fuzzer $MQ --implementation AFL++QEMU --fuzzer-commit $COMMIT --map-size 262144 --question M1-mapsize > /dev/null || { echo "CONFIG_FAIL $id" >> $LOG; continue; }
  python3 scripts/experiments/run.py configs/$id.json > results/$id.runner.txt 2>&1
  echo "RUN $id exit $? $(date -u +%H:%M:%S) $(grep -a -m 1 -o 'Target map size: [0-9]*' results/raw/$id/console.log)" >> $LOG
done
python3 scripts/analysis/p1_speed.py results/raw m1- --output results/m1-speed.json >> $LOG 2>&1
echo "M1_DONE $(date -u +%FT%TZ)" >> $LOG
