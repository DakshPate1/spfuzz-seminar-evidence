#!/bin/bash
# cov1.sh (run INSIDE the guest, unprivileged, no fuzzing, 2026-11-22): independent branch coverage of the 18 P1 runs (600 s) by
# gcov replay of their RETAINED queues through the coverage builds, plus each seed corpus. Retained-queue coverage, not executed inputs.
H=$HOME/spfuzz-research; cd $H; R=$H/results/raw; O=$H/results/coverage; LOG=$H/results/cov1.log
. $H/scripts/covargs.sh
echo "COV1 start $(date -u +%FT%TZ) replay $(sha256sum scripts/analysis/gcov_replay.py | cut -c1-16)" >> $LOG
for t in readelf gzip cert-basic; do
  RUNS="--run SEEDS-$t=$H/targets/$t/seeds"
  for f in spc qemu; do for r in 1 2 3; do id=p1-$t-$f-r$r; RUNS="$RUNS --run q-$id=$R/$id/afl/default/queue"; done; done
  covargs $t
  python3 scripts/analysis/gcov_replay.py "${CA[@]}" --out $O/p1-cov-$t $RUNS > $O/p1-cov-$t.txt 2>&1
  echo "REPLAY $t exit $? $(date -u +%H:%M:%S)" >> $LOG
done
python3 scripts/analysis/cov_summary.py $R $O/p1-cov-readelf $O/p1-cov-gzip $O/p1-cov-cert-basic --output $O/p1-cov-summary.json >> $LOG 2>&1
echo "COV1_DONE $(date -u +%FT%TZ)" >> $LOG
