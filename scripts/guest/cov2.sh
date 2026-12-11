#!/bin/bash
# cov2.sh (run INSIDE the guest, unprivileged, no fuzzing, 2026-11-22): gcov replay of every P2/P4 run twice: its retained queue
# (label q-<id>) and its executed-input sample (label s-<id>), plus each seed corpus; then cov_summary (queue, sample, union).
H=$HOME/spfuzz-research; cd $H; R=$H/results/raw; O=$H/results/coverage; LOG=$H/results/cov2.log
. $H/scripts/covargs.sh
echo "COV2 start $(date -u +%FT%TZ) replay $(sha256sum scripts/analysis/gcov_replay.py | cut -c1-16)" >> $LOG
for t in readelf gzip cert-basic; do
  RUNS="--run SEEDS-$t=$H/targets/$t/seeds"
  for d in $R/p2-$t-* $R/p4-$t-*; do
    [ -f $d/manifest.json ] || continue
    id=$(basename $d); RUNS="$RUNS --run q-$id=$d/afl/default/queue --run s-$id=$d/samples"
  done
  covargs $t
  python3 scripts/analysis/gcov_replay.py "${CA[@]}" --out $O/p2-cov-$t $RUNS > $O/p2-cov-$t.txt 2>&1
  echo "REPLAY $t exit $? $(date -u +%H:%M:%S)" >> $LOG
done
python3 scripts/analysis/cov_summary.py $R $O/p2-cov-readelf $O/p2-cov-gzip $O/p2-cov-cert-basic --output $O/p2-cov-summary.json >> $LOG 2>&1
echo "COV2_DONE $(date -u +%FT%TZ)" >> $LOG
