#!/bin/bash
# p3.sh (run INSIDE the guest, unprivileged, NoDrop loaded): RQ-T stability. Every seed of readelf, gzip and cert-basic is run
# 8 times through spc_probe-base (the released SPFuzz++ feedback, same code path as the forkserver); maps compared exactly.
H=$HOME/spfuzz-research
[ -e /proc/nodrop ] || { echo "NoDrop not loaded"; exit 1; }
for t in readelf gzip cert-basic; do
  case $t in readelf) A="-a";; gzip) A="-c -k -d";; cert-basic) A="";; esac
  T=$H/targets/$t/toTest; OUT=$H/results/probe/p3-$t
  [ -e $OUT ] && { echo "refusing: $OUT exists"; continue; }
  mkdir -p $OUT/logs; cd $OUT
  n_seeds=$(find $H/targets/$t/seeds -type f | wc -l); n_names=$(find $H/targets/$t/seeds -type f -printf '%f\n' | sort -u | wc -l)
  echo "$t seeds $n_seeds unique-names $n_names argv [$A]"
  start=$(date +%s)
  find $H/targets/$t/seeds -type f | sort | while read f; do
    n=$(basename "$f")
    for k in 1 2 3 4 5 6 7 8; do
      $H/bin/spc_probe-base "$OUT/rep-$n-$k.map" $T $A "$f" || echo "FAIL $n $k"
    done
  done
  echo "$t probes $(ls $OUT | grep -c '^rep-') in $(( $(date +%s) - start )) s"
  python3 $H/scripts/validation/probe_stability.py $OUT --output $OUT/report.json | cut -c1-230
done
echo P3_DONE
