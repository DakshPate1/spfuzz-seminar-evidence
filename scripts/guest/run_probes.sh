#!/bin/bash
# Run INSIDE the guest after build_variants.sh. One probe run per seed and variant, plus 8 repeats of the first 5 seeds.
# usage: run_probes.sh OUTDIR_NAME
H=$HOME/spfuzz-research
OUT=$H/results/probe/$1
T=$H/targets/readelf/toTest
mkdir -p $OUT/logs
cd $OUT
for id in base A1 A2 A3 A0c A3c; do
  mkdir -p $OUT/$id
  for f in $H/targets/readelf/seeds/*; do
    n=$(basename $f)
    $H/bin/spc_probe-$id $OUT/$id/seed-$n.map $T -a $f || echo FAIL $id $n
  done
  for f in $(ls $H/targets/readelf/seeds | head -n 5); do
    for k in 1 2 3 4 5 6 7 8; do
      $H/bin/spc_probe-$id $OUT/$id/rep-$f-$k.map $T -a $H/targets/readelf/seeds/$f || echo FAIL $id $f $k
    done
  done
  echo done $id $(ls $OUT/$id | wc -l) files
done
