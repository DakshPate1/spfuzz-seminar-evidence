#!/bin/bash
# Run INSIDE the guest. cert-basic (libksba) with the released names-only feedback: 5 x 60 s base runs + per-seed probe maps.
# Paper Table 3 metric: new paths found in the initial round. Here: queue growth over the seeds, plus bitmap and cycles.
H=$HOME/spfuzz-research
cd $H
for r in 1 2 3 4 5; do
  id=cert1-base-r$r
  python3 scripts/derive_config.py configs/readelf-original-smoke-r1.json $id --variant original --replicate $r --seconds 60 --benchmark cert-basic --target $H/targets/cert-basic/toTest --seeds $H/targets/cert-basic/seeds --argv @@ > /dev/null && python3 scripts/experiments/run.py configs/$id.json > /dev/null
  F=$(ls $H/results/raw/$id/afl/*/fuzzer_stats | head -n 1)
  echo RUN $id exit=$? $(grep -E '^(execs_done|corpus_count|cycles_done|bitmap_cvg|saved_crashes) ' $F | tr -s ' ' | tr '\n' ' ')
done
mkdir -p $H/results/probe/cert-r1/logs
cd $H/results/probe/cert-r1
for id in base A1 A3c; do
  mkdir -p $id
  for f in $H/targets/cert-basic/seeds/*; do
    n=$(basename $f)
    $H/bin/spc_probe-$id $PWD/$id/seed-$n.map $H/targets/cert-basic/toTest $f || echo PROBE_FAIL $id $n
  done
done
python3 $H/scripts/validation/probe_report.py $PWD --output $PWD/report.json | cut -c1-200
echo CERT1_DONE
