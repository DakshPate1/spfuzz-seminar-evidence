#!/bin/bash
# Run INSIDE the guest. Pilot 2: replicates 4-8 of the 6 SPC-feedback conditions, 60 s each, readelf, 1 CPU, rotated orders.
# Then one coverage replay over ALL pilot runs (pilot1 + pilot2) and a summary. About 40 minutes. Stops if free disk < 3000 MB.
H=$HOME/spfuzz-research
cd $H
BASE=configs/readelf-original-smoke-r1.json
rep=3
for order in "base A1 A2 A3 A0c A3c" "A3c A0c A3 A2 A1 base" "A2 A3 A0c A3c base A1" "A1 base A3c A0c A3 A2" "A0c A3c base A1 A2 A3"; do
  rep=$((rep+1))
  for v in $order; do
    free=$(df -m / | tail -n 1 | awk '{print $4}')
    if [ "$free" -lt 3000 ]; then echo STOP_LOW_DISK $free; exit 1; fi
    vv=$v; [ $v = base ] && vv=original
    id=pilot2-$v-r$rep
    python3 scripts/derive_config.py $BASE $id --variant $vv --replicate $rep --seconds 60 > /dev/null || { echo DERIVE_FAIL $id; continue; }
    python3 scripts/experiments/run.py configs/$id.json > /dev/null
    echo $id exit=$? free_mb=$free
  done
done
runs=""
for d in $H/results/raw/pilot[12]-*; do runs="$runs --run $(basename $d)=$d/afl/default/queue"; done
python3 scripts/analysis/gcov_replay.py --cov-binary $H/cov/readelf-src/binutils/readelf --gcno-dir $H/cov/readelf-src/binutils --out $H/results/coverage/pilot-all-cov --run EMPTY= --run SEEDS=$H/targets/readelf/seeds $runs > $H/results/coverage-pilot-all.log 2>&1
echo coverage_exit=$?
python3 scripts/pilot_summary.py $H results/coverage/pilot-all-cov/coverage.json
