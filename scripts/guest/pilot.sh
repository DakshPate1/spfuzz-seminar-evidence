#!/bin/bash
# Run INSIDE the guest. Pilot 1: 6 SPC-feedback conditions x 3 replicates x 60 s, readelf, 1 CPU, order rotated per replicate.
# usage: pilot.sh   (about 25 minutes). Stops early if guest free disk < 3000 MB.
H=$HOME/spfuzz-research
cd $H
BASE=configs/readelf-original-smoke-r1.json
rep=0
for order in "A3 base A1 A0c A2 A3c" "A1 A3c A3 A2 base A0c" "A0c A2 A3c base A3 A1"; do
  rep=$((rep+1))
  for v in $order; do
    free=$(df -m / | tail -n 1 | awk '{print $4}')
    if [ "$free" -lt 3000 ]; then echo STOP_LOW_DISK $free; exit 1; fi
    vv=$v; [ $v = base ] && vv=original
    id=pilot1-$v-r$rep
    python3 scripts/derive_config.py $BASE $id --variant $vv --replicate $rep --seconds 60 > /dev/null || { echo DERIVE_FAIL $id; continue; }
    python3 scripts/experiments/run.py configs/$id.json > /dev/null
    echo $id exit=$? free_mb=$free
  done
done
runs=""
for d in $H/results/raw/pilot1-*; do runs="$runs --run $(basename $d)=$d/afl/default/queue"; done
python3 scripts/analysis/gcov_replay.py --cov-binary $H/cov/readelf-src/binutils/readelf --gcno-dir $H/cov/readelf-src/binutils --out $H/results/coverage/pilot1-cov --run EMPTY= --run SEEDS=$H/targets/readelf/seeds $runs > $H/results/coverage-pilot1.log 2>&1
echo coverage_exit=$?
python3 scripts/pilot_summary.py $H results/coverage/pilot1-cov/coverage.json
