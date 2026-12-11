#!/bin/bash
# p1.sh (run INSIDE the guest, unprivileged, NoDrop loaded): P1 speed, approved 2026-11-21 (3 CPU-h, duration_approval P1-speed-2026-11-21).
# SPFuzz++ (archived release binary, SPC feedback) vs vanilla AFL++ 4.10c -Q (afl-qemu-trace qemuafl e63c9af193), 600 s each, 1 CPU,
# same seeds/argv/-t/-m; 3 targets x 3 replicates; fuzzer order alternates per replicate. One run at a time.
H=$HOME/spfuzz-research; cd $H
AQ=$H/worktrees/AFLplusplus-4.10c/afl-fuzz; COMMIT=775861ea94d00672c9e868db329073afd699b994
BASE=configs/readelf-original-smoke-r1.json; LOG=$H/results/p1.log
mkdir -p targets/readelf-q targets/gzip-q targets/cert-basic-q
cp -n targets/readelf/toTest targets/readelf-q/readelf; cp -n targets/gzip/toTest targets/gzip-q/gzip
cp -n targets/cert-basic/toTest targets/cert-basic-q/cert-basic
echo "P1 start $(date -u +%FT%TZ) kernel $(uname -r)" >> $LOG
for r in 1 2 3; do
  if [ $((r % 2)) = 1 ]; then ORDER="spc qemu"; else ORDER="qemu spc"; fi
  for t in readelf gzip cert-basic; do
    case $t in
      readelf) A='["-a", "@@"]'; Q=$H/targets/readelf-q/readelf;;
      gzip) A='["-c", "-k", "-d", "@@"]'; Q=$H/targets/gzip-q/gzip;;
      cert-basic) A='["@@"]'; Q=$H/targets/cert-basic-q/cert-basic;;
    esac
    for f in $ORDER; do
      id=p1-$t-$f-r$r
      COMMON="--replicate $r --seconds 600 --duration-approval P1-speed-2026-11-21 --benchmark $t --seeds $H/targets/$t/seeds"
      if [ $f = spc ]; then
        python3 scripts/derive_config.py $BASE $id $COMMON --argv-json "$A" --target $H/targets/$t/toTest --question P1-speed > /dev/null
      else
        python3 scripts/derive_config.py $BASE $id $COMMON --argv-json "$A" --target $Q --fuzzer $AQ --implementation AFL++QEMU --fuzzer-commit $COMMIT --question P1-speed > /dev/null
      fi
      if [ $? != 0 ]; then echo "CONFIG_FAIL $id" >> $LOG; continue; fi
      python3 scripts/experiments/run.py configs/$id.json > results/$id.runner.txt 2>&1
      echo "RUN $id exit $? $(date -u +%H:%M:%S)" >> $LOG
    done
  done
done
python3 scripts/analysis/p1_speed.py results/raw p1- --output results/p1-speed.json >> $LOG 2>&1
echo "P1_DONE $(date -u +%FT%TZ)" >> $LOG
