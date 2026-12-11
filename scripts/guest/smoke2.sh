#!/bin/bash
# smoke2.sh (run INSIDE the guest, unprivileged, NoDrop loaded, 2026-11-22): 30 s engineering smoke of the executed-input sampler
# with each fuzzer used in P2/P4 (SPFuzz++, AFL++QEMU, SPFuzz++ A3), readelf, every 50th input, cap 200 MB. Within the 120 s guard.
H=$HOME/spfuzz-research; cd $H
AQ=$H/worktrees/AFLplusplus-4.10c/afl-fuzz; COMMIT=775861ea94d00672c9e868db329073afd699b994
BASE=configs/readelf-original-smoke-r1.json; LOG=$H/results/smoke2.log; SO=$H/bin/exec_sampler.so
COMMON="--replicate 1 --seconds 30 --benchmark readelf --seeds $H/targets/readelf/seeds --sampler $SO --sample-every 50 --sample-max-mb 200 --question smoke2-sampler"
python3 scripts/derive_config.py $BASE s2-readelf-spc $COMMON --argv-json '["-a", "@@"]' --target $H/targets/readelf/toTest > /dev/null || echo "CONFIG_FAIL spc" >> $LOG
python3 scripts/derive_config.py $BASE s2-readelf-qemu $COMMON --argv-json '["-a", "@@"]' --target $H/targets/readelf-q/readelf --fuzzer $AQ --implementation AFL++QEMU --fuzzer-commit $COMMIT > /dev/null || echo "CONFIG_FAIL qemu" >> $LOG
python3 scripts/derive_config.py $BASE s2-readelf-blind $COMMON --argv-json '["-a", "@@"]' --target $H/targets/readelf/toTest --variant A3 > /dev/null || echo "CONFIG_FAIL blind" >> $LOG
for f in spc qemu blind; do
  id=s2-readelf-$f
  python3 scripts/experiments/run.py configs/$id.json > results/$id.runner.txt 2>&1
  RC=$?; D=results/raw/$id
  echo "RUN $id exit $RC execs $(grep execs_done $D/afl/default/fuzzer_stats | tr -s ' ' | cut -d' ' -f3) q $(grep corpus_count $D/afl/default/fuzzer_stats | tr -s ' ' | cut -d' ' -f3) samples $(ls $D/samples | wc -l) bytes $(du -sb $D/samples | cut -f1) custom $(grep -c -a post_process $D/console.log)" >> $LOG
done
echo SMOKE2_DONE >> $LOG
