#!/bin/bash
# p2.sh (run INSIDE the guest, unprivileged, NoDrop loaded, 2026-11-22; M1, P2 and P4 approved by the operator in chat).
# P2 coverage (RQ-C): SPFuzz++ vs AFL++QEMU, 1800 s, readelf / gzip / cert-basic x 3 replicates.
# P4 blind floor (RQ-D): SPFuzz++ variant A3 (full-trace only as released: its single cell never changes, so it keeps no new
# inputs = effectively blind, with identical machinery and NoDrop tracing), readelf 1800 s x 3, interleaved with readelf P2.
# Every P2/P4 run loads exec_sampler.so: every Nth executed input saved (readelf, cert-basic N=500; gzip N=1000), cap 1000 MB per run.
# One run at a time on CPU 1; order rotated per replicate. Afterwards M1 (if prepared) and the coverage replay (cov2.sh).
H=$HOME/spfuzz-research; cd $H
AQ=$H/worktrees/AFLplusplus-4.10c/afl-fuzz; COMMIT=775861ea94d00672c9e868db329073afd699b994
BASE=configs/readelf-original-smoke-r1.json; LOG=$H/results/p2.log; SO=$H/bin/exec_sampler.so
FREE() { df -m $H | awk 'NR==2{print $4}'; }
echo "P2 start $(date -u +%FT%TZ) kernel $(uname -r) sampler $(sha256sum $SO | cut -c1-16) free_mb $(FREE)" >> $LOG
for r in 1 2 3; do
  for t in readelf gzip cert-basic; do
    case $t in
      readelf) A='["-a", "@@"]'; Q=$H/targets/readelf-q/readelf; N=500
               case $r in 1) ORDER="spc qemu blind";; 2) ORDER="qemu blind spc";; *) ORDER="blind spc qemu";; esac;;
      gzip) A='["-c", "-k", "-d", "@@"]'; Q=$H/targets/gzip-q/gzip; N=1000;;
      cert-basic) A='["@@"]'; Q=$H/targets/cert-basic-q/cert-basic; N=500;;
    esac
    if [ $t != readelf ]; then if [ $((r % 2)) = 1 ]; then ORDER="spc qemu"; else ORDER="qemu spc"; fi; fi
    for f in $ORDER; do
      COMMON="--replicate $r --seconds 1800 --benchmark $t --seeds $H/targets/$t/seeds --sampler $SO --sample-every $N --sample-max-mb 1000"
      case $f in
        spc) id=p2-$t-spc-r$r
             python3 scripts/derive_config.py $BASE $id $COMMON --duration-approval P2-coverage-2026-11-22 --argv-json "$A" --target $H/targets/$t/toTest --question P2-coverage > /dev/null;;
        qemu) id=p2-$t-qemu-r$r
             python3 scripts/derive_config.py $BASE $id $COMMON --duration-approval P2-coverage-2026-11-22 --argv-json "$A" --target $Q --fuzzer $AQ --implementation AFL++QEMU --fuzzer-commit $COMMIT --question P2-coverage > /dev/null;;
        blind) id=p4-$t-blind-r$r
             python3 scripts/derive_config.py $BASE $id $COMMON --duration-approval P4-blind-2026-11-22 --argv-json "$A" --target $H/targets/$t/toTest --variant A3 --question P4-blind > /dev/null;;
      esac
      if [ $? != 0 ]; then echo "CONFIG_FAIL $id" >> $LOG; continue; fi
      python3 scripts/experiments/run.py configs/$id.json > results/$id.runner.txt 2>&1
      echo "RUN $id exit $? $(date -u +%H:%M:%S) samples $(ls results/raw/$id/samples 2>/dev/null | wc -l) free_mb $(FREE)" >> $LOG
    done
  done
done
echo "P2_P4_FUZZING_DONE $(date -u +%FT%TZ)" >> $LOG
if [ -x $H/worktrees/aflpp-m18/afl-fuzz ] && [ -x $H/worktrees/aflpp-m18/afl-qemu-trace ]; then bash scripts/m1.sh; else echo "M1_SKIPPED not prepared" >> $LOG; fi
bash scripts/cov2.sh
echo "P2_ALL_DONE $(date -u +%FT%TZ)" >> $LOG
