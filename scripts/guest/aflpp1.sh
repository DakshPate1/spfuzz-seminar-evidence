#!/bin/bash
# aflpp1.sh (run INSIDE the guest, unprivileged): build vanilla AFL++ 4.10c afl-fuzz with the guest's system cc (as SPFuzz++),
# place the ISO's afl-qemu-trace beside it, diff against the archived SPFuzz++ (same-generation check), 10 s QEMU smoke on readelf.
H=$HOME/spfuzz-research; Q=$H/src/aflpp-4.10c-qemu; W=$H/worktrees/AFLplusplus-4.10c
O=$H/results/aflpp1; mkdir -p $O
exec > $O/aflpp1.txt 2>&1
[ -d $W ] || tar xzf $Q/AFLplusplus-4.10c.tar.gz -C $H/worktrees
cd $W && cc --version | head -n 1
make -j2 afl-fuzz afl-showmap > $O/build.log 2>&1; echo "make exit $?"
cp $Q/afl-qemu-trace $W/afl-qemu-trace
sha256sum $W/afl-fuzz $W/afl-qemu-trace $H/src/SPFuzz++/afl-fuzz | cut -c1-16 | tr '\n' ' '; echo
echo "== diff vanilla 4.10c vs archived SPFuzz++ (src include)"
for d in src include; do diff -rq $W/$d $HOME/SPFuzz/SPFuzz++/$d | sed "s#$W/##; s#$HOME/SPFuzz/SPFuzz++/##" ; done | sort | head -n 20
echo "== version strings"; grep -h '^#define VERSION\|define AFLPP_VERSION' $W/include/config.h $HOME/SPFuzz/SPFuzz++/include/config.h | head -n 4
echo "== qemu smoke 10 s"
mkdir -p $H/targets/readelf-q && cp $H/targets/readelf/toTest $H/targets/readelf-q/readelf
rm -rf /tmp/qsmoke
AFL_SKIP_CPUFREQ=1 AFL_NO_UI=1 taskset -c 0 $W/afl-fuzz -Q -V 10 -t 1000 -m none -i $H/targets/readelf/seeds -o /tmp/qsmoke -- $H/targets/readelf-q/readelf -a @@ > $O/qsmoke-console.log 2>&1
echo "afl-fuzz exit $?"
grep -E '^(execs_done|execs_per_sec|corpus_count|bitmap_cvg|stability|run_time|afl_version|target_mode) ' /tmp/qsmoke/default/fuzzer_stats | tr -s ' ' | tr '\n' ';'; echo
tail -n 3 $O/qsmoke-console.log | cut -c1-150
echo AFLPP1_DONE
