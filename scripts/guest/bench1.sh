#!/bin/bash
# bench1.sh (run INSIDE the guest, unprivileged, no NoDrop, no fuzzing): gzip target prep, coverage trees for gzip and
# cert-basic (working copies of the archived zips), discovery of where their counters land, gcov_replay v2 validation on readelf.
H=$HOME/spfuzz-research; B=$HOME/SPFuzz/benchmarks; O=$H/results/bench1; R=$H/results/raw
mkdir -p $O
exec > $O/bench1.txt 2>&1
echo "== gzip target"
mkdir -p $H/targets/gzip
[ -e $H/targets/gzip/toTest ] || cp $B/gzip/gzip $H/targets/gzip/toTest
if [ ! -d $H/targets/gzip/seeds ]; then
  mkdir -p $H/targets/gzip/unz && unzip -q $B/gzip/inputs.zip -d $H/targets/gzip/unz
  D=$(ls $H/targets/gzip/unz)
  if [ $(ls $H/targets/gzip/unz | wc -l) = 1 ] && [ -d $H/targets/gzip/unz/$D ]; then mv $H/targets/gzip/unz/$D $H/targets/gzip/seeds; rmdir $H/targets/gzip/unz; else mv $H/targets/gzip/unz $H/targets/gzip/seeds; fi
fi
sha256sum $B/gzip/gzip $H/targets/gzip/toTest | cut -c1-16 | tr '\n' ' '; echo
echo "seeds files $(find $H/targets/gzip/seeds -type f | wc -l) dirs $(find $H/targets/gzip/seeds -mindepth 1 -type d | wc -l) cert seeds $(ls $H/targets/cert-basic/seeds | wc -l)"
echo "== coverage trees"
mkdir -p $H/cov/gzip-src $H/cov/cert-src
[ -d $H/cov/gzip-src/gzip-1.12 ] || unzip -q $B/gzip/gzip.zip -d $H/cov/gzip-src
[ -d $H/cov/cert-src/libksba-1.6.6 ] || unzip -q $B/cert-basic/certbasic.zip -d $H/cov/cert-src
GZ=$H/cov/gzip-src/gzip-1.12/gcovbuild/gzip
CB=$H/cov/cert-src/libksba-1.6.6/covbuild/tests/cert-basic
LIB=$H/cov/cert-src/libksba-1.6.6/covbuild/src/.libs
for b in $GZ $CB; do echo "== $b"; file -b $b | cut -c1-100; readelf -d $b 2>/dev/null | grep -E 'RPATH|RUNPATH|NEEDED' | tr -s ' ' | cut -c20-110; done
$GZ --version 2>&1 | head -n 1
echo "== libksba8 pkg $(dpkg -l libksba8 2>/dev/null | awk '/^ii/{print $3}')"
echo "== cert ldd with LD_LIBRARY_PATH: $(LD_LIBRARY_PATH=$LIB ldd $CB 2>&1 | grep ksba | tr -s ' ')"
echo "== discovery"
S1=$(find $H/targets/gzip/seeds -type f | head -n 1); C1=$(ls $H/targets/cert-basic/seeds/* | head -n 1)
for case in gzip cert-lib cert-nolib; do
  G=$O/disc-$case; mkdir -p $G; cd $G
  case $case in
    gzip) GCOV_PREFIX=$G GCOV_PREFIX_STRIP=0 $GZ -c -k -d $S1 > /dev/null 2>&1; echo "gzip exit $?";;
    cert-lib) LD_LIBRARY_PATH=$LIB GCOV_PREFIX=$G GCOV_PREFIX_STRIP=0 $CB $C1 > /dev/null 2>&1; echo "cert-lib exit $?";;
    cert-nolib) GCOV_PREFIX=$G GCOV_PREFIX_STRIP=0 $CB $C1 > /dev/null 2>&1; echo "cert-nolib exit $?";;
  esac
  find $G -name '*.gcda' | sed "s#^$G##; s#/[^/]*\$##" | sort | uniq -c | tr -s ' ' | tr '\n' ';'; echo
done
echo "== gcov_replay v2 validation (readelf)"
P=$H/scripts/analysis/gcov_replay.py
RD=$H/cov/readelf-src/binutils
for fmt in text intermediate; do
  python3 $P --cov-binary $RD/readelf --gcno-dir $RD --gcov-format $fmt --out $O/v2-$fmt --run SEEDS=$H/targets/readelf/seeds --run b1=$R/pilot1-base-r1/afl/default/queue 2>&1 | cut -c1-90
done
python3 $H/scripts/analysis/compare_cov.py $H/results/coverage/pilot-all-cov/coverage.json $O/v2-text/coverage.json $O/v2-intermediate/coverage.json
echo BENCH1_DONE
