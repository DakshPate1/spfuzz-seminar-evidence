# covargs.sh (sourced by cov1.sh / cov2.sh in the guest, 2026-11-22): gcov_replay v2.1 arguments per target, into the array CA.
# readelf: binutils 2.40.50 coverage build (fuzzed 2.30), text format as validated. gzip: gzip-1.12 gcovbuild (fuzzed 1.11),
# counters only in gcovbuild. cert-basic: libksba-1.6.6 covbuild (fuzzed binary uses the system libksba 1.3.5), the library
# must come from covbuild/src/.libs. Each replay also compares coverage build vs fuzzed binary on the seeds (stdout + exit).
covargs() {
  local RD=$H/cov/readelf-src/binutils G=$H/cov/gzip-src/gzip-1.12/gcovbuild C=$H/cov/cert-src/libksba-1.6.6/covbuild
  case $1 in
    readelf) CA=(--cov-binary $RD/readelf --gcno-dir $RD --gcov-format text --argv-json '["-a", "@@"]');;
    gzip) CA=(--cov-binary $G/gzip --gcno-dir $G --gcov-format intermediate --argv-json '["-c", "-k", "-d", "@@"]');;
    cert-basic) CA=(--cov-binary $C/tests/cert-basic --gcno-dir $C/src/.libs --gcno-dir $C/tests --gcov-format intermediate --env LD_LIBRARY_PATH=$C/src/.libs --argv-json '["@@"]');;
  esac
  CA+=(--compare-target $H/targets/$1/toTest --compare-inputs $H/targets/$1/seeds)
}
