# Benchmark-reproduction pre-flight (2026-11-21)

Phase brief: `../SPFuzz handoff reduced benchmark reproduction.md` (section 4, checks 1-7). No fuzzing run was made.
Guest: booted from snapshot `pilot-all-and-cert1` (a0c50dfb...), default kernel 4.15.0-213 (read-only checks; NoDrop not needed),
unprivileged. Check script typed in by keyboard: `~/spfuzz-research/scripts/preflight1.sh`, sha256 prefix 1980d059b6ed3a6a (host copy and
guest hash match); output `~/spfuzz-research/results/preflight-20261121/pf1.txt` (47 lines), transcribed from screenshots.
Host sources: GitHub copy `../SPFuzz/` (authors' repo contents), paper PDF sha256 b47ef1a9... (same file as before).

| # | Check | Result | Status |
|---|---|---|---|
| 1 | QEMU mode in the VM | No `afl-qemu-trace` anywhere on the guest filesystem; no `qemuafl` source; `SPFuzz++/qemu_mode` holds only the build script (it git-clones qemuafl at e63c9af193, needs network). Build tools absent: no ninja, meson, libglib2.0-dev, bison, flex, libpixman. Present: git, python3-dev 3.6.7, Ubuntu afl 2.52b (different generation, no QEMU). | BLOCKED (see options) |
| 2 | Speed unit | Table 7 header: "Speed (exec/s)". Table 2 gives no unit. Section 6.1: four instances in parallel per target; whether Table 2 speed is per instance or summed is not stated. INFERENCE: per-instance AFL exec/s. | VERIFIED (unit), per-instance OPEN |
| 3 | GitHub Tables 7, 8, 11 | Table 11 is populated: time to reach theta, e.g. readelf 136 s, gzip 187 s, cert-basic 98 s. Table 7: exec/s with full parameters vs SPFuzz (readelf 55 vs 241, gzip 118 vs 125, cert-basic 25 vs 62). Table 8: AFL-Dumb vs SPFuzz coverage (readelf 3.3% vs 10.5%, gzip 20.5% vs 26.0%, cert-basic 19.4% vs 64.4%). | VERIFIED (published values) |
| 4 | `has_new_bits` bound | SPFuzz++ `has_new_bits` scans `real_map_size` bytes (src/afl-fuzz-bitmap.c:212); with the default map this is MAP_SIZE, so index MAP_SIZE (262,144) is never examined. The SysV map is allocated with 8 spare bytes when map_size == MAP_SIZE (src/afl-sharedmem.c:280), which is why the write never crashed. So only bitmap[0] carries the released full-trace bit. real_map_size = MAP_SIZE at run time is INFERENCE (not read from a live run). | VERIFIED (static) |
| 5 | SPFuzz (AFL 2.57b) | Same full-trace bug: `all_grams_hash &= MAP_SIZE` (SPFuzz/forkserver.h:583); window GRAMS_N 128 fixed (line 297). Parameters: only with `make lsh=1` (-DLSH), which appends ALL syscall parameters and hashes via `lsh.py` (random binary projections, Python nearpy). No pruning, no 5% rule, no theta search. nearpy is NOT installed in the VM (py2 and py3 import fail), so the parameter mode cannot run there as shipped. | VERIFIED (static + guest import) |
| 6 | cert-basic C6 metric | Existing 5 runs: every new queue entry carries `+cov` (new bitmap cells). r1 82/82, r2 154/154, r3 156/156, r4 391/391, r5 149/149; 0 hit-count-only entries. argv `toTest @@`. | VERIFIED |
| 7 | Multi-directory gcov replay | `scripts/analysis/gcov_replay.py` v2 (sha 7813595e40b47ccf): repeatable `--gcno-dir DIR[::SRC]`, counter directory matched by path tail, `--gcov-format intermediate` (gcov -i, no sources needed), `--env KEY=VALUE`, ldd of the coverage binary recorded. 3 new tests (26 total pass); mutation check: 3/3 injected faults caught. Guest validation (readelf text vs intermediate must agree; gzip/cert-basic layout) NOT STARTED. | PREPARED BUT UNTESTED |

## Facts found along the way
- Paper section 6.3: "we saved the executed seeds and replayed them offline using gcov instrumented applications". The paper measures coverage over
  EXECUTED inputs; our replay so far used the RETAINED queue. This is a protocol difference, and it matters for C3 and for any blind baseline.
- gzip: fuzzed binary is `gzip 1.11` (dynamically linked, libc only); coverage tree is gzip-1.12 with .gcno in `gzip-1.12` (12), `gcovbuild` (12),
  `lib` (51), `lib/glthread` (2); binaries `gcovbuild/gzip`, `aflbuild/gzip`, `asanbuild/gzip`. Authors' argv (SPFuzz/begin.sh): `-c -k -d @@`.
- cert-basic: the fuzzed `cert-basic` links the SYSTEM `/usr/lib/x86_64-linux-gnu/libksba.so.8` (package version not yet read; Ubuntu 18.04
  ships 1.3.5 - INFERENCE). Coverage tree libksba-1.6.6 `covbuild`: .gcno in `src` (10), `src/.libs` (24), `tests` (9), `gl/.libs` (1);
  coverage binary `covbuild/tests/cert-basic`, library `covbuild/src/.libs/libksba.so.8.14.6`. Version gap to check before trusting absolute numbers.
- Authors' QEMU invocations (SPFuzz/begin.sh): readelf `-m 5000 -Q -- readelf -a @@` with a `small-inputs` seed set (not the 125-seed
  `inputs.zip`); cert-basic line is commented out and marked "(remove)": `cert-basic @@`.
- Guest disk: 13 GB free.

## QEMU options (decision needed; nothing attempted)
A. Bring the pinned qemuafl source and the missing build packages into the guest on a read-only ISO; the operator installs the packages.
   Risk: current qemuafl may need a newer Python/meson than Ubuntu 18.04 has (unverified). Needs download and guest-install approval.
B. Build a static `afl-qemu-trace` for AFL++ 4.10c outside the guest (e.g. in a throwaway build container on the host, nothing installed on the
   host system), and bring only the binary in on a read-only ISO. Needs approval for the build and the ISO transfer.
C. No QEMU: run the handoff's fallback (RQ-T stability on gzip/cert-basic, RQ-W short windows) plus RQ-D (blind baseline, executed-input
   coverage), which needs no QEMU and answers the paper's own Table 8 comparison.

## Update 2026-11-21 (after approval: QEMU build outside the guest; no-QEMU stages)
- gcov_replay v2 VERIFIED in the guest (sha a774ebb766953a44; one fix: gcov 7 writes branch records in -i mode only with -b). readelf text mode
  reproduces v1 exactly (seeds 1079/26354, pilot1-base-r1 1582/26354); intermediate equals text on all 31 .c files and adds syslex.c (217 arcs, 0 taken).
- Counter discovery: gzip `gcovbuild/gzip` (1.12) writes counters only to `.../gzip-1.12/gcovbuild` (11 files) -> one gcno dir. cert-basic
  `covbuild/tests/cert-basic` needs LD_LIBRARY_PATH=covbuild/src/.libs (else it loads the system libksba and only tests/ counts): counters in
  `covbuild/src/.libs` (24) + `covbuild/tests` (1). System libksba8 = 1.3.5-2ubuntu0.18.04.2 (VERIFIED, dpkg) vs coverage build 1.6.6.
- QEMU: `scripts/setup/build_qemu_trace.sh`, ubuntu:18.04 container (digest in provenance.json), AFL++ v4.10c 775861ea, qemuafl e63c9af193 (QEMU 5.2.50).
  Attempts 1-4 failed (nested copy; git safe.directory; git config before install; missing python3-setuptools), logs kept under
  artifacts/builds/aflpp-4.10c-qemu.failed-*. Attempt 5: afl-qemu-trace sha256 bba2fb5a..., dynamic (glib, gmodule, pcre: all present in the guest).
  Read-only ISO artifacts/builds/iso-20261121/aflpp-4.10c-qemu.iso sha256 0072c5fc..., attached as SATA-1-0 DVD; SHA256SUMS checked in the guest.
- Snapshot `bench1-tool-validated-p3-typed` f2eaf235-8eb2-4658-895d-e58843de04a3 (before ISO attach). Kernel 4.15.0-187 via grub-reboot (first attempt
  booted 213: insmod refused "Invalid module format", nothing loaded), NoDrop loaded from its build dir, core_pattern=core (operator).
- Vanilla AFL++ 4.10c afl-fuzz built in the guest with the system cc (gcc 7.5.0, as SPFuzz++): sha 58ca09b5b8d808d4. Same VERSION "++4.10c".
  SPFuzz++ vs vanilla 4.10c differ in: forkserver path (SPC feedback), MAP_SIZE_POW2 18 vs 16, server kill signal SIGKILL vs SIGTERM, a disabled
  "No instrumentation detected" check, commented debug code; added NoDrop headers. Map size is a speed confound to state (QEMU mode uses the
  vanilla default 64 KiB map; SPFuzz++ 256 KiB).
- QEMU smoke (vanilla afl-fuzz -Q, readelf 125 seeds, 10 s, n=1): exit 0, 5784 execs, 578 exec/s, stability 100%, target_mode qemu shmem_testcase.
  Single 10 s run including calibration: not a speed result.

## P3 / RQ-T stability (2026-11-21), released SPFuzz++ feedback (spc_probe-base), every seed x 8 repeats, exact map + event count
| target | seeds | identical over 8 | active-entry stability | whole-map byte stability | distinct maps across seeds |
|---|---|---|---|---|---|
| readelf | 125 | 125 | 100% | 100% | 52 |
| gzip | 22 | 22 | 100% | 100% | 2 |
| cert-basic | 32 | 32 | 100% | 100% | 5 |
Guest: results/probe/p3-<target>/report.json; script p3.sh ce9272fa..., probe_stability.py 47655daf....
Reading: C1 (stability) holds on all three targets (REPRODUCED, reduced). Distinguishability is weak for the names-only release: gzip's 22 seeds
fall into 2 feedback classes, cert-basic's 32 into 5 (C2 not reproduced, extended to gzip).
