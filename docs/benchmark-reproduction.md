# Reduced benchmark reproduction: SPFuzz++ vs AFL++QEMU (paper Table 2) - 2026-11-21

Phase brief: `../SPFuzz handoff reduced benchmark reproduction.md`. Pre-flight: `docs/benchmark-preflight-20261121.md`.
Data: `results/reports/data/benchmark-repro-p1.json` (transcribed from guest screenshots of `results/p1.log`; raw runs in the guest
`results/raw/p1-*`, preserved by snapshot `p1-complete` a17caaf6-fa73-4277-89fc-96e5f591e522).

## Protocol (P1, speed; approved 3 CPU-h)
- SPFuzz++: the archived release binary (AFL++ 4.10c + SPC forkserver), target copied as `toTest` so NoDrop traces it.
- AFL++QEMU: vanilla AFL++ 4.10c (tag commit 775861ea) built in the guest with the same gcc 7.5.0, `-Q` with afl-qemu-trace from qemuafl
  e63c9af193 (QEMU 5.2.50), built in a throwaway ubuntu:18.04 container. Same binary under another name (not traced by NoDrop).
- Both: 600 s, one fuzzer process on 1 vCPU (taskset), one run at a time, `-t 1000 -m none`, identical seeds and argv
  (readelf `-a @@`, 125 seeds; gzip `-c -k -d @@`, 22 seeds; cert-basic `@@`, 32 seeds), kernel 4.15.0-187, runner v9 (79e42b65) with
  `duration_approval P1-speed-2026-11-21`. Replicates 1-3, fuzzer order alternating per replicate (r1, r3: SPFuzz++ first; r2: QEMU first).
- All 18 runs: termination natural, exit 0, stability 100%, 0 hangs.
- Metrics: whole-run exec/s = execs_done / run_time (600 s); last-60 s exec/s from plot_data (the handoff's pre-registered primary).

## Results
| target | SPFuzz++ whole-run exec/s (r1, r2, r3) | AFL++QEMU | ratio of medians | paired ratios | last-60 s ratio of medians (paired) | paper Table 2 |
|---|---|---|---|---|---|---|
| readelf | 313, 427, 186 | 893, 770, 731 | **0.41** | 0.35, 0.56, 0.25 | 0.43 (0.40, 3.00, 0.24) | 290 / 78 = 3.72 |
| gzip | 182, 179, 214 | 922, 1443, 683 | **0.20** | 0.20, 0.12, 0.31 | 0.105 (0.105, 0.077, 0.658) | 196 / 178 = 1.10 |
| cert-basic | 632, 467, 481 | 862, 961, 951 | **0.51** | 0.73, 0.49, 0.51 | 0.60 (0.71, 0.59, 0.28) | 1154 / 1142 = 1.01 |

Queue size after 600 s (corpus_count): readelf SPFuzz++ 8870 / 6417 / 3437 vs QEMU 1911 / 1826 / 1786; gzip 70 / 81 / 63 vs 756 / 787 / 772;
cert-basic 4226 / 2062 / 2055 vs 95 / 88 / 93.

## Reading (decision rule fixed in the brief before the runs)
- RQ-S: the paper's direction requires a ratio > 1 on readelf and near 1 on gzip and cert-basic. Measured: QEMU was faster than SPFuzz++ in
  all 9 paired runs on the whole-run measure; ratios 0.41 / 0.20 / 0.51. **NOT REPRODUCED (reduced protocol)**, on both measures' medians.
  The last-60 s measure is noisy (one readelf pair 3.0), so the whole-run figure is the more reliable summary; both medians agree in direction.
- This is a measured non-reproduction under our setup, not a claim that the paper's numbers are wrong (NEW MEASUREMENT; the explanation below is HYPOTHESIS).

## Differences from the paper's setup that could explain it (not tested)
- Hardware and scale: one 2-vCPU VirtualBox guest on a laptop (Ryzen 5 5600H) vs Xeon Gold servers with 4 parallel instances per target.
  NoDrop's kernel tracing may cost more inside a VM than on bare metal; QEMU user-mode translation is not virtualisation-sensitive in the same way.
- Map size: SPFuzz++ uses a 256 KiB map (MAP_SIZE_POW2 18), vanilla AFL++ QEMU mode 64 KiB; per-execution bitmap work is larger for SPFuzz++.
- Queue growth: SPFuzz++ kept 2-45x more queue entries on readelf and cert-basic (each new entry is calibrated); on gzip it kept ~10x fewer.
- Seeds: the authors' readelf QEMU run used a `small-inputs` set (SPFuzz/begin.sh); we used the artifact's 125-seed `inputs.zip`, including
  3.6-4.5 MB files, for both fuzzers. Paper's timeout/memory were raised to 5000 ms / 8 GB only where a baseline could not fuzz.
- Released vs evaluated SPFuzz++: the release lacks parameter selection and theta search (C7, C8), which the paper's SPFuzz++ presumably used.
- Not measured: per-execution cost split (NoDrop vs forkserver parsing vs target) for these runs; QEMU translation-cache warmup beyond 600 s.

## Next stages: protocol and decision rules (written 2026-11-22, BEFORE any of these runs)
Approved by the operator in chat on 2026-11-22: coverage replay of the P1 queues (no fuzzing), M1 (~0.5 CPU-h), P2 (~9 CPU-h),
P4 (handoff budget ~3 CPU-h; we run its blind arm only, 1.5 CPU-h, and reuse the P2 readelf SPFuzz++ runs as the SPC arm).
Runner v10 (`duration_approval` M1-mapsize-2026-11-22 = 600 s, P2-coverage-2026-11-22 = 1800 s, P4-blind-2026-11-22 = 1800 s).

**C0. P1 queue coverage (no new runs).** gcov replay of the 18 retained P1 queues plus each seed corpus (readelf text format as
validated; gzip and cert-basic intermediate format, counter directories as discovered). Descriptive only; the retained-queue caveat
applies (SPFuzz++ keeps many more entries on readelf and cert-basic, so the queue measure favours it there).

**M1. Map-size sensitivity (speed).** Vanilla AFL++ 4.10c `-Q` with a 2^18 map (afl-qemu-trace rebuilt with MAP_SIZE_POW2 18 in the
same container recipe, sha c66861fd...; AFL_MAP_SIZE=262144; same afl-fuzz binary as P1), readelf, 600 s x 3, otherwise as P1.
Rule: if the median whole-run exec/s stays above P1 SPFuzz++ readelf (313), the larger map does not explain the P1 speed result.
If it falls to or below 313, map size is a sufficient explanation at our scale. Caveat: M1 runs in a later session than P1.

**P2. Coverage direction (RQ-C), 1800 s, 3 targets x 3 replicates.** Same settings as P1. Every run loads `exec_sampler.so`
(scripts/guest/exec_sampler.c, an AFL++ custom-mutator library that implements only post_process and never changes an input; it saves
every Nth input written for execution: readelf and cert-basic N = 500, gzip N = 1000, cap 1000 MB per run). Both fuzzers load it.
- Primary (pre-registered in the handoff): independent gcov branch arcs of the RETAINED queue at 1800 s, median of 3 per fuzzer.
  The direction holds per target if median SPFuzz++ >= median AFL++QEMU.
- Secondary: arcs of the executed-input sample, the union (queue plus sample), and queue arcs per 1000 executions (throughput confound).
- RQ-C counts as "reproduced (reduced)" only if the primary direction holds on all three targets.

**P4. Blind floor (RQ-D), readelf, 1800 s x 3.** Blind arm = the released SPFuzz++ built as A3 (full-trace cell only, as released).
That cell is always bitmap[0] = 1 (index MAP_SIZE is never read by has_new_bits), so A3 keeps no new inputs: it is blind with the same
binary layout, forkserver, NoDrop tracing and map. Interleaved with the P2 readelf runs (order rotated). SPC arm = the P2 readelf
SPFuzz++ runs. Executed-input sample as in P2.
- Primary: sample arcs (same N for both). SPC feedback "guides better than blind" if median SPFuzz++ > median A3 AND SPFuzz++ > A3 in
  at least 2 of 3 replicate pairs. Equal or lower: C3 guidance NOT SHOWN. Secondary: union arcs, arcs per 1000 executions.
- A3's own queue holds only seeds plus crash or hang inputs, so its queue measure is reported but not used.

**Engineering smoke first:** 30 s per fuzzer (SPFuzz++, AFL++QEMU, A3) with the sampler (N = 50), within the 120 s guard, to check
that each fuzzer loads it and still runs at P1 speed. Overhead check after P2: the first 600 s exec/s of P2 runs vs P1.

## Results of C0, M1, P2, P4 (runs 2026-11-22; NEW MEASUREMENT; rules above applied unchanged)
Data: `results/reports/data/benchmark-repro-p1-cov.json`, `benchmark-repro-p2.json`, `benchmark-repro-p4.json`, `benchmark-repro-m1.json`
(transcribed from guest console screenshots of `results/cov1.log`, `results/cov2.log`, `results/p2.log`, `results/m1b.log`). Raw runs in the guest
`results/raw/{p2,p4,m1,m1b,s-m1b}-*`, preserved by snapshot `campaign2-complete` 9efff5fc-d37b-42a8-b55c-0ec3fe5769c9. All 21 P2/P4 runs and the
3 M1 runs of attempt 2: termination natural, exit 0; no sampler hit its byte cap. Arcs are independent gcov branch arcs, never bitmap counts.

**C0. P1 queues (600 s), median arcs SPFuzz++ / AFL++QEMU:** readelf 1762 / 2609 (0.68), gzip 446 / 711 (0.63), cert-basic 1753 / 1831 (0.96);
seeds alone 1079 / 445 / 1719. SPFuzz++ >= QEMU in 1 of 9 pairs. Descriptive only.

**M1. Map size.** Attempt 1 (`m1-readelf-qemu18-r1..3`) BLOCKED and preserved: all three aborted at start (exit 1, no fuzzing). In QEMU mode
AFL++ 4.10c resets the map to the compiled MAP_SIZE and ignores AFL_MAP_SIZE (src/afl-fuzz.c:2220-2225), so the 2^18 afl-qemu-trace was rejected
(afl-forkserver.c:1116). The protocol assumed the map size would come from the forkserver handshake; that was wrong. Attempt 2 (`scripts/guest/m1b.sh`,
f802c220): afl-fuzz rebuilt from a copy of the same vanilla 4.10c tree with only MAP_SIZE_POW2 16 -> 18 (gcc 7.5.0, sha cb41ae1d...), 30 s smoke
first (map 262144, exit 0), then 600 s x 3. Deviation from the written protocol: a different afl-fuzz build than P1 (same source, map size only).
Whole-run exec/s 780 / 825 / 756 (median 780) vs P1 AFL++QEMU with 2^16: 893 / 770 / 731 (median 770). **Rule: 780 > 313, so the larger map does
NOT explain the P1 speed result.** Caveat: later session than P1.

**P2. Coverage direction, 1800 s, median of 3 (r1, r2, r3):**

| target | SPFuzz++ queue arcs | AFL++QEMU queue arcs | ratio | pairs SPC >= QEMU | holds? | sample arcs SPC / QEMU | union SPC / QEMU | execs (median) SPC / QEMU |
|---|---|---|---|---|---|---|---|---|
| readelf | 1844, 1848, 1750 | 2833, 2559, 2776 | 0.66 | 0/3 | no | 1533 / 2225 | 1852 / 2783 | 490k / 1.11M |
| gzip | 447, 448, 442 | 725, 726, 716 | 0.62 | 0/3 | no | 348 / 708 | 478 / 725 | 336k / 2.80M |
| cert-basic | 1766, 1848, 1860 | 1856, 1823, 1794 | 1.01 | 2/3 | yes | 1379 / 1716 | 1856 / 1944 | 1.18M / 1.76M |

**RQ-C: NOT REPRODUCED (reduced protocol)** - the direction holds on cert-basic only; the rule needs all three. Secondary measures agree in direction.
Queue arcs per 1000 executions favour SPFuzz++ on readelf (3.8 vs 2.5), i.e. per execution it is not worse there; it loses on throughput (INFERENCE;
diminishing returns favour the fuzzer with fewer executions). On gzip the SPFuzz++ union exceeds its queue by ~30 arcs: it executed inputs that reached
code its feedback did not keep (consistent with P3: 22 gzip seeds give only 2 distinct SPC maps; HYPOTHESIS that SPC cannot separate gzip inputs).
Anomaly: `p2-readelf-qemu-r2` ran 315k executions (175/s) vs 1.1M and 1.6M; not investigated, kept.

**P4. Blind floor, readelf, 1800 s x 3.** Sample arcs (N = 500): SPFuzz++ 1550 / 1533 / 1517 vs A3 blind 1541 / 1555 / 1520; median 1533 vs 1541;
SPFuzz++ ahead in 1 of 3 pairs. **C3 guidance NOT SHOWN (pre-registered primary).** Secondary union: SPFuzz++ 1852 / 1858 / 1752 vs blind
1541 / 1555 / 1520 (3/3 for SPC), but biased toward SPC by construction (it retains every input with new feedback; blind retains none, so blind
executed coverage outside its sample is unobserved). Blind ran 1.37-1.40M executions vs 0.41-0.62M (no queue growth, no calibration). The 1-in-500
sample is insensitive: SPFuzz++'s sample (1533) is far below its own queue (1844). Blind queue = seeds only (1080 vs 1079 arcs).

**Sampler overhead (done 2026-11-22, no fuzzing).** `scripts/analysis/sampler_overhead.py` (56d4739c) computes exec/s over the first
600 s from each run's plot_data (P1 without the sampler, P2 with it; same seeds, argv and limits). Medians, no sampler -> sampler (ratio):
readelf SPFuzz++ 313 -> 265 (0.85), readelf AFL++QEMU 770 -> 793 (1.03), gzip SPFuzz++ 182 -> 225 (1.24), gzip AFL++QEMU 922 -> 1026 (1.11),
cert-basic SPFuzz++ 481 -> 687 (1.43), cert-basic AFL++QEMU 951 -> 981 (1.03); A3 with sampler 717 (no P1 counterpart). No systematic
slowdown; the one drop lies inside P1's own spread (186-427). P2/P4 results are not attributable to sampler overhead (NEW MEASUREMENT).
`p2-readelf-qemu-r2` was already slow in its first 600 s (447 exec/s). Data: `results/reports/data/benchmark-repro-overhead.json`.

## Overall reading of the benchmark phase (INFERENCE unless marked)
- Under our reduced, virtualised protocol the released SPFuzz++ did not reproduce Table 2's direction: it was 2-5x slower than AFL++QEMU
  (P1), the gap is not explained by its larger map (M1), and its retained-queue coverage after 30 min was lower on readelf and gzip and
  level on cert-basic (P2). Syscall feedback did not measurably beat a blind build of the same binary on readelf (P4 primary).
- readelf: per execution SPFuzz++ is not worse (queue arcs per 1000 executions 3.8 vs 2.5); it loses on throughput. HYPOTHESIS: NoDrop's
  in-kernel tracing costs more inside a VirtualBox guest than on the authors' bare-metal servers. Not tested here.
- gzip: the deficit is not throughput alone. SPFuzz++ executed inputs that reached ~30 arcs its feedback did not keep, and P3 found only
  2 distinct SPC maps among 22 seeds. HYPOTHESIS: syscall patterns cannot separate gzip inputs; a limitation of the approach, not the VM.
- This is a measured non-reproduction under our setup, not evidence that the paper's numbers are wrong: scale (30 min, n = 3, 1 vCPU vs
  24 h x 10 rounds, 4 instances), hardware (VM vs Xeon), and the release lacking parameter selection, theta search and the 2theta window.

## Archive and data location
Everything this phase produced is listed, with hashes and locations, in `docs/data-inventory-20261122.md`. Raw run directories
(queues, samples, coverage replays) stay inside the guest disk, frozen by snapshot `wrap-complete`, with a SHA-256 manifest of every file
(`results/archive-20261122/` in the guest); the isolation rules forbid moving them out (no shares, clipboard or guest control).

## Not done
- P5 (short windows): not approved, not run.
