# Pilot 1: SPC feedback components, readelf, 6 conditions x 3 replicates x 60 s (2026-11-19)

Status: VERIFIED that the pilot ran as designed; results are DESCRIPTIVE (n=3 per condition). No significance claim.
Budget used: 18 x 60 s = 0.3 fuzzer-CPU-hours (plus ~15 s start/stop per run, coverage replay ~1 min). Runner v8 (e70e56cb), guest log ~/pilot1.log,
raw runs results/raw/pilot1-<cond>-r<k>, coverage results/coverage/pilot1-cov/coverage.json, summary results/pilot1-summary.json (all inside the guest;
guest snapshot pilot1-complete). Screenshots: environment/guest/runs-20261119/pilot1-*.png.

Setup: archived SPFuzz++ sources rebuilt per variant (system cc, -O2; base .text identical to the archived binary); target Ubuntu readelf 2.30 as toTest,
125 seeds, 1 CPU, -t 1000, -m none, -V 60, kernel 4.15.0-187, NoDrop prebuilt module. Condition order rotated per replicate
(r1: A3 base A1 A0c A2 A3c; r2: A1 A3c A3 A2 base A0c; r3: A0c A2 A3c base A3 A1). All 18 runs: termination natural, exit 0.
Metric: branch arcs taken (of 26,354, 31 .c files) by replaying each run's retained queue on the PROXY instrumented binutils 2.40.50 build
(target is 2.30; see docs/threats-to-validity.md). Seeds alone: 1079 arcs. Replay has ~1 arc of unexplained noise (A3's queue = the 125 seeds gave 1080, not 1079).

| condition (defines) | feedback | arcs r1 / r2 / r3 | median | min-max | gain over seeds (median) | queue r1/r2/r3 | bitmap % r1/r2/r3 |
|---|---|---|---|---|---|---|---|
| base | window64 + full(released, 1 bit) | 1582 / 1462 / 1642 | 1582 | 1462-1642 | +503 | 635 / 343 / 1153 | 11.66 / 7.29 / 12.16 |
| A1 (FULL=0) | window64 only | 1685 / 1589 / 1530 | 1589 | 1530-1685 | +510 | 1258 / 449 / 451 | 11.89 / 7.79 / 8.69 |
| A2 (GRAMS_N=256, FULL=0) | window128 only | 1441 / 1364 / 1425 | 1425 | 1364-1441 | +346 | 278 / 248 / 246 | 6.09 / 5.63 / 6.37 |
| A3 (WINDOW=0) | full-trace, released mask | 1080 / 1080 / 1080 | 1080 | 1080-1080 | +1 | 125 / 125 / 125 | 0.00 / 0.00 / 0.00 |
| A0c (FULL=2) | window64 + corrected full | 1576 / 1615 / 1554 | 1576 | 1554-1615 | +497 | 741 / 995 / 652 | 8.15 / 9.56 / 9.37 |
| A3c (WINDOW=0, FULL=2) | corrected full-trace only | 1667 / 1594 / 1695 | 1667 | 1594-1695 | +588 | 1875 / 810 / 1905 | 0.69 / 0.28 / 0.70 |

Observations (NEW measurements under our reduced protocol):
1. base and A1 are indistinguishable (medians 1582 vs 1589): removing the released full-trace component changes nothing measurable.
   Consistent with the STATIC/probe finding that the released full-trace feedback carries one bit.
2. A3 (released full-trace alone) gives no gain over the seeds: the fuzzer is effectively blind (queue stays 125), like the untraced controls.
3. A3c (corrected full-trace alone) had the highest median and lowest spread of the three replicates (1667; 1594-1695), above the median of every other
   condition. Ranges still overlap with base/A1 (maxima 1642/1685), so with n=3 this is a hint, not a result. Its queue is large but bitmap occupancy tiny
   (one cell per distinct trace), so queue/bitmap counts are not comparable across conditions: coverage is the yardstick.
4. A2 (window 128 alone) was below every base and A1 run (1364-1441 vs >=1462). Probe data explain a mechanism (INFERENCE): 59/125 seeds have < 128 events,
   so a 128-event window gives them an EMPTY feedback map.
5. Not tested: the paper's union theta U 2theta U full, parameter selection (B1/B2), other targets, longer durations, other feedback types.

What this means for the paper (label: INFERENCE from these runs + code reading, NOT a reproduction of its numbers):
- In the released code the window component carries the whole effect; the full-trace component described in the paper does not function as described
  because of `& MAP_SIZE`. A corrected full-trace component performs at least as well as the window here, which suggests the paper's design is sound but the
  release does not implement its full-trace part correctly. The paper's numbers cannot be attributed to a union of three components from this release.
- Our results do not compare against coverage-guided fuzzing and do not reproduce 24 h results.
Threats: n=3, 60 s, one VM, proxy coverage build (version mismatch), retained-queue replay, single target, run order rotated but not randomized, replay noise ~1 arc.
