# SPC feedback ablation switches (2026-11-19)

Source: archived SPFuzz++ (VM) include/forkserver-sys.h, hash fb7243cd92316c0f... (VERIFIED equal to the GitHub 6a09a10 file with only
`#define GRAMS_N 128` instead of 256). Patch: environment/guest/runs-20261119/ablation-source/ablation.diff (3 hunks). Guest working copy:
~/spfuzz-research/worktrees/ablation/SPFuzz++ (originals untouched). Built with the system cc (gcc 7.5.0, -O2) per variant: bin/afl-fuzz-<id>.

## What the released code computes (STATIC, then confirmed on real NoDrop traces, see below)
1. Window feedback: for each event index >= W (W = GRAMS_N/2 = 64 events), hash the previous W syscall NAMES and increment bitmap[hash & (MAP_SIZE-1)].
2. Full-trace feedback: hash64 of the concatenated names (hashed over `total_length` bytes, where total_length accumulates inside the window loop, so it
   is 0 for traces shorter than W) then `all_grams_hash &= MAP_SIZE` and increment bitmap[that]. MAP_SIZE = 1<<18 is a power of two, so the result is
   ONLY 0 or 262144: one bit of information, and index 262144 is one byte past the nominal map.
3. Parameters are never recorded (names only); no theta search; no 2*theta window; no parameter pruning (not found in this release).

> Labels (2026-11-21): read A1 as **W64** (64-event window only) and A2 as **W128** (128-event window only). The release's 64 is a compile-time
> constant (GRAMS_N/2 with GRAMS_N 128 in the VM), not the paper's per-program theta, and GRAMS_N 256 (A2) is simply the GitHub default, so
> A1 vs A2 compares the VM build's window with the GitHub build's window. Calling them theta and 2theta overstates what was tested.

## Switches (compile-time, default = released behaviour; only the bitmap WRITES are switched, all other computation incl. total_length is unchanged)
| id | defines | meaning |
|---|---|---|
| base | none | released (window theta + full-trace as released). .text IDENTICAL to the archived afl-fuzz (d8055d15537e581f) |
| A1 | SPC_USE_FULL=0 | window theta only |
| A2 | GRAMS_N=256 SPC_USE_FULL=0 | window 2*theta (128 events) only |
| A3 | SPC_USE_WINDOW=0 | full-trace only, as released (mask & MAP_SIZE) |
| A0c | SPC_USE_FULL=2 | window + full-trace with CORRECTED mask & (MAP_SIZE-1) (our correction, not released behaviour) |
| A3c | SPC_USE_WINDOW=0 SPC_USE_FULL=2 | corrected full-trace only (our correction) |
Not implemented: the paper's union theta U 2theta U full (needs a second window), parameter variants B1/B2 (parameters are not recorded in this release).

## Validation on real NoDrop traces (spc_probe = same code path as the forkserver loop; readelf, 125 seeds; guest results/probe/probe-r3)
- Switch correctness (VERIFIED): bitmap(base) == bitmap(A1) + bitmap(A3) for 125/125 seeds, and bitmap(A0c) == bitmap(A1) + bitmap(A3c) for 125/125 seeds.
  Each switch removes exactly one component. A unit test shows the checker catches a switch that removes the wrong thing.
- Probe fidelity (VERIFIED): probe event counts equal the real fuzzer's trace.txt line length for 117/125 seeds once the child gets the harness environment
  (LANG=C, LD_BIND_NOW=1; a UTF-8 locale added ~30 syscalls). The other 8 seeds (perl, python*, 3.6-4.5 MB) exceed AFL's 1 MiB MAX_FILE and are truncated by the fuzzer.
- Repeatability (VERIFIED): 5 seeds x 8 repeats identical for every variant (5/5).
| variant | empty maps | tuples per seed min/median/max | distinct maps over 125 seeds | seeds touching idx 0 or MAP_SIZE | seeds writing index MAP_SIZE |
|---|---|---|---|---|---|
| base | 0 | 1 / 126 / 726 | 52 | 125 | 32 |
| A1 | 59 | 0 / 125 / 725 | 52 | 0 | 0 |
| A2 | 59 | 0 / 119 / 873 | 53 | 0 | 0 |
| A3 | 0 | 1 / 1 / 1 | 2 | 125 | 32 |
| A0c | 0 | 1 / 126 / 726 | 54 | 0 | 0 |
| A3c | 0 | 1 / 1 / 1 | 54 | 0 | 0 |
Findings (VERIFIED on this corpus unless marked):
- The released full-trace component carries 1 bit (2 distinct maps over 125 seeds). Corrected, it distinguishes 54 classes: as many as everything combined.
- 59/125 seeds (47%) have traces under 64 events, so the window feedback is EMPTY for them; in the released code they are left with only the 1-bit full cell.
- 32/125 seeds (26%) write bitmap[MAP_SIZE], one byte past the nominal map. The fuzzer did not crash in ~15 runs, so the shared segment evidently has slack (not investigated).
- All variants saturate at ~52-54 distinct maps: the 125 seeds contain only ~54 distinct syscall-name traces; names-only feedback cannot separate more.
- Caveat: these are properties of the readelf seed corpus, not of mutated inputs.
