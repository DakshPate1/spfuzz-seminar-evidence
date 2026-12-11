# Guest runs 2026-11-19 (engineering smokes, NOT experimental results)
All values transcribed by the agent from the screenshots in this folder. Raw results stay inside the guest
(~/spfuzz-research/results/raw/<id>) and are preserved by guest snapshots listed in docs/second-device-plan.md.
Common: guest 4.15.0-187-generic, prebuilt nodrop.ko, archived SPFuzz++ (AFL++ ++4.10c), readelf, 125 seeds,
1 CPU, -t 1000, -m none, core_pattern=core, snapshot base 24dfbee5-c744-418e-8fd9-090754f6bd03, n=1 per row.
Runner versions: v1 sha 04ae77d1... (SIGINT stop), v2 2552d3d8... (-V + SIGINT fallback), v3 e43bd721... (-V + SIGKILL fallback).

| run id | runner | target name | end | run_time s | execs | exec/s | queue | bitmap | note |
|---|---|---|---|---|---|---|---|---|---|
| readelf-original-smoke-r1 | v1 | toTest | SIGINT at 60 s | 55 (last stats write) | 9719 | 175.70 | 174 | 2.87% | manifest complete, exit 0 |
| readelf-original-control-notrace-r1 | v1 | readelf_ctrl | SIGINT at 60 s -> SESSION KILLED | 59 | 375 | 6.27 | 125 | 0.00% | manifest NOT finalized |
| readelf-original-smoke-r2 | v2 | toTest | natural (-V) | 60 | 29468 | 491.08 | 1209 | 11.81% | exit 0, elapsed 65.4 s, no stop lines in logging.txt |
| readelf-original-control-notrace-r2 | v2 | readelf_ctrl | -V overran; fallback SIGINT at ~75 s -> SESSION KILLED | 74 | 375 | 5.01 | 125 | 0.00% | manifest NOT finalized |
Both controls: logging.txt contains "afl_states_stop" and "killing fsrv_pid" but NO "killing child_pid" line.

## Rows added after runner fixes (same conventions; n=1 each)
| run id | runner | target | end | run_time s | execs | exec/s | queue | bitmap | note |
|---|---|---|---|---|---|---|---|---|---|
| readelf-original-smoke-r3 | v4 daff575b | toTest | natural | 60 | 11002 | 183.28 | 332 | 5.62% | elapsed 65.56 s; dmesg/resources logged |
| readelf-original-control-notrace-r3 | v3 e43bd721 | readelf_ctrl | fallback SIGKILL at 75.0 s (session survived) | stats stale (0) | 125 | - | 125 | 0.00% | final stats NOT flushed; logging.txt "Error 2 / No such file" = forkserver reading a closed pipe after afl-fuzz was killed (read at forkserver-sys.h:368) |
| readelf-original-control-notrace-r4 | v5 9162d165 | readelf_ctrl | fallback SIGKILL, 75.0 s | stale | 125 | - | 125 | 0.00% | console 7,383,789,152 B produced, capped to 64 MiB |
| readelf-original-smoke-r4 | v6 87b03ae7 | toTest | natural | 60 | 15461 | 257.58 | 318 | 5.13% | elapsed 65.08 s; console 34,176 B |
| readelf-original-control-notrace-r5 | v6 87b03ae7 | readelf_ctrl | fallback SIGKILL, 75.0 s | stale | 125 | - | 125 | 0.00% | console 7,254,802,898 B produced |

Runner versions: v1 04ae77d1, v2 2552d3d8, v3 e43bd721, v4 daff575b, v5 9162d165, v6 87b03ae7 (all kept beside run.py in the guest as run.py.vN-<hash>, except v6 which is current).
Descriptive spread of the four traced baselines (r1..r4, r1 ended by SIGINT, others natural): queue 174/1209/332/318,
bitmap 2.87/11.81/5.62/5.13 %, execs 9719/29468/11002/15461. n=4, 60 s, one VM: not a basis for significance claims.

## Resource sampling (runner v6, process TREE; v4/v5 sampled only the afl-fuzz session and under-counted the forkserver)
Baseline r4 at ~40 s: afl-fuzz root 216 ticks, forkserver 2532 ticks, reaped target children 1183 ticks (CLK_TCK=100) -> tree used ~39 s CPU in 40 s.
Control r5 at 20 s / 40 s: afl-fuzz root 1872 / 3884 ticks (~97% of a core), forkserver 8 ticks, reaped children 29 ticks.
Interpretation (HYPOTHESIS, not proven): with an empty feedback map AFL++ busy-loops over the queue printing one "Fuzzing test case"
line per entry (weight=-nan, exec_us=0, map empty) instead of executing targets. Console logs of controls r1..r3 were gzip'ed
(hash-verified identical; originals' sha256/size in console.log.orig.sha256 beside each .gz) to recover disk.

## Tracing build and trace gate (2026-11-19, runner v7 78fed436, n=1)
- Build: ~/spfuzz-research/worktrees/trace/SPFuzz++ (copy of the archived source, make clean, CC=gcc-8 make afl-fuzz trace=1 -j2, 5.7 s,
  exit 0, build.log beside it). afl-fuzz sha256 cc5a246e143c9dfabfd4dfb91f42212b6455672b7c24c8ab3605a838d3eb9375, 1,494,312 bytes.
  The ARCHIVED afl-fuzz is 2,050,184 bytes: a rebuild is NOT byte-identical (flags/compiler differ). Equivalence to the archived binary is UNTESTED.
- Run readelf-tracebuild-r1 (provenance rebuilt-from-archived-source, 100 s, natural exit, elapsed 108.1 s): execs 23375 (233.73/s), queue 680,
  bitmap 11.27%, stability 100%, console 34,689 B, logs/trace.txt 45,314,594 B (23,376 lines).
- afl-showmap attempt (gate r1/r2): afl-showmap from the release exits 1 in 0.017 s with "Unable to request new process from fork server (OOM?) ...
  Bad file descriptor" (afl-forkserver.c:1693) right after the SPC forkserver starts. BLOCKED, cause not investigated. trace-gate-r1 also hit my own
  bug (decode('replace')), fixed, covered by a mutation-checked test. scripts/validation/trace_gate.py is therefore UNVALIDATED against a real showmap.
- Trace analysis (scripts/validation/trace_lines.py, first 875 lines = 125 seeds x 7 dry-run executions): 0 empty lines; events/line min 45, median 57,
  max 1002; every run of identical lines is a multiple of 7 (55 x 7, 8 x 14, 2 x 21, ... 105) -> all 125 seeds repeat identically 7/7;
  52 distinct traces among the 125 seeds. First 3000 lines: 83 distinct traces, 15 unique syscall names, 0 empty lines.
  Top names in 3000 lines: lseek 318593, read 34280, mmap 24000, write 21902, mprotect 18000, fstat 14587, access 12000, openat 12000.

## Rebuild equivalence (2026-11-19)
Archived afl-fuzz: GCC 7.5.0 (system cc), 2,050,184 B. Plain rebuild in worktrees/plain/SPFuzz++ with default `make afl-fuzz -j2` (cc = gcc 7.5.0, -O2, 11.7 s):
2,050,208 B, sha256 cc59ed524e833909b1ccde88d83ef1163c6278c6854f2dcf8a9fc6ac23f05b5f. objcopy -O binary --only-section=.text of both: identical
(sha256 prefix d8055d15537e581f, 264,910 B) -> VERIFIED identical machine code. The 24-byte total difference is outside .text (not investigated).
The earlier tracing build (gcc-8, `trace=1`) is unoptimized: trace=1 defines CFLAGS early so the Makefile default -O2 is skipped. Use it for traces only.

## Independent branch coverage, readelf (proxy build), runner-independent replay 2026-11-19
Tool: scripts/analysis/gcov_replay.py (guest sha ef4dbbae...), guest output results/coverage/cov-r2/coverage.json (+ taken-arcs.txt per run).
Instrumented build: readelf from ~/SPFuzz/benchmarks/readelf/binutils.zip, GNU readelf 2.40.50.20230619, sha256 76ca7d14468d2560897a9465d743b5fa23be8ccb78c4f95fdefb2fc12e9889b8,
counters redirected with GCOV_PREFIX (it hard-codes /home/xjf/binutils-gdb/...); gcov 7.5.0 -b -c; 31 .c TUs with a .gcno; 48 foreign .gcda (libctf) ignored.
Metric: branch arcs taken at least once / all branch arcs (26,354) over those .c files; headers excluded; retained-queue replay (AFL-discarded inputs not counted).
| queue replayed | inputs | arcs taken | % |
|---|---|---|---|
| EMPTY | 0 | 0 | 0.000 |
| SEEDS (125) | 125 | 1079 | 4.094 |
| baseline r1 (SIGINT end) | 174 | 1366 | 5.183 |
| baseline r2 | 1209 | 1673 | 6.348 |
| baseline r3 | 332 | 1516 | 5.752 |
| baseline r4 | 318 | 1494 | 5.669 |
| tracing build r1 (100 s) | 680 | 1597 | 6.060 |
| control r1 (untraced) | 125 | 1079 | 4.094 |
| control r4 (untraced) | 125 | 1079 | 4.094 |
Gain over seeds: +287 / +594 / +437 / +415 (baselines), +518 (tracing build), +0 (controls). n=1 per row, 60-100 s, one VM.
PROXY CAVEAT (VERIFIED): the fuzzing target toTest is Ubuntu "GNU readelf (GNU Binutils for Ubuntu) 2.30"; the instrumented build is 2.40.50.20230619.
Seed outputs differ: 66 of 125 seeds give different stdout/exit status between the two builds (examples: "DYN (Position-Independent Executable file)" vs
"DYN (Shared object file)"). gzip: target `gzip 1.11`, archive source/instrumented build 1.12. No exact-source coverage build is available offline.
