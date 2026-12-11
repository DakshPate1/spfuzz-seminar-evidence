# Logging inventory for experiments (2026-11-19)

Goal: every run must be reconstructable and every metric traceable to a raw file. Status words per AGENTS.md.

| Layer | Artifact (per run dir unless noted) | Status | Known limits |
|---|---|---|---|
| Identity/provenance | manifest.json: config, argv, tooling_sha256, kernel, host_facts_start/end (CPU model, mem, load, core_pattern, NoDrop srcversion, clocksource, governor), termination, final_stats_flushed | VERIFIED | host (VirtualBox) load during a run is not recorded: agent can add a host-side file per run |
| Guest state | environment/guest/local.json (attestation), snapshot IDs in docs/second-device-plan.md, screenshots in environment/guest/runs-20261119 | VERIFIED | raw results live only in the guest; preserved by snapshots, not exported |
| Time series (fuzzer) | metrics.jsonl (1 Hz copy of fuzzer_stats), afl/default/plot_data | VERIFIED | AFL++ flushes stats ~every 60 s and at natural exit; SIGKILL fallback leaves stale stats (final_stats_flushed=false) |
| Time series (resources) | resources.jsonl 1 Hz: tree CPU ticks (root / forkserver+target / reaped children), RSS pages, MemAvailable, loadavg, disk free | VERIFIED (v6) | CPU split depends on /proc accounting; per-exec cost not separable |
| AFL outputs | afl/default: queue/, crashes/, hangs/, fuzz_bitmap, fuzzer_stats, plot_data, cmdline, fuzzer_setup | VERIFIED | bitmap/queue counts are not branch coverage |
| Fuzzer text | console.log (first 64 MiB), console-tail.log (last 1 MiB), console_bytes_total in manifest | VERIFIED (v5+) | middle of a very long console stream is discarded by design |
| Forkserver | logs/logging.txt (start, errors, stop events), logs/trace.txt (empty: no -DTRACE build) | VERIFIED | per-execution syscall traces need a labelled tracing build |
| Kernel | logs/dmesg-before.txt, logs/dmesg-after.txt | VERIFIED (v4+) | ring buffer may roll over in long runs |
| Per-input syscall traces | tracing build (worktrees/trace, trace=1) writes logs/trace.txt, one line per execution; scripts/validation/trace_lines.py analyzes it | VERIFIED (1 run, readelf) | 45 MB per 100 s; names only; MAX_EVENTS cap 1000; keep tracing runs separate from performance runs |
| Independent coverage | scripts/analysis/gcov_replay.py: exact branch-arc numerator/denominator per queue, per-file table, taken-arcs.txt (set comparison), replay return codes, build/gcov identities, equivalence check | VERIFIED pipeline (readelf proxy build 2.40.50 vs target 2.30) | proxy build, retained-queue replay only, .c TUs only; exact-source build NOT available offline |
| Trace-validation gate | nonempty, stable for identical inputs, distinct for distinct inputs | PARTIAL: nonempty + 7/7 repeatability VERIFIED, distinction weak (52 of 125); afl-showmap path BLOCKED; trace-level control and bitmap mapping NOT STARTED | |
| Stop-signal hazard | never SIGINT/SIGTERM afl-fuzz (afl_states_stop unguarded kill); runner uses -V then SIGKILL | VERIFIED by runs r3-r5 | applies to any harness, incl. manual runs |

Raw guest results are not in Git. Per-run tables with exact commit/hash context are in environment/guest/runs-20261119/README-runs.md.
