# Implementation map — partial source inspection, integration BLOCKED

> SUPERSEDED (2026-11-21): kept for history. Current status: docs/reproduction-scorecard.md, docs/benchmark-preflight-20261121.md and the run data; where this file disagrees, those win.

Update: local clone SHA is now pinned, and the archived feedback headers were
compared offline. SPFuzz/forkserver.h matches the clone; SPFuzz++'s header differs
in GRAMS_N (128 in VM, 256 in clone). See artifact-inspection.md and the hashed
guest-file manifest. This does not resolve the automatic selection mechanisms.

URLs below were web-readable on main, not a pinned checkout. Confidence is
limited to inspected text. Exact Git SHA and VM comparison remain BLOCKED.

| Component | Paper | Source / symbol | Meaning and verification hook |
|---|---|---|---|
| Collection | 5.1 | NoDrop/kmodule/ (directory verified; symbols unresolved) | Review event lifecycle; guest trace test |
| NoDrop communication | 5.1 | SPFuzz/forkserver.h: `InfoStrm`, `handleInfoStrmInit` | Fetch/clear ioctls; reject empty/error traces |
| Parameter formatting | 4.2 | same: `_parse`, `LSH`, `g_event_info` | Compile-time conditional; compare encodings |
| Windows | 4.1 | same: `handleInfoStrm`, `GRAMS_N` | Fixed constant visible; boundary tests needed |
| Hashing | 4 | same: `hash32`, `use_lsh` | Hash selection conditional; compare bitmap writes |
| Combined SPC | 4.1 | same: `InfoStrm` | Full-trace update visible; union not verified |
| Automatic theta | 4.1 | NOT LOCATED | Find search/preprocessing before patching |
| Parameter pruning | 4.2 | NOT LOCATED | Find saved mask and kernel application |
| Bitmap updates | 5 | same: `afl_area_ptr` | Inspect bounds and hit-count behavior |
| Prioritization | 5 | SPFuzz/afl-fuzz.c (precise scoring symbols pending checkout) | Compare queue scoring |
| Calibration | 6.6 | SPFuzz/afl-fuzz.c: `calibrate_case`, `CAL_CYCLES` | Eight-replay test; fast calibration differs |
| Corpus | 5 | same: `add_to_queue`, `save_if_interesting` (latter symbol to confirm) | Check queue admission |
| Crash/hang | 6.4 | same: fault enums, `virgin_crash`, `virgin_tmout` | Separate raw and deduplicated failures |
| Statistics | 6 | same: `plot_file`, counters | Parse actual output fields |

[SPFuzz forkserver source](https://raw.githubusercontent.com/Nova-xiao/SPFuzz/main/SPFuzz/forkserver.h),
[AFL integration source](https://raw.githubusercontent.com/Nova-xiao/SPFuzz/main/SPFuzz/afl-fuzz.c).

Review flags: fixed `GRAMS_N=128`, parameter formatting under `LSH`, and
`all_grams_hash &= MAP_SIZE` require comparison with archived source. The last
expression may yield a bitmap boundary index. These are static observations, not
confirmed runtime failures. Do not silently repair them in a reproduction baseline.

SPFuzz++ has src/, include/, test/, and GNUmakefile; its README reports 4.10c.
Its actual modified symbols were inaccessible. Do not assume SPFuzz's functions
or patch locations apply unchanged to SPFuzz++.
[SPFuzz++ tree](https://github.com/Nova-xiao/SPFuzz/tree/main/SPFuzz%2B%2B).

Every unresolved entry blocks its corresponding integration claim. Search all
callers once the checkout exists; add exact line numbers and commit-addressed
links then. Compiled binaries visible in GitHub are not trusted build evidence.
