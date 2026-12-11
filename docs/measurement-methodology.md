# Measurement definitions and data contract

> SUPERSEDED (2026-11-21): kept for history. Current status: docs/reproduction-scorecard.md, docs/benchmark-preflight-20261121.md and the run data; where this file disagrees, those win.

## Independent branch coverage

Build the exact legally available target source with gcov-compatible instrumentation
in the isolated guest. Save compiler, configure flags, source and binary hashes,
and the set of included translation units. Replay initial seeds and timestamped
saved queue entries on that independent build, with the same target arguments and
input path convention. Exclude instrumentation effects from fuzzing throughput.

Numerator: distinct compiler-reported branch arcs with nonzero taken counts.
Denominator: all compiler-reported branch arcs in the preregistered translation
units. Record file/line/arc identities and exception/unconditional-branch policy.
Branch coverage = numerator / denominator. Do not mix function, line, edge or SPC
coverage. Rebuilds may change denominator; never aggregate those as identical.
Coverage replay is BLOCKED by missing target source/builds. No generic gcov command
is asserted to work for all bundled versions. Match gcov version to compiler.

Use clean counters for each run/timepoint and cumulative replay within it; do not
reuse `.gcda` from earlier runs. Record target return code and timeouts. Queue
filename timestamps need validation against saved metrics; filenames alone are
not authoritative clocks. Future replay script must use argv arrays, guest guards,
bounded process groups, and store its failures. It is NOT STARTED.

## Runtime and feedback

Store native `fuzzer_stats` verbatim alongside elapsed monotonic timestamps.
`execs_done` / elapsed is an overall rate only when time origins align;
`execs_per_sec` is the fuzzer-reported rate. `summarize.py` labels the latter
explicitly. Sampling is once per second in the smoke harness. Its process includes
calibration; do not silently remove this time when comparing variants.

Eight raw pre-classification feedback bitmaps per identical input permit exact
equality, all-byte stability, and active-byte stability. The offline stability
function reports its denominator. A high proportion of zero bytes can inflate
the all-byte score. Native AFL `stability` may use a different denominator;
retain it as a separate reported metric. Distinguishability requires multiple
inputs and independent coverage; stability alone does not establish sensitivity.

Exact SPC cardinality requires a full-pattern exporter, not bitmap occupancy.
Observed encoding duplicates, true trace-pattern equivalence, hash collisions
and finite-bitmap collisions must be separated. NoDrop errors/drops, trace volume,
selection time, per-target RSS and total guest memory are unavailable until
exporters are validated. Raw crashes/hangs and deduplicated failures are separate.
Never call a raw crash filename a vulnerability.

## Canonical plotting CSV

One measured row per benchmark, variant, replicate and elapsed time. Required:
`origin=measured,benchmark,variant,replicate,elapsed_s`. Include only available
columns: `branches_covered,branches_total,execs_per_sec,active_byte_stability_pct,spc_patterns`.
Keep run ID and source file references in an adjacent manifest. `plot.py` derives
branch fraction from counts and refuses non-measured origins. It draws individual
runs; no invented uncertainty bands or synthetic results. Run separate figures
per target and equal protocol. Use informative captions specifying duration and n.

`summarize.py` reads actual harness manifests/metrics and writes a table plus
descriptive throughput variability. It does not manufacture the canonical
coverage CSV. When raw exporters exist add a tested conversion, keeping original
files immutable. Relative A coverage bars, B comparison charts and published-versus-
reproduced comparison tables remain PREPARED BUT UNTESTED in design, not generated.
No data or figures exist yet. The plotting dependency is ranged, not locked;
save a resolved environment lock and `pip freeze` before using it for findings.
