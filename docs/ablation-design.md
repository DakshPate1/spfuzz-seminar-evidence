# Controlled ablation protocol — PREPARED BUT UNTESTED

Main question: which SPC components improve useful exploration, and when does the
proxy cease to be useful? No ablation campaign is authorized or has executed.

## Conditions

| Study | Conditions | Hypothesis / comparison |
|---|---|---|
| A | A0 combined; A1 theta; A2 twice theta; A3 full | Multiple context lengths improve exploration |
| B | B0 original automatic mask; B1 no parameters; B2 all available parameters | Pruning retains distinctions while suppressing noise |
| C | automatic vs small/medium/large fixed theta | Target-dependent selection is more consistent |
| D | original guidance vs unguided on the identical base | Guidance adds value over mutation alone |
| E | contrasting program characteristics | Utility depends on syscall/control-flow coupling |

A and B are priorities; C is a proposed extension. Fixed C values remain unset
until actual selection code and observed theta values are available. D is blocked:
SPFuzz source contains a `dumb_mode` variable, but its interaction with the custom
forkserver and tracing is not verified. Do not claim that adding `-n` provides a
comparable baseline until tested. Never compare different AFL generations to
isolate the feedback effect.

For A, reuse baseline-selected theta, parameter mask and identical seed corpus
for all windows. A0 must emit exactly the union, not a new concatenation or a
length-specific namespace. Test short traces, repeated windows, hash collisions,
reset between inputs, and baseline parity. For B, freeze baseline theta to isolate
parameter effects; disclose this choice if it differs from the authors' variant
protocol. Keep the original selector and its saved mask for B0.

B2 means all available recorded fields supported by this NoDrop build, not all
Linux syscall arguments imagined from manuals. B1 must suppress parameter
contribution without altering event identities. Merely deleting values after
collection cannot reproduce the published savings in kernel trace volume.
Measure encoding and collection separately if only a post-processing intervention
is feasible; label it a new experiment. Record mask, serialized events and
trace volume for every B condition.

## Controls and measurements

Keep target and fuzzer hashes, base generation, seeds, mutation settings, guest
kernel, tracing implementation, CPU affinity, timeouts, memory and wall-clock
budget constant. Include preprocessing cost separately and report both total
cost and steady-state throughput. Use one fuzzer process per run initially;
this differs from the paper's multi-instance protocol. Randomize execution order
with a saved schedule, but do not claim control over the fuzzer's RNG if absent.

Measure independent branch counts, growth over time, fuzzer throughput, queue
growth, repeated-input stability, distinguishability, RSS and trace bytes where
exported. New corpus entries and bitmap occupancy are not exact distinct SPC
counts. Missing counters remain missing. For stability use eight replays per
seed; test different inputs separately. Pair their independent coverage sets to
study whether different feedback corresponds to meaningful behavior.

For A normalize each variant's independent branch coverage to A0 for the same
target/protocol; preserve raw numerator and denominator. If A0 is zero, the
ratio is undefined. This is the proposed Figure 3 comparison, not a recreated
published figure. For B record first-cycle completion explicitly: a 60-second
smoke may never finish a cycle, so cannot support a first-round finding.

E provisionally contrasts readelf/PDF parsing and gzip computation; inspect
per-input syscall activity and independent branches before assigning categories.
No syscall count threshold defines informativeness. A synthetic syscall-free
fixture can test the measurement system but cannot replace real applications.

## Implementation status

`scripts/validation/spc_oracle.py` implements A window-set choices and B parameter
projections for offline tests. Its `auto` accepts an explicit frozen mask; it
does not select one. SHA-256 and unbounded sets are deliberately used for an
unambiguous mathematical oracle, unlike the fuzzer's finite bitmap. Tests use
synthetic traces solely as fixtures. Neither selector is integrated into a
fuzzer. No applicable upstream patch can be certified without a pinned checkout.
See `patches/README.md`; the runner refuses non-original labels.

## Replication and inference

Start with three independent pilots per condition if affordable; show individual
runs, n, durations, mean, median and sample SD. Three runs provide limited
uncertainty estimates and low power. Report absolute and relative effect sizes
with explicitly defined aggregation; no automatic p-values. Mann–Whitney testing
requires a justified sample size and independence; avoid uncorrected multiple
comparisons. Never present a short pilot as a replication of a 24-hour endpoint.
Treat instability, distinguishability and collision analyses as distinct constructs.
