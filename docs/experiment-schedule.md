# Budget and schedule — proposals only

No campaigns beyond one bounded engineering smoke are approved. CPU-hours below
refer to one active fuzzer CPU per run, excluding preprocessing and replay. A VM
with two reserved vCPUs consumes up to twice the reserved capacity. None of the
disk estimates below is a measurement of SPFuzz output growth.

| Stage | Example scope | Fuzzer CPU-hours | Estimated result disk | Authorization |
|---|---|---|---|---|
| A | 1–2 targets × original × 1 min × 1 run | 0.0167–0.0333 | Reserve 1 GiB per run | Initial task authorizes bounded smoke, VM gate blocked |
| B | 2 targets × 3 conditions × 3 replicates × 15–30 min | 4.5–9 | Initially reserve 1 GiB/run; measure growth | Agree compute budget after baseline |
| C | 2 targets × 6 unique A/B conditions × 3 replicates × 2 h | 72 | Estimate from B; 36 run directories | Explicit approval required |
| D | 29 targets × 6 conditions × 10 replicates × 24 h | 41,760 | Unknown; use measured rates | Optional, explicit approval required |

A/B share a combined+automatic baseline: 4 A choices + 3 B choices − 1 shared =
6 unique conditions, rather than accidentally counting the baseline twice.
Stage B's three conditions should initially be original, one informative window
ablation and parameter-free; expand only if functional checks justify it.
Original paper parallelism would further increase the budget; these proposals
do not match its full protocol.

Before any stage: calculate number of targets × variants × replicates × duration
× instances, add measured selection and independent replay costs, estimate disk
from pilot bytes/minute plus images/snapshots, and record actual free resources.
Use sequential runs first, keep CPU allocation fixed, and save randomized order.
Three replicates may characterize a pilot, not establish small effects reliably.

Recommended deadline use: aim for architecture and engineering evidence by the
November 25–December 2 presentations; only present completed measurements. Use
the optional November 29 checkpoint to report feasibility and blockers, and reserve
time before December 16 for analysis and the critical report. Course presentation
order and exact report formatting remain unverified.
