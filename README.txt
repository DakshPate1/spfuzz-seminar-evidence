Evidence supplement for What Can a Fuzzer See?
BeNeFri Hot Topics in Applied Security, HS2026
Measurements from November 21–22, 2026

Run python3 summarize.py from the unpacked supplement. It reads the
included JSON and recalculates the report's local throughput ratios,
retained coverage medians, the blind comparison and the map-size check.

Data and study protocol

P1 (speed). Archived SPFuzz++ and AFL++ 4.10c in QEMU mode (qemuafl
e63c9af193) tested the same executable, seeds and arguments within each
target. One fuzzer ran at a time on one virtual processor of an Ubuntu
18.04 VirtualBox guest (Linux 4.15.0-187). Each arm ran three 600-second
replicates per target. Order alternated by replicate. The primary rate
uses approximately the final 60 seconds. Whole-run throughput divides
completed executions by run time. Ratios divide the SPFuzz++ median by
the QEMU median.

P2 (coverage). Three 1,800-second replicates per arm and target used
the same matched setup with periodic execution sampling. The primary
measure was the median branch arcs reached by the retained queue,
measured by gcov replay. Replay builds can differ from the tested
versions. Secondary coverage counts come from a periodic sample and
from the union of queue and sample. The direction counted as reproduced
only if SPFuzz++ matched or exceeded the QEMU median on all three
targets. The unusually slow second QEMU readelf run was retained.

P3 (repeatability). Each initial input was probed eight times. All
125 readelf seeds, 22 gzip seeds and 32 cert-basic seeds gave identical
feedback across repeats. Across seeds, the three corpora yielded 52, 2
and 5 distinct maps, respectively. A separate component probe found
that 59 readelf seeds had no window feedback on short traces.

P4 (blind comparison). Three 1,800-second readelf runs of a
constant-feedback variant were compared with the three release runs
from P2. Both used tracing. Every 500th execution was sampled in both
arms. The decision rule required both a higher median sample coverage
for the release and a lead in at least two of three pairs.

M1 (map size). The first attempt did not start and is preserved in the
JSON. A later matched-map run used a separately built copy of the QEMU
baseline with the same 256 KiB map size as the release.

Provenance and scope

The data files are per-run records transcribed from the guest console.
Each JSON names its source and documents its measurement. scripts/
contains the original offline parsers for speed logs and repeat probe
dumps. Those two parsers require the raw guest inputs. The top-level
summarize.py works with this package alone and requires only Python 3.

Raw queues, execution samples, logs and probe dumps remain in the
study guest's wrap-complete snapshot. The archived manifest name is
results/archive-20261122/MANIFEST.sha256 (SHA-256
6de93f01e2d66794659766447b638fa6354cb199c709f04894c67777a0808e54).
The public Zenodo DOI 10.5281/zenodo.15209966 identifies the authors'
preliminary artifact, separate from the seminar project's study guest.
This supplement supports calculation checks from the recorded summaries.
