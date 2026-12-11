# Data inventory and close-out: reduced benchmark phase (2026-11-22)

Status: **experiments CONCLUDED** (coding, reproduction and every approved benchmark stage done). Remaining work is interpretation and
presentation. This file says where every artefact of the phase lives, how to verify it, and what deliberately stays inside the VM.
Hashes are SHA-256 (16-hex prefixes unless written in full). Times are UTC.

## 1. Where the data lives
| location | what | integrity |
|---|---|---|
| host repo `results/reports/data/` | every number used in docs and slides (JSON, transcribed from guest screenshots) | table 2 |
| host repo `docs/` | protocol, decision rules, results, scorecard, threats, log, this inventory | table 3 |
| host repo `environment/guest/runs-2026112{1,2}/console/` | every guest screenshot and every text bundle typed into the guest (57 + 35 files) | `console-SHA256SUMS` in each folder |
| host repo `scripts/`, `tests/` | all tooling; guest copies verified on screen after each transfer | scripts/guest/README.md |
| host repo `artifacts/builds/` | self-built afl-qemu-trace (2^16, 2^18) with provenance; read-only transfer ISOs | table 4 |
| guest disk (VM `SPFuzz-Seminar`, frozen by snapshot `wrap-complete`) | ALL raw runs: queues, samples, crashes, plot_data, fuzzer_stats, manifests, coverage replays, logs | in-guest `results/archive-20261122/MANIFEST.sha256` (section 5) |

**Why raw data stays in the guest.** The phase rules forbid writable shares, clipboard, drag-and-drop and device passthrough; guest control
is unavailable (no Guest Additions; `environment/guest/first-boot-guestcontrol-failed-*.txt`); mounting the VDI on the host would need
host kernel modules (forbidden). The console is the only export channel, so the raw data (5.7 GB, 237,934 files) is preserved in place,
frozen by snapshot, and made verifiable by an in-guest manifest whose own hash is recorded here. Exporting it later needs an
operator-approved channel (e.g. a new read-only medium written inside the guest, or an approved one-way export); none was used.

## 2. Host result files (`results/reports/data/`)
| file | sha256 | stage | source screenshots |
|---|---|---|---|
| benchmark-repro-p1.json | d7f8d52c710262e6 | P1 speed (2026-11-21) | runs-20261121/console |
| benchmark-repro-p1-cov.json | 9b2b65719ef68578 | C0 P1 queue coverage | shot-cov1.png, shot-cov1b.png |
| benchmark-repro-p2.json | 7f11fe509c090f91 | P2 coverage direction (21 rows incl. P4) | shot-cov2a.png |
| benchmark-repro-p4.json | 1c197ec7a31f0419 | P4 blind floor | shot-cov2a.png |
| benchmark-repro-m1.json | 6482cec9a524f47b | M1 map size (attempt 1 BLOCKED, attempt 2) | shot-m1*.png, shot-src.png, shot-build.png |
| benchmark-repro-overhead.json | 2dee3fb88dc8ee7b | sampler overhead | shot-ovh.png |
| pilot-all-readelf*.json | (earlier phase) | 60 s pilots | runs-20261119 |
Verdicts (rules fixed before the runs, docs/benchmark-reproduction.md): P1 NOT REPRODUCED; P2 NOT REPRODUCED (holds on cert-basic only);
P4 guidance NOT SHOWN; M1 map size does not explain the gap; overhead none systematic; P3 stability REPRODUCED.

## 3. Documentation (host)
- docs/benchmark-reproduction.md: protocol, pre-registered rules, all results, overall reading, archive pointer.
- docs/benchmark-preflight-20261121.md: pre-flight checks 1-7.
- docs/reproduction-scorecard.md: claims C1-C10 with verdicts (C3, C4 updated 2026-11-22).
- docs/threats-to-validity.md: section "Added 2026-11-22".
- docs/experiment-log.md: chronology to the close-out.
- scripts/guest/README.md: every guest script with hash, purpose and guest log name.
- environment/guest/runs-20261122/README-runs.md: what each screenshot shows and which JSON it feeds.
- README.md: current status block.

## 4. Builds and transfer media (host `artifacts/builds/`)
| item | sha256 | notes |
|---|---|---|
| aflpp-4.10c-qemu/afl-qemu-trace | bba2fb5a7fd9be57 | qemuafl e63c9af193, MAP_SIZE_POW2 16; provenance.json 16eeec07004d42cd |
| aflpp-4.10c-qemu-m18/afl-qemu-trace | c66861fd956f1eac | same recipe, MAP_SIZE_POW2 18; provenance.json 241494e78c3c72dd; config.h.diff |
| iso-20261121/aflpp-4.10c-qemu.iso | 0072c5fc44a9559c | read-only transfer of the 2^16 build |
| iso-20261122/aflpp-4.10c-qemu-m18.iso | 277105d6d771783f | read-only transfer of the 2^18 build (currently attached as SATA-1-0) |
| aflpp-4.10c-qemu.failed-1..4 | - | preserved failed build attempts (2026-11-21) |
Guest-built binaries (inside the guest, hashed in the manifest): vanilla afl-fuzz 4.10c 58ca09b5b8d808d4 (worktrees/AFLplusplus-4.10c);
afl-fuzz MAP_SIZE_POW2 18 cb41ae1dca11cd58 (worktrees/aflpp-m18b-src, copied to worktrees/aflpp-m18b); exec_sampler.so 166906b17f630496.

## 5. Guest archive `~/spfuzz-research/results/archive-20261122/` (wrap.sh 21c4691e, 15:14:23Z-15:16:11Z)
| file | sha256 (full) |
|---|---|
| MANIFEST.sha256 (every file under results/ except the archive, configs/, scripts/, bin/, self-built fuzzer dirs; 237,934 lines) | 6de93f01e2d66794659766447b638fa6354cb199c709f04894c67777a0808e54 |
| text-artifacts.tar.gz (5,913 text files: logs, runner output, manifests, fuzzer_stats, plot_data, JSON, configs, scripts; 63,935,909 bytes; gzip -t OK) | 8ebffa31ca970e2bb08a3150c0dafcf57475959fa2e4df4328082db7c7400a86 |
| text-files.list | 4f4eb9a2a2f5182a0a66966cb76ba492414fec93c23782877cc5837cde43f6a9 |
| INVENTORY.txt (115 run directories) | d666b2109966e99b2019b33c3f4e905046b4501d2bc59c82ad319f9543ff2db3 |
Verify inside the guest: `cd ~/spfuzz-research && sha256sum -c results/archive-20261122/MANIFEST.sha256 | grep -v ': OK$'`
(empty output = intact). results/raw total 5742 MB; guest free 8267 MB at close.

Run directories in guest `results/raw/` (per-directory du, as INVENTORY.txt reports; hard-linked files count once per directory):
| prefix | dirs | MB | files | content |
|---|---|---|---|---|
| p1 | 18 | 1082 | 42,906 | P1 speed, 600 s |
| p2 | 18 | 2509 | 100,215 | P2 coverage, 1800 s, with samples |
| p4 | 3 | 871 | 8,771 | P4 blind A3, 1800 s, with samples |
| m1 | 3 | 111 | 405 | M1 attempt 1 (BLOCKED, exit 1) |
| m1b | 3 | 190 | 9,791 | M1 attempt 2, 600 s |
| s | 1 | 94 | 280 | s-m1b-smoke (30 s) |
| s2 | 3 | 193 | 2,923 | sampler smoke (30 s) |
| pilot1, pilot2 | 18, 30 | 1009, 1887 | 13,278, 18,080 | 60 s pilots (2026-11-19/20) |
| readelf, cert1, probe, trace | 10, 5, 1, 2 | 835, 11, 1, 4 | 3,609, 1,164, 3, 4 | smoke, controls, probes, trace gate |
Other guest outputs: results/coverage/{p1-cov-*, p2-cov-*} (gcov replays and *-summary.json), results/*.log (cov1, p2, cov2, m1b,
smoke2, p1, p3, bench1), results/*.runner.txt, results/m1-speed.json, results/m1b-speed.json, results/overhead-20261122.{json,txt},
results/chain2.nohup, results/m1b-build.log, configs/<run id>.json for every run.

## 6. VM and snapshots (host `environment/vms/SPFuzz-Seminar/`, 38 GB incl. differencing disks)
Isolation at close: nic1 none, clipboard disabled, drag-and-drop disabled, no shared folders; DVD = iso-20261122 (read-only).
Original artifact VDI preserved untouched at artifacts/downloads/zenodo-15209966/artifacts.vdi. VM left running after the last snapshot.
| snapshot | UUID | preserves |
|---|---|---|
| p1-complete | a17caaf6-fa73-4277-89fc-96e5f591e522 | after P1/P3 |
| pre-P2-tooling-v10 | dfeeec41-0413-427f-9ef8-3968b1bb4b94 | tooling v10 typed and verified, before smoke2/P2 |
| campaign2-complete | 9efff5fc-d37b-42a8-b55c-0ec3fe5769c9 | after C0, P2, P4, M1 (both attempts), cov2 |
| wrap-complete | 44d8229d-ec89-4c97-9384-6f8bed5e657c | final: plus overhead check and archive-20261122 |
Earlier snapshots (clean-pristine-disk-resized c1618015..., clean-before-execution 24dfbee5..., smoke-r1-complete, controls-and-baselines,
trace-gate-and-tracebuild, coverage-replay-readelf, pilot1-complete, pilot-all-and-cert1, bench1-tool-validated-p3-typed, pre-P1-tooling-v9)
are listed by `VBoxManage snapshot SPFuzz-Seminar list`.

## 7. Preserved failures and deviations (never overwritten)
- M1 attempt 1 (m1-readelf-qemu18-r1..3): BLOCKED, raw dirs and runner output kept; cause and fix in benchmark-repro-m1.json.
- p2-readelf-qemu-r2: unexplained low throughput, kept and flagged.
- Earlier: four failed afl-qemu-trace container builds (artifacts/builds/*.failed-*), runner backups in the guest (run.py.v9-79e42b65 etc.).

## 8. Not done / open (by decision)
- P5 short windows: not approved, not run. Instrumented baselines, bug finding, 24 h campaigns: out of scope (C9, C10).
- Slides and the Claude Doc project record: presentation work, not part of this close-out.
- Git: the agent performed no Git operation; review and commit by the human (untracked files include this phase's docs, data, scripts,
  builds and console evidence; VM disks are not meant for Git).
- Host disk: 51 GB free (89% used) at close; the VM directory is 38 GB.
