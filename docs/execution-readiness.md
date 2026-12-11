# Execution-readiness report — 2026-11-18

> SUPERSEDED (2026-11-21): kept for history. Current status: docs/reproduction-scorecard.md, docs/benchmark-preflight-20261121.md and the run data; where this file disagrees, those win.

Latest verified checkpoint: user-side VM setup completed successfully; inspected
setup.json confirms 2 CPUs/4096 MB, isolated settings, preserved original VDI hash
and clean snapshot b994307e-c722-4e74-847b-80847dac06ab. VM was powered off.
First boot and guest kernel/compiler/header checks are next. NoDrop and fuzzer
runtime validation remain NOT STARTED. See environment/snapshots/README.md.

**Overall: BLOCKED for agent-controlled runtime research; VM setup prepared.**

Current host update: the user confirms /dev/vboxdrv and VirtualBox's hardware
capabilities in a normal terminal. The agent session retains device/IPC isolation.
Host-side creation/snapshot script is ready for user execution; see vm-setup.md.
Eleven offline tooling tests pass. VM creation and guest boot remain unverified.

Latest update: the twelve local artifact parts were hashed, CRC-verified and
extracted read-only. Ubuntu 18.04.6, installed kernels/headers, selected source
differences and coverage archives were inspected offline. VirtualBox 7.2.20 and
matching DKMS builds are installed, but driver-device/IPC access blocks VM control.
See artifact-inspection.md for current evidence and the next host diagnostic.
The initial checkpoint table below is historical, not current artifact status.

Update: the user supplied an official-origin clone at `../SPFuzz`, clean at
`6a09a103ec856663e26940ea5fd0ed85fb8487b5`. Source acquisition is now VERIFIED;
the table below preserves the initial checkpoint. See clone-inspection.md for
the updated source and benchmark observations. VM access remains blocked.

## Status by immediate task

| Item | Status | Evidence / next dependency |
|---|---|---|
| Host inventory | VERIFIED | environment/host/inventory.json |
| Workspace and local Git | VERIFIED | Files and repository exist |
| Paper / appendix reading | VERIFIED | Web-readable official PDFs; local prepublication read separately |
| Original PDF byte acquisition | BLOCKED | DNS; no authoritative local PDF hash |
| Official implementation inspection | PREPARED BUT UNTESTED | Partial cached web source; exact SHA inaccessible |
| Environment compatibility | VERIFIED | Current session lacks VM tools/devices; physical host suitability remains conditional |
| Exact archived artifact file inventory | BLOCKED | Zenodo record/API inaccessible |
| VM acquisition/configuration/snapshot | BLOCKED | File identities and hypervisor access absent |
| NoDrop build/load and tracing | BLOCKED | No guest; no privileged action attempted |
| SPFuzz and SPFuzz++ builds | BLOCKED | No checkout/guest; no build command attempted |
| Runtime smoke | BLOCKED | results/raw/smoke-blocked.json; no fuzzer launched |
| Source-to-paper map | PREPARED BUT UNTESTED | Partial symbols; docs/implementation-map.md |
| Experiment runner | PREPARED BUT UNTESTED | Guards/duration/parser tested with benign fixture; real guest integration untested |
| Ablations A/B | PREPARED BUT UNTESTED | Offline semantics/tests only; no fuzzer integration or certified patches |
| Ablations C/D/E | NOT STARTED | Protocol proposals; C values unset, D mode unverified |
| Analysis | PREPARED BUT UNTESTED | Stats parser tested on fixture; plotting and coverage replay unverified |
| Scientific reproduction findings | NOT STARTED | No target measurements |

## Verified outputs and limits

Seven tests pass: mathematical union/window counts, parameter distinction and
instability fixtures, stability denominators, input restrictions, corpus identity
and stats parsing, acquisition size/no-overwrite safeguards, bounded benign
process termination with stats summarization and rerun refusal. These validate
our infrastructure in Python 3.14, not SPFuzz or the legacy guest interpreter.
Test fixtures are temporary and are not experimental findings.

The dry-run's failure is expected: missing guest kernel, VM identity, module,
source/binary/corpus hashes and snapshot identity. It did not execute a target.
Do not reinterpret this refusal as a failed SPFuzz smoke experiment.

## Gates still open

- Environment: guest kernel/headers, verified original VDI, snapshot, toolchain,
  module identity and trace access.
- Reproduction: seed success, actual mutations, nonempty/relevant feedback,
  repeated-input calibration, distinct-input sensitivity, parseable counters and
  clean shutdown with no unexplained infrastructure failure.
- Ablation: pinned implementation differences, baseline parity, actual changed
  feedback per switch, tested collection policy and equal resources.
- Scientific integrity: no reproduction or statistical claim has been made;
  unavailable metrics and failures are explicit. This discipline must continue.

## Next executable steps

Safe now, from spfuzz-seminar:

```sh
python -m unittest discover -s tests -v
python scripts/experiments/run.py configs/experiments.yaml --dry-run
```

Observed test duration: approximately 2 seconds (see tests.log), one benign
process fixture and tiny temporary files. Planning estimate: <100 MiB RAM and
<10 MiB disk; these memory/disk values were not instrumented. The preflight
creates no run and returns 2 until prerequisites are met.

On a network-capable workstation: `python scripts/setup/acquire.py`, then inspect
the official metadata before approving specific large files. This is the first
runtime-enabling action, not another undocumented build workaround.

After resource acquisition, VM setup, source/target review and config population,
inside the isolated guest only:

```sh
python3 scripts/experiments/run.py configs/experiments.yaml
```

Proposed budget: 60 s + up to 10 s shutdown, one fuzzer CPU (0.0167 CPU-h before
shutdown), 2 vCPUs/4096 MB assigned to VM, 1 GiB free disk reserve plus unknown
image/snapshot storage. Actual CPU/RAM/output growth is not measured. Target
memory limit `none` is bounded only by guest RAM; do not run this on the host.
This command presently refuses execution and is not a ready-to-run fuzzing setup.
