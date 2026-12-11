# Reproduction instructions and gates

> SUPERSEDED (2026-11-21): kept for history. Current status: docs/reproduction-scorecard.md, docs/benchmark-preflight-20261121.md and the run data; where this file disagrees, those win.

Current environment gate: **BLOCKED**. See execution-readiness.md. Do not copy the
guest commands below into a host shell. They have not been executed.

## Acquisition

On a workstation with permitted internet access, run from the workspace:

```sh
python scripts/setup/acquire.py
```

The script retrieves only official small resources, pins GitHub through a full
API SHA and caps its source archive at 64 MiB. A failed attempt writes a fresh
manifest. Existing resources are never overwritten. Inspect successes and failed
entries individually; an already-present destination is reported as blocked.
Retain authoritative record metadata, including version, file keys, byte sizes,
checksums and licenses. It does not automatically download Zenodo payloads.

Before approving the VM download calculate at least archive bytes + expanded
VDI allocated bytes + working copy/snapshot growth + results reserve, on the
actual destination filesystem. Exact values remain unknown. Check available RAM
again. Approve only specific official filenames and byte totals. Verify published
checksums if provided, then calculate local SHA-256. A computed SHA alone is not
an authenticity guarantee. List archive members and reject traversal, links
escaping the extraction root and device entries before extraction. Inspect VDI
metadata read-only before starting it.

## Isolated VM preparation

Use environment-decision.md settings and create a clean snapshot. First boot
disconnected. Record actual kernel and headers; do not upgrade. Review installed
services and scripts, including ~/example.sh, NoDrop/build/remake.sh, make load,
getmusl.sh and all build commands before execution. None of these scripts is
locally available yet. The GitHub README and appendix build paths differ.

Transfer this workspace read-only into `/home/usenix/spfuzz-research`. Keep a
pristine source tree under sources/upstream, including the original VM source,
and make a separate build copy under worktrees/original. Record source manifest
and differences from GitHub. Read-only original files must not be build targets.

Inside the VM only, this read-only check is safe to rerun with a fresh output path:

```sh
python3 scripts/validation/guest_inventory.py --output environment/guest/inventory-01.json
```

Use a guest-compatible Python 3.6+ for runner/inventory; test it there. The host
tests used Python 3.14, so old-interpreter compatibility remains unverified.
The separate analysis environment may use a modern Python without changing the
legacy guest toolchain.

## Privileged guest actions — operator-reviewed, NOT EXECUTED

The appendix's intended sequence is core_pattern=core, NoDrop remake/build/load,
then fuzzer builds. Only after verifying the isolated VM and inspecting the
actual make targets, perform the corresponding operations interactively inside
the working copy. Save the previous core pattern and restore it before exporting
the guest if appropriate. Privileged actions are limited to the guest. No script
here uses unattended sudo or installs/loads modules.

Expected reviewed command shapes (paths must be checked against the artifact):

```sh
# GUEST ONLY: privileged write; record old value before changing it.
cat /proc/sys/kernel/core_pattern
sudo sh -c 'printf "core\n" > /proc/sys/kernel/core_pattern'
# GUEST ONLY: in worktrees/original/NoDrop/build after inspecting remake.sh
bash remake.sh
make
# GUEST ONLY: review make load and use only the privilege it actually requires
make load
```

Do not run `make load` just because it appears here. Verify the actual target,
module filename, parameters, permissions and matching kernel headers. Capture
stdout/stderr and exit codes for each command. Save guest dmesg diagnostics on a
failure; do not repeatedly guess patches. Verify `/sys/module/nodrop`, its device
node and trace access with the actual API. "Module loaded" alone is insufficient.

Build SPFuzz++ first and SPFuzz next in separate working subdirectories, using
their supplied makefiles. Record compiler versions and all flags; preserve build
logs even on failure. Do not execute shipped prebuilt binaries as a build test.
Use guest `file`/`readelf` to inspect produced files and runtime dependencies;
inspect binaries before invoking them. Run supplied tests only after review.
Compatibility patches belong in patches/, with original and patched hashes.

## Target and smoke gate

Inventory benchmarks first. For readelf, confirm `-a @@` is accepted and an ELF
seed succeeds; this is a proposed invocation, not a verified artifact command.
For gzip choose a mode that does not overwrite input files. cert-basic arguments
are unknown. Do not use perlbench_r until its SPEC licensing is verified even
though it is the appendix example. Review ~/example.sh before considering it.

After reviewing seeds and binaries, populate configs/experiments.yaml and copy
environment/guest/local.template.json to local.json. Replace identities with
measured values and mark each operator attestation true only after verification.
An attestation documents review; it is not an isolation enforcement mechanism.

```sh
python3 scripts/experiments/run.py configs/experiments.yaml --dry-run
# Only if all preflight checks pass, INSIDE THE ISOLATED GUEST:
python3 scripts/experiments/run.py configs/experiments.yaml
```

The smoke is 60 seconds, one CPU, target timeout 1000 ms, no AFL per-target
memory cap (appendix convention), inside a VM limited to 4096 MB total. Reserve
at least 1 GiB free disk. An additional shutdown allowance is at most 10 seconds;
record forced termination as a failure. Results directories are exclusive and
never reused. To rerun, choose a new ID and output path, keeping every other
control fixed. Scripts do not configure hypervisors, networking or privilege.

Before calling the smoke successful, independently demonstrate: valid seed
execution, nonempty traces, sensible nonzero feedback, distinct feedback on
relevant distinct inputs, eight-repeat stability, mutations, queue admissions,
parseable counters and clean termination. Save raw evidence and machine-readable
checks per criterion. An empty queue gain in a tiny run is inconclusive; no
mechanism is validated merely because AFL starts. These checks are NOT STARTED.

## Analysis

Once measured runs exist, `summarize.py RUN_DIR ... --output table.csv` creates
descriptive summaries without overwriting prior files. Use a separate maintained
venv for `scripts/analysis/requirements.txt`, resolve and lock actual versions,
then plot canonical measured CSV using `plot.py`. See measurement-methodology.md.
No analysis environment or plot has been installed/generated in this session.
