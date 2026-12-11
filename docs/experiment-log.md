# Experiment log

## 2026-11-18 — initial engineering session

1. Measured visible host: Arch/x86-64, 10 core IDs, 12 threads, 15.32 GiB RAM,
   initial 352.9 GiB available disk. VM tools/devices absent; sandbox identified.
2. Created independent workspace and Git repository; no host install/privilege used.
3. Official paper/appendix readable in web tool. Copied and read user-provided
   prepublication separately; recorded hash and uncertain publishing provenance.
4. `git ls-remote` failed DNS. Bounded acquisition script failed all four official
   small-resource fetches with DNS diagnostics. Saved timestamped failure manifest.
5. Partial web source inspection found the documented directories, selected source
   symbols and a release-to-paper alignment question. Commit API inaccessible;
   no SHA asserted. Zenodo DOI/record/API access failed in web and shell paths;
   exact file sizes/names/checksums/licenses unavailable. No VM download attempted.
6. Prepared configuration, guarded bounded runner, guest inventory check,
   ablation semantic oracle, analysis scripts, documentation and evidence templates.
7. Seven offline tests pass; benign process fixture terminates within budget,
   parses fixture counters and rejects overwrite. All fixture data is temporary.
8. Smoke preflight returns 2 with missing guest/runtime identities. No target,
   fuzzer, module or supplied untrusted binary executed. No target measurements.
9. Prepared environment/guest/operator workflow and budget proposals. Real guest
   build, feedback validation and ablation integration remain blocked/unverified.

Do not overwrite this entry when later work succeeds. Append new attempts with
UTC timestamps, exact commands, identities, outputs and reasons for deviations.

## 2026-11-18 — user supplied source checkout

Verified clean official-origin ../SPFuzz at
6a09a103ec856663e26940ea5fd0ed85fb8487b5. Inspected repository documentation,
NoDrop build configuration/downloader and both feedback headers. Inspected three
benchmark ELF headers, dependencies and ZIP member metadata without execution.
Updated provenance, benchmark metadata and readiness; see clone-inspection.md.
VM artifact, guest access and runtime validation remain blocked.

## 2026-11-18 — local artifact and VirtualBox supplied

All twelve split parts and README hashed; extracted artifacts.vdi with successful
ZIP CRC verification and preserved it read-only. Validated VDI metadata using
VirtualBox's userspace disk utility. Converted derived raw/partition copies for
read-only debugfs inspection; no host mount or guest execution. Confirmed Ubuntu
18.04.6, installed kernels/headers, actual examples.sh, benchmark/source archives
and a one-line SPFuzz++ window constant difference from GitHub. Logs/manifests
preserve details. Derived raw/partition copies were temporary inspection data.

VirtualBox/DKMS installed for matching host kernel, but /dev/vboxdrv unavailable
and VM queries fail COM/IPC in this session. A workspace-local settings directory
also fails IPC. No host module operations or kernel parameter changes attempted.
An initial partition-copy command used an unsupported dd output flag; corrected
to conv=sparse,excl before the copy succeeded. No original data was changed.
Nine offline tests pass; no VM, NoDrop build or runtime smoke executed.

## 2026-11-18 13:28 UTC — user-side VirtualBox diagnostic

User ran VBoxManage list hostinfo in the ordinary host terminal. COM queries
succeed there, confirming the IPC failure is specific to the agent session.
The host still warns that vboxdrv is not loaded. Hardware virtualization is
reported available; advanced capability reports require rechecking once the
driver is available. No host module action was performed by the agent.

## 2026-11-18 13:35 UTC — host driver available, session remains isolated

User reports /dev/vboxdrv present; hostinfo now confirms nested paging and
unrestricted guest support, with 8079 MB available RAM. Existing agent session
still sees no driver device and VM control fails IPC. Prepared create_vm.py for
normal host-terminal execution, with clone, isolation verification and clean
snapshot, leaving the guest powered off. Two new offline tests cover its plan
and settings verifier; real VM operations remain untested. No host module action
or guest execution was performed by the agent.

## 2026-11-18 15:14 UTC — VM configuration and snapshot confirmed

Inspected user-created vm-setup-20261118T151401470011Z/setup.json: VERIFIED, no
command errors, original VDI hash unchanged, working clone attached, VM powered
off, 2 CPUs/4096 MB, all eight NICs and sharing/USB/remote display disabled.
Clean snapshot UUID b994307e-c722-4e74-847b-80847dac06ab confirmed. No guest boot
or NoDrop/fuzzer execution claimed. Git cleanup remains in place; no Git operation
was performed for this checkpoint.

## 2026-11-19 to 2026-11-20 — guest boot, smoke and 60 s pilots (summary entry, written 2026-11-22)

Guest booted, NoDrop loaded by the operator, attested smoke run and 60 s readelf pilots with the ablation variants. Details and
evidence: docs/pilot1-results.md, environment/guest/runs-20261119/ and docs/reproduction-scorecard.md (C1, C3, C5, C6).

## 2026-11-21 — benchmark pre-flight, P3 stability, P1 speed

Pre-flight checks 1-7 (docs/benchmark-preflight-20261121.md). AFL++QEMU baseline: vanilla AFL++ 4.10c (775861ea) built in the guest,
afl-qemu-trace (qemuafl e63c9af193) built in an ubuntu:18.04 container and moved in by read-only ISO (iso-20261121). P3: SPC maps
identical over 8 repeats for every seed of readelf, gzip, cert-basic. P1: 18 runs, 600 s, SPFuzz++/QEMU exec/s ratio 0.41 / 0.20 / 0.51,
NOT REPRODUCED. Snapshot p1-complete a17caaf6-fa73-4277-89fc-96e5f591e522. Data: results/reports/data/benchmark-repro-p1.json.

## 2026-11-22 00:07-01:44 UTC — tooling v10, sampler smoke, chain launch

Operator approved C0, M1, P2, P4 (P5 not approved). Protocol and decision rules written into docs/benchmark-reproduction.md before any
run. Runner v10 (1e703fba), derive_config v6 (a9522af1), gcov_replay v2.1 (9829d523), cov_summary (2b000599), exec_sampler.c (e00d6ccb),
guest scripts covargs/cov1/smoke2/p2/m1/cov2; typed through the virtual keyboard, guest hashes matched. 32 offline tests passed. 2^18
afl-qemu-trace built (c66861fd) and attached as iso-20261122. Snapshot pre-P2-tooling-v10 dfeeec41-0413-427f-9ef8-3968b1bb4b94.
Smoke2 (30 s x 3 fuzzers, N = 50): exit 0, samples = execs / 50, A3 kept only seeds. Chain cov1 -> P2/P4 -> M1 -> cov2 launched 00:44:30Z.

## 2026-11-22 08:32 UTC — operator remount, C0 results

Operator remounted /mnt/iso (privileged, typed by the operator). SHA256SUMS OK; afl-qemu-trace copied to worktrees/aflpp-m18 (c66861fd).
C0 (COV1_DONE 00:47:05Z): P1 queue arcs SPFuzz++/QEMU 0.68 / 0.63 / 0.96. Data: benchmark-repro-p1-cov.json.

## 2026-11-22 11:17-13:45 UTC — P2/P4 done, M1 blocked then rerun, snapshot

P2/P4: 21 runs, all exit 0 (P2_ALL_DONE 11:25:31Z; COV2_DONE 11:25:31Z). M1 attempt 1 BLOCKED: three runs aborted at start (QEMU mode
ignores AFL_MAP_SIZE; afl-fuzz.c:2220). Diagnosed 12:42Z; afl-fuzz rebuilt with MAP_SIZE_POW2 18 in a copy of the vanilla tree
(cb41ae1d); m1b.sh (f802c220): smoke ok, 3 x 600 s exit 0 (M1B_DONE 13:17:19Z). Results: P2 NOT REPRODUCED (holds on cert-basic only),
P4 guidance NOT SHOWN, M1 map size does not explain the speed gap. Snapshot campaign2-complete 9efff5fc-d37b-42a8-b55c-0ec3fe5769c9.
Data: benchmark-repro-{p2,p4,m1}.json.

## 2026-11-22 15:00-16:00 UTC — overhead check, close-out archive

sampler_overhead.py (56d4739c): no systematic sampler slowdown (benchmark-repro-overhead.json). wrap.sh (21c4691e) wrote the in-guest
archive results/archive-20261122 (SHA-256 manifest of every file, tarball of text artefacts, per-run inventory). Session screenshots and
typed bundles copied to environment/guest/runs-20261121/console and runs-20261122/console with SHA256SUMS. 33 offline tests pass.
Inventory: docs/data-inventory-20261122.md. No Git operation by the agent.
