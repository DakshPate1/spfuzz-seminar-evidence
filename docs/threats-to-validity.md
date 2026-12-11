# Threats to validity

Updated 2026-11-21: experiments have run since this list was started (63 fuzzing runs to 2026-11-20: 4 smoke, 5 control, 1 tracing build, 48 ablation, 5 cert-basic; P3 probes and P1 on 2026-11-21). The early sections are the original pre-experiment risk list; measured threats are in the dated sections at the end and in docs/reproduction-scorecard.md. Labels below distinguish observation from inference.

## Internal validity

- **Observed engineering blocker:** sandbox DNS and missing hypervisor access
  prevent acquisition/build/run. This is not evidence that SPFuzz itself fails.
- **Static observation:** partially inspected main differs in visible mechanisms
  from the intended protocol; a coherent pinned revision is unavailable. Compare
  archived VM source before choosing a baseline or applying changes.
- **Untested risk:** tracing errors, event loss, trace boundary errors, parameter
  nondeterminism and bitmap bugs can mimic exploration. Preserve raw traces and
  verify the feedback gate before measuring efficacy.
- **Untested risk:** VM scheduling, host load, swap, thermal throttling and hybrid
  CPU placement affect throughput. Fix allocation, monitor load and randomize order.
- **Untested risk:** changed target paths, working directories or output paths
  may themselves change syscall feedback. Hold delivery paths constant.
- **Untested risk:** a module file hash does not prove that the loaded module is
  that file. Load the reviewed build after snapshot restoration and retain logs;
  record srcversion/build identity if available.

## Construct validity

- **Design inference:** distinct SPC values need not mean additional branches;
  a finite bitmap also aliases patterns. Use independent coverage and inspect
  input pairs, retaining separate trace, hash and bitmap metrics.
- **Reported/design issue:** fewer informative syscalls may hide control-flow
  distinctions. Proposed E must measure behavior, not just syscall counts.
- **Design inference:** stability and sensitivity can conflict. Parameter-free
  feedback can be stable yet uninformative. Report both constructs.
- **Measurement risk:** whole-bitmap zero bytes may inflate stability. Record
  active-byte denominator and exact equality as additional metrics.
- **Untested risk:** only replaying retained queue entries undercounts explored
  executions that were discarded by a weak feedback mode. Label retained-corpus
  coverage accordingly and consider timestamped execution sampling consistently.
- **Reported issue:** syscall activity inside libraries and special syscalls can
  complicate interpretation. No local experiment establishes its magnitude.

## External validity

- **Known planned deviation:** Ubuntu 18.04 demonstration VM vs the paper's
  Ubuntu 20.04 servers; legacy kernel dependence limits transferability.
- **Known reduced scope:** two or three legally available file targets cannot
  establish applicability to 29 targets, proprietary applications, new kernels,
  other architectures or network software.
- **Selection risk:** choosing only targets that build or have rich syscalls
  biases conclusions. Record every exclusion and its reason.
- **Untested risk:** library and compiler versions can affect traces and coverage.
  Save hashes and avoid silent upgrades.

## Statistical conclusion validity

- **Planned limitation:** short pilots and n=3 yield weak power and uncertain
  effect estimates. Show individuals, descriptive statistics and duration.
- **Design risk:** reusing snapshots/seeds does not make RNG-controlled replicates;
  SPFuzz RNG behavior is not yet controlled. Avoid pseudo-replication from periodic
  samples and parallel synchronized AFL instances.
- **Design risk:** many target/variant comparisons increase false positives.
  Preregister primary endpoints and comparisons; do not cherry-pick best runs.
- **Not tested:** no significance test, effect-size estimate or reproduced
  headline result is currently defensible. Preserve infrastructure failures in
  tables separately from target crashes; do not silently omit them.

## Added 2026-11-19 (from measured evidence)
- Coverage build mismatch (VERIFIED): the independent branch coverage is measured on an instrumented binutils 2.40.50 (readelf) / gzip 1.12 build while the fuzzed binaries are Ubuntu readelf 2.30 / gzip 1.11. 66 of 125 readelf seeds produce different stdout. Coverage is a proxy.
- Stop-signal hazard in the fuzzer (VERIFIED consequence): afl_states_stop kills child_pid unconditionally; harness never sends SIGINT/SIGTERM. Any published campaign that stops the fuzzer by signal may be affected: unknown.
- Names-only traces (OBSERVED): 52 distinct syscall-name traces among 125 readelf seeds; MAX_EVENTS=1000 truncates long executions.
- Single-VM, single-host timing: host sleep pauses the VM (observed once); runs hold a sleep inhibitor. Wall-clock results are not comparable to the paper's servers.
- Run-to-run variance (OBSERVED): identical baselines vary 7x in queue size and ~1.2x in covered arcs; n is tiny.

## Added 2026-11-22 (benchmark phase P1-P4, M1; see docs/benchmark-reproduction.md)
- Virtualisation (HYPOTHESIS, untested): all runs in one 2-vCPU VirtualBox guest on a laptop. NoDrop's kernel tracing may suffer more from
  virtualisation than QEMU user-mode translation, which would bias speed and, through throughput, coverage against SPFuzz++.
- Map size (TESTED, M1): ruled out as the cause of the speed gap. M1 deviated from its written protocol: attempt 1 was blocked because
  QEMU mode ignores AFL_MAP_SIZE; attempt 2 used a separately built afl-fuzz (same source, MAP_SIZE_POW2 18 only), in a later session.
- Coverage proxy (VERIFIED): gcov branch arcs of separate coverage builds; for readelf/gzip the fuzzed binaries are older Ubuntu builds
  (see 2026-11-19 entry), so coverage is a proxy for the fuzzed code, applied equally to both fuzzers.
- Retained queue vs executed inputs (DESIGN): the queue measure favours the fuzzer that keeps more inputs; the executed-input sample is
  1 in 500 (gzip 1 in 1000) and misses rare inputs. P4's primary measure is therefore insensitive; its secondary (union) is biased
  toward SPC. "Guidance NOT SHOWN" is the pre-registered outcome, not proof of no effect.
- Sampler (TESTED): exec_sampler.so did not measurably slow either fuzzer (first-600 s exec/s ratios 0.85-1.43).
- Unexplained anomaly (OBSERVED): p2-readelf-qemu-r2 ran 315k executions vs 1.1M/1.6M; slow from its first 600 s; kept, not investigated.
  It does not change the P2 readelf verdict (its queue arcs, 2559, still exceed every SPFuzz++ run).
- Sessions and order (DESIGN): P1, P2/P4 and M1 ran in different sessions on the same VM; within P2 the fuzzer order was rotated per replicate.
- Small n (DESIGN): n = 3 per cell; medians and pair counts only, no significance tests.
- Released vs evaluated system (VERIFIED earlier): the release lacks parameter selection, theta search and the 2theta window (C5, C7, C8).
