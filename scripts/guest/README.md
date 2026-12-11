# scripts/guest
Files typed into the guest (~/spfuzz-research/scripts) through the virtual keyboard (VBoxManage controlvm keyboardputfile).
They run inside the guest on Python 3.6 and must contain no backtick (typed as an apostrophe) and no tabs.
- attest.py (sha 66c42f5a..): operator-confirmed attestation + first smoke config.
- derive_config.py (v2, sha 01e91d27..; v1 was 32fd5369..): derive a run config from a base config; lists exactly which keys changed.
- patch_runner_v6_to_v7.py: one-off patch that turned runner v6 (87b03ae7) into v7 (78fed436) after hash checks.
Their guest-side hashes are verified at each transfer and listed in environment/guest/runs-20261119/README-runs.md.

## Benchmark phase (2026-11-21 to 2026-11-22)
Guest copies live in ~/spfuzz-research/scripts/ (flat; derive_config.py there too). SHA-256 prefixes match host and guest (checked
on screen after each transfer). Logs are in the guest results/ directory under the names given.
| file | sha256 | purpose | log |
|---|---|---|---|
| bench1.sh | ae360832ca24509a | pre-flight bundle (2026-11-21) | results/bench1.log |
| aflpp1.sh | f91264a6f5b43c06 | build vanilla AFL++ 4.10c in the guest | results/aflpp1.log |
| p3.sh | ce9272fa74960c40 | P3 SPC stability, 3 targets | results/p3.log |
| p1.sh | bf0ddd12594f5c8e | P1 speed, 18 x 600 s | results/p1.log |
| derive_config.py | a9522af19d512f8d | v6: adds --sampler/--sample-every/--sample-max-mb/--map-size | - |
| exec_sampler.c | e00d6ccb448b8d29 | AFL++ custom-mutator library, post_process only, saves every Nth executed input (built to bin/exec_sampler.so) | - |
| covargs.sh | 152536923ad044f4 | per-target gcov_replay arguments | - |
| cov1.sh | 47679df1787a3535 | C0: replay P1 queues + seeds | results/cov1.log |
| smoke2.sh | f91f6e0f63d9353c | 30 s sampler smoke, 3 fuzzers | results/smoke2.log |
| p2.sh | a059d97fe144041b | P2 (3 x 3 x 1800 s) + P4 blind arm, then m1.sh and cov2.sh | results/p2.log |
| m1.sh | e16af5b997b97cf8 | M1 attempt 1 (BLOCKED: QEMU mode ignores AFL_MAP_SIZE) | results/p2.log |
| cov2.sh | 27500d40b58024a2 | replay P2/P4 queues and samples | results/cov2.log |
| m1b.sh | f802c220aefc84e7 | M1 attempt 2 with afl-fuzz rebuilt at MAP_SIZE_POW2 18 | results/m1b.log |
| wrap.sh | 21c4691e209d9222 | close-out archive results/archive-20261122 | results/wrap.nohup |
Host-side analysis scripts typed into the guest: scripts/experiments/run.py v10 (1e703fba5bc1fb09), scripts/analysis/gcov_replay.py v2.1
(9829d523eeddc20c), cov_summary.py (2b00059904bf3ab5), p1_speed.py (39b33bdea8577f6c), sampler_overhead.py (56d4739cbce1690e).
Console evidence: environment/guest/runs-20261121/console and runs-20261122/console (screenshots and the exact typed bundles).
