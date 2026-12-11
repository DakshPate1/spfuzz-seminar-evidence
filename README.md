# Evidence for "How Much Can System Calls Tell a Binary Fuzzer?"

Data, scripts and protocol behind the seminar report *How Much Can System Calls Tell a Binary Fuzzer? A critical review and reduced
reproduction of SPFuzz (Xiao et al., USENIX Security 2025)*, written by Daksh Patel for the BeNeFri seminar *Hot Topics in Applied
Security*, HS2026. Measurements were taken on 19 to 22 November 2026.

## Check the report's numbers

```
python3 recompute.py
```

Requires only Python 3.8 or newer. The script reads the per-run records in `results/reports/data/`, recomputes 37 numbers printed in
the report (speeds, ratios, coverage medians, the blind comparison, the map-size check and the feedback-switch correlation), prints
each next to the value in the report, and exits with status 1 if any disagree.

## What is here

| Path | Contents |
|---|---|
| `results/reports/data/` | One JSON file per experiment, with one record per run. Each file names its source screenshots and its decision rule. |
| `environment/guest/runs-20261119/`, `runs-20261121/`, `runs-20261122/` | Screenshots of the test machine's console, and the text of every script typed into it. Each `README-runs.md` says which screenshot feeds which JSON file. |
| `docs/` | Protocol and decision rules (written before the runs), pre-flight checks, results, claim-by-claim scorecard, threats to validity, experiment log and data inventory. |
| `scripts/` | All tooling: run orchestration, coverage replay (`gcov_replay.py`), the bitmap probe (`spc_probe.c`), analysis, validation. `scripts/guest/README.md` lists each guest script with its hash. |
| `tests/` | Unit tests for the tooling: `python3 -m unittest discover -s tests`. |
| `configs/` | Benchmark and experiment configuration. |

## Where each result in the report comes from

| Report | Result | Record | Recomputed by `recompute.py` |
|---|---|---|---|
| Table 2, Section 2.3 | Speed medians, ratios, per-pair ranges, final-minute rates | `benchmark-repro-p1.json` | yes |
| Section 2.3 | QEMU with the release's 256 KiB map: 780 exec/s | `benchmark-repro-m1.json` (attempt 1 failed and is kept) | yes |
| Table 2, Section 2.3 | Thirty-minute coverage, run-by-run comparison, seed baselines, arcs per 1000 executions | `benchmark-repro-p2.json` | yes |
| Section 2.3, "Does the signal guide better than no signal?" | Release against its blind version, executions per run | `benchmark-repro-p4.json` | yes |
| Section 2.3 | 40 one-minute runs, Spearman 0.91; full-trace-only build keeps nothing | `pilot-all-readelf.json` | yes |
| Section 2.3 | No variant differs once executions are accounted for (p 0.28 to 0.96) | `pilot-all-readelf-stats.json`, `docs/reproduction-scorecard.md` | no, recorded only |
| Section 2.3, "Repeatable, but coarse" | Identical feedback for 125/22/32 seeds; 52/2/5 distinct bitmaps | `docs/benchmark-preflight-20261121.md` (P3 table), screenshots in `runs-20261121/console` | no, recorded only |
| Table 1, Section 2.3 | What the release computes: 64-call window, no theta search, names only, masked whole-trace hash; 59 of 125 seeds under 64 calls | `docs/ablation-switches.md`, `docs/reproduction-scorecard.md`, `runs-20261119/ablation-source/` | no, from code reading and probes |
| Section 2.3 | Paper's Table 2 values used for comparison | `benchmark-repro-p1.json` (`paper_table2`) | printed |

## What is not here, and why

**Raw run data.** The fuzzing queues, executed-input samples, coverage replays, fuzzer statistics and logs (5.7 GB, 237,934 files)
stayed inside the isolated virtual machine used for the experiments. The study's safety rules allowed no shared folders, clipboard
or network transfer out of that machine, so the console was the only way out: every number in `results/reports/data/` was
transcribed from a console screenshot, and those screenshots are included here. The raw data is frozen in a VM snapshot and listed
in an in-guest manifest, `results/archive-20261122/MANIFEST.sha256`, whose SHA-256 is

```
6de93f01e2d66794659766447b638fa6354cb199c709f04894c67777a0808e54
```

Anyone given the snapshot can therefore check that it is unchanged. `docs/data-inventory-20261122.md` describes the archive.

**Third-party material.** The paper, the authors' artifact (virtual machine image, DOI 10.5281/zenodo.15209966), the SPFuzz source
(https://github.com/Nova-xiao/SPFuzz) and AFL++ are not redistributed; obtain them from their sources. The one exception is the
SPFuzz++ header in `environment/guest/runs-20261119/ablation-source/`, included to document the feedback switches; see the
`NOTICE` file there.

**Course and planning notes.** Some internal planning documents are omitted; a few docs still mention them by name.

## Docs written during the study

The files in `docs/` were written while the experiments ran, before the report. Where their interpretation differs from the report,
the report is the later, corrected reading. For example, `docs/benchmark-reproduction.md` reads the readelf arcs-per-execution
figures (3.8 vs 2.5) as showing SPFuzz++ "not worse per execution"; the report explains why that ratio cannot show this. The
measured numbers are the same in both.

## Verify the screenshots

```
cd environment/guest/runs-20261121/console && sha256sum -c ../console-SHA256SUMS
cd ../../runs-20261122/console && sha256sum -c ../console-SHA256SUMS
```

## Conventions

Claims in `docs/` are labelled as published (from the paper), reproduced, new measurement, hypothesis or inference, and stages as
VERIFIED, PREPARED BUT UNTESTED, BLOCKED or NOT STARTED. Failed runs are kept, not overwritten. Coverage is always independent
`gcov` branch-arc coverage, never a fuzzer's own bitmap count.

## Licence

Code (`scripts/`, `tests/`, `recompute.py`): MIT, see `LICENSE`. Data, screenshots and documentation: CC BY 4.0, see
`LICENSE-data`. Third-party files keep their own licences (see `environment/guest/runs-20261119/ablation-source/NOTICE`).
