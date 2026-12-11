# Benchmark inventory and provisional selection

`configs/benchmarks.yaml` records all 29 directory names observed in the official
[benchmark tree](https://github.com/Nova-xiao/SPFuzz/tree/main/benchmarks).
All version, architecture, dependency, seed-count, licensing and cost fields are
explicitly null until artifact inspection. Directory presence does not verify a
runnable benchmark. No target execution is approved by the inventory.

| Candidate | Presence evidence | Scientific role | Invocation proposal | Blocking checks |
|---|---|---|---|---|
| readelf | GitHub readelf binary + inputs.zip | Small initial file parser, coverage feasible in principle | `toTest -a @@` | Version, ELF architecture, dependencies, seeds, source/license, actual argv |
| gzip | GitHub gzip binary + inputs.zip | Computation-heavy contrast; avoid mutating source input files | `toTest -dc @@` for decompression, contingent on corpus format | Corpus compression format, supported options, output handling, exact source/version/license |
| cert-basic | Top-level directory only | Parameter-selection sensitivity | Unknown; do not guess | Entire directory contents, program provenance and invocation |
| pdftotext | Top-level directory only | Alternative local PDF parsing workload | Pending | Input/output argv, source, deps, license and run cost |
| lua | Top-level directory only | Alternative parameter-sensitive workload | Pending | Version, execution semantics, seeds, license and restrictions |

[readelf files](https://github.com/Nova-xiao/SPFuzz/tree/main/benchmarks/readelf),
[gzip files](https://github.com/Nova-xiao/SPFuzz/tree/main/benchmarks/gzip).

Provisional order: readelf engineering smoke, then gzip, then cert-basic if its
contents and permitted use are established. Prefer cert-basic for B only after
the parameter-selection mechanism is validated. PDF parsing is a fallback when
the needed cert-basic source or license cannot be established. These choices
are scientifically motivated candidates, not confirmed experiment-ready targets.

Do not begin with CUDA tools or commercial binaries. Exclude nginx/network
workflows initially. The SPEC `_r` targets, including perlbench_r, need license
verification despite being packaged. Source availability in a paper does not
establish redistribution rights for a bundled archive.

In the isolated guest, inspect `file`, ELF program headers/dynamic dependencies,
safe version output, zip member lists and licenses before executing. Count and
hash extracted seeds, reject escaping archive members, establish a valid sample
input and expected output, and note nonzero exit behavior. Identify an exact
source archive before promising independent coverage. The appendix says source
zips are included for open-source targets; the inspected readelf/gzip GitHub
directories only list binary and inputs.zip. Check the VM rather than assuming
that its source bundles match GitHub.

Characterize I/O versus computation empirically using trace activity, runtime
and coverage changes per input. gzip is not assumed to be syscall-free. Cost
estimates remain unknown until bounded seed executions in the guest.
