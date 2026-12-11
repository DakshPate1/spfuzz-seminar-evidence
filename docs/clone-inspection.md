# User-supplied clone inspection — 2026-11-18

VERIFIED: `../SPFuzz`, origin `git@github.com:Nova-xiao/SPFuzz.git`, clean worktree,
commit `6a09a103ec856663e26940ea5fd0ed85fb8487b5`. No upstream modifications or
builds performed. This removes the GitHub acquisition/SHA blocker, not the VM
artifact or runtime blockers. It does not establish equality to archived code.

Static inspection confirms readelf, gzip and cert-basic binaries are x86-64 ELF
and dynamically linked. Their seed archives contain respectively 125, 22 and 32
file entries, totaling 37,896,355, 1,467,302 and 48,085 uncompressed bytes. These
are archive counts, not validated usable seed counts. Hashes and ELF dependency
entries are recorded in configs/benchmarks.yaml. No binary or seed was executed.
These directories contain binary and input ZIP only; exact matching coverage
source builds remain unresolved.

docs/docs.md is now readable. It recommends kernel 4.15 and says 5.4 has worked;
the actual supplied VM kernel remains unknown. It states that target binary naming
must match NoDrop configuration (normally `toTest`). It describes LSHashing as
abandoned. SPFuzz/forkserver.h defines GRAMS_N=128; SPFuzz++/include/forkserver-sys.h
defines 256 and its inspected `_parse` formats event names without parameters.
Automatic theta selection and parameter pruning were not found in the focused
search; a complete search and VM-source comparison are still needed before
implementing publication-faithful A/B variants.

NoDrop/scripts/getmusl.sh downloads with certificate verification disabled and
performs build/deletion operations. It was read, not run. A bundled musl-1.2.3
archive exists; review identity/integrity before using it in a guest rather than
blindly following the downloader. No host settings were changed.

Laptop assessment: appropriate in principle for sequential reduced experiments,
subject to an operational hypervisor and measured guest compatibility. Roughly
5.7 GiB RAM remained available at this check; a 4 GiB VM leaves limited headroom.
Disk remains roughly 352 GiB free, but archive/snapshot requirements are unknown.
No claim of firmware virtualization enablement or VirtualBox driver compatibility
can be made from this sandbox.

Suggested manageable budget after baseline validation: two targets, six unique
A/B conditions, three replicates, 30 minutes each = 18 fuzzer CPU-hours, excluding
preprocessing/replay. First do a smaller 15-minute pilot with original, one window
variant and parameter-free mode: 2 × 3 × 3 × 0.25 = 4.5 CPU-hours. Neither budget
is approved or scheduled by this note.
