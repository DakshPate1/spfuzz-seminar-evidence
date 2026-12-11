# Paper methodology and reading record

Read the user-supplied prepublication locally (`sources/paper/user-prepublication.txt`),
and inspected the official proceedings PDF through the web reader. These are
distinct source identities. Research details below follow the supplied text;
consult the proceedings sections before asserting an exact numerical comparison.

## Mechanism and original protocol

Section 3 motivates a lightweight feedback proxy but recognizes ambiguity and
parameter nondeterminism. Section 4 describes hashed windows over events. Section
4.1 combines theta, twice theta and full-trace pattern sets. Theta starts at 2 and
doubles until different seed behaviors are distinct while repeated identical
behaviors agree. Section 4.2 prunes complex parameters iteratively with a 5%
deviation criterion; size ranks first and syscall parameter count breaks ties.
Do not implement this prose as a substitute for the original code: stopping,
ties, seed equivalence and trace-boundary details need verification.

Section 5 connects syscall tracing to AFL feedback and queue scoring. The paper
reports AFL 2.57b and AFL++ 4.10c bases. NoDrop supports collection through kernel
buffers; buffer integrity must be verified, not inferred from the component name.

The supplied paper reports four Ubuntu 20.04 x86-64 servers, eight Xeon Gold
5218R cores and 8 GB RAM each, four parallel instances per target, 24 hours,
ten repetitions. Coverage is measured by replay on gcov builds. That is not the
artifact's 2-vCPU Ubuntu 18.04 demonstration environment.

Section 6.6 repeats each initial input eight times. We will preserve raw bitmaps,
report unchanged bytes over all bytes and over active bytes, and separately test
distinguishability. These two denominators must not be silently interchanged.
Section 6.7 evaluates window lengths and parameter policies; Figure 3 normalizes
independent branch coverage to combined SPC. Table 3's paths are SPC findings,
not distinct control-flow paths. Section 7 discusses workloads without informative
syscalls, libraries, collisions and special syscalls. Those are published/design
issues until our experiments establish their effect.

## Proceedings-specific verification note

The proceedings still mentions timing starting with LLM prompting in Section 6.7,
although Section 4.1 describes dynamic seed-based search. This is an unresolved
methodological ambiguity; request the actual preprocessing workflow rather than
inventing an LLM dependency. It also reports automatic-parameter stability and
the weakness of parameter-free cert-basic feedback. These are published claims,
not our findings. [Proceedings paper](https://www.usenix.org/system/files/usenixsecurity25-xiao-jifan.pdf).

## Claim labels

**Published:** authors' claims and original tables. **Reproduced:** same protocol
independently verified. **New measurement:** our reduced pilot or different
environment. **Hypothesis:** a proposed explanation. **Inference:** follows from
design/source inspection, without a target experiment. Presently nothing is
classified as a reproduced experimental result.
