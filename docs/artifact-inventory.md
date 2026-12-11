# Official artifact inventory — BLOCKED

Update: local user-supplied parts and VDI are now VERIFIED for internal integrity,
and selected guest contents were inspected offline. See artifact-inspection.md.
The blocked items below describe the initial remote-record access; authoritative
checksums, record version and license remain unresolved.

Authoritative record: https://doi.org/10.5281/zenodo.15209966.
The appendix describes a VDI containing source, binaries and benchmark data.
This description does not establish a downloadable filename, compression format,
size, version, checksum or license.

| Required fact | Observed status |
|---|---|
| Exact available archive / VDI filenames | BLOCKED: record and API inaccessible |
| Archive format / multipart extraction | BLOCKED: cannot infer from VDI description |
| Download and expanded sizes | BLOCKED |
| Published checksums | BLOCKED |
| Record version and license | BLOCKED |
| Actual contents and ~/example.sh | NOT STARTED: no disk acquired |
| Original VM source revision vs GitHub | BLOCKED |

Shell acquisition failed with temporary DNS resolution errors on 2026-11-18;
the web reader also failed DOI, record and API access. Diagnostics are in
artifacts/manifests/acquisition-*.json. This does not establish that the artifact
has been removed or is inaccessible to the user on another machine.

Next retrieval is metadata only: `scripts/setup/acquire.py`. Inspect the successful
Zenodo JSON's file keys, sizes, checksums, links, metadata.version and license
before requesting approval for specific payloads. Download every required part
of any split archive, not a guessed single VDI filename. Do not use an unofficial
mirror. If metadata remains inaccessible, use the official record from a permitted
browser or contact the authors; do not substitute the paper's other DOI silently.

Disk initially available: 378,922,250,240 bytes in the workspace. No substantial
download was attempted or approved; VM disk/extraction/snapshot budget is unknown.
Acquisition script maximum accepted payload total is 88 MiB for PDFs, metadata
and source archive, with a disk reserve check per file. It never fetches VM data.

The repository contains Tables-Figures-in-the-paper/Figure4 and Table7.PNG through
Table12.PNG as web-visible entries. These are published supplemental materials,
not our measured data. docs/ exists but its contents were web-inaccessible.
[Supplement directory](https://github.com/Nova-xiao/SPFuzz/tree/main/Tables-Figures-in-the-paper).
