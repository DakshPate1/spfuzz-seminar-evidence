# Local artifact and VirtualBox inspection — 2026-11-18

## Verified files and integrity

User supplied `../zenodo artifacts/README.md` and twelve contiguous split ZIP
files, `artifacts_split.zipaa` through `artifacts_split.zipal`. The first eleven
are 209,715,200 bytes each; the final part is 184,504,861 bytes. Combined ZIP size:
2,491,372,061 bytes. Its sole member is `artifacts.vdi`, 5,105,538,560 bytes expanded,
CRC32 `e5a465f1`. Extraction read the complete compressed stream and passed CRC.

All twelve parts and README have local SHA-256 hashes. The extracted VDI hash is:

`00180b8f4fe9718f6085f66216f2654f0c5a0c0773bb17721366e01f7db7a175`

The original VDI is preserved read-only at
`artifacts/downloads/zenodo-15209966/artifacts.vdi`. VirtualBox's standalone disk
utility recognizes its header, dynamic allocation and UUID:
`71a49ec0-09b0-4b2b-8470-9dd2c5035dad`. Virtual capacity is 5,582,618,624 bytes
(5.20 GiB), not the expanded file size. No parent disk is required by the header.

Record: artifacts/manifests/artifact-local.json and artifacts/checksums/artifact-local.sha256.
Authoritative Zenodo checksums, version and license remain unavailable. These
hashes establish local identity, not authenticity against the official record.
The user-supplied README describes a preliminary VM and references OneDrive;
that historical wording is not proof of a different download origin.

## Read-only offline guest inspection

Converted a derived raw disk using the installed VirtualBox disk utility, parsed
GPT with size assertions, and copied its Linux partition into a derived sparse
file. Read it with debugfs in its default read-only mode. No filesystem was
mounted, journal replayed, guest code executed or host kernel setting modified.

Verified from files, not from a booted guest:

- Ubuntu 18.04.6 LTS.
- Installed boot images, modules and headers for 4.15.0-187 and 4.15.0-213.
- GRUB's default entry refers to 4.15.0-213-generic. Runtime `uname -r` remains unverified.
- NoDrop/build/remake.sh contains `rm CMakeCache.txt` and `CC=gcc-8 cmake ..`.
  Review/build in a working copy; the removal is not reliably idempotent if the
  cache is absent. No build has executed.
- Actual example path is `/home/usenix/examples.sh` (plural), unlike the appendix's
  `/home/usenix/example.sh`. Its commands fuzz perlbench_r and invoke afl-cov.
  It has no runtime bound and was not executed; SPEC licensing still requires review.
- All 29 benchmark directory names are present.
- The filesystem reports 2,360,352,768 free bytes in offline metadata. It has the
  `needs_recovery` feature set; do not repair the preserved original. Only boot a
  working copy/snapshot and verify resulting free space and filesystem state there.

`/etc/os-release` could not be read directly by debugfs because it is a symlink;
reading `/usr/lib/os-release` supplied the actual content. The initial read error
does not establish disk corruption. Offline metadata is not a runtime compatibility
test, and pending journal state may affect what a subsequent boot sees.

## Source and coverage inventory

Compared archived files with the clean GitHub clone at
6a09a103ec856663e26940ea5fd0ed85fb8487b5:

- SPFuzz/forkserver.h hashes match exactly.
- SPFuzz++/include/forkserver-sys.h differs in GRAMS_N: 128 in VM, 256 in GitHub.
  The inspected difference is one line. Preserve both identities; do not mix them.
- The inspected VM SPFuzz++ parser formats event names; parameter variables are
  commented out. Automatic theta/parameter selection still needs a complete source
  audit before publication-faithful ablations can be claimed.
- readelf, gzip and cert-basic binaries and their inputs.zip archives all hash-match
  their counterparts in the GitHub clone. None has executed.

| Target | VM source/build ZIP | Expanded ZIP bytes | .gcno / .gcda entries |
|---|---|---:|---:|
| readelf | binutils.zip | 72,408,514 | 38 / 6 |
| gzip | gzip.zip, root gzip-1.12 | 30,267,361 | 77 / 29 |
| cert-basic | certbasic.zip, root libksba-1.6.6 | 23,952,935 | 44 / 25 |

These are archive inventories. Directory names suggest source versions but do not
prove the target binary version. Existing gcda counters must be cleared in a
working coverage tree before independent replay. Their presence does not prove
that coverage collection works. The binutils ZIP lacks a top-level COPYING entry;
inspect source headers and provenance before declaring it a complete build tree.
gzip COPYING contains GPLv3 text; libksba COPYING describes mixed GPL/LGPL terms.
Per-file licensing and dependencies still require review.

Source archive hashes and counts: artifacts/manifests/guest-source-archives.json.
Binary/corpus comparisons: artifacts/manifests/guest-benchmark-comparison.json.
Selected guest files and hashes: artifacts/manifests/guest-offline-files.json.

## VirtualBox status — installed, runtime BLOCKED

Measured packages: virtualbox 7.2.20-1, virtualbox-host-dkms 7.2.20-1,
linux 7.2.9.arch1-1 and matching linux-headers. DKMS reports
`vboxhost/7.2.20_OSE, 7.2.9-arch1-1, x86_64: installed`; vboxdrv.ko.zst exists.
Do not recommend reinstalling based solely on VirtualBox's generic warning.

In this session `/dev/vboxdrv` is absent; VBoxManage warns the driver is not loaded.
Ordinary VM queries fail COM initialization. A workspace-local VBOX_USER_HOME
removes the settings-path ambiguity but exposes `NS_ERROR_SOCKET_FAIL` for IPC.
Consequently no VM was registered, configured, snapshotted or booted here.

kvm and kvm_intel are loaded and enable_virt_at_load is Y. This is a potential
hypervisor conflict, not a demonstrated VM-start failure. No module was loaded
or unloaded and no parameter changed. Preserve original host-safety restrictions.

Next user-side read-only diagnostic, in an ordinary host terminal outside this
sandbox: `VBoxManage list hostinfo`. Its result distinguishes host setup problems
from session access restrictions. Continue only once a working hypervisor is
accessible. Use an isolated 2-vCPU/4096-MB VM with a working disk copy, disconnected
network, no shared clipboard/drag-and-drop/writable shares, and a clean snapshot.

Raw diagnostics: environment/host/virtualbox-check.json,
virtualbox-isolated-config.log, virtualbox-service.log, vdi-info.log and guest-*.log.

## Repeatable archive validation

For a new destination (existing destinations are refused):

```sh
python scripts/setup/inspect_artifact.py '../zenodo artifacts' \
  --output artifacts/downloads/another-inspection --extract
```

Requires roughly 5.11 GB free for the original extracted disk plus a 2 GiB reserve;
does not join the split files into an additional full ZIP. Original inputs remain
unchanged. Do not rerun to an extra destination merely to duplicate a verified disk.
Two new split-reader/safety tests pass; the complete offline suite now has nine tests.

## Offline inspection command record

The derived raw/partition copies were discarded after preserving selected files
and diagnostics (approximately 11 GB of temporary logical storage). To reproduce
those steps, use a fresh destination with sufficient space, the same verified VDI,
and the GPT offsets recorded in environment/host/guest-partitions.json:

```sh
/usr/lib/virtualbox/vbox-img convert \
  --srcfilename artifacts/downloads/zenodo-15209966/artifacts.vdi \
  --dstfilename artifacts/downloads/zenodo-15209966/inspection.raw \
  --srcformat VDI --dstformat RAW
dd if=artifacts/downloads/zenodo-15209966/inspection.raw \
  of=artifacts/downloads/zenodo-15209966/guest-root.ext4 \
  skip=116391936 count=5466209792 iflag=skip_bytes,count_bytes \
  bs=4M conv=sparse,excl status=none
debugfs -R 'cat /usr/lib/os-release' \
  artifacts/downloads/zenodo-15209966/guest-root.ext4
```

Run each command only after its predecessor succeeds. No `debugfs -w`, mounting,
fsck, original-image edits or guest executable invocation is part of inspection.
