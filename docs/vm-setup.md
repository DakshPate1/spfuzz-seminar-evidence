# Host-side VM setup handoff

## Current evidence

User-provided host output at 2026-11-18 13:35:15 UTC confirms /dev/vboxdrv
exists and VirtualBox detects hardware virtualization, nested paging and
unrestricted guests. Host RAM available at that instant: 8079 MB. The earlier
negative capability reports were superseded after the user loaded the driver.

The agent's existing session still cannot see /dev/vboxdrv and cannot communicate
with VirtualBox IPC. A working host does not imply this session can control it.
No additional host module changes or package installation are proposed here.

## Create the isolated VM

From the normal host terminal in the seminar project directory:

```sh
python spfuzz-seminar/scripts/setup/create_vm.py --apply
```

Default mode (or `--dry-run`) only prints the command plan. `--apply` uses the
ordinary user's VirtualBox registry; do not use sudo. It verifies the original
VDI hash, checks at least 6 GiB available RAM and 16 GiB free disk, refuses name
and directory collisions, creates SPFuzz-Seminar under environment/vms, and clones
the original VDI with a new disk identity. The original is never attached as a
writable working disk.

Configuration: 2 CPUs, 4096 MB RAM, BIOS firmware, SATA disk, all eight NIC slots
disabled, clipboard/file transfers and drag-and-drop disabled, USB controllers,
audio, 3D and remote display disabled. No shared folders are created. BIOS is a
prepared choice supported by the image's BIOS boot partition; actual boot remains
untested. No kernel/library upgrade is performed.

Before taking `clean-before-execution`, the script reads machine settings and
refuses unsafe or missing isolation fields. It confirms the snapshot and rechecks
the original disk hash. It leaves the VM powered off. Every command and failure
is saved to environment/host/vm-setup-TIMESTAMP/setup.json. A partial failure is
preserved, never automatically unregistered or deleted. Inspect that log before
retrying; rerunning against the same directory is intentionally refused.

The CLI options were checked against the
[VirtualBox 7.2 command reference](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/vboxmanage.html).
The command plan and settings verifier have two offline tests. Actual VM creation,
snapshot creation and supported output-field names remain PREPARED BUT UNTESTED
until the user-side execution log is available.

## First boot

Only after the setup script reports success:

```sh
VBoxManage startvm SPFuzz-Seminar --type gui
```

This starts only the isolated guest. Log in as `usenix`, password `security`,
using credentials published with the artifact. Inside the guest run:

```sh
uname -r
cat /etc/os-release
gcc-8 --version
```

Send the outputs and the setup log path. Guest build/module operations still
require review and an interactive operator. Do not upgrade the guest or execute
the provided examples.sh: it has no short runtime bound and uses a SPEC target.
Do not grant network access to resolve a boot error. Preserve the exact error.

Expected incremental resources: approximately 5.11 GB for the initial working
clone plus snapshot growth; a 16 GiB free-space check is a planning reserve, not
measured campaign usage. The VM reserves 4 GiB when booted. Setup duration is
unmeasured and depends primarily on two VDI hash reads and one clone operation.
