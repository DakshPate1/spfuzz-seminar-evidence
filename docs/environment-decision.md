# Environment decision

**Decision: PREPARED BUT UNTESTED** — use the original artifact in an isolated
VirtualBox VM on a workstation with actual hypervisor access. The current session
can perform source review and offline tests, but cannot host the research runtime.

Use 2 vCPUs and 4096 MB RAM, Ubuntu 18.04 and the supplied VDI as the initial
artifact baseline. Preserve its kernel. The appendix explicitly excludes Docker
for this NoDrop release and requires the VM's software environment. This is
separate from the paper's Ubuntu 20.04 server experiments.
[Artifact appendix](https://www.usenix.org/system/files/usenixsecurity25-appendix-xiao-jifan.pdf).

The [NoDrop README](https://github.com/Nova-xiao/SPFuzz/tree/main/NoDrop)
names Linux 4.15.0-171 as tested. That is a lead, not a measurement of the VDI's
kernel. Its statement about privilege must not be read as permission to load a
kernel module without guest privilege and review.

Disk capacity appears adequate for a small study; an archive's unknown size
prevents approving acquisition or estimating extraction space. Available host
RAM is tight for a 4 GiB VM plus host applications. Close other applications on
the actual host and remeasure; do not start a VM based on total RAM alone.
Reserve at least 2 GiB of host headroom, a planning estimate, and account for swap.

Set clipboard and drag-and-drop disabled, no writable shared folders, no USB or
privileged device passthrough, and NIC disconnected. Transfer reviewed inputs by
read-only media. Temporarily enable NAT only for explicitly needed dependencies,
then disconnect before executing untrusted targets. Never bridge or forward ports.
Keep original VDI read-only; use a working clone or differencing disk and capture
clean and built snapshots. Record UUIDs and hashes. No snapshot exists yet.

On the actual host first check VirtualBox version, driver build for its current
kernel, Secure Boot constraints, and competing KVM/VirtualBox use. Do not disable
security or unload host modules here to resolve conflicts. Another maintained
x86-64 workstation with VirtualBox is the preferred fallback. QEMU/KVM image
conversion is a separately documented deviation if necessary, not a tested
equivalent. No paid cloud instance has been configured.
