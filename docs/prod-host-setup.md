# Production Host Setup Recommendations

Firecracker relies on KVM and on the processor virtualization features for
workload isolation. A [Nitro Sandbox](nitro-sandboxes/README.md) is isolated by
the AWS Nitro System instead, so the KVM-specific items below do not apply to
it. Firecracker still processes guest-controlled input for a sandbox, so the
jailer, seccomp, resource-limit and patching recommendations still do. The host
and guest kernels and host microcode must be regularly patched in accordance
with your distribution's security advisories such as
[ALAS](https://alas.aws.amazon.com/alas2023.html) for Amazon Linux.

Security guarantees and defense in depth can only be upheld, if the following
list of recommendations are implemented in production.

## Firecracker Configuration

### Seccomp

Firecracker uses
[seccomp](https://www.kernel.org/doc/Documentation/prctl/seccomp_filter.txt)
filters to limit the system calls allowed by the host OS to the required
minimum.

By default, Firecracker uses the most restrictive filters, which is the
recommended option for production usage.

Production usage of the `--seccomp-filter` or `--no-seccomp` parameters is not
recommended.

### 8250 Serial Device

Firecracker implements the 8250 serial device, which is visible from the guest
side and is tied to the Firecracker/non-daemonized jailer process stdout.
Without proper handling, because the guest has access to the serial device. This
can lead to unbound memory or storage usage on the host side. Users are
responsible for handling the memory and storage usage of the Firecracker process
stdout. We recommend using the rate limiter for the serial data transfer that
Firecracker offers or any upper-bounded forms of storage, such as fixed-size or
ring buffers, using programs like `journald` or `logrotate`, or redirecting to
`/dev/null` or a named pipe. Furthermore, we do not recommend that users enable
the serial device in production. To disable it in the guest kernel, use the
`8250.nr_uarts=0` boot argument when configuring the boot source. Please be
aware that the device can be reactivated from within the guest even if it was
disabled at boot.

If Firecracker's `stdout` buffer is non-blocking and full (assuming it has a
bounded size), any subsequent writes will fail, resulting in data loss, until
the buffer is freed.

### Log files

Firecracker outputs logging data into a named pipe, socket, or file using the
path specified in the `log_path` field of logger configuration. Firecracker can
generate log data as a result of guest operations and therefore the guest can
influence the volume of data written in the logs. Users are responsible for
consuming and storing this data safely. We suggest using any upper-bounded forms
of storage, such as fixed-size or ring buffers, programs like `journald` or
`logrotate`, or redirecting to a named pipe.

### Logging and performance

We recommend adding `quiet loglevel=1` to the host kernel command line to limit
the number of messages written to the serial console. This is because some host
configurations can have an effect on Firecracker's performance as the process
will generate host kernel logs during normal operations.

The most recent example of this was the addition of `console=ttyAMA0` host
kernel command line argument on one of our testing setups. This enabled console
logging, which degraded the snapshot restore time from 3ms to 8.5ms on
`aarch64`. In this case, creating the tap device for snapshot restore generated
host kernel logs, which were very slow to write.

### Logging and signal handlers

Firecracker installs custom signal handlers for some of the POSIX signals, such
as SIGSEGV, SIGSYS, etc.

The custom signal handlers used by Firecracker are not async-signal-safe, since
they write logs and flush the metrics, which use locks for synchronization.
While very unlikely, it is possible that the handler will intercept a signal on
a thread which is already holding a lock to the log or metrics buffer. This can
result in a deadlock, where the specific Firecracker thread becomes
unresponsive.

While there is no security impact caused by the deadlock, we recommend that
customers have an overwatcher process on the host, that periodically looks for
Firecracker processes that are unresponsive, and kills them, by SIGKILL.

### Snapshot files

Firecracker trusts snapshot files as much as it trusts the host and the API
client: it performs only basic sanity checks on them and does not defend against
crafted files. Treat snapshots as privileged input: only restore snapshots your
own infrastructure produced, protect their integrity and confidentiality in
transit and at rest, and keep each jail limited to the resources of its own
microVM so that a path inside a snapshot cannot name anything else. See
[Snapshot files management](snapshotting/snapshot-support.md#snapshot-files-management).

## Jailer Configuration

For assuring secure isolation in production deployments, Firecracker should be
started using the `jailer` binary that's part of each Firecracker release, or
executed under process constraints equal or more restrictive than those in the
jailer. For more about Firecracker sandboxing please see
[Firecracker design](design.md)

The Jailer process applies
[cgroup](https://www.kernel.org/doc/Documentation/cgroup-v1/cgroups.txt),
namespace isolation and drops privileges of the Firecracker process.

To set up the jailer correctly, you'll need to:

- Ensure that all paths provided to the jailer (`--exec-file`,
  `--chroot-base-dir`, `--netns`) and their parent directories are not writable
  by unprivileged users. The jailer treats all its inputs as trusted; it is the
  operator's responsibility to ensure that these paths cannot be tampered with
  by other local users.
- Create a dedicated non-privileged POSIX user and group to run Firecracker
  under. Use the created POSIX user and group IDs in Jailer's `--uid <uid>` and
  `--gid <gid>` flags, respectively. This will run the Firecracker as the
  created non-privileged user and group. All file system resources used for
  Firecracker should be owned by this user and group. Apply least privilege to
  the resource files owned by this user and group to prevent other accounts from
  unauthorized file access. When running multiple Firecracker instances it is
  recommended that each runs with its unique `uid` and `gid` to provide an extra
  layer of security for their individually owned resources in the unlikely case
  where any one of the jails is broken out of.
- We recommend giving every microVM its own network namespace and passing it to
  the jailer with `--netns`: it limits what the Firecracker process can reach on
  the host network and keeps each microVM's TAP device, routes and firewall
  rules separate; see [network-setup](network-setup.md),
  [Network Connectivity for Clones](snapshotting/network-for-clones.md) and
  [Filtering Guest Egress Network Traffic](#filtering-guest-egress-network-traffic).

Firecracker's customers are strongly advised to use the provided
`resource-limits` and `cgroup` functionalities encapsulated within jailer, in
order to control Firecracker's resource consumption in a way that makes the most
sense to their specific workload. While aiming to provide as much control as
possible, we cannot enforce aggressive default constraints resources such as
memory or CPU because these are highly dependent on the workload type and
usecase.

Here are some recommendations on how to limit the process's resources:

### Disk

- `cgroup` provides a
  [Block IO Controller](https://www.kernel.org/doc/Documentation/cgroup-v1/blkio-controller.txt)
  which allows users to control I/O operations through the following files:

  - `blkio.throttle.io_serviced` - bounds the number of I/Os issued to disk
  - `blkio.throttle.io_service_bytes` - sets a limit on the number of bytes
    transferred to/from the disk

- Jailer's `resource-limit` provides control on the disk usage through:

  - `fsize` - limits the size in bytes for files created by the process
  - `no-file` - specifies a value greater than the maximum file descriptor
    number that can be opened by the process. If not specified, it defaults to
    4096\.

### Memory

- `cgroup` provides a
  [Memory Resource Controller](https://www.kernel.org/doc/Documentation/cgroup-v1/memory.txt)
  to allow setting upper limits to memory usage:
  - `memory.limit_in_bytes` - bounds the memory usage
  - `memory.memsw.limit_in_bytes` - limits the memory+swap usage
  - `memory.soft_limit_in_bytes` - enables flexible sharing of memory. Under
    normal circumstances, control groups are allowed to use as much of the
    memory as needed, constrained only by their hard limits set with the
    `memory.limit_in_bytes` parameter. However, when the system detects memory
    contention or low memory, control groups are forced to restrict their
    consumption to their soft limits.

### vCPU

- `cgroup`’s
  [CPU Controller](https://www.kernel.org/doc/Documentation/cgroup-v1/cpuacct.txt)
  can guarantee a minimum number of CPU shares when a system is busy and
  provides CPU bandwidth control through:
  - `cpu.shares` - limits the amount of CPU that each group it is expected to
    get. The percentage of CPU assigned is the value of shares divided by the
    sum of all shares in all `cgroups` in the same level
  - `cpu.cfs_period_us` - bounds the duration in us of each scheduler period,
    for bandwidth decisions. This defaults to 100ms
  - `cpu.cfs_quota_us` - sets the maximum time in microseconds during each
    `cfs_period_us` for which the current group will be allowed to run
  - `cpuacct.usage_percpu` - limits the CPU time, in ns, consumed by the process
    in the group, separated by CPU

### NUMA placement

Firecracker does not expose a NUMA topology to a KVM microVM: the guest always
sees a single node, and there is no API to choose which host node backs a
microVM. vCPUs are ordinary host threads and guest memory is ordinary host
memory, so on a multi-socket host the scheduler is free to run a vCPU on one
node while the memory it touches was faulted in on another. The result is higher
and less predictable memory latency, and noisy neighbours across the socket
interconnect. A [Nitro Sandbox](nitro-sandboxes/README.md) is different: its
`numa_nodes` configuration places vCPUs and memory on chosen parent nodes
without pinning the Firecracker process; see
[NUMA placement](nitro-sandboxes/features.md#numa-placement).

We recommend keeping each KVM microVM on a single node. Any mechanism that
constrains both the CPUs and the memory nodes of the Firecracker process works,
for example `numactl --cpunodebind=0 --membind=0`, or the `cpuset` cgroup, which
the jailer can set up before Firecracker starts (see the
[jailer example](jailer.md#example-run-and-notes)):

```bash
--cgroup cpuset.mems=0 --cgroup cpuset.cpus=$(cat /sys/devices/system/node/node0/cpulist)
```

Whichever mechanism you use, the memory node restriction also selects the node
whose huge page pool backs a microVM that uses [huge pages](hugepages.md), so
reserve huge pages per node (`/sys/devices/system/node/node<N>/hugepages/`)
rather than only globally. The same applies when restoring a snapshot: guest
memory is faulted in on the nodes allowed for the process that populates it,
which is Firecracker for a file-backed restore and the UFFD handler for a UFFD
restore, so give that process the placement the memory should end up with.

Additional details of Jailer features can be found in the
[Jailer documentation](jailer.md).

## Host Security Configuration

### Nested virtualization

On x86_64, Firecracker hides VMX (Intel) and SVM (AMD) from the guest CPUID by
default, so guests do not see nested virtualization even when the host's KVM has
it enabled. A custom CPU template can set them again, which we recommend
against; see
[CPUID pre-normalization](cpu_templates/cpuid-normalization.md#cpuid-pre-normalization).

We recommend disabling nested virtualization on the host as well, to reduce the
attack surface: load KVM with `kvm_intel.nested=0` or `kvm_amd.nested=0`, and do
not boot arm64 hosts with `kvm-arm.mode=nested`. Firecracker's CI runs with
nested virtualization disabled on its hosts, so it does not test nested guests.

Running Firecracker itself inside a virtual machine is the opposite case: it
then relies on the nested virtualization of the hypervisor underneath, a setup
Firecracker is not well tested with. For production workloads we recommend
bare-metal hosts, or running the guest as a
[Nitro Sandbox](nitro-sandboxes/README.md), which does not need KVM.

### VFIO device passthrough

Passing a host device through to a guest gives the guest direct control over the
device. Follow the [security recommendations](device-passthrough.md#security)
and the [jailer setup](device-passthrough.md#using-with-the-jailer) for
passthrough devices.

### Constrain CPU overhead caused by kvm-pit kernel threads

The current implementation results in host CPU usage increase on x86 CPUs when a
guest injects timer interrupts with the help of kvm-pit kernel thread. kvm-pit
kthread is by default part of the root cgroup.

To mitigate the CPU overhead we recommend two system level configurations.

1. Use an external agent to move the `kvm-pit/<pid of firecracker>` kernel
   thread in the microVM’s cgroup (e.g., created by the Jailer). This cannot be
   done by Firecracker since the thread is created by the Linux kernel after
   guest start, at which point Firecracker is de-privileged.
1. Configure the kvm limit to a lower value. This is a system-wide configuration
   available to users without Firecracker or Jailer changes. However, the same
   limit applies to APIC timer events, and users will need to test their
   workloads in order to apply this mitigation.

To modify the kvm limit for interrupts that can be injected in a second.

1. `sudo modprobe -r (kvm_intel|kvm_amd) kvm`
1. `sudo modprobe kvm min_timer_period_us={new_value}`
1. `sudo modprobe (kvm_intel|kvm_amd)`

To have this change persistent across boots we can append the option to
`/etc/modprobe.d/kvm.conf`:

`echo "options kvm min_timer_period_us=" >> /etc/modprobe.d/kvm.conf`

### Mitigating Network flooding issues

Network can be flooded by creating connections and sending/receiving a
significant amount of requests. This issue can be mitigated either by
configuring rate limiters for the network interface as explained within
[Network Interface documentation](api_requests/patch-network-interface.md), or
by using one of the tools presented below:

- `tc qdisc` - manipulate traffic control settings by configuring filters.

When traffic enters a classful qdisc, the filters are consulted and the packet
is enqueued into one of the classes within. Besides containing other qdiscs,
most classful qdiscs perform rate control.

- `netnamespace` and `iptables`
  - `--pid-owner` - can be used to match packets based on the PID that was
    responsible for them
  - `connlimit` - restricts the number of connections for a destination IP
    address/from a source IP address, as well as limit the bandwidth

### Filtering Guest Egress Network Traffic

As stated in Firecracker's [threat model](./design.md#threat-containment),
Firecracker does not perform any network traffic filtering. Packets are
forwarded directly from the guest's virtual network interface to the TAP device.
Firewall rules should therefore be implemented on the host to ensure that a
malicious VM cannot access restricted addresses.

`nft` or `iptables-nft` can be used to implement packet filtering rules. One
commonly used rule is to drop packets from VMs with the host's IMDS store as the
destination. Using the same rule tables and chains as the
[network setup guide](./network-setup.md#on-the-host):

#### `nft`

```
sudo nft add rule firecracker filter iifname "tap*" ip daddr 169.254.169.254 counter drop
```

#### `iptables-nft`

```
sudo iptables-nft -I FORWARD -i tap+ -d 169.254.169.254 -j DROP
```

This will drop all IPv4 packets originating from any TAP device with IMDS as the
destination.

### Mitigating Noisy-Neighbour Storage Device Contention

Data written to storage devices is managed in Linux with a page cache. Updates
to these pages are written through to their mapped storage devices
asynchronously at the host operating system's discretion. As a result, high
storage output can result in this cache being filled quickly resulting in a
backlog which can slow down I/O of other guests on the host.

To protect the resource access of the guests, make sure to tune each Firecracker
process via the following tools:

- [Jailer](jailer.md): A wrapper environment designed to contain Firecracker and
  strictly control what the process and its guest has access to. Take note of
  the [jailer operations guide](jailer.md#jailer-operation), paying particular
  note to the `--resource-limit` parameter.
- Rate limiting: Rate limiting functionality is supported for both networking
  and storage devices and is configured by the operator of the environment that
  launches the Firecracker process and its associated guest. See the
  [block device documentation](api_requests/patch-block.md) for examples of
  calling the API to configure rate limiting.

### Disabling swapping to disk or enabling secure swap

Memory pressure on a host can cause memory to be written to drive storage when
swapping is enabled. Disabling swap mitigates data remanence issues related to
having guest memory contents on microVM storage devices.

Verify that swap is disabled by running:

```bash
grep -q "/dev" /proc/swaps && \
echo "swap partitions present (Recommendation: no swap)" \
|| echo "no swap partitions (OK)"
```

### Mitigating hardware vulnerabilities

> [!CAUTION]
>
> Firecracker is not able to mitigate host's hardware vulnerabilities. Adequate
> mitigations need to be put in place when configuring the host.

> [!CAUTION]
>
> Firecracker is designed to provide isolation boundaries between microVMs
> running in different Firecracker processes. It is strongly recommended that
> each Firecracker process corresponds to a workload of a single tenant.

> [!CAUTION]
>
> For security and stability reasons it is highly recommended to load updated
> microcode as soon as possible. Aside from keeping the system firmware
> up-to-date, when the kernel is used to load updated microcode of the CPU this
> should be done as early as possible in the boot process.

#### Side channel attacks

For the purposes of this document we assume a workload that involves arbitrary
code execution in a multi-tenant context where each Firecracker process
corresponds to a single tenant.

Specific mitigations for side channel issues are constantly evolving as
researchers find additional issues on a regular basis. Firecracker itself has no
control over many lower-level software and hardware behaviors and capabilities
and is not able to mitigate all these issues. Thus, it is strongly recommended
that users follow the very latest
[Linux kernel documentation on hardware vulnerabilities](https://docs.kernel.org/admin-guide/hw-vuln/index.html)
as well as hardware/processor-specific recommendations and firmware updates (see
[vendor-specific recommendations](#vendor-specific-recommendations) below) when
configuring mitigations against side channel attacks including "Spectre" and
"Meltdown" attacks.

However, some generic recommendations are also provided in what follows.

##### Disable SMT

Simultaneous Multi-Threading (SMT) is frequently a precondition for speculation
issues utilized in side channel attacks such as Spectre variants, MDS, and
others, where one tenant could leak information to another tenant or the host.
As such, our recommendation is to disable SMT in production scenarios that
require tenant separation.

##### Disable Kernel Samepage Merging

Users should disable
[Kernel Samepage Merging](https://www.kernel.org/doc/html/latest/admin-guide/mm/ksm.html)
to mitigate [side channel issues](https://eprint.iacr.org/2013/448.pdf) that
rely on page deduplication for revealing what memory pages are accessed by
another process.

##### Use memory with Rowhammer mitigation support

Rowhammer is a memory side-channel issue that can lead to unauthorized cross-
process memory changes.

Using DDR4 memory that supports Target Row Refresh (TRR) with error-correcting
code (ECC) is recommended. Use of pseudo target row refresh (pTRR) for systems
with pTRR-compliant DDR3 memory can help mitigate the issue, but it also incurs
a performance penalty.

##### Vendor-specific recommendations

For vendor-specific recommendations, please consult the resources below:

- Intel:
  [Software Security Guidance](https://www.intel.com/content/www/us/en/developer/topic-technology/software-security-guidance/overview.html)
- AMD:
  [AMD Product Security](https://www.amd.com/en/resources/product-security.html)
- ARM:
  [Speculative Processor Vulnerability](https://developer.arm.com/support/arm-security-updates/speculative-processor-vulnerability)

##### [ARM only] VM Physical counter behaviour

On ARM, Firecracker tries to reset the `CNTPCT` physical counter on VM boot.
This is done in order to prevent VM from reading host physical counter value.
Firecracker will only try to reset the counter if the host KVM contains
`KVM_CAP_COUNTER_OFFSET` capability. This capability is only present in kernels
containing
[this](https://lore.kernel.org/all/20230330174800.2677007-1-maz@kernel.org/)
patch series (starting from 6.4 and newer). For older kernels the counter value
will be passed through from the host.

##### Verification

[spectre-meltdown-checker script](https://github.com/speed47/spectre-meltdown-checker)
can be used to assess host's resilience against several transient execution CVEs
and receive guidance on how to mitigate them.

The script is used in integration tests by the Firecracker team. It can be
downloaded and executed like:

```bash
# Read https://meltdown.ovh before running it.
wget -O - https://meltdown.ovh | bash
```

### Linux 6.1 boot time regressions

Linux 6.1 introduced some regressions in the time it takes to boot a VM, for the
x86_64 architecture. They can be mitigated depending on the CPU and the version
of cgroups in use.

#### Explanation

The regression happens in the `KVM_CREATE_VM` ioctl and there are two factors
that cause the issue:

1. In the implementation of the mitigation for the iTLB multihit vulnerability,
   KVM creates a worker thread called `kvm-nx-lpage-recovery`. This thread is
   responsible for recovering huge pages split when the mitigation kicks-in. In
   the process of creating this thread, KVM calls `cgroup_attach_task_all()` to
   move it to the same cgroup used by the hypervisor thread
1. In kernel v4.4, upstream converted a cgroup per process read-write semaphore
   into a per-cpu read-write semaphore to allow to perform operations across
   multiple processes
   ([commit](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?&id=1ed1328792ff46e4bb86a3d7f7be2971f4549f6c)).
   It was found that this conversion introduced high latency for write paths,
   which mainly includes moving tasks between cgroups. This was fixed in kernel
   v4.9 by
   [commit](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?&id=3942a9bd7b5842a924e99ee6ec1350b8006c94ec)
   which chose to favor writers over readers since moving tasks between cgroups
   is a common operation for Android. However, In kernel 6.0, upstream decided
   to revert back again and favor readers over writers re-introducing the
   original behavior of the rw semaphore
   ([commit](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/commit/?&id=6a010a49b63ac8465851a79185d8deff966f8e1a)).
   At the same time, this commit provided an option called favordynmods to favor
   writers over readers.
1. Since the `kvm-nx-lpage-recovery` thread creation and its cgroup change is
   done in the `KVM_CREATE_VM` call, the high latency we observe in 6.1 is due
   to the upstream decision to favor readers over writers for this per-cpu rw
   semaphore. While the 4.14 and 5.10 kernels favor writers over readers.

The first step is to check if the host is vulnerable to iTLB multihit. Look at
the value of `cat /sys/devices/system/cpu/vulnerabilities/itlb_multihit`. If it
does says `Not affected`, the host is not vulnerable and you can apply
mitigation 2, and optionally 1 for best results. Otherwise it is vulnerable and
you can only apply mitigation 1.

#### Mitigation 1: `favordynmods`

The mitigation in this case is to enable `favordynmods` in cgroupsv1 or
cgroupsv2. This changes the behavior of all cgroups in the host, and makes it
closer to the performance of Linux 5.10 and 4.14.

For cgroupsv2, run this command:

```sh
sudo mount -o remount,favordynmods /sys/fs/cgroup
```

For cgroupsv1, remounting with `favordynmods` is not supported, so it has to be
done at boot time, through a kernel command line option. Add
`cgroup_favordynmods=true` to your kernel command line in GRUB. Refer to your
distribution's documentation for where to make this change[^1]

#### Mitigation 2: `kvm.nx_huge_pages=never`

This mitigation is preferred to the previous one as it is less invasive (it
doesn't affect other cgroups), but it can also be combined with the cgroups
mitigation.

```sh
KVM_VENDOR_MOD=$(lsmod |grep -P "^kvm_(amd|intel)" | awk '{print $1}')
sudo modprobe -r $KVM_VENDOR_MOD kvm
sudo modprobe kvm nx_huge_pages=never
sudo modprobe $KVM_VENDOR_MOD
```

To validate that the change took effect, the file
`/sys/module/kvm/parameters/nx_huge_pages` should say `never`.

[^1]: Look for `GRUB_CMDLINE_LINUX` in file `/etc/default/grub` in RPM-based
    systems, and
    [this doc for Ubuntu](https://wiki.ubuntu.com/Kernel/KernelBootParameters).
