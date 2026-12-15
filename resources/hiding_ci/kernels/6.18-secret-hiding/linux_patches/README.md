# Linux kernel patches for direct map removal

The Linux kernel patches in this directory and its subdirectories are
distributed under the `GPL-2.0` licence (see the full licence text at
[GPL-2.0](./GPL-2.0)). The patches are required by Firecracker's "Secret
Freedom" feature that removes the VM memory from the host direct map (see
[lore](https://lore.kernel.org/kvm/20250221160728.1584559-1-roypat@amazon.co.uk/)
for more details). The patches are not yet merged upstream.

`70-rep-movsb-alias/` is unrelated to secret hiding: it fixes a host kernel
performance bug on AMD Zen 3/Zen 4, where `rep movsb` (and with it every
`copy_from_user()`/`copy_to_user()` on these FSRM CPUs) degrades to one byte per
cycle whenever the destination is 1..15 bytes ahead of the source modulo 4K. The
TCP sender's copy into skb page frags lands in that window for a whole stream at
a time, which makes host-to-guest TCP throughput bimodal on the AMD CI hosts.
The two patches add `X86_BUG_REP_MOVSB_ALIAS` and use `rep movsq` for those
copies on affected CPUs; other CPUs are unchanged.

`80-stable-backports/` is unrelated to secret hiding as well, and it is
temporary: it carries fixes from the 6.18.y stable tree that the v6.18 base of
this series lacks. Drop it once the base moves to v6.18.10 or later. The
v6.18.36 base of `6.18-amazon-linux` already has all of them. Each patch is the
stable commit as is, in the order the stable tree applied them:

- `0001` (v6.18.2) and `0002` (v6.18.3) are upstream commits 79104becf42b
  ("sched/fair: Forfeit vruntime on yield") and 32bd348be3fa ("KVM: Fix
  last_boosted_vcpu index assignment bug"). Both fix the directed yield that KVM
  does when a vCPU spins on a guest lock. They are the likely fix for boots that
  occasionally stall on the arm64 CI hosts when a guest has more vCPUs than the
  host CPUs it is pinned to: the spinning vCPUs keep yielding to each other
  while the vCPU that holds the lock does not get to run.
- `0003` (v6.18.4) is upstream commit 127b90315ca0 ("sched/proxy: Yield the
  donor task"), a follow-up to `0001` for kernels with proxy execution
  (`CONFIG_SCHED_PROXY_EXEC`), where `0001` alone can end in a NULL pointer
  dereference.
- `0004` (v6.18.10) is upstream commit b4d37cdb77a0 ("KVM: Don't clobber irqfd
  routing type when deassigning irqfd"). Without it, deassigning a `KVM_IRQFD`
  whose IRQ is being posted to a vCPU leaves the IRQ in posted mode with a
  dangling irqfd, which on AMD hosts with AVIC ends in a NULL pointer
  dereference in `amd_iommu_update_ga()` or in list corruption. VFIO passthrough
  hits this whenever the guest masks or disables MSI-X vectors.

`90-gmem-dirty-log/` is not part of that series: it allows
`KVM_MEM_LOG_DIRTY_PAGES` on guest_memfd memslots of VMs without private memory,
which Firecracker needs to track the dirty pages of Secret Freedom VMs.
