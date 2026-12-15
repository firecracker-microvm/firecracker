# Linux kernel patches for direct map removal

The Linux kernel patches in this directory and its subdirectories are
distributed under the `GPL-2.0` licence (see the full licence text at
[GPL-2.0](./GPL-2.0)). The patches are required by Firecracker's "Secret
Freedom" feature that removes the VM memory from the host direct map (see
[lore](https://lore.kernel.org/kvm/20250221160728.1584559-1-roypat@amazon.co.uk/)
for more details). The patches are not yet merged upstream.

`05-numa/` has no `0008`. In `6.18-amazon-linux`, that patch reverts upstream
commit ae431059e75d ("KVM: guest_memfd: Remove bindings on memslot deletion when
gmem is dying"), so that the guest_memfd NUMA series applies as it was posted.
This series is based on v6.18.68, which has that commit and its follow-up
0ee2c883b62d ("KVM: guest_memfd: take the invalidate lock when unbinding a dying
file"), and `0009` and `0021` are ported to keep both. The patches after it keep
their numbers, so that a patch has the same number in both variants.

`70-rep-movsb-alias/` is unrelated to secret hiding: it fixes a host kernel
performance bug on AMD Zen 3/Zen 4, where `rep movsb` (and with it every
`copy_from_user()`/`copy_to_user()` on these FSRM CPUs) degrades to one byte per
cycle whenever the destination is 1..15 bytes ahead of the source modulo 4K. The
TCP sender's copy into skb page frags lands in that window for a whole stream at
a time, which makes host-to-guest TCP throughput bimodal on the AMD CI hosts.
The two patches add `X86_BUG_REP_MOVSB_ALIAS` and use `rep movsq` for those
copies on affected CPUs; other CPUs are unchanged.

`90-kvm-selftest-fixes/` fixes what the KVM selftests turn up in the series
itself, in KVM as well as in the selftests that the series adds or extends:

- `0001` lets `guest_memfd_test` pass on hosts that cannot remove guest memory
  from the direct map, such as arm64 CPUs without stage-2 FWB. x86 always can,
  and the test keeps insisting on it there.
- `0002` hands the guest_memfd binding of a memslot over to the memslot that
  replaces it when `KVM_MEM_USERFAULT` is toggled. KVM left the new memslot
  unbound and, as it takes such an update for impossible, warned and unbound the
  old one as well, so that guest faults failed with `EFAULT` and nothing that
  was done to the guest_memfd reached the memslot any more. `0003` then lets the
  flag be toggled if the guest_memfd supports `mmap()`. KVM rejected that with
  `EINVAL`, as it did an update that changes nothing.
- `0005` adds a test for that to `guest_memfd_test`. `0004` makes room for it:
  the test before it left its guest_memfd mapped, which kept its VM alive, and
  KVM warns about the debugfs directory of the next VM that the test program
  creates.
- `0006` to `0008` fix `demand_paging_test` with KVM Userfault (`-k`). The
  guest_memfd backing sources had a page size of one byte and lost
  `KVM_MEM_GUEST_MEMFD` when KVM Userfault was turned on, and faults on HugeTLB
  memory were resolved at an address inside the huge page.
- `0009` makes `KVM_SET_MEMORY_ATTRIBUTES` look the memslots up with
  `kvm->slots_lock` held, which lockdep complained about.
- `0010` to `0013` deal with tests that are asked for a guest_memfd memory
  source. `0010` gives the mapping of such a source a file descriptor of its
  own, as the library closed the one it shared with the memslot twice. `0011`
  skips a test if the VM does not support the guest_memfd flags of the source,
  as with `guest_memfd_no_direct_map` on arm64 CPUs without stage-2 FWB. `0012`
  skips what needs dirty logging, read-only memslots, userfaultfd on the host's
  mapping, or shared memory next to private memory, none of which KVM offers for
  guest_memfd memslots: whole tests where nothing else is left, and single
  stages and cases of `kvm_page_table_test` and `page_fault_test`. `0013` lets
  `access_tracking_perf_test` run on guest_memfd memory by mapping it into the
  host's page tables, which page_idle needs.

Three of the patches differ in `6.18-amazon-linux`. KVM does not unbind the old
memslot of such an update on its v6.18.36 base, so its `0002` leaves that code
alone. The port of the series already lets the flag be toggled, so its `0003`
only fixes the update that changes nothing. And it keeps `KVM_MEM_GUEST_MEMFD`
in `demand_paging_test` already, which its `0008` moves into the helper.

`92-arm64-no-direct-map-gate/` lets arm64 offer `GUEST_MEMFD_FLAG_NO_DIRECT_MAP`
only on CPUs that have DIC as well as stage-2 FWB. Without DIC, and unless the
I-cache aliases, KVM invalidates the I-cache of a page that it maps executable
for a guest by the address of the page in the direct map, where guest_memfd has
left no mapping, and that can fault in the kernel as soon as a guest executes
from such memory. Cortex-A710 has FWB but not DIC. The patch asks for DIC
whether or not the I-cache aliases. It belongs in `10-direct-map-removal/0031`,
which adds the check: fold it in when that group is next refreshed.

`93-pfncache-fixes/` fixes the pfncaches of `11-kvm-clock`. Fold each fix into
the patch that it names when that group is next refreshed:

- `0001` keeps `gpc_map()` from taking the `anon_vma` of an anonymous folio for
  an `address_space` and reading beyond it, as it did for every kvmclock in
  anonymous memory. It belongs in `0042`.
- `0002` makes guest_memfd and `KVM_SET_MEMORY_ATTRIBUTES` invalidate the
  pfncaches in a range that ends where a memslot ends, of which they invalidated
  none. KVM kept writing the kvmclock to its old page after a hole was punched
  into it, as when a VMM frees memory that the guest gave back, or after it was
  made private, and to freed memory once the guest_memfd was closed. It belongs
  in `0046`.
- `0003` tests that the kvmclock follows its page.

`94-arm64-userfault-fix/` fixes `15-kvm-mem-userfault`. Fold the fix into the
patch that it names when that group is next refreshed:

- `0001` makes arm64 map only single pages at stage 2 while `KVM_MEM_USERFAULT`
  is enabled, as `0053` says it does. It mapped a block wherever the host mapped
  the memory with one, as it does THP and HugeTLB memory, and a vCPU then read
  the rest of the block without an exit to userspace. It belongs in `0053`.
- `0002` tests that a vCPU exits for each page.
