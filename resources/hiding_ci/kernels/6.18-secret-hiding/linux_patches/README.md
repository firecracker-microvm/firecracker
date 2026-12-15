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
