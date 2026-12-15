# Linux kernel patches for direct map removal

The Linux kernel patches in this directory and its subdirectories are
distributed under the `GPL-2.0` licence (see the full licence text at
[GPL-2.0](./GPL-2.0)). The patches are required by Firecracker's "Secret
Freedom" feature that removes the VM memory from the host direct map (see
[lore](https://lore.kernel.org/kvm/20250221160728.1584559-1-roypat@amazon.co.uk/)
for more details). The patches are not yet merged upstream.

`90-kvm-selftest-fixes/` fixes what the KVM selftests turn up in the series
itself, in KVM as well as in the selftests that the series adds or extends:

- `0001` lets `guest_memfd_test` pass on hosts that cannot remove guest memory
  from the direct map, such as arm64 CPUs without stage-2 FWB. x86 always can,
  and the test keeps insisting on it there.
