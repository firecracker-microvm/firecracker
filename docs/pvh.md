# PVH boot mode

Firecracker supports booting x86 kernels in "PVH direct boot" mode
[as specified by the Xen project](https://github.com/xen-project/xen/blob/master/docs/misc/pvh.pandoc).
If a kernel is provided which contains the XEN_ELFNOTE_PHYS32_ENTRY ELF Note
then this boot mode will be used. This boot mode was designed for virtualized
environments which load the kernel directly, and is simpler than the "Linux
boot" mode which is designed to be launched from a legacy boot loader.

PVH boot mode can be enabled for Linux by setting `CONFIG_PVH=y` in the kernel
configuration. (This is not the default setting.)

PVH boot mode is enabled by default in FreeBSD, which has support for
Firecracker starting with FreeBSD 14.0. Instructions on building a FreeBSD
kernel and root filesystem are available [here](rootfs-and-kernel-setup.md).

## Physical KASLR

By default, Firecracker loads a PVH kernel at the guest physical address it was
linked at (`CONFIG_PHYSICAL_START`, 16 MiB by default), so the kernel is at the
same physical address in every microVM booted from it. Unlike a `bzImage`, a
`vmlinux` does not decompress itself, so it never gets the chance to randomize
its own physical address.

x86_64 Linux kernels 6.12 and later built with `CONFIG_PVH=y` carry the
`XEN_ELFNOTE_PHYS32_RELOC` ELF note, which says that their PVH entry point can
run from a different physical address. For these kernels, set `physical_kaslr`
in the boot source configuration to have Firecracker load the kernel at a random
guest physical address:

```json
"boot-source": {
  "kernel_image_path": "vmlinux",
  "boot_args": "console=ttyS0 reboot=k panic=1",
  "physical_kaslr": true
}
```

Firecracker picks a new address for every boot, uniformly among the addresses
that:

- are aligned to `CONFIG_PHYSICAL_ALIGN`, and not below `CONFIG_PHYSICAL_START`,
- keep the whole kernel below `KERNEL_IMAGE_SIZE` (1 GiB with
  `CONFIG_RANDOMIZE_BASE=y`, 512 MiB otherwise),
- keep the kernel in the guest memory below the 32-bit MMIO gap, and below the
  initrd if there is one.

This gives about (limit - `CONFIG_PHYSICAL_START` - kernel size) /
`CONFIG_PHYSICAL_ALIGN` possible addresses. For example, a kernel with a 16 MiB
alignment and 1 GiB of guest memory or more has around 60 possible addresses,
and fewer with less guest memory.

Keep in mind that:

- Booting fails if the kernel does not support relocation, rather than silently
  using the default address.
- Only the physical address is randomized. The kernel still runs at its default
  virtual address, since randomizing that needs the kernel to be relocated
  before it runs.
- MicroVMs restored from a snapshot keep the address that was picked when the
  original microVM booted.
- This is only supported on x86_64, and not for Nitro Enclaves.
