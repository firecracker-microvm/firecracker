# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Test loading a PVH kernel at a random guest physical address."""

import platform

import pytest

from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

pytestmark = [
    pytest.mark.skipif(
        platform.machine() != "x86_64",
        reason="Physical KASLR is only supported on x86_64",
    ),
    pin_vm_backend(VM_BACKEND_KVM),
]

# CONFIG_PHYSICAL_START and CONFIG_PHYSICAL_ALIGN of the CI guest kernels.
KERNEL_LINK_ADDR = 0x100_0000
KERNEL_ALIGN = 0x100_0000

# Kernels with the XEN_ELFNOTE_PHYS32_RELOC ELF note.
MIN_RELOCATABLE_KERNEL = (6, 12)

# With 1 GiB of guest memory, the kernel can go anywhere below the 1 GiB limit
# that it advertises: about 60 addresses with a 16 MiB alignment.
MEM_SIZE_MIB = 1024


def kernel_version(guest_kernel):
    """Major and minor version of a guest kernel."""
    return tuple(int(part) for part in guest_kernel.version.split(".")[:2])


def configure(microvm_factory, guest_kernel, rootfs, physical_kaslr):
    """Configure a microVM, without starting it."""
    vm = microvm_factory.build(guest_kernel, rootfs, monitor_memory=False)
    vm.spawn()
    vm.basic_config(mem_size_mib=MEM_SIZE_MIB)
    vm.api.boot.put(
        kernel_image_path=vm.get_jailed_resource(vm.kernel_file),
        boot_args=vm.boot_args,
        physical_kaslr=physical_kaslr,
    )
    return vm


def kernel_code_start(vm):
    """Guest physical address of the kernel in a running microVM."""
    iomem = vm.ssh.check_output("grep 'Kernel code' /proc/iomem").stdout
    return int(iomem.strip().split("-")[0], 16)


def kernel_address(microvm_factory, guest_kernel, rootfs, physical_kaslr):
    """Boot a microVM and return the guest physical address of the kernel."""
    vm = configure(microvm_factory, guest_kernel, rootfs, physical_kaslr)
    vm.add_net_iface()
    vm.start()
    addr = kernel_code_start(vm)
    vm.kill()
    return addr


def test_physical_kaslr(microvm_factory, guest_kernel, rootfs):
    """
    With physical KASLR, the kernel is at a different, aligned address on
    every boot. Without it, the kernel is at its link address.
    """
    if kernel_version(guest_kernel) < MIN_RELOCATABLE_KERNEL:
        pytest.skip("The guest kernel cannot be relocated")

    assert (
        kernel_address(microvm_factory, guest_kernel, rootfs, False) == KERNEL_LINK_ADDR
    )

    addrs = set()
    for _ in range(5):
        addr = kernel_address(microvm_factory, guest_kernel, rootfs, True)
        assert addr >= KERNEL_LINK_ADDR
        assert addr % KERNEL_ALIGN == 0
        assert addr < MEM_SIZE_MIB * 2**20
        addrs.add(addr)
    # Five boots at the same one of ~60 addresses would mean that the address
    # is not randomized.
    assert len(addrs) > 1


def test_physical_kaslr_unsupported_kernel(microvm_factory, guest_kernel, rootfs):
    """Booting a kernel that cannot be relocated with physical KASLR fails."""
    if kernel_version(guest_kernel) >= MIN_RELOCATABLE_KERNEL:
        pytest.skip("The guest kernel can be relocated")

    vm = configure(microvm_factory, guest_kernel, rootfs, True)
    with pytest.raises(RuntimeError, match="relocatable PVH vmlinux kernel"):
        vm.start()


def test_physical_kaslr_snapshot_restore(microvm_factory, guest_kernel, rootfs):
    """
    A microVM restored from a snapshot keeps the kernel address that was
    picked when it was booted: physical KASLR only applies to fresh boots.
    """
    if kernel_version(guest_kernel) < MIN_RELOCATABLE_KERNEL:
        pytest.skip("The guest kernel cannot be relocated")

    vm = configure(microvm_factory, guest_kernel, rootfs, True)
    vm.add_net_iface()
    vm.start()
    addr = kernel_code_start(vm)
    snapshot = vm.snapshot_full()
    vm.kill()

    restored_vm = microvm_factory.build()
    restored_vm.spawn()
    restored_vm.restore_from_snapshot(snapshot, resume=True)
    assert kernel_code_start(restored_vm) == addr
