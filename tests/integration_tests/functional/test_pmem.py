# Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the virtio-pmem device."""

import json
import os
import re
from pathlib import Path

import psutil
import pytest

import host_tools.drive as drive_tools
from framework import utils, utils_wait
from framework.artifacts import (
    ACPI_GUEST_KERNELS,
    GUEST_KERNEL_DEFAULT,
    pin_guest_kernel,
    pin_rootfs_mode,
)
from framework.utils_hugepages import HugePagesConfig
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

ALIGNMENT = 2 << 20

pytestmark = [
    pytest.mark.parametrize(
        "huge_pages", [HugePagesConfig.NONE, HugePagesConfig.TRANSPARENT]
    ),
    pin_vm_backend(VM_BACKEND_KVM),
]


def align(size: int) -> int:
    """
    Align the value to ALIGNMENT
    """
    return (size + ALIGNMENT - 1) & ~(ALIGNMENT - 1)


def check_pmem_exist(vm, index, root, read_only, size, extension):
    """
    Check the pmem exist with correct parameters
    """
    vm.ssh.check_output(f"ls /dev/pmem{index}")

    if root:
        _, stdout, _ = vm.ssh.check_output("mount")
        if read_only:
            assert f"/dev/pmem0 on / type {extension} (ro" in stdout
        else:
            assert f"/dev/pmem0 on / type {extension} (rw" in stdout

    _, stdout, _ = vm.ssh.check_output("lsblk -J")

    j = json.loads(stdout)
    blocks = j["blockdevices"]
    for block in blocks:
        if block["name"] == f"pmem{index}":
            assert block["size"][-1] == "M"
            block_size_mb = int(block["size"][:-1])
            assert int(block_size_mb << 20) == size
            if root:
                assert "/" in block["mountpoints"]
            return
    assert False


def test_pmem_zero_size_backing_file(uvm, huge_pages):
    """
    Test that a pmem device with a zero-sized backing file fails at boot time.
    """
    vm = uvm
    vm.spawn()
    vm.basic_config(add_root_device=True, huge_pages=huge_pages)

    zero_size_path = os.path.join(vm.fsfiles, "zero_scratch")
    utils.check_output(f"touch {zero_size_path}")
    jailed_path = vm.create_jailed_resource(zero_size_path)

    vm.api.pmem.put(id="pmem", path_on_host=jailed_path)

    expected_msg = re.escape("Error backing file size is 0")
    with pytest.raises(RuntimeError, match=expected_msg):
        vm.start()


def test_pmem_and_memory_hotplug_large_guest(uvm, huge_pages):
    """
    Test pmem and memory hotplug with more than 256 GiB of guest memory.
    """
    vm = uvm
    vm.spawn()
    vm.basic_config(mem_size_mib=300 * 1024, huge_pages=huge_pages)
    vm.add_net_iface()

    fs = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "scratch"), size=1)
    vm.add_pmem("pmem", fs.path, False, False)
    vm.api.memory_hotplug.put(total_size_mib=1024)
    vm.start()

    vm.ssh.check_output("ls /dev/pmem0")
    _, stdout, _ = vm.ssh.check_output("grep MemTotal /proc/meminfo")
    assert int(stdout.split()[1]) > 256 * 2**20  # kB


def test_pmem_add(uvm, huge_pages, microvm_factory):
    """
    Test addition of pmem devices to the VM and
    writes persistance
    """

    vm = uvm
    vm.spawn()
    vm.basic_config(add_root_device=True, huge_pages=huge_pages)
    vm.add_net_iface()

    # Pmem should work with non 2MB aligned files as well
    pmem_size_mb_1 = 1
    fs_1 = drive_tools.FilesystemFile(
        os.path.join(vm.fsfiles, "scratch_1"), size=pmem_size_mb_1
    )
    pmem_size_mb_2 = 2
    fs_2 = drive_tools.FilesystemFile(
        os.path.join(vm.fsfiles, "scratch_2"), size=pmem_size_mb_2
    )
    vm.add_pmem("pmem_1", fs_1.path, False, False)
    vm.add_pmem("pmem_2", fs_2.path, False, True)
    vm.start()

    # Both 1MB and 2MB block will show as 2MB because of
    # the aligment
    check_pmem_exist(vm, 0, False, False, align(pmem_size_mb_1 << 20), "ext4")
    check_pmem_exist(vm, 1, False, True, align(pmem_size_mb_2 << 20), "ext4")

    # Write something to the pmem0 to see that it is indeed saved to
    # underlying file when VM shots down
    test_string = "testing pmem persistance"
    vm.ssh.check_output("mkdir /tmp/mnt")
    vm.ssh.check_output("mount /dev/pmem0 -o dax=always /tmp/mnt")
    vm.ssh.check_output(f'echo "{test_string}" > /tmp/mnt/test')

    snapshot = vm.snapshot_full()
    # Killing or rebooting an old VM will make OS to flush writes to the underlying file
    vm.kill()

    restored_vm = microvm_factory.build_from_snapshot(snapshot)
    check_pmem_exist(restored_vm, 0, False, False, align(pmem_size_mb_1 << 20), "ext4")
    check_pmem_exist(restored_vm, 1, False, True, align(pmem_size_mb_2 << 20), "ext4")

    # The /tmp/mnt and the mount still persist after snapshot restore.
    # Since we used `dax=always` during mounting there is no data in guest page
    # cache, so the read happens directly from pmem device
    _, stdout, _ = restored_vm.ssh.check_output("cat /tmp/mnt/test")
    assert stdout.strip() == test_string


@pin_rootfs_mode("rw")
def test_pmem_add_as_root_rw(uvm, huge_pages, rootfs, microvm_factory):
    """
    Test addition of a single root pmem device in read-write mode
    """

    vm = uvm
    vm.memory_monitor = None
    vm.monitors = []
    vm.spawn()
    vm.basic_config(add_root_device=False, huge_pages=huge_pages)
    vm.add_net_iface()

    rootfs_size = os.path.getsize(rootfs)
    vm.add_pmem("pmem", rootfs, True, False)
    vm.start()

    check_pmem_exist(vm, 0, True, False, align(rootfs_size), "ext4")

    snapshot = vm.snapshot_full()
    restored_vm = microvm_factory.build_from_snapshot(snapshot)
    check_pmem_exist(restored_vm, 0, True, False, align(rootfs_size), "ext4")


def test_pmem_add_as_root_ro(uvm, huge_pages, rootfs, microvm_factory):
    """
    Test addition of a single root pmem device in read-only mode
    """

    vm = uvm
    vm.memory_monitor = None
    vm.monitors = []
    vm.spawn()
    vm.basic_config(add_root_device=False, huge_pages=huge_pages)
    vm.add_net_iface()

    rootfs_size = os.path.getsize(rootfs)
    vm.add_pmem("pmem", rootfs, True, True)
    vm.start()

    check_pmem_exist(vm, 0, True, True, align(rootfs_size), "squashfs")

    snapshot = vm.snapshot_full()
    restored_vm = microvm_factory.build_from_snapshot(snapshot)
    check_pmem_exist(restored_vm, 0, True, True, align(rootfs_size), "squashfs")


def inside_buff_cache(vm) -> int:
    """Get buffer/cache usage from inside the vm"""
    _, stdout, _ = vm.ssh.check_output("free")
    # Get the `buffer/cache` of the `free` command which represents
    # kernel page cache size
    return int(stdout.splitlines()[1].split()[5])


def outside_rssanon(vm) -> int:
    """Get RssAnon usage from outside the vm"""
    cmd = f"cat /proc/{vm.firecracker_pid}/status | grep RssAnon"
    _, stdout, _ = utils.check_output(cmd)
    return int(stdout.split()[1])


@pin_rootfs_mode("rw")
@pin_guest_kernel(ACPI_GUEST_KERNELS)
def test_pmem_dax_memory_saving(
    microvm_factory,
    vm_backend,
    guest_kernel,
    rootfs,
    huge_pages,
):
    """
    Test that booting from pmem with DAX enabled indeed saves memory in the
    guest by not needing guest to use its page cache
    """

    # Boot from a block device
    vm = microvm_factory.build(
        guest_kernel, rootfs, pci=True, backend=vm_backend, monitor_memory=False
    )
    vm.spawn()
    vm.basic_config(huge_pages=huge_pages)
    vm.add_net_iface()
    vm.start()
    block_cache_usage = inside_buff_cache(vm)
    block_rss_usage = outside_rssanon(vm)

    # Boot from pmem with DAX enabled for root device
    vm_pmem = microvm_factory.build(
        guest_kernel, rootfs, pci=True, backend=vm_backend, monitor_memory=False
    )
    vm_pmem.spawn()
    vm_pmem.basic_config(
        add_root_device=False,
        boot_args="reboot=k panic=1 nomodule swiotlb=noforce console=ttyS0 rootflags=dax",
        huge_pages=huge_pages,
    )
    vm_pmem.add_net_iface()
    vm_pmem.add_pmem("pmem", rootfs, True, False)
    vm_pmem.start()
    pmem_cache_usage = inside_buff_cache(vm_pmem)
    pmem_rss_usage = outside_rssanon(vm_pmem)

    # The pmem cache usage should be much lower than drive cache usage.
    # The 50% is an arbitrary number, but does provide a good guarantee
    # that DAX is working
    assert (
        pmem_cache_usage < block_cache_usage * 0.5
    ), f"{block_cache_usage} <= {pmem_cache_usage}"
    # RssAnon difference will be smaller, so no multipliers
    assert (
        pmem_rss_usage < block_rss_usage
    ), f"{block_cache_usage} <= {pmem_cache_usage}"


def test_pmem_not_counted_as_vmm_memory(uvm, huge_pages):
    """
    Test that the memory monitor does not count the backing file of a pmem
    device as VMM memory, however much of it the guest makes resident
    """
    vm = uvm
    vm.spawn()
    vm.basic_config(add_root_device=True, huge_pages=huge_pages)
    vm.add_net_iface()

    # Larger than what the memory monitor allows the VMM to use
    pmem_size = 16 << 20
    pmem = Path(vm.fsfiles) / "scratch"
    pmem.write_bytes(bytes(pmem_size))
    vm.add_pmem("pmem", pmem)
    vm.start()

    # Reading the whole device makes the whole file resident in Firecracker
    vm.ssh.check_output("cat /dev/pmem0 > /dev/null")
    maps = psutil.Process(vm.firecracker_pid).memory_maps(grouped=False)
    jailed_pmem = vm.get_jailed_resource(pmem)
    assert sum(m.rss for m in maps if m.path == jailed_pmem) == pmem_size

    # Reading `current_rss` waits for a sample taken after the guest's read
    assert vm.memory_monitor.current_rss <= vm.memory_monitor.upper_memory_limit()


def test_device_reset(uvm, huge_pages):
    """
    Test that virtio-pmem device reset works.
    """
    vm = uvm
    vm.spawn()
    vm.basic_config(add_root_device=True, huge_pages=huge_pages)
    vm.add_net_iface()

    fs = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "scratch"), size=2)
    vm.add_pmem("pmem_scratch", fs.path, False, False)
    vm.start()

    # Verify the pmem device is accessible.
    vm.ssh.check_output("ls /dev/pmem0")

    virtio_dev = vm.ssh.check_output(
        "basename $(realpath /sys/block/pmem0/device/../../..)"
    ).stdout.strip()

    vm.ssh.check_output(
        f"echo {virtio_dev} > /sys/bus/virtio/drivers/virtio_pmem/unbind"
    )

    # Verify the device is gone.
    ret = vm.ssh.run("ls /dev/pmem0")
    assert ret.returncode != 0

    # Rebind and verify the device is functional.
    vm.ssh.check_output(f"echo {virtio_dev} > /sys/bus/virtio/drivers/virtio_pmem/bind")
    # The NVDIMM subsystem creates the device node asynchronously after driver
    # probe, so we need to wait for it.
    utils_wait.wait_for_guest_cmd(vm, "ls /dev/pmem0")
    vm.ssh.check_output("mount /dev/pmem0 /tmp")
    vm.ssh.check_output("echo reset_test > /tmp/testfile")
    ret = vm.ssh.check_output("cat /tmp/testfile")
    assert "reset_test" in ret.stdout
    vm.ssh.check_output("umount /tmp")


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_pmem_override_on_restore(uvm_configured, microvm_factory):
    """
    Test that we can restore a snapshot and point its pmem device to a
    different backing file.
    """
    pmem_size = 2 << 20
    vm = uvm_configured
    pmem = Path(vm.path) / "pmem"
    pmem.write_bytes(bytes(pmem_size))
    vm.add_pmem("pmem", pmem)
    vm.add_net_iface()
    vm.start()
    snapshot = vm.snapshot_full()
    vm.kill()

    restored_vm = microvm_factory.build()
    restored_vm.spawn()

    # Only the new backing file holds the marker, so the guest reads it only if
    # the override applies.
    marker = b"pmem_override_marker"
    pmem_copy = Path(restored_vm.path) / "pmem_moved"
    pmem_copy.write_bytes(marker.ljust(pmem_size, b"\0"))

    restored_vm.restore_from_snapshot(
        snapshot, resume=True, pmem_overrides={"pmem": pmem_copy}
    )

    # Bypass the guest page cache, which may hold the old contents of the device.
    _, stdout, _ = restored_vm.ssh.check_output(
        f"dd if=/dev/pmem0 bs=4096 count=1 iflag=direct status=none | head -c {len(marker)}"
    )
    assert stdout == marker.decode()


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_pmem_override_unknown_device(uvm_configured, microvm_factory):
    """
    Test that restoring a snapshot fails if a pmem override targets a pmem
    device that the snapshot does not contain.
    """
    vm = uvm_configured
    vm.start()
    snapshot = vm.snapshot_full()
    vm.kill()

    restored_vm = microvm_factory.build()
    restored_vm.spawn()

    # The failed snapshot load causes Firecracker to exit.
    with pytest.raises(RuntimeError, match="Unknown Pmem Device"):
        restored_vm.restore_from_snapshot(
            snapshot, pmem_overrides={"pmem": snapshot.disks["rootfs"]}
        )

    restored_vm.mark_killed()
