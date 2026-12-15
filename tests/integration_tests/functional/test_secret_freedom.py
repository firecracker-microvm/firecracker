# Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Test secret-freedom related functionality."""

import filecmp
import os
import shutil
from pathlib import Path

import pytest

from framework import defs
from framework.microvm import Serial
from framework.properties import global_props
from integration_tests.performance.test_initrd import INITRD_FILESYSTEM

pytestmark = [
    pytest.mark.skipif(
        not global_props.secret_free_boot_supported,
        reason="Secret Freedom boot is not supported by this host KVM",
    ),
    pytest.mark.skipif(
        global_props.instance == "m6g.metal",
        reason="Secret Freedom currently only works on ARM hardware conforming to at least ARMv8.4 as absense of ARM64_HAS_STAGE2_FWB causes kernel panics because of dcache flushing during stage2 page table entry installation",
    ),
]


def test_secret_free_boot(microvm_factory, guest_kernel, rootfs):
    """Tests that a VM can boot, e.g. some basic I/O works through userspace bounce buffers"""
    vm = microvm_factory.build(guest_kernel, rootfs)
    vm.spawn()
    vm.memory_monitor = None
    vm.basic_config(secret_free=True)
    vm.add_net_iface()
    vm.start()


def test_secret_free_initrd(microvm_factory, guest_kernel):
    """
    Test that we can boot a secret hidden initrd (e.g. a VM with no I/O devices)
    """
    fs = defs.ARTIFACT_DIR / "initramfs.cpio"
    uvm = microvm_factory.build(guest_kernel)
    uvm.initrd_file = fs
    uvm.help.enable_console()
    uvm.spawn(serial_out_path=None)
    uvm.memory_monitor = None

    uvm.basic_config(
        add_root_device=False,
        vcpu_count=1,
        use_initrd=True,
        secret_free=True,
    )

    uvm.start()
    serial = Serial(uvm)
    serial.open()
    serial.rx(token="# ")
    serial.tx("mount |grep rootfs")
    serial.rx(token=f"rootfs on / type {INITRD_FILESYSTEM}")


def test_secret_free_snapshot_creation(microvm_factory, guest_kernel, rootfs):
    """Test that snapshot creation works for secret hidden VMs"""
    vm = microvm_factory.build(guest_kernel, rootfs)
    vm.spawn()
    vm.memory_monitor = None
    vm.basic_config(secret_free=True)
    vm.add_net_iface()
    vm.start()
    vm.snapshot_full()


def test_secret_free_diff_snapshots(microvm_factory, guest_kernel, rootfs):
    """
    Test that diff snapshots of secret hidden VMs contain every dirty page.

    A diff snapshot merged over the previous one must equal a full snapshot
    taken while the VM is still paused. The diff comes first, as a full
    snapshot clears the dirty state.
    """
    vm = microvm_factory.build(guest_kernel, rootfs)
    vm.spawn()
    vm.memory_monitor = None
    vm.basic_config(secret_free=True, track_dirty_pages=True)
    vm.add_net_iface()
    vm.start()

    dirty_cmd = "dd if=/dev/urandom of=/tmp/dirty bs=1M count=32"

    # The first diff since boot holds all the memory written so far.
    vm.ssh.check_output(dirty_cmd)
    diff_snapshot = vm.snapshot_diff()
    full_snapshot = vm.snapshot_full(mem_path="mem_full")
    assert filecmp.cmp(full_snapshot.mem, diff_snapshot.mem, shallow=False)

    # A later diff holds what was written since: this fails if fetching the
    # dirty log does not make KVM track guest_memfd pages again.
    vm.resume()
    vm.ssh.check_output(dirty_cmd)
    # This diff is merged into the file of the previous one.
    merged_snapshot = vm.snapshot_diff()
    full_snapshot = vm.snapshot_full(mem_path="mem_full")
    assert filecmp.cmp(full_snapshot.mem, merged_snapshot.mem, shallow=False)


@pytest.mark.skipif(
    not global_props.secret_free_restore_supported,
    reason="Secret Freedom restore is not supported by this host KVM",
)
def test_secret_free_diff_snapshot_restore(microvm_factory, guest_kernel, rootfs):
    """
    Test that a secret hidden VM restored from a diff snapshot tracks dirty pages.
    """
    vm = microvm_factory.build(guest_kernel, rootfs)
    vm.spawn()
    vm.memory_monitor = None
    vm.basic_config(secret_free=True, track_dirty_pages=True)
    vm.add_net_iface()
    vm.start()
    snapshot = vm.snapshot_diff()
    vm.kill()

    # Restoring from a diff snapshot enables dirty page tracking.
    restored = microvm_factory.build_from_snapshot(
        snapshot, uffd_handler_name="on_demand"
    )
    restored.ssh.check_output("dd if=/dev/urandom of=/tmp/dirty bs=1M count=32")

    # The first diff after the restore only holds what was written since, so
    # merge it over a copy of the snapshot the VM was restored from.
    base_mem = Path(restored.chroot()) / "mem"
    shutil.copyfile(snapshot.mem, base_mem)
    os.chown(base_mem, restored.jailer.uid, restored.jailer.gid)
    diff_snapshot = restored.snapshot_diff()
    full_snapshot = restored.snapshot_full(mem_path="mem_full")
    assert filecmp.cmp(full_snapshot.mem, diff_snapshot.mem, shallow=False)
