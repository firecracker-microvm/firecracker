# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for hot-plugging drives that use the Async io engine"""

import json
import os
import time

import pytest

import host_tools.drive as drive_tools
from framework import defs
from framework.artifacts import (
    ACPI_GUEST_KERNELS,
    pin_guest_kernel,
    pin_hotplug_ports,
    pin_pci,
)
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend
from host_tools.cargo_build import DEFAULT_TARGET, run_seccompiler_bin
from integration_tests.functional.test_hotplug import PLUG_SLEEP

pytestmark = [
    # Enclaves keep the io_uring rules, and cannot be snapshotted.
    pin_vm_backend(VM_BACKEND_KVM),
    pin_guest_kernel(ACPI_GUEST_KERNELS),
]


def plug_async_block(vm, drive_id):
    """Hot-plug a drive using the Async io engine and check the guest can use it."""
    _, before, _ = vm.ssh.check_output("ls /sys/block")

    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, drive_id), size=4)
    vm.api.drive.put(
        drive_id=drive_id,
        path_on_host=vm.create_jailed_resource(host_file.path),
        is_root_device=False,
        is_read_only=False,
        io_engine="Async",
    )
    vm.disks[drive_id] = host_file.path

    time.sleep(PLUG_SLEEP)
    _, after, _ = vm.ssh.check_output("ls /sys/block")
    new = set(after.split()) - set(before.split())
    assert len(new) == 1, new

    mnt = f"/tmp/{drive_id}_mnt"
    vm.ssh.check_output(f"mkdir -p {mnt} && mount /dev/{new.pop()} {mnt}")
    vm.ssh.check_output(f"echo hotplug_test > {mnt}/test && sync")
    _, stdout, _ = vm.ssh.check_output(f"cat {mnt}/test")
    assert stdout.strip() == "hotplug_test"

    # The backing file is removed once the returned object is collected.
    return host_file


@pin_pci(True)
@pin_hotplug_ports(1)
def test_hotplug_async_block_on_restore(uvm_booted, microvm_factory):
    """
    Test that hot-plugging an Async drive needs `hotplug_async_drives`.

    Without it the seccomp filters lack the io_uring rules, so the request is
    rejected. Loading a snapshot can turn it on.
    """
    vm = uvm_booted

    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)
    with pytest.raises(RuntimeError, match="requires `hotplug_async_drives`"):
        vm.api.drive.put(
            drive_id="block0",
            path_on_host=vm.create_jailed_resource(host_file.path),
            is_root_device=False,
            is_read_only=False,
            io_engine="Async",
        )

    snapshot = vm.snapshot_full()
    vm.kill()
    restored_vm = microvm_factory.build()
    restored_vm.spawn()
    restored_vm.restore_from_snapshot(snapshot, resume=True, hotplug_async_drives=True)
    plug_async_block(restored_vm, "block0")


def test_hotplug_async_block_machine_config(microvm_factory, guest_kernel, rootfs):
    """
    Test hot-plugging Async drives into a microVM configured with
    `hotplug_async_drives`, before and after a snapshot restore.
    """
    vm = microvm_factory.build_booted(
        guest_kernel, rootfs, pci=True, pcie_hotplug_ports=2, hotplug_async_drives=True
    )
    assert vm.api.machine_config.get().json()["hotplug_async_drives"]
    block0 = plug_async_block(vm, "block0")

    # The snapshot keeps the option.
    snapshot = vm.snapshot_full()
    assert snapshot.disks["block0"] == block0.path
    restored_vm = microvm_factory.build_from_snapshot(snapshot)
    assert restored_vm.api.machine_config.get().json()["hotplug_async_drives"]
    plug_async_block(restored_vm, "block1")


@pin_pci(True)
def test_hotplug_async_block_no_seccomp(uvm):
    """
    Test that without seccomp filters, Async drives can always be hot-plugged.
    """
    vm = uvm
    vm.jailer.extra_args.update({"no-seccomp": None})
    vm.spawn()
    vm.basic_config(pcie_hotplug_ports=1)
    vm.add_net_iface()
    vm.start()
    plug_async_block(vm, "block0")


@pin_pci(True)
def test_hotplug_async_block_custom_filter(uvm, tmp_path):
    """
    Test that a custom seccomp filter whose io_uring rules are not tagged
    `async-io` lets Async drives be hot-plugged.
    """
    seccomp_filter = json.loads(
        (defs.SECCOMP_JSON_DIR / f"{DEFAULT_TARGET}.json").read_text(encoding="ascii")
    )
    untagged = 0
    for thread in seccomp_filter.values():
        for rule in thread["filter"]:
            if rule.get("features") == ["async-io"]:
                del rule["features"]
                untagged += 1
    assert untagged
    json_path = tmp_path / "filter.json"
    json_path.write_text(json.dumps(seccomp_filter))
    bpf_path = tmp_path / "filter.bpfmap"
    run_seccompiler_bin(bpf_path=bpf_path, json_path=json_path)

    vm = uvm
    vm.create_jailed_resource(bpf_path)
    vm.jailer.extra_args.update({"seccomp-filter": bpf_path.name})
    vm.spawn()
    vm.basic_config(pcie_hotplug_ports=1)
    vm.add_net_iface()
    vm.start()
    plug_async_block(vm, "block0")
