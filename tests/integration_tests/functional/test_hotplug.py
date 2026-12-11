# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for PCI device hotplug"""

import os
import time
from http import HTTPStatus

import pytest
from tenacity import Retrying, stop_after_delay, wait_fixed

import host_tools.drive as drive_tools
import host_tools.network as net_tools
from framework.artifacts import (
    ACPI_GUEST_KERNELS,
    GUEST_KERNEL_DEFAULT,
    pin_guest_kernel,
    pin_hotplug_ports,
    pin_pci,
)
from framework.utils_cpu_templates import ALL_CPU_TEMPLATES, pin_cpu_template
from framework.utils_wait import attached_devices, wait_for_device_unplug
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend
from integration_tests.functional.test_max_devices import max_devices

# The guest's pciehp driver sleeps for 120ms after a hot-plug (add some buffer)
PLUG_SLEEP = 0.4
# The guest's pciehp driver sleeps for 5 seconds after a hot-unplug (add some buffer)
UNPLUG_SLEEP = 6

VIRTIO_PCI_VENDOR_ID = 0x1AF4
VIRTIO_PCI_DEVICE_ID_NET = 0x1041
VIRTIO_PCI_DEVICE_ID_BLOCK = 0x1042
VIRTIO_PCI_DEVICE_ID_PMEM = 0x105B
# Nitro Security Module. Provided by the hypervisor to confidential enclaves,
# so it is not one of the device slots the VMM gets to fill.
VIRTIO_PCI_DEVICE_ID_NSM = 0x1061


def count_vmm_virtio_devices(vm):
    """Count virtio devices the VMM attached, as seen by the guest.

    Not the same as counting `lspci` lines: those also include host and PCI
    bridges, and an enclave guest has dozens of PCIe root ports.
    """
    _, lspci, _ = vm.ssh.check_output("lspci -n")
    return sum(
        f"{VIRTIO_PCI_VENDOR_ID:04x}:" in line
        and f"{VIRTIO_PCI_DEVICE_ID_NSM:04x}" not in line
        for line in lspci.splitlines()
    )


# Not pinned as a module: hot-plugging works on enclaves, so tests that can run
# there do, skipping only their hot-unplug half. The rest carry their own pin.


# Shadows the shared stage: enclaves reject runtime hotplug unless started with
# `hotplug_mode`, which the shared stage does not pass. `uvm_restored` resolves
# `uvm_booted` by name, so `uvm_any` picks this up for both lifecycle states.
@pytest.fixture
def uvm_booted(uvm_configured):
    """Booted microVM that accepts hotplugged devices."""
    start_kwargs = {"hotplug_mode": True} if uvm_configured.backend.is_enclave else {}
    uvm_configured.add_net_iface()
    uvm_configured.start(**start_kwargs)
    return uvm_configured


def plug_block(vm, drive_id, host_file):
    """Hot-plug a block device backed by host_file."""
    vm.api.drive.put(
        drive_id=drive_id,
        path_on_host=vm.create_jailed_resource(host_file.path),
        is_root_device=False,
        is_read_only=False,
    )
    vm.disks[drive_id] = host_file.path


def wait_for_lspci(vm, expected, timeout=30.0):
    """Poll the guest's `lspci -n` until it lists exactly `expected`.

    After a forced unplug Firecracker detaches the device as soon as the call
    returns, but the guest takes a moment to notice it is gone.
    """
    for attempt in Retrying(
        wait=wait_fixed(0.5), stop=stop_after_delay(timeout), reraise=True
    ):
        with attempt:
            # Not using check_output to not trigger the SSH error hook
            exit_code, lspci, stderr = vm.ssh.run("lspci -n")
            assert exit_code == 0, f"lspci failed with {exit_code}: {stderr}"
            assert set(lspci.splitlines()) == expected, f"guest sees:\n{lspci}"


@pin_pci(True)
@pin_cpu_template(ALL_CPU_TEMPLATES)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_hotplug_ports(2)
def test_hotplug_block(uvm_any):
    """
    Test hotplugging a block device after VM start.
    Test that the device appears in lspci and is usable.
    Test that invalid hotplug request are rejected.
    Test hot-unplugging the device, on backends that support it.
    """
    vm = uvm_any

    # Snapshot lspci output before hotplug
    _, lspci_before, _ = vm.ssh.check_output("lspci -n")

    # Hotplug a block device
    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)
    path_on_host = vm.create_jailed_resource(host_file.path)
    if vm.backend is VM_BACKEND_KVM:
        with pytest.raises(RuntimeError) as exc_info:
            vm.api.drive.put(
                drive_id="block0",
                path_on_host=path_on_host,
                is_root_device=False,
                is_read_only=False,
                dmb_size_mib=32,
            )
        assert exc_info.value.args[2].status_code == HTTPStatus.BAD_REQUEST
        error = str(exc_info.value.args[0])
        assert "dmb_size_mib" in error
        assert "block0" in error
        assert "block0" not in {
            drive["drive_id"] for drive in vm.api.vm_config.get().json()["drives"]
        }

    vm.api.drive.put(
        drive_id="block0",
        path_on_host=path_on_host,
        is_root_device=False,
        is_read_only=False,
        rate_limiter={
            "ops": {"size": 100, "refill_time": 100},
        },
        num_queues=2,
    )
    if vm.backend is VM_BACKEND_KVM:
        drives = {
            drive["drive_id"]: drive
            for drive in vm.api.vm_config.get().json()["drives"]
        }
        assert "dmb_size_mib" not in drives["block0"]

    time.sleep(PLUG_SLEEP)

    # Verify a new virtio-block device entry appeared in lspci
    _, lspci_after, _ = vm.ssh.check_output("lspci -n")
    new_entries = set(lspci_after.splitlines()) - set(lspci_before.splitlines())
    assert len(new_entries) == 1
    entry = new_entries.pop()
    assert f"{VIRTIO_PCI_VENDOR_ID:04x}:{VIRTIO_PCI_DEVICE_ID_BLOCK:04x}" in entry

    # Discover the block device node from the PCI BDF via sysfs
    bdf = entry.split()[0]
    _, dev_name, _ = vm.ssh.check_output(
        f"ls /sys/bus/pci/devices/0000:{bdf}/virtio*/block/"
    )
    dev_path = f"/dev/{dev_name.strip()}"

    # Ensure the device is usable by writing a file to it and reading it back
    vm.ssh.check_output("mkdir -p /tmp/block0_mnt")
    vm.ssh.check_output(f"mount {dev_path} /tmp/block0_mnt")
    vm.ssh.check_output("echo hotplug_test > /tmp/block0_mnt/test")
    _, stdout, _ = vm.ssh.check_output("cat /tmp/block0_mnt/test")
    assert stdout.strip() == "hotplug_test"

    # Hotplugging a device with a duplicate ID must be rejected
    with pytest.raises(RuntimeError, match="device with duplicate id"):
        vm.api.drive.put(
            drive_id="block0",
            path_on_host=vm.create_jailed_resource(host_file.path),
            is_root_device=False,
            is_read_only=False,
        )

    # Hotplugging a root device must be rejected
    with pytest.raises(RuntimeError, match="A root block device already exists"):
        vm.api.drive.put(
            drive_id="block_root",
            path_on_host=vm.create_jailed_resource(host_file.path),
            is_root_device=True,
            is_read_only=False,
        )

    # Hotplugging with a non-existent backing file must be rejected
    with pytest.raises(RuntimeError, match="No such file or directory"):
        vm.api.drive.put(
            drive_id="block_bad",
            path_on_host="/nonexistent",
            is_root_device=False,
            is_read_only=False,
        )

    # Verify no further devices appeared after the rejected requests
    time.sleep(PLUG_SLEEP)
    _, lspci_final, _ = vm.ssh.check_output("lspci -n")
    assert lspci_final == lspci_after

    if not vm.backend.supports_hot_unplug:
        return

    # Unplugging a non-existent device must be rejected
    with pytest.raises(RuntimeError, match="Device with id: nonexistent not found"):
        vm.api.drive.delete("nonexistent")

    # Unplugging the root block device must be rejected
    with pytest.raises(RuntimeError, match="Device 'rootfs' is not removable"):
        vm.api.drive.delete("rootfs")

    # Unplug the block device
    vm.api.drive.delete("block0")

    # Verify the device is gone
    wait_for_device_unplug(vm, "block0")
    _, lspci_after_unplug, _ = vm.ssh.check_output("lspci -n")
    assert lspci_after_unplug == lspci_before

    # Unplugging the same device again must be rejected
    with pytest.raises(RuntimeError, match="Device with id: block0 not found"):
        vm.api.drive.delete("block0")


# KVM-only: virtio-pmem has no Nitro Enclave transport.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_cpu_template(ALL_CPU_TEMPLATES)
@pin_hotplug_ports(2)
def test_hotplug_pmem(uvm_any):
    """
    Test hotplugging a pmem device after VM start.
    Test that the device appears in lspci and is usable.
    Test that invalid hotplug request are rejected.
    Test hot-unplugging the device.
    """
    vm = uvm_any

    # Snapshot lspci output before hotplug
    _, lspci_before, _ = vm.ssh.check_output("lspci -n")

    # Hotplug a pmem device
    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "pmem0"), size=4)
    vm.api.pmem.put(
        id="pmem0",
        path_on_host=vm.create_jailed_resource(host_file.path),
        root_device=False,
        read_only=False,
    )

    time.sleep(PLUG_SLEEP)

    # Verify a new virtio-pmem device entry appeared in lspci
    _, lspci_after, _ = vm.ssh.check_output("lspci -n")
    new_entries = set(lspci_after.splitlines()) - set(lspci_before.splitlines())
    assert len(new_entries) == 1
    entry = new_entries.pop()
    assert f"{VIRTIO_PCI_VENDOR_ID:04x}:{VIRTIO_PCI_DEVICE_ID_PMEM:04x}" in entry

    # Discover the pmem device node from the PCI BDF via sysfs.
    # The NVDIMM subsystem in the guest creates the ndbus/region/namespace/block
    # hierarchy asynchronously after driver probe, so we need to wait for it.
    vm.ssh.check_output("sleep 1")
    bdf = entry.split()[0]
    _, dev_name, _ = vm.ssh.check_output(
        f"ls /sys/bus/pci/devices/0000:{bdf}/virtio*/ndbus*/region*/namespace*/block/"
    )
    dev_path = f"/dev/{dev_name.strip()}"

    # Ensure the device is usable by writing a file to it and reading it back
    vm.ssh.check_output("mkdir -p /tmp/pmem0_mnt")
    vm.ssh.check_output(f"mount {dev_path} /tmp/pmem0_mnt")
    vm.ssh.check_output("echo hotplug_test > /tmp/pmem0_mnt/test")
    _, stdout, _ = vm.ssh.check_output("cat /tmp/pmem0_mnt/test")
    assert stdout.strip() == "hotplug_test"

    # Hotplugging a root pmem device must be rejected
    with pytest.raises(RuntimeError, match="Attempt to add pmem as a root device"):
        vm.api.pmem.put(
            id="pmem_root",
            path_on_host=vm.create_jailed_resource(host_file.path),
            root_device=True,
            read_only=False,
        )

    # Hotplugging a device with a duplicate ID must be rejected
    with pytest.raises(RuntimeError, match="device with duplicate id"):
        vm.api.pmem.put(
            id="pmem0",
            path_on_host=vm.create_jailed_resource(host_file.path),
            root_device=False,
            read_only=False,
        )

    # Hotplugging with a non-existent backing file must be rejected
    with pytest.raises(RuntimeError, match="No such file or directory"):
        vm.api.pmem.put(
            id="pmem_bad",
            path_on_host="/nonexistent",
            root_device=False,
            read_only=False,
        )

    # Verify no further devices appeared after the rejected requests
    time.sleep(PLUG_SLEEP)
    _, lspci_final, _ = vm.ssh.check_output("lspci -n")
    assert lspci_final == lspci_after

    # Unplugging a non-existent device must be rejected
    with pytest.raises(RuntimeError, match="Device with id: nonexistent not found"):
        vm.api.pmem.delete("nonexistent")

    # Unplug the pmem device
    vm.api.pmem.delete("pmem0")

    # Verify the device is gone
    wait_for_device_unplug(vm, "pmem0")
    _, lspci_after_unplug, _ = vm.ssh.check_output("lspci -n")
    assert lspci_after_unplug == lspci_before

    # Unplugging the same device again must be rejected
    with pytest.raises(RuntimeError, match="Device with id: pmem0 not found"):
        vm.api.pmem.delete("pmem0")


@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_cpu_template(ALL_CPU_TEMPLATES)
@pin_hotplug_ports(2)
def test_hotplug_net(uvm_any):
    """
    Test hotplugging a net device after VM start.
    Test that the device appears in lspci and is usable.
    Test that invalid hotplug request are rejected.
    Test hot-unplugging the device, on backends that support it.
    """
    vm = uvm_any

    # Snapshot lspci output before hotplug
    _, lspci_before, _ = vm.ssh.check_output("lspci -n")

    # Hotplug a network device
    iface1 = net_tools.NetIfaceConfig.with_id(1)
    vm.netns.add_tap(iface1.tap_name, ip=f"{iface1.host_ip}/{iface1.netmask_len}")
    if vm.backend is VM_BACKEND_KVM:
        with pytest.raises(RuntimeError) as exc_info:
            vm.api.network.put(
                iface_id=iface1.dev_name,
                host_dev_name=iface1.tap_name,
                guest_mac=iface1.guest_mac,
                dmb_size_mib=64,
            )
        assert exc_info.value.args[2].status_code == HTTPStatus.BAD_REQUEST
        error = str(exc_info.value.args[0])
        assert "dmb_size_mib" in error
        assert iface1.dev_name in error
        assert iface1.dev_name not in {
            iface["iface_id"]
            for iface in vm.api.vm_config.get().json()["network-interfaces"]
        }

    vm.api.network.put(
        iface_id=iface1.dev_name,
        host_dev_name=iface1.tap_name,
        guest_mac=iface1.guest_mac,
    )
    if vm.backend is VM_BACKEND_KVM:
        ifaces = {
            iface["iface_id"]: iface
            for iface in vm.api.vm_config.get().json()["network-interfaces"]
        }
        assert "dmb_size_mib" not in ifaces[iface1.dev_name]

    time.sleep(PLUG_SLEEP)

    # Verify a new net device entry appeared in lspci
    _, lspci_after, _ = vm.ssh.check_output("lspci -n")
    new_entries = set(lspci_after.splitlines()) - set(lspci_before.splitlines())
    assert len(new_entries) == 1
    entry = new_entries.pop()
    assert f"{VIRTIO_PCI_VENDOR_ID:04x}:{VIRTIO_PCI_DEVICE_ID_NET:04x}" in entry

    # Discover the net interface name from the PCI BDF via sysfs
    bdf = entry.split()[0]
    _, iface_name, _ = vm.ssh.check_output(
        f"ls /sys/bus/pci/devices/0000:{bdf}/virtio*/net/"
    )
    iface_name = iface_name.strip()

    # Verify the hotplugged interface is usable
    vm.ssh.check_output(f"ip link show {iface_name}")
    vm.ssh.check_output(
        f"ip addr add {iface1.guest_ip}/{iface1.netmask_len} dev {iface_name}"
    )
    vm.ssh.check_output(f"ip link set {iface_name} up")

    # Ping the host from the guest through the hotplugged interface
    _, stdout, _ = vm.ssh.check_output(f"ping -c 3 -W 3 {iface1.host_ip}")
    assert "3 packets transmitted, 3 received" in stdout

    # Hotplugging a device with a duplicate ID must be rejected
    iface2 = net_tools.NetIfaceConfig.with_id(2)
    with pytest.raises(RuntimeError, match="device with duplicate id"):
        vm.api.network.put(
            iface_id=iface1.dev_name,
            host_dev_name=iface2.tap_name,
            guest_mac=iface2.guest_mac,
        )

    # Hotplugging a device with a duplicate MAC must be rejected
    with pytest.raises(RuntimeError, match="The MAC address is already in use"):
        vm.api.network.put(
            iface_id=iface2.dev_name,
            host_dev_name=iface2.tap_name,
            guest_mac=iface1.guest_mac,
        )

    # Hotplugging a device that reuses the same TAP must be rejected
    with pytest.raises(RuntimeError, match="Resource busy"):
        vm.api.network.put(
            iface_id=iface2.dev_name,
            host_dev_name=iface1.tap_name,
            guest_mac=iface2.guest_mac,
        )

    # Hotplugging with a non-existent tap device must be rejected
    with pytest.raises(RuntimeError, match="Open tap device failed"):
        vm.api.network.put(
            iface_id="eth_bad",
            host_dev_name="nonexistent_tap",
        )

    # Verify no further devices appeared after the rejected requests
    time.sleep(PLUG_SLEEP)
    _, lspci_final, _ = vm.ssh.check_output("lspci -n")
    assert lspci_final == lspci_after

    if not vm.backend.supports_hot_unplug:
        return

    # Unplugging a non-existent device must be rejected
    with pytest.raises(RuntimeError, match="Device with id: nonexistent not found"):
        vm.api.network.delete("nonexistent")

    # Unplug the net device
    vm.api.network.delete(iface1.dev_name)

    # Verify the device is gone
    wait_for_device_unplug(vm, iface1.dev_name)
    _, lspci_after_unplug, _ = vm.ssh.check_output("lspci -n")
    assert lspci_after_unplug == lspci_before

    # Unplugging the same device again must be rejected
    with pytest.raises(
        RuntimeError, match=f"Device with id: {iface1.dev_name} not found"
    ):
        vm.api.network.delete(iface1.dev_name)


# KVM-only: virtio-pmem has no Nitro Enclave transport.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
def test_unplug_root_pmem(microvm_factory, vm_backend, guest_kernel, rootfs):
    """
    Unplugging the root pmem device must be rejected.
    """
    vm = microvm_factory.build(guest_kernel, rootfs, pci=True, backend=vm_backend)
    vm.memory_monitor = None
    vm.monitors = []
    vm.spawn()
    vm.basic_config(add_root_device=False)
    vm.add_pmem("pmem_root", rootfs, root_device=True)
    vm.add_net_iface()
    vm.start()

    with pytest.raises(RuntimeError, match="Device 'pmem_root' is not removable"):
        vm.api.pmem.delete("pmem_root")


# KVM-only: pinned to MMIO, and hotplugs virtio-pmem. Enclaves have neither.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_pci(False)
@pin_cpu_template(ALL_CPU_TEMPLATES)
def test_hotplug_no_pci(uvm_any):
    """
    Hotplugging and unplugging any device type must be rejected when PCI is not
    enabled.
    """
    vm = uvm_any

    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "disk"), size=4)

    with pytest.raises(RuntimeError, match="PCI is not enabled"):
        vm.api.drive.put(
            drive_id="block0",
            path_on_host=vm.create_jailed_resource(host_file.path),
            is_root_device=False,
            is_read_only=False,
        )

    with pytest.raises(RuntimeError, match="PCI is not enabled"):
        vm.api.pmem.put(
            id="pmem0",
            path_on_host=vm.create_jailed_resource(host_file.path),
            root_device=False,
            read_only=False,
        )

    iface1 = net_tools.NetIfaceConfig.with_id(1)
    vm.netns.add_tap(iface1.tap_name, ip=f"{iface1.host_ip}/{iface1.netmask_len}")
    with pytest.raises(RuntimeError, match="PCI is not enabled"):
        vm.api.network.put(
            iface_id=iface1.dev_name,
            host_dev_name=iface1.tap_name,
            guest_mac=iface1.guest_mac,
        )

    with pytest.raises(RuntimeError, match="PCI is not enabled"):
        vm.api.drive.delete("block0")

    with pytest.raises(RuntimeError, match="PCI is not enabled"):
        vm.api.pmem.delete("pmem0")

    with pytest.raises(RuntimeError, match="PCI is not enabled"):
        vm.api.network.delete("eth0")


# KVM-only: snapshot/restore is not available on enclave VMs.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_cpu_template(ALL_CPU_TEMPLATES)
@pin_hotplug_ports(2)
def test_hotplug_preserved_after_snapshot(uvm_any, microvm_factory):
    """
    Test that a hotplugged device survives a full snapshot/restore cycle.
    """
    vm = uvm_any

    # Snapshot lspci output before hotplug
    _, lspci_before, _ = vm.ssh.check_output("lspci -n")

    # Hotplug a block device
    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)
    vm.api.drive.put(
        drive_id="block0",
        path_on_host=vm.create_jailed_resource(host_file.path),
        is_root_device=False,
        is_read_only=False,
        num_queues=1,
    )
    vm.disks["block0"] = host_file.path

    time.sleep(PLUG_SLEEP)

    # Take a full snapshot and restore
    snapshot = vm.snapshot_full()
    restored_vm = microvm_factory.build_from_snapshot(snapshot)
    restored_vm.resume()

    # Verify a new virtio-block device entry appeared in lspci
    _, lspci_after, _ = restored_vm.ssh.check_output("lspci -n")
    new_entries = set(lspci_after.splitlines()) - set(lspci_before.splitlines())
    assert len(new_entries) == 1
    entry = new_entries.pop()
    assert f"{VIRTIO_PCI_VENDOR_ID:04x}:{VIRTIO_PCI_DEVICE_ID_BLOCK:04x}" in entry

    # Discover the block device node from the PCI BDF via sysfs
    bdf = entry.split()[0]
    _, dev_name, _ = restored_vm.ssh.check_output(
        f"ls /sys/bus/pci/devices/0000:{bdf}/virtio*/block/"
    )
    dev_path = f"/dev/{dev_name.strip()}"

    # Ensure the device is usable by writing a file to it and reading it back
    restored_vm.ssh.check_output("mkdir -p /tmp/block0_mnt")
    restored_vm.ssh.check_output(f"mount {dev_path} /tmp/block0_mnt")
    restored_vm.ssh.check_output("echo hotplug_test > /tmp/block0_mnt/test")
    _, stdout, _ = restored_vm.ssh.check_output("cat /tmp/block0_mnt/test")
    assert stdout.strip() == "hotplug_test"


# KVM-only: snapshotting is not available on enclave VMs.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_hotplug_ports(2)
def test_unplug_after_snapshot(uvm_any, microvm_factory):
    """
    Test that devices hotplugged before a snapshot can be unplugged after the
    restore, both gracefully and forcefully.
    """
    vm = uvm_any

    _, lspci_before, _ = vm.ssh.check_output("lspci -n")
    before = set(lspci_before.splitlines())

    file0 = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)
    file1 = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block1"), size=4)
    plug_block(vm, "block0", file0)
    plug_block(vm, "block1", file1)
    time.sleep(PLUG_SLEEP)

    snapshot = vm.snapshot_full()
    restored_vm = microvm_factory.build_from_snapshot(snapshot)

    _, lspci_restored, _ = restored_vm.ssh.check_output("lspci -n")
    assert len(set(lspci_restored.splitlines()) - before) == 2

    # Without force the restored guest has to act on the restored slot state
    restored_vm.api.drive.delete("block0")
    assert "block0" in attached_devices(restored_vm)

    wait_for_device_unplug(restored_vm, "block0")

    # With force the device is gone as soon as the call returns
    restored_vm.api.drive.delete("block1", force=True)
    assert "block1" not in attached_devices(restored_vm)

    wait_for_lspci(restored_vm, before)


# KVM-only: snapshotting is not available on enclave VMs.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_hotplug_ports(2)
def test_pending_plug_completes_after_restore(uvm_any, microvm_factory):
    """
    Test that a hot-plug which is still pending when the snapshot is taken is
    completed by the restored VM.
    """
    vm = uvm_any

    _, lspci_before, _ = vm.ssh.check_output("lspci -n")
    before = set(lspci_before.splitlines())

    # Snapshot within the window the guest takes to bring the device up
    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)
    plug_block(vm, "block0", host_file)

    snapshot = vm.snapshot_full()
    restored_vm = microvm_factory.build_from_snapshot(snapshot)

    # The restored guest finishes the enumeration
    time.sleep(PLUG_SLEEP)
    assert "block0" in attached_devices(restored_vm)
    _, lspci_restored, _ = restored_vm.ssh.check_output("lspci -n")
    new_entries = set(lspci_restored.splitlines()) - before
    assert len(new_entries) == 1
    entry = new_entries.pop()
    assert f"{VIRTIO_PCI_VENDOR_ID:04x}:{VIRTIO_PCI_DEVICE_ID_BLOCK:04x}" in entry


# KVM-only: snapshotting is not available on enclave VMs.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_hotplug_ports(2)
def test_pending_unplug_completes_after_restore(uvm_any, microvm_factory):
    """
    Test that a graceful unplug which is still pending when the snapshot is
    taken is completed by the restored VM.
    """
    vm = uvm_any

    _, lspci_before, _ = vm.ssh.check_output("lspci -n")
    before = set(lspci_before.splitlines())

    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)
    plug_block(vm, "block0", host_file)
    time.sleep(PLUG_SLEEP)

    # The guest has to have brought the device up before we ask for it back
    _, lspci_plugged, _ = vm.ssh.check_output("lspci -n")
    assert len(set(lspci_plugged.splitlines()) - before) == 1

    # Snapshot within the window the guest takes to let the device go
    vm.api.drive.delete("block0")
    assert "block0" in attached_devices(vm)

    snapshot = vm.snapshot_full()
    assert "block0" in attached_devices(vm)

    restored_vm = microvm_factory.build_from_snapshot(snapshot)

    # The restored guest finishes the removal
    wait_for_device_unplug(restored_vm, "block0")
    _, lspci_restored, _ = restored_vm.ssh.check_output("lspci -n")
    assert set(lspci_restored.splitlines()) == before


# 32 root bus slots - host bridge, block and net on the primary bus
HOTPLUG_PORTS = 29


@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_cpu_template(ALL_CPU_TEMPLATES)
@pin_hotplug_ports(HOTPLUG_PORTS)
def test_hotplug_max_devices(uvm_any):
    """
    Test that hotplugging past the backend's device ceiling is rejected, and,
    on backends that support hot-unplug, that the freed slots are reusable.

    The ceiling and the resulting error are backend-specific: KVM runs out of
    the PCIe root ports reserved for hot-plug, an enclave runs out of NE device
    slots.
    """
    vm = uvm_any

    if vm.backend.is_enclave:
        free_slots = max_devices(vm) - count_vmm_virtio_devices(vm)
        expected_error = "NE_ADD_DEVICE"
    else:
        free_slots = HOTPLUG_PORTS
        expected_error = "No PCIe root port is free"

    _, lspci_initial, _ = vm.ssh.check_output("lspci -n")
    initial = set(lspci_initial.strip().splitlines())

    def plug(drive_id):
        host_file = drive_tools.FilesystemFile(
            os.path.join(vm.fsfiles, drive_id), size=1
        )
        vm.api.drive.put(
            drive_id=drive_id,
            path_on_host=vm.create_jailed_resource(host_file.path),
            is_root_device=False,
            is_read_only=False,
        )
        time.sleep(PLUG_SLEEP)

    for i in range(free_slots):
        plug(f"block{i}")

    # Verify every slot is taken
    _, lspci_full, _ = vm.ssh.check_output("lspci -n")
    assert len(set(lspci_full.strip().splitlines()) - initial) == free_slots

    # The next hotplug must fail - no slot left
    with pytest.raises(RuntimeError, match=expected_error):
        plug("block_overflow")

    if not vm.backend.supports_hot_unplug:
        return

    # Unplug all hotplugged devices
    for i in range(free_slots):
        vm.api.drive.delete(f"block{i}")
    for i in range(free_slots):
        wait_for_device_unplug(vm, f"block{i}")

    # Verify we're back to the initial number of devices
    _, lspci, _ = vm.ssh.check_output("lspci -n")
    assert set(lspci.strip().splitlines()) == initial

    # Re-plug all devices to verify the slots were truly freed
    for i in range(free_slots):
        plug(f"block_re{i}")

    # Verify every slot is taken again
    _, lspci, _ = vm.ssh.check_output("lspci -n")
    assert len(set(lspci.strip().splitlines()) - initial) == free_slots


# KVM-only: vhost-user devices are not supported on enclave VMs.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
def test_hotplug_vhost_user(microvm_factory, guest_kernel, rootfs, pci_enabled):
    """A vhost-user block device can be hotplugged to a VM booted with one.

    Booting with a vhost-user drive makes guest memory memfd-backed, which is
    what the backend of the hotplugged drive maps. The new drive must appear in
    the guest and hold data through the backend.
    """
    vm = microvm_factory.build(
        guest_kernel, None, pci=pci_enabled, monitor_memory=False
    )
    vm.ssh_key = rootfs.with_suffix(".id_rsa")
    vm.spawn()
    vm.basic_config(add_root_device=False, pcie_hotplug_ports=1)
    vm.add_vhost_user_drive("rootfs", rootfs, is_root_device=True, is_read_only=True)
    vm.add_net_iface()
    vm.start()

    _, before, _ = vm.ssh.check_output("ls /sys/block")
    fs = drive_tools.FilesystemFile(size=16)
    vm.add_vhost_user_drive("scratch", fs.path)

    time.sleep(PLUG_SLEEP)
    _, after, _ = vm.ssh.check_output("ls /sys/block")
    new = set(after.split()) - set(before.split())
    assert len(new) == 1, new
    dev = f"/dev/{new.pop()}"

    # The rootfs is read-only; /tmp is writable. Remount before reading back so
    # the data comes from the backend rather than the guest page cache.
    vm.ssh.check_output(f"mkfs.ext4 {dev}")
    vm.ssh.check_output(f"mkdir -p /tmp/scratch && mount {dev} /tmp/scratch")
    vm.ssh.check_output("echo vhost_user_hotplug > /tmp/scratch/probe")
    vm.ssh.check_output(f"umount /tmp/scratch && mount {dev} /tmp/scratch")
    assert (
        vm.ssh.check_output("cat /tmp/scratch/probe").stdout.strip()
        == "vhost_user_hotplug"
    )
    vm.ssh.check_output("umount /tmp/scratch")


# KVM-only: vhost-user devices are not supported on enclave VMs.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
@pin_pci(True)
def test_hotplug_vhost_user_rejected(uvm_any):
    """Hotplugging a vhost-user block device is rejected when the backend could
    not map guest memory.

    Guest memory is memfd-backed only when a vhost-user device is configured
    before boot. A VM booted without one has anonymous memory, and a VM
    restored from a snapshot file has a private mapping of a read-only
    descriptor. The request used to succeed and the device then failed to
    activate.
    """
    vm = uvm_any

    with pytest.raises(RuntimeError) as exc:
        vm.api.drive.put(
            drive_id="vub0",
            socket="/tmp/nonexistent-vhost-user.sock",
            is_root_device=False,
        )
    assert exc.value.args[2].status_code == HTTPStatus.BAD_REQUEST
    assert "guest memory that a backend can map shared" in str(exc.value)


# KVM-only: hot-unplug is not available on enclave VMs.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_hotplug_ports(2)
def test_hotplug_force_unplug(uvm_any):
    """
    A forced unplug removes the device without waiting for the guest, while a
    plain one leaves it in place until the guest lets it go.
    """
    vm = uvm_any

    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)

    def plug(drive_id):
        vm.api.drive.put(
            drive_id=drive_id,
            path_on_host=vm.create_jailed_resource(host_file.path),
            is_root_device=False,
            is_read_only=False,
        )

    _, lspci_before, _ = vm.ssh.check_output("lspci -n")
    before = set(lspci_before.splitlines())

    plug("block0")
    time.sleep(PLUG_SLEEP)
    _, lspci_after, _ = vm.ssh.check_output("lspci -n")
    assert len(set(lspci_after.splitlines()) - before) == 1

    # Without force the device is still there when the call returns, until
    # the guest acts on the notification.
    vm.api.drive.delete("block0")
    assert "block0" in attached_devices(vm)

    wait_for_device_unplug(vm, "block0")
    _, lspci_unplugged, _ = vm.ssh.check_output("lspci -n")
    assert set(lspci_unplugged.splitlines()) == before

    # Plug a new device
    plug("block1")
    time.sleep(PLUG_SLEEP)
    _, lspci_refilled, _ = vm.ssh.check_output("lspci -n")
    assert len(set(lspci_refilled.splitlines()) - before) == 1

    # With force-detach the device is gone immediately
    vm.api.drive.delete("block1", force=True)
    assert "block1" not in attached_devices(vm)

    # Even though Firecracker removes the device immediately it still takes
    # some time for the guest to receive the notification and update its view
    wait_for_lspci(vm, before)


# KVM-only: hot-unplug is not available on enclave VMs.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_hotplug_ports(2)
def test_double_unplug_request(uvm_any):
    """
    Test that a second unplug request for a device the guest has not released
    yet is accepted and does not cancel the removal.
    """
    vm = uvm_any

    _, lspci_before, _ = vm.ssh.check_output("lspci -n")
    before = set(lspci_before.splitlines())

    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)
    plug_block(vm, "block0", host_file)
    time.sleep(PLUG_SLEEP)

    # A second Attention Button shouldn't cancel the removal
    vm.api.drive.delete("block0")
    vm.api.drive.delete("block0")

    wait_for_device_unplug(vm, "block0")
    _, lspci_unplugged, _ = vm.ssh.check_output("lspci -n")
    assert set(lspci_unplugged.splitlines()) == before

    # Once the device is gone it is no longer known
    with pytest.raises(RuntimeError, match="Device with id: block0 not found"):
        vm.api.drive.delete("block0")


# KVM-only: enclaves have no pause/resume lifecycle.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
@pin_hotplug_ports(2)
def test_hotplug_while_paused(uvm_any):
    """
    Test that hotplug and unplug requests issued while the VM is paused take
    effect once it is resumed.
    """
    vm = uvm_any

    _, lspci_before, _ = vm.ssh.check_output("lspci -n")
    before = set(lspci_before.splitlines())

    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)

    vm.pause()
    plug_block(vm, "block0", host_file)
    vm.resume()

    time.sleep(PLUG_SLEEP)
    _, lspci_after, _ = vm.ssh.check_output("lspci -n")
    assert len(set(lspci_after.splitlines()) - before) == 1

    vm.pause()
    vm.api.drive.delete("block0")

    # A paused guest cannot acknowledge the removal
    time.sleep(UNPLUG_SLEEP)
    assert "block0" in attached_devices(vm)

    vm.resume()

    wait_for_device_unplug(vm, "block0")
    _, lspci_unplugged, _ = vm.ssh.check_output("lspci -n")
    assert set(lspci_unplugged.splitlines()) == before


# KVM-only: exercises KVM's reserved PCIe root ports; the NE hypervisor
# provides an enclave's.
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_pci(True)
def test_hotplug_without_ports(uvm_any):
    """
    With no root ports reserved, hot-plug is rejected and says what to do.
    """
    vm = uvm_any

    host_file = drive_tools.FilesystemFile(os.path.join(vm.fsfiles, "block0"), size=4)
    with pytest.raises(RuntimeError, match="No PCIe root port is free"):
        vm.api.drive.put(
            drive_id="block0",
            path_on_host=vm.create_jailed_resource(host_file.path),
            is_root_device=False,
            is_read_only=False,
        )
