# Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Tests for verifying the virtio-mem is working correctly

This file also contains functional tests for virtio-mem because they need to be
run on an ag=1 host due to the use of HugePages.
"""

import filecmp

import pytest
from tenacity import Retrying, retry_if_exception_type, stop_after_delay, wait_fixed

from framework.artifacts import GUEST_KERNEL_DEFAULT, pin_guest_kernel
from framework.guest_stats import MeminfoGuest
from framework.microvm import SnapshotType
from framework.properties import global_props
from framework.utils import get_resident_memory, make_guest_dirty_memory
from framework.utils_hugepages import HugePagesConfig, supports_hugetlbfs_discard
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

MEMHP_BOOTARGS = "console=ttyS0 reboot=k panic=1 memhp_default_state=online_movable"
DEFAULT_CONFIG = {"total_size_mib": 1024, "slot_size_mib": 128, "block_size_mib": 2}

pytestmark = pin_guest_kernel(GUEST_KERNEL_DEFAULT)


def uvm_booted_memhp(
    uvm,
    rootfs,
    _microvm_factory,
    vhost_user,
    memhp_config,
    huge_pages,
    _uffd_handler,
    snapshot_type,
):
    """Boots a VM with the given memory hotplugging config"""

    uvm.spawn()
    uvm.memory_monitor = None
    uvm_config = {
        "boot_args": MEMHP_BOOTARGS,
        "huge_pages": huge_pages,
        # we need enough memory to be able to hotplug up to 16GB
        "mem_size_mib": 512,
    }
    if vhost_user:
        # We need to setup ssh keys manually because we did not specify rootfs
        # in microvm_factory.build method
        ssh_key = rootfs.with_suffix(".id_rsa")
        uvm.ssh_key = ssh_key
        uvm.basic_config(
            **uvm_config,
            add_root_device=False,
            track_dirty_pages=(
                snapshot_type.needs_dirty_page_tracking if snapshot_type else False
            ),
        )
        uvm.add_vhost_user_drive(
            "rootfs", rootfs, is_root_device=True, is_read_only=True
        )
    else:
        uvm.basic_config(**uvm_config)

    uvm.api.memory_hotplug.put(**memhp_config)
    uvm.add_net_iface()
    uvm.start()
    return uvm


def uvm_resumed_memhp(
    uvm,
    rootfs,
    microvm_factory,
    vhost_user,
    memhp_config,
    huge_pages,
    uffd_handler,
    snapshot_type,
):
    """Restores a VM with the given memory hotplugging config after booting and snapshotting"""
    if vhost_user:
        pytest.skip("vhost-user doesn't support snapshot/restore")
    if huge_pages == HugePagesConfig.HUGETLBFS_2MB and not uffd_handler:
        pytest.skip("Hugepages requires a UFFD handler")
    uvm = uvm_booted_memhp(
        uvm,
        rootfs,
        microvm_factory,
        vhost_user,
        memhp_config,
        huge_pages,
        None,
        snapshot_type,
    )
    snapshot = uvm.make_snapshot(snapshot_type)
    uvm2 = microvm_factory.build_from_snapshot(snapshot, uffd_handler_name=uffd_handler)
    uvm2.memory_monitor = None

    return uvm2


@pytest.fixture(
    params=[
        (uvm_booted_memhp, False, HugePagesConfig.NONE, None, None),
        (uvm_booted_memhp, False, HugePagesConfig.TRANSPARENT, None, None),
        (uvm_booted_memhp, False, HugePagesConfig.HUGETLBFS_2MB, None, None),
        (uvm_booted_memhp, True, HugePagesConfig.NONE, None, None),
        (uvm_resumed_memhp, False, HugePagesConfig.NONE, None, SnapshotType.FULL),
        (uvm_resumed_memhp, False, HugePagesConfig.NONE, None, SnapshotType.DIFF),
        (
            uvm_resumed_memhp,
            False,
            HugePagesConfig.NONE,
            None,
            SnapshotType.DIFF_MINCORE,
        ),
        (
            uvm_resumed_memhp,
            False,
            HugePagesConfig.TRANSPARENT,
            None,
            SnapshotType.FULL,
        ),
        (
            uvm_resumed_memhp,
            False,
            HugePagesConfig.NONE,
            "on_demand",
            SnapshotType.FULL,
        ),
        (
            uvm_resumed_memhp,
            False,
            HugePagesConfig.HUGETLBFS_2MB,
            "on_demand",
            SnapshotType.FULL,
        ),
    ],
    ids=[
        "booted",
        "booted-thp",
        "booted-huge-pages",
        "booted-vhost-user",
        "resumed",
        "resumed-diff",
        "resumed-mincore",
        "resumed-thp",
        "resumed-uffd",
        "resumed-uffd-huge-pages",
    ],
)
def uvm_any_memhp(request, uvm, rootfs, microvm_factory):
    """Fixture that yields a booted or resumed VM with memory hotplugging"""
    ctor, vhost_user, huge_pages, uffd_handler, snapshot_type = request.param
    yield ctor(
        uvm,
        rootfs,
        microvm_factory,
        vhost_user,
        DEFAULT_CONFIG,
        huge_pages,
        uffd_handler,
        snapshot_type,
    )


def validate_metrics(uvm):
    """Validates that there are no fails in the metrics"""
    metrics_to_check = ["plug_fails", "unplug_fails", "unplug_all_fails", "state_fails"]
    if supports_hugetlbfs_discard():
        metrics_to_check.append("unplug_discard_fails")
    uvm.flush_metrics()
    for metrics in uvm.get_all_metrics():
        for k in metrics_to_check:
            assert (
                metrics["memory_hotplug"][k] == 0
            ), f"{k}={metrics[k]} is greater than zero"


def check_device_detected(uvm):
    """
    Check that the guest kernel has enabled virtio-mem.
    """
    hp_config = uvm.api.memory_hotplug.get().json()
    _, stdout, _ = uvm.ssh.check_output("dmesg | grep 'virtio_mem'")
    for line in stdout.splitlines():
        _, key, value = line.strip().split(":")
        key = key.strip()
        value = int(value.strip(), base=0)
        match key:
            case "start address":
                assert value >= (512 << 30), "start address isn't in past MMIO64 region"
            case "region size":
                assert (
                    value == hp_config["total_size_mib"] << 20
                ), "region size doesn't match"
            case "device block size":
                assert (
                    value == hp_config["block_size_mib"] << 20
                ), "block size doesn't match"
            case "plugged size":
                assert value == 0, "plugged size doesn't match"
            case "requested size":
                assert value == 0, "requested size doesn't match"
            case _:
                continue


def check_memory_usable(uvm):
    """Allocates memory to verify it's usable (5% margin to avoid OOM-kill)"""
    mem_available = MeminfoGuest(uvm).get().mem_available.mib()
    # try to allocate 95% of available memory
    amount_mib = int(mem_available * 95 / 100)

    make_guest_dirty_memory(uvm.ssh, amount_mib)


def check_hotplug(uvm, requested_size_mib, base_mib):
    """Verifies memory can be hot(un)plugged"""
    meminfo = MeminfoGuest(uvm)
    uvm.hotplug_memory(requested_size_mib)

    # verify guest driver received the request
    _, stdout, _ = uvm.ssh.check_output(
        "dmesg | grep 'virtio_mem' | grep 'requested size' | tail -1"
    )
    assert (
        int(stdout.strip().split(":")[-1].strip(), base=0) == requested_size_mib << 20
    )

    for attempt in Retrying(
        retry=retry_if_exception_type(AssertionError),
        stop=stop_after_delay(5),
        wait=wait_fixed(1),
        reraise=True,
    ):
        with attempt:
            # verify guest driver executed the request
            mem_total_after = meminfo.get().mem_total.mib()
            assert mem_total_after == base_mib + requested_size_mib


def check_hotunplug(uvm, requested_size_mib, base_mib):
    """Verifies memory can be hotunplugged and gets released"""

    rss_before = get_resident_memory(uvm.ps)

    check_hotplug(uvm, requested_size_mib, base_mib)

    rss_after = get_resident_memory(uvm.ps)

    print(f"RSS before: {rss_before}, after: {rss_after}")

    huge_pages = HugePagesConfig(uvm.api.machine_config.get().json()["huge_pages"])
    if huge_pages == HugePagesConfig.NONE or supports_hugetlbfs_discard():
        assert rss_after < rss_before, "RSS didn't decrease"


def writable_anon_vmas(uvm, min_size):
    """Address ranges of writable anonymous VMAs of at least `min_size` bytes in the VMM process"""
    ranges = set()
    # /proc/<pid>/maps lists host virtual addresses, so we can't find the guest region by its guest
    # physical address; callers diff this set across a plug/unplug cycle instead.
    with open(f"/proc/{uvm.firecracker_pid}/maps", encoding="utf-8") as f:
        for line in f:
            fields = line.split()
            addr_range, perms = fields[0], fields[1]
            pathname = fields[5] if len(fields) >= 6 else ""
            if perms != "rw-p" or pathname:
                continue
            start, end = (int(x, 16) for x in addr_range.split("-"))
            if end - start >= min_size:
                ranges.add(addr_range)
    return ranges


@pin_vm_backend(VM_BACKEND_KVM)
def test_virtio_mem_hotplug_hotunplug(uvm_any_memhp):
    """
    Check that memory can be hotplugged into the VM.
    """
    uvm = uvm_any_memhp
    check_device_detected(uvm)
    base_mib = MeminfoGuest(uvm).get().mem_total.mib()

    check_hotplug(uvm, 1024, base_mib)
    check_memory_usable(uvm)

    check_hotunplug(uvm, 0, base_mib)

    # Check it works again
    check_hotplug(uvm, 1024, base_mib)
    check_memory_usable(uvm)

    validate_metrics(uvm)


@pin_vm_backend(VM_BACKEND_KVM)
def test_unplug_keeps_region_protected(uvm_any_memhp):
    """
    Check that a plug/unplug cycle leaves unplugged memory PROT_NONE, not writable anonymous.
    """
    uvm = uvm_any_memhp
    total_mib = uvm.api.memory_hotplug.get().json()["total_size_mib"]
    slot_bytes = uvm.api.memory_hotplug.get().json()["slot_size_mib"] << 20

    before = writable_anon_vmas(uvm, slot_bytes)
    uvm.hotplug_memory(total_mib)
    uvm.hotplug_memory(0)
    after = writable_anon_vmas(uvm, slot_bytes)

    assert after <= before, (
        f"plug/unplug left new writable anonymous mapping(s): {after - before}; "
        "PROT_NONE was not restored on unplugged slots"
    )

    validate_metrics(uvm)


@pin_vm_backend(VM_BACKEND_KVM)
@pytest.mark.parametrize(
    "memhp_config",
    [
        {"total_size_mib": 256, "slot_size_mib": 128, "block_size_mib": 64},
        {"total_size_mib": 256, "slot_size_mib": 128, "block_size_mib": 128},
        {"total_size_mib": 256, "slot_size_mib": 256, "block_size_mib": 64},
        {"total_size_mib": 256, "slot_size_mib": 256, "block_size_mib": 256},
    ],
    ids=["all_different", "slot_sized_block", "single_slot", "single_block"],
)
def test_virtio_mem_configs(uvm, memhp_config):
    """
    Check that the virtio mem device is working as expected for different configs
    """
    uvm = uvm_booted_memhp(uvm, None, None, False, memhp_config, None, None, None)
    if not uvm.pci_enabled:
        pytest.skip(
            "Skip tests on MMIO transport to save time as we don't expect any difference."
        )

    check_device_detected(uvm)
    base_mib = MeminfoGuest(uvm).get().mem_total.mib()

    for size in range(
        0, memhp_config["total_size_mib"] + 1, memhp_config["block_size_mib"]
    ):
        check_hotplug(uvm, size, base_mib)

    check_memory_usable(uvm)

    for size in range(
        memhp_config["total_size_mib"] - memhp_config["block_size_mib"],
        -1,
        -memhp_config["block_size_mib"],
    ):
        check_hotunplug(uvm, size, base_mib)

    validate_metrics(uvm)


@pin_vm_backend(VM_BACKEND_KVM)
@pytest.mark.parametrize("track_dirty_pages", [True, False])
def test_diff_snapshot_after_unplug(uvm, track_dirty_pages):
    """
    Check that a diff snapshot stores the memory that an unplug discarded.

    A diff snapshot merged onto its base must give the same memory file as a
    full snapshot taken at the same moment, after an unplug that leaves its
    slots plugged, after whole slots were unplugged, and after they were
    plugged again.
    """
    if not uvm.pci_enabled:
        pytest.skip(
            "Skip tests on MMIO transport to save time as we don't expect any difference."
        )
    uvm.spawn()
    uvm.memory_monitor = None
    uvm.basic_config(
        boot_args=MEMHP_BOOTARGS, mem_size_mib=512, track_dirty_pages=track_dirty_pages
    )
    uvm.api.memory_hotplug.put(total_size_mib=256, slot_size_mib=128, block_size_mib=2)
    uvm.add_net_iface()
    uvm.start()

    uvm.hotplug_memory(256)
    check_memory_usable(uvm)
    base = uvm.snapshot_full(mem_path="mem_base", vmstate_path="vmstate_base")
    uvm.resume()

    # 64 MiB is less than a slot, so both slots stay plugged.
    uvm.hotplug_memory(192)
    diff = uvm.snapshot_diff(mem_path="mem_diff", vmstate_path="vmstate_diff")
    full = uvm.snapshot_full(mem_path="mem_full", vmstate_path="vmstate_full")
    merged = diff.rebase_snapshot(base, use_snapshot_editor=True)
    assert filecmp.cmp(merged.mem, full.mem, shallow=False)
    uvm.resume()

    # A full snapshot leaves a hole for an unplugged slot, so the diff snapshot
    # has to write zeros for the memory that the unplug discarded.
    uvm.hotplug_memory(0)
    diff = uvm.snapshot_diff(mem_path="mem_diff2", vmstate_path="vmstate_diff2")
    full = uvm.snapshot_full(mem_path="mem_full2", vmstate_path="vmstate_full2")
    merged = diff.rebase_snapshot(merged, use_snapshot_editor=True)
    assert filecmp.cmp(merged.mem, full.mem, shallow=False)
    uvm.resume()

    uvm.hotplug_memory(256)
    diff = uvm.snapshot_diff(mem_path="mem_diff3", vmstate_path="vmstate_diff3")
    full = uvm.snapshot_full(mem_path="mem_full3", vmstate_path="vmstate_full3")
    merged = diff.rebase_snapshot(merged, use_snapshot_editor=True)
    assert filecmp.cmp(merged.mem, full.mem, shallow=False)

    validate_metrics(uvm)


@pin_vm_backend(VM_BACKEND_KVM)
def test_snapshot_restore_persistence(uvm, microvm_factory, snapshot_type):
    """
    Check that hotplugged memory is persisted across snapshot/restore.
    """
    if not uvm.pci_enabled:
        pytest.skip(
            "Skip tests on MMIO transport to save time as we don't expect any difference."
        )
    uvm = uvm_booted_memhp(
        uvm,
        None,
        microvm_factory,
        False,
        DEFAULT_CONFIG,
        None,
        None,
        snapshot_type,
    )

    uvm.hotplug_memory(1024)

    # Increase /dev/shm size as it defaults to half of the boot memory
    uvm.ssh.check_output("mount -o remount,size=1024M -t tmpfs tmpfs /dev/shm")

    uvm.ssh.check_output("dd if=/dev/urandom of=/dev/shm/mem_hp_test bs=1M count=1024")

    _, checksum_before, _ = uvm.ssh.check_output("sha256sum /dev/shm/mem_hp_test")

    snapshot = uvm.make_snapshot(snapshot_type)
    restored_vm = microvm_factory.build_from_snapshot(snapshot)

    _, checksum_after, _ = restored_vm.ssh.check_output(
        "sha256sum /dev/shm/mem_hp_test"
    )

    assert checksum_before == checksum_after, "Checksums didn't match"

    validate_metrics(restored_vm)


@pin_vm_backend(VM_BACKEND_KVM)
def test_snapshot_restore_incremental(uvm, microvm_factory, snapshot_type):
    """
    Check that hotplugged memory is persisted across snapshot/restore.
    """
    if not uvm.pci_enabled:
        pytest.skip(
            "Skip tests on MMIO transport to save time as we don't expect any difference."
        )

    uvm = uvm_booted_memhp(
        uvm,
        None,
        microvm_factory,
        False,
        DEFAULT_CONFIG,
        None,
        None,
        snapshot_type,
    )

    hp_total_size_mib = uvm.api.memory_hotplug.get().json()["total_size_mib"]

    snapshot = uvm.make_snapshot(snapshot_type)

    hotplug_count = 16
    hp_mem_mib_per_cycle = hp_total_size_mib // hotplug_count

    # we're not using hugepages, so it's always 4KiB pages
    guest_pages_per_mib = 1024 // 4
    hp_mem_pages_per_cycle = hp_mem_mib_per_cycle * guest_pages_per_mib

    checksums = []
    for i, vm in enumerate(
        microvm_factory.build_n_from_snapshot(
            snapshot,
            hotplug_count + 1,
            incremental=True,
            use_snapshot_editor=True,
        )
    ):
        vm.memory_monitor = None

        # check checksums of previous cycles
        for j in range(i):
            _, checksum, _ = vm.ssh.check_output(f"sha256sum /dev/shm/mem_hp_test_{j}")
            assert checksum == checksums[j], f"Checksums didn't match for i={i} j={j}"

        # we run hotplug_count+1 uvms to check all the checksums at the end
        if i >= hotplug_count:
            continue

        total_hp_mem_mib = hp_mem_mib_per_cycle * (i + 1)
        vm.hotplug_memory(total_hp_mem_mib)

        # Increase /dev/shm size as it defaults to half of the boot memory
        vm.ssh.check_output(
            f"mount -o remount,size={total_hp_mem_mib}M -t tmpfs tmpfs /dev/shm"
        )

        vm.ssh.check_output(
            f"dd if=/dev/urandom of=/dev/shm/mem_hp_test_{i} bs=1M count={hp_mem_mib_per_cycle}"
        )

        _, checksum, _ = vm.ssh.check_output(f"sha256sum /dev/shm/mem_hp_test_{i}")
        checksums.append(checksum)

        # dirty a page in the middle of the hotplugged memory to verify differential snapshots
        # This is to test also the case where the page and the slots are not consecutive with the
        # one we're going to write to avoid issues like #5696.
        file_to_dirty = i // 2
        page_to_dirty = hp_mem_pages_per_cycle // 2
        vm.ssh.check_output(
            f"dd if=/dev/shm/mem_hp_test_{file_to_dirty} of=/dev/shm/mem_hp_test_{file_to_dirty} "
            f"bs=4K count=1 skip={page_to_dirty} seek={page_to_dirty} conv=notrunc"
        )

        validate_metrics(vm)


def timed_memory_hotplug(uvm, size, metrics, metric_prefix, fc_metric_name):
    """Wait for all memory hotplug events to be processed"""

    uvm.flush_metrics()

    # poll every 5ms to check completion as the fastest hotplug is around 30ms
    api_time, total_time = uvm.hotplug_memory(size, poll=0.005)

    fc_metrics = uvm.flush_metrics()

    metrics.put_metric(
        f"{metric_prefix}_api_time",
        api_time,
        unit="Seconds",
    )
    metrics.put_metric(
        f"{metric_prefix}_total_time",
        total_time,
        unit="Seconds",
    )
    metrics.put_metric(
        f"{metric_prefix}_fc_time",
        fc_metrics["memory_hotplug"][fc_metric_name]["sum_us"],
        unit="Microseconds",
    )


@pytest.mark.nonci
@pin_vm_backend(VM_BACKEND_KVM)
@pytest.mark.parametrize(
    "hotplug_size",
    [
        1024,
        4096,
        16384,
    ],
)
@pytest.mark.parametrize(
    "huge_pages",
    HugePagesConfig,
)
def test_memory_hotplug_latency(
    microvm_factory, guest_kernel, rootfs, hotplug_size, huge_pages, metrics
):
    """Test the latency of hotplugging memory"""

    for i in range(20):
        config = {
            "total_size_mib": hotplug_size,
            "slot_size_mib": 128,
            "block_size_mib": 2,
        }
        uvm = microvm_factory.build(guest_kernel, rootfs, pci=True)
        uvm = uvm_booted_memhp(uvm, None, None, False, config, huge_pages, None, None)

        if i == 0:
            metrics.set_dimensions(
                {
                    "instance": global_props.instance,
                    "cpu_model": global_props.cpu_model,
                    "host_kernel": f"linux-{global_props.host_linux_version}",
                    "performance_test": "test_memory_hotplug_latency",
                    "hotplug_size": str(hotplug_size),
                    "huge_pages": huge_pages,
                    **uvm.dimensions,
                }
            )

        timed_memory_hotplug(uvm, hotplug_size, metrics, "hotplug", "plug_agg")
        timed_memory_hotplug(uvm, 0, metrics, "hotunplug", "unplug_agg")
        timed_memory_hotplug(uvm, hotplug_size, metrics, "hotplug_2nd", "plug_agg")
        uvm.kill()


# The enclave transport does not handle virtio device reset: it never consumes
# reset_count from the info-page device entry header, so a guest driver rebind
# leaves the parent with stale queue state.
@pin_vm_backend(VM_BACKEND_KVM)
def test_device_reset(uvm):
    """
    Test that virtio-mem device reset works.

    Note: the Linux virtio-mem driver does not support rebinding when memory is
    plugged (the resource region can't be re-registered), so we reset without
    any plugged memory and verify the device is functional afterwards.
    """
    config = {"total_size_mib": 1024, "slot_size_mib": 128, "block_size_mib": 2}
    uvm = uvm_booted_memhp(uvm, None, None, False, config, None, None, None)
    base_mib = MeminfoGuest(uvm).get().mem_total.mib()

    # Reset the device via driver unbind/bind.
    virtio_dev = uvm.ssh.check_output(
        "ls -d /sys/bus/virtio/drivers/virtio_mem/virtio* | xargs -n1 basename"
    ).stdout.strip()

    uvm.ssh.check_output(
        f"echo {virtio_dev} > /sys/bus/virtio/drivers/virtio_mem/unbind"
    )
    uvm.ssh.check_output(f"echo {virtio_dev} > /sys/bus/virtio/drivers/virtio_mem/bind")

    # Verify the device is functional after reset by hotplugging memory.
    # check_hotplug() asserts that guest mem_total reflects the new size.
    check_hotplug(uvm, 256, base_mib)
