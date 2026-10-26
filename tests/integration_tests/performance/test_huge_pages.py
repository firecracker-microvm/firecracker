# Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Integration tests for Firecracker's huge pages support"""

import signal
import time
from pathlib import Path
from typing import Optional

import pytest

from framework import utils
from framework.artifacts import GUEST_KERNEL_DEFAULT, pin_guest_kernel
from framework.microvm import SnapshotType
from framework.properties import global_props
from framework.utils_ftrace import ftrace_events
from framework.utils_hugepages import HugePagesConfig
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

pytestmark = [
    pin_vm_backend(VM_BACKEND_KVM),
    pin_guest_kernel(GUEST_KERNEL_DEFAULT),
]


def check_hugetlbfs_in_use(pid: int, allocation_name: str):
    """Asserts that the process with the given `pid` is using hugetlbfs pages somewhere.

    `allocation_name` should be the name of the smaps entry for which we want to verify that huge pages are used.
    For memfd-backed guest memory, this would be "memfd:guest_mem" (the `guest_mem` part originating from the name
    we give the memfd in memory.rs), for anonymous memory this would be "/anon_hugepage".
    Note: in our testing, we do not currently configure vhost-user-blk devices, so we only exercise
    the "/anon_hugepage" case.
    """

    # Format of a sample smaps entry:
    #   7fc2bc400000-7fc2cc400000 rw-s 00000000 00:10 25488401                   /anon_hugepage
    #   Size:             262144 kB
    #   KernelPageSize:     2048 kB
    #   MMUPageSize:        2048 kB
    #   Rss:                   0 kB
    #   Pss:                   0 kB
    #   Pss_Dirty:             0 kB
    #   Shared_Clean:          0 kB
    #   Shared_Dirty:          0 kB
    #   Private_Clean:         0 kB
    #   Private_Dirty:         0 kB
    #   Referenced:            0 kB
    #   Anonymous:             0 kB
    #   LazyFree:              0 kB
    #   AnonHugePages:         0 kB
    #   ShmemPmdMapped:        0 kB
    #   FilePmdMapped:         0 kB
    #   Shared_Hugetlb:        0 kB
    #   Private_Hugetlb:   92160 kB
    #   Swap:                  0 kB
    #   SwapPss:               0 kB
    #   Locked:                0 kB
    #   THPeligible:           0
    #   ProtectionKey:         0
    cmd = f"cat /proc/{pid}/smaps | grep {allocation_name} -A 23 | grep KernelPageSize"
    _, stdout, _ = utils.check_output(cmd)

    kernel_page_size_kib = int(stdout.split()[1])
    assert kernel_page_size_kib > 4


def bind_hugetlbfs_into_jail(vm, hugetlbfs_path: Path, name: str = "hugetlbfs") -> Path:
    """Bind an existing hugetlbfs mount into a microVM jail, as `/name`, before it starts."""
    jailed_mount = Path(vm.chroot()) / name
    jailed_mount.mkdir(parents=True, exist_ok=True)
    utils.check_output(
        ["mount", "--bind", str(hugetlbfs_path), str(jailed_mount)],
        shell=False,
    )
    return jailed_mount


def test_hugetlbfs_boot(uvm):
    """Tests booting a microvm with guest memory backed by 2MB hugetlbfs pages"""

    uvm.spawn()
    uvm.basic_config(huge_pages=HugePagesConfig.HUGETLBFS_2MB, mem_size_mib=128)
    uvm.add_net_iface()
    uvm.start()

    check_hugetlbfs_in_use(
        uvm.firecracker_pid,
        "/anon_hugepage",
    )


def test_hugetlbfs_snapshot(microvm_factory, uvm, snapshot_type):
    """
    Test hugetlbfs snapshot restore via uffd

    Despite guest memory being backed by huge pages, enabling differential snapshots
    causes KVM to set up guest mappings at 4k granularity
    """

    ### Create Snapshot ###
    vm = uvm
    vm.memory_monitor = None
    vm.spawn()
    vm.basic_config(
        huge_pages=HugePagesConfig.HUGETLBFS_2MB,
        mem_size_mib=128,
        track_dirty_pages=snapshot_type.needs_dirty_page_tracking,
    )
    vm.add_net_iface()
    vm.start()

    check_hugetlbfs_in_use(vm.firecracker_pid, "/anon_hugepage")

    snapshot = vm.make_snapshot(snapshot_type)

    vm.kill()

    ### Restore Snapshot ###
    vm = microvm_factory.build()
    vm.spawn()
    vm.restore_from_snapshot(snapshot, resume=True, uffd_handler_name="on_demand")

    check_hugetlbfs_in_use(vm.firecracker_pid, "/anon_hugepage")


def mount_hugetlbfs(vm, path: Path, size: Optional[str] = None):
    """Mount a 2 MiB hugetlbfs at `path` for the jailed `vm`, limited to `size` if given."""
    options = f"pagesize=2M,uid={vm.jailer.uid},gid={vm.jailer.gid},mode=0770"
    if size is not None:
        options += f",size={size}"
    path.mkdir(exist_ok=True)
    utils.check_output(
        ["mount", "-t", "hugetlbfs", "-o", options, "none", str(path)], shell=False
    )


def test_hugetlbfs_sparse_snapshot_mount_capacity(uvm, tmp_path):
    """A full snapshot on hugetlbfs only needs huge pages for the guest's nonzero memory, which
    for a freshly booted guest fits in half of its memory. Running out fails the snapshot without
    killing Firecracker.
    """
    mem_size_mib = 1024
    mounts = {"half": f"{mem_size_mib // 2}M", "tiny": "2M"}
    host_mounts = []
    jail_mounts = []
    try:
        vm = uvm
        vm.memory_monitor = None
        for name, size in mounts.items():
            host_mount = tmp_path / name
            mount_hugetlbfs(vm, host_mount, size)
            host_mounts.append(host_mount)
            jail_mounts.append(bind_hugetlbfs_into_jail(vm, host_mount, name))
        vm.spawn()
        vm.basic_config(huge_pages=HugePagesConfig.NONE, mem_size_mib=mem_size_mib)
        vm.add_net_iface()
        vm.start()

        vm.pause()
        vm.api.snapshot_create.put(
            mem_file_path="half/mem",
            snapshot_path="vmstate",
            snapshot_type=SnapshotType.FULL.api_type,
        )
        allocated = (tmp_path / "half" / "mem").stat().st_blocks * 512
        assert 0 < allocated < mem_size_mib * 2**20 // 2

        with pytest.raises(RuntimeError, match="No space left on device"):
            vm.api.snapshot_create.put(
                mem_file_path="tiny/mem",
                snapshot_path="vmstate-tiny",
                snapshot_type=SnapshotType.FULL.api_type,
            )
        vm.resume()
        vm.ssh.check_output("true")
    finally:
        uvm.kill(might_be_dead=True)
        for mount_path in reversed(jail_mounts + host_mounts):
            utils.run_cmd(["umount", str(mount_path)], shell=False)


@pytest.mark.parametrize(
    ("source_huge_pages", "restore_huge_pages", "uffd_handler_name"),
    [
        (HugePagesConfig.NONE, HugePagesConfig.HUGETLBFS_2MB, "on_demand"),
        (HugePagesConfig.HUGETLBFS_2MB, HugePagesConfig.NONE, None),
        (HugePagesConfig.NONE, HugePagesConfig.TRANSPARENT, "on_demand"),
    ],
)
def test_snapshot_huge_pages_override(
    microvm_factory,
    uvm,
    snapshot_type,
    source_huge_pages,
    restore_huge_pages,
    uffd_handler_name,
):
    """Restore snapshots using a different huge-page configuration."""
    vm = uvm
    vm.memory_monitor = None
    vm.spawn()
    vm.basic_config(
        huge_pages=source_huge_pages,
        mem_size_mib=128,
        track_dirty_pages=snapshot_type.needs_dirty_page_tracking,
    )
    vm.add_net_iface()
    vm.start()
    snapshot = vm.make_snapshot(snapshot_type)
    vm.kill()

    vm = microvm_factory.build()
    vm.spawn()
    vm.restore_from_snapshot(
        snapshot,
        resume=True,
        huge_pages=restore_huge_pages,
        uffd_handler_name=uffd_handler_name,
    )

    assert vm.api.machine_config.get().json()["huge_pages"] == restore_huge_pages
    vm.ssh.check_output("true")
    if restore_huge_pages == HugePagesConfig.HUGETLBFS_2MB:
        check_hugetlbfs_in_use(vm.firecracker_pid, "/anon_hugepage")


@pytest.mark.parametrize("huge_pages", HugePagesConfig)
# Counts KVM exits through the host-wide kvm tracepoints, which other VMs would
# add to.
@pytest.mark.serial
def test_ept_violation_count(
    microvm_factory,
    uvm,
    metrics,
    huge_pages,
):
    """
    Tests hugetlbfs snapshot restore with a UFFD handler that pre-faults the entire guest memory
    on the first page fault. Records metrics about the number of EPT_VIOLATIONS encountered by KVM.
    """

    ### Create Snapshot ###
    vm = uvm
    vm.memory_monitor = None
    vm.spawn()
    vm.basic_config(huge_pages=huge_pages, mem_size_mib=256)
    vm.add_net_iface()
    vm.start()

    metrics.set_dimensions(
        {
            "performance_test": "test_hugetlbfs_snapshot",
            "huge_pages_config": str(huge_pages),
            **vm.dimensions,
        }
    )

    # Wait for microvm to boot. Then spawn fast_page_fault_helper to setup an environment where we can trigger
    # a lot of fast_page_faults after restoring the snapshot. This blocks until the helper has touched its
    # memory and is waiting in sigwait.
    pid = utils.start_fast_page_fault_helper(vm.ssh)

    snapshot = vm.snapshot_full()

    vm.kill()

    ### Restore Snapshot ###
    vm = microvm_factory.build()
    vm.jailer.daemonize = False
    vm.jailer.extra_args.update({"no-seccomp": None})
    vm.spawn()

    with ftrace_events("kvm:*"):
        vm.restore_from_snapshot(snapshot, resume=True, uffd_handler_name="fault_all")

        # Verify if guest can run commands, and also wake up the fast page fault helper to trigger page faults.
        vm.ssh.check_output(f"kill -s {signal.SIGUSR1} {pid}")

        # Wait for the helper to touch all its pages and exit.
        utils.wait_for_fast_page_fault_helper_output(vm.ssh, pid)

        if global_props.cpu_architecture == "x86_64":
            trace_entry = "reason EPT_VIOLATION"
            metric = "ept_violations"
        else:
            # On ARM, KVM does not differentiate why it got a guest page fault.
            # However, even in this slightly more general metric, we see a significant
            # difference between 4K and 2M pages.
            trace_entry = "kvm_guest_fault"
            metric = "guest_page_faults"

        _, metric_value, _ = utils.check_output(
            f"cat /sys/kernel/tracing/trace | grep '{trace_entry}' | wc -l"
        )

    metrics.put_metric(metric, int(metric_value), "Count")
