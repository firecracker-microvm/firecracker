# Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Basic tests scenarios for snapshot save/restore."""

# Disable pylint C0302: Too many lines in module
# pylint: disable=C0302
import dataclasses
import filecmp
import hashlib
import logging
import os
import platform
import re
import shutil
import textwrap
import time
import uuid
from pathlib import Path

import pytest

import host_tools.cargo_build as host
import host_tools.drive as drive_tools
import host_tools.network as net_tools
from framework import utils
from framework.artifacts import GUEST_KERNEL_DEFAULT, pin_guest_kernel, pin_rootfs_mode
from framework.microvm import SnapshotType
from framework.properties import global_props
from framework.utils import check_filesystem, check_output
from framework.utils_cpu_templates import ALL_CPU_TEMPLATES, pin_cpu_template
from framework.utils_hugepages import HugePagesConfig
from framework.utils_vsock import (
    ECHO_SERVER_PORT,
    VSOCK_UDS_PATH,
    _copy_vsock_data_to_guest,
    check_guest_connections,
    check_host_connections,
    make_blob,
    make_host_port_path,
    start_guest_echo_server,
)
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

# KVM-only: snapshotting is not available on enclave VMs.
pytestmark = pin_vm_backend(VM_BACKEND_KVM)

# Kernel emits this message when it resumes from a snapshot with VMGenID device
# present
DMESG_VMGENID_RESUME = "random: crng reseeded due to virtual machine fork"


def check_vmgenid_update_count(vm, resume_count):
    """
    Kernel will emit the DMESG_VMGENID_RESUME every time we resume
    from a snapshot
    """
    _, stdout, _ = vm.ssh.check_output("dmesg")
    assert resume_count == stdout.count(DMESG_VMGENID_RESUME)


def _get_guest_drive_size(ssh_connection, guest_dev_name="/dev/vdb"):
    # `lsblk` command outputs 2 lines to STDOUT:
    # "SIZE" and the size of the device, in bytes.
    blksize_cmd = "LSBLK_DEBUG=all lsblk -b {} --output SIZE".format(guest_dev_name)
    rc, stdout, stderr = ssh_connection.run(blksize_cmd)
    assert rc == 0, stderr
    lines = stdout.split("\n")
    return lines[1].strip()


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
@pytest.mark.parametrize("resume_at_restore", [True, False])
@pytest.mark.parametrize(
    "huge_pages",
    [HugePagesConfig.NONE, HugePagesConfig.TRANSPARENT],
    indirect=True,
)
def test_resume(uvm_configured, microvm_factory, resume_at_restore, huge_pages):
    """Tests snapshot is resumable at or after restoration.

    Check that a restored microVM is resumable by either
    a. PUT /snapshot/load with `resume_vm=False`, then calling PATCH /vm resume=True
    b. PUT /snapshot/load with `resume_vm=True`
    """
    vm = uvm_configured
    assert vm.huge_pages == huge_pages
    vm.add_net_iface()
    vm.start()
    snapshot = vm.snapshot_full()
    restored_vm = microvm_factory.build()
    restored_vm.spawn()
    restored_vm.restore_from_snapshot(snapshot, resume=resume_at_restore)
    assert restored_vm.api.machine_config.get().json()["huge_pages"] == huge_pages
    if not resume_at_restore:
        assert restored_vm.state == "Paused"
        restored_vm.resume()
    assert restored_vm.state == "Running"
    restored_vm.ssh.check_output("true")


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
@pytest.mark.parametrize(
    ("huge_pages", "restore_huge_pages"),
    [
        (HugePagesConfig.NONE, HugePagesConfig.TRANSPARENT),
        (HugePagesConfig.TRANSPARENT, HugePagesConfig.NONE),
    ],
    indirect=["huge_pages"],
)
def test_snapshot_huge_pages_override(
    uvm_configured, microvm_factory, huge_pages, restore_huge_pages
):
    """Restore a snapshot with a different host page configuration."""
    vm = uvm_configured
    assert vm.huge_pages == huge_pages
    vm.add_net_iface()
    vm.start()
    snapshot = vm.snapshot_full()
    vm.kill()

    restored_vm = microvm_factory.build()
    restored_vm.spawn()
    restored_vm.restore_from_snapshot(
        snapshot,
        resume=True,
        huge_pages=restore_huge_pages,
    )

    assert (
        restored_vm.api.machine_config.get().json()["huge_pages"] == restore_huge_pages
    )
    restored_vm.ssh.check_output("true")


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_sync_snapshot_files(uvm_configured, microvm_factory):
    """Tests that the `sync_snapshot_files` option does not change the snapshot contents.

    `sync_snapshot_files` only controls durability (whether the snapshot files
    are fsync'd before the request returns), not the bytes that get written. To
    verify this, take three full snapshots of the same paused guest state, one
    for each of `sync_snapshot_files` omitted (API default), `True` and `False`,
    and assert the resulting guest memory files are byte-identical. Finally,
    confirm all three are restorable.
    """
    vm = uvm_configured
    vm.add_net_iface()
    vm.start()

    snapshots = {}
    for label, sync_snapshot_files in [
        ("default", None),
        ("sync", True),
        ("nosync", False),
    ]:
        snap = vm.make_snapshot(
            SnapshotType.FULL,
            mem_path=f"mem_{label}",
            vmstate_path=f"vmstate_{label}",
            sync_snapshot_files=sync_snapshot_files,
        )
        assert snap.vmstate.exists() and snap.vmstate.stat().st_size > 0
        assert snap.mem.exists() and snap.mem.stat().st_size > 0
        snapshots[label] = snap

    # The guest memory files must be byte-identical across all three.
    # Note: The vmstate file is not, because it captures live values that
    # legitimately advance in wall-clock time between the consecutive saves.
    ref = snapshots["default"]
    for label in ("sync", "nosync"):
        assert filecmp.cmp(
            ref.mem, snapshots[label].mem, shallow=False
        ), f"memory file differs for sync_snapshot_files={label}"

    # And every snapshot must be restorable into a running microVM.
    for label, snap in snapshots.items():
        restored_vm = microvm_factory.build()
        restored_vm.spawn()
        restored_vm.restore_from_snapshot(snap, resume=True)
        assert (
            restored_vm.state == "Running"
        ), f"restore failed for sync_snapshot_files={label}"
        restored_vm.ssh.check_output("true")
        restored_vm.kill()


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_snapshot_current_version(uvm_configured):
    """Tests taking a snapshot at the version specified in Cargo.toml

    Check that it is possible to take a snapshot at the version of the upcoming
    release (during the release process this ensures that if we release version
    x.y, then taking a snapshot at version x.y works - something we'd otherwise
    only be able to test once the x.y binary has been uploaded to S3, at which
    point it is too late, see also the 1.3 release).
    """
    vm = uvm_configured
    vm.start()

    snapshot = vm.snapshot_full()

    # Fetch Firecracker binary for the latest version
    fc_binary = uvm_configured.fc_binary_path
    # Get supported snapshot version from Firecracker binary
    snapshot_version = (
        check_output(f"{fc_binary} --snapshot-version").stdout.strip().splitlines()[0]
    )

    # Verify the output of `--describe-snapshot` command line parameter
    cmd = [str(fc_binary)] + ["--describe-snapshot", str(snapshot.vmstate)]

    _, stdout, _ = check_output(cmd)
    assert snapshot_version in stdout


# Testing matrix:
# - Guest kernel: All supported ones
# - Rootfs: Ubuntu 18.04
# - Microvm: 2vCPU with 512 MB RAM
# TODO: Multiple microvm sizes must be tested in the async pipeline.
@pin_cpu_template(ALL_CPU_TEMPLATES)
@pytest.mark.parametrize("use_snapshot_editor", [False, True])
def test_cycled_snapshot_restore(
    bin_vsock_path,
    tmp_path,
    uvm,
    microvm_factory,
    snapshot_type,
    use_snapshot_editor,
    cpu_template,
):
    """
    Run a cycle of VM restoration and VM snapshot creation where new VM is
    restored from a snapshot of the previous one.
    """
    # This is an arbitrary selected value. It is big enough to test the
    # functionality, but small enough to not be annoying long to run.
    cycles = 3

    logger = logging.getLogger("snapshot_sequence")

    vm = uvm
    vm.spawn()
    vm.basic_config(
        vcpu_count=2,
        mem_size_mib=512,
        track_dirty_pages=snapshot_type.needs_dirty_page_tracking,
    )
    vm.set_cpu_template(cpu_template)
    vm.add_net_iface()
    vm.api.vsock.put(vsock_id="vsock0", guest_cid=3, uds_path=VSOCK_UDS_PATH)
    vm.start()

    vm_blob_path = "/tmp/vsock/test.blob"
    # Generate a random data file for vsock.
    blob_path, blob_hash = make_blob(tmp_path)
    # Copy the data file and a vsock helper to the guest.
    _copy_vsock_data_to_guest(vm.ssh, blob_path, vm_blob_path, bin_vsock_path)

    logger.info("Create %s #0.", snapshot_type)
    # Create a snapshot from a microvm.
    start_guest_echo_server(vm)
    snapshot = vm.make_snapshot(snapshot_type)
    vm.kill()

    local_port_last = (1 << 30) - 1

    for microvm in microvm_factory.build_n_from_snapshot(
        snapshot, cycles, incremental=True, use_snapshot_editor=use_snapshot_editor
    ):
        # Test vsock guest-initiated connections.
        path = os.path.join(
            microvm.path, make_host_port_path(VSOCK_UDS_PATH, ECHO_SERVER_PORT)
        )
        check_guest_connections(microvm, path, vm_blob_path, blob_hash)
        # Test vsock host-initiated connections.
        path = os.path.join(microvm.jailer.chroot_path(), VSOCK_UDS_PATH)
        check_host_connections(path, blob_path, blob_hash)
        m = re.findall(
            r"vsock muxer: RX pkt: VsockPacketHeader {.*, src_port: (\d+),.*, op: 1,.*}",
            microvm.log_data,
        )
        assert int(m[0]) == local_port_last + 1
        local_port_last = int(m[-1])

        # Check that the root device is not corrupted.
        check_filesystem(microvm.ssh, "squashfs", "/dev/vda")


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_patch_drive_snapshot(uvm_configured, microvm_factory, io_engine):
    """
    Test that a patched drive is correctly used by guests loaded from snapshot.
    """
    logger = logging.getLogger("snapshot_sequence")

    # Use a predefined vm instance.
    basevm = uvm_configured
    basevm.add_net_iface()

    # Add a scratch 128MB RW non-root block device.
    root = Path(basevm.path)
    scratch_path1 = str(root / "scratch1")
    scratch_disk1 = drive_tools.FilesystemFile(scratch_path1, size=128)
    basevm.add_drive(
        "scratch",
        scratch_disk1.path,
        io_engine=io_engine,
        num_queues=1,
    )
    basevm.start()

    # Update drive to have another backing file, double in size.
    new_file_size_mb = 2 * int(scratch_disk1.size() / (1024 * 1024))
    logger.info("Patch drive, new file: size %sMB.", new_file_size_mb)
    scratch_path2 = str(root / "scratch2")
    scratch_disk2 = drive_tools.FilesystemFile(scratch_path2, new_file_size_mb)
    basevm.patch_drive("scratch", scratch_disk2)

    # Create base snapshot.
    logger.info("Create FULL snapshot #0.")
    snapshot = basevm.snapshot_full()

    # Load snapshot in a new Firecracker microVM.
    logger.info("Load snapshot, mem %s", snapshot.mem)
    vm = microvm_factory.build_from_snapshot(snapshot)

    # Attempt to connect to resumed microvm and verify the new microVM has the
    # right scratch drive.
    guest_drive_size = _get_guest_drive_size(vm.ssh)
    assert guest_drive_size == str(scratch_disk2.size())


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_load_snapshot_failure_handling(uvm):
    """
    Test error case of loading empty snapshot files.
    """
    vm = uvm
    vm.spawn(log_level="Info")

    # Create two empty files for snapshot state and snapshot memory
    chroot_path = vm.jailer.chroot_path()
    snapshot_dir = os.path.join(chroot_path, "snapshot")
    Path(snapshot_dir).mkdir(parents=True, exist_ok=True)

    snapshot_mem = os.path.join(snapshot_dir, "snapshot_mem")
    open(snapshot_mem, "w+", encoding="utf-8").close()
    snapshot_vmstate = os.path.join(snapshot_dir, "snapshot_vmstate")
    open(snapshot_vmstate, "w+", encoding="utf-8").close()

    # Hardlink the snapshot files into the microvm jail.
    jailed_mem = vm.create_jailed_resource(snapshot_mem)
    jailed_vmstate = vm.create_jailed_resource(snapshot_vmstate)

    # Load the snapshot
    with pytest.raises(RuntimeError, match="IO Error: File too short to contain CRC"):
        vm.api.snapshot_load.put(mem_file_path=jailed_mem, snapshot_path=jailed_vmstate)

    vm.mark_killed()


def test_cmp_full_and_first_diff_mem(uvm):
    """
    Compare memory of 2 consecutive full and diff snapshots.

    Testing matrix:
    - Guest kernel: All supported ones
    - Rootfs: Ubuntu 18.04
    - Microvm: 2vCPU with 512 MB RAM
    """
    logger = logging.getLogger("snapshot_sequence")

    vm = uvm
    vm.spawn()
    vm.basic_config(
        vcpu_count=2,
        mem_size_mib=512,
        track_dirty_pages=True,
    )
    vm.add_net_iface()
    vm.start()

    logger.info("Create diff snapshot.")
    # Create diff snapshot.
    diff_snapshot = vm.snapshot_diff()

    logger.info("Create full snapshot.")
    # Create full snapshot.
    full_snapshot = vm.snapshot_full(mem_path="mem_full")

    assert full_snapshot.mem != diff_snapshot.mem
    assert filecmp.cmp(full_snapshot.mem, diff_snapshot.mem, shallow=False)


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_negative_postload_api(uvm, microvm_factory):
    """
    Test APIs fail after loading from snapshot.
    """
    basevm = uvm
    basevm.spawn()
    basevm.basic_config(track_dirty_pages=True)
    basevm.add_net_iface()
    basevm.start()

    # Create base snapshot.
    snapshot = basevm.snapshot_diff()
    basevm.kill()

    # Do not resume, just load, so we can still call APIs that work.
    microvm = microvm_factory.build_from_snapshot(snapshot)

    fail_msg = "The requested operation is not supported after starting the microVM"
    with pytest.raises(RuntimeError, match=fail_msg):
        microvm.api.actions.put(action_type="InstanceStart")

    with pytest.raises(RuntimeError, match=fail_msg):
        microvm.basic_config()


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
@pin_rootfs_mode("rw")
def test_negative_snapshot_permissions(uvm, microvm_factory):
    """
    Test missing permission error scenarios.
    """
    basevm = uvm
    basevm.spawn()
    basevm.basic_config()
    basevm.add_net_iface()
    basevm.start()

    # Remove write permissions.
    os.chmod(basevm.jailer.chroot_path(), 0o444)

    with pytest.raises(RuntimeError, match="Permission denied"):
        basevm.snapshot_full()

    # Restore proper permissions.
    os.chmod(basevm.jailer.chroot_path(), 0o744)

    # Create base snapshot.
    snapshot = basevm.snapshot_full()
    basevm.kill()

    # Remove permissions for mem file.
    os.chmod(snapshot.mem, 0o000)

    microvm = microvm_factory.build()
    microvm.spawn()

    expected_err = re.escape(
        "Load snapshot error: Failed to restore from snapshot: Failed to load guest "
        "memory: Error creating guest memory from file: Failed to load guest memory: "
        "Permission denied (os error 13)"
    )
    with pytest.raises(RuntimeError, match=expected_err):
        microvm.restore_from_snapshot(snapshot, resume=True)

    microvm.mark_killed()

    # Remove permissions for state file.
    os.chmod(snapshot.vmstate, 0o000)

    microvm = microvm_factory.build()
    microvm.spawn()

    expected_err = re.escape(
        "Load snapshot error: Failed to restore from snapshot: Failed to get snapshot "
        "state from file: Failed to open snapshot file: Permission denied (os error 13)"
    )
    with pytest.raises(RuntimeError, match=expected_err):
        microvm.restore_from_snapshot(snapshot, resume=True)

    microvm.mark_killed()

    # Restore permissions for state file.
    os.chmod(snapshot.vmstate, 0o744)
    os.chmod(snapshot.mem, 0o744)

    # Remove permissions for block file.
    os.chmod(snapshot.disks["rootfs"], 0o000)

    microvm = microvm_factory.build()
    microvm.spawn()

    expected_err = "Virtio backend error: Error manipulating the backing file: Permission denied (os error 13)"
    with pytest.raises(RuntimeError, match=re.escape(expected_err)):
        microvm.restore_from_snapshot(snapshot, resume=True)

    microvm.mark_killed()


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_negative_snapshot_create(uvm_configured):
    """
    Test create snapshot before pause.
    """
    vm = uvm_configured
    vm.start()

    with pytest.raises(RuntimeError, match="snapshot requires a paused microVM"):
        vm.api.snapshot_create.put(
            mem_file_path="memfile", snapshot_path="statefile", snapshot_type="Full"
        )


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_create_large_diff_snapshot(uvm):
    """
    Create large diff snapshot seccomp regression test.

    When creating a diff snapshot of a microVM with a large memory size, a
    mmap(MAP_PRIVATE|MAP_ANONYMOUS) is issued. Test that the default seccomp
    filter allows it.
    @issue: https://github.com/firecracker-microvm/firecracker/discussions/2811
    """
    vm = uvm
    vm.spawn()
    vm.basic_config(mem_size_mib=16 * 1024, track_dirty_pages=True)
    vm.start()

    # Through make_snapshot, so the memory monitor switches to the snapshot
    # threshold: serializing the state of a 16 GiB VM exceeds the booted one.
    vm.snapshot_diff()

    # If the regression was not fixed, this would have failed. The Firecracker
    # process would have been taken down.


def _sha256sum(path):
    """Return the SHA-256 of a file, reading it one chunk at a time."""
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        while chunk := file.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


@pytest.mark.parametrize("mem_size", [256, 4096])
def test_diff_snapshot_overlay(uvm, microvm_factory, mem_size):
    """
    Tests that if we take a diff snapshot and direct firecracker to write it on
    top of an existing snapshot file, it will successfully merge them.
    """
    basevm = uvm
    basevm.spawn()
    basevm.basic_config(track_dirty_pages=True, mem_size_mib=mem_size)
    basevm.add_net_iface()
    basevm.start()

    # The first snapshot taken will always contain all memory (even if its specified as "diff").
    # We use a diff snapshot here, as taking a full snapshot does not clear the dirty page tracking,
    # meaning the `snapshot_diff()` call below would again dump the entire guest memory instead of
    # only dirty regions.
    full_snapshot = basevm.snapshot_diff()
    basevm.resume()

    # Run some command to dirty some pages
    basevm.ssh.check_output("true")

    # Remember what the base snapshot looks like, so we can make sure it will
    # actually get updated. Hash it instead of copying it: a copy takes as much
    # of the chroot's tmpfs as the guest has memory, and on host kernels older
    # than 5.18, copying a sparse file out of a tmpfs also allocates its holes.
    first_snapshot_digest = _sha256sum(full_snapshot.mem)

    # One Microvm object will always write its snapshot files to the same location
    merged_snapshot = basevm.snapshot_diff()
    assert full_snapshot.mem == merged_snapshot.mem

    assert _sha256sum(merged_snapshot.mem) != first_snapshot_digest

    _ = microvm_factory.build_from_snapshot(merged_snapshot)

    # Check that the restored VM works


def test_snapshot_overwrite_self(uvm, microvm_factory):
    """Tests that if we try to take a snapshot that would overwrite the
    very file from which the current VM is stored, nothing happens.

    Note that even though we map the file as MAP_PRIVATE, the documentation
    of mmap does not specify what should happen if the file is changed after being
    mmap'd (https://man7.org/linux/man-pages/man2/mmap.2.html). It seems that
    these changes can propagate to the mmap'd memory region."""
    base_vm = uvm
    base_vm.spawn()
    base_vm.basic_config()
    base_vm.add_net_iface()
    base_vm.start()

    snapshot = base_vm.snapshot_full()
    base_vm.kill()

    vm = microvm_factory.build_from_snapshot(snapshot)

    # When restoring a snapshot, vm.restore_from_snapshot first copies
    # the memory file (inside of the jailer) to /mem.src
    currently_loaded = Path(vm.chroot()) / "mem.src"

    assert currently_loaded.exists()

    vm.snapshot_full(mem_path="mem.src")
    vm.resume()

    # Check the overwriting the snapshot file from which this microvm was originally
    # restored, with a new snapshot of this vm, does not break the VM


def test_restore_mem_file_on_block_device(uvm, microvm_factory):
    """Tests restoring a snapshot whose memory file is a read-only block device.

    `fstat` reports a size of 0 for a block device, so the check that guest
    memory fits in the memory file must not rely on it."""
    base_vm = uvm
    base_vm.spawn()
    base_vm.basic_config()
    base_vm.add_net_iface()
    base_vm.start()

    snapshot = base_vm.snapshot_full()
    base_vm.kill()

    loop_device = check_output(
        f"losetup --find --show --read-only {snapshot.mem}"
    ).stdout.strip()
    try:
        vm = microvm_factory.build_from_snapshot(
            dataclasses.replace(snapshot, mem=Path(loop_device))
        )
        vm.ssh.check_output("true")
        vm.kill()
    finally:
        check_output(f"losetup --detach {loop_device}")


def test_restore_mem_file_on_too_small_block_device(uvm, microvm_factory):
    """Tests that a block device smaller than guest memory is rejected.

    Mapping guest memory past the end of the device would SIGBUS the VMM on
    access, so restore must fail with an error instead."""
    base_vm = uvm
    base_vm.spawn()
    base_vm.basic_config()
    base_vm.add_net_iface()
    base_vm.start()

    snapshot = base_vm.snapshot_full()
    base_vm.kill()

    half = snapshot.mem.stat().st_size // 2
    loop_device = check_output(
        f"losetup --find --show --read-only --sizelimit {half} {snapshot.mem}"
    ).stdout.strip()
    try:
        vm = microvm_factory.build()
        vm.spawn()
        with pytest.raises(RuntimeError, match="exceeds largest possible file offset"):
            vm.restore_from_snapshot(
                dataclasses.replace(snapshot, mem=Path(loop_device)), resume=True
            )
        vm.mark_killed()
    finally:
        check_output(f"losetup --detach {loop_device}")


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_vmgenid(uvm, microvm_factory, snapshot_type):
    """
    Test VMGenID device upon snapshot resume
    """
    base_vm = uvm
    base_vm.spawn()
    base_vm.basic_config(track_dirty_pages=True)
    base_vm.add_net_iface()
    base_vm.start()

    snapshot = base_vm.make_snapshot(snapshot_type)
    base_snapshot = snapshot
    base_vm.kill()

    for i, vm in enumerate(
        microvm_factory.build_n_from_snapshot(base_snapshot, 5, incremental=True)
    ):
        # We should have as DMESG_VMGENID_RESUME messages as
        # snapshots we have resumed
        check_vmgenid_update_count(vm, i + 1)


@pytest.mark.skipif(
    platform.machine() != "aarch64"
    or (
        global_props.host_linux_version_tpl < (6, 4)
        and global_props.host_os not in ("amzn2", "amzn2023")
    ),
    reason="This test requires aarch64 and either kernel 6.4+ or Amazon Linux",
)
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_physical_counter_reset_aarch64(uvm_configured):
    """
    Test that the guest's physical counter (CNTPCT_EL0) is reset on VM boot.

    An arm64 host has one counter, which ticks at a fixed rate from the moment
    the host powers on. A guest can read it in two ways:

    - As the virtual counter. KVM restarts it from zero when it creates the
      vCPUs, so it tells how long the VM has existed.
    - As the physical counter. Unless the VMM restarts it, the guest reads the
      host's value and learns how long the host has been up. Firecracker
      restarts it from zero right after creating the vCPUs.

    A snapshot holds both. The test boots a VM, snapshots it and checks that:

    - The physical counter is not meaningfully ahead of the virtual one.
      Restarted a moment after the virtual one, it is slightly behind. If
      Firecracker does not restart it, it is ahead by the uptime of the host.
    - Both are below a limit that the host's counter is likely well past, to
      make sure that the guest is not somehow reading the host's counter.
    """
    vm = uvm_configured
    vm.add_net_iface()
    vm.start()

    snapshot = vm.snapshot_full()
    vm.kill()
    snap_editor = host.get_binary("snapshot-editor")

    # The IDs KVM gives the two counters: KVM_REG_ARM_PTIMER_CNT for the
    # physical one and KVM_REG_ARM_TIMER_CNT for the virtual one.
    physical_id = hex(0x603000000013DF01)
    virtual_id = hex(0x603000000013DF1A)
    # About 100 seconds if the counter ticks every nanosecond, more if it ticks
    # slower. A VM is snapshotted seconds after it boots, while the host has
    # likely been up for longer than that by the time this test runs.
    max_ticks = 100_000_000_000
    # The snapshot saves the counters one register read at a time, in an order
    # that is not fixed across kernel versions. If the virtual one is read
    # first, the physical one is ahead by the gap between the two reads: CI
    # preemption has stretched that past 1.6e9 ticks, so allow 5e9, still far
    # below the host uptime an unreset physical counter is ahead by.
    read_gap_ticks = 5_000_000_000

    cmd = [
        str(snap_editor),
        "info-vmstate",
        "vcpu-states",
        "--vmstate-path",
        str(snapshot.vmstate),
    ]
    _, stdout, _ = utils.check_output(cmd)

    # The output lists every register of every vCPU as an ID and a value:
    # kvm_mp_state: 0x0
    # mpidr: 0x80000000
    # 0x6030000000100000 0x00000000000000e0
    # 0x6030000000100002 0x0000ffff00fe33c0
    counters = {}
    for line in stdout.splitlines():
        parts = line.split()
        # Keep the first vCPU's values: the vCPUs are saved one after the
        # other, so counters of different vCPUs are not read at the same time.
        if len(parts) == 2 and parts[0] in (physical_id, virtual_id):
            counters.setdefault(parts[0], int(parts[1], 16))
    assert counters.keys() == {physical_id, virtual_id}, "counters not in snapshot"

    assert counters[physical_id] <= counters[virtual_id] + read_gap_ticks
    assert counters[virtual_id] < max_ticks


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_snapshot_rename_interface(uvm_configured, microvm_factory):
    """
    Test that we can restore a snapshot and point its interface to a
    different host interface.
    """
    vm = uvm_configured
    base_iface = vm.add_net_iface()
    vm.start()
    snapshot = vm.snapshot_full()

    # We don't reuse the network namespace as it may conflict with
    # previous/future devices
    restored_vm = microvm_factory.build(netns=net_tools.NetNs(str(uuid.uuid4())))
    # Override the tap name, but keep the same IP configuration
    iface_override = dataclasses.replace(base_iface, tap_name="tap_override")

    restored_vm.spawn()
    snapshot.net_ifaces.clear()
    snapshot.net_ifaces.append(iface_override)
    restored_vm.restore_from_snapshot(
        snapshot,
        rename_interfaces={iface_override.dev_name: iface_override.tap_name},
        resume=True,
    )


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_snapshot_rename_vsock(
    uvm_configured,
    microvm_factory,
):
    """
    Test that we can restore a snapshot and point its vsock device to a
    different unix socket.
    """

    vm = uvm_configured
    vm.api.vsock.put(vsock_id="vsock0", guest_cid=3, uds_path="/v.sock1")
    vm.add_net_iface()
    vm.start()

    snapshot = vm.snapshot_full()

    restored_vm = microvm_factory.build()
    restored_vm.spawn()

    restored_vm.restore_from_snapshot(snapshot, vsock_override="/v.sock2", resume=True)


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_snapshot_override_drives(uvm_configured, microvm_factory):
    """
    Test that we can restore a snapshot and point each of its drives to a
    different backing file.
    """
    vm = uvm_configured
    scratch = Path(vm.path) / "scratch"
    scratch.write_bytes(bytes(4096))
    vm.add_drive("scratch", scratch)
    vm.add_net_iface()
    vm.start()
    snapshot = vm.snapshot_full()
    vm.kill()

    restored_vm = microvm_factory.build()
    restored_vm.spawn()

    # Back the drives with copies under new names. Only the copy of the scratch
    # drive holds the marker, so the guest reads it only if each override
    # applies to the right drive.
    marker = b"drive_override_marker"
    rootfs_copy = Path(restored_vm.path) / "rootfs_moved"
    shutil.copyfile(snapshot.disks["rootfs"], rootfs_copy)
    scratch_copy = Path(restored_vm.path) / "scratch_moved"
    scratch_copy.write_bytes(marker.ljust(4096, b"\0"))

    restored_vm.restore_from_snapshot(
        snapshot,
        resume=True,
        drive_overrides={"rootfs": rootfs_copy, "scratch": scratch_copy},
    )

    # Bypass the guest page cache, which may hold the old contents of the drive.
    _, stdout, _ = restored_vm.ssh.check_output(
        f"dd if=/dev/vdb bs=4096 count=1 iflag=direct status=none | head -c {len(marker)}"
    )
    assert stdout == marker.decode()


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_snapshot_override_unknown_drive(uvm_configured, microvm_factory):
    """
    Test that restoring a snapshot fails if a drive override targets a drive
    that the snapshot does not contain.
    """
    vm = uvm_configured
    vm.start()
    snapshot = vm.snapshot_full()
    vm.kill()

    restored_vm = microvm_factory.build()
    restored_vm.spawn()

    # The failed snapshot load causes Firecracker to exit.
    with pytest.raises(RuntimeError, match="Unknown Block Device"):
        restored_vm.restore_from_snapshot(
            snapshot, drive_overrides={"scratch": snapshot.disks["rootfs"]}
        )

    restored_vm.mark_killed()


SLEEP_SECONDS = 30

CLOCK_SOURCES = {"x86_64": ["tsc", "kvm-clock"], "aarch64": ["arch_sys_counter"]}[
    global_props.cpu_architecture
]


def read_guest_monotonic(vm):
    """Read CLOCK_MONOTONIC inside the guest"""
    _, stdout, _ = vm.ssh.check_output(
        "python3 -c 'import time; print(time.monotonic())'"
    )
    return float(stdout.strip())


def read_guest_clocksource(vm):
    """Read the active clocksource inside the guest"""
    _, stdout, _ = vm.ssh.check_output(
        "cat /sys/devices/system/clocksource/clocksource0/current_clocksource"
    )
    return stdout.strip()


def check_guest_monotonic_across_vcpus(vm):
    """Check clock monotonicity as a task migrates between restored vCPUs."""
    _, stdout, _ = vm.ssh.check_output(
        textwrap.dedent("""\
            python3 - <<'PY'
            import os
            import time

            cpus = sorted(os.sched_getaffinity(0))
            assert len(cpus) == 2, cpus
            previous = time.monotonic_ns()
            for _ in range(10_000):
                for cpu in cpus:
                    os.sched_setaffinity(0, {cpu})
                    current = time.monotonic_ns()
                    assert current >= previous, (cpu, previous, current)
                    previous = current

            print("20,000 clock samples across vCPU migrations: no regressions")
            PY
            """),
        timeout=30,
    )
    print(stdout.strip())


@pytest.mark.parametrize("clocksource", CLOCK_SOURCES)
@pytest.mark.parametrize("clock_realtime", [False, True])
def test_clocksource_snapshot_restore(
    uvm, microvm_factory, clocksource, clock_realtime
):
    """Measure CLOCK_MONOTONIC before snapshot and after restore to determine
    whether the clocksource jumps forward or resumes from where it left off."""

    if clock_realtime and clocksource != "kvm-clock":
        pytest.skip(f"Clocksource {clocksource} doesn't support clock_realtime flag")
    if clock_realtime and global_props.host_linux_version_tpl < (5, 16):
        pytest.skip("clock_realtime is not supported on Linux < 5.16")

    boot_args = (
        "reboot=k panic=1 nomodule swiotlb=noforce console=ttyS0"
        f" clocksource={clocksource}"
    )

    vm = uvm
    vm.spawn()
    vm.basic_config(vcpu_count=2, mem_size_mib=256, boot_args=boot_args)
    vm.add_net_iface()
    vm.start()

    # Confirm the clocksource took effect
    active = read_guest_clocksource(vm)
    _, avail_out, _ = vm.ssh.check_output(
        "cat /sys/devices/system/clocksource/clocksource0/available_clocksource"
    )
    print("Available clocksources: %s", avail_out.strip())
    if active != clocksource:
        pytest.skip(f"Clocksource {clocksource} not available")

    guest_before = read_guest_monotonic(vm)
    host_before = time.monotonic()

    snapshot = vm.snapshot_full()
    vm.kill()

    print("Sleeping %ds between snapshot and restore...", SLEEP_SECONDS)
    time.sleep(SLEEP_SECONDS)

    restored_vm = microvm_factory.build_from_snapshot(
        snapshot, clock_realtime=clock_realtime
    )

    guest_after = read_guest_monotonic(restored_vm)
    host_after = time.monotonic()

    # Confirm clocksource survived the restore
    active_after = read_guest_clocksource(restored_vm)
    assert (
        active_after == clocksource
    ), f"Clocksource changed after restore: {clocksource} -> {active_after}"

    guest_delta = guest_after - guest_before
    host_delta = host_after - host_before

    # If guest_delta is close to host_delta, the clock jumped forward
    # (suspend/resume behavior). If it's near 0, it resumed from where
    # it left off.
    jumped = abs(guest_delta - host_delta) < 5.0

    jumped_str = "JUMPED" if jumped else "RESUMED"

    print(
        f"Host kernel:    {global_props.host_linux_version}\n"
        f"Clocksource:    {clocksource}\n"
        f"Guest MONOTONIC before: {guest_before:.3f} s\n"
        f"Guest MONOTONIC after:  {guest_after:.3f} s\n"
        f"Guest delta:    {guest_delta:.3f} s\n"
        f"Host delta:     {host_delta:.3f} s\n"
        f"Behavior:       {jumped_str}\n"
    )
    assert (
        jumped == clock_realtime
    ), f"Clock {jumped_str} but clock_realtime was {"not" if clock_realtime else ""} set."
    if not clock_realtime:
        assert 0 <= guest_delta < 5.0, f"Unexpected clock delta: {guest_delta:.6f}s"

    if clocksource == "tsc":
        check_guest_monotonic_across_vcpus(restored_vm)
        assert read_guest_clocksource(restored_vm) == "tsc"


@pytest.mark.parametrize("clocksource", CLOCK_SOURCES)
@pytest.mark.parametrize("clock_realtime", [False, True])
def test_paused_restore_guest_clock(uvm, microvm_factory, clocksource, clock_realtime):
    """Check how much time the guest of a microVM that was loaded paused sees pass.

    Firecracker restores the guest clocks on the first resume, right before the
    vCPUs run. The guest clock therefore continues from the snapshot however long
    the microVM stayed paused, rather than jumping by that long.

    With `clock_realtime`, the first resume also advances the kvmclock by the
    real time since the snapshot. Only a guest that reads time from the kvmclock
    sees that time pass.
    """
    if clock_realtime and global_props.cpu_architecture != "x86_64":
        pytest.skip("clock_realtime is only supported on x86_64")
    if clock_realtime and global_props.host_linux_version_tpl < (5, 16):
        pytest.skip("clock_realtime is not supported on Linux < 5.16")

    boot_args = (
        "reboot=k panic=1 nomodule swiotlb=noforce console=ttyS0"
        f" clocksource={clocksource}"
    )

    vm = uvm
    vm.spawn()
    vm.basic_config(vcpu_count=2, mem_size_mib=256, boot_args=boot_args)
    vm.add_net_iface()
    vm.start()

    if read_guest_clocksource(vm) != clocksource:
        pytest.skip(f"Clocksource {clocksource} not available")

    guest_before = read_guest_monotonic(vm)
    host_before = time.monotonic()
    snapshot = vm.snapshot_full()
    vm.kill()

    restored_vm = microvm_factory.build()
    restored_vm.spawn()
    restored_vm.restore_from_snapshot(
        snapshot, resume=False, clock_realtime=clock_realtime
    )
    pause_seconds = 10
    time.sleep(pause_seconds)
    restored_vm.resume()

    guest_delta = read_guest_monotonic(restored_vm) - guest_before
    host_delta = time.monotonic() - host_before
    if clock_realtime and clocksource == "kvm-clock":
        assert (
            abs(guest_delta - host_delta) < pause_seconds / 2
        ), f"Guest clock moved {guest_delta:.3f}s in {host_delta:.3f}s of real time"
    else:
        assert (
            0 <= guest_delta < pause_seconds / 2
        ), f"Guest clock moved {guest_delta:.3f}s across a {pause_seconds}s pause"

    check_guest_monotonic_across_vcpus(restored_vm)
    assert read_guest_clocksource(restored_vm) == clocksource


@pytest.mark.parametrize("clocksource", CLOCK_SOURCES)
def test_snapshot_before_first_resume_keeps_guest_clock(
    uvm, microvm_factory, clocksource
):
    """Check the snapshot of a microVM that was loaded, but not resumed since.

    Until the first resume restores them, the guest clocks that KVM holds for
    such a microVM are not those of its guest. Its snapshot carries the ones of
    the snapshot it was loaded from, so the guest clock continues from there
    when it is loaded in turn.
    """
    boot_args = (
        "reboot=k panic=1 nomodule swiotlb=noforce console=ttyS0"
        f" clocksource={clocksource}"
    )

    vm = uvm
    vm.spawn()
    vm.basic_config(vcpu_count=2, mem_size_mib=256, boot_args=boot_args)
    vm.add_net_iface()
    vm.start()

    if read_guest_clocksource(vm) != clocksource:
        pytest.skip(f"Clocksource {clocksource} not available")

    guest_before = read_guest_monotonic(vm)
    snapshot = vm.snapshot_full()
    vm.kill()

    unresumed_vm = microvm_factory.build()
    unresumed_vm.spawn()
    unresumed_vm.restore_from_snapshot(snapshot, resume=False)
    pause_seconds = 10
    time.sleep(pause_seconds)
    unresumed_snapshot = unresumed_vm.snapshot_full()
    # KVM reports no TSC deadline before the first resume. That is not the lost
    # timer interrupt that Firecracker otherwise takes a zero deadline for.
    assert "MSR_IA32_TSC_DEADLINE is 0" not in unresumed_vm.log_data
    unresumed_vm.kill()

    restored_vm = microvm_factory.build_from_snapshot(unresumed_snapshot)
    guest_delta = read_guest_monotonic(restored_vm) - guest_before
    assert (
        0 <= guest_delta < pause_seconds / 2
    ), f"Guest clock moved {guest_delta:.3f}s across a {pause_seconds}s pause"

    check_guest_monotonic_across_vcpus(restored_vm)
    assert read_guest_clocksource(restored_vm) == clocksource
