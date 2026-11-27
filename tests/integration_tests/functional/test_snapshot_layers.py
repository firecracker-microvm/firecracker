# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests restoring chains of diff snapshots with the File backend, without merging them."""

import dataclasses

import pytest

from framework.microvm import Snapshot


def write_marker(vm, name):
    """Write a file to the guest's tmpfs, which lives in guest memory."""
    vm.ssh.check_output(f"echo {name} > /dev/shm/marker-{name}")


def markers(vm):
    """The markers the guest's memory holds."""
    out = vm.ssh.check_output("ls /dev/shm | grep '^marker-' || true").stdout
    return {line.removeprefix("marker-") for line in out.split()}


def snapshot_diff(vm, label):
    """Take a diff snapshot. `Snapshot.copy_to_chroot` renames files by replacing
    their suffix, so the memory and state files need different stems."""
    return vm.snapshot_diff(mem_path=f"mem_{label}", vmstate_path=f"vmstate_{label}")


def restore_chain(microvm_factory, chain):
    """Restore the newest snapshot of `chain` from the oldest memory file, with the
    memory files of the others layered over it."""
    base, diffs = chain[0], chain[1:]
    snapshot = dataclasses.replace(diffs[-1], mem=base.mem)
    # The layers are mapped over guest memory with MAP_FIXED, which splits its
    # VMA and defeats MemoryMonitor.is_guest_mem.
    vm = microvm_factory.build(monitor_memory=False)
    vm.spawn()
    vm.restore_from_snapshot(
        snapshot, resume=True, mem_file_layers=[diff.mem for diff in diffs]
    )
    return vm


def is_sparse(snapshot: Snapshot):
    """Whether a snapshot's memory file holds fewer bytes than its size."""
    stat = snapshot.mem.stat()
    return stat.st_blocks * 512 < stat.st_size


def test_restore_diff_chain(uvm, microvm_factory):
    """
    Restores each level of a chain of diff snapshots, and two branches off one
    level, by layering their memory files instead of merging them.
    """
    basevm = uvm
    basevm.spawn()
    basevm.basic_config(track_dirty_pages=True)
    basevm.add_net_iface()
    basevm.start()
    write_marker(basevm, "root")
    # The first diff snapshot of a booted microVM holds all of its memory.
    root = snapshot_diff(basevm, "root")
    basevm.kill()

    vm = microvm_factory.build_from_snapshot(root)
    write_marker(vm, "n1")
    n1 = snapshot_diff(vm, "n1")
    vm.kill()
    assert is_sparse(n1)

    vm = restore_chain(microvm_factory, [root, n1])
    assert markers(vm) == {"root", "n1"}
    write_marker(vm, "n2")
    n2 = snapshot_diff(vm, "n2")
    vm.kill()
    assert is_sparse(n2)

    vm = restore_chain(microvm_factory, [root, n1, n2])
    assert markers(vm) == {"root", "n1", "n2"}
    vm.kill()

    # A second branch off n1 sees n1's changes but not n2's.
    vm = restore_chain(microvm_factory, [root, n1])
    write_marker(vm, "b")
    b = snapshot_diff(vm, "b")
    vm.kill()

    vm = restore_chain(microvm_factory, [root, n1, b])
    assert markers(vm) == {"root", "n1", "b"}


def test_restore_diff_chain_rejects_short_layer(uvm, microvm_factory):
    """
    A layer smaller than guest memory fails the load.
    """
    basevm = uvm
    basevm.spawn()
    basevm.basic_config(track_dirty_pages=True)
    basevm.add_net_iface()
    basevm.start()
    root = basevm.snapshot_diff()
    basevm.kill()

    short = root.mem.with_name("short.mem")
    short.write_bytes(b"\0" * 4096)

    vm = microvm_factory.build()
    vm.spawn()
    with pytest.raises(RuntimeError, match="is smaller than guest memory"):
        vm.restore_from_snapshot(root, mem_file_layers=[short])
    vm.mark_killed()
