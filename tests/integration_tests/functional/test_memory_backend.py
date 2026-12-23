# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the `SharedMemfd` memory backend.

Firecracker puts guest memory in a memfd and hands it to another process (the
backend), at boot (`machine-config.mem_backend`) or on restore
(`backend_type: SharedMemfd`). The example UFFD handlers play the backend."""

import base64
import dataclasses
import json
import os
import re
import shutil
import time
from http import HTTPStatus
from pathlib import Path

import pytest
from pyroaring import BitMap

from framework.artifacts import GUEST_KERNEL_DEFAULT, pin_guest_kernel
from framework.microvm import SnapshotType
from framework.utils import MAX_PAGES_DIRTIED_BY_SNAPSHOT, make_guest_dirty_memory
from framework.utils_hugepages import HugePagesConfig
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

pytestmark = [
    pin_guest_kernel(GUEST_KERNEL_DEFAULT),
    # KVM only: enclave guest memory cannot be handed to a backend.
    pin_vm_backend(VM_BACKEND_KVM),
]

MEM_SIZE_MIB = 256
MEM_SIZE_BYTES = MEM_SIZE_MIB * 2**20
PAGE_CONFIGS = [HugePagesConfig.NONE, HugePagesConfig.HUGETLBFS_2MB]
# How the memfd shows up in /proc; the name comes from src/vmm/src/vstate/memory.rs.
MEMFD_NAME = "memfd:guest_mem"


def boot_with_mem_backend(
    vm, huge_pages=HugePagesConfig.NONE, handler="on_demand", track_dirty_pages=False
):
    """Boot `vm` with an example handler as its memory backend."""
    vm.spawn()
    if huge_pages != HugePagesConfig.NONE:
        # The memory monitor does not understand huge page mappings.
        vm.memory_monitor = None
    vm.basic_config(
        vcpu_count=2,
        mem_size_mib=MEM_SIZE_MIB,
        huge_pages=huge_pages,
        mem_backend=handler,
        track_dirty_pages=track_dirty_pages,
    )
    vm.add_net_iface()
    vm.start()
    assert vm.uffd_handler.is_running(), vm.uffd_handler.log_data
    return vm


def check_handshake(handler, timeout_s=5):
    """Wait for the handler to log that it received the memfd, and check its size.

    The API call that triggers the handshake can return before the handler has
    read it, so wait a little.
    """
    expected = f"Received guest memory memfd of {MEM_SIZE_BYTES} bytes"
    deadline = time.monotonic() + timeout_s
    while expected not in handler.log_data:
        assert time.monotonic() < deadline, handler.log_data
        time.sleep(0.1)


def handler_memfd(handler):
    """Path to the memfd as the handler holds it (`/proc/<pid>/fd/<n>`).

    Reading guest memory through this path uses the backend's descriptor, not
    Firecracker's."""
    fd_dir = Path(f"/proc/{handler.proc.pid}/fd")
    memfds = [fd for fd in fd_dir.iterdir() if MEMFD_NAME in os.readlink(fd)]
    assert len(memfds) == 1, f"expected one memfd in the handler, found {memfds}"
    return memfds[0]


def check_firecracker_maps_memfd(vm):
    """Check that Firecracker maps all of guest memory `MAP_SHARED` from the memfd."""
    maps = Path(f"/proc/{vm.firecracker_pid}/maps").read_text(encoding="utf-8")
    shared = [
        line
        for line in maps.splitlines()
        if MEMFD_NAME in line and re.match(r"\S+ rw-s ", line)
    ]
    assert shared, f"no shared memfd mapping in Firecracker:\n{maps}"
    mapped = sum(
        int(end, 16) - int(start, 16)
        for start, end in (line.split()[0].split("-") for line in shared)
    )
    assert mapped == MEM_SIZE_BYTES


def assert_same_content(path_a, path_b, chunk_size=16 * 2**20):
    """Check that two files have the same bytes. Reads them chunk by chunk."""
    with open(path_a, "rb") as a, open(path_b, "rb") as b:
        offset = 0
        while True:
            chunk_a, chunk_b = a.read(chunk_size), b.read(chunk_size)
            # Not an `assert`: pytest would print the difference of the two chunks.
            if chunk_a != chunk_b:
                pytest.fail(f"content differs within {offset:#x}+{chunk_size:#x}")
            if not chunk_a:
                break
            offset += len(chunk_a)


def write_guest_marker(vm):
    """Put 4 KiB of random bytes in guest RAM and return them.

    The bytes go into a file on tmpfs, which the guest keeps in RAM. Reading the
    file back shows what that page of guest memory holds right now."""
    vm.ssh.check_output("head -c 4096 /dev/urandom > /dev/shm/marker")
    marker = base64.b64decode(vm.ssh.check_output("base64 -w0 /dev/shm/marker").stdout)
    assert len(marker) == 4096
    return marker


def read_guest_marker(vm):
    """Read the marker page back, as the guest sees it now."""
    return base64.b64decode(vm.ssh.check_output("base64 -w0 /dev/shm/marker").stdout)


def find_marker(path, marker):
    """Find every copy of `marker` in `path` (a memfd or a snapshot memory file).

    There is usually more than one: the program that wrote the file left a copy
    in a page it has since freed. Returns the offsets."""
    data = Path(path).read_bytes()
    offsets = [m.start() for m in re.finditer(re.escape(marker), data)]
    assert offsets, "marker not found in guest memory"
    return offsets


def nonzero_pages(path, page_size):
    """The indices of the pages of `path` that hold any non-zero byte.

    A hole in a sparse file reads as zeros, so the pages a diff snapshot did
    not write do not count."""
    zero_page = bytes(page_size)
    pages = set()
    with open(path, "rb") as f:
        page = 0
        while chunk := f.read(16 * 2**20):
            assert len(chunk) % page_size == 0
            for offset in range(0, len(chunk), page_size):
                if chunk[offset : offset + page_size] != zero_page:
                    pages.add(page)
                page += 1
    return pages


def write_at(path, offsets, data):
    """Write `data` into the file at `path`, once at each of `offsets`."""
    with open(path, "r+b") as f:
        for offset in offsets:
            f.seek(offset)
            f.write(data)


def decode_pages(encoded):
    """Decode a set of page indices as an `External` snapshot returns it: the
    base64 of a Roaring bitmap in the portable format. Returns them sorted."""
    return list(BitMap.deserialize(base64.b64decode(encoded, validate=True)))


def external_snapshot(vm, mem_file, vmstate_path="vmstate"):
    """Take an `External` snapshot of `vm` and play the backend's part: copy the
    pages Firecracker reports from the memfd into `mem_file`, which holds the
    memory the snapshot builds on. Returns the pages copied.

    The microVM is left paused."""
    vm.pause()
    res = vm.api.snapshot_create.put(
        snapshot_type="External", snapshot_path=vmstate_path
    )
    assert res.status_code == HTTPStatus.OK, res.content
    memory = res.json()["memory"]
    page_size = memory["page_size"]
    assert page_size == os.sysconf("SC_PAGE_SIZE")
    assert memory["bitmap_encoding"] == "roaring"
    pages_to_copy = decode_pages(memory["pages_to_copy"])
    # Firecracker does not track discarded pages yet.
    assert not decode_pages(memory["pages_to_discard"])
    assert all(page < MEM_SIZE_BYTES // page_size for page in pages_to_copy)

    memfd = handler_memfd(vm.uffd_handler)
    with open(memfd, "rb") as src, open(mem_file, "r+b") as dst:
        for page in pages_to_copy:
            offset = page * page_size
            os.pwrite(dst.fileno(), os.pread(src.fileno(), page_size, offset), offset)
    return pages_to_copy


@pytest.mark.parametrize("huge_pages", PAGE_CONFIGS)
def test_boot_with_mem_backend(uvm, microvm_factory, huge_pages):
    """
    Boot with `machine-config.mem_backend`. The backend gets a memfd with all of
    guest memory in it, and reading the memfd gives the same bytes as a full
    snapshot. The guest does not need the backend to stay alive, and the
    snapshot restores like any other.
    """
    vm = boot_with_mem_backend(uvm, huge_pages)
    handler = vm.uffd_handler
    check_handshake(handler)
    check_firecracker_maps_memfd(vm)
    assert vm.api.machine_config.get().json()["mem_backend"] == {
        "backend_type": "SharedMemfd",
        "backend_path": str(handler.socket_path),
    }

    vm.ssh.check_output("echo hello > /tmp/marker")
    make_guest_dirty_memory(vm.ssh, amount_mib=32)
    snapshot = vm.snapshot_full()
    assert_same_content(handler_memfd(handler), snapshot.mem)

    # Firecracker does not watch the backend. The guest keeps running without it.
    handler.kill()
    vm.resume()
    vm.ssh.check_output("true")
    vm.kill()

    restore_kwargs = {}
    if huge_pages == HugePagesConfig.HUGETLBFS_2MB:
        # The `File` backend cannot restore into 2M pages; a UFFD handler can.
        restore_kwargs["uffd_handler_name"] = "on_demand"
    restored = microvm_factory.build_from_snapshot(snapshot, **restore_kwargs)
    restored.memory_monitor = None
    assert restored.ssh.check_output("cat /tmp/marker").stdout.strip() == "hello"


@pytest.mark.parametrize("huge_pages", PAGE_CONFIGS)
def test_restore_with_mem_backend(uvm, microvm_factory, huge_pages):
    """
    Restore with `backend_type: SharedMemfd`. The handler gets the uffd and the
    memfd. It serves page faults as a plain UFFD handler does, and the memfd
    ends up holding what the guest sees.
    """
    vm = uvm
    vm.spawn()
    vm.memory_monitor = None
    vm.basic_config(vcpu_count=2, mem_size_mib=MEM_SIZE_MIB, huge_pages=huge_pages)
    vm.add_net_iface()
    vm.start()
    vm.ssh.check_output("echo hello > /tmp/marker")
    make_guest_dirty_memory(vm.ssh, amount_mib=32)
    snapshot = vm.snapshot_full()
    vm.kill()

    restored = microvm_factory.build_from_snapshot(
        snapshot, uffd_handler_name="on_demand", mem_backend=True
    )
    restored.memory_monitor = None
    handler = restored.uffd_handler
    check_handshake(handler)
    check_firecracker_maps_memfd(restored)
    # The machine configuration reports the backend, as it does after a boot with one.
    assert restored.api.machine_config.get().json()["mem_backend"] == {
        "backend_type": "SharedMemfd",
        "backend_path": str(handler.socket_path),
    }
    assert restored.ssh.check_output("cat /tmp/marker").stdout.strip() == "hello"

    make_guest_dirty_memory(restored.ssh, amount_mib=32)

    # Taking a snapshot faults every page in through the handler. After that, the memfd is
    # a complete copy of guest memory.
    again = restored.snapshot_full(mem_path="mem_again", vmstate_path="vmstate_again")
    assert_same_content(handler_memfd(handler), again.mem)
    restored.resume()
    restored.ssh.check_output("true")


@pytest.mark.parametrize("track_dirty_pages", [True, False])
@pytest.mark.parametrize("huge_pages", PAGE_CONFIGS)
def test_external_snapshot_after_boot(
    uvm, microvm_factory, huge_pages, track_dirty_pages
):
    """
    `External` snapshots of a microVM booted with a memory backend. Firecracker
    writes the microVM state and says which pages to copy from the memfd.
    Copying those, snapshot after snapshot, gives the memory file a full
    snapshot would have written, and the result restores.
    """
    vm = boot_with_mem_backend(uvm, huge_pages, track_dirty_pages=track_dirty_pages)
    memfd = handler_memfd(vm.uffd_handler)
    # A booted microVM starts from memory that reads as zero.
    mem_file = Path(vm.chroot()) / "backend_mem"
    with open(mem_file, "wb") as f:
        f.truncate(MEM_SIZE_BYTES)

    make_guest_dirty_memory(vm.ssh, amount_mib=32)
    first = external_snapshot(vm, mem_file)
    assert first
    assert_same_content(memfd, mem_file)

    vm.resume()
    marker = write_guest_marker(vm)
    second = external_snapshot(vm, mem_file)
    assert_same_content(memfd, mem_file)
    find_marker(mem_file, marker)
    if track_dirty_pages:
        # Only what changed since the first snapshot.
        assert len(second) < len(first)
    else:
        # Every page the memfd holds, again.
        assert set(first) <= set(second)

    # A full snapshot writes the same memory. Restore from the microVM state of the
    # `External` snapshot and the memory file put together above.
    full = vm.snapshot_full(mem_path="full_mem", vmstate_path="full_vmstate")
    assert_same_content(full.mem, mem_file)
    snapshot = dataclasses.replace(
        full, vmstate=Path(vm.chroot()) / "vmstate", mem=mem_file
    )
    vm.kill()

    restore_kwargs = {}
    if huge_pages == HugePagesConfig.HUGETLBFS_2MB:
        # The `File` backend cannot restore into 2M pages; a UFFD handler can.
        restore_kwargs["uffd_handler_name"] = "on_demand"
    restored = microvm_factory.build_from_snapshot(snapshot, **restore_kwargs)
    restored.memory_monitor = None
    assert read_guest_marker(restored) == marker


@pytest.mark.parametrize("track_dirty_pages", [True, False])
@pytest.mark.parametrize("huge_pages", PAGE_CONFIGS)
def test_external_snapshot_after_restore(
    uvm, microvm_factory, huge_pages, track_dirty_pages
):
    """
    An `External` snapshot of a microVM restored with `SharedMemfd`. The pages to
    copy, on top of the memory file the microVM was restored from, give the
    memory file a full snapshot writes. Pages the backend has not populated yet
    are not reported: the memory file already holds them.
    """
    vm = uvm
    vm.spawn()
    vm.memory_monitor = None
    vm.basic_config(
        vcpu_count=2,
        mem_size_mib=MEM_SIZE_MIB,
        huge_pages=huge_pages,
        track_dirty_pages=track_dirty_pages,
    )
    vm.add_net_iface()
    vm.start()
    make_guest_dirty_memory(vm.ssh, amount_mib=32)
    # A restore tracks dirty pages if the snapshot is a diff one. The first diff
    # snapshot of a microVM holds all of its memory.
    base = vm.make_snapshot(
        SnapshotType.DIFF if track_dirty_pages else SnapshotType.FULL
    )
    vm.kill()

    restored = microvm_factory.build_from_snapshot(
        base, uffd_handler_name="on_demand", mem_backend=True
    )
    restored.memory_monitor = None
    check_handshake(restored.uffd_handler)
    mem_file = Path(restored.chroot()) / "backend_mem"
    shutil.copyfile(base.mem, mem_file)

    marker = write_guest_marker(restored)
    pages_to_copy = external_snapshot(restored, mem_file)
    assert pages_to_copy
    # The on-demand handler only populates the pages the guest touches.
    assert len(pages_to_copy) < MEM_SIZE_BYTES // os.sysconf("SC_PAGE_SIZE")
    find_marker(mem_file, marker)
    if track_dirty_pages:
        # The restore tracks dirty pages, and the first snapshot cleared them. A second
        # one only reports what taking a snapshot dirties.
        again = external_snapshot(restored, mem_file)
        assert len(again) <= MAX_PAGES_DIRTIED_BY_SNAPSHOT
        # A Diff snapshot drains the same dirty state: right after an External one, it
        # is as empty.
        diff = restored.snapshot_diff(mem_path="diff_mem", vmstate_path="diff_vmstate")
        page_size = os.sysconf("SC_PAGE_SIZE")
        assert len(nonzero_pages(diff.mem, page_size)) <= MAX_PAGES_DIRTIED_BY_SNAPSHOT

    # A full snapshot faults the rest of guest memory in, and writes the same file.
    full = restored.snapshot_full(mem_path="full_mem", vmstate_path="full_vmstate")
    assert_same_content(full.mem, mem_file)
    if track_dirty_pages:
        # A Full snapshot clears the dirty state for External snapshots as it does
        # for Diff ones.
        after_full = external_snapshot(restored, mem_file)
        assert len(after_full) <= MAX_PAGES_DIRTIED_BY_SNAPSHOT
    restored.resume()
    assert read_guest_marker(restored) == marker


def test_external_snapshot_negative(uvm):
    """`External` snapshot requests that are rejected."""
    vm = boot_with_mem_backend(uvm)

    with pytest.raises(RuntimeError, match="snapshot requires a paused microVM"):
        vm.api.snapshot_create.put(snapshot_type="External", snapshot_path="vmstate")
    vm.pause()

    # Firecracker writes no guest memory for an `External` snapshot, and always does
    # for the other types.
    with pytest.raises(RuntimeError, match="`mem_file_path` is not allowed"):
        vm.api.snapshot_create.put(
            snapshot_type="External", snapshot_path="vmstate", mem_file_path="mem"
        )
    for snapshot_type in ("Full", "Diff"):
        with pytest.raises(RuntimeError, match="`mem_file_path` is required"):
            vm.api.snapshot_create.put(
                snapshot_type=snapshot_type, snapshot_path="vmstate"
            )
    for name in ("vmstate", "mem"):
        assert not (Path(vm.chroot()) / name).exists()


@pytest.mark.parametrize("track_dirty_pages", [True, False])
def test_external_snapshot_without_mem_backend(uvm, track_dirty_pages):
    """An `External` snapshot does not need a memory backend: Firecracker writes
    the microVM state and reports the changed pages all the same. The pages are
    the right ones: a full snapshot taken right after holds data only in pages
    the response listed."""
    vm = uvm
    vm.spawn()
    vm.basic_config(
        vcpu_count=2, mem_size_mib=MEM_SIZE_MIB, track_dirty_pages=track_dirty_pages
    )
    vm.add_net_iface()
    vm.start()
    vm.pause()
    res = vm.api.snapshot_create.put(snapshot_type="External", snapshot_path="vmstate")
    assert res.status_code == HTTPStatus.OK, res.content
    memory = res.json()["memory"]
    pages_to_copy = set(decode_pages(memory["pages_to_copy"]))
    assert pages_to_copy
    assert not decode_pages(memory["pages_to_discard"])
    assert (Path(vm.chroot()) / "vmstate").stat().st_size > 0
    assert not (Path(vm.chroot()) / "mem").exists()

    # Every page of guest memory that holds data is in the set, give or take the
    # pages that taking the two snapshots dirties in between.
    full = vm.snapshot_full()
    missed = nonzero_pages(full.mem, memory["page_size"]) - pages_to_copy
    assert len(missed) <= MAX_PAGES_DIRTIED_BY_SNAPSHOT, sorted(missed)


def test_backend_writes_guest_memory(uvm):
    """
    Writing the memfd changes what the guest sees. At boot there is no
    userfaultfd, so no page fault machinery is involved.
    """
    vm = boot_with_mem_backend(uvm)
    marker = write_guest_marker(vm)
    new_marker = os.urandom(4096)
    memfd = handler_memfd(vm.uffd_handler)
    write_at(memfd, find_marker(memfd, marker), new_marker)
    assert read_guest_marker(vm) == new_marker


def test_boot_from_config_file_with_mem_backend(uvm):
    """
    `mem_backend` also works in the `machine-config` section of the config
    file. A microVM started with `--config-file` shares its memory from the
    first instruction.
    """
    vm = uvm
    # With a config file the boot happens at once, so the handler must listen first.
    mem_backend = vm.spawn_mem_backend()
    vm.create_jailed_resource(vm.kernel_file)
    vm.create_jailed_resource(vm.rootfs_file)
    config = {
        "boot-source": {
            "kernel_image_path": vm.kernel_file.name,
            "boot_args": "console=ttyS0 reboot=k panic=1",
        },
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": vm.rootfs_file.name,
                "is_root_device": True,
                "is_read_only": True,
            }
        ],
        "machine-config": {
            "vcpu_count": 2,
            "mem_size_mib": MEM_SIZE_MIB,
            "mem_backend": mem_backend,
        },
    }
    config_file = Path(vm.chroot()) / "vm_config.json"
    config_file.write_text(json.dumps(config), encoding="utf-8")
    vm.jailer.extra_args = {"config-file": config_file.name}
    # Serial output is set up through the API after spawning, which fails on a microVM
    # that has already booted.
    vm.spawn(serial_out_path=None)

    assert vm.state == "Running"
    assert vm.api.machine_config.get().json()["mem_backend"] == mem_backend
    check_handshake(vm.uffd_handler)
    check_firecracker_maps_memfd(vm)


def test_fault_all_handler_as_backend(uvm, microvm_factory):
    """The fault_all handler takes the memfd too, at boot and on restore."""
    vm = boot_with_mem_backend(uvm, handler="fault_all")
    check_handshake(vm.uffd_handler)
    snapshot = vm.snapshot_full()
    vm.kill()

    restored = microvm_factory.build_from_snapshot(
        snapshot, uffd_handler_name="fault_all", mem_backend=True
    )
    restored.memory_monitor = None
    check_handshake(restored.uffd_handler)
    restored.ssh.check_output("true")


def test_negative_api(uvm):
    """Requests that are rejected, and what a failed boot leaves behind."""
    vm = uvm
    vm.spawn()

    # Only `SharedMemfd` is allowed in machine-config.mem_backend. Match the whole message: a
    # serde error about an unknown variant names `SharedMemfd` too.
    invalid_backend_msg = re.escape(
        "Only the `SharedMemfd` backend type is valid for `mem_backend` in the machine "
        "configuration."
    )
    for backend_type in ("File", "Uffd"):
        with pytest.raises(RuntimeError, match=invalid_backend_msg):
            vm.api.machine_config.put(
                vcpu_count=2,
                mem_size_mib=MEM_SIZE_MIB,
                mem_backend={"backend_type": backend_type, "backend_path": "/x"},
            )
    with pytest.raises(RuntimeError, match="unknown variant `foo`"):
        vm.api.machine_config.put(
            vcpu_count=2,
            mem_size_mib=MEM_SIZE_MIB,
            mem_backend={"backend_type": "foo", "backend_path": "/x"},
        )
    assert "mem_backend" not in vm.api.machine_config.get().json()

    # If the backend cannot be reached, the boot fails. Firecracker stays up, not booted.
    vm.basic_config(vcpu_count=2, mem_size_mib=MEM_SIZE_MIB)
    vm.api.machine_config.put(
        vcpu_count=2,
        mem_size_mib=MEM_SIZE_MIB,
        mem_backend={"backend_type": "SharedMemfd", "backend_path": "/missing"},
    )
    expected_msg = re.escape(
        "Cannot hand guest memory to the memory backend: Failed to connect to UDS Unix "
        "stream: No such file or directory (os error 2)"
    )
    with pytest.raises(RuntimeError, match=expected_msg):
        vm.api.actions.put(action_type="InstanceStart")
    assert vm.api.describe.get().json()["state"] == "Not started"

    # A `PATCH` with `null` removes the backend; one without the field keeps it. The framework
    # drops `None` arguments, so send the `null` by hand.
    vm.api.machine_config.patch(vcpu_count=2)
    assert "mem_backend" in vm.api.machine_config.get().json()
    res = vm.api.session.patch(
        vm.api.endpoint + vm.api.machine_config.resource, json={"mem_backend": None}
    )
    assert res.status_code == HTTPStatus.NO_CONTENT, res.content
    assert "mem_backend" not in vm.api.machine_config.get().json()

    # A `PUT` without the field removes it too. The microVM then boots without one.
    vm.api.machine_config.put(
        vcpu_count=2,
        mem_size_mib=MEM_SIZE_MIB,
        mem_backend={"backend_type": "SharedMemfd", "backend_path": "/missing"},
    )
    vm.api.machine_config.put(vcpu_count=2, mem_size_mib=MEM_SIZE_MIB)
    assert "mem_backend" not in vm.api.machine_config.get().json()
    vm.add_net_iface()
    vm.start()
    vm.ssh.check_output("true")
