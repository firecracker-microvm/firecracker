# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Check pagemap RSS counting and its agreement with smaps on stable mappings."""

import ctypes
import mmap
import os
from pathlib import Path

from host_tools.pagemap import PAGE_SIZE, ProcessRss, _resident_pages

THP_PMD_SIZE = Path("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size")


def test_resident_pages(monkeypatch):
    """Count present pages, excluding zero pages and swap entries."""
    monkeypatch.setattr("host_tools.pagemap._zero_pfns", lambda: (42, 1024))
    monkeypatch.setattr("host_tools.pagemap._PMD_SIZE", 512 * PAGE_SIZE)
    present = (1 << 63) | (1 << 55)  # Present and soft-dirty.
    entries = [0, 1 << 61, (1 << 62) | 17]
    # PFN 42 is the small zero page; [1024, 1536) is the huge zero page.
    entries.extend(present | pfn for pfn in (42, 43, 1023, 1024, 1535, 1536))
    data = b"".join(entry.to_bytes(8, "little") for entry in entries)
    assert _resident_pages(b"") == 0
    assert _resident_pages(data) == 3  # PFNs 43, 1023 and 1536.


def map_private(length, fileno=-1):
    """Map `length` bytes privately and return the mapping and its address."""
    mapping = mmap.mmap(fileno, length, flags=mmap.MAP_PRIVATE)
    # a flag Python's own allocations lack keeps the mapping in a VMA of its own
    mapping.madvise(mmap.MADV_DONTFORK)
    return mapping, ctypes.addressof(ctypes.c_char.from_buffer(mapping))


def smaps_rss(addr):
    """Return the smaps Rss of this process's mapping containing `addr`."""
    smaps = Path("/proc/self/smaps").read_text(encoding="utf-8", errors="replace")
    inside = False
    for line in smaps.splitlines():
        head = line.split(maxsplit=1)[0]
        if not head.endswith(":"):
            start, end = (int(bound, 16) for bound in head.split("-"))
            inside = start <= addr < end
        elif inside and head == "Rss:":
            return int(line.split()[1]) * 1024
    raise LookupError(hex(addr))


def test_pagemap_rss_matches_smaps(tmp_path):
    """
    Check ProcessRss against smaps where pagemap reports pages smaps does not
    count: read faults on anonymous memory map the zero page, or the huge zero
    page in a THP-advised range.
    """
    mappings = []

    anon, addr = map_private(16 * PAGE_SIZE)
    for page in range(16):
        _ = anon[page * PAGE_SIZE]
    anon[: 8 * PAGE_SIZE] = b"x" * (8 * PAGE_SIZE)
    mappings.append((anon, addr))

    if THP_PMD_SIZE.exists():
        pmd = int(THP_PMD_SIZE.read_text(encoding="ascii"))
        thp, base = map_private(2 * pmd)
        offset = -base % pmd
        thp.madvise(mmap.MADV_HUGEPAGE, offset, pmd)
        _ = thp[offset]
        mappings.append((thp, base + offset))

    backing = tmp_path / "backing"
    backing.write_bytes(b"y" * (64 * PAGE_SIZE))
    with backing.open("rb") as file:
        file_map, addr = map_private(64 * PAGE_SIZE, file.fileno())
    for page in range(32):
        _ = file_map[page * PAGE_SIZE]
    mappings.append((file_map, addr))

    rss = ProcessRss(os.getpid())
    try:
        for _, addr in mappings:
            sampled = rss.sample(lambda start, end, addr=addr: not start <= addr < end)
            assert sampled == smaps_rss(addr), hex(addr)
    finally:
        rss.close()


def test_skip_shared_files(tmp_path):
    """
    Check that `skip_shared_files` leaves out the shared mapping of a named
    file, and nothing else: a private mapping of the same file and shared
    memory that no file backs (a memfd) stay counted.
    """
    length = 16 * PAGE_SIZE
    backing = tmp_path / "backing"
    backing.write_bytes(b"y" * length)
    with backing.open("r+b") as file:
        shared_file = mmap.mmap(file.fileno(), length, flags=mmap.MAP_SHARED)
        private_file, _ = map_private(length, file.fileno())
    memfd = os.memfd_create("pagemap_rss")
    os.ftruncate(memfd, length)
    shared_memfd = mmap.mmap(memfd, length, flags=mmap.MAP_SHARED)
    os.close(memfd)

    # Fault in every page. The memfd has no pages until it is written to.
    shared_memfd[:] = b"z" * length
    for mapping in (shared_file, private_file):
        for page in range(length // PAGE_SIZE):
            _ = mapping[page * PAGE_SIZE]

    rss = ProcessRss(os.getpid())
    try:
        for mapping, skipped in (
            (shared_file, True),
            (private_file, False),
            (shared_memfd, False),
        ):
            addr = ctypes.addressof(ctypes.c_char.from_buffer(mapping))

            def other_mappings(start, end, addr=addr):
                return not start <= addr < end

            assert rss.sample(other_mappings) == length
            expected = 0 if skipped else length
            assert rss.sample(other_mappings, skip_shared_files=True) == expected
    finally:
        rss.close()
