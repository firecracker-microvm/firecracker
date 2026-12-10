# Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Utilities for measuring memory utilization for a process."""

import os
import time
from pathlib import Path
from threading import Thread

import psutil

from framework.properties import global_props
from host_tools.pagemap import ProcessRss


class MemoryUsageExceededError(Exception):
    """A custom exception containing details on excessive memory usage."""

    def __init__(self, usage, threshold, *args):
        """Compose the error message containing the memory consumption."""
        super().__init__(
            f"Memory usage ({usage / (1 << 20):.2f} MiB) exceeded maximum threshold "
            f"({threshold / (1 << 20)} MiB)",
            *args,
        )


class MemoryMonitor(Thread):
    """Class to represent an RSS memory monitor for a Firecracker process.

    The guest's memory region is skipped, as the main interest is the
    VMM memory usage. Samples come from pagemap, which lets the guest memory
    go unread, rather than smaps, which walks all of it every time.
    Pages caught mid-migration can briefly make a sample read low.
    """

    # If guest memory is >3GiB, it is split in a 2nd region
    # Gap starts at 3GiBs and is 1GiB long
    X86_32BIT_MEMORY_GAP_START = 3 << 30
    X86_32BIT_MEMORY_GAP_SIZE = 1 << 30
    # If guest memory is >255GiB, it is split in a 3rd region
    # Gap starts at 256 GiB and is 256GiB long
    X86_64BIT_MEMORY_GAP_START = 256 << 30
    # On ARM64 we just have a single gap, but memory starts at an offset
    # Gap starts at 256 GiB and is GiB long
    # Memory starts at 2GiB
    ARM64_64BIT_MEMORY_GAP_START = 256 << 30
    ARM64_MEMORY_START = 2 << 30
    # Each vCPU adds about a bit less than 40 KiB of VMM memory on top of the thresholds.
    VCPU_OVERHEAD = 40 << 10
    # Creating a snapshot serializes the whole microVM state in memory, which
    # holds every vCPU's saved state more than once. The peak was sampled at
    # about 95 KiB per vCPU (9.6 MiB with 64 vCPUs on m7i, 3.8 MiB with 1).
    # Like the snapshot threshold, it stays in effect after the first snapshot.
    VCPU_OVERHEAD_SNAPSHOT = 128 << 10

    def __init__(
        self,
        vm,
        threshold_booted=5 << 20,
        threshold_snapshot=7 << 20,
        threshold_restored=5 << 20,
        period_s=0.01,
    ):
        """Initialize monitor attributes."""
        Thread.__init__(self)
        self._vm = vm
        self.threshold_booted = threshold_booted
        self.threshold_snapshot = threshold_snapshot
        self.threshold_restored = threshold_restored
        # Start with booted threshold by default
        self.threshold = threshold_booted
        self.vcpu_overhead = self.VCPU_OVERHEAD
        self._exceeded = None
        self._period_s = period_s
        self._should_stop = False
        self._current_rss = 0
        self.daemon = True

    def signal_stop(self):
        """Signal that the thread should stop."""
        self._should_stop = True

    def set_threshold_for_restored_vm(self):
        """Set threshold for a restored VM."""
        self.threshold = self.threshold_restored
        self.vcpu_overhead = self.VCPU_OVERHEAD

    def set_threshold_for_snapshot(self):
        """Set threshold for snapshot creation."""
        self.threshold = self.threshold_snapshot
        self.vcpu_overhead = self.VCPU_OVERHEAD_SNAPSHOT

    def upper_memory_limit(self):
        """Maximum amount of memory the VM can consume."""
        return self.threshold + self._vm.vcpus_count * self.vcpu_overhead

    def stop(self):
        """Stop the thread"""
        if self.is_alive():
            self.signal_stop()
            self.join(timeout=1)

    def run(self):
        """Thread for monitoring the RSS memory usage of a Firecracker process.

        If overhead memory exceeds the maximum value, it is saved and memory
        monitoring ceases. It is up to the caller to check.
        """

        guest_mem_bytes = self._vm.mem_size_bytes
        try:
            ps = psutil.Process(self._vm.firecracker_pid)
            rss = ProcessRss(ps.pid)
        except (psutil.NoSuchProcess, FileNotFoundError, ProcessLookupError):
            return

        guest_ranges = set()

        def skip(start, end):
            return self.is_guest_mem(end - start, guest_mem_bytes) or any(
                lo <= start and end <= hi for lo, hi in guest_ranges
            )

        try:
            while not self._should_stop:
                try:
                    guest_ranges = self.file_backed_guest_ranges(
                        ps.pid, guest_mem_bytes
                    )
                    # Nitro Enclave device mappings (donated guest RAM, device
                    # memory buffers, info page) are enclave memory, not VMM
                    # overhead.
                    mem_total = rss.sample(skip, skip_path=b"nitro_enclaves")
                except (FileNotFoundError, ProcessLookupError):
                    return
                if self.upper_memory_limit() < mem_total:
                    # A region mapped over its PROT_NONE reservation between the
                    # maps and pagemap reads is counted against the reservation.
                    # A genuine excess survives a fresh sample.
                    mem_total = rss.sample(skip, skip_path=b"nitro_enclaves")
                self._current_rss = mem_total
                if self.upper_memory_limit() < mem_total:
                    self._exceeded = ps
                    return

                time.sleep(self._period_s)
        finally:
            rss.close()

    def guest_regions(self, guest_mem_bytes):
        """Return the (file offset, size) of each guest memory region."""
        if global_props.cpu_architecture == "x86_64":
            limits = [
                self.X86_32BIT_MEMORY_GAP_START,
                self.X86_64BIT_MEMORY_GAP_START
                - self.X86_32BIT_MEMORY_GAP_START
                - self.X86_32BIT_MEMORY_GAP_SIZE,
            ]
        else:
            limits = [self.ARM64_64BIT_MEMORY_GAP_START - self.ARM64_MEMORY_START]
        regions = []
        offset = 0
        for limit in limits + [guest_mem_bytes]:
            size = min(limit, guest_mem_bytes - offset)
            if size <= 0:
                break
            regions.append((offset, size))
            offset += size
        return regions

    def file_backed_guest_ranges(self, pid, guest_mem_bytes):
        """Return the host address ranges of guest memory restored from a file.

        With `huge_pages: Transparent` a file restore maps the file's holes
        anonymously, which splits each guest region into several mappings.
        Any mapping of the memory file still gives away where its region
        starts, since its file offset says how far into guest memory it is.
        A region with no data left in the file has no such mapping, so it is
        only recognised by its size, while it is still one mapping.
        """
        mem_file = self._vm.restored_mem_file
        if mem_file is None:
            return set()
        try:
            stat = mem_file.stat()
            maps = Path(f"/proc/{pid}/maps").read_text(encoding="ascii")
        except (FileNotFoundError, ProcessLookupError):
            return set()
        ranges = set()
        for line in maps.splitlines():
            fields = line.split()
            if len(fields) < 6 or int(fields[4]) != stat.st_ino:
                continue
            major, minor = (int(x, 16) for x in fields[3].split(":"))
            if os.makedev(major, minor) != stat.st_dev:
                continue
            start = int(fields[0].split("-")[0], 16)
            offset = int(fields[2], 16)
            for region_offset, region_size in self.guest_regions(guest_mem_bytes):
                if region_offset <= offset < region_offset + region_size:
                    base = start - (offset - region_offset)
                    ranges.add((base, base + region_size))
        return ranges

    def is_guest_mem_x86(self, size, guest_mem_bytes):
        """
        Checks if a region is a guest memory region based on
        x86_64 physical memory layout
        """
        # it could be bigger if hotplugging is enabled
        # if it's bigger, it's likely not from FC because we don't have big allocations
        return size >= guest_mem_bytes or size in (
            # memory fits before the first gap
            guest_mem_bytes,
            # guest memory spans at least two regions & memory fits before the second gap
            self.X86_32BIT_MEMORY_GAP_START,
            # guest memory spans exactly two regions
            guest_mem_bytes - self.X86_32BIT_MEMORY_GAP_START,
            # guest memory fills the space between the two gaps
            self.X86_64BIT_MEMORY_GAP_START
            - self.X86_32BIT_MEMORY_GAP_START
            - self.X86_32BIT_MEMORY_GAP_SIZE,
            # guest memory spans 3 regions, this is what remains past the second gap
            guest_mem_bytes
            - self.X86_64BIT_MEMORY_GAP_START
            + self.X86_32BIT_MEMORY_GAP_SIZE,
        )

    def is_guest_mem_arch64(self, size, guest_mem_bytes):
        """
        Checks if a region is a guest memory region based on
        ARM64 physical memory layout
        """
        # it could be bigger if hotplugging is enabled
        # if it's bigger, it's likely not from FC because we don't have big allocations
        return size >= guest_mem_bytes or size in (
            # guest memory fits before the gap
            guest_mem_bytes,
            # guest memory fills the space before the gap
            self.ARM64_64BIT_MEMORY_GAP_START - self.ARM64_MEMORY_START,
            # guest memory spans 2 regions, this is what remains past the gap
            guest_mem_bytes
            - self.ARM64_64BIT_MEMORY_GAP_START
            + self.ARM64_MEMORY_START,
        )

    def is_guest_mem(self, size, guest_mem_bytes):
        """
        If the address is recognised as a guest memory region,
        return True, otherwise return False.
        """

        if global_props.cpu_architecture == "x86_64":
            return self.is_guest_mem_x86(size, guest_mem_bytes)

        return self.is_guest_mem_arch64(size, guest_mem_bytes)

    def check_samples(self):
        """Check that there are no samples over the threshold."""
        if self._exceeded is not None:
            raise MemoryUsageExceededError(
                self._current_rss, self.upper_memory_limit(), self._exceeded
            )

    @property
    def current_rss(self):
        """Obtain current RSS for Firecracker's overhead."""
        # This is to ensure that the monitor has updated itself.
        time.sleep(2 * self._period_s)
        return self._current_rss

    def __enter__(self):
        """To use it as a Context Manager

        >>> mm = MemoryMonitor(vm, threshold=10*1024)
        >>> with mm:
        >>>    # do stuff
        """

        self.start()

    def __exit__(self, _type, _value, _traceback):
        """Exit context"""

        if self.is_alive():
            self.signal_stop()
            self.join(timeout=1)
        self.check_samples()
