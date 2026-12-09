# Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for guest-side operations on /balloon resources."""

import filecmp
import signal
import time

import pytest
import requests
from tenacity import Retrying, stop_after_delay, wait_fixed

from framework.guest_stats import MeminfoGuest
from framework.utils import (
    get_resident_memory,
    get_stable_rss_mem,
    make_guest_dirty_memory,
    start_fast_page_fault_helper,
    wait_for_balloon_actual,
)
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

# KVM-only: the Nitro Enclave transport does not support the
# virtio-balloon device.
pytestmark = pin_vm_backend(VM_BACKEND_KVM)

STATS_POLLING_INTERVAL_S = 1
RSS_TEST_BALLOON_SIZE_MIB = 128


def wait_for_changed_available_memory(vm, previous_stats, timeout_s=10):
    """
    Poll the balloon stats until the guest reports different available memory.

    The guest refreshes its statistics asynchronously, so a reading taken right
    after a balloon resize can still describe the state before it.
    """
    stats = previous_stats
    for attempt in Retrying(
        stop=stop_after_delay(timeout_s),
        wait=wait_fixed(STATS_POLLING_INTERVAL_S),
        reraise=True,
    ):
        with attempt:
            stats = vm.api.balloon_stats.get().json()
            assert (
                stats["available_memory"] != previous_stats["available_memory"]
            ), "guest did not report new available memory"
    return stats


def check_guest_dmesg_for_stalls(ssh_connection):
    """Check guest dmesg for RCU stalls and soft lockups."""
    _, stdout, _ = ssh_connection.check_output("dmesg")
    assert "rcu_sched self-detected stall on CPU" not in stdout
    assert "rcu_preempt detected stalls on CPUs/tasks" not in stdout
    assert "BUG: soft lockup -" not in stdout


def _test_rss_memory_lower(test_microvm):
    """Check inflating the balloon makes guest use less rss memory."""
    # Get the firecracker pid, and open an ssh connection.
    ssh_connection = test_microvm.ssh

    # Get the RSS as low as possible at a deterministic balloon size.
    test_microvm.api.balloon.patch(amount_mib=RSS_TEST_BALLOON_SIZE_MIB)
    wait_for_balloon_actual(test_microvm, RSS_TEST_BALLOON_SIZE_MIB)

    # Get initial rss consumption.
    init_rss = get_stable_rss_mem(test_microvm)

    # Get the balloon back to 0.
    test_microvm.api.balloon.patch(amount_mib=0)
    wait_for_balloon_actual(test_microvm, 0)
    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)

    # Dirty memory, then inflate balloon and get ballooned rss consumption.
    make_guest_dirty_memory(ssh_connection, amount_mib=32)

    test_microvm.api.balloon.patch(amount_mib=RSS_TEST_BALLOON_SIZE_MIB)
    wait_for_balloon_actual(test_microvm, RSS_TEST_BALLOON_SIZE_MIB)
    balloon_rss = get_stable_rss_mem(test_microvm)

    # Check that the ballooning reclaimed the memory.
    assert balloon_rss - init_rss <= 15000

    # Deflate the balloon and check we didn't see any stall messages
    test_microvm.api.balloon.patch(amount_mib=0)
    wait_for_balloon_actual(test_microvm, 0)
    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)
    check_guest_dmesg_for_stalls(ssh_connection)


# pylint: disable=C0103
def test_rss_memory_lower(uvm):
    """
    Test that inflating the balloon makes guest use less rss memory.
    """
    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.add_net_iface()

    # Add a memory balloon.
    test_microvm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=False,
        stats_polling_interval_s=STATS_POLLING_INTERVAL_S,
    )

    # Start the microvm.
    test_microvm.start()

    _test_rss_memory_lower(test_microvm)


# pylint: disable=C0103
def test_inflate_reduces_free(uvm):
    """
    Check that the output of free in guest changes with inflate.
    """
    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.add_net_iface()

    # Install deflated balloon.
    test_microvm.api.balloon.put(
        amount_mib=0, deflate_on_oom=False, stats_polling_interval_s=1
    )

    # Start the microvm
    test_microvm.start()
    meminfo = MeminfoGuest(test_microvm)

    # Get the free memory before ballooning.
    available_mem_deflated = meminfo.get().mem_free.kib()

    # Inflate 64 MB == 16384 page balloon. PATCH only sets the target, so
    # wait until the guest has actually filled the balloon.
    test_microvm.api.balloon.patch(amount_mib=64)
    wait_for_balloon_actual(test_microvm, 64)
    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)

    # Get the free memory after ballooning.
    available_mem_inflated = meminfo.get().mem_free.kib()

    # Assert that ballooning reclaimed about 64 MB of memory.
    assert available_mem_inflated <= available_mem_deflated - 85 * 64000 / 100
    check_guest_dmesg_for_stalls(test_microvm.ssh)


# pylint: disable=C0103
@pytest.mark.parametrize("deflate_on_oom", [True, False])
def test_deflate_on_oom(uvm, deflate_on_oom):
    """
    Verify that setting the `deflate_on_oom` option works correctly.

    https://github.com/firecracker-microvm/firecracker/blob/main/docs/ballooning.md

    deflate_on_oom=True

      should result in balloon_stats['actual_mib'] be reduced

    deflate_on_oom=False

      should result in balloon_stats['actual_mib'] remain the same
    """

    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.add_net_iface()

    # Add a deflated memory balloon.
    test_microvm.api.balloon.put(
        amount_mib=0, deflate_on_oom=deflate_on_oom, stats_polling_interval_s=1
    )

    # Start the microvm.
    test_microvm.start()

    # We get an initial reading of the RSS, then calculate the amount
    # we need to inflate the balloon with by subtracting it from the
    # VM size and adding an offset of 50 MiB in order to make sure we
    # get a lower reading than the initial one.
    initial_rss = get_stable_rss_mem(test_microvm)
    inflate_size = 256 - (int(initial_rss / 1024) + 50)

    # Inflate the balloon
    test_microvm.api.balloon.patch(amount_mib=inflate_size)
    wait_for_balloon_actual(test_microvm, inflate_size)
    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)

    # Check that using memory leads to the balloon device automatically
    # deflate (or not).
    balloon_size_before = test_microvm.api.balloon_stats.get().json()["actual_mib"]
    make_guest_dirty_memory(test_microvm.ssh, 128, oom_expected=True)

    try:
        balloon_size_after = test_microvm.api.balloon_stats.get().json()["actual_mib"]
    except requests.exceptions.ConnectionError:
        assert (
            not deflate_on_oom
        ), "Guest died even though it should have deflated balloon to alleviate memory pressure"

        test_microvm.mark_killed()
    else:
        print(f"size before: {balloon_size_before} size after: {balloon_size_after}")
        if deflate_on_oom:
            assert balloon_size_after < balloon_size_before, "Balloon did not deflate"
        else:
            assert balloon_size_after >= balloon_size_before, "Balloon deflated"
            # Kill it here, letting the infrastructure know that the process might
            # be dead already.
            test_microvm.kill(might_be_dead=True)


# pylint: disable=C0103
def test_reinflate_balloon(uvm):
    """
    Verify that repeatedly inflating and deflating the balloon works.
    """
    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.add_net_iface()

    # Add a deflated memory balloon.
    test_microvm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=False,
        stats_polling_interval_s=STATS_POLLING_INTERVAL_S,
    )

    # Start the microvm.
    test_microvm.start()

    # First inflate the balloon to free up the uncertain amount of memory
    # used by the kernel at boot and establish a baseline, then give back
    # the memory.
    test_microvm.api.balloon.patch(amount_mib=RSS_TEST_BALLOON_SIZE_MIB)
    wait_for_balloon_actual(test_microvm, RSS_TEST_BALLOON_SIZE_MIB)
    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)

    test_microvm.api.balloon.patch(amount_mib=0)
    wait_for_balloon_actual(test_microvm, 0)
    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)

    # Get the guest to dirty memory.
    make_guest_dirty_memory(test_microvm.ssh, amount_mib=32)
    first_reading = get_stable_rss_mem(test_microvm)

    # Now inflate the balloon.
    test_microvm.api.balloon.patch(amount_mib=RSS_TEST_BALLOON_SIZE_MIB)
    wait_for_balloon_actual(test_microvm, RSS_TEST_BALLOON_SIZE_MIB)
    second_reading = get_stable_rss_mem(test_microvm)

    # Now deflate the balloon.
    test_microvm.api.balloon.patch(amount_mib=0)
    wait_for_balloon_actual(test_microvm, 0)
    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)

    # Now have the guest dirty memory again.
    make_guest_dirty_memory(test_microvm.ssh, amount_mib=32)
    third_reading = get_stable_rss_mem(test_microvm)

    # Now inflate the balloon again.
    test_microvm.api.balloon.patch(amount_mib=RSS_TEST_BALLOON_SIZE_MIB)
    wait_for_balloon_actual(test_microvm, RSS_TEST_BALLOON_SIZE_MIB)
    fourth_reading = get_stable_rss_mem(test_microvm)

    # Check that the memory used is the same after regardless of the previous
    # inflate history of the balloon (with the third reading being allowed
    # to be smaller than the first, since memory allocated at booting up
    # is probably freed after the first inflation.
    assert (third_reading - first_reading) <= 20000
    assert abs(second_reading - fourth_reading) <= 20000

    # Deflate the balloon and check we didn't see any stall messages
    test_microvm.api.balloon.patch(amount_mib=0)
    wait_for_balloon_actual(test_microvm, 0)
    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)

    check_guest_dmesg_for_stalls(test_microvm.ssh)


# pylint: disable=C0103
def test_stats(uvm):
    """
    Verify that balloon stats work as expected.
    """
    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.add_net_iface()

    # Add a memory balloon with stats enabled.
    test_microvm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=True,
        stats_polling_interval_s=STATS_POLLING_INTERVAL_S,
    )

    # Start the microvm.
    test_microvm.start()

    # Give Firecracker enough time to poll the stats at least once post-boot
    time.sleep(STATS_POLLING_INTERVAL_S * 2)

    # Get an initial reading of the stats.
    initial_stats = test_microvm.api.balloon_stats.get().json()

    # Major faults happen when a page fault has to be satisfied from disk. They are not
    # triggered by our `make_guest_dirty_memory` workload, as it uses MAP_ANONYMOUS, which
    # only triggers minor faults. However, during the boot process, things are read from the
    # rootfs, so we should at least see a non-zero number of major faults.
    assert initial_stats["major_faults"] > 0

    # Dirty 10MB of pages.
    make_guest_dirty_memory(test_microvm.ssh, amount_mib=10)
    # Wait for a fresh statistics update.
    time.sleep(STATS_POLLING_INTERVAL_S * 2)

    # Make sure that the stats catch the page faults.
    after_workload_stats = test_microvm.api.balloon_stats.get().json()
    assert initial_stats.get("minor_faults", 0) < after_workload_stats["minor_faults"]

    # Now inflate the balloon with 64MB of pages.
    balloon_size_mib = 64
    test_microvm.api.balloon.patch(amount_mib=balloon_size_mib)
    wait_for_balloon_actual(test_microvm, balloon_size_mib)
    time.sleep(STATS_POLLING_INTERVAL_S * 2)

    # Get another reading of the stats after the polling interval has passed.
    inflated_stats = test_microvm.api.balloon_stats.get().json()

    # Ensure the stats reflect inflating the balloon.
    assert after_workload_stats["free_memory"] > inflated_stats["free_memory"]
    assert after_workload_stats["available_memory"] > inflated_stats["available_memory"]

    # Deflate the balloon.check that the stats show the increase in
    # available memory.
    test_microvm.api.balloon.patch(amount_mib=0)
    wait_for_balloon_actual(test_microvm, 0)
    time.sleep(STATS_POLLING_INTERVAL_S * 2)

    # Get another reading of the stats after the polling interval has passed.
    deflated_stats = test_microvm.api.balloon_stats.get().json()

    # Ensure that stats don't have unknown balloon stats fields
    assert "balloon: unknown stats update tag:" not in test_microvm.log_data

    # Ensure the stats reflect deflating the balloon.
    assert inflated_stats["free_memory"] < deflated_stats["free_memory"]
    assert inflated_stats["available_memory"] < deflated_stats["available_memory"]
    check_guest_dmesg_for_stalls(test_microvm.ssh)


def test_stats_update(uvm):
    """
    Verify that balloon stats update correctly.
    """
    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.add_net_iface()

    # Add a memory balloon with stats enabled.
    test_microvm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=True,
        stats_polling_interval_s=STATS_POLLING_INTERVAL_S,
    )

    # Start the microvm.
    test_microvm.start()

    # Dirty 30MB of pages.
    make_guest_dirty_memory(test_microvm.ssh, amount_mib=30)

    # This call will internally wait for rss to become stable.
    _ = get_stable_rss_mem(test_microvm)

    # Get an initial reading of the stats.
    initial_stats = test_microvm.api.balloon_stats.get().json()

    # Inflate the balloon to trigger a change in the stats. Use a target large
    # enough that a refreshed guest payload cannot report the same amount of
    # available memory.
    test_microvm.api.balloon.patch(amount_mib=64)
    wait_for_balloon_actual(test_microvm, 64)
    _ = wait_for_changed_available_memory(test_microvm, initial_stats)

    # Inflate the balloon more, then verify that changing the polling interval
    # makes the device request fresh stats right away. Stay well below the
    # memory the guest has available, because deflate_on_oom lets it give
    # pages back and then the target is never reached.
    test_microvm.api.balloon.patch(amount_mib=96)
    wait_for_balloon_actual(test_microvm, 96)

    # The device can only request stats while it holds the stats buffer, which
    # the driver hands back right after answering a request. Each flush resets
    # the counter, so zero it first and then wait for the next answer: once one
    # lands, the buffer is on the device side and the next timer request is
    # almost a full interval away.
    test_microvm.flush_metrics()
    for attempt in Retrying(
        stop=stop_after_delay(5), wait=wait_fixed(0.1), reraise=True
    ):
        with attempt:
            metrics = test_microvm.flush_metrics()["balloon"]
            assert metrics["stats_updates_count"] >= 1
    missing_before = test_microvm.log_data.count("missing descriptor")

    # Move the timer a minute out, so that any update seen in the next few
    # seconds can only come from the interval change itself.
    test_microvm.api.balloon_stats.patch(stats_polling_interval_s=60)
    assert test_microvm.api.balloon.get().json()["stats_polling_interval_s"] == 60

    for attempt in Retrying(
        stop=stop_after_delay(5), wait=wait_fixed(0.5), reraise=True
    ):
        with attempt:
            metrics = test_microvm.flush_metrics()["balloon"]
            assert (
                metrics["stats_updates_count"] >= 1
            ), "changing the polling interval did not refresh the stats"

    # If the device had nothing to hand back, the request was skipped and the
    # update above came from the timer instead.
    assert test_microvm.log_data.count("missing descriptor") == missing_before

    # Ensure that stats don't have unknown balloon stats fields
    assert "balloon: unknown stats update tag:" not in test_microvm.log_data
    check_guest_dmesg_for_stalls(test_microvm.ssh)


def test_balloon_snapshot(uvm, microvm_factory):
    """
    Test that the balloon works after pause/resume.
    """
    vm = uvm
    vm.spawn()
    # Free page reporting and hinting fragment guest memory VMAs
    # making it harder to identify them in the memory monitor.
    vm.memory_monitor = None
    vm.basic_config(
        vcpu_count=2,
        mem_size_mib=256,
    )
    vm.add_net_iface()

    # Add a memory balloon with stats enabled.
    vm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=True,
        stats_polling_interval_s=STATS_POLLING_INTERVAL_S,
    )

    vm.start()

    # Dirty 60MB of pages.
    make_guest_dirty_memory(vm.ssh, amount_mib=60)
    time.sleep(1)

    # Check memory usage.
    first_reading = get_stable_rss_mem(vm)

    # Now inflate the balloon with 20MB of pages. PATCH only sets a target
    # that the guest then fills asynchronously, and an idle VM's RSS looks
    # "stable" even before the inflation starts, so wait for the fill first.
    vm.api.balloon.patch(amount_mib=20)
    wait_for_balloon_actual(vm, 20)

    # Check memory usage again.
    second_reading = get_stable_rss_mem(vm)

    # There should be a reduction in RSS, but it's inconsistent.
    # We only test that the reduction happens.
    assert first_reading > second_reading

    snapshot = vm.snapshot_full()
    microvm = microvm_factory.build_from_snapshot(snapshot)

    # Free page reporting and hinting fragment guest memory VMAs
    # making it harder to identify them in the memory monitor.
    microvm.memory_monitor = None

    # Wait out the polling interval, then get the updated stats.
    time.sleep(STATS_POLLING_INTERVAL_S * 2)
    stats_after_snap = microvm.api.balloon_stats.get().json()

    # Check memory usage.
    third_reading = get_stable_rss_mem(microvm)

    # Dirty 60MB of pages.
    make_guest_dirty_memory(microvm.ssh, amount_mib=60)

    # Check memory usage.
    fourth_reading = get_stable_rss_mem(microvm)

    assert fourth_reading > third_reading

    # Inflate the balloon with another 20MB of pages and wait for the fill
    # (see the first inflation above).
    microvm.api.balloon.patch(amount_mib=40)
    wait_for_balloon_actual(microvm, 40)

    fifth_reading = get_stable_rss_mem(microvm)

    # There should be a reduction in RSS, but it's inconsistent.
    # We only test that the reduction happens.
    assert fourth_reading > fifth_reading

    # Get the stats after we take a snapshot and dirty some memory,
    # then reclaim it.
    # Ensure we gave enough time for the stats to update.
    time.sleep(STATS_POLLING_INTERVAL_S * 2)
    latest_stats = microvm.api.balloon_stats.get().json()

    # Ensure the stats are still working after restore and show
    # that the balloon inflated.
    assert stats_after_snap["available_memory"] > latest_stats["available_memory"]
    check_guest_dmesg_for_stalls(microvm.ssh)


@pytest.mark.parametrize("method", ["reporting", "hinting"])
def test_hinting_reporting_snapshot(uvm, microvm_factory, method):
    """
    Test that the balloon hinting and reporting works after pause/resume.
    """
    vm = uvm
    vm.spawn()
    # Free page reporting and hinting fragment guest memory VMAs
    # making it harder to identify them in the memory monitor.
    vm.memory_monitor = None
    vm.basic_config(
        vcpu_count=2,
        mem_size_mib=256,
    )
    vm.add_net_iface()

    free_page_reporting = method == "reporting"
    free_page_hinting = method == "hinting"

    # Add a memory balloon with stats enabled.
    vm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=True,
        stats_polling_interval_s=STATS_POLLING_INTERVAL_S,
        free_page_reporting=free_page_reporting,
        free_page_hinting=free_page_hinting,
    )

    vm.start()

    # Blocks until the helper has touched its 128 MiB and is waiting in sigwait.
    pid = start_fast_page_fault_helper(vm.ssh)

    # Check memory usage.
    first_reading = get_stable_rss_mem(vm)

    # Kill the application which will free the held memory
    vm.ssh.check_output(f"kill -s {signal.SIGUSR1} {pid}")
    time.sleep(2)

    if free_page_hinting:
        vm.api.balloon_hinting_start.patch()

    # Check memory usage again.
    second_reading = get_stable_rss_mem(vm)

    # There should be a reduction in RSS, but it's inconsistent.
    # We only test that the reduction happens.
    assert first_reading > second_reading

    snapshot = vm.snapshot_full()
    microvm = microvm_factory.build_from_snapshot(snapshot)

    # Free page reporting and hinting fragment guest memory VMAs
    # making it harder to identify them in the memory monitor.
    microvm.memory_monitor = None

    # Blocks until the helper has touched its 128 MiB and is waiting in sigwait.
    pid = start_fast_page_fault_helper(microvm.ssh)

    # Check memory usage.
    third_reading = get_stable_rss_mem(microvm)

    # Kill the application which will free the held memory
    microvm.ssh.check_output(f"kill -s {signal.SIGUSR1} {pid}")
    time.sleep(2)

    if free_page_hinting:
        microvm.api.balloon_hinting_start.patch()

    # Check memory usage again.
    fourth_reading = get_stable_rss_mem(microvm)

    # There should be a reduction in RSS, but it's inconsistent.
    # We only test that the reduction happens.
    assert third_reading > fourth_reading
    check_guest_dmesg_for_stalls(microvm.ssh)


@pytest.mark.parametrize("method", ["traditional", "hinting", "reporting"])
def test_memory_scrub(uvm, method):
    """
    Test that the memory is zeroed after deflate.
    """
    microvm = uvm
    microvm.spawn()
    microvm.basic_config(vcpu_count=2, mem_size_mib=256)
    microvm.add_net_iface()

    free_page_reporting = method == "reporting"
    free_page_hinting = method == "hinting"

    # Add a memory balloon with stats enabled.
    microvm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=True,
        stats_polling_interval_s=1,
        free_page_reporting=free_page_reporting,
        free_page_hinting=free_page_hinting,
    )

    microvm.start()

    # Dirty 60MB of pages.
    make_guest_dirty_memory(microvm.ssh, amount_mib=60)

    if method == "traditional":
        # Now inflate the balloon with 60MB of pages. PATCH only sets the
        # target, so wait until the guest has actually filled the balloon.
        microvm.api.balloon.patch(amount_mib=60)
        wait_for_balloon_actual(microvm, 60)
    elif method == "hinting":
        time.sleep(1)
        microvm.api.balloon_hinting_start.patch()
    elif method == "reporting":
        # Reporting can take up to 2 seconds to complete
        time.sleep(2)

    # Wait for the RSS to settle after the inflate, hinting, or reporting.
    _ = get_stable_rss_mem(microvm)

    if method == "traditional":
        # Deflate the balloon completely and wait for the guest to empty it.
        microvm.api.balloon.patch(amount_mib=0)
        wait_for_balloon_actual(microvm, 0)
        # Wait for the RSS to settle after the deflate.
        _ = get_stable_rss_mem(microvm)

    microvm.ssh.check_output("/usr/local/bin/readmem {} {}".format(60, 1))
    check_guest_dmesg_for_stalls(microvm.ssh)


@pytest.mark.parametrize("track_dirty_pages", [True, False])
@pytest.mark.parametrize("method", ["traditional", "hinting", "reporting"])
def test_diff_snapshot_after_discard(uvm, method, track_dirty_pages):
    """
    Test that a diff snapshot stores the memory that the balloon discarded.

    A diff snapshot merged onto its base must give the same memory file as a
    full snapshot taken at the same moment, after a discard and after the
    guest has written to the discarded memory again.
    """
    microvm = uvm
    microvm.spawn()
    # Free page reporting and hinting fragment guest memory VMAs
    # making it harder to identify them in the memory monitor.
    microvm.memory_monitor = None
    microvm.basic_config(
        vcpu_count=2, mem_size_mib=256, track_dirty_pages=track_dirty_pages
    )
    microvm.add_net_iface()

    microvm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=True,
        stats_polling_interval_s=STATS_POLLING_INTERVAL_S,
        free_page_reporting=method == "reporting",
        free_page_hinting=method == "hinting",
    )

    microvm.start()

    # Blocks until the helper has touched its 128 MiB and is waiting in sigwait.
    pid = start_fast_page_fault_helper(microvm.ssh)
    rss_before = get_stable_rss_mem(microvm)

    base = microvm.snapshot_full(mem_path="mem_base", vmstate_path="vmstate_base")
    microvm.resume()

    # SIGKILL frees the helper's memory without another write to it, so only
    # the discard changes these pages after the base snapshot.
    microvm.ssh.check_output(
        f"kill -s {signal.SIGKILL} {pid}; tail --pid={pid} -s 0.05 -f /dev/null"
    )

    if method == "traditional":
        microvm.api.balloon.patch(amount_mib=RSS_TEST_BALLOON_SIZE_MIB)
        wait_for_balloon_actual(microvm, RSS_TEST_BALLOON_SIZE_MIB)
    elif method == "hinting":
        microvm.api.balloon_hinting_start.patch()

    # The guest hints and reports its free pages in the background. Wait for half
    # of the helper's memory, so that the snapshots below are taken after discards.
    for attempt in Retrying(
        stop=stop_after_delay(10), wait=wait_fixed(0.1), reraise=True
    ):
        with attempt:
            assert get_resident_memory(microvm.ps) < rss_before - 64 * 1024
    get_stable_rss_mem(microvm)

    diff = microvm.snapshot_diff(mem_path="mem_diff", vmstate_path="vmstate_diff")
    full = microvm.snapshot_full(mem_path="mem_full", vmstate_path="vmstate_full")

    merged = diff.rebase_snapshot(base, use_snapshot_editor=True)
    assert filecmp.cmp(merged.mem, full.mem, shallow=False)

    microvm.resume()
    if method == "traditional":
        microvm.api.balloon.patch(amount_mib=0)
        wait_for_balloon_actual(microvm, 0)
    start_fast_page_fault_helper(microvm.ssh)

    diff = microvm.snapshot_diff(mem_path="mem_diff2", vmstate_path="vmstate_diff2")
    full = microvm.snapshot_full(mem_path="mem_full2", vmstate_path="vmstate_full2")

    merged = diff.rebase_snapshot(merged, use_snapshot_editor=True)
    assert filecmp.cmp(merged.mem, full.mem, shallow=False)


@pytest.mark.parametrize("track_dirty_pages", [True, False])
@pytest.mark.parametrize("uffd_handler_name", [None, "on_demand"])
def test_diff_snapshot_after_discard_in_restored_vm(
    uvm, microvm_factory, uffd_handler_name, track_dirty_pages
):
    """
    Test that a diff snapshot stores the memory discarded in a restored VM.

    The restored guest frees memory that it has not touched since the restore,
    so the discarded pages are not loaded from the snapshot yet. A diff snapshot
    merged onto the snapshot the VM was restored from must give the same memory
    file as a full snapshot taken at the same moment.
    """
    microvm = uvm
    microvm.spawn()
    microvm.memory_monitor = None
    microvm.basic_config(
        vcpu_count=2, mem_size_mib=256, track_dirty_pages=track_dirty_pages
    )
    microvm.add_net_iface()
    microvm.api.balloon.put(
        amount_mib=0,
        deflate_on_oom=True,
        stats_polling_interval_s=STATS_POLLING_INTERVAL_S,
    )
    microvm.start()

    pid = start_fast_page_fault_helper(microvm.ssh)

    # Dirty page tracking is on after a restore only if the snapshot is a diff.
    if track_dirty_pages:
        base = microvm.snapshot_diff(mem_path="mem_base", vmstate_path="vmstate_base")
    else:
        base = microvm.snapshot_full(mem_path="mem_base", vmstate_path="vmstate_base")
    microvm.kill()

    restored = microvm_factory.build_from_snapshot(
        base, uffd_handler_name=uffd_handler_name
    )
    restored.memory_monitor = None

    restored.ssh.check_output(
        f"kill -s {signal.SIGKILL} {pid}; tail --pid={pid} -s 0.05 -f /dev/null"
    )
    restored.api.balloon.patch(amount_mib=RSS_TEST_BALLOON_SIZE_MIB)
    wait_for_balloon_actual(restored, RSS_TEST_BALLOON_SIZE_MIB)

    diff = restored.snapshot_diff(mem_path="mem_diff", vmstate_path="vmstate_diff")
    full = restored.snapshot_full(mem_path="mem_full", vmstate_path="vmstate_full")
    # The rebase writes to the base memory file, which the restored VM or its
    # page fault handler maps until the VM is killed.
    restored.kill()

    merged = diff.rebase_snapshot(base, use_snapshot_editor=True)
    assert filecmp.cmp(merged.mem, full.mem, shallow=False)


def test_device_reset(uvm):
    """
    Test that virtio-balloon device reset works.
    """
    vm = uvm
    vm.spawn()
    vm.basic_config()
    vm.add_net_iface()
    vm.api.balloon.put(amount_mib=0, deflate_on_oom=True, stats_polling_interval_s=1)
    vm.start()

    # Inflate the balloon by 64 MiB and confirm the device reports it.
    vm.api.balloon.patch(amount_mib=64)
    wait_for_balloon_actual(vm, 64)

    # Find the virtio balloon device.
    virtio_dev = vm.ssh.check_output(
        "ls -d /sys/bus/virtio/drivers/virtio_balloon/virtio* | xargs -n1 basename"
    ).stdout.strip()

    # Reset the device by unbinding the driver.
    vm.ssh.check_output(
        f"echo {virtio_dev} > /sys/bus/virtio/drivers/virtio_balloon/unbind"
    )

    # Verify the balloon is gone.
    ret = vm.ssh.run("ls /sys/bus/virtio/drivers/virtio_balloon/virtio*")
    assert ret.returncode != 0

    # Rebind and make sure the device node is back.
    vm.ssh.check_output(
        f"echo {virtio_dev} > /sys/bus/virtio/drivers/virtio_balloon/bind"
    )
    vm.ssh.check_output("ls /sys/bus/virtio/drivers/virtio_balloon/virtio*")

    # The inflation target is preserved across reset; assert the driver
    # re-inflates the balloon back to the target.
    wait_for_balloon_actual(vm, 64)

    # Deflate to make sure the device is functional in both directions
    vm.api.balloon.patch(amount_mib=0)
    wait_for_balloon_actual(vm, 0)
