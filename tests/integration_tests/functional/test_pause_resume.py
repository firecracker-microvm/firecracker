# Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Basic tests scenarios for snapshot save/restore."""

import platform
import sys
import time
from subprocess import TimeoutExpired

import pytest

from framework.artifacts import GUEST_KERNELS_DEFAULT, pin_guest_kernel, pin_pci
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

# KVM-only: enclaves have no paused/resume lifecycle - the NE start ioctl
# leaves the VM Running (see nitro_enclave/enclave_builder.rs).
pytestmark = pin_vm_backend(VM_BACKEND_KVM)


def verify_net_emulation_paused(metrics):
    """Verify net emulation is paused based on provided metrics."""
    net_metrics = metrics["net"]
    assert net_metrics["rx_queue_event_count"] == 0
    assert net_metrics["rx_tap_event_count"] == 0
    assert net_metrics["rx_bytes_count"] == 0
    assert net_metrics["rx_packets_count"] == 0
    assert net_metrics["rx_fails"] == 0
    assert net_metrics["rx_count"] == 0
    assert net_metrics["tap_read_fails"] == 0
    assert net_metrics["tap_write_fails"] == 0
    assert net_metrics["tx_bytes_count"] == 0
    assert net_metrics["tx_fails"] == 0
    assert net_metrics["tx_count"] == 0
    assert net_metrics["tx_packets_count"] == 0
    assert net_metrics["tx_queue_event_count"] == 0
    print(net_metrics)


@pin_guest_kernel(GUEST_KERNELS_DEFAULT)
def test_pause_resume(uvm_configured):
    """
    Test scenario: boot/pause/resume.
    """
    microvm = uvm_configured
    microvm.add_net_iface()

    # Pausing the microVM before being started is not allowed.
    with pytest.raises(RuntimeError):
        microvm.api.vm.patch(state="Paused")

    # Resuming the microVM before being started is also not allowed.
    with pytest.raises(RuntimeError):
        microvm.api.vm.patch(state="Resumed")

    microvm.start()

    # Pausing the microVM after it's been started is successful.
    microvm.api.vm.patch(state="Paused")

    # Flush and reset metrics as they contain pre-pause data.
    microvm.flush_metrics()

    # Verify guest is no longer active.
    with pytest.raises(TimeoutExpired):
        microvm.ssh.check_output("true", timeout=1)

    # Verify emulation was indeed paused and no events from either
    # guest or host side were handled.
    verify_net_emulation_paused(microvm.flush_metrics())

    # Pausing the microVM when it is already `Paused` is allowed
    # (microVM remains in `Paused` state).
    microvm.api.vm.patch(state="Paused")

    # Resuming the microVM is successful.
    microvm.api.vm.patch(state="Resumed")

    # Verify guest is active again.
    microvm.ssh.check_output("true")

    # Resuming the microVM when it is already `Resumed` is allowed
    # (microVM remains in the running state).
    microvm.api.vm.patch(state="Resumed")

    # Verify guest is still active.

    microvm.kill()


@pin_guest_kernel(GUEST_KERNELS_DEFAULT)
def test_describe_instance(uvm_configured):
    """
    Test scenario: DescribeInstance different states.
    """
    microvm = uvm_configured

    # Check MicroVM state is "Not started"
    response = microvm.api.describe.get()
    assert "Not started" in response.text

    # Start MicroVM
    microvm.start()

    # Check MicroVM state is "Running"
    response = microvm.api.describe.get()
    assert "Running" in response.text

    # Pause MicroVM
    microvm.api.vm.patch(state="Paused")

    # Check MicroVM state is "Paused"
    response = microvm.api.describe.get()
    assert "Paused" in response.text

    # Resume MicroVM
    response = microvm.api.vm.patch(state="Resumed")

    # Check MicroVM state is "Running" after VM is resumed
    response = microvm.api.describe.get()
    assert "Running" in response.text

    microvm.kill()


def test_pause_resume_preboot(uvm_configured):
    """
    Test pause/resume operations are not allowed pre-boot.
    """
    basevm = uvm_configured

    expected_err = "not supported before starting the microVM"

    # Try to pause microvm when not running, it must fail.
    with pytest.raises(RuntimeError, match=expected_err):
        basevm.api.vm.patch(state="Paused")

    # Try to resume microvm when not running, it must fail.
    with pytest.raises(RuntimeError, match=expected_err):
        basevm.api.vm.patch(state="Resumed")


@pytest.mark.skipif(
    platform.machine() != "x86_64", reason="Only x86_64 supports pvclocks."
)
# The transport plays no part in what is asserted: RCU stalls across vCPU pause/resume.
@pin_pci(True)
def test_kvmclock_ctrl(uvm):
    """
    Test that pausing vCPUs does not trigger a soft lock-up
    """

    microvm = uvm
    # Before 5.13 the guest watchdog can report a false soft lockup on resume:
    # watchdog_timer_fn() reads the touch timestamp, then get_timestamp() ->
    # sched_clock() -> a pvclock read consumes PVCLOCK_GUEST_STOPPED before
    # kvm_check_and_clear_guest_paused() sees it (fixed by 9bf3bc949f8a and
    # 0f90b88dbcd1, first released in 5.13). 6.1 and 6.18 need KVM_KVMCLOCK_CTRL
    # just the same but cannot hit the race, so they still cover the ioctl.
    if microvm.guest_kernel_version < (5, 13):
        pytest.skip("pre-5.13 guest watchdog false-positives on pause/resume")

    microvm.help.enable_console()
    microvm.spawn()
    microvm.basic_config()
    microvm.add_net_iface()
    microvm.start()

    # Launch reproducer in host
    # This launches `ls -R /` in a loop inside the guest. The command writes its output in the
    # console. This detail is important as it writing in the console seems to increase the probability
    # that we will pause the execution inside the kernel and cause a lock up. Setting KVM_CLOCK_CTRL
    # bit that informs the guest we're pausing the vCPUs, should avoid that lock up.
    microvm.ssh.check_output(
        "timeout 60 sh -c 'while true; do ls -R /; done' > /dev/ttyS0 2>&1 < /dev/null &"
    )

    for _ in range(12):
        microvm.api.vm.patch(state="Paused")
        time.sleep(5)
        microvm.api.vm.patch(state="Resumed")

    dmesg = microvm.ssh.check_output("dmesg").stdout
    assert "rcu_sched self-detected stall on CPU" not in dmesg
    assert "rcu_preempt detected stalls on CPUs/tasks" not in dmesg
    assert "BUG: soft lockup -" not in dmesg


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_restore_without_resume_is_paused(uvm_configured, microvm_factory):
    """
    A microVM restored without `resume_vm` is `Paused`: its device emulation is
    stopped, as it is after `PATCH /vm`.
    """
    microvm = uvm_configured
    microvm.add_net_iface()
    microvm.start()
    snapshot = microvm.snapshot_full()
    microvm.kill()

    restored = microvm_factory.build()
    restored.spawn()
    restored.restore_from_snapshot(snapshot, resume=False)
    assert restored.state == "Paused"

    # Flush and reset metrics as they contain data from the restore.
    restored.flush_metrics()

    # Send something to the guest: at least an ARP request reaches the tap, and stays there.
    guest_ip = restored.iface["eth0"]["iface"].guest_ip
    send = (
        "import socket, time\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "for _ in range(3):\n"
        f"    s.sendto(b'x', ('{guest_ip}', 9))\n"
        "    time.sleep(0.5)\n"
    )
    restored.netns.check_output(f'{sys.executable} -c "{send}"')
    verify_net_emulation_paused(restored.flush_metrics())

    restored.api.vm.patch(state="Resumed")
    # What waited on the tap is delivered to the guest once the microVM runs. Check before
    # anything else is sent to the guest.
    assert restored.flush_metrics()["net"]["rx_packets_count"] > 0
    restored.ssh.check_output("true")

    # The notifications of the requests served while paused were all consumed.
    assert "Got a spurious notification from api thread" not in restored.log_data
