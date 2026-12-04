# Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for ensuring correctness of CPU and cache topology in the guest."""

import math
import platform
import subprocess
from pathlib import Path

import pytest
from packaging import version

import framework.utils_cpuid as utils
from framework.artifacts import GUEST_KERNEL_DEFAULT, pin_guest_kernel, pin_pci
from framework.kvm import MAX_SUPPORTED_VCPUS
from framework.properties import global_props
from framework.utils import get_kernel_version
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

pytestmark = pin_vm_backend(VM_BACKEND_KVM)

TOPOLOGY_STR = {
    1: "0",
    2: "0,1",
    16: "0-15",
    MAX_SUPPORTED_VCPUS: f"0-{MAX_SUPPORTED_VCPUS - 1}",
}
PLATFORM = platform.machine()


def _aarch64_l2_count(cpu_count, threads_per_core):
    """Number of L2 caches Firecracker exposes: each one is shared by as many
    vCPUs as CPUs share the host's L2, rounded up to whole guest cores."""
    cache_dir = Path("/sys/devices/system/cpu/cpu0/cache")
    l2_dir = next(
        index
        for index in cache_dir.glob("index*")
        if (index / "level").read_text().strip() == "2"
    )
    host_cpus = 0
    for cpu_range in (l2_dir / "shared_cpu_list").read_text().strip().split(","):
        first, _, last = cpu_range.partition("-")
        host_cpus += int(last or first) - int(first) + 1
    vcpus_per_l2 = math.ceil(host_cpus / threads_per_core) * threads_per_core
    return math.ceil(cpu_count / vcpus_per_l2)


def _check_cpu_topology(
    test_microvm, expected_cpu_count, expected_threads_per_core, expected_cpus_list
):
    expected_lscpu_output = {}
    if PLATFORM == "x86_64":
        expected_lscpu_output = {
            "CPU(s)": str(expected_cpu_count),
            "On-line CPU(s) list": expected_cpus_list,
            "Thread(s) per core": str(expected_threads_per_core),
            "Core(s) per socket": str(
                int(expected_cpu_count / expected_threads_per_core)
            ),
            "Socket(s)": "1",
            "NUMA node(s)": "1",
        }
    else:
        expected_lscpu_output = {
            "CPU(s)": str(expected_cpu_count),
            "On-line CPU(s) list": expected_cpus_list,
            "Thread(s) per core": str(expected_threads_per_core),
            "Core(s) per cluster": str(
                int(expected_cpu_count / expected_threads_per_core)
            ),
            "Cluster(s)": "1",
            "NUMA node(s)": "1",
        }

    utils.check_guest_cpuid_output(
        test_microvm, "lscpu", None, ":", expected_lscpu_output
    )

    if PLATFORM == "x86_64":
        expected_hwloc_output = {
            "depth 0": "1 Machine (type #0)",
            "depth 1": "1 Package (type #1)",
            "depth 2": "1 L3Cache (type #6)",
            "depth 3": f"{int(expected_cpu_count / expected_threads_per_core)} L2Cache (type #5)",
            "depth 4": f"{int(expected_cpu_count / expected_threads_per_core)} L1dCache (type #4)",
            "depth 5": f"{int(expected_cpu_count / expected_threads_per_core)} L1iCache (type #9)",
            "depth 6": f"{int(expected_cpu_count / expected_threads_per_core)} Core (type #2)",
            "depth 7": f"{expected_cpu_count} PU (type #3)",
        }
    elif expected_threads_per_core > 1:
        # On aarch64 the L1 caches are attributes of the cpu node in the FDT, so
        # Linux always reports them as private to a vCPU, while L2 is shared by at
        # least the thread siblings of a core. hwloc orders objects by containment, so
        # Core sits between L2 and the per-vCPU L1 caches.
        expected_hwloc_output = {
            "depth 0": "1 Machine (type #0)",
            "depth 1": "1 Package (type #1)",
            "depth 2": "1 L3Cache (type #6)",
            "depth 3": f"{_aarch64_l2_count(expected_cpu_count, expected_threads_per_core)} L2Cache (type #5)",
            "depth 4": f"{int(expected_cpu_count / expected_threads_per_core)} Core (type #2)",
            "depth 5": f"{expected_cpu_count} L1dCache (type #4)",
            "depth 6": f"{expected_cpu_count} L1iCache (type #9)",
            "depth 7": f"{expected_cpu_count} PU (type #3)",
        }
    else:
        expected_hwloc_output = {
            "depth 0": "1 Machine (type #0)",
            "depth 1": "1 Package (type #1)",
            "depth 2": "1 L3Cache (type #6)",
            "depth 3": f"{_aarch64_l2_count(expected_cpu_count, expected_threads_per_core)} L2Cache (type #5)",
            "depth 4": f"{expected_cpu_count} L1dCache (type #4)",
            "depth 5": f"{expected_cpu_count} L1iCache (type #9)",
            "depth 6": f"{expected_cpu_count} Core (type #2)",
            "depth 7": f"{expected_cpu_count} PU (type #3)",
        }

    utils.check_guest_cpuid_output(
        test_microvm, "hwloc-info", None, ":", expected_hwloc_output
    )


def _check_cache_topology_x86(
    test_microvm, num_vcpus_on_lvl_1_cache, num_vcpus_on_lvl_3_cache
):
    vm = test_microvm
    expected_lvl_1_str = "{} ({})".format(
        hex(num_vcpus_on_lvl_1_cache), num_vcpus_on_lvl_1_cache
    )
    expected_lvl_3_str = "{} ({})".format(
        hex(num_vcpus_on_lvl_3_cache), num_vcpus_on_lvl_3_cache
    )

    cpu_vendor = utils.get_cpu_vendor()
    expected_level_1_topology = expected_level_3_topology = None
    if cpu_vendor == utils.CpuVendor.AMD:
        key_share = "extra cores sharing this cache"
        expected_level_1_topology = {
            "level": "0x1 (1)",
            key_share: expected_lvl_1_str,
        }
        expected_level_3_topology = {
            "level": "0x3 (3)",
            key_share: expected_lvl_3_str,
        }
    elif cpu_vendor == utils.CpuVendor.INTEL:
        key_share = "maximum IDs for CPUs sharing cache"
        expected_level_1_topology = {
            "cache level": "0x1 (1)",
            key_share: expected_lvl_1_str,
        }
        expected_level_3_topology = {
            "cache level": "0x3 (3)",
            key_share: expected_lvl_3_str,
        }

    utils.check_guest_cpuid_output(
        vm, "cpuid -1", "--- cache 0 ---", "=", expected_level_1_topology
    )
    utils.check_guest_cpuid_output(
        vm, "cpuid -1", "--- cache 1 ---", "=", expected_level_1_topology
    )
    utils.check_guest_cpuid_output(
        vm, "cpuid -1", "--- cache 2 ---", "=", expected_level_1_topology
    )
    utils.check_guest_cpuid_output(
        vm, "cpuid -1", "--- cache 3 ---", "=", expected_level_3_topology
    )


def _aarch64_parse_cache_info(test_microvm, no_cpus):
    def parse_cache_info(info: str):
        "One line looks like this: /sys/devices/system/cpu/cpuX/cache/{index}/{name}:{value}"
        cache_info = []
        for line in info.splitlines():
            parts = line.split("/")

            index = int(parts[-2][-1])

            name, value = parts[-1].split(":")

            if len(cache_info) == index:
                cache_info.append({})
            cache_info[index][name] = value
        return cache_info

    # We will check the cache topology by looking at what each cpu
    # contains as far as cache info.
    # For that we are iterating through the hierarchy of folders inside:
    # /sys/devices/system/cpu/cpuX/cache/indexY/type - the type of the cache
    # (i.e Instruction, Data, Unified)
    # /sys/devices/system/cpu/cpuX/cache/indexY/size - size of the cache
    # /sys/devices/system/cpu/cpuX/cache/indexY/level - L1, L2 or L3 cache.
    fields = ["level", "type", "size", "coherency_line_size", "number_of_sets"]
    cmd = f"grep . /sys/devices/system/cpu/cpu{{0..{no_cpus-1}}}/cache/index*/{{{','.join(fields)}}} |sort"

    _, guest_stdout, guest_stderr = test_microvm.ssh.run(cmd)
    assert guest_stderr == ""

    host_result = subprocess.run(
        cmd,
        shell=True,
        executable="/bin/bash",
        capture_output=True,
        check=True,
        encoding="ascii",
    )
    assert host_result.stderr == ""
    host_stdout = host_result.stdout

    guest_cache_info = parse_cache_info(guest_stdout)
    host_cache_info = parse_cache_info(host_stdout)

    return guest_cache_info, host_cache_info


def _check_cache_topology_arm(test_microvm, no_cpus, kernel_version_tpl):
    guest_cache_info, host_cache_info = _aarch64_parse_cache_info(test_microvm, no_cpus)

    # Starting from 6.3 kernel cache representation for aarch64 platform has changed.
    # It is no longer equivalent to the host cache representation.
    # The main change is in the level 1 cache, so for newer kernels we
    # compare only level 2 and level 3 caches
    if kernel_version_tpl < (6, 3):
        assert guest_cache_info == host_cache_info
    else:
        guest_first_non_level_1 = 0
        while guest_cache_info[guest_first_non_level_1]["level"] == "1":
            guest_first_non_level_1 += 1
        guest_slice = guest_cache_info[guest_first_non_level_1:]

        host_first_non_level_1 = 0
        while host_cache_info[host_first_non_level_1]["level"] == "1":
            host_first_non_level_1 += 1
        host_slice = host_cache_info[host_first_non_level_1:]

        assert guest_slice == host_slice


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
@pytest.mark.parametrize("num_vcpus", [2, 4])
def test_aarch64_smt_threads_per_core(uvm, num_vcpus):
    """
    Check the guest-visible SMT topology without asserting cache hierarchy details.
    """
    if PLATFORM != "aarch64":
        pytest.skip("This test verifies aarch64 SMT topology.")

    vm = uvm
    vm.spawn()
    vm.basic_config(vcpu_count=num_vcpus, smt=True)
    vm.add_net_iface()
    vm.start()

    utils.check_guest_cpuid_output(
        vm,
        "lscpu",
        None,
        ":",
        {
            "CPU(s)": str(num_vcpus),
            "On-line CPU(s) list": "0,1" if num_vcpus == 2 else "0-3",
            "Thread(s) per core": "2",
            "Core(s) per cluster": str(num_vcpus // 2),
            "Cluster(s)": "1",
            "NUMA node(s)": "1",
        },
    )


@pytest.mark.parametrize("num_vcpus", [1, 2, 16, MAX_SUPPORTED_VCPUS])
@pytest.mark.parametrize("htt", [True, False], ids=["HTT_ON", "HTT_OFF"])
# The transport plays no part in what is asserted: guest CPU state.
@pin_pci(True)
def test_cpu_topology(uvm, num_vcpus, htt):
    """
    Check the CPU topology for a microvm with the specified config.
    """
    # TODO:Remove (or adapt) this once we unify the way we expose the CPU cache hierarchy on
    # Aarch64 systems.
    if version.parse(get_kernel_version()) >= version.parse("6.14"):
        pytest.skip("Starting on 6.14 KVM exposes a different CPU cache hierarchy")

    vm = uvm
    vm.spawn()
    vm.basic_config(vcpu_count=num_vcpus, smt=htt)
    vm.add_net_iface()
    vm.start()

    _check_cpu_topology(
        vm, num_vcpus, 2 if htt and num_vcpus > 1 else 1, TOPOLOGY_STR[num_vcpus]
    )


@pytest.mark.skipif(
    (6, 3) <= global_props.host_linux_version_tpl < (6, 10) and PLATFORM == "aarch64",
    reason="""On the range [6.3..6.10) of host kernels on aarch64 platform, the
    cache topology provided by DT and CRIDR_EL1 register do not match. In that
    case guest uses values from CLIDR_EL1 which will not contain info about L1$
    and so this test will fail.""",
)
@pytest.mark.parametrize("num_vcpus", [1, 2, 16, MAX_SUPPORTED_VCPUS])
@pytest.mark.parametrize("htt", [True, False], ids=["HTT_ON", "HTT_OFF"])
# The transport plays no part in what is asserted: guest CPU state.
@pin_pci(True)
def test_cache_topology(uvm, num_vcpus, htt):
    """
    Check the cache topology for a microvm with the specified config.
    """
    vm = uvm
    vm.spawn()
    vm.basic_config(vcpu_count=num_vcpus, smt=htt)
    vm.add_net_iface()
    vm.start()
    if PLATFORM == "x86_64":
        _check_cache_topology_x86(vm, 1 if htt and num_vcpus > 1 else 0, num_vcpus - 1)
    elif PLATFORM == "aarch64":
        _check_cache_topology_arm(vm, num_vcpus, global_props.host_linux_version_tpl)
    else:
        raise Exception("This test is not run on this platform!")
