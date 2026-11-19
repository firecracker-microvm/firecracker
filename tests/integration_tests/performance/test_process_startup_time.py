# Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Test that the process startup time up to socket bind is within spec."""

import os
import time

import pytest

from framework.artifacts import GUEST_KERNELS_DEFAULT, pin_guest_kernel
from host_tools.cargo_build import run_seccompiler_bin

ITERATIONS = 100

# Production deployments give the jailer a cgroup v2 per microVM. Without
# --cgroup the jailer does no cgroup work. These values make it create the
# cgroup, set its limits and move into it.
CGROUPS_V2 = ["memory.max=1073741824", "cpu.weight=100"]

pytestmark = pin_guest_kernel(GUEST_KERNELS_DEFAULT)


@pytest.mark.nonci
@pytest.mark.parametrize("cgroups", ["none", "v2"], ids=["none", "cgroupv2"])
def test_startup_time_daemonize(
    microvm_factory, guest_kernel, rootfs, metrics, cgroups
):
    """
    Check startup time when jailer detaches Firecracker from the controlling terminal,
    without cgroups and with a cgroup v2 per microVM.
    """
    if cgroups == "v2" and not os.path.exists("/sys/fs/cgroup/cgroup.controllers"):
        pytest.skip("cgroupsv2 only")
    suffix = "daemonize" if cgroups == "none" else "daemonize_cgroupv2"
    for _ in range(ITERATIONS):
        microvm = microvm_factory.build(guest_kernel, rootfs)
        if cgroups == "v2":
            microvm.jailer.cgroup_ver = 2
            microvm.jailer.cgroups = CGROUPS_V2
        _test_startup_time(microvm, metrics, suffix)
        microvm.kill()


@pytest.mark.nonci
def test_startup_time_custom_seccomp(microvm_factory, guest_kernel, rootfs, metrics):
    """
    Check the startup time when using custom seccomp filters.
    """
    for _ in range(ITERATIONS):
        microvm = microvm_factory.build(guest_kernel, rootfs)
        _custom_filter_setup(microvm)
        _test_startup_time(microvm, metrics, "custom_seccomp")
        microvm.kill()


def _test_startup_time(microvm, metrics, test_suffix: str):
    test_start_time = time.time()
    microvm.spawn()
    microvm.basic_config(vcpu_count=2, mem_size_mib=1024)
    metrics.set_dimensions(
        {**microvm.dimensions, "performance_test": f"test_startup_time_{test_suffix}"}
    )
    microvm.start()
    datapoints = microvm.get_all_metrics()

    # The metrics should be at index 0.
    # Since metrics are flushed at InstanceStart, the first line will suffice.
    test_end_time = time.time()
    fc_metrics = datapoints[0]
    startup_time_us = fc_metrics["api_server"]["process_startup_time_us"]
    cpu_startup_time_us = fc_metrics["api_server"]["process_startup_time_cpu_us"]

    print(
        "Process startup time is: {} us ({} CPU us)".format(
            startup_time_us, cpu_startup_time_us
        )
    )

    assert cpu_startup_time_us > 0
    # Check that startup time is not a huge value (overflow)
    # This is to catch issues like the ones introduced in PR
    # https://github.com/firecracker-microvm/firecracker/pull/4305
    test_time_delta_us = (test_end_time - test_start_time) * 1000 * 1000
    assert startup_time_us < test_time_delta_us
    assert cpu_startup_time_us < test_time_delta_us

    metrics.put_metric("startup_cpu_time", cpu_startup_time_us, unit="Microseconds")
    metrics.put_metric("startup_time", startup_time_us, unit="Microseconds")


def _custom_filter_setup(test_microvm):
    bpf_path = os.path.join(test_microvm.path, "bpf.out")

    run_seccompiler_bin(bpf_path, binary_dir=test_microvm.fc_binary_path.parent)

    test_microvm.create_jailed_resource(bpf_path)
    test_microvm.jailer.extra_args.update({"seccomp-filter": "bpf.out"})
