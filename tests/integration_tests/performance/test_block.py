# Copyright 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Performance benchmark for block device emulation."""

import concurrent
import json
import os

import pytest

import framework.utils_fio as fio
import host_tools.drive as drive_tools
from framework.artifacts import (
    ACPI_GUEST_KERNELS,
    GUEST_KERNEL_DEFAULT,
    pin_guest_kernel,
    pin_pci,
)
from framework.utils import check_output, track_cpu_utilization
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

# size of the block device used in the test, in MB
BLOCK_DEVICE_SIZE_MB = 2048

# Time (in seconds) for which fio "warms up" before measurements are taken.
# The bandwidth ramp is direction-dependent: reads reach steady state almost
# immediately, while writes take a few seconds to settle. These values were
# derived from per-second fio bandwidth logs: the worst-case (libaio randwrite)
# transient clears by ~6-7s (10s rounding up), while reads are within noise
# from the first second, so they need no ramp.
WARMUP_SEC_READ = 0
WARMUP_SEC_WRITE = 10


def warmup_sec_for(mode: fio.Mode) -> int:
    """Return the fio warmup (ramp) time appropriate for the given mode."""
    write_modes = {fio.Mode.WRITE, fio.Mode.RANDWRITE, fio.Mode.TRIM, fio.Mode.RANDTRIM}
    return WARMUP_SEC_WRITE if mode in write_modes else WARMUP_SEC_READ


# Time (in seconds) for which fio runs after warmup is done
RUNTIME_SEC = 15

# VM guest memory size
GUEST_MEM_MIB = 1024


def prepare_microvm_for_test(microvm):
    """Prepares the microvm for running a fio-based performance test by tweaking
    various performance related parameters."""
    _, _, stderr = microvm.ssh.check_output(
        "echo 'none' > /sys/block/vdb/queue/scheduler"
    )
    assert stderr == ""

    # First, flush all guest cached data to host, then drop guest FS caches.
    _, _, stderr = microvm.ssh.check_output("sync")
    assert stderr == ""
    _, _, stderr = microvm.ssh.check_output("echo 3 > /proc/sys/vm/drop_caches")
    assert stderr == ""

    # Then, flush all host cached data to hardware, also drop host FS caches.
    check_output("sync")
    check_output("echo 3 > /proc/sys/vm/drop_caches")


def run_fio(
    microvm,
    mode: fio.Mode,
    block_size: int,
    test_output_dir,
    fio_engine: fio.Engine,
    readonly: bool = False,
    size_mb: int = BLOCK_DEVICE_SIZE_MB,
    split_file: bool = False,
):
    """Run a fio test in the specified mode with block size bs."""
    warmup_sec = warmup_sec_for(mode)
    cmd = fio.build_cmd(
        "/dev/vdb",
        size_mb,
        block_size,
        mode,
        microvm.vcpus_count,
        fio_engine,
        RUNTIME_SEC,
        warmup_sec,
        readonly=readonly,
        split_file=split_file,
    )

    prepare_microvm_for_test(microvm)

    # Start the CPU load monitor.
    with concurrent.futures.ThreadPoolExecutor() as executor:
        cpu_load_future = executor.submit(
            track_cpu_utilization,
            microvm.firecracker_pid,
            RUNTIME_SEC,
            omit=warmup_sec,
        )

        # Print the fio command in the log and run it
        rc, _, stderr = microvm.ssh.run(f"cd /tmp; {cmd}")
        assert rc == 0, stderr
        assert stderr == ""

        microvm.ssh.scp_get("/tmp/fio.json", test_output_dir)
        microvm.ssh.scp_get("/tmp/*.log", test_output_dir)

        return cpu_load_future.result()


def emit_fio_metrics(logs_dir, metrics):
    """Parses the fio logs in `logs_dir` and emits their contents as CloudWatch metrics"""
    bw_reads, bw_writes = fio.process_log_files(logs_dir, fio.LogType.BW)
    for tup in zip(*bw_reads):
        metrics.put_metric("bw_read", sum(tup), "Kilobytes/Second")
    for tup in zip(*bw_writes):
        metrics.put_metric("bw_write", sum(tup), "Kilobytes/Second")

    clat_reads, clat_writes = fio.process_log_files(logs_dir, fio.LogType.CLAT)
    # latency values in fio logs are in nanoseconds, but cloudwatch only supports
    # microseconds as the more granular unit, so need to divide by 1000.
    for tup in zip(*clat_reads):
        for value in tup:
            metrics.put_metric("clat_read", value / 1000, "Microseconds")
    for tup in zip(*clat_writes):
        for value in tup:
            metrics.put_metric("clat_write", value / 1000, "Microseconds")


@pytest.mark.nonci
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pytest.mark.parametrize(
    "vcpu_count",
    [1, 2],
    ids=["1vcpu", "2vcpu"],
    indirect=True,
)
@pytest.mark.parametrize("fio_mode", [fio.Mode.RANDREAD, fio.Mode.RANDWRITE])
@pytest.mark.parametrize("fio_block_size", [4096], ids=["bs4096"])
@pytest.mark.parametrize("fio_engine", [fio.Engine.LIBAIO, fio.Engine.PSYNC])
@pytest.mark.parametrize("threaded", [False, True], ids=["inline", "threaded"])
def test_block_performance(
    uvm,
    vcpu_count,
    io_engine,
    fio_mode,
    fio_block_size,
    fio_engine,
    threaded,
    metrics,
    results_dir,
):
    """
    Execute block device emulation benchmarking scenarios.

    Inline runs process the drive on the VMM thread. Threaded runs give it one queue per vCPU,
    each with its own worker thread.
    """
    if threaded and fio_engine == fio.Engine.PSYNC:
        pytest.skip("threaded runs use libaio only, to keep the matrix small")
    num_queues = vcpu_count if threaded else None
    vm = uvm
    vm.spawn(log_level="Info", emit_metrics=True)
    vm.basic_config(vcpu_count=vcpu_count, mem_size_mib=GUEST_MEM_MIB)
    vm.add_net_iface()
    # Add a secondary block device for benchmark tests.
    fs = drive_tools.FilesystemFile(
        os.path.join(vm.fsfiles, "scratch"), BLOCK_DEVICE_SIZE_MB
    )
    vm.add_drive("scratch", fs.path, io_engine=io_engine, num_queues=num_queues)
    vm.start()

    metrics.set_dimensions(
        {
            "performance_test": "test_block_performance",
            "io_engine": io_engine,
            "num_queues": str(num_queues) if threaded else "inline",
            "fio_mode": fio_mode,
            "fio_block_size": str(fio_block_size),
            "fio_engine": fio_engine,
            **vm.dimensions,
        }
    )

    next_cpu = vm.pin_threads(0)
    if threaded:
        assert vm.pin_block_workers("scratch", next_cpu) == next_cpu + num_queues

    cpu_util = run_fio(vm, fio_mode, fio_block_size, results_dir, fio_engine)

    emit_fio_metrics(results_dir, metrics)

    for thread_name, values in cpu_util.items():
        for value in values:
            metrics.put_metric(f"cpu_utilization_{thread_name}", value, "Percent")


@pytest.mark.nonci
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pytest.mark.parametrize("vcpus", [1, 2], ids=["1vcpu", "2vcpu"])
@pytest.mark.parametrize("fio_block_size", [4096], ids=["bs4096"])
@pytest.mark.parametrize("fio_engine", [fio.Engine.LIBAIO, fio.Engine.PSYNC])
def test_block_vmdk_performance(
    uvm,
    vcpus,
    fio_block_size,
    fio_engine,
    metrics,
    results_dir,
):
    """Execute block device benchmarking scenarios against a VMDK image.

    Reads from a VMDK image go through the imago backend instead of a plain
    file, so this keeps an eye on the throughput and latency it delivers.
    """
    vm = uvm
    vm.spawn(log_level="Info", emit_metrics=True)
    vm.basic_config(vcpu_count=vcpus, mem_size_mib=GUEST_MEM_MIB)
    vm.add_net_iface()
    # Add a secondary, read-only VMDK block device for benchmark tests.
    vmdk = drive_tools.VmdkFile(
        os.path.join(vm.fsfiles, "scratch.vmdk"),
        BLOCK_DEVICE_SIZE_MB,
        pattern=bytes(range(256)),
    )
    vm.create_jailed_resource(vmdk.extent_path)
    vm.add_drive(
        "scratch", vmdk.descriptor_path, is_read_only=True, image_format="Vmdk"
    )
    vm.start()

    metrics.set_dimensions(
        {
            "performance_test": "test_block_vmdk_performance",
            "io_engine": "Sync",
            "fio_mode": fio.Mode.RANDREAD.value,
            "fio_block_size": str(fio_block_size),
            "fio_engine": fio_engine.value,
            "image_format": "Vmdk",
            **vm.dimensions,
        }
    )

    vm.pin_threads(0)

    cpu_util = run_fio(
        vm, fio.Mode.RANDREAD, fio_block_size, results_dir, fio_engine, readonly=True
    )

    emit_fio_metrics(results_dir, metrics)

    for thread_name, values in cpu_util.items():
        for value in values:
            metrics.put_metric(f"cpu_utilization_{thread_name}", value, "Percent")


@pytest.mark.nonci
@pin_guest_kernel(ACPI_GUEST_KERNELS)
@pin_vm_backend(VM_BACKEND_KVM)
@pytest.mark.parametrize("vcpus", [1, 2], ids=["1vcpu", "2vcpu"])
@pytest.mark.parametrize("fio_mode", [fio.Mode.RANDREAD])
@pytest.mark.parametrize("fio_block_size", [4096], ids=["bs4096"])
def test_block_vhost_user_performance(
    uvm,
    vcpus,
    fio_mode,
    fio_block_size,
    metrics,
    results_dir,
):
    """
    Execute block device emulation benchmarking scenarios.
    """

    vm = uvm
    vm.spawn(log_level="Info", emit_metrics=True)
    vm.basic_config(vcpu_count=vcpus, mem_size_mib=GUEST_MEM_MIB)
    vm.add_net_iface()

    # Add a secondary block device for benchmark tests.
    fs = drive_tools.FilesystemFile(size=BLOCK_DEVICE_SIZE_MB)
    vm.add_vhost_user_drive("scratch", fs.path)
    vm.start()

    metrics.set_dimensions(
        {
            "performance_test": "test_block_performance",
            "io_engine": "vhost-user",
            "fio_mode": fio_mode,
            "fio_block_size": str(fio_block_size),
            "fio_engine": "libaio",
            **vm.dimensions,
        }
    )

    next_cpu = vm.pin_threads(0)
    vm.disks_vhost_user["scratch"].pin(next_cpu)

    cpu_util = run_fio(vm, fio_mode, fio_block_size, results_dir, fio.Engine.LIBAIO)

    emit_fio_metrics(results_dir, metrics)

    for thread_name, values in cpu_util.items():
        for value in values:
            metrics.put_metric(f"cpu_utilization_{thread_name}", value, "Percent")


# Share of the guest reads which must reach the host block device. The host
# cache is dropped before the run and the jobs share no blocks, so the two
# counts should agree: they were within 0.1% of each other in our runs
MIN_DEVICE_READS = 0.99


@pytest.mark.nonci
# The host device sets the pace, so one guest kernel and one transport do
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
@pin_pci(True)
@pytest.mark.parametrize("vcpu_count", [2], ids=["2vcpu"], indirect=True)
@pytest.mark.parametrize("fio_block_size", [4096], ids=["bs4096"])
@pytest.mark.parametrize("fio_engine", [fio.Engine.LIBAIO, fio.Engine.PSYNC])
@pytest.mark.parametrize("threaded", [False, True], ids=["inline", "threaded"])
def test_block_device_read_performance(
    uvm,
    vcpu_count,
    io_engine,
    fio_block_size,
    fio_engine,
    threaded,
    host_block_device,
    metrics,
    results_dir,
):
    """
    Execute random read benchmarking scenarios on a host block device.

    A file in the host page cache answers within microseconds, however many
    requests Firecracker keeps in flight. A device that takes hundreds of
    microseconds per read is only as fast as that number allows.
    """
    num_queues = vcpu_count if threaded else None
    vm = uvm
    vm.spawn(log_level="Info", emit_metrics=True)
    vm.basic_config(vcpu_count=vcpu_count, mem_size_mib=GUEST_MEM_MIB)
    vm.add_net_iface()
    # Read-only, so that the test leaves the contents of the device alone
    vm.add_drive(
        "scratch",
        host_block_device.path,
        is_read_only=True,
        io_engine=io_engine,
        num_queues=num_queues,
    )
    vm.start()

    metrics.set_dimensions(
        {
            "performance_test": "test_block_device_read_performance",
            "io_engine": io_engine,
            "num_queues": str(num_queues) if threaded else "inline",
            "fio_mode": fio.Mode.RANDREAD.value,
            "fio_block_size": str(fio_block_size),
            "fio_engine": fio_engine.value,
            **vm.dimensions,
        }
    )

    next_cpu = vm.pin_threads(0)
    if threaded:
        assert vm.pin_block_workers("scratch", next_cpu) == next_cpu + num_queues

    reads_before = host_block_device.reads_completed()
    cpu_util = run_fio(
        vm,
        fio.Mode.RANDREAD,
        fio_block_size,
        results_dir,
        fio_engine,
        readonly=True,
        size_mb=host_block_device.size_mib(),
        # A block which another job already read comes from the host page cache
        split_file=True,
    )
    device_reads = host_block_device.reads_completed() - reads_before

    # A read which the host page cache answers does not measure the device
    fio_json = json.loads((results_dir / "fio.json").read_text(encoding="utf-8"))
    fio_reads = sum(job["read"]["total_ios"] for job in fio_json["jobs"])
    assert (
        device_reads > MIN_DEVICE_READS * fio_reads
    ), f"The device served {device_reads} of {fio_reads} reads"

    emit_fio_metrics(results_dir, metrics)

    for thread_name, values in cpu_util.items():
        for value in values:
            metrics.put_metric(f"cpu_utilization_{thread_name}", value, "Percent")
