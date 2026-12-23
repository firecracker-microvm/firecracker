# Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests that ensure the correctness of the Firecracker API."""

# Disable pylint C0302: Too many lines in module
# pylint: disable=C0302
import os
import platform
import re
import resource
from http import HTTPStatus
from pathlib import Path

import pytest
import semver

import host_tools.drive as drive_tools
import host_tools.network as net_tools
from framework import utils, utils_cpuid
from framework.artifacts import (
    GUEST_KERNEL_DEFAULT,
    GUEST_KERNELS_6_1,
    pin_guest_kernel,
    pin_rootfs_mode,
)
from framework.kvm import MAX_SUPPORTED_VCPUS, default_boot_args
from framework.properties import global_props
from framework.utils import get_firecracker_version_from_toml
from framework.utils_cpu_templates import (
    CUSTOM_CPU_TEMPLATES,
    SUPPORTED_CPU_TEMPLATES,
    pin_cpu_template,
)
from framework.vm_backend import (
    VM_BACKEND_ENCLAVE_DIRECT,
    VM_BACKEND_KVM,
    pin_vm_backend,
)

MEM_LIMIT = 1000000000

NOT_SUPPORTED_BEFORE_START = (
    "The requested operation is not supported before starting the microVM."
)
NOT_SUPPORTED_AFTER_START = (
    "The requested operation is not supported after starting the microVM"
)


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_happy_start(uvm):
    """
    Test that a regular microvm API config and boot sequence works.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Set up the microVM with 2 vCPUs, 256 MiB of RAM and
    # a root file system with the rw permission.
    test_microvm.basic_config()

    test_microvm.start()

    if utils.pvh_supported():
        assert "Kernel loaded using PVH boot protocol" in test_microvm.log_data


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_drive_io_engine(uvm, io_engine):
    """
    Test io_engine configuration.

    Test that the io_engine can be configured via the API on kernels that
    support the given type and that FC returns an error otherwise.
    """
    test_microvm = uvm
    test_microvm.spawn()

    test_microvm.basic_config(add_root_device=False)
    test_microvm.add_net_iface()

    kwargs = {
        "drive_id": "rootfs",
        "path_on_host": test_microvm.create_jailed_resource(test_microvm.rootfs_file),
        "is_root_device": True,
        "is_read_only": True,
    }

    test_microvm.api.drive.put(io_engine=io_engine, **kwargs)

    test_microvm.start()

    assert (
        test_microvm.api.vm_config.get().json()["drives"][0]["io_engine"] == io_engine
    )


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_put_update_pre_boot(uvm, io_engine):
    """
    Test that PUT updates are allowed before the microvm boots.

    Tests updates on drives, boot source and machine config.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Set up the microVM with 2 vCPUs, 256 MiB of RAM  and
    # a root file system with the rw permission.
    test_microvm.basic_config()

    fs1 = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "scratch"))
    test_microvm.api.drive.put(
        drive_id="scratch",
        path_on_host=test_microvm.create_jailed_resource(fs1.path),
        is_root_device=False,
        is_read_only=False,
        io_engine=io_engine,
        dmb_size_mib=32,
    )
    scratch_config = next(
        drive
        for drive in test_microvm.api.vm_config.get().json()["drives"]
        if drive["drive_id"] == "scratch"
    )
    assert scratch_config.pop("dmb_size_mib") == 32

    for invalid_size in (3, 300):
        with pytest.raises(
            RuntimeError, match="must be a multiple of 2 between 2 and 256 MiB"
        ) as exc_info:
            test_microvm.api.drive.put(**scratch_config, dmb_size_mib=invalid_size)
        assert exc_info.value.args[2].status_code == 400

    # Updates to `kernel_image_path` with an invalid path are not allowed.
    expected_msg = re.escape(
        "The kernel file cannot be opened: No such file or directory (os error 2)"
    )
    with pytest.raises(RuntimeError, match=expected_msg):
        test_microvm.api.boot.put(kernel_image_path="foo.bar")

    # Updates to `kernel_image_path` with a valid path are allowed.
    test_microvm.api.boot.put(
        kernel_image_path=test_microvm.get_jailed_resource(test_microvm.kernel_file)
    )

    # Updates to `path_on_host` with an invalid path are not allowed.
    with pytest.raises(RuntimeError, match="No such file or directory"):
        test_microvm.api.drive.put(
            drive_id="rootfs",
            path_on_host="foo.bar",
            is_read_only=True,
            is_root_device=True,
            io_engine=io_engine,
        )

    # Updates to `is_root_device` that result in two root block devices are not
    # allowed.
    with pytest.raises(RuntimeError, match="A root block device already exists"):
        test_microvm.api.drive.put(
            drive_id="scratch",
            path_on_host=test_microvm.get_jailed_resource(fs1.path),
            is_read_only=False,
            is_root_device=True,
            io_engine=io_engine,
        )

    # Valid updates to `path_on_host` and `is_read_only` are allowed.
    fs2 = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "otherscratch"))
    test_microvm.api.drive.put(
        drive_id="scratch",
        path_on_host=test_microvm.create_jailed_resource(fs2.path),
        is_read_only=True,
        is_root_device=False,
        io_engine=io_engine,
    )
    assert all(
        "dmb_size_mib" not in drive
        for drive in test_microvm.api.vm_config.get().json()["drives"]
    )

    # More queues than vCPUs are not allowed. The microVM has 2 vCPUs here.
    with pytest.raises(
        RuntimeError,
        match="Invalid queue count 3 for device scratch; cannot exceed the configured vCPU count 2",
    ):
        test_microvm.api.drive.put(
            drive_id="scratch",
            path_on_host=test_microvm.get_jailed_resource(fs2.path),
            is_read_only=True,
            is_root_device=False,
            io_engine=io_engine,
            num_queues=3,
        )

    # Two queues fit two vCPUs, and the vCPU count cannot drop below them afterwards.
    test_microvm.api.drive.put(
        drive_id="scratch",
        path_on_host=test_microvm.get_jailed_resource(fs2.path),
        is_read_only=True,
        is_root_device=False,
        io_engine=io_engine,
        num_queues=2,
    )
    with pytest.raises(
        RuntimeError,
        match="Invalid queue count 2 for device scratch; cannot exceed the configured vCPU count 1",
    ):
        test_microvm.api.machine_config.patch(vcpu_count=1)

    # Valid updates to all fields in the machine configuration are allowed.
    # The machine configuration has a default value, so all PUTs are updates.
    microvm_config_json = {
        "vcpu_count": 4,
        "smt": platform.machine() == "x86_64",
        "mem_size_mib": 256,
        "track_dirty_pages": True,
    }
    if platform.machine() == "x86_64":
        microvm_config_json["cpu_template"] = "C3"

    test_microvm.api.machine_config.put(**microvm_config_json)
    response = test_microvm.api.machine_config.get()
    response_json = response.json()

    vcpu_count = microvm_config_json["vcpu_count"]
    assert response_json["vcpu_count"] == vcpu_count

    smt = microvm_config_json["smt"]
    assert response_json["smt"] == smt

    mem_size_mib = microvm_config_json["mem_size_mib"]
    assert response_json["mem_size_mib"] == mem_size_mib

    if platform.machine() == "x86_64":
        cpu_template = str(microvm_config_json["cpu_template"])
        assert response_json["cpu_template"] == cpu_template

    track_dirty_pages = microvm_config_json["track_dirty_pages"]
    assert response_json["track_dirty_pages"] == track_dirty_pages


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_net_api_put_update_pre_boot(uvm):
    """
    Test PUT updates on network configurations before the microvm boots.
    """
    test_microvm = uvm
    test_microvm.spawn()

    tap1name = test_microvm.id[:8] + "tap1"
    tap1 = net_tools.Tap(tap1name, test_microvm.netns)
    test_microvm.api.network.put(
        iface_id="1", guest_mac="06:00:00:00:00:01", host_dev_name=tap1.name
    )

    # Adding new network interfaces is allowed.
    tap2name = test_microvm.id[:8] + "tap2"
    tap2 = net_tools.Tap(tap2name, test_microvm.netns)
    test_microvm.api.network.put(
        iface_id="2", guest_mac="07:00:00:00:00:01", host_dev_name=tap2.name
    )

    # Updates to a network interface with an unavailable MAC are not allowed.
    guest_mac = "06:00:00:00:00:01"
    expected_msg = f"The MAC address is already in use: {guest_mac}"
    with pytest.raises(RuntimeError, match=expected_msg):
        test_microvm.api.network.put(
            iface_id="2", host_dev_name=tap2name, guest_mac=guest_mac
        )

    # Updates to a network interface with an available MAC are allowed.
    test_microvm.api.network.put(
        iface_id="2", host_dev_name=tap2name, guest_mac="08:00:00:00:00:01"
    )

    # Updates to a network interface with an unavailable name are not allowed.
    expected_msg = "Could not create the network device"
    with pytest.raises(RuntimeError, match=expected_msg):
        test_microvm.api.network.put(
            iface_id="1", host_dev_name=tap2name, guest_mac="06:00:00:00:00:01"
        )

    # Updates to a network interface with an available name are allowed.
    tap3name = test_microvm.id[:8] + "tap3"
    tap3 = net_tools.Tap(tap3name, test_microvm.netns)
    test_microvm.api.network.put(
        iface_id="3", host_dev_name=tap3.name, guest_mac="06:00:00:00:00:01"
    )


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_mmds_config(uvm):
    """
    Test /mmds/config PUT scenarios that unit tests can't cover.

    Tests updates on MMDS config before and after attaching a network device.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Set up the microVM with 2 vCPUs, 256 MiB of RAM  and
    # a root file system with the rw permission.
    test_microvm.basic_config()

    # Setting MMDS config with empty network interface IDs list is not allowed.
    err_msg = (
        "The list of network interface IDs that allow "
        "forwarding MMDS requests is empty."
    )
    with pytest.raises(RuntimeError, match=err_msg):
        test_microvm.api.mmds_config.put(network_interfaces=[])

    # Setting MMDS config when no network device has been attached
    # is not allowed.
    err_msg = (
        "The list of network interface IDs provided contains "
        "at least one ID that does not correspond to any "
        "existing network interface."
    )
    with pytest.raises(RuntimeError, match=err_msg):
        test_microvm.api.mmds_config.put(network_interfaces=["foo"])

    # Attach network interface.
    tap = net_tools.Tap(f"tap1-{test_microvm.id[:6]}", test_microvm.netns)
    test_microvm.api.network.put(
        iface_id="1", guest_mac="06:00:00:00:00:01", host_dev_name=tap.name
    )

    # Setting MMDS config with an ID that does not correspond to an already
    # attached network device is not allowed.
    err_msg = (
        "The list of network interface IDs provided contains"
        " at least one ID that does not correspond to any "
        "existing network interface."
    )
    with pytest.raises(RuntimeError, match=err_msg):
        test_microvm.api.mmds_config.put(network_interfaces=["1", "foo"])

    # Updates to MMDS version with invalid value are not allowed.
    err_msg = (
        "An error occurred when deserializing the json body of a "
        "request: unknown variant `foo`, expected `V1` or `V2`"
    )
    with pytest.raises(RuntimeError, match=err_msg):
        test_microvm.api.mmds_config.put(version="foo", network_interfaces=["1"])

    # Valid MMDS config not specifying version or IPv4 address.
    test_microvm.api.mmds_config.put(network_interfaces=["1"])
    assert test_microvm.api.vm_config.get().json()["mmds-config"]["version"] == "V1"

    # Valid MMDS config not specifying version.
    mmds_config = {"ipv4_address": "169.254.169.250", "network_interfaces": ["1"]}
    test_microvm.api.mmds_config.put(**mmds_config)
    assert (
        test_microvm.api.vm_config.get().json()["mmds-config"]["ipv4_address"]
        == "169.254.169.250"
    )

    # Valid MMDS config.
    mmds_config = {
        "version": "V2",
        "ipv4_address": "169.254.169.250",
        "network_interfaces": ["1"],
    }
    test_microvm.api.mmds_config.put(**mmds_config)
    assert test_microvm.api.vm_config.get().json()["mmds-config"]["version"] == "V2"


# pylint: disable=too-many-statements
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
# Boots and exercises KVM-only semantics; the pre-boot validation half is
# backend-independent (enclave setup only happens at start()).
@pin_vm_backend(VM_BACKEND_KVM)
def test_api_machine_config(uvm):
    """
    Test /machine_config PUT/PATCH scenarios that unit tests can't cover.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Test invalid vcpu count < 0.
    with pytest.raises(RuntimeError):
        test_microvm.api.machine_config.put(vcpu_count="-2")

    # Test invalid type for smt flag.
    with pytest.raises(RuntimeError):
        test_microvm.api.machine_config.put(smt="random_string")

    # Test invalid CPU template.
    with pytest.raises(RuntimeError):
        test_microvm.api.machine_config.put(cpu_template="random_string")

    test_microvm.api.machine_config.patch(track_dirty_pages=True)

    # Test missing vcpu_count.
    with pytest.raises(
        RuntimeError, match="missing field `vcpu_count` at line 1 column 21."
    ):
        test_microvm.api.machine_config.put(mem_size_mib=128)

    # Test missing mem_size_mib.
    with pytest.raises(
        RuntimeError, match="missing field `mem_size_mib` at line 1 column 17."
    ):
        test_microvm.api.machine_config.put(vcpu_count=2)

    # Test default smt value.
    test_microvm.api.machine_config.put(mem_size_mib=128, vcpu_count=1)

    response = test_microvm.api.machine_config.get()
    assert response.json()["smt"] is False

    # Test that smt=True errors on ARM.
    if platform.machine() == "x86_64":
        test_microvm.api.machine_config.patch(smt=True)
    elif platform.machine() == "aarch64":
        expected_msg = (
            "Enabling simultaneous multithreading is not supported on aarch64"
        )
        with pytest.raises(RuntimeError, match=expected_msg):
            test_microvm.api.machine_config.patch(smt=True)

    # Test invalid mem_size_mib < 0.
    with pytest.raises(RuntimeError):
        test_microvm.api.machine_config.put(mem_size_mib="-2")

    # Test invalid mem_size_mib > usize::MAX.
    bad_size = 1 << 64
    fail_msg = (
        "error occurred when deserializing the json body of a request: invalid type"
    )
    with pytest.raises(RuntimeError, match=fail_msg):
        test_microvm.api.machine_config.put(mem_size_mib=bad_size)

    # Reset the configuration of the microvm
    # This will explicitly set vcpu_num = 2, mem_size_mib = 256
    # track_dirty_pages = false. All other parameters are
    # unspecified so will revert to default values.
    test_microvm.basic_config()

    # Test mem_size_mib of valid type, but larger than the architecture can address.
    bad_size = (1 << 64) - 1
    with pytest.raises(RuntimeError, match="exceeds the architectural maximum"):
        test_microvm.api.machine_config.patch(mem_size_mib=bad_size)

    # Test mem_size_mib that is addressable but cannot be backed by the host.
    firecracker_pid = test_microvm.firecracker_pid
    resource.prlimit(
        firecracker_pid, resource.RLIMIT_AS, (MEM_LIMIT, resource.RLIM_INFINITY)
    )
    test_microvm.api.machine_config.patch(mem_size_mib=512 * 1024)

    fail_msg = re.escape(
        "Invalid Memory Configuration: Cannot create mmap region: Out of memory (os error 12)"
    )
    with pytest.raises(RuntimeError, match=fail_msg):
        test_microvm.start()

    # Test invalid mem_size_mib = 0.
    with pytest.raises(
        RuntimeError,
        match=re.escape(
            "The memory size (MiB) is either 0, not a multiple of the configured page size, or exceeds the architectural maximum."
        ),
    ):
        test_microvm.api.machine_config.patch(mem_size_mib=0)

    # Test valid mem_size_mib.
    test_microvm.api.machine_config.patch(mem_size_mib=256)

    # Test a vcpu_count above the KVM microVM limit is rejected at start.
    over = MAX_SUPPORTED_VCPUS + 1
    test_microvm.api.machine_config.patch(vcpu_count=over)
    fail_msg = re.escape(
        f"The number of vCPUs ({over}) exceeds the maximum for a KVM microVM "
        f"({MAX_SUPPORTED_VCPUS})."
    )
    with pytest.raises(RuntimeError, match=fail_msg):
        test_microvm.start()
    test_microvm.api.machine_config.patch(vcpu_count=2)

    # Set the cpu template
    if len(SUPPORTED_CPU_TEMPLATES) == 0:
        # No static CPU templates are supported on this CPU.
        test_microvm.api.machine_config.patch(cpu_template="None")
    else:
        test_microvm.api.machine_config.patch(cpu_template=SUPPORTED_CPU_TEMPLATES[0])

    test_microvm.start()

    # Validate full vm configuration after patching machine config.
    json = test_microvm.api.vm_config.get().json()
    assert json["machine-config"]["vcpu_count"] == 2
    assert json["machine-config"]["mem_size_mib"] == 256
    assert json["machine-config"]["smt"] is False


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_negative_machine_config_api(uvm):
    """
    Test the deprecated `cpu_template` field in PUT and PATCH requests on
    `/machine-config` API is handled correctly.

    When using the `cpu_template` field (even if the value is "None"), the HTTP
    response header should have "Deprecation: true".
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Use `cpu_template` field in PUT /machine-config
    response = test_microvm.api.machine_config.put(
        vcpu_count=2,
        mem_size_mib=256,
        cpu_template="None",
    )
    assert response.headers["deprecation"]
    assert (
        "PUT /machine-config: cpu_template field is deprecated."
        in test_microvm.log_data
    )

    # Use `cpu_template` field in PATCH /machine-config
    response = test_microvm.api.machine_config.patch(cpu_template="None")
    assert (
        "PATCH /machine-config: cpu_template field is deprecated."
        in test_microvm.log_data
    )


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
@pin_cpu_template(CUSTOM_CPU_TEMPLATES)
def test_api_cpu_config(uvm, cpu_template):
    """
    Test /cpu-config PUT scenarios.
    """
    test_microvm = uvm
    test_microvm.spawn()

    with pytest.raises(RuntimeError):
        test_microvm.api.cpu_config.put(foo=False)

    test_microvm.api.cpu_config.put(**cpu_template["template"])


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_put_update_post_boot(uvm):
    """
    Test that PUT updates are rejected after the microvm boots.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Set up the microVM with 2 vCPUs, 256 MiB of RAM  and
    # a root file system with the rw permission.
    test_microvm.basic_config()

    iface_id = "1"
    tapname = test_microvm.id[:8] + "tap" + iface_id
    tap1 = net_tools.Tap(tapname, test_microvm.netns)

    test_microvm.api.network.put(
        iface_id=iface_id, host_dev_name=tap1.name, guest_mac="06:00:00:00:00:01"
    )

    test_microvm.start()

    # Valid updates to `kernel_image_path` are not allowed after boot.
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_AFTER_START):
        test_microvm.api.boot.put(
            kernel_image_path=test_microvm.get_jailed_resource(test_microvm.kernel_file)
        )

    # Valid updates to the machine configuration are not allowed after boot.
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_AFTER_START):
        test_microvm.api.machine_config.patch(vcpu_count=4)

    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_AFTER_START):
        test_microvm.api.machine_config.put(vcpu_count=4, mem_size_mib=128)

    # MMDS config is not allowed post-boot.
    mmds_config = {
        "version": "V2",
        "ipv4_address": "169.254.169.250",
        "network_interfaces": ["1"],
    }
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_AFTER_START):
        test_microvm.api.mmds_config.put(**mmds_config)


# Confidential enclaves disallow the entropy device (errno 291) this test
# configures a rate limiter on.
@pin_vm_backend([VM_BACKEND_KVM, VM_BACKEND_ENCLAVE_DIRECT])
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_rate_limiters_api_config(uvm, io_engine):
    """
    Test the IO rate limiter API config.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Test the DRIVE rate limiting API.

    # Test drive with bw rate-limiting.
    fs1 = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "bw"))
    test_microvm.api.drive.put(
        drive_id="bw",
        path_on_host=test_microvm.create_jailed_resource(fs1.path),
        is_read_only=False,
        is_root_device=False,
        rate_limiter={"bandwidth": {"size": 1000000, "refill_time": 100}},
        io_engine=io_engine,
    )

    # Test drive with ops rate-limiting.
    fs2 = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "ops"))
    test_microvm.api.drive.put(
        drive_id="ops",
        path_on_host=test_microvm.create_jailed_resource(fs2.path),
        is_read_only=False,
        is_root_device=False,
        rate_limiter={"ops": {"size": 1, "refill_time": 100}},
        io_engine=io_engine,
    )

    # Test drive with bw and ops rate-limiting.
    fs3 = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "bwops"))
    test_microvm.api.drive.put(
        drive_id="bwops",
        path_on_host=test_microvm.create_jailed_resource(fs3.path),
        is_read_only=False,
        is_root_device=False,
        rate_limiter={
            "bandwidth": {"size": 1000000, "refill_time": 100},
            "ops": {"size": 1, "refill_time": 100},
        },
        io_engine=io_engine,
    )

    # Test drive with 'empty' rate-limiting (same as not specifying the field)
    fs4 = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "nada"))
    test_microvm.api.drive.put(
        drive_id="nada",
        path_on_host=test_microvm.create_jailed_resource(fs4.path),
        is_read_only=False,
        is_root_device=False,
        rate_limiter={},
        io_engine=io_engine,
    )

    # Test the NET rate limiting API.

    # Test network with tx bw rate-limiting.
    iface_id = "1"
    tapname = test_microvm.id[:8] + "tap" + iface_id
    tap1 = net_tools.Tap(tapname, test_microvm.netns)

    test_microvm.api.network.put(
        iface_id=iface_id,
        guest_mac="06:00:00:00:00:01",
        host_dev_name=tap1.name,
        tx_rate_limiter={"bandwidth": {"size": 1000000, "refill_time": 100}},
    )

    # Test network with rx bw rate-limiting.
    iface_id = "2"
    tapname = test_microvm.id[:8] + "tap" + iface_id
    tap2 = net_tools.Tap(tapname, test_microvm.netns)
    test_microvm.api.network.put(
        iface_id=iface_id,
        guest_mac="06:00:00:00:00:02",
        host_dev_name=tap2.name,
        rx_rate_limiter={"bandwidth": {"size": 1000000, "refill_time": 100}},
    )

    # Test network with tx and rx bw and ops rate-limiting.
    iface_id = "3"
    tapname = test_microvm.id[:8] + "tap" + iface_id
    tap3 = net_tools.Tap(tapname, test_microvm.netns)
    test_microvm.api.network.put(
        iface_id=iface_id,
        guest_mac="06:00:00:00:00:03",
        host_dev_name=tap3.name,
        rx_rate_limiter={
            "bandwidth": {"size": 1000000, "refill_time": 100},
            "ops": {"size": 1, "refill_time": 100},
        },
        tx_rate_limiter={
            "bandwidth": {"size": 1000000, "refill_time": 100},
            "ops": {"size": 1, "refill_time": 100},
        },
    )

    # Test entropy device bw and ops rate-limiting.
    test_microvm.api.entropy.put(
        rate_limiter={
            "bandwidth": {"size": 1000000, "refill_time": 100},
            "ops": {"size": 1, "refill_time": 100},
        },
    )

    # Test the PMEM rate limiting API.

    # Test pmem with bw and ops rate-limiting.
    pmem_fs = drive_tools.FilesystemFile(
        os.path.join(test_microvm.fsfiles, "pmem_rl"), size=2
    )
    test_microvm.api.pmem.put(
        id="pmem_rl",
        path_on_host=test_microvm.create_jailed_resource(pmem_fs.path),
        rate_limiter={
            "bandwidth": {"size": 1000000, "refill_time": 100},
            "ops": {"size": 1, "refill_time": 100},
        },
    )


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_discard_drive_api_config(uvm):
    """
    Test the discard API configuration and unsupported combinations.
    """
    test_microvm = uvm
    test_microvm.spawn()

    test_microvm.basic_config(add_root_device=False)

    fs = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "discard"))
    test_microvm.api.drive.put(
        drive_id="discard",
        path_on_host=test_microvm.create_jailed_resource(fs.path),
        is_root_device=False,
        is_read_only=False,
        discard=True,
        io_engine="Sync",
    )

    vm_config = test_microvm.api.vm_config.get().json()
    discard_drive = next(
        drive for drive in vm_config["drives"] if drive["drive_id"] == "discard"
    )
    assert discard_drive["discard"] is True

    fs_read_only = drive_tools.FilesystemFile(
        os.path.join(test_microvm.fsfiles, "discard_read_only")
    )
    with pytest.raises(
        RuntimeError,
        match="Discard is not supported with read-only drives",
    ):
        test_microvm.api.drive.put(
            drive_id="discard_read_only",
            path_on_host=test_microvm.create_jailed_resource(fs_read_only.path),
            is_root_device=False,
            is_read_only=True,
            discard=True,
            io_engine="Sync",
        )

    # Async on a regular file punches holes with IORING_OP_FALLOCATE.
    fs_async = drive_tools.FilesystemFile(
        os.path.join(test_microvm.fsfiles, "discard_async")
    )
    test_microvm.api.drive.put(
        drive_id="discard_async",
        path_on_host=test_microvm.create_jailed_resource(fs_async.path),
        is_root_device=False,
        is_read_only=False,
        discard=True,
        io_engine="Async",
    )

    # Async on a block device needs BLOCK_URING_CMD_DISCARD, added in Linux 6.12.
    fs_block = drive_tools.FilesystemFile(
        os.path.join(test_microvm.fsfiles, "discard_async_block")
    )
    _, stdout, _ = utils.check_output(["losetup", "--find", "--show", fs_block.path])
    loop_device = stdout.strip()
    try:
        drive_args = {
            "drive_id": "discard_async_block",
            "path_on_host": test_microvm.create_jailed_resource(loop_device),
            "is_root_device": False,
            "is_read_only": False,
            "discard": True,
            "io_engine": "Async",
        }
        if global_props.host_linux_version_tpl >= (6, 12):
            test_microvm.api.drive.put(**drive_args)
        else:
            with pytest.raises(
                RuntimeError,
                match="Discard on a block device with the Async engine requires "
                "host kernel 6.12 or newer",
            ):
                test_microvm.api.drive.put(**drive_args)
    finally:
        utils.check_output(["losetup", "--detach", loop_device])

    vm_config = test_microvm.api.vm_config.get().json()
    async_drive = next(
        drive for drive in vm_config["drives"] if drive["drive_id"] == "discard_async"
    )
    assert async_drive["discard"] is True
    assert async_drive["io_engine"] == "Async"


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_patch_pre_boot(uvm, io_engine):
    """
    Test that PATCH updates are not allowed before the microvm boots.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Sets up the microVM with 2 vCPUs, 256 MiB of RAM, 1 network interface
    # and a root file system with the rw permission.
    test_microvm.basic_config()

    fs1 = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "scratch"))
    drive_id = "scratch"
    test_microvm.api.drive.put(
        drive_id=drive_id,
        path_on_host=test_microvm.create_jailed_resource(fs1.path),
        is_root_device=False,
        is_read_only=False,
        io_engine=io_engine,
    )

    iface_id = "1"
    tapname = test_microvm.id[:8] + "tap" + iface_id
    tap1 = net_tools.Tap(tapname, test_microvm.netns)
    test_microvm.api.network.put(
        iface_id=iface_id, host_dev_name=tap1.name, guest_mac="06:00:00:00:00:01"
    )

    # Partial updates to the boot source are not allowed.
    with pytest.raises(RuntimeError, match="Invalid request method"):
        test_microvm.api.boot.patch(kernel_image_path="otherfile")

    # Partial updates to the machine configuration are allowed before boot.
    test_microvm.api.machine_config.patch(vcpu_count=4)
    response_json = test_microvm.api.machine_config.get().json()
    assert response_json["vcpu_count"] == 4

    # Partial updates to the logger configuration are not allowed.
    with pytest.raises(RuntimeError, match="Invalid request method"):
        test_microvm.api.logger.patch(level="Error")

    # Patching drive before boot is not allowed.
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_BEFORE_START):
        test_microvm.api.drive.patch(drive_id=drive_id, path_on_host="foo.bar")

    # Patching net before boot is not allowed.
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_BEFORE_START):
        test_microvm.api.network.patch(iface_id=iface_id)

    # Patching pmem before boot is not allowed.
    # Using nonexistents pmem device is fine since the failure should happen
    # at API layer
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_BEFORE_START):
        test_microvm.api.pmem.patch(
            id="nonexistent",
            rate_limiter={"ops": {"size": 1, "refill_time": 100}},
        )


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_negative_api_patch_post_boot(uvm, io_engine):
    """
    Test PATCH updates that are not allowed after the microvm boots.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Sets up the microVM with 2 vCPUs, 256 MiB of RAM, 1 network iface and
    # a root file system with the rw permission.
    test_microvm.basic_config()

    fs1 = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "scratch"))
    test_microvm.api.drive.put(
        drive_id="scratch",
        path_on_host=test_microvm.create_jailed_resource(fs1.path),
        is_root_device=False,
        is_read_only=False,
        io_engine=io_engine,
    )

    iface_id = "1"
    tapname = test_microvm.id[:8] + "tap" + iface_id
    tap1 = net_tools.Tap(tapname, test_microvm.netns)
    test_microvm.api.network.put(
        iface_id=iface_id, host_dev_name=tap1.name, guest_mac="06:00:00:00:00:01"
    )

    test_microvm.start()

    # Partial updates to the boot source are not allowed.
    with pytest.raises(RuntimeError, match="Invalid request method"):
        test_microvm.api.boot.patch(kernel_image_path="otherfile")

    # Partial updates to the machine configuration are not allowed after boot.
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_AFTER_START):
        test_microvm.api.machine_config.patch(vcpu_count=4)

    # Partial updates to the logger configuration are not allowed.
    with pytest.raises(RuntimeError, match="Invalid request method"):
        test_microvm.api.logger.patch(level="Error")


# The vhost-user scratch drive this test attaches is KVM-only: vhost-user
# devices have no Nitro Enclave transport.
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
@pin_vm_backend(VM_BACKEND_KVM)
def test_drive_patch(uvm, io_engine):
    """
    Extensively test drive PATCH scenarios before and after boot.
    """
    test_microvm = uvm
    test_microvm.spawn()

    # Sets up the microVM with 2 vCPUs, 256 MiB of RAM and
    # a root file system with the rw permission.
    test_microvm.basic_config(rootfs_io_engine="Sync")

    fs = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "scratch"))
    test_microvm.add_drive(
        drive_id="scratch",
        path_on_host=fs.path,
        is_root_device=False,
        is_read_only=False,
        io_engine=io_engine,
        num_queues=1,
    )

    fs_vub = drive_tools.FilesystemFile(
        os.path.join(test_microvm.fsfiles, "scratch_vub")
    )
    test_microvm.add_vhost_user_drive("scratch_vub", fs_vub.path)

    # Patching drive before boot is not allowed.
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_BEFORE_START):
        test_microvm.api.drive.patch(drive_id="scratch", path_on_host="foo.bar")

    test_microvm.start()

    _drive_patch(test_microvm, io_engine)


def _pin_aarch64_logind(func):
    """Pin the dimensions the aarch64 power button needs, and only there.

    On aarch64 the press is consumed by systemd-logind, which is only
    functional on the AL23 rootfs shipped with the 6.1 kernels and needs a `rw`
    rootfs to trigger the reboot. x86_64 goes through the i8042 device instead
    and keeps its full guest kernel / rootfs coverage.
    """
    if platform.machine() != "aarch64":
        return func
    return pin_rootfs_mode("rw")(pin_guest_kernel(GUEST_KERNELS_6_1)(func))


@_pin_aarch64_logind
@pytest.mark.parametrize(
    "ctrl_alt_del_mode,timeout",
    [
        pytest.param(
            "kernel",
            10,
            marks=pytest.mark.skipif(
                platform.machine() != "x86_64",
                reason="aarch64 delivers the press as a KEY_POWER input event, "
                "which /proc/sys/kernel/ctrl-alt-del does not act on",
            ),
        ),
        ("userspace", 120),
    ],
    ids=["kernel", "userspace"],
)
@pin_vm_backend(VM_BACKEND_KVM)
def test_send_ctrl_alt_del(uvm, ctrl_alt_del_mode, timeout):
    """
    Test shutting down the microVM gracefully by sending CTRL+ALT+DEL.

    On x86_64 this relies on the i8042 device and AT Keyboard support being
    present in the guest kernel. On aarch64 it relies on the PL061 GPIO power
    button (gpio-keys in the guest kernel) and systemd-logind handling the
    resulting KEY_POWER event.

    - kernel: sets /proc/sys/kernel/ctrl-alt-del to 1 so the kernel triggers an
      immediate hard reboot, bypassing systemd. 10s timeout is sufficient.
      x86_64 only.
    - userspace: lets systemd handle graceful shutdown. Uses 120s timeout to
      accommodate systemd's DefaultTimeoutStopSec (90s) for stuck services.
    """
    test_microvm = uvm
    test_microvm.spawn()

    test_microvm.basic_config()
    test_microvm.add_net_iface()
    test_microvm.start()

    if ctrl_alt_del_mode == "kernel":
        # Make Ctrl+Alt+Del trigger an immediate hard reboot, skipping graceful
        # shutdown entirely.
        test_microvm.ssh.run("echo 1 > /proc/sys/kernel/ctrl-alt-del")

    test_microvm.api.actions.put(action_type="SendCtrlAltDel")

    # If everything goes as expected, the guest OS will issue a reboot,
    # causing Firecracker to exit.
    test_microvm.mark_killed(timeout=timeout)


@_pin_aarch64_logind
# KVM-only: enclaves cannot be paused.
@pin_vm_backend(VM_BACKEND_KVM)
def test_send_ctrl_alt_del_while_paused(uvm):
    """
    Test that a SendCtrlAltDel issued while the microVM is paused is not lost.

    The guest cannot observe the request until its vCPUs run again, so the
    action has to stay pending across the pause rather than being delivered
    into a stopped guest and dropped. On x86_64 the keystroke stays queued in
    the i8042; on aarch64 the virtual power button stays pressed until the
    guest reads the GPIO line back.
    """
    test_microvm = uvm
    test_microvm.spawn()

    test_microvm.basic_config()
    test_microvm.add_net_iface()
    test_microvm.start()

    test_microvm.pause()
    test_microvm.api.actions.put(action_type="SendCtrlAltDel")
    test_microvm.resume()

    # The press must be delivered after the resume, so the guest still powers
    # off and Firecracker still exits.
    test_microvm.mark_killed(timeout=120)


def _drive_patch(test_microvm, io_engine):
    """Exercise drive patch test scenarios."""
    # Patches without mandatory fields for virtio block are not allowed.
    expected_msg = "Running method expected different backend."
    with pytest.raises(RuntimeError, match=expected_msg):
        test_microvm.api.drive.patch(drive_id="scratch")

    # Patches with any fields for vhost-user block are not allowed.
    with pytest.raises(RuntimeError, match=expected_msg):
        test_microvm.api.drive.patch(
            drive_id="scratch_vub",
            path_on_host="some_path",
        )

    # Patches with any fields for vhost-user block are not allowed.
    with pytest.raises(RuntimeError, match=expected_msg):
        test_microvm.api.drive.patch(
            drive_id="scratch_vub",
            rate_limiter={
                "bandwidth": {"size": 1000000, "refill_time": 100},
                "ops": {"size": 1, "refill_time": 100},
            },
        )

    drive_path = "foo.bar"

    # Cannot patch drive permissions post boot.
    with pytest.raises(RuntimeError, match="unknown field `is_read_only`"):
        test_microvm.api.drive.patch(
            drive_id="scratch", path_on_host=drive_path, is_read_only=True
        )

    # Cannot patch io_engine post boot.
    with pytest.raises(RuntimeError, match="unknown field `io_engine`"):
        test_microvm.api.drive.patch(
            drive_id="scratch", path_on_host=drive_path, io_engine="Sync"
        )

    # Updates to `is_root_device` with a valid value are not allowed.
    with pytest.raises(RuntimeError, match="unknown field `is_root_device`"):
        test_microvm.api.drive.patch(
            drive_id="scratch", path_on_host=drive_path, is_root_device=False
        )

    # Updates to `path_on_host` with an invalid path are not allowed.
    expected_msg = f"Error manipulating the backing file: No such file or directory (os error 2) {drive_path}"
    with pytest.raises(RuntimeError, match=re.escape(expected_msg)):
        test_microvm.api.drive.patch(drive_id="scratch", path_on_host=drive_path)

    fs = drive_tools.FilesystemFile(os.path.join(test_microvm.fsfiles, "scratch_new"))
    # Updates to `path_on_host` with a valid path are allowed.
    test_microvm.api.drive.patch(
        drive_id="scratch", path_on_host=test_microvm.create_jailed_resource(fs.path)
    )

    # Updates to valid `path_on_host` and `rate_limiter` are allowed.
    test_microvm.api.drive.patch(
        drive_id="scratch",
        path_on_host=test_microvm.create_jailed_resource(fs.path),
        rate_limiter={
            "bandwidth": {"size": 1000000, "refill_time": 100},
            "ops": {"size": 1, "refill_time": 100},
        },
    )

    # Updates to `rate_limiter` only are allowed.
    test_microvm.api.drive.patch(
        drive_id="scratch",
        rate_limiter={
            "bandwidth": {"size": 5000, "refill_time": 100},
            "ops": {"size": 500, "refill_time": 100},
        },
    )

    # Updates to `rate_limiter` and invalid path fail.
    with pytest.raises(RuntimeError, match="No such file or directory"):
        test_microvm.api.drive.patch(
            drive_id="scratch",
            path_on_host="foo.bar",
            rate_limiter={
                "bandwidth": {"size": 5000, "refill_time": 100},
                "ops": {"size": 500, "refill_time": 100},
            },
        )

    # Validate full vm configuration after patching drives.
    response = test_microvm.api.vm_config.get().json()
    expected_drives = [
        {
            "drive_id": "rootfs",
            "partuuid": None,
            "is_root_device": True,
            "cache_type": "Unsafe",
            "is_read_only": True,
            "discard": False,
            "num_queues": None,
            "path_on_host": "/" + test_microvm.rootfs_file.name,
            "rate_limiter": None,
            "io_engine": "Sync",
            "blk_size": 512,
            "topology": {
                "physical_block_exp": 0,
                "alignment_offset": 0,
                "min_io_size": 0,
                "opt_io_size": 128,
            },
            "socket": None,
        },
        {
            "drive_id": "scratch",
            "partuuid": None,
            "is_root_device": False,
            "cache_type": "Unsafe",
            "is_read_only": False,
            "discard": False,
            "num_queues": 1,
            "path_on_host": "/scratch_new.ext4",
            "rate_limiter": {
                "bandwidth": {"size": 5000, "one_time_burst": None, "refill_time": 100},
                "ops": {"size": 500, "one_time_burst": None, "refill_time": 100},
            },
            "io_engine": io_engine,
            "blk_size": 512,
            "topology": {
                "physical_block_exp": 0,
                "alignment_offset": 0,
                "min_io_size": 0,
                "opt_io_size": 128,
            },
            "socket": None,
        },
        {
            "drive_id": "scratch_vub",
            "partuuid": None,
            "is_root_device": False,
            "cache_type": "Unsafe",
            "is_read_only": None,
            "discard": None,
            "num_queues": None,
            "path_on_host": None,
            "rate_limiter": None,
            "io_engine": None,
            "blk_size": None,
            "topology": None,
            "socket": str(
                Path("/")
                / test_microvm.disks_vhost_user["scratch_vub"].socket_path.name
            ),
        },
    ]
    assert sorted(response["drives"], key=lambda d: d["drive_id"]) == sorted(
        expected_drives, key=lambda d: d["drive_id"]
    )


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_version(uvm):
    """
    Test the permanent VM version endpoint.
    """
    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()

    # Getting the VM version should be available pre-boot.
    preboot_response = test_microvm.api.version.get()
    # Check that the response contains the version.
    assert "firecracker_version" in preboot_response.json()

    # Start the microvm.
    test_microvm.start()

    # Getting the VM version should be available post-boot.
    postboot_response = test_microvm.api.version.get()
    # Check that the response contains the version.
    assert "firecracker_version" in postboot_response.json()
    # Validate VM version post-boot is the same as pre-boot.
    assert preboot_response.json() == postboot_response.json()

    cargo_version = get_firecracker_version_from_toml()
    api_version = semver.Version.parse(preboot_response.json()["firecracker_version"])

    # Cargo version should match FC API version
    assert cargo_version == api_version

    binary_version = semver.Version.parse(test_microvm.firecracker_version)
    assert api_version == binary_version


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_vsock(uvm_configured):
    """
    Test vsock related API commands.
    """
    vm = uvm_configured
    # Create a vsock device.
    vm.api.vsock.put(guest_cid=15, uds_path="vsock.sock")

    # Updating an existing vsock is currently fine.
    vm.api.vsock.put(guest_cid=166, uds_path="vsock.sock")

    # Check PUT request. Although vsock_id is deprecated, it must still work.
    response = vm.api.vsock.put(vsock_id="vsock1", guest_cid=15, uds_path="vsock.sock")
    assert response.headers["deprecation"]

    # Updating an existing vsock is currently fine even with deprecated
    # `vsock_id`.
    response = vm.api.vsock.put(vsock_id="vsock1", guest_cid=166, uds_path="vsock.sock")
    assert response.headers["deprecation"]

    # No other vsock action is allowed after booting the VM.
    vm.start()

    # Updating an existing vsock should not be fine at this point.
    with pytest.raises(RuntimeError):
        vm.api.vsock.put(guest_cid=17, uds_path="vsock.sock")


# Confidential enclaves disallow the entropy device (errno 291).
@pin_vm_backend([VM_BACKEND_KVM, VM_BACKEND_ENCLAVE_DIRECT])
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_entropy(uvm):
    """
    Test entropy related API commands.
    """
    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()

    # Create a new entropy device should be OK.
    test_microvm.api.entropy.put()

    # Overwriting an existing should be OK.
    test_microvm.api.entropy.put()

    # Start the microvm
    test_microvm.start()

    with pytest.raises(RuntimeError):
        test_microvm.api.entropy.put()


@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_memory_hotplug(uvm):
    """
    Test hotplug related API commands.
    """
    test_microvm = uvm
    test_microvm.spawn()
    test_microvm.basic_config()
    test_microvm.add_net_iface()

    # Adding hotplug memory region should be OK.
    test_microvm.api.memory_hotplug.put(
        total_size_mib=1024, block_size_mib=128, slot_size_mib=1024
    )

    # Overwriting an existing should be OK.
    # Omitting optional values should be ok
    test_microvm.api.memory_hotplug.put(total_size_mib=1024)

    # Get API should be rejected before boot
    with pytest.raises(AssertionError):
        test_microvm.api.memory_hotplug.get()

    # Patch API should be rejected before boot
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_BEFORE_START):
        test_microvm.api.memory_hotplug.patch(requested_size_mib=512)

    # Start the microvm
    test_microvm.start()

    # Put API should be rejected after boot
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_AFTER_START):
        test_microvm.api.memory_hotplug.put(total_size_mib=1024)

    # Get API should work after boot
    status = test_microvm.api.memory_hotplug.get().json()
    assert status["total_size_mib"] == 1024

    # Patch API should work after boot
    test_microvm.api.memory_hotplug.patch(requested_size_mib=512)
    status = test_microvm.api.memory_hotplug.get().json()
    assert status["requested_size_mib"] == 512


@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_api_balloon(uvm_configured):
    """
    Test balloon related API commands.
    """
    test_microvm = uvm_configured

    # Updating an inexistent balloon device should give an error.
    with pytest.raises(RuntimeError):
        test_microvm.api.balloon.patch(amount_mib=0)

    # Adding a memory balloon should be OK.
    test_microvm.api.balloon.put(amount_mib=1, deflate_on_oom=True)

    # As is overwriting one.
    test_microvm.api.balloon.put(
        amount_mib=0, deflate_on_oom=False, stats_polling_interval_s=5
    )

    # Getting the device configuration should be available pre-boot.
    response = test_microvm.api.balloon.get()
    assert response.json()["amount_mib"] == 0
    assert response.json()["deflate_on_oom"] is False
    assert response.json()["stats_polling_interval_s"] == 5

    # Updating an existing balloon device is forbidden before boot.
    with pytest.raises(RuntimeError):
        test_microvm.api.balloon.patch(amount_mib=2)

    # We can't have a balloon device with a target size greater than
    # the available amount of memory.
    with pytest.raises(RuntimeError):
        test_microvm.api.balloon.put(
            amount_mib=1024, deflate_on_oom=False, stats_polling_interval_s=5
        )

    # Start the microvm.
    test_microvm.add_net_iface()
    test_microvm.start()

    # But updating should be OK.
    test_microvm.api.balloon.patch(amount_mib=4)

    # Check we can't request more than the total amount of VM memory.
    with pytest.raises(RuntimeError):
        test_microvm.api.balloon.patch(amount_mib=300)

    # Check we can't disable statistics as they were enabled at boot.
    # We can, however, change the interval to a non-zero value.
    test_microvm.api.balloon_stats.patch(stats_polling_interval_s=5)

    # Getting the device configuration should be available post-boot.
    response = test_microvm.api.balloon.get()
    assert response.json()["amount_mib"] == 4
    assert response.json()["deflate_on_oom"] is False
    assert response.json()["stats_polling_interval_s"] == 5

    # Check we can't overflow the `num_pages` field in the config space by
    # requesting too many MB. There are 256 4K pages in a MB. Here, we are
    # requesting u32::MAX / 128.
    with pytest.raises(RuntimeError):
        test_microvm.api.balloon.patch(amount_mib=33554432)


@pin_vm_backend(VM_BACKEND_KVM)
def test_pmem_api(uvm, rootfs):
    """
    Test virtio-pmem API commands
    """

    vm = uvm
    vm.spawn()
    vm.basic_config(add_root_device=False)

    pmem_size_mb = 2
    pmem_path_on_host = drive_tools.FilesystemFile(
        os.path.join(vm.fsfiles, "scratch"), size=pmem_size_mb
    )
    pmem_file_path = vm.create_jailed_resource(pmem_path_on_host.path)

    # Try to add pmem without setting `path_on_host`
    expected_msg = re.escape(
        "An error occurred when deserializing the json body of a request: missing field `path_on_host`"
    )
    with pytest.raises(RuntimeError, match=expected_msg):
        vm.api.pmem.put(id="pmem")

    # Try to add pmem as root while block is set as root
    vm.api.drive.put(drive_id="drive", path_on_host=pmem_file_path, is_root_device=True)
    expected_msg = re.escape(
        "Attempt to add pmem as a root device while the root device defined as a block device"
    )
    with pytest.raises(RuntimeError, match=expected_msg):
        vm.api.pmem.put(id="pmem", path_on_host=pmem_file_path, root_device=True)

    # Reset block from being root
    vm.api.drive.put(
        drive_id="drive", path_on_host=pmem_file_path, is_root_device=False
    )

    # Try to add pmem as root twice
    vm.api.pmem.put(id="pmem", path_on_host=pmem_file_path, root_device=True)
    expected_msg = re.escape("A root pmem device already exist")
    with pytest.raises(RuntimeError, match=expected_msg):
        vm.api.pmem.put(id="pmem2", path_on_host=pmem_file_path, root_device=True)

    # Reset pmem from being root
    vm.api.pmem.put(id="pmem", path_on_host=pmem_file_path, root_device=False)

    # Add a rootfs to boot a vm
    vm.add_pmem("rootfs", rootfs, True, True)

    # No post boot API calls to pmem
    with pytest.raises(RuntimeError):
        vm.api.pmem.put(id="pmem")


@pin_vm_backend(VM_BACKEND_KVM)
def test_pmem_rate_limiter_api(uvm, rootfs):
    """
    Test virtio-pmem rate limiter PUT and PATCH API commands.
    """
    vm = uvm
    vm.spawn()
    vm.basic_config(add_root_device=False)

    pmem_size_mb = 2
    pmem_path_on_host = drive_tools.FilesystemFile(
        os.path.join(vm.fsfiles, "scratch"), size=pmem_size_mb
    )
    pmem_file_path = vm.create_jailed_resource(pmem_path_on_host.path)

    # PUT pmem with rate limiter at creation time.
    vm.api.pmem.put(
        id="pmem0",
        path_on_host=pmem_file_path,
        rate_limiter={
            "bandwidth": {"size": 1000000, "refill_time": 100},
            "ops": {"size": 10, "refill_time": 1000},
        },
    )

    # Verify rate limiter is reflected in vm config.
    response = vm.api.vm_config.get().json()
    pmem_cfg = response["pmem"][0]
    assert pmem_cfg["rate_limiter"]["bandwidth"]["size"] == 1000000
    assert pmem_cfg["rate_limiter"]["ops"]["size"] == 10

    # PUT pmem without rate limiter (overwrite).
    vm.api.pmem.put(
        id="pmem0",
        path_on_host=pmem_file_path,
    )
    response = vm.api.vm_config.get().json()
    assert response["pmem"][0]["rate_limiter"] is None

    # PATCH pmem before boot is not allowed.
    with pytest.raises(RuntimeError, match=NOT_SUPPORTED_BEFORE_START):
        vm.api.pmem.patch(
            id="pmem0",
            rate_limiter={
                "bandwidth": {"size": 5000, "refill_time": 100},
            },
        )

    # Boot with pmem as rootfs.
    vm.add_pmem("rootfs", rootfs, True, True)
    vm.start()

    # PATCH pmem rate limiter after boot should succeed.
    vm.api.pmem.patch(
        id="pmem0",
        rate_limiter={
            "bandwidth": {"size": 5000, "refill_time": 100},
            "ops": {"size": 500, "refill_time": 100},
        },
    )

    # PATCH with only bandwidth should succeed.
    vm.api.pmem.patch(
        id="pmem0",
        rate_limiter={
            "bandwidth": {"size": 2000000, "refill_time": 200},
        },
    )

    # PATCH with only ops should succeed.
    vm.api.pmem.patch(
        id="pmem0",
        rate_limiter={
            "ops": {"size": 100, "refill_time": 500},
        },
    )

    # PATCH without rate_limiter field should succeed.
    vm.api.pmem.patch(id="pmem0")

    # PATCH with unknown fields should fail.
    with pytest.raises(RuntimeError, match="unknown field"):
        vm.api.pmem.patch(
            id="pmem0",
            path_on_host="foo",
            rate_limiter={"ops": {"size": 1, "refill_time": 100}},
        )

    # PATCH non-existent device should fail.
    with pytest.raises(RuntimeError, match="not found"):
        vm.api.pmem.patch(
            id="nonexistent",
            rate_limiter={"ops": {"size": 1, "refill_time": 100}},
        )


@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_get_full_config_after_restoring_snapshot(microvm_factory, uvm_configured):
    """
    Test the configuration of a microVM after restoring from a snapshot.
    """
    net_iface = uvm_configured.add_net_iface()
    cpu_vendor = utils_cpuid.get_cpu_vendor()

    setup_cfg = {}
    # Basic config also implies a root block device.
    setup_cfg["machine-config"] = {
        "vcpu_count": 2,
        "mem_size_mib": 256,
        "smt": True,
        "track_dirty_pages": False,
        "huge_pages": "None",
        "pcie_hotplug_ports": 0,
    }

    if cpu_vendor == utils_cpuid.CpuVendor.ARM:
        setup_cfg["machine-config"]["smt"] = False

    if len(SUPPORTED_CPU_TEMPLATES) != 0:
        setup_cfg["machine-config"]["cpu_template"] = SUPPORTED_CPU_TEMPLATES[0]

    uvm_configured.api.machine_config.patch(**setup_cfg["machine-config"])

    setup_cfg["cpu-config"] = None

    setup_cfg["drives"] = [
        {
            "drive_id": "rootfs",
            "partuuid": None,
            "is_root_device": True,
            "cache_type": "Unsafe",
            "is_read_only": True,
            "discard": False,
            "num_queues": None,
            "path_on_host": f"/{uvm_configured.rootfs_file.name}",
            "rate_limiter": None,
            "io_engine": "Sync",
            "blk_size": 512,
            "topology": {
                "physical_block_exp": 0,
                "alignment_offset": 0,
                "min_io_size": 0,
                "opt_io_size": 128,
            },
            "socket": None,
        }
    ]

    uvm_configured.api.pmem.put(
        id="pmem",
        path_on_host="/" + uvm_configured.rootfs_file.name,
        root_device=False,
        read_only=False,
    )
    setup_cfg["pmem"] = [
        {
            "id": "pmem",
            "path_on_host": "/" + uvm_configured.rootfs_file.name,
            "root_device": False,
            "read_only": False,
            "rate_limiter": None,
        }
    ]

    # Add a memory balloon device.
    uvm_configured.api.balloon.put(amount_mib=1, deflate_on_oom=True)
    setup_cfg["balloon"] = {
        "amount_mib": 1,
        "deflate_on_oom": True,
        "stats_polling_interval_s": 0,
        "free_page_reporting": False,
        "free_page_hinting": False,
    }

    # Add a vsock device.
    uvm_configured.api.vsock.put(guest_cid=15, uds_path="vsock.sock")
    setup_cfg["vsock"] = {"guest_cid": 15, "uds_path": "vsock.sock"}

    setup_cfg["memory-hotplug"] = {
        "total_size_mib": 1024,
        "block_size_mib": 128,
        "slot_size_mib": 1024,
    }
    uvm_configured.api.memory_hotplug.put(**setup_cfg["memory-hotplug"])

    setup_cfg["logger"] = None
    setup_cfg["metrics"] = None
    setup_cfg["mmds-config"] = {
        "version": "V1",
        "network_interfaces": [net_iface.dev_name],
    }

    uvm_configured.api.mmds_config.put(**setup_cfg["mmds-config"])

    # Start the microvm.
    uvm_configured.start()

    # Add a tx rate limiter to the net device.
    tx_rl = {
        "bandwidth": {"size": 1000000, "refill_time": 100, "one_time_burst": None},
        "ops": None,
    }

    response = uvm_configured.api.network.patch(
        iface_id=net_iface.dev_name, tx_rate_limiter=tx_rl
    )
    setup_cfg["network-interfaces"] = [
        {
            "guest_mac": net_tools.mac_from_ip(net_iface.guest_ip),
            "iface_id": net_iface.dev_name,
            "host_dev_name": net_iface.tap_name,
            "mtu": None,
            "rx_rate_limiter": None,
            "tx_rate_limiter": tx_rl,
        }
    ]

    snapshot = uvm_configured.snapshot_full()
    uvm2 = microvm_factory.build_from_snapshot(snapshot)
    expected_cfg = setup_cfg.copy()

    # The machine configuration reports the memory backend of the restore: the memory file,
    # under the name it is copied into the jail with.
    expected_cfg["machine-config"] = {
        **setup_cfg["machine-config"],
        "mem_backend": {
            "backend_type": "File",
            "backend_path": f"/{snapshot.mem.with_suffix('.src').name}",
        },
    }

    # We expect boot-source to be set with the following values
    expected_cfg["boot-source"] = {
        "kernel_image_path": uvm_configured.get_jailed_resource(
            uvm_configured.kernel_file
        ),
        "initrd_path": None,
        "boot_args": default_boot_args(uvm_configured.pci_enabled),
    }

    # no ipv4_address or imds_compat specified during PUT /mmds/config so we expect the default
    expected_cfg["mmds-config"] = {
        "version": "V1",
        "ipv4_address": "169.254.169.254",
        "network_interfaces": [net_iface.dev_name],
        "imds_compat": False,
        "disable_host_get": False,
    }

    # We should expect a null entropy device
    expected_cfg["entropy"] = None

    # No passthrough devices configured
    expected_cfg["device-passthrough"] = []

    # Validate full vm configuration post-restore.
    response = uvm2.api.vm_config.get().json()
    assert response != setup_cfg
    assert response == expected_cfg


@pytest.mark.parametrize("device_type", ["block", "net", "vsock"])
@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_get_full_config_kvm_rejects_dmb_size(uvm_configured, device_type):
    """Report preboot DMB sizes, then reject them when attaching on KVM."""
    vm = uvm_configured
    dmb_size_mib = {"block": 32, "net": 64, "vsock": 8}[device_type]
    drive_id = "rootfs"
    vm.add_drive(
        drive_id=drive_id,
        path_on_host=vm.rootfs_file,
        is_root_device=True,
        is_read_only=vm.rootfs_file.suffix == ".squashfs",
        **({"dmb_size_mib": dmb_size_mib} if device_type == "block" else {}),
    )

    device_id = drive_id
    config_section = "drives"
    id_key = "drive_id"
    if device_type == "net":
        iface = vm.add_net_iface(dmb_size_mib=dmb_size_mib)
        device_id = iface.dev_name
        config_section = "network-interfaces"
        id_key = "iface_id"
    elif device_type == "vsock":
        vm.api.vsock.put(
            guest_cid=3,
            uds_path="/vsock.sock",
            dmb_size_mib=dmb_size_mib,
        )
        device_id = "vsock"

    preboot_config = vm.api.vm_config.get().json()
    if device_type == "vsock":
        requested_device = preboot_config["vsock"]
        assert requested_device["guest_cid"] == 3
    else:
        requested_device = next(
            device
            for device in preboot_config[config_section]
            if device[id_key] == device_id
        )
    assert requested_device["dmb_size_mib"] == dmb_size_mib

    with pytest.raises(RuntimeError) as exc_info:
        vm.api.actions.put(action_type="InstanceStart")

    assert exc_info.value.args[2].status_code == HTTPStatus.BAD_REQUEST
    error = str(exc_info.value.args[0])
    assert "dmb_size_mib" in error
    assert device_id in error


@pin_vm_backend(VM_BACKEND_KVM)
@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_get_full_config(uvm):
    """
    Test the reported configuration of a microVM configured with all resources.
    """
    test_microvm = uvm

    expected_cfg = {}

    test_microvm.spawn()
    # Basic config also implies a root block device.
    test_microvm.basic_config(boot_args="", rootfs_io_engine="Sync")
    expected_cfg["machine-config"] = {
        "vcpu_count": 2,
        "mem_size_mib": 256,
        "smt": False,
        "track_dirty_pages": False,
        "huge_pages": "None",
        "pcie_hotplug_ports": 0,
    }
    expected_cfg["cpu-config"] = None
    expected_cfg["boot-source"] = {
        "boot_args": "",
        "kernel_image_path": f"/{test_microvm.kernel_file.name}",
        "initrd_path": None,
    }
    expected_cfg["drives"] = [
        {
            "drive_id": "rootfs",
            "partuuid": None,
            "is_root_device": True,
            "cache_type": "Unsafe",
            "is_read_only": True,
            "discard": False,
            "num_queues": None,
            "path_on_host": "/" + test_microvm.rootfs_file.name,
            "rate_limiter": None,
            "io_engine": "Sync",
            "blk_size": 512,
            "topology": {
                "physical_block_exp": 0,
                "alignment_offset": 0,
                "min_io_size": 0,
                "opt_io_size": 128,
            },
            "socket": None,
        }
    ]

    test_microvm.api.pmem.put(
        id="pmem",
        path_on_host="/" + test_microvm.rootfs_file.name,
        root_device=False,
        read_only=False,
    )
    expected_cfg["pmem"] = [
        {
            "id": "pmem",
            "path_on_host": "/" + test_microvm.rootfs_file.name,
            "root_device": False,
            "read_only": False,
            "rate_limiter": None,
        }
    ]

    # Add a memory balloon device.
    test_microvm.api.balloon.put(amount_mib=1, deflate_on_oom=True)
    expected_cfg["balloon"] = {
        "amount_mib": 1,
        "deflate_on_oom": True,
        "stats_polling_interval_s": 0,
        "free_page_reporting": False,
        "free_page_hinting": False,
    }

    # Add a vsock device.
    response = test_microvm.api.vsock.put(guest_cid=15, uds_path="vsock.sock")
    expected_cfg["vsock"] = {"guest_cid": 15, "uds_path": "vsock.sock"}

    # Add hot-pluggable memory.
    expected_cfg["memory-hotplug"] = {
        "total_size_mib": 1024,
        "block_size_mib": 128,
        "slot_size_mib": 1024,
    }
    test_microvm.api.memory_hotplug.put(**expected_cfg["memory-hotplug"])

    # Add a net device.
    iface_id = "1"
    tapname = test_microvm.id[:8] + "tap" + iface_id
    tap1 = net_tools.Tap(tapname, test_microvm.netns)
    guest_mac = "06:00:00:00:00:01"
    tx_rl = {
        "bandwidth": {"size": 1000000, "refill_time": 100, "one_time_burst": None},
        "ops": None,
    }
    response = test_microvm.api.network.put(
        iface_id=iface_id,
        guest_mac=guest_mac,
        host_dev_name=tap1.name,
        tx_rate_limiter=tx_rl,
    )
    expected_cfg["network-interfaces"] = [
        {
            "iface_id": iface_id,
            "host_dev_name": tap1.name,
            "guest_mac": "06:00:00:00:00:01",
            "mtu": None,
            "rx_rate_limiter": None,
            "tx_rate_limiter": tx_rl,
        }
    ]

    # Update MMDS config.
    mmds_config = {
        "version": "V2",
        "ipv4_address": "169.254.169.250",
        "network_interfaces": ["1"],
        "imds_compat": True,
    }
    response = test_microvm.api.mmds_config.put(**mmds_config)

    expected_cfg["logger"] = None
    expected_cfg["metrics"] = None
    expected_cfg["mmds-config"] = {
        "version": "V2",
        "ipv4_address": "169.254.169.250",
        "network_interfaces": ["1"],
        "imds_compat": True,
        "disable_host_get": False,
    }

    # We should expect a null entropy device
    expected_cfg["entropy"] = None

    # No passthrough devices configured
    expected_cfg["device-passthrough"] = []

    # Getting full vm configuration should be available pre-boot.
    response = test_microvm.api.vm_config.get()
    assert response.json() == expected_cfg

    # Start the microvm.
    test_microvm.start()

    # Validate full vm configuration post-boot as well.
    response = test_microvm.api.vm_config.get()
    assert response.json() == expected_cfg


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_map_private_seccomp_regression(uvm):
    """
    Seccomp mmap MAP_PRIVATE regression test.

    When sending large buffer to an api endpoint there will be an attempt to
    call mmap with MAP_PRIVATE|MAP_ANONYMOUS. This would result in vmm being
    killed by the seccomp filter before this PR.
    """
    test_microvm = uvm
    test_microvm.jailer.extra_args.update(
        {"http-api-max-payload-size": str(1024 * 1024 * 2)}
    )
    test_microvm.spawn()
    test_microvm.time_api_request = False

    response = test_microvm.api.mmds.get()
    assert response.json() == {}

    data_store = {"latest": {"meta-data": {"ami-id": "b" * (1024 * 1024)}}}
    test_microvm.api.mmds.put(**data_store)


# pylint: disable=protected-access
def test_negative_snapshot_load_api(microvm_factory):
    """
    Test snapshot load API.
    """
    vm = microvm_factory.build()
    vm.spawn()

    # Specifying both `mem_backend` and 'mem_file_path` should fail.
    err_msg = (
        "too many fields: either `mem_backend` or "
        "`mem_file_path` exclusively is required."
    )
    with pytest.raises(RuntimeError, match=err_msg):
        vm.api.snapshot_load.put(
            snapshot_path="foo",
            mem_backend={"backend_type": "File", "backend_path": "bar"},
            mem_file_path="bar",
        )

    # API request with `mem_backend` but no `backend_type` should fail.
    with pytest.raises(RuntimeError, match="missing field `backend_type`"):
        vm.api.snapshot_load.put(
            snapshot_path="foo",
            mem_backend={"backend_path": "bar"},
        )

    # API request with `mem_backend` but no `backend_path` should fail.
    with pytest.raises(RuntimeError, match="missing field `backend_path`"):
        vm.api.snapshot_load.put(
            snapshot_path="foo",
            mem_backend={"backend_type": "File"},
        )

    # API request with invalid `backend_type` should fail.
    with pytest.raises(
        RuntimeError,
        match="unknown variant `foo`, expected one of `File`, `Uffd`, `SharedMemfd`",
    ):
        vm.api.snapshot_load.put(
            snapshot_path="foo",
            mem_backend={"backend_type": "foo", "backend_path": "bar"},
        )

    # API request without `snapshot_path` should fail.
    with pytest.raises(RuntimeError, match="missing field `snapshot_path`"):
        vm.api.snapshot_load.put(
            mem_backend={"backend_type": "File", "backend_path": "bar"},
        )

    # API request without `mem_backend` or `mem_file_path` should fail.
    err_msg = "missing field: either `mem_backend` or " "`mem_file_path` is required"
    with pytest.raises(RuntimeError, match=err_msg):
        vm.api.snapshot_load.put(snapshot_path="foo")

    # Deprecated API should return deprecation response header.
    with pytest.raises(RuntimeError) as exc_info:
        vm.api.snapshot_load.put(
            snapshot_path="foo",
            mem_file_path="bar",
        )

    assert exc_info.value.args[2].headers["deprecation"]

    # The snapshot/memory files above don't exist, but the request is otherwise syntactically valid.
    # In this case, Firecracker exits.
    vm.mark_killed()
