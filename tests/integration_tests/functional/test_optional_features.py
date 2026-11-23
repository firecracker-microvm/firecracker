# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for explicit optional features and build version metadata."""

import json
import re
from pathlib import Path

import pytest
import semver

import host_tools.cargo_build
from framework import utils
from framework.artifacts import GUEST_KERNEL_DEFAULT, pin_guest_kernel
from framework.defs import DEFAULT_BINARY_DIR, FC_WORKSPACE_DIR


@pytest.fixture(scope="module")
def packages():
    """Return Cargo metadata for all packages in the workspace."""

    result = utils.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        shell=False,
        cwd=FC_WORKSPACE_DIR,
    )
    return json.loads(result.stdout)["packages"]


def test_no_implicit_features(packages):
    """Check that optional dependencies do not create public features."""

    for package in packages:
        for dependency in package["dependencies"]:
            if dependency["optional"]:
                name = dependency["rename"] or dependency["name"]
                assert name not in package["features"], (package["name"], name)


def test_feature_identifiers(packages):
    """Check all binary feature names are valid SemVer build identifiers."""

    for package in packages:
        if package["name"] in ("firecracker", "jailer"):
            for feature in package["features"]:
                assert re.fullmatch(r"[0-9A-Za-z-]+", feature), feature


@pytest.mark.parametrize("binary", ["firecracker", "jailer"])
def test_default_version(binary, request, packages):
    """Check a default binary reports its unmodified package version."""

    binary_dir = request.config.getoption("--binary-dir") or DEFAULT_BINARY_DIR
    path = Path(binary_dir) / binary
    result = utils.check_output([str(path), "--version"], shell=False)
    version_text = result.stdout.splitlines()[0].split(" v", 1)[1]
    version = semver.Version.parse(version_text)
    package = next(pkg for pkg in packages if pkg["name"] == binary)
    assert str(version) == package["version"]
    assert version.build is None


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_fuzzing_warning(guest_kernel, rootfs, microvm_factory, packages):
    """Check fuzzing versions agree across the CLI, API and startup warning."""

    bin_dir = host_tools.cargo_build.build_fuzzing()

    uvm = microvm_factory.build(
        guest_kernel,
        rootfs,
        fc_binary_path=bin_dir / "firecracker",
        jailer_binary_path=bin_dir / "jailer",
        # The memory monitor threshold only holds for release binaries.
        monitor_memory=False,
    )
    version = uvm.firecracker_version
    package = next(pkg for pkg in packages if pkg["name"] == "firecracker")
    assert version == f"{package['version']}+fuzzing"
    assert semver.Version.parse(version).build == "fuzzing"

    uvm.spawn()
    assert uvm.api.version.get().json()["firecracker_version"] == version
    assert uvm.api.describe.get().json()["vmm_version"] == version
    uvm.basic_config()
    uvm.start()
    assert uvm.api.version.get().json()["firecracker_version"] == version

    assert (
        "built with the `fuzzing` feature enabled" in uvm.log_data
    ), f"Fuzzing warning not found in logs:\n{uvm.log_data}"
    assert (
        f"v{version}" in uvm.log_data
    ), f"Version string missing from logs:\n{uvm.log_data}"


@pin_guest_kernel(GUEST_KERNEL_DEFAULT)
def test_no_fuzzing_warning(uvm):
    """Check a standard Firecracker build does not log the fuzzing warning."""

    uvm.spawn()
    uvm.basic_config()
    uvm.start()

    assert (
        "built with the `fuzzing` feature enabled" not in uvm.log_data
    ), f"Fuzzing warning unexpectedly found in logs:\n{uvm.log_data}"
