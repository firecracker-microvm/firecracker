# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for explicit optional features and build version metadata."""

import json
import re

import pytest

from framework import utils
from framework.defs import FC_WORKSPACE_DIR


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
