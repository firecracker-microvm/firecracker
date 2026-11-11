# Copyright 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""
Proofs ensuring memory safety properties, user-defined assertions,
absence of panics and some types of unexpected behavior (e.g., arithmetic overflows).
"""

import os
import platform
import re

import pytest

from framework import utils

PLATFORM = platform.machine()

TIMEOUT = 3600


# The `check_output` timeout will always fire before this one, but we need to
# set a timeout here to override the default pytest timeout of 180s.
@pytest.mark.timeout(TIMEOUT)
@pytest.mark.skipif(
    os.environ.get("BUILDKITE") != "true",
    reason="Kani's memory requirements likely cannot be satisfied locally",
)
def test_kani(results_dir):
    """
    Test all Kani proof harnesses.
    """
    # -Z stubbing is required to enable the stubbing feature
    # -Z function-contracts is required to enable the function contracts feature
    # -Z restrict-vtable is required for some virtio queue proofs, which go out of memory otherwise
    # -j enables kani harnesses to be verified in parallel (required to keep CI time low)
    # --output-format terse is required by -j
    # -Z unstable-options is needed to enable the other `-Z` flags
    _, stdout, _ = utils.check_output(
        "cargo kani -Z unstable-options -Z stubbing -Z function-contracts -Z restrict-vtable -j --output-format terse --harness-timeout 40m --workspace",
        timeout=TIMEOUT,
    )

    (results_dir / "kani_log").write_text(stdout, encoding="utf-8")

    # Kani reports a `kani::cover!` that no input reaches, but never fails the harness for it,
    # so a proof whose assertions are never exercised would pass unnoticed.
    harness = None
    unsatisfied = []
    for line in stdout.splitlines():
        if match := re.search(r"Checking harness (\S+)\.\.\.", line):
            harness = match.group(1)
        if match := re.search(r"\*\* (\d+) of (\d+) cover properties satisfied", line):
            if match.group(1) != match.group(2):
                unsatisfied.append(f"{harness}: {match.group(1)} of {match.group(2)}")
    assert not unsatisfied, "Unsatisfied cover properties:\n" + "\n".join(unsatisfied)
