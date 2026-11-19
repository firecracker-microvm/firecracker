# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check CPU identification without requiring a particular host CPU."""

import importlib.util
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

REPO = Path(__file__).resolve().parents[2]


def load_cpu_helpers():
    """Return CPU helpers with system commands and IMDS access mocked."""

    utils = types.ModuleType("framework.utils")
    utils.check_output = Mock()
    imds = types.ModuleType("framework.utils_imdsv2")
    imds.imdsv2_get = Mock()
    spec = importlib.util.spec_from_file_location(
        "cpu_helpers_test", REPO / "tests/framework/utils_cpuid.py"
    )
    module = importlib.util.module_from_spec(spec)
    with patch.dict(
        sys.modules,
        {
            "framework.utils": utils,
            "framework.utils_imdsv2": imds,
        },
    ):
        spec.loader.exec_module(module)
    return module


class CpuIdentificationTests(unittest.TestCase):
    """Keep CPU part numbers scoped to their actual implementer."""

    def setUp(self):
        """Load the real CPU helpers with isolated dependencies."""

        self.cpu = load_cpu_helpers()

    def test_olympus_implementer_and_part(self):
        """Recognise padded part numbers without matching another vendor."""

        for part in ("0x010", "0x10"):
            cpuinfo = f"CPU implementer : 0x4e\nCPU part : {part}\n"
            self.assertEqual(
                self.cpu.parse_arm_cpu_model(cpuinfo), "NVIDIA_OLYMPUS"
            )
        self.assertEqual(
            self.cpu.parse_arm_cpu_model(
                "CPU implementer : 0x41\nCPU part : 0x010\n"
            ),
            "Unknown",
        )

    def test_existing_neoverse_models(self):
        """Preserve recognition of the supported Arm implementer parts."""

        for part, model in (
            ("0xd0c", "ARM_NEOVERSE_N1"),
            ("0xd40", "ARM_NEOVERSE_V1"),
            ("0xd4f", "ARM_NEOVERSE_V2"),
            ("0xd84", "ARM_NEOVERSE_V3"),
        ):
            with self.subTest(part=part):
                cpuinfo = f"CPU implementer : 0x41\nCPU part : {part}\n"
                self.assertEqual(self.cpu.parse_arm_cpu_model(cpuinfo), model)

    def test_missing_and_mixed_identifiers_are_unknown(self):
        """Avoid assigning a model to incomplete or heterogeneous CPUs."""

        for cpuinfo in (
            "",
            "CPU part : 0x010\n",
            "CPU implementer : invalid\nCPU part : 0x010\n",
            "CPU implementer : 0x4e\nCPU part : 0x010\nCPU part : 0xd0c\n",
        ):
            self.assertEqual(self.cpu.parse_arm_cpu_model(cpuinfo), "Unknown")

    def test_model_lookup_reads_both_identifiers(self):
        """Use the implementer-aware parser when detecting an AArch64 host."""

        self.cpu.check_output.return_value = types.SimpleNamespace(
            stdout="CPU implementer : 0x4e\nCPU part : 0x010\n"
        )
        with patch.object(
            self.cpu.platform, "machine", return_value="aarch64"
        ):
            self.assertEqual(self.cpu.get_cpu_model_name(), "NVIDIA_OLYMPUS")
        self.cpu.check_output.assert_called_once_with("cat /proc/cpuinfo")

    def test_olympus_features_follow_guest_kernel_support(self):
        """Keep SSBS and newer features separate from Neoverse assumptions."""

        old = self.cpu.olympus_guest_cpu_features((5, 10))
        current = self.cpu.olympus_guest_cpu_features((6, 1))
        newest = self.cpu.olympus_guest_cpu_features((6, 18))
        self.assertIn("ssbs", old)
        self.assertNotIn("wfxt", old)
        self.assertEqual(current - old, {"wfxt"})
        self.assertEqual(
            newest - current,
            {
                "fpmr",
                "lut",
                "faminmax",
                "f8cvt",
                "f8fma",
                "f8dp4",
                "f8dp2",
                "f8e4m3",
                "f8e5m2",
            },
        )
        self.assertTrue(newest.isdisjoint(self.cpu.OLYMPUS_HOST_ONLY_FEATURES))
        self.assertIn("svesm4", self.cpu.OLYMPUS_HOST_ONLY_FEATURES)
