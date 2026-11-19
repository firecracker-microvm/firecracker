# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check page-size-aware defaults at the VM configuration API boundary."""

import importlib.util
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_kernel_artifacts import load_artifacts

REPO = Path(__file__).resolve().parents[2]


class VmMemoryTests(unittest.TestCase):
    """Keep explicit memory requests intact while increasing defaults."""

    def setUp(self):
        """Load configuration helpers without privileged fixtures."""

        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.artifacts = load_artifacts(Path(self.directory.name))
        hugepages = types.ModuleType("framework.utils_hugepages")
        hugepages.HugePagesConfig = types.SimpleNamespace(NONE="None")
        spec = importlib.util.spec_from_file_location(
            "kvm_memory_test", REPO / "tests/framework/kvm.py"
        )
        self.kvm = importlib.util.module_from_spec(spec)
        with patch.dict(
            sys.modules,
            {
                "framework.utils_hugepages": hugepages,
            },
        ):
            spec.loader.exec_module(self.kvm)

    def test_defaults_and_explicit_memory_sizes(self):
        """Send larger defaults for 64 KiB guests and honour explicit sizes."""

        for page_size, requested, mem_backend, expected in (
            (4096, None, None, 256),
            (65536, None, None, 512),
            (65536, 128, None, 128),
            (4096, None, "on_demand", 256),
            (65536, None, "on_demand", 512),
            (65536, 128, "on_demand", 128),
        ):
            with self.subTest(
                page_size=page_size, requested=requested, mem_backend=mem_backend
            ):
                kernel = self.artifacts.GuestKernel(
                    "6.1.188", True, Path("kernel"), page_size=page_size
                )
                vm = types.SimpleNamespace(
                    api=Mock(),
                    guest_kernel=kernel,
                    custom_cpu_template=None,
                    memory_monitor=None,
                    pci_enabled=True,
                    rootfs_file=None,
                    kernel_file=Path("kernel"),
                    create_jailed_resource=Mock(return_value="/kernel"),
                    spawn_mem_backend=Mock(return_value={"backend_path": "/uffd"}),
                )
                self.kvm.kvm_basic_config(
                    vm, mem_size_mib=requested, mem_backend=mem_backend
                )
                self.assertEqual(
                    vm.api.machine_config.put.call_args.kwargs["mem_size_mib"],
                    expected,
                )
                self.assertEqual(vm.mem_size_bytes, expected * (1 << 20))
                if mem_backend is None:
                    vm.spawn_mem_backend.assert_not_called()
                    expected_backend = None
                else:
                    vm.spawn_mem_backend.assert_called_once_with(mem_backend)
                    expected_backend = vm.spawn_mem_backend.return_value
                self.assertEqual(
                    vm.api.machine_config.put.call_args.kwargs["mem_backend"],
                    expected_backend,
                )
