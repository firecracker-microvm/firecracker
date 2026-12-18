# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check kernel discovery without loading privileged integration fixtures."""

import importlib.util
import os
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]


def load_artifacts(directory, arch="aarch64"):
    """Load the real catalogues against an isolated artefact directory."""

    # Keep pytest and its dependencies outside the temporary module snapshot.
    importlib.import_module("pytest")
    definitions = types.ModuleType("framework.defs")
    definitions.ARTIFACT_DIR = directory
    spec = importlib.util.spec_from_file_location(
        "kernel_artifacts_test", REPO / "tests/framework/artifacts.py"
    )
    module = importlib.util.module_from_spec(spec)
    with (
        patch.dict(
            sys.modules,
            {"framework.defs": definitions, spec.name: module},
        ),
        patch("platform.machine", return_value=arch),
    ):
        spec.loader.exec_module(module)
    return module


class KernelArtifactsTests(unittest.TestCase):
    """Check page-size coverage and architecture-specific kernel selection."""

    def setUp(self):
        """Create temporary kernel artefacts and load their catalogues."""

        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "debug").mkdir()
        for name in (
            "vmlinux-5.10.233-no-acpi",
            "vmlinux-6.1.168",
            "vmlinux-6.1.168.config",
            "vmlinux-6.1.168-64k",
            "vmlinux-6.1.168-64k.config",
            "vmlinux-6.18.1",
            "vmlinux-6.18.1-64k",
            "vmlinux-6.18.1-64k.config",
            "debug/vmlinux-6.1.168",
            "debug/vmlinux-6.1.168.debug",
            "debug/vmlinux-6.1.168-64k",
            "debug/vmlinux-6.1.168-64k.debug",
            "debug/vmlinux-6.18.1",
            "debug/vmlinux-6.18.1-64k",
            "debug/vmlinux-6.18.1-64k.debug",
        ):
            (self.root / name).touch()
        self.artifacts = load_artifacts(self.root)

    def test_aarch64_catalogues_include_both_page_sizes(self):
        """Include available 4 KiB and 64 KiB kernels in shared catalogues."""

        for catalogue in (
            self.artifacts.ALL_GUEST_KERNELS,
            self.artifacts.ACPI_GUEST_KERNELS,
            self.artifacts.GUEST_KERNELS_6_1,
            self.artifacts.GUEST_KERNELS_6_1_DEBUG,
            self.artifacts.GUEST_KERNELS_DEFAULT,
            self.artifacts.GUEST_KERNELS_DEFAULT_DEBUG,
        ):
            self.assertEqual(
                {param.values[0].page_size for param in catalogue},
                {4096, 65536},
            )
        self.assertEqual(self.artifacts.GUEST_KERNEL_DEFAULT.id, "vmlinux-6.1.168")

    def test_x86_catalogues_remain_4k(self):
        """Ignore staged ARM64 kernels when collecting tests on x86_64."""

        module = load_artifacts(self.root, arch="x86_64")
        self.assertEqual(len(module.ALL_GUEST_KERNELS), 3)
        self.assertEqual(len(module.ACPI_GUEST_KERNELS), 2)
        for catalogue in (
            module.ALL_GUEST_KERNELS,
            module.ACPI_GUEST_KERNELS,
            module.GUEST_KERNELS_6_1,
            module.GUEST_KERNELS_6_1_DEBUG,
            module.GUEST_KERNELS_DEFAULT,
            module.GUEST_KERNELS_DEFAULT_DEBUG,
        ):
            self.assertEqual({param.values[0].page_size for param in catalogue}, {4096})
        self.assertEqual(len(module.GUEST_KERNELS_DEFAULT), 1)
        self.assertIsNone(module.GUEST_KERNELS_64K[0].values[0])
        self.assertIsNone(module.GUEST_KERNELS_64K_DEBUG[0].values[0])

    def test_memory_budgets_follow_guest_page_size(self):
        """Increase 64 KiB guest RAM without changing 4 KiB budgets."""

        for param in self.artifacts.GUEST_KERNELS_DEFAULT:
            kernel = param.values[0]
            expected = 512 if kernel.page_size == 65536 else 256
            self.assertEqual(kernel.default_memory_mib, expected)
            self.assertEqual(kernel.scale_memory_mib(1024), expected * 4)

    def test_rootfs_selection_matches_block_size(self):
        """Keep 64 KiB ext4 images separate while sharing squashfs."""

        for name in (
            "amazonlinux-2023.ext4",
            "amazonlinux-2023-64k.ext4",
            "amazonlinux-2023.squashfs",
        ):
            (self.root / name).touch()
        for param in self.artifacts.GUEST_KERNELS_DEFAULT:
            kernel = param.values[0]
            suffix = "-64k" if kernel.page_size == 65536 else ""
            self.assertEqual(
                self.artifacts.rootfs_for_kernel(kernel, "rw", self.root),
                self.root / f"amazonlinux-2023{suffix}.ext4",
            )
            self.assertEqual(
                self.artifacts.rootfs_for_kernel(kernel, "ro", self.root),
                self.root / "amazonlinux-2023.squashfs",
            )
        (self.root / "amazonlinux-2023-64k.ext4").unlink()
        kernel = self.artifacts.GUEST_KERNELS_64K[0].values[0]
        self.assertIsNone(self.artifacts.rootfs_for_kernel(kernel, "rw", self.root))

    def test_explicit_page_size_filter(self):
        """Allow callers to request either page size without extra variants."""

        with patch.object(self.artifacts.platform, "machine", return_value="aarch64"):
            for page_size, expected_count in ((4096, 3), (65536, 2)):
                with self.subTest(page_size=page_size):
                    params = self.artifacts.kernel_params(
                        artifact_dir=self.root, page_size=page_size
                    )
                    self.assertEqual(len(params), expected_count)
                    self.assertEqual(
                        {param.values[0].page_size for param in params},
                        {page_size},
                    )

    def test_64k_catalogues_and_metadata(self):
        """Check normal and debug 64 KiB catalogues and kernel metadata."""

        for catalogue, debug in (
            (self.artifacts.GUEST_KERNELS_64K, False),
            (self.artifacts.GUEST_KERNELS_64K_DEBUG, True),
        ):
            self.assertEqual(len(catalogue), 2)
            self.assertEqual(
                {param.values[0].version for param in catalogue},
                {"6.1.168", "6.18.1"},
            )
            for param in catalogue:
                kernel = param.values[0]
                with self.subTest(version=kernel.version, debug=debug):
                    self.assertEqual(kernel.page_size, 65536)
                    self.assertEqual(kernel.debug, debug)
                    self.assertTrue(kernel.acpi)
                    self.assertEqual(kernel.efi_image, kernel.vmlinux)
                    self.assertEqual(kernel.pytest_id, f"vmlinux-{kernel.version}-64k")
                    major_minor = ".".join(kernel.version.split(".")[:2])
                    self.assertEqual(kernel.metric_id, f"linux-{major_minor}-64k")

    def test_filename_validation(self):
        """Accept supported kernel names and reject malformed variants."""

        parse = self.artifacts.parse_vmlinux_name
        self.assertEqual(parse("vmlinux-6.1.168"), ("6.1.168", True, 4096))
        self.assertEqual(parse("vmlinux-5.10.233-no-acpi"), ("5.10.233", False, 4096))
        for name in (
            "vmlinux-6.1.168-16k",
            "vmlinux-6.1.168-no-acpi-64k",
            "vmlinux-6.1.168-64k.config",
            "../vmlinux-6.1.168-64k",
        ):
            with self.subTest(name=name):
                self.assertIsNone(parse(name))

    def test_unsupported_versions_still_fail(self):
        """Reject unsupported versions of 64 KiB guest kernels."""

        for name in ("vmlinux-6.1-64k", "vmlinux-6.2.1-64k"):
            path = self.root / name
            path.touch()
            with self.subTest(name=name), self.assertRaises(ValueError):
                list(self.artifacts.kernels(name, self.root, page_size=65536))
            path.unlink()

    def test_64k_rejected_on_x86(self):
        """Check x86 rejection using the loaded module's architecture lookup."""

        # The isolated loader may retain a different "platform" module object.
        with patch.object(self.artifacts.platform, "machine", return_value="x86_64"):
            with self.assertRaisesRegex(ValueError, "aarch64"):
                self.artifacts.GuestKernel.from_vmlinux(
                    self.root / "vmlinux-6.1.168-64k"
                )

    def test_legacy_artifacts_need_no_64k_image(self):
        """Load legacy artefacts without requiring 64 KiB kernel images."""

        for path in self.root.rglob("*-64k*"):
            path.unlink()
        module = load_artifacts(self.root)
        self.assertEqual(len(module.ALL_GUEST_KERNELS), 3)
        self.assertEqual(len(module.GUEST_KERNELS_DEFAULT), 1)
        self.assertEqual(len(module.GUEST_KERNELS_DEFAULT_DEBUG), 1)
        self.assertIsNone(module.GUEST_KERNELS_64K[0].values[0])
        self.assertIsNone(module.GUEST_KERNELS_64K_DEBUG[0].values[0])

    def test_default_catalogues(self):
        """Check the default catalogues and supported kernel metadata."""

        self.assertEqual(len(self.artifacts.ALL_GUEST_KERNELS), 5)
        self.assertEqual(len(self.artifacts.ACPI_GUEST_KERNELS), 4)
        self.assertEqual(len(self.artifacts.GUEST_KERNELS_5_10), 1)
        for catalogue, debug in (
            (self.artifacts.GUEST_KERNELS_6_1, False),
            (self.artifacts.GUEST_KERNELS_6_1_DEBUG, True),
            (self.artifacts.GUEST_KERNELS_DEFAULT, False),
            (self.artifacts.GUEST_KERNELS_DEFAULT_DEBUG, True),
        ):
            self.assertEqual(len(catalogue), 2)
            for param in catalogue:
                kernel = param.values[0]
                self.assertEqual(kernel.version, "6.1.168")
                self.assertEqual(kernel.debug, debug)
                self.assertTrue(kernel.acpi)
                self.assertEqual(kernel.efi_image, kernel.vmlinux)
                suffix = "-64k" if kernel.page_size == 65536 else ""
                self.assertEqual(kernel.pytest_id, f"vmlinux-{kernel.version}{suffix}")
                major_minor = ".".join(kernel.version.split(".")[:2])
                self.assertEqual(kernel.metric_id, f"linux-{major_minor}{suffix}")
        self.assertEqual(self.artifacts.GUEST_KERNEL_DEFAULT.id, "vmlinux-6.1.168")

    def test_default_release_does_not_expand_to_other_patch_versions(self):
        """Keep default-release tests on one release with both page sizes."""

        for name in ("vmlinux-6.1.169", "vmlinux-6.1.169-64k"):
            (self.root / name).touch()
        module = load_artifacts(self.root)
        self.assertEqual(len(module.GUEST_KERNELS_6_1), 4)
        self.assertEqual(
            [param.id for param in module.GUEST_KERNELS_DEFAULT],
            ["vmlinux-6.1.168", "vmlinux-6.1.168-64k"],
        )

    def test_missing_kernels_preserve_failure_parameters(self):
        """Keep a visible missing-kernel case instead of collecting no tests."""

        with tempfile.TemporaryDirectory() as directory:
            module = load_artifacts(Path(directory))
        for catalogue in (
            module.ALL_GUEST_KERNELS,
            module.ACPI_GUEST_KERNELS,
            module.GUEST_KERNELS_DEFAULT,
            module.GUEST_KERNELS_DEFAULT_DEBUG,
        ):
            self.assertEqual(len(catalogue), 1)
            self.assertIsNone(catalogue[0].values[0])
            self.assertEqual(catalogue[0].id, "no-kernel-found")

    def test_pytest_collects_both_page_sizes(self):
        """Collect defaults, module pins and function pins through real pytest."""

        with tempfile.TemporaryDirectory() as directory:
            test_path = Path(directory) / "test_selection.py"
            test_path.write_text(textwrap.dedent(f'''\
                    import pytest
                    from pathlib import Path
                    from test_kernel_artifacts import load_artifacts

                    artifacts = load_artifacts(Path({str(self.root)!r}))

                    @pytest.fixture(params=artifacts.ALL_GUEST_KERNELS)
                    def guest_kernel(request):
                        """Return the selected guest kernel."""

                        return request.param

                    def test_unpinned(guest_kernel):
                        """Use the shared default fixture catalogue."""

                        assert guest_kernel is not None

                    class TestModuleSelection:
                        """Use the same pytestmark syntax as test modules."""

                        pytestmark = artifacts.pin_guest_kernel(
                            artifacts.ACPI_GUEST_KERNELS
                        )

                        def test_acpi(self, guest_kernel):
                            """Use both page sizes with ACPI."""

                            assert guest_kernel.acpi

                    @artifacts.pin_guest_kernel(artifacts.GUEST_KERNELS_DEFAULT)
                    def test_default_release(guest_kernel):
                        """Use both page sizes of the default release."""

                        assert guest_kernel.version == "6.1.168"
                    '''))
            module_path = Path(directory) / "test_module_selection.py"
            module_path.write_text(textwrap.dedent('''\
                    from test_selection import artifacts, guest_kernel

                    pytestmark = artifacts.pin_guest_kernel(
                        artifacts.GUEST_KERNELS_DEFAULT_DEBUG
                    )

                    def test_debug_default(guest_kernel):
                        """Use both debug page sizes via a module marker."""

                        assert guest_kernel.debug
                    '''))
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-c",
                    os.devnull,
                    "--confcutdir",
                    directory,
                    "--collect-only",
                    "-q",
                    str(test_path),
                    str(module_path),
                ],
                cwd=directory,
                env={
                    **os.environ,
                    "PYTHONPATH": str(Path(__file__).resolve().parent),
                    "PYTEST_ADDOPTS": "",
                    "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                },
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        node_ids = [line for line in result.stdout.splitlines() if "::test_" in line]
        self.assertEqual(len(node_ids), 13, result.stdout)
        self.assertEqual(sum("64k" in node_id for node_id in node_ids), 6)
        for test_name, count in (
            ("test_unpinned[", 5),
            ("test_acpi[", 4),
            ("test_default_release[", 2),
            ("test_debug_default[", 2),
        ):
            self.assertEqual(sum(test_name in node_id for node_id in node_ids), count)

    def test_unsupported_versions_fail(self):
        """Reject unsupported versions and no-ACPI kernel combinations."""

        for name in ("vmlinux-6.1", "vmlinux-6.2.1", "vmlinux-6.1.168-no-acpi"):
            path = self.root / name
            path.touch()
            with self.subTest(name=name), self.assertRaises(ValueError):
                list(self.artifacts.kernels(name, self.root))
            path.unlink()
