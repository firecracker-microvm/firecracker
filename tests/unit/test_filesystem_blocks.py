# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check small DAX test filesystems with guest-sized ext4 blocks."""

import importlib.util
import shlex
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]


def run_command(command):
    """Run the filesystem helper's command and return CompletedProcess."""

    return subprocess.run(
        shlex.split(command),
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )


@unittest.skipUnless(
    all(shutil.which(tool) for tool in ("dd", "mkfs.ext4", "debugfs")),
    "Filesystem image tools are required",
)
class FilesystemBlockTests(unittest.TestCase):
    """Inspect actual ext4 images with both supported guest block sizes."""

    def setUp(self):
        """Load the filesystem helper without the integration fixtures."""

        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        utils = types.ModuleType("framework.utils")
        utils.check_output = run_command
        framework = types.ModuleType("framework")
        framework.utils = utils
        spec = importlib.util.spec_from_file_location(
            "drive_blocks_test", REPO / "tests/host_tools/drive.py"
        )
        self.drive = importlib.util.module_from_spec(spec)
        with patch.dict(
            sys.modules,
            {
                "framework": framework,
                "framework.utils": utils,
            },
        ):
            spec.loader.exec_module(self.drive)

    def test_small_filesystems_match_guest_page_size(self):
        """Create mountable DAX scratch layouts for both guest page sizes."""

        for block_size in (4096, 65536):
            with self.subTest(block_size=block_size):
                filesystem = self.drive.FilesystemFile(
                    path=str(Path(self.directory.name) / str(block_size)),
                    size=5,
                    block_size=block_size,
                )
                stats = subprocess.run(
                    ["debugfs", "-R", "stats", filesystem.path],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=30,
                )
                self.assertRegex(
                    stats.stdout, rf"Block size:\s+{block_size}\b"
                )

    def test_invalid_block_size_is_rejected_before_creation(self):
        """Reject unsupported sizes without creating an output image."""

        path = Path(self.directory.name) / "invalid"
        with self.assertRaisesRegex(ValueError, "Unsupported ext4 block size"):
            self.drive.FilesystemFile(path=str(path), block_size=1234)
        self.assertFalse(path.with_suffix(".ext4").exists())
