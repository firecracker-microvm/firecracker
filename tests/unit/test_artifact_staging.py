# Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise rootfs SSH-key injection with real filesystem image tools."""

import gzip
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REQUIRED_TOOLS = (
    "bash",
    "debugfs",
    "gunzip",
    "mkfs.ext4",
    "mksquashfs",
    "ssh-keygen",
    "unsquashfs",
)


@unittest.skipUnless(
    all(shutil.which(tool) for tool in REQUIRED_TOOLS),
    "Filesystem image tools and OpenSSH are required",
)
class ArtifactStagingTests(unittest.TestCase):
    """Check staged rootfs images against their corresponding SSH keys."""

    def setUp(self):
        """Create temporary source and artefact directories; return None."""

        directory = tempfile.TemporaryDirectory(prefix="fc-artifact-staging-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "source"
        ssh_dir = self.source / "root/.ssh"
        ssh_dir.mkdir(parents=True)
        (ssh_dir / "authorized_keys").write_text("original-image-key\n")
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        self.image = self.artifacts / "amazonlinux-2023.squashfs"
        self.create_image()

    def run_command(self, *command):
        """Run command arguments and return CompletedProcess[str]."""

        result = subprocess.run(
            command, capture_output=True, text=True, check=False, timeout=30
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def create_image(self):
        """Pack self.source into self.image; return None."""

        self.run_command(
            "mksquashfs",
            str(self.source),
            str(self.image),
            "-noappend",
            "-processors",
            "1",
            "-quiet",
        )

    def stage(self):
        """Stage self.artifacts with a debug fixture; return None."""

        # Supply "gunzip" input even before empty-input handling is fixed.
        (self.artifacts / "test.debug").unlink(missing_ok=True)
        (self.artifacts / "test.debug.gz").write_bytes(gzip.compress(b"debug"))
        self.run_command(
            "bash",
            str(REPO / "tools/setup-ci-artifacts.sh"),
            str(self.artifacts),
        )

    def check_image_keys(self):
        """Assert both rootfs images match their private key; return None."""

        key = self.run_command(
            "ssh-keygen",
            "-y",
            "-P",
            "",
            "-f",
            str(self.image.with_suffix(".id_rsa")),
        ).stdout.split()[:2]
        squashfs_key = self.run_command(
            "unsquashfs", "-cat", str(self.image), "root/.ssh/authorized_keys"
        ).stdout.split()[:2]
        ext4_key = self.run_command(
            "debugfs",
            "-R",
            "cat /root/.ssh/authorized_keys",
            str(self.image.with_suffix(".ext4")),
        ).stdout.split()[:2]
        self.assertEqual(squashfs_key, key)
        self.assertEqual(ext4_key, key)

    def test_fresh_staging_injects_matching_keys(self):
        """Check SSH-key injection in both image formats; return None."""

        self.stage()
        self.check_image_keys()

    def test_replaced_rootfs_is_rekeyed(self):
        """Rekey a downloaded image and refresh its ext4 copy; return None."""

        self.stage()
        (self.source / "marker").write_text("replacement rootfs\n")
        self.image.unlink()
        self.create_image()
        self.stage()
        self.check_image_keys()
        marker = self.run_command(
            "debugfs",
            "-R",
            "cat /marker",
            str(self.image.with_suffix(".ext4")),
        ).stdout
        self.assertEqual(marker, "replacement rootfs\n")

    def test_existing_image_key_is_preserved(self):
        """Use the image key when the shared key differs; return None."""

        self.stage()
        original_key = self.image.with_suffix(".id_rsa").read_bytes()
        (self.artifacts / "id_rsa").unlink()
        (self.artifacts / "id_rsa.pub").unlink()
        shutil.copyfile(str(self.image) + ".orig", self.image)
        self.stage()
        self.assertTrue(
            self.image.with_suffix(".id_rsa").read_bytes() == original_key,
            "The per-image SSH key changed",
        )
        self.check_image_keys()

    def test_repeated_staging_without_debuginfo(self):
        """Allow staging twice without compressed debug files; return None."""

        self.stage()
        for _ in range(2):
            self.run_command(
                "bash",
                str(REPO / "tools/setup-ci-artifacts.sh"),
                str(self.artifacts),
            )
            self.check_image_keys()

    def test_invalid_image_key_preserves_rootfs(self):
        """Preserve the rootfs when its key is invalid; return None."""

        original_image = self.image.read_bytes()
        self.image.with_suffix(".id_rsa").write_text("invalid test key\n")
        self.image.with_suffix(".id_rsa").chmod(0o600)
        result = subprocess.run(
            [
                "bash",
                str(REPO / "tools/setup-ci-artifacts.sh"),
                str(self.artifacts),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Load key", result.stderr)
        self.assertTrue(self.image.read_bytes() == original_image)
        self.assertFalse(self.image.with_suffix(".ext4").exists())

    def test_64k_staging_preserves_both_block_sizes_and_keys(self):
        """Stage separate writable images for both guest page sizes."""

        (self.artifacts / "vmlinux-6.1.188-64k").touch()
        self.stage()
        self.check_image_keys()
        for suffix, block_size in (("", 4096), ("-64k", 65536)):
            image = self.artifacts / f"amazonlinux-2023{suffix}.ext4"
            stats = self.run_command("debugfs", "-R", "stats", str(image))
            self.assertRegex(stats.stdout, rf"Block size:\s+{block_size}\b")
            key = self.run_command(
                "debugfs", "-R", "cat /root/.ssh/authorized_keys", str(image)
            ).stdout.split()[:2]
            private_key = image.with_suffix(".id_rsa")
            public_key = self.run_command(
                "ssh-keygen", "-y", "-P", "", "-f", str(private_key)
            ).stdout.split()[:2]
            self.assertEqual(key, public_key)
