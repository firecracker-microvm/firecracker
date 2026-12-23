# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Helpers to back a drive with a whole host block device."""

from dataclasses import dataclass
from pathlib import Path

from tenacity import retry, stop_after_delay, wait_fixed

from framework.utils_vfio import PCI_SBDF_REGEX, vfio_nvme_hand_back

# How long the host NVMe driver and udev get to bring a block device back
NVME_PROBE_TIMEOUT_SEC = 10


@dataclass(frozen=True)
class HostBlockDevice:
    """A whole host block device, e.g. /dev/nvme1n1."""

    path: Path

    @property
    def sysfs_path(self):
        """sysfs directory of the device."""
        return Path("/sys/class/block") / self.path.name

    def size_mib(self):
        """Size of the device in MiB."""
        # sysfs counts 512-byte sectors, whatever the block size of the device
        sectors = int((self.sysfs_path / "size").read_text(encoding="ascii"))
        return sectors * 512 // 2**20

    def reads_completed(self):
        """Number of reads the device completed."""
        stat = (self.sysfs_path / "stat").read_text(encoding="ascii")
        return int(stat.split()[0])


@retry(
    wait=wait_fixed(0.1), stop=stop_after_delay(NVME_PROBE_TIMEOUT_SEC), reraise=True
)
def wait_for_block_device(device):
    """Wait until `device`, which can be a symlink like /dev/sdf, is a block device."""
    path = Path(device).resolve()
    assert path.is_block_device(), f"{device} is not a block device"
    return path


def host_block_device(device, allow_unclaimed):
    """
    The host block device `device`, which can be a symlink like /dev/sdf.

    The VFIO passthrough tests can leave an NVMe controller without the host
    driver, so that its block device is gone. Such a controller is handed back
    to the host driver and stays there. `allow_unclaimed` is as in
    `vfio_nvme_find_pci_device`.
    """
    path = Path(device).resolve()
    if path.is_block_device():
        return HostBlockDevice(path)

    if PCI_SBDF_REGEX.fullmatch(device):
        raise RuntimeError(f"{device} is a PCI address, not a block device")
    if not vfio_nvme_hand_back(device, allow_unclaimed):
        raise RuntimeError(f"{device} is not a block device")
    return HostBlockDevice(wait_for_block_device(device))
