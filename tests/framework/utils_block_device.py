# Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Helpers to back a drive with a whole host block device."""

import contextlib
from dataclasses import dataclass
from pathlib import Path

from tenacity import retry, stop_after_delay, wait_fixed

from framework.utils_vfio import (
    NVME_NAMESPACE_REGEX,
    vfio_nvme_driver_name,
    vfio_nvme_find_pci_device,
    vfio_nvme_rebind,
    vfio_nvme_unbind,
)

# How long the host NVMe driver gets to bring up a namespace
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
        sectors = int((self.sysfs_path / "size").read_text(encoding="ascii"))
        return sectors * 512 // 2**20

    def reads_completed(self):
        """Number of reads the device completed."""
        stat = (self.sysfs_path / "stat").read_text(encoding="ascii")
        return int(stat.split()[0])


@retry(
    wait=wait_fixed(0.1), stop=stop_after_delay(NVME_PROBE_TIMEOUT_SEC), reraise=True
)
def nvme_wait_for_namespace(pci_device_path):
    """Block device of the only namespace of the NVMe controller at `pci_device_path`."""
    paths = [
        Path("/dev") / namespace_path.name
        for namespace_path in pci_device_path.glob("nvme/*/*")
        if NVME_NAMESPACE_REGEX.fullmatch(namespace_path.name)
    ]
    paths = [path for path in paths if path.is_block_device()]
    assert len(paths) == 1, f"Block devices of {pci_device_path.name}: {paths}"
    return paths[0]


@contextlib.contextmanager
def host_block_device(device, allow_unclaimed):
    """
    The host block device `device`, which can be a symlink like /dev/sdf.

    The VFIO passthrough tests can leave an NVMe controller without the host
    driver, so that its block device is gone. If `allow_unclaimed` is set, lend
    the only such controller to the host driver meanwhile.
    """
    path = Path(device).resolve()
    if path.is_block_device():
        yield HostBlockDevice(path)
        return

    pci_device_path = vfio_nvme_find_pci_device(device, allow_unclaimed)
    # A controller on the host driver has all its block devices, so `device`
    # names none of them, and the host may be using the ones it has
    if vfio_nvme_driver_name(pci_device_path) not in (None, "vfio-pci"):
        raise RuntimeError(f"{device} is not a block device")
    try:
        vfio_nvme_rebind(pci_device_path, "")
        yield HostBlockDevice(nvme_wait_for_namespace(pci_device_path))
    finally:
        # Leave it as the VFIO passthrough tests do: no driver, and
        # `driver_override` keeps the host driver from claiming it
        vfio_nvme_rebind(pci_device_path, "vfio-pci")
        vfio_nvme_unbind(pci_device_path)
