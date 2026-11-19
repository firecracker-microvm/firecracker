# Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Define classes for interacting with CI artifacts"""

import platform
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest

from framework.defs import ARTIFACT_DIR, FC_WORKSPACE_DIR
from framework.utils_cpu_templates import get_supported_cpu_templates


@dataclass(frozen=True)
class GuestKernel:
    """Logical guest kernel variant and its concrete boot artifacts."""

    version: str
    acpi: bool
    vmlinux: Path
    efi_image: Path | None = None
    debug: bool = False
    bzimage: Path | None = None
    page_size: int = 4096

    def scale_memory_mib(self, memory_mib: int) -> int:
        """Return a test memory budget allowing for the guest page size."""

        return memory_mib * (2 if self.page_size == 65536 else 1)

    @property
    def default_memory_mib(self) -> int:
        """Return the default guest RAM budget in MiB."""

        return self.scale_memory_mib(256)

    @classmethod
    def from_vmlinux(cls, vmlinux: Path):
        """Build a logical guest kernel from a Firecracker `vmlinux-*` artifact."""
        vmlinux = Path(vmlinux)
        parsed = parse_vmlinux_name(vmlinux.name)
        if parsed is None:
            raise ValueError(f"Unsupported guest kernel artifact: {vmlinux}")
        version, acpi, page_size = parsed

        debug = vmlinux.parent.name == "debug"

        bzimage = None
        arch = platform.machine()
        if arch == "aarch64":
            # aarch64 uses Image format, which can boot both directly and via EFI
            efi_image = vmlinux
        elif arch == "x86_64":
            if page_size != 4096:
                raise ValueError("64 KiB guest kernels require aarch64")
            # bzImage direct boot also supports the legacy no-ACPI variant.
            path = vmlinux.with_name(vmlinux.name.replace("vmlinux-", "bzImage-", 1))
            bzimage = path if path.exists() else None
            # Keep EFI eligibility separate from the image format.
            efi_image = bzimage if acpi else None
        else:
            raise ValueError(f"Unsupported host architecture: {arch}")

        return cls(
            version=version,
            acpi=acpi,
            vmlinux=vmlinux,
            efi_image=efi_image,
            debug=debug,
            bzimage=bzimage,
            page_size=page_size,
        )

    @property
    def pytest_id(self):
        """Stable pytest id matching the canonical Firecracker kernel artifact."""
        return self.vmlinux.name

    @property
    def metric_id(self):
        """Kernel dimension value independent of the backend boot image.

        Deliberately ``linux-<major>.<minor>`` (the patch version is dropped) so
        the CloudWatch ``guest_kernel`` dimension stays stable across guest
        kernel patch bumps. This also preserves the historical behavior of
        reporting ACPI and no-ACPI variants under the same dimension.
        Additional 64 KiB variants carry a ``-64k`` suffix.

        >>> GuestKernel("5.10.233", False, Path("vmlinux-5.10.233-no-acpi")).metric_id
        'linux-5.10'
        """
        major_minor = ".".join(self.version.split(".")[:2])
        suffix = "-64k" if self.page_size == 65536 else ""
        return f"linux-{major_minor}{suffix}"


# Guest kernel `<major>.<minor>` versions the suite supports.
SUPPORTED_KERNEL_VERSIONS = {"5.10", "6.1", "6.18"}
# Versions for which we also test the non-ACPI (MPTable) variant.
# Booting with MPTable is deprecated, so we only build a 5.10 no-ACPI kernel to
# keep covering it. TODO: remove this once we drop support for MPTable.
NO_ACPI_KERNEL_VERSIONS = {"5.10"}


# vmlinux-<major>.<minor>[.<patch>][-no-acpi|-64k]. The single place the artifact
# name format is parsed.
_VMLINUX_NAME_RE = re.compile(r"vmlinux-(\d+\.\d+(?:\.\d+)?)(-no-acpi|-64k)?")


def parse_vmlinux_name(name: str) -> tuple[str, bool, int] | None:
    """Parse a ``vmlinux-*`` artifact filename.

    Returns ``(version, acpi, page_size)`` with the page size in bytes.
    ``acpi`` is ``False`` for a ``-no-acpi`` artifact,
    or ``None`` if `name` is not a recognised ``vmlinux-<version>`` artifact.

    >>> parse_vmlinux_name("vmlinux-6.1.168")
    ('6.1.168', True, 4096)
    >>> parse_vmlinux_name("vmlinux-5.10.233-no-acpi")
    ('5.10.233', False, 4096)
    >>> parse_vmlinux_name("vmlinux-6.1.168-64k")
    ('6.1.168', True, 65536)
    >>> parse_vmlinux_name("bzImage-6.1.168") is None
    True
    """
    match = _VMLINUX_NAME_RE.fullmatch(name)
    if match is None:
        return None
    flavour = match.group(2)
    return match.group(1), flavour != "-no-acpi", (65536 if flavour == "-64k" else 4096)


def kernels(
    glob, artifact_dir: Path = ARTIFACT_DIR, *, page_size: int | None = None
) -> Iterator:
    """Yield artifact paths for guest kernels the suite supports.

    Supported means: a parseable ``vmlinux-<version>`` artifact, with a patch
    version, whose ``<major>.<minor>`` is in `SUPPORTED_KERNEL_VERSIONS` (and,
    for ``-no-acpi`` artifacts, in `NO_ACPI_KERNEL_VERSIONS`).
    Select both page sizes on AArch64 and only 4 KiB elsewhere by default.
    Pass `page_size` to restrict selection to one page size in bytes.
    """

    for kernel in sorted(artifact_dir.glob(glob)):
        parsed = parse_vmlinux_name(kernel.name)
        if parsed is None:
            if kernel.suffix in {".config", ".debug"}:
                continue
            raise ValueError(f"Unsupported guest kernel artifact: {kernel}")
        version, acpi, kernel_page_size = parsed
        # Require a patch version (e.g. 6.1.168, not 6.1).
        if len(version.split(".")) != 3:
            raise ValueError(
                f"Guest kernel artifact must include a patch version: {kernel}"
            )
        major_minor = ".".join(version.split(".")[:2])
        if major_minor not in SUPPORTED_KERNEL_VERSIONS:
            raise ValueError(f"Unsupported guest kernel version {version}: {kernel}")
        if not acpi and major_minor not in NO_ACPI_KERNEL_VERSIONS:
            raise ValueError(
                f"Unsupported non-ACPI guest kernel version {version}: {kernel}"
            )
        if kernel_page_size == 65536 and platform.machine() != "aarch64":
            continue
        if page_size is not None and kernel_page_size != page_size:
            continue
        yield kernel


def disks(glob) -> list:
    """Return supported rootfs"""
    return sorted(ARTIFACT_DIR.glob(glob))


def get_snapshot_dirs(*, all_artifacts=False):
    """Select snapshot directories, filtering for destination CPU support by default."""
    snapshot_root_dir = FC_WORKSPACE_DIR / "snapshot_artifacts"
    patterns = ["*_guest_snapshot"]
    if not all_artifacts:
        patterns = [
            f"*_{template}_guest_snapshot"
            for template in ["None", *get_supported_cpu_templates()]
        ]

    params = []
    for pattern in patterns:
        for snapshot_dir in sorted(snapshot_root_dir.rglob(pattern)):
            assert snapshot_dir.is_dir()
            params.append(pytest.param(snapshot_dir, id=snapshot_dir.name))
    return params

def rootfs_for_kernel(kernel, mode, artifact_dir=ARTIFACT_DIR):
    """Return a matching rootfs Path, or None when no image is available."""

    if mode not in {"ro", "rw"}:
        raise ValueError(f"Unsupported rootfs mode: {mode!r}")
    distro = "ubuntu" if kernel.version.startswith("5.10.") else "amazonlinux"
    suffix = "squashfs" if mode == "ro" else "ext4"
    large_blocks = mode == "rw" and kernel.page_size == 65536
    candidates = (
        path
        for path in sorted(artifact_dir.glob(f"{distro}*.{suffix}"))
        if path.stem.endswith("-64k") == large_blocks
    )
    return next(candidates, None)


def kernel_params(
    glob="vmlinux-*", select=kernels, artifact_dir=ARTIFACT_DIR, *, page_size=None
) -> list:
    """Return supported kernels or a single None if no kernels are found"""

    return [
        pytest.param(kernel, id=kernel.pytest_id)
        for kernel in (
            GuestKernel.from_vmlinux(path)
            for path in select(glob, artifact_dir, page_size=page_size)
        )
    ] or [pytest.param(None, id="no-kernel-found")]


# Catalogues of guest kernel artifacts. Each entry is a `pytest.param` so test
# ids carry the kernel filename (e.g. "vmlinux-6.1.123") rather than "kernel0".
ALL_GUEST_KERNELS = list(kernel_params("vmlinux-*"))
ACPI_GUEST_KERNELS = [p for p in kernel_params("vmlinux-*") if "no-acpi" not in p.id]
GUEST_KERNELS_5_10 = list(kernel_params("vmlinux-5.10.*"))
GUEST_KERNELS_6_1 = list(kernel_params("vmlinux-6.1.*"))
GUEST_KERNELS_6_1_DEBUG = list(
    kernel_params("vmlinux-6.1.*", artifact_dir=ARTIFACT_DIR / "debug")
)
# ARM64-only catalogues for tests that specifically require 64 KiB pages.
GUEST_KERNELS_64K = kernel_params(page_size=65536)
GUEST_KERNELS_64K_DEBUG = kernel_params(
    artifact_dir=ARTIFACT_DIR / "debug", page_size=65536
)


def _default_kernel_variants(catalogue):
    """Return parameters for every page size of the first kernel release."""

    kernel = catalogue[0].values[0]
    if kernel is None:
        return catalogue
    return [param for param in catalogue if param.values[0].version == kernel.version]


# Tests restricted to the default release still exercise both page sizes.
GUEST_KERNELS_DEFAULT = _default_kernel_variants(GUEST_KERNELS_6_1)
GUEST_KERNELS_DEFAULT_DEBUG = _default_kernel_variants(GUEST_KERNELS_6_1_DEBUG)
# Retain single-kernel selections for callers that explicitly need one image.
GUEST_KERNEL_DEFAULT = GUEST_KERNELS_DEFAULT[0]
GUEST_KERNEL_DEFAULT_DEBUG = GUEST_KERNELS_DEFAULT_DEBUG[0]


def pin_guest_kernel(kernels_or_param):
    """Convenience marker for pinning the `guest_kernel` dim.

    The default `guest_kernel` fixture parametrizes over ALL_GUEST_KERNELS;
    use this helper to restrict the kernel release or page sizes.

    Usage at module level:
        pytestmark = pin_guest_kernel(ACPI_GUEST_KERNELS)

    Usage at test level:
        @pin_guest_kernel(GUEST_KERNELS_DEFAULT)
        def test_foo(uvm): ...

    Accepts a kernel catalogue (e.g. ACPI_GUEST_KERNELS) or a single
    `pytest.param`.
    """

    # Wrap a single pytest.param into a list. A bare ParameterSet passed to
    # `parametrize` would be treated as a sequence of args and produce broken
    # parameterizations.
    if not isinstance(kernels_or_param, list):
        kernels_or_param = [kernels_or_param]
    return pytest.mark.parametrize("guest_kernel", kernels_or_param, indirect=True)


def pin_rootfs_mode(mode):
    """Convenience marker for pinning the `rootfs_mode` dim ("ro" | "rw")."""
    return pytest.mark.parametrize("rootfs_mode", [mode], indirect=True)


def pin_pci(enabled):
    """Convenience marker for pinning the `pci_enabled` dim to a single value."""
    return pytest.mark.parametrize("pci_enabled", [enabled], indirect=True)


def pin_hotplug_ports(count):
    """Convenience marker for reserving PCIe root ports for hot-plug."""
    return pytest.mark.parametrize("pcie_hotplug_ports", [count], indirect=True)
