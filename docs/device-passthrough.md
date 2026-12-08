# Device Passthrough [Developer Preview]

> [!WARNING]
>
> This feature is currently in
> [Developer Preview](RELEASE_POLICY.md#developer-preview-features). It may have
> limitations, and its API or behavior may change in future releases.

> [!NOTE]
>
> Device passthrough is only available with `KVM` backend. `Nitro Sandboxes`
> backend is not supported.

Device passthrough is a mechanism which gives a VM direct access to some
physical device. Currently it is implemented using Linux VFIO framework.

## What is VFIO

VFIO (Virtual Function I/O) is a Linux kernel framework that allows userspace
programs to directly access physical devices in a secure, IOMMU-protected
environment. Firecracker uses VFIO to pass through PCI devices from the host
into the guest, giving the guest near-native performance access to physical
hardware such as GPUs, network adapters, NVMe drives etc.

## Prerequisites

VFIO passthrough requires:

- Firecracker must be started with the `--enable-pci` flag since VFIO devices
  are PCI devices.
- An IOMMU (Intel VT-d, AMD-Vi, or ARM SMMU) must be enabled on the host.
- The host must have the `vfio` and `vfio-pci` kernel modules loaded.
- The target PCI device must be unbound from its native kernel driver and bound
  to the `vfio-pci` driver.
- All devices in the same IOMMU group must be bound to `vfio-pci`.
- The host kernel must provide the legacy VFIO container interface
  (`/dev/vfio/vfio`, the `CONFIG_VFIO_CONTAINER` kernel config). The `iommufd`
  based VFIO device cdev interface is not supported.
- The Firecracker process must have read/write access to `/dev/vfio/vfio` and
  `/dev/vfio/<iommu group>`, and be able to read the
  `/sys/bus/pci/devices/<sbdf>/iommu_group` link.
- The `RLIMIT_MEMLOCK` of the Firecracker process must be at least the guest
  memory size, unless the process has `CAP_IPC_LOCK`. Otherwise attaching the
  device fails with `Out of memory (os error 12)` and the host kernel logs
  `RLIMIT_MEMLOCK exceeded`.

## How to bind device to `vfio-pci` driver

To bind a device (e.g. `0000:01:02.3`) to `vfio-pci`:

```bash
# Unbind from current driver
echo "0000:01:02.3" > /sys/bus/pci/devices/0000:01:02.3/driver/unbind
# Bind to vfio-pci
echo "vfio-pci" > /sys/bus/pci/devices/0000:01:02.3/driver_override
echo "0000:01:02.3" > /sys/bus/pci/drivers/vfio-pci/bind
```

## Configuration

Firecracker exposes the following configuration options for VFIO devices:

- `id` - unique string identifier for the device
- `sbdf` - host PCI device identifier, accepted in 2 forms:
  - full SBDF: `0000:01:02.3`
  - short BDF: `01:02.3`

The guest does not see the host SBDF. The device gets a new address on the guest
PCI topology (e.g. `0000:00:01.0`).

### Config file

```json
"device-passthrough": [
    {
      "id": "device0",
      "sbdf": "0000:01:02.3"
    }
]
```

### API

#### Add device

The same `PUT /device-passthrough/{id}` endpoint works both before and after
boot. Devices added before boot are placed on the PCI root bus. Devices added
after boot are hot-plugged behind a free PCIe root port, which requires
`pcie_hotplug_ports` to be set in the machine configuration (see
[Device Hotplugging](device-hotplug.md)).

```console
curl --unix-socket $socket_location -i \
    -X PUT 'http://localhost/device-passthrough/device0' \
    -H 'Accept: application/json' \
    -H 'Content-Type: application/json' \
    -d "{
         \"id\": \"device0\",
         \"sbdf\": \"0000:01:02.3\"
    }"
```

#### Remove device

A VFIO device can be removed at runtime via `DELETE /device-passthrough/{id}`:

```console
curl --unix-socket $socket_location -i \
    -X DELETE 'http://localhost/device-passthrough/device0'
```

Hot-unplug is only valid after the microVM has booted and only for devices
behind PCIe root ports, i.e. devices hot-plugged after boot. As with virtio
devices, the removal is graceful by default and the optional `force` flag
removes the device immediately (see
[Hot-unplugging a device](device-hotplug.md#hot-unplugging-a-device)). Once
removed, the device is detached from the guest PCI bus and its interrupts and
BAR mappings are released. Guest memory DMA mappings and pinning are only
released when the last passthrough device is removed (see
[Performance considerations](#performance-considerations)).

## Booting from a VFIO device

A passthrough block device (e.g. an NVMe SSD bound to `vfio-pci`) can serve as
the guest's root filesystem instead of a virtio-block drive. Firecracker does
not auto-detect this; you must point the guest kernel at the right device via
the boot arguments.

1. Configure the VFIO device as usual (see [Configuration](#configuration)) and
   make sure no `is_root_device: true` virtio drive is configured.

1. In the boot source, set `boot_args` so that `root=` names the block device
   the guest kernel will see for the passthrough device. For an NVMe namespace
   that will appear as `/dev/nvme0n1`:

   ```json
   "boot-source": {
       "kernel_image_path": "/path/to/vmlinux",
       "boot_args": "console=ttyS0 reboot=k panic=1 root=/dev/nvme0n1 rw"
   }
   ```

   Unlike for virtio root drives, Firecracker does not append `ro`/`rw` for
   passthrough devices. Without `rw` the guest kernel mounts the root filesystem
   read-only.

   Use `root=/dev/nvme0n1p1` (or similar) if the rootfs lives on a partition,
   and adjust the device name for non-NVMe devices (`/dev/sda`, etc.).

Notes:

- The guest kernel must include the driver for the passthrough device (e.g.
  `CONFIG_BLK_DEV_NVME=y`) and any filesystem it uses, either built-in or
  available as an initrd-loadable module.
- If the device is hot-plugged after boot it cannot be the root device — the
  kernel has already mounted root by then. Use cold-boot configuration for the
  root device.
- On guest kernels where the NVMe driver probes controllers asynchronously (e.g.
  6.6 and later), the guest device names of multiple passthrough NVMe devices
  (e.g. `nvme0n1`, `nvme1n1`) follow the probe completion order rather than the
  PCI order and can change across boots. Use `root=PARTUUID=<uuid>` on a
  partitioned disk to select the root device unambiguously without an initrd.

## Using with the jailer

The jailer does not set up anything VFIO specific. In addition to the
[prerequisites](#prerequisites), the following must be done by the user before
starting the jailer (see [End-to-end example](#end-to-end-example)):

- `/dev/vfio/vfio` and `/dev/vfio/<iommu group>` device nodes must be created
  inside the chroot and be accessible by the jailed `uid`/`gid`.
- A `/sys/bus/pci/devices/<sbdf>/iommu_group` symlink must be created inside the
  chroot. Firecracker only reads the link and uses the basename of its target as
  the IOMMU group number, so the target does not need to exist.
- `RLIMIT_MEMLOCK` cannot be set with `--resource-limit`. The limit is inherited
  from the process starting the jailer, so it must be raised there (e.g. with
  `prlimit --memlock=<bytes> jailer ...`).

## End-to-end example

Pass the NVMe drive `0000:01:02.3` through to a jailed microVM with 1 GiB of
memory and boot from it:

```bash
SBDF=0000:01:02.3
ID=vm0
JAIL_UID=123
CHROOT=/srv/jailer/firecracker/$ID/root

# Bind the device to vfio-pci
modprobe vfio-pci
echo $SBDF > /sys/bus/pci/devices/$SBDF/driver/unbind
echo vfio-pci > /sys/bus/pci/devices/$SBDF/driver_override
echo $SBDF > /sys/bus/pci/drivers/vfio-pci/bind
GROUP=$(basename $(readlink /sys/bus/pci/devices/$SBDF/iommu_group))

# Expose VFIO inside the chroot
mkdir -p $CHROOT/dev/vfio $CHROOT/sys/bus/pci/devices/$SBDF
cp -a /dev/vfio/vfio /dev/vfio/$GROUP $CHROOT/dev/vfio/
ln -s /sys/kernel/iommu_groups/$GROUP \
    $CHROOT/sys/bus/pci/devices/$SBDF/iommu_group
chown -hR $JAIL_UID:$JAIL_UID $CHROOT/dev/vfio \
    $CHROOT/sys/bus/pci/devices/$SBDF/iommu_group
cp vmlinux vm_config.json $CHROOT/

# RLIMIT_MEMLOCK must cover the whole guest memory
prlimit --memlock=$((1 << 30)) \
    jailer --id $ID --uid $JAIL_UID --gid $JAIL_UID \
    --exec-file /usr/bin/firecracker --chroot-base-dir /srv/jailer \
    -- --enable-pci --config-file vm_config.json
```

With `vm_config.json`:

```json
{
  "boot-source": {
    "kernel_image_path": "vmlinux",
    "boot_args": "console=ttyS0 reboot=k panic=1 root=/dev/nvme0n1 rw"
  },
  "drives": [],
  "machine-config": {
    "vcpu_count": 2,
    "mem_size_mib": 1024
  },
  "device-passthrough": [
    {
      "id": "nvme0",
      "sbdf": "0000:01:02.3"
    }
  ]
}
```

## Security

- **IOMMU is mandatory.** Without an IOMMU, a passthrough device could DMA to
  arbitrary host memory.
- **IOMMU groups.** All devices in the same IOMMU group must be assigned to the
  same VM. Splitting a group across VMs would break DMA isolation. Linux already
  enforces this behaviour.
- **Interrupt remapping is mandatory.** Interrupt remapping must be enabled on
  the host and `vfio_iommu_type1.allow_unsafe_interrupts` must stay disabled.
  Otherwise the device can inject arbitrary interrupts into the host.
- **Device reset.** Firecracker resets the device when it is attached and
  removed, but only if the device supports reset (`VFIO_DEVICE_FLAGS_RESET`).
  Devices without reset support can leak runtime state between VMs.
- **Persistent device state.** A reset does not clear persistent state such as
  storage contents, firmware or NVRAM. Treat any device that was assigned to an
  untrusted guest as untrusted, and scrub it before it is reused by another VM
  or the host.
- **Host impact.** The guest controls the device and can make it affect the
  host, e.g. by triggering PCIe errors or interrupt storms.

## Snapshot support

There are restrictions when it comes to snapshots:

- Creating a snapshot of the VM is not allowed if any VFIO device is attached.
- A snapshot of the VM can be created after unplugging all VFIO devices. In that
  case, the snapshot **must** be a Full snapshot as Firecracker does not track
  dirty pages from the device. Diff snapshots are allowed again after the Full
  snapshot.

## Performance considerations

- All guest memory is allocated, pinned and DMA mapped when the first VFIO
  device is created, either at boot time or at the first hot-plug time. The time
  it takes to create all the mappings grows with the guest memory size and adds
  to boot or hot-plug latency. Backing guest memory with
  [huge pages](hugepages.md) reduces this cost.
- When the last VFIO device is detached, DMA mappings are destroyed. On the next
  VFIO device attach DMA mappings will need to be re-created.
- BAR regions which cannot be mapped directly into the guest are trapped and
  emulated by Firecracker, so each guest access to them causes a VM exit. This
  covers the MSI-X table, BARs the host kernel does not allow to `mmap`, and
  BARs smaller than the host page size.

## Known issues

There is a known bug in the upstream `vfio-ioctls` crate we use: If 2 devices
from same IOMMU group were attached and then detached from a VM next hot-plug of
VFIO device will fail. When this is fixed upstream we will remove this note.
Upstream PR with the possible fix: https://github.com/rust-vmm/vfio/pull/181

## Limitations

### Experimental x86-64 peer DMA

Set `"peer_dma": true` on the cold-plugged device whose prefetchable 64-bit
BARs should be DMA targets. This switches all VFIO devices in the VM to one
shared host IOMMUFD address space. Firecracker imports the configured
device's mappable BAR ranges at their guest addresses when the guest enables
PCI memory decoding. The host needs `/dev/iommu`, VFIO character devices, and
VFIO BAR DMA-BUF export and IOMMUFD DMA-BUF import support.

Configure every participating device before boot. This mode uses the host
IOMMU and the guest DMA addresses correspond to guest physical addresses.

### Experimental Arm GH200 support

With PCI enabled and GICv3/ITS available, an Arm Linux guest can request ACPI
direct boot with `acpi=on`. For a GH200 assigned at guest BDF `0000:01:00.0`, add
`firecracker.gpu_numa=0000:01:00.0`. Firecracker advertises the GPU's eight
ACPI SRAT Generic Initiator proximity domains and an SMBIOS virtual-machine
indicator. The guest kernel needs EFI, ACPI NUMA, and support for these
proximity domains. The MMIO64 aperture must fit the GPU's coherent-memory
BAR and its alignment requirements.

Add `firecracker.smmuv3=on` to use the experimental nested-translation backend.
Configure one VFIO device before boot and at least one `pcie_hotplug_ports`
slot. Firecracker places the device on the first secondary bus. The host
needs `/dev/iommu`, the GPU's VFIO cdev, and SMMUv3 nested translation with
ATS and PASID. The guest needs an ACPI-enabled SMMUv3 driver. GH200 additionally
requires the host VFIO driver for its coherent-memory BAR.

This backend supports cold attachment only. The guest DMA address space is
created with the assigned GPU, so GPU-free snapshot restore followed by
hotplug uses the legacy VFIO backend.

### Default passthrough backend

| Limitation                  | Details                                                                       |
| :-------------------------- | :---------------------------------------------------------------------------- |
| Only KVM backend            | `Nitro Sandboxes` do not support device passthrough                           |
| No memory over-subscription | All the memory of the guest will be paged in and pinned by the kernel         |
| No peer-to-peer DMA         | Only guest memory is DMA mapped. Devices cannot DMA into other devices' BARs. |
| Limited 32-bit BAR space    | Non-prefetchable and 32-bit BARs share a less than 1GiB MMIO window.          |
| No snapshots                | See `Snapshot support` section                                                |
| Limited BAR relocation      | BARs are relocated one at a time, so swapping BAR addresses does not work.    |
| No BAR resizing             | Resizable BAR capability is masked from the guest.                            |
| No IO BARs                  | IO-type BARs are skipped. Devices relying solely on IO BARs will not work.    |
| No ROM BAR                  | Expansion ROM BAR is not handled.                                             |
| No MSI (non-X)              | Only MSI-X interrupts are supported. Devices without MSI-X are rejected.      |
| No INTx                     | Legacy pin-based interrupts are not supported.                                |
| No exposed SR-IOV           | SR-IOV capability is masked. Virtual Functions cannot be created.             |
| No virtio-iommu             | The guest has no IOMMU. DMA isolation relies entirely on the host IOMMU.      |
| No balloon                  | VFIO devices cannot be used together with a balloon device.                   |
| No virtio-mem               | VFIO devices cannot be used together with a virtio-mem device.                |
| No pmem                     | VFIO devices cannot be used together with pmem devices.                       |
