// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Defines state structures for saving/restoring a Firecracker microVM.

use std::fmt::Debug;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::utils::Version;
use serde::{Deserialize, Serialize};
use userfaultfd::{FeatureFlags, Uffd, UffdBuilder};

#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::vcpu::get_manufacturer_id_from_host;
use crate::builder::{self, BuildMicrovmFromSnapshotError};
use crate::cpu_config::templates::StaticCpuTemplate;
#[cfg(target_arch = "x86_64")]
use crate::cpu_config::x86_64::cpuid::CpuidTrait;
#[cfg(target_arch = "x86_64")]
use crate::cpu_config::x86_64::cpuid::common::get_vendor_id_from_host;
use crate::device_manager::mmio::MMIODeviceInfo;
use crate::device_manager::persist::{DeviceStates, VirtioDeviceState};
use crate::device_manager::{DevicePersistError, DevicesState};
use crate::devices::acpi::vmclock::VMCLOCK_SIZE;
use crate::devices::pci::root_port::{ROOT_PORT_MSIX_BAR, ROOT_PORT_MSIX_BAR_SIZE};
use crate::devices::virtio::pmem::persist::PmemState;
use crate::devices::virtio::transport::pci::device::CAPABILITY_BAR_SIZE;
// Re-exported so external crates inspecting a `MicrovmState` snapshot can match on the
// serialised virtio transport variant.
pub use crate::device_manager::VirtioDevicesState;
use crate::devices::virtio::block::persist::BlockState;
use crate::logger::{info, warn};
use crate::mem_backend::{Handshake, HandshakeError};
use crate::resources::VmResources;
use crate::seccomp::BpfThreadMap;
use crate::snapshot::Snapshot;
use crate::utils::u64_to_usize;
use crate::vmm_config::boot_source::BootSourceConfig;
use crate::vmm_config::instance_info::InstanceInfo;
use crate::vmm_config::machine_config::{HugePageConfig, MachineConfigError, MachineConfigUpdate};
use crate::vmm_config::memory_hotplug::MemoryHotplugConfigError;
use crate::vmm_config::snapshot::{CreateSnapshotParams, LoadSnapshotParams, MemBackendType};
use crate::vstate::kvm::KvmState;
use crate::vstate::memory::{
    self, GuestMemoryState, GuestRegionMmap, GuestRegionType, MemfdBacking, MemoryError,
};
use crate::vstate::vcpu::{VcpuSendEventError, VcpuState};
use crate::vstate::vm::{VmError, VmState};
use crate::{EventManager, Vmm, vstate};

/// Holds information related to the VM that is not part of VmState.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct VmInfo {
    /// Guest memory size.
    pub mem_size_mib: u64,
    /// smt information
    pub smt: bool,
    /// CPU template type
    pub cpu_template: StaticCpuTemplate,
    /// Boot source information.
    pub boot_source: BootSourceConfig,
    /// Huge page configuration
    pub huge_pages: HugePageConfig,
    /// Number of PCIe hot-plug ports
    pub pcie_hotplug_ports: u8,
}

impl From<&VmResources> for VmInfo {
    fn from(value: &VmResources) -> Self {
        Self {
            mem_size_mib: value.machine_config.mem_size_mib as u64,
            smt: value.machine_config.smt,
            cpu_template: StaticCpuTemplate::from(&value.machine_config.cpu_template),
            boot_source: value.boot_source.config.clone(),
            huge_pages: value.machine_config.huge_pages,
            pcie_hotplug_ports: value.machine_config.pcie_hotplug_ports,
        }
    }
}

impl From<&Vmm> for VmInfo {
    fn from(value: &Vmm) -> Self {
        let machine_config = &value.machine_config;
        Self {
            mem_size_mib: machine_config.mem_size_mib as u64,
            smt: machine_config.smt,
            cpu_template: StaticCpuTemplate::from(&machine_config.cpu_template),
            boot_source: value.boot_source_config.clone(),
            huge_pages: machine_config.huge_pages,
            pcie_hotplug_ports: machine_config.pcie_hotplug_ports,
        }
    }
}

/// Contains the necessary state for saving/restoring a microVM.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct MicrovmState {
    /// Miscellaneous VM info.
    pub vm_info: VmInfo,
    /// KVM KVM state.
    pub kvm_state: KvmState,
    /// VM KVM state.
    pub vm_state: VmState,
    /// Vcpu states.
    pub vcpu_states: Vec<VcpuState>,
    /// Device states.
    pub device_states: DevicesState,
}

/// Errors related to saving and restoring Microvm state.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum MicrovmStateError {
    /// Operation not allowed: {0}
    NotAllowed(String),
    /// Cannot restore devices: {0}
    RestoreDevices(#[from] DevicePersistError),
    /// Cannot save Vcpu state: {0}
    SaveVcpuState(vstate::vcpu::VcpuError),
    /// Cannot save KvmVm state: {0}
    SaveVmState(vstate::vm::KvmVmError),
    /// Cannot signal Vcpu: {0}
    SignalVcpu(VcpuSendEventError),
    /// Vcpu is in unexpected state.
    UnexpectedVcpuResponse,
}

/// Errors associated with creating a snapshot.
#[rustfmt::skip]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum CreateSnapshotError {
    /// Cannot get dirty bitmap: {0}
    DirtyBitmap(#[from] VmError),
    /// Cannot write memory file: {0}
    Memory(#[from] MemoryError),
    /// Cannot perform {0} on the memory backing file: {1}
    MemoryBackingFile(&'static str, io::Error),
    /// Cannot save the microVM state: {0}
    MicrovmState(MicrovmStateError),
    /// Cannot serialize the microVM state: {0}
    SerializeMicrovmState(#[from] crate::snapshot::SnapshotError),
    /// Cannot perform {0} on the snapshot backing file: {1}
    SnapshotBackingFile(&'static str, io::Error),
}

/// Snapshot version
pub const SNAPSHOT_VERSION: Version = Version::new(14, 0, 0);

/// Creates a Microvm snapshot.
pub fn create_snapshot(
    vmm: &mut Vmm,
    vm_info: &VmInfo,
    params: &CreateSnapshotParams,
) -> Result<(), CreateSnapshotError> {
    vmm.can_snapshot(params.snapshot_type)
        .map_err(CreateSnapshotError::MicrovmState)?;

    let microvm_state = vmm
        .save_state(vm_info)
        .map_err(CreateSnapshotError::MicrovmState)?;

    snapshot_state_to_file(
        &microvm_state,
        &params.snapshot_path,
        params.sync_snapshot_files,
    )?;

    let kvm_vm = vmm.vm.as_kvm().ok_or_else(|| {
        CreateSnapshotError::MicrovmState(MicrovmStateError::NotAllowed(
            "snapshot requires KVM".into(),
        ))
    })?;
    // Devices record which queue pages they wrote, but only report them to the dirty bitmap
    // when asked, to keep the data path free of contention on the bitmap.
    vmm.device_manager.commit_dirty();

    kvm_vm.snapshot_memory_to_path(
        &params.mem_file_path,
        params.snapshot_type,
        params.sync_snapshot_files,
    )?;
    // The memory file now holds all of the guest memory, so Diff snapshots can build on it
    vmm.can_create_diff_snapshots = true;

    Ok(())
}

fn snapshot_state_to_file(
    microvm_state: &MicrovmState,
    snapshot_path: &Path,
    sync_snapshot_files: bool,
) -> Result<(), CreateSnapshotError> {
    use self::CreateSnapshotError::*;
    let mut snapshot_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(snapshot_path)
        .map_err(|err| SnapshotBackingFile("open", err))?;

    let snapshot = Snapshot::new(microvm_state);
    snapshot.save(&mut snapshot_file)?;
    snapshot_file
        .flush()
        .map_err(|err| SnapshotBackingFile("flush", err))?;
    if sync_snapshot_files {
        snapshot_file
            .sync_all()
            .map_err(|err| SnapshotBackingFile("sync_all", err))?;
    }
    Ok(())
}

/// Validates that snapshot CPU vendor matches the host CPU vendor.
///
/// # Errors
///
/// When:
/// - Failed to read host vendor.
/// - Failed to read snapshot vendor.
#[cfg(target_arch = "x86_64")]
pub fn validate_cpu_vendor(microvm_state: &MicrovmState) {
    let host_vendor_id = get_vendor_id_from_host();
    let snapshot_vendor_id = microvm_state.vcpu_states[0].cpuid.vendor_id();
    match (host_vendor_id, snapshot_vendor_id) {
        (Ok(host_id), Some(snapshot_id)) => {
            info!("Host CPU vendor ID: {host_id:?}");
            info!("Snapshot CPU vendor ID: {snapshot_id:?}");
            if host_id != snapshot_id {
                warn!("Host CPU vendor ID differs from the snapshotted one",);
            }
        }
        (Ok(host_id), None) => {
            info!("Host CPU vendor ID: {host_id:?}");
            warn!("Snapshot CPU vendor ID: couldn't get from the snapshot");
        }
        (Err(_), Some(snapshot_id)) => {
            warn!("Host CPU vendor ID: couldn't get from the host");
            info!("Snapshot CPU vendor ID: {snapshot_id:?}");
        }
        (Err(_), None) => {
            warn!("Host CPU vendor ID: couldn't get from the host");
            warn!("Snapshot CPU vendor ID: couldn't get from the snapshot");
        }
    }
}

/// Validate that Snapshot Manufacturer ID matches
/// the one from the Host
///
/// The manufacturer ID for the Snapshot is taken from each VCPU state.
/// # Errors
///
/// When:
/// - Failed to read host vendor.
/// - Failed to read snapshot vendor.
#[cfg(target_arch = "aarch64")]
pub fn validate_cpu_manufacturer_id(microvm_state: &MicrovmState) {
    let host_cpu_id = get_manufacturer_id_from_host();
    let snapshot_cpu_id = microvm_state.vcpu_states[0].regs.manifacturer_id();
    match (host_cpu_id, snapshot_cpu_id) {
        (Some(host_id), Some(snapshot_id)) => {
            info!("Host CPU manufacturer ID: {host_id:?}");
            info!("Snapshot CPU manufacturer ID: {snapshot_id:?}");
            if host_id != snapshot_id {
                warn!("Host CPU manufacturer ID differs from the snapshotted one",);
            }
        }
        (Some(host_id), None) => {
            info!("Host CPU manufacturer ID: {host_id:?}");
            warn!("Snapshot CPU manufacturer ID: couldn't get from the snapshot");
        }
        (None, Some(snapshot_id)) => {
            warn!("Host CPU manufacturer ID: couldn't get from the host");
            info!("Snapshot CPU manufacturer ID: {snapshot_id:?}");
        }
        (None, None) => {
            warn!("Host CPU manufacturer ID: couldn't get from the host");
            warn!("Snapshot CPU manufacturer ID: couldn't get from the snapshot");
        }
    }
}
/// Error type for [`snapshot_state_sanity_check`].
#[derive(Debug, thiserror::Error, displaydoc::Display, PartialEq, Eq)]
pub enum SnapShotStateSanityCheckError {
    /// No memory region defined.
    NoMemory,
    /// No DRAM memory region defined.
    NoDramMemory,
    /// DRAM memory has more than a single slot.
    DramMemoryTooManySlots,
    /// DRAM memory is unplugged.
    DramMemoryUnplugged,
    /// Hotpluggable memory needs exactly one region and a memory hotplug device.
    HotpluggableMemoryMismatch,
    /// Memory hotplug device size of {0} bytes is not a whole number of MiB that fits in 32 bits.
    MemoryHotplugSizeNotMib(u64),
    /// Memory hotplug config error: {0}
    MemoryHotplugConfig(#[from] MemoryHotplugConfigError),
    /// Memory hotplug device {0} is not a multiple of its block size.
    MemoryHotplugDeviceUnaligned(&'static str),
    /// Memory hotplug device {0} is larger than its region.
    MemoryHotplugDeviceTooLarge(&'static str),
    /// Memory hotplug device does not have one plugged bit per block.
    MemoryHotplugBlockCountMismatch,
    /// Hotpluggable memory region does not match the device's address, size or slot count.
    MemoryHotplugRegionMismatch,
    /// Hotpluggable memory slot {0} plug state does not match its blocks.
    MemoryHotplugSlotMismatch(usize),
    /// Virtio MMIO device range (addr {0:#x}, len {1:#x}) is outside the 32-bit MMIO device window.
    VirtioMmioRangeOutOfWindow(u64, u64),
    /// PCI BAR address {0:#x} is outside the 32-bit MMIO device window.
    PciBarAddressOutOfWindow(u64),
    /// Pmem device region (addr {0:#x}, len {1:#x}) is outside the window past the 64-bit MMIO gap.
    PmemRegionOutOfWindow(u64, u64),
    /// VMClock guest address {0:#x} is outside the system data window.
    VmClockAddressOutOfWindow(u64),
}

/// Performs sanity checks against the state file and returns specific errors.
pub fn snapshot_state_sanity_check(
    microvm_state: &MicrovmState,
) -> Result<(), SnapShotStateSanityCheckError> {
    // Check that the snapshot contains at least 1 mem region, that at least one is Dram,
    // that Dram region contains a single plugged slot, and that a hotpluggable region matches
    // the memory hotplug device.
    // Upper bound check will be done when creating guest memory by comparing against
    // KVM max supported value kvm_context.max_memslots().
    let regions = &microvm_state.vm_state.memory.regions;

    if regions.is_empty() {
        return Err(SnapShotStateSanityCheckError::NoMemory);
    }

    if !regions
        .iter()
        .any(|r| r.region_type == GuestRegionType::Dram)
    {
        return Err(SnapShotStateSanityCheckError::NoDramMemory);
    }

    for dram_region in regions
        .iter()
        .filter(|r| r.region_type == GuestRegionType::Dram)
    {
        if dram_region.plugged.len() != 1 {
            return Err(SnapShotStateSanityCheckError::DramMemoryTooManySlots);
        }

        if !dram_region.plugged[0] {
            return Err(SnapShotStateSanityCheckError::DramMemoryUnplugged);
        }
    }

    let memory_device = match &microvm_state.device_states.virtio_state {
        VirtioDevicesState::Mmio(mmio_state) => mmio_state
            .memory_device
            .as_ref()
            .map(|device| &device.device_state),
        VirtioDevicesState::Pci(pci_state) => pci_state
            .virtio_devices
            .memory_device
            .as_ref()
            .map(|device| &device.device_state),
    };
    let mut hotpluggable = regions
        .iter()
        .filter(|r| r.region_type == GuestRegionType::Hotpluggable);
    match (hotpluggable.next(), hotpluggable.next(), memory_device) {
        (None, _, None) => {}
        (Some(region), None, Some(device)) => device.validate_layout(region)?,
        _ => return Err(SnapShotStateSanityCheckError::HotpluggableMemoryMismatch),
    }

    check_restored_device_addresses(&microvm_state.device_states)?;

    #[cfg(target_arch = "x86_64")]
    validate_cpu_vendor(microvm_state);
    #[cfg(target_arch = "aarch64")]
    validate_cpu_manufacturer_id(microvm_state);

    Ok(())
}

/// Reject device addresses outside the fixed window each address allocator hands out from.
/// The allocators cannot vouch for them: their state is itself restored from the snapshot.
fn check_restored_device_addresses(
    device_states: &DevicesState,
) -> Result<(), SnapShotStateSanityCheckError> {
    use self::SnapShotStateSanityCheckError::*;

    // Empty ranges are rejected too: the allocator never hands one out. Only the virtio MMIO
    // lengths come from the snapshot; the PCI BAR lengths are constants.
    let check = |addr: u64, len: u64, (start, end): (u64, u64), err| {
        (len != 0 && addr >= start && addr.checked_add(len).is_some_and(|e| e <= end))
            .then_some(())
            .ok_or(err)
    };
    let mmio32 = (
        crate::arch::MEM_32BIT_DEVICES_START,
        crate::arch::MEM_32BIT_DEVICES_END,
    );
    // Pmem regions live past the 64-bit MMIO gap. A zero size puts the region's end before
    // its start, which panics when the region is freed on drop.
    let check_pmem = |state: &PmemState| {
        let past_mmio64 = (
            crate::arch::FIRST_ADDR_PAST_64BITS_MMIO,
            crate::arch::PAST_64BITS_MMIO_END,
        );
        let (start, size) = (state.config_space.start, state.config_space.size);
        check(start, size, past_mmio64, PmemRegionOutOfWindow(start, size))
    };

    match &device_states.virtio_state {
        VirtioDevicesState::Mmio(devices) => {
            for transport_state in devices.transport_states() {
                let MMIODeviceInfo { addr, len, .. } = transport_state.device_info;
                check(addr, len, mmio32, VirtioMmioRangeOutOfWindow(addr, len))?;
            }
            for pmem in &devices.pmem_devices {
                check_pmem(&pmem.device_state)?;
            }
        }
        VirtioDevicesState::Pci(pci_state) => {
            for pmem in &pci_state.virtio_devices.pmem_devices {
                check_pmem(&pmem.device_state)?;
            }
            for transport_state in pci_state.virtio_devices.transport_states() {
                let bar = transport_state.bar_address;
                check(
                    bar,
                    CAPABILITY_BAR_SIZE,
                    mmio32,
                    PciBarAddressOutOfWindow(bar),
                )?;
            }
            // Unlike the virtio BAR address above, this reads back the guest-writable BAR
            // register. Firecracker never moves the live mapping, so a guest that rewrote the
            // register (or was snapshotted mid BAR-sizing probe) left a broken state;
            // rejecting it beats mapping the MSI-X BAR at that address on restore. An
            // unconfigured BAR reads back as 0, which the window check rejects.
            for root_port_state in &pci_state.root_ports {
                let bar = root_port_state.bars.get_bar_addr(ROOT_PORT_MSIX_BAR);
                check(
                    bar,
                    ROOT_PORT_MSIX_BAR_SIZE,
                    mmio32,
                    PciBarAddressOutOfWindow(bar),
                )?;
            }
        }
    }

    // The VMClock write path does unchecked additions on the restored guest address
    // (`GuestAddress::unchecked_add` is a plain `+`).
    let system = (crate::arch::SYSTEM_MEM_START, crate::arch::SYSTEM_MEM_END);
    let vmclock_addr = device_states.acpi_state.vmclock.guest_address;
    check(
        vmclock_addr,
        u64::from(VMCLOCK_SIZE),
        system,
        VmClockAddressOutOfWindow(vmclock_addr),
    )?;

    Ok(())
}

/// Error type for [`restore_from_snapshot`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum RestoreFromSnapshotError {
    /// Failed to get snapshot state from file: {0}
    File(#[from] SnapshotStateFromFileError),
    /// Invalid snapshot state: {0}
    Invalid(#[from] SnapShotStateSanityCheckError),
    /// Failed to load guest memory: {0}
    GuestMemory(#[from] RestoreFromSnapshotGuestMemoryError),
    /// Failed to build microVM from snapshot: {0}
    Build(#[from] BuildMicrovmFromSnapshotError),
}
/// Sub-Error type for [`restore_from_snapshot`] to contain either [`GuestMemoryFromFileError`] or
/// [`GuestMemoryFromUffdError`] within [`RestoreFromSnapshotError`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum RestoreFromSnapshotGuestMemoryError {
    /// Error creating guest memory from file: {0}
    File(#[from] GuestMemoryFromFileError),
    /// Error creating guest memory from uffd: {0}
    Uffd(#[from] GuestMemoryFromUffdError),
    /// Error creating guest memory from a shared memfd: {0}
    SharedMemfd(GuestMemoryFromUffdError),
}

/// Loads a Microvm snapshot producing a 'paused' Microvm.
pub fn restore_from_snapshot(
    instance_info: &InstanceInfo,
    event_manager: &mut EventManager,
    seccomp_filters: &BpfThreadMap,
    params: &LoadSnapshotParams,
    vm_resources: &mut VmResources,
) -> Result<Arc<Mutex<Vmm>>, RestoreFromSnapshotError> {
    let mut microvm_state = snapshot_state_from_file(&params.snapshot_path)?;
    match &mut microvm_state.device_states.virtio_state {
        VirtioDevicesState::Mmio(devices) => apply_device_overrides(devices, params)?,
        VirtioDevicesState::Pci(pci) => apply_device_overrides(&mut pci.virtio_devices, params)?,
    }

    let track_dirty_pages = params.track_dirty_pages;

    let vcpu_count = microvm_state
        .vcpu_states
        .len()
        .try_into()
        .map_err(|_| MachineConfigError::InvalidVcpuCount)
        .map_err(BuildMicrovmFromSnapshotError::VmUpdateConfig)?;

    // Due to questionable past API design decisions whether the restored VM
    // uses PCI is decided by the snapshot and not by the --enable-pci flag of
    // the process doing the restore. Set the option based on the snapshot
    // state.
    let pci_enabled = matches!(
        microvm_state.device_states.virtio_state,
        VirtioDevicesState::Pci(_)
    );
    if pci_enabled != vm_resources.pci_enabled {
        warn!(
            "The snapshot's PCI configuration does not match --enable-pci; \
             following the snapshot configuration."
        );
    }
    vm_resources.pci_enabled = pci_enabled;

    vm_resources
        .update_machine_config(&MachineConfigUpdate {
            vcpu_count: Some(vcpu_count),
            mem_size_mib: Some(u64_to_usize(microvm_state.vm_info.mem_size_mib)),
            smt: Some(microvm_state.vm_info.smt),
            cpu_template: Some(microvm_state.vm_info.cpu_template),
            track_dirty_pages: Some(track_dirty_pages),
            huge_pages: Some(params.huge_pages.resolve(microvm_state.vm_info.huge_pages)),
            pcie_hotplug_ports: Some(microvm_state.vm_info.pcie_hotplug_ports),
            mem_backend: Some(None),
            #[cfg(feature = "gdb")]
            gdb_socket_path: None,
        })
        .map_err(BuildMicrovmFromSnapshotError::VmUpdateConfig)?;
    // Report the backend this restore uses in the machine configuration, whatever its type.
    // It is set here and not through the update above, which only accepts what
    // `PUT /machine-config` does: a `SharedMemfd` backend to share memory with at boot.
    vm_resources.machine_config.mem_backend = Some(params.mem_backend.clone());

    // Some sanity checks before building the microvm.
    snapshot_state_sanity_check(&microvm_state)?;

    let mem_backend_path = &params.mem_backend.backend_path;
    let mem_state = &microvm_state.vm_state.memory;

    let (guest_memory, uffd) = match params.mem_backend.backend_type {
        MemBackendType::File => {
            if vm_resources.machine_config.huge_pages.is_hugetlbfs() {
                return Err(RestoreFromSnapshotGuestMemoryError::File(
                    GuestMemoryFromFileError::HugetlbfsSnapshot,
                )
                .into());
            }
            (
                guest_memory_from_file(
                    mem_backend_path,
                    mem_state,
                    track_dirty_pages,
                    vm_resources.machine_config.huge_pages,
                )
                .map_err(RestoreFromSnapshotGuestMemoryError::File)?,
                None,
            )
        }
        MemBackendType::Uffd => guest_memory_from_uffd(
            mem_backend_path,
            mem_state,
            track_dirty_pages,
            vm_resources.machine_config.huge_pages,
        )
        .map_err(RestoreFromSnapshotGuestMemoryError::Uffd)?,
        MemBackendType::SharedMemfd => guest_memory_from_shared_memfd(
            mem_backend_path,
            mem_state,
            track_dirty_pages,
            vm_resources.machine_config.huge_pages,
        )
        .map_err(RestoreFromSnapshotGuestMemoryError::SharedMemfd)?,
    };
    builder::build_microvm_from_snapshot(
        instance_info,
        event_manager,
        microvm_state,
        guest_memory,
        uffd,
        seccomp_filters,
        vm_resources,
        params.clock_realtime,
        params.resume_vm,
    )
    .map_err(RestoreFromSnapshotError::Build)
}

/// Points the saved state of each device named in `params` at its new host resource, so that the
/// snapshot can be restored where that resource is at a different location.
fn apply_device_overrides<Tr>(
    devices: &mut DeviceStates<Tr>,
    params: &LoadSnapshotParams,
) -> Result<(), SnapshotStateFromFileError> {
    for entry in &params.network_overrides {
        device_state_mut(&mut devices.net_devices, &entry.iface_id)
            .ok_or(SnapshotStateFromFileError::UnknownNetworkDevice)?
            .tap_if_name
            .clone_from(&entry.host_dev_name);
    }
    if let Some(entry) = &params.vsock_override {
        devices
            .vsock_device
            .as_mut()
            .ok_or(SnapshotStateFromFileError::UnknownVsockDevice)?
            .device_state
            .backend
            .uds_path
            .clone_from(&entry.uds_path);
    }
    for entry in &params.drive_overrides {
        match device_state_mut(&mut devices.block_devices, &entry.drive_id)
            .ok_or(SnapshotStateFromFileError::UnknownBlockDevice)?
        {
            BlockState::Virtio(state) => state.disk_path.clone_from(&entry.path_on_host),
            // vhost-user-block devices cannot be snapshotted; only a crafted snapshot gets here.
            BlockState::VhostUser(_) => return Err(SnapshotStateFromFileError::VhostUserDrive),
        }
    }
    for entry in &params.pmem_overrides {
        device_state_mut(&mut devices.pmem_devices, &entry.id)
            .ok_or(SnapshotStateFromFileError::UnknownPmemDevice)?
            .config
            .path_on_host
            .clone_from(&entry.path_on_host);
    }
    Ok(())
}

/// Returns the saved state of the device with ID `device_id`.
fn device_state_mut<'a, T, Tr>(
    devices: &'a mut [VirtioDeviceState<T, Tr>],
    device_id: &str,
) -> Option<&'a mut T> {
    devices
        .iter_mut()
        .find(|dev| dev.device_id == device_id)
        .map(|dev| &mut dev.device_state)
}

/// Error type for [`snapshot_state_from_file`]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum SnapshotStateFromFileError {
    /// Failed to open snapshot file: {0}
    Open(#[from] std::io::Error),
    /// Failed to load snapshot state from file: {0}
    Load(#[from] crate::snapshot::SnapshotError),
    /// Unknown Network Device.
    UnknownNetworkDevice,
    /// Unknown Vsock Device.
    UnknownVsockDevice,
    /// Unknown Block Device.
    UnknownBlockDevice,
    /// Cannot override the backing file of a vhost-user block device.
    VhostUserDrive,
    /// Unknown Pmem Device.
    UnknownPmemDevice,
}

fn snapshot_state_from_file(
    snapshot_path: &Path,
) -> Result<MicrovmState, SnapshotStateFromFileError> {
    let mut snapshot_reader = File::open(snapshot_path)?;
    let snapshot = Snapshot::load(&mut snapshot_reader)?;

    Ok(snapshot.data)
}

/// Error type for [`guest_memory_from_file`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum GuestMemoryFromFileError {
    /// Failed to load guest memory: {0}
    File(#[from] std::io::Error),
    /// Failed to restore guest memory: {0}
    Restore(#[from] MemoryError),
    /// Cannot restore hugetlbfs backed snapshot by mapping the memory file. Please use the `Uffd` or `SharedMemfd` backend.
    HugetlbfsSnapshot,
}

fn guest_memory_from_file(
    mem_file_path: &Path,
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<Vec<GuestRegionMmap>, GuestMemoryFromFileError> {
    let mem_file = File::open(mem_file_path)?;
    let guest_mem = memory::snapshot_file(
        mem_file,
        &mem_state.regions(),
        track_dirty_pages,
        huge_pages,
    )?;
    Ok(guest_mem)
}

/// Error type for [`guest_memory_from_uffd`], [`guest_memory_from_shared_memfd`] and
/// [`register_uffd`]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum GuestMemoryFromUffdError {
    /// Failed to restore guest memory: {0}
    Restore(#[from] MemoryError),
    /// Failed to UFFD object: {0}
    Create(userfaultfd::Error),
    /// Failed to register memory address range with the userfaultfd object: {0}
    Register(userfaultfd::Error),
    /// {0}
    Handshake(#[from] HandshakeError),
}

/// Creates anonymous guest memory for a restore served by a page fault handler. The handler at
/// `mem_uds_path` receives the userfaultfd.
fn guest_memory_from_uffd(
    mem_uds_path: &Path,
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<(Vec<GuestRegionMmap>, Option<Uffd>), GuestMemoryFromUffdError> {
    let guest_memory = memory::anonymous(&mem_state.regions(), track_dirty_pages, huge_pages)?;
    let uffd = register_uffd(&guest_memory)?;
    Handshake::new(guest_memory.iter(), huge_pages).send(mem_uds_path, &[uffd.as_raw_fd()])?;
    Ok((guest_memory, Some(uffd)))
}

/// Like [`guest_memory_from_uffd`], with guest memory in a memfd that the handshake carries
/// after the uffd.
fn guest_memory_from_shared_memfd(
    mem_uds_path: &Path,
    mem_state: &GuestMemoryState,
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<(Vec<GuestRegionMmap>, Option<Uffd>), GuestMemoryFromUffdError> {
    let regions = mem_state.regions();
    let total_size = regions
        .iter()
        .try_fold(0u64, |acc, &(_, size)| acc.checked_add(size as u64))
        .ok_or(MemoryError::OffsetTooLarge)?;
    let mut backing = MemfdBacking::new(total_size, huge_pages)?;
    let guest_memory = backing.allocate(&regions, track_dirty_pages, huge_pages)?;
    let uffd = register_uffd(&guest_memory)?;
    // The uffd comes first and the memfd last; this order is part of the API.
    Handshake::new(guest_memory.iter(), huge_pages)
        .send(mem_uds_path, &[uffd.as_raw_fd(), backing.file.as_raw_fd()])?;
    Ok((guest_memory, Some(uffd)))
}

/// Creates a userfaultfd and registers every region of `guest_memory` with it.
fn register_uffd(guest_memory: &[GuestRegionMmap]) -> Result<Uffd, GuestMemoryFromUffdError> {
    let mut uffd_builder = UffdBuilder::new();

    // We only make use of this if balloon devices are present, but we can enable it unconditionally
    // because the only place the kernel checks this is in a hook from madvise, e.g. it doesn't
    // actively change the behavior of UFFD, only passively. Without balloon devices
    // we never call madvise anyway, so no need to put this into a conditional.
    uffd_builder.require_features(FeatureFlags::EVENT_REMOVE);

    let uffd = uffd_builder
        .close_on_exec(true)
        .non_blocking(true)
        .user_mode_only(false)
        .create()
        .map_err(GuestMemoryFromUffdError::Create)?;

    for mem_region in guest_memory {
        uffd.register(mem_region.as_ptr().cast(), mem_region.size() as _)
            .map_err(GuestMemoryFromUffdError::Register)?;
    }
    Ok(uffd)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    use vm_memory::{Bytes, MemoryRegionAddress};
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::Vmm;
    #[cfg(target_arch = "x86_64")]
    use crate::builder::tests::insert_vmclock_device;
    #[cfg(target_arch = "x86_64")]
    use crate::builder::tests::insert_vmgenid_device;
    use crate::builder::tests::{
        CustomBlockConfig, default_kernel_cmdline, default_vmm, default_vmm_with_hotplug_ports,
        default_vmm_with_pci, insert_balloon_device, insert_block_devices, insert_net_device,
        insert_pmem_devices, insert_virtio_mem_device, insert_vsock_device,
    };
    #[cfg(target_arch = "aarch64")]
    use crate::construct_kvm_mpidrs;
    use crate::devices::virtio::block::CacheType;
    use crate::devices::virtio::mem::device::test_utils::default_hotpluggable_region;
    use crate::devices::virtio::pmem::device::ConfigSpace;
    use crate::mem_backend::receive_handshake;
    use crate::snapshot::Persist;
    use crate::vmm_config::balloon::BalloonDeviceConfig;
    use crate::vmm_config::memory_hotplug::MemoryHotplugConfig;
    use crate::vmm_config::net::NetworkInterfaceConfig;
    use crate::vmm_config::pmem::PmemConfig;
    use crate::vmm_config::snapshot::SnapshotType;
    use crate::vmm_config::snapshot::{
        DriveOverride, MemBackendConfig, NetworkOverride, PmemOverride, SnapshotLoadHugePageConfig,
        VsockOverride,
    };
    use crate::vmm_config::vsock::tests::default_config;
    use crate::vstate::memory::{GuestMemoryRegionState, GuestRegionType};

    fn vmm_with_devices(mut vmm: Vmm) -> Vmm {
        let mut event_manager = EventManager::new().expect("Cannot create EventManager");
        let mut cmdline = default_kernel_cmdline();

        // Add a balloon device.
        let balloon_config = BalloonDeviceConfig {
            amount_mib: 0,
            deflate_on_oom: false,
            stats_polling_interval_s: 0,
            free_page_hinting: false,
            free_page_reporting: false,
        };
        insert_balloon_device(&mut vmm, &mut cmdline, &mut event_manager, balloon_config);

        // Add a block device.
        let drive_id = String::from("root");
        let block_configs = vec![CustomBlockConfig::new(
            drive_id,
            true,
            None,
            true,
            CacheType::Unsafe,
        )];
        insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);

        // Add net device.
        let network_interface = NetworkInterfaceConfig {
            iface_id: String::from("netif"),
            host_dev_name: String::from("hostname"),
            guest_mac: None,
            mtu: None,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
            dmb_size_mib: None,
        };
        insert_net_device(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            network_interface,
        );

        // Add vsock device.
        let mut tmp_sock_file = TempFile::new().unwrap();
        tmp_sock_file.remove().unwrap();
        let vsock_config = default_config(&tmp_sock_file);

        insert_vsock_device(&mut vmm, &mut cmdline, &mut event_manager, vsock_config);

        // Add pmem device. Its saved state only records the backing file path, so the file
        // does not need to outlive this function.
        let pmem_config = PmemConfig {
            id: String::from("pmem"),
            path_on_host: String::new(),
            root_device: false,
            read_only: false,
            rate_limiter: None,
        };
        insert_pmem_devices(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            vec![pmem_config],
        );

        #[cfg(target_arch = "x86_64")]
        insert_vmgenid_device(&mut vmm);
        #[cfg(target_arch = "x86_64")]
        insert_vmclock_device(&mut vmm);

        vmm
    }

    #[test]
    fn test_microvm_state_snapshot() {
        let vmm = vmm_with_devices(default_vmm());
        let states = vmm.device_manager.save();

        // Only checking that all devices are saved, actual device state
        // is tested by that device's tests.
        let VirtioDevicesState::Mmio(mmio_state) = &states.virtio_state else {
            panic!("expected MMIO virtio device state");
        };
        assert_eq!(mmio_state.block_devices.len(), 1);
        assert_eq!(mmio_state.net_devices.len(), 1);
        assert!(mmio_state.vsock_device.is_some());
        assert!(mmio_state.balloon_device.is_some());

        let vcpu_states = vec![VcpuState::default()];
        #[cfg(target_arch = "aarch64")]
        let mpidrs = construct_kvm_mpidrs(&vcpu_states);
        let microvm_state = MicrovmState {
            device_states: states,
            vcpu_states,
            kvm_state: Default::default(),
            vm_info: VmInfo {
                mem_size_mib: 1u64,
                ..Default::default()
            },
            #[cfg(target_arch = "aarch64")]
            vm_state: vmm.vm.as_kvm().unwrap().save_state(&mpidrs).unwrap(),
            #[cfg(target_arch = "x86_64")]
            vm_state: vmm.vm.as_kvm().unwrap().save_state().unwrap(),
        };

        let serialized_data = bitcode::serialize(&microvm_state).unwrap();

        let restored_microvm_state: MicrovmState = bitcode::deserialize(&serialized_data).unwrap();

        assert_eq!(restored_microvm_state.vm_info, microvm_state.vm_info);
        let (VirtioDevicesState::Mmio(restored_mmio), VirtioDevicesState::Mmio(mmio)) = (
            &restored_microvm_state.device_states.virtio_state,
            &microvm_state.device_states.virtio_state,
        ) else {
            panic!("expected MMIO virtio device state");
        };
        assert_eq!(restored_mmio, mmio)
    }

    fn default_load_snapshot_params() -> LoadSnapshotParams {
        LoadSnapshotParams {
            snapshot_path: PathBuf::new(),
            mem_backend: MemBackendConfig {
                backend_path: PathBuf::new(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: false,
            resume_vm: false,
            network_overrides: vec![],
            vsock_override: None,
            drive_overrides: vec![],
            pmem_overrides: vec![],
            clock_realtime: false,
            huge_pages: SnapshotLoadHugePageConfig::Snapshot,
        }
    }

    #[test]
    fn test_apply_device_overrides() {
        fn check<Tr>(devices: &mut DeviceStates<Tr>) {
            let params = LoadSnapshotParams {
                network_overrides: vec![NetworkOverride {
                    iface_id: String::from("netif"),
                    host_dev_name: String::from("tap_override"),
                }],
                vsock_override: Some(VsockOverride {
                    uds_path: String::from("/vsock_override"),
                }),
                drive_overrides: vec![DriveOverride {
                    drive_id: String::from("root"),
                    path_on_host: String::from("/root_override"),
                }],
                pmem_overrides: vec![PmemOverride {
                    id: String::from("pmem"),
                    path_on_host: String::from("/pmem_override"),
                }],
                ..default_load_snapshot_params()
            };
            apply_device_overrides(devices, &params).unwrap();

            let net = device_state_mut(&mut devices.net_devices, "netif").unwrap();
            assert_eq!(net.tap_if_name, "tap_override");
            let vsock = &devices.vsock_device.as_ref().unwrap().device_state;
            assert_eq!(vsock.backend.uds_path, "/vsock_override");
            let Some(BlockState::Virtio(block)) =
                device_state_mut(&mut devices.block_devices, "root")
            else {
                panic!("expected virtio-block device state");
            };
            assert_eq!(block.disk_path, "/root_override");
            let pmem = device_state_mut(&mut devices.pmem_devices, "pmem").unwrap();
            assert_eq!(pmem.config.path_on_host, "/pmem_override");
        }

        for (vmm, is_pci) in [(default_vmm(), false), (default_vmm_with_pci(), true)] {
            let mut states = vmm_with_devices(vmm).device_manager.save().virtio_state;
            assert_eq!(matches!(states, VirtioDevicesState::Pci(_)), is_pci);
            match &mut states {
                VirtioDevicesState::Mmio(devices) => check(devices),
                VirtioDevicesState::Pci(pci) => check(&mut pci.virtio_devices),
            }
        }
    }

    #[test]
    fn test_apply_device_overrides_unknown_device() {
        fn check<Tr>(devices: &mut DeviceStates<Tr>) {
            // "root" belongs to a block device, so it must not match a network override.
            let mut params = LoadSnapshotParams {
                network_overrides: vec![NetworkOverride {
                    iface_id: String::from("root"),
                    host_dev_name: String::from("tap_override"),
                }],
                ..default_load_snapshot_params()
            };
            assert!(matches!(
                apply_device_overrides(devices, &params),
                Err(SnapshotStateFromFileError::UnknownNetworkDevice)
            ));

            params.network_overrides.clear();
            params.drive_overrides = vec![DriveOverride {
                drive_id: String::from("netif"),
                path_on_host: String::from("/netif_override"),
            }];
            assert!(matches!(
                apply_device_overrides(devices, &params),
                Err(SnapshotStateFromFileError::UnknownBlockDevice)
            ));
            params.drive_overrides.clear();
            params.pmem_overrides = vec![PmemOverride {
                id: String::from("root"),
                path_on_host: String::from("/root_override"),
            }];
            assert!(matches!(
                apply_device_overrides(devices, &params),
                Err(SnapshotStateFromFileError::UnknownPmemDevice)
            ));
            params.pmem_overrides.clear();
            params.vsock_override = Some(VsockOverride {
                uds_path: String::from("/vsock_override"),
            });
            devices.vsock_device = None;
            assert!(matches!(
                apply_device_overrides(devices, &params),
                Err(SnapshotStateFromFileError::UnknownVsockDevice)
            ));
        }

        for vmm in [default_vmm(), default_vmm_with_pci()] {
            let mut states = vmm_with_devices(vmm).device_manager.save().virtio_state;
            match &mut states {
                VirtioDevicesState::Mmio(devices) => check(devices),
                VirtioDevicesState::Pci(pci) => check(&mut pci.virtio_devices),
            }
        }
    }

    #[test]
    fn test_snapshot_state_sanity_check_memory_hotplug() {
        // A defaulted VMClock address (0) fails the sanity check; give it a valid one.
        let mut without_device = DevicesState::default();
        without_device.acpi_state.vmclock.guest_address = crate::arch::SYSTEM_MEM_START;
        let dram = GuestMemoryRegionState {
            base_address: 0,
            size: 0x20000,
            region_type: GuestRegionType::Dram,
            plugged: vec![true],
        };
        let hotpluggable = default_hotpluggable_region();
        let mut small_slots = hotpluggable.clone();
        small_slots.plugged = vec![false; 8192];

        let check = |regions: &[&GuestMemoryRegionState], device_states: &DevicesState| {
            let mut microvm_state = MicrovmState {
                device_states: device_states.clone(),
                vcpu_states: vec![VcpuState::default()],
                ..Default::default()
            };
            microvm_state.vm_state.memory.regions = regions.iter().copied().cloned().collect();
            snapshot_state_sanity_check(&microvm_state)
        };

        check(&[&dram], &without_device).unwrap();
        assert_eq!(
            check(&[&dram, &hotpluggable], &without_device),
            Err(SnapShotStateSanityCheckError::HotpluggableMemoryMismatch)
        );
        for mut vmm in [default_vmm(), default_vmm_with_pci()] {
            insert_virtio_mem_device(
                &mut vmm,
                &mut default_kernel_cmdline(),
                &mut EventManager::new().unwrap(),
                MemoryHotplugConfig {
                    total_size_mib: 1024,
                    block_size_mib: 2,
                    slot_size_mib: 128,
                },
            );
            let with_device = vmm.device_manager.save();

            check(&[&dram, &hotpluggable], &with_device).unwrap();
            assert_eq!(
                check(&[&dram], &with_device),
                Err(SnapShotStateSanityCheckError::HotpluggableMemoryMismatch)
            );
            assert_eq!(
                check(&[&dram, &hotpluggable, &hotpluggable], &with_device),
                Err(SnapShotStateSanityCheckError::HotpluggableMemoryMismatch)
            );
            assert_eq!(
                check(&[&dram, &small_slots], &with_device),
                Err(SnapShotStateSanityCheckError::MemoryHotplugRegionMismatch)
            );
        }
    }

    #[test]
    fn test_snapshot_state_sanity_check_device_addresses() {
        for mut vmm in [default_vmm(), default_vmm_with_hotplug_ports(1)] {
            // A balloon device needs no tap device, so the test runs unprivileged.
            let mut event_manager = EventManager::new().unwrap();
            let mut cmdline = default_kernel_cmdline();
            let balloon_config = BalloonDeviceConfig {
                amount_mib: 0,
                deflate_on_oom: false,
                stats_polling_interval_s: 0,
                free_page_hinting: false,
                free_page_reporting: false,
            };
            insert_balloon_device(&mut vmm, &mut cmdline, &mut event_manager, balloon_config);

            let mut microvm_state = MicrovmState {
                device_states: vmm.device_manager.save(),
                vcpu_states: vec![VcpuState::default()],
                ..Default::default()
            };
            microvm_state.vm_state.memory.regions = vec![GuestMemoryRegionState {
                base_address: 0,
                size: 0x20000,
                region_type: GuestRegionType::Dram,
                plugged: vec![true],
            }];
            snapshot_state_sanity_check(&microvm_state).unwrap();

            // A range ending exactly at the window's end is valid: the allocator can hand
            // out the window's last byte.
            match &mut microvm_state.device_states.virtio_state {
                VirtioDevicesState::Mmio(devices) => {
                    devices
                        .balloon_device
                        .as_mut()
                        .unwrap()
                        .transport_state
                        .device_info
                        .addr =
                        crate::arch::MEM_32BIT_DEVICES_END - crate::device_manager::mmio::MMIO_LEN;
                }
                VirtioDevicesState::Pci(pci_state) => {
                    pci_state
                        .virtio_devices
                        .balloon_device
                        .as_mut()
                        .unwrap()
                        .transport_state
                        .bar_address = crate::arch::MEM_32BIT_DEVICES_END - CAPABILITY_BAR_SIZE;
                }
            }
            snapshot_state_sanity_check(&microvm_state).unwrap();

            // The root port's MSI-X BAR is validated too; an unconfigured BAR reads back as
            // 0, below the window. Restore the bars afterwards so the balloon loop below does
            // not depend on the order the check walks the devices. A fn because the `&mut
            // Bars` cannot stay borrowed across the sanity check.
            fn root_port_bars(
                state: &mut DevicesState,
            ) -> Option<&mut crate::pci::configuration::Bars> {
                match &mut state.virtio_state {
                    VirtioDevicesState::Mmio(_) => None,
                    VirtioDevicesState::Pci(pci_state) => Some(&mut pci_state.root_ports[0].bars),
                }
            }
            if let Some(bars) = root_port_bars(&mut microvm_state.device_states) {
                let saved_bars = std::mem::take(bars);
                assert!(matches!(
                    snapshot_state_sanity_check(&microvm_state),
                    Err(SnapShotStateSanityCheckError::PciBarAddressOutOfWindow(0))
                ));
                *root_port_bars(&mut microvm_state.device_states).unwrap() = saved_bars;
            }

            // Addresses a malformed snapshot could carry: below the window, past its end, and
            // one whose end overflows u64.
            for addr in [
                crate::arch::MEM_32BIT_DEVICES_START - 1,
                crate::arch::MEM_32BIT_DEVICES_END,
                u64::MAX,
            ] {
                match &mut microvm_state.device_states.virtio_state {
                    VirtioDevicesState::Mmio(devices) => {
                        devices
                            .balloon_device
                            .as_mut()
                            .unwrap()
                            .transport_state
                            .device_info
                            .addr = addr;
                    }
                    VirtioDevicesState::Pci(pci_state) => {
                        pci_state
                            .virtio_devices
                            .balloon_device
                            .as_mut()
                            .unwrap()
                            .transport_state
                            .bar_address = addr;
                    }
                }
                assert!(matches!(
                    snapshot_state_sanity_check(&microvm_state),
                    Err(
                        SnapShotStateSanityCheckError::VirtioMmioRangeOutOfWindow(a, _)
                            | SnapShotStateSanityCheckError::PciBarAddressOutOfWindow(a)
                    ) if a == addr
                ));
            }

            // A zero-length range is rejected even at a valid address: the allocator only
            // hands out MMIO_LEN-sized ranges.
            if let VirtioDevicesState::Mmio(devices) = &mut microvm_state.device_states.virtio_state
            {
                let device_info = &mut devices
                    .balloon_device
                    .as_mut()
                    .unwrap()
                    .transport_state
                    .device_info;
                device_info.addr = crate::arch::MEM_32BIT_DEVICES_START;
                device_info.len = 0;
                assert!(matches!(
                    snapshot_state_sanity_check(&microvm_state),
                    Err(SnapShotStateSanityCheckError::VirtioMmioRangeOutOfWindow(
                        crate::arch::MEM_32BIT_DEVICES_START,
                        0
                    ))
                ));
            }
        }
    }

    #[test]
    fn test_snapshot_state_sanity_check_pmem_addresses() {
        for mut vmm in [default_vmm(), default_vmm_with_pci()] {
            let pmem_config = PmemConfig {
                id: String::from("pmem"),
                path_on_host: String::new(),
                root_device: false,
                read_only: false,
                rate_limiter: None,
            };
            // A pmem device needs no tap device, so the test runs unprivileged. Its saved
            // state only records the backing file path, so the file need not outlive the
            // save.
            insert_pmem_devices(
                &mut vmm,
                &mut default_kernel_cmdline(),
                &mut EventManager::new().unwrap(),
                vec![pmem_config],
            );

            let mut microvm_state = MicrovmState {
                device_states: vmm.device_manager.save(),
                vcpu_states: vec![VcpuState::default()],
                ..Default::default()
            };
            microvm_state.vm_state.memory.regions = vec![GuestMemoryRegionState {
                base_address: 0,
                size: 0x20000,
                region_type: GuestRegionType::Dram,
                plugged: vec![true],
            }];
            snapshot_state_sanity_check(&microvm_state).unwrap();

            fn config_space(microvm_state: &mut MicrovmState) -> &mut ConfigSpace {
                match &mut microvm_state.device_states.virtio_state {
                    VirtioDevicesState::Mmio(devices) => {
                        &mut devices.pmem_devices[0].device_state.config_space
                    }
                    VirtioDevicesState::Pci(pci_state) => {
                        &mut pci_state.virtio_devices.pmem_devices[0]
                            .device_state
                            .config_space
                    }
                }
            }
            let size = config_space(&mut microvm_state).size;

            // A region ending exactly at the window's end is valid: the allocator can hand
            // out the window's last byte.
            config_space(&mut microvm_state).start = crate::arch::PAST_64BITS_MMIO_END - size;
            snapshot_state_sanity_check(&microvm_state).unwrap();

            // Starts a malformed snapshot could carry: below the window, past its end, and one
            // whose end overflows u64.
            for start in [
                crate::arch::FIRST_ADDR_PAST_64BITS_MMIO - 1,
                crate::arch::PAST_64BITS_MMIO_END,
                u64::MAX,
            ] {
                config_space(&mut microvm_state).start = start;
                assert_eq!(
                    snapshot_state_sanity_check(&microvm_state),
                    Err(SnapShotStateSanityCheckError::PmemRegionOutOfWindow(
                        start, size
                    ))
                );
            }

            // A zero-sized region's end would precede its start, and freeing it on drop
            // would panic.
            *config_space(&mut microvm_state) = ConfigSpace {
                start: crate::arch::FIRST_ADDR_PAST_64BITS_MMIO,
                size: 0,
            };
            assert_eq!(
                snapshot_state_sanity_check(&microvm_state),
                Err(SnapShotStateSanityCheckError::PmemRegionOutOfWindow(
                    crate::arch::FIRST_ADDR_PAST_64BITS_MMIO,
                    0
                ))
            );
        }
    }

    #[test]
    fn test_snapshot_state_sanity_check_vmclock_address() {
        let vmm = default_vmm();
        let mut microvm_state = MicrovmState {
            device_states: vmm.device_manager.save(),
            vcpu_states: vec![VcpuState::default()],
            ..Default::default()
        };
        microvm_state.vm_state.memory.regions = vec![GuestMemoryRegionState {
            base_address: 0,
            size: 0x20000,
            region_type: GuestRegionType::Dram,
            plugged: vec![true],
        }];
        snapshot_state_sanity_check(&microvm_state).unwrap();

        // Addresses ending exactly at the window's end are valid; see the device address test.
        microvm_state.device_states.acpi_state.vmclock.guest_address =
            crate::arch::SYSTEM_MEM_END - u64::from(VMCLOCK_SIZE);
        snapshot_state_sanity_check(&microvm_state).unwrap();

        for addr in [
            crate::arch::SYSTEM_MEM_START - 1,
            crate::arch::SYSTEM_MEM_END,
            u64::MAX,
        ] {
            microvm_state.device_states.acpi_state.vmclock.guest_address = addr;
            assert_eq!(
                snapshot_state_sanity_check(&microvm_state),
                Err(SnapShotStateSanityCheckError::VmClockAddressOutOfWindow(
                    addr
                ))
            );
        }
    }

    #[test]
    fn test_diff_snapshot_after_untracked_device() {
        let mut vmm = default_vmm();
        vmm.instance_info.state = crate::vmm_config::instance_info::VmState::Paused;
        let vm_info = VmInfo::from(&vmm);
        let snapshot_file = TempFile::new().unwrap();
        let mem_file = TempFile::new().unwrap();
        let mut params = CreateSnapshotParams {
            snapshot_type: SnapshotType::Diff,
            snapshot_path: snapshot_file.as_path().to_path_buf(),
            mem_file_path: mem_file.as_path().to_path_buf(),
            sync_snapshot_files: false,
        };
        let diff_rejected = |vmm: &mut Vmm, params: &CreateSnapshotParams| {
            matches!(
                create_snapshot(vmm, &vm_info, params),
                Err(CreateSnapshotError::MicrovmState(MicrovmStateError::NotAllowed(msg)))
                    if msg.starts_with("Diff snapshots are not allowed")
            )
        };

        // As if a passthrough device was hot-plugged and unplugged
        vmm.can_create_diff_snapshots = false;
        assert!(diff_rejected(&mut vmm, &params));

        // A failed Full snapshot does not count
        params.snapshot_type = SnapshotType::Full;
        params.mem_file_path = "/nonexistent/mem".into();
        create_snapshot(&mut vmm, &vm_info, &params).unwrap_err();
        params.snapshot_type = SnapshotType::Diff;
        params.mem_file_path = mem_file.as_path().to_path_buf();
        assert!(diff_rejected(&mut vmm, &params));

        params.snapshot_type = SnapshotType::Full;
        create_snapshot(&mut vmm, &vm_info, &params).unwrap();
        params.snapshot_type = SnapshotType::Diff;
        create_snapshot(&mut vmm, &vm_info, &params).unwrap();
    }

    /// Restoring with `SharedMemfd` hands the handler the uffd and then the memfd, one memfd
    /// as large as guest memory, laid out like the memory file.
    #[test]
    fn test_guest_memory_from_uffd_shared_memfd() {
        let mem_state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    base_address: 0,
                    size: 0x20000,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
                GuestMemoryRegionState {
                    base_address: 0x100000,
                    size: 0x10000,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
            ],
        };

        let uds_path = TempFile::new().unwrap();
        let uds_path = uds_path.as_path();
        std::fs::remove_file(uds_path).unwrap();
        let listener = UnixListener::bind(uds_path).expect("Cannot bind to socket path");

        let (guest_memory, uffd) =
            guest_memory_from_shared_memfd(uds_path, &mem_state, false, HugePageConfig::None)
                .unwrap();
        let uffd = uffd.unwrap();
        let (mappings, files) = receive_handshake(&listener);

        assert_eq!(
            mappings,
            Handshake::new(guest_memory.iter(), HugePageConfig::None).regions
        );
        assert_eq!(files.len(), 2);
        // The uffd is an anonymous inode, the memfd a regular (shmem) file as large as all the
        // regions together.
        assert!(!files[0].metadata().unwrap().file_type().is_file());
        let memfd = &files[1];
        assert!(memfd.metadata().unwrap().file_type().is_file());
        assert_eq!(memfd.metadata().unwrap().len(), 0x30000);

        // What is written through the memfd is what the guest sees, at the region's offset.
        let page_size = crate::arch::host_page_size();
        let pattern = vec![0xABu8; page_size];
        memfd.write_all_at(&pattern, 0x20000).unwrap();
        let mut read_back = vec![0u8; page_size];
        guest_memory[1]
            .read_slice(&mut read_back, MemoryRegionAddress(0))
            .unwrap();
        assert_eq!(read_back, pattern);

        // Without sharing, the handshake carries the uffd alone.
        drop(uffd);
        let (_, uffd) =
            guest_memory_from_uffd(uds_path, &mem_state, false, HugePageConfig::None).unwrap();
        let (_, files) = receive_handshake(&listener);
        assert!(uffd.is_some());
        assert_eq!(files.len(), 1);
        assert!(!files[0].metadata().unwrap().file_type().is_file());
    }
}
