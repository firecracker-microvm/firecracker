// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

mod msi;
pub(crate) mod peer_dma;

use std::ops::DerefMut;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, Barrier};

use arrayvec::ArrayVec;
use kvm_bindings::{
    KVM_MEM_READONLY, kvm_create_device, kvm_device_type_KVM_DEV_TYPE_VFIO,
    kvm_userspace_memory_region,
};
use vfio_bindings::bindings::vfio::*;
pub use vfio_ioctls::{
    VfioContainer, VfioDevice as InternalVfioDevice, VfioDeviceFd, VfioRegionInfoCap,
    VfioRegionInfoCapSparseMmap, VfioRegionSparseMmapArea,
};
use vm_allocator::{AddressAllocator, AllocPolicy, RangeInclusive};
use vm_memory::{GuestMemoryBackend, GuestMemoryRegion};
use zerocopy::IntoBytes;

use crate::arch::host_page_size;
use crate::logger::{debug, error, warn};
use crate::pci::configuration::{
    BAR0_REG_IDX, Bars, COMMAND_BUS_MASTER_ENABLE, COMMAND_INTX_DISABLE, COMMAND_IO_SPACE_ENABLE,
    COMMAND_MEMORY_SPACE_ENABLE, COMMAND_REG, NUM_BAR_REGS, ROM_BAR_REG,
};
use crate::pci::msix::{MsixCap, MsixConfig};
use crate::pci::{PciCapabilityId, PciDevice, PciExpressCapabilityId, PciSBDF};
use crate::utils::{
    align_down_host_page, align_up_host_page, is_host_page_aligned, offset_from_lower_host_page,
    u64_to_usize, usize_to_u64,
};
use crate::vmm_config::device_passthrough::DevicePassthroughConfig;
use crate::vstate::bus::{BusDevice, BusError};
use crate::vstate::interrupts::InterruptError;
use crate::vstate::memory::{GuestMemoryMmap, GuestRegionType};
use crate::vstate::resources::ResourceAllocator;
use crate::vstate::vm::{KvmVm, VmError};

// Number of 4 byte registers in the config space
const PCI_CONFIG_SPACE_REGS: u16 = 1024;
// Capability register offset in the PCI config space.
const PCI_CONFIG_CAPABILITY_OFFSET: u32 = 0x34;
// Extended capabilities register offset in the PCI config space.
const PCI_CONFIG_EXTENDED_CAPABILITY_OFFSET: u16 = 0x100;
// IO BAR when first BAR bit is 1.
const PCI_CONFIG_IO_BAR: u32 = 1 << 0;
// 64-bit memory bar flag.
const PCI_CONFIG_MEMORY_BAR_64BIT: u32 = 1 << 2;
// Prefetchable BAR bit
const PCI_CONFIG_BAR_PREFETCHABLE: u32 = 1 << 3;
// The shared PCI masks describe a dword whose low half is the command register.
#[expect(clippy::cast_possible_truncation)]
const PCI_COMMAND_MEMORY: u16 = COMMAND_MEMORY_SPACE_ENABLE as u16;
#[expect(clippy::cast_possible_truncation)]
const PCI_COMMAND_MASTER: u16 = COMMAND_BUS_MASTER_ENABLE as u16;
const _: () = assert!((COMMAND_MEMORY_SPACE_ENABLE | COMMAND_BUS_MASTER_ENABLE) <= u16::MAX as u32);

/// VfioError
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum VfioError {
    /// Failed to allocate guest address for BAR
    BarAllocation,
    /// IOMMUFD error: {0}
    Iommufd(#[from] iommufd_ioctls::IommufdError),
    /// Peer BAR mapping error: {0}
    PeerDma(#[from] std::io::Error),
    /// Mmap failed: {0:?}
    Mmap(std::io::Error),
    /// Failed to allocate KVM slot
    KvmSlot,
    /// Failed to set KVM user memory region: {0}
    SetUserMemoryRegion(VmError),
    /// Failed to move MMIO bus range: {0}
    MoveBusRange(BusError),
    /// vfio-ioctls crate error: {0}
    VfioIoctls(#[from] vfio_ioctls::VfioError),
    /// Cannot create Msix vector group: {0}
    MsixConfig(#[from] InterruptError),
    /// Device provides neither usable MSI nor MSI-X interrupts
    NoSupportedIrq,
    /// Could not bind VFIO MSI eventfds: {0}
    SetMsiIrqs(std::io::Error),
    /// VFIO could allocate only {available} of {requested} requested MSI vectors
    NotEnoughMsiVectors {
        /// Number of vectors requested from VFIO.
        requested: usize,
        /// Number of vectors the host could allocate.
        available: usize,
    },
    /// Device does not provide MSIx irq
    NoMsixIrq,
    /// KVM failed to create KVM_DEV_TYPE_VFIO device: {0}
    KvmCreateVfioDevice(kvm_ioctls::Error),
    /// BAR{0} MSI-X table at offset {1:#x} size {2:#x} does not fit in region of size {3:#x}
    MsixTableOutOfRange(u8, u64, u64, u64),
    /// BAR{0} sparse mmap area at offset {1:#x} size {2:#x} does not fit in region of size {3:#x}
    SparseMmapAreaOutOfRange(u8, u64, u64, u64),
    /// BAR{0} sparse mmap area at gpa {1:#x} size {2:#x} overlaps MSI-X at gpa {3:#x} size {4:#x}
    SparseMmapAreaOverlapsMsixTable(u8, u64, u64, u64, u64),
}

/// BAR slot in an explicitly configured endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum BarSlot {
    Bar(u8),
}
/// Allocator window selected by the BAR's PCI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BarWindow {
    Mmio32,
    Mmio64,
}
/// Hardware requirement used by static graph resource allocation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BarRequirement {
    pub slot: BarSlot,
    pub size: u64,
    pub window: BarWindow,
}

/// An opened upstream VFIO device whose guest BAR addresses have not been assigned.
pub(crate) struct PreparedVfioDevice {
    config: DevicePassthroughConfig,
    device: InternalVfioDevice,
    bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize],
    config_space: [u32; PCI_CONFIG_SPACE_REGS as usize],
    peer: Option<VfioPeerDevice>,
}
impl PreparedVfioDevice {
    pub(crate) fn new(
        container: &Arc<VfioContainer>,
        config: DevicePassthroughConfig,
    ) -> Result<Self, VfioError> {
        Self::with_ops(container.clone(), config, None)
    }
    pub(crate) fn with_peer(
        context: Arc<peer_dma::PeerContext>,
        config: DevicePassthroughConfig,
    ) -> Result<Self, VfioError> {
        Self::with_ops(context.ops.clone(), config, Some(context))
    }
    fn with_ops(
        ops: Arc<dyn vfio_ioctls::VfioOps>,
        config: DevicePassthroughConfig,
        peer_context: Option<Arc<peer_dma::PeerContext>>,
    ) -> Result<Self, VfioError> {
        let sysfs_path = format!("/sys/bus/pci/devices/{}", config.sbdf);
        debug!("Opening device at path: {}", sysfs_path);
        let device = InternalVfioDevice::new(Path::new(&sysfs_path), ops)?;
        vfio_device_reset_command_reg(&device);
        device.reset();
        let peer = peer_context
            .map(|context| VfioPeerDevice::new(context, &device))
            .transpose()?;
        let mut config_space = [0_u32; PCI_CONFIG_SPACE_REGS as usize];
        let bytes = config_space.as_mut_bytes();
        let config_size = device.get_region_size(VFIO_PCI_CONFIG_REGION_INDEX);
        let len = u64_to_usize(config_size.min(usize_to_u64(bytes.len())));
        device.region_read(VFIO_PCI_CONFIG_REGION_INDEX, &mut bytes[..len], 0);
        let bar_infos = std::array::from_fn(|i| VfioBarInfo {
            bar_value: config_space[usize::from(BAR0_REG_IDX) + i],
            flags: device.get_region_flags(u32::try_from(i).unwrap()),
            size: device.get_region_size(u32::try_from(i).unwrap()),
            offset: device.get_region_offset(u32::try_from(i).unwrap()),
            caps: device.get_region_caps(u32::try_from(i).unwrap()),
        });
        Ok(Self {
            config,
            device,
            bar_infos,
            config_space,
            peer,
        })
    }
    pub(crate) fn requirements(&self) -> Vec<BarRequirement> {
        let mut requirements = Vec::new();
        let mut index = 0u8;
        while index < NUM_BAR_REGS {
            let info = &self.bar_infos[usize::from(index)];
            let wide = info.bar_value & PCI_CONFIG_MEMORY_BAR_64BIT != 0;
            if wide && index == NUM_BAR_REGS - 1 {
                break;
            }
            if info.size.is_power_of_two() && info.bar_value & PCI_CONFIG_IO_BAR == 0 {
                requirements.push(BarRequirement {
                    slot: BarSlot::Bar(index),
                    size: info.size,
                    window: if wide && info.bar_value & PCI_CONFIG_BAR_PREFETCHABLE != 0 {
                        BarWindow::Mmio64
                    } else {
                        BarWindow::Mmio32
                    },
                });
            }
            index += if wide { 2 } else { 1 };
        }
        requirements
    }
    pub(crate) fn finish(
        self,
        vm: &Arc<KvmVm>,
        sbdf: PciSBDF,
        placements: &[(BarSlot, u64)],
        reservations: Arc<StaticBarReservations>,
    ) -> Result<VfioDevice, VfioError> {
        let mut bars = Bars::default();
        for &(BarSlot::Bar(index), addr) in placements {
            let info = &self.bar_infos[usize::from(index)];
            let prefetch = (info.bar_value & PCI_CONFIG_BAR_PREFETCHABLE != 0).into();
            if info.bar_value & PCI_CONFIG_MEMORY_BAR_64BIT != 0 {
                bars.set_bar_64(index, addr, info.size, prefetch);
            } else {
                bars.set_bar_32(
                    index,
                    u32::try_from(addr).map_err(|_| VfioError::BarAllocation)?,
                    u32::try_from(info.size).map_err(|_| VfioError::BarAllocation)?,
                    prefetch,
                );
            }
        }
        vfio_finish_device(
            self,
            vm,
            sbdf,
            Some(VfioBars {
                guest_bars: bars,
                vmm_bars: bars,
                vm: vm.clone(),
                static_reservations: Some(reservations),
            }),
        )
    }
}

/// Each used BAR has exactly one emulated area covering the whole BAR.
pub type VfioBarEmulatedAreas = ArrayVec<VfioBarEmulatedArea, { NUM_BAR_REGS as usize }>;

/// Description of the BAR area where reads/writes are emulated. Since mmapped areas take
/// precedence, only accesses to the parts of the BAR which are not mmapped (including the MSIx
/// table) are trapped.
#[derive(Debug, Copy, Clone)]
pub struct VfioBarEmulatedArea {
    bar_idx: u8,
    /// GPA of the area
    pub gpa: u64,
    /// Size of the area
    pub size: u64,
}

/// Wrapper around `Bars` types to automate dropping
///
/// Static endpoints share ownership of bridge-sized reservations, including padding.
#[derive(Debug)]
pub(crate) struct StaticBarReservations {
    vm: Arc<KvmVm>,
    windows: Vec<(BarWindow, RangeInclusive)>,
}

impl StaticBarReservations {
    pub(crate) fn new(vm: Arc<KvmVm>, windows: Vec<(BarWindow, RangeInclusive)>) -> Self {
        Self { vm, windows }
    }
}

impl Drop for StaticBarReservations {
    fn drop(&mut self) {
        let mut allocator = self.vm.resource_allocator();
        for (kind, range) in self.windows.iter().rev() {
            let parent = match kind {
                BarWindow::Mmio32 => &mut allocator.mmio32_memory,
                BarWindow::Mmio64 => &mut allocator.mmio64_memory,
            };
            // Every exact extent is owned once, until its last endpoint is gone.
            parent.free(range).unwrap();
        }
    }
}

/// BAR registers and their allocator ownership.
#[derive(Debug)]
struct VfioBars {
    /// BARs as the guest sees them, with the addresses the guest wrote to their registers.
    guest_bars: Bars,
    /// BARs as the VMM uses them: the ranges handed out by the resource allocator, so they are the
    /// ones to give back on drop. They follow `guest_bars` on BAR relocation.
    vmm_bars: Bars,
    vm: Arc<KvmVm>,
    static_reservations: Option<Arc<StaticBarReservations>>,
}

impl VfioBars {
    fn new(
        vm: Arc<KvmVm>,
        bar_infos: &[VfioBarInfo; NUM_BAR_REGS as usize],
    ) -> Result<Self, VfioError> {
        let bars = {
            let mut resource_allocator_lock = vm.resource_allocator();
            let resource_allocator = resource_allocator_lock.deref_mut();
            vfio_allocate_memory_ranges_for_bars(resource_allocator, bar_infos)?
        };
        Ok(Self {
            guest_bars: bars,
            vmm_bars: bars,
            vm,
            static_reservations: None,
        })
    }
}

impl Drop for VfioBars {
    fn drop(&mut self) {
        if self.static_reservations.is_some() {
            return;
        }
        let mut resource_allocator_lock = self.vm.resource_allocator();
        let resource_allocator = resource_allocator_lock.deref_mut();
        vfio_deallocate_memory_ranges_for_bars(resource_allocator, &self.vmm_bars);
    }
}

/// Information about the bar mapping
#[derive(Debug, Copy, Clone)]
struct VfioBarMapping {
    kvm_slot: u32,
    kvm_flags: u32,
    gpa: u64,
    size: u64,
    hva: u64,
}

/// Container for everything MSIx related
#[derive(Debug)]
struct VfioMsixState {
    /// Register idx where the capability is in the configuration space
    register: u8,
    cap: MsixCap,
    config: MsixConfig,
}

/// Mask for specific register in the configuration space
#[derive(Debug)]
struct VfioRegisterMask {
    /// Register id to mask
    register: u16,
    /// Mask for bits which should remain intact.
    /// Applied as (R & mask) | value
    mask: u32,
    /// Value to use with the mask
    value: u32,
}

/// The VFIO device information
pub struct VfioDevice {
    /// Configuration with which the device was created
    pub config: DevicePassthroughConfig,
    /// SBDF of the device in the configuration space
    pub sbdf: PciSBDF,
    device: InternalVfioDevice,
    bars: VfioBars,
    bar_mappings: Vec<VfioBarMapping>,
    /// Areas of the BARs which are emulated instead of being mapped into the guest.
    pub emulated_areas: VfioBarEmulatedAreas,
    msix_state: Option<VfioMsixState>,
    msi_state: Option<msi::MsiState>,
    masks: Vec<VfioRegisterMask>,
    vm: Arc<KvmVm>,
    peer: Option<VfioPeerDevice>,
}

struct VfioPeerDevice {
    mappings: Vec<peer_dma::PeerDmaMapping>,
    command: Arc<VfioPciCommand>,
    context: Arc<peer_dma::PeerContext>,
    deferred_bus_master: bool,
}

impl VfioPeerDevice {
    fn new(
        context: Arc<peer_dma::PeerContext>,
        device: &InternalVfioDevice,
    ) -> Result<Self, VfioError> {
        let command = Arc::new(VfioPciCommand::new(device)?);
        let disabled = command.read_command()? & !(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER);
        write_checked_command(command.as_ref(), disabled)?;
        context
            .commands
            .lock()
            .unwrap()
            .push(Arc::downgrade(&command));
        Ok(Self {
            context,
            command,
            mappings: Vec::new(),
            deferred_bus_master: false,
        })
    }

    fn create_mappings(
        &self,
        bars: &Bars,
        device: &InternalVfioDevice,
    ) -> Result<Vec<peer_dma::PeerDmaMapping>, VfioError> {
        vfio_peer_bar_indices(bars)?
            .into_iter()
            .map(|index| {
                Ok(peer_dma::PeerDmaMapping::new(
                    &self.context,
                    device.as_raw_fd(),
                    u32::from(index),
                    0,
                    bars.get_bar_size(index),
                    bars.get_bar_addr(index),
                )?)
            })
            .collect()
    }
}

impl std::fmt::Debug for VfioDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VfioDevice")
            .field("config", &self.config)
            .field("sbdf", &self.sbdf)
            .finish()
    }
}

impl VfioDevice {
    /// Create new VfioDevice
    pub fn new(
        container: &Arc<VfioContainer>,
        vm: &Arc<KvmVm>,
        config: DevicePassthroughConfig,
        sbdf: PciSBDF,
    ) -> Result<VfioDevice, VfioError> {
        vfio_init_device(container, vm, config, sbdf)
    }

    fn distribute_access(&self, base: u64, offset: u64, len: usize) -> HandleBarAccessResult {
        vfio_distribute_emulated_access_optional(
            &self.emulated_areas,
            self.msix_state.as_ref().map(|state| &state.cap),
            base,
            offset,
            usize_to_u64(len),
        )
    }

    fn maybe_relocate_all_bars(&mut self) {
        vfio_maybe_relocate_all_bars(self);
    }

    fn validate_peer_mappings(&self) -> Result<(), VfioError> {
        if !self.config.peer_dma {
            return Ok(());
        }
        let peer = self
            .peer
            .as_ref()
            .expect("peer DMA requires an IOMMUFD context");
        // VFIO exports are revoked until memory decoding is enabled. Probe with
        // bus mastering off, unmap, then restore the initial guest command bits.
        vfio_probe_peer_bars(peer.command.as_ref(), || {
            let mut mappings = peer.create_mappings(&self.bars.vmm_bars, &self.device)?;
            unmap_peer_bars(&mut mappings)?;
            Ok(())
        })
    }

    pub(crate) fn quiesce_peer_dma(&self) {
        let peer = self
            .peer
            .as_ref()
            .expect("device belongs to the peer DMA context");
        if let Err(error) = vfio_stop_dma(peer.command.as_ref()) {
            error!(
                "[{}] Could not stop DMA during peer BAR teardown: {error}",
                self.config.id
            );
            // A reset can revoke BAR exports before other devices stop. Leave teardown
            // to kernel VFIO/IOMMU fd cleanup when the VMM cannot safely unmap them.
            std::process::exit(crate::FcExitCode::GenericError as i32);
        }
    }

    pub(crate) fn clear_peer_mappings(&mut self) {
        if let Err(error) = unmap_peer_bars(&mut self.peer.as_mut().unwrap().mappings) {
            error!(
                "[{}] Could not remove peer BAR mappings: {error}",
                self.config.id
            );
            // Keep DMA stopped and let the kernel release the remaining mappings.
            std::process::exit(crate::FcExitCode::GenericError as i32);
        }
    }

    fn write_peer_command(&mut self, offset: u8, data: &[u8]) {
        let context = self.peer.as_ref().unwrap().context.clone();
        let commands = context.commands.lock().unwrap();
        if !self.vm.device_failed()
            && let Err(error) = self.apply_peer_command(&commands, offset, data)
        {
            error!("[{}] Could not configure peer DMA: {error}", self.config.id);
            if let Err(error) = self.vm.request_device_failure() {
                error!("Could not signal VM shutdown: {error}");
            }
            if let Err(error) = vfio_stop_dma(self.peer.as_ref().unwrap().command.as_ref()) {
                error!("[{}] Could not stop DMA: {error}", self.config.id);
            }
        }
    }

    fn apply_peer_command(
        &mut self,
        commands: &[std::sync::Weak<VfioPciCommand>],
        offset: u8,
        data: &[u8],
    ) -> Result<(), VfioError> {
        let start = usize::from(offset);
        let command_len = data.len().min(size_of::<u16>().saturating_sub(start));
        if command_len != 0 {
            let peer = self.peer.as_mut().unwrap();
            let previous = peer.command.read_command()?;
            let guest_command = previous
                | if peer.deferred_bus_master {
                    PCI_COMMAND_MASTER
                } else {
                    0
                };
            let mut command = guest_command.to_le_bytes();
            command[start..start + command_len].copy_from_slice(&data[..command_len]);
            let requested = u16::from_le_bytes(command);
            let was_enabled = previous & PCI_COMMAND_MEMORY != 0;
            let will_enable = requested & PCI_COMMAND_MEMORY != 0;
            // Keep the guest's command bit visible, but stage bus mastering until the
            // exporting device's BARs have been imported.
            let physical = peer_physical_command(requested, self.config.peer_dma);

            if !was_enabled && will_enable {
                // Static BAR addresses are fixed. Finish any outstanding BAR sizing probe.
                self.bars.guest_bars = self.bars.vmm_bars;
            }
            if self.config.peer_dma && was_enabled != will_enable {
                let devices: Vec<_> = commands
                    .iter()
                    .filter_map(std::sync::Weak::upgrade)
                    .collect();
                let target = peer.command.clone();
                with_peer_dma_quiesced(devices.iter().map(Arc::as_ref), target.as_ref(), || {
                    if will_enable {
                        // Keep initiators stopped while a partially installed set can roll back.
                        let mut mappings = Vec::new();
                        let result =
                            vfio_enable_peer_memory(peer.command.as_ref(), physical, || {
                                mappings =
                                    peer.create_mappings(&self.bars.vmm_bars, &self.device)?;
                                Ok(())
                            });
                        // Keep any imports alive if the final bus-master write failed.
                        peer.mappings = mappings;
                        result
                    } else {
                        // The kernel can revoke exports as soon as decoding is disabled.
                        write_checked_command(peer.command.as_ref(), physical)?;
                        unmap_peer_bars(&mut peer.mappings)?;
                        Ok(())
                    }
                })?;
            } else {
                write_checked_command(peer.command.as_ref(), physical)?;
            }
            peer.deferred_bus_master = physical != requested;
        }

        // Status has write-one-to-clear bits. Forward these bytes once.
        if command_len < data.len() {
            self.device.region_write(
                VFIO_PCI_CONFIG_REGION_INDEX,
                &data[command_len..],
                u64::from(COMMAND_REG) * 4 + usize_to_u64(start + command_len),
            );
        }
        Ok(())
    }
}

fn unmap_peer_bars(mappings: &mut Vec<peer_dma::PeerDmaMapping>) -> std::io::Result<()> {
    for mapping in mappings.iter_mut() {
        mapping.unmap()?;
    }
    mappings.clear();
    Ok(())
}

impl Drop for VfioDevice {
    fn drop(&mut self) {
        if self
            .peer
            .as_ref()
            .is_some_and(|peer| !peer.mappings.is_empty())
        {
            self.quiesce_peer_dma();
            self.clear_peer_mappings();
        }
        vfio_deinit_device(self);
    }
}

// Internal type for distributing the emulated area accesses
// between different components
#[derive(Debug)]
enum HandleBarAccessResult {
    // Access partially overlaps MSIx table
    PartialOverlap,
    // Need to access MSIx table at some offset
    MsixTable(u64),
    // Need to pass access to the device to the specific BAR at specific offset
    Device { bar_idx: u8, offset: u64 },
    // The access is targeting area outside registered BARs
    Unhandled,
}

// Distribute BAR access aiming at the BAR containing MSIx table.
fn vfio_distribute_msix_access(
    emulated_area: &VfioBarEmulatedArea,
    msix_cap: &MsixCap,
    base: u64,
    offset: u64,
    data_len: u64,
) -> HandleBarAccessResult {
    // SAFETY: if this is ever hit it would mean we have a bug in the code which adds
    // VfioBarEmulatedArea into the MmioBus.
    assert_eq!(emulated_area.gpa, base);

    let data_start = offset;
    let data_end = offset + data_len;

    // Layers above must ensure this
    assert!(data_end <= emulated_area.size);

    let (t_off, t_size) = msix_cap.table_bar_offset_and_size();
    let (t_start, t_size) = (t_off as u64, t_size as u64);
    let t_end = t_start + t_size;
    if t_start <= data_start && data_end <= t_end {
        return HandleBarAccessResult::MsixTable(offset - t_start);
    }
    // Reject partial overlap with table.
    // This should not happen in normal operations, but malicious
    // driver can try this.
    // In this case it should be fine to ignore the access altogether
    if data_start < t_end && t_start < data_end {
        return HandleBarAccessResult::PartialOverlap;
    }

    HandleBarAccessResult::Device {
        bar_idx: emulated_area.bar_idx,
        offset,
    }
}

// Distribute BAR access aiming at the emulated areas
#[cfg(test)]
fn vfio_distribute_emulated_access(
    emulated_areas: &[VfioBarEmulatedArea],
    msix_cap: &MsixCap,
    base: u64,
    offset: u64,
    data_len: u64,
) -> HandleBarAccessResult {
    vfio_distribute_emulated_access_optional(emulated_areas, Some(msix_cap), base, offset, data_len)
}

fn vfio_distribute_emulated_access_optional(
    emulated_areas: &[VfioBarEmulatedArea],
    msix_cap: Option<&MsixCap>,
    base: u64,
    offset: u64,
    data_len: u64,
) -> HandleBarAccessResult {
    for area in emulated_areas.iter() {
        if area.gpa == base {
            if offset
                .checked_add(data_len)
                .is_none_or(|end| end > area.size)
            {
                return HandleBarAccessResult::Unhandled;
            }
            let result = if let Some(msix_cap) = msix_cap
                && area.bar_idx == msix_cap.table_bir()
            {
                vfio_distribute_msix_access(area, msix_cap, base, offset, data_len)
            } else {
                HandleBarAccessResult::Device {
                    bar_idx: area.bar_idx,
                    offset,
                }
            };
            return result;
        }
    }
    // All accesses must land within an emulated area
    // but there is a race condition which `Bus` dispatch code does not handle right now that can
    // sneak invalid `base` into dispatch code. Until we figure out how to handle this in the
    // `Bus`, we have to have a workaround here.
    HandleBarAccessResult::Unhandled
}

impl BusDevice for VfioDevice {
    fn read(&mut self, base: u64, offset: u64, data: &mut [u8]) {
        match self.distribute_access(base, offset, data.len()) {
            HandleBarAccessResult::PartialOverlap => {
                warn!(
                    "[{}] BusDevice::read ignoring read with partial overlap: base: {base:#x} \
                     offset: {offset:#x}",
                    self.config.id
                );
                data.fill(0);
            }
            HandleBarAccessResult::MsixTable(offset) => {
                self.msix_state
                    .as_mut()
                    .unwrap()
                    .config
                    .read_table(offset, data);
            }
            HandleBarAccessResult::Device { bar_idx, offset } => {
                let region_size = self.device.get_region_size(bar_idx as u32);
                // If this ever fires, we have a bug in emulated area calculation code since
                // the area expands past the region end
                assert!(offset + usize_to_u64(data.len()) <= region_size);
                self.device.region_read(bar_idx as u32, data, offset);
            }
            HandleBarAccessResult::Unhandled => {
                warn!(
                    "[{}] Skipping read from the area outside any registered BAR: {:#x}@{:#x}",
                    self.config.id,
                    data.len(),
                    base
                );
            }
        }
    }

    fn write(&mut self, base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        match self.distribute_access(base, offset, data.len()) {
            HandleBarAccessResult::PartialOverlap => {
                warn!(
                    "[{}] BusDevice::write ignoring write with partial overlap: base: {base:#x} \
                     offset: {offset:#x}",
                    self.config.id
                );
            }
            HandleBarAccessResult::MsixTable(offset) => {
                self.msix_state
                    .as_mut()
                    .unwrap()
                    .config
                    .write_table(offset, data);
            }
            HandleBarAccessResult::Device { bar_idx, offset } => {
                let region_size = self.device.get_region_size(bar_idx as u32);
                // If this ever fires, we have a bug in emulated area calculation code since
                // the area expands past the region end
                assert!(offset + usize_to_u64(data.len()) <= region_size);
                self.device.region_write(bar_idx as u32, data, offset);
            }
            HandleBarAccessResult::Unhandled => {
                warn!(
                    "[{}] Skipping write to the area outside any registered BAR: {:#x}@{:#x}",
                    self.config.id,
                    data.len(),
                    base
                );
            }
        }
        None
    }
}

fn vfio_device_memory_space_enabled(device: &InternalVfioDevice) -> bool {
    let mut command = [0u8; 2];
    device.region_read(
        VFIO_PCI_CONFIG_REGION_INDEX,
        &mut command,
        u64::from(COMMAND_REG) * 4,
    );
    u32::from(u16::from_le_bytes(command)) & COMMAND_MEMORY_SPACE_ENABLE != 0
}

trait PciCommandAccess {
    fn read_command(&self) -> std::io::Result<u16>;
    fn write_command(&self, command: u16) -> std::io::Result<()>;
}

struct VfioPciCommand {
    fd: OwnedFd,
    offset: libc::off_t,
}

impl VfioPciCommand {
    fn new(device: &InternalVfioDevice) -> std::io::Result<Self> {
        let region = VFIO_PCI_CONFIG_REGION_INDEX;
        let command = u64::from(COMMAND_REG) * 4;
        let flags = VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE;
        if device.get_region_flags(region) & flags != flags
            || device.get_region_size(region) < command + 2
        {
            return Err(std::io::Error::other(
                "cannot access the VFIO PCI command register",
            ));
        }
        let offset = device
            .get_region_offset(region)
            .checked_add(command)
            .and_then(|offset| libc::off_t::try_from(offset).ok())
            .ok_or_else(|| std::io::Error::other("VFIO PCI command offset overflow"))?;
        // SAFETY: device keeps its fd open until the duplicate has been created.
        let fd = unsafe { BorrowedFd::borrow_raw(device.as_raw_fd()) }.try_clone_to_owned()?;
        Ok(Self { fd, offset })
    }
}

impl PciCommandAccess for VfioPciCommand {
    fn read_command(&self) -> std::io::Result<u16> {
        let mut command = [0u8; 2];
        // SAFETY: the VFIO fd is live and command is writable for the supplied length.
        let result = unsafe {
            libc::pread(
                self.fd.as_raw_fd(),
                command.as_mut_ptr().cast(),
                command.len(),
                self.offset,
            )
        };
        match result {
            2 => Ok(u16::from_le_bytes(command)),
            ..0 => Err(std::io::Error::last_os_error()),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short VFIO PCI command read",
            )),
        }
    }

    fn write_command(&self, command: u16) -> std::io::Result<()> {
        let command = command.to_le_bytes();
        // SAFETY: the VFIO fd is live and command is readable for the supplied length.
        let result = unsafe {
            libc::pwrite(
                self.fd.as_raw_fd(),
                command.as_ptr().cast(),
                command.len(),
                self.offset,
            )
        };
        match result {
            2 => Ok(()),
            ..0 => Err(std::io::Error::last_os_error()),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short VFIO PCI command write",
            )),
        }
    }
}

fn vfio_stop_dma(device: &impl PciCommandAccess) -> std::io::Result<()> {
    let command = device.read_command()?;
    if command & PCI_COMMAND_MASTER != 0 {
        device.write_command(command & !PCI_COMMAND_MASTER)?;
        if device.read_command()? & PCI_COMMAND_MASTER != 0 {
            return Err(std::io::Error::other("PCI bus mastering remains enabled"));
        }
    }
    Ok(())
}

fn with_peer_dma_quiesced<'a, D: PciCommandAccess + 'a>(
    devices: impl IntoIterator<Item = &'a D>,
    target: &D,
    operation: impl FnOnce() -> Result<(), VfioError>,
) -> Result<(), VfioError> {
    let mut resume = Vec::new();
    for device in devices {
        let command = device.read_command()?;
        if command & PCI_COMMAND_MASTER != 0 {
            vfio_stop_dma(device)?;
            if !std::ptr::eq(device, target) {
                resume.push((device, command));
            }
        }
    }
    operation()?;
    for (device, command) in resume {
        write_checked_command(device, command)?;
    }
    Ok(())
}

fn peer_physical_command(requested: u16, exports_bars: bool) -> u16 {
    if exports_bars && requested & PCI_COMMAND_MEMORY == 0 {
        requested & !PCI_COMMAND_MASTER
    } else {
        requested
    }
}

fn write_checked_command(device: &impl PciCommandAccess, command: u16) -> std::io::Result<()> {
    device.write_command(command)?;
    if !vfio_command_matches(device, command)? {
        return Err(std::io::Error::other("VFIO did not accept the PCI command"));
    }
    Ok(())
}

fn vfio_peer_bar_indices(
    bars: &Bars,
) -> Result<ArrayVec<u8, { NUM_BAR_REGS as usize }>, VfioError> {
    let indices: ArrayVec<_, { NUM_BAR_REGS as usize }> = (0..NUM_BAR_REGS)
        .filter(|&index| {
            if !bars.bar_idx_valid(index) {
                return false;
            }
            let bar = bars.bars[usize::from(index)];
            bar.is_64bit() && bar.is_prefetchable() && bars.get_bar_size(index) >= 1 << 30
        })
        .collect();
    if indices.is_empty() {
        return Err(std::io::Error::other(
            "peer DMA requires a prefetchable 64-bit BAR of at least 1 GiB",
        )
        .into());
    }
    Ok(indices)
}

/// Enable memory decoding, then establish BAR imports before enabling bus mastering.
fn vfio_enable_peer_memory(
    device: &impl PciCommandAccess,
    requested: u16,
    map: impl FnOnce() -> Result<(), VfioError>,
) -> Result<(), VfioError> {
    let staged = requested & !u16::try_from(COMMAND_BUS_MASTER_ENABLE).unwrap();
    device.write_command(staged)?;
    if !vfio_command_matches(device, staged)? {
        return Err(std::io::Error::other("could not enable peer BAR memory decoding").into());
    }
    map()?;
    if staged != requested {
        device.write_command(requested)?;
        if !vfio_command_matches(device, requested)? {
            return Err(std::io::Error::other("could not enable peer device bus mastering").into());
        }
    }
    Ok(())
}

/// Temporarily enable BAR exports without permitting the device to initiate DMA.
struct MemoryDecodeGuard<'a, D: PciCommandAccess> {
    device: &'a D,
    original: u16,
    restored: bool,
}

impl<'a, D: PciCommandAccess> MemoryDecodeGuard<'a, D> {
    fn new(device: &'a D) -> std::io::Result<Self> {
        let original = device.read_command()?;
        if u32::from(original) & COMMAND_BUS_MASTER_ENABLE != 0 {
            return Err(std::io::Error::other(
                "peer BAR validation requires bus mastering disabled",
            ));
        }
        let guard = Self {
            device,
            original,
            restored: false,
        };
        device.write_command(original | u16::try_from(COMMAND_MEMORY_SPACE_ENABLE).unwrap())?;
        if !vfio_command_matches(
            device,
            original | u16::try_from(COMMAND_MEMORY_SPACE_ENABLE).unwrap(),
        )? {
            return Err(std::io::Error::other(
                "could not enable PCI memory decoding for peer BAR validation",
            ));
        }
        Ok(guard)
    }

    fn restore(&mut self) -> std::io::Result<()> {
        self.device.write_command(self.original)?;
        if !vfio_command_matches(self.device, self.original)? {
            return Err(std::io::Error::other(
                "could not restore PCI command after peer BAR validation",
            ));
        }
        self.restored = true;
        Ok(())
    }
}

fn vfio_command_matches(device: &impl PciCommandAccess, expected: u16) -> std::io::Result<bool> {
    let mask = u16::try_from(COMMAND_MEMORY_SPACE_ENABLE | COMMAND_BUS_MASTER_ENABLE).unwrap();
    Ok(device.read_command()? & mask == expected & mask)
}

impl<D: PciCommandAccess> Drop for MemoryDecodeGuard<'_, D> {
    fn drop(&mut self) {
        if !self.restored
            && let Err(error) = self.device.write_command(self.original)
        {
            error!("Could not restore PCI command after peer BAR validation: {error}");
        }
    }
}

fn vfio_probe_peer_bars(
    device: &impl PciCommandAccess,
    probe: impl FnOnce() -> Result<(), VfioError>,
) -> Result<(), VfioError> {
    let mut decoding = MemoryDecodeGuard::new(device)?;
    let result = probe();
    let restore = decoding.restore().map_err(VfioError::from);
    result.and(restore)
}

fn vfio_device_reset_command_reg(device: &InternalVfioDevice) {
    let command_reg_offset = COMMAND_REG as u64 * 4;
    let mut reg: u32 = 0;
    device.region_read(
        VFIO_PCI_CONFIG_REGION_INDEX,
        reg.as_mut_bytes(),
        command_reg_offset,
    );
    // Reset I/O space, memory space, bus master and INTx disable bits to their default
    // value of 0. This is the state the guest expects the device to be in during init.
    reg &= !(COMMAND_IO_SPACE_ENABLE
        | COMMAND_MEMORY_SPACE_ENABLE
        | COMMAND_BUS_MASTER_ENABLE
        | COMMAND_INTX_DISABLE);

    // Only write the command register, the status register has write-1-to-clear bits
    device.region_write(
        VFIO_PCI_CONFIG_REGION_INDEX,
        &reg.as_bytes()[..2],
        command_reg_offset,
    );
}

impl PciDevice for VfioDevice {
    fn write_config_register(
        &mut self,
        reg_idx: u16,
        offset: u8,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        if let Some(msi) = &mut self.msi_state
            && msi.contains(reg_idx)
        {
            if let Err(error) = msi.write(&self.device, reg_idx, offset, data) {
                error!(
                    "[{}] Could not configure VFIO MSI routing: {error}",
                    self.config.id
                );
                if let Err(error) = self.vm.request_device_failure() {
                    error!("Could not signal VM shutdown: {error}");
                }
            }
            return None;
        }
        let mut handled: bool = false;
        if BAR0_REG_IDX <= reg_idx && reg_idx < BAR0_REG_IDX + u16::from(NUM_BAR_REGS) {
            // reg_idx is in [BAR0_REG, BAR0_REG+NUM_BAR_REGS), so the difference is 0..5.
            #[allow(clippy::cast_possible_truncation)]
            let bar_idx = (reg_idx - BAR0_REG_IDX) as u8;
            // offset is within a 4-byte PCI config register (0..3).
            self.bars.guest_bars.write(bar_idx, offset, data);

            // With memory decoding disabled, relocation happens once it is enabled
            // Also skip writes for the BAR size query dance
            if vfio_device_memory_space_enabled(&self.device) && data != [0xff; 4] {
                let bar_idx = if self.bars.vmm_bars.bar_idx_valid(bar_idx) {
                    bar_idx
                } else {
                    bar_idx - 1
                };
                vfio_maybe_relocate_bar(
                    &mut self.bars,
                    bar_idx,
                    &mut self.emulated_areas,
                    &mut self.bar_mappings,
                    &self.vm,
                );
            }

            // write is passed through to the kernel in case it needs to know
            // about them.
        } else if reg_idx == ROM_BAR_REG {
            // We don't support ROM BAR
            handled = true;
            warn!(
                "[{}] PciDevice::write_config_register ignoring write to the ROM BAR: offset: \
                 {offset:#x}",
                self.config.id
            );
        } else if self
            .msix_state
            .as_ref()
            .is_some_and(|msix| reg_idx == u16::from(msix.register))
        {
            // offset is within a 4-byte PCI config register (0..3).
            self.msix_state
                .as_mut()
                .unwrap()
                .config
                .write_msg_ctl_register(offset, data);
            // Don't set `handled` since we need to passthrough write
            // to the msg_ctl register to the device, so it will enable Msix
            // interrupts
        } else if reg_idx == COMMAND_REG {
            // This is special write that can force us to relocate BARs
            handled = true;

            if self.peer.is_some() {
                self.write_peer_command(offset, data);
            } else {
                let mem_enabled_before = vfio_device_memory_space_enabled(&self.device);
                let config_offset = u64::from(reg_idx) * 4 + u64::from(offset);
                self.device
                    .region_write(VFIO_PCI_CONFIG_REGION_INDEX, data, config_offset);
                if !mem_enabled_before && vfio_device_memory_space_enabled(&self.device) {
                    self.maybe_relocate_all_bars();
                }
            }
        } else {
            // If we mask some registers, there is no reason to allow writing to them
            handled |= self.masks.iter().any(|m| m.register == reg_idx);
        }
        if !handled {
            let config_offset = reg_idx as u64 * 4 + offset as u64;
            self.device
                .region_write(VFIO_PCI_CONFIG_REGION_INDEX, data, config_offset);
        }
        None
    }
    fn read_config_register(&mut self, reg_idx: u16) -> u32 {
        if let Some(msi) = &self.msi_state
            && msi.contains(reg_idx)
        {
            return msi.read(reg_idx);
        }
        let mut result: u32 = 0;
        if BAR0_REG_IDX <= reg_idx && reg_idx < BAR0_REG_IDX + u16::from(NUM_BAR_REGS) {
            // reg_idx is in [BAR0_REG, BAR0_REG+NUM_BAR_REGS), so the difference is 0..5.
            #[allow(clippy::cast_possible_truncation)]
            let bar_idx = (reg_idx - BAR0_REG_IDX) as u8;
            self.bars.guest_bars.read(bar_idx, 0, result.as_mut_bytes());
        } else if reg_idx == ROM_BAR_REG {
            // We don't support ROM BAR
            warn!(
                "[{}] PciDevice::read_config_register ignoring read to the ROM BAR",
                self.config.id
            );
        } else {
            let peer = self.peer.as_ref().filter(|_| reg_idx == COMMAND_REG);
            // Hide the temporary quiesce state from concurrent command-register reads.
            let _commands = peer.map(|peer| peer.context.commands.lock().unwrap());
            let config_offset = reg_idx as u64 * 4;
            self.device.region_read(
                VFIO_PCI_CONFIG_REGION_INDEX,
                result.as_mut_bytes(),
                config_offset,
            );
            if peer.is_some_and(|peer| peer.deferred_bus_master) {
                result |= COMMAND_BUS_MASTER_ENABLE;
            }
            if self
                .msix_state
                .as_ref()
                .is_some_and(|msix| reg_idx == u16::from(msix.register))
            {
                // Since we emulate the MsixCap, we need to set the Mask and Msix enable bits to
                // values we have, and not what device has.
                let msg_ctl = self.msix_state.as_ref().unwrap().config.as_msg_ctl();
                result &= 0x0000ffff;
                result |= u32::from(msg_ctl) << 16;
            }
            if let Some(mask) = self.masks.iter().find(|mask| mask.register == reg_idx) {
                result = (result & mask.mask) | mask.value;
            }
        }
        result
    }
}

/// Go through the PCI config space and reads all legacy and PCIe capabilities. Find the MSIx
/// cap if present and construct an array of masks which should be used to overwrite values in the
/// config space during read operations.
fn vfio_get_pci_capabilities(
    config_space: &[u32; PCI_CONFIG_SPACE_REGS as usize],
) -> (Option<(MsixCap, u8)>, Vec<VfioRegisterMask>) {
    let (msix_cap_and_register, has_pci_express_cap) = vfio_read_legacy_caps(config_space);

    // PCIe extended capabilities only exist if the device exposes a PCI Express capability.
    let masks = if has_pci_express_cap {
        vfio_read_extended_caps(config_space)
    } else {
        Vec::new()
    };

    (msix_cap_and_register, masks)
}

/// Minor utility function to read `bytes.len()` bytes from `config_space` starting at `offset`.
fn vfio_config_space_read_bytes(
    config_space: &[u32; PCI_CONFIG_SPACE_REGS as usize],
    offset: u32,
    bytes: &mut [u8],
) {
    let reg_idx = offset / 4;
    let in_reg_offset = offset % 4;
    let reg = config_space[reg_idx as usize];
    bytes.copy_from_slice(&reg.as_bytes()[in_reg_offset as usize..][0..bytes.len()]);
}

/// Walk the legacy PCI capability list. Return the MSI-X capability together with the register it
/// resides in (if present) and whether the device exposes a PCI Express capability.
fn vfio_read_legacy_caps(
    config_space: &[u32; PCI_CONFIG_SPACE_REGS as usize],
) -> (Option<(MsixCap, u8)>, bool) {
    let mut next_cap_offset: u8 = 0;
    vfio_config_space_read_bytes(
        config_space,
        PCI_CONFIG_CAPABILITY_OFFSET,
        next_cap_offset.as_mut_bytes(),
    );
    debug!("PCI CAPS offset: {}", next_cap_offset);

    let mut msix_cap_and_register = None;
    let mut has_pci_express_cap = false;
    // The legacy region with PCI cap is 256 bytes long and
    // split into 4 byte registers.
    const LOOP_UPPER_BOUND: u32 = 256 / 4;
    let mut loop_counter: u32 = 0;
    while next_cap_offset != 0 && loop_counter < LOOP_UPPER_BOUND {
        loop_counter += 1;

        // clear low 2 bits just in case to get 4 byte aligned address
        next_cap_offset &= 0xfc;

        let mut cap_id_and_next_ptr: u16 = 0;
        vfio_config_space_read_bytes(
            config_space,
            next_cap_offset as u32,
            cap_id_and_next_ptr.as_mut_bytes(),
        );

        let current_cap_offset = next_cap_offset;

        // PCIe spec revision 6.0: 7.5.3.1 PCI Express Capability List Register
        // |       32-16     |          15-8           |      7-0      |
        // |   Cap register  | Next Capability Pointer | Capability ID |
        let cap_id: u8 = (cap_id_and_next_ptr & 0xff) as u8;
        next_cap_offset = ((cap_id_and_next_ptr & 0xff00) >> 8) as u8;
        debug!("PCI CAP id: {cap_id} next offset: {next_cap_offset:#x}");

        let cap = PciCapabilityId::from(cap_id);
        let register = current_cap_offset / 4;
        debug!("Found pci cap: {cap:?} at offset: {current_cap_offset:#x}({register})");

        match cap {
            PciCapabilityId::PciExpress => {
                has_pci_express_cap = true;
            }
            PciCapabilityId::MsiX => {
                // PCIe spec revision 6.0: 7.7.2 MSI-X Capability and Table Structure
                let mut msg_ctl: u16 = 0;
                let mut table: u32 = 0;
                let mut pba: u32 = 0;
                vfio_config_space_read_bytes(
                    config_space,
                    (current_cap_offset as u32) + 2,
                    msg_ctl.as_mut_bytes(),
                );
                vfio_config_space_read_bytes(
                    config_space,
                    (current_cap_offset as u32) + 4,
                    table.as_mut_bytes(),
                );
                vfio_config_space_read_bytes(
                    config_space,
                    (current_cap_offset as u32) + 8,
                    pba.as_mut_bytes(),
                );
                msix_cap_and_register = Some((
                    MsixCap {
                        msg_ctl,
                        table,
                        pba,
                    },
                    register,
                ));
            }
            _ => {
                // We don't mask legacy PCI capabilities, so all of them will be presented to the
                // guest.
            }
        };
    }

    (msix_cap_and_register, has_pci_express_cap)
}

/// Walk the PCIe extended capability list and construct an array of masks which should be used to
/// overwrite values in the config space during read operations.
fn vfio_read_extended_caps(
    config_space: &[u32; PCI_CONFIG_SPACE_REGS as usize],
) -> Vec<VfioRegisterMask> {
    let mut masks = Vec::new();
    let mut next_cap_offset: u16 = PCI_CONFIG_EXTENDED_CAPABILITY_OFFSET;

    // The PCIe region is 4K in size and split into 4 byte registers
    const LOOP_UPPER_BOUND: u16 = PCI_CONFIG_SPACE_REGS;
    let mut loop_counter: u16 = 0;
    while next_cap_offset != 0 && loop_counter < LOOP_UPPER_BOUND {
        loop_counter += 1;

        // clear high 4 bits and low 2 bits to get 12 bit value of 4 byte aligned address
        next_cap_offset &= 0x0ffc;

        let mut cap_id_and_next_ptr: u32 = 0;
        vfio_config_space_read_bytes(
            config_space,
            next_cap_offset as u32,
            cap_id_and_next_ptr.as_mut_bytes(),
        );

        let current_cap_offset = next_cap_offset;

        // PCIe spec revision 6.0: 7.7.3.1 Secondary PCI Express Extended Capability Header
        // |           31-20        |         19-16       |          15-0         |
        // | Next capability offset | Capability Version  |   PCIe Capability ID  |
        let cap_id: u16 = (cap_id_and_next_ptr & 0xffff) as u16;
        next_cap_offset = (cap_id_and_next_ptr >> 20) as u16;

        let pci_cap = PciExpressCapabilityId::from(cap_id);
        let register = current_cap_offset / 4;
        debug!("Found pci ext cap: {pci_cap:?} cap at offset: {current_cap_offset:#x}({register})");

        // Find registers which contain the headers of PCIe caps we want to filter out of the
        // capability list. The "filtering" is done by changing the "PCI Express Cap ID" part of
        // the register to 0 which represents the "null" capability in the PCIe spec. The actual
        // chain of capabilities is not broken by this action. When guest driver encounters this
        // capability it just jumps to the next one since the "Next Cap Pointer" is intact.
        //
        // NOTE: the list of capabilities is hard-coded for now. In the future this may be
        // configurable from the user side.
        match pci_cap {
            // Mask ARI since we don't implement it
            PciExpressCapabilityId::AlternativeRoutingIdentificationInterpretation |
            // Mask ReBAR since we don't implement it
            PciExpressCapabilityId::ResizeableBar |
            // Mask SR-IOV since it should not be exposed to the VM and it contains host
            // physical addresses of BARs.
            PciExpressCapabilityId::SingleRootIoVirtualization => {
                debug!(
                    "Found {pci_cap:?} cap to be masked: {register}({current_cap_offset:#x})"
                );
                masks.push(VfioRegisterMask {
                    register,
                    mask: 0xffff_0000,
                    value: 0x0000_0000,
                });
            }
            _ => {
                // Rest of PCI Extended capabilities are presented to the guest.
            }
        }
    }

    masks
}

/// Allocate memory ranges for BARs from mmio32 or mmio64 allocators.
fn vfio_allocate_memory_ranges_for_bars(
    resource_allocator: &mut ResourceAllocator,
    bar_infos: &[VfioBarInfo; NUM_BAR_REGS as usize],
) -> Result<Bars, VfioError> {
    let mut bars = Bars::default();
    let mut bar_idx = 0;
    let host_page_size = usize_to_u64(host_page_size());
    while bar_idx < NUM_BAR_REGS {
        let bar_value = bar_infos[bar_idx as usize].bar_value;
        let size = bar_infos[bar_idx as usize].size;

        let is_io_bar = bar_value & PCI_CONFIG_IO_BAR != 0;
        let is_64_bits = bar_value & PCI_CONFIG_MEMORY_BAR_64BIT != 0;
        let is_prefetchable = bar_value & PCI_CONFIG_BAR_PREFETCHABLE != 0;

        if is_64_bits && bar_idx == NUM_BAR_REGS - 1 {
            warn!("BAR{bar_idx} is last BAR but marked as 64bit. Skipping");
            break;
        }

        // This checks both size being power of 2 and size != 0
        if size.is_power_of_two() {
            // PCIe spec revision 6.0: 7.5.1.2.1 Base Address Registers
            // This design implies that all address spaces used are a power of two
            // in size and are naturally aligned.
            let alignment = std::cmp::max(host_page_size, size);

            let gpa;
            if is_io_bar {
                warn!(
                    "BAR{bar_idx} size: {size:>#10x} io_bar: {is_io_bar} 64bits: {is_64_bits} \
                     prefetchable: {is_prefetchable} Skipping IO BAR"
                );
                bar_idx += 1;
                continue;
            }

            if is_64_bits && is_prefetchable {
                match resource_allocator.mmio64_memory.allocate(
                    size,
                    alignment,
                    AllocPolicy::FirstMatch,
                ) {
                    Ok(range) => {
                        gpa = range.start();
                        bars.set_bar_64(bar_idx, gpa, size, is_prefetchable.into());
                    }
                    Err(_) => {
                        vfio_deallocate_memory_ranges_for_bars(resource_allocator, &bars);
                        return Err(VfioError::BarAllocation);
                    }
                }
            } else {
                match resource_allocator.mmio32_memory.allocate(
                    size,
                    alignment,
                    AllocPolicy::FirstMatch,
                ) {
                    Ok(range) => {
                        gpa = range.start();
                        // SAFETY: both `gpa` and `size` went through 32bit resource allocator,
                        // so they must fit in u32
                        #[allow(clippy::cast_possible_truncation)]
                        bars.set_bar_32(bar_idx, gpa as u32, size as u32, is_prefetchable.into());
                    }
                    Err(_) => {
                        vfio_deallocate_memory_ranges_for_bars(resource_allocator, &bars);
                        return Err(VfioError::BarAllocation);
                    }
                }
            }
            debug!(
                "BAR{bar_idx} gpa: [{:#x}..{:#x}] size: {size:>#10x} io_bar: {is_io_bar} 64bits: \
                 {is_64_bits} prefetchable: {is_prefetchable}",
                gpa,
                gpa + size
            );
        } else {
            if size == 0 {
                debug!("BAR{bar_idx} has 0 size. Skipping");
            } else {
                warn!("BAR{bar_idx} has non power of 2 size: {size}. Skipping");
            }
        }
        if is_64_bits {
            bar_idx += 1;
        }
        bar_idx += 1;
    }
    Ok(bars)
}

/// 64bit BARs can be placed in either MMIO window, so the allocator is picked by the address.
fn vfio_bar_allocator(ra: &mut ResourceAllocator, addr: u64) -> &mut AddressAllocator {
    if addr < ra.mmio64_memory.base() {
        &mut ra.mmio32_memory
    } else {
        &mut ra.mmio64_memory
    }
}

/// Give memory ranges allocated for BARs back to the resource allocator
fn vfio_deallocate_memory_ranges_for_bars(resource_allocator: &mut ResourceAllocator, bars: &Bars) {
    let mut bar_idx = 0;
    while bar_idx < NUM_BAR_REGS {
        if bars.bars[bar_idx as usize].used() {
            let start = bars.get_bar_addr(bar_idx);
            let size = bars.get_bar_size(bar_idx);

            // SAFETY: these values were provided by the allocator in the first place
            let range = RangeInclusive::new(start, start + size - 1).unwrap();
            let allocator = vfio_bar_allocator(resource_allocator, start);
            allocator.free(&range).unwrap();
            if bars.bars[bar_idx as usize].is_64bit() {
                bar_idx += 1;
            }
        }
        bar_idx += 1;
    }
}

/// Internal type to store vfio region info from the kernel.
/// Each region corresponds to a single BAR register in the config space (6 in total).
///
/// The `size` parameter represents the size of the `logical` BAR, meaning if BAR0 is 64-bit,
/// then `VfioBarInfo[0]` will have the full 64-bit size, and `VfioBarInfo[1]` will have size 0.
///
/// To determine if the BAR is 32- or 64-bit, use `bar_value` which is a raw value obtained from the
/// config space.
#[derive(Debug, Clone)]
struct VfioBarInfo {
    bar_value: u32,
    flags: u32,
    size: u64,
    offset: u64,
    caps: Vec<VfioRegionInfoCap>,
}

/// Internal type to store areas needed to be mmaped for the device
#[derive(Debug, Clone, Copy)]
struct VfioBarMappableArea {
    gpa: u64,
    /// Offset to use when mmapping the vfio device fd in order to get the needed part of the
    /// region/BAR
    vfio_fd_offset: u64,
    size: u64,
    prot: i32,
}

/// Check if ranges overlap each other (touching does not count)
fn vfio_ranges_overlap(start_a: u64, size_a: u64, start_b: u64, size_b: u64) -> bool {
    start_a.max(start_b) < (start_a + size_a).min(start_b + size_b)
}

/// Calculate different areas of BARs of a device:
/// - every BAR gets its own emulated area, so all guest accesses which are not handled by mmapped
///   areas go through our dispatch code and we do read/write operations on the guest's behalf
/// - mmappable areas of BARs will be `mmap`ed on top of the emulated areas and passed through
///   directly to the guest without any emulation on our side. Since KVM memory slots take
///   precedence, accesses to them are not trapped.
///
/// As an example, the BAR holding the MSIx table is split into this arrangement:
///
/// [ mmapped area ][ emulated MSIx table page ][ mmapped area ]
///
/// where each `area` is host page aligned and only the MSIx table page emulated.
///
/// BARs which the kernel does not allow us to mmap (or the page with the MSIx table in them) or
/// which are smaller than the host page size have no mmappable areas.
#[cfg(test)]
fn vfio_calculate_bar_areas(
    bars: &Bars,
    infos: &[VfioBarInfo; NUM_BAR_REGS as usize],
    cap: &MsixCap,
) -> Result<(Vec<VfioBarMappableArea>, VfioBarEmulatedAreas), VfioError> {
    vfio_calculate_bar_areas_optional(bars, infos, Some(cap))
}

fn vfio_calculate_bar_areas_optional(
    bars: &Bars,
    bar_infos: &[VfioBarInfo; NUM_BAR_REGS as usize],
    msix_cap: Option<&MsixCap>,
) -> Result<(Vec<VfioBarMappableArea>, VfioBarEmulatedAreas), VfioError> {
    // There are 6 BARs with maximum of 1 MSIx table gap, so the maximum number of mappable areas
    // is 7. The only reason to use `Vec` instead of `ArrayVec` here is that this vector can be
    // populated from the `sparse_mmap_cap` which can contain a different number of areas. But
    // in any case the size here is limited by the `nr_areas` field in the
    // `vfio_region_info_cap_sparse_mmap` struct. This field has the `u32` type.
    let mut mmappable_areas = Vec::with_capacity(7);
    let mut emulated_areas = VfioBarEmulatedAreas::new();
    let mut bar_idx: u8 = 0;

    let host_page_size = usize_to_u64(host_page_size());
    while bar_idx < NUM_BAR_REGS {
        if bars.bars[bar_idx as usize].used() {
            let bar_gpa = bars.get_bar_addr(bar_idx);
            let bar_size = bars.get_bar_size(bar_idx);
            let bar_info = &bar_infos[bar_idx as usize];

            let can_mmap = bar_info.flags & VFIO_REGION_INFO_FLAG_MMAP != 0;
            let mut has_msix_mappable = false;
            let mut sparse_mmap_cap = None;
            for cap in bar_info.caps.iter() {
                match cap {
                    VfioRegionInfoCap::SparseMmap(cap) => sparse_mmap_cap = Some(cap),
                    VfioRegionInfoCap::MsixMappable => has_msix_mappable = true,
                    _ => {}
                }
            }

            let mut msix_table_offset = 0;
            let mut msix_table_size = 0;
            let mut msix_table_gpa = 0;
            let contains_msix_table = msix_cap.is_some_and(|cap| bar_idx == cap.table_bir());

            if contains_msix_table {
                let (offset, size) = msix_cap.unwrap().table_bar_offset_and_size();
                // Since original `offset` and `size` are `u32` and `u16`, their addition
                // cannot overflow when widened to `u64`;
                let (offset, size) = (offset as u64, size as u64);

                if bar_size < offset + size {
                    return Err(VfioError::MsixTableOutOfRange(
                        bar_idx, offset, size, bar_size,
                    ));
                }

                let offset_in_area = offset_from_lower_host_page(offset);
                msix_table_offset = align_down_host_page(offset);
                msix_table_size = align_up_host_page(offset_in_area + size);
                msix_table_gpa = bar_gpa + msix_table_offset;
            }

            let mut prot = 0;
            if bar_info.flags & VFIO_REGION_INFO_FLAG_READ != 0 {
                prot |= libc::PROT_READ;
            }
            if bar_info.flags & VFIO_REGION_INFO_FLAG_WRITE != 0 {
                prot |= libc::PROT_WRITE;
            }

            debug!(
                "BAR{bar_idx} emulated area: [{bar_gpa:#x}..{:#x}]",
                bar_gpa + bar_size
            );
            emulated_areas.push(VfioBarEmulatedArea {
                bar_idx,
                gpa: bar_gpa,
                size: bar_size,
            });

            let bar_areas_start = mmappable_areas.len();
            if host_page_size <= bar_info.size && can_mmap {
                if let Some(cap) = sparse_mmap_cap {
                    for area in cap.areas.iter() {
                        // Even though these are kernel provided values, do additional
                        // sanity checks.
                        if area
                            .offset
                            .checked_add(area.size)
                            .is_none_or(|end| bar_size < end)
                            || area.size == 0
                            || !is_host_page_aligned(area.offset)
                            || !is_host_page_aligned(area.size)
                        {
                            return Err(VfioError::SparseMmapAreaOutOfRange(
                                bar_idx,
                                area.offset,
                                area.size,
                                bar_size,
                            ));
                        }
                        // The kernel is expected to exclude the MSI-X table from the sparse
                        // mmap areas. If it did not, `mmap`ing the area would pass the table
                        // through to the guest while we also emulate it, which would let the
                        // guest program interrupts directly.
                        let gpa = bar_gpa + area.offset;
                        if contains_msix_table
                            && vfio_ranges_overlap(gpa, area.size, msix_table_gpa, msix_table_size)
                        {
                            return Err(VfioError::SparseMmapAreaOverlapsMsixTable(
                                bar_idx,
                                gpa,
                                area.size,
                                msix_table_gpa,
                                msix_table_size,
                            ));
                        }
                        mmappable_areas.push(VfioBarMappableArea {
                            gpa,
                            vfio_fd_offset: bar_info.offset + area.offset,
                            size: area.size,
                            prot,
                        });
                    }
                } else if has_msix_mappable || !contains_msix_table {
                    if contains_msix_table {
                        // If the table is within the region, then the page aligned MSIx table
                        // area must be within the BAR.
                        assert!(msix_table_offset + msix_table_size <= bar_size);
                    }
                    // There can only be one gap in the BAR,
                    // so the maximum number of mmappable areas is 2.
                    //
                    // The most advanced case will look like this:
                    //
                    // region start           region end
                    //      [ area ][ gap ][ last area ]
                    //     low                      high
                    //
                    if msix_table_offset != 0 {
                        mmappable_areas.push(VfioBarMappableArea {
                            gpa: bar_gpa,
                            vfio_fd_offset: bar_info.offset,
                            size: msix_table_offset,
                            prot,
                        });
                    }
                    let offset = msix_table_offset + msix_table_size;
                    let last_area_size = bar_size - offset;
                    if last_area_size != 0 {
                        mmappable_areas.push(VfioBarMappableArea {
                            gpa: bar_gpa + offset,
                            vfio_fd_offset: bar_info.offset + offset,
                            size: last_area_size,
                            prot,
                        });
                    }
                }
            }
            for area in mmappable_areas[bar_areas_start..].iter() {
                debug!(
                    "BAR{bar_idx} mmappable area: [{:#x}..{:#x}]",
                    area.gpa,
                    area.gpa + area.size
                );
            }
        }
        if bars.bars[bar_idx as usize].is_64bit() {
            bar_idx += 1;
        }
        bar_idx += 1;
    }
    Ok((mmappable_areas, emulated_areas))
}

/// Move emulated areas and mappings located in the BAR at `from` to the BAR at `to`. Parts of the
/// BAR are found by their current address, so calling this with swapped `from` and `to` after a
/// failure moves back only the parts which were already moved.
fn vfio_move_bar(
    emulated_areas: &mut [VfioBarEmulatedArea],
    bar_mappings: &mut [VfioBarMapping],
    from: u64,
    to: u64,
    size: u64,
    vm: &KvmVm,
) -> Result<(), VfioError> {
    for mapping in bar_mappings.iter_mut() {
        if from <= mapping.gpa && mapping.gpa < from + size {
            let new_gpa = mapping.gpa - from + to;
            vm.set_user_memory_region(kvm_userspace_memory_region {
                slot: mapping.kvm_slot,
                flags: mapping.kvm_flags,
                guest_phys_addr: new_gpa,
                memory_size: mapping.size,
                userspace_addr: mapping.hva,
            })
            .map_err(VfioError::SetUserMemoryRegion)?;
            mapping.gpa = new_gpa;
        }
    }
    for area in emulated_areas.iter_mut() {
        if from <= area.gpa && area.gpa < from + size {
            let new_gpa = area.gpa - from + to;
            vm.common
                .mmio_bus
                .move_range(area.gpa, new_gpa, area.size)
                .map_err(VfioError::MoveBusRange)?;
            area.gpa = new_gpa;
        }
    }
    Ok(())
}

/// Relocate the BAR if a new address was written to its registers
fn vfio_maybe_relocate_bar(
    bars: &mut VfioBars,
    bar_idx: u8,
    emulated_areas: &mut [VfioBarEmulatedArea],
    bar_mappings: &mut [VfioBarMapping],
    vm: &KvmVm,
) {
    if bars.static_reservations.is_some() {
        bars.guest_bars = bars.vmm_bars;
        return;
    }
    let old_base = bars.vmm_bars.get_bar_addr(bar_idx);
    let new_base = bars.guest_bars.get_bar_addr(bar_idx);
    if new_base == old_base {
        return;
    }

    let size = bars.vmm_bars.get_bar_size(bar_idx);
    let is_64bit = bars.vmm_bars.bars[bar_idx as usize].is_64bit();
    let mut resource_allocator = vm.resource_allocator();

    let new_base_allocator = vfio_bar_allocator(&mut resource_allocator, new_base);
    let new_range = match new_base_allocator.allocate(size, size, AllocPolicy::ExactMatch(new_base))
    {
        Ok(range) => range,
        Err(err) => {
            error!("Cannot reserve relocated BAR{bar_idx} range at {new_base:#x}: {err:?}");
            return;
        }
    };

    if let Err(err) = vfio_move_bar(emulated_areas, bar_mappings, old_base, new_base, size, vm) {
        error!("Failed to relocate BAR{bar_idx} {old_base:#x} -> {new_base:#x}: {err}");
        if let Err(err) = vfio_move_bar(emulated_areas, bar_mappings, new_base, old_base, size, vm)
        {
            // Do not return the possibly "poisoned" address range to the allocator.
            error!("Failed to move BAR{bar_idx} back to {old_base:#x}: {err}");
        } else {
            new_base_allocator.free(&new_range).unwrap();
        }
        return;
    }

    // SAFETY: the old range was allocated for this BAR
    let old_range = RangeInclusive::new(old_base, old_base + size - 1).unwrap();
    let old_base_allocator = vfio_bar_allocator(&mut resource_allocator, old_base);
    old_base_allocator.free(&old_range).unwrap();

    let i = bar_idx as usize;
    bars.vmm_bars.bars[i].encoded_addr = bars.guest_bars.bars[i].encoded_addr;
    if is_64bit {
        bars.vmm_bars.bars[i + 1].encoded_addr = bars.guest_bars.bars[i + 1].encoded_addr;
    }
    debug!("Relocated BAR{bar_idx} {old_base:#x} -> {new_base:#x}");
}

/// Relocate all BARs which have a new address written to their registers
fn vfio_maybe_relocate_all_bars(device: &mut VfioDevice) {
    let mut bar_idx = 0;
    while bar_idx < NUM_BAR_REGS {
        let bar = device.bars.vmm_bars.bars[bar_idx as usize];
        if bar.used() {
            vfio_maybe_relocate_bar(
                &mut device.bars,
                bar_idx,
                &mut device.emulated_areas,
                &mut device.bar_mappings,
                &device.vm,
            );
        }
        if bar.is_64bit() {
            bar_idx += 1;
        }
        bar_idx += 1;
    }
}

/// Mmaps the area of the device BAR and creates a sets the KVM memory region for it, giving guest
/// direct access to that memory.
fn vfio_map_bar_mapping(
    device: &impl AsRawFd,
    vm: &KvmVm,
    area: &VfioBarMappableArea,
    slot: u32,
) -> Result<VfioBarMapping, VfioError> {
    // SAFETY: FFI call to mmap with valid fd and offset. The returned pointer is checked
    // against MAP_FAILED before use.
    let hva_ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            u64_to_usize(area.size),
            area.prot,
            libc::MAP_SHARED,
            device.as_raw_fd(),
            #[allow(clippy::cast_possible_wrap)]
            {
                area.vfio_fd_offset as libc::off_t
            },
        )
    };

    if hva_ptr == libc::MAP_FAILED {
        return Err(VfioError::Mmap(std::io::Error::last_os_error()));
    }

    let gpa = area.gpa;
    let size = area.size;
    let hva = hva_ptr as u64;

    let kvm_flags = if (area.prot & libc::PROT_WRITE) == 0 {
        KVM_MEM_READONLY
    } else {
        0
    };
    let kvm_memory_region = kvm_userspace_memory_region {
        slot,
        flags: kvm_flags,
        guest_phys_addr: gpa,
        memory_size: size,
        userspace_addr: hva,
    };
    if let Err(e) = vm.set_user_memory_region(kvm_memory_region) {
        // SAFETY: hva_ptr was returned by a successful mmap call above with the given size.
        let r = unsafe { libc::munmap(hva_ptr.cast(), u64_to_usize(size)) };
        if r < 0 {
            error!(
                "Error on unmapping host memory on VFIO device creation failure: {:?}. Continuing \
                 with other regions removal.",
                std::io::Error::last_os_error()
            );
        }
        return Err(VfioError::SetUserMemoryRegion(e));
    }

    // We don't establish DMA mappings for BARs yet since we don't support PTP yet. Device can
    // access their own memory without DMA.

    Ok(VfioBarMapping {
        kvm_slot: slot,
        kvm_flags,
        gpa,
        size,
        hva,
    })
}

/// Create new [`VfioBarMapping`]s from [`VfioBarMappableArea`]s
fn vfio_create_bar_mappings_from_areas(
    vm: &KvmVm,
    areas: &[VfioBarMappableArea],
    device: &impl AsRawFd,
    first_area_slot: u32,
) -> Result<Vec<VfioBarMapping>, VfioError> {
    let mut mappings = Vec::with_capacity(areas.len());
    for (i, area) in areas.iter().enumerate() {
        // `areas` length is bound by `u32`. See `vfio_calculate_bar_areas` comment.
        #[allow(clippy::cast_possible_truncation)]
        let i = i as u32;
        match vfio_map_bar_mapping(device, vm, area, first_area_slot + i) {
            Ok(mapping) => {
                debug!(
                    "BAR area{} kvm gpa: [{:#x} ..{:#x}]",
                    i,
                    mapping.gpa,
                    mapping.gpa + mapping.size
                );
                mappings.push(mapping);
            }
            Err(e) => {
                for mapping in mappings.iter() {
                    vfio_unmap_bar_mapping(vm, mapping);
                }
                return Err(e);
            }
        }
    }
    Ok(mappings)
}

/// Removes the KVM memory region and unmaps the corresponding virtual address space
fn vfio_unmap_bar_mapping(vm: &KvmVm, mapping: &VfioBarMapping) {
    let kvm_memory_region = kvm_userspace_memory_region {
        slot: mapping.kvm_slot,
        flags: 0,
        guest_phys_addr: mapping.gpa,
        memory_size: 0,
        userspace_addr: mapping.hva,
    };
    if let Err(ee) = vm.set_user_memory_region(kvm_memory_region) {
        error!(
            "Error on removing KVM region for BAR in a VFIO device: {ee:?}. Continuing with other \
             regions removal."
        );
    }

    // SAFETY: host_addr was obtained from a successful mmap call with the given size.
    let r = unsafe { libc::munmap(mapping.hva as *mut libc::c_void, u64_to_usize(mapping.size)) };
    if r < 0 {
        error!(
            "Error on unmapping host memory for BAR in a VFIO device: {:?}. Continuing with other \
             regions removal.",
            std::io::Error::last_os_error()
        );
    }
}

/// This will open a VFIO device, attach its group both to the KVM VFIO device and to the VFIO
/// container. It will setup MSIx irqs and BAR DMAs.
fn vfio_init_device(
    container: &Arc<VfioContainer>,
    vm: &Arc<KvmVm>,
    config: DevicePassthroughConfig,
    sbdf: PciSBDF,
) -> Result<VfioDevice, VfioError> {
    vfio_finish_device(PreparedVfioDevice::new(container, config)?, vm, sbdf, None)
}

fn vfio_finish_device(
    prepared: PreparedVfioDevice,
    vm: &Arc<KvmVm>,
    sbdf: PciSBDF,
    allocated: Option<VfioBars>,
) -> Result<VfioDevice, VfioError> {
    let PreparedVfioDevice {
        config,
        device,
        bar_infos,
        config_space,
        peer,
    } = prepared;
    let (msix_cap_and_register, masks) = vfio_get_pci_capabilities(&config_space);
    let (msix_state, msi_state) = match (
        msix_cap_and_register,
        device.get_irq_info(VFIO_PCI_MSIX_IRQ_INDEX),
    ) {
        (Some((cap, register)), Some(info)) if info.count != 0 => {
            // MSI-X advertises at most 2048 vectors.
            let count = u16::try_from(info.count).map_err(|_| VfioError::NoMsixIrq)?;
            let vectors = Arc::new(KvmVm::create_msix_group(vm.clone(), count)?);
            let config = MsixConfig::new(vectors, sbdf);
            device.enable_msix(config.vectors.vectors.iter().map(|v| &v.event_fd).collect())?;
            (
                Some(VfioMsixState {
                    register,
                    cap,
                    config,
                }),
                None,
            )
        }
        _ => (
            None,
            Some(msi::MsiState::new(&config_space, &device, vm, sbdf)?),
        ),
    };

    // There is no direct access to `regions` in `VfioDevice`, so need to work around this
    let bars = match allocated {
        Some(bars) => bars,
        None => VfioBars::new(vm.clone(), &bar_infos)?,
    };

    let (areas, emulated_areas) = vfio_calculate_bar_areas_optional(
        &bars.vmm_bars,
        &bar_infos,
        msix_state.as_ref().map(|state| &state.cap),
    )?;
    if msix_state.as_ref().is_some_and(|state| {
        !emulated_areas
            .iter()
            .any(|area| area.bar_idx == state.cap.table_bir())
    }) {
        return Err(VfioError::NoMsixIrq);
    }

    let Some(first_area_slot) = vm.next_kvm_slot(
        // SAFETY: areas.len() is bound to fit in u32
        #[allow(clippy::cast_possible_truncation)]
        {
            areas.len() as u32
        },
    ) else {
        return Err(VfioError::KvmSlot);
    };

    let bar_mappings =
        vfio_create_bar_mappings_from_areas(vm.as_ref(), &areas, &device, first_area_slot)?;

    let vfio_device = VfioDevice {
        config,
        sbdf,
        device,
        bars,
        bar_mappings,
        emulated_areas,
        msix_state,
        msi_state,
        masks,
        vm: vm.clone(),
        peer,
    };
    // Fail boot if requested BAR export/import is unavailable.
    vfio_device.validate_peer_mappings()?;
    Ok(vfio_device)
}

/// Performs device teardown.
fn vfio_deinit_device(device: &VfioDevice) {
    device.device.reset();

    for mapping in device.bar_mappings.iter() {
        vfio_unmap_bar_mapping(device.vm.as_ref(), mapping);
    }
}

/// Establish DMA mapping of the DRAM regions of the guest memory with the VFIO container.
/// Must be called when the first VFIO group is attached to the container. The kernel drops the
/// mappings when the last group is detached, including on errors.
pub fn vfio_dma_map_guest_memory(
    container: &VfioContainer,
    guest_memory: &GuestMemoryMmap,
) -> Result<(), VfioError> {
    vfio_dma_map_guest_memory_with_ops(container, guest_memory)
}

fn vfio_dma_map_guest_memory_with_ops(
    container: &dyn vfio_ioctls::VfioOps,
    guest_memory: &GuestMemoryMmap,
) -> Result<(), VfioError> {
    for region in guest_memory.iter() {
        if region.region_type == GuestRegionType::Dram {
            let region = &region.inner;
            let hva = region.as_ptr();
            let iova = region.start_addr().0;
            let size = region.size();
            debug!(
                "DMA map guest memory: [{:#x}..{:#x}]",
                iova,
                iova + size as u64
            );
            // SAFETY: all arguments are from the existing guest memory region
            // After this operation, virtual memory will have pinned physical pages backing it
            unsafe { container.vfio_dma_map(iova, size, hva) }?;
        }
    }
    Ok(())
}

/// Create a VfioContainer wrapper around both KVM VFIO device and VFIO container
pub fn vfio_create_kvm_vfio_device_and_vfio_container(
    vm: &KvmVm,
) -> Result<Arc<VfioContainer>, VfioError> {
    let container = VfioContainer::new(Some(Arc::new(vfio_create_kvm_device(vm)?)))?;
    Ok(Arc::new(container))
}

fn vfio_create_kvm_device(vm: &KvmVm) -> Result<VfioDeviceFd, VfioError> {
    let mut vfio_dev = kvm_create_device {
        type_: kvm_device_type_KVM_DEV_TYPE_VFIO,
        fd: 0,
        flags: 0,
    };
    let fd = vm
        .fd()
        .create_device(&mut vfio_dev)
        .map_err(VfioError::KvmCreateVfioDevice)?;
    Ok(VfioDeviceFd::new_from_kvm(fd))
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::sync::Mutex;

    use super::*;
    use crate::pci::configuration::BarPrefetchable;
    use crate::vstate::vm::tests::setup_vm;

    struct TestCommand {
        value: std::cell::Cell<u16>,
        reject_enable: bool,
        fail_read: bool,
        fail_write: bool,
        reject_restore: std::cell::Cell<bool>,
    }

    impl TestCommand {
        fn new(value: u16) -> Self {
            Self {
                value: std::cell::Cell::new(value),
                reject_enable: false,
                fail_read: false,
                fail_write: false,
                reject_restore: std::cell::Cell::new(false),
            }
        }
    }

    impl PciCommandAccess for TestCommand {
        fn read_command(&self) -> std::io::Result<u16> {
            if self.fail_read {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
            Ok(self.value.get())
        }

        fn write_command(&self, command: u16) -> std::io::Result<()> {
            if self.fail_write {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
            let enabling = u32::from(command) & COMMAND_MEMORY_SPACE_ENABLE != 0;
            if !(enabling && self.reject_enable || !enabling && self.reject_restore.get()) {
                self.value.set(command);
            }
            Ok(())
        }
    }

    #[test]
    fn test_peer_dma_requires_verified_bus_master_disable() {
        let decode = u16::try_from(COMMAND_MEMORY_SPACE_ENABLE).unwrap();
        let master = u16::try_from(COMMAND_BUS_MASTER_ENABLE).unwrap();
        let mut device = TestCommand::new(decode | master);

        device.fail_read = true;
        assert_eq!(
            vfio_stop_dma(&device).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        device.fail_read = false;
        device.fail_write = true;
        assert_eq!(
            vfio_stop_dma(&device).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        device.fail_write = false;

        device.reject_enable = true;
        assert_eq!(
            vfio_stop_dma(&device).unwrap_err().to_string(),
            "PCI bus mastering remains enabled"
        );
        device.reject_enable = false;
        vfio_stop_dma(&device).unwrap();
        assert_eq!(device.read_command().unwrap(), decode);
    }

    #[test]
    fn test_peer_bar_selection_requires_an_eligible_bar() {
        let mut bars = Bars::default();
        bars.set_bar_32(0, 0x10000000, 1 << 20, true.into());
        bars.set_bar_64(2, 1 << 40, 1 << 29, true.into());
        vfio_peer_bar_indices(&bars).unwrap_err();
        bars.set_bar_64(4, 2 << 40, 1 << 30, true.into());
        assert_eq!(vfio_peer_bar_indices(&bars).unwrap().as_slice(), &[4]);
    }

    #[test]
    fn test_peer_memory_enable_maps_before_bus_mastering() {
        let decode = u16::try_from(COMMAND_MEMORY_SPACE_ENABLE).unwrap();
        let master = u16::try_from(COMMAND_BUS_MASTER_ENABLE).unwrap();
        let device = TestCommand::new(0);
        vfio_enable_peer_memory(&device, decode | master, || {
            assert_eq!(device.read_command().unwrap(), decode);
            Ok(())
        })
        .unwrap();
        assert_eq!(device.read_command().unwrap(), decode | master);
        let failing = TestCommand::new(0);
        let initiator = TestCommand::new(master);
        with_peer_dma_quiesced([&failing, &initiator], &failing, || {
            vfio_enable_peer_memory(&failing, decode | master, || {
                assert_eq!(failing.read_command().unwrap(), decode);
                assert_eq!(initiator.read_command().unwrap(), 0);
                Err(std::io::Error::other("simulated mapping failure").into())
            })
        })
        .unwrap_err();
        assert_eq!(failing.read_command().unwrap(), decode);
        assert_eq!(initiator.read_command().unwrap(), 0);
    }

    #[test]
    fn test_peer_exporter_defers_bus_master_until_memory_decoding() {
        assert_eq!(peer_physical_command(PCI_COMMAND_MASTER, true), 0);
        assert_eq!(
            peer_physical_command(PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER, true),
            PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER
        );
        assert_eq!(
            peer_physical_command(PCI_COMMAND_MASTER, false),
            PCI_COMMAND_MASTER
        );
    }

    #[test]
    fn test_peer_bar_removal_stops_all_initiators_before_disabling_decode() {
        let enabled = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
        for fail in [false, true] {
            let target = TestCommand::new(enabled);
            let initiator = TestCommand::new(PCI_COMMAND_MASTER);
            let result = with_peer_dma_quiesced([&initiator, &target], &target, || {
                assert_eq!(target.read_command().unwrap(), PCI_COMMAND_MEMORY);
                assert_eq!(initiator.read_command().unwrap(), 0);
                if fail {
                    return Err(std::io::Error::other("simulated decode failure").into());
                }
                write_checked_command(&target, 0)?;
                Ok(())
            });
            assert_eq!(result.is_err(), fail);
            assert_eq!(
                target.read_command().unwrap(),
                if fail { PCI_COMMAND_MEMORY } else { 0 }
            );
            assert_eq!(
                initiator.read_command().unwrap(),
                if fail { 0 } else { PCI_COMMAND_MASTER }
            );
        }

        let mut initiator = TestCommand::new(enabled);
        initiator.fail_write = true;
        let target = TestCommand::new(enabled);
        with_peer_dma_quiesced([&target, &initiator], &target, || {
            panic!("must keep BARs mapped if any initiator could not be stopped");
        })
        .unwrap_err();
    }

    #[test]
    fn test_peer_bar_probe_decoding_and_command_restoration() {
        let original = u16::try_from(COMMAND_INTX_DISABLE).unwrap();
        let device = TestCommand::new(original);
        vfio_probe_peer_bars(&device, || {
            assert_ne!(
                u32::from(device.read_command().unwrap()) & COMMAND_MEMORY_SPACE_ENABLE,
                0
            );
            assert_eq!(
                u32::from(device.read_command().unwrap()) & COMMAND_BUS_MASTER_ENABLE,
                0
            );
            Ok(())
        })
        .unwrap();
        assert_eq!(device.read_command().unwrap(), original);
        // An export/import error still restores the initial memory-enable state.
        vfio_probe_peer_bars(&device, || {
            assert_ne!(
                u32::from(device.read_command().unwrap()) & COMMAND_MEMORY_SPACE_ENABLE,
                0
            );
            Err(std::io::Error::other("simulated rejected BAR import").into())
        })
        .unwrap_err();
        assert_eq!(device.read_command().unwrap(), original);

        let mut rejected = TestCommand::new(original);
        rejected.reject_enable = true;
        vfio_probe_peer_bars(&rejected, || {
            panic!("must not probe with decoding disabled")
        })
        .unwrap_err();
        assert_eq!(rejected.read_command().unwrap(), original);

        let bus_master = TestCommand::new(u16::try_from(COMMAND_BUS_MASTER_ENABLE).unwrap());
        assert!(MemoryDecodeGuard::new(&bus_master).is_err());

        let mut guard = MemoryDecodeGuard::new(&device).unwrap();
        device.reject_restore.set(true);
        guard.restore().unwrap_err();
        device.reject_restore.set(false);
        drop(guard);
        assert_eq!(device.read_command().unwrap(), original);
    }

    #[test]
    fn test_msi_only_access_handles_stale_base_and_invalid_ranges() {
        let areas = [VfioBarEmulatedArea {
            bar_idx: 0,
            gpa: 0x2000,
            size: 4096,
        }];
        assert!(matches!(
            vfio_distribute_emulated_access_optional(&areas, None, 0x2000, 4, 4),
            HandleBarAccessResult::Device {
                bar_idx: 0,
                offset: 4
            }
        ));
        for (base, offset, length) in [(0x1000, 0, 4), (0x2000, 4095, 4), (0x2000, u64::MAX, 4)] {
            assert!(matches!(
                vfio_distribute_emulated_access_optional(&areas, None, base, offset, length),
                HandleBarAccessResult::Unhandled
            ));
        }
    }

    #[test]
    fn test_static_bar_reservations_live_until_last_endpoint_and_prevent_relocation() {
        use crate::devices::pci::bar_placement::place_grouped_vfio_bars;
        let vm = Arc::new(setup_vm());
        let original32 = vm.resource_allocator().mmio32_memory.clone();
        let original64 = vm.resource_allocator().mmio64_memory.clone();
        let requirements = vec![
            (
                0,
                BarRequirement {
                    slot: BarSlot::Bar(0),
                    size: 16 << 20,
                    window: BarWindow::Mmio32,
                },
            ),
            (
                0,
                BarRequirement {
                    slot: BarSlot::Bar(2),
                    size: 32 << 20,
                    window: BarWindow::Mmio32,
                },
            ),
            (
                1,
                BarRequirement {
                    slot: BarSlot::Bar(0),
                    size: 4096,
                    window: BarWindow::Mmio64,
                },
            ),
        ];
        let allocation = place_grouped_vfio_bars(
            &mut vm.resource_allocator(),
            requirements.clone(),
            &[vec![0, 13, 0], vec![0, 14, 0]],
        )
        .unwrap();
        let owner = Arc::new(StaticBarReservations::new(vm.clone(), allocation.windows));
        let mut endpoints: Vec<_> = (0..2)
            .map(|device| {
                let mut bars = Bars::default();
                for &(index, slot, address) in &allocation.placements {
                    if index != device {
                        continue;
                    }
                    let BarSlot::Bar(bar) = slot;
                    let size = requirements
                        .iter()
                        .find(|(d, b)| *d == device && b.slot == slot)
                        .unwrap()
                        .1
                        .size;
                    if device == 0 {
                        bars.set_bar_32(
                            bar,
                            u32::try_from(address).unwrap(),
                            u32::try_from(size).unwrap(),
                            BarPrefetchable::No,
                        );
                    } else {
                        bars.set_bar_64(bar, address, size, BarPrefetchable::Yes);
                    }
                }
                VfioBars {
                    guest_bars: bars,
                    vmm_bars: bars,
                    vm: vm.clone(),
                    static_reservations: Some(owner.clone()),
                }
            })
            .collect();
        drop(owner);

        let bar = endpoints[0].vmm_bars.get_bar_addr(0);
        endpoints[0]
            .guest_bars
            .write(0, 0, &0xf0000000u32.to_le_bytes());
        let before = vm.resource_allocator().mmio32_memory.clone();
        vfio_maybe_relocate_bar(&mut endpoints[0], 0, &mut [], &mut [], &vm);
        assert_eq!(endpoints[0].guest_bars.get_bar_addr(0), bar);
        assert_eq!(vm.resource_allocator().mmio32_memory, before);
        drop(endpoints.remove(0));
        assert_ne!(vm.resource_allocator().mmio32_memory, original32);
        drop(endpoints);
        assert_eq!(vm.resource_allocator().mmio32_memory, original32);
        assert_eq!(vm.resource_allocator().mmio64_memory, original64);
    }

    fn dummy_raw_bar_info(bar_value: u32, size: u64) -> VfioBarInfo {
        VfioBarInfo {
            bar_value,
            flags: 0,
            size,
            offset: 0,
            caps: Vec::new(),
        }
    }

    fn dummy_mmappable_bar_info(value: u32, size: u64) -> VfioBarInfo {
        VfioBarInfo {
            flags: VFIO_REGION_INFO_FLAG_MMAP,
            ..dummy_raw_bar_info(value, size)
        }
    }

    fn dummy_non_mmappable_bar_info(size: u64) -> VfioBarInfo {
        VfioBarInfo {
            flags: VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE,
            ..dummy_raw_bar_info(0, size)
        }
    }

    fn dummy_bar_info(size: u64, caps: Vec<VfioRegionInfoCap>) -> VfioBarInfo {
        let flags = if size != 0 {
            VFIO_REGION_INFO_FLAG_READ | VFIO_REGION_INFO_FLAG_WRITE | VFIO_REGION_INFO_FLAG_MMAP
        } else {
            0
        };
        VfioBarInfo {
            flags,
            caps,
            ..dummy_raw_bar_info(0, size)
        }
    }

    fn dummy_bar_infos<const N: usize>(
        entries: [VfioBarInfo; N],
    ) -> [VfioBarInfo; NUM_BAR_REGS as usize] {
        let mut infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
            std::array::from_fn(|_| dummy_raw_bar_info(0, 0));
        for (i, info) in entries.into_iter().enumerate() {
            infos[i] = info;
        }
        infos
    }

    fn config_space_write_u8(config_space: &mut [u32; 1024], offset: u32, val: u8) {
        let reg = &mut config_space[(offset / 4) as usize];
        let shift = (offset % 4) * 8;
        *reg &= !(0xFF << shift);
        *reg |= (val as u32) << shift;
    }

    fn config_space_add_legacy_cap(
        config_space: &mut [u32; 1024],
        offset: u8,
        cap_id: u8,
        next: u8,
    ) {
        config_space_write_u8(config_space, offset as u32, cap_id);
        config_space_write_u8(config_space, offset as u32 + 1, next);
    }

    fn config_space_add_ext_cap(
        config_space: &mut [u32; 1024],
        offset: u16,
        cap_id: u16,
        next_offset: u16,
    ) -> u16 {
        let header = ((next_offset as u32) << 20) | (1 << 16) | (cap_id as u32);
        config_space[(offset / 4) as usize] = header;
        offset / 4
    }

    #[test]
    fn test_vfio_distribute_emulated_access_routes_by_bar_idx() {
        let msix_area = VfioBarEmulatedArea {
            bar_idx: 0,
            gpa: 0x1000,
            size: 0x1000,
        };
        let plain_area = VfioBarEmulatedArea {
            bar_idx: 2,
            gpa: 0x5000,
            size: 0x2000,
        };
        let areas = [msix_area, plain_area];
        let cap = MsixCap::new(0, 4, 0, 0, 0x800);

        // The BAR holding the table goes through the table/device split
        let result = vfio_distribute_emulated_access(&areas, &cap, 0x1000, 0x10, 4);
        assert!(matches!(result, HandleBarAccessResult::MsixTable(0x10)));

        // Any other emulated BAR is forwarded to the device as is
        let result = vfio_distribute_emulated_access(&areas, &cap, 0x5000, 0x40, 4);
        assert!(matches!(
            result,
            HandleBarAccessResult::Device {
                bar_idx: 2,
                offset: 0x40
            }
        ));
    }

    #[test]
    fn test_vfio_read_legacy_caps_none() {
        let config_space = [0u32; 1024];
        let (msix, has_pci_express_cap) = vfio_read_legacy_caps(&config_space);
        assert!(msix.is_none());
        assert!(!has_pci_express_cap);
    }

    #[test]
    fn test_vfio_read_legacy_caps_pci_express() {
        let mut config_space = [0u32; 1024];

        config_space_write_u8(&mut config_space, PCI_CONFIG_CAPABILITY_OFFSET, 0x40);
        config_space_add_legacy_cap(
            &mut config_space,
            0x40,
            PciCapabilityId::PciExpress as u8,
            0x00,
        );

        let (msix, has_pci_express_cap) = vfio_read_legacy_caps(&config_space);
        assert!(msix.is_none());
        assert!(has_pci_express_cap);
    }

    #[test]
    fn test_vfio_read_legacy_caps_msix() {
        let mut config_space = [0u32; 1024];

        config_space_write_u8(&mut config_space, PCI_CONFIG_CAPABILITY_OFFSET, 0x40);

        let msg_ctl: u16 = 0x6969;
        config_space[0x40 / 4] = (msg_ctl as u32) << 16;
        let table: u32 = 0x1111;
        config_space[0x40 / 4 + 1] = table;
        let pba: u32 = 0x2222;
        config_space[0x40 / 4 + 2] = pba;
        config_space_add_legacy_cap(&mut config_space, 0x40, PciCapabilityId::MsiX as u8, 0x00);

        let (msix, has_pci_express_cap) = vfio_read_legacy_caps(&config_space);
        assert!(!has_pci_express_cap);

        let (cap, register) = msix.unwrap();
        assert_eq!(register, 0x40 / 4);
        let MsixCap {
            msg_ctl: got_msg_ctl,
            table: got_table,
            pba: got_pba,
        } = cap;
        assert_eq!(got_msg_ctl, msg_ctl);
        assert_eq!(got_table, table);
        assert_eq!(got_pba, pba);
    }

    #[test]
    fn test_vfio_read_legacy_caps_iteration_limit() {
        let mut config_space = [0u32; 1024];

        config_space_write_u8(&mut config_space, PCI_CONFIG_CAPABILITY_OFFSET, 0x40);

        // the loop
        config_space_add_legacy_cap(&mut config_space, 0x40, 0x0, 0x40);

        let (msix, has_pci_express_cap) = vfio_read_legacy_caps(&config_space);
        assert!(msix.is_none());
        assert!(!has_pci_express_cap);
    }

    #[test]
    fn test_vfio_read_extended_caps_ari_masking() {
        let mut config_space = [0u32; 1024];

        let ari_id = PciExpressCapabilityId::AlternativeRoutingIdentificationInterpretation as u16;
        let reg = config_space_add_ext_cap(&mut config_space, 0x100, ari_id, 0);

        let masks = vfio_read_extended_caps(&config_space);
        assert_eq!(masks.len(), 1);
        assert_eq!(masks[0].register, reg);
        assert_eq!(masks[0].mask, 0xffff_0000);
        assert_eq!(masks[0].value, 0);
    }

    #[test]
    fn test_vfio_read_extended_caps_resizeable_bar_masking() {
        let mut config_space = [0u32; 1024];

        let rebar_id = PciExpressCapabilityId::ResizeableBar as u16;
        let reg = config_space_add_ext_cap(&mut config_space, 0x100, rebar_id, 0);

        // Control Register (0) is at the cap_offset + 8 = 0x108
        // bits 7:5 encode number of BARs; set to 3
        config_space[0x108 / 4] = 3 << 5;

        let masks = vfio_read_extended_caps(&config_space);

        assert_eq!(masks.len(), 1);
        assert_eq!(masks[0].register, reg);
        assert_eq!(masks[0].mask, 0xffff_0000);
        assert_eq!(masks[0].value, 0);
    }

    #[test]
    fn test_vfio_read_extended_caps_sriov_masking() {
        let mut config_space = [0u32; 1024];

        let sriov_id = PciExpressCapabilityId::SingleRootIoVirtualization as u16;
        let reg = config_space_add_ext_cap(&mut config_space, 0x100, sriov_id, 0);

        let masks = vfio_read_extended_caps(&config_space);

        assert_eq!(masks.len(), 1);
        assert_eq!(masks[0].register, reg);
        assert_eq!(masks[0].mask, 0xffff_0000);
        assert_eq!(masks[0].value, 0);
    }

    #[test]
    fn test_vfio_read_extended_caps_chained() {
        let mut config_space = [0u32; 1024];

        let ari_id = PciExpressCapabilityId::AlternativeRoutingIdentificationInterpretation as u16;
        let rebar_id = PciExpressCapabilityId::ResizeableBar as u16;
        let sriov_id = PciExpressCapabilityId::SingleRootIoVirtualization as u16;
        config_space_add_ext_cap(&mut config_space, 0x100, ari_id, 0x140);
        config_space_add_ext_cap(&mut config_space, 0x140, rebar_id, 0x240);
        config_space_add_ext_cap(&mut config_space, 0x240, sriov_id, 0);

        let masks = vfio_read_extended_caps(&config_space);

        assert_eq!(masks.len(), 3);
        assert_eq!(masks[0].register, 0x100 / 4);
        assert_eq!(masks[1].register, 0x140 / 4);
        assert_eq!(masks[2].register, 0x240 / 4);
    }

    #[test]
    fn test_vfio_read_extended_caps_iteration_limit() {
        let mut config_space = [0u32; 1024];

        // The loop setup
        config_space_add_ext_cap(&mut config_space, 0x100, 0x0, 0x100);

        let masks = vfio_read_extended_caps(&config_space);
        assert!(masks.is_empty());
    }

    #[test]
    fn test_vfio_get_pci_capabilities_requires_pci_express_cap() {
        let mut config_space = [0u32; 1024];

        // An extended capability is present, but there is no legacy PCI Express capability.
        let sriov_id = PciExpressCapabilityId::SingleRootIoVirtualization as u16;
        config_space_add_ext_cap(&mut config_space, 0x100, sriov_id, 0);

        // Extended capabilities must not be scanned without a PCI Express capability.
        let (msix, masks) = vfio_get_pci_capabilities(&config_space);
        assert!(msix.is_none());
        assert!(masks.is_empty());
    }

    #[test]
    fn test_vfio_get_pci_capabilities_msix_and_masks() {
        let mut config_space = [0u32; 1024];

        config_space_write_u8(&mut config_space, PCI_CONFIG_CAPABILITY_OFFSET, 0x40);
        config_space_add_legacy_cap(&mut config_space, 0x40, PciCapabilityId::MsiX as u8, 0x60);
        config_space_add_legacy_cap(
            &mut config_space,
            0x60,
            PciCapabilityId::PciExpress as u8,
            0x00,
        );

        let sriov_id = PciExpressCapabilityId::SingleRootIoVirtualization as u16;
        config_space_add_ext_cap(&mut config_space, 0x100, sriov_id, 0);

        let (msix, masks) = vfio_get_pci_capabilities(&config_space);
        assert!(msix.is_some());
        assert_eq!(masks.len(), 1);
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_valid_64bit_bars() {
        let mut bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
            std::array::from_fn(|_| dummy_raw_bar_info(0, 0));

        for i in (0..NUM_BAR_REGS).step_by(2) {
            bar_infos[i as usize] = dummy_raw_bar_info(
                PCI_CONFIG_MEMORY_BAR_64BIT | PCI_CONFIG_BAR_PREFETCHABLE,
                8 << 30,
            );
        }

        let mut resource_allocator = ResourceAllocator::new();
        let bars =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        for i in (0..NUM_BAR_REGS).step_by(2) {
            assert!(bars.bars[i as usize].used());
            assert!(bars.bars[i as usize].is_64bit());
            assert!(bars.bars[i as usize].is_prefetchable());
            assert_eq!(bars.get_bar_size_64(i), 8 << 30);
        }
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_64bit_non_prefetchable_bar() {
        // Guests only place non-prefetchable BARs into the 32bit MMIO window, so such 64bit BAR
        // becomes a 32bit one
        let bar_infos = dummy_bar_infos([dummy_raw_bar_info(PCI_CONFIG_MEMORY_BAR_64BIT, 0x10000)]);

        let mut resource_allocator = ResourceAllocator::new();
        let bars =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        assert!(!bars.bars[0].is_64bit());
        assert!(!bars.bars[0].is_prefetchable());
        assert!(!bars.bars[1].used());
        assert!(bars.get_bar_addr_32(0) < crate::arch::MEM_64BIT_DEVICES_START);
        assert_eq!(bars.get_bar_size_32(0), 0x10000);
        assert_eq!(
            resource_allocator.mmio64_memory,
            ResourceAllocator::new().mmio64_memory
        );
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_valid_32bit_bars() {
        let bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
            std::array::from_fn(|_| dummy_raw_bar_info(PCI_CONFIG_BAR_PREFETCHABLE, 64 << 20));

        let mut resource_allocator = ResourceAllocator::new();
        let bars =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        for i in 0..NUM_BAR_REGS {
            assert_eq!(bars.get_bar_size_32(i), 64 << 20);
            assert!(bars.bars[i as usize].used());
            assert!(!bars.bars[i as usize].is_64bit());
            assert!(bars.bars[i as usize].is_prefetchable());
        }

        // We just allocated 6 * 64MB = 384MB of 32bit mmio space. On both x86 and aarch64 the 32
        // bit space is ~750MB, so additional allocation must fail
        vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap_err();
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_invalid_32bit_bars() {
        // zero size
        {
            let bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
                std::array::from_fn(|_| dummy_raw_bar_info(0, 0));

            let mut resource_allocator = ResourceAllocator::new();
            let bars =
                vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
            for i in 0..NUM_BAR_REGS {
                assert!(!bars.bars[i as usize].used());
            }
        }

        // non power of 2 size
        {
            let bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
                std::array::from_fn(|_| dummy_raw_bar_info(0, 0x69));

            let mut resource_allocator = ResourceAllocator::new();
            let bars =
                vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
            for i in 0..NUM_BAR_REGS {
                assert!(!bars.bars[i as usize].used());
            }
        }
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_allocation_failure_on_32bit_bars() {
        // Try to allocate 6 * 256MB BARs which exceeds the 32bit MMIO region on both x86_64 and
        // aarch64. This causes the clean up code to give all the memory back to the allocator
        let bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
            std::array::from_fn(|_| dummy_raw_bar_info(0, 256 << 20));

        let mut resource_allocator = ResourceAllocator::new();
        vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap_err();
        assert_eq!(
            resource_allocator.mmio32_memory,
            ResourceAllocator::new().mmio32_memory
        );
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_allocation_failure_on_64bit_bars() {
        // Try to allocate 3 * 128GB 64bit BARs which exceeds the 64bit MMIO region (256GB) on
        // both x86_64 and aarch64. This causes the clean up code to give all the memory back to
        // the allocator.
        let mut bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
            std::array::from_fn(|_| dummy_raw_bar_info(0, 0));

        for i in (0..NUM_BAR_REGS).step_by(2) {
            bar_infos[i as usize] = dummy_raw_bar_info(
                PCI_CONFIG_MEMORY_BAR_64BIT | PCI_CONFIG_BAR_PREFETCHABLE,
                128 << 30,
            );
        }

        let mut resource_allocator = ResourceAllocator::new();
        vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap_err();
        assert_eq!(
            resource_allocator.mmio64_memory,
            ResourceAllocator::new().mmio64_memory
        );
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_sub_page_bars_not_expanded() {
        let host_page_size = usize_to_u64(host_page_size());
        let sub_page_size = host_page_size / 16;
        // BARs smaller than the host page are fully emulated, so even mmappable ones keep their
        // real size
        let bar_infos = dummy_bar_infos([
            dummy_mmappable_bar_info(0, sub_page_size),
            dummy_raw_bar_info(0, sub_page_size),
        ]);

        let mut resource_allocator = ResourceAllocator::new();
        let bars =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        for i in 0..2 {
            assert_eq!(bars.get_bar_size_32(i), sub_page_size);
        }

        vfio_deallocate_memory_ranges_for_bars(&mut resource_allocator, &bars);
        assert_eq!(
            resource_allocator.mmio32_memory,
            ResourceAllocator::new().mmio32_memory
        );
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_io_bar_skipped() {
        let bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
            std::array::from_fn(|_| dummy_raw_bar_info(PCI_CONFIG_IO_BAR, 1 << 29));

        let mut resource_allocator = ResourceAllocator::new();
        let bars =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        for i in 0..NUM_BAR_REGS {
            assert!(!bars.bars[i as usize].used());
        }
    }

    #[test]
    fn test_vfio_allocate_memory_ranges_for_bars_last_bar_64bit_skipped() {
        let mut bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
            std::array::from_fn(|_| dummy_raw_bar_info(0, 0));

        bar_infos[5] = dummy_raw_bar_info(PCI_CONFIG_MEMORY_BAR_64BIT, 8 << 30);

        let mut resource_allocator = ResourceAllocator::new();
        let bars =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        assert!(!bars.bars[5].used());
    }

    #[test]
    fn test_vfio_deallocate_memory_ranges_for_bars_32bit() {
        let bar_infos: [VfioBarInfo; NUM_BAR_REGS as usize] =
            std::array::from_fn(|_| dummy_raw_bar_info(0, 64 << 20));

        let mut resource_allocator = ResourceAllocator::new();
        let bars =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        let first_bar_addr = bars.get_bar_addr_32(0);

        vfio_deallocate_memory_ranges_for_bars(&mut resource_allocator, &bars);

        let bars2 =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        let first_bar_addr2 = bars2.get_bar_addr_32(0);
        assert_eq!(first_bar_addr, first_bar_addr2);
        for i in 0..NUM_BAR_REGS {
            assert!(bars2.bars[i as usize].used());
        }
    }

    #[test]
    fn test_vfio_deallocate_memory_ranges_for_bars_64bit() {
        let bar_infos = dummy_bar_infos([dummy_raw_bar_info(
            PCI_CONFIG_MEMORY_BAR_64BIT | PCI_CONFIG_BAR_PREFETCHABLE,
            0x10000,
        )]);

        let mut resource_allocator = ResourceAllocator::new();
        let bars =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        let first_bar_addr = bars.get_bar_addr_64(0);

        vfio_deallocate_memory_ranges_for_bars(&mut resource_allocator, &bars);

        let bars2 =
            vfio_allocate_memory_ranges_for_bars(&mut resource_allocator, &bar_infos).unwrap();
        let first_bar_addr2 = bars2.get_bar_addr_64(0);
        assert_eq!(first_bar_addr, first_bar_addr2);
        assert!(bars2.bars[0].used());
    }

    #[test]
    fn test_vfio_msi_bar_has_no_msix_table_gap() {
        let mut bars = Bars::default();
        bars.set_bar_32(0, 0x10000000, 0x10000, false.into());
        let infos = dummy_bar_infos([dummy_mmappable_bar_info(0, 0x10000)]);
        let (areas, emulated) = vfio_calculate_bar_areas_optional(&bars, &infos, None).unwrap();
        assert_eq!(areas.len(), 1);
        assert_eq!(areas[0].gpa, 0x10000000);
        assert_eq!(areas[0].size, 0x10000);
        assert_eq!(emulated.len(), 1);
    }

    #[test]
    fn test_vfio_calculate_bar_areas_no_bars_or_bar_infos() {
        let bars = Bars::default();
        let bar_infos = dummy_bar_infos([]);
        let msix_cap = MsixCap::new(0, 0, 0, 0, 0);

        let (areas, emulated_areas) =
            vfio_calculate_bar_areas(&bars, &bar_infos, &msix_cap).unwrap();
        assert!(areas.is_empty());
        assert!(emulated_areas.is_empty());
    }

    #[test]
    fn test_vfio_calculate_bar_areas_fully_mmapped() {
        let page = usize_to_u64(host_page_size());
        let mut bars = Bars::default();
        bars.set_bar_64(0, page, page, BarPrefetchable::No);
        bars.set_bar_64(2, 2 * page, page, BarPrefetchable::No);
        let bar_infos = dummy_bar_infos([
            // BAR 0
            dummy_bar_info(page, vec![]),
            dummy_bar_info(0x0, vec![]),
            // BAR 2
            dummy_bar_info(page, vec![VfioRegionInfoCap::MsixMappable]),
        ]);
        // Set BIR to an unused BAR
        let msix_cap = MsixCap::new(3, 0, 0, 3, 0);

        let (areas, emulated_areas) =
            vfio_calculate_bar_areas(&bars, &bar_infos, &msix_cap).unwrap();

        assert_eq!(areas.len(), 2);
        assert_eq!(areas[0].gpa, page);
        assert_eq!(areas[0].size, page);
        assert_eq!(areas[0].vfio_fd_offset, 0);
        assert_eq!(areas[1].gpa, 2 * page);
        assert_eq!(areas[1].size, page);
        assert_eq!(areas[1].vfio_fd_offset, 0);

        // BARs are still fully emulated, but all accesses go to mmapped areas
        assert_eq!(emulated_areas.len(), 2);
        assert_eq!(emulated_areas[0].bar_idx, 0);
        assert_eq!(emulated_areas[0].gpa, page);
        assert_eq!(emulated_areas[0].size, page);
        assert_eq!(emulated_areas[1].bar_idx, 2);
        assert_eq!(emulated_areas[1].gpa, 2 * page);
        assert_eq!(emulated_areas[1].size, page);
    }

    #[test]
    fn test_vfio_calculate_bar_areas_sub_page_bar_fully_emulated() {
        let host_page_size = usize_to_u64(host_page_size());
        let mut vmm_bars = Bars::default();
        vmm_bars.set_bar_64(0, host_page_size, host_page_size / 16, BarPrefetchable::No);
        let bar_infos = dummy_bar_infos([dummy_bar_info(host_page_size / 16, vec![])]);
        // Set BIR to an unused BAR
        let msix_cap = MsixCap::new(3, 0, 0, 3, 0);

        let (areas, emulated_areas) =
            vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

        // The kernel can mmap the BAR, but it is smaller than the host page, so it is not mapped
        assert!(areas.is_empty());
        assert_eq!(emulated_areas.len(), 1);
        assert_eq!(emulated_areas[0].gpa, host_page_size);
        assert_eq!(emulated_areas[0].size, host_page_size / 16);
    }

    #[test]
    fn test_vfio_calculate_bar_areas_sub_page_msix_bar_fully_emulated() {
        let host_page_size = usize_to_u64(host_page_size());
        let mut vmm_bars = Bars::default();
        vmm_bars.set_bar_64(0, host_page_size, host_page_size / 2, BarPrefetchable::No);
        let bar_infos = dummy_bar_infos([dummy_bar_info(host_page_size / 2, vec![])]);
        // MSIx table lives in this very BAR
        let msix_cap = MsixCap::new(0, 4, 0, 0, 0x400);

        let (areas, emulated_areas) =
            vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

        // The page aligned table area is bigger than the BAR, so only the BAR itself is emulated
        assert!(areas.is_empty());
        assert_eq!(emulated_areas.len(), 1);
        assert_eq!(emulated_areas[0].gpa, host_page_size);
        assert_eq!(emulated_areas[0].size, host_page_size / 2);
    }

    #[test]
    fn test_vfio_calculate_bar_areas_non_mmappable_bar_fully_emulated() {
        let mut vmm_bars = Bars::default();
        vmm_bars.set_bar_32(0, 0x1000, 0x2000, BarPrefetchable::No);
        let bar_infos = dummy_bar_infos([dummy_non_mmappable_bar_info(0x2000)]);
        // Set BIR to an unused BAR
        let msix_cap = MsixCap::new(3, 0, 0, 3, 0);

        let (areas, emulated_areas) =
            vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

        // Nothing is mapped, the whole BAR is emulated
        assert!(areas.is_empty());
        assert_eq!(emulated_areas.len(), 1);
        assert_eq!(emulated_areas[0].bar_idx, 0);
        assert_eq!(emulated_areas[0].gpa, 0x1000);
        assert_eq!(emulated_areas[0].size, 0x2000);
    }

    #[test]
    fn test_vfio_calculate_bar_areas_non_mmappable_msix_bar_is_single_area() {
        let mut vmm_bars = Bars::default();
        vmm_bars.set_bar_32(0, 0x1000, 0x2000, BarPrefetchable::No);
        let bar_infos = dummy_bar_infos([dummy_non_mmappable_bar_info(0x2000)]);
        // MSIx table lives in this very BAR
        let msix_cap = MsixCap::new(0, 4, 0x100, 0, 0x800);

        let (areas, emulated_areas) =
            vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

        // Exactly one area covering the whole BAR. Two overlapping areas (the page aligned table
        // plus the whole BAR) would be rejected by the mmio bus.
        assert!(areas.is_empty());
        assert_eq!(emulated_areas.len(), 1);
        assert_eq!(emulated_areas[0].gpa, 0x1000);
        assert_eq!(emulated_areas[0].size, 0x2000);
    }

    #[test]
    fn test_vfio_calculate_bar_areas_msix_bar_not_msix_mappable_fully_emulated() {
        let mut vmm_bars = Bars::default();
        vmm_bars.set_bar_64(0, 0x1000, 0x4000, BarPrefetchable::No);
        // Mmappable, but without MSIX_MAPPABLE and sparse mmap caps
        let bar_infos = dummy_bar_infos([dummy_bar_info(0x4000, vec![])]);
        let msix_cap = MsixCap::new(0, 4, 0x1000, 0, 0x2000);

        let (areas, emulated_areas) =
            vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

        // Table page cannot be mmapped, so nothing is mapped and the whole BAR is emulated
        assert!(areas.is_empty());
        assert_eq!(emulated_areas.len(), 1);
        assert_eq!(emulated_areas[0].gpa, 0x1000);
        assert_eq!(emulated_areas[0].size, 0x4000);
    }

    #[test]
    fn test_vfio_calculate_bar_areas_msix_table_and_multiple_bars() {
        let page = usize_to_u64(host_page_size());
        // BARs are just one page long, so the MSIx table page takes the whole table BAR
        {
            let mut vmm_bars = Bars::default();
            vmm_bars.set_bar_64(0, page, page, BarPrefetchable::No);
            vmm_bars.set_bar_64(2, 2 * page, page, BarPrefetchable::No);

            let bar_infos = dummy_bar_infos([
                // BAR 0
                dummy_bar_info(page, vec![VfioRegionInfoCap::MsixMappable]),
                dummy_bar_info(0, vec![]),
                // BAR 2
                dummy_bar_info(page, vec![VfioRegionInfoCap::MsixMappable]),
            ]);

            let msix_cap = MsixCap::new(0, 32, 0, 2, 0);

            let (areas, emulated_areas) =
                vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

            assert_eq!(areas.len(), 1);
            assert_eq!(areas[0].gpa, 2 * page);
            assert_eq!(areas[0].size, page);
            assert_eq!(areas[0].vfio_fd_offset, 0);

            assert_eq!(emulated_areas.len(), 2);
            assert_eq!(emulated_areas[0].bar_idx, 0);
            assert_eq!(emulated_areas[0].gpa, page);
            assert_eq!(emulated_areas[0].size, page);
            assert_eq!(emulated_areas[1].bar_idx, 2);
            assert_eq!(emulated_areas[1].gpa, 2 * page);
            assert_eq!(emulated_areas[1].size, page);
        }

        // BARs are multiple pages, so the MSIx table page leaves some space
        {
            let mut vmm_bars = Bars::default();
            vmm_bars.set_bar_64(0, page, 2 * page, BarPrefetchable::No);
            vmm_bars.set_bar_64(2, 3 * page, 2 * page, BarPrefetchable::No);

            let bar_infos = dummy_bar_infos([
                // BAR 0
                dummy_bar_info(2 * page, vec![VfioRegionInfoCap::MsixMappable]),
                dummy_bar_info(0, vec![]),
                // BAR 2
                dummy_bar_info(2 * page, vec![VfioRegionInfoCap::MsixMappable]),
            ]);

            let msix_cap = MsixCap::new(0, 32, 0, 2, 0);

            let (areas, emulated_areas) =
                vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

            assert_eq!(areas.len(), 2);
            assert_eq!(areas[0].gpa, 2 * page);
            assert_eq!(areas[0].size, page);
            assert_eq!(areas[0].vfio_fd_offset, page);
            assert_eq!(areas[1].gpa, 3 * page);
            assert_eq!(areas[1].size, 2 * page);
            assert_eq!(areas[1].vfio_fd_offset, 0);

            assert_eq!(emulated_areas.len(), 2);
            assert_eq!(emulated_areas[0].bar_idx, 0);
            assert_eq!(emulated_areas[0].gpa, page);
            assert_eq!(emulated_areas[0].size, 2 * page);
            assert_eq!(emulated_areas[1].bar_idx, 2);
            assert_eq!(emulated_areas[1].gpa, 3 * page);
            assert_eq!(emulated_areas[1].size, 2 * page);
        }
    }

    #[test]
    fn test_vfio_calculate_bar_areas_sparse_mmap() {
        let page = usize_to_u64(host_page_size());
        // All good sparse areas
        {
            let mut vmm_bars = Bars::default();
            vmm_bars.set_bar_64(0, page, 4 * page, BarPrefetchable::No);

            let sparse_areas = vec![
                VfioRegionSparseMmapArea {
                    offset: 0,
                    size: page,
                },
                VfioRegionSparseMmapArea {
                    offset: 2 * page,
                    size: page,
                },
            ];
            let bar_infos = dummy_bar_infos([dummy_bar_info(
                4 * page,
                vec![VfioRegionInfoCap::SparseMmap(VfioRegionInfoCapSparseMmap {
                    areas: sparse_areas,
                })],
            )]);
            // Set BIR to an unused BAR
            let msix_cap = MsixCap::new(3, 0, 0, 3, 0);

            let (areas, emulated_areas) =
                vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

            assert_eq!(areas.len(), 2);
            assert_eq!(areas[0].gpa, page);
            assert_eq!(areas[0].vfio_fd_offset, 0);
            assert_eq!(areas[0].size, page);
            assert_eq!(areas[1].gpa, 3 * page);
            assert_eq!(areas[1].vfio_fd_offset, 2 * page);
            assert_eq!(areas[1].size, page);

            // The whole BAR is emulated to cover gaps between sparse areas
            assert_eq!(emulated_areas.len(), 1);
            assert_eq!(emulated_areas[0].bar_idx, 0);
            assert_eq!(emulated_areas[0].gpa, page);
            assert_eq!(emulated_areas[0].size, 4 * page);
        }

        // Overflow
        {
            let mut vmm_bars = Bars::default();
            vmm_bars.set_bar_64(0, page, 4 * page, BarPrefetchable::No);

            let sparse_areas = vec![
                VfioRegionSparseMmapArea {
                    offset: 0,
                    size: page,
                },
                VfioRegionSparseMmapArea {
                    offset: 2 * page,
                    // This one is outside the region
                    size: 3 * page,
                },
            ];
            let bar_infos = dummy_bar_infos([dummy_bar_info(
                4 * page,
                vec![VfioRegionInfoCap::SparseMmap(VfioRegionInfoCapSparseMmap {
                    areas: sparse_areas,
                })],
            )]);
            // Set BIR to an unused BAR
            let msix_cap = MsixCap::new(3, 0, 0, 3, 0);

            vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap_err();
        }

        // Unaligned
        {
            let mut vmm_bars = Bars::default();
            vmm_bars.set_bar_64(0, page, 4 * page, BarPrefetchable::No);

            let sparse_areas = vec![
                VfioRegionSparseMmapArea {
                    offset: 0,
                    size: page,
                },
                VfioRegionSparseMmapArea {
                    offset: 2 * page,
                    // Unaligned
                    size: page + 1,
                },
            ];
            let bar_infos = dummy_bar_infos([dummy_bar_info(
                4 * page,
                vec![VfioRegionInfoCap::SparseMmap(VfioRegionInfoCapSparseMmap {
                    areas: sparse_areas,
                })],
            )]);
            // Set BIR to an unused BAR
            let msix_cap = MsixCap::new(3, 0, 0, 3, 0);

            vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap_err();
        }
    }

    #[test]
    fn test_vfio_ranges_overlap() {
        // Same range
        assert!(vfio_ranges_overlap(0x1000, 0x1000, 0x1000, 0x1000));
        // Partial overlap in both directions
        assert!(vfio_ranges_overlap(0x1000, 0x2000, 0x2000, 0x2000));
        assert!(vfio_ranges_overlap(0x2000, 0x2000, 0x1000, 0x2000));
        // Fully contained in both directions
        assert!(vfio_ranges_overlap(0x1000, 0x4000, 0x2000, 0x1000));
        assert!(vfio_ranges_overlap(0x2000, 0x1000, 0x1000, 0x4000));
        // Adjacent ranges do not overlap
        assert!(!vfio_ranges_overlap(0x1000, 0x1000, 0x2000, 0x1000));
        assert!(!vfio_ranges_overlap(0x2000, 0x1000, 0x1000, 0x1000));
        // Disjoint ranges do not overlap
        assert!(!vfio_ranges_overlap(0x1000, 0x1000, 0x3000, 0x1000));
        // Empty ranges do not overlap anything, even when inside the other range
        assert!(!vfio_ranges_overlap(0x1000, 0x1000, 0x1800, 0));
        assert!(!vfio_ranges_overlap(0x1800, 0, 0x1000, 0x1000));
    }

    #[test]
    fn test_vfio_calculate_bar_areas_sparse_mmap_overlaps_msix() {
        let page = usize_to_u64(host_page_size());
        // Sparse area exactly covers the MSI-X table page
        {
            let mut vmm_bars = Bars::default();
            vmm_bars.set_bar_64(0, page, 4 * page, BarPrefetchable::No);

            // Table in BAR0 at offset 0 -> table page [0, page) -> gpa [page, 2 * page)
            // PBA is in BAR1, which is never visited.
            let msix_cap = MsixCap::new(0, 32, 0, 1, 0);

            let sparse_areas = vec![VfioRegionSparseMmapArea {
                offset: 0,
                size: page,
            }];
            let bar_infos = dummy_bar_infos([dummy_bar_info(
                4 * page,
                vec![VfioRegionInfoCap::SparseMmap(VfioRegionInfoCapSparseMmap {
                    areas: sparse_areas,
                })],
            )]);

            let err = vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap_err();
            assert!(
                matches!(
                    err,
                    VfioError::SparseMmapAreaOverlapsMsixTable(0, a, b, c, d)
                        if [a, b, c, d] == [page; 4]
                ),
                "{err:?}"
            );
        }

        // Sparse areas correctly exclude the MSI-X table page
        {
            let mut vmm_bars = Bars::default();
            vmm_bars.set_bar_64(0, page, 4 * page, BarPrefetchable::No);

            // Table at offset page -> table page [page, 2 * page) -> gpa [2 * page, 3 * page)
            let msix_cap = MsixCap::new(
                0,
                32,
                u32::try_from(page).unwrap(),
                0,
                u32::try_from(2 * page).unwrap(),
            );

            let sparse_areas = vec![
                VfioRegionSparseMmapArea {
                    offset: 0,
                    size: page,
                },
                VfioRegionSparseMmapArea {
                    offset: 3 * page,
                    size: page,
                },
            ];
            let bar_infos = dummy_bar_infos([dummy_bar_info(
                4 * page,
                vec![VfioRegionInfoCap::SparseMmap(VfioRegionInfoCapSparseMmap {
                    areas: sparse_areas,
                })],
            )]);

            let (areas, emulated_areas) =
                vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

            assert_eq!(areas.len(), 2);
            assert_eq!(areas[0].gpa, page);
            assert_eq!(areas[0].vfio_fd_offset, 0);
            assert_eq!(areas[0].size, page);
            assert_eq!(areas[1].gpa, 4 * page);
            assert_eq!(areas[1].vfio_fd_offset, 3 * page);
            assert_eq!(areas[1].size, page);

            // The whole BAR is emulated, including the MSI-X table
            assert_eq!(emulated_areas.len(), 1);
            assert_eq!(emulated_areas[0].bar_idx, 0);
            assert_eq!(emulated_areas[0].gpa, page);
            assert_eq!(emulated_areas[0].size, 4 * page);
        }
    }

    #[test]
    fn test_vfio_calculate_bar_areas_sparse_mmap_msix_access_routing() {
        let page = usize_to_u64(host_page_size());
        let mut vmm_bars = Bars::default();
        vmm_bars.set_bar_64(0, page, 4 * page, BarPrefetchable::No);
        // Table in the first page, one page gap after it
        let msix_cap = MsixCap::new(0, 4, 0x100, 0, 0x800);
        let sparse_areas = vec![VfioRegionSparseMmapArea {
            offset: 2 * page,
            size: 2 * page,
        }];
        let bar_infos = dummy_bar_infos([dummy_bar_info(
            4 * page,
            vec![VfioRegionInfoCap::SparseMmap(VfioRegionInfoCapSparseMmap {
                areas: sparse_areas,
            })],
        )]);

        let (_, emulated_areas) =
            vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap();

        // Table access goes to the emulated MSI-X table
        let result = vfio_distribute_emulated_access(&emulated_areas, &msix_cap, page, 0x110, 4);
        assert!(matches!(result, HandleBarAccessResult::MsixTable(0x10)));
        // Access to the table page outside of the table goes to the device
        let result = vfio_distribute_emulated_access(&emulated_areas, &msix_cap, page, 0x800, 4);
        assert!(matches!(
            result,
            HandleBarAccessResult::Device {
                bar_idx: 0,
                offset: 0x800
            }
        ));
        // Access to the gap between table page and sparse area goes to the device
        let result =
            vfio_distribute_emulated_access(&emulated_areas, &msix_cap, page, page + 0x40, 4);
        assert!(matches!(
            result,
            HandleBarAccessResult::Device {
                bar_idx: 0,
                offset
            } if offset == page + 0x40
        ));
    }

    #[test]
    fn test_vfio_calculate_bar_areas_msix_table_past_region_end() {
        let mut vmm_bars = Bars::default();
        vmm_bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);

        let bar_infos = dummy_bar_infos([dummy_bar_info(
            0x1000,
            vec![VfioRegionInfoCap::MsixMappable],
        )]);

        // end of the table at offset 0xff8 with size of 16 will land outside 0x1000 region
        let msix_cap = MsixCap::new(0, 1, 0xff8, 0, 0);

        let err = vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap_err();
        assert!(matches!(
            err,
            VfioError::MsixTableOutOfRange(0, 0xff8, 16, 0x1000)
        ));

        // Same for the fully emulated BAR
        let bar_infos = dummy_bar_infos([dummy_non_mmappable_bar_info(0x1000)]);
        let err = vfio_calculate_bar_areas(&vmm_bars, &bar_infos, &msix_cap).unwrap_err();
        assert!(matches!(
            err,
            VfioError::MsixTableOutOfRange(0, 0xff8, 16, 0x1000)
        ));
    }

    const BAR_GPA: u64 = 0x1000;

    fn emulated_area_table_bar() -> VfioBarEmulatedArea {
        VfioBarEmulatedArea {
            bar_idx: 0,
            gpa: BAR_GPA,
            size: 0x1000,
        }
    }

    #[test]
    fn test_distribute_msix_access_table_inside_table_range() {
        let area = emulated_area_table_bar();
        let cap = MsixCap::new(0, 4, 0, 0, 0x800);
        let result = vfio_distribute_msix_access(&area, &cap, BAR_GPA, 0x10, 4);
        assert!(matches!(result, HandleBarAccessResult::MsixTable(0x10)));
    }

    #[test]
    fn test_distribute_msix_access_table_outside_table_range_forwards_to_device() {
        let area = emulated_area_table_bar();
        let cap = MsixCap::new(0, 4, 0, 0, 0x800);
        let result = vfio_distribute_msix_access(&area, &cap, BAR_GPA, 0x100, 4);
        assert!(matches!(
            result,
            HandleBarAccessResult::Device {
                bar_idx: 0,
                offset: 0x100
            }
        ));
    }

    #[test]
    fn test_distribute_msix_access_partial_overlap_table_start() {
        let area = emulated_area_table_bar();
        let cap = MsixCap::new(0, 4, 0x100, 0, 0x800);
        let result = vfio_distribute_msix_access(&area, &cap, BAR_GPA, 0xfe, 4);
        assert!(matches!(result, HandleBarAccessResult::PartialOverlap));
    }

    #[test]
    fn test_distribute_msix_access_partial_overlap_table_end() {
        let area = emulated_area_table_bar();
        let cap = MsixCap::new(0, 4, 0, 0, 0x800);
        let result = vfio_distribute_msix_access(&area, &cap, BAR_GPA, 0x3e, 4);
        assert!(matches!(result, HandleBarAccessResult::PartialOverlap));
    }

    #[test]
    #[should_panic]
    fn test_distribute_msix_access_unrelated_base_panics() {
        let area = emulated_area_table_bar();
        let cap = MsixCap::new(0, 4, 0, 0, 0x800);
        let _ = vfio_distribute_msix_access(&area, &cap, BAR_GPA + 0x1000, 0, 4);
    }

    struct DummyBusDevice;
    impl BusDevice for DummyBusDevice {}

    struct RelocationSetup {
        vm: Arc<KvmVm>,
        bars: VfioBars,
        emulated_areas: VfioBarEmulatedAreas,
        bar_mappings: Vec<VfioBarMapping>,
        _bus_device: Arc<Mutex<DummyBusDevice>>,
    }

    /// Set up BARs the same way `vfio_init_device` does, but with mappings backed by `/dev/zero`:
    /// - BAR0: 64bit BAR of 4 pages with the MSIx table in the second page: [ mapping ][ emulated
    ///   area ][       mapping        ]
    /// - BAR2: 32bit BAR which is fully emulated
    /// - BAR3: 32bit mmappable BAR smaller than host page which is fully emulated
    fn relocation_setup() -> RelocationSetup {
        let page = usize_to_u64(host_page_size());
        let vm = Arc::new(setup_vm());
        let bar_infos = dummy_bar_infos([
            VfioBarInfo {
                bar_value: PCI_CONFIG_MEMORY_BAR_64BIT | PCI_CONFIG_BAR_PREFETCHABLE,
                ..dummy_bar_info(4 * page, vec![VfioRegionInfoCap::MsixMappable])
            },
            dummy_raw_bar_info(0, 0),
            dummy_non_mmappable_bar_info(page),
            dummy_bar_info(page / 16, vec![]),
        ]);
        let msix_cap = MsixCap::new(0, 1, u32::try_from(page).unwrap(), 0, 0);
        let bars = VfioBars::new(vm.clone(), &bar_infos).unwrap();
        let (areas, emulated_areas) =
            vfio_calculate_bar_areas(&bars.vmm_bars, &bar_infos, &msix_cap).unwrap();
        let zero = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/zero")
            .unwrap();
        let slot = vm
            .next_kvm_slot(u32::try_from(areas.len()).unwrap())
            .unwrap();
        let bar_mappings = vfio_create_bar_mappings_from_areas(&vm, &areas, &zero, slot).unwrap();
        let bus_device = Arc::new(Mutex::new(DummyBusDevice));
        for area in emulated_areas.iter() {
            vm.common
                .mmio_bus
                .insert(bus_device.clone(), area.gpa, area.size)
                .unwrap();
        }
        RelocationSetup {
            vm,
            bars,
            emulated_areas,
            bar_mappings,
            _bus_device: bus_device,
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn relocate(s: &mut RelocationSetup, bar_idx: u8, base: u64) {
        s.bars
            .guest_bars
            .write(bar_idx, 0, &(base as u32).to_le_bytes());
        if s.bars.guest_bars.bars[bar_idx as usize].is_64bit() {
            s.bars
                .guest_bars
                .write(bar_idx + 1, 0, &((base >> 32) as u32).to_le_bytes());
        }
        vfio_maybe_relocate_bar(
            &mut s.bars,
            bar_idx,
            &mut s.emulated_areas,
            &mut s.bar_mappings,
            &s.vm,
        );
    }

    fn bus_mapped(s: &RelocationSetup, gpa: u64) -> bool {
        s.vm.common.mmio_bus.read(gpa, &mut [0u8; 4]).is_ok()
    }

    /// KVM refuses to add a memory slot overlapping an existing one, which makes the mappings
    /// observable.
    fn kvm_mapped(s: &RelocationSetup, gpa: u64) -> bool {
        let region = kvm_userspace_memory_region {
            slot: s.vm.next_kvm_slot(1).unwrap(),
            flags: 0,
            guest_phys_addr: gpa,
            memory_size: usize_to_u64(host_page_size()),
            userspace_addr: s.bar_mappings[0].hva,
        };
        let result = s.vm.set_user_memory_region(region);
        if result.is_ok() {
            s.vm.set_user_memory_region(kvm_userspace_memory_region {
                memory_size: 0,
                ..region
            })
            .unwrap();
        }
        matches!(result, Err(VmError::SetUserMemoryRegion(err)) if err.errno() == libc::EEXIST)
    }

    /// Assert that the BAR and its `mappings` number of mappings are at `base` in both records and
    /// KVM/mmio bus, and that nothing is left at `other`.
    fn assert_bar_at(s: &RelocationSetup, bar_idx: u8, base: u64, other: u64, mappings: usize) {
        assert_eq!(s.bars.vmm_bars.get_bar_addr(bar_idx), base);
        let size = s.bars.vmm_bars.get_bar_size(bar_idx);
        for area in s.emulated_areas.iter().filter(|a| a.bar_idx == bar_idx) {
            assert!(base <= area.gpa && area.gpa < base + size);
            assert!(bus_mapped(s, area.gpa));
            assert!(!bus_mapped(s, area.gpa - base + other));
        }
        let bar_mappings: Vec<_> = s
            .bar_mappings
            .iter()
            .filter(|m| base <= m.gpa && m.gpa < base + size)
            .collect();
        assert_eq!(bar_mappings.len(), mappings);
        for mapping in bar_mappings {
            assert!(kvm_mapped(s, mapping.gpa));
            assert!(!kvm_mapped(s, mapping.gpa - base + other));
        }
    }

    /// Dropping BARs must give back exactly the ranges they hold, leaving the allocator empty.
    fn assert_bars_dropped_cleanly(s: RelocationSetup) {
        drop(s.bars);
        let resource_allocator = s.vm.resource_allocator();
        let empty = ResourceAllocator::new();
        assert_eq!(resource_allocator.mmio32_memory, empty.mmio32_memory);
        assert_eq!(resource_allocator.mmio64_memory, empty.mmio64_memory);
    }

    #[test]
    fn test_vfio_maybe_relocate_bar() {
        let page = usize_to_u64(host_page_size());
        let mut s = relocation_setup();
        for (bar_idx, mappings) in [(0, 2), (2, 0), (3, 0)] {
            let old_base = s.bars.vmm_bars.get_bar_addr(bar_idx);
            // Unchanged BAR is not relocated
            relocate(&mut s, bar_idx, old_base);
            assert_bar_at(&s, bar_idx, old_base, old_base + 16 * page, mappings);

            relocate(&mut s, bar_idx, old_base + 16 * page);
            assert_bar_at(&s, bar_idx, old_base + 16 * page, old_base, mappings);
        }

        // BAR smaller than the host page can be placed at address which is not host page aligned
        let old_base = s.bars.vmm_bars.get_bar_addr(3);
        relocate(&mut s, 3, old_base + page / 16);
        assert_bar_at(&s, 3, old_base + page / 16, old_base, 0);

        // 64bit BAR can be placed in the 32bit MMIO window
        let old_base = s.bars.vmm_bars.get_bar_addr(0);
        let new_base =
            crate::arch::MEM_32BIT_DEVICES_START + crate::arch::MEM_32BIT_DEVICES_SIZE - 4 * page;
        relocate(&mut s, 0, new_base);
        assert_bar_at(&s, 0, new_base, old_base, 2);

        assert_bars_dropped_cleanly(s);
    }

    #[test]
    fn test_vfio_maybe_relocate_bar_refused() {
        let page = usize_to_u64(host_page_size());
        let mut s = relocation_setup();

        // Range taken by someone else and range outside of the 64bit MMIO window
        let old_base = s.bars.vmm_bars.get_bar_addr(0);
        let taken =
            s.vm.resource_allocator()
                .mmio64_memory
                .allocate(
                    4 * page,
                    4 * page,
                    AllocPolicy::ExactMatch(old_base + 16 * page),
                )
                .unwrap();
        for base in [taken.start(), 0] {
            relocate(&mut s, 0, base);
            assert_bar_at(&s, 0, old_base, base, 2);
        }
        s.vm.resource_allocator()
            .mmio64_memory
            .free(&taken)
            .unwrap();

        assert_bars_dropped_cleanly(s);
    }

    #[test]
    fn test_vfio_maybe_relocate_bar_rollback() {
        let page = usize_to_u64(host_page_size());
        let mut s = relocation_setup();
        let old_base = s.bars.vmm_bars.get_bar_addr(0);
        let new_base = old_base + 16 * page;

        // Moving the second mapping fails after the first one was moved
        s.vm.fail_next_set_user_memory_region(2);
        relocate(&mut s, 0, new_base);
        assert_bar_at(&s, 0, old_base, new_base, 2);

        // Moving the emulated area fails after all mappings were moved, because the new range is
        // taken on the mmio bus by a device unknown to the allocator
        let bus_device = Arc::new(Mutex::new(DummyBusDevice));
        s.vm.common
            .mmio_bus
            .insert(bus_device, new_base + page, page)
            .unwrap();
        relocate(&mut s, 0, new_base);
        s.vm.common.mmio_bus.remove(new_base + page, page).unwrap();
        assert_bar_at(&s, 0, old_base, new_base, 2);

        assert_bars_dropped_cleanly(s);
    }
}
