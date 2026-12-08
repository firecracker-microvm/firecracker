// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};

use event_manager::{MutEventSubscriber, SubscriberOps};
use serde::{Deserialize, Serialize};

use super::persist::{DeviceStates, MmdsState, VirtioDeviceState};
use crate::EventManager;
use crate::device_manager::DevicePersistError;
use crate::devices::pci::PciSegment;
use crate::devices::pci::bar_placement::{pci_root_windows, place_grouped_vfio_bars};
use crate::devices::pci::root_port::{PciRootPortRestoreError, PciRootPortState};
use crate::devices::pci::static_topology::StaticTopology;
use crate::devices::virtio::balloon::Balloon;
use crate::devices::virtio::balloon::persist::BalloonConstructorArgs;
use crate::devices::virtio::block::device::Block;
use crate::devices::virtio::block::persist::BlockConstructorArgs;
use crate::devices::virtio::device::{VirtioDevice, VirtioDeviceId, VirtioDeviceType};
use crate::devices::virtio::mem::VirtioMem;
use crate::devices::virtio::mem::persist::VirtioMemConstructorArgs;
use crate::devices::virtio::net::Net;
use crate::devices::virtio::net::persist::NetConstructorArgs;
use crate::devices::virtio::pmem::device::Pmem;
use crate::devices::virtio::rng::Entropy;
use crate::devices::virtio::rng::persist::EntropyConstructorArgs;
use crate::devices::virtio::transport::pci::device::{
    BarPlacement, CAPABILITY_BAR_SIZE, VirtioPciDevice, VirtioPciDeviceError, VirtioPciDeviceState,
};
use crate::devices::virtio::vsock::persist::{
    VsockConstructorArgs, VsockState, VsockUdsConstructorArgs,
};
use crate::devices::virtio::vsock::{Vsock, VsockUnixBackend};
use crate::logger::{debug, info, warn};
use crate::pci::PciSBDF;
use crate::pci::bus::PciBusError;
use crate::resources::VmResources;
use crate::seccomp::BpfProgram;
use crate::snapshot::Persist;
use crate::vfio::{BarWindow, PreparedVfioDevice, StaticBarReservations};
use crate::vfio::{
    VfioContainer, VfioDevice, VfioError, vfio_create_kvm_vfio_device_and_vfio_container,
    vfio_dma_map_guest_memory,
};
use crate::vmm_config::device_passthrough::DevicePassthroughConfig;
use crate::vmm_config::machine_config::MAX_PCIE_HOTPLUG_PORTS;
use crate::vmm_config::memory_hotplug::MemoryHotplugConfig;
use crate::vstate::bus::BusError;
use crate::vstate::interrupts::InterruptError;
use crate::vstate::memory::GuestMemoryMmap;
use crate::vstate::vm::KvmVm;

/// Where on the PCI topology a virtio device should be placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PciPlacement {
    /// Directly on the root/primary bus.
    PrimaryBus,
    /// In the slot of a free PCIe root port.
    SecondaryBus,
}

pub struct PciDevices {
    /// Shared ECAM transport and bus registry for the configured PCI roots.
    pub pci_segment: PciSegment,
    /// All VirtIO PCI devices of the system
    pub virtio_devices: HashMap<VirtioDeviceId, Arc<Mutex<VirtioPciDevice>>>,

    // All VFIO PCI devices
    pub vfio_devices: Vec<Arc<Mutex<VfioDevice>>>,
    // Rust drops items in declaration order, so make sure the `container` is dropped after all vfio
    // devices
    vfio_container: Option<Arc<VfioContainer>>,
    pub(crate) topology: Option<Box<StaticTopology>>,
    topology_ranges: Vec<(Vec<u8>, u64, u64, bool)>,
    numa_nodes: usize,
}

impl Drop for PciDevices {
    fn drop(&mut self) {
        if !self.vfio_devices.iter().any(|d| {
            d.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .config
                .peer_dma
        }) {
            return;
        }
        // Stop every DMA initiator before removing any shared peer BAR mapping.
        for device in &self.vfio_devices {
            device
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .quiesce_peer_dma();
        }
        for device in &self.vfio_devices {
            device
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clear_peer_mappings();
        }
    }
}

impl std::fmt::Debug for PciDevices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PciDevices")
            .field("pci_segment", &self.pci_segment)
            .field("virtio_devices", &self.virtio_devices)
            .field("vfio_devices", &self.vfio_devices)
            .finish()
    }
}

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum PciManagerError {
    /// Invalid explicit PCI topology: {0}
    Topology(String),
    /// Resource allocation error: {0}
    ResourceAllocation(#[from] vm_allocator::Error),
    /// Device {0} sets dmb_size_mib, which this transport does not support
    DmbNotSupported(String),
    /// Bus error: {0}
    Bus(#[from] BusError),
    /// PCI bus error: {0}
    PciBus(#[from] PciBusError),
    /// MSI error: {0}
    Msi(#[from] InterruptError),
    /// VirtIO PCI device error: {0}
    VirtioPciDevice(#[from] VirtioPciDeviceError),
    /// KVM error: {0}
    Kvm(#[from] vmm_sys_util::errno::Error),
    /// Could not restore a PCIe root port: {0}
    RootPort(#[from] PciRootPortRestoreError),
    /// Could not create the hot-unplug completion channel: {0}
    HotplugCompletion(std::io::Error),
    /// No PCIe root port is free. Every configured root port already has a
    /// device in it; raise `pcie_hotplug_ports` in the machine configuration to
    /// allow more hot-plugged devices.
    NoFreeRootPort,
    /// The snapshot has {0} PCIe root ports, but at most
    /// {MAX_PCIE_HOTPLUG_PORTS:} are supported.
    TooManyRootPorts(usize),
    /// The snapshot's PCIe root port at index {0} is inconsistent: it is at
    /// {1} and starts bus {2}.
    InconsistentRootPort(usize, PciSBDF, u8),
    /// VFIO error: {0}
    Vfio(#[from] VfioError),
    /// Trying to add a device with duplicate id: {0}
    DeviceIdDuplicate(String),
    /// Trying to add a device with duplicate SBDF: {0}
    DeviceSBDFDuplicate(PciSBDF),
    /// Device with id: {0} not found
    DeviceNotFound(String),
    /// Device '{0}' is not removable because it's not plugged to a PCIe root port
    DeviceNotRemovable(String),
}

impl PciDevices {
    pub fn new(vm: &Arc<KvmVm>, hotplug_ports: u8) -> Result<Self, PciManagerError> {
        // Currently we don't assign any IRQs to PCI devices. We will be using MSI-X interrupts
        // only.
        let pci_segment = PciSegment::new(0, vm, &[0u8; 32], hotplug_ports)?;

        Ok(Self {
            pci_segment,
            virtio_devices: HashMap::new(),
            vfio_devices: Vec::new(),
            vfio_container: None,
            topology: None,
            topology_ranges: Vec::new(),
            numa_nodes: vm.common.numa.as_ref().map_or(0, |numa| numa.nodes.len()),
        })
    }

    fn attach_common(
        &mut self,
        vm: &KvmVm,
        device_type: VirtioDeviceType,
        id: String,
        sbdf: PciSBDF,
        virtio_device: Arc<Mutex<VirtioPciDevice>>,
        event_manager: &mut EventManager,
    ) -> Result<(), PciManagerError> {
        let bar_address = {
            let mut device = virtio_device.lock().unwrap();

            device.register_notification_ioevents(vm)?;

            let sub_id = event_manager.add_subscriber(device.virtio_device());
            device.sub_id = Some(sub_id);

            device.bar_address()
        };

        self.virtio_devices
            .insert((device_type, id), virtio_device.clone());

        self.pci_segment
            .pci_buses
            .get(sbdf.bus())
            .ok_or_else(|| PciBusError::InvalidBusNumber(sbdf.bus()))?
            .lock()
            .expect("Poisoned lock")
            .add_device(sbdf.device(), virtio_device.clone())?;

        debug!(
            "Inserting MMIO BAR region: {:#x}:{:#x}",
            bar_address, CAPABILITY_BAR_SIZE
        );
        vm.common
            .mmio_bus
            .insert(virtio_device.clone(), bar_address, CAPABILITY_BAR_SIZE)?;

        Ok(())
    }

    fn next_sbdf(&self, placement: PciPlacement) -> Result<PciSBDF, PciManagerError> {
        match placement {
            PciPlacement::PrimaryBus => Ok(self.pci_segment.next_device_sbdf()?),
            PciPlacement::SecondaryBus => {
                let port = self.pci_segment.next_free_root_port()?;
                let secondary_bus = port.lock().expect("Poisoned lock").secondary_bus();
                Ok(PciSBDF::new(self.pci_segment.id, secondary_bus, 0, 0))
            }
        }
    }

    pub(crate) fn attach_pci_virtio_device(
        &mut self,
        vm: &Arc<KvmVm>,
        id: String,
        device: Arc<Mutex<dyn VirtioDevice>>,
        event_manager: &mut EventManager,
        placement: PciPlacement,
    ) -> Result<(), PciManagerError> {
        if device
            .lock()
            .expect("Poisoned lock")
            .dmb_size_mib()
            .is_some()
        {
            return Err(PciManagerError::DmbNotSupported(id));
        }

        let sbdf = self.next_sbdf(placement)?;
        debug!("Allocating SBDF: {sbdf:?} for device");

        let device_type = device.lock().expect("Poisoned lock").device_type();

        // Allocate one MSI vector per queue, plus one for configuration
        let msix_num =
            u16::try_from(device.lock().expect("Poisoned lock").num_queues() + 1).unwrap();

        let msix_vectors = KvmVm::create_msix_group(vm.clone(), msix_num)?;

        // Create the transport
        let mut virtio_device =
            VirtioPciDevice::new(id.clone(), vm, device, Arc::new(msix_vectors), sbdf);

        // It's likely that the guest has already programmed the root port's
        // window. Try to place the device BAR inside that window if possible.
        let bar_placement = match self.pci_segment.root_port_for_bus(sbdf.bus()) {
            None => BarPlacement::Packed,
            Some(port) => BarPlacement::BehindPort(
                port.lock().expect("Poisoned lock").nonpref_memory_window(),
            ),
        };

        // Don't hold the resource allocator lock across attach_common()
        // below: a device access holds the bus lock and can take the allocator
        // lock, so the reverse order can deadlock.
        virtio_device.allocate_bars(&mut vm.resource_allocator().mmio32_memory, bar_placement)?;

        let virtio_device = Arc::new(Mutex::new(virtio_device));

        self.attach_common(vm, device_type, id, sbdf, virtio_device, event_manager)
    }

    pub(crate) fn pci_segment(&self) -> &PciSegment {
        &self.pci_segment
    }

    /// Attach the configured number of PCIe root ports.
    pub(crate) fn attach_root_ports(&mut self, vm: &Arc<KvmVm>) -> Result<(), PciManagerError> {
        if self.topology.is_some() {
            return Ok(());
        }
        self.pci_segment.attach_root_ports(vm)
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn append_aml_bytes(
        &self,
        dsdt_data: &mut Vec<u8>,
    ) -> Result<(), acpi_tables::aml::AmlError> {
        use acpi_tables::Aml;

        if let Some(plan) = &self.topology {
            let segment = &self.pci_segment;
            for root in &plan.config.roots {
                let mem32 = self.root_windows(root.bus, false);
                let mem64 = self.root_windows(root.bus, true);
                PciSegment::append_configured_root(
                    dsdt_data,
                    segment.mmio_config_address,
                    root,
                    &mem32,
                    &mem64,
                    &segment.pci_irq_slots,
                )?;
            }
            Ok(())
        } else {
            self.pci_segment().append_aml_bytes(dsdt_data)
        }
    }

    pub(crate) fn detach_pci_virtio_device(
        &mut self,
        vm: &KvmVm,
        device_id: VirtioDeviceId,
        event_manager: &mut EventManager,
    ) -> Result<(), PciManagerError> {
        let pci_device_arc = self
            .virtio_devices
            .remove(&device_id)
            .expect("device presence should be checked before detach");

        let sbdf = pci_device_arc.lock().expect("Poisoned lock").sbdf;

        // If the device is behind a root port, notify the guest.
        if let Some(port) = self.pci_segment.root_port_for_bus(sbdf.bus()) {
            port.lock().expect("Poisoned lock").eject();
        }

        // Remove the device from the PCI bus first. A config space access runs
        // with the PCI bus lock held and can relocate the BAR, so afterwards
        // the BAR address of the device can no longer change under us.
        self.pci_segment
            .pci_buses
            .get(sbdf.bus())
            .ok_or_else(|| PciBusError::InvalidBusNumber(sbdf.bus()))?
            .lock()
            .expect("Poisoned lock")
            .remove_device(sbdf.device());

        // Next operations of removing device from mmio_bus and pci_bus need to wait for any other
        // user of the device to finish. This requires us to not hold the lock for the device in
        // case someone will try to access the device while we are in these several lines of code.
        let (bar_addr, sub_id) = {
            let pci_device = pci_device_arc.lock().expect("Poisoned lock");

            pci_device
                .unregister_notification_ioevents(vm)
                .map_err(PciManagerError::Kvm)?;
            (pci_device.bar_address(), pci_device.sub_id)
        };

        vm.common
            .mmio_bus
            .remove(bar_addr, CAPABILITY_BAR_SIZE)
            .map_err(PciManagerError::Bus)?;

        if let Some(sub_id) = sub_id
            && event_manager.remove_subscriber(sub_id).is_err()
        {
            warn!("Failed to remove event subscriber for device {device_id:?}");
        }

        // The device goes away, so the queue pages it wrote since the last snapshot have to be
        // committed now, or the next snapshot misses them.
        let mut pci_device = pci_device_arc.lock().expect("Poisoned lock");
        pci_device
            .virtio_device()
            .lock()
            .expect("Poisoned lock")
            .commit_dirty();

        pci_device.free_bars(&mut vm.resource_allocator().mmio32_memory);

        // Ensure no other references to the device remain, so it is freed when
        // this function returns.
        assert_eq!(Arc::strong_count(&pci_device_arc), 1);

        Ok(())
    }

    /// Ask the guest to release a device.
    pub(crate) fn request_unplug(&self, device_id: &VirtioDeviceId) {
        let bus = self
            .virtio_devices
            .get(device_id)
            .expect("device presence should be checked before unplug")
            .lock()
            .expect("Poisoned lock")
            .sbdf
            .bus();

        if let Some(port) = self.pci_segment.root_port_for_bus(bus) {
            port.lock().expect("Poisoned lock").request_unplug();
        }
    }

    /// Validate every configured root, bridge and endpoint before opening host devices.
    pub(crate) fn configure_static_topology(
        &mut self,
        topology: &crate::vmm_config::pci_topology::PciTopologyConfig,
        configs: &[DevicePassthroughConfig],
    ) -> Result<(), PciManagerError> {
        topology
            .validate_platform()
            .map_err(PciManagerError::Topology)?;
        if !self.pci_segment.root_ports.is_empty() {
            return Err(PciManagerError::Topology(
                "static graph cannot use hotplug ports".into(),
            ));
        }
        let plan = StaticTopology::new(topology, configs, self.numa_nodes)
            .map_err(PciManagerError::Topology)?;
        for address in topology
            .bridges
            .iter()
            .map(|b| b.pci_address)
            .chain(configs.iter().filter_map(|c| c.pci_address))
        {
            if self
                .pci_segment
                .pci_buses
                .get(address.bus)
                .is_some_and(|bus| bus.lock().unwrap().get_device(address.device).is_some())
            {
                return Err(PciManagerError::Topology(
                    "configured PCI address is already occupied".into(),
                ));
            }
        }
        self.topology = Some(Box::new(plan));
        Ok(())
    }

    /// BAR windows belonging to a configured root, including root-zero virtio BARs.
    pub(crate) fn root_windows(&self, root_bus: u8, prefetch: bool) -> Vec<(u64, u64)> {
        let segment = &self.pci_segment;
        let aperture = if prefetch {
            (segment.start_of_mem64_area, segment.end_of_mem64_area)
        } else {
            (segment.start_of_mem32_area, segment.end_of_mem32_area)
        };
        self.topology.as_ref().map_or_else(
            || vec![aperture],
            |plan| pci_root_windows(plan, &self.topology_ranges, root_bus, prefetch, aperture),
        )
    }

    /// Open upstream VFIO devices, allocate BARs within the supplied graph, and install it.
    pub(crate) fn attach_static_vfio_devices(
        &mut self,
        vm: &Arc<KvmVm>,
        configs: &[DevicePassthroughConfig],
    ) -> Result<(), PciManagerError> {
        let plan = self
            .topology
            .as_deref()
            .ok_or_else(|| PciManagerError::Topology("missing PCI graph".into()))?;
        if configs.is_empty() {
            plan.install(&self.pci_segment.pci_buses, &[])?;
            return Ok(());
        }
        if !self.vfio_devices.is_empty() {
            return Err(PciManagerError::Topology(
                "static devices must be attached together".into(),
            ));
        }
        let peer_context = if configs.iter().any(|c| c.peer_dma) {
            Some(crate::vfio::peer_dma::PeerContext::new(vm)?)
        } else {
            None
        };
        let container = if peer_context.is_none() {
            Some(vfio_create_kvm_vfio_device_and_vfio_container(vm.as_ref())?)
        } else {
            None
        };
        let mut prepared = Vec::new();
        for config in configs {
            prepared.push(if let Some(context) = &peer_context {
                PreparedVfioDevice::with_peer(context.clone(), config.clone())?
            } else {
                PreparedVfioDevice::new(container.as_ref().unwrap(), config.clone())?
            });
        }
        if let Some(context) = &peer_context {
            context.map_guest_memory(vm.guest_memory())?;
        } else {
            vfio_dma_map_guest_memory(container.as_ref().unwrap(), vm.guest_memory())?;
        }
        let paths: Vec<_> = configs.iter().map(|c| plan.paths[&c.id].clone()).collect();
        let requirements: Vec<_> = prepared
            .iter()
            .enumerate()
            .flat_map(|(i, d)| d.requirements().into_iter().map(move |r| (i, r)))
            .collect();
        let allocation =
            place_grouped_vfio_bars(&mut vm.resource_allocator(), requirements.clone(), &paths)?;
        let reservations = Arc::new(StaticBarReservations::new(vm.clone(), allocation.windows));
        let placements = allocation.placements;
        let ranges: Vec<_> = placements
            .iter()
            .map(|&(i, slot, addr)| {
                let r = requirements
                    .iter()
                    .find(|(idx, r)| *idx == i && r.slot == slot)
                    .unwrap()
                    .1;
                (
                    paths[i].clone(),
                    addr,
                    r.size,
                    r.window == BarWindow::Mmio64,
                )
            })
            .collect();
        plan.install(&self.pci_segment.pci_buses, &ranges)?;
        self.vfio_container = container;
        for (index, device) in prepared.into_iter().enumerate() {
            let sbdf = plan.address(&paths[index]);
            let layout: Vec<_> = placements
                .iter()
                .filter_map(|&(i, slot, addr)| (i == index).then_some((slot, addr)))
                .collect();
            let device = device.finish(vm, sbdf, &layout, reservations.clone())?;
            let areas = device.emulated_areas.clone();
            let device = Arc::new(Mutex::new(device));
            self.pci_segment
                .pci_buses
                .get(sbdf.bus())
                .ok_or_else(|| PciBusError::InvalidBusNumber(sbdf.bus()))?
                .lock()
                .unwrap()
                .add_device(sbdf.device(), device.clone())?;
            for area in areas {
                vm.common
                    .mmio_bus
                    .insert(device.clone(), area.gpa, area.size)?;
            }
            self.vfio_devices.push(device);
        }
        self.topology_ranges = ranges;
        Ok(())
    }

    /// Attach VFIO device and notify the guest about it
    pub fn hotplug_vfio_device(
        &mut self,
        vm: &Arc<KvmVm>,
        config: DevicePassthroughConfig,
    ) -> Result<(), PciManagerError> {
        if self.topology.is_some() || config.pci_address.is_some() || config.peer_dma {
            return Err(PciManagerError::Topology(
                "static PCI topology does not support hotplug".into(),
            ));
        }
        let sbdf = self.attach_vfio_device(vm, config, PciPlacement::SecondaryBus)?;

        // Notify the guest the device is hot-plugged
        // Hotplugged devices are always behind secondary root_ports.
        let port = self.pci_segment.root_port_for_bus(sbdf.bus()).unwrap();
        port.lock().expect("Poisoned lock").plug();

        Ok(())
    }

    /// Attach VFIO device without notifying the guest
    pub fn attach_vfio_device(
        &mut self,
        vm: &Arc<KvmVm>,
        config: DevicePassthroughConfig,
        placement: PciPlacement,
    ) -> Result<PciSBDF, PciManagerError> {
        for device in self.vfio_devices.iter() {
            let device = device.lock().unwrap();
            if device.config.id == config.id {
                return Err(PciManagerError::DeviceIdDuplicate(config.id));
            }
            if device.config.sbdf == config.sbdf {
                return Err(PciManagerError::DeviceSBDFDuplicate(config.sbdf));
            }
        }

        let pci_device_bdf = self.next_sbdf(placement)?;
        debug!("VFIO: Allocating BDF: {pci_device_bdf:?} for device");

        if self.vfio_container.is_none() {
            self.vfio_container =
                Some(vfio_create_kvm_vfio_device_and_vfio_container(vm.as_ref())?);
        }
        let container = self.vfio_container.as_ref().unwrap();

        let device = VfioDevice::new(container, vm, config, pci_device_bdf)?;
        if self.vfio_devices.is_empty() {
            vfio_dma_map_guest_memory(container, vm.guest_memory())?;
        }

        // Obtain this to avoid needing to lock device mutex below
        let emulated_areas = device.emulated_areas.clone();

        let device = Arc::new(Mutex::new(device));

        // This is for config space
        self.pci_segment
            .pci_buses
            .get(pci_device_bdf.bus())
            .unwrap()
            .lock()
            .unwrap()
            // SAFETY: we should never add 2 devices with same device id
            .add_device(pci_device_bdf.device(), device.clone())
            .unwrap();

        for area in emulated_areas {
            vm.common
                .mmio_bus
                // SAFETY: areas are calculated by us and cannot overlap
                .insert(device.clone(), area.gpa, area.size)
                .unwrap();
        }

        self.vfio_devices.push(device);

        Ok(pci_device_bdf)
    }

    fn find_removable_vfio_device_by_string_id(
        &self,
        id: String,
    ) -> Result<(usize, u8), PciManagerError> {
        for (idx, device) in self.vfio_devices.iter().enumerate() {
            let device = device.lock().expect("Poisoned lock");
            if device.config.id == id {
                let bus = device.sbdf.bus();
                if bus == 0 || self.topology.is_some() {
                    return Err(PciManagerError::DeviceNotRemovable(id));
                }
                return Ok((idx, bus));
            }
        }
        Err(PciManagerError::DeviceNotFound(id))
    }

    /// Find an index of the VFIO device attached to the specified bus
    pub fn find_removable_vfio_device_by_bus(&self, bus: u8) -> Option<usize> {
        self.vfio_devices
            .iter()
            .position(|device| device.lock().expect("Poisoned lock").sbdf.bus() == bus)
    }

    /// Ask the guest to release a VFIO device.
    pub fn request_unplug_vfio(&self, id: String) -> Result<(), PciManagerError> {
        let (_, bus) = self.find_removable_vfio_device_by_string_id(id)?;
        self.pci_segment
            .root_port_for_bus(bus)
            .unwrap()
            .lock()
            .expect("Poisoned lock")
            .request_unplug();
        Ok(())
    }

    /// Delete VFIO device and notify guest about it. Search for a device by id.
    pub fn detach_vfio_device_by_string_id(
        &mut self,
        vm: &KvmVm,
        id: String,
    ) -> Result<(), PciManagerError> {
        let (idx, _) = self.find_removable_vfio_device_by_string_id(id)?;
        self.detach_vfio_device_by_idx(vm, idx);
        Ok(())
    }

    /// Delete VFIO device at specified index
    ///
    /// Panics if `idx` is out of bounds
    pub fn detach_vfio_device_by_idx(&mut self, vm: &KvmVm, idx: usize) {
        let device = self.vfio_devices.remove(idx);
        let sbdf = device.lock().expect("Poisoned lock").sbdf;

        self.pci_segment
            .root_port_for_bus(sbdf.bus())
            .unwrap()
            .lock()
            .expect("Poisoned lock")
            .eject();

        // Remove the device from the PCI bus first, so the guest cannot relocate its BARs anymore
        self.pci_segment
            .pci_buses
            .get(sbdf.bus())
            .unwrap()
            .lock()
            .expect("Poisoned lock")
            .remove_device(sbdf.device());

        let emulated_areas = device.lock().expect("Poisoned lock").emulated_areas.clone();
        for area in emulated_areas {
            // SAFETY: areas were inserted on attach and follow BAR relocations
            vm.common.mmio_bus.remove(area.gpa, area.size).unwrap();
        }

        {
            let locked_device = device.lock().expect("Poisoned lock");
            info!(
                "Completing hot-unplug of passthrough device {}({})",
                locked_device.config.id, locked_device.config.sbdf
            );
        }

        // Ensure no other references to the device remain, so it is freed when this function
        // returns
        assert_eq!(Arc::strong_count(&device), 1);
    }

    fn restore_pci_device<T: 'static + VirtioDevice + MutEventSubscriber + Debug>(
        &mut self,
        vm: &Arc<KvmVm>,
        device: Arc<Mutex<T>>,
        device_id: &str,
        transport_state: &VirtioPciDeviceState,
        event_manager: &mut EventManager,
    ) -> Result<(), PciManagerError> {
        let device_type = device.lock().expect("Poisoned lock").device_type();

        let virtio_device = Arc::new(Mutex::new(VirtioPciDevice::new_from_state(
            device_id.to_string(),
            vm,
            device.clone(),
            transport_state.clone(),
        )?));

        self.attach_common(
            vm,
            device_type,
            device_id.to_string(),
            transport_state.sbdf,
            virtio_device,
            event_manager,
        )?;

        Ok(())
    }

    /// Gets the specified device.
    pub fn get_virtio_device(
        &self,
        device_type: VirtioDeviceType,
        device_id: &str,
    ) -> Option<&Arc<Mutex<VirtioPciDevice>>> {
        self.virtio_devices
            .get(&(device_type, device_id.to_string()))
    }

    /// Return whether the device sits behind a PCIe root port, and is
    /// therefore hot-unpluggable.
    pub(crate) fn is_removable(&self, device_type: VirtioDeviceType, device_id: &str) -> bool {
        self.get_virtio_device(device_type, device_id)
            .is_some_and(|device| device.lock().expect("Poisoned lock").sbdf.bus() != 0)
    }

    pub(crate) fn get_device(
        &self,
        device_type: VirtioDeviceType,
        device_id: &str,
    ) -> Option<Arc<Mutex<dyn VirtioDevice>>> {
        self.get_virtio_device(device_type, device_id)
            .map(|device| device.lock().expect("Poisoned lock").virtio_device())
    }

    pub(crate) fn contains_virtio_device(&self, device_id: &VirtioDeviceId) -> bool {
        self.virtio_devices.contains_key(device_id)
    }

    pub fn for_each_virtio_device(&self, mut f: impl FnMut(VirtioDeviceType, &dyn VirtioDevice)) {
        for ((device_type, _), pci_device) in &self.virtio_devices {
            let device_arc = pci_device.lock().expect("Poisoned lock").virtio_device();
            let device = device_arc.lock().expect("Poisoned lock");
            f(*device_type, &*device);
        }
    }

    pub(crate) fn for_each_virtio_device_mut(
        &self,
        mut f: impl FnMut(VirtioDeviceType, &mut dyn VirtioDevice),
    ) {
        for ((device_type, _), pci_device) in &self.virtio_devices {
            let device_arc = pci_device.lock().expect("Poisoned lock").virtio_device();
            let mut device = device_arc.lock().expect("Poisoned lock");
            f(*device_type, &mut *device);
        }
    }
}

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct PciDevicesState {
    /// Virtio device states.
    pub virtio_devices: DeviceStates<VirtioPciDeviceState>,
    /// PCIe root port states.
    #[serde(default)]
    pub root_ports: Vec<PciRootPortState>,
}

pub struct PciDevicesConstructorArgs<'a> {
    pub vm: &'a Arc<KvmVm>,
    pub mem: &'a GuestMemoryMmap,
    pub vm_resources: &'a mut VmResources,
    pub instance_id: &'a str,
    pub event_manager: &'a mut EventManager,
    pub blk_worker_filter: Option<Arc<BpfProgram>>,
    /// Pmem devices already restored with `DevicesState::restore_pmem_devices`.
    pub pmem_devices: Vec<Pmem>,
}

impl<'a> Debug for PciDevicesConstructorArgs<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PciDevicesConstructorArgs")
            .field("vm", &self.vm)
            .field("mem", &self.mem)
            .field("vm_resources", &self.vm_resources)
            .field("instance_id", &self.instance_id)
            .field("pmem_devices", &self.pmem_devices)
            .finish()
    }
}

impl<'a> Persist<'a> for PciDevices {
    type State = PciDevicesState;
    type ConstructorArgs = PciDevicesConstructorArgs<'a>;
    type Error = DevicePersistError;

    fn save(&self) -> Self::State {
        let mut state = DeviceStates::default();

        for pci_dev in self.virtio_devices.values() {
            let locked_pci_dev = pci_dev.lock().expect("Poisoned lock");
            let virtio_dev = locked_pci_dev.virtio_device();
            // We need to call `prepare_save()` on the device before saving the transport
            // so that, if we modify the transport state while preparing the device, e.g. sending
            // an interrupt to the guest, this is correctly captured in the saved transport state.
            let mut locked_virtio_dev = virtio_dev.lock().expect("Poisoned lock");
            locked_virtio_dev.prepare_save();
            let transport_state = locked_pci_dev.state();

            match locked_virtio_dev.device_type() {
                VirtioDeviceType::Balloon => {
                    let balloon_device = locked_virtio_dev
                        .as_any()
                        .downcast_ref::<Balloon>()
                        .unwrap();

                    let device_state = balloon_device.save();

                    state.balloon_device = Some(VirtioDeviceState {
                        device_id: balloon_device.id().to_string(),
                        device_state,
                        transport_state,
                    });
                }
                VirtioDeviceType::Block => {
                    let block_dev = locked_virtio_dev
                        .as_mut_any()
                        .downcast_mut::<Block>()
                        .unwrap();
                    if block_dev.is_vhost_user() {
                        warn!(
                            "Skipping vhost-user-block device. VhostUserBlock does not support \
                             snapshotting yet"
                        );
                    } else {
                        let device_state = block_dev.save();
                        state.block_devices.push(VirtioDeviceState {
                            device_id: block_dev.id().to_string(),
                            device_state,
                            transport_state,
                        });
                    }
                }
                VirtioDeviceType::Net => {
                    let net_dev = locked_virtio_dev
                        .as_mut_any()
                        .downcast_mut::<Net>()
                        .unwrap();
                    if let (Some(mmds_ns), None) = (net_dev.mmds_ns.as_ref(), state.mmds.as_ref()) {
                        let mmds_guard = mmds_ns.mmds.lock().expect("Poisoned lock");
                        state.mmds = Some(MmdsState {
                            version: mmds_guard.version(),
                            imds_compat: mmds_guard.imds_compat(),
                        });
                    }
                    let device_state = net_dev.save();

                    state.net_devices.push(VirtioDeviceState {
                        device_id: net_dev.id().to_string(),
                        device_state,
                        transport_state,
                    })
                }
                VirtioDeviceType::Vsock => {
                    let vsock_dev = locked_virtio_dev
                        .as_mut_any()
                        // Currently, VsockUnixBackend is the only implementation of VsockBackend.
                        .downcast_mut::<Vsock<VsockUnixBackend>>()
                        .unwrap();

                    // Save state after potential notification to the guest. This
                    // way we save changes to the queue the notification can cause.
                    let vsock_state = VsockState {
                        backend: vsock_dev.backend().save(),
                        frontend: vsock_dev.save(),
                    };

                    state.vsock_device = Some(VirtioDeviceState {
                        device_id: vsock_dev.id().to_string(),
                        device_state: vsock_state,
                        transport_state,
                    });
                }
                VirtioDeviceType::Rng => {
                    let rng_dev = locked_virtio_dev
                        .as_mut_any()
                        .downcast_mut::<Entropy>()
                        .unwrap();
                    let device_state = rng_dev.save();

                    state.entropy_device = Some(VirtioDeviceState {
                        device_id: rng_dev.id().to_string(),
                        device_state,
                        transport_state,
                    })
                }
                VirtioDeviceType::Pmem => {
                    let pmem_dev = locked_virtio_dev
                        .as_mut_any()
                        .downcast_mut::<Pmem>()
                        .unwrap();
                    let device_state = pmem_dev.save();
                    state.pmem_devices.push(VirtioDeviceState {
                        device_id: pmem_dev.config.id.clone(),
                        device_state,
                        transport_state,
                    });
                }
                VirtioDeviceType::Mem => {
                    let mem_dev = locked_virtio_dev
                        .as_mut_any()
                        .downcast_mut::<VirtioMem>()
                        .unwrap();
                    let device_state = mem_dev.save();

                    state.memory_device = Some(VirtioDeviceState {
                        device_id: mem_dev.id().to_string(),
                        device_state,
                        transport_state,
                    })
                }
            }
        }

        let root_ports = self
            .pci_segment
            .root_ports
            .iter()
            .map(|port| port.lock().expect("Poisoned lock").state())
            .collect();

        PciDevicesState {
            virtio_devices: state,
            root_ports,
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        pci_state: &Self::State,
    ) -> Result<Self, Self::Error> {
        let mem = constructor_args.mem;
        let state = &pci_state.virtio_devices;
        let root_ports = pci_state.root_ports.len();
        let hotplug_ports = u8::try_from(root_ports)
            .ok()
            .filter(|ports| *ports <= MAX_PCIE_HOTPLUG_PORTS)
            .ok_or(PciManagerError::TooManyRootPorts(root_ports))?;

        let mut pci_devices = PciDevices::new(constructor_args.vm, hotplug_ports)?;

        // Root ports first: a device that was behind one is restored
        // onto that port's secondary bus, which has to exist by then.
        pci_devices
            .pci_segment
            .restore_root_ports(constructor_args.vm, &pci_state.root_ports)?;

        if let Some(balloon_state) = &state.balloon_device {
            let device = Arc::new(Mutex::new(Balloon::restore(
                BalloonConstructorArgs { mem: mem.clone() },
                &balloon_state.device_state,
            )?));

            constructor_args
                .vm_resources
                .balloon
                .set_device(device.clone());

            pci_devices.restore_pci_device(
                constructor_args.vm,
                device,
                &balloon_state.device_id,
                &balloon_state.transport_state,
                constructor_args.event_manager,
            )?
        }

        for block_state in &state.block_devices {
            let device = Arc::new(Mutex::new(Block::restore(
                BlockConstructorArgs { mem: mem.clone() },
                &block_state.device_state,
            )?));

            device
                .lock()
                .expect("Poisoned lock")
                .spawn_worker(constructor_args.blk_worker_filter.clone())?;

            constructor_args
                .vm_resources
                .block
                .add_virtio_device(device.clone());

            pci_devices.restore_pci_device(
                constructor_args.vm,
                device,
                &block_state.device_id,
                &block_state.transport_state,
                constructor_args.event_manager,
            )?
        }

        // Initialize MMDS if MMDS state is included.
        if let Some(mmds) = &state.mmds {
            constructor_args.vm_resources.set_mmds_basic_config(
                mmds.version,
                mmds.imds_compat,
                constructor_args.instance_id,
            )?;
        } else if state
            .net_devices
            .iter()
            .any(|dev| dev.device_state.mmds_ns.is_some())
        {
            // If there's at least one network device having an mmds_ns, it means
            // that we are restoring from a version that did not persist the `MmdsVersionState`.
            // Init with the default.
            constructor_args.vm_resources.mmds_or_default()?;
        }

        for net_state in &state.net_devices {
            let device = Arc::new(Mutex::new(Net::restore(
                NetConstructorArgs {
                    mem: mem.clone(),
                    mmds: constructor_args
                        .vm_resources
                        .mmds
                        .as_ref()
                        // Clone the Arc reference.
                        .cloned(),
                },
                &net_state.device_state,
            )?));

            constructor_args
                .vm_resources
                .net_builder
                .add_device(device.clone());

            pci_devices.restore_pci_device(
                constructor_args.vm,
                device,
                &net_state.device_id,
                &net_state.transport_state,
                constructor_args.event_manager,
            )?
        }

        if let Some(vsock_state) = &state.vsock_device {
            let ctor_args = VsockUdsConstructorArgs {
                cid: vsock_state.device_state.frontend.cid,
            };
            let backend = VsockUnixBackend::restore(ctor_args, &vsock_state.device_state.backend)?;
            let device = Arc::new(Mutex::new(Vsock::restore(
                VsockConstructorArgs {
                    mem: mem.clone(),
                    backend,
                },
                &vsock_state.device_state.frontend,
            )?));

            constructor_args
                .vm_resources
                .vsock
                .set_device(device.clone());

            pci_devices.restore_pci_device(
                constructor_args.vm,
                device,
                &vsock_state.device_id,
                &vsock_state.transport_state,
                constructor_args.event_manager,
            )?
        }

        if let Some(entropy_state) = &state.entropy_device {
            let ctor_args = EntropyConstructorArgs { mem: mem.clone() };

            let device = Arc::new(Mutex::new(Entropy::restore(
                ctor_args,
                &entropy_state.device_state,
            )?));

            constructor_args
                .vm_resources
                .entropy
                .set_device(device.clone());

            pci_devices.restore_pci_device(
                constructor_args.vm,
                device,
                &entropy_state.device_id,
                &entropy_state.transport_state,
                constructor_args.event_manager,
            )?
        }

        // The pmem devices were restored from this state, see `DevicesState::restore_pmem_devices`.
        assert_eq!(
            constructor_args.pmem_devices.len(),
            state.pmem_devices.len()
        );
        for (pmem_state, pmem) in state.pmem_devices.iter().zip(constructor_args.pmem_devices) {
            let device = Arc::new(Mutex::new(pmem));

            constructor_args
                .vm_resources
                .pmem
                .configs
                .push(pmem_state.device_state.config.clone());

            pci_devices.restore_pci_device(
                constructor_args.vm,
                device,
                &pmem_state.device_id,
                &pmem_state.transport_state,
                constructor_args.event_manager,
            )?
        }

        if let Some(memory_device) = &state.memory_device {
            let ctor_args = VirtioMemConstructorArgs::new(Arc::clone(constructor_args.vm));
            let device = VirtioMem::restore(ctor_args, &memory_device.device_state)?;

            constructor_args.vm_resources.memory_hotplug = Some(MemoryHotplugConfig {
                total_size_mib: device.total_size_mib(),
                block_size_mib: device.block_size_mib(),
                slot_size_mib: device.slot_size_mib(),
            });

            let arcd_device = Arc::new(Mutex::new(device));
            pci_devices.restore_pci_device(
                constructor_args.vm,
                arcd_device,
                &memory_device.device_id,
                &memory_device.transport_state,
                constructor_args.event_manager,
            )?
        }

        // After PCI devices are restored, we must set up the GSI routes (one KVM_SET_GSI_ROUTING call for all vectors),
        // and enable all unmasked vectors (one kvm_irqfd call per vector).
        // Ordering: routing must be set before IRQFDs to avoid kernel panics on
        // older AMD/SVM hosts (see kernel commit a80ced6ea514).
        if !pci_devices.virtio_devices.is_empty() || !pci_state.root_ports.is_empty() {
            constructor_args
                .vm
                .set_gsi_routes()
                .map_err(PciManagerError::from)?;

            for pci_device in pci_devices.virtio_devices.values() {
                let dev = pci_device.lock().expect("Poisoned lock");
                dev.enable_unmasked_vectors()
                    .map_err(PciManagerError::from)?;
            }
            pci_devices.pci_segment.enable_rp_unmasked_vectors()?;
        }

        Ok(pci_devices)
    }
}

#[cfg(test)]
mod tests {
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::builder::tests::*;
    use crate::device_manager;
    use crate::device_manager::tests::{make_hotplug_block_cfg, pci_devices};
    use crate::device_manager::{HotplugDeviceConfig, VirtioDevices};
    use crate::devices::virtio::block::CacheType;
    use crate::mmds::data_store::MmdsVersion;
    use crate::pci::PciDevice;
    use crate::pci::pcie_cap::{
        PCI_EXP_SLTCTL, PCI_EXP_SLTCTL_HPIE, PCI_EXP_SLTCTL_PDCE, PCI_EXP_SLTSTA_PDC,
    };
    use crate::resources::VmmConfig;
    use crate::vmm_config::balloon::BalloonDeviceConfig;
    use crate::vmm_config::entropy::EntropyDeviceConfig;
    use crate::vmm_config::memory_hotplug::MemoryHotplugConfig;
    use crate::vmm_config::net::NetworkInterfaceConfig;
    use crate::vmm_config::pmem::PmemConfig;
    use crate::vmm_config::vsock::VsockDeviceConfig;
    use crate::vstate::resources::ResourceAllocator;

    #[test]
    fn test_static_pci_graph_does_not_add_hotplug_ports() {
        use crate::vmm_config::pci_topology::{
            PciAddress, PciBridgeConfig, PciBridgeKind, PciRootConfig, PciTopologyConfig,
        };

        for (base, size) in [
            (crate::arch::MMIO64_MEM_START, crate::arch::MMIO64_MEM_SIZE),
            (16 << 30, 8 << 30),
            (2 << 40, 2 << 40),
        ] {
            let vmm = default_vmm();
            let vm = vmm.vm.as_kvm().unwrap().clone();
            *vm.resource_allocator() = ResourceAllocator::with_mmio64_range(base, size).unwrap();
            let mut pci = PciDevices::new(&vm, 0).unwrap();
            let topology = PciTopologyConfig {
                roots: vec![
                    PciRootConfig {
                        segment: 0,
                        bus: 0,
                        last_bus: 2,
                        numa_node: None,
                    },
                    PciRootConfig {
                        segment: if cfg!(target_arch = "aarch64") { 1 } else { 0 },
                        bus: 25,
                        last_bus: 25,
                        numa_node: None,
                    },
                ],
                bridges: vec![PciBridgeConfig {
                    pci_address: PciAddress {
                        bus: 0,
                        device: 13,
                        function: 0,
                    },
                    secondary_bus: 2,
                    subordinate_bus: 2,
                    kind: PciBridgeKind::RootPort,
                }],
            };
            pci.configure_static_topology(&topology, &[]).unwrap();
            pci.attach_static_vfio_devices(&vm, &[]).unwrap();
            pci.attach_root_ports(&vm).unwrap();

            assert!(pci.pci_segment.root_ports.is_empty());
            assert_eq!(pci.pci_segment.next_device_sbdf().unwrap().device(), 1);
            let root = pci.pci_segment.pci_buses.root_bus().lock().unwrap();
            let mut bridge = root.get_device(13).unwrap().lock().unwrap();
            assert_eq!(bridge.read_config_register(6), 0x0002_0200);
            assert!(pci.pci_segment.pci_buses.get(25).is_some());
            assert!(pci.pci_segment.pci_buses.get(1).is_none());
            assert_eq!(pci.pci_segment.start_of_mem64_area, base);
            assert_eq!(pci.pci_segment.end_of_mem64_area, base + size - 1);
        }
    }

    #[test]
    fn test_device_manager_persistence() {
        // These need to survive so the restored blocks find them.
        let _block_files;
        let _pmem_files;
        let mut tmp_sock_file = TempFile::new().unwrap();
        tmp_sock_file.remove().unwrap();

        let serialized_data;
        let saved_allocator;
        // Set up a vmm with one of each device, and get the serialized DeviceStates.
        {
            let mut event_manager = EventManager::new().expect("Unable to create EventManager");
            let mut vmm = default_vmm_with_pci();
            let mut cmdline = default_kernel_cmdline();

            // Add a balloon device.
            let balloon_cfg = BalloonDeviceConfig {
                amount_mib: 123,
                deflate_on_oom: false,
                stats_polling_interval_s: 1,
                free_page_hinting: false,
                free_page_reporting: false,
            };
            insert_balloon_device(&mut vmm, &mut cmdline, &mut event_manager, balloon_cfg);
            // Add a block device.
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id,
                true,
                None,
                true,
                CacheType::Unsafe,
            )];
            _block_files =
                insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            // Add a net device.
            let network_interface = NetworkInterfaceConfig {
                iface_id: String::from("netif"),
                host_dev_name: String::from("hostname"),
                guest_mac: None,
                mtu: None,
                rx_rate_limiter: None,
                tx_rate_limiter: None,
                dmb_size_mib: None,
            };
            insert_net_device_with_mmds(
                &mut vmm,
                &mut cmdline,
                &mut event_manager,
                network_interface,
                MmdsVersion::V2,
            );
            // Add a vsock device.
            let vsock_dev_id = "vsock";
            let vsock_config = VsockDeviceConfig {
                vsock_id: Some(vsock_dev_id.to_string()),
                guest_cid: 3,
                uds_path: tmp_sock_file.as_path().to_str().unwrap().to_string(),
                dmb_size_mib: None,
            };
            insert_vsock_device(&mut vmm, &mut cmdline, &mut event_manager, vsock_config);
            // Add an entropy device.
            let entropy_config = EntropyDeviceConfig::default();
            insert_entropy_device(&mut vmm, &mut cmdline, &mut event_manager, entropy_config);
            // Add a pmem device.
            let pmem_id = String::from("pmem");
            let pmem_configs = vec![PmemConfig {
                id: pmem_id,
                path_on_host: "".into(),
                root_device: true,
                read_only: true,
                ..Default::default()
            }];
            _pmem_files =
                insert_pmem_devices(&mut vmm, &mut cmdline, &mut event_manager, pmem_configs);

            let memory_hotplug_config = MemoryHotplugConfig {
                total_size_mib: 1024,
                block_size_mib: 2,
                slot_size_mib: 128,
            };
            insert_virtio_mem_device(
                &mut vmm,
                &mut cmdline,
                &mut event_manager,
                memory_hotplug_config,
            );

            let device_state = vmm.device_manager.save();
            serialized_data = bitcode::serialize(&device_state).unwrap();
            saved_allocator = vmm.vm.as_kvm().unwrap().resource_allocator().save()
        }

        tmp_sock_file.remove().unwrap();

        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        // Keep in mind we are re-creating here an empty DeviceManager. Restoring later on
        // will create a new PciDevices manager different from vmm's virtio devices. We're
        // doing this to avoid restoring the whole Vmm, since what we really need from Vmm is the
        // KvmVm object and calling default_vmm() is the easiest way to create one.
        let vmm = default_vmm();
        // Restore the source allocator's state so the restored devices' GSIs match what their
        // `MsixVectorGroup::Drop` will try to free at end-of-test.
        *vmm.vm.as_kvm().unwrap().resource_allocator() =
            ResourceAllocator::restore((), &saved_allocator).unwrap();

        let device_manager_state: device_manager::DevicesState =
            bitcode::deserialize(&serialized_data).unwrap();
        let device_manager::VirtioDevicesState::Pci(pci_state) = &device_manager_state.virtio_state
        else {
            panic!("expected PCI virtio device state");
        };
        let vm_resources = &mut VmResources::default();
        let kvm_vm = vmm.vm.as_kvm().unwrap().clone();
        let pmem_devices = device_manager_state
            .restore_pmem_devices(&kvm_vm, kvm_vm.guest_memory())
            .unwrap();
        let restore_args = PciDevicesConstructorArgs {
            vm: &kvm_vm,
            mem: kvm_vm.guest_memory(),
            vm_resources,
            instance_id: "microvm-id",
            event_manager: &mut event_manager,
            blk_worker_filter: None,
            pmem_devices,
        };
        let _restored_dev_manager = PciDevices::restore(restore_args, pci_state).unwrap();

        let expected_vm_resources = format!(
            r#"{{
  "balloon": {{
    "amount_mib": 123,
    "deflate_on_oom": false,
    "stats_polling_interval_s": 1,
    "free_page_hinting": false,
    "free_page_reporting": false
  }},
  "drives": [
    {{
      "drive_id": "root",
      "partuuid": null,
      "is_root_device": true,
      "cache_type": "Unsafe",
      "is_read_only": true,
      "discard": false,
      "num_queues": null,
      "path_on_host": "{}",
      "rate_limiter": null,
      "io_engine": "Sync",
      "blk_size": 512,
      "topology": {{
        "physical_block_exp": 0,
        "alignment_offset": 0,
        "min_io_size": 0,
        "opt_io_size": 128
      }},
      "socket": null
    }}
  ],
  "boot-source": {{
    "kernel_image_path": "",
    "initrd_path": null,
    "boot_args": null
  }},
  "cpu-config": null,
  "logger": null,
  "machine-config": {{
    "vcpu_count": 1,
    "mem_size_mib": 128,
    "smt": false,
    "track_dirty_pages": false,
    "huge_pages": "None",
    "pcie_hotplug_ports": 0
  }},
  "metrics": null,
  "mmds-config": {{
    "version": "V2",
    "network_interfaces": [
      "netif"
    ],
    "ipv4_address": "169.254.169.254",
    "imds_compat": false
  }},
  "network-interfaces": [
    {{
      "iface_id": "netif",
      "host_dev_name": "hostname",
      "guest_mac": null,
      "mtu": null,
      "rx_rate_limiter": null,
      "tx_rate_limiter": null
    }}
  ],
  "vsock": {{
    "guest_cid": 3,
    "uds_path": "{}"
  }},
  "entropy": {{
    "rate_limiter": null
  }},
  "pmem": [
    {{
      "id": "pmem",
      "path_on_host": "{}",
      "root_device": true,
      "read_only": true,
      "rate_limiter": null
    }}
  ],
  "memory-hotplug": {{
    "total_size_mib": 1024,
    "block_size_mib": 2,
    "slot_size_mib": 128
  }},
  "device-passthrough": []
}}"#,
            _block_files.last().unwrap().as_path().to_str().unwrap(),
            tmp_sock_file.as_path().to_str().unwrap(),
            _pmem_files.last().unwrap().as_path().to_str().unwrap(),
        );

        assert_eq!(
            vm_resources
                .mmds
                .as_ref()
                .unwrap()
                .lock()
                .unwrap()
                .version(),
            MmdsVersion::V2
        );
        assert_eq!(
            pci_state.virtio_devices.mmds.as_ref().unwrap().version,
            MmdsVersion::V2
        );
        assert_eq!(
            expected_vm_resources,
            serde_json::to_string_pretty(&VmmConfig::from(&*vm_resources)).unwrap()
        );
    }

    #[test]
    fn test_root_port_state_round_trip() {
        let mut event_manager = EventManager::new().unwrap();
        let mut cmdline = default_kernel_cmdline();
        let mut vmm = default_vmm_with_pci_ports(2);

        let _block_files = insert_block_devices(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            vec![CustomBlockConfig::new(
                "root".to_string(),
                true,
                None,
                true,
                CacheType::Unsafe,
            )],
        );
        vmm.device_manager
            .attach_root_ports(vmm.vm.as_kvm().unwrap())
            .unwrap();

        // Arm the port's interrupts the way a guest driver would, then give it
        // a device so the slot registers are not all zero.
        const SLOT_CONTROL: u16 = PCI_EXP_SLTCTL_HPIE | PCI_EXP_SLTCTL_PDCE;
        const SLOT_STATUS: u16 = PCI_EXP_SLTSTA_PDC;

        let segment = &pci_devices(&vmm.device_manager).pci_segment;
        let mut port = segment.root_ports[0].lock().unwrap();
        let slot_reg = (port.state().pcie_cap_offset + PCI_EXP_SLTCTL) / 4;
        port.write_config_register(slot_reg, 0, &SLOT_CONTROL.to_le_bytes());
        port.plug();
        assert_ne!(port.state().slot_status & SLOT_STATUS, 0);
        drop(port);

        let expected = segment
            .root_ports
            .iter()
            .map(|port| port.lock().unwrap().state())
            .collect::<Vec<_>>();
        // Slot 1 went to the block device, so the ports are at 2 and 3.
        assert_eq!(expected[0].sbdf.device(), 2);
        assert_eq!(expected[1].sbdf.device(), 3);

        let serialized_data = bitcode::serialize(&vmm.device_manager.save()).unwrap();
        let saved_allocator = vmm.vm.as_kvm().unwrap().resource_allocator().save();
        drop(vmm);

        let mut restored_vmm = default_vmm();
        *restored_vmm.vm.as_kvm().unwrap().resource_allocator() =
            ResourceAllocator::restore((), &saved_allocator).unwrap();

        let device_manager_state: device_manager::DevicesState =
            bitcode::deserialize(&serialized_data).unwrap();
        let device_manager::VirtioDevicesState::Pci(pci_state) = &device_manager_state.virtio_state
        else {
            panic!("expected PCI virtio device state");
        };

        let kvm_vm = restored_vmm.vm.as_kvm().unwrap().clone();
        let pmem_devices = device_manager_state
            .restore_pmem_devices(&kvm_vm, kvm_vm.guest_memory())
            .unwrap();
        let restored = PciDevices::restore(
            PciDevicesConstructorArgs {
                vm: &kvm_vm,
                mem: kvm_vm.guest_memory(),
                vm_resources: &mut VmResources::default(),
                instance_id: "microvm-id",
                event_manager: &mut event_manager,
                blk_worker_filter: None,
                pmem_devices,
            },
            pci_state,
        )
        .unwrap();

        // The ports come back exactly as they were, so the guest's view of them
        // still holds.
        let actual = restored
            .pci_segment
            .root_ports
            .iter()
            .map(|port| port.lock().unwrap().state())
            .collect::<Vec<_>>();
        assert_eq!(actual.len(), 2);
        assert_eq!(
            bitcode::serialize(&expected).unwrap(),
            bitcode::serialize(&actual).unwrap()
        );
        assert_eq!(actual[0].slot_control, SLOT_CONTROL);
        assert_eq!(actual[0].slot_status & SLOT_STATUS, SLOT_STATUS);
        assert_ne!(actual[0].link_status, 0, "port 0 had a device in it");
        assert_eq!(actual[1].link_status, 0, "port 1 was empty");

        // And a hot-plug into a restored port still works, which is what the
        // MSI-X restore is for.
        restored_vmm.device_manager.virtio_devices = VirtioDevices::Pci(restored);
        let f = TempFile::new().unwrap();
        let cfg = HotplugDeviceConfig::Block(make_hotplug_block_cfg("hp0", &f, false));
        restored_vmm
            .hotplug_device(cfg, &mut event_manager)
            .unwrap();
    }
}
