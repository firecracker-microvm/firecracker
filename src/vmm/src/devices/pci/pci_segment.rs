// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 - 2021 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//

use std::sync::{Arc, Mutex};

#[cfg(target_arch = "x86_64")]
use acpi_tables::{Aml, aml};
use vm_allocator::AllocPolicy;

use crate::arch::PCI_MMCONFIG_START;
use crate::device_manager::pci_mngr::PciManagerError;
use crate::devices::pci::root_port::{
    HotplugCompletion, PciRootPort, PciRootPortState, ROOT_PORT_MSIX_BAR, ROOT_PORT_MSIX_BAR_SIZE,
};
use crate::logger::info;
use crate::pci::PciSBDF;
#[cfg(target_arch = "x86_64")]
use crate::pci::bus::{PCI_CONFIG_IO_PORT, PCI_CONFIG_IO_PORT_SIZE, PciConfigIo};
use crate::pci::bus::{
    PCI_MMIO_CONFIG_SIZE_PER_SEGMENT, PciBusError, PciBuses, PciConfigMmio, PciHostBridge,
};
use crate::vstate::vm::KvmVm;

pub struct PciSegment {
    pub(crate) id: u16,
    pub(crate) pci_buses: Arc<PciBuses>,
    // The MMIO bus only holds a weak reference to the device, so we need to keep
    // the strong reference here alive for as long as the segment exists.
    pub(crate) _pci_config_mmio: Arc<Mutex<PciConfigMmio>>,
    pub(crate) mmio_config_address: u64,
    pub(crate) proximity_domain: u32,

    #[cfg(target_arch = "x86_64")]
    pub(crate) pci_config_io: Option<Arc<Mutex<PciConfigIo>>>,

    // List of allocated IRQs for each PCI slot.
    pub(crate) pci_irq_slots: [u8; 32],

    // Device memory covered by this segment
    pub(crate) start_of_mem32_area: u64,
    pub(crate) end_of_mem32_area: u64,

    pub(crate) start_of_mem64_area: u64,
    pub(crate) end_of_mem64_area: u64,

    // Hot-plug capable root ports on the primary bus.
    // Root port `i` starts secondary bus `i + 1`.
    pub(crate) root_ports: Vec<Arc<Mutex<PciRootPort>>>,
    /// Channel by which the root ports report acknowledged device removals
    pub(crate) hotplug_completion: Arc<HotplugCompletion>,
}

impl std::fmt::Debug for PciSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PciSegment")
            .field("id", &self.id)
            .field("mmio_config_address", &self.mmio_config_address)
            .field("proximity_domain", &self.proximity_domain)
            .field("pci_irq_slots", &self.pci_irq_slots)
            .field("start_of_mem32_area", &self.start_of_mem32_area)
            .field("end_of_mem32_area", &self.end_of_mem32_area)
            .field("start_of_mem64_area", &self.start_of_mem64_area)
            .field("end_of_mem64_area", &self.end_of_mem64_area)
            .field("root_ports", &self.root_ports.len())
            .finish()
    }
}

impl PciSegment {
    /// Materialize a configured segment-zero root and its optional proximity domain.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn append_configured_root(
        v: &mut Vec<u8>,
        mmio_config_address: u64,
        root: &crate::vmm_config::pci_topology::PciRootConfig,
        mem32: &[(u64, u64)],
        mem64: &[(u64, u64)],
        irq_slots: &[u8; 32],
    ) -> Result<(), aml::AmlError> {
        let (first, last, domain) = (root.bus, root.last_bus, root.numa_node);
        let bus = aml::AddressSpace::new_bus_number(first as u16, last as u16)?;
        let windows: Vec<_> = mem32
            .iter()
            .map(|&(a, b)| {
                aml::AddressSpace::new_memory(aml::AddressSpaceCacheable::NotCacheable, true, a, b)
            })
            .chain(mem64.iter().map(|&(a, b)| {
                aml::AddressSpace::new_memory(aml::AddressSpaceCacheable::PreFetchable, true, a, b)
            }))
            .collect::<Result<_, _>>()?;
        let ecam = aml::Memory32Fixed::new(
            true,
            u32::try_from(mmio_config_address).unwrap(),
            u32::try_from(PCI_MMIO_CONFIG_SIZE_PER_SEGMENT).unwrap(),
        );
        let mut resources: Vec<&dyn Aml> = vec![&bus];
        if first == 0 {
            resources.push(&ecam);
        }
        for window in &windows {
            resources.push(window);
        }
        let hid = aml::Name::new("_HID".try_into()?, &aml::EisaName::new("PNP0A08")?)?;
        let cid = aml::Name::new("_CID".try_into()?, &aml::EisaName::new("PNP0A03")?)?;
        let seg = aml::Name::new("_SEG".try_into()?, &0u16)?;
        let bbn = aml::Name::new("_BBN".try_into()?, &first)?;
        let uid = aml::Name::new("_UID".try_into()?, &first)?;
        let cca = aml::Name::new("_CCA".try_into()?, &aml::ONE)?;
        let crs = aml::Name::new("_CRS".try_into()?, &aml::ResourceTemplate::new(resources))?;
        let pxm = domain
            .map(|d| aml::Name::new("_PXM".try_into().unwrap(), &d))
            .transpose()?;
        let irq_pairs: Vec<_> = irq_slots
            .iter()
            .enumerate()
            .map(|(slot, irq)| {
                (
                    (u32::try_from(slot).unwrap() << 16) | 0xffff,
                    u32::from(*irq),
                )
            })
            .collect();
        let packages: Vec<_> = irq_pairs
            .iter()
            .map(|(address, irq)| aml::Package::new(vec![address, &0u8, &0u8, irq]))
            .collect();
        let prt = aml::Name::new(
            "_PRT".try_into()?,
            &aml::Package::new(packages.iter().map(|p| p as &dyn Aml).collect()),
        )?;
        let mut entries: Vec<&dyn Aml> =
            vec![&hid, &cid, &seg, &bbn, &uid, &cca, &crs, &PciOscMethod {}];
        if first == 0 {
            entries.push(&prt);
        }
        if let Some(pxm) = &pxm {
            entries.push(pxm);
        }
        aml::Device::new(format!("_SB_.PC{first:02X}").as_str().try_into()?, entries)
            .append_aml_bytes(v)
    }

    fn build(
        id: u16,
        vm: &Arc<KvmVm>,
        pci_irq_slots: &[u8; 32],
        num_root_ports: u8,
    ) -> Result<PciSegment, PciManagerError> {
        let pci_buses = Arc::new(PciBuses::new(num_root_ports));
        pci_buses
            .root_bus()
            .lock()
            .expect("Poisoned lock")
            .add_device(0, Arc::new(Mutex::new(PciHostBridge::new(None))))
            .expect("Slot 0 of the root bus is free");

        let pci_config_mmio = Arc::new(Mutex::new(PciConfigMmio::new(pci_buses.clone())));
        let mmio_config_address = PCI_MMCONFIG_START + PCI_MMIO_CONFIG_SIZE_PER_SEGMENT * id as u64;

        vm.common.mmio_bus.insert(
            pci_config_mmio.clone(),
            mmio_config_address,
            PCI_MMIO_CONFIG_SIZE_PER_SEGMENT,
        )?;

        let resource_allocator = vm.resource_allocator();

        let start_of_mem32_area = resource_allocator.mmio32_memory.base();
        let end_of_mem32_area = resource_allocator.mmio32_memory.end();

        let start_of_mem64_area = resource_allocator.mmio64_memory.base();
        let end_of_mem64_area = resource_allocator.mmio64_memory.end();

        let segment = PciSegment {
            id,
            pci_buses,
            _pci_config_mmio: pci_config_mmio,
            mmio_config_address,
            proximity_domain: 0,
            #[cfg(target_arch = "x86_64")]
            pci_config_io: None,
            start_of_mem32_area,
            end_of_mem32_area,
            start_of_mem64_area,
            end_of_mem64_area,
            pci_irq_slots: *pci_irq_slots,
            root_ports: Vec::new(),
            hotplug_completion: Arc::new(
                HotplugCompletion::new().map_err(PciManagerError::HotplugCompletion)?,
            ),
        };

        Ok(segment)
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn new(
        id: u16,
        vm: &Arc<KvmVm>,
        pci_irq_slots: &[u8; 32],
        num_root_ports: u8,
    ) -> Result<PciSegment, PciManagerError> {
        let mut segment = Self::build(id, vm, pci_irq_slots, num_root_ports)?;
        let pci_config_io = Arc::new(Mutex::new(PciConfigIo::new(segment.pci_buses.clone())));

        vm.pio_bus.insert(
            pci_config_io.clone(),
            PCI_CONFIG_IO_PORT,
            PCI_CONFIG_IO_PORT_SIZE,
        )?;

        segment.pci_config_io = Some(pci_config_io);

        info!(
            "pci: adding PCI segment: id={:#x}, PCI MMIO config address: {:#x}, mem32 area: \
             [{:#x}-{:#x}], mem64 area: [{:#x}-{:#x}] IO area: [{PCI_CONFIG_IO_PORT:#x}-{:#x}]",
            segment.id,
            segment.mmio_config_address,
            segment.start_of_mem32_area,
            segment.end_of_mem32_area,
            segment.start_of_mem64_area,
            segment.end_of_mem64_area,
            PCI_CONFIG_IO_PORT + PCI_CONFIG_IO_PORT_SIZE - 1
        );

        Ok(segment)
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn new(
        id: u16,
        vm: &Arc<KvmVm>,
        pci_irq_slots: &[u8; 32],
        num_root_ports: u8,
    ) -> Result<PciSegment, PciManagerError> {
        let segment = Self::build(id, vm, pci_irq_slots, num_root_ports)?;
        info!(
            "pci: adding PCI segment: id={:#x}, PCI MMIO config address: {:#x}, mem32 area: \
             [{:#x}-{:#x}], mem64 area: [{:#x}-{:#x}]",
            segment.id,
            segment.mmio_config_address,
            segment.start_of_mem32_area,
            segment.end_of_mem32_area,
            segment.start_of_mem64_area,
            segment.end_of_mem64_area,
        );

        Ok(segment)
    }

    /// Number of the highest bus that exists in this segment.
    pub(crate) fn last_bus_number(&self) -> u8 {
        self.pci_buses.num_buses() - 1
    }

    /// Attach hot-plug capable root ports to the primary bus.
    pub(crate) fn attach_root_ports(&mut self, vm: &Arc<KvmVm>) -> Result<(), PciManagerError> {
        for secondary_bus in 1..self.pci_buses.num_buses() {
            let sbdf = self.next_device_sbdf()?;

            let msix_vectors = Arc::new(KvmVm::create_msix_group(vm.clone(), 1)?);

            let msix_bar_addr = vm
                .resource_allocator()
                .mmio32_memory
                .allocate(
                    ROOT_PORT_MSIX_BAR_SIZE,
                    ROOT_PORT_MSIX_BAR_SIZE,
                    AllocPolicy::FirstMatch,
                )?
                .start();

            let root_port = Arc::new(Mutex::new(PciRootPort::new(
                sbdf,
                secondary_bus,
                msix_vectors,
                msix_bar_addr,
                self.hotplug_completion.clone(),
            )));

            self.attach_root_port(vm, sbdf, root_port, msix_bar_addr)?;
        }

        Ok(())
    }

    /// Re-create the root ports of a snapshot.
    pub(crate) fn restore_root_ports(
        &mut self,
        vm: &Arc<KvmVm>,
        states: &[PciRootPortState],
    ) -> Result<(), PciManagerError> {
        for (idx, state) in states.iter().enumerate() {
            if state.sbdf.bus() != 0 || usize::from(state.secondary_bus) != idx + 1 {
                return Err(PciManagerError::InconsistentRootPort(
                    idx,
                    state.sbdf,
                    state.secondary_bus,
                ));
            }

            let root_port = Arc::new(Mutex::new(PciRootPort::from_state(
                state,
                vm.clone(),
                self.hotplug_completion.clone(),
            )?));

            let msix_bar_addr = state.bars.get_bar_addr(ROOT_PORT_MSIX_BAR);
            self.attach_root_port(vm, state.sbdf, root_port, msix_bar_addr)?;
        }

        Ok(())
    }

    /// Put a root port on the root bus and map its MSI-X BAR.
    fn attach_root_port(
        &mut self,
        vm: &Arc<KvmVm>,
        sbdf: PciSBDF,
        root_port: Arc<Mutex<PciRootPort>>,
        msix_bar_addr: u64,
    ) -> Result<(), PciManagerError> {
        let secondary_bus = root_port.lock().expect("Poisoned lock").secondary_bus();

        self.pci_buses
            .root_bus()
            .lock()
            .expect("Poisoned lock")
            .add_device(sbdf.device(), root_port.clone())?;

        vm.common
            .mmio_bus
            .insert(root_port.clone(), msix_bar_addr, ROOT_PORT_MSIX_BAR_SIZE)?;

        info!(
            "pci: added PCIe root port: {sbdf}, secondary bus {secondary_bus}, MSI-X BAR \
             {msix_bar_addr:#x}"
        );

        self.root_ports.push(root_port);
        Ok(())
    }

    /// Enable the root ports' MSI-X vectors after a restore. Must run after the
    /// GSI routes have been set up.
    pub(crate) fn enable_rp_unmasked_vectors(&self) -> Result<(), PciManagerError> {
        for port in &self.root_ports {
            port.lock()
                .expect("Poisoned lock")
                .enable_unmasked_vectors()?;
        }
        Ok(())
    }

    /// Find a root port whose slot is empty.
    pub(crate) fn next_free_root_port(&self) -> Result<&Mutex<PciRootPort>, PciManagerError> {
        for port in &self.root_ports {
            let secondary_bus = port.lock().expect("Poisoned lock").secondary_bus();
            let bus = self
                .pci_buses
                .get(secondary_bus)
                .expect("A root port references a bus that doesn't exist");
            if bus.lock().expect("Poisoned lock").get_device(0).is_none() {
                return Ok(port);
            }
        }

        Err(PciManagerError::NoFreeRootPort)
    }

    /// Return the root port that starts the given bus, if any.
    pub(crate) fn root_port_for_bus(&self, bus: u8) -> Option<&Mutex<PciRootPort>> {
        let index = usize::from(bus.checked_sub(1)?);
        self.root_ports.get(index).map(|port| port.as_ref())
    }

    pub(crate) fn next_device_sbdf(&self) -> Result<PciSBDF, PciBusError> {
        Ok(PciSBDF::new(
            self.id,
            0,
            self.pci_buses.root_bus().lock().unwrap().next_device_id()?,
            0,
        ))
    }
}

#[cfg(target_arch = "x86_64")]
struct PciOscMethod {}

#[cfg(target_arch = "x86_64")]
impl Aml for PciOscMethod {
    fn append_aml_bytes(&self, v: &mut Vec<u8>) -> Result<(), aml::AmlError> {
        // _OSC (Operating System Capabilities), such as PCIeHotplug.
        //
        // Grant whatever the OS asks for by returning the capabilities buffer
        // (Arg3) unchanged, so the control field it gets back is the one it
        // requested. Granting control of features Firecracker does not
        // implement is harmless: the OS only drives a feature if it also finds
        // the corresponding PCI capability.
        aml::Method::new(
            "_OSC".try_into()?,
            4,
            false,
            vec![&aml::Return::new(&aml::Arg(3))],
        )
        .append_aml_bytes(v)
    }
}

#[cfg(target_arch = "x86_64")]
impl Aml for PciSegment {
    fn append_aml_bytes(&self, v: &mut Vec<u8>) -> Result<(), aml::AmlError> {
        let mut pci_dsdt_inner_data: Vec<&dyn Aml> = Vec::new();
        let hid = aml::Name::new("_HID".try_into()?, &aml::EisaName::new("PNP0A08")?)?;
        pci_dsdt_inner_data.push(&hid);
        let cid = aml::Name::new("_CID".try_into()?, &aml::EisaName::new("PNP0A03")?)?;
        pci_dsdt_inner_data.push(&cid);
        let adr = aml::Name::new("_ADR".try_into()?, &aml::ZERO)?;
        pci_dsdt_inner_data.push(&adr);
        let seg = aml::Name::new("_SEG".try_into()?, &self.id)?;
        pci_dsdt_inner_data.push(&seg);
        let uid = aml::Name::new("_UID".try_into()?, &aml::ZERO)?;
        pci_dsdt_inner_data.push(&uid);
        let cca = aml::Name::new("_CCA".try_into()?, &aml::ONE)?;
        pci_dsdt_inner_data.push(&cca);
        let supp = aml::Name::new("SUPP".try_into()?, &aml::ZERO)?;
        pci_dsdt_inner_data.push(&supp);

        let proximity_domain = self.proximity_domain;
        let pxm_return = aml::Return::new(&proximity_domain);
        let pxm = aml::Method::new("_PXM".try_into()?, 0, false, vec![&pxm_return]);
        pci_dsdt_inner_data.push(&pxm);

        let pci_osc = PciOscMethod {};
        pci_dsdt_inner_data.push(&pci_osc);

        let last_bus = u16::from(self.last_bus_number());

        #[allow(clippy::if_same_then_else)]
        let crs = if self.id == 0 {
            aml::Name::new(
                "_CRS".try_into()?,
                &aml::ResourceTemplate::new(vec![
                    &aml::AddressSpace::new_bus_number(0x0u16, last_bus)?,
                    &aml::Io::new(0xcf8, 0xcf8, 1, 0x8),
                    &aml::Memory32Fixed::new(
                        true,
                        self.mmio_config_address.try_into().unwrap(),
                        PCI_MMIO_CONFIG_SIZE_PER_SEGMENT.try_into().unwrap(),
                    ),
                    &aml::AddressSpace::new_memory(
                        aml::AddressSpaceCacheable::NotCacheable,
                        true,
                        self.start_of_mem32_area,
                        self.end_of_mem32_area,
                    )?,
                    &aml::AddressSpace::new_memory(
                        aml::AddressSpaceCacheable::PreFetchable,
                        true,
                        self.start_of_mem64_area,
                        self.end_of_mem64_area,
                    )?,
                    &aml::AddressSpace::new_io(0u16, 0x0cf7u16)?,
                    &aml::AddressSpace::new_io(0x0d00u16, 0xffffu16)?,
                ]),
            )?
        } else {
            aml::Name::new(
                "_CRS".try_into()?,
                &aml::ResourceTemplate::new(vec![
                    &aml::AddressSpace::new_bus_number(0x0u16, last_bus)?,
                    &aml::Memory32Fixed::new(
                        true,
                        self.mmio_config_address.try_into().unwrap(),
                        PCI_MMIO_CONFIG_SIZE_PER_SEGMENT.try_into().unwrap(),
                    ),
                    &aml::AddressSpace::new_memory(
                        aml::AddressSpaceCacheable::NotCacheable,
                        true,
                        self.start_of_mem32_area,
                        self.end_of_mem32_area,
                    )?,
                    &aml::AddressSpace::new_memory(
                        aml::AddressSpaceCacheable::PreFetchable,
                        true,
                        self.start_of_mem64_area,
                        self.end_of_mem64_area,
                    )?,
                ]),
            )?
        };
        pci_dsdt_inner_data.push(&crs);

        // Build PCI routing table, listing IRQs assigned to PCI devices.
        let prt_package_list: Vec<(u32, u32)> = self
            .pci_irq_slots
            .iter()
            .enumerate()
            .map(|(i, irq)| {
                (
                    ((((u32::try_from(i).unwrap()) & 0x1fu32) << 16) | 0xffffu32),
                    *irq as u32,
                )
            })
            .collect();
        let prt_package_list: Vec<aml::Package> = prt_package_list
            .iter()
            .map(|(bdf, irq)| aml::Package::new(vec![bdf, &0u8, &0u8, irq]))
            .collect();
        let prt_package_list: Vec<&dyn Aml> = prt_package_list
            .iter()
            .map(|item| item as &dyn Aml)
            .collect();
        let prt = aml::Name::new("_PRT".try_into()?, &aml::Package::new(prt_package_list))?;
        pci_dsdt_inner_data.push(&prt);

        aml::Device::new(
            format!("_SB_.PC{:02X}", self.id).as_str().try_into()?,
            pci_dsdt_inner_data,
        )
        .append_aml_bytes(v)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn numa_root_aml_describes_two_host_bridges() {
        let mut bytes = Vec::new();
        PciSegment::append_configured_root(
            &mut bytes,
            PCI_MMCONFIG_START,
            &crate::vmm_config::pci_topology::PciRootConfig {
                segment: 0,
                bus: 0,
                last_bus: 16,
                numa_node: Some(0),
            },
            &[(0xc0000000, 0xcfffffff)],
            &[(2 << 40, (3 << 40) - 1)],
            &[0; 32],
        )
        .unwrap();
        PciSegment::append_configured_root(
            &mut bytes,
            PCI_MMCONFIG_START,
            &crate::vmm_config::pci_topology::PciRootConfig {
                segment: 0,
                bus: 17,
                last_bus: 39,
                numa_node: Some(1),
            },
            &[(0xd0000000, 0xdfffffff)],
            &[(3 << 40, (4 << 40) - 1)],
            &[0; 32],
        )
        .unwrap();
        assert!(bytes.windows(4).any(|w| w == b"PC00"));
        assert!(bytes.windows(4).any(|w| w == b"PC11"));
        for name in [b"_BBN", b"_PXM", b"_UID", b"_CRS"] {
            assert_eq!(bytes.windows(4).filter(|w| *w == name).count(), 2);
        }
    }
    use crate::arch;
    use crate::builder::tests::default_vmm;
    use crate::pci::configuration::PciConfiguration;
    use crate::pci::{PciClassCode, PciDevice, PciMassStorageSubclass};
    #[cfg(target_arch = "x86_64")]
    use crate::utils::u64_to_usize;

    struct PciDevMock(PciConfiguration);
    impl PciDevice for PciDevMock {
        fn write_config_register(
            &mut self,
            reg_idx: u16,
            offset: u8,
            data: &[u8],
        ) -> Option<Arc<std::sync::Barrier>> {
            self.0.write_config_register(reg_idx, offset, data);
            None
        }
        fn read_config_register(&mut self, reg_idx: u16) -> u32 {
            self.0.read_reg(reg_idx)
        }
    }

    fn mock_dev() -> Arc<Mutex<dyn PciDevice>> {
        Arc::new(Mutex::new(PciDevMock(PciConfiguration::new_type0(
            0x42,
            0x0,
            0x0,
            PciClassCode::MassStorageController,
            PciMassStorageSubclass::SerialScsiController as u8,
            0x13,
            0x12,
        ))))
    }

    #[test]
    fn test_pci_segment_build() {
        let vmm = default_vmm();
        let kvm_vm = vmm.vm.as_kvm().unwrap().clone();
        let pci_irq_slots = &[0u8; 32];
        let pci_segment = PciSegment::new(0, &kvm_vm, pci_irq_slots, 0).unwrap();

        assert_eq!(pci_segment.id, 0);
        assert_eq!(
            pci_segment.start_of_mem32_area,
            arch::MEM_32BIT_DEVICES_START
        );
        assert_eq!(
            pci_segment.end_of_mem32_area,
            arch::MEM_32BIT_DEVICES_START + arch::MEM_32BIT_DEVICES_SIZE - 1
        );
        assert_eq!(
            pci_segment.start_of_mem64_area,
            arch::MEM_64BIT_DEVICES_START
        );
        assert_eq!(
            pci_segment.end_of_mem64_area,
            arch::MEM_64BIT_DEVICES_START + arch::MEM_64BIT_DEVICES_SIZE - 1
        );
        assert_eq!(pci_segment.mmio_config_address, arch::PCI_MMCONFIG_START);
        assert_eq!(pci_segment.proximity_domain, 0);
        assert_eq!(pci_segment.pci_irq_slots, [0u8; 32]);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_io_bus() {
        let vmm = default_vmm();
        let kvm_vm = vmm.vm.as_kvm().unwrap().clone();
        let pci_irq_slots = &[0u8; 32];
        let _pci_segment = PciSegment::new(0, &kvm_vm, pci_irq_slots, 0).unwrap();

        let mut data = [0u8; u64_to_usize(PCI_CONFIG_IO_PORT_SIZE)];
        kvm_vm.pio_bus.read(PCI_CONFIG_IO_PORT, &mut data).unwrap();

        kvm_vm
            .pio_bus
            .read(PCI_CONFIG_IO_PORT + PCI_CONFIG_IO_PORT_SIZE, &mut data)
            .unwrap_err();
    }

    #[test]
    fn test_mmio_bus() {
        let vmm = default_vmm();
        let kvm_vm = vmm.vm.as_kvm().unwrap().clone();
        let pci_irq_slots = &[0u8; 32];
        let pci_segment = PciSegment::new(0, &kvm_vm, pci_irq_slots, 0).unwrap();

        let mut data = [0u8; 4];

        // Test that we can access the start and end of the ECAM region.
        kvm_vm
            .common
            .mmio_bus
            .read(pci_segment.mmio_config_address, &mut data)
            .unwrap();
        kvm_vm
            .common
            .mmio_bus
            .read(
                pci_segment.mmio_config_address + PCI_MMIO_CONFIG_SIZE_PER_SEGMENT
                    - data.len() as u64,
                &mut data,
            )
            .unwrap();
        // Test that accesses outside the ECAM region fail.
        kvm_vm
            .common
            .mmio_bus
            .read(
                pci_segment.mmio_config_address - data.len() as u64,
                &mut data,
            )
            .unwrap_err();
        kvm_vm
            .common
            .mmio_bus
            .read(
                pci_segment.mmio_config_address + PCI_MMIO_CONFIG_SIZE_PER_SEGMENT,
                &mut data,
            )
            .unwrap_err();
    }

    #[test]
    fn test_next_device_bdf() {
        let vmm = default_vmm();
        let kvm_vm = vmm.vm.as_kvm().unwrap().clone();
        let pci_irq_slots = &[0u8; 32];
        let pci_segment = PciSegment::new(0, &kvm_vm, pci_irq_slots, 0).unwrap();

        // Start checking from device id 1, since 0 is allocated to the Root port.
        // `next_device_sbdf` only inspects the bus, so the caller must `add_device`
        // before requesting the next id.
        for dev_id in 1..32 {
            let sbdf = pci_segment.next_device_sbdf().unwrap();
            // In our case we have a single Segment with id 0, which has
            // a single bus with id 0. Also, each device of ours has a
            // single function.
            assert_eq!(sbdf, PciSBDF::new(0, 0, dev_id, 0));
            let root_bus = pci_segment.pci_buses.root_bus();
            root_bus
                .lock()
                .unwrap()
                .add_device(dev_id, mock_dev())
                .unwrap();
        }

        // We can only have 32 devices on a segment
        pci_segment.next_device_sbdf().unwrap_err();
    }

    #[test]
    fn test_attach_root_ports() {
        let vmm = default_vmm();
        let kvm_vm = vmm.vm.as_kvm().unwrap().clone();
        let mut pci_segment = PciSegment::new(0, &kvm_vm, &[0u8; 32], 2).unwrap();

        // Stand in for a boot device that was attached before the ports are
        // provisioned, so that it takes the slot right after the host bridge.
        let boot_device_sbdf = pci_segment.next_device_sbdf().unwrap();
        assert_eq!(boot_device_sbdf.device(), 1);
        pci_segment
            .pci_buses
            .root_bus()
            .lock()
            .unwrap()
            .add_device(boot_device_sbdf.device(), mock_dev())
            .unwrap();

        pci_segment.attach_root_ports(&kvm_vm).unwrap();
        assert_eq!(pci_segment.root_ports.len(), 2);

        for (index, port) in pci_segment.root_ports.iter().enumerate() {
            // The ports follow the boot device rather than displacing it, ...
            let expected_slot = u8::try_from(index).unwrap() + boot_device_sbdf.device() + 1;
            let root_bus = pci_segment.pci_buses.root_bus();
            let bus = root_bus.lock().unwrap();
            assert!(bus.get_device(expected_slot).is_some());

            // ... while the secondary bus numbers are handed out by port index,
            // so they stay contiguous from 1 whatever slots the ports occupy.
            let secondary_bus = port.lock().unwrap().secondary_bus();
            assert_eq!(secondary_bus, u8::try_from(index).unwrap() + 1);
            // Each secondary bus exists in the topology and starts out empty.
            let bus = pci_segment.pci_buses.get(secondary_bus).unwrap();
            assert!(bus.lock().unwrap().get_device(0).is_none());
        }
    }

    #[test]
    fn test_attach_root_ports_none_by_default() {
        let vmm = default_vmm();
        let kvm_vm = vmm.vm.as_kvm().unwrap().clone();
        let mut pci_segment = PciSegment::new(0, &kvm_vm, &[0u8; 32], 0).unwrap();

        pci_segment.attach_root_ports(&kvm_vm).unwrap();
        assert!(pci_segment.root_ports.is_empty());
        // Only the host bridge is on the root bus.
        let root_bus = pci_segment.pci_buses.root_bus();
        assert_eq!(root_bus.lock().unwrap().next_device_id().unwrap(), 1);
    }
}
