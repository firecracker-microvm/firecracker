// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! ACPI tables for AArch64 direct Linux boot.

use std::ffi::CStr;

use acpi_tables::{Aml, ByteTable, Dsdt, Fadt, Madt, Mcfg, Rsdp, Sdt, Xsdt, aml};
use vm_allocator::AllocPolicy;
use vm_memory::{Address, Bytes, GuestAddress, GuestMemoryBackend, GuestMemoryRegion};

use super::gic::GICDevice;
use super::layout::{DRAM_MEM_START, SPI_START, SYSTEM_MEM_SIZE};
use super::nested_iommu::FirmwareInfo;
use crate::DeviceManager;
use crate::device_manager::mmio::MMIODeviceInfo;
use crate::pci::PciSBDF;
use crate::vstate::memory::GuestMemoryMmap;
use crate::vstate::vm::KvmVm;

const OEM_ID: [u8; 6] = *b"AMAZON";
const OEM_TABLE_ID: [u8; 8] = *b"FIRECRKR";
const EFI_ACPI_20_GUID: [u8; 16] = [
    0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11, 0xbc, 0x22, 0, 0x80, 0xc7, 0x3c, 0x88, 0x81,
];
const EFI_RT_PROPERTIES_GUID: [u8; 16] = [
    0x8a, 0x91, 0x66, 0xeb, 0xef, 0x7e, 0x2a, 0x40, 0x84, 0x2e, 0x93, 0x1d, 0x21, 0xc3, 0x8a, 0xe9,
];
const LINUX_EFI_MEMRESERVE_GUID: [u8; 16] = [
    0xc6, 0xb0, 0x8e, 0x88, 0xde, 0x8e, 0xf5, 0x4f, 0xa8, 0xf0, 0x9a, 0xee, 0x5c, 0xb9, 0x77, 0xc2,
];
const EFI_SMBIOS3_GUID: [u8; 16] = [
    0x44, 0x15, 0xfd, 0xf2, 0x94, 0x97, 0x2c, 0x4a, 0x99, 0x2e, 0xe5, 0xbb, 0xcf, 0x20, 0xe3, 0x94,
];
const EFI_PAGE_SIZE: u64 = 4096;
const EFI_TABLE_BYTES: u64 = 2 * EFI_PAGE_SIZE;
pub(super) const EFI_DESCRIPTOR_SIZE: u32 = 40;
const GPU_NUMA_DOMAINS: u32 = 8;

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum Error {
    /// ACPI table: {0}
    Table(#[from] acpi_tables::AcpiError),
    /// ACPI namespace: {0}
    Aml(#[from] aml::AmlError),
    /// Guest memory: {0}
    Memory(#[from] vm_memory::GuestMemoryError),
    /// Firmware allocation: {0}
    Allocation(#[from] vm_allocator::Error),
    /// Firmware table size: {0}
    Size(#[from] std::num::TryFromIntError),
    /// AArch64 ACPI direct boot requires a PCI segment and GICv3 with an ITS
    Platform,
    /// firecracker.gpu_numa must identify a usable guest PCI function and requires acpi=on
    GpuBdf,
}

#[derive(Clone, Copy)]
pub(super) struct EfiBootInfo {
    pub system_table: u64,
    pub memory_map: u64,
    pub memory_map_size: u32,
}

fn put<const N: usize>(bytes: &mut [u8], offset: usize, value: [u8; N]) {
    bytes[offset..offset + N].copy_from_slice(&value);
}

fn write_table(vm: &KvmVm, table: &mut impl Sdt) -> Result<u64, Error> {
    let address = vm
        .resource_allocator()
        .system_memory
        .allocate(table.len() as u64, 8, AllocPolicy::FirstMatch)?
        .start();
    table.write_to_guest(vm.guest_memory(), GuestAddress(address))?;
    Ok(address)
}

pub(super) fn configure(
    vm: &KvmVm,
    devices: &DeviceManager,
    mpidrs: &[u64],
    command_line: &CStr,
) -> Result<Option<EfiBootInfo>, Error> {
    let command_line = command_line.to_str().map_err(|_| Error::Platform)?;
    let acpi_boot = command_line.split_whitespace().any(|arg| arg == "acpi=on");
    let gpu_numa = command_line
        .split_whitespace()
        .filter_map(|arg| arg.strip_prefix("firecracker.gpu_numa="))
        .map(|bdf| PciSBDF::new_from_str(bdf).ok_or(Error::GpuBdf))
        .collect::<Result<Vec<_>, _>>()?;
    if gpu_numa.len() > 1 || (!acpi_boot && !gpu_numa.is_empty()) {
        return Err(Error::GpuBdf);
    }
    if !acpi_boot {
        return Ok(None);
    }

    let pci = devices.pci_devices().ok_or(Error::Platform)?;
    let segment = pci.pci_segment();
    let gic = vm.get_irqchip();
    if gic.msi_properties().is_none() {
        return Err(Error::Platform);
    }
    let last_bus = segment.last_bus_number();
    let gpu = gpu_numa.first().copied();
    if gpu.is_some_and(|bdf| bdf.segment() != segment.id || bdf.bus() > last_bus) {
        return Err(Error::GpuBdf);
    }

    let serial = devices.mmio_platform_devices.serial_device_info();
    let mut aml_bytes = Vec::new();
    segment.append_aml_bytes(&mut aml_bytes)?;
    if pci.nested_smmu.is_some() {
        preserve_pci_configuration(segment.id, &mut aml_bytes)?;
    }
    if let Some(serial) = serial {
        serial_aml(serial, &mut aml_bytes)?;
    }
    let dsdt = write_table(vm, &mut Dsdt::new(OEM_ID, OEM_TABLE_ID, 1, aml_bytes))?;
    let mut fadt = Fadt::new(OEM_ID, OEM_TABLE_ID, 1);
    fadt.set_flags(1 << acpi_tables::fadt::FADT_F_HW_REDUCED_ACPI);
    fadt.set_arm_boot_arch(3); // PSCI compliant, using the HVC conduit.
    fadt.set_x_dsdt(dsdt);
    let mut addresses = vec![
        write_table(vm, &mut fadt)?,
        write_table(vm, &mut madt(gic, mpidrs))?,
        write_table(vm, &mut timer_table()?)?,
        write_table(
            vm,
            &mut Mcfg::new(
                OEM_ID,
                OEM_TABLE_ID,
                1,
                segment.mmio_config_address,
                last_bus,
            ),
        )?,
        write_table(
            vm,
            &mut iort_table(
                segment.id,
                last_bus,
                pci.nested_smmu.as_ref().map(|smu| smu.firmware),
            )?,
        )?,
    ];
    if let Some(serial) = serial {
        addresses.push(write_table(vm, &mut serial_table(serial)?)?);
    }
    if let Some(gpu) = gpu {
        addresses.push(write_table(
            vm,
            &mut srat(vm.guest_memory(), mpidrs.len(), gpu)?,
        )?);
    }
    let xsdt = write_table(vm, &mut Xsdt::new(OEM_ID, OEM_TABLE_ID, 1, addresses))?;
    let rsdp = write_table(vm, &mut Rsdp::new(OEM_ID, xsdt))?;
    write_efi_tables(vm, rsdp).map(Some)
}

fn preserve_pci_configuration(segment: u16, bytes: &mut Vec<u8>) -> Result<(), aml::AmlError> {
    // PCI Firmware _DSM function 5 asks the guest to preserve the firmware's
    // PCI layout, which Linux requires before applying PCI IORT reservations.
    let uuid = aml::Buffer::new(vec![
        0xd0, 0x37, 0xc9, 0xe5, 0x53, 0x35, 0x7a, 0x4d, 0x91, 0x17, 0xea, 0x4d, 0x19, 0xc3, 0x43,
        0x4d,
    ]);
    let path = format!("\\_SB_.PC{segment:02X}._DSM");
    aml::Method::new(
        path.as_str().try_into()?,
        4,
        false,
        vec![
            &aml::If::new(
                &aml::Equal::new(&aml::Arg(0), &uuid),
                vec![
                    &aml::If::new(
                        &aml::Equal::new(&aml::Arg(2), &0u8),
                        vec![&aml::Return::new(&aml::Buffer::new(vec![0x21]))],
                    ),
                    &aml::If::new(
                        &aml::Equal::new(&aml::Arg(2), &5u8),
                        vec![&aml::Return::new(&0u8)],
                    ),
                ],
            ),
            &aml::Return::new(&aml::Buffer::new(vec![0])),
        ],
    )
    .append_aml_bytes(bytes)
}

fn madt(gic: &GICDevice, mpidrs: &[u64]) -> Madt {
    let mut elements = Vec::new();
    for (cpu, mpidr) in mpidrs.iter().enumerate() {
        let mut gicc = [0; 80];
        gicc[0] = 11;
        gicc[1] = 80;
        let cpu = u32::try_from(cpu).expect("vCPU limit");
        put(&mut gicc, 4, cpu.to_le_bytes());
        put(&mut gicc, 8, cpu.to_le_bytes());
        put(&mut gicc, 12, 1u32.to_le_bytes()); // Enabled.
        put(&mut gicc, 68, (mpidr & 0xff_00ff_ffff).to_le_bytes());
        elements.extend_from_slice(&gicc);
    }

    let properties = gic.device_properties();
    let mut gicd = [0; 24];
    gicd[0] = 12;
    gicd[1] = 24;
    put(&mut gicd, 8, properties[0].to_le_bytes());
    gicd[20] = 3;
    elements.extend_from_slice(&gicd);

    let mut gicr = [0; 16];
    gicr[0] = 14;
    gicr[1] = 16;
    put(&mut gicr, 4, properties[2].to_le_bytes());
    put(&mut gicr, 12, (properties[3] as u32).to_le_bytes());
    elements.extend_from_slice(&gicr);

    let mut its = [0; 20];
    its[0] = 15;
    its[1] = 20;
    put(
        &mut its,
        8,
        gic.msi_properties().expect("ITS checked")[0].to_le_bytes(),
    );
    elements.extend_from_slice(&its);

    Madt::new(OEM_ID, OEM_TABLE_ID, 1, 0, elements)
}

fn timer_table() -> Result<ByteTable, Error> {
    let mut body = vec![0; 68];
    put(&mut body, 0, u64::MAX.to_le_bytes()); // No memory-mapped counter control.
    for (offset, gsiv) in [(12, 29u32), (20, 30), (28, 27), (36, 26)] {
        put(&mut body, offset, gsiv.to_le_bytes());
    }
    put(&mut body, 24, (1u32 << 2).to_le_bytes()); // Always-on non-secure timer.
    put(&mut body, 44, u64::MAX.to_le_bytes()); // No memory-mapped counter read.
    Ok(ByteTable::new(*b"GTDT", 2, body)?)
}

fn iort_table(segment: u16, last_bus: u8, smmu: Option<FirmwareInfo>) -> Result<ByteTable, Error> {
    const ITS_NODE_OFFSET: u32 = 48;
    const SMMU_NODE_OFFSET: u32 = 72;
    const ID_MAPPING_LEN: usize = 20;
    let mut body = vec![0; 12];
    put(
        &mut body,
        0,
        (2 + 2 * u32::from(smmu.is_some())).to_le_bytes(),
    );
    put(&mut body, 4, ITS_NODE_OFFSET.to_le_bytes());
    let mut its = [0; 24];
    put(&mut its, 1, 24u16.to_le_bytes());
    its[3] = 1;
    put(&mut its, 16, 1u32.to_le_bytes()); // One ITS (ID zero in the MADT).
    body.extend_from_slice(&its);

    let last_rid = ((u32::from(last_bus) + 1) << 8) - 1;
    let mut mappings = Vec::new();
    if let Some(smmu) = smmu {
        let mut node = [0; 68];
        node[0] = 4; // SMMUv3.
        let node_length = u16::try_from(node.len() + ID_MAPPING_LEN)?;
        put(&mut node, 1, node_length.to_le_bytes());
        node[3] = 5;
        put(&mut node, 4, 1u32.to_le_bytes()); // Unique node identifier.
        put(&mut node, 8, 1u32.to_le_bytes());
        put(&mut node, 12, 68u32.to_le_bytes());
        put(&mut node, 16, smmu.base.to_le_bytes());
        put(&mut node, 24, 1u32.to_le_bytes()); // Coherent SMMU.
        put(&mut node, 44, smmu.event_gsiv.to_le_bytes());
        put(&mut node, 52, smmu.gerror_gsiv.to_le_bytes());
        put(&mut node, 56, smmu.sync_gsiv.to_le_bytes());
        body.extend_from_slice(&node);
        body.extend_from_slice(&id_mapping(smmu.stream_id, 0, ITS_NODE_OFFSET));
        body.extend_from_slice(&msi_reserved_range(smmu.stream_id, SMMU_NODE_OFFSET));
        if smmu.stream_id != 0 {
            mappings.push(id_mapping(0, smmu.stream_id - 1, ITS_NODE_OFFSET));
        }
        mappings.push(id_mapping(smmu.stream_id, 0, SMMU_NODE_OFFSET));
        if smmu.stream_id < last_rid {
            mappings.push(id_mapping(
                smmu.stream_id + 1,
                last_rid - smmu.stream_id - 1,
                ITS_NODE_OFFSET,
            ));
        }
    } else {
        mappings.push(id_mapping(0, last_rid, ITS_NODE_OFFSET));
    }

    let mut root = [0; 40];
    root[0] = 2; // PCI root complex.
    let root_length = u16::try_from(root.len() + mappings.len() * ID_MAPPING_LEN)?;
    put(&mut root, 1, root_length.to_le_bytes());
    root[3] = 4;
    put(&mut root, 4, 3u32.to_le_bytes());
    put(&mut root, 8, u32::try_from(mappings.len())?.to_le_bytes());
    put(&mut root, 12, 40u32.to_le_bytes());
    put(&mut root, 16, 1u32.to_le_bytes()); // Cache coherent.
    put(&mut root, 24, u32::from(smmu.is_some()).to_le_bytes()); // ATS supported for translated devices.
    put(&mut root, 28, u32::from(segment).to_le_bytes());
    root[32] = 48; // Memory address size.
    body.extend_from_slice(&root);
    body.extend(mappings.into_iter().flatten());
    Ok(ByteTable::new(*b"IORT", 6, body)?)
}

fn msi_reserved_range(stream_id: u32, smmu_offset: u32) -> [u8; 72] {
    // Match Linux's arm-smmu-v3 software MSI IOVA window. The guest stage-1
    // mapping must preserve the host's MSI IOVA for the host stage-2 doorbell.
    const MSI_IOVA_BASE: u64 = 0x0800_0000;
    const MSI_IOVA_SIZE: u64 = 0x0010_0000;
    let mut node = [0; 72];
    node[0] = 6; // Reserved memory range.
    put(&mut node, 1, 72u16.to_le_bytes());
    node[3] = 3;
    put(&mut node, 4, 2u32.to_le_bytes());
    put(&mut node, 8, 1u32.to_le_bytes()); // One ID mapping.
    put(&mut node, 12, 28u32.to_le_bytes());
    put(&mut node, 20, 1u32.to_le_bytes()); // One memory-range descriptor.
    put(&mut node, 24, 48u32.to_le_bytes());
    put(&mut node, 28, id_mapping(stream_id, 0, smmu_offset));
    put(&mut node, 48, MSI_IOVA_BASE.to_le_bytes());
    put(&mut node, 56, MSI_IOVA_SIZE.to_le_bytes());
    node
}

fn id_mapping(rid: u32, additional_ids: u32, output_node: u32) -> [u8; 20] {
    let mut mapping = [0; 20];
    put(&mut mapping, 0, rid.to_le_bytes()); // Input base.
    put(&mut mapping, 4, additional_ids.to_le_bytes());
    put(&mut mapping, 8, rid.to_le_bytes()); // Identity mapping.
    put(&mut mapping, 12, output_node.to_le_bytes());
    mapping
}
fn serial_aml(serial: &MMIODeviceInfo, output: &mut Vec<u8>) -> Result<(), Error> {
    let gsiv = serial.gsi.ok_or(Error::Platform)? + SPI_START;
    aml::Device::new(
        "_SB_.COM0".try_into()?,
        vec![
            &aml::Name::new("_HID".try_into()?, &aml::EisaName::new("PNP0501")?)?,
            &aml::Name::new("_UID".try_into()?, &aml::ZERO)?,
            &aml::Name::new(
                "_CRS".try_into()?,
                &aml::ResourceTemplate::new(vec![
                    &aml::Memory32Fixed::new(true, serial.addr.try_into()?, serial.len.try_into()?),
                    &aml::Interrupt::new(true, true, false, false, gsiv),
                ]),
            )?,
        ],
    )
    .append_aml_bytes(output)?;
    Ok(())
}

fn serial_table(serial: &MMIODeviceInfo) -> Result<ByteTable, Error> {
    use zerocopy::IntoBytes;
    let mut body = vec![0; 44];
    // 16550-compatible MMIO serial port.
    let address = acpi_tables::GenericAddressStructure::new(0, 8, 0, 1, serial.addr);
    body[4..16].copy_from_slice(address.as_bytes());
    body[16] = 1 << 3; // GIC interrupt.
    put(
        &mut body,
        18,
        (serial.gsi.ok_or(Error::Platform)? + SPI_START).to_le_bytes(),
    );
    body[22] = 7; // 115200 baud.
    body[24] = 1; // One stop bit.
    body[28..32].fill(0xff); // No PCI vendor or device.
    Ok(ByteTable::new(*b"SPCR", 2, body)?)
}

fn srat(memory: &GuestMemoryMmap, cpus: usize, gpu: PciSBDF) -> Result<ByteTable, Error> {
    let mut body = vec![0; 12];
    body[0] = 1;
    for cpu in 0..cpus {
        let mut affinity = [0; 18];
        affinity[0] = 3; // GICC affinity.
        affinity[1] = 18;
        put(&mut affinity, 6, u32::try_from(cpu)?.to_le_bytes());
        put(&mut affinity, 10, 1u32.to_le_bytes());
        body.extend_from_slice(&affinity);
    }
    for region in memory.iter() {
        let mut affinity = [0; 40];
        affinity[0] = 1; // Memory affinity.
        affinity[1] = 40;
        put(
            &mut affinity,
            8,
            region.start_addr().raw_value().to_le_bytes(),
        );
        put(&mut affinity, 16, region.len().to_le_bytes());
        put(&mut affinity, 28, 1u32.to_le_bytes());
        body.extend_from_slice(&affinity);
    }
    for domain in 1..=GPU_NUMA_DOMAINS {
        body.extend_from_slice(&generic_initiator(gpu, domain));
    }
    Ok(ByteTable::new(*b"SRAT", 3, body)?)
}

fn generic_initiator(gpu: PciSBDF, domain: u32) -> [u8; 32] {
    let mut affinity = [0; 32];
    affinity[0] = 5;
    affinity[1] = 32;
    affinity[3] = 1; // PCI device handle.
    put(&mut affinity, 4, domain.to_le_bytes());
    put(&mut affinity, 8, gpu.segment().to_le_bytes());
    affinity[10] = gpu.bus();
    affinity[11] = (gpu.device() << 3) | gpu.function();
    put(&mut affinity, 24, 1u32.to_le_bytes());
    affinity
}

fn write_efi_tables(vm: &KvmVm, rsdp: u64) -> Result<EfiBootInfo, Error> {
    let base = vm
        .resource_allocator()
        .system_memory
        .allocate(EFI_TABLE_BYTES, EFI_PAGE_SIZE, AllocPolicy::FirstMatch)?
        .start();
    const RUNTIME_PROPERTIES_OFFSET: usize = 216;
    const MEMRESERVE_OFFSET: usize = 224;
    const VENDOR_OFFSET: usize = 240;
    const SMBIOS_ENTRY_OFFSET: usize = 272;
    const SMBIOS_TABLE_OFFSET: usize = 304;
    let smbios = smbios_table();
    let mut tables = vec![0; SMBIOS_TABLE_OFFSET];
    tables[..8].copy_from_slice(b"IBI SYST");
    put(&mut tables, 8, 0x0002_0050u32.to_le_bytes());
    put(&mut tables, 12, 120u32.to_le_bytes());
    put(&mut tables, 24, (base + VENDOR_OFFSET as u64).to_le_bytes());
    put(&mut tables, 104, 4u64.to_le_bytes()); // Configuration table entry count.
    put(&mut tables, 112, (base + 120).to_le_bytes());
    put(&mut tables, 120, EFI_ACPI_20_GUID);
    put(&mut tables, 136, rsdp.to_le_bytes());
    put(&mut tables, 144, EFI_RT_PROPERTIES_GUID);
    put(
        &mut tables,
        160,
        (base + RUNTIME_PROPERTIES_OFFSET as u64).to_le_bytes(),
    );
    put(&mut tables, 168, LINUX_EFI_MEMRESERVE_GUID);
    put(
        &mut tables,
        184,
        (base + MEMRESERVE_OFFSET as u64).to_le_bytes(),
    );
    put(&mut tables, 192, EFI_SMBIOS3_GUID);
    put(
        &mut tables,
        208,
        (base + SMBIOS_ENTRY_OFFSET as u64).to_le_bytes(),
    );
    // No EFI runtime services. The Linux reservation list starts empty.
    put(
        &mut tables,
        RUNTIME_PROPERTIES_OFFSET,
        [1, 0, 8, 0, 0, 0, 0, 0],
    );
    for (index, character) in "Firecracker".encode_utf16().enumerate() {
        put(
            &mut tables,
            VENDOR_OFFSET + index * 2,
            character.to_le_bytes(),
        );
    }
    put(
        &mut tables,
        SMBIOS_ENTRY_OFFSET,
        smbios_entry(base + SMBIOS_TABLE_OFFSET as u64, smbios.len() as u32),
    );
    tables.extend(smbios);
    let crc = crc32fast::hash(&tables[..120]);
    put(&mut tables, 16, crc.to_le_bytes());

    let mut memory_map = Vec::new();
    append_memory_descriptor(&mut memory_map, 9, DRAM_MEM_START, SYSTEM_MEM_SIZE);
    for region in vm.guest_memory().iter() {
        let start = region
            .start_addr()
            .raw_value()
            .max(DRAM_MEM_START + SYSTEM_MEM_SIZE);
        let end = region.start_addr().raw_value() + region.len();
        if end > start {
            append_memory_descriptor(&mut memory_map, 7, start, end - start);
        }
    }
    if memory_map.len() as u64 > EFI_PAGE_SIZE {
        return Err(Error::Platform);
    }
    vm.guest_memory().write_slice(&tables, GuestAddress(base))?;
    vm.guest_memory()
        .write_slice(&memory_map, GuestAddress(base + EFI_PAGE_SIZE))?;
    Ok(EfiBootInfo {
        system_table: base,
        memory_map: base + EFI_PAGE_SIZE,
        memory_map_size: u32::try_from(memory_map.len())?,
    })
}

fn smbios_table() -> Vec<u8> {
    let mut bios = [0u8; 24];
    bios[1] = bios.len() as u8;
    bios[4] = 1; // Vendor string index.
    bios[10] = 1 << 3; // BIOS characteristics are unsupported.
    bios[19] = 1 << 4; // Virtual machine.
    bios[20..24].fill(0xff); // Firmware and controller release are unknown.
    let mut table = bios.to_vec();
    table.extend_from_slice(b"Firecracker\0\0");
    table.extend_from_slice(&[127, 4, 0xff, 0xff, 0, 0]); // End of table.
    table
}

fn smbios_entry(address: u64, length: u32) -> [u8; 24] {
    let mut entry = [0u8; 24];
    put(&mut entry, 0, *b"_SM3_");
    put(&mut entry, 6, [24, 3, 4, 0, 1]); // Length, SMBIOS 3.4, entry revision 1.
    put(&mut entry, 12, length.to_le_bytes());
    put(&mut entry, 16, address.to_le_bytes());
    entry[5] = 0u8.wrapping_sub(entry.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)));
    entry
}

fn append_memory_descriptor(map: &mut Vec<u8>, kind: u32, start: u64, length: u64) {
    let mut descriptor = [0; EFI_DESCRIPTOR_SIZE as usize];
    put(&mut descriptor, 0, kind.to_le_bytes());
    put(&mut descriptor, 8, start.to_le_bytes());
    put(&mut descriptor, 24, (length / EFI_PAGE_SIZE).to_le_bytes());
    put(&mut descriptor, 32, 8u64.to_le_bytes()); // EFI_MEMORY_WB
    map.extend_from_slice(&descriptor);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn srat_generic_initiator_uses_pci_handle() {
        let bytes = generic_initiator(PciSBDF::new(0x1234, 0x56, 0x1f, 7), 8);
        assert_eq!(
            &bytes[..12],
            &[5, 32, 0, 1, 8, 0, 0, 0, 0x34, 0x12, 0x56, 0xff]
        );
        assert_eq!(&bytes[24..28], &[1, 0, 0, 0]);
    }

    #[test]
    fn smbios_exposes_virtual_machine_characteristic() {
        let table = smbios_table();
        assert_eq!(table[0], 0);
        assert_eq!(table[19], 1 << 4);
        let entry = smbios_entry(0x8000_1000, table.len() as u32);
        assert_eq!(&entry[..5], b"_SM3_");
        assert_eq!(entry.into_iter().fold(0u8, u8::wrapping_add), 0);
    }

    #[test]
    fn iort_msi_reservation_belongs_to_the_nested_device() {
        let node = msi_reserved_range(0x100, 72);
        assert_eq!(node[0], 6);
        assert_eq!(&node[28..48], &id_mapping(0x100, 0, 72));
        assert_eq!(&node[48..56], &0x0800_0000u64.to_le_bytes());
        assert_eq!(&node[56..64], &0x0010_0000u64.to_le_bytes());
    }
}
