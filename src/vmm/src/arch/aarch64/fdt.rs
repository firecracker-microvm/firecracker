// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::ffi::CString;
use std::fmt::Debug;

use aws_lc_rs::rand;
use vm_fdt::{Error as VmFdtError, FdtWriter, FdtWriterNode};
use vm_memory::{GuestMemoryBackend, GuestMemoryError, GuestMemoryRegion};

use super::cache_info::{CacheEntry, read_cache_config};
use super::gic::GICDevice;
use crate::device_manager::DeviceManager;
use crate::device_manager::mmio::MMIODeviceInfo;
use crate::device_manager::pci_mngr::PciDevices;
use crate::devices::acpi::vmclock::{VMCLOCK_SIZE, VmClock};
use crate::devices::acpi::vmgenid::{VMGENID_MEM_SIZE, VmGenId};
use crate::initrd::InitrdConfig;
use crate::numa::NumaConfig;
use crate::pci::PciSBDF;
use crate::pci::bus::PCI_MMIO_CONFIG_SIZE_PER_SEGMENT;
use crate::vmm_config::pci_topology::PciRootConfig;
use crate::vstate::memory::{Address, GuestMemoryMmap, GuestRegionType};

// This is a value for uniquely identifying the FDT node declaring the interrupt controller.
const GIC_PHANDLE: u32 = 1;
// This is a value for uniquely identifying the FDT node containing the clock definition.
const CLOCK_PHANDLE: u32 = 2;
// This is a value for uniquely identifying the FDT node declaring the MSI controller.
const MSI_PHANDLE: u32 = 3;
// This is a value for uniquely identifying the PL061 GPIO controller node.
const GPIO_PL061_PHANDLE: u32 = 4;
// You may be wondering why this big value?
// This phandle is used to uniquely identify the FDT nodes containing cache information. Each cpu
// can have a variable number of caches, some of these caches may be shared with other cpus.
// So, we start the indexing of the phandles used from a really big number and then subtract from
// it as we need more and more phandle for each cache representation.
const LAST_CACHE_PHANDLE: u32 = 4000;
// Read the documentation specified when appending the root node to the FDT.
const ADDRESS_CELLS: u32 = 0x2;
const SIZE_CELLS: u32 = 0x2;

// As per kvm tool and
// https://www.kernel.org/doc/Documentation/devicetree/bindings/interrupt-controller/arm%2Cgic.txt
// Look for "The 1st cell..."
const GIC_FDT_IRQ_TYPE_SPI: u32 = 0;
const GIC_FDT_IRQ_TYPE_PPI: u32 = 1;

// From https://elixir.bootlin.com/linux/v4.9.62/source/include/dt-bindings/interrupt-controller/irq.h#L17
const IRQ_TYPE_EDGE_RISING: u32 = 1;
const IRQ_TYPE_LEVEL_HI: u32 = 4;
const KEY_POWER: u32 = 116;
const POWER_BUTTON_GPIO_PIN: u32 = 0;
const GPIO_ACTIVE_HIGH: u32 = 0;

/// Errors thrown while configuring the Flattened Device Tree for aarch64.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum FdtError {
    /// Create FDT error: {0}
    CreateFdt(#[from] VmFdtError),
    /// Guest memory region of {0} bytes is smaller than the reserved system memory size of {1} bytes.
    GuestMemoryTooSmall(u64, u64),
    /// Invalid guest NUMA layout: {0}
    Numa(String),
    /// Read cache info error: {0}
    ReadCacheInfo(String),
    /// Failure in writing FDT in memory: {0}
    WriteFdtToMemory(#[from] GuestMemoryError),
}

#[allow(clippy::too_many_arguments)]
/// Creates the flattened device tree for this aarch64 microVM.
pub fn create_fdt(
    guest_mem: &GuestMemoryMmap,
    vcpu_mpidr: Vec<u64>,
    cmdline: CString,
    device_manager: &DeviceManager,
    gic_device: &GICDevice,
    initrd: &Option<InitrdConfig>,
    numa: Option<&NumaConfig>,
) -> Result<Vec<u8>, FdtError> {
    // Allocate stuff necessary for storing the blob.
    let mut fdt_writer = FdtWriter::new()?;

    // For an explanation why these nodes were introduced in the blob take a look at
    // https://github.com/torvalds/linux/blob/master/Documentation/devicetree/booting-without-of.txt#L845
    // Look for "Required nodes and properties".

    // Header or the root node as per above mentioned documentation.
    let root = fdt_writer.begin_node("")?;
    fdt_writer.property_string("compatible", "linux,dummy-virt")?;
    // For info on #address-cells and size-cells read "Note about cells and address representation"
    // from the above mentioned txt file.
    fdt_writer.property_u32("#address-cells", ADDRESS_CELLS)?;
    fdt_writer.property_u32("#size-cells", SIZE_CELLS)?;
    // This is not mandatory but we use it to point the root node to the node
    // containing description of the interrupt controller for this VM.
    fdt_writer.property_u32("interrupt-parent", GIC_PHANDLE)?;
    create_cpu_nodes(&mut fdt_writer, &vcpu_mpidr, numa)?;
    create_memory_nodes(&mut fdt_writer, guest_mem, numa)?;
    if let Some(numa) = numa {
        create_numa_distances(&mut fdt_writer, numa)?;
    }
    create_chosen_node(
        &mut fdt_writer,
        cmdline,
        initrd,
        device_manager
            .pci_devices()
            .is_some_and(|devices| devices.topology.is_some()),
    )?;
    create_gic_node(&mut fdt_writer, gic_device)?;
    create_timer_node(&mut fdt_writer)?;
    create_clock_node(&mut fdt_writer)?;
    create_psci_node(&mut fdt_writer)?;
    create_devices_node(&mut fdt_writer, device_manager)?;
    create_vmgenid_node(&mut fdt_writer, device_manager.acpi_devices.vmgenid())?;
    create_vmclock_node(&mut fdt_writer, device_manager.acpi_devices.vmclock())?;
    if let Some(pci_devices) = device_manager.pci_devices() {
        create_pci_nodes(&mut fdt_writer, pci_devices)?;
    }

    // End Header node.
    fdt_writer.end_node(root)?;

    // Allocate another buffer so we can format and then write fdt to guest.
    let fdt_final = fdt_writer.finish()?;
    Ok(fdt_final)
}

// Following are the auxiliary function for creating the different nodes that we append to our FDT.
fn create_cpu_nodes(
    fdt: &mut FdtWriter,
    vcpu_mpidr: &[u64],
    numa: Option<&NumaConfig>,
) -> Result<(), FdtError> {
    // Since the L1 caches are not shareable among CPUs and they are direct attributes of the
    // cpu in the device tree, we process the L1 and non-L1 caches separately.
    // We use sysfs for extracting the cache information.
    let mut l1_caches: Vec<CacheEntry> = Vec::new();
    let mut non_l1_caches: Vec<CacheEntry> = Vec::new();
    // We use sysfs for extracting the cache information.
    read_cache_config(&mut l1_caches, &mut non_l1_caches)
        .map_err(|err| FdtError::ReadCacheInfo(err.to_string()))?;

    // See https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/arm/cpus.yaml.
    let cpus = fdt.begin_node("cpus")?;
    // As per documentation, on ARM v8 64-bit systems value should be set to 2.
    fdt.property_u32("#address-cells", 0x02)?;
    fdt.property_u32("#size-cells", 0x0)?;
    let num_cpus = vcpu_mpidr.len();
    for (cpu_index, mpidr) in vcpu_mpidr.iter().enumerate() {
        let cpu = fdt.begin_node(&format!("cpu@{:x}", cpu_index))?;
        fdt.property_string("device_type", "cpu")?;
        fdt.property_string("compatible", "arm,arm-v8")?;
        // The power state coordination interface (PSCI) needs to be enabled for
        // all vcpus.
        fdt.property_string("enable-method", "psci")?;
        // Set the field to first 24 bits of the MPIDR - Multiprocessor Affinity Register.
        // See http://infocenter.arm.com/help/index.jsp?topic=/com.arm.doc.ddi0488c/BABHBJCI.html.
        fdt.property_u64("reg", mpidr & 0x7FFFFF)?;
        if let Some(numa) = numa {
            let domain = u8::try_from(cpu_index)
                .ok()
                .and_then(|index| numa.guest_node(index))
                .ok_or_else(|| FdtError::Numa(format!("vCPU {cpu_index} has no NUMA domain")))?;
            fdt.property_u32("numa-node-id", domain)?;
        }

        for cache in l1_caches.iter() {
            // Please check out
            // https://github.com/devicetree-org/devicetree-specification/releases/download/v0.3/devicetree-specification-v0.3.pdf,
            // section 3.8.
            if let Some(size) = cache.size_ {
                fdt.property_u32(cache.type_.of_cache_size(), size)?;
            }
            if let Some(line_size) = cache.line_size {
                fdt.property_u32(cache.type_.of_cache_line_size(), u32::from(line_size))?;
            }
            if let Some(number_of_sets) = cache.number_of_sets {
                fdt.property_u32(cache.type_.of_cache_sets(), number_of_sets)?;
            }
        }

        // Some of the non-l1 caches can be shared amongst CPUs. You can see an example of a shared
        // scenario in https://github.com/devicetree-org/devicetree-specification/releases/download/v0.3/devicetree-specification-v0.3.pdf,
        // 3.8.1 Example.
        let mut prev_level = 1;
        let mut cache_node: Option<FdtWriterNode> = None;
        for cache in non_l1_caches.iter() {
            // We append the next-level-cache node (the node that specifies the cache hierarchy)
            // in the next iteration. For example,
            // L2-cache {
            //      cache-size = <0x8000> ----> first iteration
            //      next-level-cache = <&l3-cache> ---> second iteration
            // }
            // The cpus per unit cannot be 0 since the sysfs will also include the current cpu
            // in the list of shared cpus so it needs to be at least 1. Firecracker trusts the host.
            // The operation is safe since we already checked when creating cache attributes that
            // cpus_per_unit is not 0 (.e look for mask_str2bit_count function).
            let cache_phandle = LAST_CACHE_PHANDLE
                - u32::try_from(
                    num_cpus * (cache.level - 2) as usize
                        + cpu_index / cache.cpus_per_unit as usize,
                )
                .unwrap(); // Safe because the number of CPUs is bounded

            if prev_level != cache.level {
                fdt.property_u32("next-level-cache", cache_phandle)?;
                if prev_level > 1 && cache_node.is_some() {
                    fdt.end_node(cache_node.take().unwrap())?;
                }
            }

            if cpu_index % cache.cpus_per_unit as usize == 0 {
                cache_node = Some(fdt.begin_node(&format!(
                    "l{}-{}-cache",
                    cache.level,
                    cpu_index / cache.cpus_per_unit as usize
                ))?);
                fdt.property_u32("phandle", cache_phandle)?;
                fdt.property_string("compatible", "cache")?;
                fdt.property_u32("cache-level", u32::from(cache.level))?;
                if let Some(size) = cache.size_ {
                    fdt.property_u32(cache.type_.of_cache_size(), size)?;
                }
                if let Some(line_size) = cache.line_size {
                    fdt.property_u32(cache.type_.of_cache_line_size(), u32::from(line_size))?;
                }
                if let Some(number_of_sets) = cache.number_of_sets {
                    fdt.property_u32(cache.type_.of_cache_sets(), number_of_sets)?;
                }
                if let Some(cache_type) = cache.type_.of_cache_type() {
                    fdt.property_null(cache_type)?;
                }
                prev_level = cache.level;
            }
        }
        if let Some(node) = cache_node {
            fdt.end_node(node)?;
        }

        fdt.end_node(cpu)?;
    }
    fdt.end_node(cpus)?;

    Ok(())
}

fn create_memory_nodes(
    fdt: &mut FdtWriter,
    guest_mem: &GuestMemoryMmap,
    numa: Option<&NumaConfig>,
) -> Result<(), FdtError> {
    // See https://github.com/torvalds/linux/blob/master/Documentation/devicetree/booting-without-of.txt#L960
    // for an explanation of this.

    // On ARM we reserve some memory so that it can be utilized for devices like VMGenID to send
    // data to kernel drivers. The range of this memory is:
    //
    // [layout::DRAM_MEM_START, layout::DRAM_MEM_START + layout::SYSTEM_MEM_SIZE)
    //
    // The reason we do this is that Linux does not allow remapping system memory. However, without
    // remap, kernel drivers cannot get virtual addresses to read data from device memory. Leaving
    // this memory region out allows Linux kernel modules to remap and thus read this region.

    let ranges: Vec<_> = guest_mem
        .iter()
        .filter(|region| region.region_type == GuestRegionType::Dram)
        .map(|region| {
            (
                region.start_addr(),
                usize::try_from(region.len()).expect("mapped RAM fits usize"),
            )
        })
        .collect();
    let layout = if let Some(numa) = numa {
        numa.regions(&ranges).map_err(FdtError::Numa)?
    } else {
        ranges.iter().map(|&(base, size)| (base, size, 0)).collect()
    };
    let reserved_end = super::layout::DRAM_MEM_START + super::layout::SYSTEM_MEM_SIZE;
    let mut count = 0;
    for (base, size, domain) in layout {
        let end = base.raw_value() + size as u64;
        let start = base.raw_value().max(reserved_end);
        if end <= start {
            continue;
        }
        let name = if numa.is_none() && ranges.len() == 1 {
            "memory@ram".to_string()
        } else {
            format!("memory@{start:x}")
        };
        let mem = fdt.begin_node(&name)?;
        fdt.property_string("device_type", "memory")?;
        fdt.property_array_u64("reg", &[start, end - start])?;
        if numa.is_some() {
            fdt.property_u32(
                "numa-node-id",
                u32::try_from(domain).expect("at most 64 domains"),
            )?;
        }
        fdt.end_node(mem)?;
        count += 1;
    }
    if count == 0 {
        return Err(FdtError::GuestMemoryTooSmall(
            ranges.iter().map(|&(_, size)| size as u64).sum(),
            super::layout::SYSTEM_MEM_SIZE,
        ));
    }
    Ok(())
}

fn create_numa_distances(fdt: &mut FdtWriter, numa: &NumaConfig) -> Result<(), FdtError> {
    let node = fdt.begin_node("distance-map")?;
    fdt.property_string("compatible", "numa-distance-map-v1")?;
    let mut cells = Vec::new();
    for (source, row) in (0u32..).zip(&numa.distances) {
        for (target, &distance) in (0u32..).zip(row) {
            cells.extend([source, target, u32::from(distance)]);
        }
    }
    fdt.property_array_u32("distance-matrix", &cells)?;
    fdt.end_node(node)?;
    Ok(())
}

fn create_chosen_node(
    fdt: &mut FdtWriter,
    cmdline: CString,
    initrd: &Option<InitrdConfig>,
    static_pci: bool,
) -> Result<(), FdtError> {
    let chosen = fdt.begin_node("chosen")?;
    // Workaround to be able to reuse an existing property_*() method; in property_string() method,
    // the cmdline is reconverted to a CString to be written in memory as a null terminated string.
    let cmdline_string = cmdline
        .into_string()
        .map_err(|_| vm_fdt::Error::InvalidString)?;
    fdt.property_string("bootargs", cmdline_string.as_str())?;
    if static_pci {
        // The generic ARM PCI host driver otherwise reassigns every bridge's
        // bus numbers. Static graphs already provide their fixed configuration.
        fdt.property_u32("linux,pci-probe-only", 1)?;
    }

    if let Some(initrd_config) = initrd {
        fdt.property_u64("linux,initrd-start", initrd_config.address.raw_value())?;
        fdt.property_u64(
            "linux,initrd-end",
            initrd_config.address.raw_value() + initrd_config.size as u64,
        )?;
    }

    let mut rng_seed = [0u8; 64];
    rand::fill(&mut rng_seed).expect("could not generate rng-seed");
    fdt.property("rng-seed", &rng_seed)?;

    fdt.end_node(chosen)?;

    Ok(())
}

fn create_vmgenid_node(fdt: &mut FdtWriter, vmgenid: &VmGenId) -> Result<(), FdtError> {
    let vmgenid_node = fdt.begin_node("vmgenid")?;
    fdt.property_string("compatible", "microsoft,vmgenid")?;
    fdt.property_array_u64("reg", &[vmgenid.guest_address.0, VMGENID_MEM_SIZE])?;
    fdt.property_array_u32(
        "interrupts",
        &[GIC_FDT_IRQ_TYPE_SPI, vmgenid.gsi, IRQ_TYPE_EDGE_RISING],
    )?;
    fdt.end_node(vmgenid_node)?;
    Ok(())
}

fn create_vmclock_node(fdt: &mut FdtWriter, vmclock: &VmClock) -> Result<(), FdtError> {
    let vmclock_node = fdt.begin_node(&format!("ptp@{}", vmclock.guest_address.0))?;
    fdt.property_string("compatible", "amazon,vmclock")?;
    fdt.property_array_u64("reg", &[vmclock.guest_address.0, VMCLOCK_SIZE as u64])?;
    fdt.property_array_u32(
        "interrupts",
        &[GIC_FDT_IRQ_TYPE_SPI, vmclock.gsi, IRQ_TYPE_EDGE_RISING],
    )?;
    fdt.end_node(vmclock_node)?;
    Ok(())
}

fn create_gic_node(fdt: &mut FdtWriter, gic_device: &GICDevice) -> Result<(), FdtError> {
    let interrupt = fdt.begin_node("intc")?;
    fdt.property_string("compatible", gic_device.fdt_compatibility())?;
    fdt.property_null("interrupt-controller")?;
    // "interrupt-cells" field specifies the number of cells needed to encode an
    // interrupt source. The type shall be a <u32> and the value shall be 3 if no PPI affinity
    // description is required.
    fdt.property_u32("#interrupt-cells", 3)?;
    fdt.property_array_u64("reg", gic_device.device_properties())?;
    fdt.property_u32("phandle", GIC_PHANDLE)?;
    fdt.property_u32("#address-cells", 2)?;
    fdt.property_u32("#size-cells", 2)?;
    fdt.property_null("ranges")?;

    let gic_intr = [
        GIC_FDT_IRQ_TYPE_PPI,
        gic_device.fdt_maint_irq(),
        IRQ_TYPE_LEVEL_HI,
    ];

    fdt.property_array_u32("interrupts", &gic_intr)?;

    if let Some(msi_properties) = gic_device.msi_properties() {
        let msic_node = fdt.begin_node("msic")?;
        fdt.property_string("compatible", "arm,gic-v3-its")?;
        fdt.property_null("msi-controller")?;
        fdt.property_u32("phandle", MSI_PHANDLE)?;
        fdt.property_array_u64("reg", msi_properties)?;
        fdt.end_node(msic_node)?;
    }

    fdt.end_node(interrupt)?;

    Ok(())
}

fn create_clock_node(fdt: &mut FdtWriter) -> Result<(), FdtError> {
    // The Advanced Peripheral Bus (APB) is part of the Advanced Microcontroller Bus Architecture
    // (AMBA) protocol family. It defines a low-cost interface that is optimized for minimal power
    // consumption and reduced interface complexity.
    // PCLK is the clock source and this node defines exactly the clock for the APB.
    let clock = fdt.begin_node("apb-pclk")?;
    fdt.property_string("compatible", "fixed-clock")?;
    fdt.property_u32("#clock-cells", 0x0)?;
    fdt.property_u32("clock-frequency", 24_000_000)?;
    fdt.property_string("clock-output-names", "clk24mhz")?;
    fdt.property_u32("phandle", CLOCK_PHANDLE)?;
    fdt.end_node(clock)?;
    Ok(())
}

fn create_timer_node(fdt: &mut FdtWriter) -> Result<(), FdtError> {
    // See
    // https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/interrupt-controller/arch_timer.txt
    // These are fixed interrupt numbers for the timer device.
    let irqs = [13, 14, 11, 10];
    let compatible = "arm,armv8-timer";

    let mut timer_reg_cells: Vec<u32> = Vec::new();
    for &irq in irqs.iter() {
        timer_reg_cells.push(GIC_FDT_IRQ_TYPE_PPI);
        timer_reg_cells.push(irq);
        timer_reg_cells.push(IRQ_TYPE_LEVEL_HI);
    }

    let timer = fdt.begin_node("timer")?;
    fdt.property_string("compatible", compatible)?;
    fdt.property_null("always-on")?;
    fdt.property_array_u32("interrupts", &timer_reg_cells)?;
    fdt.end_node(timer)?;
    Ok(())
}

fn create_psci_node(fdt: &mut FdtWriter) -> Result<(), FdtError> {
    let compatible = "arm,psci-0.2";

    let psci = fdt.begin_node("psci")?;
    fdt.property_string("compatible", compatible)?;
    // Two methods available: hvc and smc.
    // As per documentation, PSCI calls between a guest and hypervisor may use the HVC conduit
    // instead of SMC. So, since we are using kvm, we need to use hvc.
    fdt.property_string("method", "hvc")?;
    fdt.end_node(psci)?;

    Ok(())
}

fn create_virtio_node(fdt: &mut FdtWriter, dev_info: &MMIODeviceInfo) -> Result<(), FdtError> {
    let virtio_mmio = fdt.begin_node(&format!("virtio_mmio@{:x}", dev_info.addr))?;

    // Adding the dma-coherent property ensures that the guest driver allocates the virtio
    // queue with the Write-Back attribute, maintaining cache coherency with Firecracker's
    // accesses to the virtio queue.
    fdt.property_null("dma-coherent")?;
    fdt.property_string("compatible", "virtio,mmio")?;
    fdt.property_array_u64("reg", &[dev_info.addr, dev_info.len])?;
    fdt.property_array_u32(
        "interrupts",
        &[
            GIC_FDT_IRQ_TYPE_SPI,
            dev_info.gsi.unwrap(),
            IRQ_TYPE_EDGE_RISING,
        ],
    )?;
    fdt.property_u32("interrupt-parent", GIC_PHANDLE)?;
    fdt.end_node(virtio_mmio)?;

    Ok(())
}

fn create_serial_node(fdt: &mut FdtWriter, dev_info: &MMIODeviceInfo) -> Result<(), FdtError> {
    let serial = fdt.begin_node(&format!("uart@{:x}", dev_info.addr))?;

    fdt.property_string("compatible", "ns16550a")?;
    fdt.property_array_u64("reg", &[dev_info.addr, dev_info.len])?;
    fdt.property_u32("clocks", CLOCK_PHANDLE)?;
    fdt.property_string("clock-names", "apb_pclk")?;
    fdt.property_array_u32(
        "interrupts",
        &[
            GIC_FDT_IRQ_TYPE_SPI,
            dev_info.gsi.unwrap(),
            IRQ_TYPE_EDGE_RISING,
        ],
    )?;
    fdt.end_node(serial)?;

    Ok(())
}

fn create_rtc_node(fdt: &mut FdtWriter, dev_info: &MMIODeviceInfo) -> Result<(), FdtError> {
    // Driver requirements:
    // https://elixir.bootlin.com/linux/latest/source/Documentation/devicetree/bindings/rtc/arm,pl031.yaml
    // We do not offer the `interrupt` property because the device
    // does not implement interrupt support.
    let compatible = b"arm,pl031\0arm,primecell\0";

    let rtc = fdt.begin_node(&format!("rtc@{:x}", dev_info.addr))?;
    fdt.property("compatible", compatible)?;
    fdt.property_array_u64("reg", &[dev_info.addr, dev_info.len])?;
    fdt.property_u32("clocks", CLOCK_PHANDLE)?;
    fdt.property_string("clock-names", "apb_pclk")?;
    fdt.end_node(rtc)?;

    Ok(())
}

fn create_gpio_pl061_node(fdt: &mut FdtWriter, dev_info: &MMIODeviceInfo) -> Result<(), FdtError> {
    let compatible = b"arm,pl061\0arm,primecell\0";

    let gpio = fdt.begin_node(&format!("pl061@{:x}", dev_info.addr))?;
    fdt.property("compatible", compatible)?;
    fdt.property_array_u64("reg", &[dev_info.addr, dev_info.len])?;
    fdt.property_u32("clocks", CLOCK_PHANDLE)?;
    fdt.property_string("clock-names", "apb_pclk")?;
    fdt.property_u32("#gpio-cells", 2)?;
    fdt.property_null("gpio-controller")?;
    fdt.property_u32("phandle", GPIO_PL061_PHANDLE)?;
    // The PL061 interrupt is injected through a plain KVM irqfd (no resample fd), which
    // models an edge-triggered line: each `trigger()` delivers a single pulse and there is
    // no path to de-assert a level. Declaring it level-high would make the GIC re-fire the
    // interrupt forever after the guest EOIs it (interrupt storm). Match the edge-triggered
    // model used by every other Firecracker SPI (serial, vmgenid, vmclock).
    fdt.property_array_u32(
        "interrupts",
        &[
            GIC_FDT_IRQ_TYPE_SPI,
            dev_info.gsi.unwrap(),
            IRQ_TYPE_EDGE_RISING,
        ],
    )?;
    fdt.end_node(gpio)?;

    Ok(())
}

fn create_gpio_keys_node(fdt: &mut FdtWriter) -> Result<(), FdtError> {
    let gpio_keys = fdt.begin_node("gpio-keys")?;
    fdt.property_string("compatible", "gpio-keys")?;

    // A single KEY_POWER button bound to line 0 of the PL061 above (via its phandle), so the
    // guest's gpio-keys driver reports a power-key event when the host asserts that line.
    let power_button = fdt.begin_node("poweroff")?;
    fdt.property_string("label", "GPIO Key Poweroff")?;
    fdt.property_u32("linux,code", KEY_POWER)?;
    fdt.property_array_u32(
        "gpios",
        &[GPIO_PL061_PHANDLE, POWER_BUTTON_GPIO_PIN, GPIO_ACTIVE_HIGH],
    )?;
    fdt.end_node(power_button)?;

    fdt.end_node(gpio_keys)?;

    Ok(())
}

fn create_devices_node(
    fdt: &mut FdtWriter,
    device_manager: &DeviceManager,
) -> Result<(), FdtError> {
    if let Some(rtc_info) = device_manager.mmio_platform_devices.rtc_device_info() {
        create_rtc_node(fdt, rtc_info)?;
    }

    if let Some(serial_info) = device_manager.mmio_platform_devices.serial_device_info() {
        create_serial_node(fdt, serial_info)?;
    }

    if let Some(gpio_pl061_info) = device_manager
        .mmio_platform_devices
        .gpio_pl061_device_info()
    {
        create_gpio_pl061_node(fdt, gpio_pl061_info)?;
        create_gpio_keys_node(fdt)?;
    }

    if let Some(mmio_virtio_devices) = device_manager.mmio_virtio_devices() {
        let mut virtio_mmio = mmio_virtio_devices.virtio_device_info();

        // Sort out virtio devices by address from low to high and insert them into fdt table.
        virtio_mmio.sort_by_key(|a| a.addr);
        for device_info in virtio_mmio {
            create_virtio_node(fdt, device_info)?;
        }
    }

    Ok(())
}

fn pci_mmio_ranges(mem32: &[(u64, u64)], mem64: &[(u64, u64)]) -> Vec<u32> {
    let mut ranges = Vec::new();
    for (windows, flags) in [(mem32, 0x0200_0000), (mem64, 0x4300_0000)] {
        for &(base, end) in windows {
            let size = end - base + 1;
            ranges.extend([
                flags,
                (base >> 32) as u32,
                (base & 0xffff_ffff) as u32,
                (base >> 32) as u32,
                (base & 0xffff_ffff) as u32,
                (size >> 32) as u32,
                (size & 0xffff_ffff) as u32,
            ]);
        }
    }
    ranges
}

fn create_pci_nodes(fdt: &mut FdtWriter, devices: &PciDevices) -> Result<(), FdtError> {
    let segment = devices.pci_segment();
    if let Some(topology) = &devices.topology {
        for root in &topology.config.roots {
            create_pci_root_node(
                fdt,
                segment.mmio_config_address,
                root,
                &devices.root_windows(root.bus, false),
                &devices.root_windows(root.bus, true),
                true,
            )?;
        }
    } else {
        create_pci_root_node(
            fdt,
            segment.mmio_config_address,
            &PciRootConfig {
                segment: segment.id,
                bus: 0,
                last_bus: segment.last_bus_number(),
                numa_node: None,
            },
            &devices.root_windows(0, false),
            &devices.root_windows(0, true),
            false,
        )?;
    }
    Ok(())
}

fn create_pci_root_node(
    fdt: &mut FdtWriter,
    mmio_config_address: u64,
    root: &PciRootConfig,
    mem32: &[(u64, u64)],
    mem64: &[(u64, u64)],
    configured: bool,
) -> Result<(), FdtError> {
    // Generic ECAM subtracts bus-range.start before indexing reg. Give each
    // configured host bridge its matching disjoint slice of the shared ECAM.
    let address = mmio_config_address + (u64::from(root.bus) << 20);
    let pci_node_name = format!("pci@{address:x}");
    let ranges = pci_mmio_ranges(mem32, mem64);
    let first_rid = u32::from(root.bus) << 8;
    let bus_count = u32::from(root.last_bus) - u32::from(root.bus) + 1;
    // Match KVM's 16-bit ITS device ID independently of the Linux PCI domain.
    // Cover every requester on all configured secondary buses, not just bus 0.
    let msi_map = [
        first_rid,
        MSI_PHANDLE,
        PciSBDF::new(root.segment, root.bus, 0, 0).msi_device_id(),
        bus_count << 8,
    ];
    let pci_node = fdt.begin_node(&pci_node_name)?;
    fdt.property_string("compatible", "pci-host-ecam-generic")?;
    fdt.property_string("device_type", "pci")?;
    fdt.property_array_u32("ranges", &ranges)?;
    fdt.property_array_u32(
        "bus-range",
        &[u32::from(root.bus), u32::from(root.last_bus)],
    )?;
    fdt.property_u32("linux,pci-domain", u32::from(root.segment))?;
    fdt.property_u32("#address-cells", 3)?;
    fdt.property_u32("#size-cells", 2)?;
    let config_size = if configured {
        u64::from(bus_count) << 20
    } else {
        PCI_MMIO_CONFIG_SIZE_PER_SEGMENT
    };
    fdt.property_array_u64("reg", &[address, config_size])?;
    if let Some(domain) = root.numa_node {
        fdt.property_u32("numa-node-id", domain)?;
    }
    fdt.property_u32("#interrupt-cells", 1)?;
    fdt.property_null("interrupt-map")?;
    fdt.property_null("interrupt-map-mask")?;
    fdt.property_null("dma-coherent")?;
    fdt.property_array_u32("msi-map", &msi_map)?;
    fdt.property_u32("msi-parent", MSI_PHANDLE)?;
    fdt.end_node(pci_node)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use linux_loader::cmdline::Cmdline;

    use super::*;
    use crate::arch::aarch64::gic::create_gic;
    use crate::arch::{FDT_MAX_SIZE, KvmVm};
    use crate::device_manager::mmio::tests::DummyDevice;
    use crate::device_manager::tests::{default_device_manager, mmio_devices_mut};
    use crate::test_utils::arch_mem;
    use crate::utils::u64_to_usize;
    use crate::vstate::memory::GuestAddress;
    use crate::{EventManager, Kvm};

    fn cells(node: &device_tree::Node, name: &str) -> Vec<u32> {
        node.props
            .iter()
            .find(|(key, _)| key == name)
            .unwrap()
            .1
            .as_chunks::<4>()
            .0
            .iter()
            .map(|cell| u32::from_be_bytes(*cell))
            .collect()
    }

    fn fragmented_memory() -> GuestMemoryMmap {
        let regions = crate::vstate::memory::anonymous(
            &[
                (GuestAddress(super::super::layout::DRAM_MEM_START), 16 << 20),
                (
                    GuestAddress(super::super::layout::DRAM_MEM_START + (32 << 20)),
                    16 << 20,
                ),
            ],
            false,
            crate::vmm_config::machine_config::HugePageConfig::None,
        )
        .unwrap();
        crate::vstate::memory::test_utils::into_region_ext(regions)
    }

    #[test]
    fn test_numa_fdt_cpu_memory_and_distance_domains() {
        let numa = NumaConfig {
            nodes: vec![
                crate::numa::NumaNode {
                    host_node: 8,
                    vcpus: vec![1],
                    host_cpus: vec![11],
                    memory_mib: 16,
                },
                crate::numa::NumaNode {
                    host_node: 32,
                    vcpus: vec![0],
                    host_cpus: vec![13],
                    memory_mib: 16,
                },
            ],
            distances: vec![vec![10, 31], vec![31, 10]],
        };
        numa.validate(2, 32).unwrap();
        let mut writer = FdtWriter::new().unwrap();
        let root = writer.begin_node("").unwrap();
        create_cpu_nodes(&mut writer, &[0, 0x100], Some(&numa)).unwrap();
        create_memory_nodes(&mut writer, &fragmented_memory(), Some(&numa)).unwrap();
        create_numa_distances(&mut writer, &numa).unwrap();
        writer.end_node(root).unwrap();
        let tree = device_tree::DeviceTree::load(&writer.finish().unwrap()).unwrap();
        let cpus = &tree.root.children[0].children;
        assert_eq!(cells(&cpus[0], "numa-node-id"), [1]);
        assert_eq!(cells(&cpus[1], "numa-node-id"), [0]);
        assert_eq!(cells(&cpus[1], "reg"), [0, 0x100]);
        let first = &tree.root.children[1];
        let second = &tree.root.children[2];
        assert_eq!(cells(first, "numa-node-id"), [0]);
        assert_eq!(cells(first, "reg"), [0, 0x8020_0000, 0, 14 << 20]);
        assert_eq!(cells(second, "numa-node-id"), [1]);
        assert_eq!(cells(second, "reg"), [0, 0x8200_0000, 0, 16 << 20]);
        assert_eq!(
            cells(&tree.root.children[3], "distance-matrix"),
            [0, 0, 10, 0, 1, 31, 1, 0, 31, 1, 1, 10]
        );
    }

    #[test]
    fn test_memory_fdt_preserves_all_ram_fragments_without_numa() {
        let mut writer = FdtWriter::new().unwrap();
        let root = writer.begin_node("").unwrap();
        create_memory_nodes(&mut writer, &fragmented_memory(), None).unwrap();
        writer.end_node(root).unwrap();
        let tree = device_tree::DeviceTree::load(&writer.finish().unwrap()).unwrap();
        assert_eq!(tree.root.children.len(), 2);
        assert_eq!(
            cells(&tree.root.children[1], "reg"),
            [0, 0x8200_0000, 0, 16 << 20]
        );
        assert!(
            tree.root
                .children
                .iter()
                .all(|node| node.props.iter().all(|(name, _)| name != "numa-node-id"))
        );
    }

    #[test]
    fn test_static_pci_fdt_keeps_domain_ecam_and_msi_requesters() {
        let mut writer = FdtWriter::new().unwrap();
        let node = writer.begin_node("").unwrap();
        let root = PciRootConfig {
            segment: 7,
            bus: 20,
            last_bus: 29,
            numa_node: Some(0),
        };
        create_pci_root_node(
            &mut writer,
            0x7000_0000,
            &root,
            &[],
            &[(2 << 40, (4 << 40) - 1)],
            true,
        )
        .unwrap();
        writer.end_node(node).unwrap();
        let tree = device_tree::DeviceTree::load(&writer.finish().unwrap()).unwrap();
        let root = &tree.root.children[0];
        assert_eq!(root.name, "pci@71400000");
        assert_eq!(cells(root, "linux,pci-domain"), [7]);
        assert_eq!(cells(root, "bus-range"), [20, 29]);
        assert_eq!(cells(root, "numa-node-id"), [0]);
        assert_eq!(cells(root, "reg"), [0, 0x7140_0000, 0, 10 << 20]);
        assert_eq!(cells(root, "msi-map"), [0x1400, MSI_PHANDLE, 0x1400, 0xa00]);
        assert_eq!(
            cells(root, "ranges"),
            [0x4300_0000, 0x200, 0, 0x200, 0, 0x200, 0]
        );
    }

    #[test]
    fn test_static_pci_fdt_preserves_configured_buses() {
        for static_pci in [false, true] {
            let mut writer = FdtWriter::new().unwrap();
            let root = writer.begin_node("").unwrap();
            create_chosen_node(
                &mut writer,
                CString::new("console=ttyS0").unwrap(),
                &None,
                static_pci,
            )
            .unwrap();
            writer.end_node(root).unwrap();
            let tree = device_tree::DeviceTree::load(&writer.finish().unwrap()).unwrap();
            let chosen = &tree.root.children[0];
            if static_pci {
                assert_eq!(cells(chosen, "linux,pci-probe-only"), [1]);
            } else {
                assert!(
                    chosen
                        .props
                        .iter()
                        .all(|(name, _)| name != "linux,pci-probe-only")
                );
            }
        }
    }

    #[test]
    fn test_memory_node_rejects_guest_smaller_than_system_mem() {
        let mem = arch_mem(u64_to_usize(crate::arch::aarch64::layout::SYSTEM_MEM_SIZE) - 0x1000);
        let mut fdt = FdtWriter::new().unwrap();
        assert!(matches!(
            create_memory_nodes(&mut fdt, &mem, None),
            Err(FdtError::GuestMemoryTooSmall(..))
        ));
    }

    #[test]
    fn test_pci_mmio64_fdt_ranges() {
        // Both address and size need high cells for a 2 TiB aperture.
        assert_eq!(
            pci_mmio_ranges(&[(0x4000_4000, 0x6fff_ffff)], &[(2 << 40, (4 << 40) - 1)]),
            [
                0x0200_0000,
                0,
                0x4000_4000,
                0,
                0x4000_4000,
                0,
                0x2fff_c000,
                0x4300_0000,
                0x200,
                0,
                0x200,
                0,
                0x200,
                0,
            ]
        );
        assert_eq!(
            pci_mmio_ranges(&[(0x4000_4000, 0x6fff_ffff)], &[(5 << 30, (8 << 30) - 1)])[7..],
            [0x4300_0000, 1, 0x4000_0000, 1, 0x4000_0000, 0, 0xc000_0000]
        );
    }

    #[test]
    fn test_create_fdt() {
        let mem = arch_mem(FDT_MAX_SIZE + 0x1000);
        let mut event_manager = EventManager::new().unwrap();
        let mut device_manager = default_device_manager();
        let kvm = Kvm::new(vec![]).unwrap();
        let vm = KvmVm::new(kvm).unwrap();
        let gic = create_gic(vm.fd(), 1, None).unwrap();
        let initrd = InitrdConfig {
            address: GuestAddress(0x1000_0000),
            size: 0x1000,
        };

        let mut cmdline = Cmdline::new(4096).unwrap();
        cmdline.insert("console", "/dev/tty0").unwrap();

        device_manager
            .attach_legacy_devices_aarch64(&vm, &mut event_manager, &mut cmdline, None, None)
            .unwrap();
        let dummy = Arc::new(Mutex::new(DummyDevice::new()));
        mmio_devices_mut(&mut device_manager)
            .register_virtio_test_device(
                &vm,
                mem.clone(),
                dummy,
                &mut event_manager,
                &mut cmdline,
                "dummy",
            )
            .unwrap();

        let dtb_bytes = create_fdt(
            &mem,
            vec![0],
            CString::new("console=tty0").unwrap(),
            &device_manager,
            &gic,
            &Some(initrd),
            None,
        )
        .unwrap();
        let generated_fdt = device_tree::DeviceTree::load(&dtb_bytes).unwrap();

        let expected_root_nodes = [
            "cpus",
            "memory@ram",
            "chosen",
            "intc",
            "timer",
            "apb-pclk",
            "psci",
            "rtc@40001000",
            "uart@40002000",
            "pl061@40003000",
            "gpio-keys",
            "virtio_mmio@40004000",
            "vmgenid",
            "ptp@2149572608",
        ];
        let generated_root_names: Vec<_> = generated_fdt
            .root
            .children
            .iter()
            .map(|c| &c.name)
            .collect();
        assert_eq!(&generated_root_names, &expected_root_nodes);
    }
}
