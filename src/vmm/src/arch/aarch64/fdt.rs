// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::ffi::CString;
use std::fmt::Debug;
use std::num::TryFromIntError;

use aws_lc_rs::rand;
use vm_fdt::{Error as VmFdtError, FdtWriter};
use vm_memory::{GuestMemoryBackend, GuestMemoryError, GuestMemoryRegion};

use super::cache_info::{CacheEntry, read_cache_config};
use super::gic::GICDevice;
use crate::arch::{
    MEM_32BIT_DEVICES_SIZE, MEM_32BIT_DEVICES_START, MEM_64BIT_DEVICES_SIZE,
    MEM_64BIT_DEVICES_START,
};
use crate::device_manager::DeviceManager;
use crate::device_manager::mmio::MMIODeviceInfo;
use crate::devices::acpi::vmclock::{VMCLOCK_SIZE, VmClock};
use crate::devices::acpi::vmgenid::{VMGENID_MEM_SIZE, VmGenId};
use crate::devices::pci::PciSegment;
use crate::initrd::InitrdConfig;
use crate::pci::bus::PCI_MMIO_CONFIG_SIZE_PER_SEGMENT;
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

// Phandle base for cpu@N nodes.  Placed above LAST_CACHE_PHANDLE so the cpu
// phandle range never collides with the cache phandles (which count DOWN
// from LAST_CACHE_PHANDLE).  Used by /cpus/cpu-map/cluster*/core*/thread*/cpu
// references for per-core distinct CPUs visible in the guest.
const CPU_PHANDLE_BASE: u32 = 4001;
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
    /// Integer conversion error: {0}
    IntConversion(#[from] TryFromIntError),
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
    smt: bool,
    cmdline: CString,
    device_manager: &DeviceManager,
    gic_device: &GICDevice,
    initrd: &Option<InitrdConfig>,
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
    create_cpu_nodes(&mut fdt_writer, &vcpu_mpidr, smt)?;
    create_memory_node(&mut fdt_writer, guest_mem)?;
    create_chosen_node(&mut fdt_writer, cmdline, initrd)?;
    create_gic_node(&mut fdt_writer, gic_device)?;
    create_timer_node(&mut fdt_writer)?;
    create_clock_node(&mut fdt_writer)?;
    create_psci_node(&mut fdt_writer)?;
    create_devices_node(&mut fdt_writer, device_manager)?;
    create_vmgenid_node(&mut fdt_writer, device_manager.acpi_devices.vmgenid())?;
    create_vmclock_node(&mut fdt_writer, device_manager.acpi_devices.vmclock())?;
    if let Some(pci_devices) = device_manager.pci_devices() {
        create_pci_nodes(&mut fdt_writer, pci_devices.pci_segment())?;
    }

    // End Header node.
    fdt_writer.end_node(root)?;

    // Allocate another buffer so we can format and then write fdt to guest.
    let fdt_final = fdt_writer.finish()?;
    Ok(fdt_final)
}

// Following are the auxiliary function for creating the different nodes that we append to our FDT.
fn create_cpu_nodes(fdt: &mut FdtWriter, vcpu_mpidr: &[u64], smt: bool) -> Result<(), FdtError> {
    // Since the L1 caches are not shareable among CPUs and they are direct attributes of the
    // cpu in the device tree, we process the L1 and non-L1 caches separately.
    // We use sysfs for extracting the cache information.
    let mut l1_caches: Vec<CacheEntry> = Vec::new();
    let mut non_l1_caches: Vec<CacheEntry> = Vec::new();
    // We use sysfs for extracting the cache information.
    read_cache_config(&mut l1_caches, &mut non_l1_caches)
        .map_err(|err| FdtError::ReadCacheInfo(err.to_string()))?;
    create_cpu_nodes_with_caches(fdt, vcpu_mpidr, smt, &l1_caches, non_l1_caches)
}

fn create_cpu_nodes_with_caches(
    fdt: &mut FdtWriter,
    vcpu_mpidr: &[u64],
    smt: bool,
    l1_caches: &[CacheEntry],
    mut non_l1_caches: Vec<CacheEntry>,
) -> Result<(), FdtError> {
    // See https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/arm/cpus.yaml.
    let cpus = fdt.begin_node("cpus")?;
    // As per documentation, on ARM v8 64-bit systems value should be set to 2.
    fdt.property_u32("#address-cells", 0x02)?;
    fdt.property_u32("#size-cells", 0x0)?;
    let num_cpus = vcpu_mpidr.len();
    let threads_per_core = if smt && num_cpus > 1 { 2 } else { 1 };

    // A non-L1 cache must cover whole cores, otherwise thread siblings in the cpu-map would
    // see separate caches, which no physical machine has. Round the host-derived count up
    // instead of overwriting it so that caches shared by more than one core on the host
    // (e.g. a cluster-wide L2) keep their wider sharing.
    for cache in non_l1_caches.iter_mut() {
        cache.cpus_per_unit = cache
            .cpus_per_unit
            .next_multiple_of(u16::try_from(threads_per_core)?);
    }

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
        // Phandle so the /cpus/cpu-map nodes (emitted after this loop) can
        // reference this cpu via `cpu = <&cpuN>`.  Without an explicit
        // phandle, the cpu-map references would not resolve and the Linux
        // FDT topology parser would skip the cpu-map entirely.
        if threads_per_core > 1 {
            let cpu_phandle = CPU_PHANDLE_BASE + u32::try_from(cpu_index)?;
            fdt.property_u32("phandle", cpu_phandle)?;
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
        // The cpus per unit cannot be 0 since the sysfs will also include the current cpu
        // in the list of shared cpus so it needs to be at least 1. Firecracker trusts the host.
        // The operation is safe since we already checked when creating cache attributes that
        // cpus_per_unit is not 0 (.e look for mask_str2bit_count function).
        let cache_phandle = |cache: &CacheEntry| {
            LAST_CACHE_PHANDLE
                - u32::try_from(
                    num_cpus * (cache.level - 2) as usize
                        + cpu_index / cache.cpus_per_unit as usize,
                )
                .unwrap() // Safe because the number of CPUs is bounded
        };

        // The cpu links to its first non-L1 cache and each cache node links to the next level
        // up, written once by the first cpu sharing the cache, so that a node never carries
        // more than one next-level-cache.
        if let Some(cache) = non_l1_caches.first() {
            fdt.property_u32("next-level-cache", cache_phandle(cache))?;
        }
        for (index, cache) in non_l1_caches.iter().enumerate() {
            if cpu_index % cache.cpus_per_unit as usize != 0 {
                continue;
            }
            let cache_node = fdt.begin_node(&format!(
                "l{}-{}-cache",
                cache.level,
                cpu_index / cache.cpus_per_unit as usize
            ))?;
            fdt.property_u32("phandle", cache_phandle(cache))?;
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
            if let Some(next) = non_l1_caches[index + 1..]
                .iter()
                .find(|next| next.level > cache.level)
            {
                fdt.property_u32("next-level-cache", cache_phandle(next))?;
            }
            fdt.end_node(cache_node)?;
        }

        fdt.end_node(cpu)?;
    }
    // Emit /cpus/cpu-map only when there are thread siblings to describe, so that
    // guests without SMT keep the topology Linux derives on its own.
    // Minimal viable shape: single cluster containing N cores. Mirrors
    // crosvm/aarch64/src/fdt.rs::create_cpu_nodes. A real multi-cluster layout
    // (matching host SoC topology) can be a follow-up once a config knob exists.
    //
    // Binding: Linux Documentation/devicetree/bindings/cpu/cpu-topology.txt
    if threads_per_core > 1 {
        let num_cores = num_cpus / threads_per_core;

        let cpu_map = fdt.begin_node("cpu-map")?;
        let cluster0 = fdt.begin_node("cluster0")?;
        for core_index in 0..num_cores {
            let core = fdt.begin_node(&format!("core{core_index}"))?;
            for thread_index in 0..threads_per_core {
                let cpu_index = core_index * threads_per_core + thread_index;
                let thread = fdt.begin_node(&format!("thread{thread_index}"))?;
                fdt.property_u32("cpu", CPU_PHANDLE_BASE + u32::try_from(cpu_index)?)?;
                fdt.end_node(thread)?;
            }
            fdt.end_node(core)?;
        }
        fdt.end_node(cluster0)?;
        fdt.end_node(cpu_map)?;
    }
    fdt.end_node(cpus)?;

    Ok(())
}

fn create_memory_node(fdt: &mut FdtWriter, guest_mem: &GuestMemoryMmap) -> Result<(), FdtError> {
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

    // DRAM may be split in two regions around the 64-bit MMIO gap. Only the
    // first one starts with the system memory region.
    let mut mem_reg_prop = Vec::new();
    for (i, dram_region) in guest_mem
        .iter()
        .filter(|region| region.region_type == GuestRegionType::Dram)
        .enumerate()
    {
        let carve_out = if i == 0 {
            super::layout::SYSTEM_MEM_SIZE
        } else {
            0
        };
        let mem_size = dram_region
            .len()
            .checked_sub(carve_out)
            .ok_or_else(|| FdtError::GuestMemoryTooSmall(dram_region.len(), carve_out))?;
        mem_reg_prop.push(
            dram_region
                .start_addr()
                .unchecked_add(carve_out)
                .raw_value(),
        );
        mem_reg_prop.push(mem_size);
    }

    let mem = fdt.begin_node("memory@ram")?;
    fdt.property_string("device_type", "memory")?;
    fdt.property_array_u64("reg", &mem_reg_prop)?;
    fdt.end_node(mem)?;

    Ok(())
}

fn create_chosen_node(
    fdt: &mut FdtWriter,
    cmdline: CString,
    initrd: &Option<InitrdConfig>,
) -> Result<(), FdtError> {
    let chosen = fdt.begin_node("chosen")?;
    // Workaround to be able to reuse an existing property_*() method; in property_string() method,
    // the cmdline is reconverted to a CString to be written in memory as a null terminated string.
    let cmdline_string = cmdline
        .into_string()
        .map_err(|_| vm_fdt::Error::InvalidString)?;
    fdt.property_string("bootargs", cmdline_string.as_str())?;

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

fn create_pci_nodes(fdt: &mut FdtWriter, segment: &PciSegment) -> Result<(), FdtError> {
    let pci_node_name = format!("pci@{:x}", segment.mmio_config_address);
    // Each range here is a thruple of `(PCI address, CPU address, PCI size)`.
    //
    // The first cell encodes the address space: bits 25-24 hold the space code
    // (0b10 for 32-bit memory, 0b11 for 64-bit memory) and bit 30 marks the
    // range prefetchable.
    //
    // More info about the format can be found here:
    // https://elinux.org/Device_Tree_Usage#PCI_Address_Translation
    let ranges = [
        // 32 bit memory space, non-prefetchable
        0b0000_0010_0000_0000_0000_0000_0000_0000u32,
        (MEM_32BIT_DEVICES_START >> 32) as u32, // PCI address
        (MEM_32BIT_DEVICES_START & 0xffff_ffff) as u32,
        (MEM_32BIT_DEVICES_START >> 32) as u32, // CPU address
        (MEM_32BIT_DEVICES_START & 0xffff_ffff) as u32,
        (MEM_32BIT_DEVICES_SIZE >> 32) as u32, // Range size
        (MEM_32BIT_DEVICES_SIZE & 0xffff_ffff) as u32,
        // 64 bit memory space, prefetchable
        0b0100_0011_0000_0000_0000_0000_0000_0000u32,
        // PCI address
        (MEM_64BIT_DEVICES_START >> 32) as u32, // PCI address
        (MEM_64BIT_DEVICES_START & 0xffff_ffff) as u32,
        // CPU address
        (MEM_64BIT_DEVICES_START >> 32) as u32, // CPU address
        (MEM_64BIT_DEVICES_START & 0xffff_ffff) as u32,
        // Range size
        (MEM_64BIT_DEVICES_SIZE >> 32) as u32, // Range size
        (MEM_64BIT_DEVICES_SIZE & 0xffff_ffff) as u32,
    ];

    // See kernel document Documentation/devicetree/bindings/pci/pci-msi.txt
    let msi_map = [
        // rid-base: A single cell describing the first RID matched by the entry.
        0x0,
        // msi-controller: A single phandle to an MSI controller.
        MSI_PHANDLE,
        // msi-base: An msi-specifier describing the msi-specifier produced for the
        // first RID matched by the entry.
        segment.id as u32,
        // length: A single cell describing how many consecutive RIDs are matched
        // following the rid-base.
        0x100,
    ];

    let pci_node = fdt.begin_node(&pci_node_name)?;
    let last_bus = u32::from(segment.last_bus_number());

    fdt.property_string("compatible", "pci-host-ecam-generic")?;
    fdt.property_string("device_type", "pci")?;
    fdt.property_array_u32("ranges", &ranges)?;
    fdt.property_array_u32("bus-range", &[0, last_bus])?;
    fdt.property_u32("linux,pci-domain", segment.id.into())?;
    fdt.property_u32("#address-cells", 3)?;
    fdt.property_u32("#size-cells", 2)?;
    fdt.property_array_u64(
        "reg",
        &[
            segment.mmio_config_address,
            PCI_MMIO_CONFIG_SIZE_PER_SEGMENT,
        ],
    )?;
    fdt.property_u32("#interrupt-cells", 1)?;
    fdt.property_null("interrupt-map")?;
    fdt.property_null("interrupt-map-mask")?;
    fdt.property_null("dma-coherent")?;
    fdt.property_array_u32("msi-map", &msi_map)?;
    fdt.property_u32("msi-parent", MSI_PHANDLE)?;

    Ok(fdt.end_node(pci_node)?)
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
    use crate::test_utils::{arch_mem, multi_region_mem};
    use crate::utils::{u64_to_usize, usize_to_u64};
    use crate::vstate::memory::GuestAddress;
    use crate::{EventManager, Kvm};

    #[test]
    fn test_memory_node_rejects_guest_smaller_than_system_mem() {
        let mem = arch_mem(u64_to_usize(crate::arch::aarch64::layout::SYSTEM_MEM_SIZE) - 0x1000);
        let mut fdt = FdtWriter::new().unwrap();
        assert!(matches!(
            create_memory_node(&mut fdt, &mem),
            Err(FdtError::GuestMemoryTooSmall(..))
        ));
    }

    #[test]
    fn test_memory_node_multiple_dram_regions() {
        use crate::arch::aarch64::layout::{
            DRAM_MEM_START, FIRST_ADDR_PAST_64BITS_MMIO, PAST_64BITS_MMIO_SIZE, SYSTEM_MEM_SIZE,
        };

        let high_start = FIRST_ADDR_PAST_64BITS_MMIO + PAST_64BITS_MMIO_SIZE;
        let low_size = 2 * u64_to_usize(SYSTEM_MEM_SIZE);
        let high_size = crate::arch::GUEST_PAGE_SIZE;
        let mem = multi_region_mem(&[
            (GuestAddress(DRAM_MEM_START), low_size),
            (GuestAddress(high_start), high_size),
        ]);
        let mut fdt = FdtWriter::new().unwrap();
        let root = fdt.begin_node("").unwrap();
        create_memory_node(&mut fdt, &mem).unwrap();
        fdt.end_node(root).unwrap();
        let dtb = fdt.finish().unwrap();

        let tree = device_tree::DeviceTree::load(&dtb).unwrap();
        let memory = tree
            .root
            .children
            .iter()
            .find(|node| node.name == "memory@ram")
            .unwrap();
        let reg: Vec<u64> = memory
            .prop_raw("reg")
            .unwrap()
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| u64::from_be_bytes(*b))
            .collect();
        assert_eq!(
            reg,
            [
                DRAM_MEM_START + SYSTEM_MEM_SIZE,
                usize_to_u64(low_size) - SYSTEM_MEM_SIZE,
                high_start,
                usize_to_u64(high_size),
            ]
        );
    }

    #[test]
    fn test_create_cpu_nodes_without_smt() {
        // MPIDR values as KVM defaults them: Aff0 holds the vcpu index.
        let mpidrs = [0x8000_0000, 0x8000_0001];
        let mut fdt = FdtWriter::new().unwrap();
        let root = fdt.begin_node("").unwrap();
        create_cpu_nodes(&mut fdt, &mpidrs, false).unwrap();
        fdt.end_node(root).unwrap();

        let generated_fdt = device_tree::DeviceTree::load(&fdt.finish().unwrap()).unwrap();

        // Without SMT the cpus node is left as it was before cpu-map support.
        assert!(generated_fdt.find("/cpus/cpu-map").is_none());
        for cpu_index in 0..mpidrs.len() {
            let cpu = generated_fdt
                .find(&format!("/cpus/cpu@{cpu_index:x}"))
                .unwrap();
            assert_eq!(cpu.prop_u32("phandle").ok(), None);
        }
    }

    #[test]
    fn test_create_cpu_nodes_with_smt() {
        let mpidrs = [0x8000_0000, 0x8000_0001, 0x8000_0002, 0x8000_0003];
        let mut fdt = FdtWriter::new().unwrap();
        let root = fdt.begin_node("").unwrap();
        create_cpu_nodes(&mut fdt, &mpidrs, true).unwrap();
        fdt.end_node(root).unwrap();

        let generated_fdt = device_tree::DeviceTree::load(&fdt.finish().unwrap()).unwrap();

        // Consecutive vCPUs are the two thread siblings of a core.
        for cpu_index in 0..mpidrs.len() {
            let phandle = CPU_PHANDLE_BASE + u32::try_from(cpu_index).unwrap();
            let cpu = generated_fdt
                .find(&format!("/cpus/cpu@{cpu_index:x}"))
                .unwrap();
            assert_eq!(cpu.prop_u32("phandle").unwrap(), phandle);

            let thread = generated_fdt
                .find(&format!(
                    "/cpus/cpu-map/cluster0/core{}/thread{}",
                    cpu_index / 2,
                    cpu_index % 2
                ))
                .unwrap();
            assert_eq!(thread.prop_u32("cpu").unwrap(), phandle);
        }

        // Thread siblings share their non-L1 caches, whatever the host cache layout is.
        for core_index in 0..mpidrs.len() / 2 {
            let next_level_cache = |cpu_index: usize| {
                generated_fdt
                    .find(&format!("/cpus/cpu@{cpu_index:x}"))
                    .unwrap()
                    .prop_u32("next-level-cache")
                    .ok()
            };
            assert_eq!(
                next_level_cache(2 * core_index),
                next_level_cache(2 * core_index + 1)
            );
        }
    }

    // Builds the cpus node for four vCPUs over an L2 shared by `l2_cpus` host CPUs and an L3
    // shared by all of them, and checks that every cpu and cache node carries exactly the one
    // next-level-cache link the hierarchy calls for.
    fn assert_single_cache_links(smt: bool, l2_cpus: u16, guest_l2_cpus: usize) {
        let mpidrs = [0x8000_0000, 0x8000_0001, 0x8000_0002, 0x8000_0003];
        let non_l1_caches = vec![
            CacheEntry {
                level: 2,
                cpus_per_unit: l2_cpus,
                ..CacheEntry::default()
            },
            CacheEntry {
                level: 3,
                cpus_per_unit: 8,
                ..CacheEntry::default()
            },
        ];
        let mut fdt = FdtWriter::new().unwrap();
        let root = fdt.begin_node("").unwrap();
        create_cpu_nodes_with_caches(&mut fdt, &mpidrs, smt, &[], non_l1_caches).unwrap();
        fdt.end_node(root).unwrap();

        let generated_fdt = device_tree::DeviceTree::load(&fdt.finish().unwrap()).unwrap();
        let links = |path: &str| -> Vec<u32> {
            generated_fdt
                .find(path)
                .unwrap()
                .props
                .iter()
                .filter(|(name, _)| name == "next-level-cache")
                .map(|(_, value)| u32::from_be_bytes(value.as_slice().try_into().unwrap()))
                .collect()
        };
        let phandle = |path: &str| {
            generated_fdt
                .find(path)
                .unwrap()
                .prop_u32("phandle")
                .unwrap()
        };

        let l3_path = "/cpus/cpu@0/l3-0-cache";
        for cpu_index in 0..mpidrs.len() {
            let l2_index = cpu_index / guest_l2_cpus;
            let l2_path = format!(
                "/cpus/cpu@{:x}/l2-{l2_index}-cache",
                l2_index * guest_l2_cpus
            );
            assert_eq!(
                links(&format!("/cpus/cpu@{cpu_index:x}")),
                [phandle(&l2_path)]
            );
            assert_eq!(links(&l2_path), [phandle(l3_path)]);
        }
        assert!(links(l3_path).is_empty());
    }

    #[test]
    fn test_create_cpu_nodes_cache_links() {
        // Private L2 under a shared L3.
        assert_single_cache_links(false, 1, 1);
        // L2 shared by two host CPUs: the second CPU does not write the L2 node itself.
        assert_single_cache_links(false, 2, 2);
        // With SMT a private host L2 is shared by both threads of a core.
        assert_single_cache_links(true, 1, 2);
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
            false,
            CString::new("console=tty0").unwrap(),
            &device_manager,
            &gic,
            &Some(initrd),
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
