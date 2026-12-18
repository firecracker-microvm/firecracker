// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

pub(crate) mod cache_info;
mod fdt;
/// Module for the global interrupt controller configuration.
pub mod gic;
/// Architecture specific KVM-related code
pub mod kvm;
/// Layout for this aarch64 system.
pub mod layout;
/// Logic for configuring aarch64 registers.
pub mod regs;
/// Architecture specific vCPU code
pub mod vcpu;
/// Architecture specific VM state code
pub mod vm;

use std::fmt::Debug;
use std::fs::File;
use std::os::unix::fs::FileExt;

use linux_loader::loader::pe::PE as Loader;
use linux_loader::loader::{Cmdline, KernelLoader};
use vm_memory::{GuestMemoryBackend, GuestMemoryError, GuestMemoryRegion};
use zerocopy::IntoBytes;

use crate::arch::{BootProtocol, EntryPoint, arch_memory_regions_with_gap, host_kernel_version};
use crate::cpu_config::aarch64::{CpuConfiguration, CpuConfigurationError};
use crate::cpu_config::templates::CustomCpuTemplate;
use crate::initrd::InitrdConfig;
use crate::logger::warn;
use crate::utils::{Version, u64_to_usize, usize_to_u64};
use crate::vstate::memory::{
    Address, Bytes, GuestAddress, GuestMemoryMmap, GuestRegionType, MemoryError,
};
use crate::vstate::vcpu::KvmVcpuError;
use crate::vstate::vm::KvmVm;
use crate::{DeviceManager, Kvm, Vcpu, VcpuConfig, align_down};

/// Errors thrown while configuring aarch64 system.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ConfigurationError {
    /// Failed to create a Flattened Device Tree for this aarch64 microVM: {0}
    SetupFDT(#[from] fdt::FdtError),
    /// Failed to write to guest memory: {0}
    MemoryError(#[from] GuestMemoryError),
    /// Cannot copy kernel file fd
    KernelFile,
    /// Cannot load kernel due to invalid memory configuration or invalid kernel image: {0}
    KernelLoader(#[from] linux_loader::loader::Error),
    /// Error creating vcpu configuration: {0}
    VcpuConfig(#[from] CpuConfigurationError),
    /// Error configuring the vcpu: {0}
    VcpuConfigure(#[from] KvmVcpuError),
    /// Failed to read host cache information: {0}
    CacheInfo(#[from] cache_info::CacheInfoError),
}

/// Largest guest memory size the fixed DRAM window can hold.
pub const MAX_GUEST_MEM_SIZE: usize = layout::DRAM_MEM_MAX_SIZE;

/// Returns a Vec of the valid memory addresses for aarch64.
/// See [`layout`](layout) module for a drawing of the specific memory model for this platform.
pub fn arch_memory_regions(size: usize) -> Result<Vec<(GuestAddress, usize)>, MemoryError> {
    assert!(size > 0, "Attempt to allocate guest memory of length 0");

    if size > MAX_GUEST_MEM_SIZE {
        return Err(MemoryError::GuestMemoryTooLarge(size, MAX_GUEST_MEM_SIZE));
    }
    let dram_size = size;

    let mut regions = vec![];
    if let Some((start_past_64bit_gap, remaining_past_64bit_gap)) = arch_memory_regions_with_gap(
        &mut regions,
        u64_to_usize(layout::DRAM_MEM_START),
        dram_size,
        u64_to_usize(layout::MMIO64_MEM_START),
        u64_to_usize(layout::MMIO64_MEM_SIZE),
    ) && let Some((start_past_pmem_gap, remaining_past_pmem_gap)) = arch_memory_regions_with_gap(
        &mut regions,
        start_past_64bit_gap,
        remaining_past_64bit_gap,
        u64_to_usize(layout::FIRST_ADDR_PAST_64BITS_MMIO),
        u64_to_usize(layout::PAST_64BITS_MMIO_SIZE),
    ) {
        regions.push((
            GuestAddress(start_past_pmem_gap as u64),
            remaining_past_pmem_gap,
        ));
    }

    Ok(regions)
}

/// Configures the system for booting Linux.
#[allow(clippy::too_many_arguments)]
pub fn configure_system_for_boot(
    kvm: &Kvm,
    vm: &KvmVm,
    device_manager: &mut DeviceManager,
    vcpus: &mut [Vcpu],
    vcpu_count: u8,
    smt: bool,
    cpu_template: &CustomCpuTemplate,
    entry_point: EntryPoint,
    initrd: &Option<InitrdConfig>,
    boot_cmdline: Cmdline,
) -> Result<(), ConfigurationError> {
    // Construct the base CpuConfiguration to apply CPU template onto.
    let cpu_config = CpuConfiguration::new(cpu_template, vcpus)?;

    // Apply CPU template to the base CpuConfiguration.
    let cpu_config = CpuConfiguration::apply_template(cpu_config, cpu_template);

    let vcpu_config = VcpuConfig {
        vcpu_count,
        smt,
        cpu_config,
    };

    let optional_capabilities = kvm.optional_capabilities();
    // Configure vCPUs with normalizing and setting the generated CPU configuration.
    for vcpu in vcpus.iter_mut() {
        vcpu.kvm_vcpu.configure(
            vm.guest_memory(),
            entry_point,
            &vcpu_config,
            &optional_capabilities,
        )?;
    }

    // Override CLIDR_EL1 ctype/LoC fields on each vCPU to match the host's real cache topology.
    // See `override_clidr` for details.
    //
    // Gate the overwrite to only kernels 6.10 and newer. Before 6.10 version, KVM is
    // unconditionally resetting ID registers on secondary vcpus on PSCI bootup. This causes
    // secondary vcpus to have default CLIDR_EL1 value, different from the vcpu0 (which never goes
    // through the PSCI boot up process). This difference causes the guest kernel to misconfigure
    // its scheduling which significantly affects the performance inside the guest.
    //
    // Commit in 6.10 that resolves this issue:
    // "e016333745c70c960e02b4a9b123c807669d2b22"("KVM: arm64: Only reset vCPU-scoped feature ID
    // regs once").
    if Version::new(6, 10, 0) <= host_kernel_version() {
        override_clidr(vcpus)?;
    }

    let vcpu_mpidr = vcpus
        .iter_mut()
        .map(|cpu| cpu.kvm_vcpu.get_mpidr())
        .collect::<Result<Vec<_>, _>>()
        .map_err(KvmVcpuError::ConfigureRegisters)?;
    let cmdline = boot_cmdline
        .as_cstring()
        .expect("Cannot create cstring from cmdline string");

    let fdt = fdt::create_fdt(
        vm.guest_memory(),
        vcpu_mpidr,
        cmdline,
        device_manager,
        vm.get_irqchip(),
        initrd,
    )?;

    let fdt_address = GuestAddress(get_fdt_addr(vm.guest_memory()));
    vm.guest_memory().write_slice(fdt.as_slice(), fdt_address)?;

    Ok(())
}

/// Override CLIDR_EL1 ctype/LoC fields on each vCPU to match the host's real
/// cache topology.
///
/// Since host kernel 6.3 (commit 7af0c2534f4c), KVM fabricates CLIDR_EL1
/// instead of passing through the host's real value. This can cause the guest
/// to see fewer cache levels than actually exist. Guest kernels >= 6.1.156
/// backported `init_of_cache_level()` which counts cache leaves from the DT,
/// while `populate_cache_leaves()` uses CLIDR_EL1. If the DT (built from host
/// sysfs) describes different cache entries than CLIDR_EL1, the mismatch
/// causes cache sysfs entries to not be created.
///
/// We read the current (possibly fabricated) CLIDR_EL1, replace only the ctype
/// and LoC fields with values derived from sysfs, and preserve all other fields
/// (LoUU, LoUIS, ICB, Ttype). This is safe on pre-6.3 kernels where CLIDR
/// already matches sysfs — the write is skipped as a no-op.
fn override_clidr(vcpus: &[Vcpu]) -> Result<(), ConfigurationError> {
    let mut l1_caches = Vec::new();
    let mut non_l1_caches = Vec::new();
    cache_info::read_cache_config(&mut l1_caches, &mut non_l1_caches)?;

    // If sysfs reports no L1 caches, we cannot build a meaningful CLIDR.
    // Writing an all-zero CLIDR would tell the guest there are no caches,
    // which is worse than whatever KVM fabricated. Leave it alone.
    if l1_caches.is_empty() {
        warn!("No L1 caches found in sysfs, skipping CLIDR override");
        return Ok(());
    }

    let sysfs_clidr = cache_info::build_clidr_from_caches(&l1_caches, &non_l1_caches);

    let mut cur_clidr: u64 = 0;
    // Reading/writing CLIDR_EL1 via KVM_SET_ONE_REG may not be supported on
    // older kernels (pre-6.3). In that case KVM passes through the real host
    // CLIDR and the override is unnecessary, so we warn and continue.
    if let Err(e) = vcpus[0]
        .kvm_vcpu
        .fd
        .get_one_reg(regs::CLIDR_EL1, cur_clidr.as_mut_bytes())
    {
        warn!("Failed to read CLIDR_EL1, skipping override: {e}");
        return Ok(());
    }

    let new_clidr = cache_info::merge_clidr(cur_clidr, sysfs_clidr);

    if new_clidr != cur_clidr {
        for vcpu in vcpus.iter() {
            if let Err(e) = vcpu
                .kvm_vcpu
                .fd
                .set_one_reg(regs::CLIDR_EL1, new_clidr.as_bytes())
            {
                warn!(
                    "Failed to set CLIDR_EL1 to {:#x} on vCPU {}, skipping override: {e}",
                    new_clidr, vcpu.kvm_vcpu.index
                );
                return Ok(());
            }
        }
    }

    Ok(())
}

/// Returns the memory address where the kernel could be loaded.
pub fn get_kernel_start() -> u64 {
    layout::SYSTEM_MEM_START + layout::SYSTEM_MEM_SIZE
}

/// Returns initrd alignment from the guest Image's page-size flags, independently of the host.
///
/// The Image has already been validated by the kernel loader. Bits 1-2 of flags encode
/// unspecified, 4 KiB, 16 KiB or 64 KiB pages. For unspecified (including old) Images,
/// align conservatively to 64 KiB, which accommodates every supported guest granule.
pub fn initrd_alignment(kernel: &File) -> std::io::Result<usize> {
    let mut flags = [0; 8];
    kernel.read_exact_at(
        &mut flags,
        std::mem::offset_of!(linux_loader::loader::pe::arm64_image_header, flags) as u64,
    )?;

    Ok(match (u64::from_le_bytes(flags) >> 1) & 3 {
        1 => 4096,
        2 => 16384,
        _ => 65536,
    })
}

/// Returns the memory address where the initrd could be loaded, aligned for the guest kernel.
pub fn initrd_load_addr(
    guest_mem: &GuestMemoryMmap,
    initrd_size: usize,
    alignment: usize,
) -> Option<u64> {
    GuestAddress(get_fdt_addr(guest_mem))
        .checked_sub(usize_to_u64(initrd_size))
        .map(|addr| GuestAddress(align_down!(addr.raw_value(), usize_to_u64(alignment))))
        .filter(|&addr| guest_mem.address_in_range(addr))
        .map(|addr| addr.raw_value())
}

// Auxiliary function to get the address where the device tree blob is loaded.
fn get_fdt_addr(mem: &GuestMemoryMmap) -> u64 {
    // The FDT is loaded at the end of the first DRAM region.
    let dram_region = mem
        .iter()
        .find(|region| region.region_type == GuestRegionType::Dram)
        .unwrap();

    // If the memory allocated is smaller than the size allocated for the FDT,
    // we return the start of the DRAM so that
    // we allow the code to try and load the FDT.
    dram_region
        .last_addr()
        .checked_sub(layout::FDT_MAX_SIZE as u64 - 1)
        .filter(|&addr| mem.address_in_range(addr))
        .map(|addr| addr.raw_value())
        .unwrap_or(layout::DRAM_MEM_START)
}

/// Load linux kernel into guest memory.
pub fn load_kernel(
    kernel: &File,
    guest_memory: &GuestMemoryMmap,
) -> Result<EntryPoint, ConfigurationError> {
    // Need to clone the File because reading from it
    // mutates it.
    let mut kernel_file = kernel
        .try_clone()
        .map_err(|_| ConfigurationError::KernelFile)?;

    let entry_addr = Loader::load(
        guest_memory,
        Some(GuestAddress(get_kernel_start())),
        &mut kernel_file,
        None,
    )?;

    Ok(EntryPoint {
        entry_addr: entry_addr.kernel_load,
        protocol: BootProtocol::LinuxBoot,
    })
}

#[cfg(kani)]
mod verification {
    use crate::arch::aarch64::layout::{
        DRAM_MEM_START, FIRST_ADDR_PAST_64BITS_MMIO, MMIO64_MEM_START, PAST_64BITS_MMIO_SIZE,
    };
    use crate::arch::{MAX_GUEST_MEM_SIZE, arch_memory_regions};

    #[kani::proof]
    #[kani::unwind(3)]
    fn verify_arch_memory_regions() {
        let len: usize = kani::any::<usize>();
        kani::assume(len > 0);

        kani::assume(len <= MAX_GUEST_MEM_SIZE);

        let regions = arch_memory_regions(len).unwrap();

        for region in &regions {
            println!(
                "region: [{:x}:{:x})",
                region.0.0,
                region.0.0 + region.1 as u64
            );
        }

        // On Arm we have one MMIO gap that might fall within addressable ranges,
        // so we can get either 1 or 2 regions.
        assert!(regions.len() >= 1);
        assert!(regions.len() <= 2);

        // The total length of all regions is what we requested
        let actual_len = regions.iter().map(|&(_, len)| len).sum::<usize>();
        assert_eq!(actual_len, len);

        // No region overlaps the 64-bit MMIO gap
        assert!(regions.iter().all(|&(start, len)| start.0
            >= FIRST_ADDR_PAST_64BITS_MMIO + PAST_64BITS_MMIO_SIZE
            || start.0 + len as u64 <= MMIO64_MEM_START));

        // All regions start after our DRAM_MEM_START
        assert!(regions.iter().all(|&(start, _)| start.0 >= DRAM_MEM_START));

        // All regions have non-zero length
        assert!(regions.iter().all(|&(_, len)| len > 0));

        // If there's two regions, they perfectly snuggle up the 64bit MMIO gap
        if regions.len() == 2 {
            kani::cover!();

            // The very first address should be DRAM_MEM_START
            assert_eq!(regions[0].0.0, DRAM_MEM_START);
            // The first region ends at the beginning of the 64 bits gap.
            assert_eq!(regions[0].0.0 + regions[0].1 as u64, MMIO64_MEM_START);
            // The second region starts exactly after the 64 bits gap.
            assert_eq!(
                regions[1].0.0,
                FIRST_ADDR_PAST_64BITS_MMIO + PAST_64BITS_MMIO_SIZE
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::aarch64::layout::{
        DRAM_MEM_MAX_SIZE, DRAM_MEM_START, FDT_MAX_SIZE, FIRST_ADDR_PAST_64BITS_MMIO,
        MMIO64_MEM_START, PAST_64BITS_MMIO_SIZE,
    };
    use crate::test_utils::arch_mem;

    #[test]
    fn test_initrd_alignment_from_image() {
        use std::io::{Seek, SeekFrom};

        use vmm_sys_util::tempfile::TempFile;

        let mut kernel = TempFile::new().unwrap().into_file();
        // Use explicit header offsets and flag values as independent expectations.
        for (flags, alignment) in [
            (0_u64, 65536),
            (2, 4096),
            (4, 16384),
            (6, 65536),
            (0xffff_ffff_ffff_fffa, 4096),
        ] {
            kernel.write_all_at(&flags.to_le_bytes(), 24).unwrap();
            kernel.seek(SeekFrom::Start(7)).unwrap();
            assert_eq!(initrd_alignment(&kernel).unwrap(), alignment);
            assert_eq!(kernel.stream_position().unwrap(), 7);
        }
        kernel.set_len(31).unwrap();
        assert_eq!(
            initrd_alignment(&kernel).unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn test_initrd_placement() {
        for alignment in [4096, 16384, 65536] {
            // Include a memory end that is not guest-page aligned.
            for extra in [0, 123] {
                let mem = arch_mem(FDT_MAX_SIZE + 4 * 65536 + extra);
                let fdt_addr = get_fdt_addr(&mem);
                for size in [1, alignment - 1, alignment, alignment + 1] {
                    let addr = initrd_load_addr(&mem, size, alignment).unwrap();
                    assert_eq!(addr % alignment as u64, 0);
                    assert!(addr >= DRAM_MEM_START);
                    assert!(addr + size as u64 <= fdt_addr);
                    assert!(fdt_addr - (addr + size as u64) < alignment as u64);
                }
                assert_eq!(initrd_load_addr(&mem, usize::MAX, alignment), None);
                assert_eq!(
                    initrd_load_addr(&mem, 4 * 65536 + extra + 1, alignment),
                    None
                );
            }
            let mem = arch_mem(FDT_MAX_SIZE);
            assert_eq!(initrd_load_addr(&mem, 1, alignment), None);
        }
    }

    #[test]
    fn test_regions_lt_1024gb() {
        let regions = arch_memory_regions(1usize << 29).unwrap();
        assert_eq!(1, regions.len());
        assert_eq!(GuestAddress(DRAM_MEM_START), regions[0].0);
        assert_eq!(1usize << 29, regions[0].1);
    }

    #[test]
    fn test_regions_gt_1024gb() {
        let regions = arch_memory_regions(DRAM_MEM_MAX_SIZE).unwrap();
        assert_eq!(2, regions.len());
        assert_eq!(GuestAddress(DRAM_MEM_START), regions[0].0);
        assert_eq!(MMIO64_MEM_START - DRAM_MEM_START, regions[0].1 as u64);
        assert_eq!(
            GuestAddress(FIRST_ADDR_PAST_64BITS_MMIO + PAST_64BITS_MMIO_SIZE),
            regions[1].0
        );
        assert_eq!(
            DRAM_MEM_MAX_SIZE as u64 - MMIO64_MEM_START + DRAM_MEM_START,
            regions[1].1 as u64
        );
        assert!(matches!(
            arch_memory_regions(DRAM_MEM_MAX_SIZE + 1),
            Err(MemoryError::GuestMemoryTooLarge(..))
        ));
    }

    #[test]
    fn test_get_fdt_addr() {
        let mem = arch_mem(FDT_MAX_SIZE - 0x1000);
        assert_eq!(get_fdt_addr(&mem), DRAM_MEM_START);

        let mem = arch_mem(FDT_MAX_SIZE);
        assert_eq!(get_fdt_addr(&mem), DRAM_MEM_START);

        let mem = arch_mem(FDT_MAX_SIZE + 0x1000);
        assert_eq!(get_fdt_addr(&mem), 0x1000 + DRAM_MEM_START);
    }
}
