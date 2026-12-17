// Copyright 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::collections::HashSet;
use std::fmt::Debug;
use std::mem::offset_of;
use std::sync::Arc;

use kvm_bindings::*;
use kvm_ioctls::{VcpuExit, VcpuFd, VmFd};
use serde::{Deserialize, Serialize};
use vm_memory::GuestAddress;

use super::get_fdt_addr;
use super::regs::*;
use crate::arch::EntryPoint;
use crate::arch::aarch64::kvm::OptionalCapabilities;
use crate::arch::aarch64::regs::{Aarch64RegisterVec, KVM_REG_ARM64_SVE_VLS};
use crate::cpu_config::aarch64::custom_cpu_template::VcpuFeatures;
use crate::cpu_config::templates::CpuConfiguration;
use crate::logger::{IncMetric, METRICS, error, info, warn};
use crate::vcpu::{VcpuConfig, VcpuError};
use crate::vstate::bus::Bus;
use crate::vstate::memory::{Address, GuestMemoryMmap};
use crate::vstate::vcpu::VcpuEmulation;
use crate::vstate::vm::KvmVm;

/// Errors thrown while setting aarch64 registers.
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum VcpuArchError {
    /// Failed to get register {0}: {1}
    GetOneReg(u64, kvm_ioctls::Error),
    /// Failed to set register {0:#x} to value {1}: {2}
    SetOneReg(u64, String, kvm_ioctls::Error),
    /// Failed to retrieve list of registers: {0}
    GetRegList(kvm_ioctls::Error),
    /// Failed to get multiprocessor state: {0}
    GetMp(kvm_ioctls::Error),
    /// Failed to set multiprocessor state: {0}
    SetMp(kvm_ioctls::Error),
    /// Failed FamStructWrapper operation: {0}
    Fam(vmm_sys_util::fam::Error),
    /// Failed to set/get device attributes for vCPU: {0}
    DeviceAttribute(kvm_ioctls::Error),
}

/// Extract the Manufacturer ID from the host.
/// The ID is found between bits 24-31 of MIDR_EL1 register.
pub fn get_manufacturer_id_from_host() -> Option<u32> {
    let midr_el1_path = "/sys/devices/system/cpu/cpu0/regs/identification/midr_el1";
    let midr_el1 = std::fs::read_to_string(midr_el1_path).ok()?;
    let midr_el1_trimmed = midr_el1.trim_end().trim_start_matches("0x");
    let manufacturer_id = u32::from_str_radix(midr_el1_trimmed, 16).ok()?;
    Some(manufacturer_id >> 24)
}

/// Saves states of registers into `state`.
///
/// # Arguments
///
/// * `ids` - Slice of registers ids to save.
/// * `regs` - Input/Output vector of registers.
pub fn get_registers(
    vcpu_fd: &VcpuFd,
    ids: &[u64],
    regs: &mut Aarch64RegisterVec,
) -> Result<(), VcpuArchError> {
    let mut big_reg = [0_u8; 256];
    for id in ids.iter() {
        let reg_size = vcpu_fd
            .get_one_reg(*id, &mut big_reg)
            .map_err(|e| VcpuArchError::GetOneReg(*id, e))?;
        let reg_ref = Aarch64RegisterRef::new(*id, &big_reg[0..reg_size]);
        regs.push(reg_ref);
    }
    Ok(())
}

/// Errors associated with the wrappers over KVM ioctls.
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum KvmVcpuError {
    /// Error configuring the vcpu registers: {0}
    ConfigureRegisters(VcpuArchError),
    /// Error creating vcpu: {0}
    CreateVcpu(kvm_ioctls::Error),
    /// Failed to dump CPU configuration: {0}
    DumpCpuConfig(VcpuArchError),
    /// Error getting the vcpu preferred target: {0}
    GetPreferredTarget(kvm_ioctls::Error),
    /// Error initializing the vcpu: {0}
    Init(kvm_ioctls::Error),
    /// Error applying template: {0}
    ApplyCpuTemplate(VcpuArchError),
    /// Failed to restore the state of the vcpu: {0}
    RestoreState(VcpuArchError),
    /// Failed to restore the guest counters: {0}
    RestoreCounters(VcpuArchError),
    /// Failed to save the state of the vcpu: {0}
    SaveState(VcpuArchError),
    /// Found unsupported KVM_ARM_VCPU_PMU_V3 bit set in vcpu features.
    UnsupportedPmuV3,
}

/// Error type for [`KvmVcpu::configure`].
pub type KvmVcpuConfigureError = KvmVcpuError;

/// A wrapper around creating and using a kvm aarch64 vcpu.
#[derive(Debug)]
pub struct KvmVcpu {
    /// Index of vcpu.
    pub index: u8,
    /// KVM vcpu fd.
    pub fd: VcpuFd,
    /// Vcpu peripherals, such as buses
    pub peripherals: Peripherals,
    kvi: kvm_vcpu_init,
    /// IPA of steal_time region
    pub pvtime_ipa: Option<GuestAddress>,
    /// Register IDs to save, in snapshot order, and feature ID register values to preserve. Set
    /// when the vCPU is restored from a snapshot.
    pinned_regs: Option<Aarch64RegisterVec>,
}

/// Vcpu peripherals
#[derive(Default, Debug)]
pub struct Peripherals {
    /// mmio bus.
    pub mmio_bus: Option<Arc<Bus>>,
}

impl KvmVcpu {
    /// Constructs a new kvm vcpu with arch specific functionality.
    ///
    /// # Arguments
    ///
    /// * `index` - Represents the 0-based CPU index between [0, max vcpus).
    /// * `vm` - The vm to which this vcpu will get attached.
    pub fn new(index: u8, vm: &KvmVm) -> Result<Self, KvmVcpuError> {
        let kvm_vcpu = vm
            .fd()
            .create_vcpu(index.into())
            .map_err(KvmVcpuError::CreateVcpu)?;

        let mut kvi = Self::default_kvi(vm.fd())?;
        // Secondary vcpus must be powered off for boot process.
        if 0 < index {
            kvi.features[0] |= 1 << KVM_ARM_VCPU_POWER_OFF;
        }

        Ok(KvmVcpu {
            index,
            fd: kvm_vcpu,
            peripherals: Default::default(),
            kvi,
            pvtime_ipa: None,
            pinned_regs: None,
        })
    }

    /// Read the MPIDR - Multiprocessor Affinity Register.
    pub fn get_mpidr(&self) -> Result<u64, VcpuArchError> {
        // MPIDR register is 64 bit wide on aarch64
        let mut mpidr = [0_u8; 8];
        match self.fd.get_one_reg(MPIDR_EL1, &mut mpidr) {
            Err(err) => Err(VcpuArchError::GetOneReg(MPIDR_EL1, err)),
            Ok(_) => Ok(u64::from_le_bytes(mpidr)),
        }
    }

    /// Configures an aarch64 specific vcpu for booting Linux.
    ///
    /// # Arguments
    ///
    /// * `guest_mem` - The guest memory used by this microvm.
    /// * `kernel_entry_point` - Specifies the boot protocol and offset from `guest_mem` at which
    ///   the kernel starts.
    /// * `vcpu_config` - The vCPU configuration.
    pub fn configure(
        &mut self,
        guest_mem: &GuestMemoryMmap,
        kernel_entry_point: EntryPoint,
        vcpu_config: &VcpuConfig,
        optional_capabilities: &OptionalCapabilities,
    ) -> Result<(), KvmVcpuError> {
        for reg in vcpu_config.cpu_config.regs.iter() {
            self.fd.set_one_reg(reg.id, reg.as_slice()).map_err(|err| {
                KvmVcpuError::ApplyCpuTemplate(VcpuArchError::SetOneReg(
                    reg.id,
                    reg.value_str(),
                    err,
                ))
            })?;
        }

        self.setup_boot_regs(
            kernel_entry_point.entry_addr.raw_value(),
            guest_mem,
            optional_capabilities,
        )
        .map_err(KvmVcpuError::ConfigureRegisters)?;

        Ok(())
    }

    /// Initializes an aarch64 specific vcpu for booting Linux.
    ///
    /// # Arguments
    ///
    /// * `vm_fd` - The kvm `VmFd` for this microvm.
    pub fn init(&mut self, vcpu_features: &[VcpuFeatures]) -> Result<(), KvmVcpuError> {
        for feature in vcpu_features.iter() {
            let index = feature.index as usize;
            self.kvi.features[index] = feature.bitmap.apply(self.kvi.features[index]);
        }

        self.init_vcpu()?;
        self.finalize_vcpu()?;

        Ok(())
    }

    /// Creates default kvi struct based on vcpu index.
    pub fn default_kvi(vm_fd: &VmFd) -> Result<kvm_vcpu_init, KvmVcpuError> {
        let mut kvi = kvm_vcpu_init::default();
        // This reads back the kernel's preferred target type.
        vm_fd
            .get_preferred_target(&mut kvi)
            .map_err(KvmVcpuError::GetPreferredTarget)?;
        // We already checked that the capability is supported.
        kvi.features[0] |= 1 << KVM_ARM_VCPU_PSCI_0_2;

        Ok(kvi)
    }

    /// Pins subsequent snapshots to the register IDs and feature ID values in `state`.
    fn pin_saved_registers(&mut self, state: &VcpuState) {
        self.pinned_regs = Some(state.regs.clone());
        if self.index != 0 {
            return;
        }
        match self.get_all_registers_ids() {
            Ok(mut omitted_ids) => {
                let pinned_ids: HashSet<_> = state.regs.iter().map(|reg| reg.id).collect();
                omitted_ids.retain(|id| !pinned_ids.contains(id));
                if !omitted_ids.is_empty() {
                    info!(
                        "Snapshot omits {} vCPU registers that KVM reports on this host (hex): \
                         {omitted_ids:x?}",
                        omitted_ids.len()
                    );
                }
            }
            // The pin does not depend on KVM's list, so this only costs the log line.
            Err(err) => {
                warn!("Cannot list the vCPU registers that KVM reports on this host: {err}");
            }
        }

        // Log the feature ID registers whose snapshot value differs from the one KVM reports.
        // The pin does not depend on KVM's values, so failing to read one only costs the log.
        for reg in state.regs.iter().filter(|reg| is_feature_id_reg(reg.id)) {
            let mut live = [0_u8; 8];
            if let Err(err) = self.fd.get_one_reg(reg.id, &mut live) {
                let err = VcpuArchError::GetOneReg(reg.id, err);
                warn!("Cannot compare the snapshot's ID register values with the host's: {err}");
                return;
            }
            if reg.as_slice() != live.as_slice() {
                info!(
                    "Keeping the loaded snapshot's value {} of ID register {:#x}; the host \
                     kernel reports {:#018x}",
                    reg.value_str(),
                    reg.id,
                    u64::from_le_bytes(live)
                );
            }
        }
    }

    /// Save the KVM internal state.
    pub fn save_state(&self) -> Result<VcpuState, KvmVcpuError> {
        let mut state = VcpuState {
            mp_state: self.get_mpstate().map_err(KvmVcpuError::SaveState)?,
            regs: self.save_registers().map_err(KvmVcpuError::SaveState)?,
            ..Default::default()
        };
        state.mpidr = self.get_mpidr().map_err(KvmVcpuError::SaveState)?;

        state.kvi = self.kvi;
        // We don't save power off state in a snapshot, because
        // it was only needed during uVM boot process.
        // When uVM is restored, the kernel has already passed
        // the boot state and turned secondary vcpus on.
        state.kvi.features[0] &= !(1 << KVM_ARM_VCPU_POWER_OFF);

        state.pvtime_ipa = self.pvtime_ipa.map(|guest_addr| guest_addr.0);

        Ok(state)
    }

    /// Use provided state to populate KVM internal state, except for the guest counters.
    ///
    /// KVM runs the guest counters from the moment they are written, also while the vCPU is
    /// paused. They are therefore left to [`Self::restore_clock`], which the first resume of
    /// the microVM calls right before the vCPUs run.
    pub fn restore_state(&mut self, state: &VcpuState) -> Result<(), KvmVcpuError> {
        self.kvi = state.kvi;

        self.init_vcpu()?;

        // If KVM_REG_ARM64_SVE_VLS is present it needs to
        // be set before vcpu is finalized.
        if let Some(sve_vls_reg) = state
            .regs
            .iter()
            .find(|reg| reg.id == KVM_REG_ARM64_SVE_VLS)
        {
            self.set_register(sve_vls_reg)
                .map_err(KvmVcpuError::RestoreState)?;
        }

        self.finalize_vcpu()?;

        // KVM_REG_ARM64_SVE_VLS needs to be skipped after vcpu is finalized.
        // If it is present it is handled in the code above.
        // The guest counters are left to `restore_clock()`.
        for reg in state
            .regs
            .iter()
            .filter(|reg| reg.id != KVM_REG_ARM64_SVE_VLS && !is_guest_counter(reg.id))
        {
            self.set_register(reg).map_err(KvmVcpuError::RestoreState)?;
        }
        self.set_mpstate(state.mp_state)
            .map_err(KvmVcpuError::RestoreState)?;

        // Assumes that steal time memory region was set up already
        if let Some(pvtime_ipa) = state.pvtime_ipa {
            self.enable_pvtime(GuestAddress(pvtime_ipa))
                .map_err(KvmVcpuError::RestoreState)?;
        }

        self.pin_saved_registers(state);
        Ok(())
    }

    /// Restores the guest clock by writing the guest counter registers in `counters`.
    ///
    /// KVM keeps one offset per counter for the whole VM, so writing them on one vCPU moves the
    /// counters of all vCPUs. No vCPU may be running.
    pub fn restore_clock(&self, counters: &Aarch64RegisterVec) -> Result<(), KvmVcpuError> {
        for reg in counters.iter() {
            self.set_register(reg)
                .map_err(KvmVcpuError::RestoreCounters)?;
        }
        Ok(())
    }

    /// Dumps CPU configuration.
    pub fn dump_cpu_config(&self) -> Result<CpuConfiguration, KvmVcpuError> {
        let mut regs = Aarch64RegisterVec::default();
        self.get_all_registers(&mut regs)
            .map_err(KvmVcpuError::DumpCpuConfig)?;
        Ok(CpuConfiguration { regs })
    }

    /// Initializes internal vcpufd.
    fn init_vcpu(&self) -> Result<(), KvmVcpuError> {
        // Setting KVM_ARM_VCPU_PMU_V3 without initialising the PMU causes KVM
        // to crash on KVM_RUN with EINVAL.
        //
        // To properly initialise the PMU, the KVM_SET_DEVICE_ATTR ioctl must
        // be made with the flag KVM_ARM_VCPU_PMU_V3_INIT set. Firecracker
        // currently does not handle this, so we should return an error instead.
        if (self.kvi.features[0] & (1 << KVM_ARM_VCPU_PMU_V3)) != 0 {
            return Err(KvmVcpuError::UnsupportedPmuV3);
        }

        self.fd.vcpu_init(&self.kvi).map_err(KvmVcpuError::Init)?;
        Ok(())
    }

    /// Checks for SVE feature and calls `vcpu_finalize` if
    /// it is enabled.
    fn finalize_vcpu(&self) -> Result<(), KvmVcpuError> {
        if (self.kvi.features[0] & (1 << KVM_ARM_VCPU_SVE)) != 0 {
            // KVM_ARM_VCPU_SVE has value 4 so casting to i32 is safe.
            #[allow(clippy::cast_possible_wrap)]
            let feature = KVM_ARM_VCPU_SVE as i32;
            self.fd.vcpu_finalize(&feature).unwrap();
        }
        Ok(())
    }

    /// Configure relevant boot registers for a given vCPU.
    ///
    /// # Arguments
    ///
    /// * `boot_ip` - Starting instruction pointer.
    /// * `mem` - Reserved DRAM for current VM.
    /// + `optional_capabilities` - which optional capabilities are enabled that might influence
    ///   vcpu configuration
    pub fn setup_boot_regs(
        &self,
        boot_ip: u64,
        mem: &GuestMemoryMmap,
        optional_capabilities: &OptionalCapabilities,
    ) -> Result<(), VcpuArchError> {
        let kreg_off = offset_of!(kvm_regs, regs);

        // Get the register index of the PSTATE (Processor State) register.
        let pstate = offset_of!(user_pt_regs, pstate) + kreg_off;
        let id = arm64_core_reg_id!(KVM_REG_SIZE_U64, pstate);
        self.fd
            .set_one_reg(id, &PSTATE_FAULT_BITS_64.to_le_bytes())
            .map_err(|err| {
                VcpuArchError::SetOneReg(id, format!("{PSTATE_FAULT_BITS_64:#x}"), err)
            })?;

        // Other vCPUs are powered off initially awaiting PSCI wakeup.
        if self.index == 0 {
            // Setting the PC (Processor Counter) to the current program address (kernel address).
            let pc = offset_of!(user_pt_regs, pc) + kreg_off;
            let id = arm64_core_reg_id!(KVM_REG_SIZE_U64, pc);
            self.fd
                .set_one_reg(id, &boot_ip.to_le_bytes())
                .map_err(|err| VcpuArchError::SetOneReg(id, format!("{boot_ip:#x}"), err))?;

            // Last mandatory thing to set -> the address pointing to the FDT (also called DTB).
            // "The device tree blob (dtb) must be placed on an 8-byte boundary and must
            // not exceed 2 megabytes in size." -> https://www.kernel.org/doc/Documentation/arm64/booting.txt.
            // We are choosing to place it the end of DRAM. See `get_fdt_addr`.
            let regs0 = offset_of!(user_pt_regs, regs) + kreg_off;
            let id = arm64_core_reg_id!(KVM_REG_SIZE_U64, regs0);
            let fdt_addr = get_fdt_addr(mem);
            self.fd
                .set_one_reg(id, &fdt_addr.to_le_bytes())
                .map_err(|err| VcpuArchError::SetOneReg(id, format!("{fdt_addr:#x}"), err))?;

            // Reset the physical counter for the guest. This way we avoid guest reading
            // host physical counter.
            // Resetting KVM_REG_ARM_PTIMER_CNT for single vcpu is enough because there is only
            // one timer struct with offsets per VM.
            // Because the access to KVM_REG_ARM_PTIMER_CNT is only present starting 6.4 kernel,
            // we only do the reset if KVM_CAP_COUNTER_OFFSET is present as it was added
            // in the same patch series as the ability to set the KVM_REG_ARM_PTIMER_CNT register.
            // Path series which introduced the needed changes:
            // https://lore.kernel.org/all/20230330174800.2677007-1-maz@kernel.org/
            // Note: the value observed by the guest will still be above 0, because there is a delta
            // time between this resetting and first call to KVM_RUN.
            if optional_capabilities.counter_offset {
                self.fd
                    .set_one_reg(KVM_REG_ARM_PTIMER_CNT, &[0; 8])
                    .map_err(|err| {
                        VcpuArchError::SetOneReg(id, format!("{KVM_REG_ARM_PTIMER_CNT:#x}"), err)
                    })?;
            }
        }
        Ok(())
    }

    /// Saves the states of the system registers into `state`.
    ///
    /// # Arguments
    ///
    /// * `regs` - Input/Output vector of registers.
    pub fn get_all_registers(&self, state: &mut Aarch64RegisterVec) -> Result<(), VcpuArchError> {
        get_registers(&self.fd, &self.get_all_registers_ids()?, state)
    }

    /// Returns the registers to save in a snapshot. A booted vCPU saves all the registers KVM
    /// lists. A restored vCPU saves the registers of its snapshot, in the same order: feature ID
    /// registers keep their snapshot value and the other registers are read from KVM.
    fn save_registers(&self) -> Result<Aarch64RegisterVec, VcpuArchError> {
        let Some(pinned_regs) = &self.pinned_regs else {
            let mut regs = Aarch64RegisterVec::default();
            self.get_all_registers(&mut regs)?;
            return Ok(regs);
        };
        let mut regs = pinned_regs.clone();
        // Feature ID registers are read-only to the guest. When Firecracker restores one, KVM
        // may accept the snapshot value but return a normalized value on readback. Keep the
        // original: the source kernel may reject the normalized value on a return migration.
        for mut reg in regs.iter_mut().filter(|reg| !is_feature_id_reg(reg.id)) {
            self.fd
                .get_one_reg(reg.id, reg.as_mut_slice())
                .map_err(|err| VcpuArchError::GetOneReg(reg.id, err))?;
        }
        Ok(regs)
    }

    /// Returns all registers ids, including core and system
    pub fn get_all_registers_ids(&self) -> Result<Vec<u64>, VcpuArchError> {
        // Call KVM_GET_REG_LIST to get all registers available to the guest. For ArmV8 there are
        // less than 500 registers expected, resize to the reported size when necessary.
        let mut reg_list = RegList::new(500).map_err(VcpuArchError::Fam)?;

        match self.fd.get_reg_list(&mut reg_list) {
            Ok(_) => Ok(reg_list.as_slice().to_vec()),
            Err(e) => match e.errno() {
                libc::E2BIG => {
                    // resize and retry.
                    let size: usize = reg_list
                        .as_fam_struct_ref()
                        .n
                        .try_into()
                        // Safe to unwrap as Firecracker only targets 64-bit machines.
                        .unwrap();
                    reg_list = RegList::new(size).map_err(VcpuArchError::Fam)?;
                    self.fd
                        .get_reg_list(&mut reg_list)
                        .map_err(VcpuArchError::GetRegList)?;

                    Ok(reg_list.as_slice().to_vec())
                }
                _ => Err(VcpuArchError::GetRegList(e)),
            },
        }
    }

    /// Set the state of one system register.
    ///
    /// # Arguments
    ///
    /// * `reg` - Register to be set.
    pub fn set_register(&self, reg: Aarch64RegisterRef) -> Result<(), VcpuArchError> {
        self.fd
            .set_one_reg(reg.id, reg.as_slice())
            .map_err(|e| VcpuArchError::SetOneReg(reg.id, reg.value_str(), e))?;
        Ok(())
    }

    /// Get the multistate processor.
    ///
    /// # Arguments
    ///
    /// * `vcpu` - Structure for the VCPU that holds the VCPU's fd.
    pub fn get_mpstate(&self) -> Result<kvm_mp_state, VcpuArchError> {
        self.fd.get_mp_state().map_err(VcpuArchError::GetMp)
    }

    /// Set the state of the system registers.
    ///
    /// # Arguments
    ///
    /// * `state` - Structure for returning the state of the system registers.
    pub fn set_mpstate(&self, state: kvm_mp_state) -> Result<(), VcpuArchError> {
        self.fd.set_mp_state(state).map_err(VcpuArchError::SetMp)
    }

    /// Check if pvtime (steal time on ARM) is supported for vcpu
    pub fn supports_pvtime(&self) -> bool {
        let pvtime_device_attr = kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_ARM_VCPU_PVTIME_CTRL,
            attr: kvm_bindings::KVM_ARM_VCPU_PVTIME_IPA as u64,
            addr: 0,
            flags: 0,
        };

        // Use kvm_has_device_attr to check if PVTime is supported
        self.fd.has_device_attr(&pvtime_device_attr).is_ok()
    }

    /// Enables pvtime for vcpu
    pub fn enable_pvtime(&mut self, ipa: GuestAddress) -> Result<(), VcpuArchError> {
        self.pvtime_ipa = Some(ipa);

        // Use KVM syscall (kvm_set_device_attr) to register the vCPU with the steal_time region
        let vcpu_device_attr = kvm_bindings::kvm_device_attr {
            group: KVM_ARM_VCPU_PVTIME_CTRL,
            attr: KVM_ARM_VCPU_PVTIME_IPA as u64,
            addr: &ipa.0 as *const u64 as u64, // userspace address of attr data
            flags: 0,
        };

        self.fd
            .set_device_attr(&vcpu_device_attr)
            .map_err(VcpuArchError::DeviceAttribute)?;

        Ok(())
    }
}

impl Peripherals {
    /// Runs the vCPU in KVM context and handles the kvm exit reason.
    ///
    /// Returns error or enum specifying whether emulation was handled or interrupted.
    pub fn run_arch_emulation(&self, exit: VcpuExit) -> Result<VcpuEmulation, VcpuError> {
        METRICS.vcpu.failures.inc();
        error!("Unexpected exit reason on vcpu run: {:?}", exit);
        Err(VcpuError::UnhandledKvmExit(format!("{:?}", exit)))
    }
}

/// Structure holding VCPU kvm state.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct VcpuState {
    /// Multiprocessing state.
    pub mp_state: kvm_mp_state,
    /// Vcpu registers.
    pub regs: Aarch64RegisterVec,
    /// We will be using the mpidr for passing it to the VmState.
    /// The VmState will give this away for saving restoring the icc and redistributor
    /// registers.
    pub mpidr: u64,
    /// kvi states for vcpu initialization.
    pub kvi: kvm_vcpu_init,
    /// ipa for steal_time region
    pub pvtime_ipa: Option<u64>,
}

/// Whether `reg_id` is a guest counter register: the guest clock of a microVM.
fn is_guest_counter(reg_id: u64) -> bool {
    matches!(reg_id, KVM_REG_ARM_TIMER_CNT | KVM_REG_ARM_PTIMER_CNT)
}

impl VcpuState {
    /// Returns the guest counter registers saved in this state.
    pub fn counters(&self) -> Aarch64RegisterVec {
        let mut counters = Aarch64RegisterVec::default();
        for reg in self.regs.iter() {
            if is_guest_counter(reg.id) {
                counters.push(reg);
            }
        }
        counters
    }
}

/// What a paused vCPU needs to restore its guest clock, see [`KvmVcpu::restore_clock`]: the guest
/// counter registers to write.
pub type ClockRestore = Aarch64RegisterVec;

/// What a vCPU reports once its guest clock is restored.
pub type ClockRestored = ();

impl Debug for VcpuState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "kvm_mp_state: {:#x}", self.mp_state.mp_state)?;
        writeln!(f, "mpidr: {:#x}", self.mpidr)?;
        for reg in self.regs.iter() {
            writeln!(f, "{:#x} {}", reg.id, reg.value_str())?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]
    use std::os::unix::io::AsRawFd;

    use kvm_bindings::{KVM_ARM_VCPU_PSCI_0_2, KVM_REG_SIZE_U64};
    use vm_memory::GuestAddress;

    use super::*;
    use crate::arch::BootProtocol;
    use crate::arch::aarch64::layout;
    use crate::arch::aarch64::regs::Aarch64RegisterRef;
    use crate::cpu_config::aarch64::CpuConfiguration;
    use crate::cpu_config::templates::RegisterValueFilter;
    use crate::test_utils::arch_mem;
    use crate::vcpu::VcpuConfig;
    use crate::vstate::memory::Bytes;
    use crate::vstate::vcpu::tests::setup_vcpu as setup_shared_vcpu;
    use crate::vstate::vm::tests::setup_vm_with_memory;

    /// Size in bytes of the guest's MMIO load.
    pub(crate) const MMIO_LOAD_SIZE: u64 = 4;

    /// Builds a guest that loads an MMIO byte, increments a marker, then writes to MMIO.
    /// The guest runs at EL1 with the MMU off.
    pub(crate) fn setup_mmio_load_vcpu() -> (KvmVm, crate::vstate::vcpu::Vcpu) {
        let code: &[u8] = &[
            0x00, 0x00, 0x88, 0xd2, // mov x0, #0x4000 (just outside RAM)
            0xa1, 0x14, 0x80, 0xd2, // mov x1, #0xa5
            0x02, 0x00, 0x80, 0xd2, // mov x2, #0
            0x01, 0x00, 0x40, 0x39, // ldrb w1, [x0]
            0x42, 0x04, 0x00, 0x91, // add x2, x2, #1
            0x01, 0x00, 0x00, 0x39, // strb w1, [x0]
        ];
        let (vm, vcpu) = setup_shared_vcpu(0x4000);
        let entry_addr = GuestAddress(0x1000);
        vm.guest_memory().write_slice(code, entry_addr).unwrap();
        vcpu.kvm_vcpu
            .fd
            .set_one_reg(PC, &entry_addr.0.to_le_bytes())
            .unwrap();
        (vm, vcpu)
    }

    /// Returns (loaded byte, marker, PC) from x1, x2 and PC.
    pub(crate) fn read_mmio_load_regs(vcpu: &crate::vstate::vcpu::Vcpu) -> (u64, u64, u64) {
        let x =
            |n: usize| arm64_core_reg_id!(KVM_REG_SIZE_U64, offset_of!(user_pt_regs, regs) + n * 8);
        let [loaded, marker, pc] = [x(1), x(2), PC].map(|id| {
            let mut value = [0u8; 8];
            vcpu.kvm_vcpu.fd.get_one_reg(id, &mut value).unwrap();
            u64::from_le_bytes(value)
        });
        (loaded, marker, pc)
    }

    fn setup_vcpu(mem_size: usize) -> (KvmVm, KvmVcpu) {
        let (vm, mut vcpu) = setup_vcpu_no_init(mem_size);
        vcpu.init(&[]).unwrap();
        vm.setup_irqchip(1).unwrap();
        (vm, vcpu)
    }

    fn setup_vcpu_no_init(mem_size: usize) -> (KvmVm, KvmVcpu) {
        let vm = setup_vm_with_memory(mem_size);
        let vcpu = KvmVcpu::new(0, &vm).unwrap();

        (vm, vcpu)
    }

    /// Reads the virtual counter of the guest from KVM.
    fn virtual_counter(vcpu: &KvmVcpu) -> u64 {
        let mut bytes = [0; 8];
        vcpu.fd
            .get_one_reg(KVM_REG_ARM_TIMER_CNT, &mut bytes)
            .unwrap();
        u64::from_le_bytes(bytes)
    }

    #[test]
    fn test_writable_imp_id_regs() {
        // MIDR_EL1: op0=3, op1=0, CRn=0, CRm=0, op2=0.
        const MIDR_EL1: u64 = 0x6030_0000_0013_c000;
        // An arbitrary valid MIDR value (implementer Arm, part Neoverse N1).
        const FAKE_MIDR: u64 = 0x410f_d0c0;

        // `KvmVm::new` enables KVM_CAP_ARM_WRITABLE_IMP_ID_REGS when the host
        // kernel offers it, before any vCPU is created.
        let vm = setup_vm_with_memory(0x1000);
        if vm
            .fd()
            .check_extension_raw(u64::from(kvm_bindings::KVM_CAP_ARM_WRITABLE_IMP_ID_REGS))
            != 1
        {
            // Host kernel predates writable implementation ID registers
            // (Linux 6.15); there is nothing further to verify.
            return;
        }
        let mut vcpu = KvmVcpu::new(0, &vm).unwrap();
        vcpu.init(&[]).unwrap();

        let mut val = [0u8; 8];
        vcpu.fd
            .set_one_reg(MIDR_EL1, &FAKE_MIDR.to_le_bytes())
            .unwrap();
        vcpu.fd.get_one_reg(MIDR_EL1, &mut val).unwrap();
        assert_eq!(u64::from_le_bytes(val), FAKE_MIDR);
    }

    #[test]
    fn test_create_vcpu() {
        let vm = setup_vm_with_memory(0x1000);

        unsafe { libc::close(vm.fd().as_raw_fd()) };

        let err = KvmVcpu::new(0, &vm);

        // dropping vm would double close the gic fd, so leak it
        // do the drop before assertion. Otherwise if assert fails,
        // we get IO runtime error instead of assert error.
        std::mem::forget(vm);

        assert_eq!(
            err.err().unwrap().to_string(),
            "Error creating vcpu: Bad file descriptor (os error 9)".to_string()
        );
    }

    #[test]
    fn test_configure_vcpu() {
        let (vm, mut vcpu) = setup_vcpu(0x10000);
        let optional_capabilities = vm.kvm().optional_capabilities();

        let vcpu_config = VcpuConfig {
            vcpu_count: 1,
            smt: false,
            cpu_config: CpuConfiguration::default(),
        };

        vcpu.configure(
            vm.guest_memory(),
            EntryPoint {
                entry_addr: GuestAddress(crate::arch::get_kernel_start()),
                protocol: BootProtocol::LinuxBoot,
            },
            &vcpu_config,
            &optional_capabilities,
        )
        .unwrap();

        unsafe { libc::close(vcpu.fd.as_raw_fd()) };

        let err = vcpu.configure(
            vm.guest_memory(),
            EntryPoint {
                entry_addr: GuestAddress(crate::arch::get_kernel_start()),
                protocol: BootProtocol::LinuxBoot,
            },
            &vcpu_config,
            &optional_capabilities,
        );

        // dropping vcpu would double close the gic fd, so leak it
        // do the drop before assertion. Otherwise if assert fails,
        // we get IO runtime error instead of assert error.
        std::mem::forget(vcpu);

        assert_eq!(
            err.unwrap_err(),
            KvmVcpuError::ConfigureRegisters(VcpuArchError::SetOneReg(
                0x6030000000100042,
                "0x3c5".to_string(),
                kvm_ioctls::Error::new(9)
            ))
        );
    }

    #[test]
    fn test_init_vcpu() {
        let vm = setup_vm_with_memory(0x1000);
        let mut vcpu = KvmVcpu::new(0, &vm).unwrap();
        vm.setup_irqchip(1).unwrap();

        // KVM_ARM_VCPU_PSCI_0_2 is set by default.
        // we check if we can remove it.
        let vcpu_features = vec![VcpuFeatures {
            index: 0,
            bitmap: RegisterValueFilter {
                filter: 1 << KVM_ARM_VCPU_PSCI_0_2,
                value: 0,
            },
        }];
        vcpu.init(&vcpu_features).unwrap();
        assert!((vcpu.kvi.features[0] & (1 << KVM_ARM_VCPU_PSCI_0_2)) == 0)
    }

    #[test]
    fn test_pmu_v3_feature_invalid() {
        let vm = setup_vm_with_memory(0x1000);
        let mut vcpu = KvmVcpu::new(0, &vm).unwrap();
        vm.setup_irqchip(1).unwrap();

        // Firecracker does not support KVM_ARM_VCPU_PMU_V3. Check that
        // attempting to enable this feature returns an error.
        let vcpu_features = vec![VcpuFeatures {
            index: 0,
            bitmap: RegisterValueFilter {
                filter: 1 << KVM_ARM_VCPU_PMU_V3,
                value: 1 << KVM_ARM_VCPU_PMU_V3,
            },
        }];

        let res = vcpu.init(&vcpu_features);
        assert!(matches!(res.unwrap_err(), KvmVcpuError::UnsupportedPmuV3));
    }

    #[test]
    fn test_vcpu_save_restore_state() {
        let vm = setup_vm_with_memory(0x1000);
        let mut vcpu = KvmVcpu::new(0, &vm).unwrap();
        vm.setup_irqchip(1).unwrap();

        // Calling KVM_GET_REGLIST before KVM_VCPU_INIT will result in error.
        let res = vcpu.save_state();
        assert!(matches!(
            res.unwrap_err(),
            KvmVcpuError::SaveState(VcpuArchError::GetRegList(_))
        ));

        // Try to restore the register using a faulty state.
        let mut faulty_vcpu_state = VcpuState::default();

        // Try faulty kvi state
        let res = vcpu.restore_state(&faulty_vcpu_state);
        assert!(matches!(res.unwrap_err(), KvmVcpuError::Init(_)));

        // Try faulty vcpu regs
        faulty_vcpu_state.kvi = KvmVcpu::default_kvi(vm.fd()).unwrap();
        let mut regs = Aarch64RegisterVec::default();
        let mut reg = Aarch64RegisterRef::new(KVM_REG_SIZE_U64, &[0; 8]);
        reg.id = 0;
        regs.push(reg);
        faulty_vcpu_state.regs = regs;
        let res = vcpu.restore_state(&faulty_vcpu_state);
        assert!(matches!(
            res.unwrap_err(),
            KvmVcpuError::RestoreState(VcpuArchError::SetOneReg(0, _, _))
        ));

        vcpu.init(&[]).unwrap();
        let state = vcpu.save_state().expect("Cannot save state of vcpu");
        assert!(!state.regs.is_empty());
        vcpu.restore_state(&state)
            .expect("Cannot restore state of vcpu");
    }

    #[test]
    fn test_vcpu_save_restore_pinned_register_ids() {
        let (vm, mut vcpu) = setup_vcpu(0x10000);
        let vcpu_config = VcpuConfig {
            vcpu_count: 1,
            smt: false,
            cpu_config: CpuConfiguration::default(),
        };
        vcpu.configure(
            vm.guest_memory(),
            EntryPoint {
                entry_addr: GuestAddress(crate::arch::get_kernel_start()),
                protocol: BootProtocol::LinuxBoot,
            },
            &vcpu_config,
            &vm.kvm().optional_capabilities(),
        )
        .unwrap();
        let mut snapshot_state = vcpu.save_state().unwrap();
        let host_regs = std::mem::take(&mut snapshot_state.regs);
        let mut filtered_host_ids = Vec::new();
        let mut tcr = None;
        for reg in host_regs.iter().filter(|reg| reg.id != TTBR1_EL1) {
            filtered_host_ids.push(reg.id);
            if reg.id == TCR_EL1 {
                tcr = Some(reg);
            } else {
                snapshot_state.regs.push(reg);
            }
        }
        // TCR_EL1 is a plain EL1 system register, so its restore order does not matter.
        snapshot_state.regs.push(tcr.unwrap());
        let snapshot_ids: Vec<_> = snapshot_state.regs.iter().map(|reg| reg.id).collect();
        assert_ne!(snapshot_ids, filtered_host_ids);

        let (restored_vm, mut restored_vcpu) = setup_vcpu_no_init(0x10000);
        restored_vm.setup_irqchip(1).unwrap();
        restored_vcpu.restore_state(&snapshot_state).unwrap();
        let restored_state = restored_vcpu.save_state().unwrap();
        let saved_ids: Vec<_> = restored_state.regs.iter().map(|reg| reg.id).collect();
        assert_eq!(saved_ids, snapshot_ids);
    }

    #[test]
    fn test_vcpu_pinned_registers_keep_feature_id_values() {
        let (_vm, vcpu) = setup_vcpu(0x10000);
        let state = vcpu.save_state().unwrap();
        let (restored_vm, mut restored_vcpu) = setup_vcpu_no_init(0x10000);
        restored_vm.setup_irqchip(1).unwrap();
        restored_vcpu.restore_state(&state).unwrap();

        let mut snapshot_state = state.clone();
        for id in [ID_AA64PFR0_EL1, TCR_EL1] {
            let mut reg = snapshot_state
                .regs
                .iter_mut()
                .find(|reg| reg.id == id)
                .unwrap();
            reg.set_value::<u64, 8>(reg.value::<u64, 8>() ^ 1);
        }
        // The changed values are only pinned; neither is written into KVM.
        restored_vcpu.pin_saved_registers(&snapshot_state);
        let pinned_state = restored_vcpu.save_state().unwrap();
        let value = |state: &VcpuState, id| {
            state
                .regs
                .iter()
                .find(|reg| reg.id == id)
                .unwrap()
                .value::<u64, 8>()
        };
        assert_eq!(
            value(&pinned_state, ID_AA64PFR0_EL1),
            value(&snapshot_state, ID_AA64PFR0_EL1)
        );
        assert_eq!(value(&pinned_state, TCR_EL1), value(&state, TCR_EL1));
        assert_ne!(
            value(&pinned_state, TCR_EL1),
            value(&snapshot_state, TCR_EL1)
        );
    }

    #[test]
    fn test_restore_clock() {
        let (_vm, vcpu) = setup_vcpu(0x10000);
        let counters = vcpu.save_state().unwrap().counters();
        // The virtual counter is always saved, the physical one only by hosts that expose it.
        assert!(counters.iter().any(|reg| reg.id == KVM_REG_ARM_TIMER_CNT));
        assert!(
            counters
                .iter()
                .all(|reg| matches!(reg.id, KVM_REG_ARM_TIMER_CNT | KVM_REG_ARM_PTIMER_CNT))
        );
        let saved = counters
            .iter()
            .find(|reg| reg.id == KVM_REG_ARM_TIMER_CNT)
            .unwrap()
            .value::<u64, 8>();

        // Move the virtual counter far from the saved value: where it runs before the guest
        // clock is restored has nothing to do with the snapshot.
        let far = saved + (1 << 50);
        vcpu.fd
            .set_one_reg(KVM_REG_ARM_TIMER_CNT, &far.to_le_bytes())
            .unwrap();
        assert!(virtual_counter(&vcpu) >= far);

        vcpu.restore_clock(&counters).unwrap();
        let elapsed = virtual_counter(&vcpu) - saved;
        // Only the time spent in this test separates the two values, far less than 2^32 ticks.
        assert!(
            elapsed < 1 << 32,
            "counter is {elapsed} ticks past the saved value"
        );
    }

    #[test]
    fn test_restore_state_leaves_guest_counters() {
        let (_vm, vcpu) = setup_vcpu(0x10000);
        let mut state = vcpu.save_state().unwrap();
        // A snapshot whose virtual counter is far from the one of a VM created a moment ago.
        let saved: u64 = 1 << 50;
        state
            .regs
            .iter_mut()
            .find(|reg| reg.id == KVM_REG_ARM_TIMER_CNT)
            .unwrap()
            .set_value::<u64, 8>(saved);

        // Restoring the state does not write the virtual counter: it still counts from the
        // creation of the vCPU.
        let (restored_vm, mut restored_vcpu) = setup_vcpu_no_init(0x10000);
        restored_vm.setup_irqchip(1).unwrap();
        restored_vcpu.restore_state(&state).unwrap();
        assert!(virtual_counter(&restored_vcpu) < saved);

        // Restoring the clock does.
        restored_vcpu.restore_clock(&state.counters()).unwrap();
        let elapsed = virtual_counter(&restored_vcpu) - saved;
        assert!(
            elapsed < 1 << 32,
            "counter is {elapsed} ticks past the saved value"
        );
    }

    #[test]
    fn test_dump_cpu_config_before_init() {
        // Test `dump_cpu_config()` before `KVM_VCPU_INIT`.
        //
        // This should fail with ENOEXEC.
        // https://elixir.bootlin.com/linux/v5.10.176/source/arch/arm64/kvm/arm.c#L1165
        let vm = setup_vm_with_memory(0x1000);
        let vcpu = KvmVcpu::new(0, &vm).unwrap();
        vm.setup_irqchip(1).unwrap();

        vcpu.dump_cpu_config().unwrap_err();
    }

    #[test]
    fn test_dump_cpu_config_after_init() {
        // Test `dump_cpu_config()` after `KVM_VCPU_INIT`.
        let vm = setup_vm_with_memory(0x1000);
        let mut vcpu = KvmVcpu::new(0, &vm).unwrap();
        vm.setup_irqchip(1).unwrap();
        vcpu.init(&[]).unwrap();

        vcpu.dump_cpu_config().unwrap();
    }

    #[test]
    fn test_setup_non_boot_vcpu() {
        let vm = setup_vm_with_memory(0x1000);
        let mut vcpu1 = KvmVcpu::new(0, &vm).unwrap();
        vcpu1.init(&[]).unwrap();
        let mut vcpu2 = KvmVcpu::new(1, &vm).unwrap();
        vcpu2.init(&[]).unwrap();
    }

    #[test]
    fn test_get_valid_regs() {
        // Test `get_regs()` with valid register IDs.
        // - X0: 0x6030 0000 0010 0000
        // - X1: 0x6030 0000 0010 0002
        let (_, vcpu) = setup_vcpu(0x10000);
        let reg_list = Vec::<u64>::from([0x6030000000100000, 0x6030000000100002]);
        get_registers(&vcpu.fd, &reg_list, &mut Aarch64RegisterVec::default()).unwrap();
    }

    #[test]
    fn test_get_invalid_regs() {
        // Test `get_regs()` with invalid register IDs.
        let (_, vcpu) = setup_vcpu(0x10000);
        let reg_list = Vec::<u64>::from([0x6030000000100001, 0x6030000000100003]);
        get_registers(&vcpu.fd, &reg_list, &mut Aarch64RegisterVec::default()).unwrap_err();
    }

    #[test]
    fn test_setup_regs() {
        let (vm, vcpu) = setup_vcpu_no_init(0x10000);
        let mem = arch_mem(layout::FDT_MAX_SIZE + 0x1000);
        let optional_capabilities = vm.kvm().optional_capabilities();

        let res = vcpu.setup_boot_regs(0x0, &mem, &optional_capabilities);
        assert!(matches!(
            res.unwrap_err(),
            VcpuArchError::SetOneReg(0x6030000000100042, _, _)
        ));

        vcpu.init_vcpu().unwrap();

        vcpu.setup_boot_regs(0x0, &mem, &optional_capabilities)
            .unwrap();

        // Check that the register is reset on compatible kernels.
        // Because there is a delta in time between we reset the register and time we
        // read it, we cannot compare with 0. Instead we compare it with meaningfully
        // small value.
        if optional_capabilities.counter_offset {
            let mut reg_bytes = [0_u8; 8];
            vcpu.fd.get_one_reg(SYS_CNTPCT_EL0, &mut reg_bytes).unwrap();
            let counter_value = u64::from_le_bytes(reg_bytes);

            // We are reading the SYS_CNTPCT_EL0 right after resetting it.
            // If reset did happen successfully, the value should be quite small when we read it.
            // If the reset did not happen, the value will be same as on the host and it surely
            // will be more that `max_value`. Measurements show that usually value is close
            // to 1000. Use bigger `max_value` just in case.
            let max_value = 10_000;

            assert!(counter_value < max_value);
        }
    }

    #[test]
    fn test_read_mpidr() {
        let (_, vcpu) = setup_vcpu_no_init(0x10000);

        // Must fail when vcpu is not initialized yet.
        let res = vcpu.get_mpidr();
        assert!(matches!(
            res.unwrap_err(),
            VcpuArchError::GetOneReg(MPIDR_EL1, _)
        ));
        vcpu.init_vcpu().unwrap();

        assert_eq!(vcpu.get_mpidr().unwrap(), 0x8000_0000);
    }

    #[test]
    fn test_get_set_regs() {
        let (_, vcpu) = setup_vcpu_no_init(0x10000);

        // Must fail when vcpu is not initialized yet.
        let mut regs = Aarch64RegisterVec::default();
        let res = vcpu.get_all_registers(&mut regs);
        assert!(matches!(res.unwrap_err(), VcpuArchError::GetRegList(_)));
        vcpu.init_vcpu().unwrap();

        vcpu.get_all_registers(&mut regs).unwrap();
        for reg in regs.iter() {
            vcpu.set_register(reg).unwrap();
        }
    }

    #[test]
    fn test_mpstate() {
        use std::os::unix::io::AsRawFd;

        let (_, vcpu) = setup_vcpu(0x10000);

        let res = vcpu.get_mpstate();
        vcpu.set_mpstate(res.unwrap()).unwrap();

        unsafe { libc::close(vcpu.fd.as_raw_fd()) };

        let res = vcpu.get_mpstate();
        assert!(matches!(res, Err(VcpuArchError::GetMp(_))), "{:?}", res);

        let res = vcpu.set_mpstate(kvm_mp_state::default());

        // dropping vcpu would double close the fd, so leak it
        // do the drop before assertion. Otherwise if assert fails,
        // we get IO runtime error instead of assert error.
        std::mem::forget(vcpu);

        assert!(matches!(res, Err(VcpuArchError::SetMp(_))), "{:?}", res);
    }

    #[test]
    fn test_vcpu_state_debug() {
        let mut state = VcpuState {
            mpidr: 0x8000_0000,
            ..Default::default()
        };
        // Bytes below 0x10 make sure that each byte is printed as two digits.
        state.regs.push(Aarch64RegisterRef::new(
            KVM_REG_ARM_PTIMER_CNT,
            &0x0000_0000_3a0b_c45a_u64.to_le_bytes(),
        ));

        assert_eq!(
            format!("{state:?}"),
            "kvm_mp_state: 0x0\nmpidr: 0x80000000\n0x603000000013df01 0x000000003a0bc45a\n"
        );
    }
}
