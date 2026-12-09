// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Debug;
use std::sync::Arc;

use kvm_bindings::nested::KvmNestedStateBuffer;
use kvm_bindings::{
    CpuId, KVM_MAX_CPUID_ENTRIES, KVM_REG_GUEST_SSP, KVM_VCPU_TSC_CTRL, KVM_VCPU_TSC_OFFSET, KVMIO,
    Msrs, Xsave, kvm_debugregs, kvm_device_attr, kvm_lapic_state, kvm_mp_state, kvm_regs,
    kvm_sregs, kvm_vcpu_events, kvm_x86_reg_kvm, kvm_xcrs, kvm_xsave, kvm_xsave2,
};
use kvm_ioctls::{VcpuExit, VcpuFd};
use serde::{Deserialize, Serialize};
use vmm_sys_util::errno;
use vmm_sys_util::fam::{self, FamStruct};
use vmm_sys_util::ioctl::ioctl_with_ref;
use vmm_sys_util::ioctl_iow_nr;

use crate::arch::EntryPoint;
use crate::arch::x86_64::generated::msr_index::{MSR_IA32_TSC, MSR_IA32_TSC_DEADLINE};
use crate::arch::x86_64::interrupts;
use crate::arch::x86_64::msr::{MsrError, create_boot_msr_entries};
use crate::arch::x86_64::regs::{SetupFpuError, SetupRegistersError, SetupSpecialRegistersError};
use crate::cpu_config::x86_64::cpuid::common::{
    SHSTK_BITINDEX, cpuid_has_nested_virt, cpuid_is_feature_set,
};
use crate::cpu_config::x86_64::{CpuConfiguration, cpuid};
use crate::logger::{IncMetric, METRICS, error, info, warn};
use crate::vstate::bus::Bus;
use crate::vstate::memory::GuestMemoryMmap;
use crate::vstate::vcpu::{VcpuEmulation, VcpuError};
use crate::vstate::vm::KvmVm;

// Tolerance for TSC frequency expected variation.
// The value of 250 parts per million is based on
// the QEMU approach, more details here:
// https://bugzilla.redhat.com/show_bug.cgi?id=1839095
const TSC_KHZ_TOL_NUMERATOR: i64 = 250;
const TSC_KHZ_TOL_DENOMINATOR: i64 = 1_000_000;

// kvm-ioctls only exposes vCPU device-attribute accessors on aarch64.
#[allow(missing_docs)]
mod ioctls {
    use super::*;
    ioctl_iow_nr!(KVM_SET_DEVICE_ATTR, KVMIO, 0xe1, kvm_device_attr);
    ioctl_iow_nr!(KVM_GET_DEVICE_ATTR, KVMIO, 0xe2, kvm_device_attr);
    ioctl_iow_nr!(KVM_HAS_DEVICE_ATTR, KVMIO, 0xe3, kvm_device_attr);
}

/// Keep these MSRs last for older readers that restore the chunks in order.
const DEFERRED_MSRS: [u32; 1] = [
    // MSR_IA32_TSC_DEADLINE must be restored after MSR_IA32_TSC, otherwise we risk "losing" timer
    // interrupts across the snapshot restore boundary (due to KVM querying MSR_IA32_TSC upon
    // writes to the TSC_DEADLINE MSR to determine whether it needs to prime a timer - if
    // MSR_IA32_TSC is not initialized correctly, it can wrongly assume no timer needs to be
    // primed, or the timer can be initialized with a wrong expiry).
    MSR_IA32_TSC_DEADLINE,
];

/// Errors associated with the wrappers over KVM ioctls.
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum KvmVcpuError {
    /// Failed to convert `kvm_bindings::CpuId` to `Cpuid`: {0}
    ConvertCpuidType(#[from] cpuid::CpuidTryFromKvmCpuid),
    /// Failed FamStructWrapper operation: {0}
    Fam(#[from] vmm_sys_util::fam::Error),
    /// Failed to get dumpable MSR index list: {0}
    GetMsrsToDump(#[from] crate::arch::x86_64::msr::MsrError),
    /// Cannot open the VCPU file descriptor: {0}
    VcpuFd(kvm_ioctls::Error),
    /// Failed to get KVM vcpu debug regs: {0}
    VcpuGetDebugRegs(kvm_ioctls::Error),
    /// Failed to get KVM vcpu lapic: {0}
    VcpuGetLapic(kvm_ioctls::Error),
    /// Failed to get KVM vcpu mp state: {0}
    VcpuGetMpState(kvm_ioctls::Error),
    /// Failed to get KVM vcpu nested state: {0}
    VcpuGetNestedState(kvm_ioctls::Error),
    /// Failed to get KVM vcpu msr: {0:#x}
    VcpuGetMsr(u32),
    /// Failed to get KVM vcpu msrs: {0}
    VcpuGetMsrs(kvm_ioctls::Error),
    /// Failed to get KVM vcpu regs: {0}
    VcpuGetRegs(kvm_ioctls::Error),
    /// Failed to get KVM vcpu sregs: {0}
    VcpuGetSregs(kvm_ioctls::Error),
    /// Failed to get KVM vcpu event: {0}
    VcpuGetVcpuEvents(kvm_ioctls::Error),
    /// Failed to get KVM vcpu shadow stack pointer: {0}
    VcpuGetGuestSsp(errno::Error),
    /// Failed to get KVM vcpu xcrs: {0}
    VcpuGetXcrs(kvm_ioctls::Error),
    /// Failed to get KVM vcpu xsave via KVM_GET_XSAVE: {0}
    VcpuGetXsave(kvm_ioctls::Error),
    /// Failed to get KVM vcpu xsave via KVM_GET_XSAVE2: {0}
    VcpuGetXsave2(kvm_ioctls::Error),
    /// Failed to get KVM vcpu cpuid: {0}
    VcpuGetCpuid(kvm_ioctls::Error),
    /// Failed to get KVM TSC frequency: {0}
    VcpuGetTsc(kvm_ioctls::Error),
    /// Failed to set KVM vcpu cpuid: {0}
    VcpuSetCpuid(kvm_ioctls::Error),
    /// Failed to set KVM vcpu debug regs: {0}
    VcpuSetDebugRegs(kvm_ioctls::Error),
    /// Failed to set KVM vcpu lapic: {0}
    VcpuSetLapic(kvm_ioctls::Error),
    /// Failed to set KVM vcpu mp state: {0}
    VcpuSetMpState(kvm_ioctls::Error),
    /// Failed to set KVM vcpu nested state: {0}
    VcpuSetNestedState(kvm_ioctls::Error),
    /// Failed to set KVM vcpu msrs: {0}
    VcpuSetMsrs(kvm_ioctls::Error),
    /// Failed to set all KVM MSRs for this vCPU. Only a partial write was done.
    VcpuSetMsrsIncomplete,
    /// Failed to set KVM vcpu regs: {0}
    VcpuSetRegs(kvm_ioctls::Error),
    /// Failed to set KVM vcpu sregs: {0}
    VcpuSetSregs(kvm_ioctls::Error),
    /// Failed to set KVM vcpu event: {0}
    VcpuSetVcpuEvents(kvm_ioctls::Error),
    /// Failed to set KVM vcpu shadow stack pointer: {0}
    VcpuSetGuestSsp(errno::Error),
    /// Failed to set KVM vcpu xcrs: {0}
    VcpuSetXcrs(kvm_ioctls::Error),
    /// Failed to set KVM vcpu xsave: {0}
    VcpuSetXsave(kvm_ioctls::Error),
    /// Failed to restore the guest TSC: {0}
    RestoreTsc(kvm_ioctls::Error),
}

/// Error type for [`KvmVcpu::get_tsc_khz`] and [`KvmVcpu::is_tsc_scaling_required`].
#[derive(Debug, thiserror::Error, derive_more::From, Eq, PartialEq)]
#[error("{0}")]
pub struct GetTscError(vmm_sys_util::errno::Error);

/// Error type for [`KvmVcpu::set_tsc_khz`].
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
#[error("{0}")]
pub struct SetTscError(#[from] kvm_ioctls::Error);

/// Errors associated with configuring an x86_64 vCPU.
#[derive(Debug, thiserror::Error, displaydoc::Display, Eq, PartialEq)]
pub enum KvmVcpuConfigureError {
    /// Failed to convert `Cpuid` to `kvm_bindings::CpuId`: {0}
    ConvertCpuidType(#[from] vmm_sys_util::fam::Error),
    /// Failed to apply modifications to CPUID: {0}
    NormalizeCpuidError(#[from] cpuid::NormalizeCpuidError),
    /// Failed to set CPUID: {0}
    SetCpuid(#[from] vmm_sys_util::errno::Error),
    /// Failed to set MSRs: {0}
    SetMsrs(#[from] MsrError),
    /// Failed to setup registers: {0}
    SetupRegisters(#[from] SetupRegistersError),
    /// Failed to setup FPU: {0}
    SetupFpu(#[from] SetupFpuError),
    /// Failed to setup special registers: {0}
    SetupSpecialRegisters(#[from] SetupSpecialRegistersError),
    /// Failed to configure LAPICs: {0}
    SetLint(#[from] interrupts::InterruptError),
}

/// A wrapper around creating and using a kvm x86_64 vcpu.
#[derive(Debug)]
pub struct KvmVcpu {
    /// Index of vcpu.
    pub index: u8,
    /// KVM vcpu fd.
    pub fd: VcpuFd,
    /// Vcpu peripherals, such as buses
    pub peripherals: Peripherals,
    /// MSR indices to save, in order. Boot extends the host list with the MSRs that the CPU
    /// template or guest CPUID add; restore replaces it with the snapshot's list.
    msrs_to_save: Vec<u32>,
    /// Size in bytes requiring to hold the dynamically-sized `kvm_xsave` struct.
    ///
    /// `None` if `KVM_CAP_XSAVE2` not supported.
    xsave2_size: Option<usize>,
    /// Whether KVM exposes the TSC offset of this vCPU.
    ///
    /// Probed at creation, as the seccomp filter of the vCPU thread does not allow the probe.
    tsc_offset_attr: bool,
    kvm_has_nested_virt: bool,
}

/// Vcpu peripherals
#[derive(Default, Debug)]
pub struct Peripherals {
    /// Pio bus.
    pub pio_bus: Option<Arc<Bus>>,
    /// Mmio bus.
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
            .map_err(KvmVcpuError::VcpuFd)?;
        let tsc_offset_attr = Self::probe_tsc_offset_attr(&kvm_vcpu);

        Ok(KvmVcpu {
            index,
            fd: kvm_vcpu,
            peripherals: Default::default(),
            msrs_to_save: vm.msrs_to_save().to_vec(),
            xsave2_size: vm.xsave2_size(),
            tsc_offset_attr,
            kvm_has_nested_virt: cpuid_has_nested_virt(&vm.kvm().supported_cpuid),
        })
    }

    /// Normalizes and configures CPUID for this vCPU.
    ///
    /// Returns the KVM CPUID representation installed on the vCPU.
    ///
    /// # Arguments
    ///
    /// * `cpuid` - The shared guest CPUID configuration.
    /// * `vcpu_count` - The total number of logical vCPUs.
    /// * `smt` - Whether simultaneous multithreading is enabled.
    ///
    /// # Errors
    ///
    /// Returns an error if CPUID cannot be normalized, converted, or installed on the vCPU.
    pub fn configure_cpuid(
        &self,
        cpuid: &cpuid::Cpuid,
        vcpu_count: u8,
        smt: bool,
    ) -> Result<CpuId, KvmVcpuConfigureError> {
        let mut cpuid = cpuid.clone();

        cpuid.normalize(
            // The index of the current logical CPU in the range [0..cpu_count].
            self.index,
            // The total number of logical CPUs.
            vcpu_count,
            // The number of bits needed to enumerate logical CPUs per core.
            u8::from(vcpu_count > 1 && smt),
        )?;

        let kvm_cpuid = CpuId::try_from(cpuid)?;
        self.fd
            .set_cpuid2(&kvm_cpuid)
            .map_err(KvmVcpuConfigureError::SetCpuid)?;

        Ok(kvm_cpuid)
    }

    /// Configures CPU template and Linux boot MSRs for this vCPU.
    ///
    /// `configured_cpuid` must be the CPUID installed on this vCPU.
    ///
    /// # Arguments
    ///
    /// * `msrs` - The CPU template MSR values to configure and save in snapshots.
    /// * `configured_cpuid` - The value returned by [`Self::configure_cpuid`] for this vCPU.
    ///
    /// # Errors
    ///
    /// Returns an error if the MSRs cannot be installed on the vCPU.
    pub fn configure_msrs_for_boot(
        &mut self,
        msrs: &BTreeMap<u32, u64>,
        configured_cpuid: &CpuId,
    ) -> Result<(), KvmVcpuConfigureError> {
        let mut msrs = msrs.clone();
        self.msrs_to_save.extend(msrs.keys());

        create_boot_msr_entries().into_iter().for_each(|entry| {
            msrs.insert(entry.index, entry.data);
        });

        // TODO - Add/amend MSRs for vCPUs based on cpu_config
        // By this point the Guest CPUID is established. Some CPU features require MSRs
        // to configure and interact with those features. If a MSR is writable from
        // inside the Guest, or is changed by KVM or Firecracker on behalf of the Guest,
        // then we will need to save it every time we take a snapshot, and restore its
        // value when we restore the microVM since the Guest may need that value.
        // Since CPUID tells us what features are enabled for the Guest, we can infer
        // the extra MSRs that we need to save based on a dependency map.
        // NOTE: Some MSRs depend on values of other MSRs. This dependency will need to
        // be implemented.

        // By this point we know that at snapshot, the list of MSRs we need to
        // save is `architectural MSRs` + `MSRs inferred through CPUID` + `other
        // MSRs defined by the template`

        let extra_msrs =
            cpuid::common::msrs_to_save_by_cpuid(configured_cpuid, self.kvm_has_nested_virt);
        self.msrs_to_save.extend(extra_msrs);

        let kvm_msrs = msrs
            .into_iter()
            .map(|entry| kvm_bindings::kvm_msr_entry {
                index: entry.0,
                data: entry.1,
                ..Default::default()
            })
            .collect::<Vec<_>>();

        crate::arch::x86_64::msr::set_msrs(&self.fd, &kvm_msrs)?;
        Ok(())
    }

    /// Configures the remaining Linux boot state after CPUID and MSRs for this vCPU.
    ///
    /// # Arguments
    ///
    /// * `guest_mem` - The guest memory used by the microVM.
    /// * `kernel_entry_point` - The boot protocol and guest address of the kernel entry point.
    ///
    /// # Errors
    ///
    /// Returns an error if the register, FPU, special register, or LINT setup fails.
    pub fn configure_boot_state(
        &self,
        guest_mem: &GuestMemoryMmap,
        kernel_entry_point: EntryPoint,
    ) -> Result<(), KvmVcpuConfigureError> {
        crate::arch::x86_64::regs::setup_regs(&self.fd, kernel_entry_point)?;
        crate::arch::x86_64::regs::setup_fpu(&self.fd)?;
        crate::arch::x86_64::regs::setup_sregs(guest_mem, &self.fd, kernel_entry_point.protocol)?;
        crate::arch::x86_64::interrupts::set_lint(&self.fd)?;
        Ok(())
    }

    /// Sets a Port Mapped IO bus for this vcpu.
    pub fn set_pio_bus(&mut self, pio_bus: Arc<Bus>) {
        self.peripherals.pio_bus = Some(pio_bus);
    }

    /// Calls KVM_KVMCLOCK_CTRL to avoid guest soft lockup watchdog panics on resume.
    /// See https://docs.kernel.org/virt/kvm/api.html .
    pub fn kvmclock_ctrl(&self) {
        // We do not want to fail if the call is not successful, because that may be acceptable
        // depending on the workload. For example, EINVAL is returned if kvm-clock is not
        // activated (e.g., no-kvmclock is specified in the guest kernel parameter).
        // https://elixir.bootlin.com/linux/v6.17.5/source/arch/x86/kvm/x86.c#L5736-L5737
        if let Err(err) = self.fd.kvmclock_ctrl() {
            METRICS.vcpu.kvmclock_ctrl_fails.inc();
            warn!("KVM_KVMCLOCK_CTRL call failed {}", err);
        }
    }

    /// Get the current XSAVE state for this vCPU.
    ///
    /// The C `kvm_xsave` struct was extended by adding a flexible array member (FAM) in the end
    /// to support variable-sized XSTATE buffer.
    ///
    /// https://elixir.bootlin.com/linux/v6.13.6/source/arch/x86/include/uapi/asm/kvm.h#L381
    /// ```c
    /// struct kvm_xsave {
    ///         __u32 region[1024];
    ///         __u32 extra[];
    /// };
    /// ```
    ///
    /// As shown above, the C `kvm_xsave` struct does not have any field for the size of itself or
    /// the length of its FAM. The required size (in bytes) of `kvm_xsave` struct can be retrieved
    /// via `KVM_CHECK_EXTENSION(KVM_CAP_XSAVE2)`.
    ///
    /// kvm-bindings defines `kvm_xsave2` struct that wraps the `kvm_xsave` struct to have `len`
    /// field that indicates the number of FAM entries (i.e. `extra`), it also defines `Xsave` as
    /// a `FamStructWrapper` of `kvm_xsave2`.
    ///
    /// https://github.com/rust-vmm/kvm/blob/68fff5491703bf32bd35656f7ba994a4cae9ea7d/kvm-bindings/src/x86_64/fam_wrappers.rs#L106
    /// ```rs
    /// pub struct kvm_xsave2 {
    ///     pub len: usize,
    ///     pub xsave: kvm_xsave,
    /// }
    /// ```
    fn get_xsave(&self) -> Result<Xsave, KvmVcpuError> {
        match self.xsave2_size {
            // if `KVM_CAP_XSAVE2` supported
            Some(xsave2_size) => {
                // Convert the `kvm_xsave` size in bytes to the length of FAM (i.e. `extra`).
                let fam_len =
                    // Size of the FAM (`extra`) area. `KVM_CHECK_EXTENSION(KVM_CAP_XSAVE2)`
                    // reports at least the size of `kvm_xsave` without the FAM area.
                    xsave2_size.strict_sub(std::mem::size_of::<kvm_xsave>())
                    // Divide by the size of FAM (`extra`) entry (i.e. `__u32`).
                    .div_ceil(std::mem::size_of::<<kvm_xsave2 as FamStruct>::Entry>());
                let mut xsave = Xsave::new(fam_len).map_err(KvmVcpuError::Fam)?;
                // SAFETY: Safe because `xsave` is allocated with enough size to save XSTATE.
                unsafe { self.fd.get_xsave2(&mut xsave) }.map_err(KvmVcpuError::VcpuGetXsave2)?;
                Ok(xsave)
            }
            // if `KVM_CAP_XSAVE2` not supported
            None => Ok(
                // SAFETY: The content is correctly laid out.
                unsafe {
                    Xsave::from_raw(vec![kvm_xsave2 {
                        // Note that `len` is the number of FAM (`extra`) entries that didn't exist
                        // on older kernels not supporting `KVM_CAP_XSAVE2`. Thus, it's always zero.
                        len: 0,
                        xsave: self.fd.get_xsave().map_err(KvmVcpuError::VcpuGetXsave)?,
                    }])
                },
            ),
        }
    }

    /// Get the current TSC frequency for this vCPU.
    ///
    /// # Errors
    ///
    /// When [`kvm_ioctls::VcpuFd::get_tsc_khz`] errors.
    pub fn get_tsc_khz(&self) -> Result<u32, GetTscError> {
        let res = self.fd.get_tsc_khz()?;
        Ok(res)
    }

    /// Whether KVM supports directly accessing this vCPU's TSC offset.
    pub fn supports_tsc_offset_attr(&self) -> bool {
        self.tsc_offset_attr
    }

    /// Asks KVM whether it supports directly accessing the TSC offset of a vCPU.
    fn probe_tsc_offset_attr(fd: &VcpuFd) -> bool {
        let attr = kvm_device_attr {
            group: KVM_VCPU_TSC_CTRL,
            attr: u64::from(KVM_VCPU_TSC_OFFSET),
            ..Default::default()
        };
        // SAFETY: The vCPU fd and attribute are valid, and HAS_DEVICE_ATTR ignores addr.
        unsafe { ioctl_with_ref(fd, ioctls::KVM_HAS_DEVICE_ATTR(), &attr) == 0 }
    }

    /// Read this vCPU's TSC offset relative to the host TSC.
    pub fn get_tsc_offset(&self) -> Result<i64, errno::Error> {
        let mut offset = 0_i64;
        let attr = kvm_device_attr {
            group: KVM_VCPU_TSC_CTRL,
            attr: u64::from(KVM_VCPU_TSC_OFFSET),
            addr: std::ptr::from_mut(&mut offset) as u64,
            ..Default::default()
        };
        // SAFETY: The attribute points to a writable i64 that lives through the ioctl.
        let ret = unsafe { ioctl_with_ref(&self.fd, ioctls::KVM_GET_DEVICE_ATTR(), &attr) };
        if ret != 0 {
            return Err(errno::Error::last());
        }
        Ok(offset)
    }

    /// Set this vCPU's TSC offset while the vCPU is not running.
    pub fn set_tsc_offset(&self, offset: i64) -> Result<(), errno::Error> {
        let attr = kvm_device_attr {
            group: KVM_VCPU_TSC_CTRL,
            attr: u64::from(KVM_VCPU_TSC_OFFSET),
            addr: std::ptr::from_ref(&offset) as u64,
            ..Default::default()
        };
        // SAFETY: The attribute points to a readable i64 that lives through the ioctl.
        let ret = unsafe { ioctl_with_ref(&self.fd, ioctls::KVM_SET_DEVICE_ATTR(), &attr) };
        if ret != 0 {
            return Err(errno::Error::last());
        }
        Ok(())
    }

    /// Reads one MSR of this vCPU.
    fn get_msr(&self, index: u32) -> Result<u64, KvmVcpuError> {
        let msrs = self.get_msr_chunk(std::iter::once(index), 1)?;
        Ok(msrs.as_slice()[0].data)
    }

    /// Writes `msrs` to this vCPU, failing unless KVM takes every one of them.
    fn set_msrs(&self, msrs: &Msrs) -> Result<(), KvmVcpuError> {
        let nmsrs = self.fd.set_msrs(msrs).map_err(KvmVcpuError::VcpuSetMsrs)?;
        if nmsrs < msrs.as_fam_struct_ref().nmsrs as usize {
            return Err(KvmVcpuError::VcpuSetMsrsIncomplete);
        }
        Ok(())
    }

    /// Writes one MSR of this vCPU.
    fn set_msr(&self, index: u32, data: u64) -> Result<(), KvmVcpuError> {
        self.set_msrs(&Msrs::from_entries(&[kvm_bindings::kvm_msr_entry {
            index,
            data,
            ..Default::default()
        }])?)
    }

    /// Restores the guest clock of this vCPU: moves its TSC back to its value in a snapshot, and
    /// arms the TSC deadline timer from there.
    ///
    /// Returns the resulting TSC offset where KVM exposes it. The vCPU must not be running.
    pub fn restore_clock(&self, restore: &TscRestore) -> Result<Option<i64>, KvmVcpuError> {
        let (offset, deadline) = match *restore {
            // Shift the TSC offset by however far the guest TSC ran past the saved value.
            TscRestore::Rewind(state) if self.tsc_offset_attr => {
                let ahead = self.get_msr(MSR_IA32_TSC)?.wrapping_sub(state.tsc);
                let offset = self
                    .get_tsc_offset()
                    .map_err(KvmVcpuError::RestoreTsc)?
                    .wrapping_sub_unsigned(ahead);
                self.set_tsc_offset(offset)
                    .map_err(KvmVcpuError::RestoreTsc)?;
                (Some(offset), state.deadline)
            }
            // KVM takes a write within a second of the running TSC as a request to synchronize
            // the vCPUs and ignores its value, so move the TSC far away first.
            TscRestore::Rewind(state) => {
                self.set_msr(MSR_IA32_TSC, state.tsc.wrapping_add(1 << 62))?;
                self.set_msr(MSR_IA32_TSC, state.tsc)?;
                (None, state.deadline)
            }
            TscRestore::Follow { offset, state } => {
                if let Some(offset) = offset {
                    self.set_tsc_offset(offset)
                        .map_err(KvmVcpuError::RestoreTsc)?;
                } else {
                    // KVM takes a write within a second of the TSC that vCPU now runs on as a
                    // request to synchronize this vCPU with it.
                    self.set_msr(MSR_IA32_TSC, state.tsc)?;
                }
                (offset, state.deadline)
            }
        };
        self.restore_tsc_deadline(deadline)?;
        Ok(offset)
    }

    /// Arms the saved LAPIC timer once this vCPU is on its final TSC.
    pub(crate) fn restore_tsc_deadline(&self, deadline: Option<u64>) -> Result<(), KvmVcpuError> {
        if let Some(deadline) = deadline {
            self.set_msr(MSR_IA32_TSC_DEADLINE, deadline)?;
        } else {
            warn!("No saved TSC deadline for vCPU {}", self.index);
        }
        Ok(())
    }

    /// Reads the guest's shadow stack pointer (SSP). KVM only has it if the guest CPUID has SHSTK.
    fn get_guest_ssp(&self) -> Result<u64, errno::Error> {
        let mut ssp = [0_u8; 8];
        self.fd
            .get_one_reg(kvm_x86_reg_kvm(KVM_REG_GUEST_SSP), &mut ssp)?;
        Ok(u64::from_le_bytes(ssp))
    }

    /// Sets the guest's shadow stack pointer (SSP) while the vCPU is not running.
    fn set_guest_ssp(&self, ssp: u64) -> Result<(), errno::Error> {
        self.fd
            .set_one_reg(kvm_x86_reg_kvm(KVM_REG_GUEST_SSP), &ssp.to_le_bytes())?;
        Ok(())
    }

    /// Reads the vCPU's nested virtualization state: whether it is in VMX operation or running a
    /// nested guest, and that guest's VMCS or VMCB. KVM keeps it outside the registers and MSRs.
    fn get_nested_state(&self) -> Result<Box<KvmNestedStateBuffer>, KvmVcpuError> {
        let mut nested_state = Box::new(KvmNestedStateBuffer::empty());
        self.fd
            .nested_state(&mut nested_state)
            .map_err(KvmVcpuError::VcpuGetNestedState)?;
        Ok(nested_state)
    }

    /// Get CPUID for this vCPU.
    ///
    /// Opposed to KVM_GET_SUPPORTED_CPUID, KVM_GET_CPUID2 does not update "nent" with valid number
    /// of entries on success. Thus, when it passes "num_entries" greater than required, zeroed
    /// entries follow after valid entries. This function removes such zeroed empty entries.
    ///
    /// # Errors
    ///
    /// * When [`kvm_ioctls::VcpuFd::get_cpuid2`] returns errors.
    fn get_cpuid(&self) -> Result<kvm_bindings::CpuId, KvmVcpuError> {
        let mut cpuid = self
            .fd
            .get_cpuid2(KVM_MAX_CPUID_ENTRIES)
            .map_err(KvmVcpuError::VcpuGetCpuid)?;

        // As CPUID.0h:EAX should have the largest CPUID standard function, we don't need to check
        // EBX, ECX and EDX to confirm whether it is a valid entry.
        cpuid.retain(|entry| {
            !(entry.function == 0 && entry.index == 0 && entry.flags == 0 && entry.eax == 0)
        });

        Ok(cpuid)
    }

    /// If the IA32_TSC_DEADLINE MSR value is zero, update it
    /// with the IA32_TSC value to guarantee that
    /// the vCPU will continue receiving interrupts after restoring from a snapshot.
    ///
    /// Rationale: we observed that sometimes when taking a snapshot,
    /// the IA32_TSC_DEADLINE MSR is cleared, but the interrupt is not
    /// delivered to the guest, leading to a situation where one
    /// of the vCPUs never receives TSC interrupts after restoring,
    /// until the MSR is updated externally, eg by setting the system time.
    fn fix_zero_tsc_deadline_msr(msr_chunks: &mut [Msrs]) {
        // We do not expect more than 1 TSC MSR entry, but if there are multiple, pick the maximum.
        let max_tsc_value = msr_chunks
            .iter()
            .flat_map(|msrs| msrs.as_slice())
            .filter(|msr| msr.index == MSR_IA32_TSC)
            .map(|msr| msr.data)
            .max();

        if let Some(tsc_value) = max_tsc_value {
            msr_chunks
                .iter_mut()
                .flat_map(|msrs| msrs.as_mut_slice())
                .filter(|msr| msr.index == MSR_IA32_TSC_DEADLINE && msr.data == 0)
                .for_each(|msr| {
                    warn!(
                        "MSR_IA32_TSC_DEADLINE is 0, replacing with {:#x}.",
                        tsc_value
                    );
                    msr.data = tsc_value;
                });
        }
    }

    /// Looks for MSRs from the [`DEFERRED_MSRS`] array and removes them from `msr_chunks`.
    /// Returns a new [`Msrs`] object containing all the removed MSRs.
    ///
    /// We use this to capture some causal dependencies between MSRs where the relative order
    /// of restoration matters (e.g. MSR_IA32_TSC must be restored before MSR_IA32_TSC_DEADLINE).
    fn extract_deferred_msrs(msr_chunks: &mut [Msrs]) -> Result<Msrs, fam::Error> {
        // Use 0 here as FamStructWrapper doesn't really give an equivalent of `Vec::with_capacity`,
        // and if we specify something N != 0 here, then it will create a FamStructWrapper with N
        // elements pre-allocated and zero'd out. Unless we then actually "fill" all those N values,
        // KVM will later yell at us about invalid MSRs.
        let mut deferred_msrs = Msrs::new(0)?;

        for msrs in msr_chunks {
            msrs.retain(|msr| {
                if DEFERRED_MSRS.contains(&msr.index) {
                    deferred_msrs
                        .push(*msr)
                        .inspect_err(|err| {
                            error!(
                                "Failed to move MSR {} into later chunk: {:?}",
                                msr.index, err
                            )
                        })
                        .is_err()
                } else {
                    true
                }
            });
        }

        Ok(deferred_msrs)
    }

    /// Get MSR chunks for the given MSR index list.
    ///
    /// Read the indices in batches with `KVM_GET_MSRS`, moving deferred MSRs to the last chunk.
    ///
    /// # Arguments
    ///
    /// * `msr_index_iter`: Iterator over MSR indices.
    ///
    /// # Errors
    ///
    /// * When [`kvm_bindings::Msrs::new`] returns errors.
    /// * When [`kvm_ioctls::VcpuFd::get_msrs`] returns errors.
    /// * When the return value of [`kvm_ioctls::VcpuFd::get_msrs`] (the number of entries that
    ///   could be gotten) is less than expected.
    fn get_msr_chunks(
        &self,
        mut msr_index_iter: impl ExactSizeIterator<Item = u32>,
    ) -> Result<Vec<Msrs>, KvmVcpuError> {
        // Linux rejects nmsrs >= MAX_IO_MSRS (256), even though the bindings can hold 256 entries.
        const MAX_MSRS_PER_IOCTL: usize = 255;
        let num_chunks = msr_index_iter.len().div_ceil(MAX_MSRS_PER_IOCTL);

        // + 1 for the chunk of deferred MSRs
        let mut msr_chunks: Vec<Msrs> = Vec::with_capacity(num_chunks + 1);

        for _ in 0..num_chunks {
            let chunk_len = msr_index_iter.len().min(MAX_MSRS_PER_IOCTL);
            let chunk = self.get_msr_chunk(&mut msr_index_iter, chunk_len)?;
            msr_chunks.push(chunk);
        }

        Self::fix_zero_tsc_deadline_msr(&mut msr_chunks);

        let deferred = Self::extract_deferred_msrs(&mut msr_chunks)?;
        msr_chunks.push(deferred);

        Ok(msr_chunks)
    }

    /// Get single MSR chunk for the given MSR index iterator with
    /// specified length. Iterator should have enough elements
    /// to fill the chunk with indices, otherwise KVM will
    /// return an error when processing half filled chunk.
    ///
    /// # Arguments
    ///
    /// * `msr_index_iter`: Iterator over MSR indices.
    /// * `chunk_size`: Length of a chunk.
    ///
    /// # Errors
    ///
    /// * When [`kvm_bindings::Msrs::new`] returns errors.
    /// * When [`kvm_ioctls::VcpuFd::get_msrs`] returns errors.
    /// * When the return value of [`kvm_ioctls::VcpuFd::get_msrs`] (the number of entries that
    ///   could be gotten) is less than expected.
    pub fn get_msr_chunk(
        &self,
        msr_index_iter: impl Iterator<Item = u32>,
        chunk_size: usize,
    ) -> Result<Msrs, KvmVcpuError> {
        let chunk_iter = msr_index_iter.take(chunk_size);

        let mut msrs = Msrs::new(chunk_size)?;
        let msr_entries = msrs.as_mut_slice();
        for (pos, msr_index) in chunk_iter.enumerate() {
            msr_entries[pos].index = msr_index;
        }

        let nmsrs = self
            .fd
            .get_msrs(&mut msrs)
            .map_err(KvmVcpuError::VcpuGetMsrs)?;
        // GET_MSRS returns a number of successfully set msrs.
        // If number of set msrs is not equal to the length of
        // `msrs`, then the value returned by GET_MSRS can act
        // as an index to the problematic msr.
        if nmsrs != chunk_size {
            Err(KvmVcpuError::VcpuGetMsr(msrs.as_slice()[nmsrs].index))
        } else {
            Ok(msrs)
        }
    }

    /// Get MSRs for the given MSR index list.
    ///
    /// # Arguments
    ///
    /// * `msr_index_list`: List of MSR indices
    ///
    /// # Errors
    ///
    /// * When `KvmVcpu::get_msr_chunks()` returns errors.
    pub fn get_msrs(
        &self,
        msr_index_iter: impl ExactSizeIterator<Item = u32>,
    ) -> Result<BTreeMap<u32, u64>, KvmVcpuError> {
        let mut msrs = BTreeMap::new();
        self.get_msr_chunks(msr_index_iter)?
            .iter()
            .for_each(|msr_chunk| {
                msr_chunk.as_slice().iter().for_each(|msr| {
                    msrs.insert(msr.index, msr.data);
                });
            });
        Ok(msrs)
    }

    /// Saves the snapshot's MSR indices, in the same order, in subsequent snapshots of the
    /// restored vCPU.
    fn restore_msr_indices(&mut self, state: &VcpuState) {
        let snapshot_indices: Vec<u32> = state
            .saved_msrs
            .iter()
            .flat_map(|chunk| chunk.as_slice())
            .map(|entry| entry.index)
            .collect();

        if self.index == 0 {
            let pinned_indices: HashSet<_> = snapshot_indices.iter().copied().collect();
            let omitted_indices: Vec<_> = self
                .msrs_to_save
                .iter()
                .copied()
                .filter(|index| !pinned_indices.contains(index))
                .collect();
            if !omitted_indices.is_empty() {
                info!(
                    "Snapshot omits {} MSRs that KVM reports on this host (hex): \
                     {omitted_indices:x?}",
                    omitted_indices.len()
                );
            }
        }

        self.msrs_to_save = snapshot_indices;
    }

    /// Save the KVM internal state.
    pub fn save_state(&self) -> Result<VcpuState, KvmVcpuError> {
        // Ordering requirements:
        //
        // KVM_GET_MP_STATE calls kvm_apic_accept_events(), which might modify
        // vCPU/LAPIC state. As such, it must be done before most everything
        // else, otherwise we cannot restore everything and expect it to work.
        //
        // KVM_GET_VCPU_EVENTS/KVM_SET_VCPU_EVENTS is unsafe if other vCPUs are
        // still running.
        //
        // KVM_GET_LAPIC may change state of LAPIC before returning it.
        //
        // GET_VCPU_EVENTS should probably be last to save. The code looks as
        // it might as well be affected by internal state modifications of the
        // GET ioctls.
        //
        // SREGS saves/restores a pending interrupt, similar to what
        // VCPU_EVENTS also does.

        let mp_state = self
            .fd
            .get_mp_state()
            .map_err(KvmVcpuError::VcpuGetMpState)?;
        let regs = self.fd.get_regs().map_err(KvmVcpuError::VcpuGetRegs)?;
        let sregs = self.fd.get_sregs().map_err(KvmVcpuError::VcpuGetSregs)?;
        let xsave = self.get_xsave()?;
        let xcrs = self.fd.get_xcrs().map_err(KvmVcpuError::VcpuGetXcrs)?;
        let debug_regs = self
            .fd
            .get_debug_regs()
            .map_err(KvmVcpuError::VcpuGetDebugRegs)?;
        let lapic = self.fd.get_lapic().map_err(KvmVcpuError::VcpuGetLapic)?;
        let tsc_khz = self.get_tsc_khz().ok().or_else(|| {
            warn!("TSC freq not available. Snapshot cannot be loaded on a different CPU model.");
            None
        });
        let cpuid = self.get_cpuid()?;
        let saved_msrs = self.get_msr_chunks(self.msrs_to_save.iter().copied())?;
        // While a task runs in user mode, the SSP register is the only copy of its shadow stack
        // pointer: the CPU copies it to IA32_PL3_SSP only when the task enters the kernel.
        let guest_ssp = if cpuid_is_feature_set!(cpuid, 0x7, 0, ecx, SHSTK_BITINDEX) {
            Some(
                self.get_guest_ssp()
                    .map_err(KvmVcpuError::VcpuGetGuestSsp)?,
            )
        } else {
            None
        };
        let nested_state = if self.kvm_has_nested_virt && cpuid_has_nested_virt(&cpuid) {
            Some(self.get_nested_state()?)
        } else {
            None
        };
        let vcpu_events = self
            .fd
            .get_vcpu_events()
            .map_err(KvmVcpuError::VcpuGetVcpuEvents)?;

        Ok(VcpuState {
            cpuid,
            saved_msrs,
            debug_regs,
            lapic,
            mp_state,
            regs,
            sregs,
            vcpu_events,
            xcrs,
            xsave,
            tsc_khz,
            guest_ssp,
            nested_state,
        })
    }

    /// Dumps CPU configuration (CPUID and MSRs).
    ///
    /// Opposed to `save_state()`, this dumps all the supported and dumpable MSRs not limited to
    /// serializable ones.
    pub fn dump_cpu_config(&self) -> Result<CpuConfiguration, KvmVcpuError> {
        let cpuid = cpuid::Cpuid::try_from(self.get_cpuid()?)?;
        let kvm = kvm_ioctls::Kvm::new().unwrap();
        let msr_index_list = crate::arch::x86_64::msr::get_msrs_to_dump(&kvm)?;
        let msrs = self.get_msrs(msr_index_list.as_slice().iter().copied())?;
        Ok(CpuConfiguration { cpuid, msrs })
    }

    /// Checks whether the TSC needs scaling when restoring a snapshot.
    ///
    /// # Errors
    ///
    /// When
    pub fn is_tsc_scaling_required(&self, state_tsc_freq: u32) -> Result<bool, GetTscError> {
        // Compare the current TSC freq to the one found
        // in the state. If they are different, we need to
        // scale the TSC to the freq found in the state.
        // We accept values within a tolerance of 250 parts
        // per million because it is common for TSC frequency
        // to differ due to calibration at boot time.
        let diff = (i64::from(self.get_tsc_khz()?) - i64::from(state_tsc_freq)).abs();
        // Cannot overflow since u32::MAX * 250 < i64::MAX
        Ok(diff > i64::from(state_tsc_freq) * TSC_KHZ_TOL_NUMERATOR / TSC_KHZ_TOL_DENOMINATOR)
    }

    /// Scale the TSC frequency of this vCPU to the one provided as a parameter.
    pub fn set_tsc_khz(&self, tsc_freq: u32) -> Result<(), SetTscError> {
        self.fd.set_tsc_khz(tsc_freq).map_err(SetTscError)
    }

    /// Restores the vCPU except for its TSC deadline. The caller must restore the deadline
    /// after synchronizing the TSCs, or leave it to [`Self::restore_clock`] on first resume.
    pub fn restore_state(&mut self, state: &VcpuState) -> Result<(), KvmVcpuError> {
        // Ordering requirements:
        //
        // KVM_GET_VCPU_EVENTS/KVM_SET_VCPU_EVENTS is unsafe if other vCPUs are
        // still running.
        //
        // Some SET ioctls (like set_mp_state) depend on kvm_vcpu_is_bsp(), so
        // if we ever change the BSP, we have to do that before restoring anything.
        // The same seems to be true for CPUID stuff.
        //
        // SREGS saves/restores a pending interrupt, similar to what
        // VCPU_EVENTS also does.
        //
        // SET_REGS clears pending exceptions unconditionally, thus, it must be
        // done before SET_VCPU_EVENTS, which restores it.
        //
        // SET_LAPIC must come after SET_SREGS, because the latter restores
        // the apic base msr.
        //
        // SET_LAPIC must come before SET_MSRS, because the TSC deadline MSR
        // only restores successfully, when the LAPIC is correctly configured.
        //
        // SET_NESTED_STATE must come after SET_CPUID2 and SET_SREGS, because KVM
        // checks the guest has VMX/SVM and EFER.SVME. It must come after SET_MSRS
        // too, because KVM refuses to change the VMX capability MSRs once the vCPU
        // is in VMX operation. It must come before SET_VCPU_EVENTS, which may
        // refer to the nested guest.

        self.fd
            .set_cpuid2(&state.cpuid)
            .map_err(KvmVcpuError::VcpuSetCpuid)?;
        self.fd
            .set_mp_state(state.mp_state)
            .map_err(KvmVcpuError::VcpuSetMpState)?;
        self.fd
            .set_regs(&state.regs)
            .map_err(KvmVcpuError::VcpuSetRegs)?;
        self.fd
            .set_sregs(&state.sregs)
            .map_err(KvmVcpuError::VcpuSetSregs)?;
        // SAFETY: Safe unless the snapshot is corrupted.
        unsafe {
            // kvm-ioctl's `set_xsave2()` can be called even on kernel versions not supporting
            // `KVM_CAP_XSAVE2`, because it internally calls `KVM_SET_XSAVE` API that was extended
            // by Linux kernel. Thus, `KVM_SET_XSAVE2` API does not exist as a KVM interface.
            // However, kvm-ioctl added `set_xsave2()` to allow users to pass `Xsave` instead of the
            // older `kvm_xsave`.
            self.fd
                .set_xsave2(&state.xsave)
                .map_err(KvmVcpuError::VcpuSetXsave)?;
        }
        self.fd
            .set_xcrs(&state.xcrs)
            .map_err(KvmVcpuError::VcpuSetXcrs)?;
        self.fd
            .set_debug_regs(&state.debug_regs)
            .map_err(KvmVcpuError::VcpuSetDebugRegs)?;
        self.fd
            .set_lapic(&state.lapic)
            .map_err(KvmVcpuError::VcpuSetLapic)?;
        // KVM arms the timer against the TSC at the time of the write. Moving the TSC back
        // afterwards cannot retract an interrupt already posted to the LAPIC. Filter by index
        // rather than assuming the deadline is in a chunk of its own.
        for msrs in &state.saved_msrs {
            let mut msrs = msrs.clone();
            msrs.retain(|msr| msr.index != MSR_IA32_TSC_DEADLINE);
            if !msrs.as_slice().is_empty() {
                self.set_msrs(&msrs)?;
            }
        }
        if let Some(nested_state) = &state.nested_state {
            self.fd
                .set_nested_state(nested_state)
                .map_err(KvmVcpuError::VcpuSetNestedState)?;
        }
        // After CPUID: KVM only has the register if the guest CPUID has SHSTK. After the nested
        // state: the SSP was read from the nested guest if the vCPU was running it.
        if let Some(guest_ssp) = state.guest_ssp {
            self.set_guest_ssp(guest_ssp)
                .map_err(KvmVcpuError::VcpuSetGuestSsp)?;
        }
        self.fd
            .set_vcpu_events(&state.vcpu_events)
            .map_err(KvmVcpuError::VcpuSetVcpuEvents)?;

        self.kvmclock_ctrl();
        self.restore_msr_indices(state);
        Ok(())
    }
}

impl Peripherals {
    /// Runs the vCPU in KVM context and handles the kvm exit reason.
    ///
    /// Returns error or enum specifying whether emulation was handled or interrupted.
    pub fn run_arch_emulation(&self, exit: VcpuExit) -> Result<VcpuEmulation, VcpuError> {
        match exit {
            VcpuExit::IoIn(addr, data) => {
                data.fill(0);
                if let Some(pio_bus) = &self.pio_bus {
                    let _metric = METRICS.vcpu.exit_io_in_agg.record_latency_metrics();
                    if let Err(err) = pio_bus.read(u64::from(addr), data) {
                        warn!("vcpu: IO read @ {addr:#x}:{:#x} failed: {err}", data.len());
                    }
                    METRICS.vcpu.exit_io_in.inc();
                }
                Ok(VcpuEmulation::Handled)
            }
            VcpuExit::IoOut(addr, data) => {
                if let Some(pio_bus) = &self.pio_bus {
                    let _metric = METRICS.vcpu.exit_io_out_agg.record_latency_metrics();
                    if let Err(err) = pio_bus.write(u64::from(addr), data) {
                        warn!("vcpu: IO write @ {addr:#x}:{:#x} failed: {err}", data.len());
                    }
                    METRICS.vcpu.exit_io_out.inc();
                }
                Ok(VcpuEmulation::Handled)
            }
            unexpected_exit => {
                METRICS.vcpu.failures.inc();
                error!("Unexpected exit reason on vcpu run: {:?}", unexpected_exit);
                Err(VcpuError::UnhandledKvmExit(format!(
                    "{:?}",
                    unexpected_exit
                )))
            }
        }
    }
}

/// Structure holding VCPU kvm state.
#[derive(Serialize, Deserialize)]
pub struct VcpuState {
    /// CpuId.
    pub cpuid: CpuId,
    /// Saved msrs.
    pub saved_msrs: Vec<Msrs>,
    /// Debug regs.
    pub debug_regs: kvm_debugregs,
    /// Lapic.
    pub lapic: kvm_lapic_state,
    /// Mp state
    pub mp_state: kvm_mp_state,
    /// Kvm regs.
    pub regs: kvm_regs,
    /// Sregs.
    pub sregs: kvm_sregs,
    /// Vcpu events
    pub vcpu_events: kvm_vcpu_events,
    /// Xcrs.
    pub xcrs: kvm_xcrs,
    /// Xsave.
    pub xsave: Xsave,
    /// Tsc khz.
    pub tsc_khz: Option<u32>,
    /// Shadow stack pointer, if the guest CPUID has SHSTK.
    pub guest_ssp: Option<u64>,
    /// Nested state, if KVM offers nested virtualization and the guest CPUID has VMX or SVM.
    /// Boxed, as it is about 8 KiB.
    pub nested_state: Option<Box<KvmNestedStateBuffer>>,
}

/// TSC state of a vCPU, as saved in a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TscState {
    /// Value of the guest TSC.
    pub tsc: u64,
    /// TSC deadline of the local APIC timer, if saved.
    pub deadline: Option<u64>,
}

/// How to move the guest TSC of a paused vCPU back to its value in a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TscRestore {
    /// Move the TSC back to the saved value: through the TSC offset where KVM exposes it, with a
    /// write to the TSC MSR otherwise.
    Rewind(TscState),
    /// Follow the vCPU of the microVM that did so, to keep running on its TSC.
    Follow {
        /// TSC offset that vCPU ended up with, where KVM exposes it.
        offset: Option<i64>,
        /// Saved TSC state of this vCPU.
        state: TscState,
    },
}

/// What a paused vCPU needs to restore its guest clock, see [`KvmVcpu::restore_clock`].
pub type ClockRestore = TscRestore;

/// What a vCPU reports once its guest clock is restored: the resulting TSC offset, where KVM
/// exposes it.
pub type ClockRestored = Option<i64>;

impl VcpuState {
    /// Returns the TSC state saved in this state, if it holds a TSC value.
    pub fn tsc_state(&self) -> Option<TscState> {
        let saved = |index| {
            self.saved_msrs
                .iter()
                .flat_map(|msrs| msrs.as_slice())
                .find(|msr| msr.index == index)
                .map(|msr| msr.data)
        };
        Some(TscState {
            tsc: saved(MSR_IA32_TSC)?,
            deadline: saved(MSR_IA32_TSC_DEADLINE),
        })
    }

    /// Replaces the TSC state saved in this state.
    pub fn set_tsc_state(&mut self, tsc: TscState) {
        let saved = self
            .saved_msrs
            .iter_mut()
            .flat_map(|msrs| msrs.as_mut_slice());
        for msr in saved {
            match msr.index {
                MSR_IA32_TSC => msr.data = tsc.tsc,
                MSR_IA32_TSC_DEADLINE => msr.data = tsc.deadline.unwrap_or(msr.data),
                _ => {}
            }
        }
    }
}

impl Debug for VcpuState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug_kvm_regs: Vec<kvm_bindings::kvm_msrs> = Vec::new();
        for kvm_msrs in self.saved_msrs.iter() {
            debug_kvm_regs = kvm_msrs.clone().into_raw();
            debug_kvm_regs.sort_by_key(|msr| (msr.nmsrs, msr.pad));
        }
        f.debug_struct("VcpuState")
            .field("cpuid", &self.cpuid)
            .field("saved_msrs", &debug_kvm_regs)
            .field("debug_regs", &self.debug_regs)
            .field("lapic", &self.lapic)
            .field("mp_state", &self.mp_state)
            .field("regs", &self.regs)
            .field("sregs", &self.sregs)
            .field("vcpu_events", &self.vcpu_events)
            .field("xcrs", &self.xcrs)
            .field("xsave", &self.xsave)
            .field("tsc_khz", &self.tsc_khz)
            .field("guest_ssp", &self.guest_ssp)
            .field(
                "nested_state",
                &self
                    .nested_state
                    .as_ref()
                    .map(|nested| (nested.format, nested.flags, nested.size)),
            )
            .finish()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]

    use kvm_bindings::kvm_msr_entry;
    use kvm_ioctls::Cap;
    use vm_memory::GuestAddress;
    use zerocopy::IntoBytes;

    use super::*;
    use crate::arch::BootProtocol;
    use crate::arch::x86_64::cpu_model::CpuModel;
    use crate::cpu_config::templates::{
        CpuTemplateType, CustomCpuTemplate, GetCpuTemplate, StaticCpuTemplate,
    };
    use crate::cpu_config::x86_64::{
        apply_template_to_msrs,
        cpuid::{Cpuid, CpuidEntry, CpuidKey},
        templated_cpuid,
    };
    use crate::vstate::vm::tests::{setup_vm, setup_vm_with_memory};

    impl Default for VcpuState {
        fn default() -> Self {
            VcpuState {
                cpuid: CpuId::new(1).unwrap(),
                saved_msrs: vec![Msrs::new(1).unwrap()],
                debug_regs: Default::default(),
                lapic: Default::default(),
                mp_state: Default::default(),
                regs: Default::default(),
                sregs: Default::default(),
                vcpu_events: Default::default(),
                xcrs: Default::default(),
                xsave: Xsave::new(0).unwrap(),
                tsc_khz: Some(0),
                guest_ssp: None,
                nested_state: None,
            }
        }
    }

    fn setup_vcpu(mem_size: usize) -> (KvmVm, KvmVcpu) {
        let vm = setup_vm_with_memory(mem_size);
        vm.setup_irqchip().unwrap();
        let vcpu = KvmVcpu::new(0, &vm).unwrap();
        (vm, vcpu)
    }

    #[test]
    fn test_restore_tsc_deadline() {
        use zerocopy::IntoBytes;

        use crate::utils::byte_order;

        // Older kernels rely on userspace to advertise deadline mode in CPUID.
        let (vm, source) = setup_vcpu(0x1000);
        let cpuid = Cpuid::try_from(vm.kvm().supported_cpuid.clone()).unwrap();
        source.configure_cpuid(&cpuid, 1, false).unwrap();
        let mut state = source.save_state().unwrap();
        let regs = state.lapic.regs.as_mut_bytes();
        byte_order::write_le_u32(&mut regs[0xf0..], 0x1ff); // Enable the LAPIC.
        byte_order::write_le_u32(&mut regs[0x320..], (2 << 17) | 0xec); // TSC deadline mode.

        // Put both MSRs in the same chunk. Only the deadline should wait for resume.
        let tsc = 1 << 50;
        let deadline = 1 << 62;
        state.saved_msrs = vec![msrs_from_entries(&[
            (MSR_IA32_TSC, tsc),
            (MSR_IA32_TSC_DEADLINE, deadline),
        ])];
        let (_vm, mut vcpu) = setup_vcpu(0x1000);
        vcpu.restore_state(&state).unwrap();
        assert!(vcpu.get_msr(MSR_IA32_TSC).unwrap().wrapping_sub(tsc) < 1 << 40);
        assert_eq!(vcpu.get_msr(MSR_IA32_TSC_DEADLINE).unwrap(), 0);

        let saved = state.tsc_state().unwrap();
        vcpu.restore_clock(&TscRestore::Rewind(saved)).unwrap();
        assert_eq!(vcpu.get_msr(MSR_IA32_TSC_DEADLINE).unwrap(), deadline);
    }

    #[test]
    fn test_restore_clock() {
        let (vm, vcpu) = setup_vcpu(0x10000);
        let saved = TscState {
            tsc: vcpu.get_msr(MSR_IA32_TSC).unwrap(),
            deadline: None,
        };
        // Move the guest TSC far past the saved value, as a long pause would.
        let ahead = saved.tsc.wrapping_add(1 << 50);
        vcpu.set_msr(MSR_IA32_TSC, ahead).unwrap();
        assert!(vcpu.get_msr(MSR_IA32_TSC).unwrap() >= ahead);

        let offset = vcpu.restore_clock(&TscRestore::Rewind(saved)).unwrap();
        assert_eq!(offset.is_some(), vcpu.supports_tsc_offset_attr());
        // Only the time spent in this test separates the two values, far less than 2^40 ticks.
        let elapsed = vcpu.get_msr(MSR_IA32_TSC).unwrap().wrapping_sub(saved.tsc);
        assert!(
            elapsed < 1 << 40,
            "TSC is {elapsed} ticks past the saved value"
        );

        // A second vCPU given the offset of the first one runs on the same TSC.
        if let Some(offset) = offset {
            let other = KvmVcpu::new(1, &vm).unwrap();
            let follow = TscRestore::Follow {
                offset: Some(offset),
                state: saved,
            };
            assert_eq!(other.restore_clock(&follow).unwrap(), Some(offset));
            assert_eq!(other.get_tsc_offset().unwrap(), offset);
        }
    }

    #[test]
    fn test_restore_clock_without_tsc_offset() {
        let (vm, mut vcpu) = setup_vcpu(0x10000);
        let mut other = KvmVcpu::new(1, &vm).unwrap();
        // As on hosts older than Linux 5.16.
        vcpu.tsc_offset_attr = false;
        other.tsc_offset_attr = false;
        let saved = TscState {
            tsc: vcpu.get_msr(MSR_IA32_TSC).unwrap(),
            deadline: None,
        };
        let far = saved.tsc.wrapping_add(1 << 50);
        let ticks_past_saved =
            |vcpu: &KvmVcpu| vcpu.get_msr(MSR_IA32_TSC).unwrap().wrapping_sub(saved.tsc);

        // KVM takes the saved TSC after a long pause: only the time spent in this test separates
        // the two values, far less than 2^40 ticks.
        vcpu.set_msr(MSR_IA32_TSC, far).unwrap();
        other.set_msr(MSR_IA32_TSC, far).unwrap();
        let offset = vcpu.restore_clock(&TscRestore::Rewind(saved)).unwrap();
        assert_eq!(offset, None);
        assert!(ticks_past_saved(&vcpu) < 1 << 40);
        // A second vCPU that follows the first one runs on the same TSC.
        let follow = TscRestore::Follow {
            offset: None,
            state: saved,
        };
        other.restore_clock(&follow).unwrap();
        assert!(ticks_past_saved(&other) < 1 << 40);

        // And after a pause shorter than a second, where it would take the saved TSC for a
        // request to synchronize the vCPUs if that were written straight away.
        let half_second = u64::from(vcpu.get_tsc_khz().unwrap()) * 500;
        vcpu.set_msr(MSR_IA32_TSC, far).unwrap();
        vcpu.set_msr(MSR_IA32_TSC, saved.tsc.wrapping_add(half_second))
            .unwrap();
        vcpu.restore_clock(&TscRestore::Rewind(saved)).unwrap();
        assert!(ticks_past_saved(&vcpu) < half_second);
    }

    #[test]
    fn test_vcpu_state_tsc() {
        let mut state = VcpuState {
            saved_msrs: vec![
                msrs_from_entries(&[(MSR_IA32_TSC_DEADLINE, 7)]),
                msrs_from_entries(&[(MSR_IA32_TSC, 42)]),
            ],
            ..Default::default()
        };
        let tsc = TscState {
            tsc: 42,
            deadline: Some(7),
        };
        assert_eq!(state.tsc_state(), Some(tsc));

        let tsc = TscState {
            tsc: 5,
            deadline: Some(6),
        };
        state.set_tsc_state(tsc);
        assert_eq!(state.tsc_state(), Some(tsc));

        assert_eq!(VcpuState::default().tsc_state(), None);
    }

    /// Size in bytes of the guest's MMIO load instruction (`mov al, [si]`).
    pub(crate) const MMIO_LOAD_SIZE: u64 = 2;

    /// Builds a real-mode vCPU at 0:0x1000 that loads a byte from MMIO GPA 0x4000, increments
    /// a marker, then stores the byte back to the same address.
    pub(crate) fn setup_mmio_load_vcpu() -> (KvmVm, crate::vstate::vcpu::Vcpu) {
        use crate::vstate::memory::Bytes;

        let code: &[u8] = &[
            0xbe, 0x00, 0x40, // mov si, 0x4000 (just outside RAM)
            0xb8, 0xa5, 0x00, // mov ax, 0xa5
            0x31, 0xdb, // xor bx, bx
            0x8a, 0x04, // mov al, [si]
            0x43, // inc bx
            0x88, 0x04, // mov [si], al
        ];
        let (vm, vcpu) = crate::vstate::vcpu::tests::setup_vcpu(0x4000);
        let entry_addr = GuestAddress(0x1000);
        vm.guest_memory().write_slice(code, entry_addr).unwrap();

        // Keep the reset real-mode state, but fetch code from CS:IP = 0:0x1000.
        let mut sregs = vcpu.kvm_vcpu.fd.get_sregs().unwrap();
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        vcpu.kvm_vcpu.fd.set_sregs(&sregs).unwrap();
        let mut regs = vcpu.kvm_vcpu.fd.get_regs().unwrap();
        regs.rip = entry_addr.0;
        vcpu.kvm_vcpu.fd.set_regs(&regs).unwrap();
        (vm, vcpu)
    }

    /// Returns (loaded byte, marker, PC).
    pub(crate) fn read_mmio_load_regs(vcpu: &crate::vstate::vcpu::Vcpu) -> (u64, u64, u64) {
        let regs = vcpu.kvm_vcpu.fd.get_regs().unwrap();
        (regs.rax & 0xff, regs.rbx & 0xffff, regs.rip)
    }

    fn configure_vcpu(
        vm: &KvmVm,
        vcpu: &mut KvmVcpu,
        template: &CustomCpuTemplate,
        entry_point: EntryPoint,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cpuid = Cpuid::try_from(vm.kvm().supported_cpuid.clone())?;
        let cpuid = templated_cpuid(cpuid, template)?;
        let configured_cpuid = vcpu.configure_cpuid(&cpuid, 1, false)?;

        let msrs = vcpu.get_msrs(template.msr_index_iter())?;
        let msrs = apply_template_to_msrs(msrs, template)?;
        vcpu.configure_msrs_for_boot(&msrs, &configured_cpuid)?;
        vcpu.configure_boot_state(vm.guest_memory(), entry_point)?;

        Ok(())
    }

    #[test]
    fn test_configure_vcpu() {
        let (vm, mut vcpu) = setup_vcpu(0x10000);

        configure_vcpu(
            &vm,
            &mut vcpu,
            &CustomCpuTemplate::default(),
            EntryPoint {
                entry_addr: GuestAddress(0),
                protocol: BootProtocol::LinuxBoot,
                setup_header: None,
            },
        )
        .unwrap();

        let try_configure = |vm: &KvmVm, vcpu: &mut KvmVcpu, template| -> bool {
            let cpu_template = Some(CpuTemplateType::Static(template));
            let template = cpu_template.get_cpu_template();
            match template {
                Ok(template) => configure_vcpu(
                    vm,
                    vcpu,
                    &template,
                    EntryPoint {
                        entry_addr: GuestAddress(crate::arch::get_kernel_start()),
                        protocol: BootProtocol::LinuxBoot,
                        setup_header: None,
                    },
                )
                .is_ok(),
                Err(_) => false,
            }
        };

        // Test configure while using the T2 template.
        let t2_res = try_configure(&vm, &mut vcpu, StaticCpuTemplate::T2);

        // Test configure while using the C3 template.
        let c3_res = try_configure(&vm, &mut vcpu, StaticCpuTemplate::C3);

        // Test configure while using the T2S template.
        let t2s_res = try_configure(&vm, &mut vcpu, StaticCpuTemplate::T2S);

        // Test configure while using the T2CL template.
        let t2cl_res = try_configure(&vm, &mut vcpu, StaticCpuTemplate::T2CL);

        // Test configure while using the T2S template.
        let t2a_res = try_configure(&vm, &mut vcpu, StaticCpuTemplate::T2A);

        let cpu_model = CpuModel::get_cpu_model();
        match &cpuid::common::get_vendor_id_from_host().unwrap() {
            cpuid::VENDOR_ID_INTEL => {
                assert_eq!(
                    t2_res,
                    StaticCpuTemplate::T2
                        .get_supported_cpu_models()
                        .contains(&cpu_model)
                );
                assert_eq!(
                    c3_res,
                    StaticCpuTemplate::C3
                        .get_supported_cpu_models()
                        .contains(&cpu_model)
                );
                assert_eq!(
                    t2s_res,
                    StaticCpuTemplate::T2S
                        .get_supported_cpu_models()
                        .contains(&cpu_model)
                );
                assert_eq!(
                    t2cl_res,
                    StaticCpuTemplate::T2CL
                        .get_supported_cpu_models()
                        .contains(&cpu_model)
                );
                assert!(!t2a_res);
            }
            cpuid::VENDOR_ID_AMD => {
                assert!(!t2_res);
                assert!(!c3_res);
                assert!(!t2s_res);
                assert!(!t2cl_res);
                assert_eq!(
                    t2a_res,
                    StaticCpuTemplate::T2A
                        .get_supported_cpu_models()
                        .contains(&cpu_model)
                );
            }
            _ => {
                assert!(!t2_res);
                assert!(!c3_res);
                assert!(!t2s_res);
                assert!(!t2cl_res);
                assert!(!t2a_res);
            }
        }
    }

    #[test]
    fn test_vcpu_cpuid_restore() {
        let (vm, mut vcpu) = setup_vcpu(0x10000);
        vcpu.fd.set_cpuid2(&vm.kvm().supported_cpuid).unwrap();

        // Mutate the CPUID.
        // Leaf 0x3 / EAX that is an unused (reserved to be accurate) register, so it's harmless.
        let mut state = vcpu.save_state().unwrap();
        state.cpuid.as_mut_slice().iter_mut().for_each(|entry| {
            if entry.function == 3 && entry.index == 0 {
                entry.eax = 0x1234_5678;
            }
        });

        // Restore the state into the existing vcpu.
        let result1 = vcpu.restore_state(&state);
        assert!(result1.is_ok(), "{}", result1.unwrap_err());
        drop(vcpu);

        // Restore the state into a new vcpu.
        let (_vm, mut vcpu) = setup_vcpu(0x10000);
        let result2 = vcpu.restore_state(&state);
        assert!(result2.is_ok(), "{}", result2.unwrap_err());

        // Validate the mutated cpuid is restored correctly.
        let state = vcpu.save_state().unwrap();
        let cpuid = Cpuid::try_from(state.cpuid).unwrap();
        let leaf3 = cpuid
            .inner()
            .get(&CpuidKey {
                leaf: 0x3,
                subleaf: 0x0,
            })
            .unwrap();
        assert!(leaf3.result.eax == 0x1234_5678);
    }

    #[test]
    fn test_vcpu_guest_ssp_save_restore() {
        let (vm, vcpu) = setup_vcpu(0x10000);
        vcpu.fd.set_cpuid2(&vm.kvm().supported_cpuid).unwrap();

        // Whether the guest has SHSTK depends on the host CPU and kernel.
        let mut state = vcpu.save_state().unwrap();
        let cpuid = &state.cpuid;
        assert_eq!(
            state.guest_ssp.is_some(),
            cpuid_is_feature_set!(cpuid, 0x7, 0, ecx, SHSTK_BITINDEX)
        );
        state.guest_ssp = state.guest_ssp.map(|_| 0x1000);

        let (_vm, mut vcpu) = setup_vcpu(0x10000);
        vcpu.restore_state(&state).unwrap();
        assert_eq!(vcpu.save_state().unwrap().guest_ssp, state.guest_ssp);
    }

    #[test]
    fn test_vcpu_save_restore_pinned_msr_indices() {
        use crate::arch::x86_64::generated::msr_index::{MSR_CSTAR, MSR_LSTAR, MSR_STAR};

        let (vm, mut vcpu) = setup_vcpu(0x10000);
        configure_vcpu(
            &vm,
            &mut vcpu,
            &CustomCpuTemplate::default(),
            EntryPoint {
                entry_addr: GuestAddress(0),
                protocol: BootProtocol::LinuxBoot,
                setup_header: None,
            },
        )
        .unwrap();
        let msr_indices = |state: &VcpuState| {
            state
                .saved_msrs
                .iter()
                .flat_map(|msrs| msrs.as_slice())
                .map(|entry| entry.index)
                .collect::<Vec<_>>()
        };
        let mut snapshot_state = vcpu.save_state().unwrap();
        let mut filtered_host_indices = msr_indices(&snapshot_state);
        filtered_host_indices.retain(|&index| index != MSR_STAR);

        // STAR, LSTAR, and CSTAR are not deferred, so the trailing deferred chunk stays unchanged.
        let chunk = snapshot_state
            .saved_msrs
            .iter_mut()
            .find(|msrs| msrs.as_slice().iter().any(|entry| entry.index == MSR_STAR))
            .unwrap();
        let entries: Vec<_> = chunk
            .as_slice()
            .iter()
            .filter(|entry| entry.index != MSR_STAR)
            .map(|entry| (entry.index, entry.data))
            .collect();
        *chunk = msrs_from_entries(&entries);
        let mut to_swap = snapshot_state
            .saved_msrs
            .iter_mut()
            .flat_map(|msrs| msrs.as_mut_slice())
            .filter(|entry| matches!(entry.index, MSR_LSTAR | MSR_CSTAR));
        std::mem::swap(to_swap.next().unwrap(), to_swap.next().unwrap());
        let snapshot_indices = msr_indices(&snapshot_state);
        assert_ne!(snapshot_indices, filtered_host_indices);

        let (_restored_vm, mut restored_vcpu) = setup_vcpu(0x10000);
        restored_vcpu.restore_state(&snapshot_state).unwrap();
        let restored_state = restored_vcpu.save_state().unwrap();
        assert_eq!(msr_indices(&restored_state), snapshot_indices);
    }

    #[test]
    fn test_vcpu_restore_keeps_saved_msrs() {
        use crate::arch::x86_64::generated::msr_index::MSR_STAR;

        let (vm, mut vcpu) = setup_vcpu(0x10000);
        configure_vcpu(
            &vm,
            &mut vcpu,
            &CustomCpuTemplate::default(),
            EntryPoint {
                entry_addr: GuestAddress(0),
                protocol: BootProtocol::LinuxBoot,
                setup_header: None,
            },
        )
        .unwrap();
        // Booting adds MSRs that the host does not list, such as the MTRR ones that follow from
        // CPUID.
        let state = vcpu.save_state().unwrap();

        let (_restored_vm, mut restored_vcpu) = setup_vcpu(0x10000);
        // Make sure of one such MSR, whatever this host lists.
        restored_vcpu
            .msrs_to_save
            .retain(|index| *index != MSR_STAR);
        restored_vcpu.restore_state(&state).unwrap();
        let restored_state = restored_vcpu.save_state().unwrap();

        let msr_indices = |state: &VcpuState| {
            state
                .saved_msrs
                .iter()
                .flat_map(|msrs| msrs.as_slice())
                .map(|entry| entry.index)
                .collect::<HashSet<_>>()
        };
        let mut dropped: Vec<_> = msr_indices(&state)
            .difference(&msr_indices(&restored_state))
            .copied()
            .collect();
        dropped.sort_unstable();
        assert!(
            dropped.is_empty(),
            "MSRs missing from the snapshot of the restored vCPU: {dropped:x?}"
        );
    }

    #[test]
    fn test_exception_payload_enabled() {
        // KVM_GET_VCPU_EVENTS sets KVM_VCPUEVENT_VALID_PAYLOAD only if the VM has
        // KVM_CAP_EXCEPTION_PAYLOAD enabled.
        let (_vm, vcpu) = setup_vcpu(0x1000);
        let events = vcpu.fd.get_vcpu_events().unwrap();
        assert_ne!(events.flags & kvm_bindings::KVM_VCPUEVENT_VALID_PAYLOAD, 0);
    }

    #[test]
    fn test_vcpu_nested_state_save_restore() {
        let (vm, vcpu) = setup_vcpu(0x10000);
        // Newer kernels refuse the nested state ioctls with nested virtualization disabled.
        if !vm.kvm().fd.check_extension(Cap::NestedState) {
            return;
        }
        vcpu.fd.set_cpuid2(&vm.kvm().supported_cpuid).unwrap();

        // Add the nested state, which save_state() includes only if KVM offers nested
        // virtualization and the CPUID has VMX or SVM.
        let mut state = vcpu.save_state().unwrap();
        state.nested_state = Some(vcpu.get_nested_state().unwrap());

        let (_vm, mut vcpu) = setup_vcpu(0x10000);
        vcpu.restore_state(&state).unwrap();
        assert_eq!(
            vcpu.get_nested_state().unwrap().as_bytes(),
            state.nested_state.unwrap().as_bytes()
        );
    }

    #[test]
    fn test_nested_state_serialization() {
        let mut nested_state = Box::new(KvmNestedStateBuffer::empty());
        nested_state.as_mut_bytes().fill(0xa5);
        let state = VcpuState {
            nested_state: Some(nested_state),
            ..Default::default()
        };

        let serialized = bitcode::serialize(&state).unwrap();
        let restored: VcpuState = bitcode::deserialize(&serialized).unwrap();

        assert_eq!(
            restored.nested_state.unwrap().as_bytes(),
            state.nested_state.unwrap().as_bytes()
        );
    }

    #[test]
    fn test_vcpu_restore_fails_on_unknown_msr() {
        // A snapshot can hold an MSR that the restoring host's KVM does not implement, as one
        // taken on a newer kernel can. KVM_SET_MSRS stops at the first MSR it cannot set and
        // returns how many it wrote. The restore has to fail then, or the vCPU would run with
        // the remaining MSRs unset.
        let (vm, mut vcpu) = setup_vcpu(0x10000);
        configure_vcpu(
            &vm,
            &mut vcpu,
            &CustomCpuTemplate::default(),
            EntryPoint {
                entry_addr: GuestAddress(0),
                protocol: BootProtocol::LinuxBoot,
                setup_header: None,
            },
        )
        .unwrap();
        let mut state = vcpu.save_state().unwrap();

        // As in `test_get_msrs_with_invalid_msr_index`, KVM does not implement MSR index 2.
        // Put it second, so that KVM has MSRs to set before and after it.
        let chunk = &mut state.saved_msrs[0];
        let mut entries: Vec<_> = chunk
            .as_slice()
            .iter()
            .map(|entry| (entry.index, entry.data))
            .collect();
        assert!(entries.len() > 2);
        entries[1] = (2, 0);
        *chunk = msrs_from_entries(&entries);

        let (_restored_vm, mut restored_vcpu) = setup_vcpu(0x10000);
        assert!(matches!(
            restored_vcpu.restore_state(&state),
            Err(KvmVcpuError::VcpuSetMsrsIncomplete)
        ));
    }

    #[test]
    fn test_empty_cpuid_entries_removed() {
        // Test that `get_cpuid()` removes zeroed empty entries from the `KVM_GET_CPUID2` result.
        let (vm, vcpu) = setup_vcpu(0x10000);
        let cpuid = Cpuid::try_from(vm.kvm().supported_cpuid.clone()).unwrap();
        vcpu.configure_cpuid(&cpuid, 1, false).unwrap();

        // Invalid entries filled with 0 should not exist.
        let cpuid = vcpu.get_cpuid().unwrap();
        cpuid.as_slice().iter().for_each(|entry| {
            assert!(
                !(entry.function == 0
                    && entry.index == 0
                    && entry.flags == 0
                    && entry.eax == 0
                    && entry.ebx == 0
                    && entry.ecx == 0
                    && entry.edx == 0)
            );
        });

        // Leaf 0 should have non-zero entry in `Cpuid`.
        let cpuid = Cpuid::try_from(cpuid).unwrap();
        assert_ne!(
            cpuid
                .inner()
                .get(&CpuidKey {
                    leaf: 0,
                    subleaf: 0,
                })
                .unwrap(),
            &CpuidEntry {
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_dump_cpu_config_with_non_configured_vcpu() {
        // Test `dump_cpu_config()` before vcpu configuration.
        //
        // `KVM_GET_CPUID2` returns the result of `KVM_SET_CPUID2`. See
        // https://docs.kernel.org/virt/kvm/api.html#kvm-set-cpuid
        // Since `KVM_SET_CPUID2` has not been called before vcpu configuration, all leaves should
        // be filled with zero. Therefore, `KvmVcpu::dump_cpu_config()` should fail with CPUID type
        // conversion error due to the lack of brand string info in leaf 0x0.
        let (_, vcpu) = setup_vcpu(0x10000);
        match vcpu.dump_cpu_config() {
            Err(KvmVcpuError::ConvertCpuidType(_)) => (),
            Err(err) => panic!("Unexpected error: {err}"),
            Ok(_) => panic!("Dumping CPU configuration should fail before vcpu configuration."),
        }
    }

    #[test]
    fn test_dump_cpu_config_with_configured_vcpu() {
        // Test `dump_cpu_config()` after vcpu configuration.
        let (vm, mut vcpu) = setup_vcpu(0x10000);
        configure_vcpu(
            &vm,
            &mut vcpu,
            &CustomCpuTemplate::default(),
            EntryPoint {
                entry_addr: GuestAddress(0),
                protocol: BootProtocol::LinuxBoot,
                setup_header: None,
            },
        )
        .unwrap();
        vcpu.dump_cpu_config().unwrap();
    }

    #[test]
    #[allow(clippy::redundant_clone)]
    fn test_is_tsc_scaling_required() {
        // Test `is_tsc_scaling_required` as if it were on the same
        // CPU model as the one in the snapshot state.
        let (_, vcpu) = setup_vcpu(0x1000);

        {
            // The frequency difference is within tolerance.
            let mut state = vcpu.save_state().unwrap();
            state.tsc_khz = Some(
                state.tsc_khz.unwrap()
                    + state.tsc_khz.unwrap() * u32::try_from(TSC_KHZ_TOL_NUMERATOR).unwrap()
                        / u32::try_from(TSC_KHZ_TOL_DENOMINATOR).unwrap()
                        / 2,
            );
            assert!(
                !vcpu
                    .is_tsc_scaling_required(state.tsc_khz.unwrap())
                    .unwrap()
            );
        }

        {
            // The frequency difference is over the tolerance.
            let mut state = vcpu.save_state().unwrap();
            state.tsc_khz = Some(
                state.tsc_khz.unwrap()
                    + state.tsc_khz.unwrap() * u32::try_from(TSC_KHZ_TOL_NUMERATOR).unwrap()
                        / u32::try_from(TSC_KHZ_TOL_DENOMINATOR).unwrap()
                        * 2,
            );
            assert!(
                vcpu.is_tsc_scaling_required(state.tsc_khz.unwrap())
                    .unwrap()
            );
        }

        {
            // Try a large frequency (30GHz) in the state and check it doesn't
            // overflow
            assert!(vcpu.is_tsc_scaling_required(30_000_000).unwrap());
        }
    }

    #[test]
    fn test_set_tsc() {
        let (vm, vcpu) = setup_vcpu(0x1000);
        let mut state = vcpu.save_state().unwrap();
        state.tsc_khz = Some(
            state.tsc_khz.unwrap()
                + state.tsc_khz.unwrap() * u32::try_from(TSC_KHZ_TOL_NUMERATOR).unwrap()
                    / u32::try_from(TSC_KHZ_TOL_DENOMINATOR).unwrap()
                    * 2,
        );

        if vm.kvm().fd.check_extension(Cap::TscControl) {
            vcpu.set_tsc_khz(state.tsc_khz.unwrap()).unwrap();
            if vm.kvm().fd.check_extension(Cap::GetTscKhz) {
                assert_eq!(vcpu.get_tsc_khz().ok(), state.tsc_khz);
            } else {
                vcpu.get_tsc_khz().unwrap_err();
            }
        } else {
            vcpu.set_tsc_khz(state.tsc_khz.unwrap()).unwrap_err();
        }
    }

    #[test]
    fn test_get_msrs_with_msrs_to_save() {
        // Test `get_msrs()` with the MSR indices that should be serialized into snapshots.
        // The MSR indices should be valid and this test should succeed.
        let (_, vcpu) = setup_vcpu(0x1000);
        vcpu.get_msrs(vcpu.msrs_to_save.iter().copied()).unwrap();
    }

    #[test]
    fn test_get_msrs_with_msrs_to_dump() {
        // Test `get_msrs()` with the MSR indices that should be dumped.
        // All the MSR indices should be valid and the call should succeed.
        let (_, vcpu) = setup_vcpu(0x1000);

        let kvm = kvm_ioctls::Kvm::new().unwrap();
        let msrs_to_dump = crate::arch::x86_64::msr::get_msrs_to_dump(&kvm).unwrap();
        vcpu.get_msrs(msrs_to_dump.as_slice().iter().copied())
            .unwrap();
    }

    #[test]
    fn test_get_msrs_with_invalid_msr_index() {
        // Test `get_msrs()` with unsupported MSR indices. This should return `VcpuGetMsr` error
        // that happens when `KVM_GET_MSRS` fails to populate MSR values in the middle and exits.
        // Currently, MSR indices 2..=4 are not listed as supported MSRs.
        let (_, vcpu) = setup_vcpu(0x1000);
        let msr_index_list: Vec<u32> = vec![2, 3, 4];
        match vcpu.get_msrs(msr_index_list.iter().copied()) {
            Err(KvmVcpuError::VcpuGetMsr(_)) => (),
            Err(err) => panic!("Unexpected error: {err}"),
            Ok(_) => {
                panic!("KvmVcpu::get_msrs() for unsupported MSRs should fail with VcpuGetMsr.")
            }
        }
    }

    pub(crate) fn msrs_from_entries(msr_entries: &[(u32, u64)]) -> Msrs {
        Msrs::from_entries(
            &msr_entries
                .iter()
                .map(|&(index, data)| kvm_msr_entry {
                    index,
                    data,
                    ..Default::default()
                })
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    fn assert_msrs(msr_chunks: &[Msrs], expected_msr_entries: &[(u32, u64)]) {
        let flattened_msrs = msr_chunks.iter().flat_map(|msrs| msrs.as_slice());
        for (a, b) in flattened_msrs.zip(expected_msr_entries.iter()) {
            assert_eq!(a.index, b.0);
            assert_eq!(a.data, b.1);
        }
    }

    #[test]
    fn test_defer_msrs() {
        let to_defer = DEFERRED_MSRS[0];

        let mut msr_chunks = [msrs_from_entries(&[(to_defer, 0), (MSR_IA32_TSC, 1)])];

        let deferred = KvmVcpu::extract_deferred_msrs(&mut msr_chunks).unwrap();

        assert_eq!(deferred.as_slice().len(), 1, "did not correctly defer MSR");
        assert_eq!(
            msr_chunks[0].as_slice().len(),
            1,
            "deferred MSR not removed from chunk"
        );

        assert_eq!(deferred.as_slice()[0].index, to_defer);
        assert_eq!(msr_chunks[0].as_slice()[0].index, MSR_IA32_TSC);
    }

    #[test]
    fn test_fix_zero_tsc_deadline_msr_zero_same_chunk() {
        // Place both TSC and TSC_DEADLINE MSRs in the same chunk.
        let mut msr_chunks = [msrs_from_entries(&[
            (MSR_IA32_TSC_DEADLINE, 0),
            (MSR_IA32_TSC, 42),
        ])];

        KvmVcpu::fix_zero_tsc_deadline_msr(&mut msr_chunks);

        // We expect for the MSR_IA32_TSC_DEADLINE to get updated with the MSR_IA32_TSC value.
        assert_msrs(
            &msr_chunks,
            &[(MSR_IA32_TSC_DEADLINE, 42), (MSR_IA32_TSC, 42)],
        );
    }

    #[test]
    fn test_fix_zero_tsc_deadline_msr_zero_separate_chunks() {
        // Place both TSC and TSC_DEADLINE MSRs in separate chunks.
        let mut msr_chunks = [
            msrs_from_entries(&[(MSR_IA32_TSC_DEADLINE, 0)]),
            msrs_from_entries(&[(MSR_IA32_TSC, 42)]),
        ];

        KvmVcpu::fix_zero_tsc_deadline_msr(&mut msr_chunks);

        // We expect for the MSR_IA32_TSC_DEADLINE to get updated with the MSR_IA32_TSC value.
        assert_msrs(
            &msr_chunks,
            &[(MSR_IA32_TSC_DEADLINE, 42), (MSR_IA32_TSC, 42)],
        );
    }

    #[test]
    fn test_fix_zero_tsc_deadline_msr_non_zero() {
        let mut msr_chunks = [msrs_from_entries(&[
            (MSR_IA32_TSC_DEADLINE, 1),
            (MSR_IA32_TSC, 2),
        ])];

        KvmVcpu::fix_zero_tsc_deadline_msr(&mut msr_chunks);

        // We expect that MSR_IA32_TSC_DEADLINE should remain unchanged, because it is non-zero
        // already.
        assert_msrs(
            &msr_chunks,
            &[(MSR_IA32_TSC_DEADLINE, 1), (MSR_IA32_TSC, 2)],
        );
    }

    #[test]
    fn test_get_msr_chunks_256_entries() {
        use crate::arch::x86_64::generated::msr_index::MSR_STAR;

        let (_vm, vcpu) = setup_vcpu(0x1000);
        // Repeat a readable MSR so the test does not require 256 distinct host MSRs.
        let mut indices = [MSR_IA32_TSC; 256];
        indices[255] = MSR_STAR;
        let chunks = vcpu.get_msr_chunks(indices.iter().copied()).unwrap();
        let saved = chunks.iter().flat_map(|chunk| chunk.as_slice());
        assert!(saved.map(|entry| entry.index).eq(indices));
    }

    #[test]
    fn test_get_msr_chunks_preserved_order() {
        // Regression test for #4666
        let vm = setup_vm();
        let vcpu = KvmVcpu::new(0, &vm).unwrap();

        // The list of supported MSR indices, in the order they were returned by KVM
        let msrs_to_save = vm.msrs_to_save();
        // The MSRs after processing. The order should be identical to the one returned by KVM, with
        // the exception of deferred MSRs, which should be moved to the end (but show up in the same
        // order as they are listed in [`DEFERRED_MSRS`].
        let msr_chunks = vcpu
            .get_msr_chunks(vcpu.msrs_to_save.iter().copied())
            .unwrap();

        msr_chunks
            .iter()
            .flat_map(|chunk| chunk.as_slice().iter())
            .zip(
                msrs_to_save
                    .iter()
                    .filter(|&idx| !DEFERRED_MSRS.contains(idx))
                    .chain(DEFERRED_MSRS.iter()),
            )
            .for_each(|(left, &right)| assert_eq!(left.index, right));
    }
}
