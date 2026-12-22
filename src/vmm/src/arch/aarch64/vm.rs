// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Mutex, OnceLock};

use kvm_bindings::{KVM_CAP_ARM_WRITABLE_IMP_ID_REGS, KVMIO, kvm_enable_cap};
use serde::{Deserialize, Serialize};
use vmm_sys_util::errno;
use vmm_sys_util::ioctl::ioctl_with_ref;
use vmm_sys_util::ioctl_iow_nr;

use crate::arch::aarch64::gic::GicState;
use crate::arch::aarch64::regs::Aarch64RegisterVec;
use crate::logger::warn;
use crate::snapshot::Persist;
use crate::vstate::memory::{GuestMemoryExtension, GuestMemoryState};
use crate::vstate::resources::{ResourceAllocator, ResourceAllocatorState};
use crate::vstate::vcpu::VcpuState;
use crate::vstate::vm::{VmCommon, VmError};
use crate::{Kvm, VmmError};

// TODO(https://github.com/rust-vmm/kvm/pull/382): kvm-ioctls does not expose
// `VmFd::enable_cap` on aarch64 yet; this is the same definition it uses
// internally. Replace the direct ioctl with `enable_cap` once a release
// containing that PR is available.
#[allow(missing_docs)]
mod ioctls {
    use super::*;
    ioctl_iow_nr!(KVM_ENABLE_CAP, KVMIO, 0xa3, kvm_enable_cap);
}

/// Structure representing the current architecture's understand of what a "virtual machine" is.
#[derive(Debug)]
pub struct KvmVm {
    /// Architecture independent parts of a vm.
    pub common: VmCommon,
    // On aarch64 we need to keep around the fd obtained by creating the VGIC device.
    irqchip_handle: OnceLock<crate::arch::aarch64::gic::GICDevice>,
    // Guest counters of the snapshot this VM was loaded from, until its first resume restores
    // them, see `KvmVm::keep_guest_clocks`.
    kept_counters: Mutex<Option<Aarch64RegisterVec>>,
}

/// Error type for [`KvmVm::restore_state`]
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum KvmVmError {
    /// Error creating the global interrupt controller: {0}
    VmCreateGIC(crate::arch::aarch64::gic::GicError),
    /// Failed to save the VM's GIC state: {0}
    SaveGic(crate::arch::aarch64::gic::GicError),
    /// Failed to restore the VM's GIC state: {0}
    RestoreGic(crate::arch::aarch64::gic::GicError),
    /// Failed to restore resource allocator: {0}
    ResourceAllocator(#[from] vm_allocator::Error),
    /// clock_realtime is not supported on aarch64.
    ClockRealtimeNotSupported,
}

impl KvmVm {
    /// Create a new `KvmVm` struct.
    pub fn new(kvm: Kvm) -> Result<KvmVm, VmError> {
        let common = Self::create_common(kvm)?;

        // KVM gates writes to the implementation ID registers (MIDR_EL1,
        // REVIDR_EL1, AIDR_EL1) behind KVM_CAP_ARM_WRITABLE_IMP_ID_REGS,
        // which must be enabled before any vCPU is created. Without it, a
        // custom CPU template that modifies these registers fails at boot
        // with EINVAL when the template is applied. Enabling the capability
        // on its own does not change guest-visible state: the registers keep
        // their host values unless a template rewrites them, and writes of
        // unchanged values (e.g. on snapshot restore) were already accepted
        // before this capability existed.
        if common
            .fd
            .check_extension_raw(u64::from(KVM_CAP_ARM_WRITABLE_IMP_ID_REGS))
            == 1
        {
            let cap = kvm_enable_cap {
                cap: KVM_CAP_ARM_WRITABLE_IMP_ID_REGS,
                ..Default::default()
            };
            // SAFETY: The ioctl is safe because we allocated the struct and
            // the kernel will only read the size of the struct.
            let ret = unsafe { ioctl_with_ref(&common.fd, ioctls::KVM_ENABLE_CAP(), &cap) };
            if ret != 0 {
                // Not fatal: a VM whose CPU template does not touch the
                // implementation ID registers is unaffected, and one that
                // does will fail loudly when the template is applied.
                warn!(
                    "Failed to enable KVM_CAP_ARM_WRITABLE_IMP_ID_REGS: {}",
                    errno::Error::last()
                );
            }
        }

        Ok(KvmVm {
            common,
            irqchip_handle: OnceLock::new(),
            kept_counters: Mutex::new(None),
        })
    }

    /// Pre-vCPU creation setup.
    pub fn arch_pre_create_vcpus(&self, _: u8) -> Result<(), KvmVmError> {
        Ok(())
    }

    /// Post-vCPU creation setup.
    pub fn arch_post_create_vcpus(&self, nr_vcpus: u8) -> Result<(), KvmVmError> {
        // On aarch64, the vCPUs need to be created (i.e call KVM_CREATE_VCPU) before setting up the
        // IRQ chip because the `KVM_CREATE_VCPU` ioctl will return error if the IRQCHIP
        // was already initialized.
        // Search for `kvm_arch_vcpu_create` in arch/arm/kvm/arm.c.
        self.setup_irqchip(nr_vcpus)
    }

    /// Creates the GIC (Global Interrupt Controller).
    pub fn setup_irqchip(&self, vcpu_count: u8) -> Result<(), KvmVmError> {
        let gic = crate::arch::aarch64::gic::create_gic(self.fd(), vcpu_count.into(), None)
            .map_err(KvmVmError::VmCreateGIC)?;
        // KVM refuses to create a second GIC, so create_gic() fails before this can be reached.
        self.irqchip_handle.set(gic).expect("IRQ chip already set");
        Ok(())
    }

    /// Gets a reference to the irqchip of the VM.
    pub fn get_irqchip(&self) -> &crate::arch::aarch64::gic::GICDevice {
        self.irqchip_handle.get().expect("IRQ chip not set")
    }

    /// Saves and returns the KVM VM state.
    pub fn save_state(&self, mpidrs: &[u64]) -> Result<VmState, KvmVmError> {
        Ok(VmState {
            memory: self.common.guest_memory.describe(),
            gic: self
                .get_irqchip()
                .save_device(mpidrs)
                .map_err(KvmVmError::SaveGic)?,
            resource_allocator: self.resource_allocator().save(),
        })
    }

    /// Restore the KVM VM state
    ///
    /// # Errors
    ///
    /// When [`crate::arch::aarch64::gic::GICDevice::restore_device`] errors.
    pub fn restore_state(&self, mpidrs: &[u64], state: &VmState) -> Result<(), KvmVmError> {
        self.get_irqchip()
            .restore_device(mpidrs, &state.gic)
            .map_err(KvmVmError::RestoreGic)?;
        *self.resource_allocator() = ResourceAllocator::restore((), &state.resource_allocator)?;

        Ok(())
    }

    /// Keeps the guest counters of a loaded snapshot for [`KvmVm::restore_guest_clocks`].
    ///
    /// KVM runs the guest counters from the moment they are written, also while the vCPUs are
    /// paused. The first resume therefore restores them, right before the vCPUs run. Otherwise
    /// the guest would see the time between the load and that resume pass at once, as if every
    /// vCPU had stalled for that long, and report RCU stalls.
    ///
    /// KVM keeps one offset per counter for the whole VM, so the counters of the first vCPU stand
    /// for those of all vCPUs.
    ///
    /// # Errors
    ///
    /// When `clock_realtime` is set: aarch64 has no guest clock that KVM can advance by the
    /// real time that passed since the snapshot was taken.
    pub(crate) fn keep_guest_clocks(
        &self,
        _: &VmState,
        vcpu_states: &[VcpuState],
        clock_realtime: bool,
    ) -> Result<(), KvmVmError> {
        if clock_realtime {
            return Err(KvmVmError::ClockRealtimeNotSupported);
        }

        let vcpu0 = vcpu_states
            .first()
            .expect("a microVM has at least one vCPU");
        *self.kept_counters.lock().expect("Poisoned lock") = Some(vcpu0.counters());
        Ok(())
    }

    /// Restores the guest counters kept by [`KvmVm::keep_guest_clocks`], if any, and forgets
    /// them: only the first resume after a snapshot load restores guest clocks.
    ///
    /// The vCPUs must be paused. Writing the counters on vCPU 0 moves them for all vCPUs.
    pub(crate) fn restore_guest_clocks(&self) -> Result<(), VmmError> {
        let mut kept = self.kept_counters.lock().expect("Poisoned lock");
        let Some(counters) = kept.as_ref() else {
            return Ok(());
        };
        self.vcpus_handles()
            .first_mut()
            .ok_or(VmmError::VcpuMessage)?
            .restore_clock(counters.clone())?;
        *kept = None;
        Ok(())
    }

    /// Puts the guest counters kept by [`KvmVm::keep_guest_clocks`], if any, into the snapshot
    /// that `vcpu_states` are for.
    ///
    /// Until [`KvmVm::restore_guest_clocks`] writes them, the guest counters that KVM holds are
    /// not those of the guest, so what was read from it for the snapshot is replaced. The guest
    /// of a microVM that was not resumed since its snapshot was loaded is still at the time of
    /// that snapshot.
    pub(crate) fn save_kept_guest_clocks(&self, _: &mut VmState, vcpu_states: &mut [VcpuState]) {
        let kept = self.kept_counters.lock().expect("Poisoned lock");
        let Some(counters) = kept.as_ref() else {
            return;
        };
        for state in vcpu_states {
            for mut reg in state.regs.iter_mut() {
                if let Some(saved) = counters.iter().find(|saved| saved.id == reg.id) {
                    reg.set_value(saved.value::<u64, 8>());
                }
            }
        }
    }
}

/// Structure holding an general specific VM state.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct VmState {
    /// Guest memory state
    pub memory: GuestMemoryState,
    /// GIC state.
    pub gic: GicState,
    /// resource allocator
    pub resource_allocator: ResourceAllocatorState,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::aarch64::regs::{Aarch64RegisterRef, KVM_REG_ARM_TIMER_CNT, MIDR_EL1};
    use crate::vstate::vm::tests::setup_vm_with_memory;

    fn state_with(regs: &[(u64, u64)]) -> VcpuState {
        let mut state = VcpuState::default();
        for (id, value) in regs {
            state
                .regs
                .push(Aarch64RegisterRef::new(*id, &value.to_le_bytes()));
        }
        state
    }

    fn reg_value(state: &VcpuState, id: u64) -> u64 {
        state
            .regs
            .iter()
            .find(|reg| reg.id == id)
            .unwrap()
            .value::<u64, 8>()
    }

    #[test]
    fn test_keep_guest_clocks_rejects_clock_realtime() {
        let vm = setup_vm_with_memory(0x1000);
        let loaded = [state_with(&[(KVM_REG_ARM_TIMER_CNT, 5)])];

        assert_eq!(
            vm.keep_guest_clocks(&VmState::default(), &loaded, true),
            Err(KvmVmError::ClockRealtimeNotSupported)
        );
        vm.keep_guest_clocks(&VmState::default(), &loaded, false)
            .unwrap();
    }

    #[test]
    fn test_save_kept_guest_clocks() {
        let vm = setup_vm_with_memory(0x1000);
        let mut vm_state = VmState::default();
        // What a new snapshot reads from KVM.
        let mut states = vec![
            state_with(&[(KVM_REG_ARM_TIMER_CNT, 1000), (MIDR_EL1, 7)]),
            state_with(&[(KVM_REG_ARM_TIMER_CNT, 1001), (MIDR_EL1, 7)]),
        ];

        // A VM that was not loaded from a snapshot keeps no guest counters: the snapshot has the
        // ones of KVM.
        vm.save_kept_guest_clocks(&mut vm_state, &mut states);
        assert_eq!(reg_value(&states[0], KVM_REG_ARM_TIMER_CNT), 1000);
        assert_eq!(reg_value(&states[1], KVM_REG_ARM_TIMER_CNT), 1001);

        // Until the first resume, the snapshot has the guest counters of the loaded snapshot.
        let loaded = [state_with(&[(KVM_REG_ARM_TIMER_CNT, 5)])];
        vm.keep_guest_clocks(&vm_state, &loaded, false).unwrap();
        vm.save_kept_guest_clocks(&mut vm_state, &mut states);
        for state in &states {
            assert_eq!(reg_value(state, KVM_REG_ARM_TIMER_CNT), 5);
            assert_eq!(reg_value(state, MIDR_EL1), 7);
        }
    }
}
