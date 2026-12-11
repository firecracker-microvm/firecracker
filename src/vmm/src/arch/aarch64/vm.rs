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
    // Guest counters to write again on the next resume, see `KvmVm::defer_clock_restore`.
    deferred_counters: Mutex<Option<Aarch64RegisterVec>>,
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
            deferred_counters: Mutex::new(None),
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

    /// Keeps the guest counters of a restored snapshot, to write them again when the vCPUs are
    /// next resumed.
    ///
    /// Restoring the vCPU registers starts the guest counters, and KVM keeps them counting while
    /// the vCPUs are paused. Without writing them again, a guest resumed some time after its
    /// snapshot was loaded sees all that time pass at once, as if every vCPU had stalled for that
    /// long, and reports RCU stalls.
    ///
    /// KVM keeps one offset per counter for the whole VM, so the counters of the first vCPU stand
    /// for those of all vCPUs.
    pub(crate) fn defer_clock_restore(&self, _: &VmState, vcpu_states: &[VcpuState]) {
        let vcpu0 = vcpu_states
            .first()
            .expect("a microVM has at least one vCPU");
        *self.deferred_counters.lock().expect("Poisoned lock") = Some(vcpu0.counters());
    }

    /// Writes the guest counters kept by [`KvmVm::defer_clock_restore`], if any, on vCPU 0.
    ///
    /// The vCPUs must be paused. Writing the counters on one vCPU moves them for all vCPUs.
    pub(crate) fn write_deferred_clocks_to_kvm(&self) -> Result<(), VmmError> {
        let mut deferred = self.deferred_counters.lock().expect("Poisoned lock");
        let Some(counters) = deferred.as_ref() else {
            return Ok(());
        };
        self.vcpus_handles()
            .first_mut()
            .ok_or(VmmError::VcpuMessage)?
            .restore_clock(counters.clone())?;
        *deferred = None;
        Ok(())
    }

    /// Copies the guest counters kept by [`KvmVm::defer_clock_restore`], if any, into
    /// `vcpu_states`.
    ///
    /// A snapshot of a restored microVM that was never resumed then carries the guest counters of
    /// the snapshot it was restored from.
    pub(crate) fn copy_deferred_clocks_to_snapshot(
        &self,
        _: &mut VmState,
        vcpu_states: &mut [VcpuState],
    ) {
        let deferred = self.deferred_counters.lock().expect("Poisoned lock");
        let Some(counters) = deferred.as_ref() else {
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
    fn test_copy_deferred_clocks_to_snapshot() {
        let vm = setup_vm_with_memory(0x1000);
        let mut vm_state = VmState::default();
        let mut states = vec![
            state_with(&[(KVM_REG_ARM_TIMER_CNT, 1000), (MIDR_EL1, 7)]),
            state_with(&[(KVM_REG_ARM_TIMER_CNT, 1001), (MIDR_EL1, 7)]),
        ];

        // Nothing is deferred yet, so the states keep their own counters.
        vm.copy_deferred_clocks_to_snapshot(&mut vm_state, &mut states);
        assert_eq!(reg_value(&states[0], KVM_REG_ARM_TIMER_CNT), 1000);
        assert_eq!(reg_value(&states[1], KVM_REG_ARM_TIMER_CNT), 1001);

        vm.defer_clock_restore(&vm_state, &[state_with(&[(KVM_REG_ARM_TIMER_CNT, 5)])]);
        vm.copy_deferred_clocks_to_snapshot(&mut vm_state, &mut states);
        for state in &states {
            assert_eq!(reg_value(state, KVM_REG_ARM_TIMER_CNT), 5);
            assert_eq!(reg_value(state, MIDR_EL1), 7);
        }
    }
}
