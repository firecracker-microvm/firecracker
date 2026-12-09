// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::sync::{Arc, Mutex};

use kvm_bindings::{
    KVM_CAP_EXCEPTION_PAYLOAD, KVM_CAP_PMU_CAPABILITY, KVM_CLOCK_REALTIME, KVM_IRQCHIP_IOAPIC,
    KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE, KVM_PIT_SPEAKER_DUMMY, KVM_PMU_CAP_DISABLE,
    MsrList, kvm_clock_data, kvm_enable_cap, kvm_irqchip, kvm_pit_config, kvm_pit_state2,
};
use kvm_ioctls::{Cap, MsrFilterDefaultAction, MsrFilterRange, MsrFilterRangeFlags, VmFd};
use serde::{Deserialize, Serialize};
use utils::time::{ClockType, get_time_ns};

use crate::VmmError;
use crate::arch::x86_64::generated::msr_index::{
    MSR_AMD64_PERF_CNTR_GLOBAL_STATUS, MSR_F15H_PERF_CTL0, MSR_K7_EVNTSEL0,
};
use crate::arch::x86_64::msr::MsrError;
use crate::arch::x86_64::vcpu::{TscRestore, TscState};
use crate::cpu_config::x86_64::cpuid::VENDOR_ID_AMD;
use crate::cpu_config::x86_64::cpuid::common::get_vendor_id_from_host;
use crate::snapshot::Persist;
use crate::utils::u64_to_usize;
use crate::vstate::bus::Bus;
use crate::vstate::kvm::Kvm;
use crate::vstate::memory::{GuestMemoryExtension, GuestMemoryState};
use crate::vstate::resources::{ResourceAllocator, ResourceAllocatorState};
use crate::vstate::vcpu::VcpuState;
use crate::vstate::vm::{VmCommon, VmError};

/// Error type for [`KvmVm::restore_state`]
#[allow(missing_docs)]
#[cfg(target_arch = "x86_64")]
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum KvmVmError {
    /// Failed to check KVM capability (0): {1}
    CheckCapability(Cap, kvm_ioctls::Error),
    /// Failed to disable the guest PMU: {0}
    DisablePmu(kvm_ioctls::Error),
    /// Failed to set the AMD PMU MSR filter: {0}
    FilterAmdPmuMsrs(kvm_ioctls::Error),
    /// Set PIT2 error: {0}
    SetPit2(kvm_ioctls::Error),
    /// Set clock error: {0}
    SetClock(kvm_ioctls::Error),
    /// clock_realtime requested but not present in the snapshot state
    ClockRealtimeNotInState,
    /// Set IrqChipPicMaster error: {0}
    SetIrqChipPicMaster(kvm_ioctls::Error),
    /// Set IrqChipPicSlave error: {0}
    SetIrqChipPicSlave(kvm_ioctls::Error),
    /// Set IrqChipIoAPIC error: {0}
    SetIrqChipIoAPIC(kvm_ioctls::Error),
    /// Failed to get KVM vm pit state: {0}
    VmGetPit2(kvm_ioctls::Error),
    /// Failed to get KVM vm clock: {0}
    VmGetClock(kvm_ioctls::Error),
    /// Failed to get KVM vm irqchip: {0}
    VmGetIrqChip(kvm_ioctls::Error),
    /// Failed to set KVM vm irqchip: {0}
    VmSetIrqChip(kvm_ioctls::Error),
    /// Failed to get MSR index list to save into snapshots: {0}
    GetMsrsToSave(MsrError),
    /// Failed during KVM_SET_TSS_ADDRESS: {0}
    SetTssAddress(kvm_ioctls::Error),
    /// Failed to enable KVM_CAP_EXCEPTION_PAYLOAD: {0}
    EnableExceptionPayload(kvm_ioctls::Error),
    /// Failed to restore resource allocator: {0}
    ResourceAllocator(#[from] vm_allocator::Error),
}

/// Guest clocks of a restored snapshot, kept to restore them again when the vCPUs are resumed.
#[derive(Debug)]
struct DeferredClocks {
    /// Guest kvmclock at snapshot time, in nanoseconds.
    kvmclock_ns: u64,
    /// The TSC state of each vCPU in the snapshot.
    tsc: Vec<Option<TscState>>,
}

/// Structure representing the current architecture's understand of what a "virtual machine" is.
#[derive(Debug)]
pub struct KvmVm {
    /// Architecture independent parts of a vm
    pub common: VmCommon,
    msrs_to_save: MsrList,
    /// Size in bytes requiring to hold the dynamically-sized `kvm_xsave` struct.
    ///
    /// `None` if `KVM_CAP_XSAVE2` not supported.
    xsave2_size: Option<usize>,
    /// Port IO bus
    pub pio_bus: Arc<Bus>,
    /// Guest clocks to restore again on the next resume, see `KvmVm::defer_clock_restore`.
    deferred_clocks: Mutex<Option<DeferredClocks>>,
}

impl KvmVm {
    /// Create a new `KvmVm` struct.
    pub fn new(kvm: Kvm) -> Result<KvmVm, VmError> {
        let common = Self::create_common(kvm)?;
        Self::disable_pmu(&common.fd)?;
        Self::filter_amd_pmu_msrs(&common.fd)?;
        Self::enable_exception_payload(&common.fd)?;

        let msrs_to_save = common
            .kvm
            .msrs_to_save()
            .map_err(KvmVmError::GetMsrsToSave)?;

        // `KVM_CAP_XSAVE2` was introduced to support dynamically-sized XSTATE buffer in kernel
        // v5.17. `KVM_GET_EXTENSION(KVM_CAP_XSAVE2)` returns the required size in byte if
        // supported; otherwise returns 0.
        // https://github.com/torvalds/linux/commit/be50b2065dfa3d88428fdfdc340d154d96bf6848
        //
        // Cache the value in order not to call it at each vCPU creation.
        let xsave2_size = match common.fd.check_extension_int(Cap::Xsave2) {
            // Catch all negative values just in case although the possible negative return value
            // of ioctl() is only -1.
            ..=-1 => {
                return Err(VmError::Arch(KvmVmError::CheckCapability(
                    Cap::Xsave2,
                    vmm_sys_util::errno::Error::last(),
                )));
            }
            0 => None,
            // SAFETY: Safe because negative values are handled above.
            ret => Some(usize::try_from(ret).unwrap()),
        };

        common
            .fd
            .set_tss_address(u64_to_usize(crate::arch::x86_64::layout::KVM_TSS_ADDRESS))
            .map_err(KvmVmError::SetTssAddress)?;

        let pio_bus = Arc::new(Bus::new());

        Ok(KvmVm {
            common,
            msrs_to_save,
            xsave2_size,
            pio_bus,
            deferred_clocks: Mutex::new(None),
        })
    }

    /// Disables the guest PMU.
    fn disable_pmu(fd: &VmFd) -> Result<(), KvmVmError> {
        // KVM cannot do this before Linux 5.18, and has no PMU to disable with `enable_pmu=N`.
        let adjustable = fd.check_extension_raw(u64::from(KVM_CAP_PMU_CAPABILITY));
        if !u32::try_from(adjustable).is_ok_and(|caps| caps & KVM_PMU_CAP_DISABLE != 0) {
            return Ok(());
        }

        let cap = kvm_enable_cap {
            cap: KVM_CAP_PMU_CAPABILITY,
            args: [u64::from(KVM_PMU_CAP_DISABLE), 0, 0, 0],
            ..Default::default()
        };
        fd.enable_cap(&cap).map_err(KvmVmError::DisablePmu)
    }

    /// On AMD hosts, denies the guest access to the PMU MSRs.
    fn filter_amd_pmu_msrs(fd: &VmFd) -> Result<(), KvmVmError> {
        if !get_vendor_id_from_host().is_ok_and(|vendor| &vendor == VENDOR_ID_AMD) {
            return Ok(());
        }

        // A cleared bit denies the MSR. KVM reads each bitmap in units of `long`.
        const DENY: [u8; 8] = [0; 8];
        let deny = |base, msr_count| MsrFilterRange {
            flags: MsrFilterRangeFlags::READ | MsrFilterRangeFlags::WRITE,
            base,
            msr_count,
            bitmap: &DENY,
        };
        fd.set_msr_filter(
            MsrFilterDefaultAction::ALLOW,
            &[
                // Legacy event selects and counters (0xC0010000..=0xC0010007)
                deny(MSR_K7_EVNTSEL0, 8),
                // PerfCtrExtCore event selects and counters (0xC0010200..=0xC001020B)
                deny(MSR_F15H_PERF_CTL0, 12),
                // PerfMonV2 global control and status (0xC0000300..=0xC0000303)
                deny(MSR_AMD64_PERF_CNTR_GLOBAL_STATUS, 4),
            ],
        )
        .map_err(KvmVmError::FilterAmdPmuMsrs)
    }

    /// Enables `KVM_CAP_EXCEPTION_PAYLOAD` if the host's KVM supports it.
    ///
    /// With it, `KVM_GET_VCPU_EVENTS` reports an exception that KVM has queued but not injected yet
    /// as pending, without writing its payload to CR2 (#PF) or DR6 (#DB). `KVM_SET_VCPU_EVENTS`
    /// restores it that way, so a nested hypervisor can still intercept the exception after a
    /// snapshot restore. The capability does not change how the guest runs, only how a snapshot's
    /// vCPU state describes such an exception. Firecracker therefore enables it for every microVM,
    /// not only for guests that see VMX or SVM.
    /// <https://docs.kernel.org/virt/kvm/api.html#kvm-cap-exception-payload>
    fn enable_exception_payload(fd: &VmFd) -> Result<(), KvmVmError> {
        if fd.check_extension_raw(u64::from(KVM_CAP_EXCEPTION_PAYLOAD)) <= 0 {
            return Ok(());
        }

        let cap = kvm_enable_cap {
            cap: KVM_CAP_EXCEPTION_PAYLOAD,
            args: [1, 0, 0, 0],
            ..Default::default()
        };
        fd.enable_cap(&cap)
            .map_err(KvmVmError::EnableExceptionPayload)
    }

    /// Pre-vCPU creation setup.
    pub fn arch_pre_create_vcpus(&self, _: u8) -> Result<(), KvmVmError> {
        // For x86_64 we need to create the interrupt controller before calling `KVM_CREATE_VCPUS`
        self.setup_irqchip()
    }

    /// Post-vCPU creation setup.
    pub fn arch_post_create_vcpus(&self, _: u8) -> Result<(), KvmVmError> {
        Ok(())
    }

    /// Restores the KVM VM state.
    ///
    /// # Errors
    ///
    /// When:
    /// - [`kvm_ioctls::VmFd::set_pit`] errors.
    /// - [`kvm_ioctls::VmFd::set_clock`] errors.
    /// - [`kvm_ioctls::VmFd::set_irqchip`] errors.
    /// - [`kvm_ioctls::VmFd::set_irqchip`] errors.
    /// - [`kvm_ioctls::VmFd::set_irqchip`] errors.
    pub fn restore_state(&self, state: &VmState, clock_realtime: bool) -> Result<(), KvmVmError> {
        self.fd()
            .set_pit2(&state.pitstate)
            .map_err(KvmVmError::SetPit2)?;
        let mut clock = state.clock;
        clock.flags = if clock_realtime {
            // clock_realtime needs to be present in the snapshot
            if clock.flags & KVM_CLOCK_REALTIME == 0 {
                return Err(KvmVmError::ClockRealtimeNotInState);
            }
            KVM_CLOCK_REALTIME
        } else {
            0
        };
        self.fd().set_clock(&clock).map_err(KvmVmError::SetClock)?;
        self.fd()
            .set_irqchip(&state.pic_master)
            .map_err(KvmVmError::SetIrqChipPicMaster)?;
        self.fd()
            .set_irqchip(&state.pic_slave)
            .map_err(KvmVmError::SetIrqChipPicSlave)?;
        self.fd()
            .set_irqchip(&state.ioapic)
            .map_err(KvmVmError::SetIrqChipIoAPIC)?;
        *self.resource_allocator() = ResourceAllocator::restore((), &state.resource_allocator)?;
        Ok(())
    }

    /// Keeps the guest clocks of a restored snapshot, to restore them again when the vCPUs are
    /// next resumed.
    ///
    /// KVM runs the kvmclock and the TSC of the guest from the moment they are restored, also
    /// while the vCPUs are paused. Without restoring them again, a guest resumed some time after
    /// its snapshot was loaded sees all that time pass at once.
    pub(crate) fn defer_clock_restore(&self, state: &VmState, vcpu_states: &[VcpuState]) {
        *self.deferred_clocks.lock().expect("Poisoned lock") = Some(DeferredClocks {
            kvmclock_ns: state.clock.clock,
            tsc: vcpu_states.iter().map(VcpuState::tsc_state).collect(),
        });
    }

    /// Restores the guest clocks kept by [`KvmVm::defer_clock_restore`], if any.
    ///
    /// The vCPUs must be paused. The first vCPU moves its TSC back to the value in the snapshot
    /// and the other vCPUs follow it, so that they all keep running on one TSC.
    ///
    /// The kvmclock follows that TSC, so that the two guest clocks stay in step: it is set as far
    /// past its value in the snapshot as the TSC is by then, which is the time the other vCPUs
    /// took to follow it.
    pub(crate) fn write_deferred_clocks_to_kvm(&self) -> Result<(), VmmError> {
        let mut deferred = self.deferred_clocks.lock().expect("Poisoned lock");
        let Some(clocks) = deferred.as_ref() else {
            return Ok(());
        };
        let mut handles = self.vcpus_handles();
        let mut states = handles
            .iter_mut()
            .zip(&clocks.tsc)
            .filter_map(|(handle, state)| Some((handle, (*state)?)));
        let offset = match states.next() {
            Some((handle, state)) => handle.restore_clock(TscRestore::Rewind(state))?,
            None => None,
        };
        // The TSC runs on while the other vCPUs follow it, so count that time in. Setting the
        // kvmclock before they have would make KVM stop deriving it from the TSC for a while.
        let first_at_ns = get_time_ns(ClockType::Monotonic);
        for (handle, state) in states {
            handle.restore_clock(TscRestore::Follow { offset, state })?;
        }
        let ahead_ns = get_time_ns(ClockType::Monotonic) - first_at_ns;
        self.fd()
            .set_clock(&kvm_clock_data {
                // The kvmclock counts nanoseconds of guest uptime: one that overflows here, 584
                // years of it, can only come from a malformed snapshot.
                clock: clocks.kvmclock_ns.strict_add(ahead_ns),
                ..Default::default()
            })
            .map_err(|err| VmError::Arch(KvmVmError::SetClock(err)))?;
        *deferred = None;
        Ok(())
    }

    /// Copies the guest clocks kept by [`KvmVm::defer_clock_restore`], if any, into `state` and
    /// `vcpu_states`.
    ///
    /// A snapshot of a restored microVM that was never resumed then carries the guest clocks of
    /// the snapshot it was restored from.
    pub(crate) fn copy_deferred_clocks_to_snapshot(
        &self,
        state: &mut VmState,
        vcpu_states: &mut [VcpuState],
    ) {
        let deferred = self.deferred_clocks.lock().expect("Poisoned lock");
        let Some(clocks) = deferred.as_ref() else {
            return;
        };
        // The guest is still at the saved kvmclock. Keep this host's timestamp and flags so a
        // realtime restore advances from this snapshot, not its parent.
        state.clock.clock = clocks.kvmclock_ns;
        for (vcpu_state, tsc) in vcpu_states.iter_mut().zip(&clocks.tsc) {
            if let Some(tsc) = *tsc {
                vcpu_state.set_tsc_state(tsc);
            }
        }
    }

    /// Creates the irq chip and an in-kernel device model for the PIT.
    pub fn setup_irqchip(&self) -> Result<(), KvmVmError> {
        self.fd()
            .create_irq_chip()
            .map_err(KvmVmError::VmSetIrqChip)?;
        // We need to enable the emulation of a dummy speaker port stub so that writing to port 0x61
        // (i.e. KVM_SPEAKER_BASE_ADDRESS) does not trigger an exit to user space.
        let pit_config = kvm_pit_config {
            flags: KVM_PIT_SPEAKER_DUMMY,
            ..Default::default()
        };
        self.fd()
            .create_pit2(pit_config)
            .map_err(KvmVmError::VmSetIrqChip)
    }

    /// Saves and returns the KVM VM state.
    pub fn save_state(&self) -> Result<VmState, KvmVmError> {
        let pitstate = self.fd().get_pit2().map_err(KvmVmError::VmGetPit2)?;

        let clock = self.fd().get_clock().map_err(KvmVmError::VmGetClock)?;

        let mut pic_master = kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_MASTER,
            ..Default::default()
        };
        self.fd()
            .get_irqchip(&mut pic_master)
            .map_err(KvmVmError::VmGetIrqChip)?;

        let mut pic_slave = kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_SLAVE,
            ..Default::default()
        };
        self.fd()
            .get_irqchip(&mut pic_slave)
            .map_err(KvmVmError::VmGetIrqChip)?;

        let mut ioapic = kvm_irqchip {
            chip_id: KVM_IRQCHIP_IOAPIC,
            ..Default::default()
        };
        self.fd()
            .get_irqchip(&mut ioapic)
            .map_err(KvmVmError::VmGetIrqChip)?;

        Ok(VmState {
            memory: self.common.guest_memory.describe(),
            resource_allocator: self.resource_allocator().save(),
            pitstate,
            clock,
            pic_master,
            pic_slave,
            ioapic,
        })
    }

    /// Gets the list of MSRs to save when creating snapshots
    pub fn msrs_to_save(&self) -> &[u32] {
        self.msrs_to_save.as_slice()
    }

    /// Gets the size (in bytes) of the `kvm_xsave` struct.
    pub fn xsave2_size(&self) -> Option<usize> {
        self.xsave2_size
    }
}

#[derive(Default, Deserialize, Serialize)]
/// Structure holding VM kvm state.
pub struct VmState {
    /// guest memory state
    pub memory: GuestMemoryState,
    /// resource allocator
    pub resource_allocator: ResourceAllocatorState,
    pitstate: kvm_pit_state2,
    clock: kvm_clock_data,
    // TODO: rename this field to adopt inclusive language once Linux updates it, too.
    pic_master: kvm_irqchip,
    // TODO: rename this field to adopt inclusive language once Linux updates it, too.
    pic_slave: kvm_irqchip,
    ioapic: kvm_irqchip,
}

impl fmt::Debug for VmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmState")
            .field("pitstate", &self.pitstate)
            .field("clock", &self.clock)
            .field("pic_master", &"?")
            .field("pic_slave", &"?")
            .field("ioapic", &"?")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use kvm_bindings::{
        KVM_CLOCK_REALTIME, KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE,
        KVM_PIT_SPEAKER_DUMMY,
    };
    use kvm_ioctls::Cap;
    use std::time::SystemTime;

    use crate::arch::KvmVmError;
    use crate::arch::x86_64::generated::msr_index::MSR_IA32_TSC;
    use crate::arch::x86_64::vcpu::KvmVcpu;
    use crate::arch::x86_64::vcpu::tests::msrs_from_entries;
    use crate::vstate::vcpu::VcpuState;
    use crate::vstate::vm::VmState;
    use crate::vstate::vm::tests::{setup_vm, setup_vm_with_memory};

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_disable_pmu() {
        use kvm_bindings::{KVM_CAP_PMU_CAPABILITY, KVM_PMU_CAP_DISABLE, Msrs, kvm_msr_entry};

        use crate::arch::x86_64::generated::msr_index::MSR_K7_PERFCTR0;

        // `KvmVm::new()` disables the PMU where KVM can.
        let vm = setup_vm();
        let adjustable = vm
            .fd()
            .check_extension_raw(u64::from(KVM_CAP_PMU_CAPABILITY));
        if !u32::try_from(adjustable).is_ok_and(|caps| caps & KVM_PMU_CAP_DISABLE != 0) {
            return;
        }

        vm.setup_irqchip().unwrap();
        let vcpu = KvmVcpu::new(0, &vm).unwrap();
        vcpu.fd.set_cpuid2(&vm.kvm().supported_cpuid).unwrap();

        // Without a PMU, KVM drops a write to a counter and reads it as 0. Only AMD has this
        // counter, so on Intel the check always passes.
        let mut msrs = Msrs::from_entries(&[kvm_msr_entry {
            index: MSR_K7_PERFCTR0,
            data: 1,
            ..Default::default()
        }])
        .unwrap();
        vcpu.fd.set_msrs(&msrs).unwrap();
        vcpu.fd.get_msrs(&mut msrs).unwrap();
        assert_eq!(msrs.as_slice()[0].data, 0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vm_save_restore_state() {
        let vm = setup_vm();
        // Irqchips, clock and pitstate are not configured so trying to save state should fail.
        vm.save_state().unwrap_err();

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        let vm_state = vm.save_state().unwrap();
        assert_eq!(
            vm_state.pitstate.flags | KVM_PIT_SPEAKER_DUMMY,
            KVM_PIT_SPEAKER_DUMMY
        );
        assert_eq!(vm_state.pic_master.chip_id, KVM_IRQCHIP_PIC_MASTER);
        assert_eq!(vm_state.pic_slave.chip_id, KVM_IRQCHIP_PIC_SLAVE);
        assert_eq!(vm_state.ioapic.chip_id, KVM_IRQCHIP_IOAPIC);

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        vm.restore_state(&vm_state, false).unwrap();
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vm_save_restore_state_kvm_clock_realtime() {
        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        let clock_realtime_supported = vm
            .kvm()
            .fd
            .check_extension_int(Cap::AdjustClock)
            .cast_unsigned()
            & KVM_CLOCK_REALTIME
            != 0;

        // mock a state without realtime information
        let mut vm_state = vm.save_state().unwrap();
        vm_state.clock.flags &= !KVM_CLOCK_REALTIME;

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        let res = vm.restore_state(&vm_state, true);
        assert!(res == Err(KvmVmError::ClockRealtimeNotInState));

        // mock a state with realtime information
        vm_state.clock.flags |= KVM_CLOCK_REALTIME;
        vm_state.clock.realtime = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .try_into()
            .unwrap();

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        let res = vm.restore_state(&vm_state, true);
        if clock_realtime_supported {
            res.unwrap()
        } else {
            assert!(matches!(res, Err(KvmVmError::SetClock(err)) if err.errno() == libc::EINVAL))
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vm_save_restore_state_bad_irqchip() {
        use kvm_bindings::KVM_NR_IRQCHIPS;

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();
        let mut vm_state = vm.save_state().unwrap();

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        // Try to restore an invalid PIC Master chip ID
        let orig_master_chip_id = vm_state.pic_master.chip_id;
        vm_state.pic_master.chip_id = KVM_NR_IRQCHIPS;
        vm.restore_state(&vm_state, false).unwrap_err();
        vm_state.pic_master.chip_id = orig_master_chip_id;

        // Try to restore an invalid PIC Slave chip ID
        let orig_slave_chip_id = vm_state.pic_slave.chip_id;
        vm_state.pic_slave.chip_id = KVM_NR_IRQCHIPS;
        vm.restore_state(&vm_state, false).unwrap_err();
        vm_state.pic_slave.chip_id = orig_slave_chip_id;

        // Try to restore an invalid IOPIC chip ID
        vm_state.ioapic.chip_id = KVM_NR_IRQCHIPS;
        vm.restore_state(&vm_state, false).unwrap_err();
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vmstate_serde() {
        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();
        let state = vm.save_state().unwrap();

        // Test direct bitcode serialization
        let serialized_data = bitcode::serialize(&state).unwrap();
        let restored_state: VmState = bitcode::deserialize(&serialized_data).unwrap();

        vm.restore_state(&restored_state, false).unwrap();
    }

    #[test]
    fn test_write_deferred_clocks_to_kvm() {
        let vm = setup_vm();
        // A snapshot whose kvmclock is far from the one of a VM created a moment ago.
        let mut snapshot = VmState::default();
        snapshot.clock.clock = 1 << 50;
        vm.defer_clock_restore(&snapshot, &[]);

        // This VM has no vCPU threads, so only the kvmclock is restored: it runs on from the
        // deferred value.
        vm.write_deferred_clocks_to_kvm().unwrap();
        let elapsed = vm.fd().get_clock().unwrap().clock - snapshot.clock.clock;
        assert!(
            elapsed < 60_000_000_000,
            "kvmclock is {elapsed} ns past the restored value"
        );
    }

    #[test]
    fn test_copy_deferred_clocks_to_snapshot() {
        let vm = setup_vm();
        let state_with_tsc = |tsc| VcpuState {
            saved_msrs: vec![msrs_from_entries(&[(MSR_IA32_TSC, tsc)])],
            ..Default::default()
        };
        let mut vcpu_states = vec![state_with_tsc(1000), state_with_tsc(1001)];
        // A new snapshot, with its own guest kvmclock, host timestamp and flags.
        let mut state = VmState::default();
        state.clock.clock = 2000;
        state.clock.realtime = 3000;
        state.clock.flags = KVM_CLOCK_REALTIME;

        // Nothing is deferred yet, so the snapshot keeps its own clocks.
        vm.copy_deferred_clocks_to_snapshot(&mut state, &mut vcpu_states);
        assert_eq!(vcpu_states[0].tsc_state().unwrap().tsc, 1000);
        assert_eq!(state.clock.clock, 2000);

        // While the restore is deferred, the snapshot takes the guest clocks to restore, but
        // keeps its own host timestamp and flags.
        let mut restored = VmState::default();
        restored.clock.clock = 42;
        vm.defer_clock_restore(&restored, &[state_with_tsc(5), VcpuState::default()]);
        vm.copy_deferred_clocks_to_snapshot(&mut state, &mut vcpu_states);
        assert_eq!(vcpu_states[0].tsc_state().unwrap().tsc, 5);
        assert_eq!(vcpu_states[1].tsc_state().unwrap().tsc, 1001);
        assert_eq!(state.clock.clock, 42);
        assert_eq!(state.clock.realtime, 3000);
        assert_eq!(state.clock.flags, KVM_CLOCK_REALTIME);

        // Once the clocks are written to KVM, a snapshot keeps its own clocks again.
        vm.write_deferred_clocks_to_kvm().unwrap();
        vcpu_states[0] = state_with_tsc(1000);
        vm.copy_deferred_clocks_to_snapshot(&mut state, &mut vcpu_states);
        assert_eq!(vcpu_states[0].tsc_state().unwrap().tsc, 1000);
    }
}
