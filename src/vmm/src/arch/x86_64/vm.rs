// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::sync::{Arc, Mutex};

use kvm_bindings::{
    KVM_CAP_PMU_CAPABILITY, KVM_CLOCK_REALTIME, KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER,
    KVM_IRQCHIP_PIC_SLAVE, KVM_PIT_SPEAKER_DUMMY, KVM_PMU_CAP_DISABLE, MsrList, kvm_clock_data,
    kvm_enable_cap, kvm_irqchip, kvm_pit_config, kvm_pit_state2,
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
    /// clock_realtime requested but not supported by KVM on this host
    ClockRealtimeNotSupported,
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
    /// Failed to restore resource allocator: {0}
    ResourceAllocator(#[from] vm_allocator::Error),
}

/// Guest clocks of a loaded snapshot, with the `clock_realtime` request of the load.
#[derive(Debug)]
struct GuestClocks {
    /// The kvmclock, along with the host real time it was read at where KVM reported that.
    kvmclock: kvm_clock_data,
    /// Whether the kvmclock is to advance by the real time that passed since the snapshot was
    /// taken, as `clock_realtime` asks for when loading it.
    clock_realtime: bool,
    /// The TSC state of each vCPU.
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
    /// Guest clocks of the snapshot this VM was loaded from, until its first resume restores
    /// them, see [`KvmVm::keep_guest_clocks`].
    kept_clocks: Mutex<Option<GuestClocks>>,
}

impl KvmVm {
    /// Create a new `KvmVm` struct.
    pub fn new(kvm: Kvm) -> Result<KvmVm, VmError> {
        let common = Self::create_common(kvm)?;
        Self::disable_pmu(&common.fd)?;
        Self::filter_amd_pmu_msrs(&common.fd)?;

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
            kept_clocks: Mutex::new(None),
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

    /// Keeps the guest clocks of a loaded snapshot for [`KvmVm::restore_guest_clocks`].
    ///
    /// KVM runs the kvmclock and the TSC of the guest from the moment they are written, also
    /// while the vCPUs are paused. The first resume therefore restores them, right before the
    /// vCPUs run, so that the guest does not see the time between the load and that resume pass.
    ///
    /// `clock_realtime` asks for the kvmclock to advance by the real time that passed since the
    /// snapshot was taken.
    ///
    /// # Errors
    ///
    /// When `clock_realtime` is set, but the snapshot does not hold the real time it was taken
    /// at, or KVM cannot advance the kvmclock by real time. Checking this here makes a request
    /// that cannot be honored fail the load, not the resume.
    pub(crate) fn keep_guest_clocks(
        &self,
        state: &VmState,
        vcpu_states: &[VcpuState],
        clock_realtime: bool,
    ) -> Result<(), KvmVmError> {
        if clock_realtime {
            if state.clock.flags & KVM_CLOCK_REALTIME == 0 {
                return Err(KvmVmError::ClockRealtimeNotInState);
            }
            if !self.supports_clock_realtime() {
                return Err(KvmVmError::ClockRealtimeNotSupported);
            }
        }

        *self.kept_clocks.lock().expect("Poisoned lock") = Some(GuestClocks {
            kvmclock: state.clock,
            clock_realtime,
            tsc: vcpu_states.iter().map(VcpuState::tsc_state).collect(),
        });
        Ok(())
    }

    /// Whether KVM can advance the kvmclock by the real time that passed since it was read
    /// (`KVM_CLOCK_REALTIME`, since Linux 5.16).
    ///
    /// For use while loading a snapshot: the seccomp filter that the VMM thread runs under
    /// afterwards does not allow `KVM_CHECK_EXTENSION`.
    fn supports_clock_realtime(&self) -> bool {
        let flags = self.kvm().fd.check_extension_int(Cap::AdjustClock);
        u32::try_from(flags).is_ok_and(|flags| flags & KVM_CLOCK_REALTIME != 0)
    }

    /// Restores the guest clocks kept by [`KvmVm::keep_guest_clocks`], if any, and forgets
    /// them: only the first resume after a snapshot load restores guest clocks.
    ///
    /// The vCPUs must be paused.
    pub(crate) fn restore_guest_clocks(&self) -> Result<(), VmmError> {
        let mut kept = self.kept_clocks.lock().expect("Poisoned lock");
        let Some(clocks) = kept.as_ref() else {
            return Ok(());
        };

        // Step 1: Restore the TSC of each vCPU, and with it the TSC deadline.
        //
        // The first vCPU sets its TSC to its value in the snapshot and the other vCPUs follow
        // it, so that they all run on one TSC.
        let mut handles = self.vcpus_handles();
        let mut states = handles
            .iter_mut()
            .zip(&clocks.tsc)
            .filter_map(|(handle, state)| Some((handle, (*state)?)));
        let offset = match states.next() {
            Some((handle, state)) => handle.restore_clock(TscRestore::Lead(state))?,
            None => None,
        };
        let led_at_ns = get_time_ns(ClockType::Monotonic);
        for (handle, state) in states {
            handle.restore_clock(TscRestore::Follow { offset, state })?;
        }

        // Step 2: Restore the kvmclock.
        //
        // Setting it before all vCPUs run on one TSC would make KVM stop deriving it from the
        // TSC for a while.
        let kvmclock = if clocks.clock_realtime {
            // KVM adds the real time that passed since the snapshot was taken.
            kvm_clock_data {
                clock: clocks.kvmclock.clock,
                realtime: clocks.kvmclock.realtime,
                flags: KVM_CLOCK_REALTIME,
                ..Default::default()
            }
        } else {
            // The TSC ran on while the other vCPUs followed it. Count that time in, so that
            // the two guest clocks stay in step.
            let ahead_ns = get_time_ns(ClockType::Monotonic) - led_at_ns;
            kvm_clock_data {
                // The kvmclock counts nanoseconds of guest uptime: one that overflows here, 584
                // years of it, can only come from a malformed snapshot.
                clock: clocks.kvmclock.clock.strict_add(ahead_ns),
                ..Default::default()
            }
        };
        self.fd()
            .set_clock(&kvmclock)
            .map_err(|err| VmError::Arch(KvmVmError::SetClock(err)))?;

        *kept = None;
        Ok(())
    }

    /// Puts the guest clocks kept by [`KvmVm::keep_guest_clocks`], if any, into the snapshot
    /// that `state` and `vcpu_states` are for.
    ///
    /// Until [`KvmVm::restore_guest_clocks`] writes them, the guest clocks that KVM holds are not
    /// those of the guest, so what was read from it for the snapshot is replaced. The guest of a
    /// microVM that was not resumed since its snapshot was loaded is still at the time of that
    /// snapshot.
    pub(crate) fn save_kept_guest_clocks(
        &self,
        state: &mut VmState,
        vcpu_states: &mut [VcpuState],
    ) {
        let kept = self.kept_clocks.lock().expect("Poisoned lock");
        let Some(clocks) = kept.as_ref() else {
            return;
        };

        // The kvmclock, as the first resume would set it now. Record the real time of this
        // snapshot with it, so that a later `clock_realtime` load advances the kvmclock from
        // this snapshot and not from the one that was loaded.
        let realtime = get_time_ns(ClockType::Real);
        let since_loaded_snapshot_ns = if clocks.clock_realtime {
            realtime.saturating_sub(clocks.kvmclock.realtime)
        } else {
            0
        };
        state.clock = kvm_clock_data {
            // KVM does the same sum when it sets a kvmclock with `KVM_CLOCK_REALTIME`.
            clock: clocks.kvmclock.clock.wrapping_add(since_loaded_snapshot_ns),
            realtime,
            flags: KVM_CLOCK_REALTIME,
            ..Default::default()
        };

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
    use std::sync::{Arc, Barrier, Mutex, mpsc};
    use std::time::{Duration, SystemTime};

    use kvm_bindings::{
        KVM_CLOCK_REALTIME, KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE,
        KVM_PIT_SPEAKER_DUMMY, kvm_clock_data,
    };
    use kvm_ioctls::Cap;
    use utils::time::{ClockType, get_time_ns};

    use crate::arch::KvmVmError;
    use crate::arch::x86_64::generated::msr_index::MSR_IA32_TSC;
    use crate::arch::x86_64::vcpu::KvmVcpu;
    use crate::arch::x86_64::vcpu::tests::msrs_from_entries;
    use crate::arch::x86_64::vm::KvmVm;
    use crate::seccomp::get_empty_filters;
    use crate::vstate::bus::BusDevice;
    use crate::vstate::vcpu::VcpuState;
    use crate::vstate::vm::VmState;
    use crate::vstate::vm::tests::{setup_vm, setup_vm_with_memory};

    const MINUTE_NS: u64 = 60_000_000_000;
    const HOUR_NS: u64 = 60 * MINUTE_NS;

    /// Reads the kvmclock of `vm`.
    fn kvmclock(vm: &KvmVm) -> u64 {
        vm.fd().get_clock().unwrap().clock
    }

    /// Returns the state of a VM whose kvmclock is `clock`, as saved an hour ago.
    fn state_with_kvmclock(clock: u64) -> VmState {
        let mut state = VmState::default();
        state.clock.clock = clock;
        state.clock.realtime = get_time_ns(ClockType::Real) - HOUR_NS;
        state.clock.flags = KVM_CLOCK_REALTIME;
        state
    }

    /// Returns the state of a vCPU whose TSC is `tsc`.
    fn state_with_tsc(tsc: u64) -> VcpuState {
        VcpuState {
            saved_msrs: vec![msrs_from_entries(&[(MSR_IA32_TSC, tsc)])],
            ..Default::default()
        }
    }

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
    fn test_keep_guest_clocks_clock_realtime() {
        // KVM can advance the kvmclock by real time since Linux 5.16.
        let clock_realtime_supported = setup_vm()
            .fd()
            .set_clock(&kvm_clock_data {
                flags: KVM_CLOCK_REALTIME,
                ..Default::default()
            })
            .is_ok();
        let vm = setup_vm();

        // A snapshot without the real time it was taken at cannot be loaded with
        // `clock_realtime`, but can be without.
        let mut state = state_with_kvmclock(42);
        state.clock.flags &= !KVM_CLOCK_REALTIME;
        assert_eq!(
            vm.keep_guest_clocks(&state, &[], true),
            Err(KvmVmError::ClockRealtimeNotInState)
        );
        vm.keep_guest_clocks(&state, &[], false).unwrap();

        // A snapshot with it can, where KVM can do what `clock_realtime` asks for.
        let state = state_with_kvmclock(42);
        let res = vm.keep_guest_clocks(&state, &[], true);
        if clock_realtime_supported {
            res.unwrap();
        } else {
            assert_eq!(res, Err(KvmVmError::ClockRealtimeNotSupported));
        }
    }

    #[test]
    fn test_restore_guest_clocks() {
        let vm = setup_vm();
        let ns_since = |vm: &KvmVm, clock: u64| kvmclock(vm).checked_sub(clock);
        // A snapshot whose kvmclock is far from the one of a VM created a moment ago.
        let snapshot = state_with_kvmclock(1 << 50);

        // A VM that was not loaded from a snapshot has no guest clocks to restore.
        vm.restore_guest_clocks().unwrap();
        assert!(kvmclock(&vm) < MINUTE_NS);

        // Keeping the guest clocks of a snapshot does not write them.
        vm.keep_guest_clocks(&snapshot, &[], false).unwrap();
        assert!(kvmclock(&vm) < MINUTE_NS);

        // The first resume does. This VM has no vCPU threads, so only the kvmclock is restored:
        // it runs on from its value in the snapshot.
        vm.restore_guest_clocks().unwrap();
        assert!(ns_since(&vm, snapshot.clock.clock).is_some_and(|ns| ns < MINUTE_NS));

        // Later resumes leave the kvmclock where it is.
        let later = 1 << 40;
        vm.fd()
            .set_clock(&kvm_clock_data {
                clock: later,
                ..Default::default()
            })
            .unwrap();
        vm.restore_guest_clocks().unwrap();
        assert!(ns_since(&vm, later).is_some_and(|ns| ns < MINUTE_NS));
    }

    #[test]
    fn test_restore_guest_clocks_clock_realtime() {
        let vm = setup_vm();
        if !vm.supports_clock_realtime() {
            eprintln!("Skipping: KVM cannot advance the kvmclock by real time");
            return;
        }
        // A snapshot taken an hour ago.
        let snapshot = state_with_kvmclock(1 << 50);

        // The first resume sets the kvmclock an hour past its value in the snapshot.
        vm.keep_guest_clocks(&snapshot, &[], true).unwrap();
        vm.restore_guest_clocks().unwrap();
        let elapsed = kvmclock(&vm) - snapshot.clock.clock;
        assert!(
            (HOUR_NS..HOUR_NS + MINUTE_NS).contains(&elapsed),
            "kvmclock is {elapsed} ns past its value in the snapshot"
        );
    }

    #[test]
    fn test_save_kept_guest_clocks() {
        let vm = setup_vm();
        // What a new snapshot reads from KVM.
        let from_kvm = || {
            let mut state = VmState::default();
            state.clock.clock = 2000;
            state.clock.realtime = 3000;
            (state, vec![state_with_tsc(1000), state_with_tsc(1001)])
        };
        // Saves the kept guest clocks into such a snapshot. Also returns the real time before
        // and after.
        let save = |vm: &KvmVm| {
            let (mut state, mut vcpu_states) = from_kvm();
            let before = get_time_ns(ClockType::Real);
            vm.save_kept_guest_clocks(&mut state, &mut vcpu_states);
            let after = get_time_ns(ClockType::Real);
            (state, vcpu_states, before..=after)
        };

        // A VM that was not loaded from a snapshot keeps no guest clocks: the snapshot has the
        // ones of KVM.
        let (state, vcpu_states, _) = save(&vm);
        assert_eq!(vcpu_states[0].tsc_state().unwrap().tsc, 1000);
        assert_eq!(state.clock.clock, 2000);
        assert_eq!(state.clock.realtime, 3000);

        // Until the first resume, the snapshot has the guest clocks of the loaded snapshot. It
        // records the real time it is taken at with them.
        let loaded = state_with_kvmclock(42);
        vm.keep_guest_clocks(&loaded, &[state_with_tsc(5), VcpuState::default()], false)
            .unwrap();
        let (state, vcpu_states, now) = save(&vm);
        assert_eq!(vcpu_states[0].tsc_state().unwrap().tsc, 5);
        assert_eq!(vcpu_states[1].tsc_state().unwrap().tsc, 1001);
        assert_eq!(state.clock.clock, 42);
        assert!(now.contains(&state.clock.realtime));
        assert_eq!(state.clock.flags, KVM_CLOCK_REALTIME);

        // After the first resume, a snapshot has the guest clocks of KVM again.
        vm.restore_guest_clocks().unwrap();
        let (state, vcpu_states, _) = save(&vm);
        assert_eq!(vcpu_states[0].tsc_state().unwrap().tsc, 1000);
        assert_eq!(state.clock.clock, 2000);
        assert_eq!(state.clock.realtime, 3000);
    }

    #[test]
    fn test_save_kept_guest_clocks_clock_realtime() {
        let vm = setup_vm();
        if !vm.supports_clock_realtime() {
            eprintln!("Skipping: KVM cannot advance the kvmclock by real time");
            return;
        }
        // A snapshot taken an hour ago, loaded with `clock_realtime`.
        let loaded = state_with_kvmclock(42);
        vm.keep_guest_clocks(&loaded, &[], true).unwrap();

        // The first resume would advance the kvmclock by the real time that passed since the
        // loaded snapshot was taken. A snapshot taken before has the kvmclock that far ahead.
        let mut state = VmState::default();
        let before = get_time_ns(ClockType::Real);
        vm.save_kept_guest_clocks(&mut state, &mut []);
        let after = get_time_ns(ClockType::Real);
        assert!((before..=after).contains(&state.clock.realtime));
        assert_eq!(
            state.clock.clock,
            loaded.clock.clock + (state.clock.realtime - loaded.clock.realtime)
        );
    }

    /// Bus device that reports each write to it.
    struct WriteReporter(mpsc::Sender<()>);

    impl BusDevice for WriteReporter {
        fn write(&mut self, _base: u64, _offset: u64, _data: &[u8]) -> Option<Arc<Barrier>> {
            self.0.send(()).unwrap();
            None
        }
    }

    #[test]
    fn test_restore_guest_clocks_arms_timers_on_final_tsc() {
        use kvm_bindings::KVM_MP_STATE_RUNNABLE;
        use vm_memory::{Bytes, GuestAddress};
        use zerocopy::IntoBytes;

        use crate::arch::x86_64::generated::msr_index::MSR_IA32_TSC_DEADLINE;
        use crate::cpu_config::x86_64::cpuid::Cpuid;
        use crate::utils::byte_order;

        // Spurious interrupt vector register (SVR).
        const SPURIOUS_VECTOR_REG_OFFSET: usize = 0xf0;
        const APIC_ENABLED: u32 = 1 << 8;

        // Local vector table (LVT) timer register.
        const LVT_TIMER_REG_OFFSET: usize = 0x320;
        const TIMER_MODE_TSC_DEADLINE: u32 = 0b10 << 17;
        const TIMER_VECTOR: u32 = 0xec; // Interrupt vector for the local APIC timer.

        // Interrupt request register (IRR).
        // There is one 32-bit register every 16 bytes, with one bit per vector.
        const IRR_BASE_OFFSET: usize = 0x200;
        const TIMER_IRR_OFFSET: usize = IRR_BASE_OFFSET + (TIMER_VECTOR as usize / 32) * 16;
        const TIMER_IRR_MASK: u32 = 1 << (TIMER_VECTOR % 32);

        // I/O port that the guest writes to once it runs.
        const GUEST_RAN_PORT: u8 = 0xff;

        // Loads two vCPUs whose saved TSCs are `tscs` seconds, both with a TSC deadline at 119
        // seconds, and resumes them `paused_s` seconds later. Returns whether each one has its
        // timer interrupt pending by then.
        let timers_pending = |paused_s: u64, tscs: [u64; 2]| -> Option<Vec<bool>> {
            let vm = setup_vm_with_memory(0x1000);
            let cpuid = Cpuid::try_from(vm.kvm().supported_cpuid.clone()).unwrap();
            let mut vcpus = vm.create_vcpus(2).unwrap();
            if !vcpus[0].kvm_vcpu.supports_tsc_offset_attr() {
                return None;
            }
            let tsc_hz = u64::from(vcpus[0].kvm_vcpu.get_tsc_khz().unwrap()) * 1000;

            // Step 1: Load the vCPUs, as from a snapshot.
            let mut states = Vec::new();
            for (vcpu, tsc) in vcpus.iter_mut().zip(tscs) {
                let vcpu = &mut vcpu.kvm_vcpu;
                vcpu.configure_cpuid(&cpuid, 2, false).unwrap();
                let mut state = vcpu.save_state().unwrap();

                // Make the vCPU runnable with its entry point at guest physical address 0.
                state.sregs.cs.base = 0;
                state.sregs.cs.selector = 0;
                state.regs.rip = 0;
                state.mp_state.mp_state = KVM_MP_STATE_RUNNABLE;

                // Enable the local APIC and configure its TSC-deadline timer.
                let regs = state.lapic.regs.as_mut_bytes();
                for (offset, value) in [
                    (SPURIOUS_VECTOR_REG_OFFSET, APIC_ENABLED),
                    (LVT_TIMER_REG_OFFSET, TIMER_MODE_TSC_DEADLINE | TIMER_VECTOR),
                ] {
                    byte_order::write_le_u32(&mut regs[offset..], value);
                }

                for (index, value) in [
                    (MSR_IA32_TSC, tsc * tsc_hz),
                    (MSR_IA32_TSC_DEADLINE, 119 * tsc_hz),
                ] {
                    let msr = state
                        .saved_msrs
                        .iter_mut()
                        .flat_map(|chunk| chunk.as_mut_slice())
                        .find(|entry| entry.index == index)
                        .unwrap();
                    msr.data = value;
                }
                vcpu.restore_state(&state).unwrap();
                states.push(state);

                // The load starts the TSC of the vCPU at its saved value, and it runs on for as
                // long as the microVM stays paused.
                let offset = vcpu.get_tsc_offset().unwrap();
                vcpu.set_tsc_offset(offset.wrapping_add_unsigned(paused_s * tsc_hz))
                    .unwrap();
            }
            vm.keep_guest_clocks(&vm.save_state().unwrap(), &states, false)
                .unwrap();

            // The guest reports that it runs, then spins. Maskable interrupts are disabled
            // (IF=0), so a timer interrupt stays pending in the IRR.
            let guest_code = [
                0xe6,
                GUEST_RAN_PORT, // out GUEST_RAN_PORT, al
                0xeb,
                0xfe, // jmp $
            ];
            vm.guest_memory()
                .write_slice(&guest_code, GuestAddress(0))
                .unwrap();
            // The bus does not own its devices: `reporter` has to outlive the vCPU threads.
            let (guest_ran_sender, guest_ran) = mpsc::channel();
            let reporter = Arc::new(Mutex::new(WriteReporter(guest_ran_sender)));
            vm.pio_bus
                .insert(reporter.clone(), u64::from(GUEST_RAN_PORT), 1)
                .unwrap();

            // Step 2: Start the vCPU threads, paused.
            let filter = get_empty_filters().remove("vcpu").unwrap();
            let barrier = Arc::new(Barrier::new(vcpus.len() + 1));
            for mut vcpu in vcpus {
                vcpu.kvm_vcpu.set_pio_bus(vm.pio_bus.clone());
                let handle = vcpu
                    .start_threaded(&vm, filter.clone(), barrier.clone())
                    .unwrap();
                vm.vcpus_handles().push(handle);
            }
            barrier.wait();

            // Step 3: Resume the vCPUs for the first time, until both ran.
            vm.restore_guest_clocks().unwrap();
            vm.resume_vcpus().unwrap();
            let all_ran = tscs
                .iter()
                .all(|_| guest_ran.recv_timeout(Duration::from_secs(30)).is_ok());
            vm.pause_vcpus().unwrap();
            let resumed = vm.save_vcpu_states().unwrap();
            vm.shutdown_vcpus();
            assert!(all_ran, "a vCPU did not run");

            // Every vCPU runs on the saved TSC of the first one.
            for state in &resumed {
                let tsc = state.tsc_state().unwrap().tsc;
                assert!(
                    tsc.checked_sub(tscs[0] * tsc_hz)
                        .is_some_and(|ran| ran < 10 * tsc_hz),
                    "a vCPU resumed at a TSC of {} seconds",
                    tsc / tsc_hz
                );
            }

            let pending = resumed.iter().map(|state| {
                let irr_word = &state.lapic.regs[TIMER_IRR_OFFSET..TIMER_IRR_OFFSET + 4];
                byte_order::read_le_u32(irr_word.as_bytes()) & TIMER_IRR_MASK != 0
            });
            Some(pending.collect())
        };

        // Resumed right after the load, the second vCPU goes from a TSC of 60 seconds to the 120
        // seconds of the first one, past its deadline: both timers are overdue. A deadline
        // armed before the TSC is final would be due in about 59 seconds on the second vCPU.
        let Some(pending) = timers_pending(0, [120, 60]) else {
            eprintln!("Skipping: KVM TSC offset attribute unavailable");
            return;
        };
        assert_eq!(pending, [true, true], "an overdue timer was lost");

        // Resumed 180 seconds after the load, the vCPUs go from a TSC past their deadline back
        // to 60 seconds: both timers are due in about 59 seconds. A deadline armed before the
        // TSC is final would post its interrupt right away, and moving the TSC back would not
        // retract it.
        let pending = timers_pending(180, [60, 120]).unwrap();
        assert_eq!(pending, [false, false], "a timer fired early");
    }
}
