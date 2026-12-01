// Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::cfg_select;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::mpsc::{Receiver, RecvError};
use std::sync::{Arc, Mutex, PoisonError};

use arrayvec::ArrayVec;
use gdbstub::arch::Arch;
use gdbstub::common::{Signal, Tid};
use gdbstub::stub::{BaseStopReason, MultiThreadStopReason};
use gdbstub::target::ext::base::BaseOps;
use gdbstub::target::ext::base::multithread::{
    MultiThreadBase, MultiThreadResume, MultiThreadResumeOps, MultiThreadSchedulerLocking,
    MultiThreadSchedulerLockingOps, MultiThreadSingleStep, MultiThreadSingleStepOps,
};
use gdbstub::target::ext::breakpoints::{
    Breakpoints, BreakpointsOps, HwBreakpoint, HwBreakpointOps, SwBreakpoint, SwBreakpointOps,
};
use gdbstub::target::ext::thread_extra_info::{ThreadExtraInfo, ThreadExtraInfoOps};
use gdbstub::target::{Target, TargetError, TargetResult};
cfg_select! {
    target_arch = "aarch64" => {
        use gdbstub_arch::aarch64::AArch64 as GdbArch;
        use gdbstub_arch::aarch64::reg::AArch64CoreRegs as CoreRegs;
    }
    target_arch = "x86_64" => {
        use gdbstub_arch::x86::X86_64_SSE as GdbArch;
        use gdbstub_arch::x86::reg::X86_64CoreRegs as CoreRegs;
    }
}
use vm_memory::{Bytes, GuestAddress, GuestMemoryError};

use super::arch;
#[cfg(target_arch = "aarch64")]
use crate::arch::aarch64::vcpu::VcpuArchError as AarchVcpuError;
use crate::logger::{error, info};
use crate::utils::u64_to_usize;
use crate::vstate::vcpu::VcpuSendEventError;
use crate::{FcExitCode, VcpuEvent, VcpuResponse, Vmm};

#[derive(Debug, Default, Clone, Copy)]
/// Stores the current state of a Vcpu with a copy of the Vcpu file descriptor
struct VcpuState {
    single_step: bool,
    paused: bool,
    has_resume_action: bool,
}

impl VcpuState {
    /// Disables single stepping on the Vcpu state
    fn reset_vcpu_state(&mut self) {
        self.single_step = false;
        self.has_resume_action = false;
    }
}

/// Errors from interactions between GDB and the VMM
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum GdbTargetError {
    /// An error during a GDB request
    GdbRequest,
    /// An error with the queue between the target and the Vcpus
    GdbQueueError,
    /// The response from the Vcpu was not allowed
    VcuRequestError,
    /// No currently paused Vcpu error
    NoPausedVcpu,
    /// Error when setting Vcpu debug flags
    VcpuKvmError,
    /// Server socket Error: {0}
    ServerSocketError(std::io::Error),
    /// Error with creating GDB thread
    GdbThreadError,
    /// VMM locking error
    VmmLockError,
    /// Vcpu send event error: {0}
    VcpuSendEventError(#[from] VcpuSendEventError),
    /// Recieve error from Vcpu channel: {0}
    VcpuRecvError(#[from] RecvError),
    /// TID Conversion error
    TidConversionError,
    /// KVM set guest debug error: {0}
    KvmIoctlsError(#[from] kvm_ioctls::Error),
    /// Gva no translation available
    GvaTranslateError,
    /// Conversion error with cpu rflags
    RegFlagConversionError,
    #[cfg(target_arch = "aarch64")]
    /// Error retrieving registers from a Vcpu: {0}
    ReadRegisterError(#[from] AarchVcpuError),
    #[cfg(target_arch = "aarch64")]
    /// Error retrieving registers from a register vec.
    ReadRegisterVecError,
    /// Error while reading/writing to guest memory: {0}
    GuestMemoryError(#[from] GuestMemoryError),
}

impl From<GdbTargetError> for TargetError<GdbTargetError> {
    fn from(error: GdbTargetError) -> Self {
        match error {
            GdbTargetError::VmmLockError => TargetError::Fatal(GdbTargetError::VmmLockError),
            _ => TargetError::NonFatal,
        }
    }
}

impl<E> From<PoisonError<E>> for GdbTargetError {
    fn from(_value: PoisonError<E>) -> Self {
        GdbTargetError::VmmLockError
    }
}

/// Debug Target for firecracker.
///
/// This is used the manage the debug implementation and handle requests sent via GDB
#[derive(Debug)]
pub struct FirecrackerTarget {
    /// A mutex around the VMM to allow communicataion to the Vcpus
    vmm: Arc<Mutex<Vmm>>,
    /// Store the guest entry point
    entry_addr: GuestAddress,

    /// Listener for events sent from the Vcpu
    pub gdb_event: Receiver<usize>,

    /// Used to track the currently configured hardware breakpoints.
    /// Limited to 4 in x86 see:
    /// https://elixir.bootlin.com/linux/v6.1/source/arch/x86/include/asm/kvm_host.h#L210
    hw_breakpoints: ArrayVec<GuestAddress, 4>,
    /// Used to track the currently configured software breakpoints and store the op-code
    /// which was swapped out
    sw_breakpoints: HashMap<<GdbArch as Arch>::Usize, [u8; arch::SW_BP_SIZE]>,

    /// Stores the current state of each Vcpu
    vcpu_state: Vec<VcpuState>,

    /// Stores the current paused thread id, GDB can inact commands without providing us a Tid to
    /// run on and expects us to use the last paused thread.
    paused_vcpu: Option<Tid>,

    /// Whether scheduler locking is enabled for the current resume cycle
    scheduler_locking: bool,
}

/// Convert the 1 indexed Tid to the 0 indexed Vcpuid
fn tid_to_vcpuid(tid: Tid) -> usize {
    tid.get() - 1
}

/// Converts the inernal index of a Vcpu to
/// the Tid required by GDB
pub fn vcpuid_to_tid(cpu_id: usize) -> Result<Tid, GdbTargetError> {
    Tid::new(get_raw_tid(cpu_id)).ok_or(GdbTargetError::TidConversionError)
}

/// Converts the inernal index of a Vcpu to
/// the 1 indexed value for GDB
pub fn get_raw_tid(cpu_id: usize) -> usize {
    cpu_id + 1
}

impl FirecrackerTarget {
    /// Creates a new Target for GDB stub. This is used as the layer between GDB and the VMM it
    /// will handle requests from GDB and perform the appropriate actions, while also updating GDB
    /// with the state of the VMM / Vcpu's as we hit debug events
    pub fn new(vmm: Arc<Mutex<Vmm>>, gdb_event: Receiver<usize>, entry_addr: GuestAddress) -> Self {
        let vcpus_count = {
            let vmm = vmm.lock().unwrap();
            let kvm_vm = vmm.vm.as_kvm().expect("GDB requires KVM");
            kvm_vm.vcpus_handles().len()
        };
        let mut vcpu_state = vec![VcpuState::default(); vcpus_count];
        // By default vcpu 1 will be paused at the entry point
        vcpu_state[0].paused = true;

        Self {
            vmm,
            entry_addr,
            gdb_event,
            // We only support 4 hw breakpoints on x86 this will need to be configurable on arm
            hw_breakpoints: Default::default(),
            sw_breakpoints: HashMap::new(),
            vcpu_state,

            paused_vcpu: Tid::new(1),
            scheduler_locking: false,
        }
    }

    fn with_vcpu_fd<R>(
        &self,
        vcpu_idx: usize,
        f: impl FnOnce(&kvm_ioctls::VcpuFd, &Vmm) -> R,
    ) -> R {
        let vmm = self.vmm.lock().unwrap();
        let kvm_vm = vmm.vm.as_kvm().expect("GDB requires KVM");
        let handles = kvm_vm.vcpus_handles();
        f(&handles[vcpu_idx].vcpu_fd, &vmm)
    }

    // Update KVM debug info for a specific vcpu index.
    fn update_vcpu_kvm_debug(
        &self,
        vcpu_idx: usize,
        hw_breakpoints: &[GuestAddress],
    ) -> Result<(), GdbTargetError> {
        let state = &self.vcpu_state[vcpu_idx];
        if !state.paused {
            info!("Attempted to update kvm debug on a non paused Vcpu");
            return Ok(());
        }

        self.with_vcpu_fd(vcpu_idx, |vcpu_fd, _| {
            arch::vcpu_set_debug(vcpu_fd, hw_breakpoints, state.single_step)
        })
    }

    /// Translate guest virtual address to guest pysical address.
    fn translate_gva(&self, vcpu_idx: usize, addr: u64) -> Result<u64, GdbTargetError> {
        self.with_vcpu_fd(vcpu_idx, |vcpu_fd, vmm| {
            arch::translate_gva(vcpu_fd, addr, vmm)
        })
    }

    /// Retrieves the currently paused Vcpu id returns an error if there is no currently paused Vcpu
    fn get_paused_vcpu_id(&self) -> Result<Tid, GdbTargetError> {
        self.paused_vcpu.ok_or(GdbTargetError::NoPausedVcpu)
    }

    /// Returns the index of the paused vcpu.
    fn get_paused_vcpu_idx(&self) -> Result<usize, GdbTargetError> {
        Ok(tid_to_vcpuid(self.get_paused_vcpu_id()?))
    }

    /// Updates state to reference the currently paused Vcpu and store that the cpu is currently
    /// paused
    pub fn set_paused_vcpu(&mut self, tid: Tid) {
        self.vcpu_state[tid_to_vcpuid(tid)].paused = true;
        self.paused_vcpu = Some(tid);
    }

    /// Resumes execution of all paused Vcpus, update them with current kvm debug info
    /// and resumes
    fn resume_all_vcpus(&mut self) -> Result<(), GdbTargetError> {
        for idx in 0..self.vcpu_state.len() {
            self.update_vcpu_kvm_debug(idx, &self.hw_breakpoints)?;
        }

        for cpu_id in 0..self.vcpu_state.len() {
            if self.scheduler_locking && !self.vcpu_state[cpu_id].has_resume_action {
                continue;
            }
            let tid = vcpuid_to_tid(cpu_id)?;
            self.resume_vcpu(tid)?;
        }

        self.paused_vcpu = None;

        Ok(())
    }

    /// Resets all Vcpus to their base state
    fn reset_all_vcpu_states(&mut self) {
        for value in self.vcpu_state.iter_mut() {
            value.reset_vcpu_state();
        }
    }

    /// Shuts down the VMM
    pub fn shutdown_vmm(&self) {
        self.vmm
            .lock()
            .expect("error unlocking vmm")
            .stop(FcExitCode::Ok)
    }

    /// Pauses the requested Vcpu
    pub fn pause_vcpu(&mut self, tid: Tid) -> Result<(), GdbTargetError> {
        let vcpu_state = &mut self.vcpu_state[tid_to_vcpuid(tid)];

        if vcpu_state.paused {
            info!("Attempted to pause a vcpu already paused.");
            // Pausing an already paused vcpu is not considered an error case from GDB
            return Ok(());
        }

        let vmm = self.vmm.lock()?;
        let kvm_vm = vmm.vm.as_kvm().expect("GDB requires KVM");
        let mut handles = kvm_vm.vcpus_handles();
        let cpu_handle = &mut handles[tid_to_vcpuid(tid)];

        cpu_handle.send_event(VcpuEvent::Pause)?;
        let _ = cpu_handle.response_receiver().recv()?;

        vcpu_state.paused = true;
        Ok(())
    }

    /// A helper function to allow the event loop to inject this breakpoint back into the Vcpu
    pub fn inject_bp_to_guest(&mut self, tid: Tid) -> Result<(), GdbTargetError> {
        self.with_vcpu_fd(tid_to_vcpuid(tid), |vcpu_fd, _| {
            arch::vcpu_inject_bp(vcpu_fd, &self.hw_breakpoints, false)
        })
    }

    /// Resumes the Vcpu, will return early if the Vcpu is already running
    pub fn resume_vcpu(&mut self, tid: Tid) -> Result<(), GdbTargetError> {
        let vcpu_state = &mut self.vcpu_state[tid_to_vcpuid(tid)];

        if !vcpu_state.paused {
            info!("Attempted to resume a vcpu already running.");
            // Resuming an already running Vcpu is not considered an error case from GDB
            return Ok(());
        }

        let vmm = self.vmm.lock()?;
        let kvm_vm = vmm.vm.as_kvm().expect("GDB requires KVM");
        let mut handles = kvm_vm.vcpus_handles();
        let cpu_handle = &mut handles[tid_to_vcpuid(tid)];
        cpu_handle.send_event(VcpuEvent::Resume)?;

        let response = cpu_handle.response_receiver().recv()?;
        if let VcpuResponse::NotAllowed(message) = response {
            error!("Response resume : {message}");
            return Err(GdbTargetError::VcuRequestError);
        }

        vcpu_state.paused = false;
        Ok(())
    }

    /// Identifies why the specific core was paused to be returned to GDB if None is returned this
    /// indicates to handle this internally and don't notify GDB
    pub fn get_stop_reason(
        &self,
        tid: Tid,
    ) -> Result<Option<BaseStopReason<Tid, u64>>, GdbTargetError> {
        let vcpu_idx = tid_to_vcpuid(tid);
        let vcpu_state = &self.vcpu_state[vcpu_idx];
        if vcpu_state.single_step {
            return Ok(Some(MultiThreadStopReason::SignalWithThread {
                tid,
                signal: Signal::SIGTRAP,
            }));
        }

        let vmm = self.vmm.lock().unwrap();
        let kvm_vm = vmm.vm.as_kvm().expect("GDB requires KVM");
        let handles = kvm_vm.vcpus_handles();
        let vcpu_fd = &handles[vcpu_idx].vcpu_fd;
        let Ok(ip) = arch::get_instruction_pointer(vcpu_fd) else {
            return Ok(Some(MultiThreadStopReason::SwBreak(tid)));
        };

        let gpa = arch::translate_gva(vcpu_fd, ip, &vmm)?;
        if self.sw_breakpoints.contains_key(&gpa) {
            return Ok(Some(MultiThreadStopReason::SwBreak(tid)));
        }

        if self.hw_breakpoints.contains(&GuestAddress(ip)) {
            return Ok(Some(MultiThreadStopReason::HwBreak(tid)));
        }

        if ip == self.entry_addr.0 {
            return Ok(Some(MultiThreadStopReason::HwBreak(tid)));
        }

        // This is not a breakpoint we've set, likely one set by the guest
        Ok(None)
    }
}

impl Target for FirecrackerTarget {
    type Error = GdbTargetError;
    type Arch = GdbArch;

    #[inline(always)]
    fn base_ops(&mut self) -> BaseOps<'_, Self::Arch, Self::Error> {
        BaseOps::MultiThread(self)
    }

    #[inline(always)]
    fn support_breakpoints(&mut self) -> Option<BreakpointsOps<'_, Self>> {
        Some(self)
    }

    /// We disable implicit sw breakpoints as we want to manage these internally so we can inject
    /// breakpoints back into the guest if we didn't create them
    #[inline(always)]
    fn guard_rail_implicit_sw_breakpoints(&self) -> bool {
        false
    }
}

// Translate each chunk at the smallest supported translation granule boundary.
fn access_memory(
    gva: u64,
    len: usize,
    mut translate: impl FnMut(u64) -> Result<u64, GdbTargetError>,
    mut access: impl FnMut(Range<usize>, GuestAddress) -> Result<(), GdbTargetError>,
) -> Result<(), GdbTargetError> {
    const CHUNK_SIZE: usize = 4096;

    gva.checked_add(len.saturating_sub(1) as u64)
        .ok_or(GdbTargetError::GvaTranslateError)?;
    let mut offset = 0;
    while offset < len {
        let address = gva + offset as u64;
        let gpa = translate(address)?;
        let in_page = u64_to_usize(address) & (CHUNK_SIZE - 1);
        let end = offset + (len - offset).min(CHUNK_SIZE - in_page);
        access(offset..end, GuestAddress(gpa))?;
        offset = end;
    }
    Ok(())
}

impl MultiThreadBase for FirecrackerTarget {
    /// Reads the registers for the Vcpu
    fn read_registers(&mut self, regs: &mut CoreRegs, tid: Tid) -> TargetResult<(), Self> {
        self.with_vcpu_fd(tid_to_vcpuid(tid), |vcpu_fd, _| {
            arch::read_registers(vcpu_fd, regs)?;
            Ok(())
        })
    }

    /// Writes to the registers for the Vcpu
    fn write_registers(&mut self, regs: &CoreRegs, tid: Tid) -> TargetResult<(), Self> {
        self.with_vcpu_fd(tid_to_vcpuid(tid), |vcpu_fd, _| {
            arch::write_registers(vcpu_fd, regs)?;
            Ok(())
        })
    }

    /// Reads data from a guest virtual address for the vCPU.
    fn read_addrs(
        &mut self,
        gva: <Self::Arch as Arch>::Usize,
        data: &mut [u8],
        tid: Tid,
    ) -> TargetResult<usize, Self> {
        self.with_vcpu_fd(tid_to_vcpuid(tid), |vcpu_fd, vmm| {
            let memory = vmm.vm.as_kvm().expect("GDB requires KVM").guest_memory();
            access_memory(
                gva,
                data.len(),
                |gva| arch::translate_gva(vcpu_fd, gva, vmm),
                |range, gpa| memory.read_slice(&mut data[range], gpa).map_err(Into::into),
            )
            .inspect_err(|e| error!("Error reading guest memory at {gva:#x}: {e:?}"))?;
            Ok(data.len())
        })
    }

    /// Writes data at a guest virtual address for the vCPU.
    fn write_addrs(
        &mut self,
        gva: <Self::Arch as Arch>::Usize,
        data: &[u8],
        tid: Tid,
    ) -> TargetResult<(), Self> {
        self.with_vcpu_fd(tid_to_vcpuid(tid), |vcpu_fd, vmm| {
            let memory = vmm.vm.as_kvm().expect("GDB requires KVM").guest_memory();
            access_memory(
                gva,
                data.len(),
                |gva| arch::translate_gva(vcpu_fd, gva, vmm),
                |range, gpa| memory.write_slice(&data[range], gpa).map_err(Into::into),
            )
            .inspect_err(|e| error!("Error writing guest memory at {gva:#x}: {e:?}"))?;
            Ok(())
        })
    }

    #[inline(always)]
    /// Makes the callback provided with each Vcpu
    /// GDB expects us to return all threads currently running with this command, for firecracker
    /// this is all Vcpus
    fn list_active_threads(
        &mut self,
        thread_is_active: &mut dyn FnMut(Tid),
    ) -> Result<(), Self::Error> {
        for id in 0..self.vcpu_state.len() {
            thread_is_active(vcpuid_to_tid(id)?)
        }

        Ok(())
    }

    #[inline(always)]
    fn support_resume(&mut self) -> Option<MultiThreadResumeOps<'_, Self>> {
        Some(self)
    }

    #[inline(always)]
    fn support_thread_extra_info(&mut self) -> Option<ThreadExtraInfoOps<'_, Self>> {
        Some(self)
    }
}

impl MultiThreadResume for FirecrackerTarget {
    /// Disables single step on the Vcpu
    fn set_resume_action_continue(
        &mut self,
        tid: Tid,
        _signal: Option<Signal>,
    ) -> Result<(), Self::Error> {
        let state = &mut self.vcpu_state[tid_to_vcpuid(tid)];
        state.single_step = false;
        state.has_resume_action = true;

        Ok(())
    }

    /// Resumes the execution of all currently paused Vcpus
    fn resume(&mut self) -> Result<(), Self::Error> {
        self.resume_all_vcpus()
    }

    /// Clears the state of all Vcpus setting it back to base config
    fn clear_resume_actions(&mut self) -> Result<(), Self::Error> {
        self.reset_all_vcpu_states();
        self.scheduler_locking = false;

        Ok(())
    }

    #[inline(always)]
    fn support_single_step(&mut self) -> Option<MultiThreadSingleStepOps<'_, Self>> {
        Some(self)
    }

    #[inline(always)]
    fn support_scheduler_locking(&mut self) -> Option<MultiThreadSchedulerLockingOps<'_, Self>> {
        Some(self)
    }
}

impl MultiThreadSingleStep for FirecrackerTarget {
    /// Enabled single step on the Vcpu
    fn set_resume_action_step(
        &mut self,
        tid: Tid,
        _signal: Option<Signal>,
    ) -> Result<(), Self::Error> {
        let state = &mut self.vcpu_state[tid_to_vcpuid(tid)];
        state.single_step = true;
        state.has_resume_action = true;

        Ok(())
    }
}

impl MultiThreadSchedulerLocking for FirecrackerTarget {
    fn set_resume_action_scheduler_lock(&mut self) -> Result<(), Self::Error> {
        self.scheduler_locking = true;
        Ok(())
    }
}

impl Breakpoints for FirecrackerTarget {
    #[inline(always)]
    fn support_hw_breakpoint(&mut self) -> Option<HwBreakpointOps<'_, Self>> {
        Some(self)
    }

    #[inline(always)]
    fn support_sw_breakpoint(&mut self) -> Option<SwBreakpointOps<'_, Self>> {
        Some(self)
    }
}

impl HwBreakpoint for FirecrackerTarget {
    /// Adds a hardware breakpoint The breakpoint addresses are
    /// stored in state so we can track the reason for an exit.
    fn add_hw_breakpoint(
        &mut self,
        gva: <Self::Arch as Arch>::Usize,
        _kind: <Self::Arch as Arch>::BreakpointKind,
    ) -> TargetResult<bool, Self> {
        let ga = GuestAddress(gva);
        if self.hw_breakpoints.contains(&ga) {
            return Ok(true);
        }

        if self.hw_breakpoints.try_push(ga).is_err() {
            return Ok(false);
        }

        let vcpu_idx = self.get_paused_vcpu_idx()?;
        self.update_vcpu_kvm_debug(vcpu_idx, &self.hw_breakpoints)?;

        Ok(true)
    }

    /// Removes a hardware breakpoint.
    fn remove_hw_breakpoint(
        &mut self,
        gva: <Self::Arch as Arch>::Usize,
        _kind: <Self::Arch as Arch>::BreakpointKind,
    ) -> TargetResult<bool, Self> {
        match self.hw_breakpoints.iter().position(|&b| b.0 == gva) {
            None => return Ok(false),
            Some(pos) => self.hw_breakpoints.remove(pos),
        };

        let vcpu_idx = self.get_paused_vcpu_idx()?;
        self.update_vcpu_kvm_debug(vcpu_idx, &self.hw_breakpoints)?;

        Ok(true)
    }
}

impl SwBreakpoint for FirecrackerTarget {
    /// Inserts a software breakpoint.
    /// Save the original instruction by guest physical address and write the architecture's
    /// breakpoint instruction.
    fn add_sw_breakpoint(
        &mut self,
        addr: <Self::Arch as Arch>::Usize,
        _kind: <Self::Arch as Arch>::BreakpointKind,
    ) -> TargetResult<bool, Self> {
        let vcpu_idx = self.get_paused_vcpu_idx()?;
        let gpa = self.translate_gva(vcpu_idx, addr)?;

        if self.sw_breakpoints.contains_key(&gpa) {
            return Ok(true);
        }

        let paused_vcpu_id = self.get_paused_vcpu_id()?;

        let mut original = [0; arch::SW_BP_SIZE];
        self.read_addrs(addr, &mut original, paused_vcpu_id)?;
        self.write_addrs(addr, &arch::SW_BP, paused_vcpu_id)?;
        self.sw_breakpoints.insert(gpa, original);
        Ok(true)
    }

    /// Removes a software breakpoint.
    /// We firstly translate the guest virtual address to a guest physical address, we then check if
    /// the resulting gpa is in our store, if so we load the stored opcode and write this back
    fn remove_sw_breakpoint(
        &mut self,
        addr: <Self::Arch as Arch>::Usize,
        _kind: <Self::Arch as Arch>::BreakpointKind,
    ) -> TargetResult<bool, Self> {
        let vcpu_idx = self.get_paused_vcpu_idx()?;
        let gpa = self.translate_gva(vcpu_idx, addr)?;

        if let Some(&saved) = self.sw_breakpoints.get(&gpa) {
            self.write_addrs(addr, &saved, self.get_paused_vcpu_id()?)?;
            self.sw_breakpoints.remove(&gpa);
            return Ok(true);
        }

        Ok(false)
    }
}

impl ThreadExtraInfo for FirecrackerTarget {
    /// Allows us to configure the formatting of the thread information, we just return the ID of
    /// the Vcpu
    fn thread_extra_info(&self, tid: Tid, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let info = format!("Vcpu ID: {}", tid_to_vcpuid(tid));
        let size = buf.len().min(info.len());

        buf[..size].copy_from_slice(&info.as_bytes()[..size]);
        Ok(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::default_vmm_no_boot;

    #[test]
    fn test_debugger_memory_and_software_breakpoint() {
        let (vmm, _event_manager) = default_vmm_no_boot(None);
        let (_events, receiver) = std::sync::mpsc::channel();
        let mut target = FirecrackerTarget::new(vmm, receiver, GuestAddress(0));
        let tid = Tid::new(1).unwrap();

        #[cfg(target_arch = "x86_64")]
        let (gva, first_gpa, second_gpa) = (0x20_fffc, 0x20_fffc, 0x21_0000);
        #[cfg(target_arch = "aarch64")]
        let (gva, first_gpa, second_gpa) = target.with_vcpu_fd(0, |fd, vmm| {
            use crate::arch::aarch64::layout::DRAM_MEM_START;
            use crate::arch::aarch64::regs::{SCTLR_EL1, TCR_EL1, TTBR1_EL1};

            // A 42-bit TTBR1 VA uses two levels with a 64 KiB granule.
            let dram = DRAM_MEM_START;
            let table = dram + 0x10_0000;
            let first_page = dram + 0x20_0000;
            let second_page = dram + 0x40_0000;
            let memory = vmm.vm.as_kvm().unwrap().guest_memory();
            for (slot, descriptor) in [
                (table, (table + 0x1_0000) | 3),
                (table + 0x1_0000, first_page | 0x403),
                (table + 0x1_0008, second_page | 0x403),
            ] {
                memory
                    .write_obj(descriptor.to_le(), GuestAddress(slot))
                    .unwrap();
            }
            let tcr = (1u64 << 30) | (22 << 16);
            fd.set_one_reg(TCR_EL1, &tcr.to_le_bytes()).unwrap();
            fd.set_one_reg(TTBR1_EL1, &table.to_le_bytes()).unwrap();
            let mut sctlr = [0; 8];
            fd.get_one_reg(SCTLR_EL1, &mut sctlr).unwrap();
            let sctlr = (u64::from_le_bytes(sctlr) | 1) & !(1 << 25);
            fd.set_one_reg(SCTLR_EL1, &sctlr.to_le_bytes()).unwrap();
            (0xffff_fc00_0000_fffc, first_page + 0xfffc, second_page)
        });

        let original = [0x1f, 0x20, 0x03, 0xd5, 1, 2, 3, 4];
        target.with_vcpu_fd(0, |_, vmm| {
            let memory = vmm.vm.as_kvm().unwrap().guest_memory();
            memory
                .write_slice(&original[..4], GuestAddress(first_gpa))
                .unwrap();
            memory
                .write_slice(&original[4..], GuestAddress(second_gpa))
                .unwrap();
        });
        let mut readback = [0; 8];
        assert_eq!(target.read_addrs(gva, &mut readback, tid).ok(), Some(8));
        assert_eq!(readback, original);
        let mut updated = original;
        updated[4..].copy_from_slice(&[5, 6, 7, 8]);
        assert!(target.write_addrs(gva, &updated, tid).is_ok());
        target.with_vcpu_fd(0, |_, vmm| {
            let memory = vmm.vm.as_kvm().unwrap().guest_memory();
            let mut second = [0; 4];
            memory
                .read_slice(&mut second, GuestAddress(second_gpa))
                .unwrap();
            assert_eq!(second, updated[4..]);
        });
        assert_eq!(target.read_addrs(gva, &mut readback, tid).ok(), Some(8));
        assert_eq!(readback, updated);

        assert_eq!(
            target.add_sw_breakpoint(gva, arch::SW_BP_SIZE).ok(),
            Some(true)
        );
        assert_eq!(
            target.add_sw_breakpoint(gva, arch::SW_BP_SIZE).ok(),
            Some(true)
        );
        assert_eq!(target.read_addrs(gva, &mut readback, tid).ok(), Some(8));
        assert_eq!(readback[..arch::SW_BP_SIZE], arch::SW_BP);
        assert_eq!(readback[arch::SW_BP_SIZE..], updated[arch::SW_BP_SIZE..]);
        assert_eq!(
            target.remove_sw_breakpoint(gva, arch::SW_BP_SIZE).ok(),
            Some(true)
        );
        assert_eq!(
            target.remove_sw_breakpoint(gva, arch::SW_BP_SIZE).ok(),
            Some(false)
        );
        assert_eq!(target.read_addrs(gva, &mut readback, tid).ok(), Some(8));
        assert_eq!(readback, updated);
    }

    #[test]
    fn test_memory_chunks() {
        let mut chunks = Vec::new();
        access_memory(
            0xfffc,
            0x1008,
            |gva| Ok(if gva < 0x10000 { gva } else { gva + 0x40000 }),
            |range, gpa| {
                chunks.push((range, gpa));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            chunks,
            [
                (0..4, GuestAddress(0xfffc)),
                (4..0x1004, GuestAddress(0x50000)),
                (0x1004..0x1008, GuestAddress(0x51000)),
            ]
        );

        access_memory(u64::MAX, 0, |_| unreachable!(), |_, _| unreachable!()).unwrap();
        access_memory(u64::MAX, 1, Ok, |_, _| Ok(())).unwrap();
        assert!(matches!(
            access_memory(u64::MAX, 2, |_| unreachable!(), |_, _| unreachable!()),
            Err(GdbTargetError::GvaTranslateError)
        ));
    }
}
