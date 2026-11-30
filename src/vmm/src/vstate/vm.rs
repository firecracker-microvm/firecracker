// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::collections::HashMap;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::linux::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Barrier, Mutex, MutexGuard};

#[cfg(target_arch = "x86_64")]
use kvm_bindings::KVM_IRQCHIP_IOAPIC;
use kvm_bindings::{
    KVM_IRQ_ROUTING_IRQCHIP, KVM_IRQ_ROUTING_MSI, KVM_MSI_VALID_DEVID, KvmIrqRouting,
    kvm_irq_routing_entry, kvm_userspace_memory_region,
};
use kvm_ioctls::VmFd;
use serde::{Deserialize, Serialize};
use userfaultfd::Uffd;
use vm_memory::{GuestMemoryBackend, WriteVolatile};
use vmm_sys_util::errno;
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::terminal::Terminal;

use crate::arch::{GSI_MSI_END, host_page_size};
pub use crate::arch::{KvmVm, KvmVmError, VmState};
use crate::logger::{debug, info};
use crate::nitro_enclave::enclave_vm::EnclaveVm;
use crate::pci::PciSBDF;
use crate::pci::msix::MsixTableEntry;
use crate::persist::CreateSnapshotError;
use crate::vmm_config::snapshot::SnapshotType;
use crate::vstate::bus::Bus;
use crate::vstate::interrupts::{InterruptError, MsixVector, MsixVectorGroup};
use crate::vstate::kvm::Kvm;
use crate::vstate::memory::{
    GuestMemoryExtension, GuestMemoryMmap, GuestMemoryRegion, GuestMemoryState, GuestRegionMmap,
    GuestRegionMmapExt, MemoryError,
};
use crate::vstate::resources::ResourceAllocator;
use crate::vstate::vcpu::{StartThreadedError, VcpuError, VcpuHandle};
use crate::{DirtyBitmap, Vcpu, mem_size_mib};

/// Maximum number of vCPUs supported by a KVM microVM.
///
/// The value is far below what KVM allows (1024 on x86_64, 512 on aarch64). Raising it hits, on
/// x86_64: Intel's CPUID leaf 0x4 EAX[31:26] encodes the core ID in 6 bits, so 64 cores, which
/// without SMT is 64 vCPUs; CPUID leaf 0x1 EBX[23:16] rejects counts above 128; and the MP table
/// and ACPI MADT both identify a CPU by an 8-bit APIC ID. On aarch64 none of these exist, and the
/// bound is the kernel VGIC, at 512 vCPUs.
pub const MAX_SUPPORTED_KVM_VCPUS: u16 = 64;

/// The KVM vCPU plumbing narrows the count to a `u8`, so the limit must fit in
/// one for that narrowing to be infallible.
const _: () = assert!(MAX_SUPPORTED_KVM_VCPUS <= u8::MAX as u16);

/// Error type for [`KvmVm::start_vcpus`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum StartVcpusError {
    /// Failed to set terminal mode: {0}
    SetTerminalMode(#[from] vmm_sys_util::errno::Error),
    /// Vcpu handle error: {0}
    VcpuHandle(#[from] StartThreadedError),
}

#[derive(Debug, Serialize, Deserialize)]
/// A struct representing an interrupt line used by some device of the microVM
pub struct RoutingEntry {
    entry: kvm_irq_routing_entry,
    masked: bool,
}

/// Architecture independent parts of a VM.
#[derive(Debug)]
pub struct VmCommon {
    /// The KVM file descriptor used to access this KvmVm.
    pub fd: VmFd,
    max_memslots: u32,
    /// The guest memory of this KvmVm.
    pub guest_memory: GuestMemoryMmap,
    next_kvm_slot: AtomicU32,
    /// Interrupts used by KvmVm's devices
    pub interrupts: Mutex<HashMap<u32, RoutingEntry>>,
    /// Allocator for VM resources
    pub resource_allocator: Mutex<ResourceAllocator>,
    /// MMIO bus
    pub mmio_bus: Arc<Bus>,
    /// The global KVM state (fd + capabilities).
    pub kvm: Kvm,
    /// Userfaultfd kept open for snapshot restore.
    pub uffd: Option<Uffd>,
    /// Whether the dirty bitmap can miss pages written since boot. This is the case after a
    /// snapshot clears the dirty log, or after a device that bypasses dirty page tracking was
    /// hot-plugged. Until then, on a freshly booted anonymous VM with dirty page tracking, the
    /// dirty bitmap covers every page written since boot.
    dirty_bitmap_incomplete: AtomicBool,
    /// Handles to vCPU threads.
    pub vcpus_handles: Mutex<Vec<VcpuHandle>>,
    /// Event fd written to by vCPUs on exit.
    pub vcpus_exit_evt: EventFd,
    /// Test-only countdown that forces the Nth-next `set_user_memory_region` call to fail, used
    /// to exercise partial-failure handling. 0 means never fail.
    #[cfg(test)]
    fail_set_user_memory_region_in: AtomicU32,
}

/// Errors associated with the wrappers over KVM ioctls.
/// Needs `rustfmt::skip` to make multiline comments work
#[rustfmt::skip]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum VmError {
    /// Cannot set the memory regions: {0}
    SetUserMemoryRegion(kvm_ioctls::Error),
    /// Failed to create VM: {0}
    CreateVm(kvm_ioctls::Error),
    /// Failed to get KVM's dirty log: {0}
    GetDirtyLog(kvm_ioctls::Error),
    /// {0}
    Arch(#[from] KvmVmError),
    /// Error during eventfd operations: {0}
    EventFd(std::io::Error),
    /// Failed to create vcpu: {0}
    CreateVcpu(VcpuError),
    /// The number of configured slots is bigger than the maximum reported by KVM: {0}
    NotEnoughMemorySlots(u32),
    /// Failed to add a memory region: {0}
    InsertRegion(#[from] vm_memory::GuestRegionCollectionError),
    /// Error calling mincore: {0}
    Mincore(vmm_sys_util::errno::Error),
    /// ResourceAllocator error: {0}
    ResourceAllocator(#[from] vm_allocator::Error),
    /// MemoryError error: {0}
    MemoryError(#[from] MemoryError),
}

/// VM abstraction: either a KVM-based VM or a Nitro Enclave.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Vm {
    /// KVM-backed virtual machine.
    Kvm(Arc<KvmVm>),
    /// Nitro Enclave-backed virtual machine.
    Enclave(EnclaveVm),
}

impl Vm {
    /// Returns the name of the VM type.
    pub fn type_name(&self) -> &'static str {
        match self {
            Vm::Kvm(_) => "Kvm",
            Vm::Enclave(_) => "Enclave",
        }
    }

    /// Returns a reference to the inner KVM VM, or `None` if this is not a KVM VM.
    pub fn as_kvm(&self) -> Option<&Arc<KvmVm>> {
        match self {
            Vm::Kvm(v) => Some(v),
            Vm::Enclave(_) => None,
        }
    }

    /// Returns a reference to the inner EnclaveVm, or `None` if this is not an Enclave VM.
    pub fn as_enclave(&self) -> Option<&EnclaveVm> {
        match self {
            Vm::Kvm(_) => None,
            Vm::Enclave(e) => Some(e),
        }
    }
}

/// Contains KvmVm functions that are usable across CPU architectures
impl KvmVm {
    /// Create a KVM VM
    pub fn create_common(kvm: Kvm) -> Result<VmCommon, VmError> {
        // It is known that KVM_CREATE_VM occasionally fails with EINTR on heavily loaded machines
        // with many VMs.
        //
        // The behavior itself that KVM_CREATE_VM can return EINTR is intentional. This is because
        // the KVM_CREATE_VM path includes mm_take_all_locks() that is CPU intensive and all CPU
        // intensive syscalls should check for pending signals and return EINTR immediately to allow
        // userland to remain interactive.
        // https://lists.nongnu.org/archive/html/qemu-devel/2014-01/msg01740.html
        //
        // However, it is empirically confirmed that, even though there is no pending signal,
        // KVM_CREATE_VM returns EINTR.
        // https://lore.kernel.org/qemu-devel/8735e0s1zw.wl-maz@kernel.org/
        //
        // To mitigate it, QEMU does an infinite retry on EINTR that greatly improves reliabiliy:
        // - https://github.com/qemu/qemu/commit/94ccff133820552a859c0fb95e33a539e0b90a75
        // - https://github.com/qemu/qemu/commit/bbde13cd14ad4eec18529ce0bf5876058464e124
        //
        // Similarly, we do retries up to 5 times. Although Firecracker clients are also able to
        // retry, they have to start Firecracker from scratch. Doing retries in Firecracker makes
        // recovery faster and improves reliability.
        const MAX_ATTEMPTS: u32 = 5;
        let mut attempt = 1;
        let fd = loop {
            match kvm.fd.create_vm() {
                Ok(fd) => break fd,
                Err(e) if e.errno() == libc::EINTR && attempt < MAX_ATTEMPTS => {
                    info!("Attempt #{attempt} of KVM_CREATE_VM returned EINTR");
                    // Exponential backoff (1us, 2us, 4us, and 8us => 15us in total)
                    std::thread::sleep(std::time::Duration::from_micros(2u64.pow(attempt - 1)));
                }
                Err(e) => return Err(VmError::CreateVm(e)),
            }

            attempt += 1;
        };

        let vcpus_exit_evt = EventFd::new(libc::EFD_NONBLOCK).map_err(VmError::EventFd)?;

        Ok(VmCommon {
            fd,
            max_memslots: kvm.max_nr_memslots(),
            guest_memory: GuestMemoryMmap::default(),
            next_kvm_slot: AtomicU32::new(0),
            interrupts: Mutex::new(HashMap::with_capacity(GSI_MSI_END as usize + 1)),
            resource_allocator: Mutex::new(ResourceAllocator::new()),
            mmio_bus: Arc::new(Bus::new()),
            kvm,
            uffd: None,
            dirty_bitmap_incomplete: AtomicBool::new(false),
            vcpus_handles: Mutex::new(Vec::new()),
            vcpus_exit_evt,
            #[cfg(test)]
            fail_set_user_memory_region_in: AtomicU32::new(0),
        })
    }

    /// Creates the specified number of [`Vcpu`]s.
    ///
    /// Each vCPU gets a clone of the `vcpus_exit_evt` EventFd stored on this KvmVm.
    ///
    /// This also creates the irqchip, which KVM registers on its io bus. Since Linux 6.18 (commit
    /// 7d9a0273c459, "KVM: Avoid synchronize_srcu() in kvm_io_bus_register_dev()") that
    /// registration starts an SRCU grace period, and a memslot update issued right after it waits
    /// for the grace period to end (tens of ms), so register every memslot before calling this.
    /// Intel hosts still wait once: KVM adds its own APIC access page memslot while creating the
    /// first vCPU.
    pub fn create_vcpus(&self, vcpu_count: u8) -> Result<Vec<Vcpu>, VmError> {
        self.arch_pre_create_vcpus(vcpu_count)?;

        let mut vcpus = Vec::with_capacity(vcpu_count as usize);
        for cpu_idx in 0..vcpu_count {
            let exit_evt = self
                .vcpus_exit_evt()
                .try_clone()
                .map_err(VmError::EventFd)?;
            let vcpu = Vcpu::new(cpu_idx, self, exit_evt).map_err(VmError::CreateVcpu)?;
            vcpus.push(vcpu);
        }

        self.arch_post_create_vcpus(vcpu_count)?;

        Ok(vcpus)
    }

    /// Returns a reference to the [`Kvm`] instance.
    pub fn kvm(&self) -> &Kvm {
        &self.common.kvm
    }

    /// Returns a reference to the vCPU exit [`EventFd`].
    pub fn vcpus_exit_evt(&self) -> &EventFd {
        &self.common.vcpus_exit_evt
    }

    /// Returns a locked reference to the vCPU handles.
    pub fn vcpus_handles(&self) -> MutexGuard<'_, Vec<VcpuHandle>> {
        self.common.vcpus_handles.lock().expect("Poisoned lock")
    }

    /// Sets the userfaultfd (used during snapshot restore).
    pub fn set_uffd(&mut self, uffd: Option<Uffd>) {
        self.common.uffd = uffd;
    }

    /// Starts the microVM vCPUs.
    ///
    /// Sets the terminal to raw/non-blocking mode, then spawns a thread per vCPU
    /// and stores the resulting handles. The barrier is used to synchronize TLS
    /// initialization across all vCPU threads before returning.
    pub fn start_vcpus(
        self: &Arc<Self>,
        mut vcpus: Vec<Vcpu>,
        vcpu_seccomp_filter: Arc<crate::seccomp::BpfProgram>,
    ) -> Result<(), StartVcpusError> {
        let vcpu_count = vcpus.len();
        let barrier = Arc::new(Barrier::new(vcpu_count + 1));

        let stdin = std::io::stdin().lock();
        stdin.set_raw_mode().inspect_err(|&err| {
            crate::logger::warn!("Cannot set raw mode for the terminal. {:?}", err);
        })?;
        stdin.set_non_block(true).inspect_err(|&err| {
            crate::logger::warn!("Cannot set non block for the terminal. {:?}", err);
        })?;

        let mut handles = self.vcpus_handles();
        handles.reserve(vcpu_count);
        for mut vcpu in vcpus.drain(..) {
            vcpu.set_mmio_bus(self.common.mmio_bus.clone());
            #[cfg(target_arch = "x86_64")]
            vcpu.kvm_vcpu.set_pio_bus(self.pio_bus.clone());

            handles.push(vcpu.start_threaded(
                self,
                vcpu_seccomp_filter.clone(),
                barrier.clone(),
            )?);
        }
        drop(handles);
        barrier.wait();

        Ok(())
    }

    /// Sends a pause event to all vCPUs and waits for acknowledgement.
    pub fn pause_vcpus(&self) -> Result<(), crate::VmmError> {
        let mut handles = self.vcpus_handles();
        handles
            .iter_mut()
            .try_for_each(|handle| handle.send_event(crate::VcpuEvent::Pause))
            .map_err(|_| crate::VmmError::VcpuMessage)?;

        if handles
            .iter()
            .map(|handle| {
                handle
                    .response_receiver()
                    .recv_timeout(crate::RECV_TIMEOUT_SEC)
            })
            .any(|response| !matches!(response, Ok(crate::VcpuResponse::Paused)))
        {
            return Err(crate::VmmError::VcpuMessage);
        }
        Ok(())
    }

    /// Sends a resume event to all vCPUs and waits for acknowledgement.
    pub fn resume_vcpus(&self) -> Result<(), crate::VmmError> {
        let mut handles = self.vcpus_handles();
        handles
            .iter_mut()
            .try_for_each(|handle| handle.send_event(crate::VcpuEvent::Resume))
            .map_err(|_| crate::VmmError::VcpuMessage)?;

        if handles
            .iter()
            .map(|handle| {
                handle
                    .response_receiver()
                    .recv_timeout(crate::RECV_TIMEOUT_SEC)
            })
            .any(|response| !matches!(response, Ok(crate::VcpuResponse::Resumed)))
        {
            return Err(crate::VmmError::VcpuMessage);
        }
        Ok(())
    }

    /// Saves vCPU states by requesting each vCPU thread to serialize its state.
    pub fn save_vcpu_states(
        &self,
    ) -> Result<Vec<crate::vstate::vcpu::VcpuState>, crate::persist::MicrovmStateError> {
        use crate::persist::MicrovmStateError;

        let mut handles = self.vcpus_handles();
        for handle in handles.iter_mut() {
            handle
                .send_event(crate::VcpuEvent::SaveState)
                .map_err(MicrovmStateError::SignalVcpu)?;
        }

        let vcpu_responses = handles
            .iter()
            .map(|handle| {
                handle
                    .response_receiver()
                    .recv_timeout(crate::RECV_TIMEOUT_SEC)
            })
            .collect::<Result<Vec<crate::VcpuResponse>, _>>()
            .map_err(|_| MicrovmStateError::UnexpectedVcpuResponse)?;

        vcpu_responses
            .into_iter()
            .map(|response| match response {
                crate::VcpuResponse::SavedState(state) => Ok(*state),
                crate::VcpuResponse::Error(err) => Err(MicrovmStateError::SaveVcpuState(err)),
                crate::VcpuResponse::NotAllowed(reason) => {
                    Err(MicrovmStateError::NotAllowed(reason))
                }
                _ => Err(MicrovmStateError::UnexpectedVcpuResponse),
            })
            .collect()
    }

    /// Dumps CPU configuration from all vCPU threads.
    pub fn dump_cpu_config_states(
        &self,
    ) -> Result<Vec<crate::cpu_config::templates::CpuConfiguration>, crate::DumpCpuConfigError>
    {
        use crate::DumpCpuConfigError;

        let mut handles = self.vcpus_handles();
        for handle in handles.iter_mut() {
            handle
                .send_event(crate::VcpuEvent::DumpCpuConfig)
                .map_err(DumpCpuConfigError::SendEvent)?;
        }

        let vcpu_responses = handles
            .iter()
            .map(|handle| {
                handle
                    .response_receiver()
                    .recv_timeout(crate::RECV_TIMEOUT_SEC)
            })
            .collect::<Result<Vec<crate::VcpuResponse>, _>>()
            .map_err(|_| DumpCpuConfigError::UnexpectedResponse)?;

        vcpu_responses
            .into_iter()
            .map(|response| match response {
                crate::VcpuResponse::DumpedCpuConfig(cpu_config) => Ok(*cpu_config),
                crate::VcpuResponse::Error(err) => Err(DumpCpuConfigError::DumpCpuConfig(err)),
                crate::VcpuResponse::NotAllowed(reason) => {
                    Err(DumpCpuConfigError::NotAllowed(reason))
                }
                _ => Err(DumpCpuConfigError::UnexpectedResponse),
            })
            .collect()
    }

    /// Sends finish events to all vCPU threads and joins them.
    pub fn shutdown_vcpus(&self) {
        let mut handles = self.vcpus_handles();
        for (idx, handle) in handles.iter_mut().enumerate() {
            if let Err(err) = handle.send_event(crate::VcpuEvent::Finish) {
                crate::logger::error!("Failed to send VcpuEvent::Finish to vCPU {}: {}", idx, err);
            }
        }
        // Join the vCPU threads by running VcpuHandle::drop().
        handles.clear();
    }

    /// Reserves the next `slot_cnt` contiguous kvm slot ids and returns the first one
    pub fn next_kvm_slot(&self, slot_cnt: u32) -> Option<u32> {
        let next = self
            .common
            .next_kvm_slot
            .fetch_add(slot_cnt, Ordering::Relaxed);
        if self.common.max_memslots <= next {
            None
        } else {
            Some(next)
        }
    }

    pub(crate) fn set_user_memory_region(
        &self,
        region: kvm_userspace_memory_region,
    ) -> Result<(), VmError> {
        #[cfg(test)]
        if self.common.fail_set_user_memory_region_in.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |n| (n > 0).then(|| n - 1),
        ) == Ok(1)
        {
            return Err(VmError::SetUserMemoryRegion(kvm_ioctls::Error::new(
                libc::ENOMEM,
            )));
        }
        // SAFETY: Safe because the fd is a valid KVM file descriptor.
        unsafe {
            self.fd()
                .set_user_memory_region(region)
                .map_err(VmError::SetUserMemoryRegion)
        }
    }

    /// Test-only: arm the fault injector so the `n`th subsequent call to
    /// [`Self::set_user_memory_region`] fails (n == 1 fails the very next call).
    #[cfg(test)]
    pub(crate) fn fail_next_set_user_memory_region(&self, n: u32) {
        self.common
            .fail_set_user_memory_region_in
            .store(n, Ordering::Relaxed);
    }

    fn register_memory_region(&mut self, region: Arc<GuestRegionMmapExt>) -> Result<(), VmError> {
        let new_guest_memory = self
            .common
            .guest_memory
            .insert_region(Arc::clone(&region))?;

        region
            .slots()
            .try_for_each(|(ref slot, plugged)| match plugged {
                // if the slot is plugged, add it to kvm user memory regions
                true => self.set_user_memory_region(slot.into()),
                // if the slot is not plugged, protect accesses to it
                false => slot.protect(true).map_err(VmError::MemoryError),
            })?;

        self.common.guest_memory = new_guest_memory;

        Ok(())
    }

    /// Register a list of new memory regions to this [`KvmVm`].
    pub fn register_dram_memory_regions(
        &mut self,
        regions: Vec<GuestRegionMmap>,
    ) -> Result<(), VmError> {
        for region in regions {
            let next_slot = self
                .next_kvm_slot(1)
                .ok_or(VmError::NotEnoughMemorySlots(self.common.max_memslots))?;

            let arcd_region =
                Arc::new(GuestRegionMmapExt::dram_from_mmap_region(region, next_slot));

            self.register_memory_region(arcd_region)?
        }

        Ok(())
    }

    /// Register a new hotpluggable region to this [`KvmVm`].
    pub fn register_hotpluggable_memory_region(
        &mut self,
        region: GuestRegionMmap,
        slot_size: usize,
    ) -> Result<(), VmError> {
        // caller should ensure the slot size divides the region length.
        assert!(region.len().is_multiple_of(slot_size as u64));
        let slot_cnt = (region.len() / (slot_size as u64))
            .try_into()
            .map_err(|_| VmError::NotEnoughMemorySlots(self.common.max_memslots))?;
        let slot_from = self
            .next_kvm_slot(slot_cnt)
            .ok_or(VmError::NotEnoughMemorySlots(self.common.max_memslots))?;
        let arcd_region = Arc::new(GuestRegionMmapExt::hotpluggable_from_mmap_region(
            region, slot_from, slot_size,
        ));

        self.register_memory_region(arcd_region)
    }

    /// Register a list of new memory regions to this [`KvmVm`].
    ///
    /// Note: regions and state.regions need to be in the same order.
    pub fn restore_memory_regions(
        &mut self,
        regions: Vec<GuestRegionMmap>,
        state: &GuestMemoryState,
    ) -> Result<(), VmError> {
        for (region, state) in regions.into_iter().zip(state.regions.iter()) {
            let slot_cnt = state
                .plugged
                .len()
                .try_into()
                .map_err(|_| VmError::NotEnoughMemorySlots(self.common.max_memslots))?;

            let next_slot = self
                .next_kvm_slot(slot_cnt)
                .ok_or(VmError::NotEnoughMemorySlots(self.common.max_memslots))?;

            let arcd_region = Arc::new(GuestRegionMmapExt::from_state(region, state, next_slot)?);

            self.register_memory_region(arcd_region)?
        }

        Ok(())
    }

    /// Gets a reference to the kvm file descriptor owned by this VM.
    pub fn fd(&self) -> &VmFd {
        &self.common.fd
    }

    /// Gets a reference to this [`KvmVm`]'s [`GuestMemoryMmap`] object
    pub fn guest_memory(&self) -> &GuestMemoryMmap {
        &self.common.guest_memory
    }

    /// Whether a vhost-user backend can map this VM's guest memory.
    ///
    /// Guest memory is a shared memfd mapping when a vhost-user device or a
    /// memory backend is configured before boot, or when it is restored with
    /// `SharedMemfd`. Anonymous memory and a private mapping of a read-only
    /// snapshot file cannot be mapped by a backend at all. Memory served by a
    /// page fault handler is rejected too: a vhost-user backend maps the memfd
    /// without the userfaultfd, so it would read holes where pages have not
    /// been populated yet.
    pub fn vhost_user_memory_shareable(&self) -> bool {
        // Never empty after boot, so `all` cannot pass vacuously.
        self.common.uffd.is_none()
            && self
                .guest_memory()
                .iter()
                .all(|r| r.is_shared() && r.file_offset().is_some())
    }

    /// Gets a mutable reference to this [`KvmVm`]'s [`ResourceAllocator`] object
    pub fn resource_allocator(&self) -> MutexGuard<'_, ResourceAllocator> {
        self.common
            .resource_allocator
            .lock()
            .expect("Poisoned lock")
    }

    /// Takes the pages dirtied since the last take, one bitmap per region, clearing Firecracker's
    /// bitmap and KVM's log. Guest memory must track dirty pages.
    ///
    /// If reading KVM's log fails, the pages taken so far are marked dirty again.
    pub fn take_dirty_bitmap(&self) -> Result<DirtyBitmap, VmError> {
        let guest_memory = self.guest_memory();
        let mut dirty_bitmap = guest_memory.take_dirty();
        let merged = guest_memory.merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |mem_slot| {
            self.fd()
                .get_dirty_log(mem_slot.slot, mem_slot.slice.len())
                .map_err(VmError::GetDirtyLog)
        });
        if let Err(err) = merged {
            guest_memory.store_dirty_bitmap(&dirty_bitmap);
            return Err(err);
        }
        self.mark_dirty_bitmap_incomplete();
        Ok(dirty_bitmap)
    }

    /// Records that the dirty bitmap no longer covers every page written since boot, so that a
    /// Full snapshot does not rely on it.
    pub(crate) fn mark_dirty_bitmap_incomplete(&self) {
        self.common
            .dirty_bitmap_incomplete
            .store(true, Ordering::Relaxed);
    }

    /// Whether guest memory tracks dirty pages. Either every region does, or none does.
    fn tracks_dirty_pages(&self) -> bool {
        let guest_memory = self.guest_memory();
        let tracked = guest_memory
            .iter()
            .filter(|region| (**region).bitmap().is_some())
            .count();
        assert!(tracked == 0 || tracked == guest_memory.num_regions());
        tracked != 0
    }

    /// The pages resident in memory, one bitmap per region.
    fn resident_pages(&self) -> Result<DirtyBitmap, VmError> {
        let page_size = host_page_size();
        self.guest_memory()
            .iter()
            .map(|region| {
                let mut bitmap = vec![0; (region.size() / page_size).div_ceil(64)];
                for (i, (mem_slot, plugged)) in region.slots().enumerate() {
                    if plugged {
                        bitmap[region.slot_words(i)].copy_from_slice(&mincore_bitmap(
                            mem_slot.slice.ptr_guard_mut().as_ptr(),
                            mem_slot.slice.len(),
                        )?);
                    }
                }
                Ok(bitmap)
            })
            .collect()
    }

    /// Returns `true` if `file_meta` refers to the same inode as any file backing guest memory.
    ///
    /// Conservatively returns `true` if a backing file's metadata cannot be read, so callers
    /// never truncate a file that might still back an active guest memory mapping.
    fn is_memory_backing_file(&self, file_meta: &Metadata) -> bool {
        self.guest_memory().iter().any(|region| {
            region.file_offset().is_some_and(|fo| {
                fo.file().metadata().map_or(true, |m| {
                    m.st_dev() == file_meta.st_dev() && m.st_ino() == file_meta.st_ino()
                })
            })
        })
    }

    /// Takes a snapshot of the virtual machine running inside the given [`Vmm`] and saves it to
    /// `mem_file_path`.
    ///
    /// If `snapshot_type` is [`SnapshotType::Diff`], and `mem_file_path` exists and is a snapshot
    /// file of matching size, then the diff snapshot will be directly merged into the existing
    /// snapshot. Otherwise, existing files are cleared and overwritten (unless `mem_file_path`
    /// backs this microVM's own guest memory, in which case it is overwritten in place).
    pub(crate) fn snapshot_memory_to_path(
        &self,
        mem_file_path: &Path,
        snapshot_type: SnapshotType,
        sync_snapshot_files: bool,
    ) -> Result<(), CreateSnapshotError> {
        use self::CreateSnapshotError::*;

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(mem_file_path)
            .map_err(|err| MemoryBackingFile("open", err))?;

        // Determine what size our total memory area is.
        let mem_size_mib = mem_size_mib(self.guest_memory());
        let expected_size = mem_size_mib * 1024 * 1024;
        let file_meta = file
            .metadata()
            .map_err(|e| MemoryBackingFile("get_metadata", e))?;
        let file_size = file_meta.len();

        // For full snapshots we clear any existing file that does not back this VM's own guest
        // memory, so `set_len(expected_size)` yields an all-zero sparse destination and zero pages
        // can be skipped via seeks. When overwriting the VM's own backing file, we must not clear
        // or truncate (which would zero out the active mmap and corrupt the VM) and must overwrite
        // every page in place.
        // For diff snapshots we preserve matching-size files to merge in place, and only
        // truncate on a size mismatch.
        let is_sparse_dest = match snapshot_type {
            SnapshotType::Full => {
                if self.is_memory_backing_file(&file_meta) {
                    if file_size != expected_size {
                        file.set_len(0)
                            .map_err(|err| MemoryBackingFile("truncate", err))?;
                    }
                    false
                } else {
                    if file_size != 0 || file_meta.st_blocks() != 0 {
                        clear_snapshot_file(&file, file_size.max(expected_size))
                            .map_err(|err| MemoryBackingFile("truncate", err))?;
                    }
                    true
                }
            }
            SnapshotType::Diff => {
                if file_size != expected_size && file_size != 0 {
                    file.set_len(0)
                        .map_err(|err| MemoryBackingFile("truncate", err))?;
                }
                false
            }
        };

        // Set the length of the file to the full size of the memory area.
        file.set_len(expected_size)
            .map_err(|e| MemoryBackingFile("set_length", e))?;

        self.snapshot_memory_to_file(
            &mut file,
            snapshot_type,
            sync_snapshot_files,
            is_sparse_dest,
        )
    }

    /// Writes guest memory to `file` as a snapshot of `snapshot_type`, taking the dirty pages it
    /// covers, then flushes it and, if asked, syncs it. If any of that fails, the pages taken are
    /// marked dirty again.
    fn snapshot_memory_to_file<F: MemoryFile>(
        &self,
        file: &mut F,
        snapshot_type: SnapshotType,
        sync_snapshot_files: bool,
        is_sparse_dest: bool,
    ) -> Result<(), CreateSnapshotError> {
        use self::CreateSnapshotError::{Memory, MemoryBackingFile};

        let guest_memory = self.guest_memory();
        let was_incomplete = self.common.dirty_bitmap_incomplete.load(Ordering::Relaxed);
        let dirty_bitmap = match (snapshot_type, self.tracks_dirty_pages()) {
            (_, true) => self.take_dirty_bitmap()?,
            (SnapshotType::Diff, false) => self.resident_pages()?,
            (SnapshotType::Full, false) => DirtyBitmap::new(),
        };
        let put_back = |_: &CreateSnapshotError| {
            guest_memory.store_dirty_bitmap(&dirty_bitmap);
            if !was_incomplete {
                self.common
                    .dirty_bitmap_incomplete
                    .store(false, Ordering::Relaxed);
            }
        };

        match snapshot_type {
            SnapshotType::Diff => guest_memory.dump_dirty(file, &dirty_bitmap).map_err(Memory),
            SnapshotType::Full if is_sparse_dest => {
                self.dump_full_sparse(file, &dirty_bitmap, !was_incomplete)
            }
            SnapshotType::Full => guest_memory.dump(file).map_err(Memory),
        }
        .inspect_err(put_back)?;
        file.flush()
            .map_err(|err| MemoryBackingFile("flush", err))
            .inspect_err(put_back)?;
        if sync_snapshot_files {
            file.sync_all()
                .map_err(|err| MemoryBackingFile("sync_all", err))
                .inspect_err(put_back)?;
        }
        Ok(())
    }

    /// Writes a full snapshot to a freshly created or cleared all-zero file, leaving zero pages
    /// as sparse holes.
    fn dump_full_sparse<F: MemoryFile>(
        &self,
        file: &mut F,
        dirty_bitmap: &DirtyBitmap,
        dirty_bitmap_is_complete: bool,
    ) -> Result<(), CreateSnapshotError> {
        use self::CreateSnapshotError::Memory;

        let guest_memory = self.guest_memory();
        let has_uffd = self.common.uffd.is_some();

        // On the first snapshot of a freshly booted anonymous VM with dirty page tracking, the
        // dirty bitmap already covers every page written since boot (including pages that may
        // have been swapped out by the host), so we can dump it directly without faulting
        // untouched pages.
        if dirty_bitmap_is_complete
            && self.tracks_dirty_pages()
            && !has_uffd
            && guest_memory.iter().all(|r| r.file_offset().is_none())
        {
            return guest_memory.dump_dirty(file, dirty_bitmap).map_err(Memory);
        }

        let page_size = host_page_size();
        for region in guest_memory.iter() {
            // Reading an untouched hugetlb page through the mapping allocates a huge page.
            // A page fault handler, if present, must still supply missing pages on restore.
            let skip_unallocated = region.is_hugetlb()
                && !has_uffd
                && (region.file_offset().is_none() || region.is_shared());

            for (mem_slot, plugged) in region.slots() {
                if !plugged {
                    let ilen = i64::try_from(mem_slot.slice.len())
                        .map_err(|_| Memory(MemoryError::SlotSizeTooLarge))?;
                    file.seek(SeekFrom::Current(ilen))
                        .map_err(|err| Memory(MemoryError::SeekError(err)))?;
                } else if skip_unallocated {
                    let slot_bitmap = if let Some(backing) = region.file_offset() {
                        // mincore can miss huge pages populated only in the backend's mapping.
                        let offset =
                            backing.start() + (mem_slot.guest_addr.0 - region.start_addr().0);
                        mem_slot
                            .hugetlb_memfd_bitmap(backing.file(), offset)
                            .map_err(|err| CreateSnapshotError::MemoryBackingFile("read", err))?
                    } else {
                        // Linux cannot swap out anonymous hugetlb pages.
                        mincore_bitmap(
                            mem_slot.slice.ptr_guard_mut().as_ptr(),
                            mem_slot.slice.len(),
                        )?
                    };
                    mem_slot
                        .dump_dirty(file, &slot_bitmap, page_size)
                        .map_err(Memory)?;
                } else {
                    mem_slot.dump_sparse(file, page_size).map_err(Memory)?;
                }
            }
        }

        Ok(())
    }

    /// Register a device IRQ
    pub fn register_irq(&self, fd: &EventFd, gsi: u32) -> Result<(), errno::Error> {
        self.common.fd.register_irqfd(fd, gsi)?;

        let mut entry = kvm_irq_routing_entry {
            gsi,
            type_: KVM_IRQ_ROUTING_IRQCHIP,
            ..Default::default()
        };
        #[cfg(target_arch = "x86_64")]
        {
            entry.u.irqchip.irqchip = KVM_IRQCHIP_IOAPIC;
        }
        #[cfg(target_arch = "aarch64")]
        {
            entry.u.irqchip.irqchip = 0;
        }
        entry.u.irqchip.pin = gsi;

        self.common
            .interrupts
            .lock()
            .expect("Poisoned lock")
            .insert(
                gsi,
                RoutingEntry {
                    entry,
                    masked: false,
                },
            );
        Ok(())
    }

    /// Register an MSI device interrupt
    pub fn register_msi(
        &self,
        route: &MsixVector,
        table_entry: &MsixTableEntry,
        pci_sbdf: PciSBDF,
    ) -> Result<(), errno::Error> {
        let mut entry = kvm_irq_routing_entry {
            gsi: route.gsi,
            type_: KVM_IRQ_ROUTING_MSI,
            ..Default::default()
        };
        entry.u.msi.address_lo = table_entry.msg_addr_lo;
        entry.u.msi.address_hi = table_entry.msg_addr_hi;
        entry.u.msi.data = table_entry.msg_data;

        if self.common.fd.check_extension(kvm_ioctls::Cap::MsiDevid) {
            entry.flags = KVM_MSI_VALID_DEVID;
            entry.u.msi.__bindgen_anon_1.devid = pci_sbdf.into();
        }

        self.common
            .interrupts
            .lock()
            .expect("Poisoned lock")
            .insert(
                route.gsi,
                RoutingEntry {
                    entry,
                    masked: table_entry.masked(),
                },
            );

        Ok(())
    }

    /// Create a group of MSI-X interrupts
    pub fn create_msix_group(
        vm: Arc<KvmVm>,
        count: u16,
    ) -> Result<MsixVectorGroup, InterruptError> {
        debug!("Creating new MSI group with {count} vectors");
        let mut vectors = Vec::with_capacity(count as usize);
        for gsi in vm
            .resource_allocator()
            .allocate_gsi_msi(count as u32)?
            .iter()
        {
            vectors.push(MsixVector::new(*gsi, false)?);
        }

        Ok(MsixVectorGroup { vm, vectors })
    }

    /// Set GSI routes to KVM
    pub fn set_gsi_routes(&self) -> Result<(), InterruptError> {
        let entries = self.common.interrupts.lock().expect("Poisoned lock");
        let unmasked = entries.values().filter(|e| !e.masked).count();
        let mut routes = KvmIrqRouting::new(unmasked)?;
        for (slot, entry) in entries.values().filter(|e| !e.masked).enumerate() {
            routes.as_mut_slice()[slot] = entry.entry;
        }

        self.common.fd.set_gsi_routing(&routes)?;
        Ok(())
    }
}

/// A file a memory snapshot is written to. Separate from `File` so tests can inject I/O failures
/// and guest memory writes during the copy.
trait MemoryFile: WriteVolatile + Seek + Write {
    fn sync_all(&self) -> std::io::Result<()>;
}

impl MemoryFile for File {
    fn sync_all(&self) -> std::io::Result<()> {
        File::sync_all(self)
    }
}

/// Clears an existing non-empty snapshot file to sparse zeros before writing a full snapshot.
///
/// Prefers `fallocate(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE)` over `ftruncate(0)` because
/// ext4's `auto_da_alloc` heuristic marks truncated-to-zero inodes with `EXT4_STATE_DA_ALLOC_CLOSE`,
/// causing `close(2)` to synchronously flush dirty pages (~75 ms on 64 MiB even with
/// `sync_snapshot_files: false`). Falls back to `set_len(0)` on filesystems without hole punching.
fn clear_snapshot_file(file: &File, file_size: u64) -> std::io::Result<()> {
    if let Ok(len) = libc::off_t::try_from(file_size) {
        // JUSTIFICATION: Rust std does not expose `fallocate`; punching holes avoids ext4's
        // truncate-then-close synchronous flush (~75 ms regression on overwrite with
        // `sync_snapshot_files: false`).
        // SAFETY: `file` is a valid open file descriptor and `fallocate` retains no references.
        let ret = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_KEEP_SIZE | libc::FALLOC_FL_PUNCH_HOLE,
                0,
                len,
            )
        };
        if ret == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
        ) {
            return Err(err);
        }
    }
    file.set_len(0)
}

/// Use `mincore(2)` to overapproximate the dirty bitmap for the given memslot. To be used
/// if a diff snapshot is requested, but dirty page tracking wasn't enabled.
fn mincore_bitmap(addr: *mut u8, len: usize) -> Result<Vec<u64>, VmError> {
    // TODO: Once Host 5.10 goes out of support, we can make this more robust and work on
    // swap-enabled systems, by doing mlock2(MLOCK_ONFAULT)/munlock() in this function (to
    // force swapped-out pages to get paged in, so that mincore will consider them incore).
    // However, on AMD (m6a/m7a) 5.10, doing so introduces a 100%/30ms regression to snapshot
    // creation, even if swap is disabled, so currently it cannot be done.

    // Mincore always works at PAGE_SIZE granularity, even if the VMA we are dealing with
    // is a hugetlbfs VMA (e.g. to report a single hugepage as "present", mincore will
    // give us 512 4k markers with the lowest bit set).
    let page_size = host_page_size();
    let mut mincore_bitmap = vec![0u8; len / page_size];
    let mut bitmap = vec![0u64; (len / page_size).div_ceil(64)];

    // SAFETY: The safety invariants of GuestRegionMmap ensure that region.as_ptr() is a valid
    // userspace mapping of size region.len() bytes. The bitmap has exactly one byte for each
    // page in this userspace mapping. Note that mincore does not operate on bitmaps like
    // KVM_MEM_LOG_DIRTY_PAGES, but rather it uses 8 bits per page (e.g. 1 byte), setting the
    // least significant bit to 1 if the page corresponding to a byte is in core (available in
    // the page cache and resolvable via just a minor page fault).
    let r = unsafe { libc::mincore(addr.cast(), len, mincore_bitmap.as_mut_ptr()) };

    if r != 0 {
        return Err(VmError::Mincore(vmm_sys_util::errno::Error::last()));
    }

    for (page_idx, b) in mincore_bitmap.iter().enumerate() {
        bitmap[page_idx / 64] |= (*b as u64 & 0x1) << (page_idx as u64 % 64);
    }

    Ok(bitmap)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::assert_matches;
    use std::sync::atomic::Ordering;

    use vm_memory::GuestAddress;

    use super::*;
    use crate::arch;
    use crate::pci::PciSBDF;
    use crate::pci::msix::MsixTableEntry;
    use crate::snapshot::Persist;
    use crate::test_utils::single_region_mem_raw;
    use crate::utils::mib_to_bytes;
    use crate::vmm_config::machine_config::HugePageConfig;
    use crate::vstate::kvm::Kvm;
    use crate::vstate::memory::anonymous;

    // Auxiliary function being used throughout the tests.
    pub(crate) fn setup_vm() -> KvmVm {
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        KvmVm::new(kvm).expect("Cannot create new vm")
    }

    /// What a `TestMemoryFile` does besides writing to its file.
    enum TestMemoryFileState<'a> {
        /// Fails the named step: "write", "flush" or "sync".
        Fails(&'static str),
        /// After each write of guest memory to the file, writes `value` to guest memory at `addr`.
        Races {
            memory: &'a GuestMemoryMmap,
            addr: GuestAddress,
            value: u8,
        },
    }

    /// A memory file that fails a step, or races guest memory writes with the copy.
    struct TestMemoryFile<'a> {
        file: File,
        state: TestMemoryFileState<'a>,
    }

    impl TestMemoryFile<'_> {
        fn check(&self, step: &str) -> std::io::Result<()> {
            match self.state {
                TestMemoryFileState::Fails(fails) if fails == step => {
                    Err(std::io::Error::other(format!("{step} failed")))
                }
                _ => Ok(()),
            }
        }
    }

    impl WriteVolatile for TestMemoryFile<'_> {
        fn write_volatile<B: vm_memory::bitmap::BitmapSlice>(
            &mut self,
            buf: &vm_memory::VolatileSlice<B>,
        ) -> Result<usize, vm_memory::VolatileMemoryError> {
            use crate::vstate::memory::Bytes;

            self.check("write")
                .map_err(vm_memory::VolatileMemoryError::IOError)?;
            let written = self.file.write_volatile(buf)?;
            if let TestMemoryFileState::Races {
                memory,
                addr,
                value,
            } = self.state
            {
                memory.write_obj(value, addr).unwrap();
            }
            Ok(written)
        }
    }

    impl Seek for TestMemoryFile<'_> {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.file.seek(pos)
        }
    }

    impl Write for TestMemoryFile<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.file.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.check("flush")?;
            self.file.flush()
        }
    }

    impl MemoryFile for TestMemoryFile<'_> {
        fn sync_all(&self) -> std::io::Result<()> {
            self.check("sync")?;
            self.file.sync_all()
        }
    }

    #[test]
    fn test_failed_memory_snapshot_keeps_dirty_pages() {
        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::{Bitmap, Bytes};

        let page_size = host_page_size();
        let mut vm = setup_vm();
        let regions = anonymous(
            &[(GuestAddress(0), 4 * page_size)],
            true,
            HugePageConfig::None,
        );
        vm.register_dram_memory_regions(regions.unwrap()).unwrap();
        let is_dirty = || {
            vm.guest_memory()
                .iter()
                .any(|region| region.bitmap().dirty_at(page_size))
        };

        for snapshot_type in [SnapshotType::Diff, SnapshotType::Full] {
            vm.guest_memory()
                .write(&[1], GuestAddress(page_size as u64))
                .unwrap();
            for fails in ["write", "flush", "sync"] {
                let mut file = TestMemoryFile {
                    file: TempFile::new().unwrap().into_file(),
                    state: TestMemoryFileState::Fails(fails),
                };
                vm.snapshot_memory_to_file(&mut file, snapshot_type, true, true)
                    .unwrap_err();
                assert!(is_dirty(), "{snapshot_type:?}: {fails} failed");
            }

            let mut file = TempFile::new().unwrap().into_file();
            vm.snapshot_memory_to_file(&mut file, snapshot_type, true, true)
                .unwrap();
            assert!(!is_dirty(), "{snapshot_type:?} succeeded");
        }
    }

    #[test]
    fn test_write_during_memory_snapshot_stays_dirty() {
        use std::os::unix::fs::FileExt;

        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::{Bitmap, Bytes};

        let page_size = host_page_size();
        let mut vm = setup_vm();
        let regions = anonymous(
            &[(GuestAddress(0), 4 * page_size)],
            true,
            HugePageConfig::None,
        );
        vm.register_dram_memory_regions(regions.unwrap()).unwrap();
        let addr = GuestAddress(page_size as u64);
        let mut file = TempFile::new().unwrap().into_file();

        for snapshot_type in [SnapshotType::Diff, SnapshotType::Full] {
            vm.guest_memory().write_obj(1u8, addr).unwrap();
            let mut racing_file = TestMemoryFile {
                file,
                state: TestMemoryFileState::Races {
                    memory: vm.guest_memory(),
                    addr,
                    value: 2,
                },
            };
            vm.snapshot_memory_to_file(&mut racing_file, snapshot_type, false, false)
                .unwrap();
            file = racing_file.file;
            let is_dirty = vm
                .guest_memory()
                .iter()
                .any(|region| region.bitmap().dirty_at(page_size));
            assert!(is_dirty, "{snapshot_type:?}");

            file.rewind().unwrap();
            vm.snapshot_memory_to_file(&mut file, SnapshotType::Diff, false, false)
                .unwrap();
            let mut byte = [0];
            file.read_exact_at(&mut byte, page_size as u64).unwrap();
            assert_eq!(byte, [2], "{snapshot_type:?}");
            file.rewind().unwrap();
        }
    }

    #[test]
    fn test_full_snapshot_is_sparse_on_fresh_and_overwritten_files() {
        use std::io::Read;

        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::Bytes;

        let page_size = host_page_size();
        let mem_size = mib_to_bytes(2);

        for track_dirty_pages in [false, true] {
            let mut vm = setup_vm();
            let regions = anonymous(
                &[(GuestAddress(0), mem_size)],
                track_dirty_pages,
                HugePageConfig::None,
            )
            .unwrap();
            vm.register_dram_memory_regions(regions).unwrap();

            // Dirty only 2 pages out of 2 MiB.
            vm.guest_memory()
                .write(&[0xAA; 64], GuestAddress(0))
                .unwrap();
            vm.guest_memory()
                .write(&[0xBB; 64], GuestAddress(mib_to_bytes(1) as u64))
                .unwrap();

            // 1st Full snapshot to a fresh file.
            let snap1 = TempFile::new().unwrap();
            vm.snapshot_memory_to_path(snap1.as_path(), SnapshotType::Full, false)
                .unwrap();
            let meta1 = snap1.as_file().metadata().unwrap();
            assert_eq!(meta1.len(), mem_size as u64);
            assert!(
                meta1.st_blocks() * 512 < (mem_size / 2) as u64,
                "track_dirty_pages={track_dirty_pages}: expected sparse 1st full snapshot, got {} bytes allocated",
                meta1.st_blocks() * 512
            );

            // Dirty one more page and take a 2nd Full snapshot overwriting the same non-backing
            // file; both previously written pages and the new page must be preserved and the
            // output must stay sparse.
            vm.guest_memory()
                .write(
                    &[0xCC; 64],
                    GuestAddress((mib_to_bytes(1) + page_size) as u64),
                )
                .unwrap();
            vm.snapshot_memory_to_path(snap1.as_path(), SnapshotType::Full, false)
                .unwrap();
            let meta2 = snap1.as_file().metadata().unwrap();
            assert_eq!(meta2.len(), mem_size as u64);
            assert!(
                meta2.st_blocks() * 512 < (mem_size / 2) as u64,
                "track_dirty_pages={track_dirty_pages}: expected sparse 2nd full snapshot, got {} bytes allocated",
                meta2.st_blocks() * 512
            );

            let mut contents = Vec::new();
            File::open(snap1.as_path())
                .unwrap()
                .read_to_end(&mut contents)
                .unwrap();
            assert_eq!(&contents[..64], &[0xAA; 64]);
            assert_eq!(
                &contents[mib_to_bytes(1)..mib_to_bytes(1) + 64],
                &[0xBB; 64]
            );
            assert_eq!(
                &contents[mib_to_bytes(1) + page_size..mib_to_bytes(1) + page_size + 64],
                &[0xCC; 64]
            );
            assert!(contents[page_size..mib_to_bytes(1)].iter().all(|&b| b == 0));

            // Overwriting both a tiny sub-block file and an oversized non-zero file must produce
            // an exact, sparse snapshot of `mem_size`.
            for pre_existing in [vec![0xFFu8; 5], vec![0xEEu8; mem_size * 2]] {
                let target = TempFile::new().unwrap();
                target.as_file().write_all(&pre_existing).unwrap();
                vm.snapshot_memory_to_path(target.as_path(), SnapshotType::Full, false)
                    .unwrap();
                let meta = target.as_file().metadata().unwrap();
                assert_eq!(meta.len(), mem_size as u64);
                assert!(
                    meta.st_blocks() * 512 < (mem_size / 2) as u64,
                    "track_dirty_pages={track_dirty_pages}, pre_len={}: expected sparse snapshot, got {} bytes allocated",
                    pre_existing.len(),
                    meta.st_blocks() * 512
                );
                let mut overwritten = Vec::new();
                File::open(target.as_path())
                    .unwrap()
                    .read_to_end(&mut overwritten)
                    .unwrap();
                assert_eq!(overwritten, contents);
            }
        }
    }

    #[test]
    fn test_full_snapshot_from_file_backed_vm_preserves_unfaulted_and_self_overwrite() {
        use std::io::Read;
        use std::os::unix::fs::FileExt;

        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::Bytes;

        let mem_size = mib_to_bytes(2);
        let base_file = TempFile::new().unwrap();
        base_file.as_file().set_len(mem_size as u64).unwrap();
        // Write non-zero data at offset 1 MiB in the base snapshot file, leaving the rest sparse.
        base_file
            .as_file()
            .write_all_at(&[0x5A; 128], mib_to_bytes(1) as u64)
            .unwrap();

        let mut vm = setup_vm();
        let regions = crate::vstate::memory::snapshot_file(
            File::open(base_file.as_path()).unwrap(),
            &[(GuestAddress(0), mem_size)],
            true,
            HugePageConfig::None,
        )
        .unwrap();
        vm.register_dram_memory_regions(regions).unwrap();

        // Write one page in the restored VM without touching offset 1 MiB.
        vm.guest_memory()
            .write(&[0x33; 64], GuestAddress(0))
            .unwrap();

        // Full snapshot to a new path must preserve the unfaulted page at 1 MiB and stay sparse.
        let out_file = TempFile::new().unwrap();
        vm.snapshot_memory_to_path(out_file.as_path(), SnapshotType::Full, false)
            .unwrap();
        let meta = out_file.as_file().metadata().unwrap();
        assert_eq!(meta.len(), mem_size as u64);
        assert!(meta.st_blocks() * 512 < (mem_size / 2) as u64);

        let mut out_bytes = Vec::new();
        File::open(out_file.as_path())
            .unwrap()
            .read_to_end(&mut out_bytes)
            .unwrap();
        assert_eq!(&out_bytes[..64], &[0x33; 64]);
        assert_eq!(
            &out_bytes[mib_to_bytes(1)..mib_to_bytes(1) + 128],
            &[0x5A; 128]
        );
        assert!(out_bytes[64..mib_to_bytes(1)].iter().all(|&b| b == 0));

        // Overwriting the VM's own backing file must NOT truncate it (must preserve unfaulted
        // guest memory at 1 MiB and include the new write at 0).
        vm.snapshot_memory_to_path(base_file.as_path(), SnapshotType::Full, false)
            .unwrap();
        let mut self_bytes = Vec::new();
        File::open(base_file.as_path())
            .unwrap()
            .read_to_end(&mut self_bytes)
            .unwrap();
        assert_eq!(&self_bytes[..64], &[0x33; 64]);
        assert_eq!(
            &self_bytes[mib_to_bytes(1)..mib_to_bytes(1) + 128],
            &[0x5A; 128]
        );
    }

    #[test]
    fn test_full_snapshot_retry_after_failure_preserves_complete_memory() {
        use std::io::Read;

        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::Bytes;

        let page_size = host_page_size();
        let mem_size = mib_to_bytes(1);
        let mut vm = setup_vm();
        let regions =
            anonymous(&[(GuestAddress(0), mem_size)], true, HugePageConfig::None).unwrap();
        vm.register_dram_memory_regions(regions).unwrap();

        vm.guest_memory()
            .write(&[0x11; 32], GuestAddress(0))
            .unwrap();

        // Fail the first Full snapshot during write. The bitmap must count as complete again.
        let mut failing = TestMemoryFile {
            file: TempFile::new().unwrap().into_file(),
            state: TestMemoryFileState::Fails("write"),
        };
        vm.snapshot_memory_to_file(&mut failing, SnapshotType::Full, false, true)
            .unwrap_err();
        assert!(!vm.common.dirty_bitmap_incomplete.load(Ordering::Relaxed));

        // Retrying Full snapshot must still capture the page dirtied before the failure.
        let snap1 = TempFile::new().unwrap();
        vm.snapshot_memory_to_path(snap1.as_path(), SnapshotType::Full, false)
            .unwrap();
        assert!(vm.common.dirty_bitmap_incomplete.load(Ordering::Relaxed));

        // Dirty a second page and take another Full snapshot; both pages must be present.
        vm.guest_memory()
            .write(&[0x22; 32], GuestAddress(page_size as u64))
            .unwrap();
        let snap2 = TempFile::new().unwrap();
        vm.snapshot_memory_to_path(snap2.as_path(), SnapshotType::Full, false)
            .unwrap();

        let mut buf = Vec::new();
        File::open(snap2.as_path())
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(&buf[..32], &[0x11; 32]);
        assert_eq!(&buf[page_size..page_size + 32], &[0x22; 32]);
    }

    #[test]
    fn test_full_snapshot_on_hugetlb_does_not_fault_untouched_pages() {
        use std::io::Read;

        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::Bytes;

        if crate::vstate::memory::tests::free_hugepages_2m() < 2 {
            println!("Skipping: fewer than two free 2 MiB hugepages available");
            return;
        }

        let huge_size = HugePageConfig::Hugetlbfs2M.page_size();
        let mem_size = 2 * huge_size;
        let mut vm = setup_vm();
        let regions = anonymous(
            &[(GuestAddress(0), mem_size)],
            false,
            HugePageConfig::Hugetlbfs2M,
        )
        .unwrap();
        vm.register_dram_memory_regions(regions).unwrap();

        // Touch only the first 2 MiB huge page; the second must remain unallocated.
        vm.guest_memory()
            .write(&[0x77; 64], GuestAddress(0))
            .unwrap();

        let snap = TempFile::new().unwrap();
        vm.snapshot_memory_to_path(snap.as_path(), SnapshotType::Full, false)
            .unwrap();

        // Verify the untouched second 2 MiB huge page was never faulted in.
        let resident = vm.resident_pages().unwrap();
        let words_per_huge = (huge_size / host_page_size()) / 64;
        assert!(resident[0][..words_per_huge].iter().any(|&w| w != 0));
        assert!(resident[0][words_per_huge..].iter().all(|&w| w == 0));

        // Verify file is sparse and contents match.
        let meta = snap.as_file().metadata().unwrap();
        assert_eq!(meta.len(), mem_size as u64);
        assert!(meta.st_blocks() * 512 <= huge_size as u64);
        let mut buf = Vec::new();
        File::open(snap.as_path())
            .unwrap()
            .read_to_end(&mut buf)
            .unwrap();
        assert_eq!(&buf[..64], &[0x77; 64]);
        assert!(buf[64..].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_full_snapshot_preserves_backend_writes_to_shared_huge_pages() {
        use std::os::unix::fs::FileExt;

        use vm_memory::{FileOffset, MmapRegion, VolatileMemory};
        use vmm_sys_util::tempfile::TempFile;

        use crate::vstate::memory::{Bytes, MemfdBacking};

        if crate::vstate::memory::tests::free_hugepages_2m() < 4 {
            println!("Skipping: fewer than four free 2 MiB huge pages available");
            return;
        }

        let huge_pages = HugePageConfig::Hugetlbfs2M;
        let size = huge_pages.page_size();
        let mut backing = MemfdBacking::new(4 * size as u64, huge_pages).unwrap();
        // Leave the first region untouched. The second starts at a different guest
        // address than its offset in the memfd.
        let layout = [
            (GuestAddress(0), size),
            (GuestAddress(2 * size as u64), 3 * size),
        ];
        let regions = backing.allocate(&layout, false, huge_pages).unwrap();
        let mut vm = setup_vm();
        vm.register_dram_memory_regions(regions).unwrap();

        // Populate the neighboring page table entries in Firecracker. Only the backend
        // faults in the middle page, so its entry in Firecracker's mapping can be empty.
        for addr in [2 * size, 4 * size] {
            vm.guest_memory()
                .write_slice(&[1], GuestAddress(addr as u64))
                .unwrap();
        }
        let offset = FileOffset::from_arc(Arc::clone(&backing.file), 2 * size as u64);
        let backend = MmapRegion::<()>::from_file(offset, size).unwrap();
        backend.get_slice(size - 1, 1).unwrap().copy_from(&[0xAAu8]);

        let blocks = backing.file.metadata().unwrap().st_blocks();
        let snap = TempFile::new().unwrap();
        vm.snapshot_memory_to_path(snap.as_path(), SnapshotType::Full, false)
            .unwrap();
        let mut byte = [0];
        snap.as_file()
            .read_exact_at(&mut byte, (3 * size - 1) as u64)
            .unwrap();
        assert_eq!(byte, [0xAA]);
        assert_eq!(backing.file.metadata().unwrap().st_blocks(), blocks);
    }

    #[test]
    fn test_failed_dirty_log_read_keeps_firecracker_marks() {
        use crate::vstate::memory::{Bitmap, Bytes};

        let page_size = host_page_size();
        let mut vm = setup_vm();
        let dram = anonymous(
            &[(GuestAddress(0), 4 * page_size)],
            true,
            HugePageConfig::None,
        );
        vm.register_dram_memory_regions(dram.unwrap()).unwrap();
        let hotplug = anonymous(
            &[(GuestAddress(mib_to_bytes(1) as u64), 64 * page_size)],
            true,
            HugePageConfig::None,
        );
        vm.register_hotpluggable_memory_region(
            hotplug.unwrap().into_iter().next().unwrap(),
            64 * page_size,
        )
        .unwrap();
        vm.guest_memory()
            .write(&[1], GuestAddress(page_size as u64))
            .unwrap();

        // Marking the hotplug slot plugged without adding it to KVM makes reading its dirty log
        // fail, after the DRAM slot's log was read.
        let hotplug = vm.guest_memory().iter().nth(1).unwrap();
        hotplug.plugged.lock().unwrap().set(0, true);
        vm.take_dirty_bitmap().unwrap_err();

        let dram = vm.guest_memory().iter().next().unwrap();
        assert!(dram.bitmap().dirty_at(page_size));
    }

    // Auxiliary function being used throughout the tests.
    pub(crate) fn setup_vm_with_memory(mem_size: usize) -> KvmVm {
        let mut vm = setup_vm();
        let gm = single_region_mem_raw(mem_size);
        vm.register_dram_memory_regions(gm).unwrap();
        vm
    }

    #[test]
    fn test_vhost_user_memory_shareable() {
        // Anonymous: what a VM booted without a vhost-user device gets.
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        assert!(!vm.vhost_user_memory_shareable());

        // memfd-backed: what a VM configured with a vhost-user block before boot
        // gets.
        let mut vm = setup_vm();
        let regions = arch::arch_memory_regions(mib_to_bytes(128)).unwrap();
        let total: u64 = regions.iter().map(|&(_, size)| size as u64).sum();
        let gm = crate::vstate::memory::MemfdBacking::new(total, HugePageConfig::None)
            .unwrap()
            .allocate(&regions, false, HugePageConfig::None)
            .unwrap();
        vm.register_dram_memory_regions(gm).unwrap();
        assert!(vm.vhost_user_memory_shareable());

        // The same memory restored with `SharedMemfd`: a page fault handler serves
        // it, so a vhost-user backend would read unpopulated pages as holes.
        let uffd = userfaultfd::UffdBuilder::new()
            .user_mode_only(false)
            .create()
            .unwrap();
        vm.set_uffd(Some(uffd));
        assert!(!vm.vhost_user_memory_shareable());
        vm.set_uffd(None);
        assert!(vm.vhost_user_memory_shareable());

        // A snapshot file is mapped private: it has a descriptor and must still be
        // rejected.
        let mut vm = setup_vm();
        let file = vmm_sys_util::tempfile::TempFile::new().unwrap().into_file();
        let regions = arch::arch_memory_regions(mib_to_bytes(128)).unwrap();
        let total: u64 = regions.iter().map(|&(_, size)| size as u64).sum();
        file.set_len(total).unwrap();
        let gm = crate::vstate::memory::snapshot_file(file, &regions, false, HugePageConfig::None)
            .unwrap();
        vm.register_dram_memory_regions(gm).unwrap();
        assert!(!vm.vhost_user_memory_shareable());
    }

    #[test]
    fn test_new() {
        // Testing with a valid /dev/kvm descriptor.
        let kvm = Kvm::new(vec![]).expect("Cannot create Kvm");
        KvmVm::new(kvm).unwrap();
    }

    #[test]
    fn test_register_memory_regions() {
        let mut vm = setup_vm();

        // Trying to set a memory region with a size that is not a multiple of GUEST_PAGE_SIZE
        // will result in error.
        let gm = single_region_mem_raw(0x10);
        let res = vm.register_dram_memory_regions(gm);
        assert_eq!(
            res.unwrap_err().to_string(),
            "Cannot set the memory regions: Invalid argument (os error 22)"
        );

        let gm = single_region_mem_raw(0x1000);
        let res = vm.register_dram_memory_regions(gm);
        res.unwrap();
    }

    #[test]
    fn test_too_many_regions() {
        let mut vm = setup_vm();
        let max_nr_regions = vm.kvm().max_nr_memslots();

        for i in 0..=max_nr_regions {
            let regions = anonymous(
                &[(GuestAddress(i as u64 * 0x1000), 0x1000)],
                false,
                HugePageConfig::None,
            )
            .unwrap();
            assert_eq!(regions.len(), 1);

            let res = vm.register_dram_memory_regions(regions);

            if max_nr_regions <= i {
                assert!(
                    matches!(res, Err(VmError::NotEnoughMemorySlots(v)) if v == max_nr_regions),
                    "{:?} at iteration {}",
                    res,
                    i
                );
            } else {
                res.unwrap_or_else(|_| {
                    panic!(
                        "to be able to insert more regions in iteration {i} - max_nr_memslots: \
                         {max_nr_regions} - num_regions: {}",
                        vm.guest_memory().num_regions()
                    )
                });
            }
        }
    }

    #[test]
    fn test_create_vcpus() {
        let vcpu_count = 2;
        let vm = setup_vm_with_memory(mib_to_bytes(128));

        let vcpu_vec = vm.create_vcpus(vcpu_count).unwrap();

        assert_eq!(vcpu_vec.len(), vcpu_count as usize);
    }

    fn enable_irqchip(vm: &KvmVm) {
        #[cfg(target_arch = "x86_64")]
        vm.setup_irqchip().unwrap();
        #[cfg(target_arch = "aarch64")]
        vm.setup_irqchip(1).unwrap();
    }

    #[test]
    fn test_msi_vector_group_new() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();
        assert_eq!(msix_group.num_vectors(), 4);
    }

    /// Enable all vectors MSI-X vector group
    pub fn enable_all_vectors(vector_group: &MsixVectorGroup) {
        for route in &vector_group.vectors {
            route.enable(&vector_group.vm.common.fd).unwrap();
        }
    }

    #[test]
    fn test_msi_vector_group_disable() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();

        // Initially all vectors are disabled
        for route in &msix_group.vectors {
            assert!(!route.enabled.load(Ordering::Acquire))
        }
        // Enabling vectors
        enable_all_vectors(&msix_group);

        // Disable works
        msix_group.disable().unwrap();
        for route in &msix_group.vectors {
            assert!(!route.enabled.load(Ordering::Acquire))
        }
        // Disabling a disabled group doesn't error out
    }

    #[test]
    fn test_msi_vector_group_trigger() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);

        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();

        // We can now trigger all vectors
        for i in 0..4 {
            msix_group.trigger(i).unwrap()
        }

        // We can't trigger an invalid vector
        msix_group.trigger(4).unwrap_err();
    }

    #[test]
    fn test_msi_vector_group_notifier() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();

        for i in 0..4 {
            assert!(msix_group.notifier(i).is_some());
        }

        assert!(msix_group.notifier(4).is_none());
    }

    #[test]
    fn test_msi_vector_group_update_invalid_vector() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();
        let sbdf = PciSBDF::from(0xafa);
        let config = MsixTableEntry {
            msg_addr_hi: 0x42,
            msg_addr_lo: 0x12,
            msg_data: 0x12,
            // Masked
            vector_ctl: 0x1,
        };
        msix_group.update(0, &config, sbdf).unwrap();
        assert_matches!(
            msix_group.update(4, &config, sbdf),
            Err(InterruptError::InvalidVectorIndex(4)),
        );
    }

    #[test]
    fn test_msi_vector_group_update() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);
        assert!(vm.common.interrupts.lock().unwrap().is_empty());
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();
        let pci_sbdf = PciSBDF::from(0xafa);

        // Set some configuration for the vectors. Initially all are masked
        let configs: [_; 4] = std::array::from_fn(|idx| MsixTableEntry {
            msg_addr_hi: 0x42,
            msg_addr_lo: 0x13,
            msg_data: 0x12 * u32::try_from(idx).unwrap(),
            vector_ctl: 0x1, // Masked
        });
        msix_group.update_batched(&configs, pci_sbdf).unwrap();

        // All vectors should be disabled
        for vector in &msix_group.vectors {
            assert!(!vector.enabled.load(Ordering::Acquire));
        }

        for i in 0..4 {
            let gsi = crate::arch::GSI_MSI_START + i;
            let interrupts = vm.common.interrupts.lock().unwrap();
            let kvm_route = interrupts.get(&gsi).unwrap();
            assert!(kvm_route.masked);
            assert_eq!(kvm_route.entry.gsi, gsi);
            assert_eq!(kvm_route.entry.type_, KVM_IRQ_ROUTING_MSI);
            // SAFETY: because we know we setup MSI routes.
            unsafe {
                assert_eq!(kvm_route.entry.u.msi.address_hi, 0x42);
                assert_eq!(kvm_route.entry.u.msi.address_lo, 0x13);
                assert_eq!(kvm_route.entry.u.msi.data, 0x12 * i);
            }
        }

        // Simply enabling the vectors should not update the registered IRQ routes
        enable_all_vectors(&msix_group);
        for i in 0..4 {
            let gsi = crate::arch::GSI_MSI_START + i;
            let interrupts = vm.common.interrupts.lock().unwrap();
            let kvm_route = interrupts.get(&gsi).unwrap();
            assert!(kvm_route.masked);
            assert_eq!(kvm_route.entry.gsi, gsi);
            assert_eq!(kvm_route.entry.type_, KVM_IRQ_ROUTING_MSI);
            // SAFETY: because we know we setup MSI routes.
            unsafe {
                assert_eq!(kvm_route.entry.u.msi.address_hi, 0x42);
                assert_eq!(kvm_route.entry.u.msi.address_lo, 0x13);
                assert_eq!(kvm_route.entry.u.msi.data, 0x12 * i);
            }
            assert!(
                msix_group.vectors[i as usize]
                    .enabled
                    .load(Ordering::Acquire)
            );
        }
        msix_group.disable().unwrap();

        let unmasked0 = MsixTableEntry {
            vector_ctl: 0x0, // un-masked
            ..configs[0].clone()
        };
        let unmasked1 = MsixTableEntry {
            vector_ctl: 0x0, // un-masked
            ..configs[1].clone()
        };
        // `update` and `register` will update the in-memory GSI config of its route (and only its route)
        msix_group.update(0, &unmasked0, pci_sbdf).unwrap();
        msix_group.register(1, &unmasked1, pci_sbdf).unwrap();
        for i in 0..4 {
            let gsi = crate::arch::GSI_MSI_START + i;
            let interrupts = vm.common.interrupts.lock().unwrap();
            let kvm_route = interrupts.get(&gsi).unwrap();
            assert_eq!(kvm_route.masked, i >= 2);
            assert_eq!(kvm_route.entry.gsi, gsi);
            assert_eq!(kvm_route.entry.type_, KVM_IRQ_ROUTING_MSI);
            // SAFETY: because we know we setup MSI routes.
            unsafe {
                assert_eq!(kvm_route.entry.u.msi.address_hi, 0x42);
                assert_eq!(kvm_route.entry.u.msi.address_lo, 0x13);
                assert_eq!(kvm_route.entry.u.msi.data, 0x12 * i);
            }
            // However, only `update` (first vector) will actually enable be enabled
            assert_eq!(
                msix_group.vectors[i as usize]
                    .enabled
                    .load(Ordering::Acquire),
                i == 0,
            );
        }
    }

    #[test]
    fn test_msi_vector_group_persistence() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);
        let msix_group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();

        enable_all_vectors(&msix_group);
        let state = msix_group.save();

        // On the real restore path the allocator state omits MSI GSIs before devices replay
        // their allocations. Mimic that here so `restore` can re-claim the saved GSIs.
        let allocator_state = vm.resource_allocator().save();
        *vm.resource_allocator() = ResourceAllocator::restore((), &allocator_state).unwrap();
        let restored_group = MsixVectorGroup::restore(vm.clone(), &state).unwrap();

        assert_eq!(msix_group.num_vectors(), restored_group.num_vectors());
        // Even if an MSI group is enabled, we don't save it as such. During restoration, the PCI
        // transport will make sure the correct config is set for the vectors and enable them
        // accordingly.
        for (id, vector) in msix_group.vectors.iter().enumerate() {
            let new_vector = &restored_group.vectors[id];
            assert_eq!(vector.gsi, new_vector.gsi);
            assert!(!new_vector.enabled.load(Ordering::Acquire));
        }

        // Both groups own the same GSIs in this test so dropping both will result in panic. Resolve
        // this by simply forgetting about the restored version.
        std::mem::forget(restored_group);
    }

    #[test]
    fn test_msi_vector_group_restore_rejects_out_of_range_gsi() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);

        // A snapshot with a GSI outside the managed MSI range must be rejected rather than panic
        // when the GSI is later freed on drop.
        let tampered_state = vec![arch::GSI_MSI_END + 1];
        MsixVectorGroup::restore(vm.clone(), &tampered_state).unwrap_err();
    }

    #[test]
    fn test_msi_vector_group_drop_frees_gsis() {
        let vm = setup_vm_with_memory(mib_to_bytes(128));
        enable_irqchip(&vm);
        let vm = Arc::new(vm);

        let gsis_before = vm.resource_allocator().allocate_gsi_msi(1).unwrap();
        for id in gsis_before.iter() {
            vm.resource_allocator()
                .gsi_msi_allocator
                .free_id(*id)
                .unwrap();
        }

        // Allocating, configuring and dropping a group must leave the allocator and the routing
        // table in the same state as before.
        {
            let group = KvmVm::create_msix_group(vm.clone(), 4).unwrap();
            let table_entry = MsixTableEntry {
                msg_addr_hi: 0x42,
                msg_addr_lo: 0x13,
                msg_data: 0x12,
                // Unmasked
                vector_ctl: 0x0,
            };
            let table_entries = vec![table_entry.clone(); 4];
            group
                .update_batched(&table_entries, PciSBDF::from(0xafa))
                .unwrap();
            assert_eq!(vm.common.interrupts.lock().unwrap().len(), 4);
        }

        assert!(vm.common.interrupts.lock().unwrap().is_empty());
        let gsis_after = vm.resource_allocator().allocate_gsi_msi(1).unwrap();
        assert_eq!(gsis_before, gsis_after);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_restore_state_resource_allocator() {
        use vm_allocator::AllocPolicy;

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        // Allocate a GSI and some memory.
        let (gsi, range) = {
            let mut resource_allocator = vm.resource_allocator();

            let gsi = resource_allocator.allocate_gsi_msi(1).unwrap()[0];
            let range = resource_allocator
                .mmio32_memory
                .allocate(1024, 1024, AllocPolicy::FirstMatch)
                .unwrap();
            (gsi, range.start())
        };

        let state = vm.save_state().unwrap();
        let serialized_data = bitcode::serialize(&state).unwrap();

        let restored_state: VmState = bitcode::deserialize(&serialized_data).unwrap();
        vm.restore_state(&restored_state, false).unwrap();

        let mut resource_allocator = vm.resource_allocator();

        // The MSI GSI allocator is reset on restore (its allocations are replayed by the devices),
        // so the previously allocated GSI is free again and is the first one handed out.
        let gsi_new = resource_allocator.allocate_gsi_msi(1).unwrap()[0];
        assert_eq!(gsi, gsi_new);

        // Memory allocations, on the other hand, are restored from the serialized state, so the
        // range allocated before the snapshot is still reserved.
        resource_allocator
            .mmio32_memory
            .allocate(1024, 1024, AllocPolicy::ExactMatch(range))
            .unwrap_err();
        let range_new = resource_allocator
            .mmio32_memory
            .allocate(1024, 1024, AllocPolicy::FirstMatch)
            .unwrap();
        assert_eq!(range + 1024, range_new.start());
    }
}
