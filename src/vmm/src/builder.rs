// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Enables pre-boot setup, instantiation and booting of a Firecracker VMM.

use std::fmt::Debug;
use std::io;
use std::os::unix::io::AsRawFd;
#[cfg(feature = "gdb")]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use event_manager::SubscriberOps;
use linux_loader::cmdline::Cmdline as LoaderKernelCmdline;
use userfaultfd::Uffd;
use utils::time::TimestampUs;
use vm_allocator::AllocPolicy;
use vm_memory::{GuestAddress, GuestMemoryBackend, GuestMemoryRegion};

#[cfg(target_arch = "aarch64")]
use crate::Vcpu;
use crate::arch::{ConfigurationError, configure_system_for_boot, load_kernel};
#[cfg(target_arch = "aarch64")]
use crate::construct_kvm_mpidrs;
use crate::cpu_config::templates::{GetCpuTemplate, GetCpuTemplateError, GuestConfigError};
#[cfg(target_arch = "x86_64")]
use crate::device_manager;
use crate::device_manager::{
    AttachDeviceError, DeviceManager, DeviceManagerCreateError, DeviceManagerPersistError,
    DeviceRestoreArgs,
};
use crate::devices::virtio::balloon::Balloon;
use crate::devices::virtio::block::BlockError;
use crate::devices::virtio::block::device::Block;
use crate::devices::virtio::device::VirtioDevice;
use crate::devices::virtio::mem::{VIRTIO_MEM_DEFAULT_SLOT_SIZE_MIB, VirtioMem};
use crate::devices::virtio::net::Net;
use crate::devices::virtio::pmem::device::Pmem;
use crate::devices::virtio::rng::Entropy;
use crate::devices::virtio::vsock::{Vsock, VsockUnixBackend};
#[cfg(feature = "gdb")]
use crate::gdb;
use crate::initrd::{InitrdConfig, InitrdError};
use crate::logger::debug;
#[cfg(target_arch = "aarch64")]
use crate::logger::warn;
use crate::mem_backend::Handshake;
use crate::persist::{MicrovmState, MicrovmStateError};
use crate::resources::{GuestMemoryAllocation, ResourcesError, VmResources};
use crate::seccomp::BpfThreadMap;
use crate::snapshot::Persist;
use crate::utils::{u32_mib_to_bytes, u64_to_usize};
use crate::vmm_config::boot_source::{
    DEFAULT_KERNEL_CMDLINE, append_root_device_cmdline, build_cmdline,
};
use crate::vmm_config::device_passthrough::DevicePassthroughConfig;
use crate::vmm_config::instance_info::{InstanceInfo, VmState};
use crate::vmm_config::machine_config::{MachineConfig, MachineConfigError};
use crate::vmm_config::memory_hotplug::MemoryHotplugConfig;
use crate::vmm_config::pci_mmio::PciMmio64Error;
use crate::vmm_config::snapshot::MemBackendType;
use crate::vstate::kvm::{Kvm, KvmError};
use crate::vstate::memory::GuestRegionMmap;
use crate::vstate::resources::ResourceAllocator;
use crate::vstate::vcpu::VcpuError;
use crate::vstate::vm::{KvmVm, MAX_SUPPORTED_KVM_VCPUS, Vm, VmError};
use crate::{EventManager, Vmm, VmmError};

/// Errors associated with starting the instance.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum StartMicrovmError {
    /// Incompatible device configuration: {0}
    IncompatibleDeviceConfiguration(#[from] ResourcesError),
    /// Unable to attach block device to Vmm: {0}
    AttachBlockDevice(io::Error),
    /// The number of vCPUs ({requested}) exceeds the maximum for a KVM microVM ({max}).
    TooManyVcpus {
        /// Requested vCPU count from the machine config.
        requested: u16,
        /// Maximum vCPUs supported by a KVM microVM.
        max: u16,
    },
    /// Could not attach device: {0}
    AttachDevice(#[from] AttachDeviceError),
    /// System configuration error: {0}
    ConfigureSystem(#[from] ConfigurationError),
    /// Failed to create device manager: {0}
    CreateDeviceManager(#[from] DeviceManagerCreateError),
    /// Failed to create guest config: {0}
    CreateGuestConfig(#[from] GuestConfigError),
    /// Cannot create network device: {0}
    CreateNetDevice(crate::devices::virtio::net::NetError),
    /// Cannot create pmem device: {0}
    CreatePmemDevice(#[from] crate::devices::virtio::pmem::device::PmemError),
    /// Error creating legacy device: {0}
    #[cfg(target_arch = "x86_64")]
    CreateLegacyDevice(device_manager::legacy::LegacyDeviceError),
    /// Enclave builder error: {0}
    Enclave(#[from] crate::nitro_enclave::enclave_builder::EnclaveBuilderError),
    /// Error enabling pvtime on vcpu: {0}
    #[cfg(target_arch = "aarch64")]
    EnablePVTime(crate::arch::VcpuArchError),
    /// Invalid Memory Configuration: {0}
    GuestMemory(crate::vstate::memory::MemoryError),
    /// Error with initrd initialization: {0}.
    Initrd(#[from] InitrdError),
    /// Internal error while starting microVM: {0}
    Internal(#[from] VmmError),
    /// Failed to get CPU template: {0}
    GetCpuTemplate(#[from] GetCpuTemplateError),
    /// Invalid kernel command line: {0}
    KernelCmdline(String),
    /// Kvm error: {0}
    Kvm(#[from] KvmError),
    /// Cannot load command line string: {0}
    LoadCommandline(linux_loader::loader::Error),
    /// Cannot hand guest memory to the memory backend: {0}
    MemBackend(crate::mem_backend::HandshakeError),
    /// Cannot start microvm without kernel configuration.
    MissingKernelConfig,
    /// Cannot start microvm without guest mem_size config.
    MissingMemSizeConfig,
    /// No seccomp filter for thread category: {0}
    MissingSeccompFilters(String),
    /// The net device configuration is missing the tap device.
    NetDeviceNotConfigured,
    /// Cannot open the block device backing file: {0}
    OpenBlockDevice(io::Error),
    /// Failed to spawn the block worker thread: {0}
    SpawnBlockWorker(BlockError),
    /// Cannot restore microvm state: {0}
    RestoreMicrovmState(MicrovmStateError),
    /// Cannot resume the vCPUs of the built microVM: {0}
    Resume(VmmError),
    /// Cannot set vm resources: {0}
    SetVmResources(MachineConfigError),
    /// Cannot create the entropy device: {0}
    CreateEntropyDevice(crate::devices::virtio::rng::EntropyError),
    /// Failed to allocate guest resource: {0}
    AllocateResources(#[from] vm_allocator::Error),
    /// Error starting GDB debug session: {0}
    #[cfg(feature = "gdb")]
    GdbServer(gdb::target::GdbTargetError),
    /// Error cloning Vcpu fds: {0}
    #[cfg(feature = "gdb")]
    VcpuFdCloneError(#[from] crate::vstate::vcpu::CopyKvmFdError),
    /// Error with the KvmVm object: {0}
    KvmVm(#[from] VmError),
}

/// It's convenient to automatically convert `linux_loader::cmdline::Error`s
/// to `StartMicrovmError`s.
impl std::convert::From<linux_loader::cmdline::Error> for StartMicrovmError {
    fn from(err: linux_loader::cmdline::Error) -> StartMicrovmError {
        StartMicrovmError::KernelCmdline(err.to_string())
    }
}

/// Validate the configured vCPU count against the KVM microVM limit and return
/// it as a `u8` for the KVM vCPU-creation path.
fn kvm_vcpu_count(machine_config: &MachineConfig) -> Result<u8, StartMicrovmError> {
    if machine_config.vcpu_count > MAX_SUPPORTED_KVM_VCPUS {
        return Err(StartMicrovmError::TooManyVcpus {
            requested: machine_config.vcpu_count,
            max: MAX_SUPPORTED_KVM_VCPUS,
        });
    }
    Ok(u8::try_from(machine_config.vcpu_count)
        .expect("vcpu_count validated <= MAX_SUPPORTED_KVM_VCPUS"))
}

fn host_guest_physical_address_bits(kvm: &Kvm) -> u32 {
    #[cfg(target_arch = "x86_64")]
    return kvm
        .supported_cpuid
        .as_slice()
        .iter()
        .find(|entry| entry.function == 0x8000_0008 && entry.index == 0)
        .map_or(0, |entry| entry.eax & 0xff);
    // kvm-ioctls uses the host IPA width, falling back to 40 bits.
    #[cfg(target_arch = "aarch64")]
    match kvm.fd.get_host_ipa_limit() {
        0 => 40,
        bits => u32::try_from(bits).unwrap_or(0),
    }
}

/// Builds and starts a microVM based on the current Firecracker VmResources configuration.
///
/// The built microVM and all the created vCPUs start off in the paused state.
/// To boot the microVM and run those vCPUs, `Vmm::resume_vm()` needs to be
/// called.
pub fn build_microvm_for_boot(
    instance_info: &InstanceInfo,
    vm_resources: &super::resources::VmResources,
    event_manager: &mut EventManager,
    seccomp_filters: &BpfThreadMap,
) -> Result<Arc<Mutex<Vmm>>, StartMicrovmError> {
    // Timestamp for measuring microVM boot duration.
    let request_ts = TimestampUs::default();
    vm_resources.validate()?;

    // Reject an out-of-range vCPU count before doing any work for the boot.
    let vcpu_count = kvm_vcpu_count(&vm_resources.machine_config)?;

    let boot_config = vm_resources
        .boot_source
        .builder
        .as_ref()
        .ok_or(StartMicrovmError::MissingKernelConfig)?;

    let cpu_template = vm_resources
        .machine_config
        .cpu_template
        .get_cpu_template()?;
    let kvm = Kvm::new(cpu_template.kvm_capabilities.clone())?;
    if let Some(config) = vm_resources.machine_config.pci_mmio64 {
        if !vm_resources.pci_enabled {
            return Err(StartMicrovmError::SetVmResources(
                MachineConfigError::PciMmio64RequiresPci,
            ));
        }
        config
            .validate_memory_layout(
                host_guest_physical_address_bits(&kvm),
                vm_resources.machine_config.mem_size_mib,
            )
            .map_err(MachineConfigError::from)
            .map_err(StartMicrovmError::SetVmResources)?;
    }

    // Clone the command-line so that a failed boot doesn't pollute the original.
    // If the user didn't provide boot_args, use the KVM-specific default.
    #[allow(unused_mut)]
    let mut boot_cmdline = match boot_config.cmdline.clone() {
        Some(cmdline) => cmdline,
        None => build_cmdline(DEFAULT_KERNEL_CMDLINE)?,
    };

    // Set up KVM VM and register memory regions.
    // Build custom CPU config if a custom template is provided.
    let mut vm = KvmVm::new(kvm)?;
    if let Some(config) = vm_resources.machine_config.pci_mmio64 {
        *vm.resource_allocator() =
            ResourceAllocator::with_mmio64_range(config.base(), config.size())?;
    }

    // Reserve virtio-mem before mapping DRAM so shared memory follows guest address order.
    let hotplug = vm_resources
        .memory_hotplug
        .as_ref()
        .map(|config| {
            let addr = allocate_virtio_mem_address(&vm, config.total_size_mib)?;
            Ok::<_, StartMicrovmError>((
                addr,
                u64_to_usize(u32_mib_to_bytes(config.total_size_mib)),
            ))
        })
        .transpose()?;
    let GuestMemoryAllocation {
        dram,
        hotplug: hotplug_region,
        backing: memfd_backing,
    } = vm_resources
        .allocate_guest_memory(hotplug)
        .map_err(StartMicrovmError::GuestMemory)?;
    vm.register_dram_memory_regions(dram)?;

    // Register hotpluggable memory before consumers clone GuestMemoryMmap.
    if let (Some(memory_hotplug), Some(hotplug_region)) =
        (&vm_resources.memory_hotplug, hotplug_region)
    {
        vm.register_hotpluggable_memory_region(
            hotplug_region,
            u64_to_usize(u32_mib_to_bytes(memory_hotplug.slot_size_mib)),
        )?;
    }
    let virtio_mem_addr = hotplug.map(|(addr, _)| addr);

    let kvm_vm = Arc::new(vm);
    let vm = Vm::Kvm(kvm_vm.clone());

    let pmem_devices = vm_resources
        .pmem
        .configs
        .iter()
        .map(|config| Pmem::new(kvm_vm.clone(), config.clone()))
        .collect::<Result<Vec<_>, _>>()?;

    // All memslots are registered by now, see `create_vcpus`.
    let mut vcpus = kvm_vm.create_vcpus(vcpu_count)?;

    let mut device_manager = DeviceManager::new(
        event_manager,
        kvm_vm.vcpus_exit_evt(),
        &kvm_vm,
        vm_resources.serial_out_path.as_ref(),
        vm_resources.serial_rate_limiter(),
        vm_resources.pci_enabled,
        vm_resources.machine_config.pcie_hotplug_ports,
        seccomp_filters.get("blk_worker").cloned(),
    )?;

    let guest_memory = kvm_vm.guest_memory();
    let entry_point = load_kernel(&boot_config.kernel_file, guest_memory)?;
    let initrd = InitrdConfig::from_config(boot_config, guest_memory)?;

    if !vm_resources.pci_enabled {
        boot_cmdline.insert("pci", "off")?;
    }

    // The boot timer device needs to be the first device attached in order
    // to maintain the same MMIO address referenced in the documentation
    // and tests.
    if vm_resources.boot_timer {
        device_manager.attach_boot_timer_device(&kvm_vm, request_ts)?;
    }

    if let Some(balloon) = vm_resources.balloon.get() {
        attach_balloon_device(
            &mut device_manager,
            &vm,
            &mut boot_cmdline,
            balloon,
            event_manager,
        )?;
    }

    attach_block_devices(
        &mut device_manager,
        &vm,
        &mut boot_cmdline,
        vm_resources.block.devices.iter(),
        event_manager,
    )?;
    attach_net_devices(
        &mut device_manager,
        &vm,
        &mut boot_cmdline,
        vm_resources.net_builder.iter(),
        event_manager,
    )?;
    attach_pmem_devices(
        &mut device_manager,
        &vm,
        &mut boot_cmdline,
        pmem_devices,
        event_manager,
    )?;

    if let Some(unix_vsock) = vm_resources.vsock.get() {
        attach_unixsock_vsock_device(
            &mut device_manager,
            &vm,
            &mut boot_cmdline,
            unix_vsock,
            event_manager,
        )?;
    }

    if let Some(entropy) = vm_resources.entropy.get() {
        attach_entropy_device(
            &mut device_manager,
            &vm,
            &mut boot_cmdline,
            entropy,
            event_manager,
        )?;
    }

    // Attach virtio-mem device if configured
    if let Some(memory_hotplug) = &vm_resources.memory_hotplug {
        attach_virtio_mem_device(
            &mut device_manager,
            &vm,
            &mut boot_cmdline,
            memory_hotplug,
            event_manager,
            virtio_mem_addr.expect("address should be allocated"),
        )?;
    }

    attach_vfio_devices(
        &mut device_manager,
        &vm,
        &vm_resources.device_passthrough.configs,
    )?;

    #[cfg(target_arch = "aarch64")]
    device_manager.attach_legacy_devices_aarch64(
        &kvm_vm,
        event_manager,
        &mut boot_cmdline,
        vm_resources.serial_out_path.as_ref(),
        vm_resources.serial_rate_limiter(),
    )?;

    device_manager.attach_root_ports(&kvm_vm)?;

    device_manager.attach_vmgenid_device(&kvm_vm)?;
    device_manager.attach_vmclock_device(&kvm_vm)?;

    #[cfg(target_arch = "aarch64")]
    if vcpus[0].kvm_vcpu.supports_pvtime() {
        setup_pvtime(&mut kvm_vm.resource_allocator(), &mut vcpus)?;
    } else {
        warn!("Vcpus do not support pvtime, steal time will not be reported to guest");
    }

    configure_system_for_boot(
        kvm_vm.kvm(),
        &kvm_vm,
        &mut device_manager,
        vcpus.as_mut(),
        vcpu_count,
        &vm_resources.machine_config,
        &cpu_template,
        entry_point,
        &initrd,
        boot_cmdline,
    )?;

    let vmm = Vmm {
        instance_info: instance_info.clone(),
        machine_config: vm_resources.machine_config.clone(),
        boot_source_config: vm_resources.boot_source.config.clone(),
        shutdown_exit_code: None,
        vm,
        device_manager,
        can_create_diff_snapshots: true,
    };
    let vmm = Arc::new(Mutex::new(vmm));

    #[cfg(feature = "gdb")]
    let (gdb_tx, gdb_rx) = mpsc::channel();

    #[cfg(feature = "gdb")]
    vcpus
        .iter_mut()
        .for_each(|vcpu| vcpu.attach_debug_info(gdb_tx.clone()));

    // Move vcpus to their own threads and start their state machine in the 'Paused' state.
    kvm_vm
        .start_vcpus(
            vcpus,
            seccomp_filters
                .get("vcpu")
                .ok_or_else(|| StartMicrovmError::MissingSeccompFilters("vcpu".to_string()))?
                .clone(),
        )
        .map_err(VmmError::VcpuStart)?;
    vmm.lock().unwrap().instance_info.state = VmState::Paused;

    #[cfg(feature = "gdb")]
    if let Some(gdb_socket_path) = &vm_resources.machine_config.gdb_socket_path {
        gdb::gdb_thread(vmm.clone(), gdb_rx, entry_point.entry_addr, gdb_socket_path)
            .map_err(StartMicrovmError::GdbServer)?;
    } else {
        debug!("No GDB socket provided not starting gdb server.");
    }

    // Hand guest memory to the memory backend, if one is configured, with the memfd as the only
    // fd: there is nothing to populate on a boot. This is the last step of the build that can
    // fail: a boot failing after the handshake would leave the backend with the memfd of a
    // microVM that never runs, and a retried `InstanceStart` would send it a second one. Only
    // resuming the vCPUs follows, and the API does not allow a retry when that fails.
    if let Some(mem_backend) = &vm_resources.machine_config.mem_backend {
        assert_eq!(
            mem_backend.backend_type,
            MemBackendType::SharedMemfd,
            "only SharedMemfd is accepted as the memory backend of a boot"
        );
        let backing = memfd_backing
            .as_ref()
            .expect("memory is memfd-backed when a memory backend is configured");
        Handshake::new(
            kvm_vm.guest_memory().iter().map(|region| &region.inner),
            vm_resources.machine_config.huge_pages,
        )
        .send(&mem_backend.backend_path, &[backing.file.as_raw_fd()])
        .map_err(StartMicrovmError::MemBackend)?;
    }

    event_manager.add_subscriber(vmm.clone());

    Ok(vmm)
}

/// Builds and boots a microVM based on the current Firecracker VmResources configuration.
///
/// This is the default build recipe, one could build other microVM flavors by using the
/// independent functions in this module instead of calling this recipe.
///
/// An `Arc` reference of the built `Vmm` is also plugged in the `EventManager`, while another
/// is returned.
pub fn build_and_boot_microvm(
    instance_info: &InstanceInfo,
    vm_resources: &super::resources::VmResources,
    event_manager: &mut EventManager,
    seccomp_filters: &BpfThreadMap,
) -> Result<Arc<Mutex<Vmm>>, StartMicrovmError> {
    debug!("event_start: build microvm for boot");
    let vmm = build_microvm_for_boot(instance_info, vm_resources, event_manager, seccomp_filters)?;
    debug!("event_end: build microvm for boot");
    // The vcpus start off in the `Paused` state, let them run.
    debug!("event_start: boot microvm");
    vmm.lock()
        .unwrap()
        .resume_vm()
        .map_err(StartMicrovmError::Resume)?;
    debug!("event_end: boot microvm");
    Ok(vmm)
}

/// Error type for [`build_microvm_from_snapshot`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum BuildMicrovmFromSnapshotError {
    /// Incompatible device configuration: {0}
    IncompatibleDeviceConfiguration(#[from] ResourcesError),
    /// Failed to create microVM and vCPUs: {0}
    CreateMicrovmAndVcpus(#[from] StartMicrovmError),
    /// Could not access KVM: {0}
    KvmAccess(#[from] vmm_sys_util::errno::Error),
    /// Error configuring the TSC, frequency not present in the given snapshot.
    TscFrequencyNotPresent,
    #[cfg(target_arch = "x86_64")]
    /// Could not get TSC to check if TSC scaling was required with the snapshot: {0}
    GetTsc(#[from] crate::arch::GetTscError),
    #[cfg(target_arch = "x86_64")]
    /// Could not set TSC scaling within the snapshot: {0}
    SetTsc(#[from] crate::arch::SetTscError),
    /// Failed to restore microVM state: {0}
    RestoreState(#[from] crate::vstate::vm::KvmVmError),
    /// Failed to update microVM configuration: {0}
    VmUpdateConfig(#[from] MachineConfigError),
    /// Failed to restore MMIO device: {0}
    RestoreMmioDevice(#[from] MicrovmStateError),
    /// Failed to start vCPUs as no vCPU seccomp filter found.
    MissingVcpuSeccompFilters,
    /// Failed to start vCPUs: {0}
    StartVcpus(#[from] crate::StartVcpusError),
    /// Failed to restore vCPUs: {0}
    RestoreVcpus(#[from] VcpuError),
    /// Failed to restore devices: {0}
    RestoreDevices(#[from] DeviceManagerPersistError),
    /// clock_realtime is not supported on aarch64.
    UnsupportedClockRealtime,
}

/// Align restored TSC offsets before starting any vCPU threads.
#[cfg(target_arch = "x86_64")]
fn synchronize_tsc_offsets(vcpus: &[crate::Vcpu]) {
    let reference = vcpus
        .first()
        .expect("TSC synchronization requires at least one vCPU");
    // KVM_VCPU_TSC_OFFSET is supported since Linux 5.16 (commit 828ca89628bf).
    // Probe the attribute to keep restore best-effort on older hosts.
    if !reference.kvm_vcpu.supports_tsc_offset_attr() {
        crate::logger::debug!("KVM does not support TSC offset synchronization");
        return;
    }
    let offset = match reference.kvm_vcpu.get_tsc_offset() {
        Ok(offset) => offset,
        Err(err) => {
            crate::logger::warn!("Failed to read vCPU 0 TSC offset: {err}");
            return;
        }
    };

    let mut synchronized = true;
    for vcpu in vcpus {
        if let Err(err) = vcpu.kvm_vcpu.set_tsc_offset(offset) {
            crate::logger::warn!(
                "Failed to synchronize vCPU {} TSC offset: {err}",
                vcpu.kvm_vcpu.index
            );
            synchronized = false;
        }
    }
    if synchronized {
        crate::logger::debug!("Synchronized all vCPU TSC offsets to {offset}");
    }
}

/// Restore the TSCs before arming any LAPIC timer. Offset synchronization is best effort,
/// but the deadline must also be restored on hosts without the offset attribute.
#[cfg(target_arch = "x86_64")]
fn restore_tscs(
    vcpus: &[crate::Vcpu],
    states: &[crate::vstate::vcpu::VcpuState],
    defer_clocks: bool,
) -> Result<(), VcpuError> {
    synchronize_tsc_offsets(vcpus);
    if !defer_clocks {
        for (vcpu, state) in vcpus.iter().zip(states) {
            vcpu.kvm_vcpu
                .restore_tsc_deadline(state.tsc_state().and_then(|tsc| tsc.deadline))
                .map_err(VcpuError::VcpuResponse)?;
        }
    }
    Ok(())
}

/// Builds and starts a microVM based on the provided MicrovmState.
///
/// An `Arc` reference of the built `Vmm` is also plugged in the `EventManager`, while another
/// is returned.
///
/// A paused, non-realtime load keeps the saved guest clocks for the first resume.
#[allow(clippy::too_many_arguments)]
pub fn build_microvm_from_snapshot(
    instance_info: &InstanceInfo,
    event_manager: &mut EventManager,
    microvm_state: MicrovmState,
    guest_memory: Vec<GuestRegionMmap>,
    uffd: Option<Uffd>,
    seccomp_filters: &BpfThreadMap,
    vm_resources: &mut VmResources,
    clock_realtime: bool,
    resume_vm: bool,
) -> Result<Arc<Mutex<Vmm>>, BuildMicrovmFromSnapshotError> {
    // Build Vmm.
    debug!("event_start: build microvm from snapshot");
    vm_resources.validate()?;

    // Reject an out-of-range vCPU count before doing any work for the restore.
    let vcpu_count = kvm_vcpu_count(&vm_resources.machine_config)?;

    let kvm = Kvm::new(microvm_state.kvm_state.kvm_cap_modifiers.clone())
        .map_err(StartMicrovmError::Kvm)?;
    if let Some(config) = vm_resources.machine_config.pci_mmio64 {
        let bits = host_guest_physical_address_bits(&kvm);
        config
            .validate_address_width(bits)
            .map_err(MachineConfigError::from)?;
        // Snapshots carry their own RAM layout, including snapshots made before the pool
        // was skipped at boot.
        if guest_memory
            .iter()
            .any(|region| region.last_addr().0 >= 1u64 << bits)
        {
            return Err(MachineConfigError::from(PciMmio64Error::AddressWidth).into());
        }
    }
    // Set up KVM VM and register memory regions.
    // Build custom CPU config if a custom template is provided.
    let mut vm = KvmVm::new(kvm).map_err(StartMicrovmError::KvmVm)?;

    vm.restore_memory_regions(guest_memory, &microvm_state.vm_state.memory)
        .map_err(StartMicrovmError::KvmVm)?;
    vm.set_uffd(uffd);

    let kvm_vm = Arc::new(vm);
    let pmem_devices = microvm_state
        .device_states
        .restore_pmem_devices(&kvm_vm, kvm_vm.guest_memory())?;

    // All memslots are registered by now, see `create_vcpus`.
    let mut vcpus = kvm_vm
        .create_vcpus(vcpu_count)
        .map_err(StartMicrovmError::KvmVm)?;

    #[cfg(target_arch = "x86_64")]
    {
        // Scale TSC to match, extract the TSC freq from the state if specified
        if let Some(state_tsc) = microvm_state.vcpu_states[0].tsc_khz {
            // Scale the TSC frequency for all VCPUs. If a TSC frequency is not specified in the
            // snapshot, by default it uses the host frequency.
            if vcpus[0].kvm_vcpu.is_tsc_scaling_required(state_tsc)? {
                for vcpu in &vcpus {
                    vcpu.kvm_vcpu.set_tsc_khz(state_tsc)?;
                }
            }
        }
    }

    // Restore vcpus kvm state.
    for (vcpu, state) in vcpus.iter_mut().zip(microvm_state.vcpu_states.iter()) {
        vcpu.kvm_vcpu
            .restore_state(state)
            .map_err(VcpuError::VcpuResponse)
            .map_err(BuildMicrovmFromSnapshotError::RestoreVcpus)?;
    }

    // A paused, non-realtime load arms its timers when it restores the clocks on first resume.
    let defer_clocks = !resume_vm && !clock_realtime;
    #[cfg(target_arch = "x86_64")]
    restore_tscs(&vcpus, &microvm_state.vcpu_states, defer_clocks)?;

    #[cfg(target_arch = "aarch64")]
    {
        if clock_realtime {
            return Err(BuildMicrovmFromSnapshotError::UnsupportedClockRealtime);
        }
        let mpidrs = construct_kvm_mpidrs(&microvm_state.vcpu_states);
        // Restore kvm vm state.
        kvm_vm.restore_state(&mpidrs, &microvm_state.vm_state)?;
    }

    // Restore kvm vm state.
    #[cfg(target_arch = "x86_64")]
    kvm_vm.restore_state(&microvm_state.vm_state, clock_realtime)?;

    // KVM runs the guest clocks from the moment they are restored. Unless the microVM is resumed
    // right away, or is asked to catch up with real time, restore them again on resume.
    if defer_clocks {
        kvm_vm.defer_clock_restore(&microvm_state.vm_state, &microvm_state.vcpu_states);
    }

    // Restore the boot source config paths.
    vm_resources.boot_source.config = microvm_state.vm_info.boot_source;

    let vm = Vm::Kvm(kvm_vm.clone());

    // Restore devices states.
    // Restoring VMGenID injects an interrupt in the guest to notify it about the new generation
    // ID. As a result, we need to restore DeviceManager after restoring the KVM state, otherwise
    // the injected interrupt will be overwritten.
    let device_ctor_args = DeviceRestoreArgs {
        mem: kvm_vm.guest_memory(),
        vm: &kvm_vm,
        event_manager,
        vm_resources,
        instance_id: &instance_info.id,
        vcpus_exit_evt: kvm_vm.vcpus_exit_evt(),
        blk_worker_filter: seccomp_filters.get("blk_worker").cloned(),
        pmem_devices,
    };
    #[allow(unused_mut)]
    let mut device_manager =
        DeviceManager::restore(device_ctor_args, &microvm_state.device_states)?;

    let vmm = Vmm {
        instance_info: instance_info.clone(),
        machine_config: vm_resources.machine_config.clone(),
        boot_source_config: vm_resources.boot_source.config.clone(),
        shutdown_exit_code: None,
        vm,
        device_manager,
        can_create_diff_snapshots: true,
    };

    // Move vcpus to their own threads and start their state machine in the 'Paused' state.
    kvm_vm.start_vcpus(
        vcpus,
        seccomp_filters
            .get("vcpu")
            .ok_or(BuildMicrovmFromSnapshotError::MissingVcpuSeccompFilters)?
            .clone(),
    )?;

    let vmm = Arc::new(Mutex::new(vmm));
    vmm.lock().unwrap().instance_info.state = VmState::Paused;
    event_manager.add_subscriber(vmm.clone());

    debug!("event_end: build microvm from snapshot");

    Ok(vmm)
}

/// 64 bytes due to alignment requirement in 3.1 of https://www.kernel.org/doc/html/v5.8/virt/kvm/devices/vcpu.html#attribute-kvm-arm-vcpu-pvtime-ipa
#[cfg(target_arch = "aarch64")]
const STEALTIME_STRUCT_MEM_SIZE: u64 = 64;

/// Helper method to allocate steal time region
#[cfg(target_arch = "aarch64")]
fn allocate_pvtime_region(
    resource_allocator: &mut ResourceAllocator,
    vcpu_count: usize,
    policy: vm_allocator::AllocPolicy,
) -> Result<GuestAddress, StartMicrovmError> {
    let size = STEALTIME_STRUCT_MEM_SIZE * vcpu_count as u64;
    let addr = resource_allocator
        .system_memory
        .allocate(size, STEALTIME_STRUCT_MEM_SIZE, policy)
        .map_err(StartMicrovmError::AllocateResources)?
        .start();
    Ok(GuestAddress(addr))
}

/// Sets up pvtime for all vcpus
#[cfg(target_arch = "aarch64")]
fn setup_pvtime(
    resource_allocator: &mut ResourceAllocator,
    vcpus: &mut [Vcpu],
) -> Result<(), StartMicrovmError> {
    // Alloc sys mem for steal time region
    let pvtime_mem: GuestAddress = allocate_pvtime_region(
        resource_allocator,
        vcpus.len(),
        vm_allocator::AllocPolicy::LastMatch,
    )?;

    // Register all vcpus with pvtime device
    for (i, vcpu) in vcpus.iter_mut().enumerate() {
        vcpu.kvm_vcpu
            .enable_pvtime(GuestAddress(
                pvtime_mem.0 + i as u64 * STEALTIME_STRUCT_MEM_SIZE,
            ))
            .map_err(StartMicrovmError::EnablePVTime)?;
    }

    Ok(())
}

fn attach_entropy_device(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    entropy_device: &Arc<Mutex<Entropy>>,
    event_manager: &mut EventManager,
) -> Result<(), AttachDeviceError> {
    let id = entropy_device
        .lock()
        .expect("Poisoned lock")
        .id()
        .to_string();

    device_manager.attach_boot_virtio_device(
        vm,
        id,
        entropy_device.clone(),
        cmdline,
        event_manager,
        false,
    )
}

fn allocate_virtio_mem_address(
    vm: &KvmVm,
    total_size_mib: u32,
) -> Result<GuestAddress, StartMicrovmError> {
    let addr = vm
        .resource_allocator()
        .past_mmio64_memory
        .allocate(
            u32_mib_to_bytes(total_size_mib),
            u32_mib_to_bytes(VIRTIO_MEM_DEFAULT_SLOT_SIZE_MIB),
            AllocPolicy::FirstMatch,
        )?
        .start();
    Ok(GuestAddress(addr))
}

fn attach_vfio_devices(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    configs: &[DevicePassthroughConfig],
) -> Result<(), StartMicrovmError> {
    let kvm_vm = vm.as_kvm().ok_or(AttachDeviceError::NotSupported)?;
    for config in configs.iter() {
        device_manager.attach_vfio_device(kvm_vm, config.clone())?;
    }
    Ok(())
}

fn attach_virtio_mem_device(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    config: &MemoryHotplugConfig,
    event_manager: &mut EventManager,
    addr: GuestAddress,
) -> Result<(), StartMicrovmError> {
    let kvm_vm = vm
        .as_kvm()
        .cloned()
        .ok_or(AttachDeviceError::NotSupported)?;
    let virtio_mem = Arc::new(Mutex::new(
        VirtioMem::new(
            kvm_vm,
            addr,
            config.total_size_mib,
            config.block_size_mib,
            config.slot_size_mib,
        )
        .map_err(|e| StartMicrovmError::Internal(VmmError::VirtioMem(e)))?,
    ));

    let id = virtio_mem.lock().expect("Poisoned lock").id().to_string();
    device_manager.attach_boot_virtio_device(
        vm,
        id,
        virtio_mem.clone(),
        cmdline,
        event_manager,
        false,
    )?;
    Ok(())
}

fn attach_block_devices<'a, I: Iterator<Item = &'a Arc<Mutex<Block>>> + Debug>(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    blocks: I,
    event_manager: &mut EventManager,
) -> Result<(), StartMicrovmError> {
    for block in blocks {
        let (id, is_vhost_user) = {
            let locked = block.lock().expect("Poisoned lock");
            if locked.root_device() {
                append_root_device_cmdline(
                    cmdline,
                    locked.partuuid().as_deref(),
                    locked.read_only(),
                )?;
            }
            (locked.id().to_string(), locked.is_vhost_user())
        };

        block
            .lock()
            .expect("Poisoned lock")
            .spawn_worker(device_manager.blk_worker_filter.clone())
            .map_err(StartMicrovmError::SpawnBlockWorker)?;

        // The device mutex mustn't be locked here otherwise it will deadlock.
        device_manager.attach_boot_virtio_device(
            vm,
            id,
            block.clone(),
            cmdline,
            event_manager,
            is_vhost_user,
        )?;
    }
    Ok(())
}

fn attach_net_devices<'a, I: Iterator<Item = &'a Arc<Mutex<Net>>> + Debug>(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    net_devices: I,
    event_manager: &mut EventManager,
) -> Result<(), StartMicrovmError> {
    for net_device in net_devices {
        let id = net_device.lock().expect("Poisoned lock").id().to_string();
        // The device mutex mustn't be locked here otherwise it will deadlock.
        device_manager.attach_boot_virtio_device(
            vm,
            id,
            net_device.clone(),
            cmdline,
            event_manager,
            false,
        )?;
    }
    Ok(())
}

fn attach_pmem_devices(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    devices: Vec<Pmem>,
    event_manager: &mut EventManager,
) -> Result<(), StartMicrovmError> {
    for (i, pmem) in devices.into_iter().enumerate() {
        if pmem.config.root_device {
            cmdline.insert_str(format!("root=/dev/pmem{i}"))?;
            match pmem.config.read_only {
                true => cmdline.insert_str("ro")?,
                false => cmdline.insert_str("rw")?,
            }
        }
        let id = pmem.config.id.clone();
        let device = Arc::new(Mutex::new(pmem));

        device_manager.attach_boot_virtio_device(vm, id, device, cmdline, event_manager, false)?;
    }
    Ok(())
}

fn attach_unixsock_vsock_device(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    unix_vsock: &Arc<Mutex<Vsock<VsockUnixBackend>>>,
    event_manager: &mut EventManager,
) -> Result<(), AttachDeviceError> {
    let id = String::from(unix_vsock.lock().expect("Poisoned lock").id());
    // The device mutex mustn't be locked here otherwise it will deadlock.
    device_manager.attach_boot_virtio_device(
        vm,
        id,
        unix_vsock.clone(),
        cmdline,
        event_manager,
        false,
    )
}

fn attach_balloon_device(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    balloon: &Arc<Mutex<Balloon>>,
    event_manager: &mut EventManager,
) -> Result<(), AttachDeviceError> {
    let _kvm_vm = vm.as_kvm().ok_or(AttachDeviceError::NotSupported)?;
    let id = String::from(balloon.lock().expect("Poisoned lock").id());
    // The device mutex mustn't be locked here otherwise it will deadlock.
    device_manager.attach_boot_virtio_device(vm, id, balloon.clone(), cmdline, event_manager, false)
}

#[cfg(test)]
pub(crate) mod tests {

    use linux_loader::cmdline::Cmdline;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::device_manager::tests::{default_device_manager, default_device_manager_with_pci};
    use crate::devices::virtio::block::CacheType;
    use crate::devices::virtio::device::VirtioDeviceType;
    use crate::devices::virtio::rng::device::ENTROPY_DEV_ID;
    use crate::devices::virtio::vsock::VSOCK_DEV_ID;
    use crate::mmds::data_store::{Mmds, MmdsVersion};
    use crate::mmds::ns::MmdsNetworkStack;
    use crate::utils::mib_to_bytes;
    use crate::vmm_config::balloon::{BALLOON_DEV_ID, BalloonBuilder, BalloonDeviceConfig};
    use crate::vmm_config::boot_source::BootSourceConfig;
    use crate::vmm_config::drive::{BlockBuilder, BlockDeviceConfig};
    use crate::vmm_config::entropy::{EntropyDeviceBuilder, EntropyDeviceConfig};
    use crate::vmm_config::machine_config::MachineConfig;
    use crate::vmm_config::net::{NetBuilder, NetworkInterfaceConfig};
    use crate::vmm_config::pmem::{PmemBuilder, PmemConfig};
    use crate::vmm_config::vsock::tests::default_config;
    use crate::vmm_config::vsock::{VsockBuilder, VsockDeviceConfig};
    use crate::vstate::vm::Vm;
    use crate::vstate::vm::tests::setup_vm_with_memory;

    #[test]
    fn test_kvm_vcpu_count() {
        let with_vcpus = |vcpu_count| MachineConfig {
            vcpu_count,
            ..Default::default()
        };

        // At and below the KVM limit is accepted and narrows to u8.
        assert_eq!(kvm_vcpu_count(&with_vcpus(1)).unwrap(), 1);
        assert_eq!(
            u16::from(kvm_vcpu_count(&with_vcpus(MAX_SUPPORTED_KVM_VCPUS)).unwrap()),
            MAX_SUPPORTED_KVM_VCPUS
        );

        // Above the KVM limit is rejected (even though the API accepts it).
        let over = MAX_SUPPORTED_KVM_VCPUS + 1;
        assert!(matches!(
            kvm_vcpu_count(&with_vcpus(over)),
            Err(StartMicrovmError::TooManyVcpus { requested, max })
                if requested == over && max == MAX_SUPPORTED_KVM_VCPUS
        ));
    }

    #[derive(Debug)]
    pub(crate) struct CustomBlockConfig {
        drive_id: String,
        is_root_device: bool,
        partuuid: Option<String>,
        is_read_only: bool,
        cache_type: CacheType,
    }

    impl CustomBlockConfig {
        pub(crate) fn new(
            drive_id: String,
            is_root_device: bool,
            partuuid: Option<String>,
            is_read_only: bool,
            cache_type: CacheType,
        ) -> Self {
            CustomBlockConfig {
                drive_id,
                is_root_device,
                partuuid,
                is_read_only,
                cache_type,
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_synchronize_tsc_offsets() {
        for offsets in [
            &[-5_000_000_000_i64][..],
            &[-5_000_000_000, 5_000_000_000][..],
            &[5_000_000_000, 5_000_000_000][..],
        ] {
            let count = u8::try_from(offsets.len()).unwrap();
            let source_vm = setup_vm_with_memory(0x1000);
            let source_vcpus = source_vm.create_vcpus(count).unwrap();
            if !source_vcpus[0].kvm_vcpu.supports_tsc_offset_attr() {
                eprintln!("Skipping TSC offset synchronization: KVM attribute unavailable");
                return;
            }
            let vm_state = source_vm.save_state().unwrap();
            let states: Vec<_> = source_vcpus
                .iter()
                .map(|vcpu| vcpu.kvm_vcpu.save_state().unwrap())
                .collect();

            let vm = setup_vm_with_memory(0x1000);
            let mut vcpus = vm.create_vcpus(count).unwrap();
            for ((vcpu, state), &offset) in vcpus.iter_mut().zip(&states).zip(offsets) {
                vcpu.kvm_vcpu.restore_state(state).unwrap();
                // Establish exact offsets without depending on KVM's MSR-write heuristics.
                vcpu.kvm_vcpu.set_tsc_offset(offset).unwrap();
                assert_eq!(vcpu.kvm_vcpu.get_tsc_offset().unwrap(), offset);
            }

            synchronize_tsc_offsets(&vcpus);
            for vcpu in &vcpus {
                assert_eq!(vcpu.kvm_vcpu.get_tsc_offset().unwrap(), offsets[0]);
            }

            // The subsequent VM clock restore must preserve the synchronized offsets.
            vm.restore_state(&vm_state, false).unwrap();
            for vcpu in &vcpus {
                assert_eq!(vcpu.kvm_vcpu.get_tsc_offset().unwrap(), offsets[0]);
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_timer_delivery_after_restoring_skewed_tscs() {
        use kvm_bindings::KVM_MP_STATE_RUNNABLE;
        use kvm_ioctls::VcpuExit;
        use vm_memory::Bytes;
        use zerocopy::IntoBytes;

        use crate::arch::x86_64::generated::msr_index::{MSR_IA32_TSC, MSR_IA32_TSC_DEADLINE};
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

        // Restores two vCPUs whose saved TSCs are `tscs` seconds, both with a TSC deadline at
        // 119 seconds, and returns whether each one has its timer interrupt pending once the
        // TSCs are synchronized and the deadlines armed.
        let timers_pending = |tscs: [u64; 2]| -> Option<Vec<bool>> {
            let vm = setup_vm_with_memory(0x1000);
            let cpuid = Cpuid::try_from(vm.kvm().supported_cpuid.clone()).unwrap();
            let mut vcpus = vm.create_vcpus(2).unwrap();
            if !vcpus[0].kvm_vcpu.supports_tsc_offset_attr() {
                return None;
            }

            let mut states = Vec::new();
            let tsc_hz = u64::from(vcpus[0].kvm_vcpu.get_tsc_khz().unwrap()) * 1000;
            // Simulate a delay between vCPU restores (e.g., waiting for a page from a UFFD
            // handler) during which the TSC of the first vCPU kept advancing.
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
            }

            // Every vCPU takes the TSC offset of the first one before any timer is armed.
            restore_tscs(&vcpus, &states, false).unwrap();

            // OUT to an unused port (0xff here) makes KVM_RUN return to the test with
            // KVM_EXIT_IO.
            let guest_code = [0xe6, 0xff]; // out 0xff, al
            vm.guest_memory()
                .write_slice(&guest_code, GuestAddress(0))
                .unwrap();

            // Maskable interrupts are disabled (IF=0), so a timer interrupt stays pending in
            // the IRR.
            let pending = vcpus
                .iter_mut()
                .map(|vcpu| {
                    let fd = &mut vcpu.kvm_vcpu.fd;
                    loop {
                        match fd.run() {
                            Ok(VcpuExit::IoOut(0xff, _)) => break,
                            Err(e) if e.errno() == libc::EINTR => continue,
                            other => panic!("expected guest OUT to port 0xff, got {other:?}"),
                        }
                    }
                    let lapic = fd.get_lapic().unwrap();
                    let irr_word = &lapic.regs[TIMER_IRR_OFFSET..TIMER_IRR_OFFSET + 4];
                    byte_order::read_le_u32(irr_word.as_bytes()) & TIMER_IRR_MASK != 0
                })
                .collect();
            Some(pending)
        };

        // The second vCPU moves forward past its deadline: both timers are overdue.
        let Some(pending) = timers_pending([120, 60]) else {
            eprintln!("Skipping: KVM TSC offset attribute unavailable");
            return;
        };
        assert_eq!(pending, [true, true], "an overdue timer was lost");

        // The second vCPU moves back before its deadline: both timers are due in about 59
        // seconds. A deadline armed before the TSC moved back, and not armed again, would post
        // its interrupt right away.
        let pending = timers_pending([60, 120]).unwrap();
        assert_eq!(pending, [false, false], "a timer fired early");
    }

    fn cmdline_contains(cmdline: &Cmdline, slug: &str) -> bool {
        // The following unwraps can never fail; the only way any of these methods
        // would return an `Err` is if one of the following conditions is met:
        //    1. The command line is empty: We just added things to it, and if insertion of an
        //       argument goes wrong, then `Cmdline::insert` would have already returned `Err`.
        //    2. There's a spurious null character somewhere in the command line: The
        //       `Cmdline::insert` methods verify that this is not the case.
        //    3. The `CString` is not valid UTF8: It just got created from a `String`, which was
        //       valid UTF8.

        cmdline
            .as_cstring()
            .unwrap()
            .into_string()
            .unwrap()
            .contains(slug)
    }

    pub(crate) fn default_kernel_cmdline() -> Cmdline {
        build_cmdline(DEFAULT_KERNEL_CMDLINE).unwrap()
    }

    pub(crate) fn default_vmm() -> Vmm {
        let vm = setup_vm_with_memory(mib_to_bytes(128));

        let _ = vm.create_vcpus(1).unwrap();

        Vmm {
            instance_info: InstanceInfo::default(),
            machine_config: MachineConfig::default(),
            boot_source_config: BootSourceConfig::default(),
            shutdown_exit_code: None,
            vm: Vm::Kvm(Arc::new(vm)),
            device_manager: default_device_manager(),
            can_create_diff_snapshots: true,
        }
    }

    pub(crate) fn default_vmm_with_pci() -> Vmm {
        default_vmm_with_pci_ports(0)
    }

    pub(crate) fn default_vmm_with_pci_ports(hotplug_ports: u8) -> Vmm {
        let vm = setup_vm_with_memory(mib_to_bytes(128));

        let _ = vm.create_vcpus(1).unwrap();

        let vm = Arc::new(vm);
        let device_manager = default_device_manager_with_pci(&vm, hotplug_ports);

        Vmm {
            instance_info: InstanceInfo::default(),
            machine_config: MachineConfig::default(),
            boot_source_config: BootSourceConfig::default(),
            shutdown_exit_code: None,
            vm: Vm::Kvm(vm),
            device_manager,
            can_create_diff_snapshots: true,
        }
    }

    /// A PCI-enabled test VMM with `count` root ports, so that devices can be
    /// hot-plugged into it.
    pub(crate) fn default_vmm_with_hotplug_ports(count: u8) -> Vmm {
        let mut vmm = default_vmm_with_pci_ports(count);
        vmm.device_manager
            .attach_root_ports(vmm.vm.as_kvm().unwrap())
            .unwrap();
        vmm
    }

    pub(crate) fn insert_block_devices(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        custom_block_cfgs: Vec<CustomBlockConfig>,
    ) -> Vec<TempFile> {
        let mut block_dev_configs = BlockBuilder::new();
        let mut block_files = Vec::new();
        for custom_block_cfg in custom_block_cfgs {
            block_files.push(TempFile::new().unwrap());

            let block_device_config = BlockDeviceConfig {
                drive_id: String::from(&custom_block_cfg.drive_id),
                partuuid: custom_block_cfg.partuuid,
                is_root_device: custom_block_cfg.is_root_device,
                cache_type: custom_block_cfg.cache_type,

                is_read_only: Some(custom_block_cfg.is_read_only),
                discard: None,
                num_queues: None,
                path_on_host: Some(
                    block_files
                        .last()
                        .unwrap()
                        .as_path()
                        .to_str()
                        .unwrap()
                        .to_string(),
                ),
                rate_limiter: None,
                file_engine_type: None,
                image_format: None,
                blk_size: None,
                topology: None,

                socket: None,
                dmb_size_mib: None,
            };

            block_dev_configs
                .insert(block_device_config, false)
                .unwrap();
        }

        attach_block_devices(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            block_dev_configs.devices.iter(),
            event_manager,
        )
        .unwrap();
        block_files
    }

    pub(crate) fn insert_net_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        net_config: NetworkInterfaceConfig,
    ) {
        let mut net_builder = NetBuilder::new();
        net_builder.build(net_config).unwrap();

        let res = attach_net_devices(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            net_builder.iter(),
            event_manager,
        );
        res.unwrap();
    }

    pub(crate) fn insert_net_device_with_mmds(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        net_config: NetworkInterfaceConfig,
        mmds_version: MmdsVersion,
    ) {
        let mut net_builder = NetBuilder::new();
        net_builder.build(net_config).unwrap();
        let net = net_builder.iter().next().unwrap();
        let mut mmds = Mmds::default();
        mmds.set_version(mmds_version);
        net.lock().unwrap().configure_mmds_network_stack(
            MmdsNetworkStack::default_ipv4_addr(),
            Arc::new(Mutex::new(mmds)),
        );

        attach_net_devices(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            net_builder.iter(),
            event_manager,
        )
        .unwrap();
    }

    pub(crate) fn insert_vsock_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        vsock_config: VsockDeviceConfig,
    ) {
        let vsock_dev_id = VSOCK_DEV_ID.to_owned();
        let vsock = VsockBuilder::create_unixsock_vsock(vsock_config).unwrap();
        let vsock = Arc::new(Mutex::new(vsock));

        attach_unixsock_vsock_device(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            &vsock,
            event_manager,
        )
        .unwrap();

        assert!(
            vmm.device_manager
                .get_virtio_device(VirtioDeviceType::Vsock, &vsock_dev_id)
                .is_some()
        );
    }

    pub(crate) fn insert_entropy_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        entropy_config: EntropyDeviceConfig,
    ) {
        let mut builder = EntropyDeviceBuilder::new();
        let entropy = builder.build(entropy_config).unwrap();

        attach_entropy_device(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            &entropy,
            event_manager,
        )
        .unwrap();

        assert!(
            vmm.device_manager
                .get_virtio_device(VirtioDeviceType::Rng, ENTROPY_DEV_ID)
                .is_some()
        );
    }

    pub(crate) fn insert_pmem_devices(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        configs: Vec<PmemConfig>,
    ) -> Vec<TempFile> {
        let mut builder = PmemBuilder::default();
        let mut files = Vec::new();
        for mut config in configs {
            let tmp_file = TempFile::new().unwrap();
            tmp_file.as_file().set_len(0x20_0000).unwrap();
            let tmp_file_path = tmp_file.as_path().to_str().unwrap().to_string();
            files.push(tmp_file);
            config.path_on_host = tmp_file_path;
            builder.build(config, false).unwrap();
        }

        let kvm_vm = vmm.vm.as_kvm().unwrap();
        let devices = builder
            .configs
            .iter()
            .map(|config| Pmem::new(kvm_vm.clone(), config.clone()).unwrap())
            .collect();
        attach_pmem_devices(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            devices,
            event_manager,
        )
        .unwrap();
        files
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn insert_vmgenid_device(vmm: &mut Vmm) {
        vmm.device_manager
            .attach_vmgenid_device(vmm.vm.as_kvm().unwrap())
            .unwrap();
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn insert_vmclock_device(vmm: &mut Vmm) {
        vmm.device_manager
            .attach_vmclock_device(vmm.vm.as_kvm().unwrap())
            .unwrap();
    }

    pub(crate) fn insert_balloon_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        balloon_config: BalloonDeviceConfig,
    ) {
        let mut builder = BalloonBuilder::new();
        builder.set(balloon_config).unwrap();
        let balloon = builder.get().unwrap();

        attach_balloon_device(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            balloon,
            event_manager,
        )
        .unwrap();

        assert!(
            vmm.device_manager
                .get_virtio_device(VirtioDeviceType::Balloon, BALLOON_DEV_ID)
                .is_some()
        );
    }

    #[test]
    fn test_attach_net_devices() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let network_interface = NetworkInterfaceConfig {
            iface_id: String::from("netif"),
            host_dev_name: String::from("hostname"),
            guest_mac: None,
            mtu: None,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
            dmb_size_mib: None,
        };

        let mut cmdline = default_kernel_cmdline();
        insert_net_device(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            network_interface.clone(),
        );

        // We can not attach it once more.
        let mut net_builder = NetBuilder::new();
        net_builder.build(network_interface).unwrap_err();
    }

    #[test]
    fn test_attach_block_devices() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");

        // Use case 1: root block device is not specified through PARTUUID.
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                None,
                true,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=/dev/vda ro"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 2: root block device is specified through PARTUUID.
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                Some("0eaa91a0-01".to_string()),
                false,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=PARTUUID=0eaa91a0-01 rw"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 3: root block device is not added at all.
        {
            let drive_id = String::from("non_root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                false,
                Some("0eaa91a0-01".to_string()),
                false,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(!cmdline_contains(&cmdline, "root=PARTUUID="));
            assert!(!cmdline_contains(&cmdline, "root=/dev/vda"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 4: rw root block device and other rw and ro drives.
        {
            let block_configs = vec![
                CustomBlockConfig::new(
                    String::from("root"),
                    true,
                    Some("0eaa91a0-01".to_string()),
                    false,
                    CacheType::Unsafe,
                ),
                CustomBlockConfig::new(
                    String::from("secondary"),
                    false,
                    None,
                    true,
                    CacheType::Unsafe,
                ),
                CustomBlockConfig::new(
                    String::from("third"),
                    false,
                    None,
                    false,
                    CacheType::Unsafe,
                ),
            ];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);

            assert!(cmdline_contains(&cmdline, "root=PARTUUID=0eaa91a0-01 rw"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, "root")
                    .is_some()
            );
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, "secondary")
                    .is_some()
            );
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, "third")
                    .is_some()
            );

            // Check if these three block devices are inserted in kernel_cmdline.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            assert!(cmdline_contains(
                &cmdline,
                "virtio_mmio.device=4K@0xc0001000:5 virtio_mmio.device=4K@0xc0002000:6 \
                 virtio_mmio.device=4K@0xc0003000:7"
            ));
        }

        // Use case 5: root block device is rw.
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                None,
                false,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=/dev/vda rw"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 6: root block device is ro, with PARTUUID.
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                Some("0eaa91a0-01".to_string()),
                true,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=PARTUUID=0eaa91a0-01 ro"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 7: root block device is rw with flush enabled
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                None,
                false,
                CacheType::Writeback,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=/dev/vda rw"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }
    }

    #[test]
    fn test_attach_pmem_devices() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");

        let id = String::from("root");
        let configs = vec![PmemConfig {
            id: id.clone(),
            path_on_host: "".into(),
            root_device: true,
            read_only: true,
            ..Default::default()
        }];
        let mut vmm = default_vmm();
        let mut cmdline = default_kernel_cmdline();
        _ = insert_pmem_devices(&mut vmm, &mut cmdline, &mut event_manager, configs);
        assert!(cmdline_contains(&cmdline, "root=/dev/pmem0 ro"));
        assert!(
            vmm.device_manager
                .get_virtio_device(VirtioDeviceType::Pmem, id.as_str())
                .is_some()
        );
    }

    #[test]
    fn test_attach_boot_timer_device() {
        let mut vmm = default_vmm();
        let request_ts = TimestampUs::default();

        let res = vmm
            .device_manager
            .attach_boot_timer_device(vmm.vm.as_kvm().unwrap(), request_ts);
        res.unwrap();
        assert!(
            vmm.device_manager
                .mmio_platform_devices
                .boot_timer
                .is_some()
        );
    }

    #[test]
    fn test_attach_balloon_device() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let balloon_config = BalloonDeviceConfig {
            amount_mib: 0,
            deflate_on_oom: false,
            stats_polling_interval_s: 0,
            free_page_hinting: false,
            free_page_reporting: false,
        };

        let mut cmdline = default_kernel_cmdline();
        insert_balloon_device(&mut vmm, &mut cmdline, &mut event_manager, balloon_config);
        // Check if the vsock device is described in kernel_cmdline.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(cmdline_contains(
            &cmdline,
            "virtio_mmio.device=4K@0xc0001000:5"
        ));
    }

    #[test]
    fn test_attach_entropy_device() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let entropy_config = EntropyDeviceConfig::default();

        let mut cmdline = default_kernel_cmdline();
        insert_entropy_device(&mut vmm, &mut cmdline, &mut event_manager, entropy_config);
        // Check if the vsock device is described in kernel_cmdline.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(cmdline_contains(
            &cmdline,
            "virtio_mmio.device=4K@0xc0001000:5"
        ));
    }

    #[test]
    fn test_attach_vsock_device() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let mut tmp_sock_file = TempFile::new().unwrap();
        tmp_sock_file.remove().unwrap();
        let vsock_config = default_config(&tmp_sock_file);

        let mut cmdline = default_kernel_cmdline();
        insert_vsock_device(&mut vmm, &mut cmdline, &mut event_manager, vsock_config);
        // Check if the vsock device is described in kernel_cmdline.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(cmdline_contains(
            &cmdline,
            "virtio_mmio.device=4K@0xc0001000:5"
        ));
    }

    pub(crate) fn insert_virtio_mem_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        config: MemoryHotplugConfig,
    ) {
        attach_virtio_mem_device(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            &config,
            event_manager,
            GuestAddress(512 << 30),
        )
        .unwrap();
    }

    #[test]
    fn test_attach_virtio_mem_device() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let config = MemoryHotplugConfig {
            total_size_mib: 1024,
            block_size_mib: 2,
            slot_size_mib: 128,
        };

        let mut cmdline = default_kernel_cmdline();
        insert_virtio_mem_device(&mut vmm, &mut cmdline, &mut event_manager, config);

        // Check if the vsock device is described in kernel_cmdline.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(cmdline_contains(
            &cmdline,
            "virtio_mmio.device=4K@0xc0001000:5"
        ));
    }
}
