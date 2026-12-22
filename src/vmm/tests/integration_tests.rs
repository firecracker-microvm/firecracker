// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::cast_possible_truncation, clippy::tests_outside_test_module)]

use std::io::{Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_arch = "x86_64")]
use kvm_bindings::{KVM_CLOCK_REALTIME, kvm_clock_data};
use userfaultfd::{Event, FeatureFlags, UffdBuilder};
use vm_memory::GuestMemoryBackend;
#[cfg(target_arch = "aarch64")]
use vmm::arch::aarch64::regs::{Aarch64RegisterVec, KVM_REG_ARM_TIMER_CNT, TCR_EL1, TTBR1_EL1};
use vmm::arch::host_page_size;
#[cfg(target_arch = "x86_64")]
use vmm::arch::x86_64::generated::msr_index::{MSR_CSTAR, MSR_LSTAR, MSR_STAR};
use vmm::builder::build_and_boot_microvm;
use vmm::devices::virtio::block::CacheType;
use vmm::persist::{
    GuestMemoryFromFileError, MicrovmState, MicrovmStateError, RestoreFromSnapshotError,
    RestoreFromSnapshotGuestMemoryError, VirtioDevicesState, VmInfo, snapshot_state_sanity_check,
};
use vmm::resources::VmResources;
use vmm::rpc_interface::{
    LoadSnapshotError, PrebootApiController, RuntimeApiController, VmmAction, VmmActionError,
};
use vmm::seccomp::get_empty_filters;
use vmm::snapshot::Snapshot;
use vmm::test_utils::mock_resources::{MockVmResources, NOISY_KERNEL_IMAGE};
use vmm::test_utils::{create_vmm, default_vmm, default_vmm_no_boot};
use vmm::vmm_config::balloon::BalloonDeviceConfig;
use vmm::vmm_config::boot_source::BootSourceConfig;
use vmm::vmm_config::drive::BlockDeviceConfig;
use vmm::vmm_config::instance_info::{InstanceInfo, VmState};
use vmm::vmm_config::machine_config::{HugePageConfig, MachineConfig, MachineConfigUpdate};
use vmm::vmm_config::net::NetworkInterfaceConfig;
use vmm::vmm_config::snapshot::{
    CreateSnapshotParams, LoadSnapshotParams, MemBackendConfig, MemBackendType,
    SnapshotLoadHugePageConfig, SnapshotType,
};
use vmm::vmm_config::vsock::VsockDeviceConfig;
use vmm::vstate::memory::test_utils::into_region_ext;
use vmm::vstate::memory::{
    Bytes, GuestAddress, GuestMemoryExtension, GuestMemoryRegion, MemfdBacking,
};
use vmm::{DumpCpuConfigError, EventManager, FcExitCode, Vmm};
use vmm_sys_util::tempfile::TempFile;

#[allow(unused_mut, unused_variables)]
fn check_booted_microvm(vmm: Arc<Mutex<Vmm>>, mut evmgr: EventManager) {
    // On x86_64, the vmm should exit once its workload completes and signals the exit event.
    // On aarch64, the test kernel doesn't exit, so the vmm is force-stopped.
    #[cfg(target_arch = "x86_64")]
    evmgr.run_with_timeout(500).unwrap();
    #[cfg(target_arch = "aarch64")]
    vmm.lock().unwrap().stop(FcExitCode::Ok);

    assert_eq!(
        vmm.lock().unwrap().shutdown_exit_code(),
        Some(FcExitCode::Ok)
    );
}

#[test]
fn test_build_and_boot_microvm() {
    // Error case: no boot source configured.
    {
        let resources: VmResources = MockVmResources::new().into();
        let mut event_manager = EventManager::new().unwrap();
        let empty_seccomp_filters = get_empty_filters();

        let vmm_ret = build_and_boot_microvm(
            &InstanceInfo::default(),
            &resources,
            &mut event_manager,
            &empty_seccomp_filters,
        );
        assert_eq!(format!("{:?}", vmm_ret.err()), "Some(MissingKernelConfig)");
    }

    for pci_enabled in [false, true] {
        for memory_hotplug in [false, true] {
            let (vmm, evmgr) = create_vmm(None, false, true, pci_enabled, memory_hotplug);
            check_booted_microvm(vmm, evmgr);
        }
    }
}

#[allow(unused_mut, unused_variables)]
fn check_build_microvm(vmm: Arc<Mutex<Vmm>>, mut evmgr: EventManager) {
    // The built microVM should be in the `VmState::Paused` state here.
    assert_eq!(vmm.lock().unwrap().instance_info().state, VmState::Paused);

    // The microVM should be able to resume and exit successfully.
    // On x86_64, the vmm should exit once its workload completes and signals the exit event.
    // On aarch64, the test kernel doesn't exit, so the vmm is force-stopped.
    vmm.lock().unwrap().resume_vm().unwrap();
    #[cfg(target_arch = "x86_64")]
    evmgr.run_with_timeout(500).unwrap();
    #[cfg(target_arch = "aarch64")]
    vmm.lock().unwrap().stop(FcExitCode::Ok);
    assert_eq!(
        vmm.lock().unwrap().shutdown_exit_code(),
        Some(FcExitCode::Ok)
    );
}

#[test]
fn test_build_microvm() {
    for pci_enabled in [false, true] {
        for memory_hotplug in [false, true] {
            let (vmm, evmgr) = create_vmm(None, false, false, pci_enabled, memory_hotplug);
            check_build_microvm(vmm, evmgr);
        }
    }
}

fn pause_resume_microvm(vmm: Arc<Mutex<Vmm>>) {
    let mut api_controller = RuntimeApiController::new(vmm.clone());
    let mut event_manager = EventManager::new().unwrap();

    // There's a race between this thread and the vcpu thread, but this thread
    // should be able to pause vcpu thread before it finishes running its test-binary.
    api_controller
        .handle_request(VmmAction::Pause, &mut event_manager)
        .unwrap();
    // Pausing again the microVM should not fail (microVM remains in the
    // `Paused` state).
    api_controller
        .handle_request(VmmAction::Pause, &mut event_manager)
        .unwrap();
    api_controller
        .handle_request(VmmAction::Resume, &mut event_manager)
        .unwrap();

    vmm.lock().unwrap().stop(FcExitCode::Ok);
}

#[test]
fn test_pause_resume_microvm() {
    for pci_enabled in [false, true] {
        for memory_hotplug in [false, true] {
            // Tests that pausing and resuming a microVM work as expected.
            let (vmm, _) = create_vmm(None, false, true, pci_enabled, memory_hotplug);

            pause_resume_microvm(vmm);
        }
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn test_dirty_bitmap_success() {
    let (vmm, _) = vmm::test_utils::dirty_tracking_vmm(Some(NOISY_KERNEL_IMAGE));
    let take = || {
        vmm.lock()
            .unwrap()
            .vm
            .as_kvm()
            .unwrap()
            .take_dirty_bitmap()
            .unwrap()
    };
    // Clears the pages dirtied while booting, so the next take only holds the running guest's.
    take();
    thread::sleep(Duration::from_millis(100));
    let num_dirty_pages: u32 = take().iter().flatten().map(|word| word.count_ones()).sum();
    assert!(num_dirty_pages > 0);
    vmm.lock().unwrap().stop(FcExitCode::Ok);
}

#[test]
fn test_discard_range_on_memfd_notifies_uffd() {
    let page_size = host_page_size();
    let mem = into_region_ext(
        MemfdBacking::new(2 * page_size as u64, HugePageConfig::None)
            .unwrap()
            .allocate(
                &[(GuestAddress(0), 2 * page_size)],
                false,
                HugePageConfig::None,
            )
            .unwrap(),
    );
    mem.write(&vec![1; 2 * page_size], GuestAddress(0)).unwrap();
    let region = mem.iter().next().unwrap();
    let host_addr = region.as_ptr() as usize;
    let uffd = UffdBuilder::new()
        .close_on_exec(true)
        .non_blocking(true)
        .require_features(FeatureFlags::EVENT_REMOVE | FeatureFlags::MISSING_SHMEM)
        .create()
        .unwrap();
    uffd.register(region.as_ptr().cast(), 2 * page_size)
        .unwrap();

    // Discard waits for the REMOVE event to be read. The handler owns uffd so a panic
    // closes it and unblocks discard.
    thread::scope(|scope| {
        let handler = scope.spawn(move || {
            let mut pollfd = libc::pollfd {
                fd: uffd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pollfd is a valid array of one initialized pollfd.
            assert_eq!(unsafe { libc::poll(&mut pollfd, 1, 5000) }, 1);
            match uffd.read_event().unwrap().unwrap() {
                Event::Remove { start, end } => {
                    assert_eq!(start as usize, host_addr + page_size);
                    assert_eq!(end as usize, host_addr + 2 * page_size);
                }
                event => panic!("unexpected UFFD event: {event:?}"),
            }
        });
        mem.discard_range(GuestAddress(page_size as u64), page_size)
            .unwrap();
        handler.join().unwrap();
    });
    assert_eq!(
        region
            .file_offset()
            .unwrap()
            .file()
            .metadata()
            .unwrap()
            .blocks()
            * 512,
        page_size as u64
    );
}

#[test]
fn test_disallow_snapshots_without_pausing() {
    let (vmm, _) = default_vmm(Some(NOISY_KERNEL_IMAGE));
    let vm_info = VmInfo {
        mem_size_mib: 1u64,
        ..Default::default()
    };

    // Verify snapshotting while running is not allowed.
    assert!(matches!(
        vmm.lock().unwrap().can_snapshot(SnapshotType::Full),
        Err(MicrovmStateError::NotAllowed(_))
    ));

    // Pause microVM.
    vmm.lock().unwrap().pause_vm().unwrap();
    // It is now allowed.
    vmm.lock()
        .unwrap()
        .can_snapshot(SnapshotType::Full)
        .unwrap();
    vmm.lock().unwrap().save_state(&vm_info).unwrap();
    // Stop.
    vmm.lock().unwrap().stop(FcExitCode::Ok);
}

#[test]
fn test_disallow_dump_cpu_config_without_pausing() {
    let (vmm, _) = default_vmm_no_boot(Some(NOISY_KERNEL_IMAGE));

    // This call should succeed since the microVM is in the paused state before boot.
    vmm.lock().unwrap().dump_cpu_config().unwrap();

    // Boot the microVM.
    vmm.lock().unwrap().resume_vm().unwrap();

    // Verify this call is not allowed while running.
    assert!(matches!(
        vmm.lock().unwrap().dump_cpu_config(),
        Err(DumpCpuConfigError::NotAllowed(_))
    ));

    // Stop the microVM.
    vmm.lock().unwrap().stop(FcExitCode::Ok);
}

fn verify_create_snapshot(
    is_diff: bool,
    pci_enabled: bool,
    memory_hotplug: bool,
) -> (TempFile, TempFile) {
    let snapshot_file = TempFile::new().unwrap();
    let memory_file = TempFile::new().unwrap();

    let (vmm, _) = create_vmm(
        Some(NOISY_KERNEL_IMAGE),
        is_diff,
        true,
        pci_enabled,
        memory_hotplug,
    );

    let vm_info = VmInfo::from(&*vmm.lock().unwrap());
    let mut controller = RuntimeApiController::new(vmm.clone());
    let mut event_manager = EventManager::new().unwrap();

    // Be sure that the microVM is running.
    thread::sleep(Duration::from_millis(200));

    // Pause microVM.
    controller
        .handle_request(VmmAction::Pause, &mut event_manager)
        .unwrap();

    // Create snapshot.
    let snapshot_type = match is_diff {
        true => SnapshotType::Diff,
        false => SnapshotType::Full,
    };
    let snapshot_params = CreateSnapshotParams {
        snapshot_type,
        snapshot_path: snapshot_file.as_path().to_path_buf(),
        mem_file_path: memory_file.as_path().to_path_buf(),
        sync_snapshot_files: true,
    };

    controller
        .handle_request(
            VmmAction::CreateSnapshot(snapshot_params),
            &mut event_manager,
        )
        .unwrap();

    vmm.lock().unwrap().stop(FcExitCode::Ok);

    // Check that we can deserialize the microVM state from `snapshot_file`.
    let restored_microvm_state: MicrovmState =
        Snapshot::load(&mut snapshot_file.as_file()).unwrap().data;

    assert_eq!(restored_microvm_state.vm_info, vm_info);

    // Verify deserialized data.
    // The default vmm has no devices and one vCPU.
    match &restored_microvm_state.device_states.virtio_state {
        VirtioDevicesState::Mmio(state) => {
            assert!(!pci_enabled);
            assert_eq!(state.block_devices.len(), 0);
            assert_eq!(state.net_devices.len(), 0);
            assert!(state.vsock_device.is_none());
        }
        VirtioDevicesState::Pci(state) => {
            assert!(pci_enabled);
            assert_eq!(state.virtio_devices.block_devices.len(), 0);
            assert_eq!(state.virtio_devices.net_devices.len(), 0);
            assert!(state.virtio_devices.vsock_device.is_none());
        }
    }
    assert_eq!(restored_microvm_state.vcpu_states.len(), 1);

    (snapshot_file, memory_file)
}

fn verify_load_snapshot(
    snapshot_file: TempFile,
    memory_file: TempFile,
    huge_pages: SnapshotLoadHugePageConfig,
) {
    let expected_huge_pages = huge_pages.resolve(HugePageConfig::None);
    let mut event_manager = EventManager::new().unwrap();
    let empty_seccomp_filters = get_empty_filters();
    let mut vm_resources = VmResources::default();

    let mut preboot_api_controller = PrebootApiController::new(
        &empty_seccomp_filters,
        InstanceInfo::default(),
        &mut vm_resources,
        &mut event_manager,
    );

    preboot_api_controller
        .handle_preboot_request(VmmAction::LoadSnapshot(LoadSnapshotParams {
            snapshot_path: snapshot_file.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: memory_file.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: false,
            resume_vm: true,
            network_overrides: vec![],
            vsock_override: None,
            drive_overrides: vec![],
            pmem_overrides: vec![],
            clock_realtime: false,
            huge_pages,
        }))
        .unwrap();

    let vmm = preboot_api_controller.built_vmm.take().unwrap();

    {
        let vmm = vmm.lock().unwrap();
        assert_eq!(vmm.instance_info.state, VmState::Running);
        assert_eq!(vmm.machine_config.huge_pages, expected_huge_pages);
        // The machine configuration reports the backend of the restore.
        assert_eq!(
            vmm.machine_config.mem_backend,
            Some(MemBackendConfig {
                backend_path: memory_file.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            })
        );
    }
    vmm.lock().unwrap().stop(FcExitCode::Ok);
}

#[test]
fn test_create_and_load_snapshot() {
    for diff_snap in [false, true] {
        for pci_enabled in [false, true] {
            for memory_hotplug in [false, true] {
                // Create snapshot.
                let (snapshot_file, memory_file) =
                    verify_create_snapshot(diff_snap, pci_enabled, memory_hotplug);
                // Create a new microVm from snapshot. This only tests code-level logic; it verifies
                // that a microVM can be built with no errors from given snapshot.
                // It does _not_ verify that the guest is actually restored properly. We're using
                // python integration tests for that.
                verify_load_snapshot(
                    snapshot_file,
                    memory_file,
                    SnapshotLoadHugePageConfig::Snapshot,
                );
            }
        }
    }
}

/// Register IDs saved for the first vCPU, in snapshot order.
fn saved_vcpu_register_ids(microvm_state: &MicrovmState) -> Vec<u64> {
    let vcpu_state = &microvm_state.vcpu_states[0];
    #[cfg(target_arch = "x86_64")]
    {
        vcpu_state
            .saved_msrs
            .iter()
            .flat_map(|msrs| msrs.as_slice())
            .map(|entry| u64::from(entry.index))
            .collect()
    }
    #[cfg(target_arch = "aarch64")]
    {
        vcpu_state.regs.iter().map(|reg| reg.id).collect()
    }
}

#[cfg(target_arch = "x86_64")]
const REMOVED_REGISTER_ID: u64 = MSR_STAR as u64;
#[cfg(target_arch = "aarch64")]
const REMOVED_REGISTER_ID: u64 = TTBR1_EL1;

/// Removes a host register and changes the order of the remaining registers on every vCPU.
fn remove_and_reorder_saved_vcpu_registers(microvm_state: &mut MicrovmState) {
    for vcpu_state in &mut microvm_state.vcpu_states {
        #[cfg(target_arch = "x86_64")]
        {
            let mut lstar = None;
            let mut cstar = None;
            for msrs in &mut vcpu_state.saved_msrs {
                msrs.retain(|entry| entry.index != MSR_STAR);
                for entry in msrs.as_mut_slice() {
                    match entry.index {
                        MSR_LSTAR => lstar = Some(entry),
                        MSR_CSTAR => cstar = Some(entry),
                        _ => {}
                    }
                }
            }
            std::mem::swap(lstar.unwrap(), cstar.unwrap());
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut regs = Aarch64RegisterVec::default();
            let mut tcr = None;
            for reg in vcpu_state.regs.iter() {
                match reg.id {
                    TTBR1_EL1 => {}
                    TCR_EL1 => tcr = Some(reg),
                    _ => regs.push(reg),
                }
            }
            regs.push(tcr.unwrap());
            vcpu_state.regs = regs;
        }
    }
}

/// Takes a full snapshot of a paused microVM. Returns the saved state and the memory file.
fn snapshot_paused_microvm(
    vmm: &Arc<Mutex<Vmm>>,
    event_manager: &mut EventManager,
) -> (MicrovmState, TempFile) {
    let snapshot_file = TempFile::new().unwrap();
    let memory_file = TempFile::new().unwrap();
    RuntimeApiController::new(vmm.clone())
        .handle_request(
            VmmAction::CreateSnapshot(CreateSnapshotParams {
                snapshot_type: SnapshotType::Full,
                snapshot_path: snapshot_file.as_path().to_path_buf(),
                mem_file_path: memory_file.as_path().to_path_buf(),
                sync_snapshot_files: true,
            }),
            event_manager,
        )
        .unwrap();
    let microvm_state = Snapshot::load(&mut snapshot_file.as_file()).unwrap().data;
    (microvm_state, memory_file)
}

/// Loads a snapshot, as a `LoadSnapshot` request with these `resume_vm` and `clock_realtime`.
fn load_snapshot(
    snapshot_file: &TempFile,
    memory_file: &TempFile,
    event_manager: &mut EventManager,
    resume_vm: bool,
    clock_realtime: bool,
) -> Result<Arc<Mutex<Vmm>>, VmmActionError> {
    let empty_seccomp_filters = get_empty_filters();
    let mut vm_resources = VmResources::default();
    let mut preboot_controller = PrebootApiController::new(
        &empty_seccomp_filters,
        InstanceInfo::default(),
        &mut vm_resources,
        event_manager,
    );
    preboot_controller.handle_preboot_request(VmmAction::LoadSnapshot(LoadSnapshotParams {
        snapshot_path: snapshot_file.as_path().to_path_buf(),
        mem_backend: MemBackendConfig {
            backend_path: memory_file.as_path().to_path_buf(),
            backend_type: MemBackendType::File,
        },
        track_dirty_pages: false,
        resume_vm,
        network_overrides: vec![],
        vsock_override: None,
        drive_overrides: vec![],
        pmem_overrides: vec![],
        clock_realtime,
        huge_pages: SnapshotLoadHugePageConfig::Snapshot,
    }))?;
    Ok(preboot_controller.built_vmm.take().unwrap())
}

/// Loads a snapshot without resuming the microVM.
fn load_paused_microvm(
    snapshot_file: &TempFile,
    memory_file: &TempFile,
    event_manager: &mut EventManager,
) -> Arc<Mutex<Vmm>> {
    load_snapshot(snapshot_file, memory_file, event_manager, false, false).unwrap()
}

#[test]
fn test_snapshot_keeps_restored_vcpu_register_set() {
    let (vmm, mut event_manager) = default_vmm(Some(NOISY_KERNEL_IMAGE));
    RuntimeApiController::new(vmm.clone())
        .handle_request(VmmAction::Pause, &mut event_manager)
        .unwrap();
    let (mut microvm_state, memory_file) = snapshot_paused_microvm(&vmm, &mut event_manager);
    vmm.lock().unwrap().stop(FcExitCode::Ok);

    let mut host_register_ids = saved_vcpu_register_ids(&microvm_state);
    assert!(host_register_ids.contains(&REMOVED_REGISTER_ID));
    remove_and_reorder_saved_vcpu_registers(&mut microvm_state);
    let edited_register_ids = saved_vcpu_register_ids(&microvm_state);
    assert!(!edited_register_ids.contains(&REMOVED_REGISTER_ID));
    // Keeping the edited set in the host's order must not pass.
    host_register_ids.retain(|&id| id != REMOVED_REGISTER_ID);
    assert_ne!(edited_register_ids, host_register_ids);

    let snapshot_file = TempFile::new().unwrap();
    Snapshot::new(&microvm_state)
        .save(&mut snapshot_file.as_file())
        .unwrap();

    let mut event_manager = EventManager::new().unwrap();
    let vmm = load_paused_microvm(&snapshot_file, &memory_file, &mut event_manager);
    // Taking a snapshot must leave the restored set in place for the next one.
    for _ in 0..2 {
        let (microvm_state, _) = snapshot_paused_microvm(&vmm, &mut event_manager);
        assert_eq!(saved_vcpu_register_ids(&microvm_state), edited_register_ids);
    }
    vmm.lock().unwrap().stop(FcExitCode::Ok);
}

/// Guest counter saved for the first vCPU: the TSC on x86_64, the virtual counter on aarch64.
fn saved_guest_counter(microvm_state: &MicrovmState) -> u64 {
    let vcpu_state = &microvm_state.vcpu_states[0];
    #[cfg(target_arch = "x86_64")]
    {
        vcpu_state.tsc_state().unwrap().tsc
    }
    #[cfg(target_arch = "aarch64")]
    {
        vcpu_state
            .regs
            .iter()
            .find(|reg| reg.id == KVM_REG_ARM_TIMER_CNT)
            .unwrap()
            .value::<u64, 8>()
    }
}

/// Reads the kvmclock of a microVM from KVM, with the host real time at that moment where KVM
/// reports it.
#[cfg(target_arch = "x86_64")]
fn kvmclock(vmm: &Vmm) -> kvm_clock_data {
    vmm.vm.as_kvm().unwrap().fd().get_clock().unwrap()
}

#[test]
fn test_first_resume_restores_guest_clocks() {
    // How long the microVM runs for before its snapshot is taken.
    const UPTIME: Duration = Duration::from_millis(750);
    // How long the guest clocks stand still for, and then run for while the vCPUs are paused.
    const PAUSE: Duration = Duration::from_millis(500);
    // Both are under a second, so that the TSC of a loaded microVM is within a second of the
    // one in the snapshot by its first resume. That is the hard case for hosts that do not
    // expose the TSC offset: KVM takes a write to the TSC within a second of where it runs as a
    // request to synchronize the vCPUs, while it always takes one to the kvmclock.

    // Step 1: Take a snapshot.
    //
    // The microVM runs for longer than the ones loaded from the snapshot wait for their first
    // resume, so that its guest counter is ahead of the one KVM starts them with and cannot be
    // mistaken for it.
    let (vmm, mut event_manager) = default_vmm(Some(NOISY_KERNEL_IMAGE));
    thread::sleep(UPTIME);
    vmm.lock().unwrap().pause_vm().unwrap();
    #[cfg(target_arch = "x86_64")]
    let saved_kvmclock = kvmclock(&vmm.lock().unwrap());
    let (snapshot, memory_file) = snapshot_paused_microvm(&vmm, &mut event_manager);
    vmm.lock().unwrap().stop(FcExitCode::Ok);
    let saved = saved_guest_counter(&snapshot);
    let snapshot_file = TempFile::new().unwrap();
    Snapshot::new(&snapshot)
        .save(&mut snapshot_file.as_file())
        .unwrap();

    for (resume_vm, clock_realtime) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let kind = format!("load with resume_vm: {resume_vm}, clock_realtime: {clock_realtime}");
        let mut event_manager = EventManager::new().unwrap();
        let mut load = || {
            load_snapshot(
                &snapshot_file,
                &memory_file,
                &mut event_manager,
                resume_vm,
                clock_realtime,
            )
        };

        // Step 2: Load the snapshot.
        //
        // `clock_realtime` cannot always be honored: aarch64 has no kvmclock, and KVM only
        // reports the real time a snapshot needs for it since Linux 5.16. The request then
        // fails the load, rather than the first resume.
        #[cfg(target_arch = "x86_64")]
        let can_be_honored = !clock_realtime || saved_kvmclock.flags & KVM_CLOCK_REALTIME != 0;
        #[cfg(target_arch = "aarch64")]
        let can_be_honored = !clock_realtime;
        if !can_be_honored {
            let error = load().expect_err(&kind).to_string();
            assert!(error.contains("clock_realtime"), "{kind}: {error}");
            continue;
        }

        // Time passes until the first resume: before a load that resumes the microVM, after
        // one that leaves it paused.
        if resume_vm {
            thread::sleep(PAUSE);
        }
        let mut first_resume = Instant::now();
        let vmm = load().expect(&kind);
        let mut vmm = vmm.lock().unwrap();
        let save_state = |vmm: &mut Vmm| vmm.save_state(&snapshot.vm_info).unwrap();
        if !resume_vm {
            thread::sleep(PAUSE);
            // A snapshot taken before the first resume has the guest time of the loaded one.
            let unresumed = saved_guest_counter(&save_state(&mut vmm));
            assert_eq!(unresumed, saved, "{kind}");
            first_resume = Instant::now();
            vmm.resume_vm().unwrap();
        }

        // Step 3: Read the guest clocks after the first resume, and again after a later one.
        //
        // The first read is timed from before the first resume, and the later one from after
        // the first: bounds on how long the guest counter ran for that hold however slow the
        // host is.
        vmm.pause_vm().unwrap();
        let resumed = save_state(&mut vmm);
        let resumed_for = first_resume.elapsed();
        let paused = Instant::now();
        #[cfg(target_arch = "x86_64")]
        let resumed_kvmclock = kvmclock(&vmm);
        thread::sleep(PAUSE);
        vmm.resume_vm().unwrap();
        vmm.pause_vm().unwrap();
        let paused_for = paused.elapsed();
        let later = saved_guest_counter(&save_state(&mut vmm));
        vmm.stop(FcExitCode::Ok);

        // The time until the first resume is hidden from the guest: that resume set the guest
        // counter to its value in the snapshot, so the counter ran for no longer than
        // `resumed_for` by the first read. A later pause is visible to the guest: the later
        // resume left the counter alone, so it ran for no less than `paused_for` between the
        // two reads.
        let resumed_counter = saved_guest_counter(&resumed);
        let (Some(hidden), Some(visible)) = (
            resumed_counter.checked_sub(saved),
            later.checked_sub(resumed_counter),
        ) else {
            panic!("{kind}: guest counter went from {saved} to {resumed_counter} to {later}");
        };
        // hidden / visible < resumed_for / paused_for, whatever the frequency of the counter.
        // A counter that stood still between the two reads fails this as well.
        assert!(
            u128::from(hidden) * paused_for.as_nanos()
                < u128::from(visible) * resumed_for.as_nanos(),
            "{kind}: guest counter ran {hidden} ticks in the {resumed_for:?} since the first \
             resume, {visible} ticks in the {paused_for:?} across the later pause"
        );

        // The kvmclock continues from the snapshot in step with the TSC. With `clock_realtime`,
        // it is instead ahead of the snapshot by the real time that passed since.
        #[cfg(target_arch = "x86_64")]
        {
            let tsc_khz = u64::from(resumed.vcpu_states[0].tsc_khz.unwrap());
            let tsc_ns = hidden * 1_000_000 / tsc_khz;
            let Some(kvmclock_ns) = resumed_kvmclock.clock.checked_sub(saved_kvmclock.clock) else {
                panic!(
                    "{kind}: kvmclock went from {} to {}",
                    saved_kvmclock.clock, resumed_kvmclock.clock
                );
            };
            let expected_ns = if clock_realtime {
                resumed_kvmclock.realtime - saved_kvmclock.realtime
            } else {
                tsc_ns
            };
            assert!(
                Duration::from_nanos(kvmclock_ns.abs_diff(expected_ns)) < PAUSE / 2,
                "{kind}: kvmclock ran {kvmclock_ns} ns since the snapshot, expected \
                 {expected_ns} ns; the TSC ran {tsc_ns} ns"
            );
        }
    }
}

#[test]
fn test_load_snapshot_huge_pages_override() {
    let (snapshot_file, memory_file) = verify_create_snapshot(false, false, false);

    verify_load_snapshot(
        snapshot_file,
        memory_file,
        SnapshotLoadHugePageConfig::Transparent,
    );
}

#[test]
fn test_load_snapshot_rejects_hugetlbfs_with_file_backend() {
    let (snapshot_file, memory_file) = verify_create_snapshot(false, false, false);
    let mut event_manager = EventManager::new().unwrap();
    let empty_seccomp_filters = get_empty_filters();
    let mut vm_resources = VmResources::default();
    let mut preboot_api_controller = PrebootApiController::new(
        &empty_seccomp_filters,
        InstanceInfo::default(),
        &mut vm_resources,
        &mut event_manager,
    );

    let error = preboot_api_controller
        .handle_preboot_request(VmmAction::LoadSnapshot(LoadSnapshotParams {
            snapshot_path: snapshot_file.as_path().to_path_buf(),
            mem_backend: MemBackendConfig {
                backend_path: memory_file.as_path().to_path_buf(),
                backend_type: MemBackendType::File,
            },
            track_dirty_pages: false,
            resume_vm: false,
            network_overrides: vec![],
            vsock_override: None,
            drive_overrides: vec![],
            pmem_overrides: vec![],
            clock_realtime: false,
            huge_pages: SnapshotLoadHugePageConfig::Hugetlbfs2M,
        }))
        .unwrap_err();

    assert!(matches!(
        error,
        VmmActionError::LoadSnapshot(LoadSnapshotError::RestoreFromSnapshot(
            RestoreFromSnapshotError::GuestMemory(RestoreFromSnapshotGuestMemoryError::File(
                GuestMemoryFromFileError::HugetlbfsSnapshot
            ))
        ))
    ));
}

#[test]
fn test_snapshot_load_sanity_checks() {
    let microvm_state = get_microvm_state_from_snapshot(false);
    check_snapshot(microvm_state);
    let microvm_state = get_microvm_state_from_snapshot(true);
    check_snapshot(microvm_state);
}

fn check_snapshot(mut microvm_state: MicrovmState) {
    use vmm::persist::SnapShotStateSanityCheckError;
    snapshot_state_sanity_check(&microvm_state).unwrap();

    // Remove memory regions.
    microvm_state.vm_state.memory.regions.clear();

    // Validate sanity checks fail because there is no mem region in state.
    assert_eq!(
        snapshot_state_sanity_check(&microvm_state),
        Err(SnapShotStateSanityCheckError::NoMemory)
    );
}

fn get_microvm_state_from_snapshot(pci_enabled: bool) -> MicrovmState {
    // Create a diff snapshot
    let (snapshot_file, _) = verify_create_snapshot(true, pci_enabled, false);

    // Deserialize the microVM state.
    snapshot_file.as_file().seek(SeekFrom::Start(0)).unwrap();
    Snapshot::load(&mut snapshot_file.as_file()).unwrap().data
}

fn verify_load_snap_disallowed_after_boot_resources(res: VmmAction, res_name: &str) {
    let (snapshot_file, memory_file) = verify_create_snapshot(false, false, false);

    let mut event_manager = EventManager::new().unwrap();
    let empty_seccomp_filters = get_empty_filters();
    let mut vm_resources = VmResources::default();

    let mut preboot_api_controller = PrebootApiController::new(
        &empty_seccomp_filters,
        InstanceInfo::default(),
        &mut vm_resources,
        &mut event_manager,
    );

    preboot_api_controller.handle_preboot_request(res).unwrap();

    // Load snapshot should no longer be allowed.
    let req = VmmAction::LoadSnapshot(LoadSnapshotParams {
        snapshot_path: snapshot_file.as_path().to_path_buf(),
        mem_backend: MemBackendConfig {
            backend_path: memory_file.as_path().to_path_buf(),
            backend_type: MemBackendType::File,
        },
        track_dirty_pages: false,
        resume_vm: false,
        network_overrides: vec![],
        vsock_override: None,
        drive_overrides: vec![],
        pmem_overrides: vec![],
        clock_realtime: false,
        huge_pages: SnapshotLoadHugePageConfig::Snapshot,
    });
    let err = preboot_api_controller.handle_preboot_request(req);
    assert!(
        matches!(
            err.unwrap_err(),
            VmmActionError::LoadSnapshot(LoadSnapshotError::LoadSnapshotNotAllowed)
        ),
        "LoadSnapshot should be disallowed after {}",
        res_name
    );
}

#[test]
fn test_preboot_load_snap_disallowed_after_boot_resources() {
    let tmp_file = TempFile::new().unwrap();
    let tmp_file = tmp_file.as_path().to_str().unwrap().to_string();
    // Verify LoadSnapshot not allowed after configuring various boot-specific resources.
    let req = VmmAction::ConfigureBootSource(BootSourceConfig {
        kernel_image_path: tmp_file.clone(),
        ..Default::default()
    });
    verify_load_snap_disallowed_after_boot_resources(req, "ConfigureBootSource");

    let config = BlockDeviceConfig {
        drive_id: String::new(),
        partuuid: None,
        is_root_device: false,
        cache_type: CacheType::Unsafe,

        is_read_only: Some(false),
        discard: None,
        num_queues: None,
        path_on_host: Some(tmp_file),
        rate_limiter: None,
        file_engine_type: None,
        image_format: None,
        blk_size: None,
        topology: None,

        socket: None,
        dmb_size_mib: None,
    };

    let req = VmmAction::InsertBlockDevice(config);
    verify_load_snap_disallowed_after_boot_resources(req, "InsertBlockDevice");

    let req = VmmAction::InsertNetworkDevice(NetworkInterfaceConfig {
        iface_id: String::new(),
        host_dev_name: String::new(),
        guest_mac: None,
        mtu: None,
        rx_rate_limiter: None,
        tx_rate_limiter: None,
        dmb_size_mib: None,
    });
    verify_load_snap_disallowed_after_boot_resources(req, "InsertNetworkDevice");

    let req = VmmAction::SetBalloonDevice(BalloonDeviceConfig::default());
    verify_load_snap_disallowed_after_boot_resources(req, "SetBalloonDevice");

    let req = VmmAction::SetVsockDevice(VsockDeviceConfig {
        vsock_id: Some(String::new()),
        guest_cid: 0,
        uds_path: String::new(),
        dmb_size_mib: None,
    });
    verify_load_snap_disallowed_after_boot_resources(req, "SetVsockDevice");

    let req =
        VmmAction::UpdateMachineConfiguration(MachineConfigUpdate::from(MachineConfig::default()));
    verify_load_snap_disallowed_after_boot_resources(req, "SetVmConfiguration");
}
