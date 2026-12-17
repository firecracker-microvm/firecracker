// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

//! Virtual Machine Monitor that leverages the Linux Kernel-based Virtual Machine (KVM),
//! and other virtualization features to run a single lightweight micro-virtual
//! machine (microVM).
#![warn(missing_docs)]
#![warn(clippy::undocumented_unsafe_blocks)]
#![allow(clippy::blanket_clippy_restriction_lints)]

/// Implements platform specific functionality.
/// Supported platforms: x86_64 and aarch64.
pub mod arch;

/// High-level interface over Linux io_uring.
///
/// Aims to provide an easy-to-use interface, while making some Firecracker-specific simplifying
/// assumptions. The crate does not currently aim at supporting all io_uring features and use
/// cases. For example, it only works with pre-registered fds and read/write/fsync requests.
///
/// Requires at least kernel version 5.10.51.
/// For more information on io_uring, refer to the man pages.
/// [This pdf](https://kernel.dk/io_uring.pdf) is also very useful, though outdated at times.
pub mod io_uring;

/// # Rate Limiter
///
/// Provides a rate limiter written in Rust useful for IO operations that need to
/// be throttled.
///
/// ## Behavior
///
/// The rate limiter starts off as 'unblocked' with two token buckets configured
/// with the values passed in the `RateLimiter::new()` constructor.
/// All subsequent accounting is done independently for each token bucket based
/// on the `TokenType` used. If any of the buckets runs out of budget, the limiter
/// goes in the 'blocked' state. At this point an internal timer is set up which
/// will later 'wake up' the user in order to retry sending data. The 'wake up'
/// notification will be dispatched as an event on the FD provided by the `AsRawFD`
/// trait implementation.
///
/// The contract is that the user shall also call the `event_handler()` method on
/// receipt of such an event.
///
/// The token buckets are replenished when a called `consume()` doesn't find enough
/// tokens in the bucket. The amount of tokens replenished is automatically calculated
/// to respect the `complete_refill_time` configuration parameter provided by the user.
/// The token buckets will never replenish above their respective `size`.
///
/// Each token bucket can start off with a `one_time_burst` initial extra capacity
/// on top of their `size`. This initial extra credit does not replenish and
/// can be used for an initial burst of data.
///
/// The granularity for 'wake up' events when the rate limiter is blocked is
/// currently hardcoded to `100 milliseconds`.
///
/// ## Limitations
///
/// This rate limiter implementation relies on the *Linux kernel's timerfd* so its
/// usage is limited to Linux systems.
///
/// Another particularity of this implementation is that it is not self-driving.
/// It is meant to be used in an external event loop and thus implements the `AsRawFd`
/// trait and provides an *event-handler* as part of its API. This *event-handler*
/// needs to be called by the user on every event on the rate limiter's `AsRawFd` FD.
pub mod rate_limiter;

/// Module for handling ACPI tables.
/// Currently, we only use ACPI on x86 microVMs.
#[cfg(target_arch = "x86_64")]
pub mod acpi;
/// Handles setup and initialization a `Vmm` object.
pub mod builder;
/// Types for guest configuration.
pub mod cpu_config;
pub(crate) mod device_manager;
/// Emulates virtual and hardware devices.
#[allow(missing_docs)]
pub mod devices;
/// minimalist HTTP/TCP/IPv4 stack named DUMBO
pub mod dumbo;
/// Support for GDB debugging the guest
#[cfg(feature = "gdb")]
pub mod gdb;
/// Logger
pub mod logger;
/// Handshake with a memory backend.
pub mod mem_backend;
/// microVM Metadata Service MMDS
pub mod mmds;
/// PCI specific emulation code.
pub mod pci;
/// Save/restore utilities.
pub mod persist;
/// Resource store for configured microVM resources.
pub mod resources;
/// microVM RPC API adapters.
pub mod rpc_interface;
/// Seccomp filter utilities.
pub mod seccomp;
/// Signal handling utilities.
pub mod signal_handler;
/// Serialization and deserialization facilities
pub mod snapshot;
/// Utility functions for integration and benchmark testing
pub mod test_utils;
/// Utility functions and struct
pub mod utils;
/// VFIO device configuration and emulation
pub mod vfio;
/// Wrappers over structures used to configure the VMM.
pub mod vmm_config;
/// Module with virtual state structs.
pub mod vstate;

/// Module with initrd.
pub mod initrd;

/// Nitro Enclaves kernel ioctl bindings.
pub mod nitro_enclave;

use std::io;
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use device_manager::DeviceManager;
use event_manager::{EventManager as BaseEventManager, EventOps, Events, MutEventSubscriber};
use snapshot::Persist;
use vm_memory::GuestMemoryBackend;
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::terminal::Terminal;
use vstate::vcpu::{self, VcpuSendEventError};

use crate::cpu_config::templates::CpuConfiguration;
use crate::devices::virtio::balloon::device::{HintingStatus, StartHintingCmd};
use crate::devices::virtio::balloon::{
    BALLOON_DEV_ID, Balloon, BalloonConfig, BalloonError, BalloonStats,
};
use crate::devices::virtio::block::BlockError;
use crate::devices::virtio::block::device::Block;
use crate::devices::virtio::device::{VirtioDevice, VirtioDeviceId, VirtioDeviceType};
use crate::devices::virtio::mem::device::VirtioMem;
use crate::devices::virtio::mem::{VIRTIO_MEM_DEV_ID, VirtioMemError, VirtioMemStatus};
use crate::devices::virtio::net::Net;
use crate::devices::virtio::pmem::device::Pmem;
use crate::devices::virtio::rng::Entropy;
use crate::devices::virtio::vsock::{Vsock, VsockUnixBackend};
use crate::logger::{IncMetric, METRICS, MetricsError, StoreMetric, log_dev_preview_warning};
use crate::mmds::data_store::Mmds;
use crate::nitro_enclave::enclave_vm::EnclaveVm;
use crate::persist::{MicrovmState, MicrovmStateError, VmInfo};
use crate::rate_limiter::BucketUpdate;
use crate::resources::VmmConfig;
use crate::rpc_interface::VmmActionError;
use crate::vmm_config::HotplugDeviceConfig;
use crate::vmm_config::balloon::BalloonDeviceConfig;
use crate::vmm_config::boot_source::BootSourceConfig;
use crate::vmm_config::device_passthrough::DevicePassthroughConfig;
use crate::vmm_config::enclave::EnclaveConfig;
use crate::vmm_config::entropy::EntropyDeviceConfig;
use crate::vmm_config::instance_info::{InstanceInfo, VmState};
use crate::vmm_config::machine_config::MachineConfig;
use crate::vmm_config::memory_hotplug::MemoryHotplugConfig;
use crate::vmm_config::mmds::MmdsConfig;
use crate::vmm_config::net::NetworkInterfaceConfig;
use crate::vmm_config::pvpanic::{PvPanicAction, PvPanicConfig};
use crate::vmm_config::snapshot::SnapshotType;
use crate::vmm_config::vsock::VsockDeviceConfig;
pub use crate::vstate::kvm::Kvm;
use crate::vstate::memory::{GuestMemoryMmap, GuestMemoryRegion};
#[cfg(target_arch = "aarch64")]
use crate::vstate::vcpu::VcpuState;
pub use crate::vstate::vcpu::{Vcpu, VcpuConfig, VcpuEvent, VcpuHandle, VcpuResponse};
pub use crate::vstate::vm::{StartVcpusError, Vm};

/// Shorthand type for the EventManager flavour used by Firecracker.
pub type EventManager = BaseEventManager<Arc<Mutex<dyn MutEventSubscriber>>>;

// Since the exit code names e.g. `SIGBUS` are most appropriate yet trigger a test error with the
// clippy lint `upper_case_acronyms` we have disabled this lint for this enum.
/// Vmm exit-code type.
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FcExitCode {
    /// Success exit code.
    Ok = 0,
    /// Generic error exit code.
    GenericError = 1,
    /// Generic exit code error; not possible to occur if the program logic is sound.
    UnexpectedError = 2,
    /// Firecracker was shut down after intercepting a restricted system call.
    BadSyscall = 148,
    /// Firecracker was shut down after intercepting `SIGBUS`.
    SIGBUS = 149,
    /// Firecracker was shut down after intercepting `SIGSEGV`.
    SIGSEGV = 150,
    /// Firecracker was shut down after intercepting `SIGXFSZ`.
    SIGXFSZ = 151,
    /// Firecracker was shut down after intercepting `SIGXCPU`.
    SIGXCPU = 154,
    /// Firecracker was shut down after intercepting `SIGPIPE`.
    SIGPIPE = 155,
    /// Firecracker was shut down after intercepting `SIGHUP`.
    SIGHUP = 156,
    /// Firecracker was shut down after intercepting `SIGILL`.
    SIGILL = 157,
    /// Bad configuration for microvm's resources, when using a single json.
    BadConfiguration = 152,
    /// Command line arguments parsing error.
    ArgParsing = 153,
}

/// Timeout used in recv_timeout, when waiting for a vcpu response on
/// Pause/Resume/Save/Restore. A high enough limit that should not be reached during normal usage,
/// used to detect a potential vcpu deadlock.
pub const RECV_TIMEOUT_SEC: Duration = Duration::from_secs(30);

/// Default byte limit of accepted http requests on API and MMDS servers.
pub const HTTP_MAX_PAYLOAD_SIZE: usize = 51200;

/// Errors associated with the VMM internal logic. These errors cannot be generated by direct user
/// input, but can result from bad configuration of the host (for example if Firecracker doesn't
/// have permissions to open the KVM fd).
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum VmmError {
    #[cfg(target_arch = "aarch64")]
    /// Invalid command line error.
    Cmdline,
    /// Device manager error: {0}
    DeviceManager(#[from] device_manager::DeviceManagerCreateError),
    /// MMIO Device manager error: {0}
    MmioDeviceManager(device_manager::mmio::MmioError),
    /// Error getting the KVM dirty bitmap. {0}
    DirtyBitmap(kvm_ioctls::Error),
    /// I8042 error: {0}
    I8042Error(devices::legacy::I8042DeviceError),
    #[cfg(target_arch = "aarch64")]
    /// PL061 GPIO error: {0}
    PL061Error(devices::legacy::PL061Error),
    #[cfg(target_arch = "x86_64")]
    /// Cannot add devices to the legacy I/O Bus. {0}
    LegacyIOBus(device_manager::legacy::LegacyDeviceError),
    /// Metrics error: {0}
    Metrics(MetricsError),
    /// Cannot add a device to the MMIO Bus. {0}
    RegisterMMIODevice(device_manager::mmio::MmioError),
    /// Error writing to the serial console: {0}
    Serial(io::Error),
    /// Error creating the vcpu: {0}
    VcpuCreate(vstate::vcpu::VcpuError),
    /// Cannot send event to vCPU. {0}
    VcpuEvent(vstate::vcpu::VcpuError),
    /// Cannot create a vCPU handle. {0}
    VcpuHandle(vstate::vcpu::VcpuError),
    /// Failed to start vCPUs: {0}
    VcpuStart(StartVcpusError),
    /// Failed to pause the vCPUs.
    VcpuPause,
    /// Failed to exit the vCPUs.
    VcpuExit,
    /// Failed to resume the vCPUs.
    VcpuResume,
    /// Failed to message the vCPUs.
    VcpuMessage,
    /// Failed to restore the guest clock: {0}
    RestoreGuestClock(vstate::vcpu::VcpuError),
    /// Operation not supported on {0} VMs.
    NotSupportedOnVmType(&'static str),
    /// Cannot spawn Vcpu thread: {0}
    VcpuSpawn(io::Error),
    /// KvmVm error: {0}
    KvmVm(#[from] vstate::vm::VmError),
    /// Kvm error: {0}
    Kvm(#[from] vstate::kvm::KvmError),
    /// Failed perform action on device: {0}
    FindDeviceError(#[from] device_manager::FindDeviceError),
    /// Nitro Enclave device error: {0}
    NeDevice(#[from] device_manager::nitro_enclave::NeDeviceError),
    /// Block: {0}
    Block(#[from] BlockError),
    /// Balloon: {0}
    Balloon(#[from] BalloonError),
    /// Operation not supported on this VM type
    NotSupported,
    /// Failed to create memory hotplug device: {0}
    VirtioMem(#[from] VirtioMemError),
}

/// Dirty pages per guest memory region, in region order, one bit per page.
pub type DirtyBitmap = Vec<Vec<u64>>;

/// Returns the size of guest memory, in MiB.
pub(crate) fn mem_size_mib(guest_memory: &GuestMemoryMmap) -> u64 {
    guest_memory.iter().map(|region| region.len()).sum::<u64>() >> 20
}

/// Error type for [`Vmm::dump_cpu_config()`]
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum DumpCpuConfigError {
    /// Failed to send event to vcpu thread: {0}
    SendEvent(#[from] VcpuSendEventError),
    /// Got unexpected response from vcpu thread.
    UnexpectedResponse,
    /// Failed to dump CPU config: {0}
    DumpCpuConfig(#[from] vcpu::VcpuError),
    /// Operation not allowed: {0}
    NotAllowed(String),
}

/// Contains the state and associated methods required for the Firecracker VMM.
#[derive(Debug)]
pub struct Vmm {
    /// The [`InstanceInfo`] state of this [`Vmm`].
    pub instance_info: InstanceInfo,
    /// Machine config
    pub machine_config: MachineConfig,
    boot_source_config: BootSourceConfig,
    shutdown_exit_code: Option<FcExitCode>,

    /// VM object.
    pub vm: Vm,
    // Device manager
    device_manager: DeviceManager,
    // Cleared once a device writing guest memory without dirty tracking is hot-plugged
    can_create_diff_snapshots: bool,
}

impl Vmm {
    /// Gets Vmm version.
    pub fn version(&self) -> String {
        self.instance_info.vmm_version.clone()
    }

    /// Gets Vmm instance info.
    pub fn instance_info(&self) -> InstanceInfo {
        self.instance_info.clone()
    }

    /// Gets MMDS reference, if any.
    pub fn get_mmds(&self) -> Option<Arc<Mutex<Mmds>>> {
        let mut mmds = None;
        self.device_manager
            .for_each_virtio_device(|device_type, device| {
                if device_type == VirtioDeviceType::Net
                    && let Some(net) = device.as_any().downcast_ref::<Net>()
                    && let Some(mmds_ns) = &net.mmds_ns
                {
                    mmds = Some(mmds_ns.mmds.clone());
                }
            });

        mmds
    }

    /// Provides the Vmm shutdown exit code if there is one.
    pub fn shutdown_exit_code(&self) -> Option<FcExitCode> {
        self.shutdown_exit_code
    }

    /// Builds a FullVmConfig from the current Vmm state.
    pub fn full_config(&self) -> VmmConfig {
        let mut block = Vec::new();
        let mut net = Vec::new();
        let mut net_with_mmds = Vec::new();
        let mut pmem = Vec::new();
        let mut balloon = None;
        let mut vsock = None;
        let mut entropy = None;
        let mut memory_hotplug = None;
        let mut mmds_ipv4_address = None;
        let mut mmds_ref = None;
        let mut device_passthrough = Vec::new();

        self.device_manager
            .for_each_virtio_device(|device_type, device| match device_type {
                VirtioDeviceType::Block => {
                    if let Some(b) = device.as_any().downcast_ref::<Block>() {
                        block.push(b.config());
                    }
                }
                VirtioDeviceType::Net => {
                    if let Some(n) = device.as_any().downcast_ref::<Net>() {
                        net.push(NetworkInterfaceConfig::from(n));
                        if let Some(mmds_ns) = &n.mmds_ns {
                            net_with_mmds.push(n.id.clone());
                            if mmds_ref.is_none() {
                                mmds_ref = Some(mmds_ns.mmds.clone());
                                mmds_ipv4_address = Some(mmds_ns.ipv4_addr());
                            }
                        }
                    }
                }
                VirtioDeviceType::Pmem => {
                    if let Some(p) = device.as_any().downcast_ref::<Pmem>() {
                        pmem.push(p.config.clone());
                    }
                }
                VirtioDeviceType::Balloon => {
                    if let Some(b) = device.as_any().downcast_ref::<Balloon>() {
                        balloon = Some(BalloonDeviceConfig::from(b.config()));
                    }
                }
                VirtioDeviceType::Vsock => {
                    if let Some(v) = device.as_any().downcast_ref::<Vsock<VsockUnixBackend>>() {
                        vsock = Some(VsockDeviceConfig::from(v));
                    }
                }
                VirtioDeviceType::Rng => {
                    if let Some(e) = device.as_any().downcast_ref::<Entropy>() {
                        entropy = Some(EntropyDeviceConfig::from(e));
                    }
                }
                VirtioDeviceType::Mem => {
                    if let Some(m) = device.as_any().downcast_ref::<VirtioMem>() {
                        memory_hotplug = Some(MemoryHotplugConfig::from(m));
                    }
                }
            });

        if let Some(pci_devices) = self.device_manager.pci_devices() {
            for device in pci_devices.vfio_devices.iter() {
                device_passthrough.push(device.lock().unwrap().config.clone());
            }
        }

        let mmds_config = mmds_ref.map(|mmds| {
            let mmds = mmds.lock().expect("Poisoned lock");
            MmdsConfig {
                version: mmds.version(),
                ipv4_address: mmds_ipv4_address,
                network_interfaces: net_with_mmds,
                imds_compat: mmds.imds_compat(),
                disable_host_get: !mmds.is_host_get_enabled(),
            }
        });

        // This must match the From<&VmResources> for VmmConfig implementation
        // in resources.rs which is used to retrieve the config before the VM
        // is started.
        VmmConfig {
            balloon,
            drives: block,
            boot_source: self.boot_source_config.clone(),
            cpu_config: None,
            logger: None,
            machine_config: Some(self.machine_config.clone()),
            metrics: None,
            mmds_config,
            network_interfaces: net,
            vsock,
            entropy,
            pvpanic: self
                .device_manager
                .pvpanic_action()
                .map(|panic_action| PvPanicConfig { panic_action }),
            pmem_devices: pmem,
            // serial_config is marked serde(skip) so that it doesnt end up in snapshots
            serial_config: None,
            memory_hotplug,
            enclave: self.enclave_config(),
            device_passthrough,
        }
    }

    /// The config of the running enclave, reconstructed from the `EnclaveVm`, or
    /// `None` for a non-enclave (KVM) VM. The single source of truth for the
    /// enclave config after boot.
    pub fn enclave_config(&self) -> Option<EnclaveConfig> {
        self.vm.as_enclave().map(EnclaveVm::config)
    }

    /// Check if the VMM can be snapshotted
    pub fn can_snapshot(&self, snapshot_type: SnapshotType) -> Result<(), MicrovmStateError> {
        if self.vm.as_kvm().is_none() {
            return Err(MicrovmStateError::NotAllowed(
                "snapshot requires KVM".into(),
            ));
        }

        let mut tuples = Vec::new();
        self.device_manager
            .for_each_virtio_device(|device_type, device| {
                if let VirtioDeviceType::Block = device_type
                    && let Some(b) = device.as_any().downcast_ref::<Block>()
                    && b.is_vhost_user()
                {
                    tuples.push(("vhost-user-block", b.id().to_owned()));
                }
            });
        if let Some(pci_devices) = self.device_manager.pci_devices() {
            for device in pci_devices.vfio_devices.iter() {
                tuples.push((
                    "passthrough device",
                    device.lock().unwrap().config.id.clone(),
                ));
            }
        }
        if !tuples.is_empty() {
            let msg = tuples
                .iter()
                .map(|(t, id)| format!("{t}(id: {id})"))
                .collect::<Vec<_>>()
                .join(",");
            return Err(MicrovmStateError::NotAllowed(format!(
                "Devices without snapshot support are present: {msg}"
            )));
        }

        if self.instance_info.state != VmState::Paused {
            return Err(MicrovmStateError::NotAllowed(
                "snapshot requires a paused microVM".into(),
            ));
        }

        if snapshot_type == SnapshotType::Diff && !self.can_create_diff_snapshots {
            return Err(MicrovmStateError::NotAllowed(
                "Diff snapshots are not allowed after hot-plugging passthrough or vhost-user \
                 devices until a Full snapshot is taken"
                    .into(),
            ));
        }

        Ok(())
    }

    /// Sends a resume command to the vCPUs.
    pub fn resume_vm(&mut self) -> Result<(), VmmError> {
        let kvm_vm = self
            .vm
            .as_kvm()
            .ok_or_else(|| VmmError::NotSupportedOnVmType(self.vm.type_name()))?;
        if self.instance_info.state == VmState::Running {
            // Resuming a running VM is a no-op; returning early also avoids sending
            // `VcpuEvent::Resume` to a vCPU that just self-paused on a pvpanic write
            // before the main loop dispatches `pvpanic_evt`.
            return Ok(());
        }
        kvm_vm.write_deferred_clocks_to_kvm()?;
        self.device_manager.kick_virtio_devices();
        kvm_vm.resume_vcpus()?;
        self.instance_info.state = VmState::Running;
        Ok(())
    }

    /// Sends a pause command to the vCPUs.
    ///
    /// This only parks the vCPU threads. Device emulation is stopped by `ApiServerAdapter`,
    /// which stops polling the event loop and only serves API requests for as long as the
    /// microVM is paused.
    pub fn pause_vm(&mut self) -> Result<(), VmmError> {
        let kvm_vm = self
            .vm
            .as_kvm()
            .ok_or_else(|| VmmError::NotSupportedOnVmType(self.vm.type_name()))?;
        kvm_vm.pause_vcpus()?;
        self.instance_info.state = VmState::Paused;
        // A guest panic may have been signaled just before the vCPUs stopped (e.g.
        // racing an API Pause). Drain it now so the warning and metric are not delayed
        // until Resume, and a subsequent Resume is not immediately undone.
        if self.drain_pvpanic_evt() {
            Self::record_guest_panic();
            Self::flush_panic_metrics();
        }
        Ok(())
    }

    /// Injects the external graceful-shutdown event into the guest.
    pub fn send_ctrl_alt_del(&mut self) -> Result<(), VmmError> {
        #[cfg(target_arch = "x86_64")]
        {
            self.device_manager
                .legacy_devices
                .as_ref()
                .ok_or(VmmError::NotSupported)?
                .i8042
                .lock()
                .expect("i8042 lock was poisoned")
                .trigger_ctrl_alt_del()
                .map_err(VmmError::I8042Error)
        }

        #[cfg(target_arch = "aarch64")]
        {
            let gpio = self
                .device_manager
                .mmio_platform_devices
                .gpio_pl061
                .as_ref()
                .ok_or(device_manager::FindDeviceError::DeviceNotFound)?
                .inner
                .clone();

            // Press the virtual power button. The device holds the line asserted until the
            // guest reads it back and then releases it itself, so there is nothing to time
            // out here: the press survives a paused vCPU and is delivered on resume, and it
            // is carried across a snapshot as part of the PL061 register state.
            gpio.lock()
                .expect("PL061 lock was poisoned")
                .trigger_power_button()
                .map_err(VmmError::PL061Error)?;

            Ok(())
        }
    }

    /// Saves the state of a paused Microvm.
    pub fn save_state(&mut self, vm_info: &VmInfo) -> Result<MicrovmState, MicrovmStateError> {
        // We need to save device state before saving KVM state.
        // Some devices, (at the time of writing this comment block device with async engine)
        // might modify the VirtIO transport and send an interrupt to the guest. If we save KVM
        // state before we save device state, that interrupt will never be delivered to the guest
        // upon resuming from the snapshot.
        let device_states = self.device_manager.save();
        let kvm_vm = self
            .vm
            .as_kvm()
            .ok_or_else(|| MicrovmStateError::NotAllowed("save_state requires KVM".into()))?;
        let mut vcpu_states = kvm_vm.save_vcpu_states()?;
        let kvm_state = kvm_vm.kvm().save_state();
        let mut vm_state = {
            #[cfg(target_arch = "x86_64")]
            {
                kvm_vm
                    .save_state()
                    .map_err(MicrovmStateError::SaveVmState)?
            }
            #[cfg(target_arch = "aarch64")]
            {
                let mpidrs = construct_kvm_mpidrs(&vcpu_states);

                kvm_vm
                    .save_state(&mpidrs)
                    .map_err(MicrovmStateError::SaveVmState)?
            }
        };
        kvm_vm.copy_deferred_clocks_to_snapshot(&mut vm_state, &mut vcpu_states);

        Ok(MicrovmState {
            vm_info: vm_info.clone(),
            kvm_state,
            vm_state,
            vcpu_states,
            device_states,
        })
    }

    /// Dumps CPU configuration.
    pub fn dump_cpu_config(&mut self) -> Result<Vec<CpuConfiguration>, DumpCpuConfigError> {
        let kvm_vm = self
            .vm
            .as_kvm()
            .ok_or_else(|| DumpCpuConfigError::NotAllowed("dump_cpu_config requires KVM".into()))?;
        kvm_vm.dump_cpu_config_states()
    }

    /// Updates the path of the host file backing the emulated block device with id `drive_id`.
    /// We update the disk image on the device and its virtio configuration.
    pub fn update_block_device_path(
        &mut self,
        drive_id: &str,
        path_on_host: String,
    ) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(drive_id, |block: &mut Block| {
                block.update_disk_image(path_on_host)
            })??;

        if let Some(enclave_vm) = self.vm.as_enclave() {
            // The host view is authoritative; an ioctl failure may leave the enclave mirror stale.
            self.device_manager
                .enclave_devices()
                .expect("enclave VM requires enclave virtio transport")
                .update_device_config(VirtioDeviceType::Block, drive_id, enclave_vm.enclave_fd())?;
        }
        Ok(())
    }

    /// Updates the rate limiter parameters for block device with `drive_id` id.
    pub fn update_block_rate_limiter(
        &mut self,
        drive_id: &str,
        rl_bytes: BucketUpdate,
        rl_ops: BucketUpdate,
    ) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(drive_id, |block: &mut Block| {
                block.update_rate_limiter(rl_bytes, rl_ops)
            })??;
        Ok(())
    }

    /// Updates the rate limiter parameters for block device with `drive_id` id.
    pub fn update_vhost_user_block_config(&mut self, drive_id: &str) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(drive_id, |block: &mut Block| block.update_config())??;
        Ok(())
    }

    /// Updates the rate limiter parameters for pmem device with `pmem_id` id.
    pub fn update_pmem_rate_limiter(
        &mut self,
        pmem_id: &str,
        rl_bytes: BucketUpdate,
        rl_ops: BucketUpdate,
    ) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(pmem_id, |pmem: &mut Pmem| {
                pmem.update_rate_limiter(rl_bytes, rl_ops)
            })?;
        Ok(())
    }

    /// Updates the rate limiter parameters for net device with `net_id` id.
    pub fn update_net_rate_limiters(
        &mut self,
        net_id: &str,
        rx_bytes: BucketUpdate,
        rx_ops: BucketUpdate,
        tx_bytes: BucketUpdate,
        tx_ops: BucketUpdate,
    ) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(net_id, |net: &mut Net| {
                net.patch_rate_limiters(rx_bytes, rx_ops, tx_bytes, tx_ops)
            })?;
        Ok(())
    }

    /// Returns a reference to the balloon device if present.
    pub fn balloon_config(&self) -> Result<BalloonConfig, VmmError> {
        let config = self
            .device_manager
            .with_virtio_device(BALLOON_DEV_ID, |dev: &mut Balloon| dev.config())?;
        Ok(config)
    }

    /// Returns the latest balloon statistics if they are enabled.
    pub fn latest_balloon_stats(&self) -> Result<BalloonStats, VmmError> {
        let stats = self
            .device_manager
            .with_virtio_device(BALLOON_DEV_ID, |dev: &mut Balloon| dev.latest_stats())??;
        Ok(stats)
    }

    /// Updates configuration for the balloon device target size.
    pub fn update_balloon_config(&mut self, amount_mib: u32) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(BALLOON_DEV_ID, |dev: &mut Balloon| {
                dev.update_size(amount_mib)
            })??;
        Ok(())
    }

    /// Updates configuration for the balloon device as described in `balloon_stats_update`.
    pub fn update_balloon_stats_config(
        &mut self,
        stats_polling_interval_s: u16,
    ) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(BALLOON_DEV_ID, |dev: &mut Balloon| {
                dev.update_stats_polling_interval(stats_polling_interval_s)
            })??;
        Ok(())
    }

    /// Returns the current state of the memory hotplug device.
    pub fn memory_hotplug_status(&self) -> Result<VirtioMemStatus, VmmError> {
        self.device_manager
            .with_virtio_device(VIRTIO_MEM_DEV_ID, |dev: &mut VirtioMem| dev.status())
            .map_err(VmmError::FindDeviceError)
    }

    /// Returns the current state of the memory hotplug device.
    pub fn update_memory_hotplug_size(&self, requested_size_mib: u32) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(VIRTIO_MEM_DEV_ID, |dev: &mut VirtioMem| {
                dev.update_requested_size(requested_size_mib)
            })
            .map_err(VmmError::FindDeviceError)??;
        Ok(())
    }

    /// Starts the balloon free page hinting run
    pub fn start_balloon_hinting(&mut self, cmd: StartHintingCmd) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(BALLOON_DEV_ID, |dev: &mut Balloon| dev.start_hinting(cmd))??;
        Ok(())
    }

    /// Retrieves the status of the balloon hinting run
    pub fn get_balloon_hinting_status(&mut self) -> Result<HintingStatus, VmmError> {
        let status = self
            .device_manager
            .with_virtio_device(BALLOON_DEV_ID, |dev: &mut Balloon| dev.get_hinting_status())??;
        Ok(status)
    }

    /// Stops the balloon free page hinting run
    pub fn stop_balloon_hinting(&mut self) -> Result<(), VmmError> {
        self.device_manager
            .with_virtio_device(BALLOON_DEV_ID, |dev: &mut Balloon| dev.stop_hinting())??;
        Ok(())
    }

    /// Signals Vmm to stop and exit.
    pub fn stop(&mut self, exit_code: FcExitCode) {
        info!("Vmm is stopping.");

        // Break the main event loop, propagating the Vmm exit-code.
        self.shutdown_exit_code = Some(exit_code);
    }

    /// Gets a reference to kvm-ioctls KvmVm
    #[cfg(feature = "gdb")]
    pub fn vm(&self) -> &Vm {
        &self.vm
    }

    /// Attaches a device after VM start
    #[inline]
    pub fn hotplug_device(
        &mut self,
        config: HotplugDeviceConfig,
        event_manager: &mut EventManager,
    ) -> Result<(), VmmActionError> {
        log_dev_preview_warning("PCI device hotplug", None);
        if let HotplugDeviceConfig::Block(block_config) = &config {
            self.machine_config
                .validate_num_queues(&block_config.drive_id, block_config.num_queues)?;
        }
        let is_vhost_user = config.is_vhost_user();
        self.device_manager
            .hotplug_device(&self.vm, config, event_manager)?;

        if is_vhost_user {
            self.can_create_diff_snapshots = false;
        }
        Ok(())
    }

    /// Attaches a passthrough device after VM start
    pub fn hotplug_passthrough_device(
        &mut self,
        config: DevicePassthroughConfig,
    ) -> Result<(), VmmActionError> {
        log_dev_preview_warning("device passthrough hotplug", None);
        let kvm_vm = self
            .vm
            .as_kvm()
            .ok_or_else(|| VmmActionError::NotSupported("Operation requires KVM".to_string()))?;
        self.device_manager
            .hotplug_passthrough_device(kvm_vm, config)?;

        self.can_create_diff_snapshots = false;
        Ok(())
    }

    /// Detaches a device after VM start
    #[inline]
    pub fn hot_unplug_device(
        &mut self,
        device_id: VirtioDeviceId,
        event_manager: &mut EventManager,
        force: bool,
    ) -> Result<(), VmmActionError> {
        log_dev_preview_warning("PCI device hot-unplug", None);
        let kvm_vm = self
            .vm
            .as_kvm()
            .ok_or_else(|| VmmActionError::NotSupported("Operation requires KVM".to_string()))?
            .clone();
        self.device_manager
            .hot_unplug_device(kvm_vm, device_id, event_manager, force)
    }

    /// Detaches a passthrough device after VM start
    pub fn hot_unplug_passthrough_device(
        &mut self,
        id: String,
        force: bool,
    ) -> Result<(), VmmActionError> {
        log_dev_preview_warning("device passthrough hot-unplug", None);
        let kvm_vm = self
            .vm
            .as_kvm()
            .ok_or_else(|| VmmActionError::NotSupported("Operation requires KVM".to_string()))?;
        self.device_manager
            .hot_unplug_passthrough_device(kvm_vm, id, force)
    }

    /// Remove any devices that the guest acknowledged that they can go.
    pub fn complete_hotplug_removals(&mut self, event_manager: &mut EventManager) {
        if let Some(kvm_vm) = self.vm.as_kvm() {
            self.device_manager
                .complete_hotplug_removals(kvm_vm, event_manager);
        }
    }
}

/// Process the content of the MPIDR_EL1 register in order to be able to pass it to KVM
///
/// The kernel expects to find the four affinity levels of the MPIDR in the first 32 bits of the
/// VGIC register attribute:
/// https://elixir.free-electrons.com/linux/v4.14.203/source/virt/kvm/arm/vgic/vgic-kvm-device.c#L445.
///
/// The format of the MPIDR_EL1 register is:
/// | 39 .... 32 | 31 .... 24 | 23 .... 16 | 15 .... 8 | 7 .... 0 |
/// |    Aff3    |    Other   |    Aff2    |    Aff1   |   Aff0   |
///
/// The KVM mpidr format is:
/// | 63 .... 56 | 55 .... 48 | 47 .... 40 | 39 .... 32 |
/// |    Aff3    |    Aff2    |    Aff1    |    Aff0    |
/// As specified in the linux kernel: Documentation/virt/kvm/devices/arm-vgic-v3.rst
#[cfg(target_arch = "aarch64")]
fn construct_kvm_mpidrs(vcpu_states: &[VcpuState]) -> Vec<u64> {
    vcpu_states
        .iter()
        .map(|state| {
            let cpu_affid = ((state.mpidr & 0xFF_0000_0000) >> 8) | (state.mpidr & 0xFF_FFFF);
            cpu_affid << 32
        })
        .collect()
}

impl Drop for Vmm {
    fn drop(&mut self) {
        if let Some(kvm_vm) = self.vm.as_kvm() {
            info!("Killing vCPU threads");
            kvm_vm.shutdown_vcpus();
        }

        // If the guest exited immediately after writing PANICKED (e.g. panic=-1 with
        // panic_action=none), vcpus_exit_evt may have ended the event loop before
        // pvpanic_evt was dispatched. Drain it here before writing the final metrics.
        if self.drain_pvpanic_evt() {
            Self::record_guest_panic();
        }

        // The devices go with the Vmm; commit the dirty pages before dropping them.
        self.device_manager.commit_dirty();

        if let Err(err) = std::io::stdin().lock().set_canon_mode() {
            warn!("Cannot set canonical mode for the terminal. {:?}", err);
        }

        // Write the metrics before exiting.
        if let Err(err) = METRICS.write() {
            error!("Failed to write metrics while stopping: {}", err);
        }

        if let Some(kvm_vm) = self.vm.as_kvm()
            && !kvm_vm.vcpus_handles().is_empty()
        {
            error!("Failed to tear down Vmm: the vcpu threads have not finished execution.");
        }
    }
}

impl MutEventSubscriber for Vmm {
    /// Handle a read event (EPOLLIN).
    fn process(&mut self, event: Events, _: &mut EventOps) {
        let source = event.fd();
        let event_set = event.event_set();

        // We can't call complete_hotplug_removals() here because we have no
        // reference to the EventManager. Simply drain the eventfd so it stops
        // firing. complete_hotplug_removals() is called in the VMM event loop.
        if let Some(evt) = self.device_manager.hotplug_completion_evt()
            && source == evt.as_raw_fd()
            && event_set == EventSet::IN
        {
            let _ = evt.read();
            return;
        }

        if let Some(evt) = self.device_manager.pvpanic_evt()
            && source == evt.as_raw_fd()
            && event_set == EventSet::IN
        {
            if self.drain_pvpanic_evt() {
                Self::record_guest_panic();
                if self.device_manager.pvpanic_action() == Some(PvPanicAction::Pause)
                    && let Err(err) = self.pause_vm()
                {
                    error!("Failed to pause microVM after guest panic: {err}");
                }
                Self::flush_panic_metrics();
            }
            return;
        }

        match &self.vm {
            Vm::Kvm(kvm_vm) => {
                if source == kvm_vm.vcpus_exit_evt().as_raw_fd() && event_set == EventSet::IN {
                    // Exit event handling should never do anything more than call 'self.stop()'.
                    let _ = kvm_vm.vcpus_exit_evt().read();

                    let exit_code = 'exit_code: {
                        // Query each vcpu for their exit_code.
                        let handles = kvm_vm.vcpus_handles();
                        for handle in handles.iter() {
                            // Drain all vcpu responses that are pending from this vcpu
                            // until we find an exit status.
                            for response in handle.response_receiver().try_iter() {
                                if let VcpuResponse::Exited(status) = response {
                                    // It could be that some vcpus exited successfully while
                                    // others errored out. Thus make sure that error exits from
                                    // one vcpu always takes precedence over "ok" exits
                                    if status != FcExitCode::Ok {
                                        break 'exit_code status;
                                    }
                                }
                            }
                        }

                        // No CPUs exited with error status code, report "Ok"
                        FcExitCode::Ok
                    };
                    self.stop(exit_code);
                } else {
                    error!("Spurious EventManager event for handler: Vmm");
                }
            }
            Vm::Enclave(enclave_vm) => {
                if source != enclave_vm.enclave_raw_fd() {
                    error!(
                        "Spurious EventManager event for handler: Vmm (fd={}, event_set={:?})",
                        source, event_set
                    );
                    return;
                }
                // Final serial drain before stopping, so a crash right after
                // boot still reaches the log.
                enclave_vm.flush_console();
                if event_set.contains(EventSet::ERROR) {
                    error!("Enclave exited with error (event_set={event_set:?})");
                    self.stop(FcExitCode::GenericError);
                } else if event_set.contains(EventSet::HANG_UP) || event_set.contains(EventSet::IN)
                {
                    info!("Enclave exited (event_set={event_set:?})");
                    self.stop(FcExitCode::Ok);
                } else {
                    debug!("Unhandled enclave fd event set {event_set:?}; not stopping");
                }
            }
        }
    }

    fn init(&mut self, ops: &mut EventOps) {
        match &self.vm {
            Vm::Kvm(kvm_vm) => {
                if let Err(err) = ops.add(Events::new(kvm_vm.vcpus_exit_evt(), EventSet::IN)) {
                    error!("Failed to register vmm exit event: {}", err);
                }
            }
            Vm::Enclave(enclave_vm) => {
                if let Err(err) = ops.add(Events::new_raw(
                    enclave_vm.enclave_raw_fd(),
                    EventSet::IN | EventSet::HANG_UP | EventSet::ERROR,
                )) {
                    error!("Failed to register enclave fd event: {}", err);
                }
            }
        }
        if let Some(evt) = self.device_manager.hotplug_completion_evt()
            && let Err(err) = ops.add(Events::new(evt, EventSet::IN))
        {
            error!("Failed to register hot-unplug completion event: {}", err);
        }
        if let Some(evt) = self.device_manager.pvpanic_evt()
            && let Err(err) = ops.add(Events::new(evt, EventSet::IN))
        {
            error!("Failed to register pvpanic event: {err}");
            self.stop(FcExitCode::GenericError);
        }
    }
}

impl Vmm {
    fn drain_pvpanic_evt(&self) -> bool {
        self.device_manager
            .pvpanic_evt()
            .is_some_and(|evt| evt.read().is_ok())
    }

    fn record_guest_panic() {
        warn!("Guest kernel panicked");
        METRICS.vmm.guest_panic_count.store(1);
    }

    fn flush_panic_metrics() {
        if let Err(err) = METRICS.write() {
            METRICS.logger.missed_metrics_count.inc();
            error!("Failed to write metrics after guest panic: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::tests::default_vmm;

    #[test]
    fn test_pending_pvpanic_drained_on_pause_and_drop() {
        let mut vmm = default_vmm();
        let vm = vmm.vm.as_kvm().unwrap();
        vmm.device_manager
            .attach_pvpanic_device(vm, PvPanicAction::Pause)
            .unwrap();

        // Cover a guest panic signaled while an API Pause is in flight: pause_vm()
        // must drain the unread eventfd once vCPUs stop so the report is not delayed
        // until Resume (which would also immediately re-pause the VM).
        vmm.device_manager.pvpanic_evt().unwrap().write(1).unwrap();
        METRICS.vmm.guest_panic_count.store(0);
        vmm.pause_vm().unwrap();
        assert_eq!(vmm.instance_info.state, VmState::Paused);
        assert_eq!(METRICS.vmm.guest_panic_count.fetch(), 1);
        vmm.device_manager
            .pvpanic_evt()
            .unwrap()
            .read()
            .unwrap_err();

        // Cover a guest panic immediately followed by VM exit (e.g. panic=-1 with
        // panic_action=none) where vcpus_exit_evt stops the loop before pvpanic_evt
        // is dispatched: Drop must record the pending panic before final metrics flush.
        vmm.device_manager.pvpanic_evt().unwrap().write(1).unwrap();
        METRICS.vmm.guest_panic_count.store(0);
        drop(vmm);
        assert_eq!(METRICS.vmm.guest_panic_count.fetch(), 1);
        METRICS.vmm.guest_panic_count.store(0);
    }

    #[test]
    fn test_resume_running_vm_does_not_wake_paused_vcpu() {
        let vm = Arc::new(crate::vstate::vm::tests::setup_vm_with_memory(
            crate::utils::mib_to_bytes(128),
        ));
        let mut vcpus = vm.create_vcpus(1).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handle = vcpus
            .pop()
            .unwrap()
            .start_threaded(&vm, Arc::new(Vec::new()), barrier.clone())
            .unwrap();
        vm.vcpus_handles().push(handle);
        barrier.wait();

        let mut vmm = Vmm {
            instance_info: InstanceInfo {
                state: VmState::Running,
                ..InstanceInfo::default()
            },
            machine_config: MachineConfig::default(),
            boot_source_config: BootSourceConfig::default(),
            shutdown_exit_code: None,
            vm: Vm::Kvm(vm),
            device_manager: crate::device_manager::tests::default_device_manager(),
            can_create_diff_snapshots: true,
        };

        // Simulates a vCPU that self-paused on a pvpanic write while `Vmm` is still
        // `Running`: a concurrent `resume_vm()` must return early without sending
        // `VcpuEvent::Resume` to the vCPU thread.
        vmm.resume_vm().unwrap();

        // A paused vCPU handles `DumpCpuConfig` in `Vcpu::paused()`, whereas a
        // running vCPU rejects it with `NotAllowed` (or exits if unconfigured).
        {
            let mut handles = vmm.vm.as_kvm().unwrap().vcpus_handles();
            handles[0].send_event(VcpuEvent::DumpCpuConfig).unwrap();
            assert!(!matches!(
                handles[0].response_receiver().recv().unwrap(),
                VcpuResponse::NotAllowed(_) | VcpuResponse::Exited(_)
            ));
        }
    }
}
