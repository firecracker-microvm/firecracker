// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use acpi::ACPIDeviceManager;
#[cfg(target_arch = "x86_64")]
use acpi_tables::Aml;
use event_manager::{MutEventSubscriber, SubscriberOps};
#[cfg(target_arch = "x86_64")]
use legacy::{LegacyDeviceError, PortIODeviceManager};
use linux_loader::loader::Cmdline;
use mmio::{MMIOPlatformDevices, MMIOVirtioDevices, MmioError};
use pci_mngr::{PciDevices, PciDevicesConstructorArgs, PciManagerError, PciPlacement};
use persist::{
    MMIODevManagerConstructorArgs, MMIOPlatformDevicesConstructorArgs, MMIOPlatformDevicesState,
};
use serde::{Deserialize, Serialize};
use utils::time::TimestampUs;
use vm_superio::serial;
use vmm_sys_util::eventfd::EventFd;

use crate::EventManager;
use crate::device_manager::acpi::ACPIDeviceError;
use crate::device_manager::nitro_enclave::NeDevices;
#[cfg(target_arch = "x86_64")]
use crate::devices::legacy::I8042Device;
use crate::devices::legacy::SerialDevice;
use crate::devices::legacy::serial::{SerialOut, SerialOutInner};
#[cfg(target_arch = "aarch64")]
use crate::devices::legacy::{PL061Device, PL061Error, RTCDevice};
use crate::devices::pseudo::BootTimer;
use crate::devices::virtio::ActivateError;
use crate::devices::virtio::balloon::BalloonError;
use crate::devices::virtio::block::BlockError;
use crate::devices::virtio::block::device::Block;
use crate::devices::virtio::device::{VirtioDevice, VirtioDeviceId, VirtioDeviceType};
use crate::devices::virtio::mem::persist::VirtioMemPersistError;
use crate::devices::virtio::net::Net;
use crate::devices::virtio::net::persist::NetPersistError;
use crate::devices::virtio::pmem::device::Pmem;
use crate::devices::virtio::pmem::persist::{PmemConstructorArgs, PmemPersistError, PmemState};
use crate::devices::virtio::rng::persist::EntropyPersistError;
use crate::devices::virtio::vsock::{VsockError, VsockUnixBackendError};
use crate::logger::{info, warn};
use crate::nitro_enclave::enclave_vm::EnclaveVm;
use crate::pci::bus::MAX_PCI_BUSES;
use crate::rate_limiter::TokenBucket;
use crate::resources::{ResourcesError, VmResources};
use crate::rpc_interface::VmmActionError;
use crate::seccomp::BpfProgram;
use crate::snapshot::Persist;
use crate::utils::{open_file_nonblock, set_stdout_nonblocking};
use crate::vmm_config::HotplugDeviceConfig;
use crate::vmm_config::device_passthrough::DevicePassthroughConfig;
use crate::vmm_config::drive::{BlockDeviceConfig, DriveError, FileEngineType};
use crate::vmm_config::mmds::MmdsConfigError;
use crate::vmm_config::net::{NetBuilder, NetworkInterfaceConfig, NetworkInterfaceError};
use crate::vmm_config::pmem::{PmemConfig, PmemConfigError};
use crate::vstate::bus::BusError;
use crate::vstate::memory::GuestMemoryMmap;
use crate::vstate::vm::{KvmVm, Vm};

/// ACPI device manager.
pub mod acpi;
/// Legacy Device Manager.
pub mod legacy;
/// Memory Mapped I/O Manager.
pub mod mmio;
/// Nitro Enclave device manager.
pub mod nitro_enclave;
/// PCIe device manager
pub mod pci_mngr;
/// Device managers (de)serialization support.
pub mod persist;

#[derive(Debug, thiserror::Error, displaydoc::Display)]
/// Error while creating a new [`DeviceManager`]
pub enum DeviceManagerCreateError {
    /// Error with EventFd: {0}
    EventFd(#[from] std::io::Error),
    #[cfg(target_arch = "x86_64")]
    /// Legacy device manager error: {0}
    PortIOError(#[from] LegacyDeviceError),
    /// PCI device manager error: {0}
    PciDeviceManager(#[from] PciManagerError),
    /// Resource allocator error: {0}
    ResourceAllocator(#[from] vm_allocator::Error),
}

#[derive(Debug, thiserror::Error, displaydoc::Display)]
/// Error while attaching a VirtIO device
pub enum AttachDeviceError {
    /// MMIO transport error: {0}
    MmioTransport(#[from] MmioError),
    /// Error inserting device in bus: {0}
    Bus(#[from] BusError),
    /// Error while registering ACPI with KVM: {0}
    AttachAcpiDevice(#[from] ACPIDeviceError),
    #[cfg(target_arch = "aarch64")]
    /// Cmdline error
    Cmdline,
    #[cfg(target_arch = "aarch64")]
    /// Error creating serial device: {0}
    CreateSerial(#[from] std::io::Error),
    #[cfg(target_arch = "aarch64")]
    /// Error creating PL061 GPIO device: {0}
    CreateGpioPl061(#[from] PL061Error),
    /// Error attach PCI device: {0}
    PciTransport(#[from] PciManagerError),
    /// Error attach Nitro Enclave device: {0}
    EnclaveTransport(#[from] nitro_enclave::NeDeviceError),
    /// Operation not supported on this VM type
    NotSupported,
}

#[derive(Debug, thiserror::Error, displaydoc::Display)]
/// Error while searching for a VirtIO device
pub enum FindDeviceError {
    /// Device not found
    DeviceNotFound,
}

#[derive(Debug, Default)]
/// A manager of all peripheral devices of Firecracker
pub struct DeviceManager {
    /// MMIO Platform devices (non-virtio)
    pub mmio_platform_devices: MMIOPlatformDevices,
    #[cfg(target_arch = "x86_64")]
    /// Legacy devices (`None` if not initialized)
    pub legacy_devices: Option<PortIODeviceManager>,
    /// ACPI devices
    pub acpi_devices: ACPIDeviceManager,
    /// Virtio devices (MMIO, PCI, or Nitro Enclave)
    pub virtio_devices: VirtioDevices,
    /// Seccomp filter installed on block worker threads
    pub blk_worker_filter: Option<Arc<BpfProgram>>,
    /// Whether a drive that uses the Async io engine can be hot-plugged: the seccomp filters have
    /// to allow the io_uring it needs, as they also do with `--no-seccomp` and when they are
    /// custom ones that do not tag their io_uring rules. It is for the builder to say, once it
    /// knows the seccomp features of the microVM. No such drive is accepted before that.
    pub async_io_allowed: bool,
}

fn device_passthrough_incompatibility_error(dev_type: VirtioDeviceType) -> Option<ResourcesError> {
    match dev_type {
        VirtioDeviceType::Balloon => Some(ResourcesError::DevicePassthroughWithBalloon),
        VirtioDeviceType::Mem => Some(ResourcesError::DevicePassthroughWithMemHotplug),
        VirtioDeviceType::Pmem => Some(ResourcesError::DevicePassthroughWithPmem),
        _ => None,
    }
}

impl DeviceManager {
    /// Sets up the serial device.
    fn setup_serial_device(
        event_manager: &mut EventManager,
        output: Option<&PathBuf>,
        state: Option<&serial::SerialState>,
        rate_limiter: Option<TokenBucket>,
    ) -> Result<Arc<Mutex<SerialDevice>>, std::io::Error> {
        let (serial_in, serial_out) = match output {
            Some(path) => (
                None,
                SerialOut::new(
                    SerialOutInner::File(open_file_nonblock(path)?),
                    rate_limiter,
                ),
            ),
            None => {
                set_stdout_nonblocking();

                (
                    Some(std::io::stdin()),
                    SerialOut::new(SerialOutInner::Stdout(std::io::stdout()), rate_limiter),
                )
            }
        };

        let serial = Arc::new(Mutex::new(SerialDevice::new(serial_in, serial_out, state)?));
        event_manager.add_subscriber(serial.clone());
        Ok(serial)
    }

    fn serial_state(&self) -> Option<persist::SerialState> {
        #[cfg(target_arch = "aarch64")]
        {
            self.mmio_platform_devices.serial.as_ref().map(|device| {
                let locked = device.inner.lock().expect("Poisoned lock");
                locked.serial.state().into()
            })
        }

        #[cfg(target_arch = "x86_64")]
        {
            self.legacy_devices.as_ref().map(|legacy| {
                legacy
                    .stdio_serial
                    .lock()
                    .expect("Poisoned lock")
                    .serial
                    .state()
                    .into()
            })
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn create_legacy_devices(
        event_manager: &mut EventManager,
        vcpus_exit_evt: &EventFd,
        vm: &KvmVm,
        serial_output: Option<&PathBuf>,
        serial_state: Option<&serial::SerialState>,
        serial_rate_limiter: Option<TokenBucket>,
    ) -> Result<PortIODeviceManager, DeviceManagerCreateError> {
        // Create serial device
        let serial = Self::setup_serial_device(
            event_manager,
            serial_output,
            serial_state,
            serial_rate_limiter,
        )?;
        let reset_evt = vcpus_exit_evt
            .try_clone()
            .map_err(DeviceManagerCreateError::EventFd)?;
        // Create keyboard emulator for reset event
        let i8042 = Arc::new(Mutex::new(I8042Device::new(reset_evt)?));

        // create pio dev manager with legacy devices
        let mut legacy_devices = PortIODeviceManager {
            stdio_serial: serial,
            i8042,
        };
        legacy_devices.register_devices(vm)?;
        Ok(legacy_devices)
    }

    #[cfg_attr(target_arch = "aarch64", allow(unused))]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event_manager: &mut EventManager,
        vcpus_exit_evt: &EventFd,
        vm: &Arc<KvmVm>,
        serial_output: Option<&PathBuf>,
        serial_rate_limiter: Option<TokenBucket>,
        pci_enabled: bool,
        pcie_hotplug_ports: u8,
        blk_worker_filter: Option<Arc<BpfProgram>>,
    ) -> Result<Self, DeviceManagerCreateError> {
        #[cfg(target_arch = "x86_64")]
        let legacy_devices = Self::create_legacy_devices(
            event_manager,
            vcpus_exit_evt,
            vm,
            serial_output,
            None,
            serial_rate_limiter,
        )?;

        Ok(DeviceManager {
            mmio_platform_devices: MMIOPlatformDevices::new(),
            #[cfg(target_arch = "x86_64")]
            legacy_devices: Some(legacy_devices),
            acpi_devices: ACPIDeviceManager::default(),
            virtio_devices: Self::create_virtio_devices(pci_enabled, vm, pcie_hotplug_ports)?,
            blk_worker_filter,
            async_io_allowed: false,
        })
    }

    fn create_virtio_devices(
        pci_enabled: bool,
        vm: &Arc<KvmVm>,
        pcie_hotplug_ports: u8,
    ) -> Result<VirtioDevices, PciManagerError> {
        if pci_enabled {
            Ok(VirtioDevices::Pci(PciDevices::new(vm, pcie_hotplug_ports)?))
        } else {
            Ok(VirtioDevices::Mmio(MMIOVirtioDevices::new()))
        }
    }

    /// Attach the configured number of PCIe root ports.
    pub(crate) fn attach_root_ports(&mut self, vm: &Arc<KvmVm>) -> Result<(), AttachDeviceError> {
        match &mut self.virtio_devices {
            VirtioDevices::Pci(pci_devices) => pci_devices
                .attach_root_ports(vm)
                .map_err(AttachDeviceError::from),
            // The option cannot be set without PCI enabled, and an enclave's root
            // ports come from the NE hypervisor.
            VirtioDevices::Mmio(_) | VirtioDevices::Enclave(_) => Ok(()),
        }
    }

    /// Attaches a boot-time VirtioDevice device to the device and event managers.
    pub(crate) fn attach_boot_virtio_device<
        T: 'static + VirtioDevice + MutEventSubscriber + Debug,
    >(
        &mut self,
        vm: &Vm,
        id: String,
        device: Arc<Mutex<T>>,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        is_vhost_user: bool,
    ) -> Result<(), AttachDeviceError> {
        let vm = vm.as_kvm().ok_or(AttachDeviceError::NotSupported)?;
        match &mut self.virtio_devices {
            VirtioDevices::Mmio(mmio_devices) => mmio_devices
                .attach_mmio_virtio_device(vm, id, device, cmdline, event_manager, is_vhost_user)
                .map_err(AttachDeviceError::from),
            VirtioDevices::Pci(pci_devices) => pci_devices
                .attach_pci_virtio_device(vm, id, device, event_manager, PciPlacement::PrimaryBus)
                .map_err(AttachDeviceError::from),
            // Unreachable in practice: enclave VMs fail the as_kvm() check above.
            VirtioDevices::Enclave(_) => Err(AttachDeviceError::NotSupported),
        }
    }

    /// Attaches a [`BootTimer`] to the VM
    pub(crate) fn attach_boot_timer_device(
        &mut self,
        vm: &KvmVm,
        request_ts: TimestampUs,
    ) -> Result<(), AttachDeviceError> {
        let boot_timer = Arc::new(Mutex::new(BootTimer::new(request_ts)));

        self.mmio_platform_devices
            .register_mmio_boot_timer(&vm.common.mmio_bus, boot_timer)?;

        Ok(())
    }

    pub(crate) fn attach_vmgenid_device(&mut self, vm: &KvmVm) -> Result<(), AttachDeviceError> {
        self.acpi_devices.attach_vmgenid(vm)?;
        self.acpi_devices.activate_vmgenid(vm)?;
        Ok(())
    }

    pub(crate) fn attach_vmclock_device(&mut self, vm: &KvmVm) -> Result<(), AttachDeviceError> {
        self.acpi_devices.attach_vmclock(vm)?;
        self.acpi_devices.activate_vmclock(vm)?;
        Ok(())
    }

    pub fn attach_vfio_device(
        &mut self,
        vm: &Arc<KvmVm>,
        config: DevicePassthroughConfig,
    ) -> Result<(), AttachDeviceError> {
        match &mut self.virtio_devices {
            VirtioDevices::Mmio(_) | VirtioDevices::Enclave(_) => {
                Err(AttachDeviceError::NotSupported)
            }
            VirtioDevices::Pci(devices) => {
                _ = devices.attach_vfio_device(vm, config, PciPlacement::PrimaryBus)?;
                Ok(())
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn append_aml_bytes(
        &self,
        dsdt_data: &mut Vec<u8>,
    ) -> Result<(), acpi_tables::aml::AmlError> {
        match &self.virtio_devices {
            VirtioDevices::Mmio(devices) => devices.append_aml_bytes(dsdt_data)?,
            VirtioDevices::Pci(devices) => devices.append_aml_bytes(dsdt_data)?,
            VirtioDevices::Enclave(_) => (),
        }

        self.acpi_devices.append_aml_bytes(dsdt_data)
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn mmio_virtio_devices(&self) -> Option<&MMIOVirtioDevices> {
        match &self.virtio_devices {
            VirtioDevices::Mmio(mmio_devices) => Some(mmio_devices),
            VirtioDevices::Pci(_) | VirtioDevices::Enclave(_) => None,
        }
    }

    pub(crate) fn pci_devices(&self) -> Option<&PciDevices> {
        match &self.virtio_devices {
            VirtioDevices::Pci(pci_devices) => Some(pci_devices),
            VirtioDevices::Mmio(_) | VirtioDevices::Enclave(_) => None,
        }
    }

    pub(crate) fn enclave_devices(&mut self) -> Option<&mut NeDevices> {
        match &mut self.virtio_devices {
            VirtioDevices::Enclave(enclave_devices) => Some(enclave_devices),
            VirtioDevices::Mmio(_) | VirtioDevices::Pci(_) => None,
        }
    }

    /// Attaches a boot-time VirtioDevice over the Nitro Enclave transport.
    pub(crate) fn attach_ne_virtio_device(
        &mut self,
        device: Arc<Mutex<dyn VirtioDevice>>,
        enclave_vm: &EnclaveVm,
        event_manager: &mut EventManager,
    ) -> Result<(), AttachDeviceError> {
        if let Some(enclave_devices) = self.enclave_devices() {
            enclave_devices
                .attach_ne_virtio_device(device, enclave_vm, event_manager)
                .map_err(AttachDeviceError::from)
        } else {
            Err(AttachDeviceError::NotSupported)
        }
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn attach_legacy_devices_aarch64(
        &mut self,
        vm: &KvmVm,
        event_manager: &mut EventManager,
        cmdline: &mut Cmdline,
        serial_out_path: Option<&PathBuf>,
        serial_rate_limiter: Option<TokenBucket>,
    ) -> Result<(), AttachDeviceError> {
        // Serial device setup.
        let cmdline_contains_console = cmdline
            .as_cstring()
            .map_err(|_| AttachDeviceError::Cmdline)?
            .into_string()
            .map_err(|_| AttachDeviceError::Cmdline)?
            .contains("console=");

        if cmdline_contains_console {
            let serial = Self::setup_serial_device(
                event_manager,
                serial_out_path,
                None,
                serial_rate_limiter,
            )?;
            self.mmio_platform_devices
                .register_mmio_serial(vm, serial, None)?;
            self.mmio_platform_devices
                .add_mmio_serial_to_cmdline(cmdline)?;
        }

        let rtc = Arc::new(Mutex::new(RTCDevice::new()));
        self.mmio_platform_devices
            .register_mmio_rtc(vm, rtc, None)?;
        let gpio_pl061 = Arc::new(Mutex::new(PL061Device::new()?));
        self.mmio_platform_devices
            .register_mmio_gpio_pl061(vm, gpio_pl061, None)?;
        Ok(())
    }

    /// Artificially kick VirtIO devices as if they had external events.
    pub fn kick_virtio_devices(&self) {
        info!("Artificially kick devices");
        self.for_each_virtio_device_mut(|_, device| device.kick());
    }

    /// Marks dirty the queue memory the VirtIO devices wrote since the last call.
    pub fn commit_dirty(&self) {
        self.for_each_virtio_device(|_, device| device.commit_dirty());
    }

    /// Get a VirtIO device of type `virtio_type` with ID `device_id`
    pub fn get_virtio_device(
        &self,
        device_type: VirtioDeviceType,
        device_id: &str,
    ) -> Option<Arc<Mutex<dyn VirtioDevice>>> {
        match &self.virtio_devices {
            VirtioDevices::Mmio(devices) => devices.get_device(device_type, device_id),
            VirtioDevices::Pci(devices) => devices.get_device(device_type, device_id),
            VirtioDevices::Enclave(devices) => devices.get_device(device_type, device_id),
        }
    }

    /// Run fn `f()` for the virtio device matching `virtio_type` and `id`.
    pub fn with_virtio_device<T, F, R>(&self, id: &str, f: F) -> Result<R, FindDeviceError>
    where
        T: VirtioDevice + 'static + Debug,
        F: FnOnce(&mut T) -> R,
    {
        if let Some(device) = self.get_virtio_device(T::const_device_type(), id) {
            let mut dev = device.lock().expect("Poisoned lock");
            Ok(f(dev
                .as_mut_any()
                .downcast_mut::<T>()
                .expect("Invalid device for a given device type")))
        } else {
            Err(FindDeviceError::DeviceNotFound)
        }
    }

    /// Run fn `f()` on all virtio devices
    pub fn for_each_virtio_device(&self, mut f: impl FnMut(VirtioDeviceType, &dyn VirtioDevice)) {
        match &self.virtio_devices {
            VirtioDevices::Mmio(mmio_devices) => mmio_devices.for_each_virtio_device(&mut f),
            VirtioDevices::Pci(pci_devices) => pci_devices.for_each_virtio_device(&mut f),
            VirtioDevices::Enclave(enclave_devices) => {
                enclave_devices.for_each_virtio_device(&mut f);
            }
        }
    }

    fn for_each_virtio_device_mut(
        &self,
        mut f: impl FnMut(VirtioDeviceType, &mut dyn VirtioDevice),
    ) {
        match &self.virtio_devices {
            VirtioDevices::Mmio(mmio_devices) => {
                mmio_devices.for_each_virtio_device_mut(&mut f);
            }
            VirtioDevices::Pci(pci_devices) => {
                pci_devices.for_each_virtio_device_mut(&mut f);
            }
            VirtioDevices::Enclave(enclave_devices) => {
                enclave_devices.for_each_virtio_device_mut(&mut f);
            }
        }
    }

    /// Attaches a device after VM start
    pub fn hotplug_device(
        &mut self,
        vm: &Vm,
        config: HotplugDeviceConfig,
        event_manager: &mut EventManager,
    ) -> Result<(), VmmActionError> {
        let dev_type = config.device_type();
        if let Some(err) = device_passthrough_incompatibility_error(dev_type)
            && let Some(pci_devices) = self.pci_devices()
            && !pci_devices.vfio_devices.is_empty()
        {
            return Err(VmmActionError::IncompatibleDeviceConfiguration(err));
        }

        let dev_id = config.device_id().to_string();
        let device_id = (dev_type, dev_id.clone());

        match &self.virtio_devices {
            VirtioDevices::Pci(pci_devices) => {
                if pci_devices.contains_virtio_device(&device_id) {
                    return Err(VmmActionError::DeviceIdInUse);
                }
            }
            VirtioDevices::Enclave(enclave_devices) => {
                let enclave_vm = vm
                    .as_enclave()
                    .expect("Enclave virtio transport requires enclave VM");

                if !enclave_vm.hotplug_enabled() {
                    return Err(VmmActionError::NotSupported(
                        "Device hotplug requires the enclave to be started with hotplug_mode"
                            .to_string(),
                    ));
                }
                if enclave_devices.contains_virtio_device(&device_id) {
                    return Err(VmmActionError::DeviceIdInUse);
                }
            }
            VirtioDevices::Mmio(_) => return Err(VmmActionError::PciNotEnabled),
        }

        if let Some(kvm_vm) = vm.as_kvm()
            && config.is_vhost_user()
            && !kvm_vm.vhost_user_memory_shareable()
        {
            return Err(VmmActionError::NotSupported(
                "vhost-user hotplug requires guest memory that a backend can map shared and that \
                 no page fault handler serves, for example a microVM booted with a vhost-user \
                 device"
                    .to_string(),
            ));
        }

        // Settle where the device goes before building it: a device that no root port can take
        // is not worth building. The port stays free until the device is attached, as nothing
        // else has access to the device manager meanwhile.
        let sbdf = self
            .pci_devices()
            .map(|pci_devices| pci_devices.next_sbdf(PciPlacement::SecondaryBus))
            .transpose()?;

        let device = match config {
            HotplugDeviceConfig::Block(cfg) => self.hotplug_make_block(cfg)?,
            HotplugDeviceConfig::Pmem(cfg) => {
                let kvm_vm = vm.as_kvm().ok_or_else(|| {
                    VmmActionError::NotSupported(
                        "pmem hot-add is not supported for enclaves".to_string(),
                    )
                })?;
                Self::hotplug_make_pmem(kvm_vm.clone(), cfg)?
            }
            HotplugDeviceConfig::Net(cfg) => self.hotplug_make_net(cfg)?,
        };

        match &mut self.virtio_devices {
            VirtioDevices::Pci(pci_devices) => {
                let kvm_vm = vm.as_kvm().expect("PCI virtio transport requires KVM VM");
                let sbdf = sbdf.expect("PCI virtio transport chose the address of the device");
                pci_devices
                    .hotplug_virtio_device_at(kvm_vm, dev_id, device, event_manager, sbdf)
                    .map_err(VmmActionError::PciManager)
            }
            VirtioDevices::Enclave(ne_devices) => {
                let enclave_vm = vm
                    .as_enclave()
                    .expect("Enclave virtio transport requires enclave VM");
                ne_devices
                    .attach_ne_virtio_device(device, enclave_vm, event_manager)
                    .map_err(VmmActionError::NeDevice)
            }
            VirtioDevices::Mmio(_) => Err(VmmActionError::PciNotEnabled),
        }
    }

    /// Attaches a passthrough device after VM start
    pub fn hotplug_passthrough_device(
        &mut self,
        vm: &Arc<KvmVm>,
        config: DevicePassthroughConfig,
    ) -> Result<(), VmmActionError> {
        let VirtioDevices::Pci(pci_devices) = &mut self.virtio_devices else {
            return Err(VmmActionError::PciNotEnabled);
        };

        if let Some(err) = pci_devices
            .virtio_devices
            .keys()
            .find_map(|(dev_type, _)| device_passthrough_incompatibility_error(*dev_type))
        {
            return Err(VmmActionError::IncompatibleDeviceConfiguration(err));
        }

        pci_devices.hotplug_vfio_device(vm, config)?;

        Ok(())
    }

    fn hotplug_make_block(
        &self,
        config: BlockDeviceConfig,
    ) -> Result<Arc<Mutex<dyn VirtioDevice>>, VmmActionError> {
        if config.is_root_device {
            return Err(DriveError::RootBlockDeviceAlreadyAdded.into());
        }
        if !self.async_io_allowed && config.file_engine_type == Some(FileEngineType::Async) {
            return Err(VmmActionError::AsyncDriveHotplugNotEnabled);
        }

        let mut block = Block::new(config).map_err(DriveError::CreateBlockDevice)?;
        block
            .spawn_worker(self.blk_worker_filter.clone())
            .map_err(DriveError::CreateBlockDevice)?;

        Ok(Arc::new(Mutex::new(block)))
    }

    fn hotplug_make_pmem(
        vm: Arc<KvmVm>,
        config: PmemConfig,
    ) -> Result<Arc<Mutex<dyn VirtioDevice>>, VmmActionError> {
        if config.root_device {
            return Err(PmemConfigError::AddingSecondRootDevice.into());
        }

        let pmem = Pmem::new(vm.clone(), config).map_err(PmemConfigError::from)?;
        Ok(Arc::new(Mutex::new(pmem)))
    }

    fn hotplug_make_net(
        &self,
        config: NetworkInterfaceConfig,
    ) -> Result<Arc<Mutex<dyn VirtioDevice>>, VmmActionError> {
        if let Some(mac) = config.guest_mac {
            let mut mac_in_use = false;
            self.for_each_virtio_device(|_, device| {
                if let Some(net) = device.as_any().downcast_ref::<Net>()
                    && net.guest_mac() == Some(&mac)
                {
                    mac_in_use = true;
                }
            });
            if mac_in_use {
                return Err(NetworkInterfaceError::GuestMacAddressInUse(mac.to_string()).into());
            }
        }

        let net = NetBuilder::create_net(config)?;
        Ok(Arc::new(Mutex::new(net)))
    }

    /// Detaches a device after VM start
    pub fn hot_unplug_device(
        &mut self,
        vm: Arc<KvmVm>,
        device_id: VirtioDeviceId,
        event_manager: &mut EventManager,
        force: bool,
    ) -> Result<(), VmmActionError> {
        match &mut self.virtio_devices {
            VirtioDevices::Pci(pci_devices) => {
                let virtio_device = pci_devices
                    .get_device(device_id.0, &device_id.1)
                    .ok_or(VmmActionError::DeviceNotFound)?;

                if Self::is_root_device(&*virtio_device.lock().expect("Poisoned lock")) {
                    return Err(VmmActionError::CannotUnplugRootDevice);
                }

                if !pci_devices.is_removable(device_id.0, &device_id.1) {
                    return Err(VmmActionError::DeviceNotRemovable(device_id.1));
                }

                if force {
                    pci_devices
                        .detach_pci_virtio_device(&vm, device_id, event_manager)
                        .map_err(VmmActionError::PciManager)
                } else {
                    pci_devices.request_unplug(&device_id);
                    Ok(())
                }
            }
            VirtioDevices::Mmio(_) => Err(VmmActionError::PciNotEnabled),
            VirtioDevices::Enclave(_) => Err(VmmActionError::NotSupported(
                "device hot-unplug is not supported on the Nitro Enclave transport".to_string(),
            )),
        }
    }

    /// Detaches a passthrough device after VM start
    pub fn hot_unplug_passthrough_device(
        &mut self,
        vm: &KvmVm,
        id: String,
        force: bool,
    ) -> Result<(), VmmActionError> {
        let VirtioDevices::Pci(pci_devices) = &mut self.virtio_devices else {
            return Err(VmmActionError::PciNotEnabled);
        };

        if force {
            pci_devices.detach_vfio_device_by_string_id(vm, id)?;
        } else {
            pci_devices.request_unplug_vfio(id)?;
        }
        Ok(())
    }

    /// Returns the eventfd root ports signal upon hotplug completion.
    pub fn hotplug_completion_evt(&self) -> Option<&EventFd> {
        match &self.virtio_devices {
            VirtioDevices::Pci(pci_devices) => {
                Some(&pci_devices.pci_segment.hotplug_completion.evt)
            }
            VirtioDevices::Mmio(_) | VirtioDevices::Enclave(_) => None,
        }
    }

    /// Tear down the devices whose guests have acknowledged a graceful removal.
    pub fn complete_hotplug_removals(&mut self, vm: &KvmVm, event_manager: &mut EventManager) {
        let VirtioDevices::Pci(pci_devices) = &mut self.virtio_devices else {
            return;
        };

        let acked_buses = &pci_devices.pci_segment.hotplug_completion.acked_buses;
        // Fast path
        if acked_buses.load(Ordering::Relaxed) == 0 {
            return;
        }

        let acked = acked_buses.swap(0, Ordering::Acquire);

        for bus in (0..MAX_PCI_BUSES).filter(|&bus| acked & (1 << bus) != 0) {
            if let Some(idx) = pci_devices.find_removable_vfio_device_by_bus(bus) {
                pci_devices.detach_vfio_device_by_idx(vm, idx);
                continue;
            }

            let Some(device_id) = pci_devices.virtio_devices.iter().find_map(|(id, device)| {
                (device.lock().expect("Poisoned lock").sbdf.bus() == bus).then(|| id.clone())
            }) else {
                continue;
            };

            info!("Completing hot-unplug of {device_id:?}");
            if let Err(err) =
                pci_devices.detach_pci_virtio_device(vm, device_id.clone(), event_manager)
            {
                warn!("Failed to complete hot-unplug of {device_id:?}: {err}");
            }
        }
    }

    /// Returns true if the given virtio device is a root block or pmem device.
    fn is_root_device(device: &dyn VirtioDevice) -> bool {
        if let Some(block) = device.as_any().downcast_ref::<Block>() {
            return block.root_device();
        }
        if let Some(pmem) = device.as_any().downcast_ref::<Pmem>() {
            return pmem.config.root_device;
        }
        false
    }
}

#[derive(Debug)]
pub enum VirtioDevices {
    Mmio(MMIOVirtioDevices),
    Pci(PciDevices),
    Enclave(NeDevices),
}

impl Default for VirtioDevices {
    fn default() -> Self {
        Self::Mmio(MMIOVirtioDevices::new())
    }
}

/// Serialised state of the virtio devices, mirroring the active [`VirtioDevices`]
/// transport variant. Only the transport actually in use is serialised.
///
/// Prefer large enum over Box + heap-alloc, since snapshot restore is latency sensitive.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VirtioDevicesState {
    /// Virtio devices attached over the MMIO transport.
    Mmio(persist::DeviceStates<persist::MMIODeviceState>),
    /// Virtio devices attached over the PCI transport.
    Pci(pci_mngr::PciDevicesState),
}

impl Default for VirtioDevicesState {
    fn default() -> Self {
        // Mirror `VirtioDevices::default()`, which uses the MMIO transport.
        Self::Mmio(persist::DeviceStates::default())
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
/// State of devices in the system
pub struct DevicesState {
    /// Virtio devices state
    pub virtio_state: VirtioDevicesState,
    /// MMIO platform (non-virtio) devices state
    pub mmio_platform_state: MMIOPlatformDevicesState,
    /// ACPI devices state
    pub acpi_state: persist::ACPIDeviceManagerState,
    /// Serial device state
    pub serial_state: Option<persist::SerialState>,
}

impl DevicesState {
    /// Restore the pmem devices of this state. Each one registers a memslot, so this runs before
    /// the vCPUs are created and the result is handed to [`DeviceManager::restore`], see
    /// [`KvmVm::create_vcpus`].
    pub fn restore_pmem_devices(
        &self,
        vm: &Arc<KvmVm>,
        mem: &GuestMemoryMmap,
    ) -> Result<Vec<Pmem>, DeviceManagerPersistError> {
        let states: Vec<&PmemState> = match &self.virtio_state {
            VirtioDevicesState::Mmio(state) => {
                state.pmem_devices.iter().map(|s| &s.device_state).collect()
            }
            VirtioDevicesState::Pci(state) => state
                .virtio_devices
                .pmem_devices
                .iter()
                .map(|s| &s.device_state)
                .collect(),
        };
        states
            .into_iter()
            .map(|state| {
                Pmem::restore(
                    PmemConstructorArgs {
                        mem,
                        vm: vm.clone(),
                    },
                    state,
                )
                .map_err(DeviceManagerPersistError::PmemRestore)
            })
            .collect()
    }
}

/// Errors for (de)serialization of the devices.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum DevicePersistError {
    /// Balloon: {0}
    Balloon(#[from] BalloonError),
    /// Block: {0}
    Block(#[from] BlockError),
    /// MMIO Device manager: {0}
    MmioDeviceManager(#[from] mmio::MmioError),
    /// Mmio transport
    MmioTransport,
    /// PCI Device manager: {0}
    PciDeviceManager(#[from] PciManagerError),
    /// Bus error: {0}
    Bus(#[from] BusError),
    #[cfg(target_arch = "aarch64")]
    /// Legacy: {0}
    Legacy(#[from] std::io::Error),
    #[cfg(target_arch = "aarch64")]
    /// PL061 GPIO: {0}
    GpioPl061(#[from] PL061Error),
    /// Net: {0}
    Net(#[from] NetPersistError),
    /// Vsock: {0}
    Vsock(#[from] VsockError),
    /// VsockUnixBackend: {0}
    VsockUnixBackend(#[from] VsockUnixBackendError),
    /// MmdsConfig: {0}
    MmdsConfig(#[from] MmdsConfigError),
    /// Entropy: {0}
    Entropy(#[from] EntropyPersistError),
    /// virtio-mem: {0}
    VirtioMem(#[from] VirtioMemPersistError),
    /// Could not activate device: {0}
    DeviceActivation(#[from] ActivateError),
    /// Resource allocator error: {0}
    ResourceAllocator(#[from] vm_allocator::Error),
}

/// Errors for (de)serialization of the device manager.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum DeviceManagerPersistError {
    /// Error restoring MMIO devices: {0}
    MmioRestore(DevicePersistError),
    /// Error restoring ACPI devices: {0}
    AcpiRestore(#[from] ACPIDeviceError),
    /// Error restoring PCI devices: {0}
    PciRestore(DevicePersistError),
    /// Error inserting device in bus: {0}
    Bus(#[from] BusError),
    /// Error creating DeviceManager: {0}
    DeviceManager(#[from] DeviceManagerCreateError),
    /// Error restoring pmem devices: {0}
    PmemRestore(#[from] PmemPersistError),
}

pub struct DeviceRestoreArgs<'a> {
    pub mem: &'a GuestMemoryMmap,
    pub vm: &'a Arc<KvmVm>,
    pub event_manager: &'a mut EventManager,
    pub vcpus_exit_evt: &'a EventFd,
    pub vm_resources: &'a mut VmResources,
    pub instance_id: &'a str,
    pub blk_worker_filter: Option<Arc<BpfProgram>>,
    /// Pmem devices already restored with [`DevicesState::restore_pmem_devices`].
    pub pmem_devices: Vec<Pmem>,
}

impl std::fmt::Debug for DeviceRestoreArgs<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceRestoreArgs")
            .field("mem", &self.mem)
            .field("vm", &self.vm)
            .field("vm_resources", &self.vm_resources)
            .field("instance_id", &self.instance_id)
            .field("pmem_devices", &self.pmem_devices)
            .finish()
    }
}

impl<'a> Persist<'a> for DeviceManager {
    type State = DevicesState;
    type ConstructorArgs = DeviceRestoreArgs<'a>;
    type Error = DeviceManagerPersistError;

    fn save(&self) -> Self::State {
        let virtio_state = match &self.virtio_devices {
            VirtioDevices::Mmio(mmio_devices) => VirtioDevicesState::Mmio(mmio_devices.save()),
            VirtioDevices::Pci(pci_devices) => VirtioDevicesState::Pci(pci_devices.save()),
            // Enclaves are not snapshottable; mirror the previous behaviour of saving an
            // empty MMIO state.
            VirtioDevices::Enclave(_) => VirtioDevicesState::default(),
        };

        DevicesState {
            virtio_state,
            mmio_platform_state: self.mmio_platform_devices.save(),
            acpi_state: self.acpi_devices.save(),
            serial_state: self.serial_state(),
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        state: &Self::State,
    ) -> Result<Self, Self::Error> {
        // Setup legacy devices in case of x86
        #[cfg(target_arch = "x86_64")]
        let serial_state: Option<vm_superio::serial::SerialState> =
            state.serial_state.as_ref().map(Into::into);
        #[cfg(target_arch = "x86_64")]
        let legacy_devices = Self::create_legacy_devices(
            constructor_args.event_manager,
            constructor_args.vcpus_exit_evt,
            constructor_args.vm,
            constructor_args.vm_resources.serial_out_path.as_ref(),
            serial_state.as_ref(),
            constructor_args.vm_resources.serial_rate_limiter(),
        )?;

        // Restore MMIO platform devices
        let platform_ctor_args = MMIOPlatformDevicesConstructorArgs {
            vm: constructor_args.vm,
            event_manager: constructor_args.event_manager,
            vm_resources: constructor_args.vm_resources,
            serial_state: state.serial_state.as_ref(),
        };
        let mmio_platform_devices =
            MMIOPlatformDevices::restore(platform_ctor_args, &state.mmio_platform_state)
                .map_err(DeviceManagerPersistError::MmioRestore)?;

        // Restore ACPI devices
        let acpi_devices = ACPIDeviceManager::restore(constructor_args.vm, &state.acpi_state)?;

        let virtio_devices = match &state.virtio_state {
            VirtioDevicesState::Pci(pci_state) => {
                let pci_ctor_args = PciDevicesConstructorArgs {
                    vm: constructor_args.vm,
                    mem: constructor_args.mem,
                    vm_resources: constructor_args.vm_resources,
                    instance_id: constructor_args.instance_id,
                    event_manager: constructor_args.event_manager,
                    blk_worker_filter: constructor_args.blk_worker_filter.clone(),
                    pmem_devices: constructor_args.pmem_devices,
                };
                let pci_devices = PciDevices::restore(pci_ctor_args, pci_state)
                    .map_err(DeviceManagerPersistError::PciRestore)?;
                VirtioDevices::Pci(pci_devices)
            }
            VirtioDevicesState::Mmio(mmio_state) => {
                let mmio_ctor_args = MMIODevManagerConstructorArgs {
                    mem: constructor_args.mem,
                    vm: constructor_args.vm,
                    event_manager: constructor_args.event_manager,
                    vm_resources: constructor_args.vm_resources,
                    instance_id: constructor_args.instance_id,
                    blk_worker_filter: constructor_args.blk_worker_filter.clone(),
                    pmem_devices: constructor_args.pmem_devices,
                };
                let mmio_virtio_devices = MMIOVirtioDevices::restore(mmio_ctor_args, mmio_state)
                    .map_err(DeviceManagerPersistError::MmioRestore)?;
                VirtioDevices::Mmio(mmio_virtio_devices)
            }
        };

        Ok(DeviceManager {
            mmio_platform_devices,
            #[cfg(target_arch = "x86_64")]
            legacy_devices: Some(legacy_devices),
            acpi_devices,
            virtio_devices,
            blk_worker_filter: constructor_args.blk_worker_filter,
            async_io_allowed: false,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::builder::tests::{
        CustomBlockConfig, default_kernel_cmdline, default_vmm, default_vmm_with_hotplug_ports,
        default_vmm_with_pci, insert_block_devices,
    };
    use crate::devices::acpi::vmclock::VmClock;
    use crate::devices::acpi::vmgenid::VmGenId;
    use crate::devices::virtio::block::CacheType;
    use crate::devices::virtio::block::virtio::VirtioBlockError;
    use crate::pci::PciSBDF;
    use crate::rpc_interface::VmmActionError;
    use crate::vmm_config::HotplugDeviceConfig;
    use crate::vmm_config::drive::{BlockDeviceConfig, DriveError, FileEngineType};
    use crate::vmm_config::machine_config::MachineConfigError;
    use crate::vmm_config::net::{NetworkInterfaceConfig, NetworkInterfaceError};
    use crate::vmm_config::pmem::{PmemConfig, PmemConfigError};
    use crate::vstate::resources::ResourceAllocator;

    pub(crate) fn default_device_manager() -> DeviceManager {
        let mut resource_allocator = ResourceAllocator::new();
        let mmio_platform_devices = MMIOPlatformDevices::new();
        let acpi_devices = ACPIDeviceManager::new(
            VmGenId::new(&mut resource_allocator).unwrap(),
            VmClock::new(&mut resource_allocator).unwrap(),
        );
        let virtio_devices = VirtioDevices::Mmio(MMIOVirtioDevices::new());

        #[cfg(target_arch = "x86_64")]
        let legacy_devices = PortIODeviceManager {
            stdio_serial: Arc::new(Mutex::new(
                SerialDevice::new(None, SerialOut::new(SerialOutInner::Sink, None), None).unwrap(),
            )),
            i8042: Arc::new(Mutex::new(
                I8042Device::new(EventFd::new(libc::EFD_NONBLOCK).unwrap()).unwrap(),
            )),
        };

        DeviceManager {
            mmio_platform_devices,
            #[cfg(target_arch = "x86_64")]
            legacy_devices: Some(legacy_devices),
            acpi_devices,
            virtio_devices,
            blk_worker_filter: None,
            async_io_allowed: false,
        }
    }

    pub(crate) fn default_device_manager_with_pci(
        vm: &Arc<KvmVm>,
        hotplug_ports: u8,
    ) -> DeviceManager {
        let mut device_manager = default_device_manager();
        device_manager.virtio_devices =
            VirtioDevices::Pci(PciDevices::new(vm, hotplug_ports).unwrap());
        device_manager
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn mmio_devices_mut(device_manager: &mut DeviceManager) -> &mut MMIOVirtioDevices {
        let VirtioDevices::Mmio(mmio_devices) = &mut device_manager.virtio_devices else {
            panic!("MMIO transport should be enabled");
        };
        mmio_devices
    }

    pub(crate) fn pci_devices(device_manager: &DeviceManager) -> &PciDevices {
        let VirtioDevices::Pci(pci_devices) = &device_manager.virtio_devices else {
            panic!("PCI transport should be enabled");
        };
        pci_devices
    }

    pub(crate) fn pci_devices_mut(device_manager: &mut DeviceManager) -> &mut PciDevices {
        let VirtioDevices::Pci(pci_devices) = &mut device_manager.virtio_devices else {
            panic!("PCI transport should be enabled");
        };
        pci_devices
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn test_attach_legacy_serial() {
        let mut vmm = default_vmm();
        assert!(vmm.device_manager.mmio_platform_devices.rtc.is_none());
        assert!(vmm.device_manager.mmio_platform_devices.serial.is_none());
        assert!(
            vmm.device_manager
                .mmio_platform_devices
                .gpio_pl061
                .is_none()
        );

        let mut cmdline = Cmdline::new(4096).unwrap();
        let mut event_manager = EventManager::new().unwrap();
        vmm.device_manager
            .attach_legacy_devices_aarch64(
                vmm.vm.as_kvm().unwrap(),
                &mut event_manager,
                &mut cmdline,
                None,
                None,
            )
            .unwrap();
        assert!(vmm.device_manager.mmio_platform_devices.rtc.is_some());
        assert!(vmm.device_manager.mmio_platform_devices.serial.is_none());
        assert!(
            vmm.device_manager
                .mmio_platform_devices
                .gpio_pl061
                .is_some()
        );

        let mut vmm = default_vmm();
        cmdline.insert("console", "/dev/blah").unwrap();
        vmm.device_manager
            .attach_legacy_devices_aarch64(
                vmm.vm.as_kvm().unwrap(),
                &mut event_manager,
                &mut cmdline,
                None,
                None,
            )
            .unwrap();
        assert!(vmm.device_manager.mmio_platform_devices.rtc.is_some());
        assert!(vmm.device_manager.mmio_platform_devices.serial.is_some());
        assert!(
            vmm.device_manager
                .mmio_platform_devices
                .gpio_pl061
                .is_some()
        );

        assert!(
            cmdline
                .as_cstring()
                .unwrap()
                .into_string()
                .unwrap()
                .contains(&format!(
                    "earlycon=uart,mmio,0x{:08x}",
                    vmm.device_manager
                        .mmio_platform_devices
                        .serial
                        .as_ref()
                        .unwrap()
                        .resources
                        .addr
                ))
        );
    }

    pub(crate) fn make_hotplug_block_cfg(
        drive_id: &str,
        f: &TempFile,
        is_root: bool,
    ) -> BlockDeviceConfig {
        BlockDeviceConfig {
            drive_id: drive_id.to_string(),
            partuuid: None,
            is_root_device: is_root,
            cache_type: CacheType::Unsafe,
            is_read_only: Some(false),
            discard: None,
            num_queues: None,
            path_on_host: Some(f.as_path().to_str().unwrap().to_string()),
            rate_limiter: None,
            file_engine_type: None,
            image_format: None,
            blk_size: None,
            topology: None,
            socket: None,
            dmb_size_mib: None,
        }
    }

    #[test]
    fn test_hotplug_without_free_port() {
        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_pci();
        let f = TempFile::new().unwrap();

        // The request fails before its device is built, which would reject a root device.
        let cfg = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block0", &f, true));
        assert!(matches!(
            vmm.hotplug_device(cfg, &mut evt_manager),
            Err(VmmActionError::PciManager(PciManagerError::NoFreeRootPort))
        ));
    }

    #[test]
    fn test_hotplug_block() {
        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_hotplug_ports(2);
        let f = TempFile::new().unwrap();

        // Queue count cannot exceed the vCPU count.
        let mut invalid_cfg = make_hotplug_block_cfg("invalid", &f, false);
        invalid_cfg.num_queues = std::num::NonZeroU16::new(2);
        assert!(matches!(
            vmm.hotplug_device(HotplugDeviceConfig::Block(invalid_cfg), &mut evt_manager),
            Err(VmmActionError::MachineConfig(
                MachineConfigError::InvalidQueueCount(id, 2, 1)
            )) if id == "invalid"
        ));

        // Successful case
        let cfg = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block0", &f, false));
        vmm.hotplug_device(cfg, &mut evt_manager).unwrap();
        assert!(
            pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&(VirtioDeviceType::Block, "block0".to_string()))
        );

        // Duplicate device ID is rejected
        let cfg2 = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block0", &f, false));
        assert!(matches!(
            vmm.hotplug_device(cfg2, &mut evt_manager),
            Err(VmmActionError::DeviceIdInUse)
        ));

        // Root block device is rejected
        let cfg3 = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block1", &f, true));
        assert!(matches!(
            vmm.hotplug_device(cfg3, &mut evt_manager),
            Err(VmmActionError::DriveConfig(
                DriveError::RootBlockDeviceAlreadyAdded
            ))
        ));

        // Unplugging a non-existent device fails
        let device_id = (VirtioDeviceType::Block, "block9".to_string());
        assert!(matches!(
            vmm.hot_unplug_device(device_id, &mut evt_manager, true),
            Err(VmmActionError::DeviceNotFound)
        ));

        // Successful unplug
        let device_id = (VirtioDeviceType::Block, "block0".to_string());
        vmm.hot_unplug_device(device_id.clone(), &mut evt_manager, true)
            .unwrap();
        assert!(
            !pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&device_id)
        );
    }

    #[test]
    fn test_hotplug_async_block() {
        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_hotplug_ports(1);
        let f = TempFile::new().unwrap();
        let device_id = (VirtioDeviceType::Block, "block0".to_string());
        let async_drive = || {
            let mut cfg = make_hotplug_block_cfg("block0", &f, false);
            cfg.file_engine_type = Some(FileEngineType::Async);
            HotplugDeviceConfig::Block(cfg)
        };

        // No builder has said that the seccomp filters allow io_uring.
        assert!(matches!(
            vmm.hotplug_device(async_drive(), &mut evt_manager),
            Err(VmmActionError::AsyncDriveHotplugNotEnabled)
        ));
        assert!(
            !pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&device_id)
        );
        // That is not what stops a microVM that cannot hot-plug at all.
        let mut mmio_vmm = default_vmm();
        assert!(matches!(
            mmio_vmm.hotplug_device(async_drive(), &mut evt_manager),
            Err(VmmActionError::PciNotEnabled)
        ));

        // They allow it, or there are no filters at all.
        vmm.device_manager.async_io_allowed = true;
        match vmm.hotplug_device(async_drive(), &mut evt_manager) {
            Ok(()) => assert!(
                pci_devices(&vmm.device_manager)
                    .virtio_devices
                    .contains_key(&device_id)
            ),
            // Hosts without io_uring support cannot create the async engine.
            Err(VmmActionError::DriveConfig(DriveError::CreateBlockDevice(
                BlockError::VirtioBackend(VirtioBlockError::FileEngine(_)),
            ))) => {}
            Err(err) => panic!("unexpected error: {err}"),
        }
    }

    #[test]
    fn test_pci_bar_is_freed_on_unplug() {
        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_hotplug_ports(2);
        let f = TempFile::new().unwrap();

        let bar_addr = |vmm: &crate::Vmm, id: &str| {
            pci_devices(&vmm.device_manager)
                .get_virtio_device(VirtioDeviceType::Block, id)
                .unwrap()
                .lock()
                .unwrap()
                .bar_address()
        };

        let cfg = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block0", &f, false));
        vmm.hotplug_device(cfg, &mut evt_manager).unwrap();
        let first_addr = bar_addr(&vmm, "block0");

        vmm.hot_unplug_device(
            (VirtioDeviceType::Block, "block0".to_string()),
            &mut evt_manager,
            true,
        )
        .unwrap();

        // The BAR range of the detached device must have been returned to the
        // 64-bit MMIO allocator, so the next device gets the same address.
        let cfg = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block1", &f, false));
        vmm.hotplug_device(cfg, &mut evt_manager).unwrap();
        assert_eq!(bar_addr(&vmm, "block1"), first_addr);
    }

    #[test]
    fn test_unplug_marks_used_rings_dirty() {
        use vm_memory::GuestMemoryBackend;

        use crate::arch::host_page_size;
        use crate::devices::virtio::block::device::Block;
        use crate::devices::virtio::test_utils::{VirtQueue, default_interrupt};
        use crate::test_utils::single_region_mem_dirty_tracking;
        use crate::utils::{u64_to_usize, usize_to_u64};
        use crate::vstate::memory::{Address, Bitmap, GuestAddress, GuestMemoryExtension};

        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_hotplug_ports(1);
        let f = TempFile::new().unwrap();
        let cfg = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block0", &f, false));
        vmm.hotplug_device(cfg, &mut evt_manager).unwrap();

        // Activate the device on memory with dirty page tracking, with its queue on page 1, and
        // write a used element.
        let page_size = host_page_size();
        let mem = single_region_mem_dirty_tracking(16 * page_size);
        let vq = VirtQueue::new(GuestAddress(usize_to_u64(page_size)), &mem, 16);
        let device = pci_devices(&vmm.device_manager)
            .get_virtio_device(VirtioDeviceType::Block, "block0")
            .unwrap()
            .lock()
            .unwrap()
            .virtio_device();
        {
            let mut device = device.lock().unwrap();
            *device.queue_config_mut(0).unwrap() = vq.create_queue().config;
            device.activate(mem.clone(), default_interrupt()).unwrap();
            mem.reset_dirty();
            let Block::Virtio(block) = device.as_mut_any().downcast_mut::<Block>().unwrap() else {
                unreachable!("block0 is a virtio block device");
            };
            block.resources_mut()[0].queue.add_used(0, 0).unwrap();
        }
        drop(device);
        let used_ring = u64_to_usize(vq.used_start().raw_value());
        let dirty_at = |addr: usize| {
            mem.find_region(GuestAddress(0))
                .unwrap()
                .bitmap()
                .dirty_at(addr)
        };
        assert!(!dirty_at(used_ring));

        // Unplugging the device reports the write.
        vmm.hot_unplug_device(
            (VirtioDeviceType::Block, "block0".to_string()),
            &mut evt_manager,
            true,
        )
        .unwrap();
        assert!(dirty_at(used_ring));
    }

    #[test]
    fn test_hotplug_pci_not_enabled() {
        let mut vmm = default_vmm();
        let mut evt_manager = EventManager::new().unwrap();
        let f = TempFile::new().unwrap();

        let cfg = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block0", &f, false));
        assert!(matches!(
            vmm.hotplug_device(cfg, &mut evt_manager),
            Err(VmmActionError::PciNotEnabled)
        ));
    }

    #[test]
    fn test_hotplug_passthrough_rejected() {
        let cfg = DevicePassthroughConfig {
            id: "dev0".to_string(),
            sbdf: PciSBDF::new(0, 1, 0, 0),
        };

        let mut vmm = default_vmm();
        assert!(matches!(
            vmm.hotplug_passthrough_device(cfg.clone()),
            Err(VmmActionError::PciNotEnabled)
        ));
        assert!(matches!(
            vmm.hot_unplug_passthrough_device("dev0".to_string(), true),
            Err(VmmActionError::PciNotEnabled)
        ));

        let mut vmm = default_vmm_with_pci();
        assert!(matches!(
            vmm.hotplug_passthrough_device(cfg.clone()),
            Err(VmmActionError::PciManager(PciManagerError::NoFreeRootPort))
        ));
        assert!(matches!(
            vmm.hot_unplug_passthrough_device("dev0".to_string(), true),
            Err(VmmActionError::PciManager(PciManagerError::DeviceNotFound(
                ..
            )))
        ));

        let mut vmm = default_vmm_with_hotplug_ports(2);
        let mut evt_manager = EventManager::new().unwrap();
        let f = TempFile::new().unwrap();
        f.as_file().set_len(0x1000).unwrap();
        let pmem = HotplugDeviceConfig::Pmem(PmemConfig {
            id: "pmem0".to_string(),
            path_on_host: f.as_path().to_str().unwrap().to_string(),
            ..Default::default()
        });
        vmm.hotplug_device(pmem, &mut evt_manager).unwrap();
        assert!(matches!(
            vmm.hotplug_passthrough_device(cfg),
            Err(VmmActionError::IncompatibleDeviceConfiguration(
                ResourcesError::DevicePassthroughWithPmem
            ))
        ));
    }

    #[test]
    fn test_hotplug_vhost_user_rejected_without_shared_memory() {
        // default_vmm_with_pci has anonymous guest memory, which no backend can map.
        let mut vmm = default_vmm_with_pci();
        let mut evt_manager = EventManager::new().unwrap();

        let cfg = HotplugDeviceConfig::Block(BlockDeviceConfig {
            drive_id: "vub0".to_string(),
            socket: Some("/tmp/nonexistent-vhost-user.sock".to_string()),
            ..Default::default()
        });
        assert!(matches!(
            vmm.hotplug_device(cfg, &mut evt_manager),
            Err(VmmActionError::NotSupported(_))
        ));
    }

    #[test]
    fn test_hotunplug_pci_not_enabled() {
        let mut vmm = default_vmm();
        let mut evt_manager = EventManager::new().unwrap();
        let mut cmdline = default_kernel_cmdline();

        // Add an MMIO block device
        let block_configs = vec![CustomBlockConfig::new(
            "root".to_string(),
            true,
            None,
            true,
            CacheType::Unsafe,
        )];
        insert_block_devices(&mut vmm, &mut cmdline, &mut evt_manager, block_configs);

        // Unplugging MMIO devices must be rejected
        let device_id = (VirtioDeviceType::Block, "root".to_string());
        assert!(matches!(
            vmm.hot_unplug_device(device_id, &mut evt_manager, true),
            Err(VmmActionError::PciNotEnabled)
        ));
    }

    #[test]
    fn test_hotplug_pmem() {
        let mut vmm = default_vmm_with_hotplug_ports(2);
        let mut evt_manager = EventManager::new().unwrap();
        let f = TempFile::new().unwrap();
        f.as_file().set_len(0x1000).unwrap();

        // Successful case
        let cfg = HotplugDeviceConfig::Pmem(PmemConfig {
            id: "pmem0".to_string(),
            path_on_host: f.as_path().to_str().unwrap().to_string(),
            root_device: false,
            read_only: false,
            ..Default::default()
        });
        vmm.hotplug_device(cfg, &mut evt_manager).unwrap();
        assert!(
            pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&(VirtioDeviceType::Pmem, "pmem0".to_string()))
        );

        // Root pmem device is rejected
        let f2 = TempFile::new().unwrap();
        let cfg2 = HotplugDeviceConfig::Pmem(PmemConfig {
            id: "pmem1".to_string(),
            path_on_host: f2.as_path().to_str().unwrap().to_string(),
            root_device: true,
            read_only: false,
            ..Default::default()
        });
        assert!(matches!(
            vmm.hotplug_device(cfg2, &mut evt_manager),
            Err(VmmActionError::PmemConfig(
                PmemConfigError::AddingSecondRootDevice
            ))
        ));

        // Unplugging a non-existent device fails
        let device_id = (VirtioDeviceType::Pmem, "pmem9".to_string());
        assert!(matches!(
            vmm.hot_unplug_device(device_id, &mut evt_manager, true),
            Err(VmmActionError::DeviceNotFound)
        ));

        // Successful unplug
        let device_id = (VirtioDeviceType::Pmem, "pmem0".to_string());
        vmm.hot_unplug_device(device_id.clone(), &mut evt_manager, true)
            .unwrap();
        assert!(
            !pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&device_id)
        );
    }

    #[test]
    fn test_hotplug_net() {
        let mut vmm = default_vmm_with_hotplug_ports(2);
        let mut evt_manager = EventManager::new().unwrap();

        let mac = "AA:FC:00:00:00:01";

        // Successful case
        let cfg = HotplugDeviceConfig::Net(NetworkInterfaceConfig {
            iface_id: "eth0".to_string(),
            host_dev_name: "hostname".to_string(),
            guest_mac: Some(mac.parse().unwrap()),
            mtu: None,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
            dmb_size_mib: None,
        });
        vmm.hotplug_device(cfg, &mut evt_manager).unwrap();
        assert!(
            pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&(VirtioDeviceType::Net, "eth0".to_string()))
        );

        // Duplicate MAC is rejected
        let cfg2 = HotplugDeviceConfig::Net(NetworkInterfaceConfig {
            iface_id: "eth1".to_string(),
            host_dev_name: "hostname2".to_string(),
            guest_mac: Some(mac.parse().unwrap()),
            mtu: None,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
            dmb_size_mib: None,
        });
        assert!(matches!(
            vmm.hotplug_device(cfg2, &mut evt_manager),
            Err(VmmActionError::NetworkConfig(
                NetworkInterfaceError::GuestMacAddressInUse(_)
            ))
        ));

        // Unplugging a non-existent device fails
        let device_id = (VirtioDeviceType::Net, "eth9".to_string());
        assert!(matches!(
            vmm.hot_unplug_device(device_id, &mut evt_manager, true),
            Err(VmmActionError::DeviceNotFound)
        ));

        // Successful unplug
        let device_id = (VirtioDeviceType::Net, "eth0".to_string());
        vmm.hot_unplug_device(device_id.clone(), &mut evt_manager, true)
            .unwrap();
        assert!(
            !pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&device_id)
        );
    }

    #[test]
    fn test_unplug_root_block() {
        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_pci();
        let f = TempFile::new().unwrap();

        // Simulate a root block device added pre-boot by attaching it
        // directly to the PCI bus (bypassing the hotplug path which
        // rejects root devices).
        let cfg = make_hotplug_block_cfg("rootfs", &f, true);
        let block = Block::new(cfg).unwrap();
        pci_devices_mut(&mut vmm.device_manager)
            .attach_pci_virtio_device(
                vmm.vm.as_kvm().unwrap(),
                "rootfs".to_string(),
                Arc::new(Mutex::new(block)),
                &mut evt_manager,
                PciPlacement::PrimaryBus,
            )
            .unwrap();

        // Hot-unplugging the root block device must be rejected
        let device_id = (VirtioDeviceType::Block, "rootfs".to_string());
        assert!(matches!(
            vmm.hot_unplug_device(device_id, &mut evt_manager, true),
            Err(VmmActionError::CannotUnplugRootDevice)
        ));
    }

    #[test]
    fn test_graceful_unplug_waits_for_the_guest() {
        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_hotplug_ports(1);
        let f = TempFile::new().unwrap();

        let cfg = HotplugDeviceConfig::Block(make_hotplug_block_cfg("block0", &f, false));
        vmm.hotplug_device(cfg, &mut evt_manager).unwrap();
        let device_id = (VirtioDeviceType::Block, "block0".to_string());

        // Initiate a graceful detach request. The device stays attached until
        // the guest acknowledges the removal.
        vmm.hot_unplug_device(device_id.clone(), &mut evt_manager, false)
            .unwrap();
        assert!(
            pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&device_id)
        );

        // Nothing has been acknowledged, so completing removals is a no-op.
        vmm.complete_hotplug_removals(&mut evt_manager);
        assert!(
            pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&device_id)
        );

        // Once the port reports the guest's acknowledgement, the device goes.
        pci_devices(&vmm.device_manager)
            .pci_segment
            .hotplug_completion
            .acked_buses
            .store(1 << 1, Ordering::Relaxed);
        vmm.complete_hotplug_removals(&mut evt_manager);
        assert!(
            !pci_devices(&vmm.device_manager)
                .virtio_devices
                .contains_key(&device_id)
        );
    }

    #[test]
    fn test_unplug_device_on_root_bus() {
        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_pci();
        let f = TempFile::new().unwrap();

        let cfg = make_hotplug_block_cfg("block0", &f, false);
        let block = Block::new(cfg).unwrap();
        pci_devices_mut(&mut vmm.device_manager)
            .attach_pci_virtio_device(
                vmm.vm.as_kvm().unwrap(),
                "block0".to_string(),
                Arc::new(Mutex::new(block)),
                &mut evt_manager,
                PciPlacement::PrimaryBus,
            )
            .unwrap();

        let device_id = (VirtioDeviceType::Block, "block0".to_string());
        let err = vmm
            .hot_unplug_device(device_id, &mut evt_manager, true)
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Device 'block0' is not removable because it's not plugged to a PCIe root port."
        );
    }

    #[test]
    fn test_unplug_root_pmem() {
        let mut evt_manager = EventManager::new().unwrap();
        let mut vmm = default_vmm_with_pci();
        let f = TempFile::new().unwrap();
        f.as_file().set_len(0x1000).unwrap();

        // Simulate a root pmem device added pre-boot by attaching it
        // directly to the PCI bus.
        let cfg = PmemConfig {
            id: "pmem_root".to_string(),
            path_on_host: f.as_path().to_str().unwrap().to_string(),
            root_device: true,
            read_only: false,
            ..Default::default()
        };
        let pmem = Pmem::new(vmm.vm.as_kvm().unwrap().clone(), cfg).unwrap();
        pci_devices_mut(&mut vmm.device_manager)
            .attach_pci_virtio_device(
                vmm.vm.as_kvm().unwrap(),
                "pmem_root".to_string(),
                Arc::new(Mutex::new(pmem)),
                &mut evt_manager,
                PciPlacement::PrimaryBus,
            )
            .unwrap();

        // Hot-unplugging the root pmem device must be rejected
        let device_id = (VirtioDeviceType::Pmem, "pmem_root".to_string());
        assert!(matches!(
            vmm.hot_unplug_device(device_id, &mut evt_manager, true),
            Err(VmmActionError::CannotUnplugRootDevice)
        ));
    }
}
