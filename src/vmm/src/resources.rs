// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::convert::From;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use vm_memory::GuestAddress;

use crate::cpu_config::templates::CustomCpuTemplate;
use crate::devices::virtio::block::device::Block;
use crate::devices::virtio::device::VirtioDevice;
use crate::logger::{LoggerConfig, info};
use crate::mmds;
use crate::mmds::data_store::{Mmds, MmdsVersion};
use crate::mmds::ns::MmdsNetworkStack;
use crate::seccomp::{SeccompFeature, SeccompFeatures};
use crate::utils::net::ipv4addr::is_link_local_valid;
use crate::utils::{mib_to_bytes, u32_mib_to_bytes};
use crate::vmm_config::TokenBucketConfig;
use crate::vmm_config::balloon::*;
use crate::vmm_config::boot_source::{
    BootConfig, BootSource, BootSourceConfig, BootSourceConfigError,
};
use crate::vmm_config::device_passthrough::{
    DevicePassthroughConfig, DevicePassthroughConfigError, DevicePassthroughConfigs,
};
use crate::vmm_config::drive::*;
use crate::vmm_config::enclave::EnclaveConfig;
use crate::vmm_config::entropy::*;
use crate::vmm_config::instance_info::InstanceInfo;
use crate::vmm_config::machine_config::{MachineConfig, MachineConfigError, MachineConfigUpdate};
use crate::vmm_config::memory_hotplug::{MemoryHotplugConfig, MemoryHotplugConfigError};
use crate::vmm_config::metrics::{MetricsConfig, MetricsConfigError, init_metrics};
use crate::vmm_config::mmds::{MmdsConfig, MmdsConfigError};
use crate::vmm_config::net::*;
use crate::vmm_config::pmem::{PmemBuilder, PmemConfig, PmemConfigError};
use crate::vmm_config::serial::SerialConfig;
use crate::vmm_config::snapshot::MemBackendType;
use crate::vmm_config::vsock::*;
use crate::vstate::memory;
use crate::vstate::memory::{GuestRegionMmap, MemfdBacking, MemoryError};

/// Errors encountered when configuring microVM resources.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ResourcesError {
    /// Balloon device error: {0}
    BalloonDevice(#[from] BalloonConfigError),
    /// Block device error: {0}
    BlockDevice(#[from] DriveError),
    /// Boot source error: {0}
    BootSource(#[from] BootSourceConfigError),
    /// File operation error: {0}
    File(#[from] std::io::Error),
    /// Invalid JSON: {0}
    InvalidJson(#[from] serde_json::Error),
    /// Logger error: {0}
    Logger(#[from] crate::logger::LoggerUpdateError),
    /// Metrics error: {0}
    Metrics(#[from] MetricsConfigError),
    /// MMDS error: {0}
    Mmds(#[from] mmds::data_store::MmdsDatastoreError),
    /// MMDS config error: {0}
    MmdsConfig(#[from] MmdsConfigError),
    /// Network device error: {0}
    NetDevice(#[from] NetworkInterfaceError),
    /// VM config error: {0}
    MachineConfig(#[from] MachineConfigError),
    /// Vsock device error: {0}
    VsockDevice(#[from] VsockConfigError),
    /// Entropy device error: {0}
    EntropyConfig(#[from] EntropyDeviceError),
    /// Pmem device error: {0}
    PmemConfig(#[from] PmemConfigError),
    /// Memory hotplug config error: {0}
    MemoryHotplugConfig(#[from] MemoryHotplugConfigError),
    /// Device passthrough config error: {0}
    DevicePassthroughConfig(#[from] DevicePassthroughConfigError),
    /// Passthrough devices attached, but PCI disabled
    DevicePassthroughWithoutPci,
    /// Passthrough devices are not compatible with Enclave mode
    DevicePassthroughWithEnclave,
    /// Passthrough devices are not compatible with memory hot-plugging device
    DevicePassthroughWithMemHotplug,
    /// Passthrough devices are not compatible with memory balloon device
    DevicePassthroughWithBalloon,
    /// Passthrough devices are not compatible with pmem device
    DevicePassthroughWithPmem,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(untagged)]
#[allow(missing_docs)]
pub enum CustomCpuTemplateOrPath {
    Path(PathBuf),
    Template(CustomCpuTemplate),
}

/// Used for configuring a vmm from one single json passed to the Firecracker process.
#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
#[allow(missing_docs)]
pub struct VmmConfig {
    pub balloon: Option<BalloonDeviceConfig>,
    pub drives: Vec<BlockDeviceConfig>,
    pub boot_source: BootSourceConfig,
    pub cpu_config: Option<CustomCpuTemplateOrPath>,
    pub logger: Option<LoggerConfig>,
    pub machine_config: Option<MachineConfig>,
    pub metrics: Option<MetricsConfig>,
    pub mmds_config: Option<MmdsConfig>,
    #[serde(default)]
    pub network_interfaces: Vec<NetworkInterfaceConfig>,
    pub vsock: Option<VsockDeviceConfig>,
    pub entropy: Option<EntropyDeviceConfig>,
    #[serde(default, rename = "pmem")]
    pub pmem_devices: Vec<PmemConfig>,
    #[serde(skip)]
    pub serial_config: Option<SerialConfig>,
    pub memory_hotplug: Option<MemoryHotplugConfig>,
    /// Enclave configuration for Nitro Enclaves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclave: Option<EnclaveConfig>,
    #[serde(default)]
    pub device_passthrough: Vec<DevicePassthroughConfig>,
}

/// A data structure that encapsulates the device configurations
/// held in the Vmm.
#[derive(Debug, Default)]
pub struct VmResources {
    /// The vCpu and memory configuration for this microVM.
    pub machine_config: MachineConfig,
    /// The boot source spec (contains both config and builder) for this microVM.
    pub boot_source: BootSource,
    /// The block devices.
    pub block: BlockBuilder,
    /// The vsock device.
    pub vsock: VsockBuilder,
    /// The balloon device.
    pub balloon: BalloonBuilder,
    /// The network devices builder.
    pub net_builder: NetBuilder,
    /// The entropy device builder.
    pub entropy: EntropyDeviceBuilder,
    /// The pmem device configs.
    pub pmem: PmemBuilder,
    /// The memory hotplug configuration.
    pub memory_hotplug: Option<MemoryHotplugConfig>,
    /// The optional Mmds data store.
    // This is initialised on demand (if ever used), so that we don't allocate it unless it's
    // actually used.
    pub mmds: Option<Arc<Mutex<Mmds>>>,
    /// Data store limit for the mmds.
    pub mmds_size_limit: usize,
    /// Whether or not to load boot timer device.
    pub boot_timer: bool,
    /// Whether or not to use PCIe transport for VirtIO devices.
    pub pci_enabled: bool,
    /// Whether the API server is running. Only then can the microVM be controlled at runtime:
    /// paused, snapshotted, or have devices hot-plugged.
    pub api_enabled: bool,
    /// Seccomp features enabled by the command line, in addition to the ones the microVM
    /// configuration needs.
    pub cmd_line_seccomp_features: SeccompFeatures,
    /// Where serial console output should be written to
    pub serial_out_path: Option<PathBuf>,
    /// Optional rate limiter config for serial output.
    pub serial_rate_limiter_cfg: Option<TokenBucketConfig>,
    /// Enclave configuration for Nitro Enclaves.
    pub enclave: Option<EnclaveConfig>,
    /// Device passthrough configuration.
    pub device_passthrough: DevicePassthroughConfigs,
}

impl VmResources {
    /// Returns a `TokenBucket` from the serial rate limiter config, if configured.
    pub fn serial_rate_limiter(&self) -> Option<crate::rate_limiter::TokenBucket> {
        self.serial_rate_limiter_cfg.as_ref().and_then(|cfg| {
            crate::rate_limiter::TokenBucket::new(
                cfg.size,
                cfg.one_time_burst.unwrap_or(0),
                cfg.refill_time,
            )
        })
    }

    /// Whether the microVM described by these resources needs `feature` at runtime.
    ///
    /// With the API running and root ports reserved for hot-plugging, a device of any hot-pluggable
    /// type can be added after boot, so the rules of all those device types are kept. The io_uring
    /// rules that hot-plugged drives using the Async io engine need are kept only when the machine
    /// configuration allows such drives.
    fn needs_seccomp_feature(&self, feature: SeccompFeature) -> bool {
        // The gdb stub pauses the vCPUs, which issues the same ioctls as pausing through the API.
        #[cfg(feature = "gdb")]
        let gdb = self.machine_config.gdb_socket_path.is_some();
        #[cfg(not(feature = "gdb"))]
        let gdb = false;
        // Only the PCI transport has the root ports that `pcie_hotplug_ports` reserves.
        let hotplug = self.api_enabled && self.machine_config.pcie_hotplug_ports > 0;
        let hotplug_async = hotplug && self.machine_config.hotplug_async_drives;

        match feature {
            SeccompFeature::Api => self.api_enabled || gdb,
            SeccompFeature::Pci => self.pci_enabled,
            SeccompFeature::Hotplug => hotplug,
            SeccompFeature::Block => hotplug || !self.block.devices.is_empty(),
            SeccompFeature::AsyncIo => hotplug_async || self.has_async_drive(),
            SeccompFeature::Net => hotplug || self.net_builder.iter().next().is_some(),
            SeccompFeature::Vsock => self.vsock.get().is_some(),
            SeccompFeature::Pmem => hotplug || !self.pmem.configs.is_empty(),
            SeccompFeature::MemoryHotplug => self.memory_hotplug.is_some(),
        }
    }

    /// Whether a configured drive uses the Async io engine.
    fn has_async_drive(&self) -> bool {
        self.block.devices.iter().any(|block| {
            matches!(
                &*block.lock().expect("Poisoned lock"),
                Block::Virtio(drive) if drive.file_engine_type() == FileEngineType::Async
            )
        })
    }

    /// The seccomp features derived from the transport, the configured devices and whether the API
    /// is running, without the ones the command line enables.
    ///
    /// Nitro Enclaves and passthrough devices are not described by features, so a microVM that
    /// uses them keeps the rules of every feature.
    fn derived_seccomp_features(&self) -> SeccompFeatures {
        if self.enclave.is_some() || !self.device_passthrough.configs.is_empty() {
            return SeccompFeatures::all();
        }
        SeccompFeature::ALL
            .iter()
            .copied()
            .filter(|&feature| self.needs_seccomp_feature(feature))
            .collect()
    }

    /// The seccomp features to compose the filters of the microVM with: the ones its configuration
    /// needs and the ones the command line adds, logged apart to tell why a rule is installed.
    pub fn enabled_seccomp_features(&self) -> SeccompFeatures {
        let derived = self.derived_seccomp_features();
        let added = self.cmd_line_seccomp_features;
        info!("Seccomp features required by the microVM: [{derived}]");
        if !added.is_empty() {
            info!("Seccomp features added by the command line: [{added}]");
        }
        derived | added
    }

    /// Configures Vmm resources as described by the `config_json` param.
    pub fn from_json(
        config_json: &str,
        instance_info: &InstanceInfo,
        mmds_size_limit: usize,
        metadata_json: Option<&str>,
        pci_enabled: bool,
    ) -> Result<Self, ResourcesError> {
        let vmm_config = serde_json::from_str::<VmmConfig>(config_json)?;
        Self::from_config(
            vmm_config,
            instance_info,
            mmds_size_limit,
            metadata_json,
            pci_enabled,
        )
    }

    /// Configures Vmm resources as described by an already parsed `vmm_config`.
    pub fn from_config(
        vmm_config: VmmConfig,
        instance_info: &InstanceInfo,
        mmds_size_limit: usize,
        metadata_json: Option<&str>,
        pci_enabled: bool,
    ) -> Result<Self, ResourcesError> {
        if let Some(logger_config) = vmm_config.logger {
            crate::logger::LOGGER.update(logger_config)?;
        }

        if let Some(metrics) = vmm_config.metrics {
            init_metrics(metrics)?;
        }

        let mut resources: Self = Self {
            mmds_size_limit,
            pci_enabled,
            ..Default::default()
        };
        if let Some(machine_config) = vmm_config.machine_config {
            let machine_config = MachineConfigUpdate::from(machine_config);
            resources.update_machine_config(&machine_config)?;
        }

        if let Some(either) = vmm_config.cpu_config {
            match either {
                CustomCpuTemplateOrPath::Path(path) => {
                    let cpu_config_json =
                        std::fs::read_to_string(path).map_err(ResourcesError::File)?;
                    let cpu_template = CustomCpuTemplate::try_from(cpu_config_json.as_str())?;
                    resources.set_custom_cpu_template(cpu_template);
                }
                CustomCpuTemplateOrPath::Template(template) => {
                    resources.set_custom_cpu_template(template)
                }
            }
        }

        resources.build_boot_source(vmm_config.boot_source)?;

        for drive_config in vmm_config.drives.into_iter() {
            resources
                .machine_config
                .validate_num_queues(&drive_config.drive_id, drive_config.num_queues)?;
            resources.set_block_device(drive_config)?;
        }

        for net_config in vmm_config.network_interfaces.into_iter() {
            resources.build_net_device(net_config)?;
        }

        if let Some(vsock_config) = vmm_config.vsock {
            resources.set_vsock_device(vsock_config)?;
        }

        if let Some(balloon_config) = vmm_config.balloon {
            resources.set_balloon_device(balloon_config)?;
        }

        // Init the data store from file, if present.
        if let Some(data) = metadata_json {
            resources.locked_mmds_or_default()?.put_data(
                serde_json::from_str(data).expect("MMDS error: metadata provided not valid json"),
            )?;
            info!("Successfully added metadata to mmds from file");
        }

        if let Some(mmds_config) = vmm_config.mmds_config {
            resources.set_mmds_config(mmds_config, &instance_info.id)?;
        }

        if let Some(entropy_device_config) = vmm_config.entropy {
            resources.build_entropy_device(entropy_device_config)?;
        }

        for pmem_config in vmm_config.pmem_devices.into_iter() {
            resources.build_pmem_device(pmem_config)?;
        }

        if let Some(serial_cfg) = vmm_config.serial_config {
            resources.serial_out_path = serial_cfg.serial_out_path;
            resources.serial_rate_limiter_cfg = serial_cfg.rate_limiter;
        }

        if let Some(memory_hotplug_config) = vmm_config.memory_hotplug {
            resources.set_memory_hotplug_config(memory_hotplug_config)?;
        }

        if let Some(enclave) = vmm_config.enclave {
            resources.set_enclave_config(enclave);
        }

        for config in vmm_config.device_passthrough {
            resources.device_passthrough.add(config)?;
        }

        Ok(resources)
    }

    /// Validate the VM configuration for incompatibilities
    pub fn validate(&self) -> Result<(), ResourcesError> {
        if !self.device_passthrough.configs.is_empty() {
            self.compatible_with_passthrough_device()?;
        }
        Ok(())
    }

    /// Check if current config is compatible with adding a balloon device
    pub fn compatible_with_balloon(&self) -> Result<(), ResourcesError> {
        if !self.device_passthrough.configs.is_empty() {
            return Err(ResourcesError::DevicePassthroughWithBalloon);
        }
        Ok(())
    }

    /// Check if current config is compatible with adding a memory hotplug device
    pub fn compatible_with_memory_hotplug(&self) -> Result<(), ResourcesError> {
        if !self.device_passthrough.configs.is_empty() {
            return Err(ResourcesError::DevicePassthroughWithMemHotplug);
        }
        Ok(())
    }

    /// Check if current config is compatible with adding a pmem device
    pub fn compatible_with_pmem(&self) -> Result<(), ResourcesError> {
        if !self.device_passthrough.configs.is_empty() {
            return Err(ResourcesError::DevicePassthroughWithPmem);
        }
        Ok(())
    }

    /// Check if current config is compatible with adding a passthrough device
    pub fn compatible_with_passthrough_device(&self) -> Result<(), ResourcesError> {
        if self.enclave.is_some() {
            return Err(ResourcesError::DevicePassthroughWithEnclave);
        }
        if !self.pci_enabled {
            return Err(ResourcesError::DevicePassthroughWithoutPci);
        }
        if self.memory_hotplug.is_some() {
            return Err(ResourcesError::DevicePassthroughWithMemHotplug);
        }
        if self.balloon.get().is_some() {
            return Err(ResourcesError::DevicePassthroughWithBalloon);
        }
        if !self.pmem.configs.is_empty() {
            return Err(ResourcesError::DevicePassthroughWithPmem);
        }
        Ok(())
    }

    /// Check if current config is compatible with using Enclave backend
    pub fn compatible_with_enclave(&self) -> Result<(), ResourcesError> {
        if !self.device_passthrough.configs.is_empty() {
            return Err(ResourcesError::DevicePassthroughWithEnclave);
        }
        Ok(())
    }

    /// If not initialised, create the mmds data store with the default config.
    pub fn mmds_or_default(&mut self) -> Result<&Arc<Mutex<Mmds>>, MmdsConfigError> {
        Ok(self
            .mmds
            .get_or_insert(Arc::new(Mutex::new(Mmds::try_new(self.mmds_size_limit)?))))
    }

    /// If not initialised, create the mmds data store with the default config.
    pub fn locked_mmds_or_default(&mut self) -> Result<MutexGuard<'_, Mmds>, MmdsConfigError> {
        let mmds = self.mmds_or_default()?;
        Ok(mmds.lock().expect("Poisoned lock"))
    }

    /// Add a custom CPU template to the VM resources
    /// to configure vCPUs.
    pub fn set_custom_cpu_template(&mut self, cpu_template: CustomCpuTemplate) {
        self.machine_config.set_custom_cpu_template(cpu_template);
    }

    /// Updates the configuration of the microVM.
    pub fn update_machine_config(
        &mut self,
        update: &MachineConfigUpdate,
    ) -> Result<(), MachineConfigError> {
        let updated = self.machine_config.update(update)?;

        if updated.pcie_hotplug_ports > 0 && !self.pci_enabled {
            return Err(MachineConfigError::PcieHotplugPortsRequirePci);
        }
        if updated.hotplug_async_drives && updated.pcie_hotplug_ports == 0 {
            return Err(MachineConfigError::HotplugAsyncDrivesRequirePorts);
        }

        for config in self.block.configs() {
            updated.validate_num_queues(&config.drive_id, config.num_queues)?;
        }

        // The VM cannot have a memory size smaller than the target size
        // of the balloon device, if present.
        if self.balloon.get().is_some()
            && updated.mem_size_mib
                < self
                    .balloon
                    .get_config()
                    .map_err(|_| MachineConfigError::InvalidVmState)?
                    .amount_mib as usize
        {
            return Err(MachineConfigError::IncompatibleBalloonSize);
        }

        self.machine_config = updated;

        Ok(())
    }

    // Repopulate the MmdsConfig based on information from the data store
    // and the associated net devices.
    fn mmds_config(&self) -> Option<MmdsConfig> {
        // If the data store is not initialised, we can be sure that the user did not configure
        // mmds.
        let mmds = self.mmds.as_ref()?;

        let mut mmds_config = None;
        let net_devs_with_mmds: Vec<_> = self
            .net_builder
            .iter()
            .filter(|net| net.lock().expect("Poisoned lock").mmds_ns().is_some())
            .collect();

        if !net_devs_with_mmds.is_empty() {
            let mmds_guard = mmds.lock().expect("Poisoned lock");
            let mut inner_mmds_config = MmdsConfig {
                version: mmds_guard.version(),
                network_interfaces: vec![],
                ipv4_address: None,
                imds_compat: mmds_guard.imds_compat(),
            };

            for net_dev in net_devs_with_mmds {
                let net = net_dev.lock().unwrap();
                inner_mmds_config
                    .network_interfaces
                    .push(net.id().to_string());
                // Only need to get one ip address, as they will all be equal.
                if inner_mmds_config.ipv4_address.is_none() {
                    // Safe to unwrap the mmds_ns as the filter() explicitly checks for
                    // its existence.
                    inner_mmds_config.ipv4_address = Some(net.mmds_ns().unwrap().ipv4_addr());
                }
            }

            mmds_config = Some(inner_mmds_config);
        }

        mmds_config
    }

    /// Sets a balloon device to be attached when the VM starts.
    pub fn set_balloon_device(
        &mut self,
        config: BalloonDeviceConfig,
    ) -> Result<(), BalloonConfigError> {
        // The balloon cannot have a target size greater than the size of
        // the guest memory.
        if config.amount_mib as usize > self.machine_config.mem_size_mib {
            return Err(BalloonConfigError::TooManyPagesRequested);
        }

        self.balloon.set(config)
    }

    /// Obtains the boot source hooks (kernel fd, command line creation and validation).
    pub fn build_boot_source(
        &mut self,
        boot_source_cfg: BootSourceConfig,
    ) -> Result<(), BootSourceConfigError> {
        self.boot_source = BootSource {
            builder: Some(BootConfig::new(&boot_source_cfg)?),
            config: boot_source_cfg,
        };

        Ok(())
    }

    /// Inserts a block to be attached when the VM starts.
    // Only call this function as part of user configuration.
    // If the drive_id does not exist, a new Block Device Config is added to the list.
    pub fn set_block_device(
        &mut self,
        block_device_config: BlockDeviceConfig,
    ) -> Result<(), DriveError> {
        let has_pmem_root = self.pmem.has_root_device();
        self.block.insert(block_device_config, has_pmem_root)
    }

    /// Builds a network device to be attached when the VM starts.
    pub fn build_net_device(
        &mut self,
        body: NetworkInterfaceConfig,
    ) -> Result<(), NetworkInterfaceError> {
        let _ = self.net_builder.build(body)?;
        Ok(())
    }

    /// Sets a vsock device to be attached when the VM starts.
    pub fn set_vsock_device(&mut self, config: VsockDeviceConfig) -> Result<(), VsockConfigError> {
        self.vsock.insert(config)
    }

    /// Sets the enclave config.
    pub fn set_enclave_config(&mut self, config: EnclaveConfig) {
        self.enclave = Some(config);
    }

    /// Builds an entropy device to be attached when the VM starts.
    pub fn build_entropy_device(
        &mut self,
        body: EntropyDeviceConfig,
    ) -> Result<(), EntropyDeviceError> {
        self.entropy.insert(body)
    }

    /// Builds a pmem device to be attached when the VM starts.
    pub fn build_pmem_device(&mut self, body: PmemConfig) -> Result<(), PmemConfigError> {
        let has_block_root = self.block.has_root_device();
        self.pmem.build(body, has_block_root)
    }

    /// Sets the memory hotplug configuration.
    pub fn set_memory_hotplug_config(
        &mut self,
        config: MemoryHotplugConfig,
    ) -> Result<(), MemoryHotplugConfigError> {
        config.validate()?;
        self.memory_hotplug = Some(config);
        Ok(())
    }

    /// Setter for mmds config.
    pub fn set_mmds_config(
        &mut self,
        config: MmdsConfig,
        instance_id: &str,
    ) -> Result<(), MmdsConfigError> {
        self.set_mmds_network_stack_config(&config)?;
        self.set_mmds_basic_config(config.version, config.imds_compat, instance_id)?;

        Ok(())
    }

    /// Updates MMDS-related config other than MMDS network stack.
    pub fn set_mmds_basic_config(
        &mut self,
        version: MmdsVersion,
        imds_compat: bool,
        instance_id: &str,
    ) -> Result<(), MmdsConfigError> {
        let mut mmds_guard = self.locked_mmds_or_default()?;
        mmds_guard.set_version(version);
        mmds_guard.set_imds_compat(imds_compat);
        mmds_guard.set_aad(instance_id);

        Ok(())
    }

    // Updates MMDS Network Stack for network interfaces to allow forwarding
    // requests to MMDS (or not).
    fn set_mmds_network_stack_config(
        &mut self,
        config: &MmdsConfig,
    ) -> Result<(), MmdsConfigError> {
        // Check IPv4 address validity.
        let ipv4_addr = match config.ipv4_addr() {
            Some(ipv4_addr) if is_link_local_valid(ipv4_addr) => Ok(ipv4_addr),
            None => Ok(MmdsNetworkStack::default_ipv4_addr()),
            _ => Err(MmdsConfigError::InvalidIpv4Addr),
        }?;

        let network_interfaces = config.network_interfaces();
        // Ensure that at least one network ID is specified.
        if network_interfaces.is_empty() {
            return Err(MmdsConfigError::EmptyNetworkIfaceList);
        }

        // Ensure all interface IDs specified correspond to existing net devices.
        if !network_interfaces.iter().all(|id| {
            self.net_builder
                .iter()
                .any(|device| device.lock().expect("Poisoned lock").id() == id)
        }) {
            return Err(MmdsConfigError::InvalidNetworkInterfaceId);
        }

        // Safe to unwrap because we've just made sure that it's initialised.
        let mmds = self.mmds_or_default()?.clone();

        // Create `MmdsNetworkStack` and configure the IPv4 address for
        // existing built network devices whose names are defined in the
        // network interface ID list.
        for net_device in self.net_builder.iter() {
            let mut net_device_lock = net_device.lock().expect("Poisoned lock");
            if network_interfaces.contains(&net_device_lock.id) {
                net_device_lock.configure_mmds_network_stack(ipv4_addr, mmds.clone());
            } else {
                net_device_lock.disable_mmds_network_stack();
            }
        }

        Ok(())
    }

    /// Whether guest memory has to be backed by a memfd rather than anonymous memory.
    ///
    /// Page faults are more expensive for shared memory mappings, including memfd. For this
    /// reason, guest memory is only backed by a memfd when something outside of Firecracker
    /// has to see it: a vhost-user-blk device, or a memory backend configured in
    /// `machine-config`.
    ///
    /// This is for a boot. After a restore, `machine-config.mem_backend` reports the backend
    /// of the restore, and only `SharedMemfd` means that memory is in a memfd.
    fn memfd_required(&self) -> bool {
        if let Some(backend) = &self.machine_config.mem_backend
            && backend.backend_type == MemBackendType::SharedMemfd
        {
            return true;
        }
        self.block
            .devices
            .iter()
            .any(|b| b.lock().expect("Poisoned lock").is_vhost_user())
    }

    /// Total size in bytes of guest memory: the given DRAM regions plus the virtio-mem
    /// hotpluggable region, if one is configured. This is the size of the memfd when memory is
    /// memfd-backed, and of a full guest memory snapshot file.
    fn guest_memory_size(&self, dram: &[(GuestAddress, usize)]) -> Result<u64, MemoryError> {
        let hotplug_size = self
            .memory_hotplug
            .as_ref()
            .map(|cfg| u32_mib_to_bytes(cfg.total_size_mib))
            .unwrap_or(0);
        dram.iter()
            .try_fold(hotplug_size, |acc, &(_, size)| acc.checked_add(size as u64))
            .ok_or(MemoryError::OffsetTooLarge)
    }

    /// Allocates guest DRAM in a configuration most appropriate for these [`VmResources`].
    ///
    /// When memory is memfd-backed, a single memfd is created for DRAM *and* the hotpluggable
    /// region, laid out like a guest memory snapshot file. The returned [`MemfdBacking`] must
    /// then be passed to [`Self::allocate_memory_region`] so that the hotpluggable region is
    /// mapped from the same memfd, right after DRAM.
    pub fn allocate_guest_memory(
        &self,
    ) -> Result<(Vec<GuestRegionMmap>, Option<MemfdBacking>), MemoryError> {
        self.allocate_guest_memory_backed(self.memfd_required())
    }

    /// [`Self::allocate_guest_memory`] with the memfd decision made by the caller.
    fn allocate_guest_memory_backed(
        &self,
        memfd: bool,
    ) -> Result<(Vec<GuestRegionMmap>, Option<MemfdBacking>), MemoryError> {
        let regions =
            crate::arch::arch_memory_regions(mib_to_bytes(self.machine_config.mem_size_mib))?;

        if memfd {
            let mut backing = MemfdBacking::new(
                self.guest_memory_size(&regions)?,
                self.machine_config.huge_pages,
            )?;
            let guest_memory = backing.allocate(
                &regions,
                self.machine_config.track_dirty_pages,
                self.machine_config.huge_pages,
            )?;
            Ok((guest_memory, Some(backing)))
        } else {
            let guest_memory = memory::anonymous(
                &regions,
                self.machine_config.track_dirty_pages,
                self.machine_config.huge_pages,
            )?;
            Ok((guest_memory, None))
        }
    }

    /// Allocates the hotpluggable guest memory region, from the memfd returned by
    /// [`Self::allocate_guest_memory`] if there is one.
    pub fn allocate_memory_region(
        &self,
        start: GuestAddress,
        size: usize,
        backing: Option<&mut MemfdBacking>,
    ) -> Result<GuestRegionMmap, MemoryError> {
        let mut regions = match backing {
            Some(backing) => backing.allocate(
                &[(start, size)],
                self.machine_config.track_dirty_pages,
                self.machine_config.huge_pages,
            )?,
            None => memory::anonymous(
                &[(start, size)],
                self.machine_config.track_dirty_pages,
                self.machine_config.huge_pages,
            )?,
        };
        Ok(regions.pop().unwrap())
    }

    /// Adds a passthrough device configuration.
    pub fn set_passthrough_device(
        &mut self,
        config: DevicePassthroughConfig,
    ) -> Result<(), DevicePassthroughConfigError> {
        self.device_passthrough.add(config)
    }
}

impl From<&VmResources> for VmmConfig {
    fn from(resources: &VmResources) -> Self {
        VmmConfig {
            balloon: resources.balloon.get_config().ok(),
            drives: resources.block.configs(),
            boot_source: resources.boot_source.config.clone(),
            cpu_config: None,
            logger: None,
            machine_config: Some(resources.machine_config.clone()),
            metrics: None,
            mmds_config: resources.mmds_config(),
            network_interfaces: resources.net_builder.configs(),
            vsock: resources.vsock.config(),
            entropy: resources.entropy.config(),
            pmem_devices: resources.pmem.configs.clone(),
            // serial_config is marked serde(skip) so that it doesnt end up in snapshots.
            serial_config: None,
            memory_hotplug: resources.memory_hotplug.clone(),
            enclave: resources.enclave.clone(),
            device_passthrough: resources.device_passthrough.configs.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::linux::fs::MetadataExt;
    use std::str::FromStr;

    use serde_json::{Map, Value};
    use vm_memory::GuestMemoryRegion;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::HTTP_MAX_PAYLOAD_SIZE;
    use crate::cpu_config::templates::test_utils::TEST_TEMPLATE_JSON;
    use crate::cpu_config::templates::{CpuTemplateType, StaticCpuTemplate};
    use crate::devices::virtio::block::virtio::VirtioBlockError;
    use crate::devices::virtio::block::{BlockError, CacheType};
    use crate::devices::virtio::device::VirtioDevice;
    use crate::devices::virtio::vsock::VSOCK_DEV_ID;
    use crate::resources::VmResources;
    use crate::utils::net::mac::MacAddr;
    use crate::utils::u64_to_usize;
    use crate::vmm_config::RateLimiterConfig;
    use crate::vmm_config::boot_source::{BootConfig, BootSource, BootSourceConfig};
    use crate::vmm_config::drive::{BlockBuilder, BlockDeviceConfig};
    use crate::vmm_config::machine_config::HugePageConfig::{Hugetlbfs2M, Transparent};
    use crate::vmm_config::machine_config::{
        HugePageConfig, MAX_PCIE_HOTPLUG_PORTS, MachineConfig, MachineConfigError,
    };
    use crate::vmm_config::net::{NetBuilder, NetworkInterfaceConfig};
    use crate::vmm_config::vsock::tests::default_config;
    use crate::vstate::vm::MAX_SUPPORTED_KVM_VCPUS;

    fn default_net_cfg() -> NetworkInterfaceConfig {
        NetworkInterfaceConfig {
            iface_id: "net_if1".to_string(),
            // TempFile::new_with_prefix("") generates a random file name used as random net_if
            // name.
            host_dev_name: TempFile::new_with_prefix("")
                .unwrap()
                .as_path()
                .to_str()
                .unwrap()
                .to_string(),
            guest_mac: Some(MacAddr::from_str("01:23:45:67:89:0a").unwrap()),
            mtu: None,
            rx_rate_limiter: Some(RateLimiterConfig::default()),
            tx_rate_limiter: Some(RateLimiterConfig::default()),
            dmb_size_mib: None,
        }
    }

    fn default_net_builder() -> NetBuilder {
        let mut net_builder = NetBuilder::new();
        net_builder.build(default_net_cfg()).unwrap();

        net_builder
    }

    fn default_block_cfg() -> (BlockDeviceConfig, TempFile) {
        let tmp_file = TempFile::new().unwrap();
        (
            BlockDeviceConfig {
                drive_id: "block1".to_string(),
                partuuid: Some("0eaa91a0-01".to_string()),
                is_root_device: false,
                cache_type: CacheType::Unsafe,

                is_read_only: Some(false),
                discard: None,
                num_queues: None,
                path_on_host: Some(tmp_file.as_path().to_str().unwrap().to_string()),
                rate_limiter: Some(RateLimiterConfig::default()),
                file_engine_type: None,
                image_format: None,
                blk_size: None,
                topology: None,

                socket: None,
                dmb_size_mib: None,
            },
            tmp_file,
        )
    }

    fn default_blocks() -> BlockBuilder {
        let mut blocks = BlockBuilder::new();
        let (cfg, _file) = default_block_cfg();
        blocks.insert(cfg, false).unwrap();
        blocks
    }

    fn default_boot_cfg() -> BootSource {
        let tmp_file = TempFile::new().unwrap();
        BootSource {
            config: BootSourceConfig::default(),
            builder: Some(BootConfig {
                cmdline: None,
                kernel_file: File::open(tmp_file.as_path()).unwrap(),
                initrd_file: Some(File::open(tmp_file.as_path()).unwrap()),
            }),
        }
    }

    fn default_vm_resources() -> VmResources {
        VmResources {
            machine_config: MachineConfig::default(),
            boot_source: default_boot_cfg(),
            block: default_blocks(),
            vsock: Default::default(),
            balloon: Default::default(),
            net_builder: default_net_builder(),
            mmds: None,
            boot_timer: false,
            mmds_size_limit: HTTP_MAX_PAYLOAD_SIZE,
            entropy: Default::default(),
            pmem: Default::default(),
            pci_enabled: false,
            api_enabled: false,
            cmd_line_seccomp_features: SeccompFeatures::empty(),
            serial_out_path: None,
            serial_rate_limiter_cfg: None,
            memory_hotplug: Default::default(),
            enclave: None,
            device_passthrough: Default::default(),
        }
    }

    const HOTPLUG_CONFIG: MemoryHotplugConfig = MemoryHotplugConfig {
        total_size_mib: 256,
        block_size_mib: 2,
        slot_size_mib: 128,
    };

    #[test]
    fn test_guest_memory_size() {
        let dram = [(GuestAddress(0), 0x1000), (GuestAddress(0x2000), 0x3000)];

        let mut resources = default_vm_resources();
        assert_eq!(resources.guest_memory_size(&dram).unwrap(), 0x4000);

        resources.set_memory_hotplug_config(HOTPLUG_CONFIG).unwrap();
        assert_eq!(
            resources.guest_memory_size(&dram).unwrap(),
            0x4000 + u32_mib_to_bytes(HOTPLUG_CONFIG.total_size_mib)
        );

        assert!(matches!(
            resources.guest_memory_size(&[(GuestAddress(0), usize::MAX)]),
            Err(MemoryError::OffsetTooLarge)
        ));
    }

    #[test]
    fn test_allocate_guest_memory() {
        let mut resources = default_vm_resources();
        resources.set_memory_hotplug_config(HOTPLUG_CONFIG).unwrap();
        let dram_size = mib_to_bytes(resources.machine_config.mem_size_mib) as u64;
        // Right after DRAM, which does not start at guest address 0 on all architectures.
        let hotplug_addr = crate::arch::arch_memory_regions(u64_to_usize(dram_size))
            .unwrap()
            .iter()
            .map(|&(start, size)| start.0 + size as u64)
            .max()
            .map(GuestAddress)
            .unwrap();
        let hotplug_size = u64_to_usize(u32_mib_to_bytes(HOTPLUG_CONFIG.total_size_mib));

        // No vhost-user device: anonymous memory, for DRAM and the hotplug region alike.
        assert!(!resources.memfd_required());
        let (regions, mut backing) = resources.allocate_guest_memory().unwrap();
        assert!(backing.is_none());
        assert!(regions.iter().all(|r| r.file_offset().is_none()));
        let region = resources
            .allocate_memory_region(hotplug_addr, hotplug_size, backing.as_mut())
            .unwrap();
        assert!(region.file_offset().is_none());

        // memfd: DRAM regions and then the hotplug region are mapped from one memfd, each at the
        // sum of the sizes of the regions before it, which is the layout of a snapshot file.
        let (regions, mut backing) = resources.allocate_guest_memory_backed(true).unwrap();
        let memfd = backing.as_ref().unwrap().file.as_raw_fd();
        let mut offset = 0;
        for region in &regions {
            let file_offset = region.file_offset().unwrap();
            assert_eq!(file_offset.file().as_raw_fd(), memfd);
            assert_eq!(file_offset.start(), offset);
            offset += region.len();
        }
        assert_eq!(offset, dram_size);
        let region = resources
            .allocate_memory_region(hotplug_addr, hotplug_size, backing.as_mut())
            .unwrap();
        let file_offset = region.file_offset().unwrap();
        assert_eq!(file_offset.file().as_raw_fd(), memfd);
        assert_eq!(file_offset.start(), dram_size);
    }

    #[test]
    fn test_from_json() {
        let kernel_file = TempFile::new().unwrap();
        let rootfs_file = TempFile::new().unwrap();
        let scratch_file = TempFile::new().unwrap();
        scratch_file.as_file().set_len(0x1000).unwrap();
        let default_instance_info = InstanceInfo::default();

        // We will test different scenarios with invalid resources configuration and
        // check the expected errors. We include configuration for the kernel and rootfs
        // in every json because they are mandatory fields. If we don't configure
        // these resources, it is considered an invalid json and the test will crash.

        // Invalid JSON string must yield a `serde_json` error.
        let error = VmResources::from_json(
            r#"}"#,
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(error, ResourcesError::InvalidJson(_)),
            "{:?}",
            error
        );

        // Valid JSON string without the configuration for kernel or rootfs
        // result in an invalid JSON error.
        let error = VmResources::from_json(
            r#"{}"#,
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(error, ResourcesError::InvalidJson(_)),
            "{:?}",
            error
        );

        // Invalid kernel path.
        let mut json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "/invalid/path",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ]
            }}"#,
            rootfs_file.as_path().to_str().unwrap()
        );

        let error = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                ResourcesError::BootSource(BootSourceConfigError::InvalidKernelPath(_))
            ),
            "{:?}",
            error
        );

        // Invalid rootfs path.
        json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "/invalid/path",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ]
            }}"#,
            kernel_file.as_path().to_str().unwrap()
        );

        let error = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                ResourcesError::BlockDevice(DriveError::CreateBlockDevice(
                    BlockError::VirtioBackend(VirtioBlockError::BackingFile(_, _)),
                ))
            ),
            "{:?}",
            error
        );
        // Valid config for x86 but invalid on aarch64 since it uses cpu_template.
        json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ],
                    "machine-config": {{
                        "vcpu_count": 2,
                        "mem_size_mib": 1024,
                        "cpu_template": "C3"
                    }}
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap()
        );
        #[cfg(target_arch = "x86_64")]
        VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap();
        #[cfg(target_arch = "aarch64")]
        VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();

        // Invalid memory size.
        json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ],
                    "machine-config": {{
                        "vcpu_count": 2,
                        "mem_size_mib": 0
                    }}
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap()
        );

        let error = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                ResourcesError::MachineConfig(MachineConfigError::InvalidMemorySize)
            ),
            "{:?}",
            error
        );

        // A memory backend in the machine configuration: `SharedMemfd` is kept, anything
        // else is rejected.
        for (backend_type, expected) in [
            ("SharedMemfd", Ok(())),
            ("Uffd", Err(MachineConfigError::InvalidMemBackend)),
            ("File", Err(MachineConfigError::InvalidMemBackend)),
        ] {
            json = format!(
                r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ],
                    "machine-config": {{
                        "vcpu_count": 2,
                        "mem_size_mib": 1024,
                        "mem_backend": {{
                            "backend_type": "{}",
                            "backend_path": "/backend.sock"
                        }}
                    }}
            }}"#,
                kernel_file.as_path().to_str().unwrap(),
                rootfs_file.as_path().to_str().unwrap(),
                backend_type,
            );
            let result = VmResources::from_json(
                json.as_str(),
                &default_instance_info,
                HTTP_MAX_PAYLOAD_SIZE,
                None,
                false,
            );
            match expected {
                Ok(()) => {
                    let resources = result.unwrap();
                    let mem_backend = resources.machine_config.mem_backend.as_ref().unwrap();
                    assert_eq!(mem_backend.backend_type, MemBackendType::SharedMemfd);
                    assert_eq!(mem_backend.backend_path, PathBuf::from("/backend.sock"));
                    assert!(resources.memfd_required());
                }
                Err(expected) => {
                    let error = result.unwrap_err();
                    assert!(
                        matches!(
                            &error,
                            ResourcesError::MachineConfig(err) if *err == expected
                        ),
                        "{:?}",
                        error
                    );
                }
            }
        }

        // Invalid path for logger pipe.
        json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ],
                    "logger": {{
	                    "log_path": "/invalid/path"
                    }}
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap()
        );

        let error = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                ResourcesError::Logger(crate::logger::LoggerUpdateError(_))
            ),
            "{:?}",
            error
        );

        // Invalid path for metrics pipe.
        json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ],
                    "metrics": {{
	                    "metrics_path": "/invalid/path"
                    }}
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap()
        );

        let error = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                ResourcesError::Metrics(MetricsConfigError::InitializationFailure { .. })
            ),
            "{:?}",
            error
        );

        // Reuse of a host name.
        json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ],
                    "network-interfaces": [
                        {{
                            "iface_id": "netif1",
                            "host_dev_name": "hostname7"
                        }},
                        {{
                            "iface_id": "netif2",
                            "host_dev_name": "hostname7"
                        }}
                    ]
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap()
        );

        let error = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();

        assert!(
            matches!(
                error,
                ResourcesError::NetDevice(NetworkInterfaceError::CreateNetworkDevice(
                    crate::devices::virtio::net::NetError::TapOpen { .. },
                ))
            ),
            "{:?}",
            error
        );

        // Let's try now passing a valid configuration. We won't include any logger
        // or metrics configuration because these were already initialized in other
        // tests of this module and the reinitialization of them will cause crashing.
        json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ],
                    "network-interfaces": [
                        {{
                            "iface_id": "netif",
                            "host_dev_name": "hostname8"
                        }}
                    ],
                    "machine-config": {{
                        "vcpu_count": 2,
                        "mem_size_mib": 1024,
                        "smt": false
                    }},
                    "mmds-config": {{
                        "version": "V2",
                        "ipv4_address": "169.254.170.2",
                        "network_interfaces": ["netif"]
                    }}
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap(),
        );
        VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap();

        // Test all configuration, this time trying to set default configuration
        // for version and IPv4 address.
        let kernel_file = TempFile::new().unwrap();
        json = format!(
            r#"{{
                    "balloon": {{
                        "amount_mib": 0,
                        "deflate_on_oom": false,
                        "stats_polling_interval_s": 0
                    }},
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ],
                    "pmem": [
                        {{
                            "id": "pmem",
                            "path_on_host": "{}",
                            "root_device": false,
                            "read_only": false
                        }}
                    ],
                    "network-interfaces": [
                        {{
                            "iface_id": "netif",
                            "host_dev_name": "hostname9"
                        }}
                    ],
                    "machine-config": {{
                        "vcpu_count": 2,
                        "mem_size_mib": 1024,
                        "smt": false
                    }},
                    "mmds-config": {{
                        "network_interfaces": ["netif"],
                        "ipv4_address": "169.254.1.1"
                    }}
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap(),
            scratch_file.as_path().to_str().unwrap(),
        );
        let resources = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            1200,
            Some(r#"{"key": "value"}"#),
            false,
        )
        .unwrap();
        let mut map = Map::new();
        map.insert("key".to_string(), Value::String("value".to_string()));
        assert_eq!(
            resources.mmds.unwrap().lock().unwrap().data_store_value(),
            Value::Object(map)
        );
    }

    #[test]
    fn test_cpu_config_from_invalid_json() {
        // Invalid cpu config file path.
        // `VmResources::from_json()` should fail with `Error::File`.
        let kernel_file = TempFile::new().unwrap();
        let rootfs_file = TempFile::new().unwrap();
        let default_instance_info = InstanceInfo::default();

        let json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "cpu-config": "/invalid/path",
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ]
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap(),
        );

        let error = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap_err();
        assert!(matches!(error, ResourcesError::File(_)), "{:?}", error);
    }

    #[test]
    fn test_cpu_config_inline() {
        // Include custom cpu template directly inline in config json
        let kernel_file = TempFile::new().unwrap();
        let rootfs_file = TempFile::new().unwrap();
        let default_instance_info = InstanceInfo::default();

        let json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "cpu-config": {},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ]
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            TEST_TEMPLATE_JSON,
            rootfs_file.as_path().to_str().unwrap(),
        );

        VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap();
    }

    #[test]
    fn test_cpu_config_from_valid_json() {
        // Valid cpu config file path.
        // `VmResources::from_json()` should succeed and it should have a custom CPU template.
        let kernel_file = TempFile::new().unwrap();
        let rootfs_file = TempFile::new().unwrap();
        let default_instance_info = InstanceInfo::default();
        let cpu_config_file = TempFile::new().unwrap();
        cpu_config_file
            .as_file()
            .write_all("{}".as_bytes())
            .unwrap();

        let json = format!(
            r#"{{
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "cpu-config": "{}",
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false
                        }}
                    ]
            }}"#,
            kernel_file.as_path().to_str().unwrap(),
            cpu_config_file.as_path().to_str().unwrap(),
            rootfs_file.as_path().to_str().unwrap(),
        );

        let vm_resources = VmResources::from_json(
            json.as_str(),
            &default_instance_info,
            HTTP_MAX_PAYLOAD_SIZE,
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            vm_resources.machine_config.cpu_template,
            Some(CpuTemplateType::Custom(CustomCpuTemplate::default()))
        );
    }

    #[test]
    fn test_cast_to_vmm_config() {
        // No mmds config.
        {
            let kernel_file = TempFile::new().unwrap();
            let rootfs_file = TempFile::new().unwrap();
            let json = format!(
                r#"{{
                    "balloon": {{
                        "amount_mib": 0,
                        "deflate_on_oom": false,
                        "stats_polling_interval_s": 0
                    }},
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false,
                            "discard": false,
                            "io_engine": "Sync",
                            "blk_size": 512,
                            "topology": {{
                                "physical_block_exp": 0,
                                "alignment_offset": 0,
                                "min_io_size": 0,
                                "opt_io_size": 128
                            }}
                        }}
                    ],
                    "network-interfaces": [
                        {{
                            "iface_id": "netif1",
                            "host_dev_name": "hostname9"
                        }},
                        {{
                            "iface_id": "netif2",
                            "host_dev_name": "hostname10"
                        }}
                    ],
                    "machine-config": {{
                        "vcpu_count": 2,
                        "mem_size_mib": 1024,
                        "smt": false
                    }},
                    "entropy": {{}}
            }}"#,
                kernel_file.as_path().to_str().unwrap(),
                rootfs_file.as_path().to_str().unwrap(),
            );

            {
                let resources = VmResources::from_json(
                    json.as_str(),
                    &InstanceInfo::default(),
                    HTTP_MAX_PAYLOAD_SIZE,
                    None,
                    false,
                )
                .unwrap();

                let initial_vmm_config = serde_json::from_str::<VmmConfig>(&json).unwrap();
                let vmm_config: VmmConfig = (&resources).into();
                assert_eq!(initial_vmm_config, vmm_config);
            }

            {
                // In this case the mmds data store will be initialised but the config still None.
                let resources = VmResources::from_json(
                    json.as_str(),
                    &InstanceInfo::default(),
                    HTTP_MAX_PAYLOAD_SIZE,
                    Some(r#"{"key": "value"}"#),
                    false,
                )
                .unwrap();

                let initial_vmm_config = serde_json::from_str::<VmmConfig>(&json).unwrap();
                let vmm_config: VmmConfig = (&resources).into();
                assert_eq!(initial_vmm_config, vmm_config);
            }
        }

        // Single interface for MMDS.
        {
            let kernel_file = TempFile::new().unwrap();
            let rootfs_file = TempFile::new().unwrap();
            let json = format!(
                r#"{{
                    "balloon": {{
                        "amount_mib": 0,
                        "deflate_on_oom": false,
                        "stats_polling_interval_s": 0
                    }},
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false,
                            "discard": false,
                            "io_engine": "Sync",
                            "blk_size": 512,
                            "topology": {{
                                "physical_block_exp": 0,
                                "alignment_offset": 0,
                                "min_io_size": 0,
                                "opt_io_size": 128
                            }}
                        }}
                    ],
                    "network-interfaces": [
                        {{
                            "iface_id": "netif1",
                            "host_dev_name": "hostname9"
                        }},
                        {{
                            "iface_id": "netif2",
                            "host_dev_name": "hostname10"
                        }}
                    ],
                    "machine-config": {{
                        "vcpu_count": 2,
                        "mem_size_mib": 1024,
                        "smt": false
                    }},
                    "mmds-config": {{
                        "network_interfaces": ["netif1"],
                        "ipv4_address": "169.254.1.1"
                    }}
            }}"#,
                kernel_file.as_path().to_str().unwrap(),
                rootfs_file.as_path().to_str().unwrap(),
            );
            let resources = VmResources::from_json(
                json.as_str(),
                &InstanceInfo::default(),
                HTTP_MAX_PAYLOAD_SIZE,
                None,
                false,
            )
            .unwrap();

            let initial_vmm_config = serde_json::from_str::<VmmConfig>(&json).unwrap();
            let vmm_config: VmmConfig = (&resources).into();
            assert_eq!(initial_vmm_config, vmm_config);
        }

        // Multiple interfaces configured for MMDS.
        {
            let kernel_file = TempFile::new().unwrap();
            let rootfs_file = TempFile::new().unwrap();
            let json = format!(
                r#"{{
                    "balloon": {{
                        "amount_mib": 0,
                        "deflate_on_oom": false,
                        "stats_polling_interval_s": 0
                    }},
                    "boot-source": {{
                        "kernel_image_path": "{}",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
                    }},
                    "drives": [
                        {{
                            "drive_id": "rootfs",
                            "path_on_host": "{}",
                            "is_root_device": true,
                            "is_read_only": false,
                            "discard": false,
                            "io_engine": "Sync",
                            "blk_size": 512,
                            "topology": {{
                                "physical_block_exp": 0,
                                "alignment_offset": 0,
                                "min_io_size": 0,
                                "opt_io_size": 128
                            }}
                        }}
                    ],
                    "network-interfaces": [
                        {{
                            "iface_id": "netif1",
                            "host_dev_name": "hostname9"
                        }},
                        {{
                            "iface_id": "netif2",
                            "host_dev_name": "hostname10"
                        }}
                    ],
                    "machine-config": {{
                        "vcpu_count": 2,
                        "mem_size_mib": 1024,
                        "smt": false
                    }},
                    "mmds-config": {{
                        "network_interfaces": ["netif1", "netif2"],
                        "ipv4_address": "169.254.1.1"
                    }}
            }}"#,
                kernel_file.as_path().to_str().unwrap(),
                rootfs_file.as_path().to_str().unwrap(),
            );
            let resources = VmResources::from_json(
                json.as_str(),
                &InstanceInfo::default(),
                HTTP_MAX_PAYLOAD_SIZE,
                None,
                false,
            )
            .unwrap();

            let initial_vmm_config = serde_json::from_str::<VmmConfig>(&json).unwrap();
            let vmm_config: VmmConfig = (&resources).into();
            assert_eq!(initial_vmm_config, vmm_config);
        }
    }

    #[test]
    fn test_update_machine_config() {
        let mut vm_resources = default_vm_resources();
        let mut aux_vm_config = MachineConfigUpdate {
            vcpu_count: Some(32),
            mem_size_mib: Some(512),
            smt: Some(false),
            #[cfg(target_arch = "x86_64")]
            cpu_template: Some(StaticCpuTemplate::T2),
            #[cfg(target_arch = "aarch64")]
            cpu_template: Some(StaticCpuTemplate::V1N1),
            track_dirty_pages: Some(false),
            huge_pages: Some(HugePageConfig::None),
            pcie_hotplug_ports: Some(0),
            hotplug_async_drives: Some(false),
            mem_backend: Some(None),
            #[cfg(feature = "gdb")]
            gdb_socket_path: None,
        };

        assert_ne!(
            MachineConfigUpdate::from(vm_resources.machine_config.clone()),
            aux_vm_config
        );
        vm_resources.update_machine_config(&aux_vm_config).unwrap();
        assert_eq!(
            MachineConfigUpdate::from(vm_resources.machine_config.clone()),
            aux_vm_config
        );

        // Zero is rejected.
        aux_vm_config.vcpu_count = Some(0);
        assert_eq!(
            vm_resources.update_machine_config(&aux_vm_config),
            Err(MachineConfigError::InvalidVcpuCount)
        );

        // Counts above the limit
        // ([`MAX_SUPPORTED_KVM_VCPUS`](crate::vstate::vm::MAX_SUPPORTED_KVM_VCPUS)) are accepted by
        // the machine-config API; the per-path limit is enforced when the VM is started.
        aux_vm_config.vcpu_count = Some(MAX_SUPPORTED_KVM_VCPUS + 1);
        vm_resources.update_machine_config(&aux_vm_config).unwrap();

        // Check that SMT is not supported on aarch64, and that on x86_64 enabling it requires vcpu
        // count to be even.
        aux_vm_config.smt = Some(true);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(
            vm_resources.update_machine_config(&aux_vm_config),
            Err(MachineConfigError::SmtNotSupported)
        );
        aux_vm_config.vcpu_count = Some(3);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            vm_resources.update_machine_config(&aux_vm_config),
            Err(MachineConfigError::InvalidVcpuCount)
        );
        aux_vm_config.vcpu_count = Some(32);
        #[cfg(target_arch = "x86_64")]
        vm_resources.update_machine_config(&aux_vm_config).unwrap();
        aux_vm_config.smt = Some(false);

        // Invalid mem_size_mib.
        aux_vm_config.mem_size_mib = Some(0);
        assert_eq!(
            vm_resources.update_machine_config(&aux_vm_config),
            Err(MachineConfigError::InvalidMemorySize)
        );
        // Byte count overflows usize.
        aux_vm_config.mem_size_mib = Some(usize::MAX >> 10);
        assert_eq!(
            vm_resources.update_machine_config(&aux_vm_config),
            Err(MachineConfigError::InvalidMemorySize)
        );

        // Odd memory size - not supported by THP/Hugetlbfs
        aux_vm_config.mem_size_mib = Some(1025);
        aux_vm_config.huge_pages = Some(Transparent);
        assert_eq!(
            vm_resources.update_machine_config(&aux_vm_config),
            Err(MachineConfigError::InvalidMemorySize)
        );
        aux_vm_config.huge_pages = Some(Hugetlbfs2M);
        assert_eq!(
            vm_resources.update_machine_config(&aux_vm_config),
            Err(MachineConfigError::InvalidMemorySize)
        );
        // Odd size supported by HugePageConfig::None
        aux_vm_config.huge_pages = Some(HugePageConfig::None);
        vm_resources.update_machine_config(&aux_vm_config).unwrap();
        assert_eq!(
            MachineConfigUpdate::from(vm_resources.machine_config.clone()),
            aux_vm_config
        );

        // Incompatible mem_size_mib with balloon size.
        vm_resources.machine_config.mem_size_mib = 128;
        vm_resources
            .set_balloon_device(BalloonDeviceConfig {
                amount_mib: 100,
                deflate_on_oom: false,
                stats_polling_interval_s: 0,
                free_page_hinting: false,
                free_page_reporting: false,
            })
            .unwrap();
        aux_vm_config.mem_size_mib = Some(90);
        assert_eq!(
            vm_resources.update_machine_config(&aux_vm_config),
            Err(MachineConfigError::IncompatibleBalloonSize)
        );

        // mem_size_mib compatible with balloon size.
        aux_vm_config.mem_size_mib = Some(256);
        vm_resources.update_machine_config(&aux_vm_config).unwrap();

        // mem_size_mib incompatible with huge pages configuration
        aux_vm_config.mem_size_mib = Some(129);
        aux_vm_config.huge_pages = Some(HugePageConfig::Hugetlbfs2M);
        assert_eq!(
            vm_resources
                .update_machine_config(&aux_vm_config)
                .unwrap_err(),
            MachineConfigError::InvalidMemorySize
        );

        // mem_size_mib compatible with huge page configuration
        aux_vm_config.mem_size_mib = Some(2048);
        // Remove the balloon device config that's added by `default_vm_resources` as it would
        // trigger the "ballooning incompatible with huge pages" check.
        vm_resources.balloon = BalloonBuilder::new();
        vm_resources.update_machine_config(&aux_vm_config).unwrap();
    }

    #[test]
    fn test_update_machine_config_pcie_hotplug_ports() {
        let mut vm_resources = default_vm_resources();
        let mut update = MachineConfigUpdate::from(vm_resources.machine_config.clone());

        // No ports by default.
        assert_eq!(vm_resources.machine_config.pcie_hotplug_ports, 0);

        // Ports need the PCI bus.
        assert!(!vm_resources.pci_enabled);
        update.pcie_hotplug_ports = Some(1);
        assert_eq!(
            vm_resources.update_machine_config(&update).unwrap_err(),
            MachineConfigError::PcieHotplugPortsRequirePci
        );

        // Asking for none of them does not, though.
        update.pcie_hotplug_ports = Some(0);
        vm_resources.update_machine_config(&update).unwrap();

        vm_resources.pci_enabled = true;
        update.pcie_hotplug_ports = Some(MAX_PCIE_HOTPLUG_PORTS);
        vm_resources.update_machine_config(&update).unwrap();
        assert_eq!(
            vm_resources.machine_config.pcie_hotplug_ports,
            MAX_PCIE_HOTPLUG_PORTS
        );

        // One more than we have bus numbers for.
        update.pcie_hotplug_ports = Some(MAX_PCIE_HOTPLUG_PORTS + 1);
        assert_eq!(
            vm_resources.update_machine_config(&update).unwrap_err(),
            MachineConfigError::InvalidPcieHotplugPorts
        );

        // An update that does not mention the ports leaves them alone.
        update.pcie_hotplug_ports = None;
        vm_resources.update_machine_config(&update).unwrap();
        assert_eq!(
            vm_resources.machine_config.pcie_hotplug_ports,
            MAX_PCIE_HOTPLUG_PORTS
        );
    }

    #[test]
    fn test_update_machine_config_hotplug_async_drives() {
        let mut vm_resources = default_vm_resources();
        vm_resources.pci_enabled = true;
        let mut update = MachineConfigUpdate::from(vm_resources.machine_config.clone());

        // Off by default.
        assert!(!vm_resources.machine_config.hotplug_async_drives);

        // Nothing can be hot-plugged without hot-plug ports.
        update.hotplug_async_drives = Some(true);
        assert_eq!(
            vm_resources.update_machine_config(&update).unwrap_err(),
            MachineConfigError::HotplugAsyncDrivesRequirePorts
        );
        assert!(!vm_resources.machine_config.hotplug_async_drives);

        update.pcie_hotplug_ports = Some(1);
        vm_resources.update_machine_config(&update).unwrap();
        assert!(vm_resources.machine_config.hotplug_async_drives);

        // An update that does not mention the option leaves it alone, so the ports have to stay.
        update.hotplug_async_drives = None;
        vm_resources.update_machine_config(&update).unwrap();
        assert!(vm_resources.machine_config.hotplug_async_drives);
        update.pcie_hotplug_ports = Some(0);
        assert_eq!(
            vm_resources.update_machine_config(&update).unwrap_err(),
            MachineConfigError::HotplugAsyncDrivesRequirePorts
        );
    }

    #[test]
    fn test_set_balloon_device() {
        let mut vm_resources = default_vm_resources();
        vm_resources.balloon = BalloonBuilder::new();
        let mut new_balloon_cfg = BalloonDeviceConfig {
            amount_mib: 100,
            deflate_on_oom: false,
            stats_polling_interval_s: 0,
            free_page_hinting: false,
            free_page_reporting: false,
        };
        assert!(vm_resources.balloon.get().is_none());
        vm_resources
            .set_balloon_device(new_balloon_cfg.clone())
            .unwrap();

        let actual_balloon_cfg = vm_resources.balloon.get_config().unwrap();
        assert_eq!(actual_balloon_cfg.amount_mib, new_balloon_cfg.amount_mib);
        assert_eq!(
            actual_balloon_cfg.deflate_on_oom,
            new_balloon_cfg.deflate_on_oom
        );
        assert_eq!(
            actual_balloon_cfg.stats_polling_interval_s,
            new_balloon_cfg.stats_polling_interval_s
        );

        let mut vm_resources = default_vm_resources();
        vm_resources.balloon = BalloonBuilder::new();
        new_balloon_cfg.amount_mib = 256;
        vm_resources
            .set_balloon_device(new_balloon_cfg)
            .unwrap_err();
    }

    #[test]
    fn test_set_entropy_device() {
        let mut vm_resources = default_vm_resources();
        vm_resources.entropy = EntropyDeviceBuilder::new();
        let entropy_device_cfg = EntropyDeviceConfig::default();

        assert!(vm_resources.entropy.get().is_none());
        vm_resources
            .build_entropy_device(entropy_device_cfg.clone())
            .unwrap();

        let actual_entropy_cfg = vm_resources.entropy.config().unwrap();
        assert_eq!(actual_entropy_cfg, entropy_device_cfg);
    }

    #[test]
    fn test_set_boot_source() {
        let tmp_file = TempFile::new().unwrap();
        let cmdline = "reboot=k panic=1 pci=off nomodule 8250.nr_uarts=0";
        let expected_boot_cfg = BootSourceConfig {
            kernel_image_path: String::from(tmp_file.as_path().to_str().unwrap()),
            initrd_path: Some(String::from(tmp_file.as_path().to_str().unwrap())),
            boot_args: Some(cmdline.to_string()),
        };

        let mut vm_resources = default_vm_resources();
        let boot_builder = vm_resources.boot_source.builder.as_ref().unwrap();
        let tmp_ino = tmp_file.as_file().metadata().unwrap().st_ino();

        assert_ne!(
            boot_builder.cmdline.as_ref().map(|c| c
                .as_cstring()
                .unwrap()
                .as_bytes_with_nul()
                .to_vec()),
            Some([cmdline.as_bytes(), b"\0"].concat())
        );
        assert_ne!(
            boot_builder.kernel_file.metadata().unwrap().st_ino(),
            tmp_ino
        );
        assert_ne!(
            boot_builder
                .initrd_file
                .as_ref()
                .unwrap()
                .metadata()
                .unwrap()
                .st_ino(),
            tmp_ino
        );

        vm_resources.build_boot_source(expected_boot_cfg).unwrap();
        let boot_source_builder = vm_resources.boot_source.builder.unwrap();
        assert_eq!(
            boot_source_builder
                .cmdline
                .as_ref()
                .unwrap()
                .as_cstring()
                .unwrap()
                .as_bytes_with_nul(),
            [cmdline.as_bytes(), b"\0"].concat()
        );
        assert_eq!(
            boot_source_builder.kernel_file.metadata().unwrap().st_ino(),
            tmp_ino
        );
        assert_eq!(
            boot_source_builder
                .initrd_file
                .as_ref()
                .unwrap()
                .metadata()
                .unwrap()
                .st_ino(),
            tmp_ino
        );
    }

    #[test]
    fn test_mq_vcpus() {
        let mut vm_resources = default_vm_resources();
        let (mut block_config, _file) = default_block_cfg();
        block_config.drive_id = "mq".to_string();
        block_config.num_queues = std::num::NonZeroU16::new(2);

        assert_eq!(
            vm_resources
                .machine_config
                .validate_num_queues(&block_config.drive_id, block_config.num_queues),
            Err(MachineConfigError::InvalidQueueCount(
                "mq".to_string(),
                2,
                1
            ))
        );

        vm_resources
            .update_machine_config(&MachineConfigUpdate {
                vcpu_count: Some(2),
                ..Default::default()
            })
            .unwrap();
        vm_resources.set_block_device(block_config).unwrap();

        // Lowering the vCPU count below the queue count is rejected and leaves the config as is.
        assert_eq!(
            vm_resources.update_machine_config(&MachineConfigUpdate {
                vcpu_count: Some(1),
                ..Default::default()
            }),
            Err(MachineConfigError::InvalidQueueCount(
                "mq".to_string(),
                2,
                1
            ))
        );
        assert_eq!(vm_resources.machine_config.vcpu_count, 2);
    }

    #[test]
    fn test_set_block_device() {
        let mut vm_resources = default_vm_resources();
        let (mut new_block_device_cfg, _file) = default_block_cfg();
        let tmp_file = TempFile::new().unwrap();
        new_block_device_cfg.drive_id = "block2".to_string();
        new_block_device_cfg.path_on_host = Some(tmp_file.as_path().to_str().unwrap().to_string());
        assert_eq!(vm_resources.block.devices.len(), 1);
        vm_resources.set_block_device(new_block_device_cfg).unwrap();
        assert_eq!(vm_resources.block.devices.len(), 2);
    }

    #[test]
    fn test_set_vsock_device() {
        let mut vm_resources = default_vm_resources();
        let mut tmp_sock_file = TempFile::new().unwrap();
        tmp_sock_file.remove().unwrap();
        let new_vsock_cfg = default_config(&tmp_sock_file);
        assert!(vm_resources.vsock.get().is_none());
        vm_resources.set_vsock_device(new_vsock_cfg).unwrap();
        let actual_vsock_cfg = vm_resources.vsock.get().unwrap();
        assert_eq!(actual_vsock_cfg.lock().unwrap().id(), VSOCK_DEV_ID);
    }

    #[test]
    fn test_set_net_device() {
        let mut vm_resources = default_vm_resources();

        // Clone the existing net config in order to obtain a new one.
        let mut new_net_device_cfg = default_net_cfg();
        new_net_device_cfg.iface_id = "new_net_if".to_string();
        new_net_device_cfg.guest_mac = Some(MacAddr::from_str("01:23:45:67:89:0c").unwrap());
        new_net_device_cfg.host_dev_name = "dummy_path2".to_string();
        assert_eq!(vm_resources.net_builder.len(), 1);

        vm_resources.build_net_device(new_net_device_cfg).unwrap();
        assert_eq!(vm_resources.net_builder.len(), 2);
    }

    #[test]
    fn test_set_pmem_device() {
        let mut vm_resources = default_vm_resources();

        let tmp_file = TempFile::new().unwrap();
        tmp_file.as_file().set_len(0x1000).unwrap();
        let cfg = PmemConfig {
            id: "pmem".to_string(),
            path_on_host: tmp_file.as_path().to_str().unwrap().to_string(),
            ..Default::default()
        };
        assert_eq!(vm_resources.pmem.configs.len(), 0);
        vm_resources.build_pmem_device(cfg).unwrap();
        assert_eq!(vm_resources.pmem.configs.len(), 1);
    }

    #[test]
    fn test_derived_seccomp_features() {
        let hotplug = SeccompFeatures::HOTPLUG
            | SeccompFeatures::BLOCK
            | SeccompFeatures::NET
            | SeccompFeatures::PMEM;
        for (api_enabled, pci_enabled, pcie_hotplug_ports, expected) in [
            (false, false, 0, SeccompFeatures::empty()),
            // Runtime control through the API.
            (true, false, 0, SeccompFeatures::API),
            (true, true, 0, SeccompFeatures::API | SeccompFeatures::PCI),
            // Without the API nothing can be hot-plugged.
            (false, true, 1, SeccompFeatures::PCI),
            // With it and a root port, any hot-pluggable device type may show up later. That
            // does not keep the io_uring rules.
            (
                true,
                true,
                1,
                SeccompFeatures::API | SeccompFeatures::PCI | hotplug,
            ),
        ] {
            let mut vm_resources = VmResources {
                api_enabled,
                pci_enabled,
                ..Default::default()
            };
            vm_resources.machine_config.pcie_hotplug_ports = pcie_hotplug_ports;
            assert_eq!(vm_resources.derived_seccomp_features(), expected);
        }

        // Drives using the Async io engine may only show up if the machine configuration allows
        // them.
        let mut vm_resources = VmResources {
            api_enabled: true,
            pci_enabled: true,
            ..Default::default()
        };
        vm_resources.machine_config.pcie_hotplug_ports = 1;
        vm_resources.machine_config.hotplug_async_drives = true;
        assert_eq!(
            vm_resources.derived_seccomp_features(),
            SeccompFeatures::API | SeccompFeatures::PCI | hotplug | SeccompFeatures::ASYNC_IO
        );

        // Devices configured for the MMIO transport.
        let mut vm_resources = default_vm_resources();
        assert_eq!(
            vm_resources.derived_seccomp_features(),
            SeccompFeatures::BLOCK | SeccompFeatures::NET
        );
        let mut tmp_sock_file = TempFile::new().unwrap();
        tmp_sock_file.remove().unwrap();
        vm_resources
            .set_vsock_device(default_config(&tmp_sock_file))
            .unwrap();
        vm_resources.memory_hotplug = Some(HOTPLUG_CONFIG);
        vm_resources.pmem.configs.push(PmemConfig {
            id: "pmem0".to_string(),
            path_on_host: "/dev/null".to_string(),
            root_device: false,
            read_only: false,
            rate_limiter: None,
        });
        assert_eq!(
            vm_resources.derived_seccomp_features(),
            SeccompFeatures::BLOCK
                | SeccompFeatures::NET
                | SeccompFeatures::VSOCK
                | SeccompFeatures::PMEM
                | SeccompFeatures::MEMORY_HOTPLUG
        );

        // A block device using the asynchronous file engine.
        let (mut block_cfg, _file) = default_block_cfg();
        block_cfg.drive_id = "async_block".to_string();
        block_cfg.file_engine_type = Some(FileEngineType::Async);
        let mut vm_resources = VmResources::default();
        match vm_resources.set_block_device(block_cfg) {
            Ok(()) => assert_eq!(
                vm_resources.derived_seccomp_features(),
                SeccompFeatures::BLOCK | SeccompFeatures::ASYNC_IO
            ),
            // Hosts without io_uring support cannot create the async engine.
            Err(DriveError::CreateBlockDevice(BlockError::VirtioBackend(
                VirtioBlockError::FileEngine(_),
            ))) => {}
            Err(err) => panic!("unexpected error: {err}"),
        }

        // Nitro Enclaves and passthrough devices keep every rule.
        let mut vm_resources = VmResources::default();
        vm_resources.set_enclave_config(EnclaveConfig::default());
        assert_eq!(
            vm_resources.derived_seccomp_features(),
            SeccompFeatures::all()
        );
        let mut vm_resources = VmResources::default();
        vm_resources
            .set_passthrough_device(DevicePassthroughConfig::default())
            .unwrap();
        assert_eq!(
            vm_resources.derived_seccomp_features(),
            SeccompFeatures::all()
        );
    }
}
