// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io;

use linux_loader::cmdline;
use serde::{Deserialize, Serialize};

/// Default guest kernel command line:
/// - `reboot=k` shut down the guest on reboot, instead of well... rebooting;
/// - `panic=1` on panic, reboot after 1 second;
/// - `nomodule` disable loadable kernel module support;
/// - `8250.nr_uarts=0` disable 8250 serial interface;
/// - `i8042.noaux` do not probe the i8042 controller for an attached mouse (save boot time);
/// - `i8042.nomux` do not probe i8042 for a multiplexing controller (save boot time);
/// - `i8042.dumbkbd` do not attempt to control kbd state via the i8042 (save boot time).
/// - `swiotlb=noforce` disable software bounce buffers (SWIOTLB)
///
/// The integration tests build their default command line from a copy of this
/// one (`BASE_BOOT_ARGS` in tests/framework/kvm.py); keep the two in sync.
pub const DEFAULT_KERNEL_CMDLINE: &str = "reboot=k panic=1 nomodule 8250.nr_uarts=0 i8042.noaux \
                                          i8042.nomux i8042.dumbkbd swiotlb=noforce";

/// Default kernel command line for enclave VMs.
///
/// `initcall_blacklist=i8042_init` skips the i8042 keyboard controller probe
/// which would otherwise stall for ~500ms on hardware without one.
pub const DEFAULT_ENCLAVE_KERNEL_CMDLINE: &str = "panic=1 initcall_blacklist=i8042_init";

/// Strongly typed data structure used to configure the boot source of the
/// microvm.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootSourceConfig {
    /// Path of the kernel image.
    pub kernel_image_path: String,
    /// Path of the initrd, if there is one.
    pub initrd_path: Option<String>,
    /// The boot arguments to pass to the kernel. If this field is uninitialized,
    /// DEFAULT_KERNEL_CMDLINE is used.
    pub boot_args: Option<String>,
    /// Load the kernel at a random guest physical address (physical KASLR).
    /// Only supported on x86_64, for `vmlinux` kernels with a relocatable PVH
    /// entry point.
    #[serde(default)]
    pub physical_kaslr: bool,
}

/// Errors associated with actions on `BootSourceConfig`.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum BootSourceConfigError {
    /// The kernel file cannot be opened: {0}
    InvalidKernelPath(io::Error),
    /// The initrd file cannot be opened due to invalid path or invalid permissions. {0}
    InvalidInitrdPath(io::Error),
    /// The kernel command line is invalid: {0}
    InvalidKernelCommandLine(String),
    /// Physical KASLR is only supported on x86_64
    PhysicalKaslrNotSupported,
}

/// Holds the kernel specification (both configuration as well as runtime details).
#[derive(Debug, Default)]
pub struct BootSource {
    /// The boot source configuration.
    pub config: BootSourceConfig,
    /// The boot source builder (a boot source allocated and validated).
    /// It is an option cause a resumed microVM does not need it.
    pub builder: Option<BootConfig>,
}

/// Holds the kernel builder (created and validates based on BootSourceConfig).
#[derive(Debug)]
pub struct BootConfig {
    /// The commandline, if explicitly provided by the user. `None` means the
    /// consumer should apply its own default (e.g. [`DEFAULT_KERNEL_CMDLINE`]).
    pub cmdline: Option<cmdline::Cmdline>,
    /// The descriptor to the kernel file.
    pub kernel_file: File,
    /// The descriptor to the initrd file, if there is one.
    pub initrd_file: Option<File>,
    /// Whether to load the kernel at a random guest physical address.
    pub physical_kaslr: bool,
}

/// Build a [`Cmdline`](cmdline::Cmdline) from a string.
pub fn build_cmdline(s: &str) -> Result<cmdline::Cmdline, cmdline::Error> {
    cmdline::Cmdline::try_from(s, crate::arch::CMDLINE_MAX_SIZE)
}

/// Append the `root=` (and `ro`/`rw`) arguments derived from a root block
/// device to `cmdline`. Uses `root=PARTUUID=<uuid>` when a partuuid is
/// available, otherwise `root=/dev/vda`.
pub fn append_root_device_cmdline(
    cmdline: &mut cmdline::Cmdline,
    partuuid: Option<&str>,
    read_only: bool,
) -> Result<(), cmdline::Error> {
    match partuuid {
        Some(uuid) => cmdline.insert_str(format!("root=PARTUUID={uuid}"))?,
        None => cmdline.insert_str("root=/dev/vda")?,
    }
    cmdline.insert_str(if read_only { "ro" } else { "rw" })?;
    Ok(())
}

impl BootConfig {
    /// Creates the BootConfig based on a given configuration.
    pub fn new(cfg: &BootSourceConfig) -> Result<Self, BootSourceConfigError> {
        use self::BootSourceConfigError::{
            InvalidInitrdPath, InvalidKernelCommandLine, InvalidKernelPath,
        };

        if cfg!(not(target_arch = "x86_64")) && cfg.physical_kaslr {
            return Err(BootSourceConfigError::PhysicalKaslrNotSupported);
        }

        // Validate boot source config.
        let kernel_file = File::open(&cfg.kernel_image_path).map_err(InvalidKernelPath)?;
        let initrd_file: Option<File> = match &cfg.initrd_path {
            Some(path) => Some(File::open(path).map_err(InvalidInitrdPath)?),
            None => None,
        };

        let cmdline = match cfg.boot_args.as_ref() {
            None => None,
            Some(s) => {
                Some(build_cmdline(s).map_err(|err| InvalidKernelCommandLine(err.to_string()))?)
            }
        };

        Ok(BootConfig {
            cmdline,
            kernel_file,
            initrd_file,
            physical_kaslr: cfg.physical_kaslr,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::snapshot::Snapshot;

    #[test]
    fn test_boot_config() {
        let kernel_file = TempFile::new().unwrap();
        let kernel_path = kernel_file.as_path().to_str().unwrap().to_string();

        let boot_src_cfg = BootSourceConfig {
            boot_args: None,
            initrd_path: None,
            kernel_image_path: kernel_path,
            physical_kaslr: false,
        };

        let boot_cfg = BootConfig::new(&boot_src_cfg).unwrap();
        assert!(boot_cfg.initrd_file.is_none());
        assert!(boot_cfg.cmdline.is_none());
        assert!(!boot_cfg.physical_kaslr);
    }

    #[test]
    fn test_boot_config_physical_kaslr() {
        let kernel_file = TempFile::new().unwrap();
        let boot_src_cfg = BootSourceConfig {
            kernel_image_path: kernel_file.as_path().to_str().unwrap().to_string(),
            physical_kaslr: true,
            ..Default::default()
        };

        let boot_cfg = BootConfig::new(&boot_src_cfg);
        #[cfg(target_arch = "x86_64")]
        assert!(boot_cfg.unwrap().physical_kaslr);
        #[cfg(not(target_arch = "x86_64"))]
        assert!(matches!(
            boot_cfg,
            Err(BootSourceConfigError::PhysicalKaslrNotSupported)
        ));
    }

    #[test]
    fn test_serde() {
        let boot_src_cfg = BootSourceConfig {
            boot_args: Some(DEFAULT_KERNEL_CMDLINE.to_string()),
            initrd_path: Some("/tmp/initrd".to_string()),
            kernel_image_path: "./vmlinux.bin".to_string(),
            physical_kaslr: true,
        };

        // Use bitcode serialization directly for the test data
        let serialized_data = bitcode::serialize(&boot_src_cfg).unwrap();
        let restored_boot_cfg: BootSourceConfig = bitcode::deserialize(&serialized_data).unwrap();
        assert_eq!(boot_src_cfg, restored_boot_cfg);

        // Also test with Snapshot wrapper
        let snapshot_data = bitcode::serialize(&Snapshot::new(boot_src_cfg.clone())).unwrap();
        let restored_snapshot = Snapshot::load_without_crc_check(&snapshot_data).unwrap();
        assert_eq!(boot_src_cfg, restored_snapshot.data);
    }
}
