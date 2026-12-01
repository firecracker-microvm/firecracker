// Copyright 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs::read_to_string;
use std::sync::{Arc, Mutex};

use vmm::Vmm;

use crate::fingerprint::Fingerprint;

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum FingerprintDumpError {
    /// Failed to dump CPU config: {0}
    DumpCpuConfig(#[from] crate::template::dump::DumpError),
    /// Failed to read {0}: {1}
    ReadSysfsFile(String, std::io::Error),
    /// Failed to get kernel version: {0}
    GetKernelVersion(std::io::Error),
    /// Failed to read /proc/cpuinfo: {0}
    #[cfg(target_arch = "x86_64")]
    ReadProcCpuinfo(std::io::Error),
    /// Failed to find microcode version in /proc/cpuinfo
    #[cfg(target_arch = "x86_64")]
    MicrocodeVersionNotFound,
}

pub fn dump(vmm: Arc<Mutex<Vmm>>) -> Result<Fingerprint, FingerprintDumpError> {
    Ok(Fingerprint {
        firecracker_version: crate::utils::CPU_TEMPLATE_HELPER_VERSION.to_string(),
        kernel_version: get_kernel_version()?,
        #[cfg(target_arch = "x86_64")]
        microcode_version: get_microcode_version("/proc/cpuinfo")?,
        #[cfg(target_arch = "aarch64")]
        microcode_version: read_sysfs_file(
            "/sys/devices/system/cpu/cpu0/regs/identification/revidr_el1",
        )?,
        bios_version: read_sysfs_file("/sys/devices/virtual/dmi/id/bios_version")?,
        bios_revision: read_sysfs_file("/sys/devices/virtual/dmi/id/bios_release")?,
        guest_cpu_config: crate::template::dump::dump(vmm)?,
    })
}

fn get_kernel_version() -> Result<String, FingerprintDumpError> {
    // SAFETY: An all-zeroed value for `libc::utsname` is valid.
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: The passed arg is a valid mutable reference of `libc::utsname`.
    let ret = unsafe { libc::uname(&mut name) };
    if ret < 0 {
        return Err(FingerprintDumpError::GetKernelVersion(
            std::io::Error::last_os_error(),
        ));
    }

    // SAFETY: The fields of `libc::utsname` are terminated by a null byte ('\0').
    // https://man7.org/linux/man-pages/man2/uname.2.html
    let c_str = unsafe { std::ffi::CStr::from_ptr(name.release.as_ptr()) };
    // SAFETY: The `release` field is an array of `char` in C, in other words, ASCII.
    let version = c_str.to_str().unwrap();
    Ok(version.to_string())
}

fn read_sysfs_file(path: &str) -> Result<String, FingerprintDumpError> {
    let s = read_to_string(path)
        .map_err(|err| FingerprintDumpError::ReadSysfsFile(path.to_string(), err))?;
    Ok(s.trim_end_matches('\n').to_string())
}

#[cfg(target_arch = "x86_64")]
fn get_microcode_version(path: &str) -> Result<String, FingerprintDumpError> {
    let cpuinfo = read_to_string(path).map_err(FingerprintDumpError::ReadProcCpuinfo)?;

    for line in cpuinfo.lines() {
        let microcode = line
            .strip_prefix("microcode")
            .and_then(|value| value.trim_start().strip_prefix(':'))
            .map(|microcode| microcode.trim().to_string());
        if let Some(microcode) = microcode {
            return Ok(microcode);
        }
    }
    Err(FingerprintDumpError::MicrocodeVersionNotFound)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use vmm_sys_util::tempdir::TempDir;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;

    #[test]
    fn test_get_kernel_version() {
        // `get_kernel_version()` should always succeed.
        get_kernel_version().unwrap();
    }

    #[test]
    fn test_read_sysfs_file() {
        let file = TempFile::new().unwrap();
        writeln!(file.as_file(), "1.0").unwrap();
        assert_eq!(
            read_sysfs_file(file.as_path().to_str().unwrap()).unwrap(),
            "1.0"
        );
    }

    #[test]
    fn test_read_missing_sysfs_file() {
        let file = TempFile::new().unwrap();
        let path = file.as_path().to_path_buf();
        drop(file);
        assert!(matches!(
            read_sysfs_file(path.to_str().unwrap()),
            Err(FingerprintDumpError::ReadSysfsFile(_, err))
                if err.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn test_read_sysfs_file_error() {
        let dir = TempDir::new().unwrap();
        let dir_path = dir.as_path().to_str().unwrap();
        assert!(matches!(
            read_sysfs_file(dir_path),
            Err(FingerprintDumpError::ReadSysfsFile(path, err))
                if path == dir_path && err.kind() == std::io::ErrorKind::IsADirectory
        ));
    }

    #[test]
    fn test_read_sysfs_file_invalid_data() {
        let file = TempFile::new().unwrap();
        file.as_file().write_all(&[0xff]).unwrap();
        assert!(matches!(
            read_sysfs_file(file.as_path().to_str().unwrap()),
            Err(FingerprintDumpError::ReadSysfsFile(_, err))
                if err.kind() == std::io::ErrorKind::InvalidData
        ));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_read_microcode_version_from_cpuinfo() {
        for (cpuinfo, expected) in [
            ("processor\t: 0\nmicrocode\t: 0x123\n", "0x123"),
            ("microcode : 0x123 \nmicrocode : 0x456\n", "0x123"),
            ("microcode\t: \n", ""),
        ] {
            let file = TempFile::new().unwrap();
            file.as_file().write_all(cpuinfo.as_bytes()).unwrap();
            assert_eq!(
                get_microcode_version(file.as_path().to_str().unwrap()).unwrap(),
                expected,
                "cpuinfo: {cpuinfo:?}"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_read_microcode_version_not_found() {
        for cpuinfo in ["processor\t: 0\n", "", "microcode_version : 0x123\n"] {
            let file = TempFile::new().unwrap();
            file.as_file().write_all(cpuinfo.as_bytes()).unwrap();
            assert!(
                matches!(
                    get_microcode_version(file.as_path().to_str().unwrap()),
                    Err(FingerprintDumpError::MicrocodeVersionNotFound)
                ),
                "cpuinfo: {cpuinfo:?}"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_read_microcode_version_error() {
        let file = TempFile::new().unwrap();
        let path = file.as_path().to_path_buf();
        drop(file);
        assert!(matches!(
            get_microcode_version(path.to_str().unwrap()),
            Err(FingerprintDumpError::ReadProcCpuinfo(err))
                if err.kind() == std::io::ErrorKind::NotFound
        ));

        let dir = TempDir::new().unwrap();
        assert!(matches!(
            get_microcode_version(dir.as_path().to_str().unwrap()),
            Err(FingerprintDumpError::ReadProcCpuinfo(err))
                if err.kind() == std::io::ErrorKind::IsADirectory
        ));
    }
}
