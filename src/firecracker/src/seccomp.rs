// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
use std::fmt::Debug;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use vmm::seccomp::{
    DeserializationError, ThreadCategoryError, ThreadFilters, deserialize_binary, get_empty_filters,
};

/// Error retrieving seccomp filters.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum FilterError {
    /// Filter deserialization failed: {0}
    Deserialization(DeserializationError),
    /// {0}
    ThreadCategories(#[from] ThreadCategoryError),
    /// Filter file open error: {0}
    FileOpen(std::io::Error),
}

/// Seccomp filter configuration.
#[derive(Debug)]
pub enum SeccompConfig {
    /// Seccomp filtering disabled.
    None,
    /// Default, advanced filters.
    Advanced,
    /// Custom, user-provided filters.
    Custom(File),
}

impl SeccompConfig {
    /// Given the relevant command line args, return the appropriate config type.
    pub fn from_args<T: AsRef<Path> + Debug>(
        no_seccomp: bool,
        seccomp_filter: Option<T>,
    ) -> Result<Self, FilterError> {
        if no_seccomp {
            Ok(SeccompConfig::None)
        } else {
            match seccomp_filter {
                Some(path) => Ok(SeccompConfig::Custom(
                    File::open(path).map_err(FilterError::FileOpen)?,
                )),
                None => Ok(SeccompConfig::Advanced),
            }
        }
    }
}

/// Retrieve the appropriate filters, based on the SeccompConfig.
pub fn get_filters(config: SeccompConfig) -> Result<ThreadFilters, FilterError> {
    match config {
        SeccompConfig::None => Ok(get_empty_filters()),
        SeccompConfig::Advanced => get_default_filters(),
        SeccompConfig::Custom(reader) => get_custom_filters(reader),
    }
}

/// Retrieve the default filters containing the syscall rules required by `Firecracker`
/// to function. The binary file is generated via the `build.rs` script of this crate.
fn get_default_filters() -> Result<ThreadFilters, FilterError> {
    // Retrieve, at compile-time, the serialized binary filter generated with seccompiler.
    let bytes: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/seccomp_filter.bpf"));
    let map = deserialize_binary(bytes).map_err(FilterError::Deserialization)?;
    Ok(ThreadFilters::try_from(map)?)
}

/// Retrieve custom seccomp filters.
fn get_custom_filters<R: Read + Debug>(reader: R) -> Result<ThreadFilters, FilterError> {
    let map = deserialize_binary(BufReader::new(reader)).map_err(FilterError::Deserialization)?;
    Ok(ThreadFilters::try_from(map)?)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::fd::AsRawFd;

    use vmm::seccomp::{BpfThreadMap, SeccompFeatures, SeccompThread, apply_filter};
    use vmm_sys_util::tempfile::TempFile;

    use super::*;

    /// Compile `json` with seccompiler for `arch` and load the result.
    fn compile_and_load(json: &str, arch: &str) -> BpfThreadMap {
        let input = TempFile::new().unwrap();
        input.as_file().write_all(json.as_bytes()).unwrap();
        let output = TempFile::new().unwrap();
        seccompiler::compile_bpf(
            input.as_path().to_str().unwrap(),
            arch,
            output.as_path().to_str().unwrap(),
            false,
            false,
        )
        .unwrap();
        deserialize_binary(File::open(output.as_path()).unwrap()).unwrap()
    }

    /// The default filters of both architectures load: every tag in them names a feature this
    /// Firecracker knows, and every thread category has a filter.
    #[test]
    fn test_default_filters() {
        for arch in ["x86_64", "aarch64"] {
            let json = std::fs::read_to_string(format!(
                "{}/../../resources/seccomp/{arch}-unknown-linux-musl.json",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap();
            let filters = ThreadFilters::try_from(compile_and_load(&json, arch)).unwrap();
            assert!(filters.blk_worker().is_some());
        }
    }

    /// Compose a filter with a feature-tagged rule and let the kernel validate and run it.
    ///
    /// The filter denies `write` with EPERM only when the `net` feature is enabled, and allows
    /// everything else so that the test thread can finish normally.
    #[test]
    fn test_composed_filter_runtime() {
        const JSON: &str = r#"{
            "main": {
                "default_action": "allow",
                "filter_action": { "errno": 1 },
                "filter": [{ "syscall": "write", "features": ["net"] }]
            }
        }"#;
        let filters = compile_and_load(JSON, std::env::consts::ARCH);
        let filter = &filters["main"];

        let write_result = |enabled: SeccompFeatures| {
            let program = filter.compose(enabled);
            std::thread::spawn(move || {
                let file = TempFile::new().unwrap();
                apply_filter(&program).unwrap();
                // SAFETY: writing a static buffer to a file descriptor this thread owns.
                let written =
                    unsafe { libc::write(file.as_file().as_raw_fd(), c"x".as_ptr().cast(), 1) };
                (written, std::io::Error::last_os_error().raw_os_error())
            })
            .join()
            .unwrap()
        };

        assert_eq!(write_result(SeccompFeatures::empty()).0, 1);
        assert_eq!(write_result(SeccompFeatures::PCI).0, 1);
        assert_eq!(write_result(SeccompFeatures::NET), (-1, Some(libc::EPERM)));
        assert_eq!(
            write_result(SeccompFeatures::all()),
            (-1, Some(libc::EPERM))
        );
    }

    #[test]
    fn test_get_filters() {
        let filters = get_filters(SeccompConfig::None).unwrap();
        for thread in [SeccompThread::Vmm, SeccompThread::Api, SeccompThread::Vcpu] {
            assert!(filters.compose(thread, SeccompFeatures::all()).is_empty());
        }
        assert!(filters.blk_worker().unwrap().is_empty());

        let file = TempFile::new().unwrap().into_file();

        get_filters(SeccompConfig::Custom(file)).unwrap_err();
    }

    #[test]
    fn test_seccomp_config() {
        assert!(matches!(
            SeccompConfig::from_args(true, Option::<&str>::None),
            Ok(SeccompConfig::None)
        ));

        assert!(matches!(
            SeccompConfig::from_args(false, Some("/dev/null")),
            Ok(SeccompConfig::Custom(_))
        ));

        assert!(matches!(
            SeccompConfig::from_args(false, Some("invalid_path")),
            Err(FilterError::FileOpen(_))
        ));

        // test the default case, no parametes -> default advanced.
        assert!(matches!(
            SeccompConfig::from_args(false, Option::<&str>::None),
            Ok(SeccompConfig::Advanced)
        ));
    }
}
