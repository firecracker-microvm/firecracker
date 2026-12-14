// Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

pub use utils::seccomp::bpf::{BPF_MAX_LEN, SockFilter as BpfInstruction};
use utils::seccomp::bpf::{BpfPart, DecodeError, compose, decode};
pub use utils::seccomp::{SeccompFeature, SeccompFeatures};

// This byte limit is passed to `bitcode` to guard against a potential memory
// allocation DOS caused by binary filters that are too large.
// This limit can be safely determined since the maximum length of a BPF
// filter is 4096 instructions and Firecracker has a finite number of threads.
const DESERIALIZATION_BYTES_LIMIT: usize = 100_000;

/// Program made up of a sequence of BPF instructions.
pub type BpfProgram = Vec<BpfInstruction>;

/// Reference to program made up of a sequence of BPF instructions.
pub type BpfProgramRef<'a> = &'a [BpfInstruction];

/// The seccomp filter of one thread category, as compiled by seccompiler: a sequence of parts that
/// [`SeccompFilter::compose`] assembles into the program that gets installed on a thread.
///
/// A filter without feature-gated rules is a single complete program. Otherwise the first part
/// holds the rules that are always needed and falls through instead of returning the default
/// action, the feature-gated fragments follow, and an epilogue returns the default action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeccompFilter(Vec<BpfPart>);

impl SeccompFilter {
    /// Assemble the program for a microVM with `enabled` features: the parts without features
    /// and the ones with at least one enabled feature, in order.
    pub fn compose(&self, enabled: SeccompFeatures) -> BpfProgram {
        compose(&self.0, enabled)
    }
}

/// Type that associates a thread category to its seccomp filter.
pub type BpfThreadMap = HashMap<String, SeccompFilter>;

/// The thread categories that every filter file has a seccomp filter for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompThread {
    /// MicroVM monitor thread.
    Vmm,
    /// API server thread.
    Api,
    /// Guest vCPU thread.
    Vcpu,
}

impl SeccompThread {
    /// Category name in a filter file.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Vmm => "vmm",
            Self::Api => "api",
            Self::Vcpu => "vcpu",
        }
    }
}

/// Category of the block device worker threads. Only drives that set `num_queues` have worker
/// threads, so a filter file may leave it out.
const BLK_WORKER: &str = "blk_worker";

/// Ways in which the thread categories of a filter file are not the ones Firecracker has.
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum ThreadCategoryError {
    /// Invalid thread categories: {0}
    Invalid(String),
    /// Missing thread category: {0}
    Missing(&'static str),
}

/// The seccomp filters of Firecracker's threads, one per thread category.
#[derive(Debug, PartialEq, Eq)]
pub struct ThreadFilters {
    vmm: SeccompFilter,
    api: SeccompFilter,
    vcpu: SeccompFilter,
    blk_worker: Option<SeccompFilter>,
}

impl ThreadFilters {
    /// Assemble the program of `thread` for a microVM with `features` enabled.
    pub fn compose(&self, thread: SeccompThread, features: SeccompFeatures) -> BpfProgram {
        let filter = match thread {
            SeccompThread::Vmm => &self.vmm,
            SeccompThread::Api => &self.api,
            SeccompThread::Vcpu => &self.vcpu,
        };
        filter.compose(features)
    }

    /// The program of the block device worker threads, when the filter file has a filter for
    /// them.
    ///
    /// Workers are spawned while the devices of a snapshot are being restored, before the features
    /// of the microVM are known, so their filter is not composed: it is installed whole.
    pub fn blk_worker(&self) -> Option<Arc<BpfProgram>> {
        let filter = self.blk_worker.as_ref()?;
        Some(Arc::new(filter.compose(SeccompFeatures::all())))
    }
}

impl TryFrom<BpfThreadMap> for ThreadFilters {
    type Error = ThreadCategoryError;

    fn try_from(mut map: BpfThreadMap) -> Result<Self, Self::Error> {
        let vmm = map.remove(SeccompThread::Vmm.name());
        let api = map.remove(SeccompThread::Api.name());
        let vcpu = map.remove(SeccompThread::Vcpu.name());
        let blk_worker = map.remove(BLK_WORKER);

        // What is left goes by a name that no thread of Firecracker has.
        if !map.is_empty() {
            let mut names: Vec<String> = map.into_keys().collect();
            names.sort_unstable();
            return Err(ThreadCategoryError::Invalid(names.join(",")));
        }

        let mandatory = |filter: Option<SeccompFilter>, thread: SeccompThread| {
            filter.ok_or_else(|| ThreadCategoryError::Missing(thread.name()))
        };
        Ok(Self {
            vmm: mandatory(vmm, SeccompThread::Vmm)?,
            api: mandatory(api, SeccompThread::Api)?,
            vcpu: mandatory(vcpu, SeccompThread::Vcpu)?,
            blk_worker,
        })
    }
}

/// Binary filter deserialization errors.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum DeserializationError {
    /// Failed to read input: {0}
    InputRead(std::io::Error),
    /// Input size {0} exceeds limit of {1} bytes
    SizeLimitExceeded(usize, usize),
    /// {0}
    Decode(#[from] DecodeError),
}

/// Retrieve empty seccomp filters.
pub fn get_empty_filters() -> ThreadFilters {
    ThreadFilters {
        vmm: SeccompFilter::default(),
        api: SeccompFilter::default(),
        vcpu: SeccompFilter::default(),
        blk_worker: Some(SeccompFilter::default()),
    }
}

/// Deserialize binary with bpf filters
pub fn deserialize_binary<R: Read>(reader: R) -> Result<BpfThreadMap, DeserializationError> {
    // Check size limit before reading the full file to prevent DOS attacks
    let mut buf = Vec::new();
    let bytes_read = reader
        .take((DESERIALIZATION_BYTES_LIMIT + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(DeserializationError::InputRead)?;

    if bytes_read > DESERIALIZATION_BYTES_LIMIT {
        return Err(DeserializationError::SizeLimitExceeded(
            bytes_read,
            DESERIALIZATION_BYTES_LIMIT,
        ));
    }

    Ok(decode(&buf)?
        .into_iter()
        .map(|(name, parts)| (name.to_lowercase(), SeccompFilter(parts)))
        .collect())
}

/// Filter installation errors.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum InstallationError {
    /// Filter length exceeds the maximum size of {BPF_MAX_LEN:} instructions
    FilterTooLarge,
    /// prctl` syscall failed with error code: {0}
    Prctl(std::io::Error),
}

/// BPF structure definition for filter array.
/// See /usr/include/linux/filter.h .
#[repr(C)]
#[derive(Debug)]
struct SockFprog {
    len: u16,
    filter: *const BpfInstruction,
}

/// Apply bpf filter.
pub fn apply_filter(bpf_filter: BpfProgramRef) -> Result<(), InstallationError> {
    // If the program is empty, don't install the filter.
    if bpf_filter.is_empty() {
        return Ok(());
    }

    // If the program length is greater than the limit allowed by the kernel,
    // fail quickly. Otherwise, `prctl` will give a more cryptic error code.
    if BPF_MAX_LEN < bpf_filter.len() {
        return Err(InstallationError::FilterTooLarge);
    }

    let bpf_filter_len =
        u16::try_from(bpf_filter.len()).map_err(|_| InstallationError::FilterTooLarge)?;

    // SAFETY: Safe because the parameters are valid.
    unsafe {
        {
            let rc = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            if rc != 0 {
                return Err(InstallationError::Prctl(std::io::Error::last_os_error()));
            }
        }

        let bpf_prog = SockFprog {
            len: bpf_filter_len,
            filter: bpf_filter.as_ptr(),
        };
        let bpf_prog_ptr = &bpf_prog as *const SockFprog;
        {
            let rc = libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0,
                bpf_prog_ptr,
            );
            if rc != 0 {
                return Err(InstallationError::Prctl(std::io::Error::last_os_error()));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]

    use std::collections::HashMap;
    use std::sync::Arc;
    use std::thread;

    use utils::seccomp::bpf::{self, BpfMap};

    use super::*;

    fn program(values: &[u32]) -> BpfProgram {
        values.iter().map(|&k| BpfInstruction::stmt(0, k)).collect()
    }

    fn tagged(features: SeccompFeatures, code: BpfProgram) -> BpfPart {
        BpfPart { features, code }
    }

    fn untagged(code: BpfProgram) -> BpfPart {
        tagged(SeccompFeatures::empty(), code)
    }

    /// The bytes of a compiled filter file that holds `filters`.
    fn encode<const N: usize>(filters: [(&str, Vec<BpfPart>); N]) -> Vec<u8> {
        let filters = BpfMap::from(filters.map(|(name, parts)| (name.to_string(), parts)));
        bpf::encode(&filters).unwrap()
    }

    #[test]
    fn test_deserialize_binary() {
        // A file in another layout is refused, such as the map of complete programs that an older
        // seccompiler wrote.
        let older = bitcode::serialize(&HashMap::from([("vmm", vec![0u64; 3])])).unwrap();
        assert!(matches!(
            deserialize_binary(&older[..]).unwrap_err(),
            DeserializationError::Decode(DecodeError::Header)
        ));

        // The parts are kept as they are, under the lowercased name of their thread.
        let parts = vec![
            untagged(program(&[0; 2])),
            tagged(
                SeccompFeatures::NET | SeccompFeatures::HOTPLUG,
                program(&[1; 3]),
            ),
            untagged(program(&[2])),
        ];
        let bytes = encode([("VcpU", parts.clone()), ("vmm", vec![])]);
        let expected = BpfThreadMap::from([
            ("vcpu".to_string(), SeccompFilter(parts)),
            ("vmm".to_string(), SeccompFilter::default()),
        ]);
        assert_eq!(deserialize_binary(&bytes[..]).unwrap(), expected);

        // Test filter too large - create data that will exceed the deserialization limit
        // Create a large buffer that when serialized will exceed DESERIALIZATION_BYTES_LIMIT
        let large_data = vec![0u8; DESERIALIZATION_BYTES_LIMIT + 1000];
        assert!(matches!(
            deserialize_binary(&large_data[..]).unwrap_err(),
            DeserializationError::SizeLimitExceeded(..)
        ));
    }

    #[test]
    fn test_compose() {
        assert!(
            SeccompFilter::default()
                .compose(SeccompFeatures::all())
                .is_empty()
        );

        let filter = SeccompFilter(vec![
            untagged(program(&[1, 2])),
            tagged(SeccompFeatures::NET, program(&[10, 11])),
            tagged(
                SeccompFeatures::PMEM | SeccompFeatures::MEMORY_HOTPLUG,
                program(&[20]),
            ),
            untagged(program(&[3])),
        ]);
        for (enabled, expected) in [
            (SeccompFeatures::empty(), vec![1, 2, 3]),
            (SeccompFeatures::NET, vec![1, 2, 10, 11, 3]),
            // Any one of a part's features enables it.
            (SeccompFeatures::PMEM, vec![1, 2, 20, 3]),
            (SeccompFeatures::MEMORY_HOTPLUG, vec![1, 2, 20, 3]),
            (SeccompFeatures::BLOCK, vec![1, 2, 3]),
            (SeccompFeatures::all(), vec![1, 2, 10, 11, 20, 3]),
        ] {
            assert_eq!(filter.compose(enabled), program(&expected), "{enabled}");
        }
    }

    #[test]
    fn test_thread_filters() {
        let map = |categories: &[(&str, u32)]| -> BpfThreadMap {
            categories
                .iter()
                .map(|&(name, instruction)| {
                    let filter = SeccompFilter(vec![untagged(program(&[instruction]))]);
                    (name.to_string(), filter)
                })
                .collect()
        };

        // Each thread gets the filter of its own category.
        let filters = ThreadFilters::try_from(map(&[
            ("vcpu", 1),
            ("vmm", 2),
            ("api", 3),
            ("blk_worker", 4),
        ]))
        .unwrap();
        assert_eq!(
            filters.compose(SeccompThread::Vcpu, SeccompFeatures::all()),
            program(&[1])
        );
        assert_eq!(
            filters.compose(SeccompThread::Vmm, SeccompFeatures::all()),
            program(&[2])
        );
        assert_eq!(
            filters.compose(SeccompThread::Api, SeccompFeatures::all()),
            program(&[3])
        );
        assert_eq!(filters.blk_worker(), Some(Arc::new(program(&[4]))));

        // The block workers' category is optional.
        let filters = ThreadFilters::try_from(map(&[("vcpu", 1), ("vmm", 2), ("api", 3)])).unwrap();
        assert_eq!(filters.blk_worker(), None);

        // Invalid categories are reported ahead of a missing one.
        assert_eq!(
            ThreadFilters::try_from(map(&[
                ("vcpu", 1),
                ("vmm", 2),
                ("thread2", 3),
                ("thread1", 4)
            ])),
            Err(ThreadCategoryError::Invalid("thread1,thread2".to_string()))
        );
        assert_eq!(
            ThreadFilters::try_from(map(&[("vcpu", 1), ("vmm", 2)])),
            Err(ThreadCategoryError::Missing("api"))
        );

        // Without seccomp, every thread has a filter that installs nothing.
        let filters = get_empty_filters();
        for thread in [SeccompThread::Vmm, SeccompThread::Api, SeccompThread::Vcpu] {
            assert!(filters.compose(thread, SeccompFeatures::all()).is_empty());
        }
        assert_eq!(filters.blk_worker(), Some(Arc::default()));
    }

    #[test]
    fn test_filter_apply() {
        // Test filter too large.
        thread::spawn(|| {
            let filter: BpfProgram = vec![BpfInstruction::default(); 5000];

            // Apply seccomp filter.
            assert!(matches!(
                apply_filter(&filter).unwrap_err(),
                InstallationError::FilterTooLarge
            ));
        })
        .join()
        .unwrap();

        // Test empty filter.
        thread::spawn(|| {
            let filter: BpfProgram = vec![];

            assert_eq!(filter.len(), 0);

            let seccomp_level = unsafe { libc::prctl(libc::PR_GET_SECCOMP) };
            assert_eq!(seccomp_level, 0);

            apply_filter(&filter).unwrap();

            // test that seccomp level remains 0 on failure.
            let seccomp_level = unsafe { libc::prctl(libc::PR_GET_SECCOMP) };
            assert_eq!(seccomp_level, 0);
        })
        .join()
        .unwrap();

        // Test invalid BPF code.
        thread::spawn(|| {
            let filter = vec![BpfInstruction::stmt(0xff, 0)];

            let seccomp_level = unsafe { libc::prctl(libc::PR_GET_SECCOMP) };
            assert_eq!(seccomp_level, 0);

            assert!(matches!(
                apply_filter(&filter).unwrap_err(),
                InstallationError::Prctl(_)
            ));

            // test that seccomp level remains 0 on failure.
            let seccomp_level = unsafe { libc::prctl(libc::PR_GET_SECCOMP) };
            assert_eq!(seccomp_level, 0);
        })
        .join()
        .unwrap();
    }
}
