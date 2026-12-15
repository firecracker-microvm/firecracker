// Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::Read;
use std::sync::Arc;

pub use utils::seccomp::bpf::{BPF_MAX_LEN, SockFilter as BpfInstruction};
use utils::seccomp::bpf::{
    BPF_RET_A, BPF_RET_K, BpfPart, DecodeError, FILTER_FILE_MAX_SIZE, compose, decode,
};
pub use utils::seccomp::{SeccompFeature, SeccompFeatures, UnknownSeccompFeature};

use crate::logger::{info, warn};
use crate::utils::usize_to_u64;

// Field masks used by the kernel's BPF_CLASS and BPF_OP macros.
const BPF_CLASS_MASK: u32 = 0x07;
const BPF_OP_MASK: u32 = 0xf0;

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
    /// Whether the program composed for `enabled` features leaves out rules that also enabling
    /// `features` would add.
    pub fn leaves_out(&self, features: SeccompFeatures, enabled: SeccompFeatures) -> bool {
        self.0
            .iter()
            .any(|part| part.features.intersects(features) && !part.features.intersects(enabled))
    }

    /// Assemble the program for a microVM with `enabled` features: the parts without features
    /// and the ones with at least one enabled feature, in order.
    pub fn compose(&self, enabled: SeccompFeatures) -> BpfProgram {
        compose(&self.0, enabled)
    }

    /// Check that the parts have the layout seccompiler gives a filter, so that every composition
    /// of them is a well-formed program in which each part either returns or falls through to
    /// the next one.
    ///
    /// No part at all installs nothing, and a single part must be a complete program. Several
    /// parts must be an untagged base, tagged fragments and an untagged `ret K` epilogue. The
    /// base and the fragments must not return the epilogue's action nor `A`, and may only jump
    /// within themselves or to the start of the next part. Only jumps and returns are checked.
    fn from_parts(parts: Vec<BpfPart>) -> Result<Self, FilterLayoutError> {
        let len: usize = parts.iter().map(|part| part.code.len()).sum();
        if len > BPF_MAX_LEN {
            return Err(FilterLayoutError::TooLong(len));
        }
        for (index, part) in parts.iter().enumerate() {
            if part.code.is_empty() {
                return Err(FilterLayoutError::EmptyPart(index));
            }
            if !SeccompFeatures::all().contains(part.features) {
                return Err(FilterLayoutError::UnknownFeatures(index));
            }
        }

        match parts.as_slice() {
            [] => (),
            [program] => {
                if !program.features.is_empty() {
                    return Err(FilterLayoutError::TaggedBase);
                }
                let last = program.code.len() - 1;
                if u32::from(program.code[last].code) & BPF_CLASS_MASK != libc::BPF_RET {
                    return Err(FilterLayoutError::NoFinalReturn);
                }
                check_jumps(0, &program.code, last)?;
            }
            [base, fragments @ .., epilogue] => {
                if !base.features.is_empty() {
                    return Err(FilterLayoutError::TaggedBase);
                }
                if !epilogue.features.is_empty() {
                    return Err(FilterLayoutError::TaggedEpilogue);
                }
                let default_action = match epilogue.code.as_slice() {
                    [ret] if ret.code == BPF_RET_K => ret.k,
                    _ => return Err(FilterLayoutError::InvalidEpilogue),
                };
                check_body(0, &base.code, default_action)?;
                for (index, fragment) in (1..).zip(fragments) {
                    if fragment.features.is_empty() {
                        return Err(FilterLayoutError::UntaggedFragment(index));
                    }
                    check_body(index, &fragment.code, default_action)?;
                }
            }
        }
        Ok(Self(parts))
    }
}

/// Ways in which a compiled filter does not have the layout seccompiler gives it.
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum FilterLayoutError {
    /// The program with every part included has {0} instructions, more than the maximum of {BPF_MAX_LEN:}
    TooLong(usize),
    /// Part {0} contains no instructions
    EmptyPart(usize),
    /// Part {0} is tagged with features this Firecracker does not know
    UnknownFeatures(usize),
    /// The first part is tagged with features, it must always be installed
    TaggedBase,
    /// The last part is tagged with features, it must always be installed
    TaggedEpilogue,
    /// Part {0} is not tagged with features, only the first and last parts can be untagged
    UntaggedFragment(usize),
    /// The last part is not a single `ret` instruction returning the default action of the filter
    InvalidEpilogue,
    /// The program does not end with a `ret` instruction
    NoFinalReturn,
    /// Instruction {1} of part {0} jumps past the end of its part
    JumpOutOfPart(usize, usize),
    /// Instruction {1} of part {0} returns the default action instead of falling through to the next part
    DefaultReturn(usize, usize),
    /// Instruction {1} of part {0} returns the accumulator, only a single-part filter may do so
    ReturnAccumulator(usize, usize),
}

/// Nonmatching rules must fall through to the next part instead of returning the default action.
fn check_body(
    index: usize,
    program: BpfProgramRef,
    default_action: u32,
) -> Result<(), FilterLayoutError> {
    for (pc, instruction) in program.iter().enumerate() {
        match instruction.code {
            BPF_RET_K if instruction.k == default_action => {
                return Err(FilterLayoutError::DefaultReturn(index, pc));
            }
            BPF_RET_A => return Err(FilterLayoutError::ReturnAccumulator(index, pc)),
            _ => (),
        }
    }
    check_jumps(index, program, program.len())
}

/// Check that no jump of part `index`, whose instructions are `program`, goes past `max_target`.
fn check_jumps(
    index: usize,
    program: BpfProgramRef,
    max_target: usize,
) -> Result<(), FilterLayoutError> {
    for (pc, instruction) in program.iter().enumerate() {
        let code = u32::from(instruction.code);
        if code & BPF_CLASS_MASK != libc::BPF_JMP {
            continue;
        }
        // A `ja` can jump up to u32::MAX instructions ahead.
        let offset = if code & BPF_OP_MASK == libc::BPF_JA {
            u64::from(instruction.k)
        } else {
            u64::from(instruction.jt.max(instruction.jf))
        };
        if usize_to_u64(pc) + 1 + offset > usize_to_u64(max_target) {
            return Err(FilterLayoutError::JumpOutOfPart(index, pc));
        }
    }
    Ok(())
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
    /// Category name in a filter file and in the logs.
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
    /// Assemble the program of `thread` for a microVM with `features` enabled, and log what the
    /// thread gets.
    pub fn compose(&self, thread: SeccompThread, features: SeccompFeatures) -> BpfProgram {
        let filter = match thread {
            SeccompThread::Vmm => &self.vmm,
            SeccompThread::Api => &self.api,
            SeccompThread::Vcpu => &self.vcpu,
        };
        let program = filter.compose(features);
        let thread = thread.name();
        if program.is_empty() {
            warn!("No seccomp filter is installed on the {thread} thread");
        } else {
            info!(
                "Seccomp filter of the {thread} thread: {} instructions, features [{features}]",
                program.len()
            );
        }
        program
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

    /// Whether the programs composed with `features` for the threads that run devices allow what
    /// drives using the Async io engine need: neither leaves out its `async-io` rules.
    pub fn allows_async_io(&self, features: SeccompFeatures) -> bool {
        [&self.vmm, &self.vcpu]
            .into_iter()
            .all(|filter| !filter.leaves_out(SeccompFeatures::ASYNC_IO, features))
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
    /// Duplicate seccomp filter for the {0} thread
    DuplicateThread(String),
    /// Invalid seccomp filter for the {0} thread: {1}
    Layout(String, FilterLayoutError),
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
        .take((FILTER_FILE_MAX_SIZE + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(DeserializationError::InputRead)?;

    if bytes_read > FILTER_FILE_MAX_SIZE {
        return Err(DeserializationError::SizeLimitExceeded(
            bytes_read,
            FILTER_FILE_MAX_SIZE,
        ));
    }

    let parts = decode(&buf)?;

    let mut filters = BpfThreadMap::with_capacity(parts.len());
    for (name, parts) in parts {
        // Names differing only in case would otherwise silently replace each other.
        let Entry::Vacant(entry) = filters.entry(name.to_lowercase()) else {
            return Err(DeserializationError::DuplicateThread(name));
        };
        let filter = SeccompFilter::from_parts(parts)
            .map_err(|err| DeserializationError::Layout(name, err))?;
        entry.insert(filter);
    }
    Ok(filters)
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

    use libc::{SECCOMP_RET_ALLOW, SECCOMP_RET_TRAP};
    use utils::seccomp::bpf::{self, BpfMap};

    use super::*;

    fn program(values: &[u32]) -> BpfProgram {
        values.iter().map(|&k| BpfInstruction::stmt(0, k)).collect()
    }

    fn insn(code: u16, jt: u8, jf: u8, k: u32) -> BpfInstruction {
        BpfInstruction { code, jt, jf, k }
    }

    /// Allow syscall `nr`, and fall through to whatever follows for the others.
    fn allow(nr: u32) -> BpfProgram {
        vec![
            // ld [0]: the syscall number.
            insn(0x20, 0, 0, 0),
            // jeq #nr, 0, 1
            insn(0x15, 0, 1, nr),
            insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        ]
    }

    /// Return the default action of the test filters.
    fn trap() -> BpfProgram {
        vec![insn(BPF_RET_K, 0, 0, SECCOMP_RET_TRAP)]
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
        let composed = vec![
            untagged(allow(1)),
            tagged(SeccompFeatures::NET | SeccompFeatures::HOTPLUG, allow(2)),
            untagged(trap()),
        ];
        let complete = vec![untagged([allow(3), trap()].concat())];
        let bytes = encode([
            ("VcpU", composed.clone()),
            ("API", complete.clone()),
            ("MaIn", vec![]),
        ]);
        let expected = BpfThreadMap::from([
            ("vcpu".to_string(), SeccompFilter(composed)),
            ("api".to_string(), SeccompFilter(complete)),
            ("main".to_string(), SeccompFilter::default()),
        ]);
        assert_eq!(deserialize_binary(&bytes[..]).unwrap(), expected);

        // Test filter too large - create data that will exceed the deserialization limit
        // Create a large buffer that when serialized will exceed FILTER_FILE_MAX_SIZE
        let large_data = vec![0u8; FILTER_FILE_MAX_SIZE + 1000];
        assert!(matches!(
            deserialize_binary(&large_data[..]).unwrap_err(),
            DeserializationError::SizeLimitExceeded(..)
        ));
    }

    #[test]
    fn test_deserialize_binary_rejects_filters() {
        let bytes = encode([("main", vec![]), ("MaIn", vec![])]);
        assert!(matches!(
            deserialize_binary(&bytes[..]),
            Err(DeserializationError::DuplicateThread(thread)) if thread.to_lowercase() == "main"
        ));

        // A fragment that returns the default action hides the fragments after it.
        let bytes = encode([
            ("vmm", vec![untagged([allow(1), trap()].concat())]),
            (
                "VCPU",
                vec![
                    untagged(allow(1)),
                    tagged(SeccompFeatures::NET, trap()),
                    untagged(trap()),
                ],
            ),
        ]);
        assert!(matches!(
            deserialize_binary(&bytes[..]),
            Err(DeserializationError::Layout(thread, FilterLayoutError::DefaultReturn(1, 0)))
                if thread == "VCPU"
        ));
    }

    #[test]
    fn test_filter_layout() {
        use FilterLayoutError::*;

        let fragment = |code| tagged(SeccompFeatures::NET | SeccompFeatures::BLOCK, code);
        let ja = |k| insn(0x05, 0, 0, k);
        let ret_a = insn(BPF_RET_A, 0, 0, 0);

        let valid = [
            // No filter.
            vec![],
            // A complete program, which can return the accumulator.
            vec![untagged([allow(1), trap()].concat())],
            vec![untagged(vec![ja(0), ret_a])],
            // A base and the epilogue, with and without fragments in between.
            vec![untagged(allow(1)), untagged(trap())],
            vec![
                untagged(allow(1)),
                fragment(allow(2)),
                fragment([allow(3), vec![ja(0)], allow(4)].concat()),
                untagged(trap()),
            ],
            // Jumps landing right after their part, in the next one.
            vec![
                untagged(vec![ja(0)]),
                fragment(vec![insn(0x15, 1, 0, 1), ja(0)]),
                untagged(trap()),
            ],
        ];
        for parts in valid {
            SeccompFilter::from_parts(parts).unwrap();
        }

        let too_long = vec![insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW); BPF_MAX_LEN];
        let unknown = SeccompFeatures::from_bits_retain(1 << 31);
        let invalid = [
            (
                vec![untagged(too_long), untagged(trap())],
                TooLong(BPF_MAX_LEN + 1),
            ),
            (
                vec![untagged(allow(1)), fragment(vec![]), untagged(trap())],
                EmptyPart(1),
            ),
            (
                vec![
                    untagged(allow(1)),
                    tagged(SeccompFeatures::NET | unknown, allow(2)),
                    untagged(trap()),
                ],
                UnknownFeatures(1),
            ),
            (vec![fragment([allow(1), trap()].concat())], TaggedBase),
            (vec![fragment(allow(1)), untagged(trap())], TaggedBase),
            (vec![untagged(allow(1)), fragment(trap())], TaggedEpilogue),
            (
                vec![untagged(allow(1)), untagged(allow(2)), untagged(trap())],
                UntaggedFragment(1),
            ),
            (
                vec![untagged(allow(1)), untagged([trap(), trap()].concat())],
                InvalidEpilogue,
            ),
            (
                vec![untagged(allow(1)), untagged(vec![ret_a])],
                InvalidEpilogue,
            ),
            // A complete program must end with a return, which its jumps cannot skip.
            (vec![untagged(vec![insn(0x20, 0, 0, 0)])], NoFinalReturn),
            (vec![untagged(allow(1))], JumpOutOfPart(0, 1)),
            // The other parts can only jump as far as the start of the next one.
            (
                vec![untagged(allow(1)), fragment(vec![ja(1)]), untagged(trap())],
                JumpOutOfPart(1, 0),
            ),
            (
                vec![
                    untagged(allow(1)),
                    fragment(vec![ja(u32::MAX)]),
                    untagged(trap()),
                ],
                JumpOutOfPart(1, 0),
            ),
            (
                vec![
                    untagged(allow(1)),
                    fragment([allow(2), trap()].concat()),
                    untagged(trap()),
                ],
                DefaultReturn(1, 3),
            ),
            (
                vec![untagged([allow(1), vec![ret_a]].concat()), untagged(trap())],
                ReturnAccumulator(0, 3),
            ),
        ];
        for (parts, expected) in invalid {
            assert_eq!(SeccompFilter::from_parts(parts).unwrap_err(), expected);
        }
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
    fn test_leaves_out() {
        let filter = SeccompFilter(vec![
            untagged(allow(1)),
            tagged(SeccompFeatures::BLOCK | SeccompFeatures::ASYNC_IO, allow(2)),
            tagged(SeccompFeatures::ASYNC_IO, allow(3)),
            untagged(trap()),
        ]);
        // Untagged rules are always in.
        assert!(!filter.leaves_out(SeccompFeatures::NET, SeccompFeatures::empty()));
        assert!(filter.leaves_out(SeccompFeatures::BLOCK, SeccompFeatures::empty()));
        assert!(!filter.leaves_out(SeccompFeatures::BLOCK, SeccompFeatures::BLOCK));
        // The part tagged with both is in, but the one tagged `async-io` only is not.
        assert!(filter.leaves_out(SeccompFeatures::ASYNC_IO, SeccompFeatures::BLOCK));
        assert!(!filter.leaves_out(SeccompFeatures::ASYNC_IO, SeccompFeatures::ASYNC_IO));

        // A filter that does not tag its rules leaves nothing out, and neither does no filter.
        let filter = SeccompFilter(vec![untagged(trap())]);
        assert!(!filter.leaves_out(SeccompFeatures::all(), SeccompFeatures::empty()));
        assert!(
            !SeccompFilter::default().leaves_out(SeccompFeatures::all(), SeccompFeatures::empty())
        );
    }

    #[test]
    fn test_allows_async_io() {
        let gated = || {
            SeccompFilter(vec![
                untagged(allow(1)),
                tagged(SeccompFeatures::ASYNC_IO, allow(2)),
                untagged(trap()),
            ])
        };
        let plain = || SeccompFilter(vec![untagged(trap())]);
        let filters = |vmm, vcpu| ThreadFilters {
            vmm,
            api: gated(),
            vcpu,
            blk_worker: Some(gated()),
        };

        // Either thread that runs devices can be the one whose io_uring rules are left out.
        for filters in [filters(gated(), plain()), filters(plain(), gated())] {
            assert!(!filters.allows_async_io(SeccompFeatures::BLOCK));
            assert!(filters.allows_async_io(SeccompFeatures::ASYNC_IO));
        }
        // The API and block worker threads set up no drive.
        assert!(filters(plain(), plain()).allows_async_io(SeccompFeatures::empty()));
        assert!(get_empty_filters().allows_async_io(SeccompFeatures::empty()));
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
