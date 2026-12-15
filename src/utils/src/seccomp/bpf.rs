// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Classic BPF instructions used in seccomp filters, and the file format of compiled filters.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use super::SeccompFeatures;

/// Fit libc's opcode constants to the kernel's 16-bit instruction field.
pub const fn opcode(value: u32) -> u16 {
    assert!(value <= u16::MAX as u32);
    #[allow(clippy::cast_possible_truncation)]
    {
        value as u16
    }
}

/// `ja`: jump to `pc + 1 + k`.
pub const BPF_JMP_JA: u16 = opcode(libc::BPF_JMP | libc::BPF_JA);
/// `ret #k`: return `k`.
pub const BPF_RET_K: u16 = opcode(libc::BPF_RET | libc::BPF_K);
/// `ret A`: return the accumulator.
pub const BPF_RET_A: u16 = opcode(libc::BPF_RET | libc::BPF_A);
/// The maximum number of instructions in a program.
pub const BPF_MAX_LEN: usize = libc::BPF_MAXINSNS as usize;

/// A classic BPF instruction, with the kernel's `sock_filter` layout.
#[repr(C)]
#[derive(
    Debug,
    Default,
    Clone,
    Copy,
    PartialEq,
    Eq,
    FromBytes,
    IntoBytes,
    Immutable,
    Serialize,
    Deserialize,
)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const _: () = {
    assert!(size_of::<SockFilter>() == size_of::<libc::sock_filter>());
    assert!(align_of::<SockFilter>() == align_of::<libc::sock_filter>());
};

impl SockFilter {
    /// A statement without conditional jump offsets.
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }
}

/// What a compiled filter file starts with, ahead of the serialized parts of its filters: a magic
/// and, as a little-endian `u32`, the version of the layout that follows. The version goes up when
/// that layout changes, so that a file compiled for another layout is told apart before any of it
/// is decoded.
const FILTER_HEADER: [u8; 8] = *b"FCSF\x01\0\0\0";

/// The most bytes a compiled filter file can have, header included. The compiler does not write a
/// larger file and Firecracker does not load one, which guards the loader against a file that
/// would make it allocate without bound. A limit can be set since a BPF program has at most
/// [`BPF_MAX_LEN`] instructions and Firecracker a finite number of threads.
pub const FILTER_FILE_MAX_SIZE: usize = 100_000;

/// One part of a compiled filter: BPF code and the features that select it. A part without
/// features is always selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfPart {
    pub features: SeccompFeatures,
    pub code: Vec<SockFilter>,
}

/// The filters of a compiled filter file: the parts of the filter of each thread category, by
/// thread name.
pub type BpfMap = BTreeMap<String, Vec<BpfPart>>;

/// Ways in which bytes are not a compiled filter file in the layout of this release.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum DecodeError {
    /// Not a filter compiled by the seccompiler-bin of this release, recompile it with that one
    Header,
    /// Bitcode deserialization failed: {0}
    Bitcode(#[from] bitcode::Error),
}

/// The bytes of the compiled filter file that holds `filters`: the header, then the filters
/// serialized with bitcode.
pub fn encode(filters: &BpfMap) -> Result<Vec<u8>, bitcode::Error> {
    let mut file = FILTER_HEADER.to_vec();
    file.extend(bitcode::serialize(filters)?);
    Ok(file)
}

/// The filters that the bytes of a compiled filter file hold. A file compiled for another layout,
/// which earlier releases wrote without a header, is refused before any of it is decoded.
pub fn decode(file: &[u8]) -> Result<BpfMap, DecodeError> {
    let filters = file
        .strip_prefix(&FILTER_HEADER)
        .ok_or(DecodeError::Header)?;
    Ok(bitcode::deserialize(filters)?)
}

/// The program made of the parts without features and the ones with an enabled feature, in order.
pub fn compose(parts: &[BpfPart], enabled: SeccompFeatures) -> Vec<SockFilter> {
    parts
        .iter()
        .filter(|part| part.features.is_empty() || part.features.intersects(enabled))
        .flat_map(|part| &part.code)
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_filter_file() {
        let part = BpfPart {
            features: SeccompFeatures::NET,
            code: vec![SockFilter::stmt(BPF_RET_K, 1)],
        };
        let filters = BpfMap::from([("vmm".to_string(), vec![part]), ("api".to_string(), vec![])]);
        let file = encode(&filters).unwrap();
        assert_eq!(decode(&file).unwrap(), filters);

        // A file in another layout is told apart by its header: the map of complete programs that
        // an older seccompiler wrote has none, and a later layout has another version.
        let older = bitcode::serialize(&BTreeMap::from([("vmm", vec![0u64; 3])])).unwrap();
        let mut later = file;
        later[4] += 1;
        for file in [&older[..], &later[..], &FILTER_HEADER[..4]] {
            assert!(matches!(decode(file), Err(DecodeError::Header)));
        }

        // What follows the header has to be the serialized filters.
        let malformed = [&FILTER_HEADER[..], b"adassafvc"].concat();
        assert!(matches!(decode(&malformed), Err(DecodeError::Bitcode(_))));
    }
}
