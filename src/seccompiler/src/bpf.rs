// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Classic BPF helpers for composing feature-gated filters out of libseccomp programs.
//!
//! Every part of a compiled filter with feature-tagged rules is a complete libseccomp program in
//! which [`redirect_default_returns`] has turned each `ret #default_action` into a jump to one
//! past its end, so that it falls through into the next part instead. An [`epilogue`] finally
//! returns the default action. Since every part does its own arch check, any subset of the
//! parts can be concatenated in any order.

pub use utils::seccomp::bpf::{BPF_JMP_JA, BPF_MAX_LEN, BPF_RET_A, BPF_RET_K, SockFilter};

/// BPF composition errors.
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum BpfError {
    /// The program contains no `ret #default_action` instruction
    NoDefaultReturn,
    /// Unexpected `ret A` instruction at {0}
    ReturnAccumulator(usize),
    /// Program of {0} instructions exceeds the BPF maximum length
    TooLong(usize),
}

/// Rewrite every `ret #default_action` of a libseccomp program into a `ja` to the instruction
/// one past the program's end, so the program falls through into whatever is appended after it.
///
/// libseccomp duplicates returns when it needs long jumps, so every copy is rewritten. When the
/// bad-arch action coincides with the default action its return is rewritten too, which is
/// harmless: every following part repeats the arch check and the epilogue returns the same action.
///
/// Leaves the program unchanged on error.
pub fn redirect_default_returns(
    program: &mut [SockFilter],
    default_action: u32,
) -> Result<(), BpfError> {
    if program.len() > BPF_MAX_LEN {
        return Err(BpfError::TooLong(program.len()));
    }
    if let Some(pc) = program.iter().position(|i| i.code == BPF_RET_A) {
        return Err(BpfError::ReturnAccumulator(pc));
    }
    let is_default = |i: &SockFilter| i.code == BPF_RET_K && i.k == default_action;
    if !program.iter().any(is_default) {
        return Err(BpfError::NoDefaultReturn);
    }
    // The offset is the number of instructions remaining after this one.
    for (instruction, offset) in program.iter_mut().rev().zip(0..) {
        if is_default(instruction) {
            *instruction = SockFilter::stmt(BPF_JMP_JA, offset);
        }
    }
    Ok(())
}

/// `ret #default_action`: the end of the composed program.
pub fn epilogue(default_action: u32) -> SockFilter {
    SockFilter::stmt(BPF_RET_K, default_action)
}
