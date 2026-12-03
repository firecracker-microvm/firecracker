// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#![warn(clippy::as_conversions)]

pub mod arg_parser;
pub mod time;
pub mod validators;

/// Converts a u64 to usize on Firecracker's supported 64-bit platforms.
#[cfg(target_pointer_width = "64")]
#[inline]
#[allow(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "u64 and usize have the same width on 64-bit platforms"
)]
pub const fn u64_to_usize(num: u64) -> usize {
    num as usize
}

/// Converts a usize to u64 on Firecracker's supported 64-bit platforms.
#[cfg(target_pointer_width = "64")]
#[inline]
#[allow(
    clippy::as_conversions,
    reason = "usize and u64 have the same width on 64-bit platforms"
)]
pub const fn usize_to_u64(num: usize) -> u64 {
    num as u64
}
