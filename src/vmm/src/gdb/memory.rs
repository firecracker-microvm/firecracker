// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Split debugger accesses before translating each potentially new mapping.

use std::ops::Range;

use super::target::GdbTargetError;
use crate::utils::u64_to_usize;

// All supported stage-1 granules are multiples of 4 KiB. This conservative
// transfer boundary is independent of the host page size and the guest's
// selected granule, and must not grow when adding 64 KiB guest support.
const TRANSFER_BOUNDARY: usize = 4096;

pub(super) fn access_memory(
    mut gva: u64,
    len: usize,
    mut translate: impl FnMut(u64) -> Result<u64, GdbTargetError>,
    mut access: impl FnMut(u64, Range<usize>) -> Result<(), GdbTargetError>,
) -> Result<(), GdbTargetError> {
    if len == 0 {
        return Ok(());
    }

    gva.checked_add((len - 1) as u64)
        .ok_or(GdbTargetError::GvaTranslateError)?;
    let mut offset = 0;

    while offset < len {
        let gpa = translate(gva)?;
        let page_offset = u64_to_usize(gva & (TRANSFER_BOUNDARY as u64 - 1));
        let remaining = TRANSFER_BOUNDARY - page_offset;
        let chunk_len = remaining.min(len - offset);
        access(gpa, offset..offset + chunk_len)?;
        offset += chunk_len;

        if offset < len {
            // The complete virtual range was checked above. Avoid advancing
            // past u64::MAX after a successful final-byte access.
            gva += chunk_len as u64;
        }
    }

    Ok(())
}
