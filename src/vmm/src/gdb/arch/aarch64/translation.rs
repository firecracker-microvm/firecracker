// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Kernel stage-1 translation with conventional 64-bit Arm descriptors.

use crate::gdb::target::GdbTargetError;

const ADDRESS_MASK: u64 = (1 << 48) - 1;
const SCTLR_M: u64 = 1;
const SCTLR_EE: u64 = 1 << 25;
const TCR_EPD1: u64 = 1 << 23;
const TCR_DS: u64 = 1 << 59;
const TCR_MTX1: u64 = 1 << 61;
const TCR2_D128: u64 = 1 << 5;

/// Collect these from the selected paused vCPU on each translation request.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct TranslationRegisters {
    pub sctlr: u64,
    pub tcr: u64,
    pub tcr2: u64,
    pub ttbr1: u64,
    pub mmfr0: u64,
}

fn physical_address_bits(encoding: u64) -> Result<u32, GdbTargetError> {
    match encoding {
        0 => Ok(32),
        1 => Ok(36),
        2 => Ok(40),
        3 => Ok(42),
        4 => Ok(44),
        5 => Ok(48),
        6 => Ok(52),
        7 => Ok(56),
        _ => Err(GdbTargetError::GvaTranslateError),
    }
}

/// Translate kernel VAs without depending on KVM, host page size or host ISA.
///
/// This intentionally does not emulate access permissions: GDB must be able to
/// patch read-only text. Table reads never update access or dirty flags.
pub(super) fn translate(
    registers: TranslationRegisters,
    gva: u64,
    mut read_descriptor: impl FnMut(u64) -> Result<u64, GdbTargetError>,
) -> Result<u64, GdbTargetError> {
    if registers.sctlr & SCTLR_M == 0 {
        return Ok(gva);
    }

    if registers.sctlr & SCTLR_EE != 0 {
        return Err(GdbTargetError::GvaTranslateError);
    }

    if registers.tcr & (TCR_EPD1 | TCR_DS | TCR_MTX1) != 0 || registers.tcr2 & TCR2_D128 != 0 {
        return Err(GdbTargetError::GvaTranslateError);
    }

    let page_shift = match (registers.tcr >> 30) & 3 {
        2 => 12,
        3 => 16,
        _ => return Err(GdbTargetError::GvaTranslateError),
    };

    let va_bits = 64 - ((registers.tcr >> 16) & 0x3f) as u32;

    // This range needs neither FEAT_TTST nor large virtual address extensions.
    if !(25..=48).contains(&va_bits) {
        return Err(GdbTargetError::GvaTranslateError);
    }

    let va_mask = (1u64 << va_bits) - 1;

    // Accept canonical, untagged TTBR1 addresses only, even when TBI1 is set.
    if gva & !va_mask != !va_mask {
        return Err(GdbTargetError::GvaTranslateError);
    }

    let va = gva & va_mask;

    let pa_bits = physical_address_bits((registers.tcr >> 32) & 7)?;
    let max_pa_bits = physical_address_bits(registers.mmfr0 & 0xf)?;

    if pa_bits > 48 || pa_bits > max_pa_bits {
        return Err(GdbTargetError::GvaTranslateError);
    }

    let pa_mask = (1u64 << pa_bits) - 1;
    let index_bits = page_shift - 3;
    let levels = (va_bits - page_shift).div_ceil(index_bits);
    let start_level = 4 - levels;
    let first_shift = page_shift + index_bits * (3 - start_level);
    let root_shift = va_bits - first_shift + 3;
    let root_mask = (1u64 << root_shift) - 1;

    // ASID[63:48] and CnP[0] are not address bits. A partial root table is
    // aligned to its own size, not necessarily to a full translation granule.
    let root = registers.ttbr1 & ADDRESS_MASK;

    if root & ((!pa_mask & ADDRESS_MASK) | (root_mask & !1)) != 0 {
        return Err(GdbTargetError::GvaTranslateError);
    }

    let mut table = root & !root_mask;
    let page_mask = (1u64 << page_shift) - 1;
    let index_mask = (1u64 << index_bits) - 1;

    // Descriptor bits [49:48] and the extra 64 KiB address bits [15:12]
    // are outside the supported output-address format. Attributes above
    // bit 49 and below bit 12 are not part of the output address.
    let descriptor_address_mask = ((1u64 << 50) - 1) & !0xfff;

    for level in start_level..=3 {
        let shift = page_shift + index_bits * (3 - level);
        let index = (va >> shift) & index_mask;
        let descriptor_address = table
            .checked_add(index * 8)
            .ok_or(GdbTargetError::GvaTranslateError)?;
        let descriptor = read_descriptor(descriptor_address)?;
        let kind = descriptor & 3;

        if kind == 0 || kind == 2 {
            return Err(GdbTargetError::GvaTranslateError);
        }

        let address = descriptor & descriptor_address_mask;

        if address & (!pa_mask | page_mask) != 0 {
            return Err(GdbTargetError::GvaTranslateError);
        }

        if kind == 3 && level < 3 {
            table = address;
            continue;
        }

        if kind == 1 && (level == 0 || level == 3 || (page_shift == 16 && level == 1)) {
            return Err(GdbTargetError::GvaTranslateError);
        }

        let offset_mask = (1u64 << shift) - 1;

        if address & offset_mask != 0 {
            return Err(GdbTargetError::GvaTranslateError);
        }

        return Ok(address | (va & offset_mask));
    }

    Err(GdbTargetError::GvaTranslateError)
}

#[cfg(test)]
#[path = "tests/translation.rs"]
mod tests;
