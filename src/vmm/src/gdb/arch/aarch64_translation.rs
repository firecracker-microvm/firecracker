// Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::gdb::target::GdbTargetError;

pub(super) enum Register {
    Sctlr,
    Tcr,
    Ttbr1,
    Mmfr0,
}

/// Walk the selected vCPU's stage-1 TTBR1_EL1 tables.
pub(super) fn translate(
    gva: u64,
    read_register: impl Fn(Register) -> Result<u64, GdbTargetError>,
    mut read_address: impl FnMut(u64) -> Result<u64, GdbTargetError>,
) -> Result<u64, GdbTargetError> {
    let invalid = GdbTargetError::GvaTranslateError;
    let sctlr = read_register(Register::Sctlr)?;
    if sctlr & 1 == 0 {
        return Ok(gva);
    }
    // SCTLR_EL1.EE selects the byte order of stage-1 table walks.
    if sctlr & (1 << 25) != 0 {
        return Err(invalid);
    }

    let tcr = read_register(Register::Tcr)?;
    let t1sz = (tcr >> 16) & 0x3f;
    // EPD1 disables the walk. DS selects the extended descriptor format.
    if !(16..=39).contains(&t1sz) || tcr & ((1 << 23) | (1 << 59)) != 0 {
        return Err(invalid);
    }

    let page_shift = match (tcr >> 30) & 3 {
        2 => 12, // 4 KiB
        1 => 16, // 64 KiB
        _ => return Err(invalid),
    };
    let va_bits = 64 - t1sz;

    // TBI1 permits a tag in the top byte of a TTBR1 address.
    let gva = if tcr & (1 << 38) != 0 {
        gva | (0xff << 56)
    } else {
        gva
    };
    if gva >> va_bits != u64::MAX >> va_bits {
        return Err(invalid);
    }

    let ips = (tcr >> 32) & 7;
    let parange = read_register(Register::Mmfr0)? & 0xf;
    let pa_bits = match ips {
        0 => 32,
        1 => 36,
        2 => 40,
        3 => 42,
        4 => 44,
        5 => 48,
        _ => return Err(invalid),
    };
    if ips > parange || parange > 7 {
        return Err(invalid);
    }

    const ADDRESS_MASK: u64 = (1 << 48) - 1;
    let stride = page_shift - 3; // Each descriptor occupies eight bytes.
    let first_level = 4 - (va_bits - page_shift).div_ceil(stride);
    let first_shift = page_shift + stride * (3 - first_level);
    let mut index_mask = (1 << (va_bits - first_shift)) - 1;

    // The initial table may be smaller than one granule. Its base aligns to
    // its size, and the ASID and CnP fields are outside the base address.
    let mut table = read_register(Register::Ttbr1)? & ADDRESS_MASK & !1;
    if table >> pa_bits != 0 || table & ((index_mask << 3) | 7) != 0 {
        return Err(invalid);
    }

    let descriptor_address_mask = ADDRESS_MASK & !((1 << page_shift) - 1);
    for level in first_level..=3 {
        let shift = page_shift + stride * (3 - level);
        let index = (gva >> shift) & index_mask;
        let descriptor = read_address(table + index * 8)?;
        let output = descriptor & descriptor_address_mask;
        if output >> pa_bits != 0 {
            return Err(invalid);
        }

        match (level, descriptor & 3) {
            (0..=2, 3) => {
                table = output;
                index_mask = (1 << stride) - 1;
                continue;
            }
            (3, 3) | (2, 1) => {}
            // A 64 KiB level-1 block requires a CPU with FEAT_LPA.
            (1, 1) if page_shift == 12 || parange >= 6 => {}
            _ => return Err(invalid),
        }

        let offset_mask = (1 << shift) - 1;
        let physical = output | (gva & offset_mask);
        if output & offset_mask != 0 || physical >> pa_bits != 0 {
            return Err(invalid);
        }
        return Ok(physical);
    }
    Err(invalid)
}

#[cfg(test)]
mod tests {
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    use super::*;

    const TCR_4K: u64 = (2 << 30) | (16 << 16) | (5 << 32);
    const TCR_64K: u64 = (1 << 30) | (16 << 16) | (5 << 32);
    const KERNEL_BASE: u64 = 0xffff_0000_0000_0000;

    fn registers(
        sctlr: u64,
        tcr: u64,
        ttbr1: u64,
        parange: u64,
    ) -> impl Fn(Register) -> Result<u64, GdbTargetError> {
        move |reg| {
            Ok(match reg {
                Register::Sctlr => sctlr,
                Register::Tcr => tcr,
                Register::Ttbr1 => ttbr1,
                Register::Mmfr0 => parange,
            })
        }
    }

    #[test]
    fn test_translate_64k_pages() {
        let memory = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x80000)]).unwrap();
        // A 48-bit TTBR1 VA uses three levels with a 64 KiB granule. Two adjacent
        // VA pages map to GPAs separated by an unmapped gap.
        for (address, pte) in [
            (0x10000, 0x20003u64),
            (0x20000, 0x30003),
            (0x30000, 0x50403),
            (0x30008, 0x70403),
        ] {
            memory
                .write_obj(pte.to_le(), GuestAddress(address))
                .unwrap();
        }
        let translate = |gva| {
            translate(
                gva,
                |reg| match reg {
                    Register::Sctlr => Ok(1),
                    Register::Tcr => Ok((1 << 30) | (16 << 16) | (5 << 32)),
                    Register::Ttbr1 => Ok(0x10000),
                    Register::Mmfr0 => Ok(5),
                },
                |address| Ok(u64::from_le(memory.read_obj(GuestAddress(address))?)),
            )
        };

        assert_eq!(translate(0xffff_0000_0000_fffc).ok(), Some(0x5fffc));
        assert_eq!(translate(0xffff_0000_0001_0000).ok(), Some(0x70000));
    }

    #[test]
    fn test_translate_4k_pages() {
        let memory = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 0x8000)]).unwrap();
        // A 31-bit VA starts at level 1 with a 16-byte root table.
        for (address, pte) in [
            (0x1028, 0x2003u64),
            (0x2010, 0x3003),
            (0x3018, 0x4403 | (1 << 54)),
            (0x3020, 0x6403),
        ] {
            memory
                .write_obj(pte.to_le(), GuestAddress(address))
                .unwrap();
        }
        let tcr = (TCR_4K & !(0x3f << 16)) | (33 << 16) | (1 << 38);
        let regs = registers(1, tcr, (0x1234 << 48) | 0x1021, 6);
        let translate = |gva| {
            translate(gva, &regs, |address| {
                Ok(u64::from_le(memory.read_obj(GuestAddress(address))?))
            })
        };
        assert_eq!(translate(0xffff_ffff_c040_3fff).unwrap(), 0x4fff);
        assert_eq!(translate(0x12ff_ffff_c040_4000).unwrap(), 0x6000);
    }

    #[test]
    fn test_translate_mmu_disabled() {
        for address in [0x8000_0000, KERNEL_BASE, u64::MAX] {
            let result = translate(
                address,
                |reg| match reg {
                    Register::Sctlr => Ok(0),
                    _ => panic!("MMU is disabled"),
                },
                |_| panic!("MMU is disabled"),
            );
            assert_eq!(result.unwrap(), address);
        }
    }

    #[test]
    fn test_translate_block_mappings() {
        // 4 KiB supports level-1 (1 GiB) and level-2 (2 MiB) blocks.
        // 64 KiB supports level-2 (512 MiB) and, with LPA, level-1 (4 TiB) blocks.
        for (tcr, parange, descs, offset, expected) in [
            (
                TCR_4K,
                5,
                &[0x2003, 0x8000_0401][..],
                0x3ff0_1234,
                0xbff0_1234,
            ),
            (TCR_4K, 5, &[0x2003, 0x3003, 0x400401], 0x1f_1234, 0x5f_1234),
            (
                TCR_64K,
                5,
                &[0x2_0003, 0x8000_0401],
                0x1f00_1234,
                0x9f00_1234,
            ),
            (
                TCR_64K,
                6,
                &[0x0400_0000_0401],
                0x0300_0000_1234,
                0x0700_0000_1234,
            ),
        ] {
            let mut descriptors = descs.iter();
            let result = translate(
                KERNEL_BASE + offset,
                registers(1, tcr, 0x1000, parange),
                |_| Ok(*descriptors.next().unwrap()),
            );
            assert_eq!(result.unwrap(), expected);
            assert!(descriptors.next().is_none());
        }
    }

    #[test]
    fn test_reject_invalid_translation_configuration() {
        for (sctlr, tcr, ttbr1, parange, gva) in [
            (1, TCR_4K, 0x1000, 5, 0x1234),                      // TTBR0
            (1, TCR_4K, 0x1000, 5, 0xfffe_ffff_ffff_ffff),       // Outside TTBR1
            (1, TCR_4K | (1 << 30), 0x1000, 5, KERNEL_BASE),     // 16 KiB
            (1, TCR_4K & !(0x3f << 16), 0x1000, 5, KERNEL_BASE), // T1SZ = 0
            (1, TCR_64K | (48 << 16), 0x1000, 5, KERNEL_BASE),   // T1SZ = 48
            (1, TCR_4K | (1 << 23), 0x1000, 5, KERNEL_BASE),     // EPD1
            (1, TCR_4K | (1 << 59), 0x1000, 5, KERNEL_BASE),     // DS
            (1, TCR_4K | (2 << 32), 0x1000, 6, KERNEL_BASE),     // Reserved IPS
            (1, TCR_64K ^ (3 << 32), 0x1000, 6, KERNEL_BASE),    // 52-bit IPS
            (1, TCR_4K, 0x1000, 4, KERNEL_BASE),                 // IPS exceeds PARange
            (1, TCR_4K & !(7 << 32), 1 << 32, 5, KERNEL_BASE),   // TTBR1 beyond IPS
            (1, TCR_4K, 0x1008, 5, KERNEL_BASE),                 // Misaligned root table
            (1 | (1 << 25), TCR_4K, 0x1000, 5, KERNEL_BASE),     // Big-endian walk
        ] {
            let result = translate(gva, registers(sctlr, tcr, ttbr1, parange), |_| {
                panic!("bad configuration must fail before reading a descriptor")
            });
            assert!(matches!(result, Err(GdbTargetError::GvaTranslateError)));
        }
    }

    #[test]
    fn test_reject_invalid_descriptors() {
        let tcr_32bit_pa = TCR_4K & !(7 << 32);
        for (tcr, descs) in [
            (TCR_4K, &[0][..]),                                       // Invalid descriptor
            (TCR_4K, &[2]),                                           // Invalid table
            (TCR_4K, &[1]),                                           // Level-0 block
            (TCR_64K, &[1]),                                          // Level-1 block without LPA
            (TCR_4K, &[0x2003, 0x3003, 0x4003, 0x5001]),              // Level-3 block
            (TCR_4K, &[0x2003, 0x3003, 0x401001]),                    // Misaligned block
            (tcr_32bit_pa, &[(1 << 32) | 3]),                         // Table outside IPS
            (tcr_32bit_pa, &[0x2003, 0x3003, 0x4003, (1 << 32) | 3]), // Page outside IPS
        ] {
            let mut descriptors = descs.iter();
            let result = translate(KERNEL_BASE, registers(1, tcr, 0x1000, 5), |_| {
                Ok(*descriptors.next().unwrap())
            });
            assert!(matches!(result, Err(GdbTargetError::GvaTranslateError)));
            assert!(descriptors.next().is_none());
        }
    }
}
