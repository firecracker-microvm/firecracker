// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

use super::*;
use crate::gdb::memory::access_memory;

const OUTPUT: u64 = 0x20_0000;
const NEXT_OUTPUT: u64 = 0x40_0000;

struct Fixture {
    registers: TranslationRegisters,
    memory: GuestMemoryMmap,
    va: u64,
    leaf: u64,
    page_size: u64,
}

impl Fixture {
    fn new(page_shift: u32, va_bits: u32) -> Self {
        let memory = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x80_0000)]).unwrap();

        // These addresses and bit positions are explicit architectural examples,
        // independent of the implementation's geometry calculations.
        let (root, va, entries): (u64, u64, Vec<(u64, u64)>) = match (page_shift, va_bits) {
            (12, 48) => (
                0x1_0000,
                (!0u64 << 48) | (3 << 39) | (7 << 30) | (17 << 21) | (511 << 12),
                vec![
                    (0x1_0000 + 3 * 8, 0x2_0003),
                    (0x2_0000 + 7 * 8, 0x3_0003),
                    (0x3_0000 + 17 * 8, 0x4_0003),
                    (0x4_0000 + 511 * 8, OUTPUT | 3),
                ],
            ),
            (12, 39) => (
                0x1_0000,
                (!0u64 << 39) | (7 << 30) | (17 << 21) | (510 << 12),
                vec![
                    (0x1_0000 + 7 * 8, 0x2_0003),
                    (0x2_0000 + 17 * 8, 0x3_0003),
                    (0x3_0000 + 510 * 8, OUTPUT | 3),
                ],
            ),
            (16, 42) => (
                0x1_0000,
                (!0u64 << 42) | (1025 << 29) | (4097 << 16),
                vec![
                    (0x1_0000 + 1025 * 8, 0x2_0003),
                    (0x2_0000 + 4097 * 8, OUTPUT | 3),
                ],
            ),
            (16, 48) => (
                // A 48-bit VA uses just 64 entries at L1: 512-byte alignment.
                0x1_0200,
                (!0u64 << 48) | (37 << 42) | (1025 << 29) | (4097 << 16),
                vec![
                    (0x1_0200 + 37 * 8, 0x2_0003),
                    (0x2_0000 + 1025 * 8, 0x3_0003),
                    (0x3_0000 + 4097 * 8, OUTPUT | 3),
                ],
            ),
            _ => panic!("unsupported test fixture"),
        };

        for &(address, descriptor) in &entries {
            memory.write_obj(descriptor, GuestAddress(address)).unwrap();
        }

        let registers = TranslationRegisters {
            sctlr: SCTLR_M,
            tcr: ((64 - u64::from(va_bits)) << 16)
                | (if page_shift == 12 { 2 } else { 3 } << 30)
                | (5 << 32),
            tcr2: 0,
            // Also prove that ASID and CnP are not physical address bits.
            ttbr1: root | (0x1234 << 48) | 1,
            mmfr0: 5,
        };

        Self {
            registers,
            memory,
            va,
            leaf: entries.last().unwrap().0,
            page_size: 1 << page_shift,
        }
    }

    fn translate(&self, address: u64) -> Result<u64, GdbTargetError> {
        translate(self.registers, address, |gpa| {
            let mut bytes = [0; 8];
            self.memory.read_slice(&mut bytes, GuestAddress(gpa))?;

            Ok(u64::from_le_bytes(bytes))
        })
    }

    fn set_descriptor(&self, address: u64, descriptor: u64) {
        self.memory
            .write_obj(descriptor, GuestAddress(address))
            .unwrap();
    }
}

#[test]
fn test_page_geometry_and_offsets() {
    for (shift, bits) in [(12, 39), (12, 48), (16, 42), (16, 48)] {
        let fixture = Fixture::new(shift, bits);

        for offset in [0, 1, 4095, fixture.page_size - 1] {
            assert_eq!(
                fixture.translate(fixture.va + offset).unwrap(),
                OUTPUT + offset
            );
        }

        if shift == 16 {
            for offset in [4096, 32768, 65535] {
                assert_eq!(
                    fixture.translate(fixture.va + offset).unwrap(),
                    OUTPUT + offset
                );
            }
        }
    }
}

#[test]
fn test_legal_block_mappings() {
    // Cover every block size supported by the two conventional granules.
    for (page_shift, va_bits, address, base, shift) in [
        (12, 48, 0x2_0000 + 7 * 8, 0x8000_0000, 30),
        (12, 39, 0x2_0000 + 17 * 8, 0x2000_0000, 21),
        (16, 42, 0x1_0000 + 1025 * 8, 0x2000_0000, 29),
        (16, 48, 0x2_0000 + 1025 * 8, 0x2000_0000, 29),
    ] {
        let fixture = Fixture::new(page_shift, va_bits);
        fixture.set_descriptor(address, base | 1);
        let mask = (1u64 << shift) - 1;

        for offset in [0, 4096, mask] {
            let va = (fixture.va & !mask) | offset;
            assert_eq!(fixture.translate(va).unwrap(), base | offset);
        }
    }
}

#[test]
fn test_invalid_descriptors_and_recovery() {
    for (shift, bits) in [(12, 39), (16, 42)] {
        let fixture = Fixture::new(shift, bits);

        for descriptor in [0, 2, OUTPUT | 1, OUTPUT | 3 | (1 << 48)] {
            fixture.set_descriptor(fixture.leaf, descriptor);
            assert!(matches!(
                fixture.translate(fixture.va),
                Err(GdbTargetError::GvaTranslateError)
            ));
        }

        fixture.set_descriptor(fixture.leaf, OUTPUT | 3);
        assert_eq!(fixture.translate(fixture.va).unwrap(), OUTPUT);
    }
}

#[test]
fn test_invalid_block_levels_and_alignment() {
    for (shift, bits, address, descriptor) in [
        (12, 48, 0x1_0000 + 3 * 8, 1),
        (16, 48, 0x1_0200 + 37 * 8, 1),
        (12, 39, 0x2_0000 + 17 * 8, 0x1001),
        (16, 42, 0x1_0000 + 1025 * 8, 0x1_0001),
    ] {
        let fixture = Fixture::new(shift, bits);
        fixture.set_descriptor(address, descriptor);
        assert!(matches!(
            fixture.translate(fixture.va),
            Err(GdbTargetError::GvaTranslateError)
        ));
    }
}

#[test]
fn test_descriptor_attributes_and_reserved_address_bits() {
    let fixture = Fixture::new(16, 48);

    // Access permissions, contiguous hints and software bits do not change OA.
    let attributes = (1 << 63) | (1 << 55) | (1 << 54) | (1 << 52) | 0xffc;
    fixture.set_descriptor(fixture.leaf, OUTPUT | attributes | 3);
    assert_eq!(fixture.translate(fixture.va + 123).unwrap(), OUTPUT + 123);

    for bit in [12, 15, 48, 49] {
        fixture.set_descriptor(fixture.leaf, OUTPUT | (1 << bit) | 3);
        assert!(matches!(
            fixture.translate(fixture.va),
            Err(GdbTargetError::GvaTranslateError)
        ));
    }
}

#[test]
fn test_active_physical_width() {
    let mut fixture = Fixture::new(16, 48);

    // A larger CPU capability must not reject a valid 48-bit active format.
    fixture.registers.mmfr0 = 6;
    assert_eq!(fixture.translate(fixture.va).unwrap(), OUTPUT);

    for encoding in 0..=5 {
        fixture.registers.tcr = (fixture.registers.tcr & !(7 << 32)) | (encoding << 32);
        assert_eq!(fixture.translate(fixture.va).unwrap(), OUTPUT);
    }

    fixture.registers.tcr &= !(7 << 32);
    fixture.registers.mmfr0 = 0;
    fixture.set_descriptor(fixture.leaf, (1 << 32) | 3);
    assert!(matches!(
        fixture.translate(fixture.va),
        Err(GdbTargetError::GvaTranslateError)
    ));
}

#[test]
fn test_reject_unsupported_configuration_before_reading_tables() {
    let fixture = Fixture::new(16, 48);
    let baseline = fixture.registers;
    let mut configurations = Vec::new();

    for granule in [0, 1] {
        configurations.push(TranslationRegisters {
            tcr: (baseline.tcr & !(3 << 30)) | (granule << 30),
            ..baseline
        });
    }

    for t1sz in [0, 15, 40, 63] {
        configurations.push(TranslationRegisters {
            tcr: (baseline.tcr & !(0x3f << 16)) | (t1sz << 16),
            ..baseline
        });
    }

    for bit in [TCR_EPD1, TCR_DS, TCR_MTX1] {
        configurations.push(TranslationRegisters {
            tcr: baseline.tcr | bit,
            ..baseline
        });
    }

    configurations.extend([
        TranslationRegisters {
            sctlr: SCTLR_M | SCTLR_EE,
            ..baseline
        },
        TranslationRegisters {
            tcr2: TCR2_D128,
            ..baseline
        },
        TranslationRegisters {
            tcr: (baseline.tcr & !(7 << 32)) | (6 << 32),
            mmfr0: 6,
            ..baseline
        },
        TranslationRegisters {
            mmfr0: 0,
            ..baseline
        },
        TranslationRegisters {
            mmfr0: 15,
            ..baseline
        },
        TranslationRegisters {
            ttbr1: baseline.ttbr1 | 2,
            ..baseline
        },
        TranslationRegisters {
            ttbr1: baseline.ttbr1 | (1 << 47),
            tcr: baseline.tcr & !(7 << 32),
            mmfr0: 0,
            ..baseline
        },
    ]);

    for registers in configurations {
        let result = translate(registers, fixture.va, |_| panic!("unexpected table read"));
        assert!(
            matches!(result, Err(GdbTargetError::GvaTranslateError)),
            "{registers:?}"
        );
    }
}

#[test]
fn test_reject_non_kernel_and_tagged_addresses() {
    let mut fixture = Fixture::new(16, 42);

    // Tagged addresses remain outside the supported interface even with TBI1.
    fixture.registers.tcr |= 1 << 38;

    for address in [0, OUTPUT, fixture.va & !(1 << 63), fixture.va & !(1 << 50)] {
        let result = translate(fixture.registers, address, |_| {
            panic!("unexpected table read")
        });
        assert!(matches!(result, Err(GdbTargetError::GvaTranslateError)));
    }
}

#[test]
fn test_mmu_disabled_identity_and_enabled_transition() {
    let fixture = Fixture::new(16, 42);

    for address in [0, OUTPUT, fixture.va, u64::MAX] {
        assert_eq!(
            translate(TranslationRegisters::default(), address, |_| panic!(
                "unexpected table read"
            ))
            .unwrap(),
            address
        );
    }

    assert_eq!(fixture.translate(fixture.va).unwrap(), OUTPUT);
}

#[test]
fn test_missing_and_short_descriptor_reads() {
    let fixture = Fixture::new(16, 42);
    fixture.set_descriptor(0x1_0000 + 1025 * 8, 0x90_0003);
    assert!(matches!(
        fixture.translate(fixture.va),
        Err(GdbTargetError::GuestMemoryError(_))
    ));

    // An exact read must fail when only four of eight bytes exist.
    let memory = GuestMemoryMmap::<()>::from_ranges(&[(GuestAddress(0), 4096)]).unwrap();
    let result = translate(fixture.registers, fixture.va, |_| {
        let mut bytes = [0; 8];
        memory.read_slice(&mut bytes, GuestAddress(4092))?;

        Ok(u64::from_le_bytes(bytes))
    });
    assert!(matches!(result, Err(GdbTargetError::GuestMemoryError(_))));
}

#[test]
fn test_cyclic_tables_are_bounded() {
    let fixture = Fixture::new(16, 42);
    let mut reads = 0;
    let result = translate(fixture.registers, fixture.va, |_| {
        reads += 1;

        // This can become a valid page descriptor at L3; traversal still ends.
        Ok(0x1_0003)
    });
    assert_eq!(result.unwrap(), 0x1_0000);
    assert_eq!(reads, 2);
}

#[test]
fn test_transfers_across_non_contiguous_pages() {
    for (shift, bits) in [(12, 39), (16, 42), (16, 48)] {
        let fixture = Fixture::new(shift, bits);
        fixture.set_descriptor(fixture.leaf + 8, NEXT_OUTPUT | 3);
        let start = fixture.va + fixture.page_size - 16;
        let first = OUTPUT + fixture.page_size - 16;
        let sentinel = [0xa5; 64];
        fixture
            .memory
            .write_slice(&sentinel, GuestAddress(first - 16))
            .unwrap();
        fixture
            .memory
            .write_slice(&sentinel, GuestAddress(NEXT_OUTPUT - 16))
            .unwrap();
        let input: Vec<u8> = (0..32).collect();
        access_memory(
            start,
            input.len(),
            |va| fixture.translate(va),
            |gpa, range| {
                fixture
                    .memory
                    .write_slice(&input[range], GuestAddress(gpa))?;

                Ok(())
            },
        )
        .unwrap();
        let mut output = [0; 32];
        access_memory(
            start,
            output.len(),
            |va| fixture.translate(va),
            |gpa, range| {
                fixture
                    .memory
                    .read_slice(&mut output[range], GuestAddress(gpa))?;

                Ok(())
            },
        )
        .unwrap();
        assert_eq!(output.as_slice(), input);

        for address in [first - 1, first + 16, NEXT_OUTPUT - 1, NEXT_OUTPUT + 16] {
            assert_eq!(
                fixture
                    .memory
                    .read_obj::<u8>(GuestAddress(address))
                    .unwrap(),
                0xa5
            );
        }

        // The physically contiguous area following the first page was not used.
        assert_eq!(
            fixture
                .memory
                .read_obj::<u8>(GuestAddress(first + 16))
                .unwrap(),
            0xa5
        );
    }
}

#[test]
fn test_subpage_boundary_transfers() {
    let fixture = Fixture::new(16, 48);
    let start = fixture.va + 4094;

    for bytes in [[1, 2, 3, 4], [5, 6, 7, 8]] {
        let mut chunks = 0;
        access_memory(
            start,
            bytes.len(),
            |va| fixture.translate(va),
            |gpa, range| {
                chunks += 1;
                fixture
                    .memory
                    .write_slice(&bytes[range], GuestAddress(gpa))?;

                Ok(())
            },
        )
        .unwrap();
        assert_eq!(chunks, 2);
        let mut actual = [0; 4];
        fixture
            .memory
            .read_slice(&mut actual, GuestAddress(OUTPUT + 4094))
            .unwrap();
        assert_eq!(actual, bytes);
    }
}

#[test]
fn test_aligned_instruction_patching_and_restoration() {
    for (shift, bits) in [(12, 39), (16, 48)] {
        let fixture = Fixture::new(shift, bits);
        let offset = 128;
        let original = [0x1f, 0x20, 0x03, 0xd5];
        let breakpoint = [0, 0, 32, 212];

        for instruction in [original, breakpoint, original] {
            access_memory(
                fixture.va + offset,
                instruction.len(),
                |va| fixture.translate(va),
                |gpa, range| {
                    fixture
                        .memory
                        .write_slice(&instruction[range], GuestAddress(gpa))?;

                    Ok(())
                },
            )
            .unwrap();
            let mut actual = [0; 4];
            fixture
                .memory
                .read_slice(&mut actual, GuestAddress(OUTPUT + offset))
                .unwrap();
            assert_eq!(actual, instruction);
        }
    }
}

#[test]
fn test_transfer_errors_and_partial_write() {
    let fixture = Fixture::new(16, 42);
    let start = fixture.va + fixture.page_size - 4;
    let input = [0x5a; 8];
    let result = access_memory(
        start,
        input.len(),
        |va| fixture.translate(va),
        |gpa, range| {
            fixture
                .memory
                .write_slice(&input[range], GuestAddress(gpa))?;

            Ok(())
        },
    );
    assert!(matches!(result, Err(GdbTargetError::GvaTranslateError)));
    let mut actual = [0; 4];
    fixture
        .memory
        .read_slice(&mut actual, GuestAddress(OUTPUT + fixture.page_size - 4))
        .unwrap();
    assert_eq!(actual, [0x5a; 4]);

    // A failed access must not poison a subsequent valid translation.
    assert_eq!(fixture.translate(fixture.va).unwrap(), OUTPUT);
    fixture.set_descriptor(fixture.leaf, 0x90_0003);
    let result = access_memory(
        fixture.va,
        1,
        |va| fixture.translate(va),
        |gpa, range| {
            fixture
                .memory
                .write_slice(&input[range], GuestAddress(gpa))?;

            Ok(())
        },
    );
    assert!(matches!(result, Err(GdbTargetError::GuestMemoryError(_))));
}

#[test]
fn test_transfer_overflow_and_final_byte() {
    let result = access_memory(
        u64::MAX,
        2,
        |_| panic!("unexpected translation"),
        |_, _| panic!("unexpected memory access"),
    );
    assert!(matches!(result, Err(GdbTargetError::GvaTranslateError)));
    let mut accessed = false;
    access_memory(u64::MAX, 1, Ok, |gpa, range| {
        assert_eq!(gpa, u64::MAX);
        assert_eq!(range, 0..1);
        accessed = true;

        Ok(())
    })
    .unwrap();
    assert!(accessed);
    access_memory(
        u64::MAX,
        0,
        |_| panic!("unexpected translation"),
        |_, _| panic!("unexpected memory access"),
    )
    .unwrap();
}
