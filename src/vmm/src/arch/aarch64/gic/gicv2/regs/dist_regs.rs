// Copyright 2021 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::ops::Range;

use kvm_bindings::{KVM_DEV_ARM_VGIC_CPUID_MASK, KVM_DEV_ARM_VGIC_GRP_DIST_REGS};
use kvm_ioctls::DeviceFd;

use crate::arch::aarch64::gic::GicError;
use crate::arch::aarch64::gic::regs::{GicRegState, MmioReg, SimpleReg, VgicRegEngine};
use crate::arch::{GSI_LEGACY_NUM, SPI_START};

// Distributor registers as detailed at page 75 from
// https://developer.arm.com/documentation/ihi0048/latest/.
// Address offsets are relative to the Distributor base address defined
// by the system memory map.
const GICD_CTLR: DistReg = DistReg::simple(0x0, 4);
const GICD_IGROUPR: DistReg = DistReg::shared_irq(0x0080, 1);
const GICD_ISENABLER: DistReg = DistReg::shared_irq(0x0100, 1);
const GICD_ICENABLER: DistReg = DistReg::shared_irq(0x0180, 1);
const GICD_ISPENDR: DistReg = DistReg::shared_irq(0x0200, 1);
const GICD_ICPENDR: DistReg = DistReg::shared_irq(0x0280, 1);
const GICD_ISACTIVER: DistReg = DistReg::shared_irq(0x0300, 1);
const GICD_ICACTIVER: DistReg = DistReg::shared_irq(0x0380, 1);
const GICD_IPRIORITYR: DistReg = DistReg::shared_irq(0x0400, 8);
const GICD_ICFGR: DistReg = DistReg::shared_irq(0x0C00, 2);

// List with relevant distributor registers that we will be restoring.
// Order is taken from qemu.
// Criteria for the present list of registers: only R/W registers, implementation specific registers
// are not saved.
static VGIC_DIST_REGS: &[DistReg] = &[
    GICD_CTLR,
    GICD_ICENABLER,
    GICD_ISENABLER,
    GICD_IGROUPR,
    GICD_ICFGR,
    GICD_ICPENDR,
    GICD_ISPENDR,
    GICD_ICACTIVER,
    GICD_ISACTIVER,
    GICD_IPRIORITYR,
];

/// Some registers have variable lengths since they dedicate a specific number of bits to
/// each interrupt. So, their length depends on the number of interrupts.
/// (i.e the ones that are represented as GICD_REG<n>) in the documentation mentioned above.
pub struct SharedIrqReg {
    /// The offset from the component address. The register is memory mapped here.
    offset: u64,
    /// Number of bits per interrupt.
    bits_per_irq: u8,
}

impl MmioReg for SharedIrqReg {
    fn range(&self) -> Range<u64> {
        // The first part of a shared-irq register, for SGIs and PPIs (IRQs 0-31), is banked per
        // vCPU and saved separately. The rest, for SPIs (IRQs 32 and up), is shared by all vCPUs.
        let start = self.offset + u64::from(SPI_START) * u64::from(self.bits_per_irq) / 8;

        let size_in_bits = u64::from(self.bits_per_irq) * u64::from(GSI_LEGACY_NUM);
        let mut size_in_bytes = size_in_bits / 8;
        if size_in_bits % 8 > 0 {
            size_in_bytes += 1;
        }

        start..start + size_in_bytes
    }
}

enum DistReg {
    Simple(SimpleReg),
    Masked(SimpleReg, u32),
    SharedIrq(SharedIrqReg),
}

impl DistReg {
    const fn simple(offset: u64, size: u16) -> DistReg {
        DistReg::Simple(SimpleReg::new(offset, size))
    }

    const fn masked(offset: u64, size: u16, mask: u32) -> DistReg {
        DistReg::Masked(SimpleReg::new(offset, size), mask)
    }

    const fn shared_irq(offset: u64, bits_per_irq: u8) -> DistReg {
        DistReg::SharedIrq(SharedIrqReg {
            offset,
            bits_per_irq,
        })
    }

    fn mask(&self) -> u32 {
        match self {
            DistReg::Masked(_, mask) => *mask,
            DistReg::Simple(_) | DistReg::SharedIrq(_) => u32::MAX,
        }
    }
}

impl MmioReg for DistReg {
    fn range(&self) -> Range<u64> {
        match self {
            DistReg::Simple(reg) | DistReg::Masked(reg, _) => reg.range(),
            DistReg::SharedIrq(reg) => reg.range(),
        }
    }
}

struct DistRegEngine {}

impl VgicRegEngine for DistRegEngine {
    type Reg = DistReg;
    type RegChunk = u32;

    fn group() -> u32 {
        KVM_DEV_ARM_VGIC_GRP_DIST_REGS
    }

    fn mpidr_mask() -> u64 {
        KVM_DEV_ARM_VGIC_CPUID_MASK
    }
}

const PPI_MASK: u32 = 0xFFFF_0000;

// The banked SGI/PPI part of the registers that hold per-interrupt state.
static VGIC_BANKED_DIST_REGS: &[DistReg] = &[
    DistReg::simple(0x0100, 4),           // GICD_ISENABLER0
    DistReg::masked(0x0200, 4, PPI_MASK), // GICD_ISPENDR0 (PPIs only)
    DistReg::simple(0x0300, 4),           // GICD_ISACTIVER0
    DistReg::simple(0x0400, 32),          // GICD_IPRIORITYR0-7
    DistReg::simple(0x0F20, 16),          // GICD_SPENDSGIR0-3
];

pub(crate) fn get_banked_dist_regs(
    fd: &DeviceFd,
    mpidr: u64,
) -> Result<Vec<GicRegState<u32>>, GicError> {
    let mut state =
        DistRegEngine::get_regs_data(fd, Box::new(VGIC_BANKED_DIST_REGS.iter()), mpidr)?;
    for (reg, reg_state) in VGIC_BANKED_DIST_REGS.iter().zip(&mut state) {
        reg_state.chunks.iter_mut().for_each(|c| *c &= reg.mask());
    }
    Ok(state)
}

pub(crate) fn set_banked_dist_regs(
    fd: &DeviceFd,
    mpidr: u64,
    state: &[GicRegState<u32>],
) -> Result<(), GicError> {
    for (reg, reg_state) in VGIC_BANKED_DIST_REGS.iter().zip(state) {
        let masked = GicRegState {
            chunks: reg_state.chunks.iter().map(|c| c & reg.mask()).collect(),
        };
        DistRegEngine::set_reg_data(fd, reg, &masked, mpidr)?;
    }
    Ok(())
}

pub(crate) fn get_dist_regs(fd: &DeviceFd) -> Result<Vec<GicRegState<u32>>, GicError> {
    DistRegEngine::get_regs_data(fd, Box::new(VGIC_DIST_REGS.iter()), 0)
}

pub(crate) fn set_dist_regs(fd: &DeviceFd, state: &[GicRegState<u32>]) -> Result<(), GicError> {
    DistRegEngine::set_regs_data(fd, Box::new(VGIC_DIST_REGS.iter()), state, 0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]

    use std::os::unix::io::AsRawFd;

    use kvm_ioctls::Kvm;

    use super::*;
    use crate::arch::aarch64::gic::{GICVersion, GicError, create_gic};

    #[test]
    fn test_access_dist_regs() {
        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        let _ = vm.create_vcpu(0).unwrap();
        let gic_fd = match create_gic(&vm, 1, Some(GICVersion::GICV2)) {
            Ok(gic_fd) => gic_fd,
            Err(GicError::CreateGIC(_)) => return,
            _ => panic!("Failed to open setup GICv2"),
        };

        let res = get_dist_regs(gic_fd.device_fd());
        let state = res.unwrap();
        assert_eq!(state.len(), 7);
        // Check GICD_CTLR size.
        assert_eq!(state[0].chunks.len(), 1);

        let res = set_dist_regs(gic_fd.device_fd(), &state);
        res.unwrap();

        unsafe { libc::close(gic_fd.device_fd().as_raw_fd()) };

        let res = get_dist_regs(gic_fd.device_fd());
        assert_eq!(
            format!("{:?}", res.unwrap_err()),
            "DeviceAttribute(Error(9), false, 1)"
        );

        // dropping gic_fd would double close the gic fd, so leak it
        std::mem::forget(gic_fd);
    }
}
