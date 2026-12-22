// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

mod dist_regs;
mod icc_regs;

use kvm_ioctls::DeviceFd;

use crate::arch::aarch64::gic::GicError;
use crate::arch::aarch64::gic::regs::{GicState, GicVcpuState};

/// Save the state of the GIC device.
pub fn save_state(fd: &DeviceFd, mpidrs: &[u64]) -> Result<GicState, GicError> {
    let mut vcpu_states = Vec::with_capacity(mpidrs.len());
    for mpidr in mpidrs {
        vcpu_states.push(GicVcpuState {
            icc: icc_regs::get_icc_regs(fd, *mpidr)?,
            rdist: dist_regs::get_banked_dist_regs(fd, *mpidr)?,
        })
    }

    Ok(GicState {
        dist: dist_regs::get_dist_regs(fd)?,
        gic_vcpu_states: vcpu_states,
        ..Default::default()
    })
}

/// Restore the state of the GIC device.
pub fn restore_state(fd: &DeviceFd, mpidrs: &[u64], state: &GicState) -> Result<(), GicError> {
    dist_regs::set_dist_regs(fd, &state.dist)?;

    if mpidrs.len() != state.gic_vcpu_states.len() {
        return Err(GicError::InconsistentVcpuCount);
    }
    for (mpidr, vcpu_state) in mpidrs.iter().zip(&state.gic_vcpu_states) {
        dist_regs::set_banked_dist_regs(fd, *mpidr, &vcpu_state.rdist)?;
        icc_regs::set_icc_regs(fd, *mpidr, &vcpu_state.icc)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]

    use kvm_ioctls::Kvm;

    use super::*;
    use crate::arch::aarch64::gic::{GICVersion, create_gic};

    #[test]
    fn test_vm_save_restore_state() {
        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        let gic_fd = match create_gic(&vm, 1, Some(GICVersion::GICV2)) {
            Ok(gic_fd) => gic_fd,
            Err(GicError::CreateGIC(_)) => return,
            _ => panic!("Failed to open setup GICv2"),
        };

        let mpidr = vec![0];
        let res = save_state(gic_fd.device_fd(), &mpidr);
        // We will receive an error if trying to call before creating vcpu.
        assert_eq!(
            format!("{:?}", res.unwrap_err()),
            "DeviceAttribute(Error(22), false, 2)"
        );

        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        let _vcpu = vm.create_vcpu(0).unwrap();
        let gic = create_gic(&vm, 1, Some(GICVersion::GICV2)).expect("Cannot create gic");
        let gic_fd = gic.device_fd();

        let vm_state = save_state(gic_fd, &mpidr).unwrap();
        let val: u32 = 0;
        let gicd_statusr_off = 0x0010u64;
        let mut gic_dist_attr = kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
            attr: gicd_statusr_off,
            addr: &val as *const u32 as u64,
            flags: 0,
        };
        unsafe {
            gic_fd.get_device_attr(&mut gic_dist_attr).unwrap();
        }

        // The second value from the list of distributor registers is the value of the GICD_STATUSR
        // register. We assert that the one saved in the bitmap is the same with the one we
        // obtain with KVM_GET_DEVICE_ATTR.
        let gicd_statusr = &vm_state.dist[1];

        assert_eq!(gicd_statusr.chunks[0], val);
        assert_eq!(vm_state.dist.len(), 7);
        restore_state(gic_fd, &mpidr, &vm_state).unwrap();
    }

    #[test]
    fn test_save_restore_banked_dist_regs() {
        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        let _ = vm.create_vcpu(0).unwrap();
        let gic = match create_gic(&vm, 1, Some(GICVersion::GICV2)) {
            Ok(gic) => gic,
            Err(GicError::CreateGIC(_)) => return,
            _ => panic!("Failed to open setup GICv2"),
        };
        let fd = gic.device_fd();

        let gicd_isenabler0 = 0x100;
        let gicd_icenabler0 = 0x180;
        let timer_ppi = 1u32 << 27;
        let mut val = timer_ppi;
        let attr = |offset, val: &mut u32| kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
            attr: offset,
            addr: val as *mut u32 as u64,
            flags: 0,
        };
        fd.set_device_attr(&attr(gicd_isenabler0, &mut val))
            .unwrap();
        let vm_state = save_state(fd, &[0]).unwrap();
        fd.set_device_attr(&attr(gicd_icenabler0, &mut val))
            .unwrap();
        restore_state(fd, &[0], &vm_state).unwrap();

        val = 0;
        unsafe {
            fd.get_device_attr(&mut attr(gicd_isenabler0, &mut val))
                .unwrap()
        };
        assert_eq!(val & timer_ppi, timer_ppi);
    }

    #[test]
    fn test_save_restore_sgi_pending() {
        let kvm = Kvm::new().unwrap();
        let vm = kvm.create_vm().unwrap();
        let _ = vm.create_vcpu(0).unwrap();
        let _ = vm.create_vcpu(1).unwrap();
        let gic = match create_gic(&vm, 2, Some(GICVersion::GICV2)) {
            Ok(gic) => gic,
            Err(GicError::CreateGIC(_)) => return,
            _ => panic!("Failed to open setup GICv2"),
        };
        let fd = gic.device_fd();

        let vcpu1 = 1u64 << 32;
        let timer_ppi = 1u32 << 27;
        let sgi15_from_vcpu0 = 1u32 << 24;
        let attr = |attr, val: &mut u32| kvm_bindings::kvm_device_attr {
            group: kvm_bindings::KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
            attr,
            addr: val as *mut u32 as u64,
            flags: 0,
        };
        let write = |offset, mut val: u32| fd.set_device_attr(&attr(offset, &mut val)).unwrap();
        let read = |offset| {
            let mut val = 0u32;
            unsafe { fd.get_device_attr(&mut attr(offset, &mut val)).unwrap() };
            val
        };

        write(vcpu1 | 0x0200, timer_ppi);
        write(vcpu1 | 0x0F20, 1);
        write(vcpu1 | 0x0F2C, sgi15_from_vcpu0);

        let mut vm_state = save_state(fd, &[0, vcpu1]).unwrap();
        assert_eq!(vm_state.gic_vcpu_states[1].rdist[1].chunks[0], timer_ppi);

        write(vcpu1 | 0x0280, timer_ppi);
        write(vcpu1 | 0x0F10, 0xFF);
        write(vcpu1 | 0x0F1C, 0xFF << 24);
        vm_state.gic_vcpu_states[1].rdist[1].chunks[0] |= 0xFFFF;

        restore_state(fd, &[0, vcpu1], &vm_state).unwrap();

        assert_eq!(read(vcpu1 | 0x0200) & timer_ppi, timer_ppi);
        assert_eq!(read(vcpu1 | 0x0F20), 1);
        assert_eq!(read(vcpu1 | 0x0F2C), sgi15_from_vcpu0);
        assert_eq!(read(0x0F20), 0);
        assert_eq!(read(0x0F2C), 0);
    }
}
