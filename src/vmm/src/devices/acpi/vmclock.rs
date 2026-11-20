// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::mem::offset_of;
use std::sync::atomic::{Ordering, fence};

use acpi_tables::{Aml, aml};
use serde::{Deserialize, Serialize};
use vm_allocator::AllocPolicy;
use vm_memory::{Address, ByteValued, Bytes, GuestAddress, GuestMemoryError};
use vm_superio::Trigger;
use vmm_sys_util::eventfd::EventFd;

use crate::devices::acpi::generated::vmclock_abi::{
    VMCLOCK_COUNTER_INVALID, VMCLOCK_FLAG_NOTIFICATION_PRESENT,
    VMCLOCK_FLAG_VM_GEN_COUNTER_PRESENT, VMCLOCK_MAGIC, VMCLOCK_STATUS_UNKNOWN, vmclock_abi,
};
use crate::devices::legacy::EventFdTrigger;
use crate::logger::debug;
use crate::snapshot::Persist;
use crate::vstate::memory::{GuestMemoryExtension, GuestMemoryMmap};
use crate::vstate::resources::ResourceAllocator;

// SAFETY: `vmclock_abi` is a POD
unsafe impl ByteValued for vmclock_abi {}

// Linux exposes `/dev/vmclock0` only when this region covers a guest page.
// Reserve and align to the largest supported Arm guest page, regardless of
// the host page size. The same region also supports 4 KiB and 16 KiB guests.
#[cfg(target_arch = "aarch64")]
pub const VMCLOCK_SIZE: u32 = 0x1_0000;
#[cfg(target_arch = "x86_64")]
pub const VMCLOCK_SIZE: u32 = 0x1000;

// Write a value in `vmclock_abi` both in the Firecracker-managed state
// and inside guest memory address that corresponds to it.
macro_rules! write_vmclock_field {
    ($vmclock:expr, $mem:expr, $field:ident, $value:expr) => {
        $vmclock.inner.$field = $value;
        $mem.write_obj(
            $vmclock.inner.$field,
            $vmclock
                .guest_address
                .unchecked_add(offset_of!(vmclock_abi, $field) as u64),
        )?;
    };
}

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum VmClockError {
    /// Could not create EventFd: {0}
    CreateEventFd(std::io::Error),
    /// Could not allocate GSI: {0}
    AllocateGsi(vm_allocator::Error),
    /// Could not allocate guest memory: {0}
    AllocateMemory(vm_allocator::Error),
    /// Could not write VMClock data to guest memory: {0}
    WriteGuestMemory(#[from] GuestMemoryError),
    /// Could not notify guest: {0}
    NotifyGuest(std::io::Error),
}

/// VMclock device
///
/// This device emulates the VMclock device which allows passing information to the guest related
/// to the relation of the host CPU to real-time clock as well as information about disruptive
/// events, such as live-migration.
#[derive(Debug)]
pub struct VmClock {
    /// Guest address in which we will write the VMclock struct
    pub guest_address: GuestAddress,
    /// Interrupt line for notifying the device about changes
    pub interrupt_evt: EventFdTrigger,
    /// GSI number allocated for the device.
    pub gsi: u32,
    /// The [`VmClock`] state we are exposing to the guest
    inner: vmclock_abi,
}

impl VmClock {
    /// Create a new [`VmClock`] device for a newly booted VM
    pub fn new(resource_allocator: &mut ResourceAllocator) -> Result<VmClock, VmClockError> {
        let addr = resource_allocator
            .system_memory
            .allocate(
                VMCLOCK_SIZE as u64,
                VMCLOCK_SIZE as u64,
                AllocPolicy::LastMatch,
            )
            .map_err(VmClockError::AllocateMemory)?
            .start();

        let gsi = resource_allocator
            .allocate_gsi_legacy(1)
            .map_err(VmClockError::AllocateGsi)?[0];

        let interrupt_evt = EventFdTrigger::new(
            EventFd::new(libc::EFD_NONBLOCK).map_err(VmClockError::CreateEventFd)?,
        );

        let inner = vmclock_abi {
            magic: VMCLOCK_MAGIC,
            size: VMCLOCK_SIZE,
            version: 1,
            clock_status: VMCLOCK_STATUS_UNKNOWN,
            counter_id: VMCLOCK_COUNTER_INVALID,
            flags: VMCLOCK_FLAG_VM_GEN_COUNTER_PRESENT | VMCLOCK_FLAG_NOTIFICATION_PRESENT,
            ..Default::default()
        };

        Ok(VmClock {
            guest_address: GuestAddress(addr),
            interrupt_evt,
            gsi,
            inner,
        })
    }

    /// Size in bytes of the guest memory region of this device.
    ///
    /// This is the size stored in the device state, so a device restored from an older
    /// snapshot keeps its original (smaller) region.
    pub fn region_size(&self) -> u64 {
        u64::from(self.inner.size)
    }

    /// Activate [`VmClock`] device
    pub fn activate(&self, mem: &GuestMemoryMmap) -> Result<(), VmClockError> {
        mem.check_range_plugged(self.guest_address, self.inner.as_slice().len())?;
        mem.write_slice(self.inner.as_slice(), self.guest_address)?;
        Ok(())
    }

    /// Bump the VM generation counter and notify guest after snapshot restore
    pub fn do_post_restore(&mut self, mem: &GuestMemoryMmap) -> Result<(), VmClockError> {
        write_vmclock_field!(self, mem, seq_count, self.inner.seq_count | 1);

        // This fence ensures guest sees all previous writes. It is matched to a
        // read barrier in the guest.
        fence(Ordering::Release);

        write_vmclock_field!(
            self,
            mem,
            disruption_marker,
            self.inner.disruption_marker.wrapping_add(1)
        );

        write_vmclock_field!(
            self,
            mem,
            vm_generation_counter,
            self.inner.vm_generation_counter.wrapping_add(1)
        );

        // This fence ensures guest sees the `disruption_marker` and `vm_generation_counter`
        // updates. It is matched to a read barrier in the guest.
        fence(Ordering::Release);

        write_vmclock_field!(self, mem, seq_count, self.inner.seq_count.wrapping_add(1));
        self.interrupt_evt
            .trigger()
            .map_err(VmClockError::NotifyGuest)?;
        debug!("vmclock: notifying guest about VMClock updates");
        Ok(())
    }
}

/// (De)serialize-able state of the [`VmClock`]
///
/// We could avoid this and reuse [`VmClock`] itself if `GuestAddress` was `Serialize`/`Deserialize`
#[derive(Default, Debug, Clone, Serialize, Deserialize)]
pub struct VmClockState {
    /// Guest address in which we write the [`VmClock`] info
    pub guest_address: u64,
    /// GSI used for notifying the guest about device changes
    pub gsi: u32,
    /// Data we expose to the guest
    pub inner: vmclock_abi,
}

impl<'a> Persist<'a> for VmClock {
    type State = VmClockState;
    type ConstructorArgs = ();
    type Error = VmClockError;

    fn save(&self) -> Self::State {
        VmClockState {
            guest_address: self.guest_address.0,
            gsi: self.gsi,
            inner: self.inner,
        }
    }

    fn restore(_: Self::ConstructorArgs, state: &Self::State) -> Result<Self, Self::Error> {
        let interrupt_evt = EventFdTrigger::new(
            EventFd::new(libc::EFD_NONBLOCK).map_err(VmClockError::CreateEventFd)?,
        );
        Ok(VmClock {
            guest_address: GuestAddress(state.guest_address),
            interrupt_evt,
            gsi: state.gsi,
            inner: state.inner,
        })
    }
}

impl Aml for VmClock {
    fn append_aml_bytes(&self, v: &mut Vec<u8>) -> Result<(), aml::AmlError> {
        let last_offset = self
            .region_size()
            .checked_sub(1)
            .ok_or(aml::AmlError::AddressRange)?;
        let end = self
            .guest_address
            .0
            .checked_add(last_offset)
            .ok_or(aml::AmlError::AddressRange)?;

        aml::Device::new(
            "_SB_.VCLK".try_into()?,
            vec![
                &aml::Name::new("_HID".try_into()?, &"AMZNC10C")?,
                &aml::Name::new("_CID".try_into()?, &"VMCLOCK")?,
                &aml::Name::new("_DDN".try_into()?, &"VMCLOCK")?,
                &aml::Method::new(
                    "_STA".try_into()?,
                    0,
                    false,
                    vec![&aml::Return::new(&0x0fu8)],
                ),
                &aml::Name::new(
                    "_CRS".try_into()?,
                    &aml::ResourceTemplate::new(vec![&aml::AddressSpace::new_memory(
                        aml::AddressSpaceCacheable::Cacheable,
                        false,
                        self.guest_address.0,
                        end,
                    )?]),
                )?,
            ],
        )
        .append_aml_bytes(v)
    }
}

#[cfg(test)]
mod tests {
    use acpi_tables::Aml;
    use vm_allocator::AllocPolicy;
    use vm_memory::{Bytes, GuestAddress};

    use crate::arch;
    use crate::devices::acpi::generated::vmclock_abi::vmclock_abi;
    use crate::devices::acpi::vmclock::{VMCLOCK_SIZE, VmClock};
    use crate::snapshot::Persist;
    use crate::test_utils::{single_region_mem, single_region_mem_at};
    use crate::utils::u64_to_usize;
    use crate::vstate::resources::ResourceAllocator;

    // We are allocating memory from the end of the system memory portion
    const VMCLOCK_TEST_GUEST_ADDR: GuestAddress =
        GuestAddress(arch::SYSTEM_MEM_START + arch::SYSTEM_MEM_SIZE - VMCLOCK_SIZE as u64);

    fn default_vmclock() -> VmClock {
        let mut resource_allocator = ResourceAllocator::new();
        VmClock::new(&mut resource_allocator).unwrap()
    }

    /// Check that neighbouring allocations cannot share the VMClock region.
    #[test]
    fn test_region_allocation() {
        let mut allocator = ResourceAllocator::new();
        let neighbour = allocator
            .system_memory
            .allocate(16, 16, AllocPolicy::LastMatch)
            .unwrap();
        let vmclock = VmClock::new(&mut allocator).unwrap();
        let size = u64::from(vmclock.inner.size);

        assert_eq!(vmclock.inner.size, VMCLOCK_SIZE);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(size, 65536);
        #[cfg(target_arch = "x86_64")]
        assert_eq!(size, 4096);
        assert_eq!(vmclock.guest_address.0 % size, 0);
        assert!(vmclock.guest_address.0 >= arch::SYSTEM_MEM_START);
        assert!(vmclock.guest_address.0 + size <= neighbour.start());
        allocator
            .system_memory
            .allocate(
                1,
                1,
                AllocPolicy::ExactMatch(vmclock.guest_address.0 + size - 1),
            )
            .unwrap_err();
    }

    /// Keep the original address and ABI size when restoring a 4 KiB device.
    #[test]
    fn test_restore_legacy_region() {
        let mut state = default_vmclock().save();
        state.inner.size = 0x1000;
        state.guest_address = arch::SYSTEM_MEM_START + arch::SYSTEM_MEM_SIZE - 0x2000;
        let mem = single_region_mem_at(state.guest_address, 0x1000);
        let mut vmclock = VmClock::restore((), &state).unwrap();

        vmclock.activate(&mem).unwrap();
        vmclock.do_post_restore(&mem).unwrap();

        let guest_data: vmclock_abi = mem.read_obj(vmclock.guest_address).unwrap();
        assert_eq!(guest_data.size, state.inner.size);
        assert_eq!(vmclock.save().guest_address, state.guest_address);
        assert_eq!(guest_data.vm_generation_counter, 1);
        assert_eq!(guest_data.disruption_marker, 1);
    }

    /// Match the ACPI memory descriptor to the saved region, including legacy sizes.
    #[test]
    fn test_region_aml() {
        for size in [0x1000, VMCLOCK_SIZE] {
            let mut state = default_vmclock().save();
            state.inner.size = size;
            let vmclock = VmClock::restore((), &state).unwrap();
            let mut bytes = Vec::new();
            vmclock.append_aml_bytes(&mut bytes).unwrap();

            // QWord memory descriptors start with tag 0x8a and length 43.
            let offset = bytes.windows(3).position(|b| b == [0x8a, 43, 0]).unwrap();
            let descriptor = &bytes[offset..offset + 46];
            let start = u64::from_le_bytes(descriptor[14..22].try_into().unwrap());
            let end = u64::from_le_bytes(descriptor[22..30].try_into().unwrap());
            let length = u64::from_le_bytes(descriptor[38..46].try_into().unwrap());

            assert_eq!(start, state.guest_address);
            assert_eq!(end, start + u64::from(size) - 1);
            assert_eq!(length, u64::from(size));
        }
    }

    /// Reject empty or overflowing regions instead of emitting invalid ACPI resources.
    #[test]
    fn test_invalid_region_aml() {
        for (address, size) in [(0, 0), (u64::MAX, 2)] {
            let mut state = default_vmclock().save();
            state.guest_address = address;
            state.inner.size = size;
            let vmclock = VmClock::restore((), &state).unwrap();

            assert!(matches!(
                vmclock.append_aml_bytes(&mut Vec::new()),
                Err(acpi_tables::aml::AmlError::AddressRange)
            ));
        }
    }

    #[test]
    fn test_new_device() {
        let vmclock = default_vmclock();
        let mem = single_region_mem(
            u64_to_usize(arch::SYSTEM_MEM_START) + u64_to_usize(arch::SYSTEM_MEM_SIZE),
        );

        let guest_data: vmclock_abi = mem.read_obj(VMCLOCK_TEST_GUEST_ADDR).unwrap();
        assert_ne!(guest_data, vmclock.inner);

        vmclock.activate(&mem).unwrap();

        let guest_data: vmclock_abi = mem.read_obj(VMCLOCK_TEST_GUEST_ADDR).unwrap();
        assert_eq!(guest_data, vmclock.inner);
    }

    #[test]
    fn test_device_save_restore() {
        let vmclock = default_vmclock();
        // We're using memory inside the system memory portion of the guest RAM. So we need a
        // memory region that includes it.
        let mem = single_region_mem(
            u64_to_usize(arch::SYSTEM_MEM_START) + u64_to_usize(arch::SYSTEM_MEM_SIZE),
        );

        vmclock.activate(&mem).unwrap();

        let state = vmclock.save();
        let mut vmclock_new = VmClock::restore((), &state).unwrap();
        vmclock_new.do_post_restore(&mem).unwrap();

        let guest_data_new: vmclock_abi = mem.read_obj(VMCLOCK_TEST_GUEST_ADDR).unwrap();
        assert_ne!(guest_data_new, vmclock.inner);
        assert_eq!(guest_data_new, vmclock_new.inner);
        assert_eq!(
            vmclock.inner.disruption_marker + 1,
            vmclock_new.inner.disruption_marker
        );
        assert_eq!(
            vmclock.inner.vm_generation_counter + 1,
            vmclock_new.inner.vm_generation_counter
        );
    }
}
