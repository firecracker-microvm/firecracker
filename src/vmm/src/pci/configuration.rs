// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use byteorder::{ByteOrder, LittleEndian};
use serde::{Deserialize, Serialize};
use zerocopy::IntoBytes;

use crate::logger::warn;
use crate::pci::{PciCapabilityId, PciClassCode};

/// Errors from restoring PCI configuration state.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum PciConfigurationError {
    /// Invalid registers length: {0}
    InvalidRegistersLength(usize),
    /// Invalid writable_bits length: {0}
    InvalidWritableBitsLength(usize),
    /// Invalid bars length: {0}
    InvalidBarsLength(usize),
    /// Invalid cap_pci_cfg length: {0}
    InvalidCapPciCfgLength(usize),
    /// Invalid bar_idx: {0}
    InvalidBarIdx(u8),
}

// The number of 32bit registers in the config space, 4096 bytes.
const NUM_CONFIGURATION_REGISTERS: usize = 1024;

const STATUS_REG: usize = 1;
const STATUS_REG_CAPABILITIES_USED_MASK: u32 = 0x0010_0000;
/// ROM bar register index
pub const ROM_BAR_REG: u16 = 12;
const ROM_BAR_ADDR_MASK: u32 = 0xffff_f800;
const MSI_CAPABILITY_REGISTER_MASK: u32 = 0x0071_0000;
const MSIX_CAPABILITY_REGISTER_MASK: u32 = 0xc000_0000;
const CAPABILITY_LIST_HEAD_OFFSET: u8 = 0x34;
const FIRST_CAPABILITY_OFFSET: u8 = 0x40;
const CAPABILITY_MAX_OFFSET: u16 = 192;

/// PCI configuration register index of the Command/Status DWORD.
pub const COMMAND_REG: u16 = 1;
/// Command register "I/O Space Enable" bit
pub const COMMAND_IO_SPACE_ENABLE: u32 = 1 << 0;
/// Command register "Memory Space Enable" bit
pub const COMMAND_MEMORY_SPACE_ENABLE: u32 = 1 << 1;
/// Command register "Bus Master Enable" bit
pub const COMMAND_BUS_MASTER_ENABLE: u32 = 1 << 2;
/// Command register "Interrupt Disable" bit
pub const COMMAND_INTX_DISABLE: u32 = 1 << 10;
/// First register in the BARs region
pub const BAR0_REG_IDX: u16 = 4;
/// Number of BAR registers
pub const NUM_BAR_REGS: u8 = 6;

/// Type representing information about single BAR register
///  31                                                 4  3    2  1  0
/// +---------------------------------------------------+----+---+----+
/// |                                                   |    |    |   |
/// |          Base Address (28 bits)                   |Pref|Type| 0 |
/// |                                                   |    |    |   |
/// +---------------------------------------------------+----+---+----+
///  \___________________________________________________/ \__/ \_/ \_/
///               Base Address                            Pre- Type Memory
///               (16-byte aligned minimum)               fetch     Space
///                                                       able      Indicator
///
///   Bit  0   : Memory Space Indicator (hardwired to 0)
///   Bits 2:1 : Type  - 00 = 32-bit address space
///                      10 = 64-bit address space
///                      (01, 11 = reserved)
///   Bit  3   : Prefetchable - 0 = non-prefetchable
///                             1 = prefetchable
///   Bits 31:4: Base Address (read/write, writable bits depend on size)
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub struct Bar {
    /// Encoded address value of the register (lower bits might carry information)
    pub encoded_addr: u32,
    /// Encoded size value of the register (according to PCI rules of size encoding).
    pub encoded_size: u32,
}

impl Bar {
    /// Is this BAR used
    pub fn used(&self) -> bool {
        !(self.encoded_addr == 0 && self.encoded_size == 0)
    }

    /// Is this a 64bit BAR
    /// Must be called only on lower register of the BAR
    pub fn is_64bit(&self) -> bool {
        (self.encoded_addr & 0b100) == 0b100
    }

    /// Is this a Prefetchable BAR
    /// Must be called only on lower register of the BAR
    pub fn is_prefetchable(&self) -> bool {
        (self.encoded_addr & 0b1000) == 0b1000
    }
}

/// Specifies if the BAR is prefetchable
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum BarPrefetchable {
    /// No
    No = 0,
    /// Yes
    Yes = 1,
}

impl From<bool> for BarPrefetchable {
    fn from(value: bool) -> Self {
        if value {
            BarPrefetchable::Yes
        } else {
            BarPrefetchable::No
        }
    }
}

/// Type to handle basic interactions with BARs region
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
pub struct Bars {
    /// BARs
    pub bars: [Bar; NUM_BAR_REGS as usize],
}
impl Bars {
    /// Set a BAR slot as a single 32bit bar
    pub fn set_bar_32(&mut self, bar_idx: u8, addr: u32, size: u32, prefetchable: BarPrefetchable) {
        assert_ne!(size, 0);
        assert!(size.is_power_of_two());
        assert!(addr & 0b1111 == 0);
        addr.checked_add(size - 1).unwrap();
        assert!(bar_idx < NUM_BAR_REGS);

        // Unused BARs will have address and size of 0
        assert_eq!(self.bars[bar_idx as usize].encoded_addr, 0);
        assert_eq!(self.bars[bar_idx as usize].encoded_size, 0);

        let size = encode_32_bits_bar_size(size);
        let prefetchable = (prefetchable as u32) << 3;
        self.bars[bar_idx as usize].encoded_addr = addr | prefetchable;
        self.bars[bar_idx as usize].encoded_size = size;
    }

    /// Set 2 consecutive BAR slots as a single 64bit bar
    pub fn set_bar_64(&mut self, bar_idx: u8, addr: u64, size: u64, prefetchable: BarPrefetchable) {
        assert_ne!(size, 0);
        assert!(size.is_power_of_two());
        assert!(addr & 0b1111 == 0);
        addr.checked_add(size - 1).unwrap();
        assert!(bar_idx < NUM_BAR_REGS - 1);

        // Unused BARs will have address and size of 0
        assert_eq!(self.bars[bar_idx as usize].encoded_addr, 0);
        assert_eq!(self.bars[bar_idx as usize].encoded_size, 0);
        assert_eq!(self.bars[bar_idx as usize + 1].encoded_addr, 0);
        assert_eq!(self.bars[bar_idx as usize + 1].encoded_size, 0);

        let (size_hi, size_lo) = encode_64_bits_bar_size(size);
        let addr_lo = (addr & 0xfffffff0) as u32;
        let addr_hi = (addr >> 32) as u32;
        let prefetchable = (prefetchable as u32) << 3;
        let is_64_bit = 0b100;

        self.bars[bar_idx as usize].encoded_addr = addr_lo | prefetchable | is_64_bit;
        self.bars[bar_idx as usize].encoded_size = size_lo;
        self.bars[(bar_idx + 1) as usize].encoded_addr = addr_hi;
        self.bars[(bar_idx + 1) as usize].encoded_size = size_hi;
    }

    /// Get the address of the 32bit or 64bit BAR
    pub fn get_bar_addr(&self, bar_idx: u8) -> u64 {
        assert!(self.bar_idx_valid(bar_idx));
        let bar = &self.bars[bar_idx as usize];
        if bar.is_64bit() {
            self.get_bar_addr_64(bar_idx)
        } else {
            self.get_bar_addr_32(bar_idx)
        }
    }

    /// Get the size of the 32bit or 64bit BAR
    pub fn get_bar_size(&self, bar_idx: u8) -> u64 {
        assert!(self.bar_idx_valid(bar_idx));
        let bar = &self.bars[bar_idx as usize];
        if bar.is_64bit() {
            self.get_bar_size_64(bar_idx)
        } else {
            self.get_bar_size_32(bar_idx)
        }
    }

    /// Check if the bar_idx points to the valid BAR
    pub fn bar_idx_valid(&self, bar_idx: u8) -> bool {
        if NUM_BAR_REGS <= bar_idx {
            return false;
        }

        // Start from BAR 0 and count up the used BARs. This way `i` always will point to the index
        // of the beginning of the BAR (the 32bit BAR or the first part of 64bit BAR) If after this
        // counting `i` is bigger than `bar_idx`, then `bar_idx` points to the upper part of the
        // 64bit BAR and this is illegal.
        let mut i: u8 = 0;
        while i < bar_idx {
            if self.bars[i as usize].is_64bit() {
                i += 2;
            } else {
                i += 1;
            }
        }
        i == bar_idx
    }

    /// Get the address of the 32bit bar
    pub fn get_bar_addr_32(&self, bar_idx: u8) -> u64 {
        assert!(self.bar_idx_valid(bar_idx));
        let bar = &self.bars[bar_idx as usize];
        assert!(!bar.is_64bit());
        u64::from(bar.encoded_addr & !0b1111)
    }

    /// Get the address of the 64bit bar
    pub fn get_bar_addr_64(&self, bar_idx: u8) -> u64 {
        assert!(bar_idx < NUM_BAR_REGS - 1);
        assert!(self.bar_idx_valid(bar_idx));
        let bar_lo = &self.bars[bar_idx as usize];
        assert!(bar_lo.is_64bit());
        let addr_hi = self.bars[(bar_idx + 1) as usize].encoded_addr;
        let addr_lo = bar_lo.encoded_addr & !0b1111;
        (addr_hi as u64) << 32 | (addr_lo as u64)
    }

    /// Get the size of the 32bit bar
    pub fn get_bar_size_32(&self, bar_idx: u8) -> u64 {
        assert!(self.bar_idx_valid(bar_idx));
        let bar = &self.bars[bar_idx as usize];
        assert!(!bar.is_64bit());
        u64::from(decode_32_bits_bar_size(bar.encoded_size))
    }

    /// Get the size of the 64bit bar
    pub fn get_bar_size_64(&self, bar_idx: u8) -> u64 {
        assert!(bar_idx < NUM_BAR_REGS - 1);
        assert!(self.bar_idx_valid(bar_idx));
        let bar_lo = &self.bars[bar_idx as usize];
        assert!(bar_lo.is_64bit());
        let size_hi = self.bars[(bar_idx + 1) as usize].encoded_size;
        let size_lo = self.bars[bar_idx as usize].encoded_size;
        decode_64_bits_bar_size(size_hi, size_lo)
    }

    /// Writes into a given BAR register at the given offset
    pub fn write(&mut self, bar_idx: u8, offset: u8, data: &[u8]) {
        // There are only 6 registers each 4 bytes long
        assert!(bar_idx < NUM_BAR_REGS);
        assert!(offset as usize + data.len() <= 4);

        let bar = &mut self.bars[bar_idx as usize];

        // Note that the actual BAR relocation takes effect when the guest
        // enables memory-space decoding in the command register. This is
        // because updating a 64-bit BAR requires more than one write.
        // See maybe_relocate_bar().
        let mut reg = bar.encoded_addr.to_le_bytes();
        reg[offset as usize..][..data.len()].copy_from_slice(data);
        let value = u32::from_le_bytes(reg);
        // The address needs to be aligned to the BAR size. The low bits of the
        // BAR corresponding to the size/alignment are non-writable. For
        // example, if the BAR size is 1MiB, the last 20 bits are non-writable.
        // Bar::encoded_size is the writable bits mask: !(size - 1)
        let writable = bar.encoded_size;
        bar.encoded_addr = (value & writable) | (bar.encoded_addr & !writable);
    }

    /// Reads from a given BAR register at the given offset
    pub fn read(&self, bar_idx: u8, offset: u8, data: &mut [u8]) {
        // There are only 6 registers each 4 bytes long
        assert!(bar_idx < NUM_BAR_REGS);
        assert!(offset as usize + data.len() <= 4);
        let bar = &self.bars[bar_idx as usize];
        let bytes = bar.encoded_addr.as_bytes();
        data.copy_from_slice(&bytes[offset as usize..][..data.len()]);
    }
}

/// A PCI capability list. Devices can optionally specify capabilities in their configuration space.
pub trait PciCapability {
    /// Bytes of the PCI capability
    fn bytes(&self) -> &[u8];
    /// Id of the PCI capability
    fn id(&self) -> PciCapabilityId;
}

/// Encode 32bit BAR size
/// It assumes that bar_size is not 0
pub fn encode_32_bits_bar_size(bar_size: u32) -> u32 {
    assert_ne!(bar_size, 0);
    !(bar_size - 1)
}

/// Decode 32bit BAR size
pub fn decode_32_bits_bar_size(encoded_size: u32) -> u32 {
    (!encoded_size).wrapping_add(1)
}

/// Encode 64bit BAR size
/// It assumes that bar_size is not 0
pub fn encode_64_bits_bar_size(bar_size: u64) -> (u32, u32) {
    assert_ne!(bar_size, 0);
    let result = !(bar_size - 1);
    let result_hi = (result >> 32) as u32;
    let result_lo = (result & 0xffff_ffff) as u32;
    (result_hi, result_lo)
}

/// Decode 64bit BAR size
pub fn decode_64_bits_bar_size(encoded_size_hi: u32, encoded_size_lo: u32) -> u64 {
    let result = (u64::from(encoded_size_hi) << 32) | (u64::from(encoded_size_lo));
    (!result).wrapping_add(1)
}

/// PCI configuration space state for (de)serialization
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PciConfigurationState {
    registers: Vec<u32>,
    writable_bits: Vec<u32>,
    last_capability: Option<(u8, u8)>,
}

#[derive(Debug)]
/// Contains the configuration space of a PCI node.
///
/// See the [specification](https://en.wikipedia.org/wiki/PCI_configuration_space).
/// The configuration space is accessed with DWORD reads and writes from the guest.
pub struct PciConfiguration {
    registers: [u32; NUM_CONFIGURATION_REGISTERS],
    writable_bits: [u32; NUM_CONFIGURATION_REGISTERS], // writable bits for each register.
    // Contains the byte offset and size of the last capability.
    last_capability: Option<(u8, u8)>,
}

impl PciConfiguration {
    #[allow(clippy::too_many_arguments)]
    /// Create a new type 0 PCI configuration
    pub fn new_type0(
        vendor_id: u16,
        device_id: u16,
        revision_id: u8,
        class_code: PciClassCode,
        subclass: u8,
        subsystem_vendor_id: u16,
        subsystem_id: u16,
    ) -> Self {
        let mut registers = [0u32; NUM_CONFIGURATION_REGISTERS];
        let mut writable_bits = [0u32; NUM_CONFIGURATION_REGISTERS];
        registers[0] = (u32::from(device_id) << 16) | u32::from(vendor_id);
        // TODO(dverkamp): Status should be write-1-to-clear
        writable_bits[1] = 0x0000_ffff; // Status (r/o), command (r/w)
        registers[2] = (u32::from(class_code as u8) << 24)
            | (u32::from(subclass) << 16)
            | u32::from(revision_id);
        writable_bits[3] = 0x0000_00ff; // Cacheline size (r/w)
        registers[3] = 0x0000_0000; // Header type 0 (device)
        writable_bits[15] = 0x0000_00ff; // IRQ line (r/w)
        registers[11] = (u32::from(subsystem_id) << 16) | u32::from(subsystem_vendor_id);

        PciConfiguration {
            registers,
            writable_bits,
            last_capability: None,
        }
    }

    /// Create a new type 1 (PCI-to-PCI bridge) configuration header.
    pub fn new_type1(
        vendor_id: u16,
        device_id: u16,
        revision_id: u8,
        class_code: PciClassCode,
        subclass: u8,
    ) -> Self {
        let mut registers = [0u32; NUM_CONFIGURATION_REGISTERS];
        let mut writable_bits = [0u32; NUM_CONFIGURATION_REGISTERS];

        registers[0] = (u32::from(device_id) << 16) | u32::from(vendor_id);
        writable_bits[1] = 0x0000_ffff; // Status (r/o), command (r/w)
        registers[2] = (u32::from(class_code as u8) << 24)
            | (u32::from(subclass) << 16)
            | u32::from(revision_id);
        // Header Type 1 (bridge) in byte 2 of register 3; cacheline size
        // (byte 0) and latency timer (byte 1) are read/write.
        registers[3] = 0x0001_0000;
        writable_bits[3] = 0x0000_ffff;

        // Secondary Latency Timer | Subordinate Bus | Secondary Bus | Primary Bus.
        writable_bits[6] = 0xffff_ffff;

        // The three forwarding windows (Memory, Prefetchable Memory, I/O) are
        // all programmed with their base above their limit, which is how a
        // bridge encodes "this window forwards nothing". The guest will
        // program these.

        // Secondary Status 0x0000 (r/o) | I/O Limit 0x00 | I/O Base 0xf0
        registers[7] = 0x0000_00f0;
        writable_bits[7] = 0x0000_f0f0;
        // Memory Limit 0x0000 | Memory Base 0xfff0
        registers[8] = 0x0000_fff0;
        writable_bits[8] = 0xfff0_fff0;
        // Prefetchable Memory Limit 0x0001 | Prefetchable Memory Base 0xfff1.
        // The capability nibbles are hardwired to 1 to advertise a 64-bit
        // capable window.
        registers[9] = 0x0001_fff1;
        writable_bits[9] = 0xfff0_fff0;
        // Prefetchable Base Upper 32 bits
        writable_bits[10] = 0xffff_ffff;
        // Prefetchable Limit Upper 32 bits
        writable_bits[11] = 0xffff_ffff;
        // I/O Base/Limit Upper 16 bits
        writable_bits[12] = 0x0000_0000;
        // Bridge Control (bytes 2-3) and Interrupt Line (byte 0)
        // are read/write; Interrupt Pin (byte 1) is read-only.
        writable_bits[15] = 0xffff_00ff;

        PciConfiguration {
            registers,
            writable_bits,
            last_capability: None,
        }
    }

    /// Create a type 0 PCI configuration from snapshot state
    pub fn from_state(state: PciConfigurationState) -> Result<Self, PciConfigurationError> {
        let reg_len = state.registers.len();
        let registers = state
            .registers
            .try_into()
            .map_err(|_| PciConfigurationError::InvalidRegistersLength(reg_len))?;

        let wb_len = state.writable_bits.len();
        let writable_bits = state
            .writable_bits
            .try_into()
            .map_err(|_| PciConfigurationError::InvalidWritableBitsLength(wb_len))?;

        Ok(PciConfiguration {
            registers,
            writable_bits,
            last_capability: state.last_capability,
        })
    }

    /// Create PCI configuration space state
    pub fn state(&self) -> PciConfigurationState {
        PciConfigurationState {
            registers: self.registers.to_vec(),
            writable_bits: self.writable_bits.to_vec(),
            last_capability: self.last_capability,
        }
    }

    /// Reads a 32bit register from `reg_idx` in the register map.
    pub fn read_reg(&self, reg_idx: u16) -> u32 {
        *(self.registers.get(reg_idx as usize).unwrap_or(&0xffff_ffff))
    }

    #[cfg(target_arch = "aarch64")]
    pub(crate) fn set_nested_dma_routing(&mut self, pcie_cap_offset: u16) {
        const ACS_REDIRECT_AND_FORWARD: u32 = (1 << 2) | (1 << 4);
        const DEVICE_CAPABILITIES_2: u16 = 0x24;
        const END_TO_END_TLP_PREFIX: u32 = 1 << 21;
        self.registers[0x100 / 4] = 0x0001_000d;
        self.registers[0x104 / 4] = ACS_REDIRECT_AND_FORWARD | (ACS_REDIRECT_AND_FORWARD << 16);
        let device_capabilities_2 = usize::from((pcie_cap_offset + DEVICE_CAPABILITIES_2) / 4);
        self.registers[device_capabilities_2] |= END_TO_END_TLP_PREFIX;
    }

    /// Writes a 32bit register to `reg_idx` in the register map.
    pub fn write_reg(&mut self, reg_idx: u16, value: u32) {
        let mut mask = self.writable_bits[reg_idx as usize];

        if reg_idx == ROM_BAR_REG {
            // Handle very specific case where the BAR is being written with
            // all 1's on bits 31-11 to retrieve the BAR size during next BAR
            // reading.
            if value & ROM_BAR_ADDR_MASK == ROM_BAR_ADDR_MASK {
                mask = 0;
            }
        }

        if let Some(r) = self.registers.get_mut(reg_idx as usize) {
            *r = (*r & !self.writable_bits[reg_idx as usize]) | (value & mask);
        } else {
            warn!("bad PCI register write {}", reg_idx);
        }
    }

    /// Writes a 16bit word to `offset`. `offset` must be 16bit aligned.
    pub fn write_word(&mut self, offset: u16, value: u16) {
        let shift = match offset % 4 {
            0 => 0,
            2 => 16,
            _ => {
                warn!("bad PCI config write offset {}", offset);
                return;
            }
        };
        let reg_idx = (offset / 4) as usize;

        if let Some(r) = self.registers.get_mut(reg_idx) {
            let writable_mask = self.writable_bits[reg_idx];
            let mask = (0xffffu32 << shift) & writable_mask;
            let shifted_value = (u32::from(value) << shift) & writable_mask;
            *r = *r & !mask | shifted_value;
        } else {
            warn!("bad PCI config write offset {}", offset);
        }
    }

    /// Writes a byte to `offset`.
    pub fn write_byte(&mut self, offset: u16, value: u8) {
        self.write_byte_internal(offset, value, true);
    }

    /// Writes a byte to `offset`, optionally enforcing read-only bits.
    fn write_byte_internal(&mut self, offset: u16, value: u8, apply_writable_mask: bool) {
        let shift = (offset as usize % 4) * 8;
        let reg_idx = offset as usize / 4;

        if let Some(r) = self.registers.get_mut(reg_idx) {
            let writable_mask = if apply_writable_mask {
                self.writable_bits[reg_idx]
            } else {
                0xffff_ffff
            };
            let mask = (0xffu32 << shift) & writable_mask;
            let shifted_value = (u32::from(value) << shift) & writable_mask;
            *r = *r & !mask | shifted_value;
        } else {
            warn!("bad PCI config write offset {}", offset);
        }
    }

    /// Adds the capability `cap_data` to the list of capabilities.
    ///
    /// `cap_data` should not include the two-byte PCI capability header (type, next).
    /// Correct values will be generated automatically based on `cap_data.id()` and
    /// `cap_data.len()`.
    pub fn add_capability(&mut self, cap_data: &dyn PciCapability) -> u8 {
        let total_len = cap_data.bytes().len() + 2;
        assert!(total_len < usize::from(u8::MAX));
        // We assert that the len fit in u8
        #[allow(clippy::cast_possible_truncation)]
        let total_len = total_len as u8;

        let (cap_offset, tail_offset) = match self.last_capability {
            Some((offset, len)) => (Self::next_dword(offset, len), offset + 1),
            None => (FIRST_CAPABILITY_OFFSET, CAPABILITY_LIST_HEAD_OFFSET),
        };

        // We know that the capabilities we are using have a valid size (doesn't overflow) and that
        // we add capabilities that fit in the available space. If any of these requirements don't
        // hold, this is due to a Firecracker bug.
        let end_offset = u16::from(cap_offset) + u16::from(total_len);
        assert!(end_offset <= CAPABILITY_MAX_OFFSET);
        self.registers[STATUS_REG] |= STATUS_REG_CAPABILITIES_USED_MASK;
        self.write_byte_internal(u16::from(tail_offset), cap_offset, false);
        self.write_byte_internal(u16::from(cap_offset), cap_data.id() as u8, false);
        self.write_byte_internal(u16::from(cap_offset) + 1, 0, false); // Next pointer.
        for (i, byte) in cap_data.bytes().iter().enumerate() {
            // We asserted that the number of bytes fit into u8 and so in u16
            #[allow(clippy::cast_possible_truncation)]
            let i = i as u16;
            self.write_byte_internal(u16::from(cap_offset) + i + 2, *byte, false);
        }
        self.last_capability = Some((cap_offset, total_len));

        match cap_data.id() {
            PciCapabilityId::MessageSignalledInterrupts => {
                self.writable_bits[(cap_offset / 4) as usize] = MSI_CAPABILITY_REGISTER_MASK;
            }
            PciCapabilityId::MsiX => {
                self.writable_bits[(cap_offset / 4) as usize] = MSIX_CAPABILITY_REGISTER_MASK;
            }
            _ => {}
        }

        cap_offset
    }

    // Find the next aligned offset after the one given.
    fn next_dword(offset: u8, len: u8) -> u8 {
        let next = offset + len;
        (next + 3) & !3
    }

    /// Write a PCI configuration register
    pub fn write_config_register(&mut self, reg_idx: u16, offset: u8, data: &[u8]) {
        if reg_idx as usize >= NUM_CONFIGURATION_REGISTERS {
            return;
        }

        if offset as usize + data.len() > 4 {
            return;
        }

        match data.len() {
            1 => self.write_byte(reg_idx * 4 + offset as u16, data[0]),
            2 => self.write_word(
                reg_idx * 4 + offset as u16,
                u16::from(data[0]) | (u16::from(data[1]) << 8),
            ),
            4 => self.write_reg(reg_idx, LittleEndian::read_u32(data)),
            _ => (),
        }
    }
}

#[cfg(test)]
// There ase some constants that still use bigger types than needed, but we
// only cast them to smaller types in unit tests.
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use vm_memory::ByteValued;

    use super::*;
    use crate::pci::PciMultimediaSubclass;
    use crate::pci::msix::MsixCap;

    #[repr(C, packed)]
    #[derive(Clone, Copy, Default)]
    #[allow(dead_code)]
    struct TestCap {
        len: u8,
        foo: u8,
    }

    // SAFETY: All members are simple numbers and any value is valid.
    unsafe impl ByteValued for TestCap {}

    impl PciCapability for TestCap {
        fn bytes(&self) -> &[u8] {
            self.as_slice()
        }

        fn id(&self) -> PciCapabilityId {
            PciCapabilityId::VendorSpecific
        }
    }

    struct BadCap {
        data: Vec<u8>,
    }

    impl BadCap {
        fn new(len: u8) -> Self {
            Self {
                data: (0..len).collect(),
            }
        }
    }

    impl PciCapability for BadCap {
        fn bytes(&self) -> &[u8] {
            &self.data
        }

        fn id(&self) -> PciCapabilityId {
            PciCapabilityId::VendorSpecific
        }
    }

    #[test]
    #[should_panic]
    fn test_too_big_capability() {
        let mut cfg = default_pci_config();
        cfg.add_capability(&BadCap::new(127));
    }

    #[test]
    #[should_panic]
    fn test_capability_space_overflow() {
        let mut cfg = default_pci_config();
        cfg.add_capability(&BadCap::new(62));
        cfg.add_capability(&BadCap::new(62));
        cfg.add_capability(&BadCap::new(0));
    }

    #[test]
    fn test_add_capability() {
        let mut cfg = default_pci_config();

        // Reset capabilities
        cfg.last_capability = None;

        // Add two capabilities with different contents.
        let cap1 = TestCap { len: 4, foo: 0xAA };
        let cap1_offset = cfg.add_capability(&cap1);
        assert_eq!(cap1_offset % 4, 0);

        let cap2 = TestCap {
            len: 0x04,
            foo: 0x55,
        };
        let cap2_offset = cfg.add_capability(&cap2);
        assert_eq!(cap2_offset % 4, 0);

        // The capability list head should be pointing to cap1.
        let cap_ptr = cfg.read_reg(u16::from(CAPABILITY_LIST_HEAD_OFFSET) / 4) & 0xFF;
        assert_eq!(cap1_offset as u32, cap_ptr);

        // Verify the contents of the capabilities.
        let cap1_data = cfg.read_reg(u16::from(cap1_offset) / 4);
        assert_eq!(cap1_data & 0xFF, 0x09); // capability ID
        assert_eq!((cap1_data >> 8) & 0xFF, u32::from(cap2_offset)); // next capability pointer
        assert_eq!((cap1_data >> 16) & 0xFF, 0x04); // cap1.len
        assert_eq!((cap1_data >> 24) & 0xFF, 0xAA); // cap1.foo

        let cap2_data = cfg.read_reg(u16::from(cap2_offset) / 4);
        assert_eq!(cap2_data & 0xFF, 0x09); // capability ID
        assert_eq!((cap2_data >> 8) & 0xFF, 0x00); // next capability pointer
        assert_eq!((cap2_data >> 16) & 0xFF, 0x04); // cap2.len
        assert_eq!((cap2_data >> 24) & 0xFF, 0x55); // cap2.foo
    }

    #[test]
    fn test_msix_capability() {
        let mut cfg = default_pci_config();

        // Information about the MSI-X capability layout: https://wiki.osdev.org/PCI#Enabling_MSI-X
        let msix_cap = MsixCap::new(
            3,      // Using BAR3 for message control table
            1024,   // 1024 MSI-X vectors
            0x4000, // Offset of message control table inside the BAR
            4,      // BAR4 used for pending control bit
            0x420,  // Offset of pending bit array (PBA) inside BAR
        );
        cfg.add_capability(&msix_cap);

        let cap_reg = u16::from(FIRST_CAPABILITY_OFFSET) / 4;
        let reg = cfg.read_reg(cap_reg);
        // Capability ID is MSI-X
        assert_eq!(
            PciCapabilityId::from((reg & 0xff) as u8),
            PciCapabilityId::MsiX
        );
        // We only have one capability, so `next` should be 0
        assert_eq!(((reg >> 8) & 0xff) as u8, 0);
        let msg_ctl = (reg >> 16) as u16;

        // MSI-X is enabled
        assert_eq!(msg_ctl & 0x8000, 0x8000);
        // Vectors are not masked
        assert_eq!(msg_ctl & 0x4000, 0x0);
        // Reserved bits are 0
        assert_eq!(msg_ctl & 0x3800, 0x0);
        // We've got 1024 vectors (Table size is N-1 encoded)
        assert_eq!((msg_ctl & 0x7ff) + 1, 1024);

        let reg = cfg.read_reg(cap_reg + 1);
        // We are using BAR3
        assert_eq!(reg & 0x7, 3);
        // Message Control Table is located in offset 0x4000 inside the BAR
        // We don't need to shift. Offset needs to be 8-byte aligned - so BIR
        // is stored in its last 3 bits (which we need to mask out).
        assert_eq!(reg & 0xffff_fff8, 0x4000);

        let reg = cfg.read_reg(cap_reg + 2);
        // PBA is 0x420 bytes inside BAR4
        assert_eq!(reg & 0x7, 4);
        assert_eq!(reg & 0xffff_fff8, 0x420);

        // Check read/write mask
        // Capability Id of MSI-X is 0x11
        cfg.write_config_register(cap_reg, 0, &[0x0]);
        assert_eq!(
            PciCapabilityId::from((cfg.read_reg(cap_reg) & 0xff) as u8),
            PciCapabilityId::MsiX
        );
        // Cannot override next capability pointer
        cfg.write_config_register(cap_reg, 1, &[0x42]);
        assert_eq!((cfg.read_reg(cap_reg) >> 8) & 0xff, 0);

        // We are writing this:
        //
        // meaning: | MSI enabled | Vectors Masked | Reserved | Table size |
        // bit:     |     15      |       14       |  13 - 11 |   0 - 10   |
        // R/W:     |     R/W     |       R/W      |     R    |     R      |
        let msg_ctl = (cfg.read_reg(cap_reg) >> 16) as u16;
        // Try to flip all bits
        cfg.write_config_register(cap_reg, 2, &u16::to_le_bytes(!msg_ctl));
        let msg_ctl = (cfg.read_reg(cap_reg) >> 16) as u16;
        // MSI enabled and Vectors masked should be flipped (MSI disabled and vectors masked)
        assert_eq!(msg_ctl & 0xc000, 0x4000);
        // Reserved bits should still be 0
        assert_eq!(msg_ctl & 0x3800, 0);
        // Table size should not have changed
        assert_eq!((msg_ctl & 0x07ff) + 1, 1024);

        // Table offset is read only
        let table_offset = cfg.read_reg(cap_reg + 1);
        // Try to flip all bits
        cfg.write_config_register(cap_reg + 1, 0, &u32::to_le_bytes(!table_offset));
        // None should be flipped
        assert_eq!(cfg.read_reg(cap_reg + 1), table_offset);

        // PBA offset also
        let pba_offset = cfg.read_reg(cap_reg + 2);
        // Try to flip all bits
        cfg.write_config_register(cap_reg + 2, 0, &u32::to_le_bytes(!pba_offset));
        // None should be flipped
        assert_eq!(cfg.read_reg(cap_reg + 2), pba_offset);
    }

    fn default_pci_config() -> PciConfiguration {
        PciConfiguration::new_type0(
            0x1234,
            0x5678,
            0x1,
            PciClassCode::MultimediaController,
            PciMultimediaSubclass::AudioController as u8,
            0xABCD,
            0x2468,
        )
    }

    #[test]
    fn class_code() {
        let cfg = default_pci_config();
        let class_reg = cfg.read_reg(2);
        let class_code = (class_reg >> 24) & 0xFF;
        let subclass = (class_reg >> 16) & 0xFF;
        let prog_if = (class_reg >> 8) & 0xFF;
        assert_eq!(class_code, 0x04);
        assert_eq!(subclass, 0x01);
        assert_eq!(prog_if, 0x0);
    }

    #[test]
    fn test_access_invalid_reg() {
        let mut pci_config = default_pci_config();

        // Can't read past the end of the configuration space
        assert_eq!(
            pci_config.read_reg(NUM_CONFIGURATION_REGISTERS as u16),
            0xffff_ffff
        );

        // Read out all of configuration space
        let config_space: Vec<u32> = (0..NUM_CONFIGURATION_REGISTERS as u16)
            .map(|reg_idx| pci_config.read_reg(reg_idx))
            .collect();

        // Various invalid write accesses

        // Past the end of config space
        pci_config.write_config_register(NUM_CONFIGURATION_REGISTERS as u16, 0, &[0x42]);
        pci_config.write_config_register(NUM_CONFIGURATION_REGISTERS as u16, 0, &[0x42, 0x42]);
        pci_config.write_config_register(
            NUM_CONFIGURATION_REGISTERS as u16,
            0,
            &[0x42, 0x42, 0x42, 0x42],
        );

        // Past register boundaries
        pci_config.write_config_register(
            NUM_CONFIGURATION_REGISTERS as u16,
            1,
            &[0x42, 0x42, 0x42, 0x42],
        );
        pci_config.write_config_register(
            NUM_CONFIGURATION_REGISTERS as u16,
            2,
            &[0x42, 0x42, 0x42],
        );
        pci_config.write_config_register(NUM_CONFIGURATION_REGISTERS as u16, 3, &[0x42, 0x42]);
        pci_config.write_config_register(NUM_CONFIGURATION_REGISTERS as u16, 4, &[0x42]);
        pci_config.write_config_register(NUM_CONFIGURATION_REGISTERS as u16, 5, &[]);

        for (reg_idx, reg) in config_space.iter().enumerate() {
            assert_eq!(*reg, pci_config.read_reg(reg_idx as u16));
        }
    }

    #[test]
    fn test_rom_bar() {
        let mut pci_config = default_pci_config();

        // ROM BAR address should always be 0 and writes to it shouldn't do anything
        assert_eq!(pci_config.read_reg(ROM_BAR_REG), 0);
        pci_config.write_reg(ROM_BAR_REG, 0x42);
        assert_eq!(pci_config.read_reg(ROM_BAR_REG), 0);

        // Reading the size of the BAR should always return 0 as well
        pci_config.write_reg(ROM_BAR_REG, 0xffff_ffff);
        assert_eq!(pci_config.read_reg(ROM_BAR_REG), 0);
    }

    #[test]
    #[should_panic]
    fn test_encode_zero_sized_bar() {
        encode_64_bits_bar_size(0);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_32_size_no_power_of_two() {
        let mut bars = Bars::default();
        bars.set_bar_32(0, 0x1000, 0x1001, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_32_bad_bar_index() {
        let mut bars = Bars::default();
        bars.set_bar_32(NUM_BAR_REGS, 0x1000, 0x1000, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_32_bar_size_overflows() {
        let mut bars = Bars::default();
        bars.set_bar_32(0, u32::MAX - 0xf, 0x20, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_64_size_no_power_of_two() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1001, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_64_invalid_bar_index() {
        let mut bars = Bars::default();
        bars.set_bar_64(NUM_BAR_REGS, 0x1000, 0x1000, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_64_bad_bar_index() {
        let mut bars = Bars::default();
        bars.set_bar_64(NUM_BAR_REGS - 1, 0x1000, 0x1000, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_64_bar_size_overflows() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, u64::MAX - 0xf, 0x20, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_64_lower_bar_free_upper_used() {
        let mut bars = Bars::default();
        bars.set_bar_64(1, 0x1000, 0x1000, BarPrefetchable::No);
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_64_lower_bar_used() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
    }

    #[test]
    #[should_panic]
    fn test_bars_set_bar_64_upper_bar_used() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.set_bar_64(1, 0x1000, 0x1000, BarPrefetchable::No);
    }

    #[test]
    fn test_bars_get_bar_addr_32() {
        let mut bars = Bars::default();
        bars.set_bar_32(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.set_bar_32(1, 0x2000, 0x2000, BarPrefetchable::No);
        assert_eq!(bars.get_bar_addr_32(0), 0x1000);
        assert_eq!(bars.get_bar_addr_32(1), 0x2000);
    }

    #[test]
    #[should_panic]
    fn test_bars_get_bar_addr_32_on_64bit_bar() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.get_bar_addr_32(0);
    }

    #[test]
    #[should_panic]
    fn test_bars_get_bar_addr_32_on_top_half_of_64bit_bar() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.get_bar_addr_32(1);
    }

    #[test]
    fn test_bars_get_bar_addr_64() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        assert_eq!(bars.get_bar_addr_64(0), 0x1000);
    }

    #[test]
    #[should_panic]
    fn test_bars_get_bar_addr_64_on_32bit_bar() {
        let mut bars = Bars::default();
        bars.set_bar_32(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.get_bar_addr_64(0);
    }

    #[test]
    #[should_panic]
    fn test_bars_get_bar_addr_64_on_top_half_of_64bit_bar() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.get_bar_addr_64(1);
    }

    #[test]
    fn test_bars_get_bar_size_32() {
        let mut bars = Bars::default();
        bars.set_bar_32(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.set_bar_32(1, 0x2000, 0x2000, BarPrefetchable::No);
        assert_eq!(bars.get_bar_size_32(0), 0x1000);
        assert_eq!(bars.get_bar_size_32(1), 0x2000);
    }

    #[test]
    #[should_panic]
    fn test_bars_get_bar_size_32_on_64bit_bar() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.get_bar_size_32(0);
    }

    #[test]
    #[should_panic]
    fn test_bars_get_bar_size_32_on_top_half_of_64bit_bar() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.get_bar_size_32(1);
    }

    #[test]
    fn test_bars_get_bar_size_64() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        assert_eq!(bars.get_bar_size_64(0), 0x1000);
    }

    #[test]
    #[should_panic]
    fn test_bars_get_bar_size_64_on_32bit_bar() {
        let mut bars = Bars::default();
        bars.set_bar_32(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.get_bar_size_64(0);
    }

    #[test]
    #[should_panic]
    fn test_bars_get_bar_size_64_on_top_half_of_64bit_bar() {
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1000, 0x1000, BarPrefetchable::No);
        bars.get_bar_size_64(1);
    }

    #[test]
    fn test_bars_add_pci_bar() {
        let mut bars = Bars::default();
        // Explicitly use 0x4_0000_0000 address for 64bit bar so the top half of the BAR contains a
        // value with the bit 2 set. This bit would qualify the top half as a 64bit BAR by itself
        // if any code would use `is_64bit` call on it directly, but this must never happen.
        bars.set_bar_64(0, 0x4_0000_0000, 0x1000, BarPrefetchable::No);
        assert!(bars.bars[0].used());
        assert!(bars.bars[0].is_64bit());
        assert!(bars.bars[1].used());
        assert!(bars.bar_idx_valid(0));
        assert!(!bars.bar_idx_valid(1));
        assert_eq!(bars.get_bar_addr(0), 0x4_0000_0000);
        assert_eq!(bars.get_bar_addr_64(0), 0x4_0000_0000);
        assert_eq!(bars.get_bar_size(0), 0x1000);
        assert_eq!(bars.get_bar_size_64(0), 0x1000);
        let mut v: u32 = 0;
        bars.read(0, 0, v.as_mut_bytes());
        assert_eq!(v & 0xffff_fff0, 0x0);
        bars.read(1, 0, v.as_mut_bytes());
        assert_eq!(v, 4);

        bars.set_bar_32(2, 0x2_0000, 0x2000, BarPrefetchable::Yes);
        assert!(bars.bars[2].used());
        assert!(!bars.bars[2].is_64bit());
        assert!(bars.bar_idx_valid(2));
        assert_eq!(bars.get_bar_addr(2), 0x2_0000);
        assert_eq!(bars.get_bar_addr_32(2), 0x2_0000);
        assert_eq!(bars.get_bar_size(2), 0x2000);
        assert_eq!(bars.get_bar_size_32(2), 0x2000);
    }

    #[test]
    fn test_bars_relocate_64bit() {
        // A 64-bit prefetchable BAR the guest can reprogram.
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1_0000_0000, 0x1000, BarPrefetchable::Yes);
        // Low register carries the type/prefetchable flags in its low nibble:
        // bit 3 (prefetchable) + bits 2:1 = 0b10 (64-bit) => 0b1100 = 0xc.
        assert_eq!(bars.bars[0].encoded_addr & 0xf, 0b1100);

        // The guest reassigns the BAR to 0x2_0000_0000 by writing the low then
        // the high half of the address register.
        bars.write(0, 0, &0x0000_0000u32.to_le_bytes());
        bars.write(1, 0, &0x0000_0002u32.to_le_bytes());
        assert_eq!(bars.get_bar_addr_64(0), 0x2_0000_0000);
        // Size is unchanged and the read-only flag bits are preserved.
        assert_eq!(bars.get_bar_size_64(0), 0x1000);
        assert_eq!(bars.bars[0].encoded_addr & 0xf, 0b1100);

        // The low address bits inside the size mask are read-only: a write that
        // sets them is masked off (0x1234 & !(0x1000-1) == 0x1000).
        bars.write(0, 0, &0x0000_1234u32.to_le_bytes());
        assert_eq!(bars.get_bar_addr_64(0), 0x2_0000_1000);
    }

    #[test]
    fn test_bars_relocate_partial_write() {
        // Reprogramming the address one byte at a time must accumulate, and the
        // read-only flag bits in the low register must be preserved.
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1_0000_0000, 0x1000, BarPrefetchable::No);

        // Write the high half (upper 32 bits of the address) byte-by-byte to 0x4000.
        bars.write(1, 0, &[0x00]);
        bars.write(1, 1, &[0x40]);
        bars.write(1, 2, &[0x00]);
        bars.write(1, 3, &[0x00]);
        // Write the low half so the aligned base becomes 0x0020_0000.
        bars.write(0, 0, &0x0020_0000u32.to_le_bytes());

        assert_eq!(bars.get_bar_addr_64(0), 0x4000_0020_0000);
        // The 64-bit type flag (bit 2) survives the low-register writes.
        assert!(bars.bars[0].is_64bit());
    }

    #[test]
    fn test_bars_sizing_probe() {
        // Writing all 1s leaves the encoded size in the register.
        let mut bars = Bars::default();
        bars.set_bar_64(0, 0x1_0000_0000, 0x1000, BarPrefetchable::No);

        bars.write(0, 0, &0xffff_ffffu32.to_le_bytes());
        let mut v: u32 = 0;
        bars.read(0, 0, v.as_mut_bytes());
        // Encoded size of a 4 KiB BAR, with the read-only 64-bit type flag
        // (bit 2) preserved.
        assert_eq!(v, 0xffff_f000 | 0b100);
        // The register keeps reporting the size until the guest writes an
        // address back, so a second read gives the same value.
        bars.read(0, 0, v.as_mut_bytes());
        assert_eq!(v, 0xffff_f000 | 0b100);

        // The guest restores the address it saved before the probe.
        bars.write(0, 0, &0x0000_0000u32.to_le_bytes());
        assert_eq!(bars.get_bar_addr_64(0), 0x1_0000_0000);
        assert_eq!(bars.get_bar_size_64(0), 0x1000);
        assert!(bars.bars[0].is_64bit());
    }
}
