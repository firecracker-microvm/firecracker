// Copyright © 2026 Cloud Hypervisor Contributors
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};

use crate::logger::{debug, warn};
use crate::vstate::bus::BusDevice;
use crate::vstate::memory::GuestMemoryMmap;
use thiserror::Error as ThisError;
use vm_memory::{Bytes, GuestAddress, GuestMemoryError};
use vmm_sys_util::eventfd::EventFd;

use super::nested_iommu::{Error as IommuError, HwInfo, Invalidation, PhysicalIommu, TableEntry};

// All constants below are based on the reference specification that
// can be found at https://developer.arm.com/documentation/ihi0070/latest/
pub const SMMU_V3_MMIO_SIZE: u64 = 0x2_0000;

const CMDQ_ENTRY_SIZE: u64 = 16;

// Page 0 registers
const IDR0: u64 = 0x0000;
const IDR1: u64 = 0x0004;
const IDR2: u64 = 0x0008;
const IDR3: u64 = 0x000c;
const IDR4: u64 = 0x0010;
const IDR5: u64 = 0x0014;
const IIDR: u64 = 0x0018;
const AIDR: u64 = 0x001c;
const CR0: u64 = 0x0020;
const CR0ACK: u64 = 0x0024;
const CR1: u64 = 0x0028;
const CR2: u64 = 0x002c;
const STATUSR: u64 = 0x0040;
const GBPA: u64 = 0x0044;
const IRQ_CTRL: u64 = 0x0050;
const IRQ_CTRLACK: u64 = 0x0054;
const GERROR: u64 = 0x0060;
const GERRORN: u64 = 0x0064;
const GERROR_IRQ_CFG0: u64 = 0x0068;
const GERROR_IRQ_CFG0_HI: u64 = 0x006c;
const GERROR_IRQ_CFG1: u64 = 0x0070;
const GERROR_IRQ_CFG2: u64 = 0x0074;
const STRTAB_BASE: u64 = 0x0080;
const STRTAB_BASE_HI: u64 = 0x0084;
const STRTAB_BASE_CFG: u64 = 0x0088;
const CMDQ_BASE: u64 = 0x0090;
const CMDQ_BASE_HI: u64 = 0x0094;
const CMDQ_PROD: u64 = 0x0098;
const CMDQ_CONS: u64 = 0x009c;
const EVENTQ_BASE: u64 = 0x00a0;
const EVENTQ_BASE_HI: u64 = 0x00a4;
const EVENTQ_IRQ_CFG0: u64 = 0x00b0;
const EVENTQ_IRQ_CFG0_HI: u64 = 0x00b4;
const EVENTQ_IRQ_CFG1: u64 = 0x00b8;
const EVENTQ_IRQ_CFG2: u64 = 0x00bc;

// Page 1 registers
const PAGE1_BASE: u64 = 0x1_0000;
const EVENTQ_PROD: u64 = PAGE1_BASE + 0x00a8;
const EVENTQ_CONS: u64 = PAGE1_BASE + 0x00ac;

// IDR0 fields
const IDR0_S1P: u32 = 1 << 1;
const IDR0_TTF_AARCH64: u32 = 0b10 << 2;
pub const IDR0_COHACC: u32 = 1 << 4;
const IDR0_ASID16: u32 = 1 << 12;
const IDR0_CD2L: u32 = 1 << 19;
const IDR0_ATS: u32 = 1 << 10;
const IDR0_TTENDIAN_LE: u32 = 0b10 << 21;
const IDR0_STALL_MODEL_NONE: u32 = 0b01 << 24;
const IDR0_STLEVEL_2LVL: u32 = 0b01 << 27;
// Emulation model supported features
//   S1P:         Stage 1 is programmed by the guest, stage 2 is not exposed.
//   TTENDIAN:    Translation table walks are little endian only.
//   STALL_MODEL: Faults terminate the transaction and are never stalled.
//   STLEVEL:     Stream table walks can have two levels.
const IDR0_MODEL_FEATURES: u32 =
    IDR0_S1P | IDR0_TTENDIAN_LE | IDR0_STALL_MODEL_NONE | IDR0_STLEVEL_2LVL;
// Host features mask
//   COHACC: Access to tables, structures and queues are coherent.
//   TTF:    Walk stage 1 tables in the AArch64 format.
//   ASID16: ASIDs read from Context Descriptor are 16 bits.
//   CD2L:   Walk two level Context Descriptor table.
const IDR0_HOST_FEATURES_MASK: u32 = IDR0_COHACC | IDR0_TTF_AARCH64 | IDR0_ASID16 | IDR0_CD2L;

// IDR1 fields
const IDR1_SIDSIZE: u32 = 16;
const IDR1_SIDSIZE_MASK: u32 = 0x3f;
const IDR1_SSIDSIZE_SHIFT: u32 = 6;
const IDR1_SSIDSIZE_MASK: u32 = 0x1f << IDR1_SSIDSIZE_SHIFT;
const IDR1_CMDQS: u32 = Q_MAX_LOG2SIZE << 21;
const IDR1_EVENTQS: u32 = Q_MAX_LOG2SIZE << 16;
// Emulation model supported features
//   SIDSIZE: StreamIDs are 16 bits.
//   CMDQS:   Command queue holds Q_MAX_LOG2SIZE entries.
//   EVENTQS: Event queue holds Q_MAX_LOG2SIZE entries.
const IDR1_MODEL_FEATURES: u32 = IDR1_SIDSIZE | IDR1_CMDQS | IDR1_EVENTQS;

// IDR3 fields
//   RIL: range invalidation commands
//   BBML: break-before-make level
const IDR3_RIL: u32 = 1 << 10;
const IDR3_BBML_MASK: u32 = 0b11 << 11;
const IDR3_HOST_FEATURES_MASK: u32 = IDR3_RIL | IDR3_BBML_MASK;

// IDR5 fields
const IDR5_OAS_MASK: u32 = 0b111;
const IDR5_OAS_48BIT: u32 = 0b101;
const IDR5_GRAN4K: u32 = 1 << 4;
const IDR5_GRAN16K: u32 = 1 << 5;
const IDR5_GRAN64K: u32 = 1 << 6;
const IDR5_GRAN_MASK: u32 = IDR5_GRAN4K | IDR5_GRAN16K | IDR5_GRAN64K;
const IDR5_MODEL_FEATURES: u32 = 0;

// CR0 fields
const CR0_SMMUEN: u32 = 1 << 0;
const CR0_PRIQEN: u32 = 1 << 1;
const CR0_EVENTQEN: u32 = 1 << 2;
const CR0_CMDQEN: u32 = 1 << 3;
const CR0_ATSCHK: u32 = 1 << 4;
const CR0_VMW: u32 = 0b111 << 6;
const CR0_WRITE_MASK: u32 =
    CR0_SMMUEN | CR0_PRIQEN | CR0_EVENTQEN | CR0_CMDQEN | CR0_ATSCHK | CR0_VMW;

// CR1 fields
const CR1_WRITE_MASK: u32 = 0x0000_0fff;

// CR2 fields
const CR2_WRITE_MASK: u32 = 0x0000_0007;

// GBPA fields
const GBPA_UPDATE: u32 = 1 << 31;
const GBPA_ABORT: u32 = 1 << 20;

// IRQ_CTRL fields
const IRQ_CTRL_GERROR_IRQEN: u32 = 1 << 0;
const IRQ_CTRL_EVENTQ_IRQEN: u32 = 1 << 2;
const IRQ_CTRL_WRITE_MASK: u32 = 0x0000_0007;

// GERROR fields
const GERROR_CMDQ_ERR: u32 = 1 << 0;
const GERROR_EVENTQ_ABT_ERR: u32 = 1 << 2;
const GERRORN_WRITE_MASK: u32 = 0x0000_01fd;

// CMDQ_PROD fields
const CMDQ_PROD_WRITE_MASK: u32 = 0x000f_ffff;

// CMDQ_CONS fields
const CMDQ_CONS_ERR_SHIFT: u32 = 24;
const CMDQ_CONS_ERR_MASK: u32 = 0x7f << CMDQ_CONS_ERR_SHIFT;
const CMDQ_CONS_WRITE_MASK: u32 = 0x7f0f_ffff;
const CERROR_ILL: u32 = 1;
const CERROR_ABT: u32 = 2;

// Event queue
const EVENTQ_ENTRY_SIZE: u64 = 32;
const EVENTQ_PROD_OVFLG: u32 = 1 << 31;
const EVENTQ_CONS_OVACKFLG: u32 = 1 << 31;
const EVENTQ_PROD_WRITE_MASK: u32 = 0x800f_ffff;
const EVENTQ_CONS_WRITE_MASK: u32 = 0x800f_ffff;

// Queue base field masks
const Q_BASE_LOG2SIZE_MASK: u64 = 0x1f;
const Q_BASE_ADDR_MASK: u64 = 0x000f_ffff_ffff_ffe0;
const Q_BASE_RWA: u64 = 1 << 62;
const Q_BASE_WRITE_MASK: u64 = Q_BASE_RWA | Q_BASE_ADDR_MASK | Q_BASE_LOG2SIZE_MASK;
/// Largest queue both IDR1.CMDQS and IDR1.EVENTQS advertise.
const Q_MAX_LOG2SIZE: u32 = 19;

// Stream table layout
const STRTAB_BASE_ADDR_MASK: u64 = 0x000f_ffff_ffff_ffc0;
const STRTAB_BASE_RA: u64 = 1 << 62;
const STRTAB_BASE_WRITE_MASK: u64 = STRTAB_BASE_RA | STRTAB_BASE_ADDR_MASK;
const STRTAB_BASE_CFG_WRITE_MASK: u32 = 0x0003_07ff;
const STRTAB_CFG_FMT_SHIFT: u32 = 16;
const STRTAB_CFG_FMT_MASK: u32 = 0b11;
const STRTAB_CFG_SPLIT_SHIFT: u32 = 6;
const STRTAB_CFG_SPLIT_MASK: u32 = 0x1f;
const STRTAB_CFG_SPLIT_DEFAULT: u32 = 6;
const STRTAB_CFG_LOG2SIZE_MASK: u32 = 0x3f;
const STRTAB_FMT_2LEVEL: u32 = 0b01;

const STE_SIZE: u64 = 64;
const STE_WORDS: usize = 8;
const L1STD_SIZE: u64 = 8;
const L1STD_SPAN_MASK: u64 = 0x1f;
const L1STD_L2PTR_MASK: u64 = 0x00ff_ffff_ffff_ffc0;

const STE_V: u64 = 1 << 0;
const STE_CONFIG_SHIFT: u64 = 1;
const STE_CONFIG_MASK: u64 = 0b111;
const STE_CONFIG_BYPASS: u8 = 0b100;
const STE_CONFIG_S1_ONLY: u8 = 0b101;
const STE_CONFIG_S2_ONLY: u8 = 0b110;
const STE_CONFIG_NESTED: u8 = 0b111;

// Command opcodes
const CMD_OPCODE_MASK: u64 = 0xff;
const CMD_PREFETCH_CONFIG: u8 = 0x01;
const CMD_PREFETCH_ADDR: u8 = 0x02;
const CMD_SSEC: u64 = 1 << 10;
const CMD_CFGI_STE: u8 = 0x03;
const CMD_CFGI_STE_RANGE: u8 = 0x04;
const CMD_CFGI_CD: u8 = 0x05;
const CMD_CFGI_CD_ALL: u8 = 0x06;
const CMD_TLBI_NH_ALL: u8 = 0x10;
const CMD_TLBI_NH_ASID: u8 = 0x11;
const CMD_TLBI_NH_VA: u8 = 0x12;
const CMD_TLBI_NH_VAA: u8 = 0x13;
const CMD_TLBI_NSNH_ALL: u8 = 0x30;
const CMD_ATC_INV: u8 = 0x40;
const CMD_SYNC: u8 = 0x46;

// CMD_SYNC fields
const CMD_SYNC_CS_SHIFT: u64 = 12;
const CMD_SYNC_CS_MASK: u64 = 0b11 << CMD_SYNC_CS_SHIFT;
const CMD_SYNC_CS_IRQ: u64 = 0b01 << CMD_SYNC_CS_SHIFT;
const CMD_SYNC_CS_RESERVED: u64 = 0b11 << CMD_SYNC_CS_SHIFT;

fn align_down(value: u64, bits: u32) -> u64 {
    match 1u64.checked_shl(bits) {
        Some(alignment) => value & !(alignment - 1),
        None => 0,
    }
}

#[derive(Clone, Copy, Debug)]
struct Command {
    opcode: u8,
    word0: u64,
    word1: u64,
}

impl Command {
    fn stream_id(&self) -> u32 {
        (self.word0 >> 32) as u32
    }
}

#[derive(Debug, ThisError)]
pub enum Error {
    #[error("Event queue is not enabled")]
    EventQueueDisabled,
    #[error("Event queue is full")]
    EventQueueFull,
    #[error("Event queue abort error is not acknowledged")]
    EventQueueAbortPending,
    #[error("Guest memory access failed")]
    GuestMemory(#[source] GuestMemoryError),
    #[error("Failed to fetch the command at {0:#x}")]
    CommandFetch(u64, #[source] GuestMemoryError),
    #[error("Failed to fetch the STE for SID {0:#x}")]
    SteFetch(u32, #[source] GuestMemoryError),
    #[error("Illegal command {0:#x}")]
    IllegalCommand(u8),
    #[error("Secure command {0:#x} on the non-secure queue")]
    SecureCommand(u8),
    #[error("The backend rejected command {0:#x}")]
    Backend(u8, #[source] IommuError),
    #[error("The backend rejected the configuration of SID {0:#x}")]
    BackendStream(u32, #[source] IommuError),
    #[error("The backend failed to report the host information")]
    BackendHwInfo(#[source] IommuError),
    #[error("Host IOMMU reported no translation granule")]
    MissingHostGranules,
    #[error("Unsupported access width {0}")]
    AccessWidth(usize),
    #[error("Unknown register offset {0:#x}")]
    UnknownOffset(u64),
}

impl Error {
    fn cerror(&self) -> u32 {
        match self {
            Error::CommandFetch(..) => CERROR_ABT,
            _ => CERROR_ILL,
        }
    }
}

/// SMMUv3 event record
#[derive(Clone, Copy, Debug)]
pub struct EventRecord(pub [u64; 4]);

const _: () = assert!(size_of::<EventRecord>() as u64 == EVENTQ_ENTRY_SIZE);

#[derive(Clone, Copy, Debug)]
struct SteConfig {
    config: u8,
    words: [u64; STE_WORDS],
}

/// Layout describing a CMDQ or EVENTQ
struct QueueLayout {
    base: u64,
    log2size: u32,
}

impl QueueLayout {
    fn new(base: u64) -> Self {
        let log2size = (base & Q_BASE_LOG2SIZE_MASK) as u32;

        QueueLayout {
            base: base & Q_BASE_ADDR_MASK,
            log2size: log2size.min(Q_MAX_LOG2SIZE),
        }
    }

    fn entries(&self) -> u32 {
        1 << self.log2size
    }

    fn entry_address(&self, pointer: u32, entry_size: u64) -> u64 {
        let index = u64::from(pointer & (self.entries() - 1));
        self.base + index * entry_size
    }

    fn wrapped_index(&self, pointer: u32) -> u32 {
        pointer & ((1 << (self.log2size + 1)) - 1)
    }

    fn next_pointer(&self, pointer: u32) -> u32 {
        let entries = self.entries();
        let index = pointer & (entries - 1);
        let wrap = pointer & entries;
        let status = pointer & !((entries << 1) - 1);

        if index + 1 == entries {
            status | (wrap ^ entries)
        } else {
            status | wrap | (index + 1)
        }
    }

    fn is_empty(&self, producer: u32, consumer: u32) -> bool {
        self.wrapped_index(producer) == self.wrapped_index(consumer)
    }

    fn is_full(&self, producer: u32, consumer: u32) -> bool {
        let entries = self.entries();

        producer & (entries - 1) == consumer & (entries - 1)
            && producer & entries != consumer & entries
    }
}

pub struct Smmuv3Interrupts {
    pub event: EventFd,
    pub gerror: EventFd,
    pub sync: EventFd,
}

#[derive(Default)]
pub struct Smmuv3State {
    idr0: u32,
    idr1: u32,
    idr3: u32,
    idr5: u32,
    cr0: u32,
    cr0ack: u32,
    cr1: u32,
    cr2: u32,
    gbpa: u32,
    irq_ctrl: u32,
    irq_ctrlack: u32,
    gerror: u32,
    gerrorn: u32,
    strtab_base: u64,
    strtab_base_cfg: u32,
    cmdq_base: u64,
    cmdq_prod: u32,
    cmdq_cons: u32,
    eventq_base: u64,
    eventq_prod: u32,
    eventq_cons: u32,
    stream_ids: BTreeSet<u32>,
}

/// ARM SMMUv3 device
pub struct Smmuv3 {
    idr0: u32,
    idr1: u32,
    idr3: u32,
    idr5: u32,

    cr0: u32,
    cr0ack: u32,
    cr1: u32,
    cr2: u32,
    gbpa: u32,
    irq_ctrl: u32,
    irq_ctrlack: u32,
    gerror: u32,
    gerrorn: u32,

    strtab_base: u64,
    strtab_base_cfg: u32,

    cmdq_base: u64,
    cmdq_prod: u32,
    cmdq_cons: u32,

    eventq_base: u64,
    eventq_prod: u32,
    eventq_cons: u32,

    stream_ids: BTreeSet<u32>,

    mem: GuestMemoryMmap,
    interrupts: Smmuv3Interrupts,
    backend: Arc<dyn PhysicalIommu>,
}

impl Smmuv3 {
    pub fn new(
        mem: GuestMemoryMmap,
        interrupts: Smmuv3Interrupts,
        backend: Arc<dyn PhysicalIommu>,
    ) -> Self {
        let state = Smmuv3State {
            idr0: IDR0_MODEL_FEATURES,
            idr1: IDR1_MODEL_FEATURES,
            idr3: 0,
            idr5: IDR5_MODEL_FEATURES,
            ..Default::default()
        };

        Smmuv3 {
            idr0: state.idr0,
            idr1: state.idr1,
            idr3: state.idr3,
            idr5: state.idr5,
            cr0: state.cr0,
            cr0ack: state.cr0ack,
            cr1: state.cr1,
            cr2: state.cr2,
            gbpa: state.gbpa,
            irq_ctrl: state.irq_ctrl,
            irq_ctrlack: state.irq_ctrlack,
            gerror: state.gerror,
            gerrorn: state.gerrorn,
            strtab_base: state.strtab_base,
            strtab_base_cfg: state.strtab_base_cfg,
            cmdq_base: state.cmdq_base,
            cmdq_prod: state.cmdq_prod,
            cmdq_cons: state.cmdq_cons,
            eventq_base: state.eventq_base,
            eventq_prod: state.eventq_prod,
            eventq_cons: state.eventq_cons,
            stream_ids: state.stream_ids,
            mem,
            interrupts,
            backend,
        }
    }

    /// Refine ID registers exposed to the guest based on host information
    pub fn initialize(&mut self) -> Result<(), Error> {
        let hw_info = self.backend.hw_info().map_err(Error::BackendHwInfo)?;

        let HwInfo { idr, ats_supported } = hw_info;

        self.set_host_id_regs(&idr, ats_supported)
    }

    fn set_host_id_regs(&mut self, idr: &[u32; 6], ats_supported: bool) -> Result<(), Error> {
        let (h0, h1, h3, h5) = (idr[0], idr[1], idr[3], idr[5]);

        self.idr0 = IDR0_MODEL_FEATURES | (h0 & IDR0_HOST_FEATURES_MASK);
        if ats_supported {
            self.idr0 |= IDR0_ATS;
        }

        self.idr1 = IDR1_MODEL_FEATURES | (h1 & IDR1_SSIDSIZE_MASK);

        self.idr3 = h3 & IDR3_HOST_FEATURES_MASK;

        let oas = IDR5_OAS_48BIT.min(h5 & IDR5_OAS_MASK);
        let granules = h5 & IDR5_GRAN_MASK;
        if granules == 0 {
            return Err(Error::MissingHostGranules);
        }
        self.idr5 = oas | granules;

        Ok(())
    }

    fn read_reg(&self, offset: u64, len: usize) -> Result<u64, Error> {
        if len != 4 && len != 8 {
            return Err(Error::AccessWidth(len));
        }

        let value = match offset {
            IDR0 => self.idr0 as u64,
            IDR1 => self.idr1 as u64,
            IDR3 => self.idr3 as u64,
            IDR2 | IDR4 => 0,
            IDR5 => self.idr5 as u64,
            IIDR => 0,
            // SMMUv3.0
            AIDR => 0,
            CR0 => self.cr0 as u64,
            CR0ACK => self.cr0ack as u64,
            CR1 => self.cr1 as u64,
            CR2 => self.cr2 as u64,
            STATUSR => 0,
            GBPA => self.gbpa as u64,
            IRQ_CTRL => self.irq_ctrl as u64,
            IRQ_CTRLACK => self.irq_ctrlack as u64,
            GERROR => self.gerror as u64,
            GERRORN => self.gerrorn as u64,
            GERROR_IRQ_CFG0 | GERROR_IRQ_CFG0_HI | GERROR_IRQ_CFG1 | GERROR_IRQ_CFG2 => 0,
            STRTAB_BASE => self.strtab_base,
            STRTAB_BASE_HI => self.strtab_base >> 32,
            STRTAB_BASE_CFG => self.strtab_base_cfg as u64,
            CMDQ_BASE => self.cmdq_base,
            CMDQ_BASE_HI => self.cmdq_base >> 32,
            CMDQ_PROD => self.cmdq_prod as u64,
            CMDQ_CONS => self.cmdq_cons as u64,
            EVENTQ_BASE => self.eventq_base,
            EVENTQ_BASE_HI => self.eventq_base >> 32,
            EVENTQ_IRQ_CFG0 | EVENTQ_IRQ_CFG0_HI | EVENTQ_IRQ_CFG1 | EVENTQ_IRQ_CFG2 => 0,
            EVENTQ_PROD => self.eventq_prod as u64,
            EVENTQ_CONS => self.eventq_cons as u64,
            _ => return Err(Error::UnknownOffset(offset)),
        };

        Ok(value)
    }

    fn write_reg(&mut self, offset: u64, val: u64, len: usize) -> Result<(), Error> {
        fn merge_low(cur: u64, val: u64, len: usize) -> u64 {
            if len == 8 {
                return val;
            }
            (cur & 0xffff_ffff_0000_0000) | (val & 0xffff_ffff)
        }

        fn merge_high(cur: u64, val: u64, len: usize) -> u64 {
            if len == 8 {
                return val;
            }
            (cur & 0x0000_0000_ffff_ffff) | (val << 32)
        }

        if len != 4 && len != 8 {
            return Err(Error::AccessWidth(len));
        }

        match offset {
            CR0 => {
                let previous = self.cr0;
                self.cr0 = (val as u32) & CR0_WRITE_MASK;
                self.cr0ack = self.cr0;

                if previous & CR0_CMDQEN == 0 {
                    self.consume_cmdq()?;
                }

                if (previous ^ self.cr0) & CR0_SMMUEN != 0 {
                    self.configure_all_streams()?;
                }
            }
            CR1 => self.cr1 = (val as u32) & CR1_WRITE_MASK,
            CR2 => {
                if self.cr0 & CR0_SMMUEN == 0 {
                    self.cr2 = (val as u32) & CR2_WRITE_MASK;
                }
            }
            GBPA => {
                self.gbpa = (val as u32) & !GBPA_UPDATE;

                if self.cr0 & CR0_SMMUEN == 0 {
                    self.configure_all_streams()?;
                }
            }
            IRQ_CTRL => {
                self.irq_ctrl = (val as u32) & IRQ_CTRL_WRITE_MASK;
                self.irq_ctrlack = self.irq_ctrl;
            }
            GERRORN => {
                let pending = (self.gerror ^ self.gerrorn) & GERROR_CMDQ_ERR != 0;
                self.gerrorn = (val as u32) & GERRORN_WRITE_MASK;

                if pending && (self.gerror ^ self.gerrorn) & GERROR_CMDQ_ERR == 0 {
                    self.cmdq_cons &= !CMDQ_CONS_ERR_MASK;
                    self.consume_cmdq()?;
                }
            }
            GERROR_IRQ_CFG0 | GERROR_IRQ_CFG0_HI | GERROR_IRQ_CFG1 | GERROR_IRQ_CFG2 => {}
            STRTAB_BASE => {
                self.strtab_base = merge_low(self.strtab_base, val, len) & STRTAB_BASE_WRITE_MASK;
            }
            STRTAB_BASE_HI => {
                self.strtab_base = merge_high(self.strtab_base, val, len) & STRTAB_BASE_WRITE_MASK;
            }
            STRTAB_BASE_CFG => self.strtab_base_cfg = (val as u32) & STRTAB_BASE_CFG_WRITE_MASK,
            CMDQ_BASE => self.cmdq_base = merge_low(self.cmdq_base, val, len) & Q_BASE_WRITE_MASK,
            CMDQ_BASE_HI => {
                self.cmdq_base = merge_high(self.cmdq_base, val, len) & Q_BASE_WRITE_MASK;
            }
            CMDQ_PROD => {
                self.cmdq_prod = (val as u32) & CMDQ_PROD_WRITE_MASK;
                self.consume_cmdq()?;
            }
            CMDQ_CONS => self.cmdq_cons = (val as u32) & CMDQ_CONS_WRITE_MASK,
            EVENTQ_BASE => {
                self.eventq_base = merge_low(self.eventq_base, val, len) & Q_BASE_WRITE_MASK;
            }
            EVENTQ_BASE_HI => {
                self.eventq_base = merge_high(self.eventq_base, val, len) & Q_BASE_WRITE_MASK;
            }
            EVENTQ_IRQ_CFG0 | EVENTQ_IRQ_CFG0_HI | EVENTQ_IRQ_CFG1 | EVENTQ_IRQ_CFG2 => {}
            EVENTQ_PROD => self.eventq_prod = (val as u32) & EVENTQ_PROD_WRITE_MASK,
            EVENTQ_CONS => self.eventq_cons = (val as u32) & EVENTQ_CONS_WRITE_MASK,
            _ => return Err(Error::UnknownOffset(offset)),
        }

        Ok(())
    }

    fn consume_cmdq(&mut self) -> Result<(), Error> {
        if self.cr0 & CR0_CMDQEN == 0 {
            return Ok(());
        }

        if (self.gerror ^ self.gerrorn) & GERROR_CMDQ_ERR != 0 {
            return Ok(());
        }

        let queue = QueueLayout::new(self.cmdq_base);

        let guard = self.mem.clone();

        let read_command = |addr: u64| -> Result<Command, Error> {
            let word0 = guard
                .read_obj::<u64>(GuestAddress(addr))
                .map(u64::from_le)
                .map_err(|e| Error::CommandFetch(addr, e))?;
            let word1 = guard
                .read_obj::<u64>(GuestAddress(addr + 8))
                .map(u64::from_le)
                .map_err(|e| Error::CommandFetch(addr, e))?;

            Ok(Command {
                opcode: (word0 & CMD_OPCODE_MASK) as u8,
                word0,
                word1,
            })
        };

        for _ in 0..queue.entries() {
            if queue.is_empty(self.cmdq_prod, self.cmdq_cons) {
                break;
            }

            let addr = queue.entry_address(self.cmdq_cons, CMDQ_ENTRY_SIZE);
            let cmd = match read_command(addr) {
                Ok(cmd) => cmd,
                Err(e) => {
                    self.set_cmdq_error(e.cerror());
                    return Err(e);
                }
            };

            if let Err(e) = self.dispatch_command(&cmd) {
                self.set_cmdq_error(e.cerror());
                return Err(e);
            }

            self.cmdq_cons = queue.next_pointer(self.cmdq_cons);
        }

        Ok(())
    }

    fn fetch_ste(&self, sid: u32) -> Result<Option<SteConfig>, Error> {
        let Some(ste_addr) = self.ste_address(sid)? else {
            return Ok(None);
        };

        let guard = self.mem.clone();

        let mut words = [0u64; STE_WORDS];
        for (i, word) in words.iter_mut().enumerate() {
            *word = guard
                .read_obj::<u64>(GuestAddress(ste_addr + (i as u64) * 8))
                .map(u64::from_le)
                .map_err(|e| Error::SteFetch(sid, e))?;
        }

        if words[0] & STE_V == 0 {
            return Ok(None);
        }

        let config = ((words[0] >> STE_CONFIG_SHIFT) & STE_CONFIG_MASK) as u8;
        Ok(Some(SteConfig { config, words }))
    }

    fn ste_address(&self, sid: u32) -> Result<Option<u64>, Error> {
        let cfg = self.strtab_base_cfg;
        let base = self.strtab_base & STRTAB_BASE_ADDR_MASK;

        let log2size = cfg & STRTAB_CFG_LOG2SIZE_MASK;
        let effective_log2size = log2size.min(self.idr1 & IDR1_SIDSIZE_MASK);

        if u64::from(sid) >= (1u64 << effective_log2size) {
            return Ok(None);
        }

        let fmt = (cfg >> STRTAB_CFG_FMT_SHIFT) & STRTAB_CFG_FMT_MASK;
        if fmt != STRTAB_FMT_2LEVEL {
            let base = align_down(base, log2size + 6);
            return Ok(Some(base + u64::from(sid) * STE_SIZE));
        }

        let split = match (cfg >> STRTAB_CFG_SPLIT_SHIFT) & STRTAB_CFG_SPLIT_MASK {
            8 => 8,
            10 => 10,
            _ => STRTAB_CFG_SPLIT_DEFAULT,
        };

        let base = align_down(base, (log2size.saturating_sub(split) + 3).max(6));

        let l1_index = u64::from(sid >> split);
        let l2_index = u64::from(sid & ((1 << split) - 1));

        let l1_desc = self
            .mem
            .read_obj::<u64>(GuestAddress(base + l1_index * L1STD_SIZE))
            .map(u64::from_le)
            .map_err(|e| Error::SteFetch(sid, e))?;

        let span = (l1_desc & L1STD_SPAN_MASK) as u32;
        if span == 0 || span > split + 1 {
            return Ok(None);
        }

        let l2_entries = 1u64 << (span - 1);
        if l2_index >= l2_entries {
            return Ok(None);
        }

        let l2_ptr = align_down(l1_desc & L1STD_L2PTR_MASK, span + 5);

        Ok(Some(l2_ptr + l2_index * STE_SIZE))
    }

    fn handle_cfgi_ste(&mut self, sid: u32) -> Result<(), Error> {
        if u64::from(sid) >= (1u64 << (self.idr1 & IDR1_SIDSIZE_MASK)) {
            return Ok(());
        }
        self.stream_ids.insert(sid);
        self.configure_stream(sid)
    }

    fn configure_stream(&mut self, sid: u32) -> Result<(), Error> {
        if self.cr0 & CR0_SMMUEN == 0 {
            return if self.gbpa & GBPA_ABORT != 0 {
                self.backend.set_blocking(sid)
            } else {
                self.backend.set_passthrough(sid)
            }
            .map_err(|e| Error::BackendStream(sid, e));
        }

        match self.fetch_ste(sid)? {
            Some(SteConfig {
                config: STE_CONFIG_BYPASS,
                ..
            }) => self.backend.set_passthrough(sid),
            Some(SteConfig {
                config: STE_CONFIG_S1_ONLY | STE_CONFIG_S2_ONLY | STE_CONFIG_NESTED,
                words,
            }) => self
                .backend
                .install_table_entry(sid, TableEntry::Smmuv3Ste(words)),
            _ => self.backend.set_blocking(sid),
        }
        .map_err(|e| Error::BackendStream(sid, e))
    }

    fn configure_all_streams(&mut self) -> Result<(), Error> {
        for sid in self.stream_ids.clone() {
            self.configure_stream(sid)?;
        }

        Ok(())
    }

    fn dispatch_command(&mut self, cmd: &Command) -> Result<(), Error> {
        if cmd.word0 & CMD_SSEC != 0
            && matches!(
                cmd.opcode,
                CMD_CFGI_STE
                    | CMD_CFGI_STE_RANGE
                    | CMD_CFGI_CD
                    | CMD_CFGI_CD_ALL
                    | CMD_PREFETCH_CONFIG
                    | CMD_PREFETCH_ADDR
            )
        {
            return Err(Error::SecureCommand(cmd.opcode));
        }

        match cmd.opcode {
            CMD_CFGI_STE => self.handle_cfgi_ste(cmd.stream_id()),
            CMD_CFGI_STE_RANGE => {
                debug!(
                    "SMMUv3 CFGI_STE_RANGE (SID {:#x}): no cached STE state",
                    cmd.stream_id()
                );
                Ok(())
            }
            CMD_ATC_INV if self.idr0 & IDR0_ATS == 0 => Err(Error::IllegalCommand(cmd.opcode)),
            CMD_ATC_INV if self.cr0 & CR0_SMMUEN == 0 => Ok(()),
            CMD_CFGI_CD | CMD_CFGI_CD_ALL | CMD_TLBI_NH_ALL | CMD_TLBI_NH_ASID | CMD_TLBI_NH_VA
            | CMD_TLBI_NH_VAA | CMD_TLBI_NSNH_ALL | CMD_ATC_INV => self
                .backend
                .invalidate(Invalidation::Smmuv3Cmd([cmd.word0, cmd.word1]))
                .map_err(|e| Error::Backend(cmd.opcode, e)),
            CMD_SYNC => self.complete_sync(cmd),
            CMD_PREFETCH_CONFIG | CMD_PREFETCH_ADDR => Ok(()),
            other => Err(Error::IllegalCommand(other)),
        }
    }

    fn complete_sync(&mut self, cmd: &Command) -> Result<(), Error> {
        match cmd.word0 & CMD_SYNC_CS_MASK {
            CMD_SYNC_CS_RESERVED => return Err(Error::IllegalCommand(cmd.opcode)),
            CMD_SYNC_CS_IRQ => {
                if let Err(e) = self.interrupts.sync.write(1) {
                    warn!("SMMUv3 failed to raise CMD_SYNC interrupt: {e}");
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn set_cmdq_error(&mut self, cerror: u32) {
        self.cmdq_cons = (self.cmdq_cons & !CMDQ_CONS_ERR_MASK) | (cerror << CMDQ_CONS_ERR_SHIFT);
        self.raise_gerror(GERROR_CMDQ_ERR);
    }

    fn raise_gerror(&mut self, mask: u32) {
        if (self.gerror ^ self.gerrorn) & mask != 0 {
            return;
        }
        self.gerror ^= mask;

        if self.irq_ctrl & IRQ_CTRL_GERROR_IRQEN == 0 {
            return;
        }
        if let Err(e) = self.interrupts.gerror.write(1) {
            warn!("SMMUv3 failed to raise GERROR interrupt: {e}");
        }
    }

    /// Signal an overflow on the EVENTQ
    pub fn set_event_overflow(&mut self) {
        let acknowledged = (self.eventq_prod & EVENTQ_PROD_OVFLG != 0)
            == (self.eventq_cons & EVENTQ_CONS_OVACKFLG != 0);

        if !acknowledged {
            return;
        }

        self.eventq_prod ^= EVENTQ_PROD_OVFLG;
    }

    /// Push an event to the EVENTQ
    pub fn push_event(&mut self, record: &EventRecord) -> Result<(), Error> {
        if self.cr0 & CR0_EVENTQEN == 0 {
            return Err(Error::EventQueueDisabled);
        }

        if (self.gerror ^ self.gerrorn) & GERROR_EVENTQ_ABT_ERR != 0 {
            return Err(Error::EventQueueAbortPending);
        }

        let queue = QueueLayout::new(self.eventq_base);

        if queue.is_full(self.eventq_prod, self.eventq_cons) {
            self.set_event_overflow();
            return Err(Error::EventQueueFull);
        }

        let addr = queue.entry_address(self.eventq_prod, EVENTQ_ENTRY_SIZE);

        let guard = self.mem.clone();
        for (i, word) in record.0.iter().enumerate() {
            if let Err(e) = guard.write_obj::<u64>(*word, GuestAddress(addr + (i as u64) * 8)) {
                self.raise_gerror(GERROR_EVENTQ_ABT_ERR);
                return Err(Error::GuestMemory(e));
            }
        }

        self.eventq_prod = queue.next_pointer(self.eventq_prod);

        if self.irq_ctrl & IRQ_CTRL_EVENTQ_IRQEN != 0
            && let Err(e) = self.interrupts.event.write(1)
        {
            warn!("SMMUv3 failed to raise event interrupt: {e}");
        }

        Ok(())
    }
}

impl BusDevice for Smmuv3 {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        match self.read_reg(offset, data.len()) {
            Ok(val) if data.len() == 8 => data.copy_from_slice(&val.to_le_bytes()),
            Ok(val) if data.len() == 4 => data.copy_from_slice(&(val as u32).to_le_bytes()),
            Ok(_) => {}
            Err(e) => debug!("SMMUv3 read at {offset:#x}: {e}"),
        }
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        let val = match data.len() {
            8 => u64::from_le_bytes(data.try_into().unwrap()),
            4 => u64::from(u32::from_le_bytes(data.try_into().unwrap())),
            _ => return None,
        };

        if let Err(e) = self.write_reg(offset, val, data.len()) {
            debug!("SMMUv3 write at {offset:#x}: {e}");
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestBackend;

    impl PhysicalIommu for TestBackend {
        fn hw_info(&self) -> Result<HwInfo, IommuError> {
            let mut idr = [0; 6];
            idr[0] = IDR0_COHACC | IDR0_TTF_AARCH64;
            idr[1] = 20 << IDR1_SSIDSIZE_SHIFT;
            idr[5] = IDR5_OAS_48BIT | IDR5_GRAN64K;
            Ok(HwInfo {
                idr,
                ats_supported: true,
            })
        }

        fn install_table_entry(&self, _: u32, _: TableEntry) -> Result<(), IommuError> {
            Ok(())
        }

        fn set_passthrough(&self, _: u32) -> Result<(), IommuError> {
            Ok(())
        }

        fn set_blocking(&self, _: u32) -> Result<(), IommuError> {
            Ok(())
        }

        fn invalidate(&self, _: Invalidation) -> Result<(), IommuError> {
            Ok(())
        }
    }

    fn model() -> Smmuv3 {
        let interrupts = Smmuv3Interrupts {
            event: EventFd::new(libc::EFD_NONBLOCK).unwrap(),
            gerror: EventFd::new(libc::EFD_NONBLOCK).unwrap(),
            sync: EventFd::new(libc::EFD_NONBLOCK).unwrap(),
        };
        let mut model = Smmuv3::new(
            GuestMemoryMmap::default(),
            interrupts,
            Arc::new(TestBackend),
        );
        model.initialize().unwrap();
        model
    }

    #[test]
    fn exposes_host_ats_ssids_and_granule() {
        let model = model();
        assert_ne!(model.read_reg(IDR0, 4).unwrap() & u64::from(IDR0_ATS), 0);
        let idr1 = model.read_reg(IDR1, 4).unwrap() as u32;
        assert_eq!((idr1 & IDR1_SSIDSIZE_MASK) >> IDR1_SSIDSIZE_SHIFT, 20);
        assert_eq!(
            model.read_reg(IDR5, 4).unwrap(),
            u64::from(IDR5_OAS_48BIT | IDR5_GRAN64K)
        );
    }

    #[test]
    fn stream_cache_rejects_unsupported_stream_ids() {
        let mut model = model();
        model.handle_cfgi_ste(0x0100).unwrap();
        model.handle_cfgi_ste(0x1_0000).unwrap();
        assert_eq!(
            model.stream_ids.into_iter().collect::<Vec<_>>(),
            vec![0x0100]
        );
    }
}
