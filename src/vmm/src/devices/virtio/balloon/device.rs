// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use utils::time::TimerFd;
use vmm_sys_util::eventfd::EventFd;

use super::super::ActivateError;
use super::super::device::{DeviceState, VirtioDevice};
use super::super::queue::{Queue, QueueConfig};
use super::metrics;
use super::util::compact_page_frame_numbers;
use super::{
    BALLOON_DEV_ID, BALLOON_MIN_NUM_QUEUES, BALLOON_QUEUE_SIZE, DEFLATE_INDEX, FREE_PAGE_HINT_DONE,
    FREE_PAGE_HINT_STOP, INFLATE_INDEX, MAX_PAGE_COMPACT_BUFFER, MAX_PAGES_IN_DESC,
    MIB_TO_4K_PAGES, STATS_INDEX, VIRTIO_BALLOON_F_DEFLATE_ON_OOM,
    VIRTIO_BALLOON_F_FREE_PAGE_HINTING, VIRTIO_BALLOON_F_FREE_PAGE_REPORTING,
    VIRTIO_BALLOON_F_STATS_VQ, VIRTIO_BALLOON_PFN_SHIFT, VIRTIO_BALLOON_S_ALLOC_STALL,
    VIRTIO_BALLOON_S_ASYNC_RECLAIM, VIRTIO_BALLOON_S_ASYNC_SCAN, VIRTIO_BALLOON_S_AVAIL,
    VIRTIO_BALLOON_S_CACHES, VIRTIO_BALLOON_S_DIRECT_RECLAIM, VIRTIO_BALLOON_S_DIRECT_SCAN,
    VIRTIO_BALLOON_S_HTLB_PGALLOC, VIRTIO_BALLOON_S_HTLB_PGFAIL, VIRTIO_BALLOON_S_MAJFLT,
    VIRTIO_BALLOON_S_MEMFREE, VIRTIO_BALLOON_S_MEMTOT, VIRTIO_BALLOON_S_MINFLT,
    VIRTIO_BALLOON_S_OOM_KILL, VIRTIO_BALLOON_S_SWAP_IN, VIRTIO_BALLOON_S_SWAP_OUT,
};
use crate::devices::virtio::balloon::BalloonError;
use crate::devices::virtio::balloon::metrics::BalloonDeviceMetrics;
use crate::devices::virtio::device::{ActiveState, VirtioDeviceType};
use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
use crate::devices::virtio::queue::InvalidAvailIdx;
use crate::devices::virtio::transport::{VirtioInterrupt, VirtioInterruptType};
use crate::logger::{IncMetric, debug, error, info, log_dev_preview_warning, warn};
use crate::vstate::memory::{
    Address, ByteValued, Bytes, GuestAddress, GuestMemoryExtension, GuestMemoryMmap,
};
use crate::{impl_device_type, mem_size_mib};

const SIZE_OF_U32: usize = std::mem::size_of::<u32>();
const SIZE_OF_STAT: usize = std::mem::size_of::<BalloonStat>();
/// Upper bound on the number of stats tags a guest may report.
/// The VirtIO spec currently defines 16, but newer kernel versions can
/// add more (e.g. Linux 6.12 added several, see 74c025c5d7e4). We use a
/// generous limit that still bounds computation without breaking on future
/// kernels.
const MAX_STATS_TAGS: u32 = 256;
/// Maximum valid stats descriptor length in bytes.
/// Descriptors exceeding this are rejected to prevent unbounded iteration.
#[allow(clippy::cast_possible_truncation)]
const MAX_STATS_DESC_LEN: u32 = MAX_STATS_TAGS * std::mem::size_of::<BalloonStat>() as u32;

fn mib_to_pages(amount_mib: u32) -> Result<u32, BalloonError> {
    amount_mib
        .checked_mul(MIB_TO_4K_PAGES)
        .ok_or(BalloonError::TooMuchMemoryRequested(
            u32::MAX / MIB_TO_4K_PAGES,
        ))
}

fn pages_to_mib(amount_pages: u32) -> u32 {
    amount_pages / MIB_TO_4K_PAGES
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct ConfigSpace {
    pub num_pages: u32,
    pub actual_pages: u32,
    pub free_page_hint_cmd_id: u32,
}

// SAFETY: Safe because ConfigSpace only contains plain data.
unsafe impl ByteValued for ConfigSpace {}

/// Holds state of the free page hinting run
#[derive(Copy, Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct HintingState {
    /// The command requested by us. Set to STOP by default.
    pub host_cmd: u32,
    /// The last command supplied by guest.
    pub last_cmd_id: u32,
    /// The command supplied by guest.
    pub guest_cmd: Option<u32>,
    /// Whether or not to automatically ack on STOP.
    pub acknowledge_on_finish: bool,
}

/// By default hinting will ack on stop
fn default_ack_on_stop() -> bool {
    true
}

/// Command received from the API to start a hinting run
#[derive(Copy, Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct StartHintingCmd {
    /// If we should automatically acknowledge end of the run after stop.
    #[serde(default = "default_ack_on_stop")]
    pub acknowledge_on_stop: bool,
}

impl Default for StartHintingCmd {
    fn default() -> Self {
        Self {
            acknowledge_on_stop: true,
        }
    }
}

/// Returned to the API for get hinting status
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default, Serialize)]
pub struct HintingStatus {
    /// The command requested by us. Set to STOP by default.
    pub host_cmd: u32,
    /// The command supplied by guest.
    pub guest_cmd: Option<u32>,
}

// This structure needs the `packed` attribute, otherwise Rust will assume
// the size to be 16 bytes.
#[derive(Copy, Clone, Debug, Default)]
#[repr(C, packed)]
struct BalloonStat {
    pub tag: u16,
    pub val: u64,
}

// SAFETY: Safe because BalloonStat only contains plain data.
unsafe impl ByteValued for BalloonStat {}

/// Holds configuration details for the balloon device.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize)]
pub struct BalloonConfig {
    /// Target size.
    pub amount_mib: u32,
    /// Whether or not to ask for pages back.
    pub deflate_on_oom: bool,
    /// Interval of time in seconds at which the balloon statistics are updated.
    pub stats_polling_interval_s: u16,
    /// Free page hinting enabled
    #[serde(default)]
    pub free_page_hinting: bool,
    /// Free page reporting enabled
    #[serde(default)]
    pub free_page_reporting: bool,
}

/// BalloonStats holds statistics returned from the stats_queue.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BalloonStats {
    /// The target size of the balloon, in 4K pages.
    pub target_pages: u32,
    /// The number of 4K pages the device is currently holding.
    pub actual_pages: u32,
    /// The target size of the balloon, in MiB.
    pub target_mib: u32,
    /// The number of MiB the device is currently holding.
    pub actual_mib: u32,
    /// Amount of memory swapped in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_in: Option<u64>,
    /// Amount of memory swapped out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swap_out: Option<u64>,
    /// Number of major faults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub major_faults: Option<u64>,
    /// Number of minor faults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minor_faults: Option<u64>,
    /// The amount of memory not being used for any
    /// purpose (in bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_memory: Option<u64>,
    /// Total amount of memory available (in bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_memory: Option<u64>,
    /// An estimate of how much memory is available (in
    /// bytes) for starting new applications, without pushing the system to swap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_memory: Option<u64>,
    /// The amount of memory, in bytes, that can be
    /// quickly reclaimed without additional I/O. Typically these pages are used for
    /// caching files from disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_caches: Option<u64>,
    /// The number of successful hugetlb page
    /// allocations in the guest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hugetlb_allocations: Option<u64>,
    /// The number of failed hugetlb page allocations
    /// in the guest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hugetlb_failures: Option<u64>,
    /// OOM killer invocations. since linux v6.12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_kill: Option<u64>,
    /// Stall count of memory allocatoin. since linux v6.12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alloc_stall: Option<u64>,
    /// Amount of memory scanned asynchronously. since linux v6.12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub async_scan: Option<u64>,
    /// Amount of memory scanned directly. since linux v6.12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_scan: Option<u64>,
    /// Amount of memory reclaimed asynchronously. since linux v6.12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub async_reclaim: Option<u64>,
    /// Amount of memory reclaimed directly. since linux v6.12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direct_reclaim: Option<u64>,
}

impl BalloonStats {
    fn update_with_stat(&mut self, stat: &BalloonStat, metrics: &Arc<BalloonDeviceMetrics>) {
        let val = Some(stat.val);
        match stat.tag {
            VIRTIO_BALLOON_S_SWAP_IN => self.swap_in = val,
            VIRTIO_BALLOON_S_SWAP_OUT => self.swap_out = val,
            VIRTIO_BALLOON_S_MAJFLT => self.major_faults = val,
            VIRTIO_BALLOON_S_MINFLT => self.minor_faults = val,
            VIRTIO_BALLOON_S_MEMFREE => self.free_memory = val,
            VIRTIO_BALLOON_S_MEMTOT => self.total_memory = val,
            VIRTIO_BALLOON_S_AVAIL => self.available_memory = val,
            VIRTIO_BALLOON_S_CACHES => self.disk_caches = val,
            VIRTIO_BALLOON_S_HTLB_PGALLOC => self.hugetlb_allocations = val,
            VIRTIO_BALLOON_S_HTLB_PGFAIL => self.hugetlb_failures = val,
            VIRTIO_BALLOON_S_OOM_KILL => self.oom_kill = val,
            VIRTIO_BALLOON_S_ALLOC_STALL => self.alloc_stall = val,
            VIRTIO_BALLOON_S_ASYNC_SCAN => self.async_scan = val,
            VIRTIO_BALLOON_S_DIRECT_SCAN => self.direct_scan = val,
            VIRTIO_BALLOON_S_ASYNC_RECLAIM => self.async_reclaim = val,
            VIRTIO_BALLOON_S_DIRECT_RECLAIM => self.direct_reclaim = val,
            tag => {
                metrics.stats_update_fails.inc();
                debug!("balloon: unknown stats update tag: {tag}");
            }
        }
    }
}

/// Virtio balloon device.
#[derive(Debug)]
pub struct Balloon {
    // Virtio fields.
    pub(crate) avail_features: u64,
    pub(crate) acked_features: u64,
    pub(crate) config_space: ConfigSpace,
    pub(crate) activate_evt: EventFd,

    // Transport related fields.
    pub(crate) queues: Vec<Queue>,
    pub(crate) queue_evts: Vec<EventFd>,
    pub(crate) device_state: DeviceState,

    // Implementation specific fields.
    pub(crate) stats_polling_interval_s: u16,
    pub(crate) stats_timer: TimerFd,
    // The index of the previous stats descriptor is saved because
    // it is acknowledged after the stats queue is processed.
    pub(crate) stats_desc_index: Option<u16>,
    pub(crate) latest_stats: BalloonStats,
    // A buffer used as pfn accumulator during descriptor processing.
    pub(crate) pfn_buffer: [u32; MAX_PAGE_COMPACT_BUFFER],

    // Holds state for free page hinting
    pub(crate) hinting_state: HintingState,
    // Device metrics instance.
    pub(crate) metrics: Arc<BalloonDeviceMetrics>,
}

impl Balloon {
    /// Instantiate a new balloon device.
    pub fn new(
        amount_mib: u32,
        deflate_on_oom: bool,
        stats_polling_interval_s: u16,
        free_page_hinting: bool,
        free_page_reporting: bool,
    ) -> Result<Balloon, BalloonError> {
        let mut avail_features = 1u64 << VIRTIO_F_VERSION_1;

        if deflate_on_oom {
            avail_features |= 1u64 << VIRTIO_BALLOON_F_DEFLATE_ON_OOM;
        };

        // The VirtIO specification states that the statistics queue should
        // not be present at all if the statistics are not enabled.
        let mut queue_count = BALLOON_MIN_NUM_QUEUES;
        if stats_polling_interval_s > 0 {
            avail_features |= 1u64 << VIRTIO_BALLOON_F_STATS_VQ;
            queue_count += 1;
        }

        if free_page_hinting {
            log_dev_preview_warning("Free Page Hinting", None);
            avail_features |= 1u64 << VIRTIO_BALLOON_F_FREE_PAGE_HINTING;
            queue_count += 1;
        }

        if free_page_reporting {
            avail_features |= 1u64 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING;
            queue_count += 1;
        }

        let queues: Vec<Queue> = (0..queue_count)
            .map(|_| Queue::new(BALLOON_QUEUE_SIZE))
            .collect();
        let queue_evts = (0..queue_count)
            .map(|_| EventFd::new(libc::EFD_NONBLOCK).map_err(BalloonError::EventFd))
            .collect::<Result<Vec<_>, _>>()?;

        let stats_timer = TimerFd::new();
        let metrics = metrics::register();

        Ok(Balloon {
            avail_features,
            acked_features: 0u64,
            config_space: ConfigSpace {
                num_pages: mib_to_pages(amount_mib)?,
                actual_pages: 0,
                free_page_hint_cmd_id: FREE_PAGE_HINT_STOP,
            },
            queue_evts,
            queues,
            device_state: DeviceState::Inactive,
            activate_evt: EventFd::new(libc::EFD_NONBLOCK).map_err(BalloonError::EventFd)?,
            stats_polling_interval_s,
            stats_timer,
            stats_desc_index: None,
            latest_stats: BalloonStats::default(),
            pfn_buffer: [0u32; MAX_PAGE_COMPACT_BUFFER],
            hinting_state: Default::default(),
            metrics,
        })
    }

    pub(crate) fn process_inflate_queue_event(&mut self) -> Result<(), BalloonError> {
        self.queue_evts[INFLATE_INDEX]
            .read()
            .map_err(BalloonError::EventFd)?;
        self.process_inflate()
    }

    pub(crate) fn process_deflate_queue_event(&mut self) -> Result<(), BalloonError> {
        self.queue_evts[DEFLATE_INDEX]
            .read()
            .map_err(BalloonError::EventFd)?;
        self.process_deflate_queue()
    }

    pub(crate) fn process_queue_event(&mut self, queue_idx: usize) -> Result<(), BalloonError> {
        match queue_idx {
            INFLATE_INDEX => self.process_inflate_queue_event(),
            DEFLATE_INDEX => self.process_deflate_queue_event(),
            idx if self.stats_queue_idx() == Some(idx) => self.process_stats_queue_event(),
            idx if self.free_page_hinting_queue_idx() == Some(idx) => {
                self.process_free_page_hinting_queue_event()
            }
            idx if self.free_page_reporting_queue_idx() == Some(idx) => {
                self.process_free_page_reporting_queue_event()
            }
            idx => {
                if let Some(evt) = self.queue_evts.get(idx) {
                    let _ = evt.read();
                }
                warn!("Balloon: Spurious event received for unnegotiated queue: {idx}");
                Ok(())
            }
        }
    }

    pub(crate) fn process_stats_queue_event(&mut self) -> Result<(), BalloonError> {
        let Some(idx) = self.stats_queue_idx() else {
            return Err(BalloonError::StatisticsDisabled);
        };
        self.queue_evts[idx].read().map_err(BalloonError::EventFd)?;
        self.process_stats_queue()
    }

    pub(crate) fn process_stats_timer_event(&mut self) -> Result<(), BalloonError> {
        _ = self.stats_timer.read();
        if !self.stats_negotiated() {
            return Ok(());
        }
        self.trigger_stats_update()
    }

    pub(crate) fn process_free_page_hinting_queue_event(&mut self) -> Result<(), BalloonError> {
        let Some(idx) = self.free_page_hinting_queue_idx() else {
            return Err(BalloonError::HintingNotEnabled);
        };
        self.queue_evts[idx].read().map_err(BalloonError::EventFd)?;
        self.process_free_page_hinting_queue()
    }

    pub(crate) fn process_free_page_reporting_queue_event(&mut self) -> Result<(), BalloonError> {
        let Some(idx) = self.free_page_reporting_queue_idx() else {
            return Ok(());
        };
        self.queue_evts[idx].read().map_err(BalloonError::EventFd)?;
        self.process_free_page_reporting_queue()
    }

    pub(crate) fn process_inflate(&mut self) -> Result<(), BalloonError> {
        // This is safe since we checked in the event handler that the device is activated.
        let mem = &self
            .device_state
            .active_state()
            .ok_or(BalloonError::DeviceNotActive)?
            .mem;
        self.metrics.inflate_count.inc();

        let queue = &mut self.queues[INFLATE_INDEX];
        // The pfn buffer index used during descriptor processing.
        let mut pfn_buffer_idx = 0;
        let mut needs_interrupt = false;
        let mut valid_descs_found = true;

        // Loop until there are no more valid DescriptorChains.
        while valid_descs_found {
            valid_descs_found = false;
            // Internal loop processes descriptors and acummulates the pfns in `pfn_buffer`.
            // Breaks out when there is not enough space in `pfn_buffer` to completely process
            // the next descriptor.
            while let Some(head) = queue.pop()? {
                let len = head.len as usize;
                let max_len = MAX_PAGES_IN_DESC * SIZE_OF_U32;
                valid_descs_found = true;

                if !head.is_write_only() && len.is_multiple_of(SIZE_OF_U32) {
                    // Check descriptor pfn count.
                    if len > max_len {
                        error!(
                            "Inflate descriptor has bogus page count {} > {}, skipping.",
                            len / SIZE_OF_U32,
                            MAX_PAGES_IN_DESC
                        );

                        // Skip descriptor.
                        continue;
                    }
                    // Break loop if `pfn_buffer` will be overrun by adding all pfns from current
                    // desc.
                    if MAX_PAGE_COMPACT_BUFFER - pfn_buffer_idx < len / SIZE_OF_U32 {
                        queue.undo_pop();
                        break;
                    }

                    // This is safe, `len` was validated above.
                    for index in (0..len).step_by(SIZE_OF_U32) {
                        let addr = head
                            .addr
                            .checked_add(index as u64)
                            .ok_or(BalloonError::MalformedDescriptor)?;

                        let page_frame_number = mem
                            .read_obj::<u32>(addr)
                            .map_err(|_| BalloonError::MalformedDescriptor)?;

                        self.pfn_buffer[pfn_buffer_idx] = page_frame_number;
                        pfn_buffer_idx += 1;
                    }
                }

                // Acknowledge the receipt of the descriptor.
                // 0 is number of bytes the device has written to memory.
                queue.add_used(head.index, 0)?;
                needs_interrupt = true;
            }

            // Compact pages into ranges.
            let page_ranges = compact_page_frame_numbers(&mut self.pfn_buffer[..pfn_buffer_idx]);
            pfn_buffer_idx = 0;

            // Remove the page ranges.
            for (page_frame_number, range_len) in page_ranges {
                let guest_addr =
                    GuestAddress(u64::from(page_frame_number) << VIRTIO_BALLOON_PFN_SHIFT);

                if let Err(err) = mem.discard_range(
                    guest_addr,
                    usize::try_from(range_len).unwrap() << VIRTIO_BALLOON_PFN_SHIFT,
                ) {
                    error!("Error removing memory range: {:?}", err);
                }
            }
        }
        queue.advance_used_ring_idx();

        if needs_interrupt {
            self.signal_used_queue(INFLATE_INDEX)?;
        }

        Ok(())
    }

    pub(crate) fn process_deflate_queue(&mut self) -> Result<(), BalloonError> {
        self.metrics.deflate_count.inc();

        let queue = &mut self.queues[DEFLATE_INDEX];
        let mut needs_interrupt = false;

        while let Some(head) = queue.pop()? {
            queue.add_used(head.index, 0)?;
            needs_interrupt = true;
        }
        queue.advance_used_ring_idx();

        if needs_interrupt {
            self.signal_used_queue(DEFLATE_INDEX)
        } else {
            Ok(())
        }
    }

    pub(crate) fn process_stats_queue(&mut self) -> Result<(), BalloonError> {
        let Some(idx) = self.stats_queue_idx() else {
            return Err(BalloonError::StatisticsDisabled);
        };
        let mem = &self
            .device_state
            .active_state()
            .ok_or(BalloonError::DeviceNotActive)?
            .mem;
        self.metrics.stats_updates_count.inc();

        while let Some(head) = self.queues[idx].pop()? {
            if let Some(prev_stats_desc) = self.stats_desc_index {
                // We shouldn't ever have an extra buffer if the driver follows
                // the protocol, but return it if we find one.
                error!("balloon: driver is not compliant, more than one stats buffer received");
                self.queues[idx].add_used(prev_stats_desc, 0)?;
                self.queues[idx].advance_used_ring_idx();
                self.signal_used_queue(idx)?;
            }

            // Reject oversized descriptors to prevent a guest from causing
            // excessive iteration on the VMM event loop.
            // We still hold onto the descriptor (via stats_desc_index below)
            // so that the stats request/response protocol is preserved and
            // trigger_stats_update can return it to the guest later.
            if head.len > MAX_STATS_DESC_LEN {
                warn!(
                    "balloon: stats descriptor too large: {} > {}, skipping",
                    head.len, MAX_STATS_DESC_LEN
                );
                self.stats_desc_index = Some(head.index);
                continue;
            }

            for index in (0..head.len).step_by(SIZE_OF_STAT) {
                // Read the address at position `index`. The only case
                // in which this fails is if there is overflow,
                // in which case this descriptor is malformed,
                // so we ignore the rest of it.
                let addr = head
                    .addr
                    .checked_add(u64::from(index))
                    .ok_or(BalloonError::MalformedDescriptor)?;
                let stat = mem
                    .read_obj::<BalloonStat>(addr)
                    .map_err(|_| BalloonError::MalformedDescriptor)?;
                self.latest_stats.update_with_stat(&stat, &self.metrics);
            }

            self.stats_desc_index = Some(head.index);
        }

        Ok(())
    }

    pub(crate) fn process_free_page_hinting_queue(&mut self) -> Result<(), BalloonError> {
        let Some(idx) = self.free_page_hinting_queue_idx() else {
            return Err(BalloonError::HintingNotEnabled);
        };
        let mem = &self
            .device_state
            .active_state()
            .ok_or(BalloonError::DeviceNotActive)?
            .mem;

        let queue = &mut self.queues[idx];
        let host_cmd = self.hinting_state.host_cmd;
        let mut needs_interrupt = false;
        let mut complete = false;

        while let Some(head) = queue.pop()? {
            let mut last_desc = Some(head);
            while let Some(desc) = last_desc {
                last_desc = desc.next_descriptor();

                // Updated cmd_ids are always of length 4
                if desc.len == 4 {
                    complete = false;

                    let cmd = mem
                        .read_obj::<u32>(desc.addr)
                        .map_err(|_| BalloonError::MalformedDescriptor)?;
                    self.hinting_state.guest_cmd = Some(cmd);
                    if cmd == FREE_PAGE_HINT_STOP {
                        complete = true;
                    }

                    // We don't expect this from the driver, but lets treat as a stop
                    if cmd == FREE_PAGE_HINT_DONE {
                        warn!("balloon hinting: Unexpected cmd from guest: {cmd}");
                        complete = true;
                    }

                    continue;
                }

                // If we've requested done we have to discard any in-flight hints
                if host_cmd == FREE_PAGE_HINT_DONE || host_cmd == FREE_PAGE_HINT_STOP {
                    continue;
                }

                let Some(chain_cmd) = self.hinting_state.guest_cmd else {
                    warn!("balloon hinting: received range with no command id.");
                    continue;
                };

                if chain_cmd != host_cmd {
                    info!("balloon hinting: Received chain from previous command ignoring.");
                    continue;
                }

                self.metrics.free_page_hint_count.inc();
                if let Err(err) = mem.discard_range(desc.addr, desc.len as usize) {
                    self.metrics.free_page_hint_fails.inc();
                    error!("balloon hinting: failed to remove range: {err:?}");
                } else {
                    self.metrics.free_page_hint_freed.add(desc.len as u64);
                }
            }

            queue.add_used(head.index, 0)?;
            needs_interrupt = true;
        }

        queue.advance_used_ring_idx();

        if needs_interrupt {
            self.signal_used_queue(idx)?;
        }

        if complete && self.hinting_state.acknowledge_on_finish {
            self.update_free_page_hint_cmd(FREE_PAGE_HINT_DONE)?;
        }

        Ok(())
    }

    pub(crate) fn process_free_page_reporting_queue(&mut self) -> Result<(), BalloonError> {
        let Some(idx) = self.free_page_reporting_queue_idx() else {
            return Ok(());
        };
        let mem = &self
            .device_state
            .active_state()
            .ok_or(BalloonError::DeviceNotActive)?
            .mem;

        let queue = &mut self.queues[idx];
        let mut needs_interrupt = false;

        while let Some(head) = queue.pop()? {
            let mut last_desc = Some(head);
            while let Some(desc) = last_desc {
                self.metrics.free_page_report_count.inc();
                if let Err(err) = mem.discard_range(desc.addr, desc.len as usize) {
                    self.metrics.free_page_report_fails.inc();
                    error!("balloon: failed to remove range: {err:?}");
                } else {
                    self.metrics.free_page_report_freed.add(desc.len as u64);
                }
                last_desc = desc.next_descriptor();
            }

            queue.add_used(head.index, 0)?;
            needs_interrupt = true;
        }

        queue.advance_used_ring_idx();

        if needs_interrupt {
            self.signal_used_queue(idx)?;
        }

        Ok(())
    }

    pub(crate) fn signal_used_queue(&self, qidx: usize) -> Result<(), BalloonError> {
        self.interrupt_trigger()
            .trigger(VirtioInterruptType::Queue(
                qidx.try_into()
                    .unwrap_or_else(|_| panic!("balloon: invalid queue id: {qidx}")),
            ))
            .map_err(|err| {
                self.metrics.event_fails.inc();
                BalloonError::InterruptError(err)
            })
    }

    /// Process device virtio queue(s).
    pub fn process_virtio_queues(&mut self) -> Result<(), InvalidAvailIdx> {
        if let Err(BalloonError::InvalidAvailIdx(err)) = self.process_inflate() {
            return Err(err);
        }
        if let Err(BalloonError::InvalidAvailIdx(err)) = self.process_deflate_queue() {
            return Err(err);
        }

        if self.free_page_hinting_negotiated()
            && let Err(BalloonError::InvalidAvailIdx(err)) = self.process_free_page_hinting_queue()
        {
            return Err(err);
        }

        if self.free_page_reporting_negotiated()
            && let Err(BalloonError::InvalidAvailIdx(err)) =
                self.process_free_page_reporting_queue()
        {
            return Err(err);
        }

        // Under fuzzing, also process the stats queue since we can't use the timer-driven path.
        #[cfg(feature = "fuzzing")]
        if self.stats_negotiated() {
            _ = self.process_stats_queue();
        }

        Ok(())
    }

    fn trigger_stats_update(&mut self) -> Result<(), BalloonError> {
        let Some(idx) = self.stats_queue_idx() else {
            return Ok(());
        };
        // The communication is driven by the device by using the buffer
        // and sending a used buffer notification
        if let Some(index) = self.stats_desc_index.take() {
            self.queues[idx].add_used(index, 0)?;
            self.queues[idx].advance_used_ring_idx();
            self.signal_used_queue(idx)
        } else {
            error!("Failed to update balloon stats, missing descriptor.");
            Ok(())
        }
    }

    /// Update the target size of the balloon.
    pub fn update_size(&mut self, amount_mib: u32) -> Result<(), BalloonError> {
        if self.is_activated() {
            let mem = &self.device_state.active_state().unwrap().mem;
            // The balloon cannot have a target size greater than the size of
            // the guest memory.
            if u64::from(amount_mib) > mem_size_mib(mem) {
                return Err(BalloonError::TooMuchMemoryRequested(amount_mib));
            }
            self.config_space.num_pages = mib_to_pages(amount_mib)?;
            self.interrupt_trigger()
                .trigger(VirtioInterruptType::Config)
                .map_err(BalloonError::InterruptError)
        } else {
            Err(BalloonError::DeviceNotActive)
        }
    }

    /// Whether free page hinting is configured (offered) on this device.
    pub fn free_page_hinting(&self) -> bool {
        self.avail_features & (1u64 << VIRTIO_BALLOON_F_FREE_PAGE_HINTING) != 0
    }

    /// Whether free page reporting is configured (offered) on this device.
    pub fn free_page_reporting(&self) -> bool {
        self.avail_features & (1u64 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING) != 0
    }

    /// Whether the driver negotiated `VIRTIO_BALLOON_F_STATS_VQ`.
    pub(crate) fn stats_negotiated(&self) -> bool {
        self.has_feature(u64::from(VIRTIO_BALLOON_F_STATS_VQ))
    }

    /// Whether the driver negotiated `VIRTIO_BALLOON_F_FREE_PAGE_HINTING`.
    pub(crate) fn free_page_hinting_negotiated(&self) -> bool {
        self.has_feature(u64::from(VIRTIO_BALLOON_F_FREE_PAGE_HINTING))
    }

    /// Whether the driver negotiated `VIRTIO_BALLOON_F_FREE_PAGE_REPORTING`.
    pub(crate) fn free_page_reporting_negotiated(&self) -> bool {
        self.has_feature(u64::from(VIRTIO_BALLOON_F_FREE_PAGE_REPORTING))
    }

    /// Number of virtqueues negotiated by the driver (mandatory inflate/deflate
    /// queues plus any negotiated optional queues).
    pub(crate) fn num_negotiated_queues(&self) -> usize {
        BALLOON_MIN_NUM_QUEUES
            + usize::from(self.stats_negotiated())
            + usize::from(self.free_page_hinting_negotiated())
            + usize::from(self.free_page_reporting_negotiated())
    }

    /// Index of the statistics virtqueue, if negotiated by the driver.
    pub(crate) fn stats_queue_idx(&self) -> Option<usize> {
        self.stats_negotiated().then_some(STATS_INDEX)
    }

    /// Index of the free page hinting virtqueue, if negotiated by the driver.
    pub(crate) fn free_page_hinting_queue_idx(&self) -> Option<usize> {
        self.free_page_hinting_negotiated()
            .then_some(BALLOON_MIN_NUM_QUEUES + usize::from(self.stats_negotiated()))
    }

    /// Index of the free page reporting virtqueue, if negotiated by the driver.
    pub(crate) fn free_page_reporting_queue_idx(&self) -> Option<usize> {
        self.free_page_reporting_negotiated().then_some(
            BALLOON_MIN_NUM_QUEUES
                + usize::from(self.stats_negotiated())
                + usize::from(self.free_page_hinting_negotiated()),
        )
    }

    /// Update the statistics polling interval.
    pub fn update_stats_polling_interval(&mut self, interval_s: u16) -> Result<(), BalloonError> {
        if self.stats_polling_interval_s == interval_s {
            return Ok(());
        }

        if self.stats_polling_interval_s == 0 || interval_s == 0 {
            return Err(BalloonError::StatisticsStateChange);
        }

        self.stats_polling_interval_s = interval_s;

        if self.is_activated() && self.stats_negotiated() {
            self.trigger_stats_update()?;
            self.update_timer_state();
        }

        Ok(())
    }

    pub fn update_timer_state(&mut self) {
        let duration = Duration::from_secs(self.stats_polling_interval_s as u64);
        self.stats_timer.arm(duration, Some(duration));
    }

    /// Obtain the number of 4K pages the device is currently holding.
    pub fn num_pages(&self) -> u32 {
        self.config_space.num_pages
    }

    /// Obtain the size of 4K pages the device is currently holding in MIB.
    pub fn size_mb(&self) -> u32 {
        pages_to_mib(self.config_space.num_pages)
    }

    pub fn deflate_on_oom(&self) -> bool {
        self.avail_features & (1u64 << VIRTIO_BALLOON_F_DEFLATE_ON_OOM) != 0
    }

    pub fn stats_polling_interval_s(&self) -> u16 {
        self.stats_polling_interval_s
    }

    /// Retrieve latest stats for the balloon device.
    pub fn latest_stats(&mut self) -> Result<BalloonStats, BalloonError> {
        if self.stats_enabled() {
            self.latest_stats.target_pages = self.config_space.num_pages;
            self.latest_stats.actual_pages = self.config_space.actual_pages;
            self.latest_stats.target_mib = pages_to_mib(self.latest_stats.target_pages);
            self.latest_stats.actual_mib = pages_to_mib(self.latest_stats.actual_pages);
            Ok(self.latest_stats)
        } else {
            Err(BalloonError::StatisticsDisabled)
        }
    }

    fn check_hinting_active(&self) -> Result<(), BalloonError> {
        if !self.free_page_hinting() {
            return Err(BalloonError::HintingNotEnabled);
        }
        if !self.is_activated() {
            return Err(BalloonError::DeviceNotActive);
        }
        if !self.free_page_hinting_negotiated() {
            return Err(BalloonError::HintingNotEnabled);
        }
        Ok(())
    }

    /// Update the free page hinting cmd
    pub fn update_free_page_hint_cmd(&mut self, cmd_id: u32) -> Result<(), BalloonError> {
        self.check_hinting_active()?;

        self.hinting_state.host_cmd = cmd_id;
        self.config_space.free_page_hint_cmd_id = cmd_id;
        self.interrupt_trigger()
            .trigger(VirtioInterruptType::Config)
            .map_err(BalloonError::InterruptError)
    }

    /// Starts a hinting run by setting the cmd_id to a new value.
    pub(crate) fn start_hinting(&mut self, cmd: StartHintingCmd) -> Result<(), BalloonError> {
        self.check_hinting_active()?;

        let mut cmd_id = self.hinting_state.last_cmd_id.wrapping_add(1);
        // 0 and 1 are reserved and cannot be used to start a hinting run
        if cmd_id <= 1 {
            cmd_id = 2;
        }

        self.hinting_state.acknowledge_on_finish = cmd.acknowledge_on_stop;
        self.hinting_state.last_cmd_id = cmd_id;
        self.update_free_page_hint_cmd(cmd_id)
    }

    /// Return the status of the hinting including the last command we sent to the driver
    /// and the last cmd sent from the driver
    pub(crate) fn get_hinting_status(&self) -> Result<HintingStatus, BalloonError> {
        if !self.free_page_hinting()
            || (self.is_activated() && !self.free_page_hinting_negotiated())
        {
            return Err(BalloonError::HintingNotEnabled);
        }

        Ok(HintingStatus {
            host_cmd: self.hinting_state.host_cmd,
            guest_cmd: self.hinting_state.guest_cmd,
        })
    }

    /// Stops the hinting run allowing the guest to reclaim hinted pages
    pub(crate) fn stop_hinting(&mut self) -> Result<(), BalloonError> {
        self.check_hinting_active()?;

        self.update_free_page_hint_cmd(FREE_PAGE_HINT_DONE)
    }

    /// Return the config of the balloon device.
    pub fn config(&self) -> BalloonConfig {
        BalloonConfig {
            amount_mib: self.size_mb(),
            deflate_on_oom: self.deflate_on_oom(),
            stats_polling_interval_s: self.stats_polling_interval_s(),
            free_page_hinting: self.free_page_hinting(),
            free_page_reporting: self.free_page_reporting(),
        }
    }

    /// Whether statistics polling is configured (offered) on this device.
    pub(crate) fn stats_enabled(&self) -> bool {
        self.stats_polling_interval_s > 0
    }

    pub(crate) fn set_stats_desc_index(&mut self, stats_desc_index: Option<u16>) {
        self.stats_desc_index = stats_desc_index;
    }
}

impl VirtioDevice for Balloon {
    impl_device_type!(VirtioDeviceType::Balloon);

    fn id(&self) -> &str {
        BALLOON_DEV_ID
    }

    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
    }

    fn num_queues(&self) -> usize {
        self.queues.len()
    }

    fn queue_config(&self, index: usize) -> Option<&QueueConfig> {
        self.queues.get(index).map(|queue| &queue.config)
    }

    fn queue_config_mut(&mut self, index: usize) -> Option<&mut QueueConfig> {
        self.queues.get_mut(index).map(|queue| &mut queue.config)
    }

    fn queue_event(&self, index: usize) -> Option<&EventFd> {
        self.queue_evts.get(index)
    }

    fn interrupt_trigger(&self) -> &dyn VirtioInterrupt {
        self.device_state
            .active_state()
            .expect("Device is not activated")
            .interrupt
            .deref()
    }

    fn config_as_bytes(&self) -> &[u8] {
        self.config_space.as_slice()
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        let config_space_bytes = self.config_space.as_mut_slice();
        let start = usize::try_from(offset).ok();
        let end = start.and_then(|s| s.checked_add(data.len()));
        let Some(dst) = start
            .zip(end)
            .and_then(|(start, end)| config_space_bytes.get_mut(start..end))
        else {
            warn!(
                "virtio-balloon: guest driver attempted to write device config out of bounds \
                 (offset={:#x}, len={:#x})",
                offset,
                data.len()
            );
            return;
        };

        dst.copy_from_slice(data);
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: Arc<dyn VirtioInterrupt>,
    ) -> Result<(), ActivateError> {
        assert!(!self.is_activated());

        // Only initialize the mandatory queues (inflate/deflate) and optional
        // queues whose features were negotiated by the driver.
        let num_queues = self.num_negotiated_queues();
        debug_assert!(num_queues <= self.queues.len());
        for q in &mut self.queues[..num_queues] {
            q.initialize(&mem)
                .map_err(ActivateError::QueueMemoryError)?;
        }

        self.device_state = DeviceState::Activated(ActiveState { mem, interrupt });
        if self.activate_evt.write(1).is_err() {
            self.metrics.activate_fails.inc();
            self.device_state = DeviceState::Inactive;
            return Err(ActivateError::EventFd);
        }

        // Keep unnegotiated queue slots reset so snapshot persistence never
        // tries to restore a queue that was not negotiated.
        for q in &mut self.queues[num_queues..] {
            q.reset();
        }

        if self.stats_negotiated() {
            self.update_timer_state();
        }

        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn deactivate(&mut self) {
        self.device_state = DeviceState::Inactive;
    }

    fn _reset(&mut self) -> bool {
        self.config_space.actual_pages = 0;
        self.config_space.free_page_hint_cmd_id = FREE_PAGE_HINT_STOP;
        self.stats_timer.arm(Duration::ZERO, None);
        self.stats_desc_index = None;
        self.latest_stats = BalloonStats::default();
        self.hinting_state = Default::default();
        true
    }

    fn reset_queues(&mut self) {
        self.queues.iter_mut().for_each(Queue::reset);
    }

    fn commit_dirty(&self) {
        for queue in &self.queues {
            queue.commit_dirty();
        }
    }

    fn notify_queue_events(&mut self) {
        info!("[{}] notifying queues", self.label());
        for (i, eventfd) in self
            .queue_evts
            .iter()
            .take(self.num_negotiated_queues())
            .enumerate()
        {
            if let Err(err) = eventfd.write(1) {
                error!("[{}] error notifying queue {}: {}", self.label(), i, err);
            }
        }
    }

    fn kick(&mut self) {
        if self.is_activated() {
            if self.free_page_hinting_negotiated() {
                info!("[{}] resetting free page hinting to DONE", self.label());
                if let Err(err) = self.update_free_page_hint_cmd(FREE_PAGE_HINT_DONE) {
                    error!(
                        "[{}] failed to reset free page hinting: {err}",
                        self.label()
                    );
                }
            }
            self.notify_queue_events();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use itertools::iproduct;
    use vmm_sys_util::eventfd::EFD_NONBLOCK;

    use super::super::BALLOON_CONFIG_SPACE_SIZE;
    use super::*;
    use crate::align_up;
    use crate::arch::host_page_size;
    use crate::devices::virtio::balloon::report_balloon_event_fail;
    use crate::devices::virtio::balloon::test_utils::{
        check_request_completion, invoke_handler_for_queue_event, set_request,
    };
    use crate::devices::virtio::device_status;
    use crate::devices::virtio::queue::{QueueError, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
    use crate::devices::virtio::test_utils::test::{
        VirtioTestDevice, VirtioTestHelper, create_virtio_mem,
    };
    use crate::devices::virtio::test_utils::{VirtQueue, default_interrupt, default_mem};
    use crate::devices::virtio::transport::mmio::{IrqTrigger, MmioTransport};
    use crate::test_utils::single_region_mem;
    use crate::vstate::bus::BusDevice;
    use crate::vstate::memory::GuestAddress;

    impl VirtioTestDevice for Balloon {
        fn set_queues(&mut self, queues: Vec<Queue>) {
            self.queues = queues;
        }

        fn num_queues_supported(&self) -> usize {
            let mut idx = STATS_INDEX;

            if self.stats_polling_interval_s > 0 {
                idx += 1;
            }

            if self.free_page_hinting() {
                idx += 1;
            }

            if self.free_page_reporting() {
                idx += 1;
            }

            idx
        }
    }

    impl Balloon {
        pub(crate) fn set_queue(&mut self, idx: usize, q: Queue) {
            self.queues[idx] = q;
        }

        pub(crate) fn actual_pages(&self) -> u32 {
            self.config_space.actual_pages
        }

        pub fn update_num_pages(&mut self, num_pages: u32) {
            self.config_space.num_pages = num_pages;
        }

        pub fn update_actual_pages(&mut self, actual_pages: u32) {
            self.config_space.actual_pages = actual_pages;
        }
    }

    #[test]
    fn test_queue_accessors() {
        // With stats, hinting and reporting, so every optional queue is present.
        let mut balloon = Balloon::new(0, false, 1, true, true).unwrap();
        crate::devices::virtio::test_utils::check_queue_accessors(&mut balloon);
    }

    #[test]
    fn test_balloon_stat_size() {
        assert_eq!(SIZE_OF_STAT, 10);
    }

    #[test]
    fn test_update_balloon_stats() {
        // Test all feature combinations.
        let mut stats = BalloonStats {
            target_pages: 5120,
            actual_pages: 2560,
            target_mib: 20,
            actual_mib: 10,
            swap_in: Some(0),
            swap_out: Some(0),
            major_faults: Some(0),
            minor_faults: Some(0),
            free_memory: Some(0),
            total_memory: Some(0),
            available_memory: Some(0),
            disk_caches: Some(0),
            hugetlb_allocations: Some(0),
            hugetlb_failures: Some(0),
            oom_kill: None,
            alloc_stall: None,
            async_scan: None,
            direct_scan: None,
            async_reclaim: None,
            direct_reclaim: None,
        };

        let mut stat = BalloonStat {
            tag: VIRTIO_BALLOON_S_SWAP_IN,
            val: 1,
        };
        let metrics = Arc::new(BalloonDeviceMetrics::default());

        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.swap_in, Some(1));
        stat.tag = VIRTIO_BALLOON_S_SWAP_OUT;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.swap_out, Some(1));
        stat.tag = VIRTIO_BALLOON_S_MAJFLT;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.major_faults, Some(1));
        stat.tag = VIRTIO_BALLOON_S_MINFLT;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.minor_faults, Some(1));
        stat.tag = VIRTIO_BALLOON_S_MEMFREE;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.free_memory, Some(1));
        stat.tag = VIRTIO_BALLOON_S_MEMTOT;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.total_memory, Some(1));
        stat.tag = VIRTIO_BALLOON_S_AVAIL;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.available_memory, Some(1));
        stat.tag = VIRTIO_BALLOON_S_CACHES;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.disk_caches, Some(1));
        stat.tag = VIRTIO_BALLOON_S_HTLB_PGALLOC;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.hugetlb_allocations, Some(1));
        stat.tag = VIRTIO_BALLOON_S_HTLB_PGFAIL;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.hugetlb_failures, Some(1));
        stat.tag = VIRTIO_BALLOON_S_OOM_KILL;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.oom_kill, Some(1));
        stat.tag = VIRTIO_BALLOON_S_ALLOC_STALL;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.alloc_stall, Some(1));
        stat.tag = VIRTIO_BALLOON_S_ASYNC_SCAN;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.async_scan, Some(1));
        stat.tag = VIRTIO_BALLOON_S_DIRECT_SCAN;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.direct_scan, Some(1));
        stat.tag = VIRTIO_BALLOON_S_ASYNC_RECLAIM;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.async_reclaim, Some(1));
        stat.tag = VIRTIO_BALLOON_S_DIRECT_RECLAIM;
        stats.update_with_stat(&stat, &metrics);
        assert_eq!(stats.direct_reclaim, Some(1));
    }

    #[test]
    fn test_virtio_features() {
        // Test all feature combinations.
        let combinations = iproduct!(
            &[true, false], // Reporitng
            &[true, false], // Hinting
            &[true, false], // Deflate
            &[0, 1]         // Interval
        );

        for (reporting, hinting, deflate_on_oom, stats_interval) in combinations {
            let mut balloon =
                Balloon::new(0, *deflate_on_oom, *stats_interval, *hinting, *reporting).unwrap();
            assert_eq!(balloon.device_type(), VirtioDeviceType::Balloon);

            let features: u64 = (1u64 << VIRTIO_F_VERSION_1)
                | (u64::from(*deflate_on_oom) << VIRTIO_BALLOON_F_DEFLATE_ON_OOM)
                | ((u64::from(*reporting)) << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING)
                | ((u64::from(*hinting)) << VIRTIO_BALLOON_F_FREE_PAGE_HINTING)
                | ((u64::from(*stats_interval)) << VIRTIO_BALLOON_F_STATS_VQ);

            assert_eq!(
                balloon.avail_features_by_page(0),
                (features & 0xFFFFFFFF) as u32
            );
            assert_eq!(balloon.avail_features_by_page(1), (features >> 32) as u32);
            for i in 2..10 {
                assert_eq!(balloon.avail_features_by_page(i), 0u32);
            }

            for i in 0..10 {
                balloon.ack_features_by_page(i, u32::MAX);
            }
            // Only present features should be acknowledged.
            assert_eq!(balloon.acked_features, features);
        }
    }

    #[test]
    fn test_config_as_bytes() {
        let balloon = Balloon::new(0x10, true, 0, false, false).unwrap();

        let cfg = BalloonConfig {
            amount_mib: 16,
            deflate_on_oom: true,
            stats_polling_interval_s: 0,
            free_page_hinting: false,
            free_page_reporting: false,
        };
        assert_eq!(balloon.config(), cfg);

        let config = balloon.config_as_bytes();
        assert_eq!(config.len(), BALLOON_CONFIG_SPACE_SIZE);
        // The first 4 bytes are num_pages (LE), the last 4 bytes are actual_pages.
        // 0x10 MB = 0x1000 pages.
        let expected: [u8; BALLOON_CONFIG_SPACE_SIZE] = [
            0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(config, expected);
    }

    #[test]
    fn test_virtio_write_config() {
        let mut balloon = Balloon::new(0, true, 0, false, false).unwrap();

        let expected_config_space: [u8; BALLOON_CONFIG_SPACE_SIZE] = [
            0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        balloon.write_config(0, &expected_config_space);

        let mut actual_config_space = [0u8; BALLOON_CONFIG_SPACE_SIZE];
        balloon.read_config(0, &mut actual_config_space);
        assert_eq!(actual_config_space, expected_config_space);

        // Invalid write.
        let new_config_space = [
            0xd, 0xe, 0xa, 0xd, 0xb, 0xe, 0xe, 0xf, 0x00, 0x00, 0x00, 0x00,
        ];
        balloon.write_config(5, &new_config_space);
        // Make sure nothing got written.
        balloon.read_config(0, &mut actual_config_space);
        assert_eq!(actual_config_space, expected_config_space);

        // Large offset that may cause an overflow.
        balloon.write_config(u64::MAX, &new_config_space);
        // Make sure nothing got written.
        balloon.read_config(0, &mut actual_config_space);
        assert_eq!(actual_config_space, expected_config_space);
    }

    #[test]
    fn test_free_page_hinting_config() {
        let mut balloon = Balloon::new(0, true, 0, true, false).unwrap();
        let avail = balloon.avail_features();
        balloon.set_acked_features(avail);
        let mem = default_mem();
        let interrupt = default_interrupt();
        let infq = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, infq.create_queue());
        balloon.set_queue(DEFLATE_INDEX, infq.create_queue());
        balloon.set_queue(
            balloon.free_page_hinting_queue_idx().unwrap(),
            infq.create_queue(),
        );
        balloon.activate(mem.clone(), interrupt).unwrap();

        let expected_config_space: [u8; BALLOON_CONFIG_SPACE_SIZE] = [
            0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        balloon.write_config(0, &expected_config_space);

        let mut actual_config_space = [0u8; BALLOON_CONFIG_SPACE_SIZE];
        balloon.read_config(0, &mut actual_config_space);
        assert_eq!(actual_config_space, expected_config_space);

        // We expect the cmd_id to be set to 2 now
        balloon.start_hinting(Default::default()).unwrap();

        let expected_config_space: [u8; BALLOON_CONFIG_SPACE_SIZE] = [
            0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        ];
        let mut actual_config_space = [0u8; BALLOON_CONFIG_SPACE_SIZE];
        balloon.read_config(0, &mut actual_config_space);
        assert_eq!(actual_config_space, expected_config_space);

        // We expect the cmd_id to be set to 1
        balloon.stop_hinting().unwrap();

        let expected_config_space: [u8; BALLOON_CONFIG_SPACE_SIZE] = [
            0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        let mut actual_config_space = [0u8; BALLOON_CONFIG_SPACE_SIZE];
        balloon.read_config(0, &mut actual_config_space);
        assert_eq!(actual_config_space, expected_config_space);

        // We expect the cmd_id to be bumped up to 3 now
        balloon.start_hinting(Default::default()).unwrap();

        let expected_config_space: [u8; BALLOON_CONFIG_SPACE_SIZE] = [
            0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
        ];
        let mut actual_config_space = [0u8; BALLOON_CONFIG_SPACE_SIZE];
        balloon.read_config(0, &mut actual_config_space);
        assert_eq!(actual_config_space, expected_config_space);
    }

    #[test]
    fn test_invalid_request() {
        let mut balloon = Balloon::new(0, true, 0, false, false).unwrap();
        let mem = default_mem();
        let interrupt = default_interrupt();
        // Only initialize the inflate queue to demonstrate invalid request handling.
        let infq = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, infq.create_queue());
        balloon.set_queue(DEFLATE_INDEX, infq.create_queue());
        balloon.activate(mem.clone(), interrupt).unwrap();

        // Fill the second page with non-zero bytes.
        for i in 0..0x1000 {
            mem.write_obj::<u8>(1, GuestAddress((1 << 12) + i)).unwrap();
        }

        // Will write the page frame number of the affected frame at this
        // arbitrary address in memory.
        let page_addr = 0x10;

        // Invalid case: the descriptor is write-only.
        {
            mem.write_obj::<u32>(0x1, GuestAddress(page_addr)).unwrap();
            set_request(
                &infq,
                0,
                page_addr,
                SIZE_OF_U32.try_into().unwrap(),
                VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE,
            );

            invoke_handler_for_queue_event(&mut balloon, INFLATE_INDEX);
            check_request_completion(&infq, 0);

            // Check that the page was not zeroed.
            for i in 0..0x1000 {
                assert_eq!(mem.read_obj::<u8>(GuestAddress((1 << 12) + i)).unwrap(), 1);
            }
        }

        // Invalid case: descriptor len is not a multiple of 'SIZE_OF_U32'.
        {
            mem.write_obj::<u32>(0x1, GuestAddress(page_addr)).unwrap();
            set_request(
                &infq,
                1,
                page_addr,
                u32::try_from(SIZE_OF_U32).unwrap() + 1,
                VIRTQ_DESC_F_NEXT,
            );

            invoke_handler_for_queue_event(&mut balloon, INFLATE_INDEX);
            check_request_completion(&infq, 1);

            // Check that the page was not zeroed.
            for i in 0..0x1000 {
                assert_eq!(mem.read_obj::<u8>(GuestAddress((1 << 12) + i)).unwrap(), 1);
            }
        }
    }

    #[test]
    fn test_inflate() {
        let mut balloon = Balloon::new(0, true, 0, false, false).unwrap();
        let mem = default_mem();
        let interrupt = default_interrupt();
        let infq = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, infq.create_queue());
        balloon.set_queue(DEFLATE_INDEX, infq.create_queue());
        balloon.activate(mem.clone(), interrupt).unwrap();

        // Fill the third page with non-zero bytes.
        for i in 0..0x1000 {
            mem.write_obj::<u8>(1, GuestAddress((1 << 12) + i)).unwrap();
        }

        // Will write the page frame number of the affected frame at this
        // arbitrary address in memory.
        let page_addr = 0x10;

        // Error case: the request is well-formed, but we forgot
        // to trigger the inflate event queue.
        {
            mem.write_obj::<u32>(0x1, GuestAddress(page_addr)).unwrap();
            set_request(
                &infq,
                0,
                page_addr,
                SIZE_OF_U32.try_into().unwrap(),
                VIRTQ_DESC_F_NEXT,
            );

            balloon
                .process_inflate_queue_event()
                .unwrap_or_else(|e| report_balloon_event_fail(e, &balloon.metrics));
            assert_eq!(balloon.metrics.event_fails.count(), 1);
            // Verify that nothing got processed.
            assert_eq!(infq.used.idx.get(), 0);

            // Check that the page was not zeroed.
            for i in 0..0x1000 {
                assert_eq!(mem.read_obj::<u8>(GuestAddress((1 << 12) + i)).unwrap(), 1);
            }
        }

        // Test the happy case.
        {
            mem.write_obj::<u32>(0x1, GuestAddress(page_addr)).unwrap();
            set_request(
                &infq,
                0,
                page_addr,
                SIZE_OF_U32.try_into().unwrap(),
                VIRTQ_DESC_F_NEXT,
            );

            invoke_handler_for_queue_event(&mut balloon, INFLATE_INDEX);
            assert_eq!(balloon.metrics.inflate_count.count(), 1);
            check_request_completion(&infq, 0);

            // Check that the page was zeroed.
            for i in 0..0x1000 {
                assert_eq!(mem.read_obj::<u8>(GuestAddress((1 << 12) + i)).unwrap(), 0);
            }
        }
    }

    #[test]
    fn test_deflate() {
        let mut balloon = Balloon::new(0, true, 0, false, false).unwrap();
        let mem = default_mem();
        let interrupt = default_interrupt();
        let defq = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, defq.create_queue());
        balloon.set_queue(DEFLATE_INDEX, defq.create_queue());
        balloon.activate(mem.clone(), interrupt).unwrap();

        let page_addr = 0x10;

        // Error case: forgot to trigger deflate event queue.
        {
            set_request(
                &defq,
                0,
                page_addr,
                SIZE_OF_U32.try_into().unwrap(),
                VIRTQ_DESC_F_NEXT,
            );
            balloon
                .process_deflate_queue_event()
                .unwrap_or_else(|e| report_balloon_event_fail(e, &balloon.metrics));
            assert_eq!(balloon.metrics.event_fails.count(), 1);
            // Verify that nothing got processed.
            assert_eq!(defq.used.idx.get(), 0);
        }

        // Happy case.
        {
            set_request(
                &defq,
                1,
                page_addr,
                SIZE_OF_U32.try_into().unwrap(),
                VIRTQ_DESC_F_NEXT,
            );
            invoke_handler_for_queue_event(&mut balloon, DEFLATE_INDEX);
            assert_eq!(balloon.metrics.deflate_count.count(), 1);
            check_request_completion(&defq, 1);
        }
    }

    #[test]
    fn test_stats() {
        let mut balloon = Balloon::new(0, true, 1, false, false).unwrap();
        let avail = balloon.avail_features();
        balloon.set_acked_features(avail);
        let mem = default_mem();
        let interrupt = default_interrupt();
        let statsq = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, statsq.create_queue());
        balloon.set_queue(DEFLATE_INDEX, statsq.create_queue());
        balloon.set_queue(STATS_INDEX, statsq.create_queue());
        balloon.activate(mem.clone(), interrupt).unwrap();

        let page_addr = 0x100;

        // Error case: forgot to trigger stats event queue.
        {
            set_request(
                &statsq,
                0,
                0x1000,
                SIZE_OF_STAT.try_into().unwrap(),
                VIRTQ_DESC_F_NEXT,
            );
            balloon
                .process_stats_queue_event()
                .unwrap_or_else(|e| report_balloon_event_fail(e, &balloon.metrics));
            assert_eq!(balloon.metrics.event_fails.count(), 1);
            // Verify that nothing got processed.
            assert_eq!(statsq.used.idx.get(), 0);
        }

        // Happy case.
        {
            let swap_out_stat = BalloonStat {
                tag: VIRTIO_BALLOON_S_SWAP_OUT,
                val: 0x1,
            };
            let mem_free_stat = BalloonStat {
                tag: VIRTIO_BALLOON_S_MEMFREE,
                val: 0x5678,
            };

            // Write the stats in memory.
            mem.write_obj::<BalloonStat>(swap_out_stat, GuestAddress(page_addr))
                .unwrap();
            mem.write_obj::<BalloonStat>(
                mem_free_stat,
                GuestAddress(page_addr + SIZE_OF_STAT as u64),
            )
            .unwrap();

            set_request(
                &statsq,
                0,
                page_addr,
                2 * u32::try_from(SIZE_OF_STAT).unwrap(),
                VIRTQ_DESC_F_NEXT,
            );

            // Trigger the queue event.
            balloon.queue_event(STATS_INDEX).unwrap().write(1).unwrap();
            balloon.process_stats_queue_event().unwrap();
            assert_eq!(balloon.metrics.stats_updates_count.count(), 1);

            // Don't check for completion yet.
            let stats = balloon.latest_stats().unwrap();
            let expected_stats = BalloonStats {
                swap_out: Some(0x1),
                free_memory: Some(0x5678),
                ..BalloonStats::default()
            };
            assert_eq!(stats, expected_stats);

            // Wait for the timer to expire, although as it is non-blocking
            // we could just process the timer event and it would not
            // return an error.
            std::thread::sleep(Duration::from_secs(1));
            // Trigger the timer event, which consumes the stats
            // descriptor index and signals the used queue.
            assert!(balloon.stats_desc_index.is_some());
            balloon.process_stats_timer_event().unwrap();
            assert!(balloon.stats_desc_index.is_none());

            assert!(
                balloon
                    .interrupt_trigger()
                    .has_pending_interrupt(VirtioInterruptType::Queue(
                        STATS_INDEX.try_into().unwrap()
                    ))
            );
            assert_eq!(balloon.metrics.event_fails.count(), 1);
        }
    }

    #[test]
    fn test_process_reporting() {
        let mem = create_virtio_mem();
        let mut balloon = Balloon::new(0, true, 0, false, true).unwrap();
        let avail = balloon.avail_features();
        balloon.set_acked_features(avail);
        let mut th = VirtioTestHelper::<Balloon>::new(&mem, balloon);

        th.activate_device(&mem);

        let page_size = host_page_size() as u64;

        // This has to be u32 for the scatter gather
        #[allow(clippy::cast_possible_truncation)]
        let page_size_chain = page_size as u32;
        let reporting_idx = th.device().free_page_reporting_queue_idx().unwrap();

        let safe_addr = align_up!(th.data_address(), page_size);

        th.add_scatter_gather(reporting_idx, &[(0, safe_addr, page_size_chain, 0)]);
        invoke_handler_for_queue_event(&mut th.device(), reporting_idx);
        assert_eq!(
            th.device().metrics.free_page_report_freed.count(),
            page_size
        );

        // Test with multiple items
        th.add_scatter_gather(
            reporting_idx,
            &[
                (0, safe_addr, page_size_chain, 0),
                (1, safe_addr + page_size, page_size_chain, 0),
                (2, safe_addr + (page_size * 2), page_size_chain, 0),
            ],
        );

        invoke_handler_for_queue_event(&mut th.device(), reporting_idx);
        assert_eq!(
            th.device().metrics.free_page_report_freed.count(),
            page_size * 4
        );

        // Test with unaligned length
        th.add_scatter_gather(reporting_idx, &[(1, safe_addr + 1, page_size_chain, 0)]);

        invoke_handler_for_queue_event(&mut th.device(), reporting_idx);
        assert_eq!(th.device().metrics.free_page_report_fails.count(), 1);
    }

    struct HintingTestHelper<'a> {
        mem: &'a GuestMemoryMmap,
        th: VirtioTestHelper<'a, Balloon>,
        page_size: u64,
        page_size_chain: u32,
        hinting_idx: usize,
        safe_addr: u64,
    }

    impl<'a> HintingTestHelper<'a> {
        fn new(mem: &'a GuestMemoryMmap) -> Self {
            let mut balloon = Balloon::new(0, true, 0, true, true).unwrap();
            let avail = balloon.avail_features();
            balloon.set_acked_features(avail);
            let mut th = VirtioTestHelper::<Balloon>::new(mem, balloon);
            th.activate_device(mem);

            let page_size = host_page_size() as u64;
            let hinting_idx = th.device().free_page_hinting_queue_idx().unwrap();
            let safe_addr = align_up!(th.data_address(), page_size);

            // Ack the config set on start
            th.device()
                .interrupt_trigger()
                .ack_interrupt(VirtioInterruptType::Config);

            Self {
                mem,
                th,
                page_size,
                hinting_idx,
                // This has to be u32 for the scatter gather
                #[allow(clippy::cast_possible_truncation)]
                page_size_chain: page_size as u32,
                safe_addr,
            }
        }

        fn start_hinting(&mut self, cmd: Option<StartHintingCmd>) {
            let cmd = cmd.unwrap_or_default();
            self.th.device().start_hinting(cmd).unwrap();
            assert!(
                self.th
                    .device()
                    .interrupt_trigger()
                    .has_pending_interrupt(VirtioInterruptType::Config)
            );
            self.th
                .device()
                .interrupt_trigger()
                .ack_interrupt(VirtioInterruptType::Config);
        }

        fn send_stop(&mut self, cmd: Option<u32>, expected: u64) {
            let cmd = cmd.unwrap_or(FREE_PAGE_HINT_STOP);

            self.mem
                .write_obj(cmd, GuestAddress::new(self.safe_addr))
                .unwrap();
            self.th.add_scatter_gather(
                self.hinting_idx,
                &[
                    (0, self.safe_addr, 4, VIRTQ_DESC_F_WRITE),
                    (
                        1,
                        self.safe_addr + self.page_size,
                        self.page_size_chain,
                        VIRTQ_DESC_F_WRITE,
                    ),
                ],
            );
            self.th.device().process_free_page_hinting_queue().unwrap();
            assert_eq!(
                self.th.device().metrics.free_page_hint_freed.count(),
                expected
            );
            self.th
                .device()
                .interrupt_trigger()
                .ack_interrupt(VirtioInterruptType::Queue(
                    self.hinting_idx.try_into().unwrap(),
                ));
            self.th
                .device()
                .interrupt_trigger()
                .ack_interrupt(VirtioInterruptType::Config);
        }

        fn test_hinting(&mut self, cmd: Option<u32>, expected: u64) {
            let payload = match cmd {
                Some(c) => {
                    self.mem
                        .write_obj(c, GuestAddress::new(self.safe_addr))
                        .unwrap();
                    vec![
                        (0, self.safe_addr, 4, VIRTQ_DESC_F_WRITE),
                        (
                            1,
                            self.safe_addr + self.page_size,
                            self.page_size_chain,
                            VIRTQ_DESC_F_WRITE,
                        ),
                    ]
                }
                None => {
                    vec![(
                        0,
                        self.safe_addr + self.page_size,
                        self.page_size_chain,
                        VIRTQ_DESC_F_WRITE,
                    )]
                }
            };

            self.th.add_scatter_gather(self.hinting_idx, &payload);
            invoke_handler_for_queue_event(&mut self.th.device(), self.hinting_idx);
            assert_eq!(
                self.th.device().metrics.free_page_hint_freed.count(),
                expected
            );
        }
    }

    #[test]
    fn test_hinting_no_cmd_set() {
        let mem = create_virtio_mem();
        let mut ht = HintingTestHelper::new(&mem);

        // Report a page before a cmd_id has even been negotiated
        ht.test_hinting(Some(2), 0);
    }

    #[test]
    fn test_hinting_normal_path() {
        let mem = create_virtio_mem();
        let mut ht = HintingTestHelper::new(&mem);

        // Test the good case
        ht.start_hinting(None);

        let host_cmd = ht.th.device().get_hinting_status().unwrap().host_cmd;

        // Ack the start of the hinting run and send a single page
        ht.test_hinting(Some(host_cmd), ht.page_size);
    }

    #[test]
    fn test_hinting_invalid_cmd() {
        let mem = create_virtio_mem();
        let mut ht = HintingTestHelper::new(&mem);

        // Test the good case
        ht.start_hinting(None);
        let host_cmd = ht.th.device().get_hinting_status().unwrap().host_cmd;

        // Report pages for an invalid cmd
        ht.test_hinting(Some(host_cmd + 1), 0);

        // If correct cmd is again used continue again
        ht.test_hinting(Some(host_cmd), ht.page_size);
    }

    #[test]
    fn test_hinting_stale_inflight_requests() {
        let mem = create_virtio_mem();
        let mut ht = HintingTestHelper::new(&mem);

        // Test the good case
        ht.start_hinting(None);
        let mut host_cmd = ht.th.device().get_hinting_status().unwrap().host_cmd;

        ht.test_hinting(Some(host_cmd), ht.page_size);

        // Trigger another hinting run this will bump the cmd id
        // so we should ignore any inflight requests
        ht.start_hinting(None);
        ht.test_hinting(None, ht.page_size);

        // Update to our new host cmd and check this now works
        host_cmd = ht.th.device().get_hinting_status().unwrap().host_cmd;
        ht.test_hinting(Some(host_cmd), ht.page_size * 2);
        ht.test_hinting(None, ht.page_size * 3);
    }

    #[test]
    fn test_hinting_stale_post_stop() {
        let mem = create_virtio_mem();
        let mut ht = HintingTestHelper::new(&mem);

        // Test the good case
        ht.start_hinting(None);

        // Simulate the driver finishing a run. Any reported values after
        // should be ignored
        ht.send_stop(None, 0);
        // Test we handle invalid cmd from driver
        ht.send_stop(Some(FREE_PAGE_HINT_DONE), 0);
        ht.test_hinting(None, 0);

        // As we had auto ack on finish the host cmd should be set to done
        let host_cmd = ht.th.device().get_hinting_status().unwrap().host_cmd;
        assert_eq!(host_cmd, FREE_PAGE_HINT_DONE);
    }

    #[test]
    fn test_hinting_no_ack_on_stop() {
        let mem = create_virtio_mem();
        let mut ht = HintingTestHelper::new(&mem);

        // Test the good case
        ht.start_hinting(None);

        // Test no ack on stop behaviour
        ht.start_hinting(Some(StartHintingCmd {
            acknowledge_on_stop: false,
        }));

        let host_cmd = ht.th.device().get_hinting_status().unwrap().host_cmd;
        ht.test_hinting(Some(host_cmd), ht.page_size);
        ht.test_hinting(None, ht.page_size * 2);

        ht.send_stop(None, ht.page_size * 2);
        let new_host_cmd = ht.th.device().get_hinting_status().unwrap().host_cmd;
        assert_eq!(host_cmd, new_host_cmd);
    }

    #[test]
    fn test_hinting_misaligned_value() {
        let mem = create_virtio_mem();
        let mut ht = HintingTestHelper::new(&mem);

        // Test the good case
        ht.start_hinting(None);
        let host_cmd = ht.th.device().get_hinting_status().unwrap().host_cmd;

        ht.test_hinting(Some(host_cmd), ht.page_size);
        ht.test_hinting(None, ht.page_size * 2);

        ht.th.add_scatter_gather(
            ht.hinting_idx,
            &[(0, ht.safe_addr + ht.page_size + 1, ht.page_size_chain, 0)],
        );

        ht.th.device().process_free_page_hinting_queue().unwrap();
        assert_eq!(ht.th.device().metrics.free_page_hint_fails.count(), 1);
    }

    #[test]
    fn test_process_balloon_queues() {
        let mut balloon = Balloon::new(0x10, true, 0, true, true).unwrap();
        let avail = balloon.avail_features();
        balloon.set_acked_features(avail);
        let mem = default_mem();
        let interrupt = default_interrupt();
        let infq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let defq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let hintq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let reportq = VirtQueue::new(GuestAddress(0), &mem, 16);

        balloon.set_queue(INFLATE_INDEX, infq.create_queue());
        balloon.set_queue(DEFLATE_INDEX, defq.create_queue());
        balloon.set_queue(
            balloon.free_page_hinting_queue_idx().unwrap(),
            hintq.create_queue(),
        );
        balloon.set_queue(
            balloon.free_page_reporting_queue_idx().unwrap(),
            reportq.create_queue(),
        );

        balloon.activate(mem, interrupt).unwrap();
        balloon.process_virtio_queues().unwrap();
    }

    #[test]
    fn test_update_stats_interval() {
        let mut balloon = Balloon::new(0, true, 0, false, false).unwrap();
        let mem = default_mem();
        let q = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, q.create_queue());
        balloon.set_queue(DEFLATE_INDEX, q.create_queue());
        let interrupt = default_interrupt();
        balloon.activate(mem, interrupt).unwrap();
        assert_eq!(
            format!("{:?}", balloon.update_stats_polling_interval(1)),
            "Err(StatisticsStateChange)"
        );
        balloon.update_stats_polling_interval(0).unwrap();

        let mut balloon = Balloon::new(0, true, 1, false, false).unwrap();
        let avail = balloon.avail_features();
        balloon.set_acked_features(avail);
        let mem = default_mem();
        let q = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, q.create_queue());
        balloon.set_queue(DEFLATE_INDEX, q.create_queue());
        balloon.set_queue(STATS_INDEX, q.create_queue());
        let interrupt = default_interrupt();
        balloon.activate(mem, interrupt).unwrap();
        assert_eq!(
            format!("{:?}", balloon.update_stats_polling_interval(0)),
            "Err(StatisticsStateChange)"
        );
        balloon.update_stats_polling_interval(1).unwrap();
        balloon.update_stats_polling_interval(2).unwrap();
    }

    #[test]
    fn test_update_stats_interval_after_reset() {
        let mut balloon = Balloon::new(0, true, 1, false, false).unwrap();
        let avail = balloon.avail_features();
        balloon.set_acked_features(avail);
        let mem = default_mem();
        let q = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, q.create_queue());
        balloon.set_queue(DEFLATE_INDEX, q.create_queue());
        balloon.set_queue(STATS_INDEX, q.create_queue());
        balloon.activate(mem.clone(), default_interrupt()).unwrap();
        assert!(balloon.stats_timer.is_armed());

        // A guest reset leaves the stats timerfd registered with the event
        // loop while the device is inactive, so an interval update must not
        // arm it.
        assert!(balloon.reset());
        assert!(!balloon.is_activated());
        assert!(!balloon.stats_timer.is_armed());

        balloon.update_stats_polling_interval(2).unwrap();
        assert_eq!(balloon.stats_polling_interval_s(), 2);
        assert!(!balloon.stats_timer.is_armed());

        // The guest re-negotiates features, re-programs the queues, and
        // activates the device again, which picks up the interval set while
        // it was inactive.
        balloon.set_acked_features(avail);
        balloon.set_queue(INFLATE_INDEX, q.create_queue());
        balloon.set_queue(DEFLATE_INDEX, q.create_queue());
        balloon.set_queue(STATS_INDEX, q.create_queue());
        balloon.activate(mem, default_interrupt()).unwrap();
        assert!(balloon.stats_timer.is_armed());
    }

    #[test]
    fn test_cannot_update_inactive_device() {
        let mut balloon = Balloon::new(0, true, 0, false, false).unwrap();
        // Assert that we can't update an inactive device.
        balloon.update_size(1).unwrap_err();
        balloon.start_hinting(Default::default()).unwrap_err();
        balloon.get_hinting_status().unwrap_err();
        balloon.stop_hinting().unwrap_err();
    }

    #[test]
    fn test_num_pages() {
        let mut balloon = Balloon::new(0, true, 0, false, false).unwrap();
        // Switch the state to active.
        balloon.device_state = DeviceState::Activated(ActiveState {
            mem: single_region_mem(32 << 20),
            interrupt: default_interrupt(),
        });

        assert_eq!(balloon.num_pages(), 0);
        assert_eq!(balloon.actual_pages(), 0);

        // Update fields through the API.
        balloon.update_actual_pages(0x1234);
        balloon.update_num_pages(0x100);
        assert_eq!(balloon.num_pages(), 0x100);
        balloon.update_size(16).unwrap();

        let mut actual_config = vec![0; BALLOON_CONFIG_SPACE_SIZE];
        balloon.read_config(0, &mut actual_config);
        assert_eq!(
            actual_config,
            vec![0x0, 0x10, 0x0, 0x0, 0x34, 0x12, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(balloon.num_pages(), 0x1000);
        assert_eq!(balloon.actual_pages(), 0x1234);
        assert_eq!(balloon.size_mb(), 16);

        // Update fields through the config space.
        let expected_config = vec![0x44, 0x33, 0x22, 0x11, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0];
        balloon.write_config(0, &expected_config);
        assert_eq!(balloon.num_pages(), 0x1122_3344);
        assert_eq!(balloon.actual_pages(), 0x1234_5678);
    }

    /// Test that process_stats_queue holds oversized descriptors without
    /// updating stats, and updates stats for valid-length ones.
    #[test]
    fn test_stats_queue_oversized_descriptor_rejected() {
        struct TestCase {
            desc_len: u32,
            stats_updated: bool,
        }

        let cases = [
            TestCase {
                desc_len: MAX_STATS_DESC_LEN + 1,
                stats_updated: false,
            },
            TestCase {
                desc_len: MAX_STATS_DESC_LEN,
                stats_updated: true,
            },
        ];

        let stat_addr: u64 = 0x1000;

        for tc in &cases {
            let mut balloon = Balloon::new(0, true, 1, false, false).unwrap();
            let avail = balloon.avail_features();
            balloon.set_acked_features(avail);
            let mem = default_mem();
            let statsq = VirtQueue::new(GuestAddress(0), &mem, 16);
            balloon.set_queue(INFLATE_INDEX, statsq.create_queue());
            balloon.set_queue(DEFLATE_INDEX, statsq.create_queue());
            balloon.set_queue(STATS_INDEX, statsq.create_queue());
            balloon.activate(mem.clone(), default_interrupt()).unwrap();

            // Fill the descriptor region with a recognisable stat value.
            let n_stats = tc.desc_len as usize / SIZE_OF_STAT;
            for i in 0..n_stats {
                mem.write_obj::<BalloonStat>(
                    BalloonStat {
                        tag: VIRTIO_BALLOON_S_MEMFREE,
                        val: 0xBEEF,
                    },
                    GuestAddress(stat_addr + (i * SIZE_OF_STAT) as u64),
                )
                .unwrap();
            }

            set_request(&statsq, 0, stat_addr, tc.desc_len, VIRTQ_DESC_F_NEXT);
            balloon.queue_event(STATS_INDEX).unwrap().write(1).unwrap();
            balloon.process_stats_queue_event().unwrap();

            // The descriptor should always be held (stats protocol preserved)
            // regardless of whether the stats were updated.
            assert!(
                balloon.stats_desc_index.is_some(),
                "desc_len={}: descriptor should be held",
                tc.desc_len,
            );

            // Verify stats were only updated for valid descriptors.
            assert_eq!(
                balloon.latest_stats.free_memory.is_some(),
                tc.stats_updated,
                "desc_len={}: expected stats_updated={}",
                tc.desc_len,
                tc.stats_updated,
            );
        }
    }

    #[test]
    fn test_activate_with_declined_optional_features() {
        let combinations = iproduct!(
            &[false, true], // stats
            &[false, true], // hinting
            &[false, true]  // reporting
        );

        for (&stats, &hinting, &reporting) in combinations {
            let mem = default_mem();
            let mut balloon = Balloon::new(0, true, 1, true, true).unwrap();
            let mut acked = 1u64 << VIRTIO_F_VERSION_1;
            if stats {
                acked |= 1u64 << VIRTIO_BALLOON_F_STATS_VQ;
            }
            if hinting {
                acked |= 1u64 << VIRTIO_BALLOON_F_FREE_PAGE_HINTING;
            }
            if reporting {
                acked |= 1u64 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING;
            }
            balloon.set_acked_features(acked);

            let expected_queues = BALLOON_MIN_NUM_QUEUES
                + usize::from(stats)
                + usize::from(hinting)
                + usize::from(reporting);
            assert_eq!(balloon.num_negotiated_queues(), expected_queues);
            assert_eq!(balloon.stats_queue_idx(), stats.then_some(STATS_INDEX));
            assert_eq!(
                balloon.free_page_hinting_queue_idx(),
                hinting.then_some(BALLOON_MIN_NUM_QUEUES + usize::from(stats))
            );
            assert_eq!(
                balloon.free_page_reporting_queue_idx(),
                reporting
                    .then_some(BALLOON_MIN_NUM_QUEUES + usize::from(stats) + usize::from(hinting))
            );

            // Before activation, hinting start/stop must report DeviceNotActive
            // without mutating last_cmd_id.
            assert!(matches!(
                balloon.start_hinting(Default::default()),
                Err(BalloonError::DeviceNotActive)
            ));
            assert!(matches!(
                balloon.stop_hinting(),
                Err(BalloonError::DeviceNotActive)
            ));
            assert_eq!(balloon.hinting_state.last_cmd_id, 0);

            // Leaving any negotiated queue unready must fail activation.
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            for idx in 0..expected_queues - 1 {
                balloon.set_queue(idx, vq.create_queue());
            }
            assert!(matches!(
                balloon.activate(mem.clone(), default_interrupt()),
                Err(ActivateError::QueueMemoryError(QueueError::NotReady))
            ));

            // Configure all negotiated queues; also leave a stray ready flag on
            // an unnegotiated queue slot (if any) to verify activate() resets it.
            balloon.set_queue(expected_queues - 1, vq.create_queue());
            if expected_queues < balloon.queues.len() {
                balloon.queues[expected_queues].config.ready = true;
            }

            balloon.activate(mem.clone(), default_interrupt()).unwrap();
            assert!(balloon.is_activated());
            assert_eq!(balloon.stats_timer.is_armed(), stats);
            for q in &balloon.queues[expected_queues..] {
                assert!(!q.config.ready);
            }

            // Host-configured config() must continue reporting offered options.
            let cfg = balloon.config();
            assert_eq!(cfg.stats_polling_interval_s, 1);
            assert!(cfg.free_page_hinting);
            assert!(cfg.free_page_reporting);

            // Updating stats polling interval must not arm timer when stats
            // were not negotiated, while latest_stats() remains readable with
            // empty guest-reported fields.
            balloon.update_stats_polling_interval(2).unwrap();
            assert_eq!(balloon.stats_timer.is_armed(), stats);
            assert!(balloon.latest_stats().unwrap().free_memory.is_none());

            // Hinting APIs must honor negotiated feature state.
            if hinting {
                balloon.start_hinting(Default::default()).unwrap();
                balloon.get_hinting_status().unwrap();
                balloon.stop_hinting().unwrap();
            } else {
                assert!(matches!(
                    balloon.start_hinting(Default::default()),
                    Err(BalloonError::HintingNotEnabled)
                ));
                assert!(matches!(
                    balloon.get_hinting_status(),
                    Err(BalloonError::HintingNotEnabled)
                ));
                assert!(matches!(
                    balloon.stop_hinting(),
                    Err(BalloonError::HintingNotEnabled)
                ));
            }

            // process_virtio_queues must only touch negotiated queues.
            balloon.process_virtio_queues().unwrap();

            // Replace queue_evts with non-blocking fds to inspect notify_queue_events
            // and kick() precisely.
            balloon.queue_evts = (0..balloon.queues.len())
                .map(|_| EventFd::new(EFD_NONBLOCK).unwrap())
                .collect();
            balloon
                .interrupt_trigger()
                .ack_interrupt(VirtioInterruptType::Config);

            balloon.kick();
            assert_eq!(
                balloon
                    .interrupt_trigger()
                    .has_pending_interrupt(VirtioInterruptType::Config),
                hinting
            );
            for (idx, evt) in balloon.queue_evts.iter().enumerate() {
                let notified = evt.read().is_ok();
                assert_eq!(
                    notified,
                    idx < expected_queues,
                    "queue {idx} notification mismatch for ({stats}, {hinting}, {reporting})"
                );
            }
        }
    }

    #[test]
    fn test_dense_optional_queue_remapping() {
        let page_size = host_page_size() as u64;
        #[allow(clippy::cast_possible_truncation)]
        let page_size_u32 = page_size as u32;
        // Ensure enough guest memory for 5 virtqueues plus two host pages on both 4K and 64K hosts.
        let mem = single_region_mem(
            usize::try_from(align_up!(0x5000u64, page_size) + 2 * page_size).unwrap(),
        );

        // Case 1: offer {stats, hinting, reporting}, negotiate only {stats, reporting}.
        // Reporting must map densely to queue 3 (not 4).
        {
            let mut balloon = Balloon::new(0, true, 1, true, true).unwrap();
            let acked = (1u64 << VIRTIO_F_VERSION_1)
                | (1u64 << VIRTIO_BALLOON_F_STATS_VQ)
                | (1u64 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING);
            balloon.set_acked_features(acked);
            assert_eq!(balloon.free_page_reporting_queue_idx(), Some(3));

            let mut th = VirtioTestHelper::<Balloon>::new(&mem, balloon);
            th.activate_device(&mem);

            let safe_addr = align_up!(th.data_address(), page_size);
            th.add_scatter_gather(3, &[(0, safe_addr, page_size_u32, 0)]);
            th.device().process_queue_event(3).unwrap();
            assert_eq!(
                th.device().metrics.free_page_report_freed.count(),
                page_size
            );
        }

        // Case 2: offer {stats, hinting, reporting}, negotiate only {hinting}.
        // Hinting must map densely to queue 2 (not 3).
        {
            let mut balloon = Balloon::new(0, true, 1, true, true).unwrap();
            let acked = (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_BALLOON_F_FREE_PAGE_HINTING);
            balloon.set_acked_features(acked);
            assert_eq!(balloon.free_page_hinting_queue_idx(), Some(2));

            let mut th = VirtioTestHelper::<Balloon>::new(&mem, balloon);
            th.activate_device(&mem);
            th.device().start_hinting(Default::default()).unwrap();
            let host_cmd = th.device().get_hinting_status().unwrap().host_cmd;

            let safe_addr = align_up!(th.data_address(), page_size);
            mem.write_obj(host_cmd, GuestAddress::new(safe_addr))
                .unwrap();
            th.add_scatter_gather(
                2,
                &[
                    (0, safe_addr, 4, VIRTQ_DESC_F_WRITE),
                    (1, safe_addr + page_size, page_size_u32, VIRTQ_DESC_F_WRITE),
                ],
            );
            th.device().process_queue_event(2).unwrap();
            assert_eq!(th.device().metrics.free_page_hint_freed.count(), page_size);
        }

        // Case 3: offer {stats, hinting, reporting}, negotiate only {reporting}.
        // Reporting must map densely to queue 2 (not 4).
        {
            let mut balloon = Balloon::new(0, true, 1, true, true).unwrap();
            let acked =
                (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING);
            balloon.set_acked_features(acked);
            assert_eq!(balloon.free_page_reporting_queue_idx(), Some(2));

            let mut th = VirtioTestHelper::<Balloon>::new(&mem, balloon);
            th.activate_device(&mem);

            let safe_addr = align_up!(th.data_address(), page_size);
            th.add_scatter_gather(2, &[(0, safe_addr, page_size_u32, 0)]);
            th.device().process_queue_event(2).unwrap();
            assert_eq!(
                th.device().metrics.free_page_report_freed.count(),
                page_size
            );
        }
    }

    #[test]
    fn test_mmio_two_pass_feature_negotiation_declining_reporting() {
        let write_u32 = |transport: &mut MmioTransport, offset: u64, val: u32| {
            transport.write(0, offset, &val.to_le_bytes());
        };
        let read_u32 = |transport: &mut MmioTransport, offset: u64| -> u32 {
            let mut buf = [0u8; 4];
            transport.read(0, offset, &mut buf);
            u32::from_le_bytes(buf)
        };

        let mem = default_mem();
        let balloon = Arc::new(Mutex::new(Balloon::new(0, true, 1, true, true).unwrap()));
        let irq_trigger = Arc::new(IrqTrigger::new());
        let mut transport = MmioTransport::new(mem.clone(), irq_trigger, balloon.clone(), false);

        // ACKNOWLEDGE | DRIVER
        write_u32(&mut transport, 0x70, device_status::ACKNOWLEDGE);
        write_u32(
            &mut transport,
            0x70,
            device_status::ACKNOWLEDGE | device_status::DRIVER,
        );

        // Read offered feature pages 0 and 1.
        write_u32(&mut transport, 0x14, 0);
        let offered_lo = read_u32(&mut transport, 0x10);
        write_u32(&mut transport, 0x14, 1);
        let offered_hi = read_u32(&mut transport, 0x10);
        assert_ne!(
            offered_lo & (1u32 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING),
            0
        );

        // Pass 1 (before drv->validate()): guest writes all offered features.
        write_u32(&mut transport, 0x24, 0);
        write_u32(&mut transport, 0x20, offered_lo);
        write_u32(&mut transport, 0x24, 1);
        write_u32(&mut transport, 0x20, offered_hi);

        // Pass 2 (after virtballoon_validate() clears FREE_PAGE_REPORTING,
        // e.g. under init_on_free=1): guest rewrites page 0 without reporting.
        let narrowed_lo = offered_lo & !(1u32 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING);
        write_u32(&mut transport, 0x24, 0);
        write_u32(&mut transport, 0x20, narrowed_lo);
        write_u32(&mut transport, 0x24, 1);
        write_u32(&mut transport, 0x20, offered_hi);

        // Set FEATURES_OK.
        let features_ok =
            device_status::ACKNOWLEDGE | device_status::DRIVER | device_status::FEATURES_OK;
        write_u32(&mut transport, 0x70, features_ok);
        assert_eq!(read_u32(&mut transport, 0x70), features_ok);

        // Configure only the 4 negotiated queues (inflate, deflate, stats, hinting),
        // leaving queue 4 unconfigured.
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let q = vq.create_queue();
        for qidx in 0..4u32 {
            write_u32(&mut transport, 0x30, qidx);
            write_u32(&mut transport, 0x38, u32::from(q.config.size));
            write_u32(
                &mut transport,
                0x80,
                u32::try_from(q.config.desc_table_address.0 & 0xFFFF_FFFF).unwrap(),
            );
            write_u32(
                &mut transport,
                0x84,
                u32::try_from(q.config.desc_table_address.0 >> 32).unwrap(),
            );
            write_u32(
                &mut transport,
                0x90,
                u32::try_from(q.config.avail_ring_address.0 & 0xFFFF_FFFF).unwrap(),
            );
            write_u32(
                &mut transport,
                0x94,
                u32::try_from(q.config.avail_ring_address.0 >> 32).unwrap(),
            );
            write_u32(
                &mut transport,
                0xa0,
                u32::try_from(q.config.used_ring_address.0 & 0xFFFF_FFFF).unwrap(),
            );
            write_u32(
                &mut transport,
                0xa4,
                u32::try_from(q.config.used_ring_address.0 >> 32).unwrap(),
            );
            write_u32(&mut transport, 0x44, 1);
        }

        // Set DRIVER_OK -> activation must succeed without DEVICE_NEEDS_RESET.
        let driver_ok = features_ok | device_status::DRIVER_OK;
        write_u32(&mut transport, 0x70, driver_ok);
        assert_eq!(read_u32(&mut transport, 0x70), driver_ok);

        let dev = balloon.lock().unwrap();
        assert!(dev.is_activated());
        assert!(dev.stats_negotiated());
        assert!(dev.free_page_hinting_negotiated());
        assert!(!dev.free_page_reporting_negotiated());
        assert_eq!(dev.num_negotiated_queues(), 4);
    }
}
