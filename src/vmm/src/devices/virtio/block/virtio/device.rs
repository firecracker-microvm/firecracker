// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::cmp;
use std::convert::From;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::num::NonZeroU16;
use std::ops::Deref;
use std::os::fd::AsRawFd;
use std::os::linux::fs::MetadataExt;
use std::os::unix::fs::FileTypeExt;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use vm_memory::ByteValued;
use vmm_sys_util::eventfd::EventFd;

use super::io::FileEngine;
use super::worker::BlockWorker;
use super::{
    BLOCK_QUEUE_SIZE, DEFAULT_BLOCK_NUM_QUEUES, MAX_DISCARD_SECTORS, SECTOR_SHIFT, SECTOR_SIZE,
    VirtioBlockError,
};
use crate::devices::virtio::ActivateError;
use crate::devices::virtio::block::CacheType;
use crate::devices::virtio::block::virtio::metrics::{BlockDeviceMetrics, BlockMetricsPerDevice};
use crate::devices::virtio::device::{ActiveState, VirtioDevice, VirtioDeviceType};
use crate::devices::virtio::generated::virtio_blk::{
    VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_DISCARD, VIRTIO_BLK_F_FLUSH, VIRTIO_BLK_F_MQ,
    VIRTIO_BLK_F_RO, VIRTIO_BLK_F_TOPOLOGY, VIRTIO_BLK_ID_BYTES,
};
use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
use crate::devices::virtio::generated::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use crate::devices::virtio::queue::{InvalidAvailIdx, Queue, QueueConfig};
use crate::devices::virtio::transport::{VirtioInterrupt, VirtioInterruptType};
use crate::devices::virtio::worker::{
    QueueGroupWorker, WorkerError, WorkerHandle, commit_dirty_all, finish_all, hand_back_all,
    reset_all,
};
use crate::impl_device_type;
use crate::logger::{IncMetric, error, warn};
use crate::rate_limiter::{BucketUpdate, RateLimiter, SharedRateLimiter};
use crate::seccomp::BpfProgram;
use crate::vmm_config::RateLimiterConfig;
use crate::vmm_config::drive::BlockDeviceConfig;
use crate::vstate::memory::GuestMemoryMmap;

/// The engine file type, either Sync or Async (through io_uring).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum FileEngineType {
    /// Use an Async engine, based on io_uring.
    Async,
    /// Use a Sync engine, based on blocking system calls.
    #[default]
    Sync,
}

/// Helper object for setting up all `Block` fields derived from its backing file.
#[derive(Debug)]
pub struct DiskProperties {
    pub file_engine: FileEngine,
    pub nsectors: u64,
    pub image_id: [u8; VIRTIO_BLK_ID_BYTES as usize],
}

impl DiskProperties {
    // Helper function that opens the file with the proper access permissions
    fn open_file(disk_image_path: &str, is_disk_read_only: bool) -> Result<File, VirtioBlockError> {
        OpenOptions::new()
            .read(true)
            .write(!is_disk_read_only)
            .open(PathBuf::from(&disk_image_path))
            .map_err(|x| VirtioBlockError::BackingFile(x, disk_image_path.to_string()))
    }

    // Helper function that gets the size of the file
    fn file_size(disk_image_path: &str, disk_image: &mut File) -> Result<u64, VirtioBlockError> {
        let disk_size = disk_image
            .seek(SeekFrom::End(0))
            .map_err(|x| VirtioBlockError::BackingFile(x, disk_image_path.to_string()))?;

        // We only support disk size, which uses the first two words of the configuration space.
        // If the image is not a multiple of the sector size, the tail bits are not exposed.
        if disk_size % u64::from(SECTOR_SIZE) != 0 {
            warn!(
                "Disk size {} is not a multiple of sector size {}; the remainder will not be \
                 visible to the guest.",
                disk_size, SECTOR_SIZE
            );
        }

        Ok(disk_size)
    }

    /// Create a new file for the block device using a FileEngine
    pub fn new(
        disk_image_path: &str,
        is_disk_read_only: bool,
        file_engine_type: FileEngineType,
    ) -> Result<Self, VirtioBlockError> {
        let mut disk_image = Self::open_file(disk_image_path, is_disk_read_only)?;
        let disk_size = Self::file_size(disk_image_path, &mut disk_image)?;
        let image_id = Self::build_disk_image_id(&disk_image);

        Ok(Self {
            file_engine: FileEngine::from_file(disk_image, file_engine_type)
                .map_err(VirtioBlockError::FileEngine)?,
            nsectors: disk_size >> SECTOR_SHIFT,
            image_id,
        })
    }

    /// Update the path to the file backing the block device
    pub fn update(
        &mut self,
        disk_image_path: String,
        is_disk_read_only: bool,
    ) -> Result<(), VirtioBlockError> {
        let mut disk_image = Self::open_file(&disk_image_path, is_disk_read_only)?;
        let disk_size = Self::file_size(&disk_image_path, &mut disk_image)?;

        self.image_id = Self::build_disk_image_id(&disk_image);
        self.file_engine
            .update_file_path(disk_image)
            .map_err(VirtioBlockError::FileEngine)?;
        self.nsectors = disk_size >> SECTOR_SHIFT;

        Ok(())
    }

    fn build_device_id(disk_file: &File) -> Result<String, VirtioBlockError> {
        let blk_metadata = disk_file
            .metadata()
            .map_err(VirtioBlockError::GetFileMetadata)?;
        // This is how kvmtool does it.
        let device_id = format!(
            "{}{}{}",
            blk_metadata.st_dev(),
            blk_metadata.st_rdev(),
            blk_metadata.st_ino()
        );
        Ok(device_id)
    }

    fn build_disk_image_id(disk_file: &File) -> [u8; VIRTIO_BLK_ID_BYTES as usize] {
        let mut default_id = [0; VIRTIO_BLK_ID_BYTES as usize];
        match Self::build_device_id(disk_file) {
            Err(_) => {
                warn!("Could not generate device id. We'll use a default.");
            }
            Ok(disk_id_string) => {
                // The kernel only knows to read a maximum of VIRTIO_BLK_ID_BYTES.
                // This will also zero out any leftover bytes.
                let disk_id = disk_id_string.as_bytes();
                let bytes_to_copy = cmp::min(disk_id.len(), VIRTIO_BLK_ID_BYTES as usize);
                default_id[..bytes_to_copy].copy_from_slice(&disk_id[..bytes_to_copy]);
            }
        }
        default_id
    }
}

/// Internal type to store attributes of the block device
#[derive(Debug)]
struct BlockDeviceAttributes {
    logical_block_size: u32,
    physical_block_size: u32,
    min_io_size: u32,
    opt_io_size: u32,
}

/// Try to obtain attributes of the block device from the file descriptor if possible
fn query_blk_attrs(file: &File) -> Option<BlockDeviceAttributes> {
    let Ok(metadata) = file.metadata() else {
        return None;
    };
    let file_type = metadata.file_type();
    if !file_type.is_block_device() {
        return None;
    };

    // Have to use a macro here to pass the libc constants directly to the libc::ioctl since
    // the types of constants differ between glibc(u64) and musl(i32)
    macro_rules! block_attr {
        ($file:expr, $attr:expr) => {{
            let mut result: u32 = 0;
            // SAFETY: FFI call with correct arguments
            if unsafe { libc::ioctl($file.as_raw_fd(), $attr, &mut result) } != 0 {
                None
            } else {
                Some(result)
            }
        }};
    }

    let attrs = BlockDeviceAttributes {
        logical_block_size: block_attr!(file, libc::BLKSSZGET)?,
        physical_block_size: block_attr!(file, libc::BLKPBSZGET)?,
        min_io_size: block_attr!(file, libc::BLKIOMIN)?,
        opt_io_size: block_attr!(file, libc::BLKIOOPT)?,
    };
    Some(attrs)
}

/// Try to convert block attributes into the topology value for the virtio-block device
fn calculate_blk_size_and_topology(
    attrs: BlockDeviceAttributes,
) -> Option<(u32, VirtioBlkTopology)> {
    // It is used as a divisor, so check just in case
    if attrs.logical_block_size == 0 {
        return None;
    }

    // This can technically be replaced by `(physical / logical).trailing_zeroes()`, but it assumes
    // that the devision always results in a power of 2 value. Just in case we do the loop
    // approach.
    let mut physical_block_exp: u8 = 0;
    let mut size = attrs.physical_block_size;
    while attrs.logical_block_size < size {
        physical_block_exp += 1;
        size >>= 1;
    }

    let min_io_size =
        u16::try_from(attrs.min_io_size / attrs.logical_block_size).unwrap_or(u16::MAX);
    let opt_io_size = attrs.opt_io_size / attrs.logical_block_size;

    let topology = VirtioBlkTopology {
        physical_block_exp,
        alignment_offset: 0,
        min_io_size,
        opt_io_size,
    };
    Some((attrs.logical_block_size, topology))
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[repr(C)]
pub struct VirtioBlkTopology {
    /// number of logical blocks per physical block (log2)
    pub physical_block_exp: u8,
    /// offset of first aligned logical block
    pub alignment_offset: u8,
    /// suggested minimum I/O size in blocks
    pub min_io_size: u16,
    /// optimal (suggested maximum) I/O size in blocks
    pub opt_io_size: u32,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(C)]
pub struct ConfigSpace {
    pub capacity: u64,
    pub size_max: u32,
    pub seg_max: u32,
    pub geometry: u32,
    pub blk_size: u32,
    pub topology: VirtioBlkTopology,
    pub wce: u8,
    pub unused: u8,
    pub num_queues: u16,
    pub max_discard_sectors: u32,
    pub max_discard_seg: u32,
    pub discard_sector_alignment: u32,
}

impl Default for ConfigSpace {
    fn default() -> Self {
        Self {
            capacity: 0,
            size_max: 0,
            seg_max: 0,
            geometry: 0,
            blk_size: 512,
            topology: VirtioBlkTopology {
                physical_block_exp: 0,
                alignment_offset: 0,
                min_io_size: 0,
                opt_io_size: 128,
            },
            wce: 0,
            unused: 0,
            num_queues: 1,
            max_discard_sectors: MAX_DISCARD_SECTORS,
            max_discard_seg: 1,
            discard_sector_alignment: 1,
        }
    }
}

// SAFETY: `ConfigSpace` contains only PODs in `repr(C)` or `repr(transparent)`, without padding.
unsafe impl ByteValued for ConfigSpace {}

/// Use this structure to set up the Block Device before booting the kernel.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VirtioBlockConfig {
    /// Unique identifier of the drive.
    pub drive_id: String,
    /// Part-UUID. Represents the unique id of the boot partition of this device. It is
    /// optional and it will be used only if the `is_root_device` field is true.
    pub partuuid: Option<String>,
    /// If set to true, it makes the current device the root block device.
    /// Setting this flag to true will mount the block device in the
    /// guest under /dev/vda unless the partuuid is present.
    pub is_root_device: bool,
    /// If set to true, the drive will ignore flush requests coming from
    /// the guest driver.
    #[serde(default)]
    pub cache_type: CacheType,

    /// If set to true, the drive is opened in read-only mode. Otherwise, the
    /// drive is opened as read-write.
    pub is_read_only: bool,
    /// If set to true, the device advertises discard support to the guest.
    pub discard: bool,
    /// Number of queues, each processed on a dedicated worker thread.
    /// If unset, a single queue is processed on the VMM thread.
    pub num_queues: Option<NonZeroU16>,
    /// Path of the backing file on the host
    pub path_on_host: String,
    /// Rate Limiter for I/O operations.
    pub rate_limiter: Option<RateLimiterConfig>,
    /// The type of IO engine used by the device.
    #[serde(default)]
    #[serde(rename = "io_engine")]
    pub file_engine_type: FileEngineType,
    /// Logical block size.
    pub blk_size: Option<u32>,
    /// Block topology settings
    pub topology: Option<VirtioBlkTopology>,
}

impl TryFrom<&BlockDeviceConfig> for VirtioBlockConfig {
    type Error = VirtioBlockError;

    fn try_from(value: &BlockDeviceConfig) -> Result<Self, Self::Error> {
        if let (Some(path_on_host), None) = (&value.path_on_host, &value.socket) {
            Ok(Self {
                drive_id: value.drive_id.clone(),
                partuuid: value.partuuid.clone(),
                is_root_device: value.is_root_device,
                cache_type: value.cache_type,

                is_read_only: value.is_read_only.unwrap_or(false),
                discard: value.discard.unwrap_or(false),
                num_queues: value.num_queues,
                path_on_host: path_on_host.clone(),
                rate_limiter: value.rate_limiter,
                file_engine_type: value.file_engine_type.unwrap_or_default(),
                blk_size: value.blk_size,
                topology: value.topology,
            })
        } else {
            Err(VirtioBlockError::Config)
        }
    }
}

impl From<VirtioBlockConfig> for BlockDeviceConfig {
    fn from(value: VirtioBlockConfig) -> Self {
        Self {
            drive_id: value.drive_id,
            partuuid: value.partuuid,
            is_root_device: value.is_root_device,
            cache_type: value.cache_type,

            is_read_only: Some(value.is_read_only),
            discard: Some(value.discard),
            num_queues: value.num_queues,
            path_on_host: Some(value.path_on_host),
            rate_limiter: value.rate_limiter,
            file_engine_type: Some(value.file_engine_type),
            blk_size: value.blk_size,
            topology: value.topology,

            socket: None,
        }
    }
}

/// Virtio device for exposing block level read/write operations on a host file.
#[derive(Debug)]
pub struct VirtioBlock {
    // Virtio fields.
    pub avail_features: u64,
    pub acked_features: u64,
    pub config_space: ConfigSpace,
    pub activate_evt: EventFd,

    pub(crate) config: VirtioBlockConfig,
    pub(crate) rate_limiter: SharedRateLimiter,
    pub(crate) state: BlockRuntimeState,
    pub metrics: Arc<BlockDeviceMetrics>,
}

/// State of the block data-path resources.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum BlockRuntimeState {
    // Vmm owns the runtime resources before activation
    // In threaded mode, it also owns parked worker threads
    Configuring(Vec<BlockResources>, Vec<WorkerHandle<BlockWorker>>),
    // Data path on VMM thread (single thread)
    Inline(BlockWorker),
    // Data path on a dedicated worker thread (multi thread)
    Threaded(ThreadedActive),
    // Placeholder to hold state when activating
    Placeholder,
}

/// VMM-side state when data paths run on worker threads
#[derive(Debug)]
pub(crate) struct ThreadedActive {
    pub(crate) workers: ThreadedWorkers,
    interrupt: Arc<dyn VirtioInterrupt>,
    queue_configs: Vec<QueueConfig>,
}

/// Where the workers of an activated threaded device are, one per queue.
#[derive(Debug)]
pub(crate) enum ThreadedWorkers {
    /// On their threads, reached through their handles.
    Running(Vec<WorkerHandle<BlockWorker>>),
    /// Handed back to the device for a snapshot (see `VirtioBlock::prepare_save`), each with the
    /// handle of its thread, parked meanwhile. Nothing serves their queues until the next kick
    /// starts them again.
    Paused(Vec<(WorkerHandle<BlockWorker>, BlockWorker)>),
}

impl ThreadedWorkers {
    fn len(&self) -> usize {
        match self {
            Self::Running(handles) => handles.len(),
            Self::Paused(paused) => paused.len(),
        }
    }

    fn handle(&self, index: usize) -> Option<&WorkerHandle<BlockWorker>> {
        match self {
            Self::Running(handles) => handles.get(index),
            Self::Paused(paused) => paused.get(index).map(|(handle, _)| handle),
        }
    }
}

/// Runtime resources used by the block data path.
#[derive(Debug)]
pub(crate) struct BlockResources {
    pub(crate) queue: Queue,
    pub(crate) queue_evt: EventFd,
    pub(crate) queue_idx: u16,
    pub(crate) disk: DiskProperties,
    pub(crate) is_io_engine_throttled: bool,
}

impl BlockResources {
    /// Drain pending I/O and clear engine throttling
    pub(crate) fn reset(&mut self) {
        // The guest may reuse its buffers once the reset completes, so wait for every operation
        // still in flight. The wait retries EINTR; any other error leaves the engine in an unknown
        // state, so stop rather than complete the reset with operations in flight.
        // TODO: decide whether the wait should be bounded.
        // https://github.com/firecracker-microvm/firecracker/issues/6281
        self.disk
            .file_engine
            .drain(true)
            .expect("Failed to reset block IO engine");
        self.is_io_engine_throttled = false;
    }
}

/// Flushes the backing file of a drive whose queues all completed their pending I/O.
///
/// Every queue writes through its own descriptor of the same file, and one fsync covers what all of
/// them wrote, so it is enough to flush through any one queue: the first.
fn flush_disk<'a>(queues: impl IntoIterator<Item = &'a mut BlockResources>) {
    let Some(queue) = queues.into_iter().next() else {
        return;
    };
    // Nothing is in flight, so the drain returns at once.
    if let Err(err) = queue.disk.file_engine.drain_and_flush(false) {
        error!("Failed to flush block device: {:?}", err);
    }
}

/// Switches every queue of a drive to a new backing file, all or none: every queue opens its own
/// descriptor of the new file before any is switched, so that a failure leaves them all on the old
/// one. The queues must have no I/O in flight. Returns the new sector count.
fn replace_disks_all_or_none<'a>(
    queues: impl ExactSizeIterator<Item = &'a mut BlockResources>,
    disk_image_path: &str,
    read_only: bool,
    file_engine_type: FileEngineType,
) -> Result<u64, VirtioBlockError> {
    let disks = (0..queues.len())
        .map(|_| DiskProperties::new(disk_image_path, read_only, file_engine_type))
        .collect::<Result<Vec<_>, _>>()?;
    let nsectors = disks
        .last()
        .expect("a block device has at least one queue")
        .nsectors;
    for (queue, disk) in queues.zip(disks) {
        queue.disk = disk;
    }
    Ok(nsectors)
}

impl VirtioBlock {
    /// Create a new virtio block device that operates on the given file.
    ///
    /// The given file must be seekable and sizable.
    pub fn new(mut config: VirtioBlockConfig) -> Result<VirtioBlock, VirtioBlockError> {
        if config.discard && config.is_read_only {
            return Err(VirtioBlockError::DiscardReadOnlyUnsupported);
        }

        if config.discard && config.file_engine_type == FileEngineType::Async {
            return Err(VirtioBlockError::DiscardAsyncUnsupported);
        }

        let num_queues = config
            .num_queues
            .map_or(DEFAULT_BLOCK_NUM_QUEUES, NonZeroU16::get);
        let mut resources = Vec::with_capacity(usize::from(num_queues));
        for queue_idx in 0..num_queues {
            resources.push(BlockResources {
                queue: Queue::new(BLOCK_QUEUE_SIZE),
                queue_evt: EventFd::new(libc::EFD_NONBLOCK).map_err(VirtioBlockError::EventFd)?,
                queue_idx,
                disk: DiskProperties::new(
                    &config.path_on_host,
                    config.is_read_only,
                    config.file_engine_type,
                )?,
                is_io_engine_throttled: false,
            });
        }

        let rate_limiter = config
            .rate_limiter
            .map(RateLimiter::from)
            .unwrap_or_default();
        let rate_limiter_config: RateLimiterConfig = (&rate_limiter).into();
        config.rate_limiter = rate_limiter_config.into_option();

        let mut avail_features = (1u64 << VIRTIO_F_VERSION_1)
            | (1u64 << VIRTIO_RING_F_EVENT_IDX)
            | (1u64 << VIRTIO_BLK_F_BLK_SIZE)
            | (1u64 << VIRTIO_BLK_F_TOPOLOGY)
            | (1u64 << VIRTIO_BLK_F_MQ);

        if config.cache_type == CacheType::Writeback {
            avail_features |= 1u64 << VIRTIO_BLK_F_FLUSH;
        }

        if config.is_read_only {
            avail_features |= 1u64 << VIRTIO_BLK_F_RO;
        }
        if config.discard {
            avail_features |= 1u64 << VIRTIO_BLK_F_DISCARD;
        }

        let mut config_space = ConfigSpace {
            capacity: resources[0].disk.nsectors.to_le(),
            num_queues: num_queues.to_le(),
            ..Default::default()
        };

        if config.blk_size.is_none() && config.topology.is_none() {
            if let Some((blk_size, topology)) =
                query_blk_attrs(resources[0].disk.file_engine.file())
                    .and_then(calculate_blk_size_and_topology)
            {
                config_space.blk_size = blk_size;
                config_space.topology = topology;
                config_space.discard_sector_alignment = blk_size / SECTOR_SIZE;
            }
        } else {
            if let Some(blk_size) = config.blk_size {
                config_space.blk_size = blk_size;
                config_space.discard_sector_alignment = blk_size / SECTOR_SIZE;
            }
            if let Some(topology) = config.topology {
                config_space.topology = topology;
            }
        }

        config.blk_size = Some(config_space.blk_size);
        config.topology = Some(config_space.topology);

        let metrics = BlockMetricsPerDevice::alloc(config.drive_id.clone());

        Ok(VirtioBlock {
            avail_features,
            acked_features: 0u64,
            config_space,
            activate_evt: EventFd::new(libc::EFD_NONBLOCK).map_err(VirtioBlockError::EventFd)?,

            config,
            rate_limiter: SharedRateLimiter::new(rate_limiter),
            state: BlockRuntimeState::Configuring(resources, Vec::new()),
            metrics,
        })
    }

    /// Returns a copy of a device config
    pub fn config(&self) -> VirtioBlockConfig {
        self.config.clone()
    }

    pub(crate) fn resources(&self) -> &[BlockResources] {
        match &self.state {
            BlockRuntimeState::Configuring(resources, _) => resources,
            BlockRuntimeState::Inline(worker) => std::slice::from_ref(&worker.resources),
            BlockRuntimeState::Threaded(_) => {
                unreachable!("worker thread owns the runtime resources")
            }
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    pub(crate) fn resources_mut(&mut self) -> &mut [BlockResources] {
        match &mut self.state {
            BlockRuntimeState::Configuring(resources, _) => resources,
            BlockRuntimeState::Inline(worker) => std::slice::from_mut(&mut worker.resources),
            BlockRuntimeState::Threaded(_) => {
                unreachable!("worker thread owns the runtime resources")
            }
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    #[cfg(test)]
    pub(crate) fn disk(&self) -> &DiskProperties {
        &self.resources()[0].disk
    }

    /// Without `num_queues` the drive runs inline, on the VMM thread.
    fn is_inline(&self) -> bool {
        self.config.num_queues.is_none()
    }

    #[cfg(test)]
    pub(crate) fn is_threaded_active(&self) -> bool {
        matches!(self.state, BlockRuntimeState::Threaded(_))
    }

    /// Process a single event in the Virtio queue.
    ///
    /// This function is called by the event manager when the guest notifies us
    /// about new buffers in the queue. Production events reach the inline worker directly.
    #[cfg(test)]
    pub(crate) fn process_queue_event(&mut self) {
        if let BlockRuntimeState::Inline(worker) = &mut self.state {
            worker.process_queue_event();
        }
    }

    /// Process device virtio queue(s).
    pub fn process_virtio_queues(&mut self) -> Result<(), InvalidAvailIdx> {
        if let BlockRuntimeState::Inline(worker) = &mut self.state {
            worker.process_queue()
        } else {
            Ok(())
        }
    }

    pub(crate) fn process_rate_limiter_event(&mut self) {
        self.metrics.rate_limiter_event_count.inc();
        if self.rate_limiter.lock().event_handler().is_err() {
            return;
        }

        // Upon rate limiter event, call the rate limiter handler
        // and restart processing the queue.
        match &mut self.state {
            BlockRuntimeState::Inline(worker) => {
                worker.process_queue().unwrap();
            }
            BlockRuntimeState::Threaded(ThreadedActive {
                workers: ThreadedWorkers::Running(handles),
                ..
            }) => {
                for handle in handles {
                    handle.kick();
                }
            }
            // Whoever paused the workers restarts and kicks them: the resume after a snapshot, or
            // the disk update that holds the device meanwhile.
            BlockRuntimeState::Threaded(ThreadedActive {
                workers: ThreadedWorkers::Paused(_),
                ..
            }) => {}
            BlockRuntimeState::Configuring(_, _) => {}
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    /// See [`Self::process_queue_event`].
    #[cfg(test)]
    pub fn process_async_completion_event(&mut self) {
        if let BlockRuntimeState::Inline(worker) = &mut self.state {
            worker.process_async_completion_event();
        }
    }

    /// Update the backing file and the config space of the block device.
    pub fn update_disk_image(&mut self, disk_image_path: String) -> Result<(), VirtioBlockError> {
        // Worker threads run the disk. Take the workers back as for a snapshot, switch the disk of
        // the queues the device then holds, and start them again: on the old disk if the switch
        // failed.
        let running = matches!(
            self.state,
            BlockRuntimeState::Threaded(ThreadedActive {
                workers: ThreadedWorkers::Running(_),
                ..
            })
        );
        if running {
            self.prepare_save();
        }
        let result = self.switch_disk(disk_image_path);
        if running {
            self.kick();
        }
        result
    }

    /// Switches the backing file of a device whose queues it holds.
    fn switch_disk(&mut self, disk_image_path: String) -> Result<(), VirtioBlockError> {
        let read_only = self.config.is_read_only;
        let file_engine_type = self.config.file_engine_type;
        let inline = self.is_inline();
        let nsectors = match &mut self.state {
            // An inline drive keeps its engine, as below: the VMM event loop watches its eventfds
            // from the first activation on, across resets.
            BlockRuntimeState::Configuring(resources, _) if inline => {
                resources[0]
                    .disk
                    .update(disk_image_path.clone(), read_only)?;
                resources[0].disk.nsectors
            }
            BlockRuntimeState::Configuring(resources, _) => replace_disks_all_or_none(
                resources.iter_mut(),
                &disk_image_path,
                read_only,
                file_engine_type,
            )?,
            // In place: the VMM event loop polls this engine's completion eventfd, which a new
            // engine would replace.
            BlockRuntimeState::Inline(worker) => {
                worker.update_disk_image(disk_image_path.clone(), read_only)?
            }
            BlockRuntimeState::Threaded(ThreadedActive {
                workers: ThreadedWorkers::Paused(paused),
                ..
            }) => replace_disks_all_or_none(
                paused.iter_mut().map(|(_, worker)| &mut worker.resources),
                &disk_image_path,
                read_only,
                file_engine_type,
            )?,
            BlockRuntimeState::Threaded(ThreadedActive {
                workers: ThreadedWorkers::Running(_),
                ..
            }) => unreachable!("running workers are taken back before the switch"),
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        };
        self.config_space.capacity = nsectors.to_le();
        self.config.path_on_host = disk_image_path;

        // Kick the driver to pick up the changes. (But only if the device is already activated).
        if self.is_activated() {
            self.interrupt_trigger()
                .trigger(VirtioInterruptType::Config)
                .unwrap();
        }

        self.metrics.update_count.inc();
        Ok(())
    }

    /// Updates the parameters for the rate limiter
    pub fn update_rate_limiter(&mut self, bytes: BucketUpdate, ops: BucketUpdate) {
        let mut rate_limiter = self.rate_limiter.lock();
        rate_limiter.update_buckets(bytes, ops);
        self.config.rate_limiter = RateLimiterConfig::from(&*rate_limiter).into_option();
    }

    /// Retrieve the file engine type, which is fixed for the device lifetime.
    pub fn file_engine_type(&self) -> FileEngineType {
        self.config.file_engine_type
    }

    /// Prepare device for being snapshotted.
    pub fn prepare_save(&mut self) {
        match &mut self.state {
            BlockRuntimeState::Inline(worker) => {
                worker.prepare_save();
                flush_disk([&mut worker.resources]);
            }
            // Take every worker back, so their queues cannot move under the snapshot, then flush
            // once all of them drained. A second snapshot of the same pause finds them paused
            // already.
            BlockRuntimeState::Threaded(active) => {
                if let ThreadedWorkers::Running(handles) = &mut active.workers {
                    let handles = std::mem::take(handles);
                    let workers = hand_back_all(&handles);
                    let paused = handles
                        .into_iter()
                        .zip(workers)
                        .map(|(handle, worker)| {
                            let worker =
                                worker.expect("an active block worker must hand its worker back");
                            (handle, worker)
                        })
                        .collect();
                    active.workers = ThreadedWorkers::Paused(paused);
                }
                let ThreadedWorkers::Paused(paused) = &mut active.workers else {
                    unreachable!("the workers were taken back above");
                };
                flush_disk(paused.iter_mut().map(|(_, worker)| &mut worker.resources));
            }
            BlockRuntimeState::Configuring(_, _) => {}
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    /// Spawns one parked worker thread per queue, for the next activation.
    pub(crate) fn spawn_workers(
        &mut self,
        seccomp_filter: &Arc<BpfProgram>,
    ) -> Result<(), WorkerError> {
        if let BlockRuntimeState::Configuring(resources, worker_handles) = &mut self.state {
            if !worker_handles.is_empty() {
                assert_eq!(worker_handles.len(), resources.len());
                return Ok(());
            }

            let mut spawned: Vec<WorkerHandle<BlockWorker>> = Vec::with_capacity(resources.len());
            for resource in resources {
                let name = format!("fc_q{}_{}", resource.queue_idx, self.config.drive_id);
                // The transport keeps writing to the queue eventfd after the original moved into
                // the worker, so the handle keeps a clone of it.
                let worker = match resource
                    .queue_evt
                    .try_clone()
                    .map_err(WorkerError::Spawn)
                    .and_then(|queue_evt| {
                        WorkerHandle::spawn(seccomp_filter.clone(), name, vec![queue_evt])
                    }) {
                    Ok(worker) => worker,
                    Err(err) => {
                        finish_all(spawned);
                        return Err(err);
                    }
                };
                spawned.push(worker);
            }
            *worker_handles = spawned;
        }
        Ok(())
    }
}

impl VirtioDevice for VirtioBlock {
    impl_device_type!(VirtioDeviceType::Block);

    fn id(&self) -> &str {
        &self.config.drive_id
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
        usize::from(
            self.config
                .num_queues
                .map_or(DEFAULT_BLOCK_NUM_QUEUES, NonZeroU16::get),
        )
    }

    fn queue_config(&self, index: usize) -> Option<&QueueConfig> {
        match &self.state {
            BlockRuntimeState::Configuring(resources, _) => {
                resources.get(index).map(|r| &r.queue.config)
            }
            BlockRuntimeState::Inline(worker) => {
                (index == 0).then_some(&worker.resources.queue.config)
            }
            BlockRuntimeState::Threaded(active) => active.queue_configs.get(index),
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    fn queue_config_mut(&mut self, index: usize) -> Option<&mut QueueConfig> {
        match &mut self.state {
            BlockRuntimeState::Configuring(resources, _) => {
                resources.get_mut(index).map(|r| &mut r.queue.config)
            }
            BlockRuntimeState::Inline(worker) => {
                (index == 0).then_some(&mut worker.resources.queue.config)
            }
            BlockRuntimeState::Threaded(active) => active.queue_configs.get_mut(index),
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    fn queue_event(&self, index: usize) -> Option<&EventFd> {
        match &self.state {
            BlockRuntimeState::Configuring(resources, _) => {
                resources.get(index).map(|r| &r.queue_evt)
            }
            BlockRuntimeState::Inline(worker) => {
                (index == 0).then_some(&worker.resources.queue_evt)
            }
            // One queue per worker: the transport's clone is the handle's only queue eventfd.
            BlockRuntimeState::Threaded(active) => active
                .workers
                .handle(index)
                .and_then(|handle| handle.queue_evt(0)),
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    fn interrupt_trigger(&self) -> &dyn VirtioInterrupt {
        match &self.state {
            BlockRuntimeState::Inline(worker) => worker.active_state.interrupt.deref(),
            BlockRuntimeState::Threaded(active) => active.interrupt.deref(),
            BlockRuntimeState::Configuring(_, _) => panic!("Device is not initialized"),
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    fn config_as_bytes(&self) -> &[u8] {
        self.config_space.as_slice()
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        self.metrics.cfg_fails.inc();
        warn!(
            "virtio-block: guest driver attempted to write device config (offset={:#x}, len={:#x})",
            offset,
            data.len()
        );
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: Arc<dyn VirtioInterrupt>,
    ) -> Result<(), ActivateError> {
        assert!(!self.is_activated());

        let event_idx = self.has_feature(u64::from(VIRTIO_RING_F_EVENT_IDX));

        let BlockRuntimeState::Configuring(resources, _) = &mut self.state else {
            unreachable!("inactive device is not configurable");
        };

        // The driver can use fewer queues than the device exposes.
        for resource in resources.iter_mut() {
            if resource.queue.config.ready {
                resource
                    .queue
                    .initialize(&mem)
                    .map_err(ActivateError::QueueMemoryError)?;
                if event_idx {
                    resource.queue.enable_notif_suppression();
                }
            }
        }

        if self.activate_evt.write(1).is_err() {
            self.metrics.activate_fails.inc();
            return Err(ActivateError::EventFd);
        }

        let BlockRuntimeState::Configuring(mut resources, worker_handles) =
            std::mem::replace(&mut self.state, BlockRuntimeState::Placeholder)
        else {
            unreachable!("state checked before activation");
        };

        if self.is_inline() {
            assert_eq!(resources.len(), 1, "inline block must have one queue");
            self.state = BlockRuntimeState::Inline(BlockWorker {
                resources: resources.pop().unwrap(),
                rate_limiter: self.rate_limiter.clone(),
                discard_supported: self.acked_features & (1u64 << VIRTIO_BLK_F_DISCARD) != 0,
                active_state: ActiveState { mem, interrupt },
                metrics: self.metrics.clone(),
            });
        } else {
            assert_eq!(
                worker_handles.len(),
                resources.len(),
                "one worker must be spawned for each block queue"
            );
            let queue_configs = resources.iter().map(|r| r.queue.config.clone()).collect();
            for (resources, handle) in resources.into_iter().zip(&worker_handles) {
                handle.start(BlockWorker {
                    resources,
                    rate_limiter: self.rate_limiter.clone(),
                    discard_supported: self.acked_features & (1u64 << VIRTIO_BLK_F_DISCARD) != 0,
                    active_state: ActiveState {
                        mem: mem.clone(),
                        interrupt: interrupt.clone(),
                    },
                    metrics: self.metrics.clone(),
                });
            }
            self.state = BlockRuntimeState::Threaded(ThreadedActive {
                workers: ThreadedWorkers::Running(worker_handles),
                interrupt,
                queue_configs,
            });
        }
        Ok(())
    }

    fn is_activated(&self) -> bool {
        matches!(
            &self.state,
            BlockRuntimeState::Inline(_) | BlockRuntimeState::Threaded(_)
        )
    }

    fn deactivate(&mut self) {
        // `_reset` moves data-path resources back into the configuring state.
    }

    fn _reset(&mut self) -> bool {
        // Resources coming back from workers were drained by `BlockWorker::into_resources`; only
        // the ones that never left the device still need it.
        let state = std::mem::replace(&mut self.state, BlockRuntimeState::Placeholder);
        let (resources, worker_handles) = match state {
            BlockRuntimeState::Threaded(active) => {
                assert_eq!(
                    active.workers.len(),
                    active.queue_configs.len(),
                    "active block queues must have one worker each"
                );
                match active.workers {
                    // Each worker resets on its own thread, all of them in parallel.
                    ThreadedWorkers::Running(handles) => {
                        let resources = reset_all(&handles)
                            .into_iter()
                            .map(|resources| {
                                resources.expect("a reset block worker must return its resources")
                            })
                            .collect();
                        (resources, handles)
                    }
                    // Paused for a snapshot, the device holds the workers: reset them in place, as
                    // for an inline device.
                    ThreadedWorkers::Paused(paused) => paused
                        .into_iter()
                        .map(|(handle, worker)| (worker.into_resources(), handle))
                        .unzip(),
                }
            }
            BlockRuntimeState::Inline(worker) => (vec![worker.into_resources()], Vec::new()),
            BlockRuntimeState::Configuring(mut resources, worker_handles) => {
                resources.iter_mut().for_each(BlockResources::reset);
                (resources, worker_handles)
            }
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        };

        assert_eq!(
            resources.len(),
            self.num_queues(),
            "reset must recover every block queue"
        );

        self.state = BlockRuntimeState::Configuring(resources, worker_handles);
        true
    }

    fn reset_queues(&mut self) {
        if let BlockRuntimeState::Configuring(resources, _) = &mut self.state {
            for resource in resources {
                resource.queue.reset();
            }
        }
    }

    fn kick(&mut self) {
        match &mut self.state {
            BlockRuntimeState::Threaded(active) => {
                // Paused workers go back to their threads first, as activation hands them over.
                if let ThreadedWorkers::Paused(paused) = &mut active.workers {
                    let handles = std::mem::take(paused)
                        .into_iter()
                        .map(|(handle, worker)| {
                            handle.start(worker);
                            handle
                        })
                        .collect();
                    active.workers = ThreadedWorkers::Running(handles);
                }
                let ThreadedWorkers::Running(handles) = &active.workers else {
                    unreachable!("the workers were started above");
                };
                for handle in handles {
                    handle.kick();
                }
            }
            BlockRuntimeState::Inline(_) => self.notify_queue_events(),
            BlockRuntimeState::Configuring(_, _) => {}
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }

    fn commit_dirty(&self) {
        match &self.state {
            BlockRuntimeState::Configuring(resources, _) => {
                for resource in resources {
                    resource.queue.commit_dirty();
                }
            }
            BlockRuntimeState::Inline(worker) => worker.resources.queue.commit_dirty(),
            BlockRuntimeState::Threaded(active) => match &active.workers {
                ThreadedWorkers::Running(handles) => commit_dirty_all(handles),
                ThreadedWorkers::Paused(paused) => {
                    for (_, worker) in paused {
                        worker.resources.queue.commit_dirty();
                    }
                }
            },
            BlockRuntimeState::Placeholder => unreachable!("not a runtime state"),
        }
    }
}

impl Drop for VirtioBlock {
    fn drop(&mut self) {
        let flush = self.config.cache_type == CacheType::Writeback;

        // Every queue completes its pending I/O first, then the drive flushes once.
        let mut resources: Vec<_> =
            match std::mem::replace(&mut self.state, BlockRuntimeState::Placeholder) {
                BlockRuntimeState::Inline(mut worker) => {
                    if let Err(err) = worker.resources.disk.file_engine.drain(true) {
                        error!("Failed to drain block IO engine on drop: {:?}", err);
                    }
                    vec![worker.resources]
                }
                // A running worker drains on its thread and returns its queue as it exits.
                BlockRuntimeState::Threaded(ThreadedActive {
                    workers: ThreadedWorkers::Running(handles),
                    ..
                }) => finish_all(handles).into_iter().flatten().collect(),
                // Paused workers drained when they were handed back. A parked thread owns no
                // runtime resources: finishing only joins it.
                BlockRuntimeState::Threaded(ThreadedActive {
                    workers: ThreadedWorkers::Paused(paused),
                    ..
                }) => {
                    let (handles, workers): (Vec<_>, Vec<_>) = paused.into_iter().unzip();
                    finish_all(handles);
                    workers.into_iter().map(|worker| worker.resources).collect()
                }
                // Nothing was submitted since activation or the reset, which drained every queue.
                BlockRuntimeState::Configuring(resources, worker_handles) => {
                    // A parked thread owns no runtime resources: finishing only joins it.
                    finish_all(worker_handles);
                    resources
                }
                BlockRuntimeState::Placeholder => return,
            };
        if flush {
            flush_disk(&mut resources);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::metadata;
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::thread;
    use std::time::Duration;

    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::check_metric_after_block;
    use crate::devices::virtio::block::virtio::request::*;
    use crate::devices::virtio::block::virtio::test_utils::{
        RequestDescriptorChain, default_block, default_mq_block, default_threaded_block,
        read_blk_req_descriptors, set_queue, set_rate_limiter, simulate_async_completion_event,
        simulate_queue_and_async_completion_events, simulate_queue_event,
    };
    use crate::devices::virtio::block::virtio::{DEFAULT_BLOCK_NUM_QUEUES, IO_URING_NUM_ENTRIES};
    use crate::devices::virtio::queue::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
    use crate::devices::virtio::test_utils::{VirtQueue, default_interrupt, default_mem};
    use crate::rate_limiter::{TokenBucket, TokenType};
    use crate::seccomp::BPF_MAX_LEN;
    use crate::vstate::memory::{Address, Bytes, GuestAddress};
    use utils::time::MockClock;

    #[test]
    fn test_calculate_blk_size_and_topology() {
        let attrs = BlockDeviceAttributes {
            logical_block_size: 0,
            physical_block_size: 0,
            min_io_size: 0,
            opt_io_size: 0,
        };
        assert!(calculate_blk_size_and_topology(attrs).is_none());

        let attrs = BlockDeviceAttributes {
            logical_block_size: 512,
            physical_block_size: 512 * (1 << 3),
            min_io_size: 64 * 512,
            opt_io_size: 128 * 512,
        };
        let (logical_size, topology) = calculate_blk_size_and_topology(attrs).unwrap();
        assert_eq!(logical_size, 512);
        assert_eq!(topology.physical_block_exp, 3);
        assert_eq!(topology.alignment_offset, 0);
        assert_eq!(topology.min_io_size, 64);
        assert_eq!(topology.opt_io_size, 128);
    }

    #[test]
    fn test_from_config() {
        let block_config = BlockDeviceConfig {
            drive_id: "".to_string(),
            partuuid: None,
            is_root_device: false,
            cache_type: CacheType::Unsafe,

            is_read_only: Some(true),
            discard: None,
            num_queues: None,
            path_on_host: Some("path".to_string()),
            rate_limiter: None,
            file_engine_type: Default::default(),
            blk_size: None,
            topology: None,

            socket: None,
        };
        VirtioBlockConfig::try_from(&block_config).unwrap();

        let block_config = BlockDeviceConfig {
            drive_id: "".to_string(),
            partuuid: None,
            is_root_device: false,
            cache_type: CacheType::Unsafe,

            is_read_only: None,
            discard: None,
            num_queues: None,
            path_on_host: None,
            rate_limiter: None,
            file_engine_type: Default::default(),
            blk_size: None,
            topology: None,

            socket: Some("sock".to_string()),
        };
        VirtioBlockConfig::try_from(&block_config).unwrap_err();

        let block_config = BlockDeviceConfig {
            drive_id: "".to_string(),
            partuuid: None,
            is_root_device: false,
            cache_type: CacheType::Unsafe,

            is_read_only: Some(true),
            discard: None,
            num_queues: None,
            path_on_host: Some("path".to_string()),
            rate_limiter: None,
            file_engine_type: Default::default(),
            blk_size: None,
            topology: None,

            socket: Some("sock".to_string()),
        };
        VirtioBlockConfig::try_from(&block_config).unwrap_err();
    }

    #[test]
    fn test_disk_backing_file_helper() {
        let num_sectors = 2;
        let f = TempFile::new().unwrap();
        let size = u64::from(SECTOR_SIZE) * num_sectors;
        f.as_file().set_len(size).unwrap();

        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let disk_properties =
                DiskProperties::new(f.as_path().to_str().unwrap(), true, engine).unwrap();

            assert_eq!(size, u64::from(SECTOR_SIZE) * num_sectors);
            assert_eq!(disk_properties.nsectors, num_sectors);
            // Testing `backing_file.virtio_block_disk_image_id()` implies
            // duplicating that logic in tests, so skipping it.

            let res = DiskProperties::new("invalid-disk-path", true, engine);
            assert!(
                matches!(res, Err(VirtioBlockError::BackingFile(_, _))),
                "{:?}",
                res
            );
        }
    }

    #[test]
    fn test_virtio_features() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);

            assert_eq!(block.device_type(), VirtioDeviceType::Block);

            let features: u64 = (1u64 << VIRTIO_F_VERSION_1)
                | (1u64 << VIRTIO_RING_F_EVENT_IDX)
                | (1u64 << VIRTIO_BLK_F_BLK_SIZE)
                | (1u64 << VIRTIO_BLK_F_TOPOLOGY)
                | (1u64 << VIRTIO_BLK_F_MQ);

            assert_eq!(
                block.avail_features_by_page(0),
                (features & 0xffffffff) as u32,
            );
            assert_eq!(block.avail_features_by_page(1), (features >> 32) as u32);

            for i in 2..10 {
                assert_eq!(block.avail_features_by_page(i), 0u32);
            }

            for i in 0..10 {
                block.ack_features_by_page(i, u32::MAX);
            }
            assert_eq!(block.acked_features, features);
        }
    }

    #[test]
    fn test_discard_feature() {
        let f = TempFile::new().unwrap();
        f.as_file().set_len(0x1000).unwrap();
        let path = f.as_path().to_str().unwrap().to_string();
        let config = VirtioBlockConfig {
            drive_id: "discard_feature".to_string(),
            path_on_host: path.clone(),
            is_root_device: false,
            partuuid: None,
            is_read_only: false,
            discard: true,
            num_queues: None,
            cache_type: CacheType::Unsafe,
            rate_limiter: None,
            file_engine_type: FileEngineType::Sync,
            blk_size: Some(4096),
            topology: None,
        };

        let mut block = VirtioBlock::new(config).unwrap();
        assert_eq!(
            block.avail_features & (1u64 << VIRTIO_BLK_F_DISCARD),
            1u64 << VIRTIO_BLK_F_DISCARD
        );
        assert_eq!(block.config_space.discard_sector_alignment, 8);

        let replacement = TempFile::new().unwrap();
        replacement.as_file().set_len(0x1000).unwrap();
        block
            .update_disk_image(replacement.as_path().to_str().unwrap().to_string())
            .unwrap();
        assert_eq!(block.config_space.discard_sector_alignment, 8);

        let async_config = VirtioBlockConfig {
            drive_id: "discard_async_unsupported".to_string(),
            path_on_host: path,
            is_root_device: false,
            partuuid: None,
            is_read_only: false,
            discard: true,
            num_queues: None,
            cache_type: CacheType::Unsafe,
            rate_limiter: None,
            file_engine_type: FileEngineType::Async,
            blk_size: None,
            topology: None,
        };
        assert!(matches!(
            VirtioBlock::new(async_config),
            Err(VirtioBlockError::DiscardAsyncUnsupported)
        ));

        let f = TempFile::new().unwrap();
        f.as_file().set_len(0x1000).unwrap();
        let read_only_config = VirtioBlockConfig {
            drive_id: "discard_read_only_unsupported".to_string(),
            path_on_host: f.as_path().to_str().unwrap().to_string(),
            is_root_device: false,
            partuuid: None,
            is_read_only: true,
            discard: true,
            num_queues: None,
            cache_type: CacheType::Unsafe,
            rate_limiter: None,
            file_engine_type: FileEngineType::Sync,
            blk_size: None,
            topology: None,
        };
        assert!(matches!(
            VirtioBlock::new(read_only_config),
            Err(VirtioBlockError::DiscardReadOnlyUnsupported)
        ));
    }

    #[test]
    fn test_discard_requires_negotiated_feature() {
        let f = TempFile::new().unwrap();
        f.as_file().set_len(0x1000).unwrap();
        let config = VirtioBlockConfig {
            drive_id: "discard_negotiation".to_string(),
            path_on_host: f.as_path().to_str().unwrap().to_string(),
            is_root_device: false,
            partuuid: None,
            is_read_only: false,
            discard: true,
            num_queues: None,
            cache_type: CacheType::Unsafe,
            rate_limiter: None,
            file_engine_type: FileEngineType::Sync,
            blk_size: None,
            topology: None,
        };

        let mut block = VirtioBlock::new(config).unwrap();
        let mem = default_mem();
        let interrupt = default_interrupt();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());
        block.activate(mem.clone(), interrupt).unwrap();

        let chain = RequestDescriptorChain::new(&vq);
        chain.set_header(RequestHeader::new(VIRTIO_BLK_T_DISCARD, 0));
        chain.data_desc.flags.set(VIRTQ_DESC_F_NEXT);
        chain.data_desc.len.set(16);

        let mut discard_range = [0_u8; 16];
        discard_range[8..12].copy_from_slice(&1_u32.to_le_bytes());
        mem.write_slice(&discard_range, GuestAddress(chain.data_desc.addr.get()))
            .unwrap();

        simulate_queue_event(&mut block, Some(true));

        assert_eq!(vq.used.idx.get(), 1);
        assert_eq!(vq.used.ring[0].get().id, 0);
        assert_eq!(vq.used.ring[0].get().len, 1);
        assert_eq!(
            mem.read_obj::<u32>(GuestAddress(chain.status_desc.addr.get()))
                .unwrap(),
            VIRTIO_BLK_S_UNSUPP
        );
    }

    #[test]
    fn test_config_as_bytes() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let block = default_block(engine);

            let config = block.config_as_bytes();
            // The block's backing file size is 0x1000, so there are 8 (4096/512) sectors.
            let expected_config_space = ConfigSpace {
                capacity: 8,
                ..Default::default()
            };
            assert_eq!(config, expected_config_space.as_slice());
        }
    }

    #[test]
    fn test_virtio_device_config_space_is_read_only() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);

            // Snapshot the config space before any write attempt.
            let initial_config = block.config_as_bytes().to_vec();

            // A guest write must be rejected: the config space is left unchanged
            // and the attempt is counted under cfg_fails.
            let cfg_fails_before = block.metrics.cfg_fails.count();
            block.write_config(
                0,
                ConfigSpace {
                    capacity: 0x1122334455667788,
                    ..Default::default()
                }
                .as_slice(),
            );
            assert_eq!(block.config_as_bytes(), initial_config);
            assert_eq!(block.metrics.cfg_fails.count(), cfg_fails_before + 1);
        }
    }

    #[test]
    fn test_invalid_request() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt).unwrap();
            read_blk_req_descriptors(&vq);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());

            // Request is invalid because the first descriptor is write-only.
            vq.dtable[0]
                .flags
                .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);
            mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                .unwrap();

            simulate_queue_event(&mut block, Some(true));

            assert_eq!(vq.used.idx.get(), 1);
            assert_eq!(vq.used.ring[0].get().id, 0);
            assert_eq!(vq.used.ring[0].get().len, 0);
        }
    }

    #[test]
    fn test_addr_out_of_bounds() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            // Default mem size is 0x10000
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt).unwrap();
            read_blk_req_descriptors(&vq);
            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());

            // Read at out of bounds address.
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                // Mark the next available descriptor.
                vq.avail.idx.set(1);

                vq.dtable[1].set(0x20000, 0x1000, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, 2);
                mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                    .unwrap();

                simulate_queue_and_async_completion_events(&mut block, true);

                assert_eq!(vq.used.idx.get(), 1);

                let used = vq.used.ring[0].get();
                let status_addr = GuestAddress(vq.dtable[2].addr.get());
                assert_eq!(used.len, 1);
                assert_eq!(
                    u32::from(mem.read_obj::<u8>(status_addr).unwrap()),
                    VIRTIO_BLK_S_IOERR
                );
            }

            // Write at out of bounds address.
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                // Mark the next available descriptor.
                vq.avail.idx.set(1);

                vq.dtable[1].set(0x20000, 0x1000, VIRTQ_DESC_F_NEXT, 2);
                mem.write_obj::<u32>(VIRTIO_BLK_T_OUT, request_type_addr)
                    .unwrap();

                simulate_queue_and_async_completion_events(&mut block, true);

                assert_eq!(vq.used.idx.get(), 1);

                let used = vq.used.ring[0].get();
                let status_addr = GuestAddress(vq.dtable[2].addr.get());
                assert_eq!(used.len, 1);
                assert_eq!(
                    u32::from(mem.read_obj::<u8>(status_addr).unwrap()),
                    VIRTIO_BLK_S_IOERR
                );
            }
        }
    }

    #[test]
    fn test_request_parse_failures() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt).unwrap();
            read_blk_req_descriptors(&vq);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());

            {
                // First descriptor no longer writable.
                vq.dtable[0].flags.set(VIRTQ_DESC_F_NEXT);
                vq.dtable[1].flags.set(VIRTQ_DESC_F_NEXT);

                // Generate a seek execute error caused by a very large sector number.
                let request_header = RequestHeader::new(VIRTIO_BLK_T_OUT, 0x000f_ffff_ffff);
                mem.write_obj::<RequestHeader>(request_header, request_type_addr)
                    .unwrap();

                simulate_queue_event(&mut block, Some(true));

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 0);
            }

            {
                // Reset the queue to reuse descriptors and memory.
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                vq.dtable[1]
                    .flags
                    .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);
                // Set sector to a valid number large enough that the full 0x1000 read will fail.
                let request_header = RequestHeader::new(VIRTIO_BLK_T_IN, 10);
                mem.write_obj::<RequestHeader>(request_header, request_type_addr)
                    .unwrap();

                simulate_queue_event(&mut block, Some(true));

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 0);
            }
        }
    }

    #[test]
    fn test_unsupported_request_type() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt).unwrap();
            read_blk_req_descriptors(&vq);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());
            let status_addr = GuestAddress(vq.dtable[2].addr.get());

            // Currently only VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
            // VIRTIO_BLK_T_FLUSH and VIRTIO_BLK_T_GET_ID  are supported.
            // Generate an unsupported request.
            let request_header = RequestHeader::new(42, 0);
            mem.write_obj::<RequestHeader>(request_header, request_type_addr)
                .unwrap();

            simulate_queue_event(&mut block, Some(true));

            assert_eq!(vq.used.idx.get(), 1);
            assert_eq!(vq.used.ring[0].get().id, 0);
            assert_eq!(vq.used.ring[0].get().len, 1);
            assert_eq!(
                mem.read_obj::<u32>(status_addr).unwrap(),
                VIRTIO_BLK_S_UNSUPP
            );
        }
    }

    #[test]
    fn test_end_of_region() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt).unwrap();
            read_blk_req_descriptors(&vq);
            vq.dtable[1].set(0xf000, 0x1000, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, 2);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());
            let status_addr = GuestAddress(vq.dtable[2].addr.get());

            vq.used.idx.set(0);

            mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                .unwrap();
            vq.dtable[1]
                .flags
                .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);

            check_metric_after_block!(
                &block.metrics.read_count,
                1,
                simulate_queue_and_async_completion_events(&mut block, true)
            );

            assert_eq!(vq.used.idx.get(), 1);
            assert_eq!(vq.used.ring[0].get().id, 0);
            // Added status byte length.
            assert_eq!(vq.used.ring[0].get().len, vq.dtable[1].len.get() + 1);
            assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);
        }
    }

    #[test]
    fn test_read_write() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt).unwrap();
            read_blk_req_descriptors(&vq);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());
            let data_addr = GuestAddress(vq.dtable[1].addr.get());
            let status_addr = GuestAddress(vq.dtable[2].addr.get());

            let empty_data = vec![0; 512];
            let rand_data = vmm_sys_util::rand::rand_alphanumerics(1024)
                .as_bytes()
                .to_vec();

            // Write with invalid data len (not a multiple of 512).
            {
                mem.write_obj::<u32>(VIRTIO_BLK_T_OUT, request_type_addr)
                    .unwrap();
                // Make data read only, 512 bytes in len, and set the actual value to be written.
                vq.dtable[1].flags.set(VIRTQ_DESC_F_NEXT);
                vq.dtable[1].len.set(511);
                mem.write_slice(&rand_data[..511], data_addr).unwrap();

                simulate_queue_and_async_completion_events(&mut block, true);

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 0);

                // Check that the data wasn't written to the file
                let mut buf = [0u8; 512];
                block
                    .disk()
                    .file_engine
                    .file()
                    .seek(SeekFrom::Start(0))
                    .unwrap();
                block
                    .disk()
                    .file_engine
                    .file()
                    .read_exact(&mut buf)
                    .unwrap();
                assert_eq!(buf, empty_data.as_slice());
            }

            // Write from valid address, with an overflowing length.
            {
                let mut block = default_block(engine);

                // Default mem size is 0x10000
                let mem = default_mem();
                let interrupt = default_interrupt();
                let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
                set_queue(&mut block, 0, vq.create_queue());
                block.activate(mem.clone(), interrupt).unwrap();
                read_blk_req_descriptors(&vq);
                let request_type_addr = GuestAddress(vq.dtable[0].addr.get());

                vq.dtable[1].set(0xff00, 0x1000, VIRTQ_DESC_F_NEXT, 2);
                mem.write_obj::<u32>(VIRTIO_BLK_T_OUT, request_type_addr)
                    .unwrap();

                // Mark the next available descriptor.
                vq.avail.idx.set(1);
                vq.used.idx.set(0);

                check_metric_after_block!(
                    &block.metrics.invalid_reqs_count,
                    1,
                    simulate_queue_and_async_completion_events(&mut block, true)
                );

                let used_idx = vq.used.idx.get();
                assert_eq!(used_idx, 1);

                let status_addr = GuestAddress(vq.dtable[2].addr.get());
                assert_eq!(
                    u32::from(mem.read_obj::<u8>(status_addr).unwrap()),
                    VIRTIO_BLK_S_IOERR
                );
            }

            // Write.
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                mem.write_obj::<u32>(VIRTIO_BLK_T_OUT, request_type_addr)
                    .unwrap();
                // Make data read only, 512 bytes in len, and set the actual value to be written.
                vq.dtable[1].flags.set(VIRTQ_DESC_F_NEXT);
                vq.dtable[1].len.set(512);
                mem.write_slice(&rand_data[..512], data_addr).unwrap();

                check_metric_after_block!(
                    &block.metrics.write_count,
                    1,
                    simulate_queue_and_async_completion_events(&mut block, true)
                );

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 1);
                assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);
            }

            // Read with invalid data len (not a multiple of 512).
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                    .unwrap();
                vq.dtable[1]
                    .flags
                    .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);
                vq.dtable[1].len.set(511);
                mem.write_slice(empty_data.as_slice(), data_addr).unwrap();

                simulate_queue_and_async_completion_events(&mut block, true);

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                // The descriptor should have been discarded.
                assert_eq!(vq.used.ring[0].get().len, 0);

                // Check that no data was read.
                let mut buf = [0u8; 512];
                mem.read_slice(&mut buf, data_addr).unwrap();
                assert_eq!(buf, empty_data.as_slice());
            }

            // Read.
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                    .unwrap();
                vq.dtable[1]
                    .flags
                    .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);
                vq.dtable[1].len.set(512);
                mem.write_slice(empty_data.as_slice(), data_addr).unwrap();

                check_metric_after_block!(
                    &block.metrics.read_count,
                    1,
                    simulate_queue_and_async_completion_events(&mut block, true)
                );

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                // Added status byte length.
                assert_eq!(vq.used.ring[0].get().len, vq.dtable[1].len.get() + 1);
                assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);

                // Check that the data is the same that we wrote before
                let mut buf = [0u8; 512];
                mem.read_slice(&mut buf, data_addr).unwrap();
                assert_eq!(buf, &rand_data[..512]);
            }

            // Read with error.
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                    .unwrap();
                vq.dtable[1]
                    .flags
                    .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);
                mem.write_slice(empty_data.as_slice(), data_addr).unwrap();

                let size = block
                    .disk()
                    .file_engine
                    .file()
                    .seek(SeekFrom::End(0))
                    .unwrap();
                block.disk().file_engine.file().set_len(size / 2).unwrap();
                mem.write_obj(10, GuestAddress(request_type_addr.0 + 8))
                    .unwrap();

                simulate_queue_and_async_completion_events(&mut block, true);

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                // The descriptor should have been discarded.
                assert_eq!(vq.used.ring[0].get().len, 0);

                // Check that no data was read.
                let mut buf = [0u8; 512];
                mem.read_slice(&mut buf, data_addr).unwrap();
                assert_eq!(buf, empty_data.as_slice());
            }

            // Partial buffer error on read.
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                    .unwrap();
                vq.dtable[1]
                    .flags
                    .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);

                let size = block
                    .disk()
                    .file_engine
                    .file()
                    .seek(SeekFrom::End(0))
                    .unwrap();
                block.disk().file_engine.file().set_len(size / 2).unwrap();
                // Update sector number: stored at `request_type_addr.0 + 8`
                mem.write_obj(5, GuestAddress(request_type_addr.0 + 8))
                    .unwrap();

                // This will attempt to read past end of file.
                simulate_queue_and_async_completion_events(&mut block, true);

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);

                // No data since can't read past end of file, only status byte length.
                assert_eq!(vq.used.ring[0].get().len, 1);
                assert_eq!(
                    mem.read_obj::<u32>(status_addr).unwrap(),
                    VIRTIO_BLK_S_IOERR
                );

                // Check that no data was read since we can't read past the end of the file.
                let mut buf = [0u8; 512];
                mem.read_slice(&mut buf, data_addr).unwrap();
                assert_eq!(buf, empty_data.as_slice());
            }

            {
                // Note: this test case only works because when we truncated the file above (with
                // set_len), we did not update the sector count stored in the block device
                // itself (is still 8, even though the file length is 1024 now, e.g. has 2 sectors).
                // Normally, requests that reach past the final sector are rejected by
                // Request::parse.
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());

                mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                    .unwrap();
                vq.dtable[1]
                    .flags
                    .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);
                vq.dtable[1].len.set(1024);

                mem.write_obj(1, GuestAddress(request_type_addr.0 + 8))
                    .unwrap();

                block
                    .disk()
                    .file_engine
                    .file()
                    .seek(SeekFrom::Start(512))
                    .unwrap();
                block
                    .disk()
                    .file_engine
                    .file()
                    .write_all(&rand_data[512..])
                    .unwrap();

                simulate_queue_and_async_completion_events(&mut block, true);

                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);

                assert_eq!(
                    mem.read_obj::<u32>(status_addr).unwrap(),
                    VIRTIO_BLK_S_IOERR
                );

                // Check that we correctly read the second file sector.
                let mut buf = [0u8; 512];
                mem.read_slice(&mut buf, data_addr).unwrap();
                assert_eq!(buf, rand_data[512..]);
            }

            // Read at valid address, with an overflowing length.
            {
                let mut block = default_block(engine);

                // Default mem size is 0x10000
                let mem = default_mem();
                let interrupt = default_interrupt();
                let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
                set_queue(&mut block, 0, vq.create_queue());
                block.activate(mem.clone(), interrupt).unwrap();
                read_blk_req_descriptors(&vq);
                vq.dtable[1].set(0xff00, 0x1000, VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, 2);

                let request_type_addr = GuestAddress(vq.dtable[0].addr.get());

                // Mark the next available descriptor.
                vq.avail.idx.set(1);
                vq.used.idx.set(0);

                mem.write_obj::<u32>(VIRTIO_BLK_T_IN, request_type_addr)
                    .unwrap();
                vq.dtable[1]
                    .flags
                    .set(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE);

                check_metric_after_block!(
                    &block.metrics.invalid_reqs_count,
                    1,
                    simulate_queue_and_async_completion_events(&mut block, true)
                );

                let used_idx = vq.used.idx.get();
                assert_eq!(used_idx, 1);

                let status_addr = GuestAddress(vq.dtable[2].addr.get());
                assert_eq!(
                    u32::from(mem.read_obj::<u8>(status_addr).unwrap()),
                    VIRTIO_BLK_S_IOERR
                );
            }
        }
    }

    #[test]
    fn test_flush() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt).unwrap();
            read_blk_req_descriptors(&vq);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());
            let status_addr = GuestAddress(vq.dtable[2].addr.get());

            // Flush completes successfully without a data descriptor.
            {
                vq.dtable[0].next.set(2);

                mem.write_obj::<u32>(VIRTIO_BLK_T_FLUSH, request_type_addr)
                    .unwrap();

                simulate_queue_and_async_completion_events(&mut block, true);
                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 1);
                assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);
            }

            // Flush completes successfully even with a data descriptor.
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());
                vq.dtable[0].next.set(1);

                mem.write_obj::<u32>(VIRTIO_BLK_T_FLUSH, request_type_addr)
                    .unwrap();

                simulate_queue_and_async_completion_events(&mut block, true);
                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                // status byte length.
                assert_eq!(vq.used.ring[0].get().len, 1);
                assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);
            }
        }
    }

    #[test]
    fn test_get_device_id() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt).unwrap();
            read_blk_req_descriptors(&vq);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());
            let data_addr = GuestAddress(vq.dtable[1].addr.get());
            let status_addr = GuestAddress(vq.dtable[2].addr.get());
            let blk_metadata = block.disk().file_engine.file().metadata();

            // Test that the driver receives the correct device id.
            {
                vq.dtable[1].len.set(VIRTIO_BLK_ID_BYTES);

                mem.write_obj::<u32>(VIRTIO_BLK_T_GET_ID, request_type_addr)
                    .unwrap();

                simulate_queue_event(&mut block, Some(true));
                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 21);
                assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);

                let blk_meta = blk_metadata.unwrap();
                let expected_device_id = format!(
                    "{}{}{}",
                    blk_meta.st_dev(),
                    blk_meta.st_rdev(),
                    blk_meta.st_ino()
                );

                let mut buf = [0; VIRTIO_BLK_ID_BYTES as usize];
                mem.read_slice(&mut buf, data_addr).unwrap();
                let chars_to_trim: &[char] = &['\u{0}'];
                let received_device_id = String::from_utf8(buf.to_ascii_lowercase())
                    .unwrap()
                    .trim_matches(chars_to_trim)
                    .to_string();
                assert_eq!(received_device_id, expected_device_id);
            }

            // Test that a device ID request will be discarded, if it fails to provide enough buffer
            // space.
            {
                vq.used.idx.set(0);
                set_queue(&mut block, 0, vq.create_queue());
                vq.dtable[1].len.set(VIRTIO_BLK_ID_BYTES - 1);

                mem.write_obj::<u32>(VIRTIO_BLK_T_GET_ID, request_type_addr)
                    .unwrap();

                simulate_queue_event(&mut block, Some(true));
                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 0);
            }
        }
    }

    fn add_flush_requests_batch(block: &mut VirtioBlock, vq: &VirtQueue, count: u16) {
        let mem = vq.memory();
        vq.avail.idx.set(0);
        vq.used.idx.set(0);
        set_queue(block, 0, vq.create_queue());

        let hdr_addr = vq
            .end()
            .checked_align_up(std::mem::align_of::<RequestHeader>() as u64)
            .unwrap();
        // Write request header. All requests will use the same header.
        mem.write_obj(RequestHeader::new(VIRTIO_BLK_T_FLUSH, 0), hdr_addr)
            .unwrap();

        let mut status_addr = hdr_addr
            .checked_add(std::mem::size_of::<RequestHeader>() as u64)
            .unwrap()
            .checked_align_up(4)
            .unwrap();

        for i in 0..count {
            let idx = i * 2;

            let hdr_desc = &vq.dtable[idx as usize];
            hdr_desc.addr.set(hdr_addr.0);
            hdr_desc.flags.set(VIRTQ_DESC_F_NEXT);
            hdr_desc.next.set(idx + 1);

            let status_desc = &vq.dtable[idx as usize + 1];
            status_desc.addr.set(status_addr.0);
            status_desc.flags.set(VIRTQ_DESC_F_WRITE);
            status_desc.len.set(4);
            status_addr = status_addr.checked_add(4).unwrap();

            vq.avail.ring[i as usize].set(idx);
            vq.avail.idx.set(i + 1);
        }
    }

    fn check_flush_requests_batch(count: u16, vq: &VirtQueue) {
        let used_idx = vq.used.idx.get();
        assert_eq!(used_idx, count);

        for i in 0..count {
            let used = vq.used.ring[i as usize].get();
            let status_addr = vq.dtable[used.id as usize + 1].addr.get();
            assert_eq!(used.len, 1);
            assert_eq!(
                u32::from(
                    vq.memory()
                        .read_obj::<u8>(GuestAddress(status_addr))
                        .unwrap(),
                ),
                VIRTIO_BLK_S_OK
            );
        }
    }

    #[test]
    fn test_io_engine_throttling() {
        // FullSQueue BlockError
        {
            let mut block = default_block(FileEngineType::Async);

            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, IO_URING_NUM_ENTRIES * 4);
            block.resources_mut()[0].queue = vq.create_queue();
            block.activate(mem.clone(), interrupt).unwrap();

            // Run scenario that doesn't trigger FullSq BlockError: Add sq_size flush requests.
            add_flush_requests_batch(&mut block, &vq, IO_URING_NUM_ENTRIES);
            simulate_queue_event(&mut block, Some(false));
            assert!(!block.resources()[0].is_io_engine_throttled);
            simulate_async_completion_event(&mut block, true);
            check_flush_requests_batch(IO_URING_NUM_ENTRIES, &vq);

            // Run scenario that triggers FullSqError : Add sq_size + 10 flush requests.
            add_flush_requests_batch(&mut block, &vq, IO_URING_NUM_ENTRIES + 10);
            simulate_queue_event(&mut block, Some(false));
            assert!(block.resources()[0].is_io_engine_throttled);
            // When the async_completion_event is triggered:
            // 1. sq_size requests should be processed processed.
            // 2. is_io_engine_throttled should be set back to false.
            // 3. process_queue() should be called again.
            simulate_async_completion_event(&mut block, true);
            assert!(!block.resources()[0].is_io_engine_throttled);
            check_flush_requests_batch(IO_URING_NUM_ENTRIES, &vq);
            // check that process_queue() was called again resulting in the processing of the
            // remaining 10 ops.
            simulate_async_completion_event(&mut block, true);
            assert!(!block.resources()[0].is_io_engine_throttled);
            check_flush_requests_batch(IO_URING_NUM_ENTRIES + 10, &vq);
        }

        // FullCQueue BlockError
        {
            let mut block = default_block(FileEngineType::Async);

            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, IO_URING_NUM_ENTRIES * 4);
            block.resources_mut()[0].queue = vq.create_queue();
            block.activate(mem.clone(), interrupt).unwrap();

            // Run scenario that triggers FullCqError. Push 2 * IO_URING_NUM_ENTRIES and wait for
            // completion. Then try to push another entry.
            add_flush_requests_batch(&mut block, &vq, IO_URING_NUM_ENTRIES);
            simulate_queue_event(&mut block, Some(false));
            assert!(!block.resources()[0].is_io_engine_throttled);
            thread::sleep(Duration::from_millis(150));
            add_flush_requests_batch(&mut block, &vq, IO_URING_NUM_ENTRIES);
            simulate_queue_event(&mut block, Some(false));
            assert!(!block.resources()[0].is_io_engine_throttled);
            thread::sleep(Duration::from_millis(150));

            add_flush_requests_batch(&mut block, &vq, 1);
            simulate_queue_event(&mut block, Some(false));
            assert!(block.resources()[0].is_io_engine_throttled);
            simulate_async_completion_event(&mut block, true);
            assert!(!block.resources()[0].is_io_engine_throttled);
            check_flush_requests_batch(IO_URING_NUM_ENTRIES * 2, &vq);
        }

        // Draining the engine for a snapshot makes room too.
        {
            let mut block = default_block(FileEngineType::Async);

            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, IO_URING_NUM_ENTRIES * 4);
            block.resources_mut()[0].queue = vq.create_queue();
            block.activate(mem.clone(), interrupt).unwrap();

            add_flush_requests_batch(&mut block, &vq, IO_URING_NUM_ENTRIES + 10);
            simulate_queue_event(&mut block, Some(false));
            assert!(block.resources()[0].is_io_engine_throttled);
            block.prepare_save();
            assert!(!block.resources()[0].is_io_engine_throttled);
        }
    }

    #[test]
    fn test_prepare_save() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);

            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            block.resources_mut()[0].queue = vq.create_queue();
            block.activate(mem.clone(), interrupt).unwrap();

            // Add a batch of flush requests.
            add_flush_requests_batch(&mut block, &vq, 5);
            simulate_queue_event(&mut block, None);
            block.prepare_save();

            // Check that all the pending flush requests were processed during `prepare_save()`.
            check_flush_requests_batch(5, &vq);
        }
    }

    #[test]
    fn test_bandwidth_rate_limiter() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            read_blk_req_descriptors(&vq);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());
            let data_addr = GuestAddress(vq.dtable[1].addr.get());
            let status_addr = GuestAddress(vq.dtable[2].addr.get());

            // Create bandwidth rate limiter that allows only 5120 bytes/s with bucket size of 8
            // bytes.
            let clock = MockClock::new();
            let mut rl = RateLimiter::new_mocked(512, 0, 100, 0, 0, 0, &clock);
            // Use up the budget.
            assert!(rl.consume(512, TokenType::Bytes));

            set_rate_limiter(&mut block, rl);
            block.activate(mem.clone(), interrupt).unwrap();

            mem.write_obj::<u32>(VIRTIO_BLK_T_OUT, request_type_addr)
                .unwrap();
            // Make data read only, 512 bytes in len, and set the actual value to be written
            vq.dtable[1].flags.set(VIRTQ_DESC_F_NEXT);
            vq.dtable[1].len.set(512);
            mem.write_obj::<u64>(123_456_789, data_addr).unwrap();

            // Following write procedure should fail because of bandwidth rate limiting.
            {
                // Trigger the attempt to write.
                check_metric_after_block!(
                    &block.metrics.rate_limiter_throttled_events,
                    1,
                    simulate_queue_event(&mut block, Some(false))
                );

                // Assert that limiter is blocked.
                assert!(block.rate_limiter.lock().is_blocked());
                // Make sure the data is still queued for processing.
                assert_eq!(vq.used.idx.get(), 0);
            }

            // Advance the shared virtual clock past the refill timer (100ms).
            clock.advance(Duration::from_millis(100));

            // Following write procedure should succeed because bandwidth should now be available.
            {
                check_metric_after_block!(
                    &block.metrics.rate_limiter_throttled_events,
                    0,
                    block.process_rate_limiter_event()
                );
                // Validate the rate_limiter is no longer blocked.
                assert!(!block.rate_limiter.lock().is_blocked());
                // Complete async IO ops if needed
                simulate_async_completion_event(&mut block, true);

                // Make sure the data queue advanced.
                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 1);
                assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);
            }
        }
    }

    #[test]
    fn test_ops_rate_limiter() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            read_blk_req_descriptors(&vq);

            let request_type_addr = GuestAddress(vq.dtable[0].addr.get());
            let data_addr = GuestAddress(vq.dtable[1].addr.get());
            let status_addr = GuestAddress(vq.dtable[2].addr.get());

            // Create ops rate limiter that allows only 10 ops/s with bucket size of 1 ops.
            let clock = MockClock::new();
            let mut rl = RateLimiter::new_mocked(0, 0, 0, 1, 0, 100, &clock);
            // Use up the budget.
            assert!(rl.consume(1, TokenType::Ops));

            set_rate_limiter(&mut block, rl);
            block.activate(mem.clone(), interrupt).unwrap();

            mem.write_obj::<u32>(VIRTIO_BLK_T_OUT, request_type_addr)
                .unwrap();
            // Make data read only, 512 bytes in len, and set the actual value to be written.
            vq.dtable[1].flags.set(VIRTQ_DESC_F_NEXT);
            vq.dtable[1].len.set(512);
            mem.write_obj::<u64>(123_456_789, data_addr).unwrap();

            // Following write procedure should fail because of ops rate limiting.
            {
                // Trigger the attempt to write.
                check_metric_after_block!(
                    &block.metrics.rate_limiter_throttled_events,
                    1,
                    simulate_queue_event(&mut block, Some(false))
                );

                // Assert that limiter is blocked.
                assert!(block.rate_limiter.lock().is_blocked());
                // Make sure the data is still queued for processing.
                assert_eq!(vq.used.idx.get(), 0);
            }

            // Do a second write that still fails but this time on the fast path.
            {
                // Trigger the attempt to write.
                check_metric_after_block!(
                    &block.metrics.rate_limiter_throttled_events,
                    1,
                    simulate_queue_event(&mut block, Some(false))
                );

                // Assert that limiter is blocked.
                assert!(block.rate_limiter.lock().is_blocked());
                // Make sure the data is still queued for processing.
                assert_eq!(vq.used.idx.get(), 0);
            }

            // Advance the shared virtual clock past the refill timer (100ms).
            clock.advance(Duration::from_millis(100));

            // Following write procedure should succeed because ops budget should now be available.
            {
                check_metric_after_block!(
                    &block.metrics.rate_limiter_throttled_events,
                    0,
                    block.process_rate_limiter_event()
                );
                // Validate the rate_limiter is no longer blocked.
                assert!(!block.rate_limiter.lock().is_blocked());
                // Complete async IO ops if needed
                simulate_async_completion_event(&mut block, true);

                // Make sure the data queue advanced.
                assert_eq!(vq.used.idx.get(), 1);
                assert_eq!(vq.used.ring[0].get().id, 0);
                assert_eq!(vq.used.ring[0].get().len, 1);
                assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);
            }
        }
    }

    #[test]
    fn test_update_disk_image() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem, interrupt).unwrap();
            let f = TempFile::new().unwrap();
            let path = f.as_path();
            let mdata = metadata(path).unwrap();
            let mut id = vec![0; VIRTIO_BLK_ID_BYTES as usize];
            let str_id = format!("{}{}{}", mdata.st_dev(), mdata.st_rdev(), mdata.st_ino());
            let part_id = str_id.as_bytes();
            id[..cmp::min(part_id.len(), VIRTIO_BLK_ID_BYTES as usize)].clone_from_slice(
                &part_id[..cmp::min(part_id.len(), VIRTIO_BLK_ID_BYTES as usize)],
            );

            block
                .update_disk_image(String::from(path.to_str().unwrap()))
                .unwrap();

            assert_eq!(block.config().path_on_host, path.to_str().unwrap());
            assert_eq!(
                block.disk().file_engine.file().metadata().unwrap().st_ino(),
                mdata.st_ino()
            );
            assert_eq!(block.disk().image_id, id.as_slice());
        }
    }

    #[test]
    fn test_threaded_activation() {
        let mut block = default_threaded_block(FileEngineType::Sync);
        let mem = default_mem();
        let interrupt = default_interrupt();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());

        block.activate(mem.clone(), interrupt).unwrap();

        assert!(block.is_threaded_active());
        assert_eq!(block.num_queues(), usize::from(DEFAULT_BLOCK_NUM_QUEUES));
        assert_eq!(block.queue_config(0).unwrap().size, vq.size());
        assert!(block.queue_config_mut(0).is_some());
        assert!(block.queue_event(0).is_some());
    }

    /// How many workers of the threaded `block` are paused, taken back from their threads.
    fn paused_workers(block: &VirtioBlock) -> usize {
        let BlockRuntimeState::Threaded(active) = &block.state else {
            panic!("the block device must be active on worker threads");
        };
        match &active.workers {
            ThreadedWorkers::Running(_) => 0,
            ThreadedWorkers::Paused(paused) => paused.len(),
        }
    }

    /// Puts a `VIRTIO_BLK_T_GET_ID` request on `vq` without notifying the device, and returns
    /// where the device writes the ID. The caller makes sure no worker is processing the queue:
    /// it is parked, or its last kick was answered (e.g. by `commit_dirty`).
    fn queue_get_id(vq: &VirtQueue, mem: &GuestMemoryMmap) -> GuestAddress {
        let (header, id, status) = (0x1000, 0x2000, 0x3000);
        vq.dtable[0].set(header, 0x1000, VIRTQ_DESC_F_NEXT, 1);
        vq.dtable[1].set(
            id,
            VIRTIO_BLK_ID_BYTES,
            VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE,
            2,
        );
        vq.dtable[2].set(status, 0x1000, VIRTQ_DESC_F_WRITE, 0);
        mem.write_obj::<u32>(VIRTIO_BLK_T_GET_ID, GuestAddress(header))
            .unwrap();
        vq.avail.ring[0].set(0);
        vq.avail.idx.set(1);
        GuestAddress(id)
    }

    /// Kicks the threaded `block` and waits until its workers have served what they found: the
    /// hand-back is answered after the kick.
    fn serve(block: &mut VirtioBlock) {
        block.kick();
        block.prepare_save();
    }

    /// The ID the device served at `addr`, which is that of the disk it read it from.
    fn served_id(mem: &GuestMemoryMmap, addr: GuestAddress) -> [u8; VIRTIO_BLK_ID_BYTES as usize] {
        let mut id = [0; VIRTIO_BLK_ID_BYTES as usize];
        mem.read_slice(&mut id, addr).unwrap();
        id
    }

    #[test]
    fn test_threaded_update_disk_while_running() {
        // After an update the running worker serves from the new disk. That the update takes it
        // back and completes in-flight I/O first is shown by
        // test_mq_update_disk_while_running_completes_writes.
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_threaded_block(engine);
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt.clone()).unwrap();

            let disk = TempFile::new().unwrap();
            disk.as_file().set_len(0x2000).unwrap();
            block
                .update_disk_image(disk.as_path().to_str().unwrap().to_string())
                .unwrap();
            assert_eq!(paused_workers(&block), 0);
            assert_eq!(u64::from_le(block.config_space.capacity), 16);
            // Taking the worker back completes its pending I/O, which may signal the used ring.
            interrupt.ack_interrupt(VirtioInterruptType::Queue(0));
            assert!(interrupt.has_pending_interrupt(VirtioInterruptType::Config));
            // Wait for the restarted worker to handle its kick before touching the ring.
            block.commit_dirty();

            let id_addr = queue_get_id(&vq, &mem);
            serve(&mut block);
            assert_eq!(vq.used.idx.get(), 1);
            assert_eq!(
                served_id(&mem, id_addr),
                DiskProperties::build_disk_image_id(disk.as_file())
            );
        }
    }

    #[test]
    fn test_threaded_update_disk_while_paused() {
        // Workers taken back for a snapshot are switched where the device holds them, and only
        // the resume starts them again.
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_threaded_block(engine);
            let mem = default_mem();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), default_interrupt()).unwrap();
            block.prepare_save();
            let id_addr = queue_get_id(&vq, &mem);

            let disk = TempFile::new().unwrap();
            disk.as_file().set_len(0x2000).unwrap();
            block
                .update_disk_image(disk.as_path().to_str().unwrap().to_string())
                .unwrap();
            assert_eq!(paused_workers(&block), 1);
            assert_eq!(u64::from_le(block.config_space.capacity), 16);
            assert_eq!(vq.used.idx.get(), 0);

            serve(&mut block);
            assert_eq!(vq.used.idx.get(), 1);
            assert_eq!(
                served_id(&mem, id_addr),
                DiskProperties::build_disk_image_id(disk.as_file())
            );
        }
    }

    #[test]
    fn test_threaded_update_disk_error() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_threaded_block(engine);
            let original_config = block.config();
            let original_capacity = block.config_space.capacity;
            let original_id = block.disk().image_id;

            let mem = default_mem();
            let interrupt = default_interrupt();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.activate(mem.clone(), interrupt.clone()).unwrap();

            let mut missing_disk = TempFile::new().unwrap();
            let missing_path = missing_disk.as_path().to_str().unwrap().to_string();
            missing_disk.remove().unwrap();

            assert!(block.update_disk_image(missing_path).is_err());
            assert_eq!(block.config(), original_config);
            assert_eq!(block.config_space.capacity, original_capacity);
            // Taking the workers back may signal the used ring; only a config interrupt matters.
            interrupt.ack_interrupt(VirtioInterruptType::Queue(0));
            assert!(!interrupt.has_pending_interrupt(VirtioInterruptType::Config));

            // The worker is running again, and still serves from the old disk. Wait for it to
            // handle its kick before touching the ring.
            assert_eq!(paused_workers(&block), 0);
            block.commit_dirty();
            let id_addr = queue_get_id(&vq, &mem);
            serve(&mut block);
            assert_eq!(vq.used.idx.get(), 1);
            assert_eq!(served_id(&mem, id_addr), original_id);
        }
    }

    #[test]
    fn test_threaded_rate_limiter() {
        let mut block = default_threaded_block(FileEngineType::Sync);
        let mem = default_mem();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());
        block.activate(mem.clone(), default_interrupt()).unwrap();

        let bandwidth = TokenBucket::new(1000, 1001, 1002).unwrap();
        let ops = TokenBucket::new(1003, 1004, 1005).unwrap();
        block.update_rate_limiter(BucketUpdate::Update(bandwidth), BucketUpdate::Update(ops));

        // Reset the device before reactivation.
        assert!(block.reset());
        assert_eq!(
            block.config().rate_limiter,
            RateLimiterConfig::from(&*block.rate_limiter.lock()).into_option()
        );

        set_queue(&mut block, 0, vq.create_queue());
        block.activate(mem, default_interrupt()).unwrap();
        block.update_rate_limiter(BucketUpdate::Disabled, BucketUpdate::Disabled);

        assert!(block.reset());
        assert_eq!(block.config().rate_limiter, None);
        assert!(block.rate_limiter.lock().bandwidth().is_none());
        assert!(block.rate_limiter.lock().ops().is_none());
    }

    #[test]
    fn test_flush_disk_without_queues() {
        // A drive always has a queue, but an empty list must not panic.
        flush_disk(std::iter::empty());
    }

    #[test]
    fn test_reset_before_activation() {
        // A drive the driver never activated keeps its resources on the device, and a reset
        // clears them in place.
        let mut block = default_mq_block(FileEngineType::Sync, 2);
        block.resources_mut()[1].is_io_engine_throttled = true;
        assert!(block.reset());
        assert!(!block.is_activated());
        assert!(block.resources().iter().all(|r| !r.is_io_engine_throttled));
    }

    #[test]
    fn test_threaded_rate_limiter_event() {
        let mut block = default_threaded_block(FileEngineType::Sync);
        let mem = default_mem();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());
        // One op per 100 ms, already spent: the limiter is blocked and its refill timer armed.
        let clock = MockClock::new();
        let mut limiter = RateLimiter::new_mocked(0, 0, 0, 1, 0, 100, &clock);
        assert!(limiter.consume(1, TokenType::Ops));
        assert!(!limiter.consume(1, TokenType::Ops));
        set_rate_limiter(&mut block, limiter);
        block.activate(mem.clone(), default_interrupt()).unwrap();

        read_blk_req_descriptors(&vq);
        vq.dtable[1].len.set(VIRTIO_BLK_ID_BYTES);
        mem.write_obj::<u32>(VIRTIO_BLK_T_GET_ID, GuestAddress(vq.dtable[0].addr.get()))
            .unwrap();

        // The request waits for the limiter, then the unblock kicks the running worker.
        block.kick();
        clock.advance(Duration::from_millis(100));
        block.process_rate_limiter_event();
        block.prepare_save();
        assert_eq!(vq.used.idx.get(), 1);
    }

    #[test]
    fn test_queue_dirty_readiness() {
        use vm_memory::GuestMemoryBackend;

        use crate::test_utils::single_region_mem_dirty_tracking;
        use crate::utils::u64_to_usize;
        use crate::vstate::memory::{Bitmap, GuestMemoryExtension};

        // Queue 1 is never enabled by the driver, so only queue 0 has a used ring to report.
        let mut block = default_mq_block(FileEngineType::Sync, 2);
        let mem = single_region_mem_dirty_tracking(0x10000);
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());
        assert!(block.queue_config(0).unwrap().ready);
        assert!(!block.queue_config(1).unwrap().ready);
        block.activate(mem.clone(), default_interrupt()).unwrap();
        let used_ring = u64_to_usize(vq.used_start().raw_value());
        let used_ring_dirty = || {
            mem.find_region(GuestAddress(0))
                .unwrap()
                .bitmap()
                .dirty_at(used_ring)
        };

        // A running worker answers a commit request too.
        block.commit_dirty();

        block.prepare_save();
        read_blk_req_descriptors(&vq);
        vq.dtable[1].len.set(VIRTIO_BLK_ID_BYTES);
        mem.write_obj::<u32>(VIRTIO_BLK_T_GET_ID, GuestAddress(vq.dtable[0].addr.get()))
            .unwrap();
        mem.reset_dirty();
        block.kick();
        block.prepare_save();
        assert_eq!(vq.used.idx.get(), 1);

        // The worker records its used ring writes; a commit reports them.
        assert!(!used_ring_dirty());
        block.commit_dirty();
        assert!(used_ring_dirty());
    }

    #[test]
    fn test_threaded_finish_commits_dirty() {
        use vm_memory::GuestMemoryBackend;

        use crate::test_utils::single_region_mem_dirty_tracking;
        use crate::utils::u64_to_usize;
        use crate::vstate::memory::{Bitmap, GuestMemoryExtension};

        let mut block = default_threaded_block(FileEngineType::Sync);
        let mem = single_region_mem_dirty_tracking(0x10000);
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());
        block.activate(mem.clone(), default_interrupt()).unwrap();

        // As on teardown, the VMM commits while the worker runs, and the worker then completes a
        // request before it is asked to finish.
        block.commit_dirty();
        read_blk_req_descriptors(&vq);
        vq.dtable[1].len.set(VIRTIO_BLK_ID_BYTES);
        mem.write_obj::<u32>(VIRTIO_BLK_T_GET_ID, GuestAddress(vq.dtable[0].addr.get()))
            .unwrap();
        mem.reset_dirty();
        block.kick();

        // The worker commits its used ring write before the device drops the queue; an
        // uncommitted one fails the assert in `GuestMemorySliceMut::drop`.
        drop(block);
        assert_eq!(vq.used.idx.get(), 1);
        assert!(
            mem.find_region(GuestAddress(0))
                .unwrap()
                .bitmap()
                .dirty_at(u64_to_usize(vq.used_start().raw_value()))
        );
    }

    #[test]
    fn test_mq_async_snapshot_and_drop() {
        use std::os::unix::fs::FileExt;

        use crate::devices::virtio::block::virtio::test_utils::default_config;
        use crate::snapshot::Persist;

        let f = TempFile::new().unwrap();
        f.as_file().set_len(0x1000).unwrap();
        let mut config = default_config(
            f.as_path().to_str().unwrap().to_string(),
            FileEngineType::Async,
        );
        config.num_queues = NonZeroU16::new(2);
        config.cache_type = CacheType::Writeback;
        let mut block = VirtioBlock::new(config).unwrap();
        block.spawn_workers(&Arc::new(vec![])).unwrap();

        let mem = default_mem();
        let vqs = [
            VirtQueue::new(GuestAddress(0), &mem, 16),
            VirtQueue::new(GuestAddress(0x4000), &mem, 16),
        ];
        for (idx, vq) in vqs.iter().enumerate() {
            set_queue(&mut block, idx, vq.create_queue());
        }
        block.activate(mem.clone(), default_interrupt()).unwrap();

        // One write per queue, each to its own sector from its own buffers.
        let status_addr = |idx: u8| GuestAddress(0xa000 + 0x4000 * u64::from(idx));
        for (idx, vq) in (0u8..).zip(&vqs) {
            let header_addr = 0x8000 + 0x4000 * u64::from(idx);
            read_blk_req_descriptors(vq);
            vq.dtable[0].set(header_addr, 0x1000, VIRTQ_DESC_F_NEXT, 1);
            vq.dtable[1].set(header_addr + 0x1000, 0x200, VIRTQ_DESC_F_NEXT, 2);
            vq.dtable[2].set(status_addr(idx).0, 0x1000, VIRTQ_DESC_F_WRITE, 3);
            mem.write_obj(0xffu8, status_addr(idx)).unwrap();
            mem.write_obj(
                RequestHeader::new(VIRTIO_BLK_T_OUT, u64::from(idx)),
                GuestAddress(header_addr),
            )
            .unwrap();
            mem.write_slice(&[0xa0 + idx; 0x200], GuestAddress(header_addr + 0x1000))
                .unwrap();
        }

        // Both workers submit their write; the snapshot pauses them while the writes may still
        // be in flight, and every request is completed by the time it returns.
        block.kick();
        block.prepare_save();
        for (idx, vq) in (0u8..).zip(&vqs) {
            assert_eq!(vq.used.idx.get(), 1);
            assert_eq!(
                u32::from(mem.read_obj::<u8>(status_addr(idx)).unwrap()),
                VIRTIO_BLK_S_OK
            );
        }
        let BlockRuntimeState::Threaded(active) = &block.state else {
            unreachable!()
        };
        assert!(matches!(&active.workers, ThreadedWorkers::Paused(paused) if paused.len() == 2));
        assert_eq!(block.save().virtio_state.queues.len(), 2);

        // Dropping the paused writeback drive finishes both threads; both writes are in the file.
        drop(block);
        let mut sector = [0u8; 0x200];
        for idx in 0u8..2 {
            f.as_file()
                .read_exact_at(&mut sector, u64::from(idx) * 0x200)
                .unwrap();
            assert_eq!(sector, [0xa0 + idx; 0x200]);
        }
    }

    #[test]
    fn test_threaded_resume() {
        let mut block = default_threaded_block(FileEngineType::Sync);
        let mem = default_mem();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());
        block.activate(mem.clone(), default_interrupt()).unwrap();

        block.prepare_save();
        read_blk_req_descriptors(&vq);
        let request_type_addr = GuestAddress(vq.dtable[0].addr.get());
        let status_addr = GuestAddress(vq.dtable[2].addr.get());
        vq.dtable[1].len.set(VIRTIO_BLK_ID_BYTES);
        mem.write_obj::<u32>(VIRTIO_BLK_T_GET_ID, request_type_addr)
            .unwrap();

        block.kick();
        // A second pause waits until the resumed worker has processed its queue.
        block.prepare_save();

        assert_eq!(vq.used.idx.get(), 1);
        assert_eq!(vq.used.ring[0].get().id, 0);
        assert_eq!(vq.used.ring[0].get().len, VIRTIO_BLK_ID_BYTES + 1);
        assert_eq!(mem.read_obj::<u32>(status_addr).unwrap(), VIRTIO_BLK_S_OK);
    }

    #[test]
    fn test_threaded_reset_paused() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_threaded_block(engine);
            let mem = default_mem();
            let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
            set_queue(&mut block, 0, vq.create_queue());
            block.set_acked_features(1);
            block.activate(mem, default_interrupt()).unwrap();
            block.prepare_save();

            assert!(block.reset());
            assert!(!block.is_activated());
            assert_eq!(block.acked_features(), 0);
            assert!(!block.queue_config(0).unwrap().ready);
        }
    }

    // The worker thread dies asynchronously, so the panic can come from `start` or from
    // `reset`. Both name the queue group worker thread.
    #[test]
    #[should_panic(expected = "queue group worker")]
    fn test_threaded_worker_failure() {
        let mut block = default_block(FileEngineType::Sync);
        block.config.num_queues = NonZeroU16::new(1);
        block
            .spawn_workers(&Arc::new(vec![0; BPF_MAX_LEN + 1]))
            .unwrap();

        let mem = default_mem();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());
        block.set_acked_features(1);
        block.activate(mem, default_interrupt()).unwrap();

        block.reset();
    }

    #[test]
    fn test_num_queues() {
        let block = default_block(FileEngineType::Sync);
        assert_eq!(block.num_queues(), 1);
        assert_eq!(u16::from_le(block.config_space.num_queues), 1);
        assert_ne!(block.avail_features() & (1u64 << VIRTIO_BLK_F_MQ), 0);

        let block = default_mq_block(FileEngineType::Sync, 3);
        assert_eq!(block.num_queues(), 3);
        assert_eq!(u16::from_le(block.config_space.num_queues), 3);
        assert_ne!(block.avail_features() & (1u64 << VIRTIO_BLK_F_MQ), 0);
        for idx in 0u16..3 {
            assert_eq!(block.resources()[usize::from(idx)].queue_idx, idx);
            assert!(block.queue_config(usize::from(idx)).is_some());
            assert!(block.queue_event(usize::from(idx)).is_some());
        }
        assert!(block.queue_config(3).is_none());
        assert!(block.queue_event(3).is_none());
    }

    #[test]
    fn test_mq_activate_reset() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_mq_block(engine, 2);
            let mem = default_mem();
            let vq0 = VirtQueue::new(GuestAddress(0), &mem, 16);
            let vq1 = VirtQueue::new(GuestAddress(0x4000), &mem, 16);
            set_queue(&mut block, 0, vq0.create_queue());
            set_queue(&mut block, 1, vq1.create_queue());
            block.activate(mem.clone(), default_interrupt()).unwrap();
            assert!(block.is_threaded_active());
            assert!(block.queue_config(1).unwrap().ready);

            assert!(block.reset());
            assert!(!block.queue_config(1).unwrap().ready);
            let BlockRuntimeState::Configuring(resources, worker_handles) = &block.state else {
                panic!("reset must leave the block device configuring");
            };
            assert_eq!(resources.len(), 2);
            assert_eq!(worker_handles.len(), 2);

            set_queue(&mut block, 0, vq0.create_queue());
            set_queue(&mut block, 1, vq1.create_queue());
            block.activate(mem, default_interrupt()).unwrap();
            assert!(block.is_threaded_active());
        }
    }

    #[test]
    fn test_mq_update_disk() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_mq_block(engine, 2);

            // Before activation, every queue's disk is updated on the VMM thread.
            let disk = TempFile::new().unwrap();
            disk.as_file().set_len(0x2000).unwrap();
            let disk_path = disk.as_path().to_str().unwrap().to_string();
            block.update_disk_image(disk_path.clone()).unwrap();
            assert_eq!(u64::from_le(block.config_space.capacity), 16);
            for resources in block.resources() {
                assert_eq!(resources.disk.nsectors, 16);
            }

            // Once active, every worker is updated.
            let mem = default_mem();
            let interrupt = default_interrupt();
            let vqs = [
                VirtQueue::new(GuestAddress(0), &mem, 16),
                VirtQueue::new(GuestAddress(0x4000), &mem, 16),
            ];
            for (idx, vq) in vqs.iter().enumerate() {
                set_queue(&mut block, idx, vq.create_queue());
            }
            block.activate(mem, interrupt.clone()).unwrap();
            let disk = TempFile::new().unwrap();
            disk.as_file().set_len(0x3000).unwrap();
            let disk_path = disk.as_path().to_str().unwrap().to_string();
            block.update_disk_image(disk_path.clone()).unwrap();
            assert_eq!(block.config().path_on_host, disk_path);
            assert_eq!(u64::from_le(block.config_space.capacity), 24);
            // Taking the workers back completes their pending I/O, which may signal the used
            // rings.
            interrupt.ack_interrupt(VirtioInterruptType::Queue(0));
            assert!(
                interrupt.has_pending_interrupt(VirtioInterruptType::Config),
                "updating an active disk must notify the guest"
            );

            // While the workers are paused for a snapshot, the device updates them itself.
            block.prepare_save();
            let disk = TempFile::new().unwrap();
            disk.as_file().set_len(0x4000).unwrap();
            block
                .update_disk_image(disk.as_path().to_str().unwrap().to_string())
                .unwrap();
            assert_eq!(u64::from_le(block.config_space.capacity), 32);

            assert!(block.reset());
            for resources in block.resources() {
                assert_eq!(resources.disk.nsectors, 32);
            }
        }
    }

    #[test]
    fn test_mq_update_disk_while_running_completes_writes() {
        use std::os::unix::fs::FileExt;

        use crate::devices::virtio::block::virtio::test_utils::default_config;

        let old = TempFile::new().unwrap();
        old.as_file().set_len(0x1000).unwrap();
        let mut config = default_config(
            old.as_path().to_str().unwrap().to_string(),
            FileEngineType::Async,
        );
        config.num_queues = NonZeroU16::new(2);
        let mut block = VirtioBlock::new(config).unwrap();
        block.spawn_workers(&Arc::new(vec![])).unwrap();

        let mem = default_mem();
        let vqs = [
            VirtQueue::new(GuestAddress(0), &mem, 16),
            VirtQueue::new(GuestAddress(0x4000), &mem, 16),
        ];
        for (idx, vq) in vqs.iter().enumerate() {
            set_queue(&mut block, idx, vq.create_queue());
        }
        block.activate(mem.clone(), default_interrupt()).unwrap();

        // One write per queue, each to its own sector from its own buffers.
        let status_addr = |idx: u8| GuestAddress(0xa000 + 0x4000 * u64::from(idx));
        for (idx, vq) in (0u8..).zip(&vqs) {
            let header_addr = 0x8000 + 0x4000 * u64::from(idx);
            read_blk_req_descriptors(vq);
            vq.dtable[0].set(header_addr, 0x1000, VIRTQ_DESC_F_NEXT, 1);
            vq.dtable[1].set(header_addr + 0x1000, 0x200, VIRTQ_DESC_F_NEXT, 2);
            vq.dtable[2].set(status_addr(idx).0, 0x1000, VIRTQ_DESC_F_WRITE, 3);
            mem.write_obj(0xffu8, status_addr(idx)).unwrap();
            mem.write_obj(
                RequestHeader::new(VIRTIO_BLK_T_OUT, u64::from(idx)),
                GuestAddress(header_addr),
            )
            .unwrap();
            mem.write_slice(&[0xa0 + idx; 0x200], GuestAddress(header_addr + 0x1000))
                .unwrap();
        }

        // Both workers submit their write; the update takes them back, completing the writes,
        // before it switches the file under them.
        block.kick();
        let new = TempFile::new().unwrap();
        new.as_file().set_len(0x1000).unwrap();
        block
            .update_disk_image(new.as_path().to_str().unwrap().to_string())
            .unwrap();
        // Wait for the restarted workers to handle their kick before reading the rings.
        block.commit_dirty();
        for (idx, vq) in (0u8..).zip(&vqs) {
            assert_eq!(vq.used.idx.get(), 1);
            assert_eq!(
                u32::from(mem.read_obj::<u8>(status_addr(idx)).unwrap()),
                VIRTIO_BLK_S_OK
            );
        }

        // The writes are in the old file, and the new one is untouched.
        let mut sector = [0u8; 0x200];
        for idx in 0u8..2 {
            old.as_file()
                .read_exact_at(&mut sector, u64::from(idx) * 0x200)
                .unwrap();
            assert_eq!(sector, [0xa0 + idx; 0x200]);
            new.as_file()
                .read_exact_at(&mut sector, u64::from(idx) * 0x200)
                .unwrap();
            assert_eq!(sector, [0; 0x200]);
        }

        // Every queue now runs on the new file.
        block.prepare_save();
        let BlockRuntimeState::Threaded(ThreadedActive {
            workers: ThreadedWorkers::Paused(paused),
            ..
        }) = &block.state
        else {
            panic!("prepare_save must take every worker back");
        };
        let new_id = DiskProperties::build_disk_image_id(new.as_file());
        assert_eq!(paused.len(), 2);
        for (_, worker) in paused {
            assert_eq!(worker.resources.disk.image_id, new_id);
        }
    }

    #[test]
    fn test_mq_update_disk_before_spawning_workers() {
        // A drive with `num_queues` set has no worker threads until they are spawned, and is
        // still not inline.
        let disk = TempFile::new().unwrap();
        disk.as_file().set_len(0x1000).unwrap();
        let mut config = crate::devices::virtio::block::virtio::test_utils::default_config(
            disk.as_path().to_str().unwrap().to_string(),
            FileEngineType::Sync,
        );
        config.num_queues = NonZeroU16::new(2);
        let mut block = VirtioBlock::new(config).unwrap();

        let disk = TempFile::new().unwrap();
        disk.as_file().set_len(0x2000).unwrap();
        block
            .update_disk_image(disk.as_path().to_str().unwrap().to_string())
            .unwrap();
        for resources in block.resources() {
            assert_eq!(resources.disk.nsectors, 16);
        }
    }

    #[test]
    fn test_inline_update_after_reset_keeps_the_completion_evt() {
        // The VMM event loop still watches the completion eventfd of the first activation.
        let mut block = default_block(FileEngineType::Async);
        let mem = default_mem();
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        set_queue(&mut block, 0, vq.create_queue());
        block.activate(mem, default_interrupt()).unwrap();

        let completion_fd = |block: &VirtioBlock| match &block.resources()[0].disk.file_engine {
            FileEngine::Async(engine) => engine.completion_evt().as_raw_fd(),
            FileEngine::Sync(_) => unreachable!("the drive uses the async engine"),
        };
        let before = completion_fd(&block);
        assert!(block.reset());
        let disk = TempFile::new().unwrap();
        disk.as_file().set_len(0x2000).unwrap();
        block
            .update_disk_image(disk.as_path().to_str().unwrap().to_string())
            .unwrap();
        assert_eq!(completion_fd(&block), before);
        assert_eq!(block.resources()[0].disk.nsectors, 16);
    }

    #[test]
    fn test_mq_update_disk_error_keeps_every_queue() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            let mut block = default_mq_block(engine, 2);
            let original_id = block.disk().image_id;
            let original_capacity = block.config_space.capacity;
            let mut missing_disk = TempFile::new().unwrap();
            let missing_path = missing_disk.as_path().to_str().unwrap().to_string();
            missing_disk.remove().unwrap();

            // Before activation the device holds every queue itself.
            assert!(block.update_disk_image(missing_path.clone()).is_err());
            assert_eq!(block.config_space.capacity, original_capacity);
            for resources in block.resources() {
                assert_eq!(resources.disk.image_id, original_id);
            }

            let mem = default_mem();
            let vqs = [
                VirtQueue::new(GuestAddress(0), &mem, 16),
                VirtQueue::new(GuestAddress(0x4000), &mem, 16),
            ];
            for (idx, vq) in vqs.iter().enumerate() {
                set_queue(&mut block, idx, vq.create_queue());
            }
            block.activate(mem, default_interrupt()).unwrap();

            assert!(block.update_disk_image(missing_path).is_err());
            assert_eq!(block.config_space.capacity, original_capacity);

            // No queue switched: both still run on the old file. The update opens the new file
            // for every queue before it switches any; a missing file fails the first open.
            assert_eq!(paused_workers(&block), 0);
            block.prepare_save();
            let BlockRuntimeState::Threaded(ThreadedActive {
                workers: ThreadedWorkers::Paused(paused),
                ..
            }) = &block.state
            else {
                panic!("prepare_save must take every worker back");
            };
            assert_eq!(paused.len(), 2);
            for (_, worker) in paused {
                assert_eq!(worker.resources.disk.image_id, original_id);
            }
        }
    }

    #[test]
    fn test_reset_and_reactivation() {
        for engine in [FileEngineType::Sync, FileEngineType::Async] {
            for threaded in [false, true] {
                let mut block = default_block(engine);
                if threaded {
                    block.config.num_queues = NonZeroU16::new(1);
                    block.spawn_workers(&Arc::new(vec![])).unwrap();
                }

                let mem = default_mem();
                let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
                set_queue(&mut block, 0, vq.create_queue());
                block.set_acked_features(1);
                block.activate(mem.clone(), default_interrupt()).unwrap();

                assert!(block.is_activated());
                assert_eq!(block.is_threaded_active(), threaded);
                assert!(block.reset());
                assert!(!block.is_activated());
                assert_eq!(block.acked_features(), 0);
                assert!(!block.queue_config(0).unwrap().ready);
                let BlockRuntimeState::Configuring(_, worker_handles) = &block.state else {
                    panic!("reset must leave the block device configuring");
                };
                assert_eq!(!worker_handles.is_empty(), threaded);

                set_queue(&mut block, 0, vq.create_queue());
                block.activate(mem, default_interrupt()).unwrap();
                assert!(block.is_activated());
                assert_eq!(block.is_threaded_active(), threaded);
            }
        }
    }
}
