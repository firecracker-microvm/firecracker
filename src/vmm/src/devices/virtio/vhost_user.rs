// Copyright 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Portions Copyright 2019 Intel Corporation. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::ops::Deref;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Instant;

use utils::time::elapsed_us;
use vhost::vhost_user::message::*;
use vhost::vhost_user::{Frontend, VhostUserFrontend};
use vhost::{Error as VhostError, VhostBackend, VhostUserMemoryRegionInfo, VringConfigData};
use vm_memory::{Address, GuestMemoryBackend, GuestMemoryError, GuestMemoryRegion};
use vmm_sys_util::eventfd::EventFd;

use crate::devices::virtio::ActivateError;
use crate::devices::virtio::device::{ActiveState, DeviceState};
use crate::devices::virtio::generated::virtio_config::{
    VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_ADMIN_VQ, VIRTIO_F_NOTIF_CONFIG_DATA,
    VIRTIO_F_NOTIFICATION_DATA, VIRTIO_F_RING_PACKED, VIRTIO_F_RING_RESET, VIRTIO_F_SR_IOV,
};
use crate::devices::virtio::queue::{Queue, QueueError};
use crate::devices::virtio::transport::{VirtioInterrupt, VirtioInterruptType};
use crate::devices::virtio::vhost_user_metrics::{METRICS, VhostUserDeviceMetrics};
use crate::logger::{IncMetric, StoreMetric, debug};
use crate::utils::u64_to_usize;
use crate::vstate::interrupts::InterruptError;
use crate::vstate::memory::GuestMemoryMmap;

/// vhost-user error.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum VhostUserError {
    /// Invalid available address: {0}
    AvailAddress(GuestMemoryError),
    /// Failed to connect to UDS Unix stream: {0}
    Connect(#[from] std::io::Error),
    /// Invalid descriptor table address: {0}
    DescriptorTableAddress(GuestMemoryError),
    /// Get features failed: {0}
    VhostUserGetFeatures(VhostError),
    /// Get protocol features failed: {0}
    VhostUserGetProtocolFeatures(VhostError),
    /// Get queue num failed: {0}
    VhostUserGetQueueNum(VhostError),
    /// Set owner failed: {0}
    VhostUserSetOwner(VhostError),
    /// Set features failed: {0}
    VhostUserSetFeatures(VhostError),
    /// Set protocol features failed: {0}
    VhostUserSetProtocolFeatures(VhostError),
    /// Set mem table failed: {0}
    VhostUserSetMemTable(VhostError),
    /// Set vring num failed: {0}
    VhostUserSetVringNum(VhostError),
    /// Set vring addr failed: {0}
    VhostUserSetVringAddr(VhostError),
    /// Set vring base failed: {0}
    VhostUserSetVringBase(VhostError),
    /// Set vring call failed: {0}
    VhostUserSetVringCall(VhostError),
    /// Set vring kick failed: {0}
    VhostUserSetVringKick(VhostError),
    /// Set vring enable failed: {0}
    VhostUserSetVringEnable(VhostError),
    /// Guest memory is not a shared file mapping, so the backend cannot map it
    VhostUserMemoryNotShareable,
    /// Invalid used address: {0}
    UsedAddress(GuestMemoryError),
}

// Trait with all methods we use from `Frontend` from vhost crate.
// It allows us to create a mock implementation of the `Frontend`
// to verify calls to the backend.
// All methods have default impl in order to simplify mock impls.
pub trait VhostUserHandleBackend: Sized {
    /// Constructor of `Frontend`
    fn from_stream(_sock: UnixStream, _max_queue_num: u64) -> Self {
        unimplemented!()
    }

    fn set_hdr_flags(&self, _flags: VhostUserHeaderFlag) {
        unimplemented!()
    }

    /// Get from the underlying vhost implementation the feature bitmask.
    fn get_features(&self) -> Result<u64, vhost::Error> {
        unimplemented!()
    }

    /// Enable features in the underlying vhost implementation using a bitmask.
    fn set_features(&self, _features: u64) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    /// Set the current Frontend as an owner of the session.
    fn set_owner(&self) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    /// Set the memory map regions on the slave so it can translate the vring
    /// addresses. In the ancillary data there is an array of file descriptors
    fn set_mem_table(&self, _regions: &[VhostUserMemoryRegionInfo]) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    /// Set the size of the queue.
    fn set_vring_num(&self, _queue_index: usize, _num: u16) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    /// Sets the addresses of the different aspects of the vring.
    fn set_vring_addr(
        &self,
        _queue_index: usize,
        _config_data: &VringConfigData,
    ) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    /// Sets the base offset in the available vring.
    fn set_vring_base(&self, _queue_index: usize, _base: u16) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    /// Set the event file descriptor to signal when buffers are used.
    /// Bits (0-7) of the payload contain the vring index. Bit 8 is the invalid FD flag. This flag
    /// is set when there is no file descriptor in the ancillary data. This signals that polling
    /// will be used instead of waiting for the call.
    fn set_vring_call(&self, _queue_index: usize, _fd: &EventFd) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    /// Set the event file descriptor for adding buffers to the vring.
    /// Bits (0-7) of the payload contain the vring index. Bit 8 is the invalid FD flag. This flag
    /// is set when there is no file descriptor in the ancillary data. This signals that polling
    /// should be used instead of waiting for a kick.
    fn set_vring_kick(&self, _queue_index: usize, _fd: &EventFd) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
        unimplemented!()
    }

    /// Get the largest number of queues the backend supports. Needs MQ.
    fn get_queue_num(&mut self) -> Result<u64, vhost::Error> {
        unimplemented!()
    }

    fn set_protocol_features(
        &mut self,
        _features: VhostUserProtocolFeatures,
    ) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    fn set_vring_enable(&mut self, _queue_index: usize, _enable: bool) -> Result<(), vhost::Error> {
        unimplemented!()
    }

    fn get_config(
        &mut self,
        _offset: u32,
        _size: u32,
        _flags: VhostUserConfigFlags,
        _buf: &[u8],
    ) -> Result<(VhostUserConfig, VhostUserConfigPayload), vhost::Error> {
        unimplemented!()
    }

    fn set_config(
        &mut self,
        _offset: u32,
        _flags: VhostUserConfigFlags,
        _buf: &[u8],
    ) -> Result<(), vhost::Error> {
        unimplemented!()
    }
}

impl VhostUserHandleBackend for Frontend {
    fn from_stream(sock: UnixStream, max_queue_num: u64) -> Self {
        Frontend::from_stream(sock, max_queue_num)
    }

    fn set_hdr_flags(&self, flags: VhostUserHeaderFlag) {
        self.set_hdr_flags(flags)
    }

    /// Get from the underlying vhost implementation the feature bitmask.
    fn get_features(&self) -> Result<u64, vhost::Error> {
        <Frontend as VhostBackend>::get_features(self)
    }

    /// Enable features in the underlying vhost implementation using a bitmask.
    fn set_features(&self, features: u64) -> Result<(), vhost::Error> {
        <Frontend as VhostBackend>::set_features(self, features)
    }

    /// Set the current Frontend as an owner of the session.
    fn set_owner(&self) -> Result<(), vhost::Error> {
        <Frontend as VhostBackend>::set_owner(self)
    }

    /// Set the memory map regions on the slave so it can translate the vring
    /// addresses. In the ancillary data there is an array of file descriptors
    fn set_mem_table(&self, regions: &[VhostUserMemoryRegionInfo]) -> Result<(), vhost::Error> {
        // vhost returns the bases of the back-end's mappings only after the
        // front-end itself has entered the postcopy listening phase of live
        // migration. Firecracker never does, so the result is always None
        // regardless of what the back-end replies, and it is safe to ignore.
        let _ = <Frontend as VhostBackend>::set_mem_table(self, regions)?;
        Ok(())
    }

    /// Set the size of the queue.
    fn set_vring_num(&self, queue_index: usize, num: u16) -> Result<(), vhost::Error> {
        <Frontend as VhostBackend>::set_vring_num(self, queue_index, num)
    }

    /// Sets the addresses of the different aspects of the vring.
    fn set_vring_addr(
        &self,
        queue_index: usize,
        config_data: &VringConfigData,
    ) -> Result<(), vhost::Error> {
        <Frontend as VhostBackend>::set_vring_addr(self, queue_index, config_data)
    }

    /// Sets the base offset in the available vring.
    fn set_vring_base(&self, queue_index: usize, base: u16) -> Result<(), vhost::Error> {
        <Frontend as VhostBackend>::set_vring_base(self, queue_index, base)
    }

    /// Set the event file descriptor to signal when buffers are used.
    /// Bits (0-7) of the payload contain the vring index. Bit 8 is the invalid FD flag. This flag
    /// is set when there is no file descriptor in the ancillary data. This signals that polling
    /// will be used instead of waiting for the call.
    fn set_vring_call(&self, queue_index: usize, fd: &EventFd) -> Result<(), vhost::Error> {
        <Frontend as VhostBackend>::set_vring_call(self, queue_index, fd)
    }

    /// Set the event file descriptor for adding buffers to the vring.
    /// Bits (0-7) of the payload contain the vring index. Bit 8 is the invalid FD flag. This flag
    /// is set when there is no file descriptor in the ancillary data. This signals that polling
    /// should be used instead of waiting for a kick.
    fn set_vring_kick(&self, queue_index: usize, fd: &EventFd) -> Result<(), vhost::Error> {
        <Frontend as VhostBackend>::set_vring_kick(self, queue_index, fd)
    }

    fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
        <Frontend as VhostUserFrontend>::get_protocol_features(self)
    }

    fn get_queue_num(&mut self) -> Result<u64, vhost::Error> {
        <Frontend as VhostUserFrontend>::get_queue_num(self)
    }

    fn set_protocol_features(
        &mut self,
        features: VhostUserProtocolFeatures,
    ) -> Result<(), vhost::Error> {
        <Frontend as VhostUserFrontend>::set_protocol_features(self, features)
    }

    fn set_vring_enable(&mut self, queue_index: usize, enable: bool) -> Result<(), vhost::Error> {
        <Frontend as VhostUserFrontend>::set_vring_enable(self, queue_index, enable)
    }

    fn get_config(
        &mut self,
        offset: u32,
        size: u32,
        flags: VhostUserConfigFlags,
        buf: &[u8],
    ) -> Result<(VhostUserConfig, VhostUserConfigPayload), vhost::Error> {
        <Frontend as VhostUserFrontend>::get_config(self, offset, size, flags, buf)
    }

    fn set_config(
        &mut self,
        offset: u32,
        flags: VhostUserConfigFlags,
        buf: &[u8],
    ) -> Result<(), vhost::Error> {
        <Frontend as VhostUserFrontend>::set_config(self, offset, flags, buf)
    }
}

pub type VhostUserHandle = VhostUserHandleImpl<Frontend>;

/// vhost-user socket handle
#[derive(Clone)]
pub struct VhostUserHandleImpl<T: VhostUserHandleBackend> {
    pub vu: T,
    pub socket_path: String,
}

impl<T: VhostUserHandleBackend> std::fmt::Debug for VhostUserHandleImpl<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VhostUserHandle")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

impl<T: VhostUserHandleBackend> VhostUserHandleImpl<T> {
    /// Connect to the vhost-user backend socket and mark self as an
    /// owner of the session.
    pub fn new(socket_path: &str, num_queues: u64) -> Result<Self, VhostUserError> {
        let stream = UnixStream::connect(socket_path).map_err(VhostUserError::Connect)?;

        let vu = T::from_stream(stream, num_queues);
        vu.set_owner().map_err(VhostUserError::VhostUserSetOwner)?;

        Ok(Self {
            vu,
            socket_path: socket_path.to_string(),
        })
    }

    /// Set vhost-user features to the backend.
    pub fn set_features(&self, features: u64) -> Result<(), VhostUserError> {
        self.vu
            .set_features(features)
            .map_err(VhostUserError::VhostUserSetFeatures)
    }

    /// Set vhost-user protocol features to the backend.
    pub fn set_protocol_features(
        &mut self,
        acked_features: u64,
        acked_protocol_features: u64,
    ) -> Result<(), VhostUserError> {
        if acked_features & VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits() != 0
            && let Some(acked_protocol_features) =
                VhostUserProtocolFeatures::from_bits(acked_protocol_features)
        {
            self.vu
                .set_protocol_features(acked_protocol_features)
                .map_err(VhostUserError::VhostUserSetProtocolFeatures)?;

            if acked_protocol_features.contains(VhostUserProtocolFeatures::REPLY_ACK) {
                self.vu.set_hdr_flags(VhostUserHeaderFlag::NEED_REPLY);
            }
        }

        Ok(())
    }

    /// Negotiate virtio and protocol features with the backend.
    pub fn negotiate_features(
        &mut self,
        avail_features: u64,
        avail_protocol_features: VhostUserProtocolFeatures,
    ) -> Result<(u64, u64), VhostUserError> {
        // Get features from backend, do negotiation to get a feature collection which
        // both VMM and backend support.
        let backend_features = self
            .vu
            .get_features()
            .map_err(VhostUserError::VhostUserGetFeatures)?;
        let acked_features = avail_features & backend_features;

        let acked_protocol_features =
            // If frontend can negotiate protocol features.
            if acked_features & VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits() != 0 {
                let backend_protocol_features = self
                    .vu
                    .get_protocol_features()
                    .map_err(VhostUserError::VhostUserGetProtocolFeatures)?;

                let acked_protocol_features = avail_protocol_features & backend_protocol_features;

                self.vu
                    .set_protocol_features(acked_protocol_features)
                    .map_err(VhostUserError::VhostUserSetProtocolFeatures)?;

                acked_protocol_features
            } else {
                VhostUserProtocolFeatures::empty()
            };

        if acked_protocol_features.contains(VhostUserProtocolFeatures::REPLY_ACK) {
            self.vu.set_hdr_flags(VhostUserHeaderFlag::NEED_REPLY);
        }

        Ok((acked_features, acked_protocol_features.bits()))
    }

    /// Update guest memory table to the backend.
    pub fn update_mem_table(&self, mem: &GuestMemoryMmap) -> Result<(), VhostUserError> {
        let mut regions: Vec<VhostUserMemoryRegionInfo> = Vec::new();

        for region in mem.iter() {
            let file_offset = region
                .file_offset()
                .filter(|_| region.is_shared())
                .ok_or(VhostUserError::VhostUserMemoryNotShareable)?;
            let (mmap_handle, mmap_offset) = (file_offset.file().as_raw_fd(), file_offset.start());

            let vhost_user_net_reg = VhostUserMemoryRegionInfo {
                guest_phys_addr: region.start_addr().raw_value(),
                memory_size: region.len(),
                userspace_addr: region.inner.as_ptr() as u64,
                mmap_offset,
                mmap_handle,
            };
            regions.push(vhost_user_net_reg);
        }

        self.vu
            .set_mem_table(regions.as_slice())
            .map_err(VhostUserError::VhostUserSetMemTable)?;

        Ok(())
    }

    /// Send the backend what it needs to run one vring: its size, addresses
    /// and starting index, and the eventfds used for notifications in each
    /// direction. The vring stays disabled until [`Self::activate_queues`].
    pub fn setup_queue(
        &self,
        mem: &GuestMemoryMmap,
        queue_index: usize,
        queue: &Queue,
        queue_evt: &EventFd,
        interrupt: &dyn VirtioInterrupt,
    ) -> Result<(), VhostUserError> {
        self.vu
            .set_vring_num(queue_index, queue.config.size)
            .map_err(VhostUserError::VhostUserSetVringNum)?;

        let config_data = VringConfigData {
            queue_max_size: queue.config.max_size,
            queue_size: queue.config.size,
            flags: 0u32,
            desc_table_addr: mem
                .get_host_address(queue.config.desc_table_address)
                .map_err(VhostUserError::DescriptorTableAddress)?
                as u64,
            used_ring_addr: mem
                .get_host_address(queue.config.used_ring_address)
                .map_err(VhostUserError::UsedAddress)? as u64,
            avail_ring_addr: mem
                .get_host_address(queue.config.avail_ring_address)
                .map_err(VhostUserError::AvailAddress)? as u64,
            log_addr: None,
        };

        self.vu
            .set_vring_addr(queue_index, &config_data)
            .map_err(VhostUserError::VhostUserSetVringAddr)?;
        self.vu
            .set_vring_base(queue_index, queue.avail_ring_idx_get())
            .map_err(VhostUserError::VhostUserSetVringBase)?;

        // No matter the queue, we set irq_evt for signaling the guest that buffers were
        // consumed.
        self.vu
            .set_vring_call(
                queue_index,
                interrupt
                    .notifier(VirtioInterruptType::Queue(
                        queue_index.try_into().unwrap_or_else(|_| {
                            panic!("vhost-user: invalid queue index: {queue_index}")
                        }),
                    ))
                    .as_ref()
                    .unwrap(),
            )
            .map_err(VhostUserError::VhostUserSetVringCall)?;

        self.vu
            .set_vring_kick(queue_index, queue_evt)
            .map_err(VhostUserError::VhostUserSetVringKick)?;

        Ok(())
    }

    /// Enable the given vrings. DPDK only treats a device as ready once every vring
    /// it knows about is enabled, so this comes after every one is set up.
    pub fn activate_queues(
        &mut self,
        queue_indexes: impl IntoIterator<Item = usize>,
    ) -> Result<(), VhostUserError> {
        for queue_index in queue_indexes {
            self.vu
                .set_vring_enable(queue_index, true)
                .map_err(VhostUserError::VhostUserSetVringEnable)?;
        }

        Ok(())
    }
}

/// Largest number of queues a vhost-user device can be given.
///
/// `SET_VRING_KICK` and `SET_VRING_CALL` carry the vring index in bits 0-7 of
/// their payload, so the protocol can address 256 queues.
const MAX_QUEUES: u64 = 256;

/// Largest config space a backend can return: a `GET_CONFIG` reply carries it
/// after a `VhostUserConfig` header, within `MAX_MSG_SIZE`.
#[allow(clippy::cast_possible_truncation)] // 4084 fits in a u32.
const MAX_CONFIG_SPACE_SIZE: u32 = (MAX_MSG_SIZE - std::mem::size_of::<VhostUserConfig>()) as u32;

/// Features the frontend cannot honour, whatever the device type, so
/// [`VhostUserDevice::new`] never offers them to the backend.
///
/// These bits change how the frontend itself has to drive the queues or
/// translate addresses, so offering them would promise the guest something
/// Firecracker does not do.
pub const UNSUPPORTED_FEATURES: u64 = VhostUserVirtioFeatures::LOG_ALL.bits()
    | (1 << VIRTIO_F_ACCESS_PLATFORM)
    // The queues are split rings here; there is no packed ring support.
    | (1 << VIRTIO_F_RING_PACKED)
    // Notifications are ioeventfds, so the value the guest writes is
    // discarded and never reaches the backend.
    | (1 << VIRTIO_F_NOTIFICATION_DATA)
    | (1 << VIRTIO_F_NOTIF_CONFIG_DATA)
    // Neither transport implements per-queue reset or an admin queue.
    | (1 << VIRTIO_F_RING_RESET)
    | (1 << VIRTIO_F_ADMIN_VQ)
    | (1 << VIRTIO_F_SR_IOV);

// Protocol features, and with them the config space, are negotiated through
// this virtio bit, so it can never be one the frontend withholds.
const _: () = assert!(
    UNSUPPORTED_FEATURES & VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits() == 0,
    "the vhost-user protocol feature bit must stay available"
);

/// How a device type configures its vhost-user frontend.
///
/// Everything that varies by virtio device type is supplied here, so that
/// [`VhostUserDevice`] itself stays device-type agnostic.
#[derive(Debug)]
pub struct VhostUserDeviceConfig {
    /// Path of the backend's Unix socket.
    pub socket: String,
    /// Number of virtqueues to allocate.
    pub num_queues: u64,
    /// Size of each virtqueue.
    pub queue_size: u16,
    /// Virtio features to offer the backend, device-specific bits included,
    /// less any in [`UNSUPPORTED_FEATURES`]. Whatever the backend acks is what
    /// the guest driver is then offered.
    pub avail_features: u64,
    /// Size of the config space to fetch from the backend, which has to return
    /// exactly this many bytes. So this is the device type's config space size
    /// and not an upper bound. 0 is for a device type with no config space, and
    /// then nothing is fetched. Otherwise the backend has to ack the CONFIG
    /// protocol feature, as it is the only place the config space can come
    /// from.
    pub config_space_size: u32,
    /// Name to report this device's metrics under.
    pub metrics_name: String,
}

/// Error building a vhost-user frontend.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum VhostUserDeviceError {
    /// A vhost-user device needs at least one queue, got {0}
    InvalidNumQueues(u64),
    /// Config space size must be at most 4084 bytes, got {0}
    InvalidConfigSpaceSize(u32),
    /// A vhost-user device supports at most {1} queues, got {0}
    TooManyQueues(u64, u64),
    /// The backend supports at most {1} queues, got {0}
    BackendQueueLimit(u64, u64),
    /// Queue size must be a power of two, got {0}
    InvalidQueueSize(u16),
    /// Backend returned {0} bytes of config space, expected {1}
    ShortConfigSpace(usize, u32),
    /// Backend did not negotiate the mandatory CONFIG protocol feature
    ConfigFeatureNotNegotiated,
    /// Vhost-user: {0}
    VhostUser(VhostUserError),
    /// Failed to get config space from the backend: {0}
    GetConfig(VhostError),
    /// Failed to create eventfd: {0}
    EventFd(std::io::Error),
    /// Failed to signal the guest driver: {0}
    Interrupt(InterruptError),
    /// Device is not active
    DeviceNotActive,
}

/// Device-type agnostic vhost-user frontend.
///
/// Owns the parts of a vhost-user frontend that do not depend on which virtio
/// device type is being implemented: the backend handle, the negotiated
/// features and config space, and the virtqueues. Device types embed this and
/// add their own state alongside it.
pub struct VhostUserDevice<T: VhostUserHandleBackend> {
    pub avail_features: u64,
    pub acked_features: u64,
    /// Config space fetched from the backend, empty if CONFIG was not acked.
    pub config_space: Vec<u8>,
    config_space_size: u32,
    pub activate_evt: EventFd,
    pub queues: Vec<Queue>,
    pub queue_evts: Vec<EventFd>,
    pub device_state: DeviceState,
    pub vu_handle: VhostUserHandleImpl<T>,
    pub vu_acked_protocol_features: u64,
    pub metrics: Arc<VhostUserDeviceMetrics>,
}

// Custom because `Debug` is not derivable through `vhost`'s `Frontend`.
impl<T: VhostUserHandleBackend> std::fmt::Debug for VhostUserDevice<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VhostUserDevice")
            .field("avail_features", &self.avail_features)
            .field("acked_features", &self.acked_features)
            .field("config_space", &self.config_space)
            .field("config_space_size", &self.config_space_size)
            .field("activate_evt", &self.activate_evt)
            .field("queues", &self.queues)
            .field("queue_evts", &self.queue_evts)
            .field("device_state", &self.device_state)
            .field("vu_handle", &self.vu_handle)
            .field(
                "vu_acked_protocol_features",
                &self.vu_acked_protocol_features,
            )
            .field("metrics", &self.metrics)
            .finish()
    }
}

impl<T: VhostUserHandleBackend> VhostUserDevice<T> {
    /// The size the config space was negotiated to, in bytes.
    pub fn config_space_size(&self) -> u32 {
        self.config_space_size
    }

    /// Connect to the backend, negotiate features, fetch the config space and
    /// allocate the queues.
    pub fn new(config: VhostUserDeviceConfig) -> Result<Self, VhostUserDeviceError> {
        // Device-specific minimums (virtio-fs wants a hiprio queue plus at
        // least one request queue, say) are the caller's business.
        if config.num_queues == 0 {
            return Err(VhostUserDeviceError::InvalidNumQueues(config.num_queues));
        }

        // `MAX_QUEUES` is what the vhost-user protocol can address. Checking
        // here reports an oversized config to the caller before an eventfd is
        // allocated for every queue.
        if config.num_queues > MAX_QUEUES {
            return Err(VhostUserDeviceError::TooManyQueues(
                config.num_queues,
                MAX_QUEUES,
            ));
        }

        // Virtio requires a power of two. Nothing else checks the size a
        // device is built with, only the smaller size a driver later selects,
        // so an unusable queue would otherwise surface as a guest that
        // silently refuses to probe the device.
        if !config.queue_size.is_power_of_two() {
            return Err(VhostUserDeviceError::InvalidQueueSize(config.queue_size));
        }

        // The vhost crate rejects this too, but only when it fetches the config
        // space, which needs the backend to ack CONFIG. Checking here gives the
        // same result whichever backend we talk to, and avoids allocating the
        // buffer first.
        if config.config_space_size > MAX_CONFIG_SPACE_SIZE {
            return Err(VhostUserDeviceError::InvalidConfigSpaceSize(
                config.config_space_size,
            ));
        }

        let start_time = Instant::now();

        let mut vu_handle = VhostUserHandleImpl::<T>::new(&config.socket, config.num_queues)
            .map_err(VhostUserDeviceError::VhostUser)?;
        let (backend_acked_features, vu_acked_protocol_features) = vu_handle
            .negotiate_features(
                config.avail_features & !UNSUPPORTED_FEATURES,
                VhostUserProtocolFeatures::CONFIG | VhostUserProtocolFeatures::MQ,
            )
            .map_err(VhostUserDeviceError::VhostUser)?;

        // MQ is optional, as a backend with a fixed set of queues needn't
        // support it. When it is there, a device with more queues than the
        // backend can serve is rejected here rather than failing at activation.
        if vu_acked_protocol_features & VhostUserProtocolFeatures::MQ.bits() != 0 {
            let max_queues = vu_handle.vu.get_queue_num().map_err(|err| {
                VhostUserDeviceError::VhostUser(VhostUserError::VhostUserGetQueueNum(err))
            })?;
            if config.num_queues > max_queues {
                return Err(VhostUserDeviceError::BackendQueueLimit(
                    config.num_queues,
                    max_queues,
                ));
            }
        }

        let config_acked =
            vu_acked_protocol_features & VhostUserProtocolFeatures::CONFIG.bits() != 0;
        if config.config_space_size > 0 && !config_acked {
            return Err(VhostUserDeviceError::ConfigFeatureNotNegotiated);
        }

        let config_space = if config.config_space_size > 0 {
            get_config_space(&mut vu_handle, config.config_space_size)?
        } else {
            vec![]
        };

        let activate_evt =
            EventFd::new(libc::EFD_NONBLOCK).map_err(VhostUserDeviceError::EventFd)?;

        let num_queues = u64_to_usize(config.num_queues);
        let queues = (0..num_queues)
            .map(|_| Queue::new(config.queue_size))
            .collect();
        let queue_evts = (0..num_queues)
            .map(|_| EventFd::new(libc::EFD_NONBLOCK).map_err(VhostUserDeviceError::EventFd))
            .collect::<Result<Vec<_>, _>>()?;

        // What the backend acked is what the guest driver may choose from.
        let avail_features = backend_acked_features;
        // The guest has acked nothing yet. The vhost-user protocol bit is
        // pre-seeded because the guest never negotiates it but the backend
        // expects it kept.
        let acked_features =
            backend_acked_features & VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();

        let metrics = Arc::clone(
            METRICS
                .write()
                .unwrap()
                .entry(config.metrics_name)
                .or_insert_with(|| Arc::new(VhostUserDeviceMetrics::default())),
        );
        metrics.init_time_us.store(elapsed_us(start_time));

        Ok(Self {
            avail_features,
            acked_features,
            config_space,
            config_space_size: config.config_space_size,
            activate_evt,
            queues,
            queue_evts,
            device_state: DeviceState::Inactive,
            vu_handle,
            vu_acked_protocol_features,
            metrics,
        })
    }

    /// Set up the backend's vrings for the queues the guest marked ready.
    pub fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: Arc<dyn VirtioInterrupt>,
    ) -> Result<(), ActivateError> {
        assert!(!self.is_activated());

        // A driver only initializes the queues it intends to use, and how many
        // that is comes from the backend-owned config space rather than from
        // the configured queue count (virtio-fs scales its request queues to
        // the vCPU count, for example). Initializing a queue the guest never
        // configured returns NotReady and aborts activation, so only the ready
        // ones are set up here. Real vring indices are preserved, so queues 0
        // and 2 being ready maps to vrings 0 and 2 rather than 0 and 1.
        let num_ready = self.queues.iter().filter(|q| q.config.ready).count();

        // Activating with nothing ready would otherwise set up no vrings at
        // all and report success.
        if num_ready == 0 {
            return Err(ActivateError::QueueMemoryError(QueueError::NotReady));
        }

        if num_ready < self.queues.len() {
            // The queue count a driver uses comes from the backend-owned config
            // space, so being given more than it wants is normal rather than a
            // problem worth warning about.
            debug!(
                "vhost-user: setting up {} of {} configured vrings, the guest driver did not \
                 ready the rest",
                num_ready,
                self.queues.len()
            );
        }

        for queue in self.queues.iter_mut().filter(|q| q.config.ready) {
            queue
                .initialize(&mem)
                .map_err(ActivateError::QueueMemoryError)?;
        }

        let start_time = Instant::now();

        // Send the features now that the guest driver has acknowledged its
        // subset. Negotiation only read the backend's, so this is the first
        // SET_FEATURES the backend sees.
        self.vu_handle
            .set_features(self.acked_features)
            .and_then(|()| self.vu_handle.update_mem_table(&mem))
            .and_then(|()| {
                self.queues
                    .iter()
                    .zip(&self.queue_evts)
                    .enumerate()
                    .filter(|(_, (queue, _))| queue.config.ready)
                    .try_for_each(|(i, (queue, evt))| {
                        self.vu_handle
                            .setup_queue(&mem, i, queue, evt, interrupt.as_ref())
                    })
            })
            .and_then(|()| {
                self.vu_handle.activate_queues(
                    self.queues
                        .iter()
                        .enumerate()
                        .filter(|(_, queue)| queue.config.ready)
                        .map(|(i, _)| i),
                )
            })
            .map_err(|err| {
                self.metrics.activate_fails.inc();
                ActivateError::VhostUser(err)
            })?;

        self.device_state = DeviceState::Activated(ActiveState { mem, interrupt });
        self.metrics.activate_time_us.store(elapsed_us(start_time));
        Ok(())
    }

    pub fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    pub fn socket_path(&self) -> &str {
        &self.vu_handle.socket_path
    }

    pub fn deactivate(&mut self) {
        self.device_state = DeviceState::Inactive;
    }

    /// Interrupt of the activated device.
    ///
    /// # Panics
    ///
    /// Panics if the device is not activated.
    pub fn interrupt(&self) -> &dyn VirtioInterrupt {
        self.device_state
            .active_state()
            .expect("Device is not initialized")
            .interrupt
            .deref()
    }

    /// Re-read the config space from the backend and tell the guest driver it
    /// changed. Fails if the device is not activated, if the backend did not ack
    /// CONFIG, or if the device has no config space.
    pub fn update_config(&mut self) -> Result<(), VhostUserDeviceError> {
        let start_time = Instant::now();

        let Some(device_state) = self.device_state.active_state() else {
            return Err(VhostUserDeviceError::DeviceNotActive);
        };
        let interrupt = device_state.interrupt.clone();

        self.config_space = get_config_space(&mut self.vu_handle, self.config_space_size)?;

        interrupt
            .trigger(VirtioInterruptType::Config)
            .map_err(VhostUserDeviceError::Interrupt)?;

        self.metrics
            .config_change_time_us
            .store(elapsed_us(start_time));

        Ok(())
    }
}

fn get_config_space<T: VhostUserHandleBackend>(
    vu_handle: &mut VhostUserHandleImpl<T>,
    size: u32,
) -> Result<Vec<u8>, VhostUserDeviceError> {
    let size_bytes = u64_to_usize(u64::from(size));
    let buffer = vec![0u8; size_bytes];
    let (_, config_space) = vu_handle
        .vu
        .get_config(0, size, VhostUserConfigFlags::WRITABLE, &buffer)
        .map_err(VhostUserDeviceError::GetConfig)?;

    // vhost 0.17 already refuses a reply whose payload differs from the size
    // asked for. Checking again here keeps that from depending on the crate
    // version, so a short reply can never reach the guest as a config space
    // padded out with zeros.
    if config_space.len() != size_bytes {
        return Err(VhostUserDeviceError::ShortConfigSpace(
            config_space.len(),
            size,
        ));
    }

    Ok(config_space)
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]

    use std::fs::File;

    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::devices::virtio::test_utils::default_interrupt;
    use crate::test_utils::create_tmp_socket;
    use crate::vstate::memory;
    use crate::vstate::memory::{FileOffset, GuestAddress, GuestRegionMmapExt};

    /// Backend that records the vring index of every per-vring call, so a test
    /// can tell an index-preserving setup from an index-compacting one.
    #[derive(Default)]
    pub(crate) struct VringCalls {
        pub num: Vec<usize>,
        pub addr: Vec<usize>,
        pub base: Vec<usize>,
        pub call: Vec<usize>,
        pub kick: Vec<usize>,
        pub enable: Vec<usize>,
    }

    pub(crate) struct MockRecorder {
        pub calls: std::cell::RefCell<VringCalls>,
    }

    impl VhostUserHandleBackend for MockRecorder {
        fn from_stream(_sock: UnixStream, _max_queue_num: u64) -> Self {
            Self {
                calls: std::cell::RefCell::new(VringCalls::default()),
            }
        }

        fn set_owner(&self) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn set_hdr_flags(&self, _flags: VhostUserHeaderFlag) {}

        fn get_features(&self) -> Result<u64, vhost::Error> {
            Ok(0)
        }

        fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
            Ok(VhostUserProtocolFeatures::empty())
        }

        fn set_protocol_features(
            &mut self,
            _features: VhostUserProtocolFeatures,
        ) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn set_features(&self, _features: u64) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn set_mem_table(
            &self,
            _regions: &[VhostUserMemoryRegionInfo],
        ) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn set_vring_num(&self, queue_index: usize, _num: u16) -> Result<(), vhost::Error> {
            self.calls.borrow_mut().num.push(queue_index);
            Ok(())
        }

        fn set_vring_addr(
            &self,
            queue_index: usize,
            _config_data: &VringConfigData,
        ) -> Result<(), vhost::Error> {
            self.calls.borrow_mut().addr.push(queue_index);
            Ok(())
        }

        fn set_vring_base(&self, queue_index: usize, _base: u16) -> Result<(), vhost::Error> {
            self.calls.borrow_mut().base.push(queue_index);
            Ok(())
        }

        fn set_vring_call(&self, queue_index: usize, _fd: &EventFd) -> Result<(), vhost::Error> {
            self.calls.borrow_mut().call.push(queue_index);
            Ok(())
        }

        fn set_vring_kick(&self, queue_index: usize, _fd: &EventFd) -> Result<(), vhost::Error> {
            self.calls.borrow_mut().kick.push(queue_index);
            Ok(())
        }

        fn set_vring_enable(
            &mut self,
            queue_index: usize,
            _enable: bool,
        ) -> Result<(), vhost::Error> {
            self.calls.borrow_mut().enable.push(queue_index);
            Ok(())
        }
    }

    fn recording_device(socket: String, num_queues: u64) -> VhostUserDevice<MockRecorder> {
        VhostUserDevice::<MockRecorder>::new(VhostUserDeviceConfig {
            socket,
            num_queues,
            queue_size: 128,
            avail_features: 0,
            config_space_size: 0,
            metrics_name: format!("test_generic_{num_queues}"),
        })
        .unwrap()
    }

    fn ready_queue(device: &mut VhostUserDevice<MockRecorder>, index: usize) {
        let config = &mut device.queues[index].config;
        config.ready = true;
        config.size = config.max_size;
    }

    fn test_mem() -> GuestMemoryMmap {
        let region_size = 0x10000;
        let file = TempFile::new().unwrap().into_file();
        file.set_len(region_size as u64).unwrap();
        create_mem(file, &[(GuestAddress(0x0), region_size)], libc::MAP_SHARED)
    }

    #[test]
    fn test_activate_preserves_vring_indices() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();
        let mut device = recording_device(tmp_socket_path, 3);

        // The guest readies vrings 0 and 2 and leaves 1 alone, which is what a
        // driver using fewer queues than were configured looks like.
        ready_queue(&mut device, 0);
        ready_queue(&mut device, 2);

        device.activate(test_mem(), default_interrupt()).unwrap();

        // Vring 2 has to be set up as vring 2, not renumbered to 1.
        let calls = device.vu_handle.vu.calls.borrow();
        assert_eq!(calls.num, vec![0, 2]);
        assert_eq!(calls.addr, vec![0, 2]);
        assert_eq!(calls.base, vec![0, 2]);
        assert_eq!(calls.call, vec![0, 2]);
        assert_eq!(calls.kick, vec![0, 2]);
        assert_eq!(calls.enable, vec![0, 2]);
    }

    #[test]
    fn test_activate_without_ready_queues() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();
        let mut device = recording_device(tmp_socket_path, 2);

        // Nothing ready has to fail rather than set up no vrings and report
        // success.
        assert!(matches!(
            device.activate(test_mem(), default_interrupt()),
            Err(ActivateError::QueueMemoryError(QueueError::NotReady))
        ));
        assert!(!device.is_activated());

        let calls = device.vu_handle.vu.calls.borrow();
        assert!(calls.num.is_empty());
    }

    #[test]
    fn test_new_rejects_invalid_config() {
        let config = |num_queues, config_space_size| VhostUserDeviceConfig {
            socket: "no-such-socket".to_string(),
            num_queues,
            queue_size: 128,
            avail_features: 0,
            config_space_size,
            metrics_name: "test_invalid_config".to_string(),
        };

        // These are all rejected before the socket is touched, so the bogus
        // path above never gets in the way.
        assert!(matches!(
            VhostUserDevice::<MockRecorder>::new(config(0, 8)),
            Err(VhostUserDeviceError::InvalidNumQueues(0))
        ));
        assert!(matches!(
            VhostUserDevice::<MockRecorder>::new(config(1, MAX_CONFIG_SPACE_SIZE + 1)),
            Err(VhostUserDeviceError::InvalidConfigSpaceSize(size))
                if size == MAX_CONFIG_SPACE_SIZE + 1
        ));
        assert!(matches!(
            VhostUserDevice::<MockRecorder>::new(config(MAX_QUEUES + 1, 8)),
            Err(VhostUserDeviceError::TooManyQueues(got, MAX_QUEUES))
                if got == MAX_QUEUES + 1
        ));

        let odd_queue_size = VhostUserDeviceConfig {
            queue_size: 100,
            ..config(1, 8)
        };
        assert!(matches!(
            VhostUserDevice::<MockRecorder>::new(odd_queue_size),
            Err(VhostUserDeviceError::InvalidQueueSize(100))
        ));

        // The limits themselves are accepted, and so is a config space size of
        // 0, so these get as far as the missing socket.
        assert!(matches!(
            VhostUserDevice::<MockRecorder>::new(config(MAX_QUEUES, MAX_CONFIG_SPACE_SIZE)),
            Err(VhostUserDeviceError::VhostUser(_))
        ));
        assert!(matches!(
            VhostUserDevice::<MockRecorder>::new(config(1, 0)),
            Err(VhostUserDeviceError::VhostUser(_))
        ));
    }

    #[test]
    fn test_new_rejects_short_config_space() {
        /// Backend that acks CONFIG and then under-fills the config space.
        struct MockShortConfig;

        impl VhostUserHandleBackend for MockShortConfig {
            fn from_stream(_sock: UnixStream, _max_queue_num: u64) -> Self {
                Self
            }

            fn set_owner(&self) -> Result<(), vhost::Error> {
                Ok(())
            }

            fn set_hdr_flags(&self, _flags: VhostUserHeaderFlag) {}

            fn get_features(&self) -> Result<u64, vhost::Error> {
                Ok(VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits())
            }

            fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
                Ok(VhostUserProtocolFeatures::CONFIG)
            }

            fn set_protocol_features(
                &mut self,
                _features: VhostUserProtocolFeatures,
            ) -> Result<(), vhost::Error> {
                Ok(())
            }

            fn get_config(
                &mut self,
                _offset: u32,
                _size: u32,
                _flags: VhostUserConfigFlags,
                _buf: &[u8],
            ) -> Result<(VhostUserConfig, VhostUserConfigPayload), vhost::Error> {
                // Asked for 8 bytes, answers with 3.
                Ok((VhostUserConfig::default(), vec![0x69, 0x69, 0x69]))
            }
        }

        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();
        let result = VhostUserDevice::<MockShortConfig>::new(VhostUserDeviceConfig {
            socket: tmp_socket_path,
            num_queues: 1,
            queue_size: 128,
            avail_features: VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits(),
            config_space_size: 8,
            metrics_name: "test_short_config".to_string(),
        });

        // Otherwise the guest would read the bytes the backend did not send as
        // zeros.
        assert!(matches!(
            result,
            Err(VhostUserDeviceError::ShortConfigSpace(3, 8))
        ));
    }

    /// Backend acking a strict subset of what the frontend offers, with the
    /// protocol bit but without the CONFIG protocol feature.
    struct MockFeatures;

    impl VhostUserHandleBackend for MockFeatures {
        fn from_stream(_sock: UnixStream, _max_queue_num: u64) -> Self {
            Self
        }

        fn set_owner(&self) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn set_hdr_flags(&self, _flags: VhostUserHeaderFlag) {}

        fn get_features(&self) -> Result<u64, vhost::Error> {
            // Offers bit 1 and bit 2 plus the protocol bit. Bit 2 is one the
            // frontend below does not offer.
            Ok((1 << 1) | (1 << 2) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits())
        }

        fn set_features(&self, _features: u64) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
            // No CONFIG, so a device with a config space has to be rejected.
            Ok(VhostUserProtocolFeatures::empty())
        }

        fn set_protocol_features(
            &mut self,
            _features: VhostUserProtocolFeatures,
        ) -> Result<(), vhost::Error> {
            Ok(())
        }
    }

    #[test]
    fn test_backend_acked_features_reach_the_guest() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();

        // The frontend offers bit 1 and bit 3 plus the protocol bit. The
        // backend offers bit 1 and bit 2 plus the protocol bit.
        let frontend = (1 << 1) | (1 << 3) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        let device = VhostUserDevice::<MockFeatures>::new(VhostUserDeviceConfig {
            socket: tmp_socket_path,
            num_queues: 1,
            queue_size: 128,
            avail_features: frontend,
            config_space_size: 0,
            metrics_name: "test_features_narrow".to_string(),
        })
        .unwrap();

        // Only what both sides offer reaches the guest: bit 1 and the protocol
        // bit. Bit 2 (backend only) and bit 3 (frontend only) are both dropped,
        // so this fails if the device advertises its own offer or the backend's
        // set rather than the intersection.
        assert_eq!(
            device.avail_features,
            (1 << 1) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
        );

        // The guest has acked nothing yet except the protocol bit, which it
        // never negotiates but the backend expects kept.
        assert_eq!(
            device.acked_features,
            VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits()
        );
    }

    /// Backend offering every feature bit, and no CONFIG protocol feature.
    struct MockAllFeatures;

    impl VhostUserHandleBackend for MockAllFeatures {
        fn from_stream(_sock: UnixStream, _max_queue_num: u64) -> Self {
            Self
        }

        fn set_owner(&self) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn set_hdr_flags(&self, _flags: VhostUserHeaderFlag) {}

        fn get_features(&self) -> Result<u64, vhost::Error> {
            Ok(u64::MAX)
        }

        fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
            Ok(VhostUserProtocolFeatures::empty())
        }

        fn set_protocol_features(
            &mut self,
            _features: VhostUserProtocolFeatures,
        ) -> Result<(), vhost::Error> {
            Ok(())
        }
    }

    #[test]
    fn test_new_withholds_unsupported_features() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();

        // Both sides offer everything, so only the frontend's own mask can
        // keep the unsupported bits from the guest.
        let device = VhostUserDevice::<MockAllFeatures>::new(VhostUserDeviceConfig {
            socket: tmp_socket_path,
            num_queues: 1,
            queue_size: 128,
            avail_features: u64::MAX,
            config_space_size: 0,
            metrics_name: "test_unsupported_features".to_string(),
        })
        .unwrap();

        assert_eq!(device.avail_features, !UNSUPPORTED_FEATURES);
    }

    /// Backend acking MQ, with a maximum of two queues.
    struct MockQueueNum;

    impl VhostUserHandleBackend for MockQueueNum {
        fn from_stream(_sock: UnixStream, _max_queue_num: u64) -> Self {
            Self
        }

        fn set_owner(&self) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn set_hdr_flags(&self, _flags: VhostUserHeaderFlag) {}

        fn get_features(&self) -> Result<u64, vhost::Error> {
            Ok(VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits())
        }

        fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
            Ok(VhostUserProtocolFeatures::MQ)
        }

        fn set_protocol_features(
            &mut self,
            _features: VhostUserProtocolFeatures,
        ) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn get_queue_num(&mut self) -> Result<u64, vhost::Error> {
            Ok(2)
        }
    }

    #[test]
    fn test_new_checks_queues_against_backend_maximum() {
        let config = |socket: String, num_queues| VhostUserDeviceConfig {
            socket,
            num_queues,
            queue_size: 128,
            avail_features: VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits(),
            config_space_size: 0,
            metrics_name: "test_queue_num".to_string(),
        };

        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();
        VhostUserDevice::<MockQueueNum>::new(config(tmp_socket_path, 2)).unwrap();

        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();
        assert!(matches!(
            VhostUserDevice::<MockQueueNum>::new(config(tmp_socket_path, 3)),
            Err(VhostUserDeviceError::BackendQueueLimit(3, 2))
        ));

        // Without MQ there is no maximum to ask for: MockFeatures doesn't
        // implement get_queue_num, so calling it would panic.
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();
        VhostUserDevice::<MockFeatures>::new(config(tmp_socket_path, MAX_QUEUES)).unwrap();
    }

    #[test]
    fn test_new_rejects_config_space_without_config() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();

        // The backend negotiates the protocol feature but not CONFIG, so a
        // device with a config space has to be rejected rather than built with
        // an empty one.
        let result = VhostUserDevice::<MockFeatures>::new(VhostUserDeviceConfig {
            socket: tmp_socket_path,
            num_queues: 1,
            queue_size: 128,
            avail_features: VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits(),
            config_space_size: 8,
            metrics_name: "test_config_not_acked".to_string(),
        });

        assert!(matches!(
            result,
            Err(VhostUserDeviceError::ConfigFeatureNotNegotiated)
        ));
    }

    #[test]
    fn test_new_accepts_config_space_when_acked() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();

        // There is a config space and the backend acks CONFIG, so the device is
        // built with the config space the backend returned.
        let device = VhostUserDevice::<MockConfig>::new(VhostUserDeviceConfig {
            socket: tmp_socket_path,
            num_queues: 1,
            queue_size: 128,
            avail_features: VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits(),
            config_space_size: 8,
            metrics_name: "test_config_acked".to_string(),
        })
        .unwrap();
        assert_eq!(device.config_space, vec![1; 8]);
    }

    #[test]
    fn test_no_config_space_without_config_feature() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();

        // The recording backend acks no CONFIG, which is fine for a device
        // with no config space to fetch or serve.
        let device = recording_device(tmp_socket_path, 1);
        assert!(device.config_space.is_empty());
    }

    /// Backend that acks CONFIG and answers each GET_CONFIG with the full size
    /// asked for, every byte set to how many times it has been asked.
    struct MockConfig {
        fetches: std::cell::Cell<u8>,
    }

    impl VhostUserHandleBackend for MockConfig {
        fn from_stream(_sock: UnixStream, _max_queue_num: u64) -> Self {
            Self {
                fetches: std::cell::Cell::new(0),
            }
        }

        fn set_owner(&self) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn set_hdr_flags(&self, _flags: VhostUserHeaderFlag) {}

        fn get_features(&self) -> Result<u64, vhost::Error> {
            Ok(VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits())
        }

        fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
            Ok(VhostUserProtocolFeatures::CONFIG)
        }

        fn set_protocol_features(
            &mut self,
            _features: VhostUserProtocolFeatures,
        ) -> Result<(), vhost::Error> {
            Ok(())
        }

        fn get_config(
            &mut self,
            _offset: u32,
            size: u32,
            _flags: VhostUserConfigFlags,
            _buf: &[u8],
        ) -> Result<(VhostUserConfig, VhostUserConfigPayload), vhost::Error> {
            self.fetches.set(self.fetches.get() + 1);
            Ok((
                VhostUserConfig::default(),
                vec![self.fetches.get(); u64_to_usize(u64::from(size))],
            ))
        }
    }

    #[test]
    fn test_config_space_fetched_and_refreshed() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();
        let mut device = VhostUserDevice::<MockConfig>::new(VhostUserDeviceConfig {
            socket: tmp_socket_path,
            num_queues: 1,
            queue_size: 128,
            avail_features: VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits(),
            config_space_size: 8,
            metrics_name: "test_config_refresh".to_string(),
        })
        .unwrap();

        // Fetched once at construction, at the size asked for.
        assert_eq!(device.config_space, vec![1; 8]);

        device.device_state = DeviceState::Activated(ActiveState {
            mem: test_mem(),
            interrupt: default_interrupt(),
        });
        device.update_config().unwrap();

        // Refreshing fetches it again and tells the guest driver it changed.
        assert_eq!(device.config_space, vec![2; 8]);
        assert!(
            device
                .interrupt()
                .has_pending_interrupt(VirtioInterruptType::Config)
        );
    }

    #[test]
    fn test_no_config_space_skips_fetch() {
        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();

        // A device type with no config space asks for none, so nothing is
        // fetched even though the backend acks CONFIG.
        let device = VhostUserDevice::<MockConfig>::new(VhostUserDeviceConfig {
            socket: tmp_socket_path,
            num_queues: 1,
            queue_size: 128,
            avail_features: VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits(),
            config_space_size: 0,
            metrics_name: "test_no_config_space".to_string(),
        })
        .unwrap();
        assert!(device.config_space.is_empty());
        assert_eq!(device.vu_handle.vu.fetches.get(), 0);
    }

    pub(crate) fn create_mem(
        file: File,
        regions: &[(GuestAddress, usize)],
        flags: i32,
    ) -> GuestMemoryMmap {
        GuestMemoryMmap::from_regions(
            memory::memory_regions_from_ranges_file_backed(
                regions,
                flags,
                FileOffset::new(file, 0),
                false,
                libc::MADV_NORMAL,
            )
            .unwrap()
            .into_iter()
            .map(|region| GuestRegionMmapExt::dram_from_mmap_region(region, 0))
            .collect(),
        )
        .unwrap()
    }

    #[test]
    fn test_new() {
        struct MockFrontend {
            sock: UnixStream,
            max_queue_num: u64,
            is_owner: std::cell::UnsafeCell<bool>,
        }

        impl VhostUserHandleBackend for MockFrontend {
            fn from_stream(sock: UnixStream, max_queue_num: u64) -> Self {
                Self {
                    sock,
                    max_queue_num,
                    is_owner: std::cell::UnsafeCell::new(false),
                }
            }

            fn set_owner(&self) -> Result<(), vhost::Error> {
                unsafe { *self.is_owner.get() = true };
                Ok(())
            }
        }

        let max_queue_num = 69;

        let (_tmp_dir, tmp_socket_path) = create_tmp_socket();

        // Creation of the VhostUserHandleImpl correctly connects to the socket, sets the maximum
        // number of queues and sets itself as an owner of the session.
        let vuh =
            VhostUserHandleImpl::<MockFrontend>::new(&tmp_socket_path, max_queue_num).unwrap();
        assert_eq!(
            vuh.vu
                .sock
                .peer_addr()
                .unwrap()
                .as_pathname()
                .unwrap()
                .to_str()
                .unwrap(),
            &tmp_socket_path,
        );
        assert_eq!(vuh.vu.max_queue_num, max_queue_num);
        assert!(unsafe { *vuh.vu.is_owner.get() });
    }

    #[test]
    fn test_set_features() {
        struct MockFrontend {
            features: std::cell::UnsafeCell<u64>,
        }

        impl VhostUserHandleBackend for MockFrontend {
            fn set_features(&self, features: u64) -> Result<(), vhost::Error> {
                unsafe { *self.features.get() = features };
                Ok(())
            }
        }

        // VhostUserHandleImpl can correctly set backend features.
        let vuh = VhostUserHandleImpl {
            vu: MockFrontend { features: 0.into() },
            socket_path: "".to_string(),
        };
        vuh.set_features(0x69).unwrap();
        assert_eq!(unsafe { *vuh.vu.features.get() }, 0x69);
    }

    #[test]
    fn test_set_protocol_features() {
        struct MockFrontend {
            protocol_features: VhostUserProtocolFeatures,
            hdr_flags: std::cell::UnsafeCell<VhostUserHeaderFlag>,
        }

        impl VhostUserHandleBackend for MockFrontend {
            fn set_hdr_flags(&self, flags: VhostUserHeaderFlag) {
                unsafe { *self.hdr_flags.get() = flags };
            }

            fn set_protocol_features(
                &mut self,
                features: VhostUserProtocolFeatures,
            ) -> Result<(), vhost::Error> {
                self.protocol_features = features;
                Ok(())
            }
        }

        let mut vuh = VhostUserHandleImpl {
            vu: MockFrontend {
                protocol_features: VhostUserProtocolFeatures::empty(),
                hdr_flags: std::cell::UnsafeCell::new(VhostUserHeaderFlag::empty()),
            },
            socket_path: "".to_string(),
        };

        // No protocol features are set if acked_features do not have PROTOCOL_FEATURES bit
        let acked_features = 0;
        let acked_protocol_features = VhostUserProtocolFeatures::empty();
        vuh.set_protocol_features(acked_features, acked_protocol_features.bits())
            .unwrap();
        assert_eq!(vuh.vu.protocol_features, VhostUserProtocolFeatures::empty());
        assert_eq!(
            unsafe { &*vuh.vu.hdr_flags.get() }.bits(),
            VhostUserHeaderFlag::empty().bits()
        );

        // No protocol features are set if acked_features do not have PROTOCOL_FEATURES bit
        let acked_features = 0;
        let acked_protocol_features = VhostUserProtocolFeatures::all();
        vuh.set_protocol_features(acked_features, acked_protocol_features.bits())
            .unwrap();
        assert_eq!(vuh.vu.protocol_features, VhostUserProtocolFeatures::empty());
        assert_eq!(
            unsafe { &*vuh.vu.hdr_flags.get() }.bits(),
            VhostUserHeaderFlag::empty().bits()
        );

        // If not REPLY_ACK present, no header is set
        let acked_features = VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        let mut acked_protocol_features = VhostUserProtocolFeatures::all();
        acked_protocol_features.set(VhostUserProtocolFeatures::REPLY_ACK, false);
        vuh.set_protocol_features(acked_features, acked_protocol_features.bits())
            .unwrap();
        assert_eq!(vuh.vu.protocol_features, acked_protocol_features);
        assert_eq!(
            unsafe { &*vuh.vu.hdr_flags.get() }.bits(),
            VhostUserHeaderFlag::empty().bits()
        );

        // If REPLY_ACK present, header is set
        let acked_features = VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        let acked_protocol_features = VhostUserProtocolFeatures::all();
        vuh.set_protocol_features(acked_features, acked_protocol_features.bits())
            .unwrap();
        assert_eq!(vuh.vu.protocol_features, acked_protocol_features);
        assert_eq!(
            unsafe { &*vuh.vu.hdr_flags.get() }.bits(),
            VhostUserHeaderFlag::NEED_REPLY.bits()
        );
    }

    #[test]
    fn test_negotiate_features() {
        struct MockFrontend {
            features: u64,
            protocol_features: VhostUserProtocolFeatures,
            hdr_flags: std::cell::UnsafeCell<VhostUserHeaderFlag>,
        }

        impl VhostUserHandleBackend for MockFrontend {
            fn set_hdr_flags(&self, flags: VhostUserHeaderFlag) {
                unsafe { *self.hdr_flags.get() = flags };
            }

            fn get_features(&self) -> Result<u64, vhost::Error> {
                Ok(self.features)
            }

            fn get_protocol_features(&mut self) -> Result<VhostUserProtocolFeatures, vhost::Error> {
                Ok(self.protocol_features)
            }

            fn set_protocol_features(
                &mut self,
                features: VhostUserProtocolFeatures,
            ) -> Result<(), vhost::Error> {
                self.protocol_features = features;
                Ok(())
            }
        }

        let mut vuh = VhostUserHandleImpl {
            vu: MockFrontend {
                features: 0,
                protocol_features: VhostUserProtocolFeatures::empty(),
                hdr_flags: std::cell::UnsafeCell::new(VhostUserHeaderFlag::empty()),
            },
            socket_path: "".to_string(),
        };

        // If nothing is available, nothing is negotiated
        let avail_features = 0;
        let avail_protocol_features = VhostUserProtocolFeatures::empty();
        let (acked_features, acked_protocol_features) = vuh
            .negotiate_features(avail_features, avail_protocol_features)
            .unwrap();
        assert_eq!(acked_features, avail_features);
        assert_eq!(acked_protocol_features, avail_protocol_features.bits());
        assert_eq!(vuh.vu.protocol_features, VhostUserProtocolFeatures::empty());
        assert_eq!(
            unsafe { &*vuh.vu.hdr_flags.get() }.bits(),
            VhostUserHeaderFlag::empty().bits()
        );

        // If neither frontend avail_features nor backend avail_features contain PROTOCOL_FEATURES
        // bit, only features are negotiated
        let mut avail_features = VhostUserVirtioFeatures::all();
        avail_features.set(VhostUserVirtioFeatures::PROTOCOL_FEATURES, false);

        // Pretend backend has same features as frontend
        vuh.vu.features = avail_features.bits();

        let avail_protocol_features = VhostUserProtocolFeatures::empty();
        let (acked_features, acked_protocol_features) = vuh
            .negotiate_features(avail_features.bits(), avail_protocol_features)
            .unwrap();
        assert_eq!(acked_features, avail_features.bits());
        assert_eq!(acked_protocol_features, avail_protocol_features.bits());
        assert_eq!(vuh.vu.protocol_features, VhostUserProtocolFeatures::empty());
        assert_eq!(
            unsafe { &*vuh.vu.hdr_flags.get() }.bits(),
            VhostUserHeaderFlag::empty().bits()
        );

        // If PROTOCOL_FEATURES is negotiated, but REPLY_ACK is not, headers are not set
        let avail_features = VhostUserVirtioFeatures::all();
        // Pretend backend has same features as frontend
        vuh.vu.features = avail_features.bits();

        let mut avail_protocol_features = VhostUserProtocolFeatures::empty();
        avail_protocol_features.set(VhostUserProtocolFeatures::CONFIG, true);

        let mut backend_protocol_features = VhostUserProtocolFeatures::empty();
        backend_protocol_features.set(VhostUserProtocolFeatures::CONFIG, true);
        backend_protocol_features.set(VhostUserProtocolFeatures::PAGEFAULT, true);
        vuh.vu.protocol_features = backend_protocol_features;

        let (acked_features, acked_protocol_features) = vuh
            .negotiate_features(avail_features.bits(), avail_protocol_features)
            .unwrap();
        assert_eq!(acked_features, avail_features.bits());
        assert_eq!(acked_protocol_features, avail_protocol_features.bits());
        assert_eq!(vuh.vu.protocol_features, avail_protocol_features);
        assert_eq!(
            unsafe { &*vuh.vu.hdr_flags.get() }.bits(),
            VhostUserHeaderFlag::empty().bits()
        );

        // If PROTOCOL_FEATURES and REPLY_ACK are negotiated
        let avail_features = VhostUserVirtioFeatures::all();
        // Pretend backend has same features as frontend
        vuh.vu.features = avail_features.bits();

        let mut avail_protocol_features = VhostUserProtocolFeatures::empty();
        avail_protocol_features.set(VhostUserProtocolFeatures::REPLY_ACK, true);

        // Pretend backend has same features as frontend
        vuh.vu.protocol_features = avail_protocol_features;

        let (acked_features, acked_protocol_features) = vuh
            .negotiate_features(avail_features.bits(), avail_protocol_features)
            .unwrap();
        assert_eq!(acked_features, avail_features.bits());
        assert_eq!(acked_protocol_features, avail_protocol_features.bits());
        assert_eq!(vuh.vu.protocol_features, avail_protocol_features);
        assert_eq!(
            unsafe { &*vuh.vu.hdr_flags.get() }.bits(),
            VhostUserHeaderFlag::NEED_REPLY.bits(),
        );
    }

    #[test]
    fn test_update_mem_table_rejects_unshareable_memory() {
        struct NoBackend;
        impl VhostUserHandleBackend for NoBackend {}

        let vuh = VhostUserHandleImpl {
            vu: NoBackend,
            socket_path: "".to_string(),
        };
        let region_size = 0x10000;
        let regions = [(GuestAddress(0), region_size)];

        // Anonymous memory has no file to hand over.
        let anon = crate::test_utils::single_region_mem(region_size);
        assert!(matches!(
            vuh.update_mem_table(&anon),
            Err(VhostUserError::VhostUserMemoryNotShareable)
        ));

        // A private file mapping has one, but is not shareable.
        let file = TempFile::new().unwrap().into_file();
        file.set_len(region_size as u64).unwrap();
        let private = create_mem(file, &regions, libc::MAP_PRIVATE);
        assert!(matches!(
            vuh.update_mem_table(&private),
            Err(VhostUserError::VhostUserMemoryNotShareable)
        ));
    }

    #[test]
    fn test_update_mem_table() {
        struct MockFrontend {
            regions: std::cell::UnsafeCell<Vec<VhostUserMemoryRegionInfo>>,
        }

        impl VhostUserHandleBackend for MockFrontend {
            fn set_mem_table(
                &self,
                regions: &[VhostUserMemoryRegionInfo],
            ) -> Result<(), vhost::Error> {
                unsafe { (*self.regions.get()).extend_from_slice(regions) }
                Ok(())
            }
        }

        let vuh = VhostUserHandleImpl {
            vu: MockFrontend {
                regions: std::cell::UnsafeCell::new(vec![]),
            },
            socket_path: "".to_string(),
        };

        let region_size = 0x10000;
        let file = TempFile::new().unwrap().into_file();
        let file_size = 2 * region_size;
        file.set_len(file_size as u64).unwrap();
        let regions = vec![
            (GuestAddress(0x0), region_size),
            (GuestAddress(0x10000), region_size),
        ];

        let guest_memory = create_mem(file, &regions, libc::MAP_SHARED);

        vuh.update_mem_table(&guest_memory).unwrap();

        // VhostUserMemoryRegionInfo should be correctly set by the VhostUserHandleImpl
        let expected_regions = guest_memory
            .iter()
            .map(|region| VhostUserMemoryRegionInfo {
                guest_phys_addr: region.start_addr().raw_value(),
                memory_size: region.len(),
                userspace_addr: region.inner.as_ptr() as u64,
                mmap_offset: region.file_offset().unwrap().start(),
                mmap_handle: region.file_offset().unwrap().file().as_raw_fd(),
            })
            .collect::<Vec<_>>();

        for (region, expected) in (unsafe { &*vuh.vu.regions.get() })
            .iter()
            .zip(expected_regions)
        {
            // VhostUserMemoryRegionInfo does not implement Eq.
            assert_eq!(region.guest_phys_addr, expected.guest_phys_addr);
            assert_eq!(region.memory_size, expected.memory_size);
            assert_eq!(region.userspace_addr, expected.userspace_addr);
            assert_eq!(region.mmap_offset, expected.mmap_offset);
            assert_eq!(region.mmap_handle, expected.mmap_handle);
        }
    }

    #[test]
    fn test_setup_queue() {
        #[derive(Default)]
        struct VringData {
            index: usize,
            size: u16,
            config: VringConfigData,
            base: u16,
            call: i32,
            kick: i32,
            enable: bool,
        }

        struct MockFrontend {
            vrings: std::cell::UnsafeCell<Vec<VringData>>,
        }

        impl VhostUserHandleBackend for MockFrontend {
            fn set_mem_table(
                &self,
                _regions: &[VhostUserMemoryRegionInfo],
            ) -> Result<(), vhost::Error> {
                Ok(())
            }

            fn set_vring_num(&self, queue_index: usize, num: u16) -> Result<(), vhost::Error> {
                unsafe {
                    (*self.vrings.get()).push(VringData {
                        index: queue_index,
                        size: num,
                        ..Default::default()
                    })
                };
                Ok(())
            }

            fn set_vring_addr(
                &self,
                queue_index: usize,
                config_data: &VringConfigData,
            ) -> Result<(), vhost::Error> {
                unsafe { (&mut (*self.vrings.get()))[queue_index].config = *config_data };
                Ok(())
            }

            fn set_vring_base(&self, queue_index: usize, base: u16) -> Result<(), vhost::Error> {
                unsafe { (&mut (*self.vrings.get()))[queue_index].base = base };
                Ok(())
            }

            fn set_vring_call(&self, queue_index: usize, fd: &EventFd) -> Result<(), vhost::Error> {
                unsafe { (&mut (*self.vrings.get()))[queue_index].call = fd.as_raw_fd() };
                Ok(())
            }

            fn set_vring_kick(&self, queue_index: usize, fd: &EventFd) -> Result<(), vhost::Error> {
                unsafe { (&mut (*self.vrings.get()))[queue_index].kick = fd.as_raw_fd() };
                Ok(())
            }

            fn set_vring_enable(
                &mut self,
                queue_index: usize,
                enable: bool,
            ) -> Result<(), vhost::Error> {
                unsafe { &mut *self.vrings.get() }
                    .get_mut(queue_index)
                    .unwrap()
                    .enable = enable;
                Ok(())
            }
        }

        let mut vuh = VhostUserHandleImpl {
            vu: MockFrontend {
                vrings: std::cell::UnsafeCell::new(vec![]),
            },
            socket_path: "".to_string(),
        };

        let region_size = 0x10000;
        let file = TempFile::new().unwrap().into_file();
        file.set_len(region_size as u64).unwrap();
        let regions = vec![(GuestAddress(0x0), region_size)];

        let guest_memory = create_mem(file, &regions, libc::MAP_SHARED);

        let mut queue = Queue::new(128);
        queue.config.ready = true;
        queue.config.size = queue.config.max_size;
        queue.initialize(&guest_memory).unwrap();

        let event_fd = EventFd::new(0).unwrap();

        let interrupt = default_interrupt();
        vuh.setup_queue(&guest_memory, 0, &queue, &event_fd, interrupt.as_ref())
            .unwrap();
        // Nothing is enabled until every queue has been set up.
        assert!(!unsafe { &*vuh.vu.vrings.get() }[0].enable);
        vuh.activate_queues([0]).unwrap();

        // VhostUserHandleImpl should correctly send memory and queues information to
        // the backend.
        let expected_config = VringData {
            index: 0,
            size: 128,
            config: VringConfigData {
                queue_max_size: 128,
                queue_size: 128,
                flags: 0,
                desc_table_addr: guest_memory
                    .get_host_address(queue.config.desc_table_address)
                    .unwrap() as u64,
                used_ring_addr: guest_memory
                    .get_host_address(queue.config.used_ring_address)
                    .unwrap() as u64,
                avail_ring_addr: guest_memory
                    .get_host_address(queue.config.avail_ring_address)
                    .unwrap() as u64,
                log_addr: None,
            },
            base: queue.avail_ring_idx_get(),
            call: interrupt
                .notifier(VirtioInterruptType::Queue(0u16))
                .as_ref()
                .unwrap()
                .as_raw_fd(),
            kick: event_fd.as_raw_fd(),
            enable: true,
        };

        let result = unsafe { &*vuh.vu.vrings.get() };
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].index, expected_config.index);
        assert_eq!(result[0].size, expected_config.size);

        // VringConfigData does not implement Eq.
        assert_eq!(
            result[0].config.queue_max_size,
            expected_config.config.queue_max_size
        );
        assert_eq!(
            result[0].config.queue_size,
            expected_config.config.queue_size
        );
        assert_eq!(result[0].config.flags, expected_config.config.flags);
        assert_eq!(
            result[0].config.desc_table_addr,
            expected_config.config.desc_table_addr
        );
        assert_eq!(
            result[0].config.used_ring_addr,
            expected_config.config.used_ring_addr
        );
        assert_eq!(
            result[0].config.avail_ring_addr,
            expected_config.config.avail_ring_addr
        );
        assert_eq!(result[0].config.log_addr, expected_config.config.log_addr);

        assert_eq!(result[0].base, expected_config.base);
        assert_eq!(result[0].call, expected_config.call);
        assert_eq!(result[0].kick, expected_config.kick);
        assert_eq!(result[0].enable, expected_config.enable);
    }
}
