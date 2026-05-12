// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::mem::{self};
use std::net::Ipv4Addr;
use std::num::Wrapping;
use std::ops::Deref;
use std::sync::{Arc, Mutex};

use libc::EAGAIN;
use serde::{Deserialize, Serialize};
use vmm_sys_util::eventfd::EventFd;

use super::NET_QUEUE_MAX_SIZE;
use crate::devices::virtio::ActivateError;
use crate::devices::virtio::device::{ActiveState, DeviceState, VirtioDevice, VirtioDeviceType};
use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
use crate::devices::virtio::generated::virtio_net::{
    VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_GUEST_TSO6,
    VIRTIO_NET_F_GUEST_UFO, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_HOST_TSO6, VIRTIO_NET_F_HOST_UFO,
    VIRTIO_NET_F_MAC, VIRTIO_NET_F_MRG_RXBUF, VIRTIO_NET_F_MTU, virtio_net_hdr_v1,
};
use crate::devices::virtio::generated::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use crate::devices::virtio::iovec::{IoVecBuffer, IoVecBufferMut, IoVecError};
use crate::devices::virtio::net::metrics::{METRICS as NETMETRICS, NetDeviceMetrics};
use crate::devices::virtio::net::tap::{NetDevBackend, PasstBackend, Tap};
use crate::devices::virtio::net::{
    MAX_BUFFER_SIZE, NET_QUEUE_SIZES, NetError, NetQueue, RX_INDEX, TX_INDEX, generated,
};
use crate::devices::virtio::queue::{InvalidAvailIdx, Queue, QueueConfig};
use crate::devices::virtio::transport::{VirtioInterrupt, VirtioInterruptType};
use crate::devices::{DeviceError, report_net_event_fail};
use crate::dumbo::pdu::arp::ETH_IPV4_FRAME_LEN;
use crate::dumbo::pdu::ethernet::{EthernetFrame, PAYLOAD_OFFSET};
use crate::impl_device_type;
use crate::logger::{IncMetric, METRICS, error, warn};
use crate::mmds::data_store::Mmds;
use crate::mmds::ns::MmdsNetworkStack;
use crate::rate_limiter::{BucketUpdate, RateLimiter, TokenType};
use crate::utils::net::mac::MacAddr;
use crate::vmm_config::enclave::DmbSizeMib;
use crate::vstate::memory::{ByteValued, GuestMemoryMmap};

const FRAME_HEADER_MAX_LEN: usize = PAYLOAD_OFFSET + ETH_IPV4_FRAME_LEN;

const PASST_VIRTIO_FEATURES: u64 =
    (1 << VIRTIO_F_VERSION_1) | (1 << VIRTIO_NET_F_MRG_RXBUF) | (1 << VIRTIO_RING_F_EVENT_IDX);

const TAP_VIRTIO_FEATURES: u64 = (1 << VIRTIO_NET_F_GUEST_CSUM)
    | (1 << VIRTIO_NET_F_CSUM)
    | (1 << VIRTIO_NET_F_GUEST_TSO4)
    | (1 << VIRTIO_NET_F_GUEST_TSO6)
    | (1 << VIRTIO_NET_F_GUEST_UFO)
    | (1 << VIRTIO_NET_F_HOST_TSO4)
    | (1 << VIRTIO_NET_F_HOST_TSO6)
    | (1 << VIRTIO_NET_F_HOST_UFO)
    | (1 << VIRTIO_F_VERSION_1)
    | (1 << VIRTIO_NET_F_MRG_RXBUF)
    | (1 << VIRTIO_RING_F_EVENT_IDX);

pub(crate) const fn vnet_hdr_len() -> usize {
    mem::size_of::<virtio_net_hdr_v1>()
}

// This returns the maximum frame header length. This includes the VNET header plus
// the maximum L2 frame header bytes which includes the ethernet frame header plus
// the header IPv4 ARP header which is 28 bytes long.
const fn frame_hdr_len() -> usize {
    vnet_hdr_len() + FRAME_HEADER_MAX_LEN
}

/// The kind of backend of a network device, and what identifies it on the host.
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum NetDevBackendType {
    /// The path of the passt socket
    Passt(String),
    /// The name of the tap device
    Tap(String),
}

impl NetDevBackendType {
    /// Returns the tap name or the passt socket path.
    pub fn identifier(&self) -> &str {
        match self {
            NetDevBackendType::Passt(identifier) | NetDevBackendType::Tap(identifier) => identifier,
        }
    }

    /// Changes the tap name or the passt socket path, keeping the kind of backend.
    pub fn set_identifier(&mut self, new_identifier: String) {
        match self {
            NetDevBackendType::Passt(identifier) | NetDevBackendType::Tap(identifier) => {
                *identifier = new_identifier
            }
        }
    }
}

// Frames being sent/received through the network device model have a VNET header. This
// function returns a slice which holds the L2 frame bytes without this header.
fn frame_bytes_from_buf(buf: &[u8]) -> Result<&[u8], NetError> {
    if buf.len() < vnet_hdr_len() {
        Err(NetError::VnetHeaderMissing)
    } else {
        Ok(&buf[vnet_hdr_len()..])
    }
}

fn frame_bytes_from_buf_mut(buf: &mut [u8]) -> Result<&mut [u8], NetError> {
    if buf.len() < vnet_hdr_len() {
        Err(NetError::VnetHeaderMissing)
    } else {
        Ok(&mut buf[vnet_hdr_len()..])
    }
}

// This initializes to all 0 the VNET hdr part of a buf.
fn init_vnet_hdr(buf: &mut [u8]) {
    // The buffer should be larger than vnet_hdr_len.
    buf[0..vnet_hdr_len()].fill(0);
}

#[derive(Debug, Default, Clone, Copy)]
#[repr(C)]
pub struct ConfigSpace {
    pub guest_mac: MacAddr,
    // Padding fields to match the virtio_net_config layout:
    // offset 6: status (u16, not advertised)
    _status: u16,
    // offset 8: max_virtqueue_pairs (u16, not advertised)
    _max_virtqueue_pairs: u16,
    // offset 10: mtu (u16, advertised via VIRTIO_NET_F_MTU)
    pub mtu: u16,
}

// SAFETY: `ConfigSpace` contains only PODs in `repr(C)` or `repr(transparent)`, without padding.
unsafe impl ByteValued for ConfigSpace {}

/// A map of all the memory the guest has provided us with for performing RX
#[derive(Debug)]
pub struct RxBuffers {
    // minimum size of a usable buffer for doing RX
    pub min_buffer_size: u32,
    // An [`IoVecBufferMut`] covering all the memory we have available for receiving network
    // frames, and the `DescriptorChain`s it is made of.
    pub iovec: IoVecBufferMut<NET_QUEUE_MAX_SIZE>,
    // Buffers that we have used and they are ready to be given back to the guest.
    pub used_descriptors: u16,
    pub used_bytes: u32,
}

impl RxBuffers {
    /// Create a new [`RxBuffers`] object for storing guest memory for performing RX
    fn new() -> Result<Self, IoVecError> {
        Ok(Self {
            min_buffer_size: 0,
            iovec: IoVecBufferMut::new()?,
            used_descriptors: 0,
            used_bytes: 0,
        })
    }

    /// Reset the RX buffers to their initial state.
    fn clear(&mut self) {
        self.iovec.clear();
        self.used_descriptors = 0;
        self.used_bytes = 0;
        self.min_buffer_size = 0;
    }

    /// Returns the total size of available space in the buffer.
    #[inline(always)]
    fn capacity(&self) -> u32 {
        self.iovec.len()
    }

    /// Hands the first `bytes_written` bytes of the buffer back to the guest as one frame.
    ///
    /// The frame fills the chains front to back; each chain it spans gets a used ring entry with
    /// its share of the bytes, the first one gets the number of chains in its header, and they
    /// all leave the buffer.
    ///
    /// # Panics
    ///
    /// Panics if the buffer holds no chain, or fewer than `bytes_written` bytes.
    fn mark_used(&mut self, mem: &GuestMemoryMmap, mut bytes_written: u32, rx_queue: &mut Queue) {
        self.used_bytes = bytes_written;

        let mut used_heads: u16 = 0;
        for parsed_dc in self.iovec.chains.iter() {
            let used_bytes = bytes_written.min(parsed_dc.length);
            // Safe because we know head_index isn't out of bounds
            rx_queue
                .write_used_element(self.used_descriptors, parsed_dc.head_index, used_bytes)
                .unwrap();
            bytes_written -= used_bytes;
            self.used_descriptors += 1;
            used_heads += 1;

            if bytes_written == 0 {
                break;
            }
        }
        assert_eq!(bytes_written, 0, "fewer bytes in the chains than written");

        // We need to set num_buffers before dropping chains from `self.iovec`. Otherwise
        // when we set headers, we will iterate over new, yet unused chains instead of the ones
        // we need.
        self.header_set_num_buffers(mem, used_heads);
        for _ in 0..used_heads {
            self.iovec.drop_chain_front();
        }
    }

    /// Write the number of descriptors used in VirtIO header
    fn header_set_num_buffers(&mut self, mem: &GuestMemoryMmap, nr_descs: u16) {
        // We can unwrap here, because we have checked before that the `IoVecBufferMut` holds at
        // least one buffer with the proper size, depending on the feature negotiation. In any
        // case, the buffer holds memory of at least `std::mem::size_of::<virtio_net_hdr_v1>()`
        // bytes.
        self.iovec
            .write_all_volatile_at(
                mem,
                &nr_descs.to_le_bytes(),
                std::mem::offset_of!(virtio_net_hdr_v1, num_buffers),
            )
            .unwrap()
    }

    /// This will let the guest know that about all the `DescriptorChain` object that has been
    /// used to receive a frame from the TAP.
    fn finish_frame(&mut self, rx_queue: &mut Queue) {
        rx_queue.advance_next_used(self.used_descriptors);
        self.used_descriptors = 0;
        self.used_bytes = 0;
    }
}

/// VirtIO network device.
///
/// It emulates a network device able to exchange L2 frames between the guest
/// and a host-side tap device.
#[derive(Debug)]
pub struct Net {
    pub(crate) id: String,
    pub(crate) dmb_size_mib: Option<DmbSizeMib>,

    /// The backend for this device: a tap or a passt socket.
    pub backend: NetDevBackend,

    pub(crate) avail_features: u64,
    pub(crate) acked_features: u64,

    pub(crate) queues: Vec<Queue>,
    pub(crate) queue_evts: Vec<EventFd>,

    pub(crate) rx_rate_limiter: RateLimiter,
    pub(crate) tx_rate_limiter: RateLimiter,

    rx_frame_buf: [u8; MAX_BUFFER_SIZE],

    tx_frame_headers: [u8; frame_hdr_len()],

    pub(crate) config_space: ConfigSpace,
    pub(crate) guest_mac: Option<MacAddr>,

    pub(crate) device_state: DeviceState,
    pub(crate) activate_evt: EventFd,

    /// The MMDS stack corresponding to this interface.
    /// Only if MMDS transport has been associated with it.
    pub mmds_ns: Option<MmdsNetworkStack>,
    pub(crate) metrics: Arc<NetDeviceMetrics>,

    tx_buffer: IoVecBuffer,
    pub(crate) rx_buffer: RxBuffers,
}

impl Net {
    /// Create a new virtio network device with the given backend.
    pub fn new_with_backend(
        id: String,
        backend: NetDevBackend,
        guest_mac: Option<MacAddr>,
        rx_rate_limiter: RateLimiter,
        tx_rate_limiter: RateLimiter,
        mtu: Option<u16>,
    ) -> Result<Self, NetError> {
        let mut avail_features = match backend {
            NetDevBackend::Passt(_) => PASST_VIRTIO_FEATURES,
            NetDevBackend::Tap(_) => TAP_VIRTIO_FEATURES,
        };

        let mut config_space = ConfigSpace::default();
        if let Some(mtu) = mtu {
            if !(68..=65535).contains(&mtu) {
                return Err(NetError::InvalidMtu(mtu));
            }
            avail_features |= 1 << VIRTIO_NET_F_MTU;
            config_space.mtu = mtu;
        }
        if let Some(mac) = guest_mac {
            config_space.guest_mac = mac;
            // Enabling feature for MAC address configuration
            // If not set, the driver will generates a random MAC address
            avail_features |= 1 << VIRTIO_NET_F_MAC;
        }

        let mut queue_evts = Vec::new();
        let mut queues = Vec::new();
        for size in NET_QUEUE_SIZES {
            queue_evts.push(EventFd::new(libc::EFD_NONBLOCK).map_err(NetError::EventFd)?);
            queues.push(Queue::new(size));
        }
        let metrics = Arc::clone(
            NETMETRICS
                .write()
                .unwrap()
                .entry(id.clone())
                .or_insert_with(|| Arc::new(NetDeviceMetrics::default())),
        );

        Ok(Net {
            id: id.clone(),
            dmb_size_mib: None,
            backend,
            avail_features,
            acked_features: 0u64,
            queues,
            queue_evts,
            rx_rate_limiter,
            tx_rate_limiter,
            rx_frame_buf: [0u8; MAX_BUFFER_SIZE],
            tx_frame_headers: [0u8; frame_hdr_len()],
            config_space,
            guest_mac,
            device_state: DeviceState::Inactive,
            activate_evt: EventFd::new(libc::EFD_NONBLOCK).map_err(NetError::EventFd)?,
            mmds_ns: None,
            metrics,
            tx_buffer: Default::default(),
            rx_buffer: RxBuffers::new()?,
        })
    }

    /// Create a new virtio network device, opening the backend `backend_type` describes.
    pub fn new(
        id: String,
        guest_mac: Option<MacAddr>,
        rx_rate_limiter: RateLimiter,
        tx_rate_limiter: RateLimiter,
        mtu: Option<u16>,
        backend_type: NetDevBackendType,
    ) -> Result<Self, NetError> {
        let vnet_hdr_size = i32::try_from(vnet_hdr_len()).unwrap();
        let backend: NetDevBackend = match backend_type {
            NetDevBackendType::Passt(path) => {
                NetDevBackend::Passt(PasstBackend::new(path).map_err(NetError::SocketOpen)?)
            }
            NetDevBackendType::Tap(tap_if_name) => {
                let tap = Tap::open_named(&tap_if_name).map_err(NetError::TapOpen)?;
                tap.set_vnet_hdr_size(vnet_hdr_size)
                    .map_err(NetError::TapSetVnetHdrSize)?;
                NetDevBackend::Tap(tap)
            }
        };

        Self::new_with_backend(id, backend, guest_mac, rx_rate_limiter, tx_rate_limiter, mtu)
    }

    /// Provides the MAC of this net device.
    pub fn guest_mac(&self) -> Option<&MacAddr> {
        self.guest_mac.as_ref()
    }

    /// Provides the identifier of this device.
    pub fn identifier(&self) -> String {
        self.backend.identifier()
    }

    /// Returns the configured MTU if `VIRTIO_NET_F_MTU` is advertised, otherwise `None`.
    pub fn mtu(&self) -> Option<u16> {
        if self.avail_features & (1 << VIRTIO_NET_F_MTU) != 0 {
            Some(self.config_space.mtu)
        } else {
            None
        }
    }

    /// Provides the MmdsNetworkStack of this net device.
    pub fn mmds_ns(&self) -> Option<&MmdsNetworkStack> {
        self.mmds_ns.as_ref()
    }

    /// Configures the `MmdsNetworkStack` to allow device to forward MMDS requests.
    /// If the device already supports MMDS, updates the IPv4 address.
    pub fn configure_mmds_network_stack(&mut self, ipv4_addr: Ipv4Addr, mmds: Arc<Mutex<Mmds>>) {
        if let Some(mmds_ns) = self.mmds_ns.as_mut() {
            mmds_ns.set_ipv4_addr(ipv4_addr);
        } else {
            self.mmds_ns = Some(MmdsNetworkStack::new_with_defaults(Some(ipv4_addr), mmds))
        }
    }

    /// Disables the `MmdsNetworkStack` to prevent device to forward MMDS requests.
    pub fn disable_mmds_network_stack(&mut self) {
        self.mmds_ns = None
    }

    /// Provides a reference to the configured RX rate limiter.
    pub fn rx_rate_limiter(&self) -> &RateLimiter {
        &self.rx_rate_limiter
    }

    /// Provides a reference to the configured TX rate limiter.
    pub fn tx_rate_limiter(&self) -> &RateLimiter {
        &self.tx_rate_limiter
    }

    /// Trigger queue notification for the guest if we used enough descriptors
    /// for the notification to be enabled.
    /// https://docs.oasis-open.org/virtio/virtio/v1.1/csprd01/virtio-v1.1-csprd01.html#x1-320005
    /// 2.6.7.1 Driver Requirements: Used Buffer Notification Suppression
    fn try_signal_queue(&mut self, queue_type: NetQueue) -> Result<(), DeviceError> {
        let qidx = match queue_type {
            NetQueue::Rx => RX_INDEX,
            NetQueue::Tx => TX_INDEX,
        };
        self.queues[qidx].advance_used_ring_idx();

        if self.queues[qidx].prepare_kick() {
            self.interrupt_trigger()
                .trigger(VirtioInterruptType::Queue(qidx.try_into().unwrap()))
                .map_err(|err| {
                    self.metrics.event_fails.inc();
                    DeviceError::FailedSignalingIrq(err)
                })?;
        }

        Ok(())
    }

    // Helper function to consume one op with `size` bytes from a rate limiter
    fn rate_limiter_consume_op(rate_limiter: &mut RateLimiter, size: u64) -> bool {
        if !rate_limiter.consume(1, TokenType::Ops) {
            return false;
        }

        if !rate_limiter.consume(size, TokenType::Bytes) {
            rate_limiter.manual_replenish(1, TokenType::Ops);
            return false;
        }

        true
    }

    // Helper function to replenish one operation with `size` bytes from a rate limiter
    fn rate_limiter_replenish_op(rate_limiter: &mut RateLimiter, size: u64) {
        rate_limiter.manual_replenish(1, TokenType::Ops);
        rate_limiter.manual_replenish(size, TokenType::Bytes);
    }

    // Attempts to copy a single frame into the guest if there is enough
    // rate limiting budget.
    // Returns true on successful frame delivery.
    pub fn rate_limited_rx_single_frame(&mut self, frame_size: u32) -> bool {
        let rx_queue = &mut self.queues[RX_INDEX];
        if !Self::rate_limiter_consume_op(&mut self.rx_rate_limiter, frame_size as u64) {
            self.metrics.rx_rate_limiter_throttled.inc();
            return false;
        }

        self.rx_buffer.finish_frame(rx_queue);
        true
    }

    /// Returns the minimum size of buffer we expect the guest to provide us depending on the
    /// features we have negotiated with it
    fn minimum_rx_buffer_size(&self) -> u32 {
        if !self.has_feature(VIRTIO_NET_F_MRG_RXBUF as u64) {
            if self.has_feature(VIRTIO_NET_F_GUEST_TSO4 as u64)
                || self.has_feature(VIRTIO_NET_F_GUEST_TSO6 as u64)
                || self.has_feature(VIRTIO_NET_F_GUEST_UFO as u64)
            {
                MAX_BUFFER_SIZE.try_into().unwrap()
            } else {
                1526
            }
        } else {
            vnet_hdr_len().try_into().unwrap()
        }
    }

    /// Parse available RX `DescriptorChains` from the queue
    pub fn parse_rx_descriptors(&mut self) -> Result<(), InvalidAvailIdx> {
        // This is safe since we checked in the event handler that the device is activated.
        let mem = &self.device_state.active_state().unwrap().mem;
        let queue = &mut self.queues[RX_INDEX];
        while let Some(head) = queue.pop_or_enable_notification()? {
            let index = head.index;
            // SAFETY: we are only using this `DescriptorChain` here.
            let added = unsafe {
                self.rx_buffer.iovec.append_descriptor_chain(
                    mem,
                    head,
                    self.rx_buffer.min_buffer_size,
                )
            };
            if let Err(err) = added {
                self.metrics.rx_fails.inc();

                // If guest uses dirty tricks to make us add more descriptors than
                // we can hold, just stop processing.
                if matches!(err, IoVecError::IovDequeOverflow) {
                    error!("net: Could not add an RX descriptor: {err}");
                    queue.undo_pop();
                    break;
                }

                error!("net: Could not parse an RX descriptor: {err}");

                // Add this broken chain to the used_ring. It will be
                // reported to the quest on the next `rx_buffer.finish_frame` call.
                // SAFETY:
                // index is verified on `DescriptorChain` creation.
                queue
                    .write_used_element(self.rx_buffer.used_descriptors, index, 0)
                    .unwrap();
                self.rx_buffer.used_descriptors += 1;
            }
        }

        Ok(())
    }

    // Tries to detour the frame to MMDS and if MMDS doesn't accept it, sends it on the host TAP.
    //
    // Returns whether MMDS consumed the frame.
    fn write_to_mmds_or_tap(
        mmds_ns: Option<&mut MmdsNetworkStack>,
        rate_limiter: &mut RateLimiter,
        headers: &mut [u8],
        frame_iovec: &IoVecBuffer,
        backend: &mut NetDevBackend,
        guest_mac: Option<MacAddr>,
        net_metrics: &NetDeviceMetrics,
    ) -> Result<bool, NetError> {
        // There is a potential for a TOCTOU race condition here where,
        // when MMDS is enabled, the guest can rewrite packet headers between
        // the time that we check that a packet should be detoured to MMDS,
        // and the time that we forward it to the TAP.
        //
        // The implication of this is that a malicious guest can construct a
        // packet destined for the TAP (i.e., dest_ip != 169.254.169.254), then race
        // to overwrite the destination IP to 169.254.169.254. the packet will
        // then be sent over the TAP towards the host's IMDS store.
        //
        // We do not plan to fix this for a few reasons:
        //
        // 1. Without MMDS enabled, packets with destination IP 169.254.169.254
        //    will be forwarded to the TAP without filtering. Operators should
        //    not rely on MMDS for IMDS access control.
        // 2. Guest originated traffic is treated as untrusted and Firecracker
        //    does not filter IPv4 packets. Operators deploying Firecracker
        //    based services should implement host-level firewall rules to
        //    restrict guest egress traffic.
        // 3. Preventing this TOCTOU by copying packets to a host buffer
        //    before routing decisions would significantly reduce guest-to-host
        //    TCP throughput, which is not justifiable given the mitigations
        //    available at host-level.

        // Read the frame headers from the IoVecBuffer
        let max_header_len = headers.len();
        let header_len = frame_iovec
            .read_volatile_at(&mut &mut *headers, 0, max_header_len)
            .map_err(|err| {
                error!("Received malformed TX buffer: {:?}", err);
                net_metrics.tx_malformed_frames.inc();
                NetError::VnetHeaderMissing
            })?;

        let headers = frame_bytes_from_buf(&headers[..header_len]).inspect_err(|_| {
            error!("VNET headers missing in TX frame");
            net_metrics.tx_malformed_frames.inc();
        })?;

        if let Some(ns) = mmds_ns
            && ns.is_mmds_frame(headers)
        {
            let mut frame = vec![0u8; frame_iovec.len() as usize - vnet_hdr_len()];
            // Ok to unwrap here, because we are passing a buffer that has the exact size
            // of the `IoVecBuffer` minus the VNET headers.
            frame_iovec
                .read_exact_volatile_at(&mut frame, vnet_hdr_len())
                .unwrap();
            let _ = ns.detour_frame(&frame);
            METRICS.mmds.rx_accepted.inc();

            // MMDS frames are not accounted by the rate limiter.
            Self::rate_limiter_replenish_op(rate_limiter, u64::from(frame_iovec.len()));

            // MMDS consumed the frame.
            return Ok(true);
        }

        // This frame goes to the TAP.

        // Check for guest MAC spoofing.
        if let Some(guest_mac) = guest_mac {
            let _ = EthernetFrame::from_bytes(headers).map(|eth_frame| {
                if guest_mac != eth_frame.src_mac() {
                    net_metrics.tx_spoofed_mac_count.inc();
                }
            });
        }

        let _metric = net_metrics.tap_write_agg.record_latency_metrics();
        match backend.write_iovec(frame_iovec) {
            Ok(_) => {
                let len = u64::from(frame_iovec.len());
                net_metrics.tx_bytes_count.add(len);
                net_metrics.tx_packets_count.inc();
                net_metrics.tx_count.inc();
            }
            Err(err) => {
                error!("Failed to write to tap: {:?}", err);
                net_metrics.tap_write_fails.inc();
            }
        };
        Ok(false)
    }

    // We currently prioritize packets from the MMDS over regular network packets.
    fn read_from_mmds_or_tap(&mut self) -> Result<Option<u32>, NetError> {
        // We only want to read from TAP (or mmds) if we have at least 64K of available capacity as
        // this is the max size of 1 packet.
        // SAFETY:
        // * MAX_BUFFER_SIZE is constant and fits into u32
        #[allow(clippy::cast_possible_truncation)]
        if self.rx_buffer.capacity() < MAX_BUFFER_SIZE as u32 {
            self.parse_rx_descriptors()?;

            // If after parsing the RX queue we still don't have enough capacity, stop processing RX
            // frames.
            if self.rx_buffer.capacity() < MAX_BUFFER_SIZE as u32 {
                return Ok(None);
            }
        }

        // This is safe since we checked in the event handler that the device is activated. Taken
        // once here: everything below works on disjoint fields of `self`, so the borrow can be
        // held across the frame's reception.
        let mem = &self.device_state.active_state().unwrap().mem;

        let len = if let Some(ns) = self.mmds_ns.as_mut()
            && let Some(len) =
                ns.write_next_frame(frame_bytes_from_buf_mut(&mut self.rx_frame_buf)?)
        {
            let len = len.get();
            METRICS.mmds.tx_frames.inc();
            METRICS.mmds.tx_bytes.add(len as u64);
            init_vnet_hdr(&mut self.rx_frame_buf);
            self.rx_buffer.iovec.write_all_volatile_at(
                mem,
                &self.rx_frame_buf[..vnet_hdr_len() + len],
                0,
            )?;
            // SAFETY:
            // * len will never be bigger that u32::MAX because mmds is bound
            // by the size of `self.rx_frame_buf` which is MAX_BUFFER_SIZE size.
            (vnet_hdr_len() + len).try_into().unwrap()
        } else {
            // Without VIRTIO_NET_F_MRG_RXBUF a frame must fit in a single chain, so `readv` only
            // gets the first one. With it a frame can span chains but is never longer than
            // `MAX_BUFFER_SIZE`, so `readv` only gets the chains that can hold that much. We
            // ensured above that `self.rx_buffer` has at least one `DescriptorChain` parsed in it.
            let min_capacity = if self.has_feature(VIRTIO_NET_F_MRG_RXBUF as u64) {
                MAX_BUFFER_SIZE
            } else {
                self.rx_buffer.iovec.chains[0].length as usize 
            };
            // Get a slice of iovs from the whole rx queue memory that will be sufficient
            // to receive the incoming frame
            let iov_slice = self.rx_buffer.iovec.clip(min_capacity);
            let len = self.backend
                .read_iovec(mem,iov_slice)
                .map_err(NetError::IO)?;
            // SAFETY:
            // * len will never be bigger that u32::MAX
            len.try_into().unwrap()
        };

        self.rx_buffer
            .mark_used(mem, len, &mut self.queues[RX_INDEX]);
        Ok(Some(len))
    }

    /// Read as many frames as possible.
    fn process_rx(&mut self) -> Result<(), DeviceError> {
        loop {
            match self.read_from_mmds_or_tap() {
                Ok(None) => {
                    self.metrics.no_rx_avail_buffer.inc();
                    break;
                }
                Ok(Some(bytes)) => {
                    self.metrics.rx_count.inc();
                    self.metrics.rx_bytes_count.add(bytes as u64);
                    self.metrics.rx_packets_count.inc();
                    if !self.rate_limited_rx_single_frame(bytes) {
                        break;
                    }
                }
                Err(NetError::IO(err)) => {
                    // The tap device is non-blocking, so any error aside from EAGAIN is
                    // unexpected.
                    match err.raw_os_error() {
                        Some(err) if err == EAGAIN => (),
                        _ => {
                            error!("Failed to read tap: {:?}", err);
                            self.metrics.tap_read_fails.inc();
                            return Err(DeviceError::FailedReadTap);
                        }
                    };
                    break;
                }
                Err(NetError::InvalidAvailIdx(err)) => {
                    return Err(DeviceError::InvalidAvailIdx(err));
                }
                Err(err) => {
                    error!("Spurious error in network RX: {:?}", err);
                }
            }
        }

        self.try_signal_queue(NetQueue::Rx)
    }

    fn resume_rx(&mut self) -> Result<(), DeviceError> {
        // First try to handle any deferred frame
        if self.rx_buffer.used_bytes != 0 {
            // If can't finish sending this frame, re-set it as deferred and return; we can't
            // process any more frames from the TAP.
            if !self.rate_limited_rx_single_frame(self.rx_buffer.used_bytes) {
                return Ok(());
            }
        }

        self.process_rx()
    }

    fn process_tx(&mut self) -> Result<(), DeviceError> {
        // This is safe since we checked in the event handler that the device is activated.
        let mem = &self.device_state.active_state().unwrap().mem;

        // The MMDS network stack works like a state machine, based on synchronous calls, and
        // without being added to any event loop. If any frame is accepted by the MMDS, we also
        // trigger a process_rx() which checks if there are any new frames to be sent, starting
        // with the MMDS network stack.
        let mut process_rx_for_mmds = false;
        let mut used_any = false;
        let tx_queue = &mut self.queues[TX_INDEX];

        while let Some(head) = tx_queue.pop_or_enable_notification()? {
            self.metrics
                .tx_remaining_reqs_count
                .add(tx_queue.len().into());
            let head_index = head.index;
            // Parse IoVecBuffer from descriptor head
            // SAFETY: This descriptor chain is only loaded once
            // virtio requests are handled sequentially so no two IoVecBuffers
            // are live at the same time, meaning this has exclusive ownership over the memory
            if unsafe { self.tx_buffer.load_descriptor_chain(mem, head).is_err() } {
                self.metrics.tx_fails.inc();
                tx_queue.add_used(head_index, 0)?;
                continue;
            };

            // We only handle frames that are up to MAX_BUFFER_SIZE
            if self.tx_buffer.len() as usize > MAX_BUFFER_SIZE {
                error!("net: received too big frame from driver");
                self.metrics.tx_malformed_frames.inc();
                tx_queue.add_used(head_index, 0)?;
                continue;
            }

            if !Self::rate_limiter_consume_op(
                &mut self.tx_rate_limiter,
                u64::from(self.tx_buffer.len()),
            ) {
                tx_queue.undo_pop();
                self.metrics.tx_rate_limiter_throttled.inc();
                break;
            }

            let frame_consumed_by_mmds = Self::write_to_mmds_or_tap(
                self.mmds_ns.as_mut(),
                &mut self.tx_rate_limiter,
                &mut self.tx_frame_headers,
                &self.tx_buffer,
                &mut self.backend,
                self.guest_mac,
                &self.metrics,
            )
            .unwrap_or(false);
            if frame_consumed_by_mmds && self.rx_buffer.used_bytes == 0 {
                // MMDS consumed this frame/request, let's also try to process the response.
                process_rx_for_mmds = true;
            }

            tx_queue.add_used(head_index, 0)?;
            used_any = true;
        }

        if !used_any {
            self.metrics.no_tx_avail_buffer.inc();
        }

        // Cleanup tx_buffer to ensure no two buffers point at the same memory
        self.tx_buffer.clear();
        self.try_signal_queue(NetQueue::Tx)?;

        // An incoming frame for the MMDS may trigger the transmission of a new message.
        if process_rx_for_mmds {
            self.process_rx()
        } else {
            Ok(())
        }
    }

    /// Builds the offload features we will setup on the TAP device based on the features that the
    /// guest supports.
    pub fn build_tap_offload_features(guest_supported_features: u64) -> u32 {
        let add_if_supported =
            |tap_features: &mut u32, supported_features: u64, tap_flag: u32, virtio_flag: u32| {
                if supported_features & (1 << virtio_flag) != 0 {
                    *tap_features |= tap_flag;
                }
            };

        let mut tap_features: u32 = 0;

        add_if_supported(
            &mut tap_features,
            guest_supported_features,
            generated::TUN_F_CSUM,
            VIRTIO_NET_F_GUEST_CSUM,
        );
        add_if_supported(
            &mut tap_features,
            guest_supported_features,
            generated::TUN_F_UFO,
            VIRTIO_NET_F_GUEST_UFO,
        );
        add_if_supported(
            &mut tap_features,
            guest_supported_features,
            generated::TUN_F_TSO4,
            VIRTIO_NET_F_GUEST_TSO4,
        );
        add_if_supported(
            &mut tap_features,
            guest_supported_features,
            generated::TUN_F_TSO6,
            VIRTIO_NET_F_GUEST_TSO6,
        );

        tap_features
    }

    /// Updates the parameters for the rate limiters
    pub fn patch_rate_limiters(
        &mut self,
        rx_bytes: BucketUpdate,
        rx_ops: BucketUpdate,
        tx_bytes: BucketUpdate,
        tx_ops: BucketUpdate,
    ) {
        self.rx_rate_limiter.update_buckets(rx_bytes, rx_ops);
        self.tx_rate_limiter.update_buckets(tx_bytes, tx_ops);
    }


    /// Process a single RX queue event.
    ///
    /// This is called by the event manager responding to the guest adding a new
    /// buffer in the RX queue.
    pub fn process_rx_queue_event(&mut self) {
        self.metrics.rx_queue_event_count.inc();

        if let Err(err) = self.queue_evts[RX_INDEX].read() {
            // rate limiters present but with _very high_ allowed rate
            error!("Failed to get rx queue event: {:?}", err);
            self.metrics.event_fails.inc();
            return;
        } else {
            self.parse_rx_descriptors().unwrap();
        }

        if self.rx_rate_limiter.is_blocked() {
            self.metrics.rx_rate_limiter_throttled.inc();
        } else {
            // If the limiter is not blocked, resume the receiving of bytes.
            self.resume_rx()
                .unwrap_or_else(|err| report_net_event_fail(&self.metrics, err));
        }
    }

    pub fn process_tap_rx_event(&mut self) {
        // This is safe since we checked in the event handler that the device is activated.
        self.metrics.rx_tap_event_count.inc();

        // While limiter is blocked, don't process any more incoming.
        if self.rx_rate_limiter.is_blocked() {
            self.metrics.rx_rate_limiter_throttled.inc();
            return;
        }

        self.resume_rx()
            .unwrap_or_else(|err| report_net_event_fail(&self.metrics, err));
    }

    /// Process a single TX queue event.
    ///
    /// This is called by the event manager responding to the guest adding a new
    /// buffer in the TX queue.
    pub fn process_tx_queue_event(&mut self) {
        self.metrics.tx_queue_event_count.inc();
        if let Err(err) = self.queue_evts[TX_INDEX].read() {
            error!("Failed to get tx queue event: {:?}", err);
            self.metrics.event_fails.inc();
        } else if !self.tx_rate_limiter.is_blocked()
        // If the limiter is not blocked, continue transmitting bytes.
        {
            self.process_tx()
                .unwrap_or_else(|err| report_net_event_fail(&self.metrics, err));
        } else {
            self.metrics.tx_rate_limiter_throttled.inc();
        }
    }

    pub fn process_rx_rate_limiter_event(&mut self) {
        self.metrics.rx_event_rate_limiter_count.inc();
        // Upon rate limiter event, call the rate limiter handler
        // and restart processing the queue.

        match self.rx_rate_limiter.event_handler() {
            Ok(_) => {
                // There might be enough budget now to receive the frame.
                self.resume_rx()
                    .unwrap_or_else(|err| report_net_event_fail(&self.metrics, err));
            }
            Err(err) => {
                error!("Failed to get rx rate-limiter event: {:?}", err);
                self.metrics.event_fails.inc();
            }
        }
    }

    pub fn process_tx_rate_limiter_event(&mut self) {
        self.metrics.tx_rate_limiter_event_count.inc();
        // Upon rate limiter event, call the rate limiter handler
        // and restart processing the queue.
        match self.tx_rate_limiter.event_handler() {
            Ok(_) => {
                // There might be enough budget now to send the frame.
                self.process_tx()
                    .unwrap_or_else(|err| report_net_event_fail(&self.metrics, err));
            }
            Err(err) => {
                error!("Failed to get tx rate-limiter event: {:?}", err);
                self.metrics.event_fails.inc();
            }
        }
    }

    /// Process device virtio queue(s).
    pub fn process_virtio_queues(&mut self) -> Result<(), InvalidAvailIdx> {
        if let Err(DeviceError::InvalidAvailIdx(err)) = self.resume_rx() {
            return Err(err);
        }
        if let Err(DeviceError::InvalidAvailIdx(err)) = self.process_tx() {
            return Err(err);
        }

        Ok(())
    }
}

impl VirtioDevice for Net {
    impl_device_type!(VirtioDeviceType::Net);

    fn id(&self) -> &str {
        &self.id
    }

    fn dmb_size_mib(&self) -> Option<DmbSizeMib> {
        self.dmb_size_mib
    }

    fn set_default_dmb_size(&mut self) {
        self.dmb_size_mib.get_or_insert_default();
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
            .expect("Device is not implemented")
            .interrupt
            .deref()
    }

    fn config_as_bytes(&self) -> &[u8] {
        self.config_space.as_slice()
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        self.metrics.cfg_fails.inc();
        warn!(
            "virtio-net: guest driver attempted to write device config (offset={:#x}, len={:#x})",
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

        for q in self.queues.iter_mut() {
            q.initialize(&mem)
                .map_err(ActivateError::QueueMemoryError)?;
        }

        let event_idx = self.has_feature(u64::from(VIRTIO_RING_F_EVENT_IDX));
        if event_idx {
            for queue in &mut self.queues {
                queue.enable_notif_suppression();
            }
        }

        let supported_flags: u32 = Net::build_tap_offload_features(self.acked_features);
        if let NetDevBackend::Tap(tap) = &self.backend {
            tap.set_offload(supported_flags)
                .map_err(super::super::ActivateError::TapSetOffload)?;
        }

        self.rx_buffer.min_buffer_size = self.minimum_rx_buffer_size();

        if self.activate_evt.write(1).is_err() {
            self.metrics.activate_fails.inc();
            return Err(ActivateError::EventFd);
        }
        self.device_state = DeviceState::Activated(ActiveState { mem, interrupt });
        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn deactivate(&mut self) {
        self.device_state = DeviceState::Inactive;
    }

    fn _reset(&mut self) -> bool {
        self.rx_buffer.clear();
        self.tx_buffer.clear();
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

    /// Prepare saving state
    fn prepare_save(&mut self) {
        // We shouldn't be messing with the queue if the device is not activated.
        // Anyways, if it isn't there's nothing to prepare; we haven't parsed any
        // descriptors yet from it and we can't have a deferred frame.
        if !self.is_activated() {
            return;
        }

        // Give potential deferred RX frame to guest
        self.rx_buffer.finish_frame(&mut self.queues[RX_INDEX]);
        // Reset the parsed available descriptors, so we will re-parse them
        self.queues[RX_INDEX].next_avail -=
            Wrapping(u16::try_from(self.rx_buffer.iovec.chains.len()).unwrap());
        self.rx_buffer.iovec.clear();
        self.rx_buffer.used_bytes = 0;
        self.rx_buffer.used_descriptors = 0;
    }
}

#[cfg(test)]
#[macro_use]
#[allow(clippy::cast_possible_truncation)]
pub mod tests {
    use std::mem;
    use std::net::Ipv4Addr;
    use std::os::fd::AsRawFd;
    use std::str::FromStr;
    use std::time::Duration;

    use vm_memory::{GuestAddress, GuestMemoryBackend};

    use super::*;
    use crate::devices::virtio::generated::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
    use crate::devices::virtio::iovec::IoVecBuffer;
    use crate::devices::virtio::net::NET_QUEUE_SIZES;
    use crate::devices::virtio::net::device::{
        frame_bytes_from_buf, frame_bytes_from_buf_mut, frame_hdr_len, init_vnet_hdr, vnet_hdr_len,
    };
    use crate::devices::virtio::net::test_utils::test::TestHelper;
    use crate::devices::virtio::net::test_utils::{
        MAX_TAP_TX_FRAME_LEN, NetEvent, NetQueue, TapTrafficSimulator, default_net, enable,
        inject_tap_tx_frame, set_mac,
    };
    use crate::devices::virtio::queue::VIRTQ_DESC_F_WRITE;
    use crate::devices::virtio::test_utils::{VirtQueue, default_interrupt};
    use crate::dumbo::EthernetFrame;
    use crate::dumbo::pdu::arp::{ETH_IPV4_FRAME_LEN, EthIPv4ArpFrame};
    use crate::dumbo::pdu::ethernet::ETHERTYPE_ARP;
    use crate::logger::IncMetric;
    use crate::rate_limiter::{BucketUpdate, RateLimiter, TokenBucket, TokenType};
    use crate::test_utils::{single_region_mem, single_region_mem_dirty_tracking};
    use crate::utils::net::mac::{MAC_ADDR_LEN, MacAddr};
    use crate::vstate::memory::Address;
    use utils::time::MockClock;

    impl Net {
        pub fn finish_frame(&mut self) {
            self.rx_buffer.finish_frame(&mut self.queues[RX_INDEX]);
            self.queues[RX_INDEX].advance_used_ring_idx();
        }
    }

    /// Write the number of descriptors used in VirtIO header
    fn header_set_num_buffers(frame: &mut [u8], nr_descs: u16) {
        let bytes = nr_descs.to_le_bytes();
        let offset = std::mem::offset_of!(virtio_net_hdr_v1, num_buffers);
        frame[offset] = bytes[0];
        frame[offset + 1] = bytes[1];
    }

    #[test]
    fn test_queue_accessors() {
        let mut net = crate::devices::virtio::net::test_utils::default_net();
        crate::devices::virtio::test_utils::check_queue_accessors(&mut net);
    }

    #[test]
    fn test_vnet_helpers() {
        let mut frame_buf = vec![42u8; vnet_hdr_len() - 1];
        assert_eq!(
            format!("{:?}", frame_bytes_from_buf_mut(&mut frame_buf)),
            "Err(VnetHeaderMissing)"
        );

        let mut frame_buf: [u8; MAX_BUFFER_SIZE] = [42u8; MAX_BUFFER_SIZE];

        let vnet_hdr_len_ = mem::size_of::<virtio_net_hdr_v1>();
        assert_eq!(vnet_hdr_len_, vnet_hdr_len());

        init_vnet_hdr(&mut frame_buf);
        let zero_vnet_hdr = vec![0u8; vnet_hdr_len_];
        assert_eq!(zero_vnet_hdr, &frame_buf[..vnet_hdr_len_]);

        let payload = vec![42u8; MAX_BUFFER_SIZE - vnet_hdr_len_];
        assert_eq!(payload, frame_bytes_from_buf(&frame_buf).unwrap());

        {
            let payload = frame_bytes_from_buf_mut(&mut frame_buf).unwrap();
            payload[0] = 15;
        }
        assert_eq!(frame_buf[vnet_hdr_len_], 15);
    }

    #[test]
    fn test_virtio_device_type() {
        let mut net = default_net();
        set_mac(&mut net, MacAddr::from_str("11:22:33:44:55:66").unwrap());
        assert_eq!(net.device_type(), VirtioDeviceType::Net);
    }

    #[test]
    // Test that `Net::build_tap_offload_features` creates the TAP offload features that we expect
    // it to do, based on the available guest features
    fn test_build_tap_offload_features_all() {
        let supported_features = (1 << VIRTIO_NET_F_GUEST_CSUM)
            | (1 << VIRTIO_NET_F_GUEST_UFO)
            | (1 << VIRTIO_NET_F_GUEST_TSO4)
            | (1 << VIRTIO_NET_F_GUEST_TSO6);
        let expected_tap_features = generated::TUN_F_CSUM
            | generated::TUN_F_UFO
            | generated::TUN_F_TSO4
            | generated::TUN_F_TSO6;
        let supported_flags = Net::build_tap_offload_features(supported_features);

        assert_eq!(supported_flags, expected_tap_features);
    }

    #[test]
    // Same as before, however, using each supported feature one by one.
    fn test_build_tap_offload_features_one_by_one() {
        let features = [
            (1 << VIRTIO_NET_F_GUEST_CSUM, generated::TUN_F_CSUM),
            (1 << VIRTIO_NET_F_GUEST_UFO, generated::TUN_F_UFO),
            (1 << VIRTIO_NET_F_GUEST_TSO4, generated::TUN_F_TSO4),
        ];
        for (virtio_flag, tap_flag) in features {
            let supported_flags = Net::build_tap_offload_features(virtio_flag);
            assert_eq!(supported_flags, tap_flag);
        }
    }

    #[test]
    fn test_mtu_advertised() {
        // "net-device%d" asks the kernel to assign a unique tap index.
        let net = Net::new(
            "mtu-test".to_string(),
            None,
            RateLimiter::default(),
            RateLimiter::default(),
            Some(9000),
            NetDevBackendType::Tap("net-device%d".to_string()),
        )
        .unwrap();
        let NetDevBackend::Tap(tap) = &net.backend else {
            panic!("Expected the net device to be a TAP")
        };
        enable(tap);

        // VIRTIO_NET_F_MTU must be advertised.
        assert!(net.avail_features & (1 << VIRTIO_NET_F_MTU) != 0);
        // mtu() must return the configured value.
        assert_eq!(net.mtu(), Some(9000));
        // config space must carry the value at the correct offset.
        let mut buf = [0u8; 2];
        net.read_config(10, &mut buf);
        assert_eq!(u16::from_le_bytes(buf), 9000);
    }

    #[test]
    fn test_mtu_not_advertised() {
        let net = default_net();
        assert!(net.avail_features & (1 << VIRTIO_NET_F_MTU) == 0);
        assert_eq!(net.mtu(), None);
    }

    #[test]
    fn test_mtu_out_of_range() {
        let make = |mtu| {
            Net::new(
                "mtu-range-test".to_string(),
                None,
                RateLimiter::default(),
                RateLimiter::default(),
                Some(mtu),
                NetDevBackendType::Tap("net-device%d".to_string()),
            )
        };
        assert!(matches!(make(0), Err(NetError::InvalidMtu(0))));
        assert!(matches!(make(67), Err(NetError::InvalidMtu(67))));
        // Boundary values must succeed (no tap needed to check the error path).
        // 68 and 65535 are valid; we cannot call .unwrap() here because the
        // tap creation requires CAP_NET_ADMIN, but the error must NOT be InvalidMtu.
        assert!(!matches!(make(68), Err(NetError::InvalidMtu(_))));
        assert!(!matches!(make(65535), Err(NetError::InvalidMtu(_))));
    }

    #[test]
    fn test_config_as_bytes() {
        let mut net = default_net();
        set_mac(&mut net, MacAddr::from_str("11:22:33:44:55:66").unwrap());

        // Validate config_as_bytes returns the MAC address.
        let mac = MacAddr::from_str("11:22:33:44:55:66").unwrap();
        let config = net.config_as_bytes();
        assert_eq!(&config[..MAC_ADDR_LEN as usize], mac.get_bytes());
    }

    #[test]
    fn test_virtio_device_config_space_is_read_only() {
        let mut net = default_net();
        let initial_mac = MacAddr::from_str("11:22:33:44:55:66").unwrap();
        set_mac(&mut net, initial_mac);

        let initial_bytes: [u8; MAC_ADDR_LEN as usize] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        // Sanity check: the configured MAC is what the guest reads back.
        let mut config_read = [0u8; MAC_ADDR_LEN as usize];
        net.read_config(0, &mut config_read);
        assert_eq!(config_read, initial_bytes);
        assert_eq!(net.guest_mac.unwrap(), initial_mac);

        // A 6-byte write to offset 0 must be rejected and leave both the
        // config space bytes and the device's stored guest_mac unchanged.
        let attempted_bytes: [u8; MAC_ADDR_LEN as usize] = [0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        let cfg_fails_before = net.metrics.cfg_fails.count();
        net.write_config(0, &attempted_bytes);
        net.read_config(0, &mut config_read);
        assert_eq!(config_read, initial_bytes);
        assert_eq!(net.guest_mac.unwrap(), initial_mac);
        assert_eq!(net.metrics.cfg_fails.count(), cfg_fails_before + 1);

        // Single-byte writes covering the MAC region must also be rejected
        // without changing state.
        let cfg_fails_before = net.metrics.cfg_fails.count();
        for i in 0..attempted_bytes.len() {
            net.write_config(i as u64, &attempted_bytes[i..=i]);
        }
        net.read_config(0, &mut config_read);
        assert_eq!(config_read, initial_bytes);
        assert_eq!(net.guest_mac.unwrap(), initial_mac);
        assert_eq!(
            net.metrics.cfg_fails.count(),
            cfg_fails_before + attempted_bytes.len() as u64
        );

        // Out-of-range and overflowing offsets must be rejected without
        // changing state.
        let cfg_fails_before = net.metrics.cfg_fails.count();
        net.write_config(5, &attempted_bytes);
        net.write_config(u64::MAX, &attempted_bytes);
        net.read_config(0, &mut config_read);
        assert_eq!(config_read, initial_bytes);
        assert_eq!(net.guest_mac.unwrap(), initial_mac);
        assert_eq!(net.metrics.cfg_fails.count(), cfg_fails_before + 2);
    }

    #[test]
    fn test_rx_missing_queue_signal() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();

        th.add_desc_chain(NetQueue::Rx, 0, &[(0, 4096, VIRTQ_DESC_F_WRITE)]);
        th.net().queue_evts[RX_INDEX].read().unwrap();
        th.simulate_event(NetEvent::RxQueue);
        assert_eq!(th.net().metrics.event_fails.count(), 1);

        // Check that the used queue didn't advance.
        assert_eq!(th.rxq.used.idx.get(), 0);
    }

    fn rx_read_only_descriptor(mut th: TestHelper) {
        th.activate_net();

        th.add_desc_chain(
            NetQueue::Rx,
            0,
            &[
                (0, 100, VIRTQ_DESC_F_WRITE),
                (1, 100, 0),
                (2, 1000, VIRTQ_DESC_F_WRITE),
            ],
        );
        let mut frame = inject_tap_tx_frame(&th.net(), 1000);
        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.rx_fails.count(), 1);
        th.rxq.check_used_elem(0, 0, 0);
        header_set_num_buffers(frame.as_mut_slice(), 1);
        th.check_rx_queue_resume(&frame);
    }

    #[test]
    fn test_rx_read_only_descriptor() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let th = TestHelper::get_default(&mem);
        rx_read_only_descriptor(th);
    }

    #[test]
    fn test_rx_read_only_descriptor_mrg() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        // VIRTIO_NET_F_MRG_RXBUF is not enabled by default
        th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
        rx_read_only_descriptor(th);
    }

    fn rx_short_descriptor(mut th: TestHelper) {
        th.activate_net();

        th.add_desc_chain(NetQueue::Rx, 0, &[(0, 10, VIRTQ_DESC_F_WRITE)]);
        let mut frame = th.check_rx_discarded_buffer(1000);
        th.rxq.check_used_elem(0, 0, 0);
        // The rejected chain left no trace in the RX buffer.
        assert!(th.net().rx_buffer.iovec.is_empty());
        assert_eq!(th.net().rx_buffer.iovec.chains.len(), 0);

        header_set_num_buffers(frame.as_mut_slice(), 1);
        th.check_rx_queue_resume(&frame);
    }

    #[test]
    fn test_rx_short_descriptor() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let th = TestHelper::get_default(&mem);
        rx_short_descriptor(th);
    }

    #[test]
    fn test_rx_short_descriptor_mrg() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        // VIRTIO_NET_F_MRG_RXBUF is not enabled by default
        th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
        rx_short_descriptor(th);
    }

    fn rx_invalid_descriptor(mut th: TestHelper) {
        th.activate_net();

        // The descriptor chain is created so that the last descriptor doesn't fit in the
        // guest memory.
        let offset = th.mem.last_addr().raw_value() - th.data_addr() - 300;
        th.add_desc_chain(
            NetQueue::Rx,
            offset,
            &[
                (0, 100, VIRTQ_DESC_F_WRITE),
                (1, 50, VIRTQ_DESC_F_WRITE),
                (2, 4096, VIRTQ_DESC_F_WRITE),
            ],
        );
        let mut frame = th.check_rx_discarded_buffer(1000);
        th.rxq.check_used_elem(0, 0, 0);

        header_set_num_buffers(frame.as_mut_slice(), 1);
        th.check_rx_queue_resume(&frame);
    }

    #[test]
    fn test_rx_invalid_descriptor() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let th = TestHelper::get_default(&mem);
        rx_invalid_descriptor(th);
    }

    #[test]
    fn test_rx_invalid_descriptor_mrg() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        // VIRTIO_NET_F_MRG_RXBUF is not enabled by default
        th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
        rx_invalid_descriptor(th);
    }

    fn rx_retry(mut th: TestHelper) {
        th.activate_net();

        // Add invalid descriptor chain - read only descriptor.
        th.add_desc_chain(
            NetQueue::Rx,
            0,
            &[
                (0, 100, VIRTQ_DESC_F_WRITE),
                (1, 100, 0),
                (2, 1000, VIRTQ_DESC_F_WRITE),
            ],
        );
        // Add invalid descriptor chain - too short.
        th.add_desc_chain(NetQueue::Rx, 1200, &[(3, 10, VIRTQ_DESC_F_WRITE)]);
        // Add invalid descriptor chain - invalid memory offset.
        th.add_desc_chain(
            NetQueue::Rx,
            th.mem.last_addr().raw_value(),
            &[(4, 1000, VIRTQ_DESC_F_WRITE)],
        );

        // Add valid descriptor chain. TestHelper does not negotiate any feature offloading so the
        // buffers need to be at least 1526 bytes long.
        th.add_desc_chain(
            NetQueue::Rx,
            1300,
            &[(5, MAX_BUFFER_SIZE as u32, VIRTQ_DESC_F_WRITE)],
        );

        // Inject frame to tap and run epoll.
        let mut frame = inject_tap_tx_frame(&th.net(), 1000);
        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.rx_packets_count.count(), 1);

        // Check that the used queue has advanced.
        assert_eq!(th.rxq.used.idx.get(), 4);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
        );

        // Check that the invalid descriptor chains have been discarded
        th.rxq.check_used_elem(0, 0, 0);
        th.rxq.check_used_elem(1, 3, 0);
        th.rxq.check_used_elem(2, 4, 0);
        // Check that the frame wasn't deferred.
        assert!(th.net().rx_buffer.used_descriptors == 0);
        // Check that the frame has been written successfully to the valid Rx descriptor chain.
        th.rxq
            .check_used_elem(3, 5, frame.len().try_into().unwrap());
        header_set_num_buffers(frame.as_mut_slice(), 1);
        th.rxq.dtable[5].check_data(&frame);
    }

    #[test]
    fn test_rx_retry() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let th = TestHelper::get_default(&mem);
        rx_retry(th);
    }

    #[test]
    fn test_rx_retry_mrg() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        // VIRTIO_NET_F_MRG_RXBUF is not enabled by default
        th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
        rx_retry(th);
    }

    fn rx_complex_desc_chain(mut th: TestHelper) {
        th.activate_net();

        // Create a valid Rx avail descriptor chain with multiple descriptors.
        th.add_desc_chain(
            NetQueue::Rx,
            0,
            // Add gaps between the descriptor ids in order to ensure that we follow
            // the `next` field.
            &[
                (3, 100, VIRTQ_DESC_F_WRITE),
                (5, 50, VIRTQ_DESC_F_WRITE),
                (11, MAX_BUFFER_SIZE as u32 - 100 - 50, VIRTQ_DESC_F_WRITE),
            ],
        );
        // Inject frame to tap and run epoll.
        let mut frame = inject_tap_tx_frame(&th.net(), 1000);
        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.rx_packets_count.count(), 1);

        // Check that the frame wasn't deferred.
        assert!(th.net().rx_buffer.used_descriptors == 0);
        // Check that the used queue has advanced.
        assert_eq!(th.rxq.used.idx.get(), 1);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
        );
        // Check that the frame has been written successfully to the Rx descriptor chain.
        header_set_num_buffers(frame.as_mut_slice(), 1);
        th.rxq
            .check_used_elem(0, 3, frame.len().try_into().unwrap());
        th.rxq.dtable[3].check_data(&frame[..100]);
        th.rxq.dtable[5].check_data(&frame[100..150]);
        th.rxq.dtable[11].check_data(&frame[150..]);
    }

    #[test]
    fn test_rx_complex_desc_chain() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let th = TestHelper::get_default(&mem);
        rx_complex_desc_chain(th);
    }

    #[test]
    fn test_rx_complex_desc_chain_mrg() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        // VIRTIO_NET_F_MRG_RXBUF is not enabled by default
        th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
        rx_complex_desc_chain(th);
    }

    fn rx_multiple_frames(mut th: TestHelper) {
        th.activate_net();

        // Create 2 valid Rx avail descriptor chains. Each one has enough space to fit the
        // following 2 frames. But only 1 frame has to be written to each chain.
        th.add_desc_chain(
            NetQueue::Rx,
            0,
            &[
                (0, 500, VIRTQ_DESC_F_WRITE),
                (1, 500, VIRTQ_DESC_F_WRITE),
                (2, MAX_BUFFER_SIZE as u32 - 1000, VIRTQ_DESC_F_WRITE),
            ],
        );
        // Second chain needs at least MAX_BUFFER_SIZE offset
        th.add_desc_chain(
            NetQueue::Rx,
            MAX_BUFFER_SIZE as u64 + 1000,
            &[
                (3, 500, VIRTQ_DESC_F_WRITE),
                (4, 500, VIRTQ_DESC_F_WRITE),
                (5, MAX_BUFFER_SIZE as u32 - 1000, VIRTQ_DESC_F_WRITE),
            ],
        );
        // Inject 2 frames to tap and run epoll.
        let mut frame_1 = inject_tap_tx_frame(&th.net(), 200);
        let mut frame_2 = inject_tap_tx_frame(&th.net(), 300);
        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.rx_packets_count.count(), 2);

        // Check that the frames weren't deferred.
        assert!(th.net().rx_buffer.used_bytes == 0);
        // Check that the used queue has advanced.
        assert_eq!(th.rxq.used.idx.get(), 2);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
        );
        // Check that the 1st frame was written successfully to the 1st Rx descriptor chain.
        header_set_num_buffers(frame_1.as_mut_slice(), 1);
        th.rxq
            .check_used_elem(0, 0, frame_1.len().try_into().unwrap());
        th.rxq.dtable[0].check_data(&frame_1);
        th.rxq.dtable[1].check_data(&[0; 500]);
        th.rxq.dtable[2].check_data(&[0; MAX_BUFFER_SIZE - 1000]);
        // Check that the 2nd frame was written successfully to the 2nd Rx descriptor chain.
        header_set_num_buffers(frame_2.as_mut_slice(), 1);
        th.rxq
            .check_used_elem(1, 3, frame_2.len().try_into().unwrap());
        th.rxq.dtable[3].check_data(&frame_2);
        th.rxq.dtable[4].check_data(&[0; 500]);
        th.rxq.dtable[5].check_data(&[0; MAX_BUFFER_SIZE - 1000]);
    }

    #[test]
    fn test_rx_multiple_frames() {
        let mem = single_region_mem(3 * MAX_BUFFER_SIZE);
        let th = TestHelper::get_default(&mem);
        rx_multiple_frames(th);
    }

    #[test]
    fn test_rx_multiple_frames_mrg() {
        let mem = single_region_mem(3 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        // VIRTIO_NET_F_MRG_RXBUF is not enabled by default
        th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
        rx_multiple_frames(th);
    }

    /// A single region at guest address 0 with dirty page tracking enabled.
    /// Receive a frame of `frame_len` bytes into Rx chains of `chain_lens` bytes (one
    /// descriptor each) and check that exactly the pages the frame was written to are marked
    /// dirty. The frame fills the chains in order, so with VIRTIO_NET_F_MRG_RXBUF a frame longer
    /// than the first chain spans several of them.
    fn rx_dirty_tracking(
        mut th: TestHelper,
        mem: &GuestMemoryMmap,
        chain_lens: &[u32],
        frame_len: usize,
    ) {
        use crate::arch::host_page_size;
        use crate::vstate::memory::{Bitmap, GuestMemoryExtension};

        let page_size = host_page_size() as u64;
        let page_of = |addr: u64| addr & !(page_size - 1);
        th.activate_net();

        // One chain per entry, `2 * MAX_BUFFER_SIZE` apart so that no page is shared between
        // chains, starting one page past the queues so that used-ring writes cannot dirty a
        // page shared with buffer data.
        for (i, &len) in chain_lens.iter().enumerate() {
            th.add_desc_chain(
                NetQueue::Rx,
                page_size + 2 * MAX_BUFFER_SIZE as u64 * i as u64,
                &[(i as u16, len, VIRTQ_DESC_F_WRITE)],
            );
        }
        mem.reset_dirty();

        let frame = inject_tap_tx_frame(&th.net(), frame_len);
        // Capture the value before as callers might have done something that increases this
        // metric's value before the call.
        let count = th.net().metrics.rx_packets_count.count();
        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.rx_packets_count.count(), count + 1);

        // How much of the frame landed in each chain: the chains are filled front to back.
        let mut remaining = frame.len() as u32;
        let written: Vec<u32> = chain_lens
            .iter()
            .map(|&len| {
                let w = remaining.min(len);
                remaining -= w;
                w
            })
            .collect();
        assert_eq!(remaining, 0, "frame does not fit in the chains");
        let used_chains = written.iter().take_while(|&&w| w > 0).count();

        // The used chains were returned to the guest, each with its share of the frame; the
        // others are still parsed.
        assert_eq!(
            th.net().rx_buffer.iovec.chains.len(),
            chain_lens.len() - used_chains
        );
        assert_eq!(th.rxq.used.idx.get(), used_chains as u16);
        for (i, &written) in written.iter().enumerate().take(used_chains) {
            th.rxq.check_used_elem(i as u16, i as u16, written);
        }

        let dirty = |addr: u64| {
            mem.find_region(GuestAddress(0))
                .unwrap()
                .bitmap()
                .dirty_at(addr as usize)
        };
        for (i, (&len, &written)) in chain_lens.iter().zip(&written).enumerate() {
            let start = th.rxq.dtable[i].addr.get();
            let end = start + u64::from(len);
            let written_end = start + u64::from(written); // exclusive

            // Every page touched by the frame is dirty...
            let mut addr = start;
            while addr < written_end {
                assert!(dirty(addr), "chain {i}: page at {addr:#x} should be dirty");
                addr = page_of(addr) + page_size;
            }
            // ...and the rest of the chain, from the first page past the written bytes, is not.
            // A chain nothing was written into is clean from its first page.
            let mut addr = if written == 0 {
                start
            } else {
                assert!(dirty(written_end - 1));
                page_of(written_end - 1) + page_size
            };
            while addr < end {
                assert!(!dirty(addr), "chain {i}: page at {addr:#x} should be clean");
                addr = page_of(addr) + page_size;
            }
        }

        // The helper drops the queue at the end of the test, and a queue must not be dropped
        // with uncommitted used ring writes.
        th.net().commit_dirty();
    }

    /// Frame sizes exercising the dirty tracking: within a page, spanning a page boundary,
    /// several pages, and the largest frame that can be pushed through the tap.
    fn dirty_tracking_frame_sizes() -> Vec<usize> {
        let page_size = crate::arch::host_page_size();
        vec![
            1000,
            page_size + 1,
            3 * page_size + page_size / 2,
            MAX_TAP_TX_FRAME_LEN,
        ]
    }

    #[test]
    fn test_rx_dirty_tracking() {
        // Without VIRTIO_NET_F_MRG_RXBUF every chain must hold a whole frame, so the frame
        // always lands in the first one and the second stays parsed and clean.
        let chain_lens = [MAX_BUFFER_SIZE as u32; 2];
        for frame_len in dirty_tracking_frame_sizes() {
            let mem = single_region_mem_dirty_tracking(5 * MAX_BUFFER_SIZE);
            let th = TestHelper::get_default(&mem);
            rx_dirty_tracking(th, &mem, &chain_lens, frame_len);
        }
    }

    #[test]
    fn test_rx_dirty_tracking_mrg() {
        // With VIRTIO_NET_F_MRG_RXBUF chains can be small: the first holds two pages, so frames
        // longer than that spill into the second, and the third always stays parsed and clean.
        let page_size = crate::arch::host_page_size() as u32;
        let chain_lens = [
            2 * page_size,
            MAX_BUFFER_SIZE as u32,
            MAX_BUFFER_SIZE as u32,
        ];
        for frame_len in dirty_tracking_frame_sizes() {
            let mem = single_region_mem_dirty_tracking(7 * MAX_BUFFER_SIZE);
            let mut th = TestHelper::get_default(&mem);
            // VIRTIO_NET_F_MRG_RXBUF is not enabled by default
            th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
            rx_dirty_tracking(th, &mem, &chain_lens, frame_len);
        }
    }

    #[test]
    fn test_rx_mrg_largest_frame_small_chains() {
        // With VIRTIO_NET_F_MRG_RXBUF, `readv` only gets the chains that the largest frame
        // needs, out of a full queue of small ones. The largest frame must still land whole.
        let page_size = crate::arch::host_page_size() as u32;
        let chain_lens = [2 * page_size; TestHelper::QUEUE_SIZE as usize];
        let mem = single_region_mem_dirty_tracking((2 * chain_lens.len() + 1) * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
        rx_dirty_tracking(th, &mem, &chain_lens, MAX_TAP_TX_FRAME_LEN);
    }

    #[test]
    fn test_rx_no_mrg_frame_stays_in_first_chain() {
        // Without VIRTIO_NET_F_MRG_RXBUF, `readv` only gets the first chain, even when the frame
        // is longer than it: the tap truncates the frame instead of spilling it into the next.
        let page_size = crate::arch::host_page_size() as u64;
        let chain_len = 2 * page_size as u32;
        let mem = single_region_mem_dirty_tracking(
            (2 * usize::from(TestHelper::QUEUE_SIZE) + 1) * MAX_BUFFER_SIZE,
        );
        let mut th = TestHelper::get_default(&mem);
        // No VIRTIO_NET_F_MRG_RXBUF and no TSO, so chains only need to hold an MTU-sized frame.
        th.net().acked_features = 0;
        th.activate_net();
        for i in 0..TestHelper::QUEUE_SIZE {
            th.add_desc_chain(
                NetQueue::Rx,
                page_size + 2 * MAX_BUFFER_SIZE as u64 * u64::from(i),
                &[(i, chain_len, VIRTQ_DESC_F_WRITE)],
            );
        }

        inject_tap_tx_frame(&th.net(), chain_len as usize + 1);
        // Capture the value before as callers might have done something that increases this
        // metric's value before the call.
        let count = th.net().metrics.rx_packets_count.count();
        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.rx_packets_count.count(), count + 1);

        assert_eq!(th.rxq.used.idx.get(), 1);
        th.rxq.check_used_elem(0, 0, chain_len);
        assert_eq!(
            th.net().rx_buffer.iovec.chains.len(),
            usize::from(TestHelper::QUEUE_SIZE) - 1
        );

        // The helper drops the queue at the end of the test, and a queue must not be dropped
        // with uncommitted used ring writes.
        th.net().commit_dirty();
    }

    fn rx_mrg_rxbuf_only(mut th: TestHelper) {
        th.activate_net();

        // Create 2 valid Rx avail descriptor chains. The total size should
        // be at least 64K to pass the capacity check for rx_buffers.
        // First chain is intentionally small, so non VIRTIO_NET_F_MRG_RXBUF
        // version will skip it.
        th.add_desc_chain(NetQueue::Rx, 0, &[(0, 500, VIRTQ_DESC_F_WRITE)]);
        th.add_desc_chain(
            NetQueue::Rx,
            1000,
            &[(1, MAX_BUFFER_SIZE as u32, VIRTQ_DESC_F_WRITE)],
        );
        // Inject frame to tap and run epoll.
        let mut frame = inject_tap_tx_frame(&th.net(), 1000);
        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.rx_packets_count.count(), 1);

        // Check that the frame wasn't deferred.
        assert!(th.net().rx_buffer.used_bytes == 0);
        // Check that the used queue has advanced.
        assert_eq!(th.rxq.used.idx.get(), 2);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
        );
        // 2 chains should be used for the packet.
        header_set_num_buffers(frame.as_mut_slice(), 2);

        // Here non VIRTIO_NET_F_MRG_RXBUF version should panic as
        // first descriptor will be discarded by it.
        th.rxq.check_used_elem(0, 0, 500);

        th.rxq.check_used_elem(1, 1, 500);
        th.rxq.dtable[0].check_data(&frame[0..500]);
        th.rxq.dtable[1].check_data(&frame[500..]);
    }

    #[test]
    #[should_panic]
    fn test_rx_mrg_rxbuf_only() {
        let mem = single_region_mem(3 * MAX_BUFFER_SIZE);
        let th = TestHelper::get_default(&mem);
        rx_mrg_rxbuf_only(th);
    }

    #[test]
    fn test_rx_mrg_rxbuf_only_mrg() {
        let mem = single_region_mem(3 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        // VIRTIO_NET_F_MRG_RXBUF is not enabled by default
        th.net().acked_features = 1 << VIRTIO_NET_F_MRG_RXBUF;
        rx_mrg_rxbuf_only(th);
    }

    #[test]
    fn test_tx_missing_queue_signal() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let tap_traffic_simulator = TapTrafficSimulator::new(&th.net().backend);

        th.add_desc_chain(NetQueue::Tx, 0, &[(0, 4096, 0)]);
        th.net().queue_evts[TX_INDEX].read().unwrap();
        th.simulate_event(NetEvent::TxQueue);
        assert_eq!(th.net().metrics.event_fails.count(), 1);

        // Check that the used queue didn't advance.
        assert_eq!(th.txq.used.idx.get(), 0);
        // Check that the frame wasn't sent to the tap.
        assert!(!tap_traffic_simulator.pop_rx_packet(&mut [0; 1000]));
    }

    #[test]
    fn test_tx_writeable_descriptor() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let tap_traffic_simulator = TapTrafficSimulator::new(&th.net().backend);

        let desc_list = [(0, 100, 0), (1, 100, VIRTQ_DESC_F_WRITE), (2, 500, 0)];
        th.add_desc_chain(NetQueue::Tx, 0, &desc_list);
        th.write_tx_frame(&desc_list, 700);
        th.event_manager.run_with_timeout(100).unwrap();

        // Check that the used queue advanced.
        assert_eq!(th.txq.used.idx.get(), 1);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
        th.txq.check_used_elem(0, 0, 0);
        // Check that the frame was skipped.
        assert!(!tap_traffic_simulator.pop_rx_packet(&mut []));
    }

    #[test]
    fn test_tx_short_frame() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let tap_traffic_simulator = TapTrafficSimulator::new(&th.net().backend);

        // Send an invalid frame (too small, VNET header missing).
        th.add_desc_chain(NetQueue::Tx, 0, &[(0, 1, 0)]);
        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.tx_malformed_frames.count(), 1);

        // Check that the used queue advanced.
        assert_eq!(th.txq.used.idx.get(), 1);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
        th.txq.check_used_elem(0, 0, 0);
        // Check that the frame was skipped.
        assert!(!tap_traffic_simulator.pop_rx_packet(&mut []));
    }

    #[test]
    fn test_tx_big_frame() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let tap_traffic_simulator = TapTrafficSimulator::new(&th.net().backend);

        // Send an invalid frame (too big, maximum buffer is MAX_BUFFER_SIZE).
        th.add_desc_chain(
            NetQueue::Tx,
            0,
            &[(0, (MAX_BUFFER_SIZE + 1).try_into().unwrap(), 0)],
        );
        let _ = th.event_manager.run_with_timeout(100);
        assert_eq!(th.net().metrics.tx_malformed_frames.count(), 1);

        // Check that the used queue advanced.
        assert_eq!(th.txq.used.idx.get(), 1);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
        th.txq.check_used_elem(0, 0, 0);
        // Check that the frame was skipped.
        assert!(!tap_traffic_simulator.pop_rx_packet(&mut []));
    }

    #[test]
    fn test_tx_empty_frame() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let tap_traffic_simulator = TapTrafficSimulator::new(&th.net().backend);

        // Send an invalid frame (too small, VNET header missing).
        th.add_desc_chain(NetQueue::Tx, 0, &[(0, 0, 0)]);
        let _ = th.event_manager.run_with_timeout(100);
        assert_eq!(th.net().metrics.tx_malformed_frames.count(), 1);

        // Check that the used queue advanced.
        assert_eq!(th.txq.used.idx.get(), 1);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
        th.txq.check_used_elem(0, 0, 0);
        // Check that the frame was skipped.
        assert!(!tap_traffic_simulator.pop_rx_packet(&mut []));
    }

    #[test]
    fn test_tx_retry() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let tap_traffic_simulator = TapTrafficSimulator::new(&th.net().backend);

        // Add invalid descriptor chain - writeable descriptor.
        th.add_desc_chain(
            NetQueue::Tx,
            0,
            &[(0, 100, 0), (1, 100, VIRTQ_DESC_F_WRITE), (2, 500, 0)],
        );
        // Add invalid descriptor chain - invalid memory.
        th.add_desc_chain(NetQueue::Tx, th.mem.last_addr().raw_value(), &[(3, 100, 0)]);
        // Add invalid descriptor chain - too short.
        th.add_desc_chain(NetQueue::Tx, 700, &[(0, 1, 0)]);

        // Add valid descriptor chain
        let desc_list = [(4, 1000, 0)];
        th.add_desc_chain(NetQueue::Tx, 0, &desc_list);
        let frame = th.write_tx_frame(&desc_list, 1000);

        // One frame is valid, one will not be handled because it includes write-only memory
        // so that leaves us with 2 malformed (no vnet header) frames.
        let _ = th.event_manager.run_with_timeout(100);
        assert_eq!(th.net().metrics.tx_malformed_frames.count(), 2);

        // Check that the used queue advanced.
        assert_eq!(th.txq.used.idx.get(), 4);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
        th.txq.check_used_elem(3, 4, 0);
        // Check that the valid frame was sent to the tap.
        let mut buf = vec![0; 1000];
        assert!(tap_traffic_simulator.pop_rx_packet(&mut buf[vnet_hdr_len()..]));
        assert_eq!(&buf, &frame);
        // Check that no other frame was sent to the tap.
        assert!(!tap_traffic_simulator.pop_rx_packet(&mut []));
    }

    #[test]
    fn test_tx_complex_descriptor() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let tap_traffic_simulator = TapTrafficSimulator::new(&th.net().backend);

        // Add gaps between the descriptor ids in order to ensure that we follow
        // the `next` field.
        let desc_list = [(3, 100, 0), (5, 50, 0), (11, 850, 0)];
        th.add_desc_chain(NetQueue::Tx, 0, &desc_list);
        let frame = th.write_tx_frame(&desc_list, 1000);

        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.tx_packets_count.count(), 1);

        // Check that the used queue advanced.
        assert_eq!(th.txq.used.idx.get(), 1);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
        th.txq.check_used_elem(0, 3, 0);
        // Check that the frame was sent to the tap.
        let mut buf = vec![0; 1000];
        assert!(tap_traffic_simulator.pop_rx_packet(&mut buf[vnet_hdr_len()..]));
        assert_eq!(&buf[..1000], &frame[..1000]);
    }

    /// Makes every read and write on the tap fail with EBADF, without closing its fd.
    fn break_tap_fd(th: &TestHelper) {
        // `OpenOptions::custom_flags` masks out `O_ACCMODE`, which on musl includes `O_PATH`.
        // SAFETY: the path is a valid C string and the result is checked.
        let opath = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        assert_ne!(opath, -1);
        // SAFETY: both fds are valid and dup2 keeps the tap's fd number open.
        let ret = unsafe { libc::dup2(opath, th.net.lock().unwrap().backend.as_raw_fd()) };
        assert_ne!(ret, -1);
        // SAFETY: `opath` is a valid fd that nothing else owns.
        unsafe { libc::close(opath) };
    }

    #[test]
    fn test_tx_tap_failure() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        break_tap_fd(&th);

        let desc_list = [(0, 1000, 0)];
        th.add_desc_chain(NetQueue::Tx, 0, &desc_list);
        let _ = th.write_tx_frame(&desc_list, 1000);

        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.tap_write_fails.count(), 1);

        // Check that the used queue advanced.
        assert_eq!(th.txq.used.idx.get(), 1);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
        th.txq.check_used_elem(0, 0, 0);
    }

    #[test]
    fn test_tx_multiple_frame() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let tap_traffic_simulator = TapTrafficSimulator::new(&th.net().backend);

        // Write the first frame to the Tx queue
        let desc_list = [(0, 50, 0), (1, 100, 0), (2, 150, 0)];
        th.add_desc_chain(NetQueue::Tx, 0, &desc_list);
        let frame_1 = th.write_tx_frame(&desc_list, 300);
        // Write the second frame to the Tx queue
        let desc_list = [(3, 100, 0), (4, 200, 0), (5, 300, 0)];
        th.add_desc_chain(NetQueue::Tx, 500, &desc_list);
        let frame_2 = th.write_tx_frame(&desc_list, 600);

        th.event_manager.run_with_timeout(100).unwrap();
        assert_eq!(th.net().metrics.tx_packets_count.count(), 2);

        // Check that the used queue advanced.
        assert_eq!(th.txq.used.idx.get(), 2);
        assert!(
            th.net()
                .interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
        th.txq.check_used_elem(0, 0, 0);
        th.txq.check_used_elem(1, 3, 0);
        // Check that the first frame was sent to the tap.
        let mut buf = vec![0; 300];
        assert!(tap_traffic_simulator.pop_rx_packet(&mut buf[vnet_hdr_len()..]));
        assert_eq!(&buf[..300], &frame_1[..300]);
        // Check that the second frame was sent to the tap.
        let mut buf = vec![0; 600];
        assert!(tap_traffic_simulator.pop_rx_packet(&mut buf[vnet_hdr_len()..]));
        assert_eq!(&buf[..600], &frame_2[..600]);
    }

    fn create_arp_request(
        src_mac: MacAddr,
        src_ip: Ipv4Addr,
        dst_mac: MacAddr,
        dst_ip: Ipv4Addr,
    ) -> ([u8; MAX_BUFFER_SIZE], usize) {
        let mut frame_buf = [b'\0'; MAX_BUFFER_SIZE];

        // Create an ethernet frame.
        let incomplete_frame = EthernetFrame::write_incomplete(
            frame_bytes_from_buf_mut(&mut frame_buf).unwrap(),
            dst_mac,
            src_mac,
            ETHERTYPE_ARP,
        )
        .ok()
        .unwrap();
        // Set its length to hold an ARP request.
        let mut frame = incomplete_frame.with_payload_len_unchecked(ETH_IPV4_FRAME_LEN);

        // Save the total frame length.
        let frame_len = vnet_hdr_len() + frame.payload_offset() + ETH_IPV4_FRAME_LEN;

        // Create the ARP request.
        let arp_request =
            EthIPv4ArpFrame::write_request(frame.payload_mut(), src_mac, src_ip, dst_mac, dst_ip);
        // Validate success.
        arp_request.unwrap();

        (frame_buf, frame_len)
    }

    #[test]
    fn test_mmds_detour_and_injection() {
        let mut net = default_net();

        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let rxq = VirtQueue::new(GuestAddress(0), &mem, 16);
        net.queues[RX_INDEX] = rxq.create_queue();
        // Receiving a frame marks guest memory dirty, which needs the device to be activated.
        net.device_state = DeviceState::Activated(ActiveState {
            mem: mem.clone(),
            interrupt: default_interrupt(),
        });

        // Give the device an RX buffer in guest memory, otherwise we won't be able to receive the
        // MMDS frame. One descriptor chain of `MAX_BUFFER_SIZE` bytes will be just fine.
        rxq.dtable[0].set(
            rxq.end().raw_value(),
            MAX_BUFFER_SIZE as u32,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        rxq.avail.ring[0].set(0);
        rxq.avail.idx.set(1);
        net.parse_rx_descriptors().unwrap();
        assert_eq!(net.rx_buffer.iovec.chains.len(), 1);

        let src_mac = MacAddr::from_str("11:11:11:11:11:11").unwrap();
        let src_ip = Ipv4Addr::new(10, 1, 2, 3);
        let dst_mac = MacAddr::from_str("22:22:22:22:22:22").unwrap();
        let dst_ip = Ipv4Addr::new(169, 254, 169, 254);

        let (frame_buf, frame_len) = create_arp_request(src_mac, src_ip, dst_mac, dst_ip);
        let buffer = IoVecBuffer::from(&frame_buf[..frame_len]);

        let mut headers = vec![0; frame_hdr_len()];
        buffer.read_exact_volatile_at(&mut headers, 0).unwrap();

        // Call the code which sends the packet to the host or MMDS.
        // Validate the frame was consumed by MMDS and that the metrics reflect that.
        assert!(
            Net::write_to_mmds_or_tap(
                net.mmds_ns.as_mut(),
                &mut net.tx_rate_limiter,
                &mut headers,
                &buffer,
                &mut net.backend,
                Some(src_mac),
                &net.metrics,
            )
            .unwrap()
        );
        assert_eq!(METRICS.mmds.rx_accepted.count(), 1);

        // Validate that MMDS has a response and we can retrieve it.
        net.read_from_mmds_or_tap().unwrap();
        assert_eq!(METRICS.mmds.tx_frames.count(), 1);
    }

    #[test]
    fn test_mac_spoofing_detection() {
        let mut net = default_net();

        let guest_mac = MacAddr::from_str("11:11:11:11:11:11").unwrap();
        let not_guest_mac = MacAddr::from_str("33:33:33:33:33:33").unwrap();
        let guest_ip = Ipv4Addr::new(10, 1, 2, 3);
        let dst_mac = MacAddr::from_str("22:22:22:22:22:22").unwrap();
        let dst_ip = Ipv4Addr::new(10, 1, 1, 1);

        let (frame_buf, frame_len) = create_arp_request(guest_mac, guest_ip, dst_mac, dst_ip);
        let buffer = IoVecBuffer::from(&frame_buf[..frame_len]);
        let mut headers = vec![0; frame_hdr_len()];

        // Check that a legit MAC doesn't affect the spoofed MAC metric.
        let _ = Net::write_to_mmds_or_tap(
            net.mmds_ns.as_mut(),
            &mut net.tx_rate_limiter,
            &mut headers,
            &buffer,
                &mut net.backend,
            Some(guest_mac),
            &net.metrics,
        );
        assert_eq!(net.metrics.tx_spoofed_mac_count.count(), 0);

        // Check that a spoofed MAC increases our spoofed MAC metric.
        Net::write_to_mmds_or_tap(
            net.mmds_ns.as_mut(),
            &mut net.tx_rate_limiter,
            &mut headers,
            &buffer,
                &mut net.backend,
            Some(not_guest_mac),
            &net.metrics,
        )
        .unwrap();
        assert_eq!(net.metrics.tx_spoofed_mac_count.count(), 1);
    }

    #[test]
    fn test_process_error_cases() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();

        // RX rate limiter events should error since the limiter is not blocked.
        // Validate that the event failed and failure was properly accounted for.
        th.simulate_event(NetEvent::RxRateLimiter);
        assert_eq!(th.net().metrics.event_fails.count(), 1);

        // TX rate limiter events should error since the limiter is not blocked.
        // Validate that the event failed and failure was properly accounted for.
        th.simulate_event(NetEvent::TxRateLimiter);
        assert_eq!(th.net().metrics.event_fails.count(), 2);
    }

    // Cannot easily test failures for:
    //  * queue_evt.read (rx and tx)
    //  * interrupt_evt.write
    #[test]
    fn test_read_tap_fail_event_handler() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        break_tap_fd(&th);

        // The RX queue is empty and there is a deferred frame.
        th.net().rx_buffer.used_descriptors = 1;
        th.net().rx_buffer.used_bytes = 100;
        th.simulate_event(NetEvent::Tap);
        assert_eq!(th.net().metrics.no_rx_avail_buffer.count(), 1);

        // We need to set this here to false, otherwise the device will try to
        // handle a deferred frame, it will fail and will never try to read from
        // the tap.
        th.net().rx_buffer.used_descriptors = 0;
        th.net().rx_buffer.used_bytes = 0;

        th.add_desc_chain(
            NetQueue::Rx,
            0,
            &[(0, MAX_BUFFER_SIZE as u32, VIRTQ_DESC_F_WRITE)],
        );
        th.simulate_event(NetEvent::Tap);
        assert_eq!(th.net().metrics.tap_read_fails.count(), 1);
    }

    #[test]
    fn test_rx_rate_limiter_handling() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();

        th.net().rx_rate_limiter = RateLimiter::new(0, 0, 0, 0, 0, 0);
        // There is no actual event on the rate limiter's timerfd.
        th.simulate_event(NetEvent::RxRateLimiter);
        assert_eq!(th.net().metrics.event_fails.count(), 1);
    }

    #[test]
    fn test_tx_rate_limiter_handling() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();

        th.net().tx_rate_limiter = RateLimiter::new(0, 0, 0, 0, 0, 0);
        th.simulate_event(NetEvent::TxRateLimiter);
        // There is no actual event on the rate limiter's timerfd.
        th.simulate_event(NetEvent::TxRateLimiter);
        assert_eq!(th.net().metrics.event_fails.count(), 2);
    }

    #[test]
    fn test_bandwidth_rate_limiter() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();

        // Test TX bandwidth rate limiting
        {
            // create bandwidth rate limiter that allows 40960 bytes/s with bucket size 4096 bytes
            let tx_clock = MockClock::new();
            let mut rl = RateLimiter::new_mocked(0x1000, 0, 100, 0, 0, 0, &tx_clock);
            // use up the budget
            assert!(rl.consume(0x1000, TokenType::Bytes));

            // set this tx rate limiter to be used
            th.net().tx_rate_limiter = rl;

            // try doing TX
            // following TX procedure should fail because of bandwidth rate limiting
            {
                // trigger the TX handler
                th.add_desc_chain(NetQueue::Tx, 0, &[(0, 4096, 0)]);
                th.simulate_event(NetEvent::TxQueue);

                // assert that limiter is blocked
                assert!(th.net().tx_rate_limiter.is_blocked());
                assert_eq!(th.net().metrics.tx_rate_limiter_throttled.count(), 1);
                // make sure the data is still queued for processing
                assert_eq!(th.txq.used.idx.get(), 0);
            }

            // A second TX queue event should be throttled too
            {
                th.add_desc_chain(NetQueue::Tx, 0, &[(1, 1024, 0)]);
                // trigger the RX queue event handler
                th.simulate_event(NetEvent::TxQueue);

                assert_eq!(th.net().metrics.tx_rate_limiter_throttled.count(), 2);
            }

            // Advance the shared virtual clock past the refill timer (100ms).
            tx_clock.advance(Duration::from_millis(100));

            // following TX procedure should succeed because bandwidth should now be available
            {
                // tx_count increments 1 from write_to_mmds_or_tap()
                th.simulate_event(NetEvent::TxRateLimiter);
                assert_eq!(th.net().metrics.tx_count.count(), 1);
                // This should be still blocked. We managed to send the first frame, but
                // not enough budget for the second
                assert!(th.net().tx_rate_limiter.is_blocked());
                // make sure the data queue advanced
                assert_eq!(th.txq.used.idx.get(), 1);
            }

            tx_clock.advance(Duration::from_millis(100));

            // following TX procedure should succeed to handle the second frame as well
            {
                // tx_count increments 1 from write_to_mmds_or_tap()
                th.simulate_event(NetEvent::TxRateLimiter);
                assert_eq!(th.net().metrics.tx_count.count(), 2);
                // validate the rate_limiter is no longer blocked
                assert!(!th.net().tx_rate_limiter.is_blocked());
                // make sure the data queue advance one more place
                assert_eq!(th.txq.used.idx.get(), 2);
            }
        }

        // Test RX bandwidth rate limiting
        {
            // create bandwidth rate limiter that allows 2000 bytes/s with bucket size 1000 bytes
            let rx_clock = MockClock::new();
            let mut rl = RateLimiter::new_mocked(1000, 0, 1000, 0, 0, 0, &rx_clock);

            // set up RX
            assert!(th.net().rx_buffer.used_descriptors == 0);
            th.add_desc_chain(
                NetQueue::Rx,
                0,
                &[(0, MAX_BUFFER_SIZE as u32, VIRTQ_DESC_F_WRITE)],
            );

            let mut frame = inject_tap_tx_frame(&th.net(), 1000);

            // use up the budget
            assert!(rl.consume(1000, TokenType::Bytes));

            // set this rx rate limiter to be used
            th.net().rx_rate_limiter = rl;

            // following RX procedure should fail because of bandwidth rate limiting
            {
                // trigger the RX handler
                th.simulate_event(NetEvent::Tap);

                // assert that limiter is blocked
                assert!(th.net().rx_rate_limiter.is_blocked());
                assert_eq!(th.net().metrics.rx_rate_limiter_throttled.count(), 1);
                assert!(th.net().rx_buffer.used_descriptors != 0);
                // assert that no operation actually completed (limiter blocked it)
                assert!(
                    th.net()
                        .interrupt_trigger()
                        .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
                );
                // make sure the data is still queued for processing
                assert_eq!(th.rxq.used.idx.get(), 0);
            }

            // An RX queue event should be throttled too
            {
                // trigger the RX queue event handler
                th.simulate_event(NetEvent::RxQueue);

                assert_eq!(th.net().metrics.rx_rate_limiter_throttled.count(), 2);
            }

            // Advance the shared virtual clock by the full refill time (1000ms), replenishing the
            // bucket and firing the limiter's timer — deterministic, no sleeping.
            rx_clock.advance(Duration::from_millis(1000));

            // following RX procedure should succeed because bandwidth should now be available
            {
                // no longer throttled
                th.simulate_event(NetEvent::RxRateLimiter);
                assert_eq!(th.net().metrics.rx_rate_limiter_throttled.count(), 2);
                // validate the rate_limiter is no longer blocked
                assert!(!th.net().rx_rate_limiter.is_blocked());
                // make sure the virtio queue operation completed this time
                assert!(
                    th.net()
                        .interrupt_trigger()
                        .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
                );
                // make sure the data queue advanced
                assert_eq!(th.rxq.used.idx.get(), 1);
                th.rxq
                    .check_used_elem(0, 0, frame.len().try_into().unwrap());
                header_set_num_buffers(frame.as_mut_slice(), 1);
                th.rxq.dtable[0].check_data(&frame);
            }
        }
    }

    #[test]
    fn test_ops_rate_limiter() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();

        // Test TX ops rate limiting
        {
            // create ops rate limiter that allows 10 ops/s with bucket size 1 ops
            let tx_clock = MockClock::new();
            let mut rl = RateLimiter::new_mocked(0, 0, 0, 1, 0, 100, &tx_clock);
            // use up the budget
            assert!(rl.consume(1, TokenType::Ops));

            // set this tx rate limiter to be used
            th.net().tx_rate_limiter = rl;

            // try doing TX
            // following TX procedure should fail because of ops rate limiting
            {
                // trigger the TX handler
                th.add_desc_chain(NetQueue::Tx, 0, &[(0, 4096, 0)]);
                th.simulate_event(NetEvent::TxQueue);
                assert_eq!(th.net().metrics.tx_rate_limiter_throttled.count(), 1);

                // assert that limiter is blocked
                assert!(th.net().tx_rate_limiter.is_blocked());
                // make sure the data is still queued for processing
                assert_eq!(th.txq.used.idx.get(), 0);
            }

            // Advance the shared virtual clock past the refill timer (100ms).
            tx_clock.advance(Duration::from_millis(100));

            // following TX procedure should succeed because ops should now be available
            {
                // no longer throttled
                th.simulate_event(NetEvent::TxRateLimiter);
                assert_eq!(th.net().metrics.tx_rate_limiter_throttled.count(), 1);
                // validate the rate_limiter is no longer blocked
                assert!(!th.net().tx_rate_limiter.is_blocked());
                // make sure the data queue advanced
                assert_eq!(th.txq.used.idx.get(), 1);
            }
        }

        // Test RX ops rate limiting
        {
            // create ops rate limiter that allows 2 ops/s with bucket size 1 ops
            let rx_clock = MockClock::new();
            let mut rl = RateLimiter::new_mocked(0, 0, 0, 1, 0, 1000, &rx_clock);

            // set up RX
            assert!(th.net().rx_buffer.used_descriptors == 0);
            th.add_desc_chain(
                NetQueue::Rx,
                0,
                &[(0, MAX_BUFFER_SIZE as u32, VIRTQ_DESC_F_WRITE)],
            );
            let mut frame = inject_tap_tx_frame(&th.net(), 1234);

            // use up the initial budget
            assert!(rl.consume(1, TokenType::Ops));

            // set this rx rate limiter to be used
            th.net().rx_rate_limiter = rl;

            // following RX procedure should fail because of ops rate limiting
            {
                // trigger the RX handler
                th.simulate_event(NetEvent::Tap);
                assert_eq!(th.net().metrics.rx_rate_limiter_throttled.count(), 1);

                // assert that limiter is blocked
                assert!(th.net().rx_rate_limiter.is_blocked());
                assert!(th.net().metrics.rx_rate_limiter_throttled.count() >= 1);
                assert!(th.net().rx_buffer.used_descriptors != 0);
                // assert that no operation actually completed (limiter blocked it)
                assert!(
                    th.net()
                        .interrupt_trigger()
                        .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
                );
                // make sure the data is still queued for processing
                assert_eq!(th.rxq.used.idx.get(), 0);

                // trigger the RX handler again, this time it should do the limiter fast path exit
                th.simulate_event(NetEvent::Tap);
                // assert that no operation actually completed, that the limiter blocked it
                assert!(
                    !th.net()
                        .interrupt_trigger()
                        .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
                );
                // make sure the data is still queued for processing
                assert_eq!(th.rxq.used.idx.get(), 0);
            }

            // Advance the shared virtual clock by the full refill time (1000ms).
            rx_clock.advance(Duration::from_millis(1000));

            // following RX procedure should succeed because ops should now be available
            {
                th.simulate_event(NetEvent::RxRateLimiter);
                // make sure the virtio queue operation completed this time
                assert!(
                    th.net()
                        .interrupt_trigger()
                        .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
                );
                // make sure the data queue advanced
                assert_eq!(th.rxq.used.idx.get(), 1);
                th.rxq
                    .check_used_elem(0, 0, frame.len().try_into().unwrap());
                header_set_num_buffers(frame.as_mut_slice(), 1);
                th.rxq.dtable[0].check_data(&frame);
            }
        }
    }

    #[test]
    fn test_patch_rate_limiters() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();

        th.net().rx_rate_limiter = RateLimiter::new(10, 0, 10, 2, 0, 2);
        th.net().tx_rate_limiter = RateLimiter::new(10, 0, 10, 2, 0, 2);

        let rx_bytes = TokenBucket::new(1000, 1001, 1002).unwrap();
        let rx_ops = TokenBucket::new(1003, 1004, 1005).unwrap();
        let tx_bytes = TokenBucket::new(1006, 1007, 1008).unwrap();
        let tx_ops = TokenBucket::new(1009, 1010, 1011).unwrap();

        th.net().patch_rate_limiters(
            BucketUpdate::Update(rx_bytes.clone()),
            BucketUpdate::Update(rx_ops.clone()),
            BucketUpdate::Update(tx_bytes.clone()),
            BucketUpdate::Update(tx_ops.clone()),
        );
        let compare_buckets = |a: &TokenBucket, b: &TokenBucket| {
            assert_eq!(a.capacity(), b.capacity());
            assert_eq!(a.one_time_burst(), b.one_time_burst());
            assert_eq!(a.refill_time_ms(), b.refill_time_ms());
        };
        compare_buckets(th.net().rx_rate_limiter.bandwidth().unwrap(), &rx_bytes);
        compare_buckets(th.net().rx_rate_limiter.ops().unwrap(), &rx_ops);
        compare_buckets(th.net().tx_rate_limiter.bandwidth().unwrap(), &tx_bytes);
        compare_buckets(th.net().tx_rate_limiter.ops().unwrap(), &tx_ops);

        th.net().patch_rate_limiters(
            BucketUpdate::Disabled,
            BucketUpdate::Disabled,
            BucketUpdate::Disabled,
            BucketUpdate::Disabled,
        );
        assert!(th.net().rx_rate_limiter.bandwidth().is_none());
        assert!(th.net().rx_rate_limiter.ops().is_none());
        assert!(th.net().tx_rate_limiter.bandwidth().is_none());
        assert!(th.net().tx_rate_limiter.ops().is_none());
    }

    #[test]
    fn test_virtio_device() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let net = th.net.lock().unwrap();

        // Test queues count (TX and RX).
        let queues = &net.queues;
        assert_eq!(queues.len(), NET_QUEUE_SIZES.len());
        assert_eq!(queues[RX_INDEX].config.size, th.rxq.size());
        assert_eq!(queues[TX_INDEX].config.size, th.txq.size());

        // Test corresponding queues events.
        assert_eq!(net.num_queues(), NET_QUEUE_SIZES.len());
        assert!((0..net.num_queues()).all(|index| net.queue_event(index).is_some()));

        // Test interrupts.
        assert!(
            !net.interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(RX_INDEX as u16))
        );
        assert!(
            !net.interrupt_trigger()
                .has_pending_interrupt(VirtioInterruptType::Queue(TX_INDEX as u16))
        );
    }

    #[test]
    fn test_queues_notification_suppression() {
        let features = 1 << VIRTIO_RING_F_EVENT_IDX;

        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.net().set_acked_features(features);
        th.activate_net();

        let net = th.net();
        let queues = &net.queues;
        assert!(queues[RX_INDEX].uses_notif_suppression);
        assert!(queues[TX_INDEX].uses_notif_suppression);
    }

    #[test]
    fn test_reset() {
        let mem = single_region_mem(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();

        assert!(th.net().is_activated());
        assert!(th.net().reset());
        assert!(!th.net().is_activated());
        assert_eq!(th.net().acked_features(), 0);
    }

    #[test]
    fn test_reset_marks_used_rings_dirty() {
        use crate::arch::host_page_size;
        use crate::utils::u64_to_usize;
        use crate::vstate::memory::{Bitmap, GuestMemoryExtension};

        let page_size = host_page_size();
        let mem = single_region_mem_dirty_tracking(2 * MAX_BUFFER_SIZE);
        let mut th = TestHelper::get_default(&mem);
        th.activate_net();
        let used_ring = u64_to_usize(th.net().queues[RX_INDEX].config.used_ring_address.0);
        let dirty_at = |addr: usize| {
            mem.find_region(GuestAddress(0))
                .unwrap()
                .bitmap()
                .dirty_at(addr)
        };

        // Write a used element and let the guest reset the device before any snapshot.
        mem.reset_dirty();
        th.net().queues[RX_INDEX].add_used(0, 0).unwrap();
        assert!(!dirty_at(used_ring));
        assert!(th.net().reset());

        // The reset reported the write; nothing else on the page was touched.
        assert!(dirty_at(used_ring));
        assert!(!dirty_at(used_ring + page_size));
    }
}
