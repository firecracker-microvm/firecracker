// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use serde::{Deserialize, Serialize};
use vmm_sys_util::eventfd::EventFd;

use super::ActivateError;
use super::queue::QueueConfig;
use super::transport::VirtioInterrupt;
use crate::MutEventSubscriber;
use crate::devices::virtio::AsAny;
use crate::devices::virtio::generated::virtio_ids;
use crate::logger::{error, info, warn};
use crate::utils::u64_to_usize;
use crate::vmm_config::enclave::DmbSizeMib;
use crate::vstate::memory::GuestMemoryMmap;

/// State of an active VirtIO device
#[derive(Debug, Clone)]
pub struct ActiveState {
    pub mem: GuestMemoryMmap,
    pub interrupt: Arc<dyn VirtioInterrupt>,
}

/// Enum that indicates if a VirtioDevice is inactive or has been activated
/// and memory attached to it.
#[derive(Debug)]
pub enum DeviceState {
    Inactive,
    Activated(ActiveState),
}

impl DeviceState {
    /// Checks if the device is activated.
    pub fn is_activated(&self) -> bool {
        match self {
            DeviceState::Inactive => false,
            DeviceState::Activated(_) => true,
        }
    }

    /// Gets the memory and interrupt attached to the device if it is activated.
    pub fn active_state(&self) -> Option<&ActiveState> {
        match self {
            DeviceState::Activated(state) => Some(state),
            DeviceState::Inactive => None,
        }
    }
}

/// Type of a virtio device
/// Represent it as u8 to give it a known size.
/// All used types fit in u8.
#[allow(clippy::cast_possible_truncation)]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VirtioDeviceType {
    Net = virtio_ids::VIRTIO_ID_NET as u8,
    Block = virtio_ids::VIRTIO_ID_BLOCK as u8,
    Rng = virtio_ids::VIRTIO_ID_RNG as u8,
    Balloon = virtio_ids::VIRTIO_ID_BALLOON as u8,
    Vsock = virtio_ids::VIRTIO_ID_VSOCK as u8,
    Mem = virtio_ids::VIRTIO_ID_MEM as u8,
    Pmem = virtio_ids::VIRTIO_ID_PMEM as u8,
}

/// Unique identifier for a virtio device: its type and string ID.
pub type VirtioDeviceId = (VirtioDeviceType, String);

/// Identifies a virtio device in log lines. Displays as `<type>:<id>`, e.g.
/// `Block:rootfs`; use it as `"[{}] ..."`.
#[derive(Debug, Clone, Copy)]
pub struct VirtioDeviceLabel<'a> {
    device_type: VirtioDeviceType,
    id: &'a str,
}

impl fmt::Display for VirtioDeviceLabel<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}:{}", self.device_type, self.id)
    }
}

/// Trait for virtio devices to be driven by a virtio transport.
///
/// The lifecycle of a virtio device is to be moved to a virtio transport, which will then query the
/// device. The virtio devices needs to create queues, events and event fds for interrupts and
/// expose their queue configuration, events, and interrupt state to the transport.
pub trait VirtioDevice: AsAny + MutEventSubscriber + Send {
    /// Get the available features offered by device.
    fn avail_features(&self) -> u64;

    /// Get acknowledged features of the driver.
    fn acked_features(&self) -> u64;

    /// Set acknowledged features of the driver.
    /// This function must maintain the following invariant:
    /// - self.avail_features() & self.acked_features() = self.get_acked_features()
    fn set_acked_features(&mut self, acked_features: u64);

    /// Check if virtio device has negotiated given feature.
    fn has_feature(&self, feature: u64) -> bool {
        (self.acked_features() & (1 << feature)) != 0
    }

    /// The virtio device type (as a constant of the struct).
    fn const_device_type() -> VirtioDeviceType
    where
        Self: Sized;

    /// The virtio device type.
    ///
    /// It should be the same as returned by Self::const_device_type().
    fn device_type(&self) -> VirtioDeviceType;

    /// Returns unique device id
    fn id(&self) -> &str;

    /// Tag identifying this device in log lines, see [`VirtioDeviceLabel`].
    fn label(&self) -> VirtioDeviceLabel<'_> {
        VirtioDeviceLabel {
            device_type: self.device_type(),
            id: self.id(),
        }
    }

    /// Returns the device's DMB size. Successful attachment resolves an omitted size.
    fn dmb_size_mib(&self) -> Option<DmbSizeMib> {
        None
    }

    /// Sets the default DMB size if unset, leaving an explicit size unchanged.
    /// Called only after successful registration on a transport using a DMB.
    fn set_default_dmb_size(&mut self) {}

    /// Returns the number of queues offered by the device.
    fn num_queues(&self) -> usize;

    /// Returns the transport-visible configuration for the selected queue.
    ///
    /// This must return `Some` exactly for indices below [`Self::num_queues`].
    fn queue_config(&self, index: usize) -> Option<&QueueConfig>;

    /// Returns the mutable transport-visible configuration for the selected queue.
    ///
    /// This must return `Some` exactly for indices below [`Self::num_queues`].
    fn queue_config_mut(&mut self, index: usize) -> Option<&mut QueueConfig>;

    /// Returns the event fd for the selected queue.
    ///
    /// This must return `Some` exactly for indices below [`Self::num_queues`].
    fn queue_event(&self, index: usize) -> Option<&EventFd>;

    /// Returns the current device interrupt status.
    fn interrupt_status(&self) -> Arc<AtomicU32> {
        self.interrupt_trigger().status()
    }

    fn interrupt_trigger(&self) -> &dyn VirtioInterrupt;

    /// The set of feature bits shifted by `page * 32`.
    fn avail_features_by_page(&self, page: u32) -> u32 {
        let avail_features = self.avail_features();
        match page {
            // Get the lower 32-bits of the features bitfield.
            0 => (avail_features & 0xFFFFFFFF) as u32,
            // Get the upper 32-bits of the features bitfield.
            1 => (avail_features >> 32) as u32,
            _ => {
                warn!("Received request for unknown features page.");
                0u32
            }
        }
    }

    /// Acknowledges that this set of features should be enabled for the given 32-bit page,
    /// replacing any previously acknowledged bits in that page.
    fn ack_features_by_page(&mut self, page: u32, value: u32) {
        if self.is_activated() {
            warn!(
                "[{}] cannot acknowledge features while device is activated",
                self.label()
            );
            return;
        }

        let (mask, mut v) = match page {
            0 => (0x0000_0000_FFFF_FFFFu64, u64::from(value)),
            1 => (0xFFFF_FFFF_0000_0000u64, u64::from(value) << 32),
            _ => {
                warn!("Cannot acknowledge unknown features page: {}", page);
                return;
            }
        };

        // Check if the guest is ACK'ing a feature that we didn't claim to have.
        let avail_features = self.avail_features();
        let unrequested_features = v & !avail_features;
        if unrequested_features != 0 {
            warn!("Received acknowledge request for unknown feature: {:#x}", v);
            // Don't count these features as acked.
            v &= !unrequested_features;
        }
        self.set_acked_features((self.acked_features() & !mask) | v);
    }

    /// Returns the full device-specific configuration as a byte slice.
    ///
    /// Each device returns its live config struct bytes here.
    fn config_as_bytes(&self) -> &[u8];

    /// Reads this device configuration space at `offset`.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let config = self.config_as_bytes();
        let offset = u64_to_usize(offset);
        if let Some(config_from_offset) = config.get(offset..) {
            let len = config_from_offset.len().min(data.len());
            data[..len].copy_from_slice(&config_from_offset[..len]);
            data[len..].fill(0);
        } else {
            data.fill(0);
        }
    }

    /// Writes to this device configuration space at `offset`.
    fn write_config(&mut self, offset: u64, data: &[u8]);

    /// Performs the formal activation for a device, which can be verified also with `is_activated`.
    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: Arc<dyn VirtioInterrupt>,
    ) -> Result<(), ActivateError>;

    /// Checks if the resources of this device are activated.
    fn is_activated(&self) -> bool;

    /// Set the device state to Inactive
    fn deactivate(&mut self);

    /// Reset the device. Returns true on success, false otherwise.
    /// It must not be overridden.
    fn reset(&mut self) -> bool {
        if !self._reset() {
            return false;
        }
        self.deactivate();
        self.set_acked_features(0);
        // The queues go with the reset; commit the used ring pages written since the last snapshot
        self.commit_dirty();
        self.reset_queues();
        true
    }

    /// Backend-specific reset logic. Returns true on success, false if the
    /// backend does not support reset or could not be quiesced.
    ///
    /// Returning false leaves the device activated and its queues in place. It
    /// also leaves running whatever work was handed to something outside our own
    /// synchronous control, such as an out-of-process vhost-user backend. That
    /// work may write into guest memory that the guest has already freed and
    /// reused.
    ///
    /// Today only the vhost-user block device can fail a reset. Every other
    /// implementation returns true unconditionally.
    ///
    /// TODO: decide what Firecracker should do when a reset cannot be
    /// completed.
    /// https://github.com/firecracker-microvm/firecracker/issues/6281
    fn _reset(&mut self) -> bool;

    /// Resets device-owned queue configuration and runtime state.
    fn reset_queues(&mut self);

    /// Marks dirty the queue pages written since the last call.
    fn commit_dirty(&self);

    /// Notify all queues by writing to the eventfds.
    fn notify_queue_events(&mut self) {
        info!("[{}] notifying queues", self.label());
        for i in 0..self.num_queues() {
            let eventfd = self
                .queue_event(i)
                .expect("queue event must exist for each advertised queue");
            if let Err(err) = eventfd.write(1) {
                error!("[{}] error notifying queue {}: {}", self.label(), i, err);
            }
        }
    }

    /// Drain all queue notification eventfds, discarding any pending
    /// notifications. This is used if a notification arrives while a device
    /// is being reset and before it's activated again.
    fn drain_queue_events(&self) {
        for i in 0..self.num_queues() {
            let event = self
                .queue_event(i)
                .expect("queue event must exist for each advertised queue");
            let _ = event.read();
        }
    }

    /// Kick the device, as if it had received external events.
    fn kick(&mut self) {
        if self.is_activated() {
            self.notify_queue_events();
        }
    }

    /// Prepare the device for saving its state
    fn prepare_save(&mut self) {}
}

impl fmt::Debug for dyn VirtioDevice {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "VirtioDevice type {:?}", self.device_type())
    }
}

/// Utility to define both const_device_type and device_type with a u32 constant
#[macro_export]
macro_rules! impl_device_type {
    ($const_type:expr) => {
        fn const_device_type() -> VirtioDeviceType {
            $const_type
        }

        fn device_type(&self) -> VirtioDeviceType {
            Self::const_device_type()
        }
    };
}

#[cfg(test)]
pub(crate) mod tests {
    use event_manager::{EventOps, Events, MutEventSubscriber};

    use super::*;

    #[derive(Debug)]
    struct MockVirtioDevice {
        avail_features: u64,
        acked_features: u64,
        config: Vec<u8>,
        activated: bool,
    }

    impl MutEventSubscriber for MockVirtioDevice {
        fn process(&mut self, _: Events, _: &mut EventOps) {}
        fn init(&mut self, _: &mut EventOps) {}
    }

    impl VirtioDevice for MockVirtioDevice {
        impl_device_type!(VirtioDeviceType::Net);

        fn id(&self) -> &str {
            "mock"
        }

        fn avail_features(&self) -> u64 {
            self.avail_features
        }

        fn acked_features(&self) -> u64 {
            self.acked_features
        }

        fn set_acked_features(&mut self, acked_features: u64) {
            self.acked_features = acked_features
        }

        fn num_queues(&self) -> usize {
            todo!()
        }

        fn queue_config(&self, _index: usize) -> Option<&QueueConfig> {
            todo!()
        }

        fn queue_config_mut(&mut self, _index: usize) -> Option<&mut QueueConfig> {
            todo!()
        }

        fn queue_event(&self, _index: usize) -> Option<&EventFd> {
            todo!()
        }

        fn interrupt_trigger(&self) -> &dyn VirtioInterrupt {
            todo!()
        }

        fn config_as_bytes(&self) -> &[u8] {
            &self.config
        }

        fn write_config(&mut self, _offset: u64, _data: &[u8]) {
            todo!()
        }

        fn activate(
            &mut self,
            _mem: GuestMemoryMmap,
            _interrupt: Arc<dyn VirtioInterrupt>,
        ) -> Result<(), ActivateError> {
            todo!()
        }

        fn is_activated(&self) -> bool {
            self.activated
        }

        fn deactivate(&mut self) {
            todo!()
        }

        fn _reset(&mut self) -> bool {
            todo!()
        }

        fn reset_queues(&mut self) {
            todo!()
        }

        fn commit_dirty(&self) {
            todo!()
        }
    }

    #[test]
    fn test_label() {
        let device = MockVirtioDevice {
            avail_features: 0,
            acked_features: 0,
            config: vec![],
            activated: false,
        };
        assert_eq!(device.label().to_string(), "Net:mock");
    }

    #[test]
    fn test_has_feature() {
        let mut device = MockVirtioDevice {
            avail_features: 0,
            acked_features: 0,
            config: vec![],
            activated: false,
        };

        let mock_feature_1 = 1u64;
        assert!(!device.has_feature(mock_feature_1));
        device.acked_features = 1 << mock_feature_1;
        assert!(device.has_feature(mock_feature_1));

        let mock_feature_2 = 2u64;
        assert!(!device.has_feature(mock_feature_2));
        device.acked_features = (1 << mock_feature_1) | (1 << mock_feature_2);
        assert!(device.has_feature(mock_feature_1));
        assert!(device.has_feature(mock_feature_2));
    }

    #[test]
    fn test_features() {
        let features: u64 = 0x11223344_55667788;

        let mut device = MockVirtioDevice {
            avail_features: features,
            acked_features: 0,
            config: vec![],
            activated: false,
        };

        assert_eq!(
            device.avail_features_by_page(0),
            (features & 0xFFFFFFFF) as u32,
        );
        assert_eq!(device.avail_features_by_page(1), (features >> 32) as u32);
        for i in 2..10 {
            assert_eq!(device.avail_features_by_page(i), 0u32);
        }

        for i in 0..10 {
            device.ack_features_by_page(i, u32::MAX);
        }

        assert_eq!(device.acked_features, features);
    }

    #[test]
    fn test_ack_features_by_page_overwrites_page() {
        let avail: u64 = 0x1122_3344_5566_7788;
        let mut device = MockVirtioDevice {
            avail_features: avail,
            acked_features: 0,
            config: vec![],
            activated: false,
        };

        // First pass: acknowledge all available features on both pages.
        device.ack_features_by_page(0, 0x5566_7788);
        device.ack_features_by_page(1, 0x1122_3344);
        assert_eq!(device.acked_features, avail);

        // Second pass (as Linux does after drv->validate() clears bits):
        // rewriting page 0 replaces page 0 bits while preserving page 1.
        device.ack_features_by_page(0, 0x5500_0088);
        assert_eq!(device.acked_features, 0x1122_3344_5500_0088);

        // Rewriting page 1 replaces page 1 bits while preserving page 0.
        device.ack_features_by_page(1, 0x0022_0000);
        assert_eq!(device.acked_features, 0x0022_0000_5500_0088);

        // Unknown pages are ignored without modifying pages 0 or 1.
        device.ack_features_by_page(2, u32::MAX);
        assert_eq!(device.acked_features, 0x0022_0000_5500_0088);

        // Unoffered bits are masked out while clearing previously acked bits.
        device.ack_features_by_page(0, !0x5566_7788);
        assert_eq!(device.acked_features, 0x0022_0000_0000_0000);

        // Once activated, feature writes must be ignored.
        device.activated = true;
        device.ack_features_by_page(0, 0x5566_7788);
        device.ack_features_by_page(1, 0x1122_3344);
        assert_eq!(device.acked_features, 0x0022_0000_0000_0000);
    }

    #[test]
    fn test_read_config_default() {
        let device = MockVirtioDevice {
            avail_features: 0,
            acked_features: 0,
            config: vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22],
            activated: false,
        };

        // Exact read within bounds.
        let mut buf = [0xFF; 8];
        device.read_config(0, &mut buf);
        assert_eq!(buf, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22]);

        // Partial read at valid offset (offset+len exceeds config size).
        let mut buf = [0xFF; 8];
        device.read_config(4, &mut buf);
        assert_eq!(buf, [0xEE, 0xFF, 0x11, 0x22, 0, 0, 0, 0]);

        // Fully out-of-bounds (offset == config size).
        let mut buf = [0xFF; 4];
        device.read_config(8, &mut buf);
        assert_eq!(buf, [0, 0, 0, 0]);

        // Fully out-of-bounds (offset > config size).
        let mut buf = [0xFF; 4];
        device.read_config(100, &mut buf);
        assert_eq!(buf, [0, 0, 0, 0]);

        // Sub-range read within bounds.
        let mut buf = [0xFF; 2];
        device.read_config(2, &mut buf);
        assert_eq!(buf, [0xCC, 0xDD]);

        // Empty config: any read returns zeros.
        let empty_device = MockVirtioDevice {
            avail_features: 0,
            acked_features: 0,
            config: vec![],
            activated: false,
        };
        let mut buf = [0xFF; 4];
        empty_device.read_config(0, &mut buf);
        assert_eq!(buf, [0, 0, 0, 0]);
    }
}
