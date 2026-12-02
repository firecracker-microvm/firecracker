// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Defines the structures needed for saving/restoring Virtio primitives.

use std::num::Wrapping;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::queue::{InvalidAvailIdx, QueueError};
use super::transport::mmio::IrqTrigger;
use crate::devices::virtio::device::{VirtioDevice, VirtioDeviceType};
use crate::devices::virtio::generated::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use crate::devices::virtio::queue::{Queue, QueueConfig};
use crate::devices::virtio::transport::mmio::MmioTransport;
use crate::snapshot::Persist;
use crate::vstate::memory::{GuestAddress, GuestMemoryMmap};
use crate::vstate::memory_slice::{GuestMemorySlice, GuestMemorySliceMut};

/// Errors thrown during restoring virtio state.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum PersistError {
    /// Snapshot state contains invalid queue info.
    InvalidInput,
    /// Could not restore queue: {0}
    QueueConstruction(QueueError),
    /// {0}
    InvalidAvailIdx(#[from] InvalidAvailIdx),
}

/// Queue information saved in snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueState {
    /// The maximal size in elements offered by the device
    max_size: u16,

    /// The queue size in elements the driver selected
    size: u16,

    /// Indicates if the queue is finished with configuration
    ready: bool,

    /// Guest physical address of the descriptor table
    desc_table: u64,

    /// Guest physical address of the available ring
    avail_ring: u64,

    /// Guest physical address of the used ring
    used_ring: u64,

    next_avail: Wrapping<u16>,
    next_used: Wrapping<u16>,

    /// The number of added used buffers since last guest kick
    num_added: Wrapping<u16>,
}

/// Auxiliary structure for restoring queues.
#[derive(Debug, Clone)]
pub struct QueueConstructorArgs {
    /// Pointer to guest memory.
    pub mem: GuestMemoryMmap,
    /// Is device this queue belong to activated
    pub is_activated: bool,
}

impl Persist<'_> for Queue {
    type State = QueueState;
    type ConstructorArgs = QueueConstructorArgs;
    type Error = QueueError;

    fn save(&self) -> Self::State {
        QueueState {
            max_size: self.config.max_size,
            size: self.config.size,
            ready: self.config.ready,
            desc_table: self.config.desc_table_address.0,
            avail_ring: self.config.avail_ring_address.0,
            used_ring: self.config.used_ring_address.0,
            next_avail: self.next_avail,
            next_used: self.next_used,
            num_added: self.num_added,
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        state: &Self::State,
    ) -> Result<Self, Self::Error> {
        let mut queue = Queue {
            config: QueueConfig {
                max_size: state.max_size,
                size: state.size,
                ready: state.ready,
                desc_table_address: GuestAddress(state.desc_table),
                avail_ring_address: GuestAddress(state.avail_ring),
                used_ring_address: GuestAddress(state.used_ring),
            },

            desc_table: GuestMemorySlice::UNRESOLVED,
            avail_ring: GuestMemorySlice::UNRESOLVED,
            used_ring: GuestMemorySliceMut::UNRESOLVED,

            next_avail: state.next_avail,
            next_used: state.next_used,
            uses_notif_suppression: false,
            num_added: state.num_added,
        };
        if constructor_args.is_activated && queue.config.ready {
            queue.initialize(&constructor_args.mem)?;
        }
        Ok(queue)
    }
}

/// State of a VirtioDevice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtioDeviceState {
    /// Device type.
    pub device_type: VirtioDeviceType,
    /// Available virtio features.
    pub avail_features: u64,
    /// Negotiated virtio features.
    pub acked_features: u64,
    /// List of queues.
    pub queues: Vec<QueueState>,
    /// Flag for activated status.
    pub activated: bool,
}

impl VirtioDeviceState {
    /// Construct the virtio state of a device.
    pub fn from_device<'a>(
        device: &dyn VirtioDevice,
        queues: impl IntoIterator<Item = &'a Queue>,
    ) -> Self {
        VirtioDeviceState {
            device_type: device.device_type(),
            avail_features: device.avail_features(),
            acked_features: device.acked_features(),
            queues: queues.into_iter().map(Persist::save).collect(),
            activated: device.is_activated(),
        }
    }

    /// Does sanity checking on the `self` state against expected values
    /// and builds queues from state.
    pub fn build_queues_checked(
        &self,
        mem: &GuestMemoryMmap,
        expected_device_type: VirtioDeviceType,
        expected_num_queues: usize,
        expected_queue_max_size: u16,
    ) -> Result<Vec<Queue>, PersistError> {
        // Sanity check:
        // - right device type,
        // - acked features is a subset of available ones,
        // - right number of queues,
        // - right queue max size, before restoring resolves rings of up to that size.
        if self.device_type != expected_device_type
            || (self.acked_features & !self.avail_features) != 0
            || self.queues.len() != expected_num_queues
            || self
                .queues
                .iter()
                .any(|q| q.max_size != expected_queue_max_size)
        {
            return Err(PersistError::InvalidInput);
        }

        if self.activated
            && self.device_type != VirtioDeviceType::Block
            && self.queues.iter().any(|queue| !queue.ready)
        {
            return Err(PersistError::InvalidInput);
        }

        let uses_notif_suppression = (self.acked_features & (1u64 << VIRTIO_RING_F_EVENT_IDX)) != 0;
        let queue_construction_args = QueueConstructorArgs {
            mem: mem.clone(),
            is_activated: self.activated,
        };
        self.queues
            .iter()
            .map(|queue_state| {
                Queue::restore(queue_construction_args.clone(), queue_state)
                    .map(|mut queue| {
                        if uses_notif_suppression {
                            queue.enable_notif_suppression();
                        }
                        queue
                    })
                    .map_err(PersistError::QueueConstruction)
            })
            .collect()
    }
}

/// Transport information saved in snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmioTransportState {
    // The register where feature bits are stored.
    features_select: u32,
    // The register where features page is selected.
    acked_features_select: u32,
    queue_select: u32,
    device_status: u32,
    config_generation: u32,
    interrupt_status: u32,
}

/// Auxiliary structure for initializing the transport when resuming from a snapshot.
#[derive(Debug)]
pub struct MmioTransportConstructorArgs {
    /// Pointer to guest memory.
    pub mem: GuestMemoryMmap,
    /// Interrupt to use for the device
    pub interrupt: Arc<IrqTrigger>,
    /// Device associated with the current MMIO state.
    pub device: Arc<Mutex<dyn VirtioDevice>>,
    /// Is device backed by vhost-user.
    pub is_vhost_user: bool,
}

impl Persist<'_> for MmioTransport {
    type State = MmioTransportState;
    type ConstructorArgs = MmioTransportConstructorArgs;
    type Error = std::io::Error;

    fn save(&self) -> Self::State {
        MmioTransportState {
            features_select: self.features_select,
            acked_features_select: self.acked_features_select,
            queue_select: self.queue_select,
            device_status: self.device_status,
            config_generation: self.config_generation,
            interrupt_status: self.interrupt.irq_status.load(Ordering::SeqCst),
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        state: &Self::State,
    ) -> Result<Self, Self::Error> {
        let mut transport = MmioTransport::new(
            constructor_args.mem,
            constructor_args.interrupt,
            constructor_args.device,
            constructor_args.is_vhost_user,
        );
        transport.features_select = state.features_select;
        transport.acked_features_select = state.acked_features_select;
        transport.queue_select = state.queue_select;
        transport.device_status = state.device_status;
        transport.config_generation = state.config_generation;
        transport
            .interrupt
            .irq_status
            .store(state.interrupt_status, Ordering::SeqCst);
        if state.interrupt_status != 0 {
            // KVM injects irqfd interrupts asynchronously. The snapshot may contain a
            // pending device status without the corresponding interrupt in KVM state.
            // Replay it before irqfd registration, which checks the eventfd's pending
            // count. One notification covers both queue and configuration interrupts.
            transport.interrupt.irq_evt.write(1)?;
        }
        Ok(transport)
    }
}

#[cfg(test)]
mod tests {
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::devices::virtio::block::virtio::VirtioBlock;
    use crate::devices::virtio::block::virtio::device::FileEngineType;
    use crate::devices::virtio::block::virtio::test_utils::default_block_with_path;
    use crate::devices::virtio::net::Net;
    use crate::devices::virtio::net::test_utils::default_net;
    use crate::devices::virtio::test_utils::default_mem;
    use crate::devices::virtio::transport::mmio::tests::DummyDevice;
    use crate::devices::virtio::vsock::{Vsock, VsockUnixBackend};
    use crate::test_utils::single_region_mem_dirty_tracking;

    const DEFAULT_QUEUE_MAX_SIZE: u16 = 256;
    impl Default for QueueState {
        fn default() -> QueueState {
            QueueState {
                max_size: DEFAULT_QUEUE_MAX_SIZE,
                size: DEFAULT_QUEUE_MAX_SIZE,
                ready: false,
                desc_table: 0,
                avail_ring: 0,
                used_ring: 0,
                next_avail: Wrapping(0),
                next_used: Wrapping(0),
                num_added: Wrapping(0),
            }
        }
    }

    #[test]
    fn test_virtiodev_sanity_checks() {
        let max_size = DEFAULT_QUEUE_MAX_SIZE;
        let mut state = VirtioDeviceState {
            device_type: VirtioDeviceType::Net,
            avail_features: 0,
            acked_features: 0,
            queues: vec![],
            activated: false,
        };
        let mem = default_mem();
        // Valid checks.
        state
            .build_queues_checked(&mem, VirtioDeviceType::Net, 0, max_size)
            .unwrap();
        // Invalid dev-type.
        state
            .build_queues_checked(&mem, VirtioDeviceType::Block, 0, max_size)
            .unwrap_err();
        // Invalid num-queues.
        state
            .build_queues_checked(&mem, VirtioDeviceType::Net, 1, max_size)
            .unwrap_err();
        // Unavailable features acked.
        state.acked_features = 1;
        state
            .build_queues_checked(&mem, VirtioDeviceType::Net, 0, max_size)
            .unwrap_err();

        // Validate queue sanity checks.
        let mut state = VirtioDeviceState {
            device_type: VirtioDeviceType::Net,
            avail_features: 0,
            acked_features: 0,
            queues: vec![],
            activated: false,
        };
        let good_q = QueueState::default();
        state.queues = vec![good_q];
        // Valid.
        state
            .build_queues_checked(&mem, VirtioDeviceType::Net, state.queues.len(), max_size)
            .unwrap();

        // Invalid max queue size.
        let bad_q = QueueState {
            max_size: max_size + 1,
            ready: true,
            ..Default::default()
        };
        state.queues = vec![bad_q];
        state
            .build_queues_checked(&mem, VirtioDeviceType::Net, state.queues.len(), max_size)
            .unwrap_err();

        // Invalid max queue size, with rings too large to track dirty pages for: the size
        // check comes first, so restoring fails rather than panics.
        let bad_q = QueueState {
            max_size: 32768,
            size: 32768,
            ready: true,
            ..Default::default()
        };
        state.queues = vec![bad_q];
        state.activated = true;
        state
            .build_queues_checked(
                &single_region_mem_dirty_tracking(0x100000),
                VirtioDeviceType::Net,
                state.queues.len(),
                max_size,
            )
            .unwrap_err();
        state.activated = false;

        // Invalid: size > max.
        let bad_q = QueueState {
            size: max_size + 1,
            ready: true,
            ..Default::default()
        };
        state.queues = vec![bad_q];
        state.activated = true;
        state
            .build_queues_checked(&mem, VirtioDeviceType::Net, state.queues.len(), max_size)
            .unwrap_err();

        // activated && !q.is_valid()
        let bad_q = QueueState::default();
        state.queues = vec![bad_q];
        state.activated = true;
        state
            .build_queues_checked(&mem, VirtioDeviceType::Net, state.queues.len(), max_size)
            .unwrap_err();
    }

    #[test]
    fn test_queue_persistence() {
        let mem = default_mem();

        let mut queue = Queue::new(128);
        queue.config.ready = true;
        queue.config.size = queue.config.max_size;
        queue.config.desc_table_address = GuestAddress(0x1000);
        queue.config.avail_ring_address = GuestAddress(0x2000);
        queue.config.used_ring_address = GuestAddress(0x3000);
        queue.next_avail = Wrapping(5);
        queue.next_used = Wrapping(3);
        queue.num_added = Wrapping(2);
        queue.initialize(&mem).unwrap();

        let queue_state = queue.save();
        let serialized_data = bitcode::serialize(&queue_state).unwrap();

        let ca = QueueConstructorArgs {
            mem,
            is_activated: true,
        };
        let restored_state = bitcode::deserialize(&serialized_data).unwrap();
        let restored_queue = Queue::restore(ca, &restored_state).unwrap();

        assert_eq!(restored_queue.save(), queue_state);
        assert_eq!(restored_queue.next_avail, Wrapping(5));
        assert_eq!(restored_queue.next_used, Wrapping(3));
        assert_eq!(restored_queue.num_added, Wrapping(2));
        // The rings were resolved again, at the same places in the same memory.
        assert_eq!(restored_queue.desc_table, queue.desc_table);
        assert_eq!(restored_queue.avail_ring, queue.avail_ring);
        assert_eq!(*restored_queue.used_ring, *queue.used_ring);
    }

    #[test]
    fn test_virtio_device_state_serde() {
        let dummy = DummyDevice::new();
        let queues = [Queue::new(16), Queue::new(32)];

        let state = VirtioDeviceState::from_device(&dummy, &queues);
        let serialized_data = bitcode::serialize(&state).unwrap();

        let restored_state: VirtioDeviceState = bitcode::deserialize(&serialized_data).unwrap();
        assert_eq!(restored_state, state);
    }

    impl PartialEq for MmioTransport {
        fn eq(&self, other: &MmioTransport) -> bool {
            let self_dev_type = self.device().lock().unwrap().device_type();
            self.acked_features_select == other.acked_features_select &&
                self.features_select == other.features_select &&
                self.queue_select == other.queue_select &&
                self.device_status == other.device_status &&
                self.config_generation == other.config_generation &&
                self.interrupt.irq_status.load(Ordering::SeqCst) == other.interrupt.irq_status.load(Ordering::SeqCst) &&
                // Only checking equality of device type, actual device (de)ser is tested by that
                // device's tests.
                self_dev_type == other.device().lock().unwrap().device_type()
        }
    }

    fn generic_mmiotransport_persistence_test(
        mmio_transport: MmioTransport,
        interrupt: Arc<IrqTrigger>,
        mem: GuestMemoryMmap,
        device: Arc<Mutex<dyn VirtioDevice>>,
    ) {
        let transport_state = mmio_transport.save();
        let serialized_data = bitcode::serialize(&transport_state).unwrap();

        let restore_args = MmioTransportConstructorArgs {
            mem,
            interrupt,
            device,
            is_vhost_user: false,
        };
        let restored_state = bitcode::deserialize(&serialized_data).unwrap();
        let restored_mmio_transport =
            MmioTransport::restore(restore_args, &restored_state).unwrap();

        assert_eq!(restored_mmio_transport, mmio_transport);
    }

    fn create_default_block() -> (
        MmioTransport,
        Arc<IrqTrigger>,
        GuestMemoryMmap,
        Arc<Mutex<VirtioBlock>>,
    ) {
        let mem = default_mem();
        let interrupt = Arc::new(IrqTrigger::new());

        // Create backing file.
        let f = TempFile::new().unwrap();
        f.as_file().set_len(0x1000).unwrap();
        let block = default_block_with_path(
            f.as_path().to_str().unwrap().to_string(),
            FileEngineType::default(),
        );
        let block = Arc::new(Mutex::new(block));
        let mmio_transport =
            MmioTransport::new(mem.clone(), interrupt.clone(), block.clone(), false);

        (mmio_transport, interrupt, mem, block)
    }

    fn create_default_net() -> (
        MmioTransport,
        Arc<IrqTrigger>,
        GuestMemoryMmap,
        Arc<Mutex<Net>>,
    ) {
        let mem = default_mem();
        let interrupt = Arc::new(IrqTrigger::new());
        let net = Arc::new(Mutex::new(default_net()));
        let mmio_transport = MmioTransport::new(mem.clone(), interrupt.clone(), net.clone(), false);

        (mmio_transport, interrupt, mem, net)
    }

    fn default_vsock() -> (
        MmioTransport,
        Arc<IrqTrigger>,
        GuestMemoryMmap,
        Arc<Mutex<Vsock<VsockUnixBackend>>>,
    ) {
        let mem = default_mem();
        let interrupt = Arc::new(IrqTrigger::new());

        let guest_cid = 52;
        let mut temp_uds_path = TempFile::new().unwrap();
        // Remove the file so the path can be used by the socket.
        temp_uds_path.remove().unwrap();
        let uds_path = String::from(temp_uds_path.as_path().to_str().unwrap());
        let backend = VsockUnixBackend::new(guest_cid, uds_path).unwrap();

        let backend_metrics = backend.metrics.clone();
        let vsock = Arc::new(Mutex::new(
            Vsock::new(guest_cid, backend, backend_metrics).unwrap(),
        ));
        let mmio_transport =
            MmioTransport::new(mem.clone(), interrupt.clone(), vsock.clone(), false);

        (mmio_transport, interrupt, mem, vsock)
    }

    #[test]
    fn test_mmiotransport_restore_pending_interrupt() {
        use crate::devices::virtio::transport::mmio::{
            VIRTIO_MMIO_INT_CONFIG, VIRTIO_MMIO_INT_VRING,
        };

        for status in [
            0,
            VIRTIO_MMIO_INT_VRING,
            VIRTIO_MMIO_INT_CONFIG,
            VIRTIO_MMIO_INT_VRING | VIRTIO_MMIO_INT_CONFIG,
        ] {
            let mem = default_mem();
            let device = Arc::new(Mutex::new(DummyDevice::new()));
            let source = MmioTransport::new(
                mem.clone(),
                Arc::new(IrqTrigger::new()),
                device.clone(),
                false,
            );
            source.interrupt.irq_status.store(status, Ordering::SeqCst);
            let state = source.save();

            // A fresh eventfd models a restore with no interrupt pending in KVM.
            let interrupt = Arc::new(IrqTrigger::new());
            let restored = MmioTransport::restore(
                MmioTransportConstructorArgs {
                    mem,
                    interrupt: interrupt.clone(),
                    device,
                    is_vhost_user: false,
                },
                &state,
            )
            .unwrap();

            if status != 0 {
                assert_eq!(interrupt.irq_evt.read().unwrap(), 1);
            }
            assert_eq!(
                interrupt.irq_evt.read().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            assert_eq!(restored.save(), state);
        }
    }

    #[test]
    fn test_block_over_mmiotransport_persistence() {
        let (mmio_transport, interrupt, mem, block) = create_default_block();
        generic_mmiotransport_persistence_test(mmio_transport, interrupt, mem, block);
    }

    #[test]
    fn test_net_over_mmiotransport_persistence() {
        let (mmio_transport, interrupt, mem, net) = create_default_net();
        generic_mmiotransport_persistence_test(mmio_transport, interrupt, mem, net);
    }

    #[test]
    fn test_vsock_over_mmiotransport_persistence() {
        let (mmio_transport, interrupt, mem, vsock) = default_vsock();
        generic_mmiotransport_persistence_test(mmio_transport, interrupt, mem, vsock);
    }
}
