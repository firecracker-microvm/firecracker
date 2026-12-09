// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Defines state and support structures for persisting Vsock devices and backends.

use std::fmt::Debug;

use serde::{Deserialize, Serialize};

use super::*;
use crate::devices::virtio::device::{DeviceState, VirtioDeviceType};
use crate::devices::virtio::persist::VirtioDeviceState;
use crate::devices::virtio::queue::FIRECRACKER_MAX_QUEUE_SIZE;
use crate::snapshot::Persist;
use crate::vstate::memory::GuestMemoryMmap;

/// The Vsock serializable state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VsockState {
    /// The vsock backend state.
    pub backend: VsockBackendState,
    /// The vsock frontend state.
    pub frontend: VsockFrontendState,
}

/// The Vsock frontend serializable state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VsockFrontendState {
    /// Context Identifier.
    pub cid: u64,
    pub virtio_state: VirtioDeviceState,
    /// Whether a `TRANSPORT_RESET_EVENT` published to the guest's event queue
    /// is still awaiting the driver's acknowledgment. RX delivery stays gated
    /// until the guest acks, so a restored device must resume with the same
    /// gate state the source device had.
    pub pending_event_ack: bool,
}

/// The Vsock Unix Backend serializable state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VsockBackendState {
    /// The path for the UDS socket.
    pub uds_path: String,
    /// The last used host-side port.
    pub local_port_last: u32,
}

/// A helper structure that holds the constructor arguments for VsockUnixBackend
#[derive(Debug)]
pub struct VsockConstructorArgs<B> {
    /// Pointer to guest memory.
    pub mem: GuestMemoryMmap,
    /// The vsock Unix Backend.
    pub backend: B,
}

/// A helper structure that holds the constructor arguments for VsockUnixBackend
#[derive(Debug)]
pub struct VsockUdsConstructorArgs {
    /// cid available in VsockFrontendState.
    pub cid: u64,
}

impl Persist<'_> for VsockUnixBackend {
    type State = VsockBackendState;
    type ConstructorArgs = VsockUdsConstructorArgs;
    type Error = VsockUnixBackendError;

    fn save(&self) -> Self::State {
        VsockBackendState {
            uds_path: self.host_sock_path.clone(),
            local_port_last: self.local_port_last,
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        state: &Self::State,
    ) -> Result<Self, Self::Error> {
        let mut backend = Self::new(constructor_args.cid, state.uds_path.clone())?;
        backend.local_port_last = state.local_port_last;
        Ok(backend)
    }
}

impl<B> Persist<'_> for Vsock<B>
where
    B: VsockBackend + 'static + Debug,
{
    type State = VsockFrontendState;
    type ConstructorArgs = VsockConstructorArgs<B>;
    type Error = VsockError;

    fn save(&self) -> Self::State {
        VsockFrontendState {
            cid: self.cid(),
            virtio_state: VirtioDeviceState::from_device(self, &self.queues),
            pending_event_ack: self.pending_event_ack,
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        state: &Self::State,
    ) -> Result<Self, Self::Error> {
        // Restore queues.
        let queues = state
            .virtio_state
            .build_queues_checked(
                &constructor_args.mem,
                VirtioDeviceType::Vsock,
                defs::VSOCK_NUM_QUEUES,
                FIRECRACKER_MAX_QUEUE_SIZE,
            )
            .map_err(VsockError::VirtioState)?;

        let metrics = constructor_args.backend.metrics();
        let mut vsock = Self::with_queues(state.cid, constructor_args.backend, queues, metrics)?;

        vsock.acked_features = state.virtio_state.acked_features;
        vsock.avail_features = state.virtio_state.avail_features;
        vsock.device_state = DeviceState::Inactive;
        vsock.pending_event_ack = state.pending_event_ack;
        Ok(vsock)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashSet;
    use std::io::Read;
    use std::os::unix::net::UnixListener;

    use vmm_sys_util::epoll::EventSet;
    use vmm_sys_util::tempdir::TempDir;

    use super::device::AVAIL_FEATURES;
    use super::*;
    use crate::devices::virtio::device::VirtioDevice;
    use crate::devices::virtio::queue::VIRTQ_DESC_F_WRITE;
    use crate::devices::virtio::test_utils::{VirtQueue as GuestQ, default_interrupt};
    use crate::devices::virtio::vsock::defs::uapi;
    use crate::devices::virtio::vsock::device::{EVQ_INDEX, VIRTIO_VSOCK_EVENT_TRANSPORT_RESET};
    use crate::devices::virtio::vsock::packet::{VSOCK_PKT_HDR_SIZE, VsockPacketHeader};
    use crate::devices::virtio::vsock::test_utils::{TestBackend, TestContext};
    use crate::logger::IncMetric;
    use crate::test_utils::single_region_mem;
    use crate::utils::byte_order;
    use crate::vstate::memory::{Bytes, GuestAddress};

    impl Persist<'_> for TestBackend {
        type State = VsockBackendState;
        type ConstructorArgs = VsockUdsConstructorArgs;
        type Error = VsockUnixBackendError;

        fn save(&self) -> Self::State {
            VsockBackendState {
                uds_path: "test".to_owned(),
                local_port_last: 0xdeadbeef,
            }
        }

        fn restore(_: Self::ConstructorArgs, _state: &Self::State) -> Result<Self, Self::Error> {
            Ok(TestBackend::new())
        }
    }

    #[test]
    fn test_persist_pending_event_ack() {
        // The RX gate must survive a save/restore cycle: a restored device must keep
        // gating RX while a TRANSPORT_RESET ack is outstanding, and must not gate RX
        // when none is.
        let mut ctx = TestContext::new();
        for armed in [false, true] {
            ctx.device.pending_event_ack = armed;
            let state = ctx.device.save();
            assert_eq!(state.pending_event_ack, armed);

            let restored = Vsock::restore(
                VsockConstructorArgs {
                    mem: ctx.mem.clone(),
                    backend: TestBackend::new(),
                },
                &state,
            )
            .unwrap();
            assert_eq!(restored.pending_event_ack, armed);
        }
    }

    #[test]
    fn test_snapshot_resets_guest_connection_with_queued_response() {
        check_snapshot_reset(false);
    }

    #[test]
    fn test_snapshot_resets_before_previous_event_ack() {
        check_snapshot_reset(true);
    }

    fn check_snapshot_reset(pending_event_ack: bool) {
        const CID: u64 = 3;
        const HOST_PORT: u32 = 52;
        const GUEST_PORT: u32 = 1234;

        let dir = TempDir::new().unwrap();
        let path = dir.as_path().join("vsock");
        let listener =
            UnixListener::bind(dir.as_path().join(format!("vsock_{HOST_PORT}"))).unwrap();
        listener.set_nonblocking(true).unwrap();
        let backend = VsockUnixBackend::new(CID, path.to_str().unwrap().to_owned()).unwrap();
        let metrics = backend.metrics();
        let mem = single_region_mem(1 << 20);
        let [rx, tx, event] = [0x1_0000, 0x2_0000, 0x3_0000]
            .map(|addr| GuestQ::new(GuestAddress(addr), &mem, FIRECRACKER_MAX_QUEUE_SIZE));
        let queues = vec![rx.create_queue(), tx.create_queue(), event.create_queue()];
        let mut device = Vsock::with_queues(CID, backend, queues, metrics).unwrap();
        device.activate(mem.clone(), default_interrupt()).unwrap();

        // Leave room for the response and the subsequent reset on the RX queue.
        for i in 0..2u16 {
            rx.dtable[usize::from(i)].set(
                0x4_0000 + u64::from(i) * 0x1000,
                VSOCK_PKT_HDR_SIZE,
                VIRTQ_DESC_F_WRITE,
                0,
            );
            rx.avail.ring[usize::from(i)].set(i);
        }
        rx.avail.idx.set(2);
        let event_addr = GuestAddress(0x5_0000);
        event.dtable[0].set(event_addr.0, 4, VIRTQ_DESC_F_WRITE, 0);
        event.avail.ring[0].set(0);
        event.avail.idx.set(1);
        mem.write_obj(u32::MAX, event_addr).unwrap();

        let mut request = VsockPacketHeader::default();
        request
            .set_type(uapi::VSOCK_TYPE_STREAM)
            .set_op(uapi::VSOCK_OP_REQUEST)
            .set_dst_cid(uapi::VSOCK_HOST_CID)
            .set_src_cid(CID)
            .set_dst_port(HOST_PORT)
            .set_src_port(GUEST_PORT);
        tx.dtable[0].set(0x6_0000, VSOCK_PKT_HDR_SIZE, 0, 0);
        tx.avail.ring[0].set(0);
        tx.avail.idx.set(1);
        mem.write_obj(request, GuestAddress(0x6_0000)).unwrap();
        device.process_tx().unwrap();
        let (mut host, _) = listener.accept().unwrap();
        host.set_nonblocking(true).unwrap();
        device.process_rx().unwrap();
        assert_eq!(rx.used.idx.get(), 1);

        device.pending_event_ack = pending_event_ack;
        device.prepare_save();
        assert!(device.pending_event_ack);
        assert_eq!(device.metrics.snapshot_resets_pending.count(), 0);
        let check_rx = || {
            assert_eq!(rx.used.idx.get(), 2);
            for (i, op) in [(0, uapi::VSOCK_OP_RESPONSE), (1, uapi::VSOCK_OP_RST)] {
                rx.check_used_elem(i, i, VSOCK_PKT_HDR_SIZE);
                let addr = GuestAddress(rx.dtable[usize::from(i)].addr.get());
                let hdr: VsockPacketHeader = mem.read_obj(addr).unwrap();
                assert_eq!(hdr.op(), op);
                assert_eq!(
                    (hdr.src_cid(), hdr.src_port()),
                    (uapi::VSOCK_HOST_CID, HOST_PORT)
                );
                assert_eq!((hdr.dst_cid(), hdr.dst_port()), (CID, GUEST_PORT));
            }
        };
        check_rx();
        let frontend = device.save();
        let backend = device.backend().save();
        // Snapshot preparation closes the source VM's host endpoint, even before restore.
        assert_eq!(host.read(&mut [0]).unwrap(), 0);
        drop(device);
        std::fs::remove_file(path).unwrap();

        let backend =
            VsockUnixBackend::restore(VsockUdsConstructorArgs { cid: CID }, &backend).unwrap();
        let mut restored = Vsock::restore(
            VsockConstructorArgs {
                mem: mem.clone(),
                backend,
            },
            &frontend,
        )
        .unwrap();
        restored.activate(mem.clone(), default_interrupt()).unwrap();
        restored.kick();

        // Check the guest-visible RX ring both before and after acknowledging the separate
        // event queue. In either order the RST must follow the RESPONSE for the same socket.
        check_rx();
        assert_eq!(event.used.idx.get(), 1);
        assert_eq!(
            mem.read_obj::<u32>(event_addr).unwrap(),
            VIRTIO_VSOCK_EVENT_TRANSPORT_RESET
        );
        assert!(restored.pending_event_ack);
        restored.queue_events[EVQ_INDEX].write(1).unwrap();
        restored.handle_evq_event(EventSet::IN);
        assert!(!restored.pending_event_ack);
        check_rx();
    }

    #[test]
    fn test_snapshot_reports_pending_resets_when_rx_buffers_run_out() {
        check_snapshot_reset_buffers(true);
    }

    #[test]
    fn test_snapshot_resets_exactly_fill_rx_queue() {
        check_snapshot_reset_buffers(false);
    }

    fn check_snapshot_reset_buffers(deliver_responses: bool) {
        const CID: u64 = 3;
        const HOST_PORT: u32 = 53;
        const GUEST_PORTS: [u32; 2] = [1234, 1235];

        let dir = TempDir::new().unwrap();
        let path = dir.as_path().join("vsock");
        let listener =
            UnixListener::bind(dir.as_path().join(format!("vsock_{HOST_PORT}"))).unwrap();
        listener.set_nonblocking(true).unwrap();
        let backend = VsockUnixBackend::new(CID, path.to_str().unwrap().to_owned()).unwrap();
        let metrics = backend.metrics();
        let mem = single_region_mem(1 << 20);
        let [rx, tx, event] = [0x1_0000, 0x2_0000, 0x3_0000]
            .map(|addr| GuestQ::new(GuestAddress(addr), &mem, FIRECRACKER_MAX_QUEUE_SIZE));
        let queues = vec![rx.create_queue(), tx.create_queue(), event.create_queue()];
        let mut device = Vsock::with_queues(CID, backend, queues, metrics).unwrap();
        device.activate(mem.clone(), default_interrupt()).unwrap();

        // Delivering both responses leaves one slot for two resets. Otherwise
        // the resets replace the pending responses and exactly fill both slots.
        let slots = if deliver_responses { 3u16 } else { 2 };
        for i in 0..slots {
            rx.dtable[usize::from(i)].set(
                0x4_0000 + u64::from(i) * 0x1000,
                VSOCK_PKT_HDR_SIZE,
                VIRTQ_DESC_F_WRITE,
                0,
            );
            rx.avail.ring[usize::from(i)].set(i);
        }
        rx.avail.idx.set(slots);
        let event_addr = GuestAddress(0x5_0000);
        event.dtable[0].set(event_addr.0, 4, VIRTQ_DESC_F_WRITE, 0);
        event.avail.ring[0].set(0);
        event.avail.idx.set(1);
        mem.write_obj(u32::MAX, event_addr).unwrap();

        for (slot, guest_port) in GUEST_PORTS.into_iter().enumerate() {
            let mut request = VsockPacketHeader::default();
            request
                .set_type(uapi::VSOCK_TYPE_STREAM)
                .set_op(uapi::VSOCK_OP_REQUEST)
                .set_dst_cid(uapi::VSOCK_HOST_CID)
                .set_src_cid(CID)
                .set_dst_port(HOST_PORT)
                .set_src_port(guest_port);
            let slot = u16::try_from(slot).unwrap();
            tx.dtable[usize::from(slot)].set(
                0x6_0000 + u64::from(slot) * 0x1000,
                VSOCK_PKT_HDR_SIZE,
                0,
                0,
            );
            tx.avail.ring[usize::from(slot)].set(slot);
            mem.write_obj(request, GuestAddress(0x6_0000 + u64::from(slot) * 0x1000))
                .unwrap();
        }
        tx.avail.idx.set(2);
        device.process_tx().unwrap();
        let mut hosts = Vec::new();
        for _ in 0..2 {
            let (host, _) = listener.accept().unwrap();
            host.set_nonblocking(true).unwrap();
            hosts.push(host);
        }
        if deliver_responses {
            device.process_rx().unwrap();
            assert_eq!(rx.used.idx.get(), 2);
        }

        device.prepare_save();
        assert_eq!(rx.used.idx.get(), slots);
        let first_reset = if deliver_responses { 2 } else { 0 };
        let mut ports = HashSet::from(GUEST_PORTS);
        for i in first_reset..slots {
            rx.check_used_elem(i, i, VSOCK_PKT_HDR_SIZE);
            let addr = GuestAddress(rx.dtable[usize::from(i)].addr.get());
            let hdr: VsockPacketHeader = mem.read_obj(addr).unwrap();
            assert_eq!(hdr.op(), uapi::VSOCK_OP_RST);
            assert!(ports.remove(&hdr.dst_port()));
        }
        let pending = !ports.is_empty();
        assert_eq!(
            device.metrics.snapshot_resets_pending.count(),
            u64::from(pending)
        );
        assert_eq!(device.backend().has_pending_rx(), pending);
        drop(hosts);
    }

    #[test]
    fn test_persist_uds_backend() {
        let ctx = TestContext::new();
        let device_features = AVAIL_FEATURES;
        let driver_features: u64 = AVAIL_FEATURES | 1 | (1 << 32);
        let device_pages = [
            (device_features & 0xffff_ffff) as u32,
            (device_features >> 32) as u32,
        ];
        let driver_pages = [
            (driver_features & 0xffff_ffff) as u32,
            (driver_features >> 32) as u32,
        ];

        // Test serialization
        // Save backend and device state separately.
        let state = VsockState {
            backend: ctx.device.backend().save(),
            frontend: ctx.device.save(),
        };

        let serialized_data = bitcode::serialize(&state).unwrap();

        let restored_state: VsockState = bitcode::deserialize(&serialized_data).unwrap();
        let mut restored_device = Vsock::restore(
            VsockConstructorArgs {
                mem: ctx.mem.clone(),
                backend: {
                    assert_eq!(restored_state.backend.uds_path, "test".to_owned());
                    assert_eq!(restored_state.backend.local_port_last, 0xdeadbeef);
                    TestBackend::new()
                },
            },
            &restored_state.frontend,
        )
        .unwrap();

        assert_eq!(restored_device.device_type(), VirtioDeviceType::Vsock);
        assert_eq!(restored_device.avail_features_by_page(0), device_pages[0]);
        assert_eq!(restored_device.avail_features_by_page(1), device_pages[1]);
        assert_eq!(restored_device.avail_features_by_page(2), 0);

        restored_device.ack_features_by_page(0, driver_pages[0]);
        restored_device.ack_features_by_page(1, driver_pages[1]);
        restored_device.ack_features_by_page(2, 0);
        restored_device.ack_features_by_page(0, !driver_pages[0]);
        assert_eq!(
            restored_device.acked_features(),
            device_features & driver_features
        );

        // Validate config_as_bytes returns the CID in little-endian.
        let config = restored_device.config_as_bytes();
        assert_eq!(config.len(), 8);
        assert_eq!(byte_order::read_le_u64(config), ctx.cid);
    }
}
