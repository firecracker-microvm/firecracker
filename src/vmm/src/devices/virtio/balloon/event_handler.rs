// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use event_manager::{EventOps, Events, MutEventSubscriber};
use vmm_sys_util::epoll::EventSet;

use super::report_balloon_event_fail;
use crate::devices::virtio::balloon::device::Balloon;
use crate::devices::virtio::device::VirtioDevice;
use crate::logger::{error, warn};

impl Balloon {
    const PROCESS_ACTIVATE: u32 = 0;
    const PROCESS_STATS_TIMER: u32 = 1;
    const PROCESS_VIRTQ_BASE: u32 = 2;

    fn register_runtime_events(&self, ops: &mut EventOps) {
        // Register every offered queue eventfd by slot index so that queue
        // roles can be resolved dynamically from negotiated features across
        // resets and renegotiations.
        for (idx, evt) in self.queue_evts.iter().enumerate() {
            let data = Self::PROCESS_VIRTQ_BASE
                + u32::try_from(idx).expect("balloon queue index fits in u32");
            if let Err(err) = ops.add(Events::with_data(evt, data, EventSet::IN)) {
                error!("Failed to register balloon queue {} event: {}", idx, err);
            }
        }
        if self.stats_enabled()
            && let Err(err) = ops.add(Events::with_data(
                &self.stats_timer,
                Self::PROCESS_STATS_TIMER,
                EventSet::IN,
            ))
        {
            error!("Failed to register stats timerfd event: {}", err);
        }
    }

    fn register_activate_event(&self, ops: &mut EventOps) {
        if let Err(err) = ops.add(Events::with_data(
            &self.activate_evt,
            Self::PROCESS_ACTIVATE,
            EventSet::IN,
        )) {
            error!("Failed to register activate event: {}", err);
        }
    }

    fn process_activate_event(&self, ops: &mut EventOps) {
        if let Err(err) = self.activate_evt.read() {
            error!("Failed to consume balloon activate event: {:?}", err);
        }
        self.register_runtime_events(ops);
        if let Err(err) = ops.remove(Events::with_data(
            &self.activate_evt,
            Self::PROCESS_ACTIVATE,
            EventSet::IN,
        )) {
            error!("Failed to un-register activate event: {}", err);
        }
    }
}

impl MutEventSubscriber for Balloon {
    fn process(&mut self, event: Events, ops: &mut EventOps) {
        let source = event.data();
        let event_set = event.event_set();
        let supported_events = EventSet::IN;

        if !supported_events.contains(event_set) {
            warn!(
                "Received unknown event: {:?} from source: {:?}",
                event_set, source
            );
            return;
        }

        if self.is_activated() {
            match source {
                Self::PROCESS_ACTIVATE => self.process_activate_event(ops),
                Self::PROCESS_STATS_TIMER => self
                    .process_stats_timer_event()
                    .unwrap_or_else(|e| report_balloon_event_fail(e, &self.metrics)),
                Self::PROCESS_VIRTQ_BASE.. => {
                    let queue_idx = (source - Self::PROCESS_VIRTQ_BASE) as usize;
                    if queue_idx < self.queue_evts.len() {
                        self.process_queue_event(queue_idx)
                            .unwrap_or_else(|e| report_balloon_event_fail(e, &self.metrics));
                    } else {
                        warn!("Balloon: Spurious event received: {:?}", source);
                    }
                }
            };
        } else {
            warn!(
                "Balloon: The device is not yet activated. Spurious event received: {:?}",
                source
            );
            if source == Self::PROCESS_ACTIVATE {
                let _ = self.activate_evt.read();
            } else if source == Self::PROCESS_STATS_TIMER {
                let _ = self.stats_timer.read();
            } else {
                self.drain_queue_events();
            }
        }
    }

    fn init(&mut self, ops: &mut EventOps) {
        // This function can be called during different points in the device lifetime:
        //  - shortly after device creation,
        //  - on device activation (is-activated already true at this point),
        //  - on device restore from snapshot.
        if self.is_activated() {
            self.register_runtime_events(ops);
        } else {
            self.register_activate_event(ops);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::sync::{Arc, Mutex};

    use event_manager::{EventManager, SubscriberOps};

    use super::*;
    use crate::align_up;
    use crate::arch::host_page_size;
    use crate::devices::virtio::balloon::test_utils::set_request;
    use crate::devices::virtio::balloon::{
        DEFLATE_INDEX, INFLATE_INDEX, STATS_INDEX, VIRTIO_BALLOON_F_FREE_PAGE_HINTING,
        VIRTIO_BALLOON_F_FREE_PAGE_REPORTING, VIRTIO_BALLOON_F_STATS_VQ, VIRTIO_BALLOON_S_MEMFREE,
    };
    use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
    use crate::devices::virtio::queue::VIRTQ_DESC_F_WRITE;
    use crate::devices::virtio::test_utils::{VirtQueue, default_interrupt, default_mem};
    use crate::logger::IncMetric;
    use crate::test_utils::single_region_mem;
    use crate::vstate::memory::{Bytes, GuestAddress};

    #[test]
    fn test_event_handler() {
        let mut event_manager = EventManager::new().unwrap();
        let mut balloon = Balloon::new(0, true, 10, false, false).unwrap();
        let avail = balloon.avail_features();
        balloon.set_acked_features(avail);
        let mem = default_mem();
        let interrupt = default_interrupt();
        let infq = VirtQueue::new(GuestAddress(0), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, infq.create_queue());
        balloon.set_queue(DEFLATE_INDEX, infq.create_queue());
        balloon.set_queue(STATS_INDEX, infq.create_queue());

        let balloon = Arc::new(Mutex::new(balloon));
        let _id = event_manager.add_subscriber(balloon.clone());

        // Push a queue event, use the inflate queue in this test.
        {
            let addr = 0x100;
            set_request(&infq, 0, addr, 4, 0);
            balloon.lock().unwrap().queue_evts[INFLATE_INDEX]
                .write(1)
                .unwrap();
        }

        // EventManager should report no events since balloon has only registered
        // its activation event so far (even though there is also a queue event pending).
        let ev_count = event_manager.run_with_timeout(50).unwrap();
        assert_eq!(ev_count, 0);

        // Manually force a queue event and check it's ignored pre-activation.
        {
            let b = balloon.lock().unwrap();
            // Artificially push event.
            b.queue_evts[INFLATE_INDEX].write(1).unwrap();
            // Process the pushed event.
            let ev_count = event_manager.run_with_timeout(50).unwrap();
            // Validate there was no queue operation.
            assert_eq!(ev_count, 0);
            assert_eq!(infq.used.idx.get(), 0);
        }

        // Now activate the device.
        balloon
            .lock()
            .unwrap()
            .activate(mem.clone(), interrupt)
            .unwrap();
        // Process the activate event.
        let ev_count = event_manager.run_with_timeout(50).unwrap();
        assert_eq!(ev_count, 1);

        // Handle the previously pushed queue event through EventManager.
        event_manager
            .run_with_timeout(100)
            .expect("Metrics event timeout or error.");
        // Make sure the data queue advanced.
        assert_eq!(infq.used.idx.get(), 1);
    }

    #[test]
    fn test_event_handler_declined_features_and_renegotiation() {
        let mut event_manager = EventManager::new().unwrap();
        let page_size = host_page_size() as u64;
        #[allow(clippy::cast_possible_truncation)]
        let page_size_u32 = page_size as u32;
        let safe_addr = align_up!(0x5000u64, page_size);
        let mem = single_region_mem(usize::try_from(safe_addr + page_size).unwrap());

        // Offer all optional features (5 queues total), but initially negotiate
        // only free page reporting so reporting maps densely to queue 2.
        // Use u16::MAX so the stats timer does not fire spuriously during the test.
        let mut balloon = Balloon::new(0, true, u16::MAX, true, true).unwrap();
        let initial_acked =
            (1u64 << VIRTIO_F_VERSION_1) | (1u64 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING);
        balloon.set_acked_features(initial_acked);

        let infq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let defq = VirtQueue::new(GuestAddress(0x1000), &mem, 16);
        let optq2 = VirtQueue::new(GuestAddress(0x2000), &mem, 16);
        balloon.set_queue(INFLATE_INDEX, infq.create_queue());
        balloon.set_queue(DEFLATE_INDEX, defq.create_queue());
        balloon.set_queue(2, optq2.create_queue());

        let balloon = Arc::new(Mutex::new(balloon));
        let _id = event_manager.add_subscriber(balloon.clone());

        balloon
            .lock()
            .unwrap()
            .activate(mem.clone(), default_interrupt())
            .unwrap();
        // Process activate event to register runtime events.
        assert_eq!(event_manager.run_with_timeout(50).unwrap(), 1);

        // Queue 2 must dispatch to free page reporting.
        set_request(&optq2, 0, safe_addr, page_size_u32, 0);
        balloon.lock().unwrap().queue_evts[2].write(1).unwrap();
        assert_eq!(event_manager.run_with_timeout(50).unwrap(), 1);
        assert_eq!(
            balloon
                .lock()
                .unwrap()
                .metrics
                .free_page_report_freed
                .count(),
            page_size
        );
        assert_eq!(optq2.used.idx.get(), 1);

        // Spurious event on unnegotiated queue 3 must be drained without spinning.
        balloon.lock().unwrap().queue_evts[3].write(1).unwrap();
        assert_eq!(event_manager.run_with_timeout(50).unwrap(), 1);
        assert_eq!(event_manager.run_with_timeout(0).unwrap(), 0);

        // Reset and renegotiate all optional features (stats=2, hinting=3, reporting=4).
        let statsq = VirtQueue::new(GuestAddress(0x2000), &mem, 16);
        let optq3 = VirtQueue::new(GuestAddress(0x3000), &mem, 16);
        let optq4 = VirtQueue::new(GuestAddress(0x4000), &mem, 16);
        {
            let mut b = balloon.lock().unwrap();
            assert!(b.reset());
            let all_acked = (1u64 << VIRTIO_F_VERSION_1)
                | (1u64 << VIRTIO_BALLOON_F_STATS_VQ)
                | (1u64 << VIRTIO_BALLOON_F_FREE_PAGE_HINTING)
                | (1u64 << VIRTIO_BALLOON_F_FREE_PAGE_REPORTING);
            b.set_acked_features(all_acked);
            b.set_queue(INFLATE_INDEX, infq.create_queue());
            b.set_queue(DEFLATE_INDEX, defq.create_queue());
            b.set_queue(STATS_INDEX, statsq.create_queue());
            b.set_queue(3, optq3.create_queue());
            b.set_queue(4, optq4.create_queue());
            b.activate(mem.clone(), default_interrupt()).unwrap();
            // Drain activate_evt since runtime events stay registered across reset.
            let _ = b.activate_evt.read();
        }

        // Queue 2 switched roles from reporting to stats.
        let mut stat_bytes = [0u8; 10];
        stat_bytes[..2].copy_from_slice(&VIRTIO_BALLOON_S_MEMFREE.to_le_bytes());
        stat_bytes[2..].copy_from_slice(&0xBEEF_u64.to_le_bytes());
        mem.write_slice(&stat_bytes, GuestAddress(safe_addr))
            .unwrap();
        set_request(&statsq, 0, safe_addr, 10, 0);
        balloon.lock().unwrap().queue_evts[2].write(1).unwrap();
        assert_eq!(event_manager.run_with_timeout(50).unwrap(), 1);
        {
            let mut b = balloon.lock().unwrap();
            assert_eq!(b.metrics.stats_updates_count.count(), 1);
            assert_eq!(b.latest_stats().unwrap().free_memory, Some(0xBEEF));
            assert_eq!(b.metrics.free_page_report_freed.count(), page_size);
        }

        // Queue 4 now handles free page reporting.
        set_request(&optq4, 0, safe_addr, page_size_u32, 0);
        balloon.lock().unwrap().queue_evts[4].write(1).unwrap();
        assert_eq!(event_manager.run_with_timeout(50).unwrap(), 1);
        assert_eq!(
            balloon
                .lock()
                .unwrap()
                .metrics
                .free_page_report_freed
                .count(),
            page_size * 2
        );

        // Queue 3 now handles free page hinting.
        let host_cmd = {
            let mut b = balloon.lock().unwrap();
            b.start_hinting(Default::default()).unwrap();
            let host_cmd = b.get_hinting_status().unwrap().host_cmd;
            mem.write_obj(host_cmd, GuestAddress(safe_addr)).unwrap();
            host_cmd
        };
        set_request(&optq3, 0, safe_addr, 4, VIRTQ_DESC_F_WRITE);
        balloon.lock().unwrap().queue_evts[3].write(1).unwrap();
        assert_eq!(event_manager.run_with_timeout(50).unwrap(), 1);
        assert_eq!(optq3.used.idx.get(), 1);
        {
            let b = balloon.lock().unwrap();
            assert_eq!(b.get_hinting_status().unwrap().guest_cmd, Some(host_cmd));
            assert_eq!(b.metrics.free_page_report_fails.count(), 0);
        }
    }
}
