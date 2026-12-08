// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! A device-generic worker thread for one virtio queue group.
//!
//! A *queue group* is the set of virtqueues that must be processed by the same thread because they
//! share mutable state. For virtio-block that is a single queue; for virtio-net it is the RX/TX
//! pair, because the TX path synchronously re-enters the RX path to service MMDS and both
//! directions mutate the same MMDS network stack.
//!
//! The split of responsibilities is:
//!
//! * [`QueueGroupWorker`] is the device-specific half. It owns its queues, queue eventfds and
//!   backend **by value**, so the borrow checker — rather than a convention or a lock — guarantees
//!   that only the worker thread touches the data path while the shell runs it.
//! * [`WorkerShell`] is the device-independent half that runs inside the thread: the lifecycle
//!   state machine plus the [`MutEventSubscriber`] glue.
//! * [`WorkerHandle`] is the VMM-side half: the control channel, the wake-up eventfd and the join
//!   handle.
//!
//! Threads are created once per queue group *before* activation and park until
//! [`WorkerHandle::start`] hands them their resources. On cold boot and snapshot restore they are
//! created before the VMM thread installs its seccomp filter; a hotplugged drive creates them at
//! runtime, which is why that filter allows `clone`.

use std::fmt::Debug;
use std::os::fd::RawFd;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use event_manager::{EventOps, Events, MutEventSubscriber, SubscriberOps};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::eventfd::EventFd;

use crate::EventManager;
use crate::logger::{error, warn};
use crate::seccomp::{BpfProgram, apply_filter};

/// Epoll token reserved for the worker's control eventfd.
///
/// Implementors of [`QueueGroupWorker`] must not use it for their own sources.
pub(crate) const CONTROL_TOKEN: u32 = u32::MAX;

/// Errors raised while spawning a queue-group worker thread. Talking to a spawned one cannot fail:
/// see [`WorkerHandle`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum WorkerError {
    /// Failed to spawn a queue group worker thread: {0}
    Spawn(std::io::Error),
}

/// Tokens from this one up, below [`CONTROL_TOKEN`], are for a device's own events on the VMM
/// event loop. An inline worker's events are registered next to them with their own tokens (see
/// [`register_inline_events`]), so a worker's tokens stay below.
pub(crate) const DEVICE_TOKENS: u32 = u32::MAX - 15;

/// Registers an inline worker's epoll sources on the VMM event loop, so that inline and threaded
/// mode watch the same list. The device forwards their events to the worker's
/// [`QueueGroupWorker::process`] as they are.
pub(crate) fn register_inline_events(ops: &mut EventOps, events: Vec<WorkerEvent>) {
    for event in events {
        assert!(
            event.token < DEVICE_TOKENS,
            "an inline worker event token must be below DEVICE_TOKENS"
        );
        if let Err(err) = ops.add(Events::with_data_raw(event.fd, event.token, event.events)) {
            error!(
                "Failed to register inline worker event {}: {err}",
                event.token
            );
        }
    }
}

/// One epoll source of a worker: the fd to watch, how, and the token [`QueueGroupWorker::process`]
/// receives for it.
#[derive(Debug)]
pub(crate) struct WorkerEvent {
    pub(crate) fd: RawFd,
    pub(crate) token: u32,
    pub(crate) events: EventSet,
}

/// The data-path half of one virtio queue group, owned exclusively by its worker thread.
///
/// Implementors hold their queues, queue eventfds and backend by value. While the shell runs the
/// worker, its thread is the only owner, so no interior locking is needed on the data path.
pub(crate) trait QueueGroupWorker: Send + Sized + Debug {
    /// The data-path resources this worker owns. They are handed back on reset so that the device
    /// can be activated again without rebuilding them.
    type Resources: Send + Debug;

    /// The epoll sources this worker watches while it runs. The shell registers them on every
    /// transition into `Running` and unregisters them on every transition out, both from this
    /// list, so it must not change while the worker runs. Only readable (`EventSet::IN`) wake-ups
    /// reach [`Self::process`].
    fn events(&self) -> Vec<WorkerEvent>;

    /// Handles one epoll event, identified by its token.
    fn process(&mut self, token: u32);

    /// Quiesces the data path so that a consistent snapshot can be taken, leaving everything the
    /// snapshot saves in the worker. Called before the worker is handed back to the device for the
    /// snapshot; the device saves from it, and starts it again when the VM resumes.
    fn prepare_save(&mut self);

    /// Processes every queue that may have pending work, without an epoll event.
    fn kick(&mut self);

    /// Marks dirty the queue pages this worker wrote since the last call.
    fn commit_dirty(&self);

    /// Quiesces the data path and hands the resources back for a later activation.
    fn into_resources(self) -> Self::Resources;

    /// Final quiesce before the thread exits: completes the pending work while the worker still
    /// holds the guest memory it targets, commits the dirty pages it wrote, and hands the
    /// resources back. The VMM commits before teardown and drops the resources without committing
    /// again, so anything written in between would otherwise go unrecorded. The device finishes
    /// the teardown, for example a backend flush, once every queue group is back.
    fn shutdown(self) -> Self::Resources;
}

/// The lifecycle state of a queue-group worker thread.
#[derive(Debug)]
enum WorkerState<W> {
    /// The thread is running but holds no resources: either not activated yet, or reset.
    Parked,
    /// The thread owns the resources and its epoll sources are registered. Boxed, because a worker
    /// is far larger than the other states.
    Running(Box<W>),
    /// The thread is about to exit.
    Finished,
}

/// The device-independent control vocabulary of a queue-group worker.
///
/// Every request that needs an answer carries its own reply `Sender`, so a reply can never be
/// delivered to the wrong requester and there is nothing to demultiplex on the VMM side.
enum LifecycleMsg<W: QueueGroupWorker> {
    /// Hand the resources over and start processing.
    Start(Box<W>),
    /// Quiesce the data path for a snapshot, hand the whole worker back and return to `Parked`.
    /// `Start` hands it over again.
    HandBack(Sender<Option<W>>),
    /// Process any pending queue work without waiting for an epoll event.
    Kick,
    /// Mark dirty the queue pages the worker wrote since the last call. Answered in every state;
    /// a parked thread holds no queues.
    CommitDirty(Sender<()>),
    /// Hand the resources back and return to `Parked`.
    Reset(Sender<Option<W::Resources>>),
    /// Tear the worker down, hand its resources back and exit the thread.
    Finish(Sender<Option<W::Resources>>),
}

/// The in-thread half of a queue-group worker: the lifecycle state machine and the epoll glue.
#[derive(Debug)]
pub(crate) struct WorkerShell<W: QueueGroupWorker> {
    state: WorkerState<W>,
    control_evt: EventFd,
    control_rx: Receiver<LifecycleMsg<W>>,
}

/// Blocks until a worker answers a request it was sent: requests return the reply channel
/// without waiting, so that a device can ask all its workers before it waits for any. The shell
/// answers every request in every state, so the only way to lose a reply is a dead thread.
fn wait<T>(reply: Receiver<T>) -> T {
    reply
        .recv()
        .expect("a queue group worker thread answers every request")
}

/// The VMM-side handle of a queue-group worker thread.
///
/// Talking to the thread cannot fail while the handle exists, so requests return no error. The
/// thread exits only on `Finish`, which [`finish_all`] sends as it consumes the handle, and a
/// thread that panics aborts the process. A failure would be a broken invariant, so it panics.
#[derive(Debug)]
pub(crate) struct WorkerHandle<W: QueueGroupWorker> {
    control_tx: Sender<LifecycleMsg<W>>,
    control_evt: EventFd,
    join: JoinHandle<()>,
    /// Clones of the group's queue eventfds, in queue order: the transport keeps writing to them
    /// after the originals moved into the worker.
    queue_evts: Vec<EventFd>,
}

impl<W: QueueGroupWorker + 'static> WorkerHandle<W> {
    /// Spawns a parked worker thread.
    ///
    /// `seccomp_filter` is mandatory rather than settable after the fact, so that a worker thread
    /// cannot end up unfiltered because a setter was forgotten.
    pub(crate) fn spawn(
        seccomp_filter: Arc<BpfProgram>,
        thread_name: String,
        queue_evts: Vec<EventFd>,
    ) -> Result<Self, WorkerError> {
        // One control eventfd, shared between the worker (which registers it on its epoll) and the
        // handle (which writes to it to wake the worker). Both refer to the same kernel object.
        let control_evt = EventFd::new(libc::EFD_NONBLOCK).map_err(WorkerError::Spawn)?;
        let handle_evt = control_evt.try_clone().map_err(WorkerError::Spawn)?;

        let (control_tx, control_rx) = channel::<LifecycleMsg<W>>();

        let join = thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                // Create the epoll instance first: `epoll_create1` is not in the worker filter.
                // Then lock the thread down, then enter the loop.
                let event_manager =
                    EventManager::new().expect("Failed to create the queue group worker epoll");

                if let Err(err) = apply_filter(&seccomp_filter) {
                    panic!("Failed to apply the seccomp filter on a queue group worker: {err}");
                }

                run_worker_loop::<W>(event_manager, control_evt, control_rx)
            })
            .map_err(WorkerError::Spawn)?;

        Ok(Self {
            control_tx,
            control_evt: handle_evt,
            join,
            queue_evts,
        })
    }

    /// Sends a control message and wakes the worker.
    fn send(&self, msg: LifecycleMsg<W>) {
        self.control_tx
            .send(msg)
            .expect("a queue group worker thread outlives its handle");
        // An eventfd write fails only if the counter would overflow; the thread resets it to zero
        // on every wake.
        self.control_evt
            .write(1)
            .expect("Failed to wake a queue group worker");
    }

    /// Sends a control message without waiting for the answer.
    fn ask<T>(&self, build: impl FnOnce(Sender<T>) -> LifecycleMsg<W>) -> Receiver<T> {
        let (reply_tx, reply_rx) = channel();
        self.send(build(reply_tx));
        reply_rx
    }

    /// The clone of the group's queue eventfd at `index`, for the transport.
    pub(crate) fn queue_evt(&self, index: usize) -> Option<&EventFd> {
        self.queue_evts.get(index)
    }

    /// Hands the data-path resources to the worker and starts processing.
    pub(crate) fn start(&self, worker: W) {
        self.send(LifecycleMsg::Start(Box::new(worker)));
    }

    /// Asks the worker to look for pending queue work. Does not change its state.
    pub(crate) fn kick(&self) {
        self.send(LifecycleMsg::Kick);
    }
}

/// Sends every worker the request `request` builds, then waits for every reply: all are asked
/// before any reply is awaited, so that they work in parallel. Returns one answer per worker, in
/// order.
fn ask_all<W: QueueGroupWorker + 'static, T>(
    handles: &[WorkerHandle<W>],
    request: impl Fn(Sender<T>) -> LifecycleMsg<W>,
) -> Vec<T> {
    let replies: Vec<_> = handles.iter().map(|handle| handle.ask(&request)).collect();
    replies.into_iter().map(wait).collect()
}

/// Hands every worker back for a snapshot, quiescing them in parallel.
pub(crate) fn hand_back_all<W: QueueGroupWorker + 'static>(
    handles: &[WorkerHandle<W>],
) -> Vec<Option<W>> {
    ask_all(handles, LifecycleMsg::HandBack)
}

/// Takes the resources of every worker back on reset, draining them in parallel.
pub(crate) fn reset_all<W: QueueGroupWorker + 'static>(
    handles: &[WorkerHandle<W>],
) -> Vec<Option<W::Resources>> {
    ask_all(handles, LifecycleMsg::Reset)
}

/// Commits the dirty pages of every worker in parallel.
pub(crate) fn commit_dirty_all<W: QueueGroupWorker + 'static>(handles: &[WorkerHandle<W>]) {
    ask_all(handles, LifecycleMsg::CommitDirty);
}

/// Tears every worker down and joins the threads. Every worker is asked before any thread is
/// joined, so that they drain in parallel. A running worker hands its resources back.
///
/// Teardown also runs from `Drop`, so unlike the other requests it skips a dead thread instead of
/// panicking.
pub(crate) fn finish_all<W: QueueGroupWorker + 'static>(
    handles: impl IntoIterator<Item = WorkerHandle<W>>,
) -> Vec<Option<W::Resources>> {
    let finishing: Vec<_> = handles
        .into_iter()
        .map(|handle| {
            let (reply_tx, reply) = channel();
            let finish = LifecycleMsg::Finish(reply_tx);
            if handle.control_tx.send(finish).is_ok() {
                handle
                    .control_evt
                    .write(1)
                    .expect("Failed to wake a queue group worker");
            }
            (reply, handle.join)
        })
        .collect();
    finishing
        .into_iter()
        .map(|(reply, join)| {
            // A dead thread dropped the reply sender, so this does not block.
            let resources = reply.recv().ok().flatten();
            join.join().unwrap_or_else(|_| {
                error!("A queue group worker thread panicked during teardown");
            });
            resources
        })
        .collect()
}

impl<W: QueueGroupWorker> WorkerShell<W> {
    /// Registers the worker's epoll sources. Called on every transition into `Running`.
    ///
    /// A failure panics: a worker that cannot watch its queues would be running and never serve
    /// them, leaving the guest's I/O stuck with nothing but one line in the log to show for it.
    fn register_worker_events(worker: &W, ops: &mut EventOps) {
        for event in worker.events() {
            assert_ne!(
                event.token, CONTROL_TOKEN,
                "a queue group worker event must not use the control token"
            );
            if let Err(err) = ops.add(Events::with_data_raw(event.fd, event.token, event.events)) {
                panic!(
                    "Failed to register queue group worker event {}: {err}",
                    event.token
                );
            }
        }
    }

    /// Unregisters them. Called on every transition out of `Running`.
    ///
    /// A failure panics too: a source left registered keeps waking a thread that no longer serves
    /// it, and the next start could not register it again.
    fn unregister_worker_events(worker: &W, ops: &mut EventOps) {
        for event in worker.events() {
            if let Err(err) = ops.remove(Events::with_data_raw(event.fd, event.token, event.events))
            {
                panic!(
                    "Failed to unregister queue group worker event {}: {err}",
                    event.token
                );
            }
        }
    }

    fn register_control_event(&self, ops: &mut EventOps) {
        // Every request reaches the worker through this eventfd. A worker that cannot watch it
        // would leave each later caller blocked forever on its reply, so do not carry on.
        ops.add(Events::with_data(
            &self.control_evt,
            CONTROL_TOKEN,
            EventSet::IN,
        ))
        .expect("Failed to register the queue group worker control event");
    }

    fn process_control_event(&mut self, ops: &mut EventOps) {
        // Epoll found the eventfd readable and this thread is its only reader, so the read cannot
        // fail; returning would leave the requests unanswered and their senders blocked forever.
        self.control_evt
            .read()
            .expect("Failed to read the queue group worker control event");

        while let Ok(msg) = self.control_rx.try_recv() {
            self.process_control_msg(msg, ops);
            if self.is_finished() {
                break;
            }
        }
    }

    fn process_control_msg(&mut self, msg: LifecycleMsg<W>, ops: &mut EventOps) {
        match msg {
            LifecycleMsg::Start(worker) => self.start(worker, ops),
            LifecycleMsg::HandBack(reply) => self.hand_back(&reply, ops),
            LifecycleMsg::Kick => {
                if let WorkerState::Running(worker) = &mut self.state {
                    worker.kick();
                }
            }
            LifecycleMsg::CommitDirty(reply) => {
                if let WorkerState::Running(worker) = &self.state {
                    worker.commit_dirty();
                }
                if reply.send(()).is_err() {
                    error!("Failed to answer a queue group worker dirty commit");
                }
            }
            LifecycleMsg::Reset(reply) => self.reset(&reply, ops),
            LifecycleMsg::Finish(reply) => self.finish(&reply, ops),
        }
    }

    fn start(&mut self, worker: Box<W>, ops: &mut EventOps) {
        // The device starts a worker only on a parked thread; any other start would drop the
        // worker it carries, or the one already running.
        assert!(
            matches!(self.state, WorkerState::Parked),
            "a queue group worker can only be started on a parked thread"
        );

        Self::register_worker_events(&worker, ops);
        self.state = WorkerState::Running(worker);
    }

    /// Takes the running worker out of the thread and unregisters its events, leaving the thread
    /// parked. A parked or finished thread has no worker to give.
    fn take_running(&mut self, ops: &mut EventOps) -> Option<Box<W>> {
        match std::mem::replace(&mut self.state, WorkerState::Parked) {
            WorkerState::Running(worker) => {
                Self::unregister_worker_events(&worker, ops);
                Some(worker)
            }
            WorkerState::Parked => None,
            WorkerState::Finished => {
                self.state = WorkerState::Finished;
                None
            }
        }
    }

    fn hand_back(&mut self, reply: &Sender<Option<W>>, ops: &mut EventOps) {
        let worker = self.take_running(ops).map(|mut worker| {
            worker.prepare_save();
            *worker
        });
        if reply.send(worker).is_err() {
            error!("Failed to hand the queue group worker back to the device");
        }
    }

    fn reset(&mut self, reply: &Sender<Option<W::Resources>>, ops: &mut EventOps) {
        let resources = self.take_running(ops).map(|worker| worker.into_resources());
        if reply.send(resources).is_err() {
            error!("Failed to hand the resources back to the device on reset");
        }
    }

    fn finish(&mut self, reply: &Sender<Option<W::Resources>>, ops: &mut EventOps) {
        let resources = self.take_running(ops).map(|worker| worker.shutdown());
        self.state = WorkerState::Finished;
        if reply.send(resources).is_err() {
            error!("Failed to hand the resources back to the device on finish");
        }
    }

    fn is_finished(&self) -> bool {
        matches!(self.state, WorkerState::Finished)
    }
}

impl<W: QueueGroupWorker> MutEventSubscriber for WorkerShell<W> {
    fn process(&mut self, event: Events, ops: &mut EventOps) {
        let token = event.data();
        let event_set = event.event_set();

        // TODO: also check for errors. Pending high level discussions on how we want to handle
        // errors in devices.
        if !EventSet::IN.contains(event_set) {
            warn!(
                "A queue group worker received an unsupported event set {event_set:?} on token \
                 {token}"
            );
            return;
        }

        if token == CONTROL_TOKEN {
            self.process_control_event(ops);
            return;
        }

        match &mut self.state {
            WorkerState::Running(worker) => worker.process(token),
            _ => warn!("A queue group worker is not running, dropping the event on token {token}"),
        }
    }

    fn init(&mut self, ops: &mut EventOps) {
        self.register_control_event(ops);
    }
}

/// Runs the worker thread's event loop until it is told to finish.
fn run_worker_loop<W: QueueGroupWorker + 'static>(
    mut event_manager: EventManager,
    control_evt: EventFd,
    control_rx: Receiver<LifecycleMsg<W>>,
) {
    // The `Mutex` here only satisfies `EventManager`'s subscriber type. It is thread-local to the
    // worker and never contended, so it is not a hot-path lock.
    let shell = Arc::new(Mutex::new(WorkerShell {
        state: WorkerState::Parked,
        control_evt,
        control_rx,
    }));
    let subscriber: Arc<Mutex<dyn MutEventSubscriber>> = shell.clone();
    event_manager.add_subscriber(subscriber);

    loop {
        if let Err(err) = event_manager.run() {
            error!("Queue group worker event loop error: {err:?}");
        }
        if shell
            .lock()
            .expect("Poisoned queue group worker lock")
            .is_finished()
        {
            break;
        }
    }

    // Drop the `EventManager` first so it releases the subscriber clone it holds; only then does
    // the `Arc` reach a strong count of one.
    drop(event_manager);
    let shell = Arc::try_unwrap(shell)
        .expect("Queue group worker references outlived the event loop")
        .into_inner()
        .expect("Poisoned queue group worker lock");
    assert!(matches!(shell.state, WorkerState::Finished));
}

#[cfg(test)]
pub(crate) mod tests {
    use std::os::fd::AsRawFd;
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::Duration;

    use super::*;

    /// Counts the lifecycle callbacks the shell made, so a test can assert on transitions without
    /// needing a real device backend.
    #[derive(Debug, Default)]
    pub(crate) struct MockCounters {
        pub processed: AtomicU32,
        pub prepared_save: AtomicU32,
        pub kicked: AtomicU32,
        pub committed_dirty: AtomicU32,
        pub shut_down: AtomicU32,
    }

    /// A [`QueueGroupWorker`] with no backend at all, used to test the generic shell.
    #[derive(Debug)]
    pub(crate) struct MockWorker {
        counters: Arc<MockCounters>,
    }

    /// What a reset hands back. The mock has no backend, so there is nothing in it.
    #[derive(Debug)]
    pub(crate) struct MockResources;

    impl QueueGroupWorker for MockWorker {
        type Resources = MockResources;

        fn events(&self) -> Vec<WorkerEvent> {
            Vec::new()
        }

        fn process(&mut self, _token: u32) {
            self.counters.processed.fetch_add(1, Ordering::Relaxed);
        }

        fn prepare_save(&mut self) {
            self.counters.prepared_save.fetch_add(1, Ordering::Relaxed);
        }

        fn kick(&mut self) {
            self.counters.kicked.fetch_add(1, Ordering::Relaxed);
        }

        fn commit_dirty(&self) {
            self.counters
                .committed_dirty
                .fetch_add(1, Ordering::Relaxed);
        }

        fn into_resources(self) -> MockResources {
            MockResources
        }

        fn shutdown(self) -> MockResources {
            self.counters.shut_down.fetch_add(1, Ordering::Relaxed);
            MockResources
        }
    }

    /// Where two workers meet: each one that arrives waits for the other. A caller that asks one
    /// worker and waits for its answer before asking the next leaves the first waiting alone,
    /// which times out and is recorded.
    #[derive(Debug, Default)]
    struct Rendezvous {
        arrived: Mutex<u32>,
        met: Condvar,
        timed_out: AtomicBool,
    }

    impl Rendezvous {
        fn meet(&self) {
            let mut arrived = self.arrived.lock().unwrap();
            *arrived += 1;
            let round_end = arrived.div_ceil(2) * 2;
            self.met.notify_all();
            let (_arrived, wait) = self
                .met
                .wait_timeout_while(arrived, Duration::from_secs(5), |n| *n < round_end)
                .unwrap();
            if wait.timed_out() {
                self.timed_out.store(true, Ordering::Relaxed);
            }
        }
    }

    /// A worker whose lifecycle callbacks each wait at a [`Rendezvous`] shared with a second one.
    #[derive(Debug)]
    struct RendezvousWorker {
        rendezvous: Arc<Rendezvous>,
    }

    impl QueueGroupWorker for RendezvousWorker {
        type Resources = MockResources;

        fn events(&self) -> Vec<WorkerEvent> {
            Vec::new()
        }

        fn process(&mut self, _token: u32) {}

        fn prepare_save(&mut self) {
            self.rendezvous.meet();
        }

        fn kick(&mut self) {}

        fn commit_dirty(&self) {
            self.rendezvous.meet();
        }

        fn into_resources(self) -> MockResources {
            self.rendezvous.meet();
            MockResources
        }

        fn shutdown(self) -> MockResources {
            self.rendezvous.meet();
            MockResources
        }
    }

    #[test]
    fn test_requests_reach_every_worker_before_waiting() {
        let rendezvous = Arc::new(Rendezvous::default());
        let worker = || RendezvousWorker {
            rendezvous: rendezvous.clone(),
        };
        let handles: Vec<_> = (0..2)
            .map(|idx| {
                let handle = WorkerHandle::<RendezvousWorker>::spawn(
                    Arc::new(vec![]),
                    format!("fc_q{idx}"),
                    Vec::new(),
                )
                .unwrap();
                handle.start(worker());
                handle
            })
            .collect();

        // Each request meets both workers inside their callbacks, so it completes without a
        // timeout only if both workers were asked before either answer was awaited.
        let held = hand_back_all(&handles);
        for (handle, held) in handles.iter().zip(held) {
            handle.start(held.unwrap());
        }
        commit_dirty_all(&handles);
        // Two hand-backs and two dirty commits, each pair met inside the callbacks.
        assert_eq!(*rendezvous.arrived.lock().unwrap(), 4);
        assert!(matches!(reset_all(&handles).as_slice(), [Some(_), Some(_)]));
        for handle in &handles {
            handle.start(worker());
        }
        assert!(matches!(finish_all(handles).as_slice(), [Some(_), Some(_)]));
        assert!(!rendezvous.timed_out.load(Ordering::Relaxed));
    }

    /// Tears one worker down, as `finish_all` does for a device's.
    fn finish<W: QueueGroupWorker + 'static>(handle: WorkerHandle<W>) -> Option<W::Resources> {
        finish_all([handle]).pop().unwrap()
    }

    /// Spawns a mock worker thread and returns its handle plus the shared counters.
    fn spawn_mock() -> (WorkerHandle<MockWorker>, Arc<MockCounters>) {
        let counters = Arc::new(MockCounters::default());
        let handle = WorkerHandle::<MockWorker>::spawn(
            Arc::new(vec![]),
            "fc_q0_mock".to_string(),
            Vec::new(),
        )
        .unwrap();
        (handle, counters)
    }

    #[test]
    #[should_panic(expected = "Failed to register the queue group worker control event")]
    fn test_control_event_registration_failure() {
        let (_control_tx, control_rx) = channel::<LifecycleMsg<MockWorker>>();
        let shell = Arc::new(Mutex::new(WorkerShell {
            state: WorkerState::Parked,
            control_evt: EventFd::new(libc::EFD_NONBLOCK).unwrap(),
            control_rx,
        }));
        let mut event_manager = EventManager::new().unwrap();
        event_manager.add_subscriber(shell.clone());
        // The second registration of the same eventfd fails.
        event_manager.add_subscriber(shell);
    }

    /// A worker that watches one fd.
    #[derive(Debug)]
    struct FdWorker(RawFd);

    impl QueueGroupWorker for FdWorker {
        type Resources = ();

        fn events(&self) -> Vec<WorkerEvent> {
            vec![WorkerEvent {
                fd: self.0,
                token: 0,
                events: EventSet::IN,
            }]
        }

        fn process(&mut self, _token: u32) {}

        fn prepare_save(&mut self) {}

        fn kick(&mut self) {}

        fn commit_dirty(&self) {}

        fn into_resources(self) {}

        fn shutdown(self) {}
    }

    /// Watches one fd on the event loop it is added to, so that registering the same fd on that
    /// loop again fails.
    struct FdSquatter(RawFd);

    impl MutEventSubscriber for FdSquatter {
        fn process(&mut self, _: Events, _: &mut EventOps) {}

        fn init(&mut self, ops: &mut EventOps) {
            ops.add(Events::with_data_raw(self.0, 0, EventSet::IN))
                .unwrap();
        }
    }

    /// A device that registers a given event list as its inline worker's, and records the worker
    /// tokens it is handed back.
    struct InlineDevice {
        evts: Vec<(EventFd, u32)>,
        seen: Vec<u32>,
    }

    impl MutEventSubscriber for InlineDevice {
        fn process(&mut self, event: Events, _: &mut EventOps) {
            let token = event.data();
            let (evt, _) = self.evts.iter().find(|(_, t)| *t == token).unwrap();
            evt.read().unwrap();
            self.seen.push(token);
        }

        fn init(&mut self, ops: &mut EventOps) {
            let events = self
                .evts
                .iter()
                .map(|(evt, token)| WorkerEvent {
                    fd: evt.as_raw_fd(),
                    token: *token,
                    events: EventSet::IN,
                })
                .collect();
            register_inline_events(ops, events);
        }
    }

    #[test]
    fn test_register_inline_events() {
        // Every event in the list is watched, with its own token, so
        // an inline device sees exactly what its worker declares.
        let device = Arc::new(Mutex::new(InlineDevice {
            evts: vec![
                (EventFd::new(libc::EFD_NONBLOCK).unwrap(), 0),
                (EventFd::new(libc::EFD_NONBLOCK).unwrap(), 7),
            ],
            seen: Vec::new(),
        }));
        let mut event_manager = EventManager::new().unwrap();
        event_manager.add_subscriber(device.clone());

        device.lock().unwrap().evts[1].0.write(1).unwrap();
        assert_eq!(event_manager.run_with_timeout(50).unwrap(), 1);
        assert_eq!(device.lock().unwrap().seen, vec![7]);
        device.lock().unwrap().evts[0].0.write(1).unwrap();
        assert_eq!(event_manager.run_with_timeout(50).unwrap(), 1);
        assert_eq!(device.lock().unwrap().seen, vec![7, 0]);
    }

    #[test]
    #[should_panic(expected = "Failed to register queue group worker event")]
    fn test_worker_event_registration_failure() {
        // A worker that cannot watch its queue would be running and never serve it, so the
        // thread stops instead of entering `Running`.
        let queue_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let (control_tx, control_rx) = channel::<LifecycleMsg<FdWorker>>();
        let control_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let shell = Arc::new(Mutex::new(WorkerShell {
            state: WorkerState::Parked,
            control_evt: control_evt.try_clone().unwrap(),
            control_rx,
        }));
        let mut event_manager = EventManager::new().unwrap();
        let queue_fd = queue_evt.as_raw_fd();
        event_manager.add_subscriber(Arc::new(Mutex::new(FdSquatter(queue_fd))));
        event_manager.add_subscriber(shell);

        control_tx
            .send(LifecycleMsg::Start(Box::new(FdWorker(queue_fd))))
            .unwrap();
        control_evt.write(1).unwrap();
        event_manager.run().unwrap();
    }

    /// A worker that breaks the [`QueueGroupWorker::events`] contract: each call returns the next of
    /// two fds.
    #[derive(Debug)]
    struct ShiftingWorker {
        fds: [RawFd; 2],
        calls: AtomicU32,
    }

    impl QueueGroupWorker for ShiftingWorker {
        type Resources = ();

        fn events(&self) -> Vec<WorkerEvent> {
            let call = self.calls.fetch_add(1, Ordering::Relaxed);
            vec![WorkerEvent {
                fd: self.fds[usize::try_from(call % 2).unwrap()],
                token: 0,
                events: EventSet::IN,
            }]
        }

        fn process(&mut self, _token: u32) {}

        fn prepare_save(&mut self) {}

        fn kick(&mut self) {}

        fn commit_dirty(&self) {}

        fn into_resources(self) {}

        fn shutdown(self) {}
    }

    #[test]
    #[should_panic(expected = "Failed to unregister queue group worker event")]
    fn test_worker_event_unregistration_failure() {
        // A source the thread cannot unregister would keep waking it once parked, and the next
        // start could not register it again, so the thread stops.
        let registered = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let never_registered = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let (control_tx, control_rx) = channel::<LifecycleMsg<ShiftingWorker>>();
        let control_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let shell = Arc::new(Mutex::new(WorkerShell {
            state: WorkerState::Parked,
            control_evt: control_evt.try_clone().unwrap(),
            control_rx,
        }));
        let mut event_manager = EventManager::new().unwrap();
        event_manager.add_subscriber(shell);

        let worker = ShiftingWorker {
            fds: [registered.as_raw_fd(), never_registered.as_raw_fd()],
            calls: AtomicU32::new(0),
        };
        let (reply_tx, _reply_rx) = channel();
        control_tx
            .send(LifecycleMsg::Start(Box::new(worker)))
            .unwrap();
        control_tx.send(LifecycleMsg::HandBack(reply_tx)).unwrap();
        control_evt.write(1).unwrap();
        event_manager.run().unwrap();
    }

    #[test]
    fn test_worker_lifecycle_transitions() {
        let (handle, counters) = spawn_mock();

        // Requests that need the resources are answered even while the thread is parked, rather
        // than blocking the VMM thread forever.
        assert!(handle.ask(LifecycleMsg::HandBack).recv().unwrap().is_none());
        assert!(handle.ask(LifecycleMsg::Reset).recv().unwrap().is_none());

        handle.start(MockWorker {
            counters: counters.clone(),
        });
        // `hand_back` round-trips, so by the time it returns the `start` before it has been
        // handled.
        let worker = handle.ask(LifecycleMsg::HandBack).recv().unwrap().unwrap();
        assert_eq!(counters.prepared_save.load(Ordering::Relaxed), 1);

        // While the device holds the worker, the thread is parked: a second hand-back finds
        // nothing, and does not quiesce twice.
        assert!(handle.ask(LifecycleMsg::HandBack).recv().unwrap().is_none());
        assert_eq!(counters.prepared_save.load(Ordering::Relaxed), 1);

        // Starting it again, as the VM resumes, lets the kick through.
        handle.start(worker);
        handle.kick();
        // Reset hands the resources back and returns the thread to `Parked`. It round-trips too,
        // so the start and the kick have been processed by then.
        assert!(handle.ask(LifecycleMsg::Reset).recv().unwrap().is_some());
        assert_eq!(counters.kicked.load(Ordering::Relaxed), 1);
        assert!(handle.ask(LifecycleMsg::HandBack).recv().unwrap().is_none());

        assert!(finish(handle).is_none());
        // The worker was reset before teardown, so there was nothing left to shut down.
        assert_eq!(counters.shut_down.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[should_panic(expected = "a queue group worker thread")]
    fn test_worker_second_start_stops_the_thread() {
        let (handle, counters) = spawn_mock();
        handle.start(MockWorker {
            counters: counters.clone(),
        });

        // A second start would drop a worker, so the thread panics instead, and the device's
        // next request panics too rather than finding a worker silently missing.
        handle.start(MockWorker {
            counters: counters.clone(),
        });
        wait(handle.ask(LifecycleMsg::HandBack));
    }

    #[test]
    fn test_worker_kick_does_not_restart() {
        let (handle, counters) = spawn_mock();
        handle.start(MockWorker {
            counters: counters.clone(),
        });
        let _worker = handle.ask(LifecycleMsg::HandBack).recv().unwrap().unwrap();

        // A kick arriving while the device holds the worker for a snapshot finds a parked thread,
        // and must not start anything on it.
        handle.kick();
        assert!(handle.ask(LifecycleMsg::HandBack).recv().unwrap().is_none());
        assert_eq!(counters.kicked.load(Ordering::Relaxed), 0);

        assert!(finish(handle).is_none());
        assert_eq!(counters.shut_down.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_worker_commit_dirty_in_every_state() {
        let (handle, counters) = spawn_mock();

        // A parked thread holds no queues: answered, nothing committed.
        handle.ask(LifecycleMsg::CommitDirty).recv().unwrap();
        assert_eq!(counters.committed_dirty.load(Ordering::Relaxed), 0);

        // A running worker commits its own queues without leaving `Running`.
        handle.start(MockWorker {
            counters: counters.clone(),
        });
        handle.ask(LifecycleMsg::CommitDirty).recv().unwrap();
        assert_eq!(counters.committed_dirty.load(Ordering::Relaxed), 1);
        handle.kick();
        assert!(handle.ask(LifecycleMsg::Reset).recv().unwrap().is_some());
        assert_eq!(counters.kicked.load(Ordering::Relaxed), 1);

        finish(handle);
    }

    /// A worker whose snapshot quiesce panics, taking its thread down.
    #[derive(Debug)]
    struct PanicWorker;

    impl QueueGroupWorker for PanicWorker {
        type Resources = ();

        fn events(&self) -> Vec<WorkerEvent> {
            Vec::new()
        }

        fn process(&mut self, _token: u32) {}

        fn prepare_save(&mut self) {
            panic!("quiesce failed");
        }

        fn kick(&mut self) {}

        fn commit_dirty(&self) {}

        fn into_resources(self) {}

        fn shutdown(self) {}
    }

    #[test]
    #[should_panic(expected = "a queue group worker thread")]
    fn test_worker_request_to_a_dead_thread_panics() {
        let handle = WorkerHandle::<PanicWorker>::spawn(
            Arc::new(vec![]),
            "fc_q0_panic".to_string(),
            Vec::new(),
        )
        .unwrap();
        handle.start(PanicWorker);

        // The thread dies answering the hand-back, so waiting for the reply panics instead of
        // blocking forever.
        wait(handle.ask(LifecycleMsg::HandBack));
    }

    #[test]
    fn test_worker_finish_after_the_thread_died() {
        let handle = WorkerHandle::<PanicWorker>::spawn(
            Arc::new(vec![]),
            "fc_q0_panic".to_string(),
            Vec::new(),
        )
        .unwrap();
        handle.start(PanicWorker);

        // The thread dies answering the hand-back; finishing it afterwards reports nothing back
        // instead of panicking.
        drop(handle.ask(LifecycleMsg::HandBack));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !handle.join.is_finished() {
            assert!(
                std::time::Instant::now() < deadline,
                "the worker thread did not exit"
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert!(finish(handle).is_none());
    }

    #[test]
    fn test_worker_finish_shuts_a_running_worker_down() {
        let (handle, counters) = spawn_mock();
        handle.start(MockWorker {
            counters: counters.clone(),
        });
        // It hands its resources back as the thread exits.
        assert!(finish(handle).is_some());
        assert_eq!(counters.shut_down.load(Ordering::Relaxed), 1);
    }

    /// A worker that counts the epoll events it receives on one eventfd.
    #[derive(Debug)]
    struct EventWorker {
        evt: EventFd,
        counters: Arc<MockCounters>,
    }

    impl QueueGroupWorker for EventWorker {
        type Resources = ();

        fn events(&self) -> Vec<WorkerEvent> {
            vec![WorkerEvent {
                fd: self.evt.as_raw_fd(),
                token: 7,
                events: EventSet::IN,
            }]
        }

        fn process(&mut self, token: u32) {
            assert_eq!(token, 7);
            self.evt.read().unwrap();
            self.counters.processed.fetch_add(1, Ordering::Relaxed);
        }

        fn prepare_save(&mut self) {}

        fn kick(&mut self) {}

        fn commit_dirty(&self) {}

        fn into_resources(self) {}

        fn shutdown(self) {}
    }

    #[test]
    fn test_worker_serves_its_events() {
        let counters = Arc::new(MockCounters::default());
        let evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        let notify = evt.try_clone().unwrap();
        let handle = WorkerHandle::<EventWorker>::spawn(
            Arc::new(vec![]),
            "fc_q0_event".to_string(),
            Vec::new(),
        )
        .unwrap();
        handle.start(EventWorker {
            evt,
            counters: counters.clone(),
        });
        let processed = || counters.processed.load(Ordering::Relaxed);
        let wait_for = |n| {
            for _ in 0..500 {
                if processed() == n {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(processed(), n);
        };

        // A running worker is woken through epoll by its own sources, with the token it declared.
        notify.write(1).unwrap();
        wait_for(1);

        // Handed back, it no longer watches them: a notification waits for the next start.
        let worker = handle.ask(LifecycleMsg::HandBack).recv().unwrap().unwrap();
        notify.write(1).unwrap();
        handle.ask(LifecycleMsg::CommitDirty).recv().unwrap();
        assert_eq!(processed(), 1);
        handle.start(worker);
        wait_for(2);
        finish(handle);
    }
}
