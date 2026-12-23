// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::thread;

use event_manager::{EventOps, Events, MutEventSubscriber, SubscriberOps};
use vmm::logger::{ProcessTimeReporter, error_unrestricted, info_unrestricted, warn_unrestricted};
use vmm::rpc_interface::{
    ApiRequest, ApiResponse, BuildMicrovmFromRequestsError, PrebootApiController,
    RuntimeApiController, VmmAction, VmmActionError, VmmData,
};
use vmm::seccomp::BpfThreadMap;
use vmm::vmm_config::instance_info::{InstanceInfo, VmState};
use vmm::{EventManager, FcExitCode, Vmm};
use vmm_sys_util::epoll::EventSet;
use vmm_sys_util::eventfd::EventFd;

use super::api_server::{ApiServer, HttpServer, ServerError};

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ApiServerError {
    /// Failed to build MicroVM: {0}.
    BuildMicroVmError(BuildMicrovmFromRequestsError),
    /// MicroVM stopped with an error: {0:?}
    MicroVMStoppedWithError(FcExitCode),
    /// Failed to open the API socket at: {0}. Check that it is not already used.
    FailedToBindSocket(String),
    /// Failed to bind and run the HTTP server: {0}
    FailedToBindAndRunHttpServer(ServerError),
    /// Failed to build MicroVM from Json: {0}
    BuildFromJson(crate::BuildFromJsonError),
    /// Missing vmm seccomp filter
    MissingSeccompFilter,
    /// Failed to install vmm seccomp filter: {0}
    SeccompFilter(vmm::seccomp::InstallationError),
}

#[derive(Debug)]
struct ApiServerAdapter {
    api_event_fd: EventFd,
    from_api: Receiver<ApiRequest>,
    to_api: Sender<ApiResponse>,
    controller: RuntimeApiController,
    request: Option<ApiRequest>,
}

impl ApiServerAdapter {
    /// Runs the vmm to completion, while any arising control events are deferred
    /// to a `RuntimeApiController`.
    fn run_microvm(
        api_event_fd: EventFd,
        from_api: Receiver<ApiRequest>,
        to_api: Sender<ApiResponse>,
        vmm: Arc<Mutex<Vmm>>,
        event_manager: &mut EventManager,
    ) -> Result<(), ApiServerError> {
        let api_adapter = Arc::new(Mutex::new(Self {
            api_event_fd,
            from_api,
            to_api,
            controller: RuntimeApiController::new(vmm.clone()),
            request: None,
        }));
        event_manager.add_subscriber(api_adapter.clone());
        loop {
            // The microVM is paused after a `Pause` request, from the start if it was
            // restored without being resumed, or after a guest panic with `panic_action: pause`.
            let paused = vmm.lock().expect("Poisoned lock").instance_info.state == VmState::Paused;
            let request = if paused {
                // Only wait for an API request. The device emulation is implicitly paused
                // since `event_manager.run()` is not called: device fds (virtqueue
                // notifications, tap, rate limiters, timers) are not polled. Things like the
                // metric flush timerfd handling are frozen as well (an explicit
                // `FlushMetrics` request still goes through).
                Some(
                    api_adapter
                        .lock()
                        .expect("Poisoned lock")
                        .wait_for_request(),
                )
            } else {
                // Run the device emulation, which an API request can interrupt.
                event_manager
                    .run()
                    .expect("EventManager events driver fatal error");
                api_adapter.lock().expect("Poisoned lock").request.take()
            };
            if let Some(request) = request {
                let is_stale_resume = Self::is_stale_running_resume(
                    paused,
                    &request,
                    &vmm.lock().expect("Poisoned lock").instance_info.state,
                );
                if is_stale_resume {
                    // `request` arrived in the same `epoll_wait` batch as a `pvpanic_evt`
                    // that transitioned the VM to `Paused`. Because `ApiServer` is
                    // synchronous and `epoll_wait` returned before `Vmm::process` ran, the
                    // client sent `Resume` while the VM was still `Running`; linearize it
                    // as a no-op before the panic pause instead of silently undoing it.
                    api_adapter
                        .lock()
                        .expect("Poisoned lock")
                        .send_response(Ok(VmmData::Empty));
                } else {
                    api_adapter
                        .lock()
                        .expect("Poisoned lock")
                        .handle_request(*request, event_manager);
                }
            }

            let mut locked_vmm = vmm.lock().expect("Poisoned lock");
            locked_vmm.complete_hotplug_removals(event_manager);

            match locked_vmm.shutdown_exit_code() {
                Some(FcExitCode::Ok) => break,
                Some(exit_code) => return Err(ApiServerError::MicroVMStoppedWithError(exit_code)),
                None => continue,
            }
        }
        Ok(())
    }

    /// Returns whether a request dequeued from `event_manager.run()` is a stale `Resume`
    /// issued while the VM was `Running` that raced a panic-induced pause in the same
    /// `epoll_wait` batch.
    fn is_stale_running_resume(
        was_paused: bool,
        request: &VmmAction,
        current_state: &VmState,
    ) -> bool {
        !was_paused && matches!(request, VmmAction::Resume) && *current_state == VmState::Paused
    }

    /// Sends a response back to the API server thread.
    fn send_response(&self, response: Result<VmmData, VmmActionError>) {
        self.to_api
            .send(Box::new(response))
            .map_err(|_| ())
            .expect("one-shot channel closed");
    }

    /// Handles an API request and sends the response.
    fn handle_request(&mut self, req_action: VmmAction, event_manager: &mut EventManager) {
        // The main event loop does this after each iteration, but the guest may have
        // acknowledged a removal since. Complete it before handling the request, so that the
        // request does not act on a device that is going away.
        self.controller.complete_hotplug_removals(event_manager);

        let response = self.controller.handle_request(req_action, event_manager);
        self.send_response(response);
    }

    /// Waits for an API request, without running the event loop.
    fn wait_for_request(&mut self) -> ApiRequest {
        let request = self.from_api.recv().expect("Error receiving API request.");
        // The API thread notifies `api_event_fd` for every request. Consume the notification
        // of this one, or the event loop would see it once it runs again. It is safe to
        // expect() because this eventfd is blocking and the API thread always writes it.
        self.api_event_fd
            .read()
            .expect("VMM: Failed to read the API event_fd");
        request
    }
}
impl MutEventSubscriber for ApiServerAdapter {
    /// Handle a read event (EPOLLIN).
    fn process(&mut self, event: Events, _: &mut EventOps) {
        let source = event.fd();
        let event_set = event.event_set();

        if source == self.api_event_fd.as_raw_fd() && event_set == EventSet::IN {
            let _ = self.api_event_fd.read();
            match self.from_api.try_recv() {
                Ok(api_request) => {
                    self.request = Some(api_request);
                }
                Err(TryRecvError::Empty) => {
                    warn_unrestricted!("Got a spurious notification from api thread");
                }
                Err(TryRecvError::Disconnected) => {
                    panic!("The channel's sending half was disconnected. Cannot receive data.");
                }
            };
        } else {
            error_unrestricted!("Spurious EventManager event for handler: ApiServerAdapter");
        }
    }

    fn init(&mut self, ops: &mut EventOps) {
        if let Err(err) = ops.add(Events::new(&self.api_event_fd, EventSet::IN)) {
            error_unrestricted!("Failed to register activate event: {}", err);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_with_api(
    seccomp_filters: &mut BpfThreadMap,
    config_json: Option<String>,
    bind_path: PathBuf,
    instance_info: InstanceInfo,
    process_time_reporter: ProcessTimeReporter,
    boot_timer_enabled: bool,
    pci_enabled: bool,
    api_payload_limit: usize,
    mmds_size_limit: usize,
    metadata_json: Option<&str>,
) -> Result<(), ApiServerError> {
    // FD to notify of API events. This is a blocking eventfd by design.
    // It is used in the config/pre-boot loop which is a simple blocking loop
    // which only consumes API events.
    let api_event_fd = EventFd::new(libc::EFD_SEMAPHORE).expect("Cannot create API Eventfd.");
    // FD used to signal API thread to stop/shutdown.
    let api_kill_switch = EventFd::new(libc::EFD_NONBLOCK).expect("Cannot create API kill switch.");

    // Channels for both directions between Vmm and Api threads.
    let (to_vmm, from_api) = channel();
    let (to_api, from_vmm) = channel();

    let to_vmm_event_fd = api_event_fd
        .try_clone()
        .expect("Failed to clone API event FD");
    let api_seccomp_filter = seccomp_filters
        .remove("api")
        .expect("Missing seccomp filter for API thread.");

    let mut server = match HttpServer::new(&bind_path) {
        Ok(s) => s,
        Err(ServerError::IOError(inner)) if inner.kind() == std::io::ErrorKind::AddrInUse => {
            let sock_path = bind_path.display().to_string();
            return Err(ApiServerError::FailedToBindSocket(sock_path));
        }
        Err(err) => {
            return Err(ApiServerError::FailedToBindAndRunHttpServer(err));
        }
    };
    info_unrestricted!("Listening on API socket ({bind_path:?}).");

    let api_kill_switch_clone = api_kill_switch
        .try_clone()
        .expect("Failed to clone API kill switch");

    server
        .add_kill_switch(api_kill_switch_clone)
        .expect("Cannot add HTTP server kill switch");

    // Start the separate API thread.
    let api_thread = thread::Builder::new()
        .name("fc_api".to_owned())
        .spawn(move || {
            ApiServer::new(to_vmm, from_vmm, to_vmm_event_fd).run(
                server,
                process_time_reporter,
                &api_seccomp_filter,
                api_payload_limit,
            );
        })
        .expect("API thread spawn failed.");

    let mut event_manager = EventManager::new().expect("Unable to create EventManager");

    // Create the firecracker metrics object responsible for periodically printing metrics.
    let firecracker_metrics = Arc::new(Mutex::new(super::metrics::PeriodicMetrics::new()));
    event_manager.add_subscriber(firecracker_metrics.clone());

    // Configure, build and start the microVM.
    let build_result = match config_json {
        Some(json) => super::build_microvm_from_json(
            seccomp_filters,
            &mut event_manager,
            json,
            instance_info,
            boot_timer_enabled,
            pci_enabled,
            mmds_size_limit,
            metadata_json,
        )
        .map_err(ApiServerError::BuildFromJson),
        None => PrebootApiController::build_microvm_from_requests(
            seccomp_filters,
            &mut event_manager,
            instance_info,
            &from_api,
            &to_api,
            &api_event_fd,
            boot_timer_enabled,
            pci_enabled,
            mmds_size_limit,
            metadata_json,
        )
        .map_err(ApiServerError::BuildMicroVmError),
    };

    // INVARIANT: seccomp must be applied before entering the event loop.
    // No guest-facing operations may occur between builder return and filter installation.
    let result = build_result.and_then(|vmm| {
        vmm::seccomp::apply_filter(
            seccomp_filters
                .get("vmm")
                .ok_or(ApiServerError::MissingSeccompFilter)?,
        )
        .map_err(ApiServerError::SeccompFilter)?;

        firecracker_metrics
            .lock()
            .expect("Poisoned lock")
            .start(super::metrics::WRITE_METRICS_PERIOD_MS);

        ApiServerAdapter::run_microvm(api_event_fd, from_api, to_api, vmm, &mut event_manager)
    });

    api_kill_switch.write(1).unwrap();
    // This call to thread::join() should block until the API thread has processed the
    // shutdown-internal and returns from its function.
    api_thread.join().expect("Api thread should join");

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_stale_running_resume() {
        assert!(ApiServerAdapter::is_stale_running_resume(
            false,
            &VmmAction::Resume,
            &VmState::Paused,
        ));
        // A Resume received after the VM was already paused must not be suppressed.
        assert!(!ApiServerAdapter::is_stale_running_resume(
            true,
            &VmmAction::Resume,
            &VmState::Paused,
        ));
        // A Resume while still Running goes through normal Vmm::resume_vm() handling.
        assert!(!ApiServerAdapter::is_stale_running_resume(
            false,
            &VmmAction::Resume,
            &VmState::Running,
        ));
        // Non-Resume requests in the same epoll batch still run normally.
        assert!(!ApiServerAdapter::is_stale_running_resume(
            false,
            &VmmAction::Pause,
            &VmState::Paused,
        ));
        assert!(!ApiServerAdapter::is_stale_running_resume(
            false,
            &VmmAction::GetVmInstanceInfo,
            &VmState::Paused,
        ));
    }
}
