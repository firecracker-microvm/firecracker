// Copyright 2022 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::undocumented_unsafe_blocks,
    // Not everything is used by both binaries
    dead_code
)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::ptr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use userfaultfd::{Error, Event, Uffd};
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

// This is the same with the one used in src/vmm.
/// This describes the mapping between Firecracker base virtual address and offset in the
/// buffer or file backend for a guest memory region. It is used to tell an external
/// process/thread where to populate the guest memory data for this range.
///
/// E.g. Guest memory contents for a region of `size` bytes can be found in the backend
/// at `offset` bytes from the beginning, and should be copied/populated into `base_host_address`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GuestRegionMapping {
    /// Base host virtual address where the guest memory contents for this region
    /// should be copied/populated.
    pub base_host_virt_addr: u64,
    /// Region size.
    pub size: usize,
    /// Offset in the backend file/buffer where the region contents are.
    pub offset: u64,
    /// The configured page size for this memory region.
    pub page_size: usize,
}

impl GuestRegionMapping {
    fn contains(&self, fault_page_addr: u64) -> bool {
        fault_page_addr >= self.base_host_virt_addr
            && fault_page_addr < self.base_host_virt_addr + self.size as u64
    }
}

#[derive(Debug)]
pub struct UffdHandler {
    pub mem_regions: Vec<GuestRegionMapping>,
    pub page_size: usize,
    backing_buffer: *const u8,
    uffd: Uffd,
}

impl UffdHandler {
    fn try_get_mappings_and_files(
        stream: &UnixStream,
    ) -> Result<(String, Vec<File>), std::io::Error> {
        let mut message_buf = vec![0u8; 1024];
        // Firecracker sends one or two fds, see `Runtime::run`.
        let mut fds = [-1; 2];
        let mut iovecs = [libc::iovec {
            iov_base: message_buf.as_mut_ptr().cast::<c_void>(),
            iov_len: message_buf.len(),
        }];
        // SAFETY: `iovecs` points into `message_buf`, which outlives the call.
        let (bytes_read, fd_count) = unsafe { stream.recv_with_fds(&mut iovecs, &mut fds)? };
        message_buf.resize(bytes_read, 0);
        let files = fds[..fd_count]
            .iter()
            // SAFETY: the kernel just installed these fds; nobody else owns them.
            .map(|&fd| unsafe { File::from_raw_fd(fd) })
            .collect();

        // We do not expect to receive non-UTF-8 data from Firecracker, so this is probably
        // an error we can't recover from. Just immediately abort
        let body = String::from_utf8(message_buf.clone()).unwrap_or_else(|_| {
            panic!(
                "Received body is not a utf-8 valid string. Raw bytes received: {message_buf:#?}"
            )
        });
        Ok((body, files))
    }

    fn get_mappings_and_files(stream: &UnixStream) -> (String, Vec<File>) {
        // Sometimes, reading from the stream succeeds but we don't receive any
        // descriptor. We don't really have a good understanding why this is
        // happening, but let's try to be a bit more robust and retry a few times
        // before we declare defeat.
        for _ in 1..=5 {
            match Self::try_get_mappings_and_files(stream) {
                Ok((body, files)) if !files.is_empty() => {
                    return (body, files);
                }
                Ok((body, _)) => {
                    println!(
                        "Didn't receive any fd over socket. We received: '{body}'. Retrying..."
                    );
                }
                Err(err) => {
                    println!("Could not get fds and mapping from Firecracker: {err}. Retrying...");
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        panic!("Could not get fds and mappings after 5 retries");
    }

    /// Serves page faults on `uffd` for the regions described by `body`, from the memory file
    /// mapped at `backing_buffer`, `size` bytes long.
    pub fn new(body: &str, uffd: File, backing_buffer: *const u8, size: usize) -> Self {
        let mappings = serde_json::from_str::<Vec<GuestRegionMapping>>(body).unwrap_or_else(|_| {
            panic!("Cannot deserialize memory mappings. Received body: {body}")
        });
        let memsize: usize = mappings.iter().map(|r| r.size).sum();
        // Page size is the same for all memory regions, so just grab the first one
        let first_mapping = mappings.first().unwrap_or_else(|| {
            panic!(
                "Cannot get the first mapping. Mappings size is {}. Received body: {body}",
                mappings.len()
            )
        });
        let page_size = first_mapping.page_size;

        // Make sure memory size matches backing data size.
        assert_eq!(memsize, size);
        assert!(page_size.is_power_of_two());

        let uffd = unsafe { Uffd::from_raw_fd(uffd.into_raw_fd()) };

        Self {
            mem_regions: mappings,
            page_size,
            backing_buffer,
            uffd,
        }
    }

    pub fn read_event(&mut self) -> Result<Option<Event>, Error> {
        self.uffd.read_event()
    }

    pub fn unregister_range(&mut self, start: *mut c_void, end: *mut c_void) {
        assert!(
            (start as usize).is_multiple_of(self.page_size)
                && (end as usize).is_multiple_of(self.page_size)
                && end > start
        );
        // SAFETY: start and end are valid and provided by UFFD
        let len = unsafe { end.offset_from_unsigned(start) };
        self.uffd
            .unregister(start, len)
            .expect("range should be valid");
    }

    pub fn serve_pf(&mut self, addr: *mut u8, len: usize) -> bool {
        // Find the start of the page that the current faulting address belongs to.
        let dst = (addr as usize & !(self.page_size - 1)) as *mut libc::c_void;
        let fault_page_addr = dst as u64;

        for region in self.mem_regions.iter() {
            if region.contains(fault_page_addr) {
                return self.populate_from_file(region, fault_page_addr, len);
            }
        }

        panic!(
            "Could not find addr: {:?} within guest region mappings.",
            addr
        );
    }

    fn populate_from_file(&self, region: &GuestRegionMapping, dst: u64, len: usize) -> bool {
        let offset = dst - region.base_host_virt_addr;
        let src = self.backing_buffer as u64 + region.offset + offset;

        unsafe {
            match self.uffd.copy(src as *const _, dst as *mut _, len, true) {
                // Make sure the UFFD copied some bytes.
                Ok(value) => assert!(value > 0),
                // Catch EAGAIN errors, which occur when a `remove` event lands in the UFFD
                // queue while we're processing `pagefault` events.
                // The weird cast is because the `bytes_copied` field is based on the
                // `uffdio_copy->copy` field, which is a signed 64 bit integer, and if something
                // goes wrong, it gets set to a -errno code. However, uffd-rs always casts this
                // value to an unsigned `usize`, which scrambled the errno.
                Err(Error::PartiallyCopied(bytes_copied))
                    if bytes_copied == 0 || bytes_copied == (-libc::EAGAIN) as usize =>
                {
                    return false;
                }
                Err(Error::CopyFailed(errno))
                    if std::io::Error::from(errno).raw_os_error().unwrap() == libc::EEXIST => {}
                Err(e) => {
                    panic!("Uffd copy failed: {e:?}");
                }
            }
        };

        true
    }
}

/// Whether `file` is the guest memory memfd rather than a userfaultfd. A memfd is a regular
/// file; a userfaultfd is an anonymous inode, which has no file type.
fn is_memfd(file: &File) -> bool {
    file.metadata().is_ok_and(|meta| meta.is_file())
}

#[derive(Debug)]
pub struct Runtime {
    stream: UnixStream,
    /// The snapshot memory file page faults are populated from; none when the handler is the
    /// memory backend of a boot.
    backing_file: Option<File>,
    backing_memory: *mut u8,
    backing_memory_size: usize,
    uffds: HashMap<i32, UffdHandler>,
    /// The guest memory memfd, when Firecracker shares it (`SharedMemfd` on restore, or
    /// `machine-config.mem_backend` at boot). These example handlers only hold on to it.
    memfd: Option<File>,
}

impl Runtime {
    pub fn new(stream: UnixStream, backing_file: Option<File>) -> Self {
        let mut backing_memory = ptr::null_mut();
        let mut backing_memory_size = 0;
        if let Some(backing_file) = &backing_file {
            let file_meta = backing_file
                .metadata()
                .expect("can not get backing file metadata");
            backing_memory_size = file_meta.len() as usize;
            // # Safety:
            // File size and fd are valid
            let ret = unsafe {
                libc::mmap(
                    ptr::null_mut(),
                    backing_memory_size,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE | libc::MAP_POPULATE,
                    backing_file.as_raw_fd(),
                    0,
                )
            };
            if ret == libc::MAP_FAILED {
                panic!("mmap on backing file failed");
            }
            backing_memory = ret.cast();
        }

        Self {
            stream,
            backing_file,
            backing_memory,
            backing_memory_size,
            uffds: HashMap::default(),
            memfd: None,
        }
    }

    fn peer_process_credentials(&self) -> libc::ucred {
        let mut creds: libc::ucred = libc::ucred {
            pid: 0,
            gid: 0,
            uid: 0,
        };
        let mut creds_size = size_of::<libc::ucred>() as u32;
        let ret = unsafe {
            libc::getsockopt(
                self.stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut creds).cast::<c_void>(),
                &raw mut creds_size,
            )
        };
        if ret != 0 {
            panic!("Failed to get peer process credentials");
        }
        creds
    }

    pub fn install_panic_hook(&self) {
        let peer_creds = self.peer_process_credentials();

        let default_panic_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic_info| {
            let r = unsafe { libc::kill(peer_creds.pid, libc::SIGKILL) };

            if r != 0 {
                eprintln!("Failed to kill Firecracker process from panic hook");
            }

            default_panic_hook(panic_info);
        }));
    }

    /// Polls the `UnixStream` and UFFD fds in a loop.
    /// When stream is polled, Firecracker's handshake is received: a new
    /// uffd to serve page faults for, the guest memory memfd, or both.
    /// When uffd is polled, page fault is handled by
    /// calling `pf_event_dispatch` with corresponding
    /// uffd object passed in.
    pub fn run(&mut self, pf_event_dispatch: impl Fn(&mut UffdHandler)) {
        let mut pollfds = vec![];

        // Poll the stream for Firecracker's handshake
        pollfds.push(libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events: libc::POLLIN | libc::POLLRDHUP,
            revents: 0,
        });

        loop {
            let pollfd_ptr = pollfds.as_mut_ptr();
            let pollfd_size = pollfds.len() as u64;

            // # Safety:
            // Pollfds vector is valid
            let mut nready = unsafe { libc::poll(pollfd_ptr, pollfd_size, -1) };

            if nready == -1 {
                panic!("Could not poll for events!")
            }

            for i in 0..pollfds.len() {
                if nready == 0 {
                    break;
                }

                // Firecracker keeps the control socket open for its lifetime.
                // A closed peer can report POLLIN together with POLLHUP or
                // POLLRDHUP. Reading it would interpret EOF as a new handshake.
                if pollfds[i].fd == self.stream.as_raw_fd()
                    && pollfds[i].revents & (libc::POLLRDHUP | libc::POLLHUP) != 0
                {
                    println!("INFO: Firecracker disconnected; stopping UFFD handler");
                    return;
                }

                if pollfds[i].revents & libc::POLLIN != 0 {
                    nready -= 1;
                    if pollfds[i].fd == self.stream.as_raw_fd() {
                        // Handle the handshake from the stream. The fds that come with the
                        // memory layout depend on how the microVM was started: `[uffd]` on
                        // a restore with `backend_type: Uffd`, `[uffd, memfd]` with
                        // `backend_type: SharedMemfd`, `[memfd]` on a boot with
                        // `machine-config.mem_backend`. The memfd, when there is one, comes
                        // last, and unlike a uffd it is a regular file.
                        let (body, mut files) = UffdHandler::get_mappings_and_files(&self.stream);
                        if files.last().is_some_and(is_memfd) {
                            let memfd = files.pop().unwrap();
                            let size = memfd.metadata().expect("cannot stat memfd").len();
                            println!("Received guest memory memfd of {size} bytes");
                            self.memfd = Some(memfd);
                        }
                        if let Some(uffd) = files.pop() {
                            let handler = UffdHandler::new(
                                &body,
                                uffd,
                                self.backing_memory,
                                self.backing_memory_size,
                            );
                            pollfds.push(libc::pollfd {
                                fd: handler.uffd.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            });
                            self.uffds.insert(handler.uffd.as_raw_fd(), handler);
                        }
                    } else {
                        // Handle one of uffd page faults
                        pf_event_dispatch(self.uffds.get_mut(&pollfds[i].fd).unwrap());
                    }
                }
            }
            // Stop polling closed UFFD descriptors.
            pollfds.retain(|pollfd| pollfd.revents & (libc::POLLRDHUP | libc::POLLHUP) == 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;
    use std::net::Shutdown;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    use vmm_sys_util::eventfd::EventFd;
    use vmm_sys_util::tempdir::TempDir;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;

    unsafe impl Send for Runtime {}

    #[test]
    fn test_runtime_peer_closed_before_handshake() {
        let (stream, peer) = UnixStream::pair().unwrap();
        drop(peer);

        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(0x1000).unwrap();
        let file = backing.as_file().try_clone().unwrap();
        let mut runtime = Runtime::new(stream, Some(file));
        runtime.run(|_| panic!("No UFFD was transferred"));
        assert!(runtime.uffds.is_empty());
    }

    #[test]
    fn test_runtime_peer_write_shutdown_before_handshake() {
        let (stream, peer) = UnixStream::pair().unwrap();
        // EOF does not require a full close: keep the peer's read side open.
        peer.shutdown(Shutdown::Write).unwrap();

        let backing = TempFile::new().unwrap();
        backing.as_file().set_len(0x1000).unwrap();
        let file = backing.as_file().try_clone().unwrap();
        let mut runtime = Runtime::new(stream, Some(file));
        runtime.run(|_| panic!("No UFFD was transferred"));
        assert!(runtime.uffds.is_empty());
    }

    #[test]
    fn test_runtime_peer_closed_after_handshake() {
        let (stream, peer) = UnixStream::pair().unwrap();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            let backing = TempFile::new().unwrap();
            backing.as_file().set_len(0x1000).unwrap();
            let file = backing.as_file().try_clone().unwrap();
            let mut runtime = Runtime::new(stream, Some(file));
            runtime.run(|handler| {
                assert_eq!(handler.mem_regions.len(), 1);
                // A signalled eventfd stays readable. Signal once the runtime
                // has received its descriptor, without accessing real UFFD.
                let _ = ready_tx.try_send(());
            });
            assert_eq!(runtime.uffds.len(), 1);
            done_tx.send(()).unwrap();
        });

        let mappings = vec![GuestRegionMapping {
            base_host_virt_addr: 0,
            size: 0x1000,
            offset: 0,
            page_size: 4096,
        }];
        let message = serde_json::to_vec(&mappings).unwrap();
        let dummy_uffd = EventFd::new(0).unwrap();
        dummy_uffd.write(1).unwrap();
        peer.send_with_fd(message.as_slice(), dummy_uffd.as_raw_fd())
            .unwrap();

        ready_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(peer);
        done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn test_runtime() {
        let tmp_dir = TempDir::new().unwrap();
        let dummy_socket_path = tmp_dir.as_path().join("dummy_socket");
        let dummy_socket_path_clone = dummy_socket_path.clone();

        let mut uninit_runtime = Box::new(MaybeUninit::<Runtime>::uninit());
        // We will use this pointer to bypass a bunch of Rust Safety
        // for the sake of convenience.
        let runtime_ptr = uninit_runtime.as_ptr().cast::<Runtime>();

        let runtime_thread = std::thread::spawn(move || {
            let tmp_file = TempFile::new().unwrap();
            tmp_file.as_file().set_len(0x1000).unwrap();
            let dummy_mem_path = tmp_file.as_path();

            let file = File::open(dummy_mem_path).expect("Cannot open memfile");
            let listener =
                UnixListener::bind(dummy_socket_path).expect("Cannot bind to socket path");
            let (stream, _) = listener.accept().expect("Cannot listen on UDS socket");
            // Update runtime with actual runtime
            let runtime = uninit_runtime.write(Runtime::new(stream, Some(file)));
            runtime.run(|_: &mut UffdHandler| {});
        });

        // wait for runtime thread to initialize itself
        std::thread::sleep(std::time::Duration::from_millis(100));

        let stream =
            UnixStream::connect(dummy_socket_path_clone).expect("Cannot connect to the socket");

        let dummy_memory_region = vec![GuestRegionMapping {
            base_host_virt_addr: 0,
            size: 0x1000,
            offset: 0,
            page_size: 4096,
        }];
        let dummy_memory_region_json = serde_json::to_string(&dummy_memory_region).unwrap();

        // An eventfd stands in for the uffd: like a uffd, it is not a regular file.
        let dummy_file_1 = EventFd::new(0).unwrap();
        let dummy_fd_1 = dummy_file_1.as_raw_fd();
        stream
            .send_with_fd(dummy_memory_region_json.as_bytes(), dummy_fd_1)
            .unwrap();
        // wait for the runtime thread to process message
        std::thread::sleep(std::time::Duration::from_millis(100));
        unsafe {
            assert_eq!((*runtime_ptr).uffds.len(), 1);
        }

        let dummy_file_2 = EventFd::new(0).unwrap();
        let dummy_fd_2 = dummy_file_2.as_raw_fd();
        stream
            .send_with_fd(dummy_memory_region_json.as_bytes(), dummy_fd_2)
            .unwrap();
        // wait for the runtime thread to process message
        std::thread::sleep(std::time::Duration::from_millis(100));
        unsafe {
            assert_eq!((*runtime_ptr).uffds.len(), 2);
        }

        // Malformed mappings must still cause the runtime to panic rather
        // than being mistaken for an orderly peer disconnect.
        let error_memory_region = vec![GuestRegionMapping {
            base_host_virt_addr: 0,
            size: 0,
            offset: 0,
            page_size: 4096,
        }];
        let error_memory_region_json = serde_json::to_string(&error_memory_region).unwrap();
        stream
            .send_with_fd(error_memory_region_json.as_bytes(), dummy_fd_2)
            .unwrap();

        runtime_thread.join().unwrap_err();
    }

    /// A handler started without a memory file (for a boot) receives the guest memory memfd
    /// alone, keeps it, and has no uffd to serve.
    #[test]
    fn test_runtime_memfd_only() {
        let tmp_dir = TempDir::new().unwrap();
        let socket_path = tmp_dir.as_path().join("memfd_socket");
        let socket_path_clone = socket_path.clone();

        let mut uninit_runtime = Box::new(MaybeUninit::<Runtime>::uninit());
        let runtime_ptr = uninit_runtime.as_ptr().cast::<Runtime>();

        let runtime_thread = std::thread::spawn(move || {
            let listener = UnixListener::bind(socket_path).expect("Cannot bind to socket path");
            let (stream, _) = listener.accept().expect("Cannot listen on UDS socket");
            let runtime = uninit_runtime.write(Runtime::new(stream, None));
            runtime.run(|_: &mut UffdHandler| panic!("no page faults to serve"));
        });
        std::thread::sleep(std::time::Duration::from_millis(100));

        let stream = UnixStream::connect(socket_path_clone).expect("Cannot connect to the socket");
        let regions = vec![GuestRegionMapping {
            base_host_virt_addr: 0,
            size: 0x2000,
            offset: 0,
            page_size: 4096,
        }];
        let regions_json = serde_json::to_string(&regions).unwrap();

        // Stands in for the memfd.
        let memfd = TempFile::new().unwrap();
        memfd.as_file().set_len(0x2000).unwrap();
        stream
            .send_with_fd(regions_json.as_bytes(), memfd.as_file().as_raw_fd())
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        unsafe {
            assert!((*runtime_ptr).uffds.is_empty());
            let received = (*runtime_ptr).memfd.as_ref().expect("memfd not received");
            assert_eq!(received.metadata().unwrap().len(), 0x2000);
        }

        // Closing the connection stops the runtime cleanly.
        drop(stream);
        runtime_thread.join().unwrap();
    }
}
