// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//

/// `VsockMuxer` is the device-facing component of the Unix domain sockets vsock backend. I.e.
/// by implementing the `VsockBackend` trait, it abstracts away the gory details of translating
/// between AF_VSOCK and AF_UNIX, and presents a clean interface to the rest of the vsock
/// device model.
///
/// The vsock muxer has two main roles:
/// 1. Vsock connection multiplexer: It's the muxer's job to create, manage, and terminate
///    `VsockConnection` objects. The muxer also routes packets to their owning connections. It
///    does so via a connection `HashMap`, keyed by what is basically a (host_port, guest_port)
///    tuple. Vsock packet traffic needs to be inspected, in order to detect connection request
///    packets (leading to the creation of a new connection), and connection reset packets
///    (leading to the termination of an existing connection). All other packets, though, must
///    belong to an existing connection and, as such, the muxer simply forwards them.
/// 2. Event dispatcher There are three event categories that the vsock backend is interested
///    it:
///    1. A new host-initiated connection is ready to be accepted from the listening host Unix
///       socket;
///    2. Data is available for reading from a newly-accepted host-initiated connection (i.e.
///       the host is ready to issue a vsock connection request, informing us of the
///       destination port to which it wants to connect);
///    3. Some event was triggered for a connected Unix socket, that belongs to a
///       `VsockConnection`.
///
///  The muxer gets notified about all of these events, because, as a `VsockEpollListener`
///  implementor, it gets to register a nested epoll FD into the main VMM epolling loop. All
///  other pollable FDs are then registered under this nested epoll FD.
///  To route all these events to their handlers, the muxer uses another `HashMap` object,
///  mapping `RawFd`s to `EpollListener`s.
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::Debug;
use std::io::Read;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;

use vmm_sys_util::epoll::{ControlOperation, Epoll, EpollEvent, EventSet};

use super::super::csm::ConnState;
use super::super::defs::uapi;
use super::super::{VsockBackend, VsockChannel, VsockEpollListener, VsockError};
use super::muxer_killq::MuxerKillQ;
use super::muxer_rxq::MuxerRxQ;
use super::{MuxerConnection, VsockUnixBackendError, defs};
use crate::devices::virtio::vsock::metrics::{self, VsockDeviceMetrics};
use crate::devices::virtio::vsock::packet::{VsockPacketRx, VsockPacketTx};
use crate::logger::{IncMetric, debug, error, info, warn};
use crate::vstate::memory::GuestMemoryMmap;

const HOST_PORT_RANGE_START: u32 = 1 << 30;
const HOST_PORT_RANGE_END: u32 = 1 << 31;

/// A unique identifier of a `MuxerConnection` object. Connections are stored in a hash map,
/// keyed by a `ConnMapKey` object.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ConnMapKey {
    local_port: u32,
    peer_port: u32,
}

/// A muxer RX queue item.
#[derive(Clone, Copy, Debug)]
pub enum MuxerRx {
    /// The packet must be fetched from the connection identified by `ConnMapKey`.
    ConnRx(ConnMapKey),
    /// The muxer must produce an RST packet.
    RstPkt { local_port: u32, peer_port: u32 },
}

/// An epoll listener, registered under the muxer's nested epoll FD.
#[derive(Debug)]
enum EpollListener {
    /// The listener is a `MuxerConnection`, identified by `key`, and interested in the events
    /// in `evset`. Since `MuxerConnection` implements `VsockEpollListener`, notifications will
    /// be forwarded to the listener via `VsockEpollListener::notify()`.
    Connection { key: ConnMapKey, evset: EventSet },
    /// A listener interested in new host-initiated connections.
    HostSock,
    /// A listener interested in reading host `connect <port>` commands from a freshly
    /// connected host socket.
    LocalStream(UnixStream),
}

/// The vsock connection multiplexer.
#[derive(Debug)]
pub struct VsockMuxer {
    /// Guest CID.
    cid: u64,
    /// A hash map used to store the active connections.
    conn_map: HashMap<ConnMapKey, MuxerConnection>,
    /// A hash map used to store epoll event listeners / handlers.
    listener_map: HashMap<RawFd, EpollListener>,
    /// The RX queue. Items in this queue are consumed by `VsockMuxer::recv_pkt()`, and
    /// produced
    /// - by `VsockMuxer::send_pkt()` (e.g. RST in response to a connection request packet); and
    /// - in response to EPOLLIN events (e.g. data available to be read from an AF_UNIX socket).
    rxq: MuxerRxQ,
    /// A queue used for terminating connections that are taking too long to shut down.
    killq: MuxerKillQ,
    /// The Unix socket, through which host-initiated connections are accepted.
    host_sock: UnixListener,
    /// The file system path of the host-side Unix socket. This is used to figure out the path
    /// to Unix sockets listening on specific ports. I.e. `"<this path>_<port number>"`.
    pub(crate) host_sock_path: String,
    /// The nested epoll event set, used to register epoll listeners.
    epoll: Epoll,
    /// A hash set used to keep track of used host-side (local) ports, in order to assign local
    /// ports to host-initiated connections.
    local_port_set: HashSet<u32>,
    /// The last used host-side port.
    ///
    /// Local ports are allocated in a round-robin fashion within the range [1 << 30, 1 << 31).
    /// There should be no inherent technical requirement for this specific range. But the range
    /// provides 1 billion available ports, making port collisions unlikely. In addition, the
    /// most significant bits are fixed to 01, which may facilitate debugging and identification.
    /// This appears to have been a design decision dating back to the initial introduction of the
    /// vsock implementation.
    pub(crate) local_port_last: u32,

    /// Host sockets waiting for CONNECT, in acceptance order. Entries are removed along with
    /// their listeners so a reused FD cannot inherit an older socket's place in the queue.
    pending_connections: VecDeque<RawFd>,
    /// Maximum combined number of vsock connections and host sockets waiting for CONNECT.
    /// Unit tests lower it so they can fill the limit without opening thousands of FDs.
    max_connections: usize,
    /// Events from the current `epoll_wait` batch. `remove_listener` clears the events for the
    /// FD it removes, so a socket that reuses that FD number cannot receive them.
    ready_events: Vec<EpollEvent>,
}

impl VsockChannel for VsockMuxer {
    /// Deliver a vsock packet to the guest vsock driver.
    ///
    /// Retuns:
    /// - `Ok(())`: `pkt` has been successfully filled in; or
    /// - `Err(VsockError::NoData)`: there was no available data with which to fill in the packet.
    fn recv_pkt(
        &mut self,
        mem: &GuestMemoryMmap,
        pkt: &mut VsockPacketRx,
    ) -> Result<(), VsockError> {
        // We'll look for instructions on how to build the RX packet in the RX queue. If the
        // queue is empty, that doesn't necessarily mean we don't have any pending RX, since
        // the queue might be out-of-sync. If that's the case, we'll attempt to sync it first,
        // and then try to pop something out again.
        if self.rxq.is_empty() && !self.rxq.is_synced() {
            self.rxq = MuxerRxQ::from_conn_map(&self.conn_map);
        }

        while let Some(rx) = self.rxq.peek() {
            let res = match rx {
                // We need to build an RST packet, going from `local_port` to `peer_port`.
                MuxerRx::RstPkt {
                    local_port,
                    peer_port,
                } => {
                    pkt.hdr
                        .set_op(uapi::VSOCK_OP_RST)
                        .set_src_cid(uapi::VSOCK_HOST_CID)
                        .set_dst_cid(self.cid)
                        .set_src_port(local_port)
                        .set_dst_port(peer_port)
                        .set_len(0)
                        .set_type(uapi::VSOCK_TYPE_STREAM)
                        .set_flags(0)
                        .set_buf_alloc(0)
                        .set_fwd_cnt(0);
                    self.rxq.pop().unwrap();
                    return Ok(());
                }

                // We'll defer building the packet to this connection, since it has something
                // to say.
                MuxerRx::ConnRx(key) => {
                    let mut conn_res = Err(VsockError::NoData);
                    let mut do_pop = true;
                    self.apply_conn_mutation(key, |conn| {
                        conn_res = conn.recv_pkt(mem, pkt);
                        do_pop = !conn.has_pending_rx();
                    });
                    if do_pop {
                        self.rxq.pop().unwrap();
                    }
                    conn_res
                }
            };

            if res.is_ok() {
                // Inspect traffic, looking for RST packets, since that means we have to
                // terminate and remove this connection from the active connection pool.
                //
                if pkt.hdr.op() == uapi::VSOCK_OP_RST {
                    self.remove_connection(ConnMapKey {
                        local_port: pkt.hdr.src_port(),
                        peer_port: pkt.hdr.dst_port(),
                    });
                }

                debug!("vsock muxer: RX pkt: {:?}", pkt.hdr);
                return Ok(());
            }
        }

        Err(VsockError::NoData)
    }

    /// Deliver a guest-generated packet to its destination in the vsock backend.
    ///
    /// This absorbs unexpected packets, handles RSTs (by dropping connections), and forwards
    /// all the rest to their owning `MuxerConnection`.
    ///
    /// The packet is always consumed, and its virtio TX buffers can be returned to the guest
    /// vsock driver.
    fn send_pkt(&mut self, pkt: &VsockPacketTx) {
        let conn_key = ConnMapKey {
            local_port: pkt.hdr.dst_port(),
            peer_port: pkt.hdr.src_port(),
        };

        debug!(
            "vsock: muxer.send[rxq.len={}]: {:?}",
            self.rxq.len(),
            pkt.hdr
        );

        // If this packet has an unsupported type (!=stream), we must send back an RST.
        //
        if pkt.hdr.type_() != uapi::VSOCK_TYPE_STREAM {
            self.enq_rst(pkt.hdr.dst_port(), pkt.hdr.src_port());
            return;
        }

        // We don't know how to handle packets addressed to other CIDs. We only handle the host
        // part of the guest - host communication here.
        if pkt.hdr.dst_cid() != uapi::VSOCK_HOST_CID {
            info!(
                "vsock: dropping guest packet for unknown CID: {:?}",
                pkt.hdr
            );
            return;
        }

        if !self.conn_map.contains_key(&conn_key) {
            // This packet can't be routed to any active connection (based on its src and dst
            // ports).  The only orphan / unroutable packets we know how to handle are
            // connection requests.
            if pkt.hdr.op() == uapi::VSOCK_OP_REQUEST {
                // Oh, this is a connection request!
                self.handle_peer_request_pkt(pkt);
            } else {
                // Send back an RST, to let the drive know we weren't expecting this packet.
                self.enq_rst(pkt.hdr.dst_port(), pkt.hdr.src_port());
            }
            return;
        }

        // Right, we know where to send this packet, then (to `conn_key`).
        // However, if this is an RST, we have to forcefully terminate the connection, so
        // there's no point in forwarding it the packet.
        if pkt.hdr.op() == uapi::VSOCK_OP_RST {
            self.remove_connection(conn_key);
            return;
        }

        // Alright, everything looks in order - forward this packet to its owning connection.
        self.apply_conn_mutation(conn_key, |conn| {
            conn.send_pkt(pkt);
        });
    }

    /// Check if the muxer has any pending RX data, with which to fill a guest-provided RX
    /// buffer.
    fn has_pending_rx(&self) -> bool {
        !self.rxq.is_empty() || !self.rxq.is_synced()
    }
}

impl AsRawFd for VsockMuxer {
    /// Get the FD to be registered for polling upstream (in the main VMM epoll loop, in this
    /// case).
    ///
    /// This will be the muxer's nested epoll FD.
    fn as_raw_fd(&self) -> RawFd {
        self.epoll.as_raw_fd()
    }
}

impl VsockEpollListener for VsockMuxer {
    /// Get the epoll events to be polled upstream.
    ///
    /// Since the polled FD is a nested epoll FD, we're only interested in EPOLLIN events (i.e.
    /// some event occurred on one of the FDs registered under our epoll FD).
    fn get_polled_evset(&self) -> EventSet {
        EventSet::IN
    }

    /// Notify the muxer about a pending event having occurred under its nested epoll FD.
    fn notify(&mut self, _: EventSet) {
        match self.epoll.wait(0, &mut self.ready_events) {
            Ok(ev_cnt) => self.handle_ready_events(ev_cnt),
            Err(err) => {
                warn!("vsock: failed to consume muxer epoll event: {}", err);
                self.metrics.muxer_event_fails.inc();
            }
        }
    }
}

impl VsockBackend for VsockMuxer {
    fn activate(&mut self) -> Result<(), VsockError> {
        // Listen on the host-initiated socket, for incoming connections.
        self.add_listener(self.host_sock.as_raw_fd(), EpollListener::HostSock)
            .map_err(VsockError::VsockUdsBackend)
    }

    fn reset(&mut self) {
        // Remove all connections and their epoll listeners.
        let keys: Vec<ConnMapKey> = self.conn_map.keys().copied().collect();
        for key in keys {
            self.remove_connection(key);
        }

        let fds: Vec<RawFd> = self.listener_map.keys().copied().collect();
        for fd in fds {
            self.remove_listener(fd);
        }

        self.rxq = MuxerRxQ::new();
        self.killq = MuxerKillQ::new();
        self.local_port_set.clear();
        self.local_port_last = (1u32 << 30) - 1;
    }

    fn metrics(&self) -> Arc<VsockDeviceMetrics> {
        self.metrics.clone()
    }
}

impl VsockMuxer {
    /// Muxer constructor.
    pub fn new(cid: u64, host_sock_path: String) -> Result<Self, VsockUnixBackendError> {
        // Open/bind on the host Unix socket, so we can accept host-initiated
        // connections.
        let host_sock = UnixListener::bind(&host_sock_path)
            .and_then(|sock| sock.set_nonblocking(true).map(|_| sock))
            .map_err(VsockUnixBackendError::UnixBind)?;

        // The muxer creates the metrics instance for the vsock device and publishes it
        // globally, so that the logger can serialize it on flush.
        let metrics = metrics::register();

        let muxer = Self {
            cid,
            host_sock,
            host_sock_path,
            epoll: Epoll::new().map_err(VsockUnixBackendError::EpollFdCreate)?,
            rxq: MuxerRxQ::new(),
            conn_map: HashMap::with_capacity(defs::MAX_CONNECTIONS),
            listener_map: HashMap::with_capacity(defs::MAX_CONNECTIONS + 1),
            killq: MuxerKillQ::new(),
            local_port_last: (1u32 << 30) - 1,
            local_port_set: HashSet::with_capacity(defs::MAX_CONNECTIONS),
            pending_connections: VecDeque::with_capacity(defs::MAX_CONNECTIONS),
            max_connections: defs::MAX_CONNECTIONS,
            ready_events: vec![EpollEvent::default(); 32],
        };

        Ok(muxer)
    }

    /// Return the file system path of the host-side Unix socket.
    pub fn host_sock_path(&self) -> &str {
        &self.host_sock_path
    }

    /// Handle/dispatch an epoll event to its listener.
    fn handle_event(&mut self, fd: RawFd, event_set: EventSet) {
        debug!(
            "vsock: muxer processing event: fd={}, evset={:?}",
            fd, event_set
        );

        match self.listener_map.get_mut(&fd) {
            // This event needs to be forwarded to a `MuxerConnection` that is listening for
            // it.
            Some(EpollListener::Connection { key, evset: _ }) => {
                let key_copy = *key;
                // The handling of this event will most probably mutate the state of the
                // receiving connection. We'll need to check for new pending RX, event set
                // mutation, and all that, so we're wrapping the event delivery inside those
                // checks.
                self.apply_conn_mutation(key_copy, |conn| {
                    conn.notify(event_set);
                });
            }

            // A new host-initiated connection is ready to be accepted.
            Some(EpollListener::HostSock) => {
                if !self.make_connection_room() {
                    // If we're already maxed-out on connections, we'll just accept and
                    // immediately discard this potentially new one.
                    warn!("vsock: connection limit reached; refusing new host connection");
                    self.host_sock.accept().map(|_| 0).unwrap_or(0);
                    return;
                }
                self.host_sock
                    .accept()
                    .map_err(VsockUnixBackendError::UnixAccept)
                    .and_then(|(stream, _)| {
                        stream
                            .set_nonblocking(true)
                            .map(|_| stream)
                            .map_err(VsockUnixBackendError::UnixAccept)
                    })
                    .and_then(|stream| {
                        // Before forwarding this connection to a listening AF_VSOCK socket on
                        // the guest side, we need to know the destination port. We'll read
                        // that port from a "connect" command received on this socket, so the
                        // next step is to ask to be notified the moment we can read from it.
                        self.add_listener(stream.as_raw_fd(), EpollListener::LocalStream(stream))
                    })
                    .unwrap_or_else(|err| {
                        warn!("vsock: unable to accept local connection: {:?}", err);
                    });
            }

            // Data is ready to be read from a host-initiated connection. That would be the
            // "connect" command that we're expecting.
            Some(EpollListener::LocalStream(_)) => {
                if let Some(EpollListener::LocalStream(mut stream)) = self.remove_listener(fd) {
                    Self::read_local_stream_port(&mut stream)
                        .map(|peer_port| (self.allocate_local_port(), peer_port))
                        .and_then(|(local_port, peer_port)| {
                            self.add_connection(
                                ConnMapKey {
                                    local_port,
                                    peer_port,
                                },
                                MuxerConnection::new_local_init(
                                    stream,
                                    uapi::VSOCK_HOST_CID,
                                    self.cid,
                                    local_port,
                                    peer_port,
                                    self.metrics.clone(),
                                ),
                            )
                        })
                        .unwrap_or_else(|err| {
                            info!("vsock: error adding local-init connection: {:?}", err);
                        })
                }
            }

            _ => {
                info!(
                    "vsock: unexpected event: fd={:?}, evset={:?}",
                    fd, event_set
                );
                self.metrics.muxer_event_fails.inc();
            }
        }
    }

    /// Parse a host "connect" command, and extract the destination vsock port.
    fn read_local_stream_port(stream: &mut UnixStream) -> Result<u32, VsockUnixBackendError> {
        let mut buf = [0u8; 32];

        // This is the minimum number of bytes that we should be able to read, when parsing a
        // valid connection request. I.e. `b"connect 0\n".len()`.
        const MIN_READ_LEN: usize = 10;

        // Bring in the minimum number of bytes that we should be able to read.
        stream
            .read_exact(&mut buf[..MIN_READ_LEN])
            .map_err(VsockUnixBackendError::UnixRead)?;

        // Now, finish reading the destination port number, by bringing in one byte at a time,
        // until we reach an EOL terminator (or our buffer space runs out).  Yeah, not
        // particularly proud of this approach, but it will have to do for now.
        let mut blen = MIN_READ_LEN;
        while buf[blen - 1] != b'\n' && blen < buf.len() {
            stream
                .read_exact(&mut buf[blen..=blen])
                .map_err(VsockUnixBackendError::UnixRead)?;
            blen += 1;
        }

        let mut word_iter = std::str::from_utf8(&buf[..blen])
            .map_err(|_| VsockUnixBackendError::InvalidPortRequest)?
            .split_whitespace();

        word_iter
            .next()
            .ok_or(VsockUnixBackendError::InvalidPortRequest)
            .and_then(|word| {
                if word.to_lowercase() == "connect" {
                    Ok(())
                } else {
                    Err(VsockUnixBackendError::InvalidPortRequest)
                }
            })
            .and_then(|_| {
                word_iter
                    .next()
                    .ok_or(VsockUnixBackendError::InvalidPortRequest)
            })
            .and_then(|word| {
                word.parse::<u32>()
                    .map_err(|_| VsockUnixBackendError::InvalidPortRequest)
            })
            .map_err(|_| VsockUnixBackendError::InvalidPortRequest)
    }

    /// Add a new connection to the active connection pool.
    fn add_connection(
        &mut self,
        key: ConnMapKey,
        conn: MuxerConnection,
    ) -> Result<(), VsockUnixBackendError> {
        // We might need to make room for this new connection, so let's sweep the kill queue
        // first.  It's fine to do this here because:
        // - unless the kill queue is out of sync, this is a pretty inexpensive operation; and
        // - we are under no pressure to respect any accurate timing for connection termination.
        self.sweep_killq();

        if !self.make_connection_room() {
            info!(
                "vsock: muxer connection limit reached ({})",
                self.max_connections
            );
            return Err(VsockUnixBackendError::TooManyConnections);
        }

        self.add_listener(
            conn.as_raw_fd(),
            EpollListener::Connection {
                key,
                evset: conn.get_polled_evset(),
            },
        )
        .map(|_| {
            if conn.has_pending_rx() {
                // We can safely ignore any error in adding a connection RX indication. Worst
                // case scenario, the RX queue will get desynchronized, but we'll handle that
                // the next time we need to yield an RX packet.
                self.rxq.push(MuxerRx::ConnRx(key));
            }
            self.conn_map.insert(key, conn);
            self.metrics.conns_added.inc();
        })
    }

    /// Handle the first `ev_cnt` events in `ready_events`.
    fn handle_ready_events(&mut self, ev_cnt: usize) {
        for i in 0..ev_cnt {
            // Copy the event out, since handling it may clear later events in the batch.
            let ev = self.ready_events[i];
            if ev.events() == 0 {
                // `remove_listener` cleared this event because its FD was closed earlier in the
                // batch. The epoll FD is level-triggered, so if a new socket on the same FD
                // number is ready, the next `epoll_wait` reports it.
                continue;
            }
            self.handle_event(ev.fd(), ev.event_set());
        }
    }

    /// Enforce the combined limit for vsock connections and host sockets waiting for CONNECT.
    /// At the limit, close the oldest pending socket to admit a new host or guest connection.
    /// Returns `false` if every slot is held by an established connection.
    fn make_connection_room(&mut self) -> bool {
        if self.conn_map.len() + self.pending_connections.len() < self.max_connections {
            return true;
        }

        let Some(fd) = self.pending_connections.front().copied() else {
            return false;
        };

        info!(
            "vsock: connection limit reached ({}); closing oldest host socket waiting for CONNECT",
            self.max_connections
        );
        // Unregister from epoll; the returned listener owns the UnixStream, so dropping it
        // closes the socket.
        self.remove_listener(fd);
        true
    }

    /// Remove a connection from the active connection poll.
    fn remove_connection(&mut self, key: ConnMapKey) {
        if let Some(conn) = self.conn_map.remove(&key) {
            self.remove_listener(conn.as_raw_fd());
            self.metrics.conns_removed.inc();
        }
        self.free_local_port(key.local_port);
    }

    /// Schedule a connection for immediate termination.
    /// I.e. as soon as we can also let our peer know we're dropping the connection, by sending
    /// it an RST packet.
    fn kill_connection(&mut self, key: ConnMapKey) {
        let mut had_rx = false;
        self.metrics.conns_killed.inc();

        self.conn_map.entry(key).and_modify(|conn| {
            had_rx = conn.has_pending_rx();
            conn.kill();
        });
        // This connection will now have an RST packet to yield, so we need to add it to the RX
        // queue.  However, there's no point in doing that if it was already in the queue.
        if !had_rx {
            // We can safely ignore any error in adding a connection RX indication. Worst case
            // scenario, the RX queue will get desynchronized, but we'll handle that the next
            // time we need to yield an RX packet.
            self.rxq.push(MuxerRx::ConnRx(key));
        }
    }

    /// Register a new epoll listener under the muxer's nested epoll FD.
    fn add_listener(
        &mut self,
        fd: RawFd,
        listener: EpollListener,
    ) -> Result<(), VsockUnixBackendError> {
        let evset = match listener {
            EpollListener::Connection { evset, .. } => evset,
            EpollListener::LocalStream(_) => EventSet::IN,
            EpollListener::HostSock => EventSet::IN,
        };

        self.epoll
            .ctl(
                ControlOperation::Add,
                fd,
                EpollEvent::new(evset, u64::try_from(fd).unwrap()),
            )
            .map(|_| {
                if matches!(listener, EpollListener::LocalStream(_)) {
                    self.pending_connections.push_back(fd);
                }
                self.listener_map.insert(fd, listener);
            })
            .map_err(VsockUnixBackendError::EpollAdd)?;

        Ok(())
    }

    /// Remove (and return) a previously registered epoll listener.
    fn remove_listener(&mut self, fd: RawFd) -> Option<EpollListener> {
        let maybe_listener = self.listener_map.remove(&fd);

        // Only `LocalStream` FDs are queued, so skip the scan for other listeners.
        if matches!(maybe_listener, Some(EpollListener::LocalStream(_)))
            && let Some(pos) = self
                .pending_connections
                .iter()
                .position(|&pending_fd| pending_fd == fd)
        {
            self.pending_connections.remove(pos);
        }

        if maybe_listener.is_some() {
            self.epoll
                .ctl(ControlOperation::Delete, fd, EpollEvent::default())
                .unwrap_or_else(|err| {
                    warn!(
                        "vosck muxer: error removing epoll listener for fd {:?}: {:?}",
                        fd, err
                    );
                });
            for ev in &mut self.ready_events {
                if ev.fd() == fd {
                    *ev = EpollEvent::default();
                }
            }
        }

        maybe_listener
    }

    /// Allocate a host-side port to be assigned to a new host-initiated connection.
    fn allocate_local_port(&mut self) -> u32 {
        // TODO: this doesn't seem very space-efficient.
        // Mybe rewrite this to limit port range and use a bitmap?
        //

        loop {
            self.local_port_last =
                (self.local_port_last + 1) & !HOST_PORT_RANGE_END | HOST_PORT_RANGE_START;
            if self.local_port_set.insert(self.local_port_last) {
                break;
            }
        }
        self.local_port_last
    }

    /// Mark a previously used host-side port as free.
    fn free_local_port(&mut self, port: u32) {
        self.local_port_set.remove(&port);
    }

    /// Connect to the Unix socket at `path` without blocking; a full accept backlog
    /// fails with `EAGAIN`.
    fn connect_nonblocking(path: &str) -> std::io::Result<UnixStream> {
        // SAFETY: constant arguments; the return value is checked.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is valid and not owned by anything else.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        stream.set_nonblocking(true)?;

        let mut addr = libc::sockaddr_un {
            sun_family: libc::sa_family_t::try_from(libc::AF_UNIX).unwrap(),
            sun_path: [0; 108],
        };
        let path = path.as_bytes();
        if path.contains(&0) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path must not contain null bytes",
            ));
        }
        // Reserve one byte for the trailing NUL.
        if path.len() >= addr.sun_path.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path must be shorter than SUN_LEN",
            ));
        }
        for (dst, src) in addr.sun_path.iter_mut().zip(path) {
            *dst = libc::c_char::from_ne_bytes([*src]);
        }
        let addr_len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1;
        let addr_len = libc::socklen_t::try_from(addr_len).unwrap();

        // SAFETY: valid fd, initialised `sockaddr_un` and its length; the return value is checked.
        let ret = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(stream)
    }

    /// Handle a new connection request coming from our peer (the guest vsock driver).
    ///
    /// This will attempt to connect to a host-side Unix socket, expected to be listening at
    /// the file system path corresponding to the destination port. If successful, a new
    /// connection object will be created and added to the connection pool. On failure, a new
    /// RST packet will be scheduled for delivery to the guest.
    fn handle_peer_request_pkt(&mut self, pkt: &VsockPacketTx) {
        // Host-side ports in [1 << 30, 1 << 31) are reserved for host-initiated connections.
        if (HOST_PORT_RANGE_START..HOST_PORT_RANGE_END).contains(&pkt.hdr.dst_port()) {
            self.enq_rst(pkt.hdr.dst_port(), pkt.hdr.src_port());
        } else {
            let port_path = format!("{}_{}", self.host_sock_path, pkt.hdr.dst_port());

            Self::connect_nonblocking(&port_path)
                .map_err(VsockUnixBackendError::UnixConnect)
                .and_then(|stream| {
                    self.add_connection(
                        ConnMapKey {
                            local_port: pkt.hdr.dst_port(),
                            peer_port: pkt.hdr.src_port(),
                        },
                        MuxerConnection::new_peer_init(
                            stream,
                            uapi::VSOCK_HOST_CID,
                            self.cid,
                            pkt.hdr.dst_port(),
                            pkt.hdr.src_port(),
                            pkt.hdr.buf_alloc(),
                            self.metrics.clone(),
                        ),
                    )
                })
                .unwrap_or_else(|_| self.enq_rst(pkt.hdr.dst_port(), pkt.hdr.src_port()));
        }
    }

    /// Perform an action that might mutate a connection's state.
    ///
    /// This is used as shorthand for repetitive tasks that need to be performed after a
    /// connection object mutates. E.g.
    /// - update the connection's epoll listener;
    /// - schedule the connection to be queried for RX data;
    /// - kill the connection if an unrecoverable error occurs.
    fn apply_conn_mutation<F>(&mut self, key: ConnMapKey, mut_fn: F)
    where
        F: FnOnce(&mut MuxerConnection),
    {
        if let Some(conn) = self.conn_map.get_mut(&key) {
            let had_rx = conn.has_pending_rx();
            let was_expiring = conn.will_expire();
            let prev_state = conn.state();

            mut_fn(conn);

            // If this is a host-initiated connection that has just become established, we'll have
            // to send an ack message to the host end.
            if prev_state == ConnState::LocalInit && conn.state() == ConnState::Established {
                let msg = format!("OK {}\n", key.local_port);
                match conn.send_bytes_raw(msg.as_bytes()) {
                    Ok(written) if written == msg.len() => (),
                    Ok(_) => {
                        // If we can't write a dozen bytes to a pristine connection something
                        // must be really wrong. Killing it.
                        conn.kill();
                        warn!("vsock: unable to fully write connection ack msg.");
                    }
                    Err(err) => {
                        conn.kill();
                        warn!("vsock: unable to ack host connection: {:?}", err);
                    }
                };
            }

            // If the connection wasn't previously scheduled for RX, add it to our RX queue.
            if !had_rx && conn.has_pending_rx() {
                self.rxq.push(MuxerRx::ConnRx(key));
            }

            // If the connection wasn't previously scheduled for termination, add it to the
            // kill queue.
            if !was_expiring && conn.will_expire() {
                // It's safe to unwrap here, since `conn.will_expire()` already guaranteed that
                // an `conn.expiry` is available.
                self.killq.push(key, conn.expiry().unwrap());
            }

            let fd = conn.as_raw_fd();
            let new_evset = conn.get_polled_evset();
            if new_evset.is_empty() {
                // If the connection no longer needs epoll notifications, remove its listener
                // from our list.
                self.remove_listener(fd);
                return;
            }
            if let Some(EpollListener::Connection { evset, .. }) = self.listener_map.get_mut(&fd) {
                if *evset != new_evset {
                    // If the set of events that the connection is interested in has changed,
                    // we need to update its epoll listener.
                    debug!(
                        "vsock: updating listener for (lp={}, pp={}): old={:?}, new={:?}",
                        key.local_port, key.peer_port, *evset, new_evset
                    );

                    *evset = new_evset;
                    self.epoll
                        .ctl(
                            ControlOperation::Modify,
                            fd,
                            EpollEvent::new(new_evset, u64::try_from(fd).unwrap()),
                        )
                        .unwrap_or_else(|err| {
                            // This really shouldn't happen, like, ever. However, "famous last
                            // words" and all that, so let's just kill it with fire, and walk away.
                            self.kill_connection(key);
                            error!(
                                "vsock: error updating epoll listener for (lp={}, pp={}): {:?}",
                                key.local_port, key.peer_port, err
                            );
                            self.metrics.muxer_event_fails.inc();
                        });
                }
            } else {
                // The connection had previously asked to be removed from the listener map (by
                // returning an empty event set via `get_polled_fd()`), but now wants back in.
                self.add_listener(
                    fd,
                    EpollListener::Connection {
                        key,
                        evset: new_evset,
                    },
                )
                .unwrap_or_else(|err| {
                    self.kill_connection(key);
                    error!(
                        "vsock: error updating epoll listener for (lp={}, pp={}): {:?}",
                        key.local_port, key.peer_port, err
                    );
                    self.metrics.muxer_event_fails.inc();
                });
            }
        }
    }

    /// Check if any connections have timed out, and if so, schedule them for immediate
    /// termination.
    fn sweep_killq(&mut self) {
        while let Some(key) = self.killq.pop() {
            // Connections don't get removed from the kill queue when their kill timer is
            // disarmed, since that would be a costly operation. This means we must check if
            // the connection has indeed expired, prior to killing it.
            let mut kill = false;
            self.conn_map
                .entry(key)
                .and_modify(|conn| kill = conn.has_expired());
            if kill {
                self.kill_connection(key);
            }
        }

        if self.killq.is_empty() && !self.killq.is_synced() {
            self.killq = MuxerKillQ::from_conn_map(&self.conn_map);
            self.metrics.killq_resync.inc();
            // If we've just re-created the kill queue, we can sweep it again; maybe there's
            // more to kill.
            self.sweep_killq();
        }
    }

    /// Enqueue an RST packet into `self.rxq`.
    ///
    /// Enqueue errors aren't propagated up the call chain, since there is nothing we can do to
    /// handle them. We do, however, log a warning, since not being able to enqueue an RST
    /// packet means we have to drop it, which is not normal operation.
    fn enq_rst(&mut self, local_port: u32, peer_port: u32) {
        let pushed = self.rxq.push(MuxerRx::RstPkt {
            local_port,
            peer_port,
        });
        if !pushed {
            warn!(
                "vsock: muxer.rxq full; dropping RST packet for lp={}, pp={}",
                local_port, peer_port
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::ops::Drop;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

    use vmm_sys_util::tempfile::TempFile;

    use super::super::super::csm::defs as csm_defs;
    use super::*;
    use crate::devices::virtio::vsock::device::{RXQ_INDEX, TXQ_INDEX};
    use crate::devices::virtio::vsock::test_utils;
    use crate::devices::virtio::vsock::test_utils::TestContext as VsockTestContext;

    const PEER_CID: u64 = 3;
    const PEER_BUF_ALLOC: u32 = 64 * 1024;

    #[derive(Debug)]
    struct MuxerTestContext {
        _vsock_test_ctx: VsockTestContext,
        // Two views of the same in-memory packet. rx-view for writing, tx-view for reading
        rx_pkt: VsockPacketRx,
        tx_pkt: VsockPacketTx,
        muxer: VsockMuxer,
    }

    impl Drop for MuxerTestContext {
        fn drop(&mut self) {
            std::fs::remove_file(self.muxer.host_sock_path.as_str()).unwrap();
        }
    }

    // Create a TempFile with a given prefix and return it as a nice String
    fn get_file(fprefix: &str) -> String {
        let listener_path = TempFile::new_with_prefix(fprefix).unwrap();
        listener_path
            .as_path()
            .as_os_str()
            .to_str()
            .unwrap()
            .to_owned()
    }

    impl MuxerTestContext {
        fn new(name: &str) -> Self {
            let vsock_test_ctx = VsockTestContext::new();
            let mut handler_ctx = vsock_test_ctx.create_event_handler_context();
            let mut rx_pkt = VsockPacketRx::new().unwrap();
            rx_pkt
                .parse(
                    &vsock_test_ctx.mem,
                    handler_ctx.device.queues[RXQ_INDEX].pop().unwrap().unwrap(),
                )
                .unwrap();
            let mut tx_pkt = VsockPacketTx::default();
            tx_pkt
                .parse(
                    &vsock_test_ctx.mem,
                    handler_ctx.device.queues[TXQ_INDEX].pop().unwrap().unwrap(),
                )
                .unwrap();

            let mut muxer = VsockMuxer::new(PEER_CID, get_file(name)).unwrap();
            muxer.activate().unwrap();
            Self {
                _vsock_test_ctx: vsock_test_ctx,
                rx_pkt,
                tx_pkt,
                muxer,
            }
        }

        fn init_tx_pkt(&mut self, local_port: u32, peer_port: u32, op: u16) -> &mut VsockPacketTx {
            self.tx_pkt
                .hdr
                .set_type(uapi::VSOCK_TYPE_STREAM)
                .set_src_cid(PEER_CID)
                .set_dst_cid(uapi::VSOCK_HOST_CID)
                .set_src_port(peer_port)
                .set_dst_port(local_port)
                .set_op(op)
                .set_buf_alloc(PEER_BUF_ALLOC);
            &mut self.tx_pkt
        }

        fn init_data_tx_pkt(
            &mut self,
            local_port: u32,
            peer_port: u32,
            mut data: &[u8],
        ) -> &mut VsockPacketTx {
            assert!(data.len() <= self.tx_pkt.buf_size() as usize);
            let tx_pkt = self.init_tx_pkt(local_port, peer_port, uapi::VSOCK_OP_RW);
            tx_pkt.hdr.set_len(u32::try_from(data.len()).unwrap());

            let data_len = data.len().try_into().unwrap(); // store in tmp var to make borrow checker happy.
            self.rx_pkt
                .read_at_offset_from(&self._vsock_test_ctx.mem, &mut data, 0, data_len)
                .unwrap();
            &mut self.tx_pkt
        }

        fn send(&mut self) {
            self.muxer.send_pkt(&self.tx_pkt);
        }

        fn recv(&mut self) {
            self.muxer
                .recv_pkt(&self._vsock_test_ctx.mem, &mut self.rx_pkt)
                .unwrap();
        }

        fn notify_muxer(&mut self) {
            self.muxer.notify(EventSet::IN);
        }

        fn count_epoll_listeners(&self) -> (usize, usize) {
            let mut local_lsn_count = 0usize;
            let mut conn_lsn_count = 0usize;
            for key in self.muxer.listener_map.values() {
                match key {
                    EpollListener::LocalStream(_) => local_lsn_count += 1,
                    EpollListener::Connection { .. } => conn_lsn_count += 1,
                    _ => (),
                };
            }
            (local_lsn_count, conn_lsn_count)
        }

        fn create_local_listener(&self, port: u32) -> LocalListener {
            LocalListener::new(format!("{}_{}", self.muxer.host_sock_path, port))
        }

        /// Connect to the host socket without sending CONNECT, and have the muxer accept it.
        /// Returns the client end and the muxer-side FD of the pending socket.
        fn pending_connect(&mut self) -> (UnixStream, RawFd) {
            let stream = UnixStream::connect(self.muxer.host_sock_path()).unwrap();
            stream.set_nonblocking(true).unwrap();
            self.muxer
                .handle_event(self.muxer.host_sock.as_raw_fd(), EventSet::IN);
            let fd = *self.muxer.pending_connections.back().unwrap();
            (stream, fd)
        }

        fn local_connect(&mut self, peer_port: u32) -> (UnixStream, u32) {
            let (init_local_lsn_count, init_conn_lsn_count) = self.count_epoll_listeners();

            let mut stream = UnixStream::connect(self.muxer.host_sock_path.clone()).unwrap();
            stream.set_nonblocking(true).unwrap();
            // The muxer would now get notified of a new connection having arrived at its Unix
            // socket, so it can accept it.
            self.notify_muxer();

            // Just after having accepted a new local connection, the muxer should've added a new
            // `LocalStream` listener to its `listener_map`.
            let (local_lsn_count, _) = self.count_epoll_listeners();
            assert_eq!(local_lsn_count, init_local_lsn_count + 1);

            let buf = format!("CONNECT {}\n", peer_port);
            stream.write_all(buf.as_bytes()).unwrap();
            // The muxer would now get notified that data is available for reading from the locally
            // initiated connection.
            self.notify_muxer();

            // Successfully reading and parsing the connection request should have removed the
            // LocalStream epoll listener and added a Connection epoll listener.
            let (local_lsn_count, conn_lsn_count) = self.count_epoll_listeners();
            assert_eq!(local_lsn_count, init_local_lsn_count);
            assert_eq!(conn_lsn_count, init_conn_lsn_count + 1);

            // A LocalInit connection should've been added to the muxer connection map.  A new
            // local port should also have been allocated for the new LocalInit connection.
            let local_port = self.muxer.local_port_last;
            let key = ConnMapKey {
                local_port,
                peer_port,
            };
            assert!(self.muxer.conn_map.contains_key(&key));
            assert!(self.muxer.local_port_set.contains(&local_port));

            // A connection request for the peer should now be available from the muxer.
            assert!(self.muxer.has_pending_rx());
            self.recv();
            assert_eq!(self.rx_pkt.hdr.op(), uapi::VSOCK_OP_REQUEST);
            assert_eq!(self.rx_pkt.hdr.dst_port(), peer_port);
            assert_eq!(self.rx_pkt.hdr.src_port(), local_port);

            self.init_tx_pkt(local_port, peer_port, uapi::VSOCK_OP_RESPONSE);
            self.send();

            let mut buf = [0u8; 32];
            let len = stream.read(&mut buf[..]).unwrap();
            assert_eq!(&buf[..len], format!("OK {}\n", local_port).as_bytes());

            (stream, local_port)
        }
    }

    #[derive(Debug)]
    struct LocalListener {
        path: PathBuf,
        sock: UnixListener,
    }
    impl LocalListener {
        fn new<P: AsRef<Path> + Clone + Debug>(path: P) -> Self {
            let path_buf = path.as_ref().to_path_buf();
            let sock = UnixListener::bind(path).unwrap();
            sock.set_nonblocking(true).unwrap();
            Self {
                path: path_buf,
                sock,
            }
        }
        fn accept(&mut self) -> UnixStream {
            let (stream, _) = self.sock.accept().unwrap();
            stream.set_nonblocking(true).unwrap();
            stream
        }
    }
    impl Drop for LocalListener {
        fn drop(&mut self) {
            std::fs::remove_file(&self.path).unwrap();
        }
    }

    /// Connection limit for tests that fill it, small enough to keep FD usage low.
    const TEST_MAX_CONNECTIONS: usize = 8;

    /// Assert that the muxer closed its end of a non-blocking socket.
    fn assert_socket_closed(stream: &mut UnixStream) {
        assert_eq!(stream.read(&mut [0u8; 1]).unwrap(), 0);
    }

    /// Assert that the muxer still holds its end of a non-blocking socket open.
    fn assert_socket_open(stream: &mut UnixStream) {
        assert_eq!(
            stream.read(&mut [0u8; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn test_muxer_epoll_listener() {
        let ctx = MuxerTestContext::new("muxer_epoll_listener");
        assert_eq!(ctx.muxer.as_raw_fd(), ctx.muxer.epoll.as_raw_fd());
        assert_eq!(ctx.muxer.get_polled_evset(), EventSet::IN);
    }

    #[test]
    fn test_muxer_epoll_listener_regression() {
        let mut ctx = MuxerTestContext::new("muxer_epoll_listener");
        ctx.local_connect(1025);

        let (_, conn) = ctx.muxer.conn_map.iter().next().unwrap();

        assert_eq!(conn.get_polled_evset(), EventSet::IN);

        assert_eq!(ctx.muxer.metrics.conn_event_fails.count(), 0);

        let conn_eventfd = conn.as_raw_fd();

        ctx.muxer.handle_event(conn_eventfd, EventSet::OUT);

        assert_eq!(ctx.muxer.metrics.conn_event_fails.count(), 1);
    }

    #[test]
    fn test_bad_peer_pkt() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;
        const SOCK_DGRAM: u16 = 2;

        let mut ctx = MuxerTestContext::new("bad_peer_pkt");
        let tx_pkt = ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        tx_pkt.hdr.set_type(SOCK_DGRAM);
        ctx.send();

        // The guest sent a SOCK_DGRAM packet. Per the vsock spec, we need to reply with an RST
        // packet, since vsock only supports stream sockets.
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.rx_pkt.hdr.src_cid(), uapi::VSOCK_HOST_CID);
        assert_eq!(ctx.rx_pkt.hdr.dst_cid(), PEER_CID);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), LOCAL_PORT);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), PEER_PORT);

        // Any orphan (i.e. without a connection), non-RST packet, should be replied to with an
        // RST.
        let bad_ops = [
            uapi::VSOCK_OP_RESPONSE,
            uapi::VSOCK_OP_CREDIT_REQUEST,
            uapi::VSOCK_OP_CREDIT_UPDATE,
            uapi::VSOCK_OP_SHUTDOWN,
            uapi::VSOCK_OP_RW,
        ];
        for op in bad_ops.iter() {
            ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, *op);
            ctx.send();
            assert!(ctx.muxer.has_pending_rx());
            ctx.recv();
            assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
            assert_eq!(ctx.rx_pkt.hdr.src_port(), LOCAL_PORT);
            assert_eq!(ctx.rx_pkt.hdr.dst_port(), PEER_PORT);
        }

        // Any packet addressed to anything other than VSOCK_VHOST_CID should get dropped.
        assert!(!ctx.muxer.has_pending_rx());
        let tx_pkt = ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        tx_pkt.hdr.set_dst_cid(uapi::VSOCK_HOST_CID + 1);
        ctx.send();
        assert!(!ctx.muxer.has_pending_rx());
    }

    #[test]
    fn test_peer_request_reserved_port() {
        const PEER_PORT: u32 = 52;

        let mut ctx = MuxerTestContext::new("peer_request_reserved_port");
        for local_port in [HOST_PORT_RANGE_START, HOST_PORT_RANGE_END - 1] {
            let _listener = ctx.create_local_listener(local_port);
            ctx.init_tx_pkt(local_port, PEER_PORT, uapi::VSOCK_OP_REQUEST);
            ctx.send();
            assert!(ctx.muxer.conn_map.is_empty());
            ctx.recv();
            assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
            assert_eq!(ctx.rx_pkt.hdr.src_port(), local_port);
            assert_eq!(ctx.rx_pkt.hdr.dst_port(), PEER_PORT);
        }

        // A host-initiated connection to the same guest port can't collide with a guest one.
        let (_stream, local_port) = ctx.local_connect(PEER_PORT);
        assert_eq!(local_port, HOST_PORT_RANGE_START);
        assert_eq!(ctx.muxer.conn_map.len(), 1);
    }

    #[test]
    fn test_peer_connection() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        let mut ctx = MuxerTestContext::new("peer_connection");

        // Test peer connection refused.
        ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.rx_pkt.hdr.len(), 0);
        assert_eq!(ctx.rx_pkt.hdr.src_cid(), uapi::VSOCK_HOST_CID);
        assert_eq!(ctx.rx_pkt.hdr.dst_cid(), PEER_CID);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), LOCAL_PORT);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), PEER_PORT);

        // Test peer connection accepted.
        let mut listener = ctx.create_local_listener(LOCAL_PORT);
        ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        assert_eq!(ctx.muxer.conn_map.len(), 1);
        let mut stream = listener.accept();
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.rx_pkt.hdr.len(), 0);
        assert_eq!(ctx.rx_pkt.hdr.src_cid(), uapi::VSOCK_HOST_CID);
        assert_eq!(ctx.rx_pkt.hdr.dst_cid(), PEER_CID);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), LOCAL_PORT);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), PEER_PORT);
        let key = ConnMapKey {
            local_port: LOCAL_PORT,
            peer_port: PEER_PORT,
        };
        assert!(ctx.muxer.conn_map.contains_key(&key));

        // Test guest -> host data flow.
        let data = [1, 2, 3, 4];
        ctx.init_data_tx_pkt(LOCAL_PORT, PEER_PORT, &data);
        ctx.send();
        let mut buf = vec![0; data.len()];
        stream.read_exact(buf.as_mut_slice()).unwrap();
        assert_eq!(buf.as_slice(), data);

        // Test host -> guest data flow.
        let data = [5u8, 6, 7, 8];
        stream.write_all(&data).unwrap();

        // When data is available on the local stream, an EPOLLIN event would normally be delivered
        // to the muxer's nested epoll FD. For testing only, we can fake that event notification
        // here.
        ctx.notify_muxer();
        // After being notified, the muxer should've figured out that RX data was available for one
        // of its connections, so it should now be reporting that it can fill in an RX packet.
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RW);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), LOCAL_PORT);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), PEER_PORT);

        let buf = test_utils::read_packet_data(&ctx.tx_pkt, 4);
        assert_eq!(&buf, &data);

        // The connection stays scheduled until the stream drains, then has no more pending RX.
        ctx.muxer
            .recv_pkt(&ctx._vsock_test_ctx.mem, &mut ctx.rx_pkt)
            .unwrap_err();
        assert!(!ctx.muxer.has_pending_rx());
    }

    #[test]
    fn test_local_connection() {
        // Test guest -> host data flow.
        let mut ctx = MuxerTestContext::new("local_connection");
        let peer_port = 1025;
        let (mut stream, local_port) = ctx.local_connect(peer_port);

        let data = [1, 2, 3, 4];
        ctx.init_data_tx_pkt(local_port, peer_port, &data);
        ctx.send();

        let mut buf = vec![0u8; data.len()];
        stream.read_exact(buf.as_mut_slice()).unwrap();
        assert_eq!(buf.as_slice(), &data);

        // Test host -> guest data flow.
        let mut ctx = MuxerTestContext::new("local_connection");
        let peer_port = 1025;
        let (mut stream, local_port) = ctx.local_connect(peer_port);

        let data = [5, 6, 7, 8];
        stream.write_all(&data).unwrap();
        ctx.notify_muxer();

        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RW);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), local_port);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), peer_port);

        let buf = test_utils::read_packet_data(&ctx.tx_pkt, 4);
        assert_eq!(&buf, &data);
    }

    #[test]
    fn test_starvation_drops_and_rearms_epoll_listener() {
        // End-to-end regression test for the guest-RX-starvation busy-spin at the muxer
        // layer. When a connection has host data pending but the guest provides no RX
        // buffer to drain it, the muxer must drop the connection's epoll listener (so the
        // nested epoll fd goes quiet instead of re-firing IN forever), and re-arm it once
        // the pending packet is delivered on RX-queue refill.
        let mut ctx = MuxerTestContext::new("starvation_data");
        let peer_port = 1025;
        let (mut stream, local_port) = ctx.local_connect(peer_port);
        let key = ConnMapKey {
            local_port,
            peer_port,
        };
        let conn_fd = ctx.muxer.conn_map.get(&key).unwrap().as_raw_fd();

        // Established connection is registered with an epoll listener.
        assert!(ctx.muxer.listener_map.contains_key(&conn_fd));
        assert_eq!(ctx.count_epoll_listeners().1, 1);

        // Host writes data; drive the muxer without providing a guest RX buffer.
        stream.write_all(&[1, 2, 3, 4]).unwrap();
        ctx.notify_muxer();

        // The connection now has an undeliverable pending RX, so its epoll listener
        // must have been dropped - the nested epoll fd goes quiet.
        assert!(ctx.muxer.has_pending_rx());
        assert!(!ctx.muxer.listener_map.contains_key(&conn_fd));
        assert_eq!(ctx.count_epoll_listeners().1, 0);

        // The guest posts an RX buffer: recv delivers the packet, but the connection stays
        // scheduled (and its listener dropped) while the stream may still hold data.
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RW);
        assert!(!ctx.muxer.listener_map.contains_key(&conn_fd));

        // Draining the stream clears the pending RX and re-arms the epoll listener.
        ctx.muxer
            .recv_pkt(&ctx._vsock_test_ctx.mem, &mut ctx.rx_pkt)
            .unwrap_err();
        assert!(ctx.muxer.listener_map.contains_key(&conn_fd));
        assert_eq!(ctx.count_epoll_listeners().1, 1);
    }

    #[test]
    fn test_killed_conn_drops_epoll_listener() {
        // A killed connection must not keep an epoll listener, or the nested epoll fd
        // re-fires forever on a peer-closed stream that no write can ever satisfy.
        let mut ctx = MuxerTestContext::new("killed_conn_out");
        let peer_port = 1025;
        let (stream, local_port) = ctx.local_connect(peer_port);
        let key = ConnMapKey {
            local_port,
            peer_port,
        };
        let conn_fd = ctx.muxer.conn_map.get(&key).unwrap().as_raw_fd();
        assert!(ctx.muxer.listener_map.contains_key(&conn_fd));

        // Fill the host socket's send buffer, so further data lands in the TX buffer.
        let data = vec![0xffu8; ctx.tx_pkt.buf_size() as usize];
        let mut sends = 0;
        while !ctx
            .muxer
            .conn_map
            .get(&key)
            .unwrap()
            .get_polled_evset()
            .contains(EventSet::OUT)
        {
            ctx.init_data_tx_pkt(local_port, peer_port, data.as_slice());
            ctx.send();
            sends += 1;
            assert!(sends < 1024, "TX buffer never filled up");
        }

        // The host end goes away while data is still buffered.
        drop(stream);

        // The failing flush kills the connection, which must drop its listener.
        ctx.muxer.notify(EventSet::IN);
        assert_eq!(
            ctx.muxer.conn_map.get(&key).unwrap().state(),
            ConnState::Killed
        );
        assert!(!ctx.muxer.listener_map.contains_key(&conn_fd));
        assert_eq!(ctx.count_epoll_listeners().1, 0);
    }

    #[test]
    fn test_starvation_drops_epoll_listener_on_host_eof() {
        // Same as `test_starvation_drops_and_rearms_epoll_listener`, but the host closes
        // its end (EOF) instead of writing data. No host-side entity can break the loop,
        // so dropping the listener is what makes the nested epoll fd quiet.
        let mut ctx = MuxerTestContext::new("starvation_eof");
        let peer_port = 1025;
        let (stream, local_port) = ctx.local_connect(peer_port);
        let key = ConnMapKey {
            local_port,
            peer_port,
        };
        let conn_fd = ctx.muxer.conn_map.get(&key).unwrap().as_raw_fd();
        assert!(ctx.muxer.listener_map.contains_key(&conn_fd));

        // Close the host end and drive the muxer without a guest RX buffer.
        drop(stream);
        ctx.notify_muxer();

        // The pending EOF (SHUTDOWN) is undeliverable, so the listener must be dropped.
        assert!(ctx.muxer.has_pending_rx());
        assert!(!ctx.muxer.listener_map.contains_key(&conn_fd));
        assert_eq!(ctx.count_epoll_listeners().1, 0);
    }

    #[test]
    fn test_local_close() {
        let peer_port = 1025;
        let mut ctx = MuxerTestContext::new("local_close");
        let local_port;
        {
            let (_stream, local_port_) = ctx.local_connect(peer_port);
            local_port = local_port_;
        }
        // Local var `_stream` was now dropped, thus closing the local stream. After the muxer gets
        // notified via EPOLLIN, it should attempt to gracefully shutdown the connection, issuing a
        // VSOCK_OP_SHUTDOWN with both no-more-send and no-more-recv indications set.
        ctx.notify_muxer();
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_SHUTDOWN);
        assert_ne!(ctx.rx_pkt.hdr.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_SEND, 0);
        assert_ne!(ctx.rx_pkt.hdr.flags() & uapi::VSOCK_FLAGS_SHUTDOWN_RCV, 0);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), local_port);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), peer_port);

        // The connection should get removed (and its local port freed), after the peer replies
        // with an RST.
        ctx.init_tx_pkt(local_port, peer_port, uapi::VSOCK_OP_RST);
        ctx.send();
        let key = ConnMapKey {
            local_port,
            peer_port,
        };
        assert!(!ctx.muxer.conn_map.contains_key(&key));
        assert!(!ctx.muxer.local_port_set.contains(&local_port));
    }

    #[test]
    fn test_peer_connection_null_path() {
        let listener = LocalListener::new(get_file("peer_connection_null_path"));
        let path = format!("{}\0suffix", listener.path.display());

        assert_eq!(
            VsockMuxer::connect_nonblocking(&path).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert_eq!(
            listener.sock.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn test_peer_connection_backlog_full() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        let mut ctx = MuxerTestContext::new("peer_connection_backlog_full");
        let mut listener = ctx.create_local_listener(LOCAL_PORT);
        // Shrink the backlog so filling it stays within the test fd limit.
        // SAFETY: valid, listening fd; the return value is checked.
        assert_eq!(unsafe { libc::listen(listener.sock.as_raw_fd(), 0) }, 0);

        let mut pending = Vec::new();
        loop {
            match VsockMuxer::connect_nonblocking(listener.path.to_str().unwrap()) {
                Ok(stream) => pending.push(stream),
                Err(err) => {
                    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
                    break;
                }
            }
        }

        ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        assert!(ctx.muxer.conn_map.is_empty());
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), LOCAL_PORT);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), PEER_PORT);

        for _ in pending {
            drop(listener.accept());
        }

        ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        assert_eq!(ctx.muxer.conn_map.len(), 1);
        let _stream = listener.accept();
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), LOCAL_PORT);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), PEER_PORT);
    }

    #[test]
    fn test_peer_close() {
        let peer_port = 1025;
        let local_port = 1026;
        let mut ctx = MuxerTestContext::new("peer_close");

        let mut sock = ctx.create_local_listener(local_port);
        ctx.init_tx_pkt(local_port, peer_port, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let mut stream = sock.accept();

        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), local_port);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), peer_port);
        let key = ConnMapKey {
            local_port,
            peer_port,
        };
        assert!(ctx.muxer.conn_map.contains_key(&key));

        // Emulate a full shutdown from the peer (no-more-send + no-more-recv).
        let tx_pkt = ctx.init_tx_pkt(local_port, peer_port, uapi::VSOCK_OP_SHUTDOWN);
        tx_pkt.hdr.set_flag(uapi::VSOCK_FLAGS_SHUTDOWN_SEND);
        tx_pkt.hdr.set_flag(uapi::VSOCK_FLAGS_SHUTDOWN_RCV);
        ctx.send();

        // Now, the muxer should remove the connection from its map, and reply with an RST.
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.rx_pkt.hdr.src_port(), local_port);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), peer_port);
        let key = ConnMapKey {
            local_port,
            peer_port,
        };
        assert!(!ctx.muxer.conn_map.contains_key(&key));

        // The muxer should also drop / close the local Unix socket for this connection.
        let mut buf = vec![0u8; 16];
        assert_eq!(stream.read(buf.as_mut_slice()).unwrap(), 0);
    }

    #[test]
    fn test_muxer_rxq() {
        let mut ctx = MuxerTestContext::new("muxer_rxq");
        let local_port = 1026;
        let peer_port_first = 1025;
        let mut listener = ctx.create_local_listener(local_port);
        let mut streams: Vec<UnixStream> = Vec::new();

        for peer_port in peer_port_first..peer_port_first + defs::MUXER_RXQ_SIZE {
            ctx.init_tx_pkt(local_port, peer_port, uapi::VSOCK_OP_REQUEST);
            ctx.send();
            streams.push(listener.accept());
        }

        // The muxer RX queue should now be full (with connection reponses), but still
        // synchronized.
        assert!(ctx.muxer.rxq.is_synced());

        // One more queued reply should desync the RX queue.
        ctx.init_tx_pkt(
            local_port,
            peer_port_first + defs::MUXER_RXQ_SIZE,
            uapi::VSOCK_OP_REQUEST,
        );
        ctx.send();
        assert!(!ctx.muxer.rxq.is_synced());

        // With an out-of-sync queue, an RST should evict any non-RST packet from the queue, and
        // take its place. We'll check that by making sure that the last packet popped from the
        // queue is an RST.
        ctx.init_tx_pkt(local_port + 1, peer_port_first, uapi::VSOCK_OP_REQUEST);
        ctx.send();

        for peer_port in peer_port_first..peer_port_first + defs::MUXER_RXQ_SIZE - 1 {
            ctx.recv();
            assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
            // The response order should hold. The evicted response should have been the last
            // enqueued.
            assert_eq!(ctx.rx_pkt.hdr.dst_port(), peer_port);
        }
        // There should be one more packet in the queue: the RST.
        assert_eq!(ctx.muxer.rxq.len(), 1);
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);

        // The queue should now be empty, but out-of-sync, so the muxer should report it has some
        // pending RX.
        assert!(ctx.muxer.rxq.is_empty());
        assert!(!ctx.muxer.rxq.is_synced());
        assert!(ctx.muxer.has_pending_rx());

        // The next recv should sync the queue back up. It should also yield one of the two
        // responses that are still left:
        // - the one that desynchronized the queue; and
        // - the one that got evicted by the RST.
        ctx.recv();
        assert!(ctx.muxer.rxq.is_synced());
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);

        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
    }

    #[test]
    fn test_muxer_killq() {
        let mut ctx = MuxerTestContext::new("muxer_killq");
        let local_port = 1026;
        let peer_port_first = 1025;
        let peer_port_last = peer_port_first + defs::MUXER_KILLQ_SIZE;
        let mut listener = ctx.create_local_listener(local_port);

        for peer_port in peer_port_first..=peer_port_last {
            ctx.init_tx_pkt(local_port, peer_port, uapi::VSOCK_OP_REQUEST);
            ctx.send();
            ctx.notify_muxer();
            ctx.recv();
            assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
            assert_eq!(ctx.rx_pkt.hdr.src_port(), local_port);
            assert_eq!(ctx.rx_pkt.hdr.dst_port(), peer_port);
            {
                let _stream = listener.accept();
            }
            ctx.notify_muxer();
            ctx.recv();
            assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_SHUTDOWN);
            assert_eq!(ctx.rx_pkt.hdr.src_port(), local_port);
            assert_eq!(ctx.rx_pkt.hdr.dst_port(), peer_port);
            // The kill queue should be synchronized, up until the `defs::MUXER_KILLQ_SIZE`th
            // connection we schedule for termination.
            assert_eq!(
                ctx.muxer.killq.is_synced(),
                peer_port < peer_port_first + defs::MUXER_KILLQ_SIZE
            );
        }

        assert!(!ctx.muxer.killq.is_synced());
        assert!(!ctx.muxer.has_pending_rx());

        // Wait for the kill timers to expire.
        std::thread::sleep(std::time::Duration::from_millis(
            csm_defs::CONN_SHUTDOWN_TIMEOUT_MS,
        ));

        // Trigger a kill queue sweep, by requesting a new connection.
        ctx.init_tx_pkt(local_port, peer_port_last + 1, uapi::VSOCK_OP_REQUEST);
        ctx.send();

        // Check that MUXER_KILLQ_SIZE + 2 connections were added
        // We count +2, because there are two extra connections being
        // done outside of the loop.
        assert_eq!(ctx.muxer.metrics.conns_added.count(), 130);
        // Check that MUXER_KILLQ_SIZE connections were killed
        assert_eq!(
            ctx.muxer.metrics.conns_killed.count(),
            u64::from(defs::MUXER_KILLQ_SIZE)
        );
        // No connections should be removed at this point.
        assert_eq!(ctx.muxer.metrics.conns_removed.count(), 0);

        assert_eq!(ctx.muxer.metrics.killq_resync.count(), 1);
        // After sweeping the kill queue, it should now be synced (assuming the RX queue is larger
        // than the kill queue, since an RST packet will be queued for each killed connection).
        assert!(ctx.muxer.killq.is_synced());
        assert!(ctx.muxer.has_pending_rx());
        // There should be `defs::MUXER_KILLQ_SIZE` RSTs in the RX queue, from terminating the
        // dying connections in the recent killq sweep.
        for _p in peer_port_first..peer_port_last {
            ctx.recv();
            assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
            assert_eq!(ctx.rx_pkt.hdr.src_port(), local_port);
        }

        // The connections should have been removed here.
        assert_eq!(
            ctx.muxer.metrics.conns_removed.count(),
            u64::from(defs::MUXER_KILLQ_SIZE)
        );

        // There should be one more packet in the RX queue: the connection response our request
        // that triggered the kill queue sweep.
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.rx_pkt.hdr.dst_port(), peer_port_last + 1);

        assert!(!ctx.muxer.has_pending_rx());
    }

    #[test]
    fn test_regression_handshake() {
        // Address one of the issues found while fixing the following issue:
        // https://github.com/firecracker-microvm/firecracker/issues/1751
        // This test checks that the handshake message is not accounted for
        let mut ctx = MuxerTestContext::new("regression_handshake");
        let peer_port = 1025;

        // Create a local connection.
        let (_, local_port) = ctx.local_connect(peer_port);

        // Get the connection from the connection map.
        let key = ConnMapKey {
            local_port,
            peer_port,
        };
        let conn = ctx.muxer.conn_map.get_mut(&key).unwrap();

        // Check that fwd_cnt is 0 - "OK ..." was not accounted for.
        assert_eq!(conn.fwd_cnt().0, 0);
    }

    #[test]
    fn test_regression_rxq_pop() {
        // Address one of the issues found while fixing the following issue:
        // https://github.com/firecracker-microvm/firecracker/issues/1751
        // This test checks that a connection is not popped out of the muxer
        // rxq when multiple flags are set
        let mut ctx = MuxerTestContext::new("regression_rxq_pop");
        let peer_port = 1025;
        let (mut stream, local_port) = ctx.local_connect(peer_port);

        // Send some data.
        let data = [5u8, 6, 7, 8];
        stream.write_all(&data).unwrap();
        ctx.notify_muxer();

        // Get the connection from the connection map.
        let key = ConnMapKey {
            local_port,
            peer_port,
        };
        let conn = ctx.muxer.conn_map.get_mut(&key).unwrap();

        // Forcefully insert another flag.
        conn.insert_credit_update();

        // Call recv twice in order to check that the connection is still
        // in the rxq.
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();
        assert!(ctx.muxer.has_pending_rx());
        ctx.recv();

        // Since initially the connection had two flags set, now there should
        // not be any pending RX in the muxer.
        assert!(!ctx.muxer.has_pending_rx());
    }

    #[test]
    fn test_vsock_basic_metrics() {
        let mut ctx = MuxerTestContext::new("vsock_basic_metrics");

        // Create a basic connection.
        let peer_port = 1025;
        let (mut stream, local_port) = ctx.local_connect(peer_port);

        // Once the handshake is done, we check that the TX bytes count has
        // not been increased.
        assert_eq!(ctx.muxer.metrics.tx_bytes_count.count(), 0);

        // Check that one packet was sent through the handshake.
        assert_eq!(ctx.muxer.metrics.tx_packets_count.count(), 1);

        // Check that one packet was received through the handshake.
        assert_eq!(ctx.muxer.metrics.rx_packets_count.count(), 1);

        // Check that a new connection was added.
        assert_eq!(ctx.muxer.metrics.conns_added.count(), 1);

        // Send some data from guest to host.
        let data = [1, 2, 3, 4];
        ctx.init_data_tx_pkt(local_port, peer_port, &data);
        ctx.send();

        // Check that tx_bytes was incremented.
        assert_eq!(ctx.muxer.metrics.tx_bytes_count.count(), data.len() as u64);

        // Check that one packet was accounted for.
        assert_eq!(ctx.muxer.metrics.tx_packets_count.count(), 2);

        // Send some data from the host to the guest.
        let data = [1, 2, 3, 4, 5, 6];
        stream.write_all(&data).unwrap();
        ctx.notify_muxer();
        ctx.recv();

        // Check that a packet was received.
        assert_eq!(ctx.muxer.metrics.rx_packets_count.count(), 2);

        // Check that the 6 bytes have been received.
        assert_eq!(ctx.muxer.metrics.rx_bytes_count.count(), data.len() as u64);

        // Send a connection reset.
        ctx.init_tx_pkt(local_port, peer_port, uapi::VSOCK_OP_RST);
        ctx.send();

        // Check that the connection was removed due to sending a rst packet.
        assert_eq!(ctx.muxer.metrics.conns_removed.count(), 1);
    }

    #[test]
    fn test_pending_connections_evict_oldest() {
        // Fill every slot with host sockets that have not sent CONNECT.
        let mut ctx = MuxerTestContext::new("pending_evict_oldest");
        ctx.muxer.max_connections = TEST_MAX_CONNECTIONS;
        let mut clients: Vec<_> = (0..TEST_MAX_CONNECTIONS)
            .map(|_| ctx.pending_connect().0)
            .collect();
        assert_eq!(ctx.muxer.pending_connections.len(), TEST_MAX_CONNECTIONS);
        assert!(ctx.muxer.conn_map.is_empty());

        // One more host socket closes only the oldest pending one.
        let (mut newest, newest_fd) = ctx.pending_connect();
        assert_socket_closed(&mut clients[0]);
        for client in &mut clients[1..] {
            assert_socket_open(client);
        }
        assert_eq!(ctx.muxer.pending_connections.len(), TEST_MAX_CONNECTIONS);
        assert_eq!(ctx.muxer.pending_connections.back(), Some(&newest_fd));

        // Promoting a pending socket into a vsock connection needs no additional slot.
        newest.write_all(b"CONNECT 52\n").unwrap();
        ctx.notify_muxer();
        assert_eq!(ctx.muxer.conn_map.len(), 1);
        assert_eq!(
            ctx.muxer.pending_connections.len(),
            TEST_MAX_CONNECTIONS - 1
        );
        assert_socket_open(&mut clients[1]);
    }

    #[test]
    fn test_peer_connection_evicts_oldest_pending() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        // Fill the limit with one established connection and pending host sockets.
        let mut ctx = MuxerTestContext::new("peer_evicts_pending");
        ctx.muxer.max_connections = TEST_MAX_CONNECTIONS;
        let (mut established, _) = ctx.local_connect(52);
        let mut clients: Vec<_> = (0..TEST_MAX_CONNECTIONS - 1)
            .map(|_| ctx.pending_connect().0)
            .collect();

        // A guest-initiated connection closes the oldest pending socket, not the
        // established connection.
        let mut listener = ctx.create_local_listener(LOCAL_PORT);
        ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let _stream = listener.accept();
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.muxer.conn_map.len(), 2);
        assert_eq!(
            ctx.muxer.pending_connections.len(),
            TEST_MAX_CONNECTIONS - 2
        );
        assert_socket_closed(&mut clients[0]);
        assert_socket_open(&mut clients[1]);
        assert_socket_open(&mut established);
    }

    #[test]
    fn test_connection_limit_without_pending_sockets() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        // Fill the limit with guest-initiated vsock connections only.
        let mut ctx = MuxerTestContext::new("connection_limit");
        ctx.muxer.max_connections = TEST_MAX_CONNECTIONS;
        let mut listener = ctx.create_local_listener(LOCAL_PORT);
        let mut streams = Vec::new();
        for offset in 0..u32::try_from(TEST_MAX_CONNECTIONS).unwrap() {
            ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT + offset, uapi::VSOCK_OP_REQUEST);
            ctx.send();
            streams.push(listener.accept());
            ctx.recv();
            assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
        }
        assert!(ctx.muxer.pending_connections.is_empty());

        // An incoming host connection is refused without dropping any vsock connection.
        let mut client = UnixStream::connect(ctx.muxer.host_sock_path()).unwrap();
        client.set_nonblocking(true).unwrap();
        ctx.notify_muxer();
        assert_socket_closed(&mut client);
        assert!(ctx.muxer.pending_connections.is_empty());

        // Guest-initiated connections are refused as well.
        ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT - 1, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let mut rejected = listener.accept();
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.muxer.conn_map.len(), TEST_MAX_CONNECTIONS);
        assert_socket_closed(&mut rejected);
        for stream in &mut streams {
            assert_socket_open(stream);
        }
    }

    #[test]
    fn test_evicted_socket_stale_event() {
        // Fill every slot with host sockets that have not sent CONNECT, and have the oldest
        // one send CONNECT just as a new host socket arrives.
        let mut ctx = MuxerTestContext::new("evicted_stale_event");
        ctx.muxer.max_connections = TEST_MAX_CONNECTIONS;
        let (mut oldest, oldest_fd) = ctx.pending_connect();
        let _clients: Vec<_> = (1..TEST_MAX_CONNECTIONS)
            .map(|_| ctx.pending_connect().0)
            .collect();
        oldest.write_all(b"CONNECT 52\n").unwrap();
        let mut newest = UnixStream::connect(ctx.muxer.host_sock_path()).unwrap();
        newest.set_nonblocking(true).unwrap();

        // `epoll_wait` does not guarantee event order, so build the batch by hand: the new
        // host socket is accepted first, evicting the oldest socket, whose FD the new socket
        // usually reuses.
        let host_sock_fd = ctx.muxer.host_sock.as_raw_fd();
        ctx.muxer.ready_events[0] =
            EpollEvent::new(EventSet::IN, u64::try_from(host_sock_fd).unwrap());
        ctx.muxer.ready_events[1] =
            EpollEvent::new(EventSet::IN, u64::try_from(oldest_fd).unwrap());
        ctx.muxer.handle_ready_events(2);

        // The evicted socket's event is dropped instead of reaching the new socket.
        assert_eq!(ctx.muxer.ready_events[1].events(), 0);
        // The muxer closed the oldest socket with its CONNECT command unread, so the client
        // sees a reset rather than EOF.
        assert_eq!(
            oldest.read(&mut [0u8; 1]).unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        assert!(ctx.muxer.conn_map.is_empty());
        assert_eq!(ctx.muxer.pending_connections.len(), TEST_MAX_CONNECTIONS);
        let newest_fd = *ctx.muxer.pending_connections.back().unwrap();
        assert!(matches!(
            ctx.muxer.listener_map.get(&newest_fd),
            Some(EpollListener::LocalStream(_))
        ));
        assert_socket_open(&mut newest);
    }

    #[test]
    fn test_pending_connections_cleanup_and_reset() {
        // Each way a pending socket leaves the queue: a valid CONNECT, an invalid
        // command, and the client closing its end.
        let mut ctx = MuxerTestContext::new("pending_cleanup");
        let (mut valid, _) = ctx.pending_connect();
        let (mut invalid, _) = ctx.pending_connect();
        let (closed, _) = ctx.pending_connect();
        valid.write_all(b"CONNECT 52\n").unwrap();
        ctx.notify_muxer();
        assert_eq!(ctx.muxer.pending_connections.len(), 2);
        assert_eq!(ctx.muxer.conn_map.len(), 1);
        invalid.write_all(b"INVALID 52\n").unwrap();
        ctx.notify_muxer();
        assert_socket_closed(&mut invalid);
        assert_eq!(ctx.muxer.pending_connections.len(), 1);
        drop(closed);
        ctx.notify_muxer();
        assert!(ctx.muxer.pending_connections.is_empty());

        // Reset closes pending sockets and clears the queue, and the muxer accepts new
        // host sockets after reactivation.
        let (mut pending, _) = ctx.pending_connect();
        ctx.muxer.reset();
        assert!(ctx.muxer.pending_connections.is_empty());
        assert!(ctx.muxer.conn_map.is_empty());
        assert!(ctx.muxer.listener_map.is_empty());
        assert_socket_closed(&mut pending);
        ctx.muxer.activate().unwrap();
        let (_client, _) = ctx.pending_connect();
        assert_eq!(ctx.muxer.pending_connections.len(), 1);
    }

    #[test]
    fn test_pending_connections_evict_oldest() {
        // Fill every slot with host sockets that have not sent CONNECT.
        let mut ctx = MuxerTestContext::new("pending_evict_oldest");
        ctx.muxer.max_connections = TEST_MAX_CONNECTIONS;
        let mut clients: Vec<_> = (0..TEST_MAX_CONNECTIONS)
            .map(|_| ctx.pending_connect().0)
            .collect();
        assert_eq!(ctx.muxer.pending_connections.len(), TEST_MAX_CONNECTIONS);
        assert!(ctx.muxer.conn_map.is_empty());

        // One more host socket closes only the oldest pending one.
        let (mut newest, newest_fd) = ctx.pending_connect();
        assert_socket_closed(&mut clients[0]);
        for client in &mut clients[1..] {
            assert_socket_open(client);
        }
        assert_eq!(ctx.muxer.pending_connections.len(), TEST_MAX_CONNECTIONS);
        assert_eq!(ctx.muxer.pending_connections.back(), Some(&newest_fd));

        // Promoting a pending socket into a vsock connection needs no additional slot.
        newest.write_all(b"CONNECT 52\n").unwrap();
        ctx.notify_muxer();
        assert_eq!(ctx.muxer.conn_map.len(), 1);
        assert_eq!(
            ctx.muxer.pending_connections.len(),
            TEST_MAX_CONNECTIONS - 1
        );
        assert_socket_open(&mut clients[1]);
    }

    #[test]
    fn test_peer_connection_evicts_oldest_pending() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        // Fill the limit with one established connection and pending host sockets.
        let mut ctx = MuxerTestContext::new("peer_evicts_pending");
        ctx.muxer.max_connections = TEST_MAX_CONNECTIONS;
        let (mut established, _) = ctx.local_connect(52);
        let mut clients: Vec<_> = (0..TEST_MAX_CONNECTIONS - 1)
            .map(|_| ctx.pending_connect().0)
            .collect();

        // A guest-initiated connection closes the oldest pending socket, not the
        // established connection.
        let mut listener = ctx.create_local_listener(LOCAL_PORT);
        ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let _stream = listener.accept();
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
        assert_eq!(ctx.muxer.conn_map.len(), 2);
        assert_eq!(
            ctx.muxer.pending_connections.len(),
            TEST_MAX_CONNECTIONS - 2
        );
        assert_socket_closed(&mut clients[0]);
        assert_socket_open(&mut clients[1]);
        assert_socket_open(&mut established);
    }

    #[test]
    fn test_connection_limit_without_pending_sockets() {
        const LOCAL_PORT: u32 = 1026;
        const PEER_PORT: u32 = 1025;

        // Fill the limit with guest-initiated vsock connections only.
        let mut ctx = MuxerTestContext::new("connection_limit");
        ctx.muxer.max_connections = TEST_MAX_CONNECTIONS;
        let mut listener = ctx.create_local_listener(LOCAL_PORT);
        let mut streams = Vec::new();
        for offset in 0..u32::try_from(TEST_MAX_CONNECTIONS).unwrap() {
            ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT + offset, uapi::VSOCK_OP_REQUEST);
            ctx.send();
            streams.push(listener.accept());
            ctx.recv();
            assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RESPONSE);
        }
        assert!(ctx.muxer.pending_connections.is_empty());

        // An incoming host connection is refused without dropping any vsock connection.
        let mut client = UnixStream::connect(ctx.muxer.host_sock_path()).unwrap();
        client.set_nonblocking(true).unwrap();
        ctx.notify_muxer();
        assert_socket_closed(&mut client);
        assert!(ctx.muxer.pending_connections.is_empty());

        // Guest-initiated connections are refused as well.
        ctx.init_tx_pkt(LOCAL_PORT, PEER_PORT - 1, uapi::VSOCK_OP_REQUEST);
        ctx.send();
        let mut rejected = listener.accept();
        ctx.recv();
        assert_eq!(ctx.rx_pkt.hdr.op(), uapi::VSOCK_OP_RST);
        assert_eq!(ctx.muxer.conn_map.len(), TEST_MAX_CONNECTIONS);
        assert_socket_closed(&mut rejected);
        for stream in &mut streams {
            assert_socket_open(stream);
        }
    }

    #[test]
    fn test_evicted_socket_stale_event() {
        // Fill every slot with host sockets that have not sent CONNECT, and have the oldest
        // one send CONNECT just as a new host socket arrives.
        let mut ctx = MuxerTestContext::new("evicted_stale_event");
        ctx.muxer.max_connections = TEST_MAX_CONNECTIONS;
        let (mut oldest, oldest_fd) = ctx.pending_connect();
        let _clients: Vec<_> = (1..TEST_MAX_CONNECTIONS)
            .map(|_| ctx.pending_connect().0)
            .collect();
        oldest.write_all(b"CONNECT 52\n").unwrap();
        let mut newest = UnixStream::connect(ctx.muxer.host_sock_path()).unwrap();
        newest.set_nonblocking(true).unwrap();

        // `epoll_wait` does not guarantee event order, so build the batch by hand: the new
        // host socket is accepted first, evicting the oldest socket, whose FD the new socket
        // usually reuses.
        let host_sock_fd = ctx.muxer.host_sock.as_raw_fd();
        ctx.muxer.ready_events[0] =
            EpollEvent::new(EventSet::IN, u64::try_from(host_sock_fd).unwrap());
        ctx.muxer.ready_events[1] =
            EpollEvent::new(EventSet::IN, u64::try_from(oldest_fd).unwrap());
        ctx.muxer.handle_ready_events(2);

        // The evicted socket's event is dropped instead of reaching the new socket.
        assert_eq!(ctx.muxer.ready_events[1].events(), 0);
        // The muxer closed the oldest socket with its CONNECT command unread, so the client
        // sees a reset rather than EOF.
        assert_eq!(
            oldest.read(&mut [0u8; 1]).unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        assert!(ctx.muxer.conn_map.is_empty());
        assert_eq!(ctx.muxer.pending_connections.len(), TEST_MAX_CONNECTIONS);
        let newest_fd = *ctx.muxer.pending_connections.back().unwrap();
        assert!(matches!(
            ctx.muxer.listener_map.get(&newest_fd),
            Some(EpollListener::LocalStream(_))
        ));
        assert_socket_open(&mut newest);
    }

    #[test]
    fn test_pending_connections_cleanup_and_reset() {
        // Each way a pending socket leaves the queue: a valid CONNECT, an invalid
        // command, and the client closing its end.
        let mut ctx = MuxerTestContext::new("pending_cleanup");
        let (mut valid, _) = ctx.pending_connect();
        let (mut invalid, _) = ctx.pending_connect();
        let (closed, _) = ctx.pending_connect();
        valid.write_all(b"CONNECT 52\n").unwrap();
        ctx.notify_muxer();
        assert_eq!(ctx.muxer.pending_connections.len(), 2);
        assert_eq!(ctx.muxer.conn_map.len(), 1);
        invalid.write_all(b"INVALID 52\n").unwrap();
        ctx.notify_muxer();
        assert_socket_closed(&mut invalid);
        assert_eq!(ctx.muxer.pending_connections.len(), 1);
        drop(closed);
        ctx.notify_muxer();
        assert!(ctx.muxer.pending_connections.is_empty());

        // Reset closes pending sockets and clears the queue, and the muxer accepts new
        // host sockets after reactivation.
        let (mut pending, _) = ctx.pending_connect();
        ctx.muxer.reset();
        assert!(ctx.muxer.pending_connections.is_empty());
        assert!(ctx.muxer.conn_map.is_empty());
        assert!(ctx.muxer.listener_map.is_empty());
        assert_socket_closed(&mut pending);
        ctx.muxer.activate().unwrap();
        let (_client, _) = ctx.pending_connect();
        assert_eq!(ctx.muxer.pending_connections.len(), 1);
    }
}
