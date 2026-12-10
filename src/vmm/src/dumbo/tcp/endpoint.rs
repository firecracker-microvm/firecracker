// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// When designing the MMDS, we thought about a split in functionality, were we have some basic
// building blocks (such as the simplified TCP implementation, and the micro HTTP server) which can
// even be exported as libraries at some point, and then we have things built on top of those.
// That's why the Connection struct (and the upcoming TcpHandler) do not log things, or increase
// metrics, but rather express status via return values. The Endpoint struct implements our HTTP
// based interaction with the MMDS, making use of the aforementioned building blocks, and is
// totally specific to Firecracker. Ideally, the current crate should only contain the generic
// components, but since the separation/interface is not very well defined yet, we keep the
// Endpoint in here too for the time being.

use std::fmt::Debug;
use std::num::{NonZeroU16, Wrapping};
use std::sync::Arc;
use std::time::{Duration, Instant};

use micro_http::{Body, Request, RequestError, Response, StatusCode, Version};
use utils::time::Clock;

use crate::dumbo::pdu::Incomplete;
use crate::dumbo::pdu::bytes::NetworkBytes;
use crate::dumbo::pdu::tcp::TcpSegment;
use crate::dumbo::tcp::connection::{Connection, PassiveOpenError, RecvStatusFlags};
use crate::dumbo::tcp::{MAX_WINDOW_SIZE, NextSegmentStatus, seq_after};
use crate::logger::IncMetric;
use crate::mmds::metrics::MmdsMetrics;

pub(crate) const EVICTION_THRESHOLD: Duration = Duration::from_secs(10);
const CONNECTION_RTO_PERIOD: Duration = Duration::from_millis(300);
const CONNECTION_RTO_COUNT_MAX: NonZeroU16 = NonZeroU16::new(15).unwrap();

// This is one plus the size of the largest bytestream carrying an HTTP request we are willing to
// accept. It's limited in order to have a bound on memory usage. This value should be plenty for
// imaginable regular MMDS requests.
// TODO: Maybe at some point include this in the checks we do when populating the MMDS via the API,
// since it effectively limits the size of the keys (URIs) we're willing to use.
const RCV_BUF_MAX_SIZE: u32 = 2500;

const _: () = assert!(RCV_BUF_MAX_SIZE <= MAX_WINDOW_SIZE);

// What the endpoint does with the bytes it receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    // Requests are parsed and answered.
    Open,
    // A request could not be parsed, so there is no telling where the next one starts. Received
    // bytes are discarded, the connection is closed once the error response has been
    // acknowledged, and it is reset if more bytes arrive after our FIN.
    Rejected,
    // The connection is resetting. Incoming segments are ignored.
    Stopped,
}

// Represents the local endpoint of a HTTP over TCP connection which carries GET requests
// to the MMDS.
#[derive(Debug)]
pub struct Endpoint {
    // A fixed size buffer used to store bytes received via TCP. If the current request does not
    // fit within, we reset the connection, since we see this as a hard memory bound.
    receive_buf: [u8; RCV_BUF_MAX_SIZE as usize],
    // Represents the next available position in the buffer.
    receive_buf_left: usize,
    // This is filled with the HTTP response bytes after we parse a request and generate the reply.
    response_buf: Vec<u8>,
    // The sequence number of the first byte of `response_buf`, used to track if the entire
    // `response_buf` was acknowledged.
    initial_response_seq: Wrapping<u32>,
    // The TCP connection that does all the receiving/sending work.
    connection: Connection,
    // Source of time for the RTO and eviction checks.
    clock: Clock,
    // When the most recent segment was received.
    last_segment_received_timestamp: Instant,
    // How long must pass since the last received segment to make the current Endpoint evictable.
    eviction_threshold: Duration,
    // Decides what happens to the bytes we receive.
    state: State,
    mmds_metrics: Arc<MmdsMetrics>,
}

// The "contract" for the Endpoint (if it implemented a trait or something) is something along
// these lines:
// - Incoming segments are passed by calling receive_segment().
// - To check whether the Endpoint has something to transmit, we must call write_next_segment()
// (the buf parameter should point to where the TCP segment begins). This function will return
// None if there's nothing to write (or there was an error writing, in which case it also
// increases a metric).
// - After calling either of the previous functions, the user should also call is_done() to see
// if the Endpoint is finished.
// - The is_evictable() function returns true if the Endpoint can be destroyed as far as its
// internal logic is concerned. It's going to be used by the connection handler when trying to
// find a new slot for incoming connections if none are free (when replacing an existing connection
// is the only option).

impl Endpoint {
    /// Creates a new Endpoint from a [`crate::tcp::connection::Connection`]
    /// ## Arguments:
    /// - `segment`: The incoming `SYN`.
    /// - `eviction_threshold`: How long must pass since the last received segment before this
    ///   Endpoint is evictable.
    /// - `connection_rto_period`: How long the connection waits before a retransmission timeout
    ///   fires for the first segment which has not been acknowledged yet.
    /// - `connection_rto_count_max`: How many consecutive timeout-based retransmission may occur
    ///   before the connection resets itself.
    ///
    /// # Panics
    ///
    /// If `connection_rto_period` is zero.
    pub fn new<T: NetworkBytes + Debug>(
        segment: &TcpSegment<T>,
        eviction_threshold: Duration,
        connection_rto_period: Duration,
        connection_rto_count_max: NonZeroU16,
        mmds_metrics: Arc<MmdsMetrics>,
    ) -> Result<Self, PassiveOpenError> {
        let clock = Clock::Real;
        let now = clock.now();
        let connection = Connection::passive_open(
            segment,
            RCV_BUF_MAX_SIZE,
            connection_rto_period,
            connection_rto_count_max,
            now,
        )?;

        Ok(Endpoint {
            receive_buf: [0u8; RCV_BUF_MAX_SIZE as usize],
            receive_buf_left: 0,
            response_buf: Vec::new(),
            initial_response_seq: connection.first_not_sent(),
            connection,
            clock,
            last_segment_received_timestamp: now,
            eviction_threshold,
            state: State::Open,
            mmds_metrics,
        })
    }

    pub fn new_with_defaults<T: NetworkBytes + Debug>(
        segment: &TcpSegment<T>,
        mmds_metrics: &Arc<MmdsMetrics>,
    ) -> Result<Self, PassiveOpenError> {
        Self::new(
            segment,
            EVICTION_THRESHOLD,
            CONNECTION_RTO_PERIOD,
            CONNECTION_RTO_COUNT_MAX,
            Arc::clone(mmds_metrics),
        )
    }

    pub fn receive_segment<T: NetworkBytes + Debug, F: FnOnce(Request) -> Response>(
        &mut self,
        s: &TcpSegment<T>,
        callback: F,
    ) {
        if self.state == State::Stopped {
            return;
        }

        let now = self.clock.now();

        self.last_segment_received_timestamp = now;

        // As long as new segments arrive, we save data in the buffer. We don't have to worry
        // about writing out of bounds because we set the receive window of the connection to
        // match the size of the buffer. When space frees up, we'll advance the window
        // accordingly.
        let (value, status) = match self.connection.receive_segment(
            s,
            &mut self.receive_buf[self.receive_buf_left..],
            now,
        ) {
            Ok(pair) => pair,
            Err(_) => {
                self.mmds_metrics.rx_accepted_err.inc();
                return;
            }
        };

        if !status.is_empty() {
            self.mmds_metrics.rx_accepted_unusual.inc();
            if status.intersects(RecvStatusFlags::CONN_RESETTING) {
                self.state = State::Stopped;
                return;
            }
        }

        // Advance receive_buf_left by how many bytes were actually written.
        if let Some(len) = value {
            self.receive_buf_left += len.get();
        };

        // The unwrap here should be safe because we assert the size whenever we append to
        // response_buf.
        if !self.response_buf.is_empty()
            && self.connection.highest_ack_received()
                == self.initial_response_seq
                    + Wrapping(u32::try_from(self.response_buf.len()).unwrap())
        {
            // If we got here, then we still have some response bytes to send (which are
            // stored in self.response_buf).

            // It seems we just received the last ACK we were waiting for, so the entire
            // response has been successfully received. Set where the next response starts and
            // clear the response_buf.
            self.initial_response_seq = self.connection.highest_ack_received();
            self.response_buf.clear();
        }

        match self.state {
            State::Open => {
                if self.response_buf.is_empty() {
                    // There's no pending response currently, so we're back to waiting for a request
                    // to be available in self.receive_buf.
                    match parse_next_request(&self.receive_buf[..self.receive_buf_left], callback) {
                        Ok(None) => {}
                        Ok(Some((len, response))) => {
                            self.queue_response(&response);
                            self.consume_request(len);
                        }
                        Err(err) => {
                            self.queue_response(&error_response(err));
                            self.discard_received();
                            self.state = State::Rejected;
                        }
                    }

                    if self.receive_buf_left == self.receive_buf.len() {
                        // If we get here the buffer is full, but we still couldn't identify the end
                        // of a request, so we reset because we are over the maximum request size.
                        self.connection.reset();
                        self.state = State::Stopped;
                        return;
                    }
                }
            }
            // These bytes may be the body of the request we could not parse. They must never be
            // parsed as a request of their own. Our FIN only goes out once the error response has
            // been acknowledged, so bytes arriving after it are reset rather than drained
            // indefinitely (RFC 9112, Section 9.6).
            State::Rejected => {
                if value.is_some() && self.connection.fin_sent() {
                    self.connection.reset();
                    self.state = State::Stopped;
                    return;
                }
                self.discard_received();
            }
            State::Stopped => unreachable!(), // Returned early above.
        }

        // We close the connection after receiving a FIN or rejecting a request, once there are no
        // more responses to send.
        if self.response_buf.is_empty()
            && (self.connection.fin_received() || self.state == State::Rejected)
        {
            self.connection.close();
        }
    }

    // Serializes `response` into response_buf, which becomes the pending response.
    fn queue_response(&mut self, response: &Response) {
        // The unwrap is safe because a Vec will allocate more space until all the writes succeed.
        response.write_all(&mut self.response_buf).unwrap();

        // Sanity check because the current logic operates under this assumption.
        assert!(self.response_buf.len() < u32::MAX as usize);
    }

    // Removes the first `len` bytes from receive_buf by shifting the others to the beginning of
    // the buffer, and advances the rwnd edge of the inner connection accordingly.
    fn consume_request(&mut self, len: usize) {
        self.receive_buf.copy_within(len..self.receive_buf_left, 0);
        self.receive_buf_left -= len;
        // Safe to unwrap because len is bounded by RCV_BUF_MAX_SIZE.
        self.connection
            .advance_local_rwnd_edge(u32::try_from(len).unwrap());
    }

    // Drops everything in receive_buf. The receive window is advanced like for a consumed request,
    // so the client is never stuck on a zero window while it finishes sending.
    fn discard_received(&mut self) {
        self.consume_request(self.receive_buf_left);
    }

    pub fn write_next_segment<'a>(
        &mut self,
        buf: &'a mut [u8],
        mss_reserved: u16,
    ) -> Option<Incomplete<TcpSegment<'a, &'a mut [u8]>>> {
        // The response from its oldest unacknowledged byte: the connection picks the next segment
        // within it, new data or, after a duplicate ACK or a timeout, a retransmission. The guest
        // never acknowledges past the response while it is pending, so the slice always exists.
        let unacked = self.connection.highest_ack_received();
        let tcp_payload_src = if !self.response_buf.is_empty() {
            let acked = (unacked - self.initial_response_seq).0 as usize;
            self.response_buf.get(acked..).map(|src| (src, unacked))
        } else {
            None
        };

        match self.connection.write_next_segment(
            buf,
            mss_reserved,
            tcp_payload_src,
            self.clock.now(),
        ) {
            Ok(write_result) => write_result,
            Err(_) => {
                self.mmds_metrics.tx_errors.inc();
                None
            }
        }
    }

    #[inline]
    pub fn is_done(&self) -> bool {
        self.connection.is_done()
    }

    #[inline]
    pub fn is_evictable(&self) -> bool {
        self.clock
            .now()
            .saturating_duration_since(self.last_segment_received_timestamp)
            > self.eviction_threshold
    }

    pub fn next_segment_status(&self) -> NextSegmentStatus {
        let can_send_new_data = !self.response_buf.is_empty()
            && seq_after(
                self.connection.remote_rwnd_edge(),
                self.connection.first_not_sent(),
            );

        if can_send_new_data || self.connection.dup_ack_pending() {
            NextSegmentStatus::Available
        } else {
            self.connection.control_segment_or_timeout_status()
        }
    }

    #[inline]
    pub fn connection(&self) -> &Connection {
        &self.connection
    }
}

fn build_response(status_code: StatusCode, body: Body) -> Response {
    let mut response = Response::new(Version::default(), status_code);
    response.set_body(body);
    response
}

/// Reads one CRLF-terminated line. Returns `Ok(None)` while the terminator has not arrived, and
/// an error for a bare CR or LF. On success, returns the line without its CRLF and advances
/// `input` past the terminator.
fn read_crlf_line<'a>(input: &mut &'a [u8]) -> Result<Option<&'a [u8]>, RequestError> {
    let buf = *input;

    // This closure takes a line without a terminating CRLF. Therefore, any matches for CR or LF
    // represent invalid lines.
    let contains_invalid_terminator = |line: &[u8]| line.iter().any(|&b| b == b'\r' || b == b'\n');

    match buf.windows(2).position(|w| w == b"\r\n") {
        Some(end) => {
            let line = &buf[..end];
            if contains_invalid_terminator(line) {
                return Err(RequestError::InvalidRequest);
            }
            *input = &buf[end + 2..];
            Ok(Some(line))
        }
        None => {
            // No CRLF has arrived yet. The last byte may be a CR whose following LF has yet to
            // arrive. Strip a trailing CR and check that there are no other contained CR or LF
            // characters, as they would be invalid.
            let partial = buf.strip_suffix(b"\r").unwrap_or(buf);
            if contains_invalid_terminator(partial) {
                return Err(RequestError::InvalidRequest);
            }
            Ok(None)
        }
    }
}

/// Finds the end of the HTTP request at the start of `buf`. Request bodies are not supported, so
/// the request ends with the first empty line. `Ok(None)` means that more bytes are needed.
///
/// Lines must end with CRLF. A lone CR or LF is invalid: other HTTP implementations may end a line
/// there, while micro_http does not, so the two would disagree on which headers the request has.
/// Headers must be valid for a bodyless MMDS request; see `is_valid_mmds_header`.
fn frame_request(buf: &[u8]) -> Result<Option<usize>, RequestError> {
    let mut remaining_input = buf;
    let Some(_request_line) = read_crlf_line(&mut remaining_input)? else {
        return Ok(None);
    };
    let mut seen_content_length = false;
    while let Some(line) = read_crlf_line(&mut remaining_input)? {
        if line.is_empty() {
            return Ok(Some(buf.len() - remaining_input.len()));
        }
        if !is_valid_mmds_header(line, &mut seen_content_length) {
            return Err(RequestError::InvalidRequest);
        }
    }
    Ok(None)
}

/// Checks whether one header line is valid for a bodyless MMDS request.
///
/// micro_http keeps the last of several `Content-Length` headers, ignores `Transfer-Encoding`
/// values it does not support, and trims Unicode whitespace from header names, so it may see no
/// body where an intermediary does. Accept at most one `Content-Length`, which must be `0`, no
/// `Transfer-Encoding`, and only header names made of RFC 9110 token characters.
fn is_valid_mmds_header(line: &[u8], seen_content_length: &mut bool) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|&b| is_token_char(b)) {
        return false;
    }
    if name.eq_ignore_ascii_case(b"transfer-encoding") {
        return false;
    }
    if name.eq_ignore_ascii_case(b"content-length") {
        if *seen_content_length || line[colon + 1..].trim_ascii() != b"0" {
            return false;
        }
        *seen_content_length = true;
    }
    true
}

/// `tchar` from RFC 9110, section 5.6.2.
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parses the request at the start of `buf`, once all of it has arrived, and builds its response
/// with `callback`. Returns the length of the request and the response, `Ok(None)` if more bytes
/// are needed, or the error if the request cannot be framed or parsed.
fn parse_next_request<F: FnOnce(Request) -> Response>(
    buf: &[u8],
    callback: F,
) -> Result<Option<(usize, Response)>, RequestError> {
    let Some(len) = frame_request(buf)? else {
        return Ok(None);
    };
    let response = parse_request_bytes(&buf[..len], callback)?;
    Ok(Some((len, response)))
}
/// Parses the request bytes and builds a `micro_http::Response` by the given callback function.
///
/// If the bytes are not a valid request, `callback` is not called and the parsing error is
/// returned instead.
fn parse_request_bytes<F: FnOnce(Request) -> Response>(
    byte_stream: &[u8],
    callback: F,
) -> Result<Response, RequestError> {
    Request::try_from(byte_stream, None).map(callback)
}

/// Builds the response for a request that could not be parsed.
fn error_response(err: RequestError) -> Response {
    match err {
        RequestError::BodyWithoutPendingRequest
        | RequestError::HeadersWithoutPendingRequest
        | RequestError::Overflow
        | RequestError::Underflow => {
            build_response(StatusCode::BadRequest, Body::new(err.to_string()))
        }
        RequestError::InvalidUri(err_msg) => {
            build_response(StatusCode::BadRequest, Body::new(err_msg.to_string()))
        }
        RequestError::InvalidHttpVersion(err_msg) | RequestError::InvalidHttpMethod(err_msg) => {
            build_response(StatusCode::NotImplemented, Body::new(err_msg.to_string()))
        }
        RequestError::HeaderError(err_msg) => {
            build_response(StatusCode::BadRequest, Body::new(err_msg.to_string()))
        }
        RequestError::InvalidRequest => build_response(
            StatusCode::BadRequest,
            Body::new("Invalid request.".to_string()),
        ),
        RequestError::SizeLimitExceeded(_, _) => {
            build_response(StatusCode::PayloadTooLarge, Body::new(err.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::from_utf8;

    use utils::time::MockClock;

    use super::*;
    use crate::dumbo::pdu::tcp::Flags as TcpFlags;
    use crate::dumbo::tcp::connection::tests::ConnectionTester;
    use crate::dumbo::tcp::tests::mock_callback;

    impl Endpoint {
        /// Drives the endpoint's timers from `clock`, as if the last segment arrived now.
        pub fn set_clock(&mut self, clock: &MockClock) {
            self.clock = Clock::Mock(clock.clone());
            self.last_segment_received_timestamp = self.clock.now();
        }
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn test_endpoint() {
        let mut buf1 = [0u8; 500];
        let mut buf2 = [0u8; 500];

        let mut write_buf = [0u8; RCV_BUF_MAX_SIZE as usize + 100];

        let mut t = ConnectionTester::new();
        let mmds_metrics = crate::mmds::metrics::register();

        let mut syn = t.write_syn(buf1.as_mut());

        // Put another flag on the SYN so it becomes invalid.
        syn.set_flags_after_ns(TcpFlags::ACK);
        assert_eq!(
            Endpoint::new_with_defaults(&syn, &mmds_metrics).unwrap_err(),
            PassiveOpenError::InvalidSyn
        );

        // Fix the SYN and create an endpoint.
        syn.set_flags_after_ns(TcpFlags::SYN);
        let remote_isn = syn.sequence_number();
        let mut endpoint = Endpoint::new_with_defaults(&syn, &mmds_metrics).unwrap();

        // Let's complete the three-way handshake. The next segment sent by the endpoint should
        // be a SYNACK.
        assert_eq!(endpoint.next_segment_status(), NextSegmentStatus::Available);
        let before_synack = Instant::now();
        let endpoint_isn = {
            // We need this block to delimit the mut borrow of write_buf.
            let s = endpoint
                .write_next_segment(write_buf.as_mut(), t.mss_reserved)
                .unwrap();
            assert_eq!(s.inner().flags_after_ns(), TcpFlags::SYN | TcpFlags::ACK);
            s.inner().sequence_number()
        };
        let after_synack = Instant::now();

        // A RTO should be pending until the SYNACK is ACKed, one `CONNECTION_RTO_PERIOD` after
        // the SYNACK was written.
        if let NextSegmentStatus::Timeout(rto) = endpoint.next_segment_status() {
            assert_eq!(
                endpoint.next_segment_status(),
                endpoint.connection().control_segment_or_timeout_status()
            );
            assert!(rto >= before_synack + CONNECTION_RTO_PERIOD);
            assert!(rto <= after_synack + CONNECTION_RTO_PERIOD);
        } else {
            panic!("missing expected timeout.");
        }

        // And now we ACK the SYNACK.
        let mut ctrl = t.write_ctrl(buf2.as_mut());
        ctrl.set_flags_after_ns(TcpFlags::ACK);
        ctrl.set_ack_number(endpoint_isn.wrapping_add(1));
        assert!(!endpoint.connection.is_established());
        endpoint.receive_segment(&ctrl, mock_callback);
        assert!(endpoint.connection.is_established());

        // Also, there should be nothing to send now anymore, nor any timeout pending.
        assert_eq!(endpoint.next_segment_status(), NextSegmentStatus::Nothing);

        // Incomplete because it's missing the newlines at the end.
        let incomplete_request = b"GET http://169.254.169.255/asdfghjkl HTTP/1.1";
        {
            let mut data = t.write_data(write_buf.as_mut(), incomplete_request.as_ref());
            data.set_flags_after_ns(TcpFlags::ACK);
            data.set_sequence_number(remote_isn.wrapping_add(1));
            data.set_ack_number(endpoint_isn.wrapping_add(1));
            endpoint.receive_segment(&data, mock_callback);
        }

        assert_eq!(endpoint.receive_buf_left, incomplete_request.len());

        // 1 for the SYN.
        let mut remote_first_not_sent =
            remote_isn.wrapping_add(1 + u32::try_from(incomplete_request.len()).unwrap());

        // The endpoint should write an ACK at this point.
        {
            assert_eq!(endpoint.next_segment_status(), NextSegmentStatus::Available);
            let s = endpoint
                .write_next_segment(write_buf.as_mut(), t.mss_reserved)
                .unwrap();
            assert_eq!(s.inner().flags_after_ns(), TcpFlags::ACK);
            assert_eq!(s.inner().ack_number(), remote_first_not_sent);
        }

        // There should be nothing else to send.
        assert_eq!(endpoint.next_segment_status(), NextSegmentStatus::Nothing);

        let rest_of_the_request = b"\r\n\r\n";
        // Let's also send the newlines.
        {
            let mut data = t.write_data(write_buf.as_mut(), rest_of_the_request.as_ref());
            data.set_flags_after_ns(TcpFlags::ACK);
            data.set_sequence_number(remote_first_not_sent);
            data.set_ack_number(endpoint_isn + 1);
            endpoint.receive_segment(&data, mock_callback);
        }

        remote_first_not_sent =
            remote_first_not_sent.wrapping_add(rest_of_the_request.len().try_into().unwrap());

        let mut endpoint_first_not_sent;

        // We should get a data segment that also ACKs the latest bytes received.
        {
            assert_eq!(endpoint.next_segment_status(), NextSegmentStatus::Available);
            let s = endpoint
                .write_next_segment(write_buf.as_mut(), t.mss_reserved)
                .unwrap();
            assert_eq!(s.inner().flags_after_ns(), TcpFlags::ACK);
            assert_eq!(s.inner().ack_number(), remote_first_not_sent);

            let response = from_utf8(s.inner().payload()).unwrap();
            // The response should contain "200" because the HTTP request is correct.
            assert!(response.contains("200"));

            endpoint_first_not_sent = s
                .inner()
                .sequence_number()
                .wrapping_add(u32::from(s.inner().payload_len()));
        }

        // Cool, now let's check that even though receive_buf is limited to some value, we can
        // respond to any number of requests, as long as each fits individually inside the buffer.
        // We're going to use the simple approach where we send the same request over and over
        // again, for a relatively large number of iterations.

        let complete_request = b"GET http://169.254.169.255/asdfghjkl HTTP/1.1\r\n\r\n";
        let last_request = b"GET http://169.254.169.255/asdfghjkl HTTP/1.1\r\n\r\n123";

        // Send one request for each byte in receive_buf, just to be sure.
        let max_iter = endpoint.receive_buf.len();
        for i in 1..=max_iter {
            // We want to use last_request for the last request.
            let request = if i == max_iter {
                last_request.as_ref()
            } else {
                complete_request.as_ref()
            };

            // Send request.
            {
                let mut data = t.write_data(write_buf.as_mut(), request);

                data.set_flags_after_ns(TcpFlags::ACK);
                data.set_sequence_number(remote_first_not_sent);
                data.set_ack_number(endpoint_first_not_sent);
                endpoint.receive_segment(&data, mock_callback);
            }

            remote_first_not_sent =
                remote_first_not_sent.wrapping_add(request.len().try_into().unwrap());

            // Check response.
            {
                let s = endpoint
                    .write_next_segment(write_buf.as_mut(), t.mss_reserved)
                    .unwrap();
                assert_eq!(s.inner().flags_after_ns(), TcpFlags::ACK);
                assert_eq!(s.inner().ack_number(), remote_first_not_sent);

                let response = from_utf8(s.inner().payload()).unwrap();
                assert!(response.contains("200"));

                endpoint_first_not_sent =
                    endpoint_first_not_sent.wrapping_add(u32::from(s.inner().payload_len()));
            }
        }

        // The value of receive_buf_left should be 3 right now, because of the trailing chars from
        // last_request.
        assert_eq!(endpoint.receive_buf_left, 3);

        // Drive the eviction timer from a mock clock: not evictable until more than
        // EVICTION_THRESHOLD has passed since the last received segment.
        let clock = MockClock::new();
        endpoint.set_clock(&clock);
        clock.advance(EVICTION_THRESHOLD);
        assert!(!endpoint.is_evictable());
        clock.advance(Duration::from_nanos(1));
        assert!(endpoint.is_evictable());

        // Finally, let's fill self.receive_buf with the following request, and see if we get the
        // reset we expect on the next segment.
        let request_to_fill = vec![0u8; RCV_BUF_MAX_SIZE as usize - endpoint.receive_buf_left];

        {
            // Hack: have to artificially increase t.mss to create this segment which is 2k+.
            t.mss = RCV_BUF_MAX_SIZE.try_into().unwrap();
            let mut data = t.write_data(write_buf.as_mut(), request_to_fill.as_ref());

            data.set_flags_after_ns(TcpFlags::ACK);
            data.set_sequence_number(remote_first_not_sent);
            data.set_ack_number(endpoint_first_not_sent);
            endpoint.receive_segment(&data, mock_callback);
        }

        {
            let s = endpoint
                .write_next_segment(write_buf.as_mut(), t.mss_reserved)
                .unwrap();
            assert_eq!(s.inner().flags_after_ns(), TcpFlags::RST);
        }
    }

    #[test]
    fn test_endpoint_retransmits_after_dup_ack() {
        // A duplicate ACK, such as a stale one that reached the MMDS through another TX queue than
        // the guest's newer segments, makes the connection resend from the oldest unacknowledged
        // byte. The endpoint keeps the whole response until it is acknowledged, and must offer it.
        let mut buf = [0u8; 500];
        let mut write_buf = [0u8; RCV_BUF_MAX_SIZE as usize + 100];
        let t = ConnectionTester::new();
        let mmds_metrics = crate::mmds::metrics::register();

        let mut syn = t.write_syn(buf.as_mut());
        syn.set_flags_after_ns(TcpFlags::SYN);
        let remote_isn = syn.sequence_number();
        let mut endpoint = Endpoint::new_with_defaults(&syn, &mmds_metrics).unwrap();
        let endpoint_isn = endpoint
            .write_next_segment(write_buf.as_mut(), t.mss_reserved)
            .unwrap()
            .inner()
            .sequence_number();
        let mut ack = t.write_ctrl(buf.as_mut());
        ack.set_flags_after_ns(TcpFlags::ACK);
        ack.set_ack_number(endpoint_isn.wrapping_add(1));
        endpoint.receive_segment(&ack, mock_callback);
        assert!(endpoint.connection.is_established());

        let request = b"GET http://169.254.169.255/asdfghjkl HTTP/1.1\r\n\r\n";
        let remote_first_not_sent =
            remote_isn.wrapping_add(1 + u32::try_from(request.len()).unwrap());
        {
            let mut data = t.write_data(write_buf.as_mut(), request.as_ref());
            data.set_flags_after_ns(TcpFlags::ACK);
            data.set_sequence_number(remote_isn.wrapping_add(1));
            data.set_ack_number(endpoint_isn.wrapping_add(1));
            endpoint.receive_segment(&data, mock_callback);
        }
        let (sent_seq, sent) = {
            let s = endpoint
                .write_next_segment(write_buf.as_mut(), t.mss_reserved)
                .unwrap();
            (s.inner().sequence_number(), s.inner().payload().to_vec())
        };
        assert_eq!(sent_seq, endpoint_isn.wrapping_add(1));
        assert!(from_utf8(&sent).unwrap().contains("200"));

        // The guest ACKs again what it had already ACKed while the response is in flight.
        let mut dup = t.write_ctrl(buf.as_mut());
        dup.set_flags_after_ns(TcpFlags::ACK);
        dup.set_sequence_number(remote_first_not_sent);
        dup.set_ack_number(endpoint_isn.wrapping_add(1));
        endpoint.receive_segment(&dup, mock_callback);
        assert!(endpoint.connection.dup_ack_pending());

        // The response goes out again, from its first byte.
        let tx_errors = mmds_metrics.tx_errors.count();
        let s = endpoint
            .write_next_segment(write_buf.as_mut(), t.mss_reserved)
            .unwrap();
        assert_eq!(s.inner().sequence_number(), sent_seq);
        assert_eq!(s.inner().payload(), sent.as_slice());
        assert_eq!(mmds_metrics.tx_errors.count(), tx_errors);
        assert!(!endpoint.connection.dup_ack_pending());

        // Once the guest ACKs it, the response is done and there is nothing left to send.
        let mut ack = t.write_ctrl(buf.as_mut());
        ack.set_flags_after_ns(TcpFlags::ACK);
        ack.set_sequence_number(remote_first_not_sent);
        ack.set_ack_number(sent_seq.wrapping_add(u32::try_from(sent.len()).unwrap()));
        endpoint.receive_segment(&ack, mock_callback);
        assert!(endpoint.response_buf.is_empty());
        assert_eq!(endpoint.next_segment_status(), NextSegmentStatus::Nothing);
    }

    #[test]
    fn test_parse_request_bytes_error() {
        // Test unsupported HTTP version.
        let request_bytes = b"GET http://169.254.169.255/ HTTP/2.0\r\n\r\n";
        let mut expected_response = Response::new(Version::Http11, StatusCode::NotImplemented);
        expected_response.set_body(Body::new("Unsupported HTTP version.".to_string()));
        let actual_response =
            error_response(parse_request_bytes(request_bytes, mock_callback).unwrap_err());
        assert_eq!(actual_response, expected_response);

        // Test invalid URI (empty URI).
        let request_bytes = b"GET   HTTP/1.0\r\n\r\n";
        let mut expected_response = Response::new(Version::Http11, StatusCode::BadRequest);
        expected_response.set_body(Body::new("Empty URI not allowed.".to_string()));
        let actual_response =
            error_response(parse_request_bytes(request_bytes, mock_callback).unwrap_err());
        assert_eq!(actual_response, expected_response);

        // Test invalid HTTP methods.
        let invalid_methods = ["POST", "HEAD", "CONNECT", "OPTIONS", "TRACE"];
        for method in invalid_methods.iter() {
            let request_bytes = format!("{} http://169.254.169.255/ HTTP/1.0\r\n\r\n", method);
            let mut expected_response = Response::new(Version::Http11, StatusCode::NotImplemented);
            expected_response.set_body(Body::new("Unsupported HTTP method.".to_string()));
            let actual_response = error_response(
                parse_request_bytes(request_bytes.as_bytes(), mock_callback).unwrap_err(),
            );
            assert_eq!(actual_response, expected_response);
        }

        // Test valid methods.
        let valid_methods = ["PUT", "PATCH", "GET"];
        for method in valid_methods.iter() {
            let request_bytes = format!("{} http://169.254.169.255/ HTTP/1.0\r\n\r\n", method);
            let expected_response = Response::new(Version::Http11, StatusCode::OK);
            let actual_response =
                parse_request_bytes(request_bytes.as_bytes(), mock_callback).unwrap();
            assert_eq!(actual_response, expected_response);
        }

        // Test invalid HTTP format.
        let request_bytes = b"GET / HTTP/1.1\r\n";
        let mut expected_response = Response::new(Version::Http11, StatusCode::BadRequest);
        expected_response.set_body(Body::new("Invalid request.".to_string()));
        let actual_response =
            error_response(parse_request_bytes(request_bytes, mock_callback).unwrap_err());
        assert_eq!(actual_response, expected_response);

        // Test invalid HTTP headers.
        let request_bytes = b"PATCH http://localhost/home HTTP/1.1\r\n\
                                 Expect: 100-continue\r\n\
                                 Transfer-Encoding: identity; q=0\r\n\
                                 Content-Length: 26\r\n\r\nthis is not\n\r\na json \nbody";
        assert!(
            parse_request_bytes(request_bytes, mock_callback)
                .unwrap()
                .body()
                .is_none()
        );

        let request_bytes = b"PATCH http://localhost/home HTTP/1.1\r\n\
                                 Expect: 100-continue\r\n\
                                 Transfer-Encoding: identity; q=0\r\n\
                                 Content-Length: alpha\r\n\r\nthis is not\n\r\na json \nbody";
        let mut expected_response = Response::new(Version::Http11, StatusCode::BadRequest);
        expected_response.set_body(Body::new(
            "Invalid value. Key:Content-Length; Value: alpha".to_string(),
        ));
        let actual_response =
            error_response(parse_request_bytes(request_bytes, mock_callback).unwrap_err());
        assert_eq!(actual_response, expected_response);

        let request_bytes = b"PATCH http://localhost/home HTTP/1.1\r\n\
                                 Expect: 100-continue\r\n\
                                 Transfer-Encoding: identity; q=0\r\n\
                                 Content-Length: 67\r\n\
                                 Accept-Encoding: deflate, compress, *;q=0\r\n\r\nthis is not\n\r\na json \nbody";
        let mut expected_response = Response::new(Version::Http11, StatusCode::BadRequest);
        expected_response.set_body(Body::new(
            "Invalid value. Key:Accept-Encoding; Value: *;q=0".to_string(),
        ));
        let actual_response =
            error_response(parse_request_bytes(request_bytes, mock_callback).unwrap_err());
        assert_eq!(actual_response, expected_response);
    }

    // What a client saw while talking to an endpoint.
    #[derive(Debug, Default)]
    struct Exchange {
        // The payloads of the segments the endpoint sent.
        responses: Vec<String>,
        // How many requests reached the callback.
        requests: usize,
        fin: bool,
        rst: bool,
    }

    // Opens a connection to a new endpoint and sends each element of `segments` as one TCP
    // segment, which acknowledges everything the endpoint has sent so far. After the last one, the
    // client acknowledges everything the endpoint sends, until it has nothing left to send.
    fn exchange(segments: &[&[u8]]) -> Exchange {
        let mut client_buf = [0u8; RCV_BUF_MAX_SIZE as usize + 100];
        let mut endpoint_buf = [0u8; RCV_BUF_MAX_SIZE as usize + 100];
        let t = ConnectionTester::new();
        let mmds_metrics = crate::mmds::metrics::register();
        let mut out = Exchange::default();

        let mut syn = t.write_syn(client_buf.as_mut());
        syn.set_flags_after_ns(TcpFlags::SYN);
        let mut client_seq = syn.sequence_number().wrapping_add(1);
        let mut endpoint = Endpoint::new_with_defaults(&syn, &mmds_metrics).unwrap();
        let mut endpoint_seq = endpoint
            .write_next_segment(endpoint_buf.as_mut(), t.mss_reserved)
            .unwrap()
            .inner()
            .sequence_number()
            .wrapping_add(1);
        let mut ack = t.write_ctrl(client_buf.as_mut());
        ack.set_flags_after_ns(TcpFlags::ACK);
        ack.set_sequence_number(client_seq);
        ack.set_ack_number(endpoint_seq);
        endpoint.receive_segment(&ack, mock_callback);

        // A pure ACK (`None`) follows the last segment, and the client then ACKs each segment the
        // endpoint sends on its own.
        'segments: for next in segments.iter().copied().map(Some).chain([None]) {
            let payload = next.unwrap_or_default();
            let mut data = match next {
                Some(_) => t.write_data(client_buf.as_mut(), payload),
                None => t.write_ctrl(client_buf.as_mut()),
            };
            data.set_flags_after_ns(TcpFlags::ACK);
            data.set_sequence_number(client_seq);
            data.set_ack_number(endpoint_seq);
            endpoint.receive_segment(&data, |request| {
                out.requests += 1;
                mock_callback(request)
            });
            client_seq = client_seq.wrapping_add(u32::try_from(payload.len()).unwrap());

            // The bound only keeps a broken endpoint from hanging the test.
            for _ in 0..16 {
                let Some(segment) =
                    endpoint.write_next_segment(endpoint_buf.as_mut(), t.mss_reserved)
                else {
                    break;
                };
                let segment = segment.inner();
                let flags = segment.flags_after_ns();
                if flags.intersects(TcpFlags::RST) {
                    out.rst = true;
                    break 'segments;
                }
                let fin = flags.intersects(TcpFlags::FIN);
                out.fin |= fin;
                if segment.payload_len() > 0 {
                    out.responses
                        .push(from_utf8(segment.payload()).unwrap().to_string());
                } else if !fin {
                    // A pure ACK, there's nothing to acknowledge.
                    continue;
                }
                endpoint_seq = segment
                    .sequence_number()
                    .wrapping_add(u32::from(segment.payload_len()))
                    .wrapping_add(u32::from(fin));

                if next.is_some() {
                    // The client's next segment carries the ACK.
                    continue;
                }
                let mut ack = t.write_ctrl(client_buf.as_mut());
                ack.set_flags_after_ns(TcpFlags::ACK);
                ack.set_sequence_number(client_seq);
                ack.set_ack_number(endpoint_seq);
                endpoint.receive_segment(&ack, |request| {
                    out.requests += 1;
                    mock_callback(request)
                });
            }
        }
        out
    }

    // Checks that the endpoint answered a single request with `status`, without calling the
    // callback, and then closed the connection.
    fn assert_rejected(segments: &[&[u8]], status: &str) -> Exchange {
        let exchange = exchange(segments);
        assert_eq!(exchange.requests, 0, "{exchange:?}");
        assert_eq!(exchange.responses.len(), 1, "{exchange:?}");
        assert!(
            exchange.responses[0].starts_with(&format!("HTTP/1.1 {status} ")),
            "{exchange:?}"
        );
        assert!(exchange.fin && !exchange.rst, "{exchange:?}");
        exchange
    }

    #[test]
    fn test_unparsable_request_closes_connection() {
        let get = b"GET http://169.254.169.254/ HTTP/1.1\r\n\r\n";

        // Well framed requests on one connection are all answered.
        let exchange = exchange(&[&[get.as_slice(), get].concat(), get]);
        assert_eq!(exchange.requests, 3, "{exchange:?}");
        assert_eq!(exchange.responses.len(), 3, "{exchange:?}");
        assert!(!exchange.fin && !exchange.rst, "{exchange:?}");

        // Whatever follows a request that can't be parsed is never parsed itself.
        let bad_method = b"FOO http://169.254.169.254/ HTTP/1.1\r\n\r\n";
        assert_rejected(&[&[bad_method.as_slice(), get].concat()], "501");
        assert_rejected(&[bad_method, get], "501");

        // A request that declares a body is rejected, and the body must not become a request
        // either, whether it arrives with the headers or after the error response.
        let declares_body = format!(
            "PUT http://169.254.169.254/latest/api/token HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            get.len()
        );
        let declares_body = declares_body.as_bytes();
        assert_rejected(&[&[declares_body, get].concat()], "400");
        assert_rejected(&[declares_body, get], "400");
    }

    #[test]
    fn test_data_after_fin_resets_connection() {
        // The first chunk acknowledges the error response, so it arrives before our FIN and is
        // discarded. The second acknowledges the FIN and resets the connection. Resetting on the
        // first one would mean no FIN was ever sent.
        let chunk = [b'x'; 100];
        let headers = format!(
            "PUT http://169.254.169.254/latest/api/token HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            chunk.len() * 2
        );
        let exchange = exchange(&[headers.as_bytes(), chunk.as_slice(), chunk.as_slice()]);
        assert_eq!(exchange.requests, 0, "{exchange:?}");
        assert_eq!(exchange.responses.len(), 1, "{exchange:?}");
        assert!(
            exchange.responses[0].starts_with("HTTP/1.1 400 "),
            "{exchange:?}"
        );
        assert!(exchange.fin && exchange.rst, "{exchange:?}");
    }

    #[test]
    fn test_frame_request() {
        let get = b"GET http://169.254.169.254/ HTTP/1.1\r\nAccept: text/plain\r\n\r\n";
        assert_eq!(frame_request(get), Ok(Some(get.len())));
        // Only the first of several requests is framed.
        assert_eq!(
            frame_request(&[get.as_slice(), get].concat()),
            Ok(Some(get.len()))
        );
        for len in 0..get.len() {
            assert_eq!(frame_request(&get[..len]), Ok(None), "{len}");
        }

        // The next request is framed separately, even if it is malformed or incomplete.
        for (next, expected) in [
            (
                b"GET http://169.254.169.254/ HTTP/1.1\n\n".as_slice(),
                Err(RequestError::InvalidRequest),
            ),
            (
                b"GET http://169.254.169.254/ HTTP/1.1\rX\r\n\r\n".as_slice(),
                Err(RequestError::InvalidRequest),
            ),
            (
                b"GET http://169.254.169.254/ HTTP/1.1\r".as_slice(),
                Ok(None),
            ),
        ] {
            let pipelined = [get.as_slice(), next].concat();
            assert_eq!(frame_request(&pipelined), Ok(Some(get.len())), "{next:?}");
            assert_eq!(frame_request(&pipelined[get.len()..]), expected, "{next:?}");
        }

        for invalid in [
            b"\n".as_slice(),
            b"GET http://169.254.169.254/ HTTP/1.1\n\n",
            b"GET http://169.254.169.254/ HTTP/1.1\r\n\n",
            b"GET http://169.254.169.254/ HTTP/1.1\r\r\n\r\n",
            b"GET http://169.254.169.254/ HTTP/1.1\r\nX-A: a\nb\r\n\r\n",
            b"GET http://169.254.169.254/ HTTP/1.1\r\nX-A: a\rb\r\n\r\n",
        ] {
            assert_eq!(
                frame_request(invalid),
                Err(RequestError::InvalidRequest),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn test_malformed_second_request_preserves_first_response() {
        let get = b"GET http://169.254.169.254/ HTTP/1.1\r\n\r\n";
        for invalid in [
            b"GET http://169.254.169.254/ HTTP/1.1\n\n".as_slice(),
            b"GET http://169.254.169.254/ HTTP/1.1\rX\r\n\r\n",
        ] {
            let together = [get.as_slice(), invalid].concat();
            let after_cr = [&get[get.len() - 1..], invalid].concat();
            let cases: &[&[&[u8]]] = &[
                &[together.as_slice()],
                &[get.as_slice(), invalid],
                &[&get[..get.len() - 1], after_cr.as_slice()],
            ];
            for segments in cases {
                let exchange = exchange(segments);
                assert_eq!(exchange.requests, 1, "{exchange:?}");
                assert_eq!(exchange.responses.len(), 2, "{exchange:?}");
                assert!(
                    exchange.responses[0].starts_with("HTTP/1.1 200 "),
                    "{exchange:?}"
                );
                assert!(
                    exchange.responses[1].starts_with("HTTP/1.1 400 "),
                    "{exchange:?}"
                );
                assert!(exchange.fin && !exchange.rst, "{exchange:?}");
            }
        }
    }

    #[test]
    fn test_lone_line_feed_closes_connection() {
        // micro_http only ends header lines at CRLF, so it reads this Content-Length as part of
        // the X-A value, while an implementation that ends lines at LF sees a body.
        let get = b"GET http://169.254.169.254/ HTTP/1.1\r\n\r\n";
        let hidden_body = format!(
            "PUT http://169.254.169.254/latest/api/token HTTP/1.1\r\n\
             X-A: a\nContent-Length: {}\r\n\r\n",
            get.len()
        );
        assert_rejected(&[&[hidden_body.as_bytes(), get].concat()], "400");
    }

    #[test]
    fn test_frame_request_body_headers() {
        let request = |headers: &str| {
            format!("PUT http://169.254.169.254/latest/api/token HTTP/1.1\r\n{headers}\r\n")
        };

        for accepted in [
            "",
            "Content-Length: 0\r\n",
            "content-length:  0 \r\n",
            "X-metadata-token-ttl-seconds: 60\r\nAccept: text/plain\r\n",
        ] {
            let request = request(accepted);
            assert_eq!(
                frame_request(request.as_bytes()),
                Ok(Some(request.len())),
                "{accepted:?}"
            );
        }

        for rejected in [
            "Content-Length: 1\r\n",
            "Content-Length: 5\r\nContent-Length: 0\r\n",
            "Content-Length: 0\r\nContent-Length: 0\r\n",
            "Transfer-Encoding: chunked\r\n",
            "transfer-encoding: Chunked\r\n",
            "Transfer-Encoding: gzip, chunked\r\n",
            "Transfer-Encoding: identity\r\n",
            // Header names must be tokens, without whitespace around them.
            "Transfer-Encoding : chunked\r\n",
            " Transfer-Encoding: chunked\r\n",
            "Content-Length\u{a0}: 5\r\n",
            ": 5\r\n",
            "Content-Length\r\n",
        ] {
            assert_eq!(
                frame_request(request(rejected).as_bytes()),
                Err(RequestError::InvalidRequest),
                "{rejected:?}"
            );
        }
    }

    #[test]
    fn test_body_headers_close_connection() {
        let get = b"GET http://169.254.169.254/ HTTP/1.1\r\n\r\n";
        let put = "PUT http://169.254.169.254/latest/api/token HTTP/1.1\r\n";

        // micro_http accepts this request and ignores its chunked body. The chunk data starts
        // with CRLF so that, once the chunk size line is skipped, it reads as a request.
        let mut chunked = format!(
            "{put}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n\r\n",
            get.len() + 2
        )
        .into_bytes();
        chunked.extend_from_slice(get);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        assert_rejected(&[&chunked], "400");

        // micro_http keeps the last Content-Length, an intermediary may use the first one.
        let mut duplicate = format!(
            "{put}Content-Length: {}\r\nContent-Length: 0\r\n\r\n",
            get.len()
        )
        .into_bytes();
        duplicate.extend_from_slice(get);
        assert_rejected(&[&duplicate], "400");
    }
}
