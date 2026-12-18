// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! MMDS metrics (per-instance registry; flushed under the `mmds` JSON key).

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

use crate::logger::SharedIncMetric;

/// Key of the VM's MMDS instance in `METRICS`. Only this entry is flushed.
const METRICS_KEY: u64 = 0;

/// Metrics instances of every MMDS store created in this process.
static METRICS: RwLock<BTreeMap<u64, Arc<MmdsMetrics>>> = RwLock::new(BTreeMap::new());

// Tests get a unique key above METRICS_KEY so their instances are never flushed.
#[cfg(test)]
static NEXT_TEST_KEY: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(METRICS_KEY + 1);

fn metrics_key() -> u64 {
    #[cfg(not(test))]
    return METRICS_KEY;
    #[cfg(test)]
    return NEXT_TEST_KEY.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Return this MMDS store's metrics instance, inserting a fresh one into `METRICS` if absent.
pub(crate) fn register() -> Arc<MmdsMetrics> {
    Arc::clone(
        METRICS
            .write()
            .unwrap()
            .entry(metrics_key())
            .or_insert_with(|| Arc::new(MmdsMetrics::default())),
    )
}

/// Called from the global metrics flush path.
pub fn flush_metrics<S: Serializer>(serializer: S) -> Result<S::Ok, S::Error> {
    let mut seq = serializer.serialize_map(Some(1))?;
    let dev_name = "mmds";

    match METRICS.read().unwrap().get(&METRICS_KEY) {
        Some(metrics) => seq.serialize_entry(dev_name, metrics.as_ref())?,
        None => seq.serialize_entry(dev_name, &MmdsMetrics::default())?,
    }

    seq.end()
}

/// Metrics for the MMDS functionality.
#[derive(Debug, Default, Serialize)]
pub struct MmdsMetrics {
    /// Number of frames rerouted to MMDS.
    pub rx_accepted: SharedIncMetric,
    /// Number of errors while handling a frame through MMDS.
    pub rx_accepted_err: SharedIncMetric,
    /// Number of uncommon events encountered while processing packets through MMDS.
    pub rx_accepted_unusual: SharedIncMetric,
    /// The number of buffers which couldn't be parsed as valid Ethernet frames by the MMDS.
    pub rx_bad_eth: SharedIncMetric,
    /// The number of GET requests with invalid tokens.
    pub rx_invalid_token: SharedIncMetric,
    /// The number of GET requests with no tokens.
    pub rx_no_token: SharedIncMetric,
    /// The total number of successful receive operations by the MMDS.
    pub rx_count: SharedIncMetric,
    /// The total number of bytes sent by the MMDS.
    pub tx_bytes: SharedIncMetric,
    /// The total number of successful send operations by the MMDS.
    pub tx_count: SharedIncMetric,
    /// The number of errors raised by the MMDS while attempting to send frames/packets/segments.
    pub tx_errors: SharedIncMetric,
    /// The number of frames sent by the MMDS.
    pub tx_frames: SharedIncMetric,
    /// The number of connections successfully accepted by the MMDS TCP handler.
    pub connections_created: SharedIncMetric,
    /// The number of connections cleaned up by the MMDS TCP handler.
    pub connections_destroyed: SharedIncMetric,
}
