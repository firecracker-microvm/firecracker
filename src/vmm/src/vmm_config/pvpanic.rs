// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

/// Host action requested when the guest reports a panic through pvpanic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PvPanicAction {
    /// Report the panic without pausing guest execution.
    #[default]
    None,
    /// Pause guest execution after reporting the panic.
    Pause,
}
