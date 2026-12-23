// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Executable models of parts of Firecracker, small enough to check exhaustively.
//!
//! A model is a plain Rust state machine that stands for the real code, with a few pages of
//! guest memory instead of gigabytes and a boolean instead of a bitmap. Each model comes with:
//!
//! - Kani proofs (`#[kani::proof]`) that its property holds for every sequence of operations up
//!   to a bound. Proofs marked `#[kani::should_panic]` show that a rejected design breaks the
//!   property, so the model also records why the alternatives were not taken.
//! - Unit tests that enumerate the same sequences, so the property is also checked by
//!   `cargo test`.
//!
//! The production code is tied to its model by conformance tests in the production module, which
//! run the same operations on both and compare the results. They cover what a unit test can set
//! up. For diff snapshots that leaves out memory restored from a file and unplugged slots, which
//! integration tests cover. A model trusts the kernel to behave as it describes; integration
//! tests check those assumptions.
//!
//! Keep the bounds small, since the Kani step runs every proof of the workspace on each change.

pub(crate) mod guest_memory;
pub(crate) mod memory_snapshot;
