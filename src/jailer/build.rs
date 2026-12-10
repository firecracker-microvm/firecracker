// Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let version = utils::version::with_features(
        &std::env::var("CARGO_PKG_VERSION")?,
        &std::env::var("CARGO_CFG_FEATURE").unwrap_or_default(),
    );
    println!("cargo:rustc-env=JAILER_VERSION={version}");
    println!("cargo:rerun-if-changed=build.rs");

    Ok(())
}
