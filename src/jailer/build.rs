// Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let version = std::env::var("CARGO_PKG_VERSION")?;
    let suffix = utils::version::build_metadata_suffix(
        &std::env::var("CARGO_CFG_FEATURE").unwrap_or_default(),
    );
    println!("cargo:rustc-env=JAILER_VERSION={version}{suffix}");
    println!("cargo:rerun-if-changed=build.rs");

    Ok(())
}
