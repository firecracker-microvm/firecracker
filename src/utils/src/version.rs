// Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/// Return the SemVer build metadata suffix for the enabled Cargo features.
///
/// `cfg_feature` is Cargo's comma-separated `CARGO_CFG_FEATURE` value. Empty
/// entries and the `default` feature are omitted. Feature names must be valid
/// SemVer build identifiers. Returns an empty string if no features are enabled.
pub fn build_metadata_suffix(cfg_feature: &str) -> String {
    let mut features: Vec<_> = cfg_feature
        .split(',')
        .filter(|feature| !feature.is_empty() && *feature != "default")
        .collect();
    features.sort_unstable();

    if features.is_empty() {
        String::new()
    } else {
        format!("+{}", features.join("."))
    }
}

#[cfg(test)]
mod tests {
    use super::build_metadata_suffix;

    #[test]
    fn test_build_metadata_suffix() {
        for (features, metadata) in [
            ("", ""),
            ("default", ""),
            ("fuzzing", "+fuzzing"),
            ("gdb,tracing", "+gdb.tracing"),
            ("default,gdb,tracing", "+gdb.tracing"),
            // Cargo passes a sorted list today, but do not rely on it.
            ("tracing,gdb,fuzzing", "+fuzzing.gdb.tracing"),
        ] {
            assert_eq!(
                build_metadata_suffix(features),
                metadata,
                "features: {features:?}"
            );
        }
    }
}
