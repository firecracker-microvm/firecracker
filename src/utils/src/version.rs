// Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/// Append sorted Cargo features to a package version as SemVer build metadata.
///
/// `cfg_feature` is Cargo's comma-separated `CARGO_CFG_FEATURE` value. Empty
/// entries and the `default` feature are omitted. Feature names must be valid
/// SemVer build identifiers, and `version` must not contain build metadata.
pub fn with_features(version: &str, cfg_feature: &str) -> String {
    let mut features: Vec<_> = cfg_feature
        .split(',')
        .filter(|feature| !feature.is_empty() && *feature != "default")
        .collect();
    features.sort_unstable();

    if features.is_empty() {
        version.to_string()
    } else {
        format!("{version}+{}", features.join("."))
    }
}

#[cfg(test)]
mod tests {
    use super::with_features;

    #[test]
    fn test_with_features() {
        let version = "1.19.0-dev";

        for (features, metadata) in [
            ("", ""),
            (",,", ""),
            ("default", ""),
            (",default,", ""),
            ("fuzzing", "+fuzzing"),
            ("tracing,gdb", "+gdb.tracing"),
            ("tracing,,default,gdb,", "+gdb.tracing"),
            ("tracing,gdb,fuzzing", "+fuzzing.gdb.tracing"),
            ("feature-2,A1,123", "+123.A1.feature-2"),
        ] {
            assert_eq!(
                with_features(version, features),
                format!("{version}{metadata}"),
                "features: {features:?}"
            );
        }

        assert_eq!(with_features("1.19.0", "gdb"), "1.19.0+gdb");
    }
}
