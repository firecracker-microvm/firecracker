// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Seccomp feature names shared by Firecracker and its seccomp policy compiler.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub mod bpf;

/// Unknown seccomp feature: {0}
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub struct UnknownSeccompFeature(pub String);

macro_rules! features {
    ($(#[doc = $doc:literal] $variant:ident, $flag:ident, $name:literal;)*) => {
        /// A single capability that a syscall rule can be tagged with.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum SeccompFeature { $(#[doc = $doc] $variant,)* }

        impl SeccompFeature {
            /// All features, in the order of their bits in [`SeccompFeatures`].
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// Name used in policies, command-line selections and logs.
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }
        }

        impl FromStr for SeccompFeature {
            type Err = UnknownSeccompFeature;

            fn from_str(name: &str) -> Result<Self, Self::Err> {
                match name {
                    $($name => Ok(Self::$variant),)*
                    _ => Err(UnknownSeccompFeature(name.to_owned())),
                }
            }
        }

        bitflags::bitflags! {
            /// The capabilities enabled for a microVM. Any matching tag selects a rule.
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
            pub struct SeccompFeatures: u32 {
                $(#[doc = $doc] const $flag = 1 << SeccompFeature::$variant as u32;)*
            }
        }
    };
}

// Compiled filters store the bit of a feature, which is its position in this list: new features
// go at the end.
features! {
    /// Runtime control through the API, including pause, resume and snapshot.
    Api, API, "api";
    /// VirtIO devices attached over PCI.
    Pci, PCI, "pci";
    /// Adding and removing devices through the API after boot.
    Hotplug, HOTPLUG, "hotplug";
    /// VirtIO block devices.
    Block, BLOCK, "block";
    /// Drives using the asynchronous file engine.
    AsyncIo, ASYNC_IO, "async-io";
    /// VirtIO network devices.
    Net, NET, "net";
    /// The virtio-vsock device.
    Vsock, VSOCK, "vsock";
    /// VirtIO persistent memory devices.
    Pmem, PMEM, "pmem";
    /// Virtio-mem memory hotplug.
    MemoryHotplug, MEMORY_HOTPLUG, "memory-hotplug";
}

impl From<SeccompFeature> for SeccompFeatures {
    fn from(feature: SeccompFeature) -> Self {
        Self::from_bits_retain(1 << feature as u32)
    }
}

impl FromIterator<SeccompFeature> for SeccompFeatures {
    fn from_iter<I: IntoIterator<Item = SeccompFeature>>(features: I) -> Self {
        features.into_iter().map(Self::from).collect()
    }
}

impl FromStr for SeccompFeatures {
    type Err = UnknownSeccompFeature;

    /// `all`, `none`, or a comma-separated list of feature names.
    fn from_str(list: &str) -> Result<Self, Self::Err> {
        match list.trim() {
            "all" => Ok(Self::all()),
            "none" => Ok(Self::empty()),
            _ => list
                .split(',')
                .map(|name| name.trim().parse::<SeccompFeature>())
                .collect(),
        }
    }
}

impl fmt::Display for SeccompFeatures {
    /// The comma-separated names of the features.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<_> = SeccompFeature::ALL
            .iter()
            .filter(|&&feature| self.contains(feature.into()))
            .map(|feature| feature.name())
            .collect();
        f.write_str(&names.join(","))
    }
}

impl Serialize for SeccompFeatures {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.bits().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SeccompFeatures {
    /// Keeps unknown bits, for the reader of a compiled filter to reject.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        u32::deserialize(deserializer).map(Self::from_bits_retain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_feature_names() {
        for &feature in SeccompFeature::ALL {
            assert_eq!(feature.name().parse(), Ok(feature));
            assert_eq!(SeccompFeatures::from(feature).to_string(), feature.name());
        }
        assert_eq!(
            SeccompFeatures::all().to_string(),
            "api,pci,hotplug,block,async-io,net,vsock,pmem,memory-hotplug"
        );
        assert_eq!(SeccompFeatures::empty().to_string(), "");
        assert_eq!(
            "warp-drive".parse::<SeccompFeature>(),
            Err(UnknownSeccompFeature("warp-drive".to_string()))
        );
    }

    #[test]
    fn test_feature_selection() {
        assert_eq!("all".parse(), Ok(SeccompFeatures::all()));
        assert_eq!(" none ".parse(), Ok(SeccompFeatures::empty()));
        assert_eq!(
            " net, block,hotplug".parse(),
            Ok(SeccompFeatures::NET | SeccompFeatures::BLOCK | SeccompFeatures::HOTPLUG)
        );
        for (list, unknown) in [
            ("", ""),
            ("net,,block", ""),
            ("net,all", "all"),
            ("none,net", "none"),
        ] {
            assert_eq!(
                list.parse::<SeccompFeatures>(),
                Err(UnknownSeccompFeature(unknown.to_string()))
            );
        }
    }
}
