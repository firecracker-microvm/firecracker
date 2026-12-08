// Copyright 2026 CoreWeave, Inc.
// SPDX-License-Identifier: Apache-2.0
//! Caller-owned cold-boot PCI layout. All bus numbering and locality are explicit.
use serde::{Deserialize, Serialize};

/// Function-zero guest PCI address. The configured root supplies the segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PciAddress {
    /// Guest bus number.
    pub bus: u8,
    /// Guest slot number.
    pub device: u8,
    /// Currently only function zero is supported.
    pub function: u8,
}
impl PciAddress {
    /// Check the emulated ECAM aperture and function limits.
    pub fn validate(&self) -> Result<(), String> {
        if self.bus >= 64
            || self.device >= 32
            || self.function != 0
            || (self.bus == 0 && self.device == 0)
        {
            return Err("invalid guest PCI address".into());
        }
        Ok(())
    }
}

/// A PCI host bridge, independent of the order of NUMA domains.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PciRootConfig {
    /// Guest PCI segment/domain. ARM requires a distinct value for each root.
    #[serde(default, skip_serializing_if = "segment_zero")]
    pub segment: u16,
    /// First bus in this host bridge's range.
    pub bus: u8,
    /// Inclusive last bus.
    pub last_bus: u8,
    /// Guest proximity domain for ACPI _PXM or device-tree numa-node-id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
}

fn segment_zero(segment: &u16) -> bool {
    *segment == 0
}

/// PCI Express port type, supplied by the topology generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum PciBridgeKind {
    /// Root port.
    RootPort = 4,
    /// Switch upstream port.
    UpstreamPort = 5,
    /// Switch downstream port.
    DownstreamPort = 6,
}

/// One bridge and its fixed bus forwarding registers.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PciBridgeConfig {
    /// Address of this bridge, including its primary bus.
    pub pci_address: PciAddress,
    /// Secondary bus register.
    pub secondary_bus: u8,
    /// Inclusive subordinate bus register.
    pub subordinate_bus: u8,
    /// PCIe port type.
    #[serde(rename = "type")]
    pub kind: PciBridgeKind,
}

/// Complete graph of configured roots and bridges; VFIO endpoints carry addresses separately.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PciTopologyConfig {
    /// Host bridges, including root bus zero in segment zero.
    pub roots: Vec<PciRootConfig>,
    /// Explicit bridge connections. Input order is immaterial.
    pub bridges: Vec<PciBridgeConfig>,
}

impl PciTopologyConfig {
    /// Check firmware constraints without choosing any bus or domain numbers.
    pub fn validate_platform(&self) -> Result<(), String> {
        if self.roots.iter().any(|r| r.bus == 0 && r.segment != 0) {
            return Err("root bus zero must use PCI segment zero".into());
        }
        #[cfg(target_arch = "x86_64")]
        if self.roots.iter().any(|r| r.segment != 0) {
            return Err("x86_64 static roots currently require PCI segment zero".into());
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut domains = std::collections::BTreeSet::new();
            if self.roots.iter().any(|r| !domains.insert(r.segment)) {
                return Err("ARM static PCI roots require distinct configured segments".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_root_segment_defaults_and_platform_constraints() {
        let mut config: PciTopologyConfig = serde_json::from_value(serde_json::json!({
            "roots": [{"bus": 0, "last_bus": 7}, {"bus": 20, "last_bus": 29}],
            "bridges": []
        }))
        .unwrap();
        assert_eq!(config.roots[0].segment, 0);
        assert!(
            serde_json::to_value(&config).unwrap()["roots"][0]
                .get("segment")
                .is_none()
        );
        assert_eq!(
            config.validate_platform().is_ok(),
            cfg!(target_arch = "x86_64")
        );
        config.roots[1].segment = 7;
        assert_eq!(
            config.validate_platform().is_ok(),
            cfg!(target_arch = "aarch64")
        );
        config.roots[0].segment = 2;
        assert!(config.validate_platform().is_err());
    }
}
