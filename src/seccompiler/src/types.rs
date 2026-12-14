// Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::fmt;
use std::str::FromStr;

use serde::*;
use utils::seccomp::SeccompFeature;
pub use utils::seccomp::SeccompFeatures;
pub use utils::seccomp::bpf::{BpfMap, BpfPart, SockFilter, compose};

// use libseccomp::{ScmpAction, ScmpArch, ScmpCompareOp};
use crate::bindings::*;

/// Comparison to perform when matching a condition.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompCmpOp {
    Eq,
    Ge,
    Gt,
    Le,
    Lt,
    MaskedEq(u64),
    Ne,
}

/// Seccomp argument value length.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum SeccompCmpArgLen {
    /// Argument value length is 4 bytes.
    Dword,
    /// Argument value length is 8 bytes.
    Qword,
}

/// Condition that syscall must match in order to satisfy a rule.
///
/// Unknown keys are rejected, so that a misspelled key cannot silently drop a condition.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeccompCondition {
    pub index: u8,
    pub op: SeccompCmpOp,
    pub val: u64,
    #[serde(rename = "type")]
    pub val_len: SeccompCmpArgLen,
    /// Free-form documentation of the condition, ignored by the compiler.
    pub comment: Option<String>,
}

impl SeccompCmpOp {
    /// Name of the operator as spelled in the JSON filter.
    pub fn name(&self) -> &'static str {
        match self {
            SeccompCmpOp::Eq => "eq",
            SeccompCmpOp::Ge => "ge",
            SeccompCmpOp::Gt => "gt",
            SeccompCmpOp::Le => "le",
            SeccompCmpOp::Lt => "lt",
            SeccompCmpOp::MaskedEq(_) => "masked_eq",
            SeccompCmpOp::Ne => "ne",
        }
    }
}

/// Mask selecting the 32 bits a `dword` condition compares.
const DWORD_MASK: u64 = 0x0000_0000_FFFF_FFFF;

/// Invalid `dword` condition.
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum DwordError {
    /// `dword` is only supported with `eq` and `masked_eq`, not `{0}`. Use `qword` to compare all 64 bits.
    UnsupportedOp(&'static str),
    /// `dword` value {0:#x} does not fit in 32 bits
    ValueTooWide(u64),
    /// `dword` mask {0:#x} does not fit in 32 bits
    MaskTooWide(u64),
}

impl SeccompCondition {
    /// `val` of a `dword` condition, rejected if it does not fit in 32 bits.
    ///
    /// libseccomp masks the datum, so the upper bits would be silently
    /// dropped and the condition would match more than it says.
    fn dword_val(&self) -> Result<u64, DwordError> {
        if self.val > DWORD_MASK {
            return Err(DwordError::ValueTooWide(self.val));
        }
        Ok(self.val)
    }

    pub fn to_scmp_type(&self) -> Result<scmp_arg_cmp, DwordError> {
        let (op, datum_a, datum_b) = match (&self.op, &self.val_len) {
            // When using EQ libseccomp compares the whole 64 bits. In
            // general this is not a problem, but for example we have
            // observed musl `ioctl` to leave garbage in the upper bits of
            // the `request` argument. There is a GH issue to allow 32bit
            // comparisons (see
            // https://github.com/seccomp/libseccomp/issues/383) but is not
            // merged yet. Until that is available, do a masked comparison
            // with the upper 32bits set to 0, so we will compare that `hi32
            // & 0x0 == 0`, which is always true. This costs one additional
            // instruction, but will be likely be optimized away by the BPF
            // JIT.
            (SeccompCmpOp::Eq, SeccompCmpArgLen::Dword) => (
                scmp_compare::SCMP_CMP_MASKED_EQ,
                DWORD_MASK,
                self.dword_val()?,
            ),
            (SeccompCmpOp::Eq, SeccompCmpArgLen::Qword) => (scmp_compare::SCMP_CMP_EQ, self.val, 0),
            // A mask with upper bits set would make a `dword` condition
            // compare the upper half of the argument.
            (SeccompCmpOp::MaskedEq(m), SeccompCmpArgLen::Dword) => {
                if *m > DWORD_MASK {
                    return Err(DwordError::MaskTooWide(*m));
                }
                (scmp_compare::SCMP_CMP_MASKED_EQ, *m, self.dword_val()?)
            }
            (SeccompCmpOp::MaskedEq(m), SeccompCmpArgLen::Qword) => {
                (scmp_compare::SCMP_CMP_MASKED_EQ, *m, self.val)
            }
            // libseccomp has no 32-bit form of the remaining operators, so a
            // `dword` condition would silently compare all 64 bits, including
            // any garbage in the upper half. Reject it rather than emit a
            // filter that does not match the documented semantics.
            (op, SeccompCmpArgLen::Dword) => return Err(DwordError::UnsupportedOp(op.name())),
            (SeccompCmpOp::Ge, SeccompCmpArgLen::Qword) => (scmp_compare::SCMP_CMP_GE, self.val, 0),
            (SeccompCmpOp::Gt, SeccompCmpArgLen::Qword) => (scmp_compare::SCMP_CMP_GT, self.val, 0),
            (SeccompCmpOp::Le, SeccompCmpArgLen::Qword) => (scmp_compare::SCMP_CMP_LE, self.val, 0),
            (SeccompCmpOp::Lt, SeccompCmpArgLen::Qword) => (scmp_compare::SCMP_CMP_LT, self.val, 0),
            (SeccompCmpOp::Ne, SeccompCmpArgLen::Qword) => (scmp_compare::SCMP_CMP_NE, self.val, 0),
        };
        Ok(scmp_arg_cmp {
            arg: u32::from(self.index),
            op,
            datum_a,
            datum_b,
        })
    }
}

/// Actions that `seccomp` can apply to process calling a syscall.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompAction {
    Allow,
    Errno(u16),
    KillThread,
    KillProcess,
    Log,
    Trace(u16),
    Trap,
}

impl SeccompAction {
    pub fn to_scmp_type(&self) -> u32 {
        match self {
            SeccompAction::Allow => SCMP_ACT_ALLOW,
            SeccompAction::Errno(e) => SCMP_ACT_ERRNO(*e),
            SeccompAction::KillThread => SCMP_ACT_KILL_THREAD,
            SeccompAction::KillProcess => SCMP_ACT_KILL_PROCESS,
            SeccompAction::Log => SCMP_ACT_LOG,
            SeccompAction::Trace(t) => SCMP_ACT_TRACE(*t),
            SeccompAction::Trap => SCMP_ACT_TRAP,
        }
    }
}

/// Rule that `seccomp` attempts to match for a syscall.
///
/// If all conditions match then rule gets matched.
/// The action of the first rule that matches will be applied to the calling process.
/// If no rule matches the default action is applied.
///
/// A rule can be tagged with the features of the microVM it is needed for, as in
/// `"features": ["pmem", "memory-hotplug"]`. Tagged rules are compiled into separate BPF
/// fragments, which Firecracker only installs when one of the features is in use; untagged rules
/// are always installed. Unknown keys are rejected, so that a misspelled tag key cannot silently
/// turn a tagged rule into an always installed one.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyscallRule {
    pub syscall: CString,
    pub args: Option<Vec<SeccompCondition>>,
    #[serde(default, deserialize_with = "deserialize_features")]
    pub features: SeccompFeatures,
    /// Free-form documentation of the rule, ignored by the compiler.
    pub comment: Option<String>,
}

/// Read the names of the features a rule is tagged with. An empty list is refused, as it could
/// stand for a rule that is always installed as well as for one that never is.
fn deserialize_features<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<SeccompFeatures, D::Error> {
    let names = Vec::<String>::deserialize(deserializer)?;
    if names.is_empty() {
        return Err(de::Error::custom("empty list of features"));
    }
    names
        .iter()
        .map(|name| name.parse::<SeccompFeature>())
        .collect::<Result<_, _>>()
        .map_err(de::Error::custom)
}

/// Filter containing rules assigned to syscall numbers.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub default_action: SeccompAction,
    pub filter_action: SeccompAction,
    pub filter: Vec<SyscallRule>,
}

/// A JSON policy keyed by thread names, which must be unique ignoring case.
#[derive(Debug)]
pub struct BpfJson(pub BTreeMap<String, Filter>);

impl<'de> Deserialize<'de> for BpfJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FiltersVisitor;

        impl<'de> de::Visitor<'de> for FiltersVisitor {
            type Value = BpfJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of thread names to seccomp filters")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<BpfJson, M::Error> {
                let mut filters = BTreeMap::new();
                let mut names = HashSet::new();
                while let Some(name) = map.next_key::<String>()? {
                    if !names.insert(name.to_lowercase()) {
                        return Err(de::Error::custom(format!("duplicate thread name: {name}")));
                    }
                    filters.insert(name, map.next_value()?);
                }
                Ok(BpfJson(filters))
            }
        }

        deserializer.deserialize_map(FiltersVisitor)
    }
}

/// Supported target architectures.
#[derive(Debug)]
pub enum TargetArch {
    X86_64,
    Aarch64,
}

impl TargetArch {
    pub fn to_scmp_type(&self) -> u32 {
        match self {
            TargetArch::X86_64 => SCMP_ARCH_X86_64,
            TargetArch::Aarch64 => SCMP_ARCH_AARCH64,
        }
    }
}

impl FromStr for TargetArch {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "x86_64" => Ok(TargetArch::X86_64),
            "aarch64" => Ok(TargetArch::Aarch64),
            _ => Err(s.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn condition(op: SeccompCmpOp, val_len: SeccompCmpArgLen) -> SeccompCondition {
        SeccompCondition {
            index: 2,
            op,
            val: 0x1234,
            val_len,
            comment: None,
        }
    }

    fn cmp(op: scmp_compare, datum_a: u64, datum_b: u64) -> scmp_arg_cmp {
        scmp_arg_cmp {
            arg: 2,
            op,
            datum_a,
            datum_b,
        }
    }

    #[test]
    fn test_op_name() {
        let ops = [
            (SeccompCmpOp::Eq, "eq"),
            (SeccompCmpOp::Ge, "ge"),
            (SeccompCmpOp::Gt, "gt"),
            (SeccompCmpOp::Le, "le"),
            (SeccompCmpOp::Lt, "lt"),
            (SeccompCmpOp::MaskedEq(0), "masked_eq"),
            (SeccompCmpOp::Ne, "ne"),
        ];
        for (op, name) in ops {
            // The name must be the JSON spelling of the operator.
            let json = match op {
                SeccompCmpOp::MaskedEq(_) => format!("{{\"{name}\": 0}}"),
                _ => format!("\"{name}\""),
            };
            let parsed: SeccompCmpOp = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.name(), name);
            assert_eq!(op.name(), name);
        }
    }

    #[test]
    fn test_eq() {
        assert_eq!(
            condition(SeccompCmpOp::Eq, SeccompCmpArgLen::Dword).to_scmp_type(),
            Ok(cmp(scmp_compare::SCMP_CMP_MASKED_EQ, 0xFFFF_FFFF, 0x1234))
        );
        assert_eq!(
            condition(SeccompCmpOp::Eq, SeccompCmpArgLen::Qword).to_scmp_type(),
            Ok(cmp(scmp_compare::SCMP_CMP_EQ, 0x1234, 0))
        );
    }

    #[test]
    fn test_masked_eq() {
        for val_len in [SeccompCmpArgLen::Dword, SeccompCmpArgLen::Qword] {
            assert_eq!(
                condition(SeccompCmpOp::MaskedEq(0xF0), val_len).to_scmp_type(),
                Ok(cmp(scmp_compare::SCMP_CMP_MASKED_EQ, 0xF0, 0x1234))
            );
        }
    }

    #[test]
    fn test_dword_width() {
        let wide = 0x1_0000_0000;
        for (op, mask) in [
            (SeccompCmpOp::Eq, DWORD_MASK),
            (SeccompCmpOp::MaskedEq(0xF0), 0xF0),
        ] {
            let mut cond = condition(op, SeccompCmpArgLen::Dword);
            cond.val = wide | 0x1234;
            assert_eq!(
                cond.to_scmp_type(),
                Err(DwordError::ValueTooWide(wide | 0x1234))
            );
            cond.val = DWORD_MASK;
            assert_eq!(
                cond.to_scmp_type(),
                Ok(cmp(scmp_compare::SCMP_CMP_MASKED_EQ, mask, DWORD_MASK))
            );
        }
        assert_eq!(
            condition(SeccompCmpOp::MaskedEq(wide | 0xF0), SeccompCmpArgLen::Dword).to_scmp_type(),
            Err(DwordError::MaskTooWide(wide | 0xF0))
        );
        assert_eq!(
            condition(SeccompCmpOp::MaskedEq(DWORD_MASK), SeccompCmpArgLen::Dword).to_scmp_type(),
            Ok(cmp(scmp_compare::SCMP_CMP_MASKED_EQ, DWORD_MASK, 0x1234))
        );

        // `qword` accepts the full 64 bits.
        let mut cond = condition(SeccompCmpOp::Eq, SeccompCmpArgLen::Qword);
        cond.val = wide;
        assert_eq!(
            cond.to_scmp_type(),
            Ok(cmp(scmp_compare::SCMP_CMP_EQ, wide, 0))
        );
        cond.op = SeccompCmpOp::MaskedEq(wide);
        assert_eq!(
            cond.to_scmp_type(),
            Ok(cmp(scmp_compare::SCMP_CMP_MASKED_EQ, wide, wide))
        );
    }

    #[test]
    fn test_ordering_and_ne() {
        let cases = [
            (SeccompCmpOp::Ge, scmp_compare::SCMP_CMP_GE, "ge"),
            (SeccompCmpOp::Gt, scmp_compare::SCMP_CMP_GT, "gt"),
            (SeccompCmpOp::Le, scmp_compare::SCMP_CMP_LE, "le"),
            (SeccompCmpOp::Lt, scmp_compare::SCMP_CMP_LT, "lt"),
            (SeccompCmpOp::Ne, scmp_compare::SCMP_CMP_NE, "ne"),
        ];
        for (op, scmp_op, name) in cases {
            assert_eq!(
                condition(op.clone(), SeccompCmpArgLen::Qword).to_scmp_type(),
                Ok(cmp(scmp_op, 0x1234, 0))
            );
            assert_eq!(
                condition(op, SeccompCmpArgLen::Dword).to_scmp_type(),
                Err(DwordError::UnsupportedOp(name))
            );
        }
    }

    /// Parse a policy whose only rule allows `write` and has `member` as an additional member.
    fn policy(member: &str) -> Result<BpfJson, serde_json::Error> {
        serde_json::from_str(&format!(
            r#"{{ "main": {{ "default_action": "trap", "filter_action": "allow",
            "filter": [{{ "syscall": "write", {member} }}] }} }}"#
        ))
    }

    #[test]
    fn test_unknown_keys() {
        // Comments are accepted on rules and conditions.
        policy(
            r#""comment": "rule", "args": [
                { "index": 1, "type": "dword", "op": "eq", "val": 1, "comment": "condition" }
            ]"#,
        )
        .unwrap();

        // A misspelled key is an error rather than silently ignored: a mistyped condition key
        // would drop the condition.
        policy(r#""arg": []"#).unwrap_err();
        policy(r#""args": [{ "index": 1, "type": "dword", "op": "eq", "val": 1, "mask": 3 }]"#)
            .unwrap_err();
        serde_json::from_str::<BpfJson>(
            r#"{ "main": { "default_action": "trap", "filter_action": "allow",
            "default": "allow", "filter": [] } }"#,
        )
        .unwrap_err();
    }

    #[test]
    fn test_feature_tags() {
        let features = |tags: &str| {
            policy(&format!(r#""features": {tags}"#)).map(|json| json.0["main"].filter[0].features)
        };
        assert_eq!(features(r#"["net"]"#).unwrap(), SeccompFeatures::NET);
        assert_eq!(
            features(r#"["pmem", "memory-hotplug", "pmem"]"#).unwrap(),
            SeccompFeatures::PMEM | SeccompFeatures::MEMORY_HOTPLUG
        );

        for (tags, error) in [
            (r#"["nett"]"#, "Unknown seccomp feature: nett"),
            (r#"[" net "]"#, "Unknown seccomp feature:  net "),
            (r#"["net", ""]"#, "Unknown seccomp feature: "),
            (r#"[]"#, "empty list of features"),
            (r#""net""#, "expected a sequence"),
        ] {
            let err = features(tags).unwrap_err().to_string();
            assert!(err.contains(error), "{tags}: {err}");
        }
        // A mistyped tag key would otherwise turn the rule into an always installed one.
        policy(r#""featrues": ["net"]"#).unwrap_err();
    }

    #[test]
    fn test_unique_thread_names() {
        const FILTER: &str = r#"{"default_action":"trap","filter_action":"allow","filter":[]}"#;
        let policy = |other| {
            serde_json::from_str::<BpfJson>(&format!(r#"{{"Vmm":{FILTER},"{other}":{FILTER}}}"#))
        };
        for duplicate in ["Vmm", "vMM"] {
            let err = policy(duplicate).unwrap_err().to_string();
            assert!(err.contains(&format!("duplicate thread name: {duplicate}")));
        }
        assert!(policy("Api").unwrap().0.keys().eq(["Api", "Vmm"]));
    }
}
