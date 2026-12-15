// Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;

use utils::seccomp::bpf::{FILTER_FILE_MAX_SIZE, encode};

mod bindings;
use bindings::*;

pub mod bpf;
use bpf::BpfFilter;
pub mod types;
pub use types::*;

/// Binary filter compilation errors.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum CompilationError {
    /// Cannot open input file: {0}
    IntputOpen(std::io::Error),
    /// Cannot read input file: {0}
    InputRead(std::io::Error),
    /// Cannot deserialize json: {0}
    JsonDeserialize(serde_json::Error),
    /// Cannot parse arch: {0}
    ArchParse(String),
    /// Cannot create libseccomp context
    LibSeccompContext,
    /// Cannot add libseccomp arch
    LibSeccompArch,
    /// Cannot add libseccomp syscall
    LibSeccompSycall,
    /// Cannot add libseccomp syscall rule
    LibSeccompRule,
    /// Filter `{filter}`, syscall `{syscall}`, argument {index}: {reason}
    InvalidDwordCondition {
        filter: String,
        syscall: String,
        index: u8,
        reason: DwordError,
    },
    /// Cannot export libseccomp bpf
    LibSeccompExport,
    /// A filter with feature-tagged rules needs distinct default and filter actions
    SameActions,
    /// Cannot chain the programs of feature-tagged rules: {0}
    Bpf(bpf::BpfError),
    /// Cannot create output file: {0}
    OutputCreate(std::io::Error),
    /// Cannot serialize bfp: {0}
    BitcodeSerialize(bitcode::Error),
    /// Serialized BPF exceeds size limit of {0} bytes
    SizeLimitExceeded(usize),
}

/// Compile the JSON filters in `input_path` for `arch` into `out_path`.
///
/// Rules tagged with features are compiled separately from the other rules of their thread, so that
/// Firecracker can leave them out at runtime when none of their features is in use (see
/// [`BpfPart`]). `basic` drops all argument checks (deprecated). With `split_output`, one raw
/// program per thread, composed with the fragments of the selected features (see [`compose`]), is
/// written next to `out_path` instead of the serialized [`BpfMap`].
pub fn compile_bpf(
    input_path: &str,
    arch: &str,
    out_path: &str,
    basic: bool,
    split_output: Option<SeccompFeatures>,
) -> Result<(), CompilationError> {
    let mut file_content = String::new();
    File::open(input_path)
        .map_err(CompilationError::IntputOpen)?
        .read_to_string(&mut file_content)
        .map_err(CompilationError::InputRead)?;
    let bpf_map_json: BpfJson =
        serde_json::from_str(&file_content).map_err(CompilationError::JsonDeserialize)?;

    let arch = TargetArch::from_str(arch).map_err(CompilationError::ArchParse)?;

    let mut bpf_map = BpfMap::new();
    for (name, filter) in bpf_map_json.0.iter() {
        bpf_map.insert(
            name.clone(),
            compile_filter(name, filter, &arch, basic)?.into_parts(),
        );
    }

    if let Some(features) = split_output {
        // Output individual files for each thread (for testing)
        let base_path = Path::new(out_path);
        let parent = base_path.parent().unwrap_or_else(|| Path::new("."));

        for (thread_name, bpf_filter) in &bpf_map {
            let thread_file_path = parent.join(format!("{}.bpf", thread_name));
            let mut thread_file =
                File::create(&thread_file_path).map_err(CompilationError::OutputCreate)?;

            // Write raw BPF data as bytes
            use zerocopy::IntoBytes;
            let program = compose(bpf_filter, features);
            std::io::Write::write_all(&mut thread_file, program.as_bytes())
                .map_err(CompilationError::OutputCreate)?;
        }
    } else {
        // Create and write the main bitcode output file
        let mut output_file = File::create(out_path).map_err(CompilationError::OutputCreate)?;
        let encoded = encode(&bpf_map).map_err(CompilationError::BitcodeSerialize)?;

        // Check size limit to prevent DOS attacks
        if encoded.len() > FILTER_FILE_MAX_SIZE {
            return Err(CompilationError::SizeLimitExceeded(FILTER_FILE_MAX_SIZE));
        }

        std::io::Write::write_all(&mut output_file, &encoded)
            .map_err(CompilationError::OutputCreate)?;
    }

    Ok(())
}

/// Compile the filter of the thread category `name`.
fn compile_filter(
    name: &str,
    filter: &Filter,
    arch: &TargetArch,
    basic: bool,
) -> Result<BpfFilter, CompilationError> {
    let default_action = filter.default_action.to_scmp_type();
    let filter_action = filter.filter_action.to_scmp_type();
    let program = |rules: &[&SyscallRule]| {
        libseccomp_program(name, rules, arch, default_action, filter_action, basic)
    };

    // The untagged rules, and the tagged rules grouped by their set of features.
    let mut untagged = Vec::new();
    let mut tagged: Vec<(SeccompFeatures, Vec<&SyscallRule>)> = Vec::new();
    for rule in &filter.filter {
        if rule.features.is_empty() {
            untagged.push(rule);
            continue;
        }
        let group = tagged
            .iter_mut()
            .find(|(features, _)| *features == rule.features);
        match group {
            Some((_, rules)) => rules.push(rule),
            None => tagged.push((rule.features, vec![rule])),
        }
    }

    // The fragments return the filter action and the epilogue the default action; with identical
    // actions the tags would be meaningless.
    if !tagged.is_empty() && default_action == filter_action {
        return Err(CompilationError::SameActions);
    }

    let base = program(&untagged)?;
    let mut fragments = Vec::with_capacity(tagged.len());
    for (features, rules) in tagged {
        let code = program(&rules)?;
        fragments.push(BpfPart { features, code });
    }
    BpfFilter::new(base, fragments, default_action).map_err(CompilationError::Bpf)
}

/// A libseccomp filter context, released when dropped.
struct FilterContext(std::ptr::NonNull<std::ffi::c_void>);

impl FilterContext {
    /// A new context, whose filter gives `default_action` to what no rule matches.
    fn new(default_action: u32) -> Result<Self, CompilationError> {
        std::ptr::NonNull::new(seccomp_init(default_action))
            .map(Self)
            .ok_or(CompilationError::LibSeccompContext)
    }
}

impl Drop for FilterContext {
    fn drop(&mut self) {
        // SAFETY: The context came from seccomp_init in `new`, and nothing else releases it.
        unsafe { seccomp_release(self.0.as_ptr()) };
    }
}

/// Compile the `rules` of the filter `name` with libseccomp into a complete program.
fn libseccomp_program(
    name: &str,
    rules: &[&SyscallRule],
    arch: &TargetArch,
    default_action: u32,
    filter_action: u32,
    basic: bool,
) -> Result<Vec<SockFilter>, CompilationError> {
    let context = FilterContext::new(default_action)?;
    let bpf_filter = context.0.as_ptr();

    // SAFETY: Safe as all args are correct.
    unsafe {
        let r = seccomp_arch_add(bpf_filter, arch.to_scmp_type());
        if r != 0 && r != MINUS_EEXIST {
            return Err(CompilationError::LibSeccompArch);
        }
    }

    for rule in rules {
        // SAFETY: Safe as all args are correct.
        let syscall = unsafe {
            let r = seccomp_syscall_resolve_name(rule.syscall.as_ptr());
            if r == __NR_SCMP_ERROR {
                return Err(CompilationError::LibSeccompSycall);
            }
            r
        };

        // TODO remove when we drop deprecated "basic" arg from cli.
        // "basic" bpf means it ignores condition checks.
        if basic {
            // SAFETY: Safe as all args are correct.
            unsafe {
                if seccomp_rule_add(bpf_filter, filter_action, syscall, 0) != 0 {
                    return Err(CompilationError::LibSeccompRule);
                }
            }
        } else if let Some(conditions) = &rule.args {
            let comparators = conditions
                .iter()
                .map(|cond| {
                    cond.to_scmp_type()
                        .map_err(|reason| CompilationError::InvalidDwordCondition {
                            filter: name.to_owned(),
                            syscall: rule.syscall.to_string_lossy().into_owned(),
                            index: cond.index,
                            reason,
                        })
                })
                .collect::<Result<Vec<scmp_arg_cmp>, _>>()?;

            // SAFETY: Safe as all args are correct.
            // We can assume no one will define u32::MAX
            // filters for a syscall.
            #[allow(clippy::cast_possible_truncation)]
            unsafe {
                if seccomp_rule_add_array(
                    bpf_filter,
                    filter_action,
                    syscall,
                    comparators.len() as u32,
                    comparators.as_ptr(),
                ) != 0
                {
                    return Err(CompilationError::LibSeccompRule);
                }
            }
        } else {
            // SAFETY: Safe as all args are correct.
            unsafe {
                if seccomp_rule_add(bpf_filter, filter_action, syscall, 0) != 0 {
                    return Err(CompilationError::LibSeccompRule);
                }
            }
        }
    }

    let mut len: usize = 0;
    // First call obtains the size of the buffer we need to give
    // SAFETY: safe as all args are correct
    unsafe {
        if seccomp_export_bpf_mem(bpf_filter, std::ptr::null_mut(), &mut len) != 0 {
            return Err(CompilationError::LibSeccompExport);
        }
    }
    // If this is not true, we found a bug in libseccomp.
    assert!(len.is_multiple_of(size_of::<SockFilter>()));
    let mut bpf = vec![SockFilter::default(); len / size_of::<SockFilter>()];
    // SAFETY: safe as all args are correct
    unsafe {
        if seccomp_export_bpf_mem(bpf_filter, bpf.as_mut_ptr().cast(), &mut len) != 0 {
            return Err(CompilationError::LibSeccompExport);
        }
    }

    Ok(bpf)
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::io::Write;

    use libc::{SECCOMP_RET_ALLOW, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_TRAP};
    use utils::seccomp::bpf::decode;
    use vmm_sys_util::tempfile::TempFile;

    use super::bpf::tests::{
        AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, SeccompData, X32_SYSCALL_BIT, simulate,
    };
    use super::*;

    /// Compiles a filter allowing `exit_group` and `lseek` with `cond`, and
    /// returns the compilation error. Checks that no output was written.
    fn compile_lseek_cond_err(cond: &str) -> String {
        let dir = std::env::temp_dir().join(format!(
            "seccompiler-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("filter.json");
        let output = dir.join("filter.bpf");
        std::fs::write(
            &input,
            format!(
                r#"{{"vmm": {{"default_action": "trap", "filter_action": "allow", "filter": [
                    {{"syscall": "exit_group"}},
                    {{"syscall": "lseek", "args": [{cond}]}}
                ]}}}}"#
            ),
        )
        .unwrap();

        let err = compile_bpf(
            input.to_str().unwrap(),
            "x86_64",
            output.to_str().unwrap(),
            false,
            None,
        )
        .unwrap_err();
        assert!(!output.exists());
        std::fs::remove_dir_all(&dir).unwrap();
        err.to_string()
    }

    #[test]
    fn test_compile_rejects_unsupported_dword_op() {
        assert_eq!(
            compile_lseek_cond_err(r#"{"index": 2, "type": "dword", "op": "ne", "val": 2}"#),
            "Filter `vmm`, syscall `lseek`, argument 2: `dword` is only supported with `eq` and \
             `masked_eq`, not `ne`. Use `qword` to compare all 64 bits."
        );
    }

    #[test]
    fn test_compile_rejects_wide_dword() {
        assert_eq!(
            compile_lseek_cond_err(
                r#"{"index": 2, "type": "dword", "op": "eq", "val": 4294967298}"#
            ),
            "Filter `vmm`, syscall `lseek`, argument 2: `dword` value 0x100000002 does not fit in \
             32 bits"
        );
        assert_eq!(
            compile_lseek_cond_err(
                r#"{"index": 2, "type": "dword", "op": {"masked_eq": 4294967298}, "val": 2}"#
            ),
            "Filter `vmm`, syscall `lseek`, argument 2: `dword` mask 0x100000002 does not fit in \
             32 bits"
        );
    }

    /// An architecture no filter is compiled for.
    const AUDIT_ARCH_I386: u32 = 0x4000_0003;

    // x86_64 syscall numbers.
    const NR_WRITE: i32 = 1;
    const NR_OPEN: i32 = 2;
    const NR_IOCTL: i32 = 16;
    const NR_GETPID: i32 = 39;
    const NR_GETPPID: i32 = 110;

    const KVM_RUN: u64 = 44672;
    const TUNSETOFFLOAD: u64 = 1074025680;

    const TAGGED_JSON: &str = r#"{
        "main": {
            "default_action": "trap",
            "filter_action": "allow",
            "filter": [
                { "syscall": "write" },
                {
                    "syscall": "ioctl",
                    "args": [{ "index": 1, "type": "dword", "op": "eq", "val": 44672 }]
                },
                {
                    "syscall": "ioctl",
                    "features": ["net"],
                    "args": [{ "index": 1, "type": "dword", "op": "eq", "val": 1074025680 }]
                },
                { "syscall": "getpid", "features": ["pmem", "memory-hotplug"] },
                { "syscall": "getppid", "features": ["memory-hotplug", "pmem", "pmem"] }
            ]
        },
        "untagged": {
            "default_action": "trap",
            "filter_action": "allow",
            "filter": [{ "syscall": "write" }]
        }
    }"#;

    /// Compile `json` for `arch` and read back the serialized map.
    fn compile(json: &str, arch: &str) -> Result<BpfMap, CompilationError> {
        let input = TempFile::new().unwrap();
        input.as_file().write_all(json.as_bytes()).unwrap();
        let output = TempFile::new().unwrap();
        compile_bpf(
            input.as_path().to_str().unwrap(),
            arch,
            output.as_path().to_str().unwrap(),
            false,
            None,
        )?;
        let file = std::fs::read(output.as_path()).unwrap();
        Ok(decode(&file).unwrap())
    }

    fn ioctl(request: u64) -> SeccompData {
        SeccompData::x86_64(NR_IOCTL, [3, request, 0, 0, 0, 0])
    }

    fn syscall(nr: i32) -> SeccompData {
        SeccompData::x86_64(nr, [0; 6])
    }

    #[test]
    fn test_compile_tagged_filter() {
        let map = compile(TAGGED_JSON, "x86_64").unwrap();
        let filter = &map["main"];

        // Rules tagged with the same features share a fragment, however they list them.
        let features: Vec<_> = filter
            .iter()
            .map(|part| part.features.to_string())
            .collect();
        assert_eq!(features, ["", "net", "pmem,memory-hotplug", ""]);
        assert_eq!(filter[3].code, [bpf::epilogue(SECCOMP_RET_TRAP)]);
        // A filter without tagged rules stays a single libseccomp program.
        assert_eq!(map["untagged"].len(), 1);
        assert!(map["untagged"][0].features.is_empty());

        for enabled in [
            SeccompFeatures::empty(),
            SeccompFeatures::NET,
            SeccompFeatures::PMEM,
            SeccompFeatures::MEMORY_HOTPLUG | SeccompFeatures::NET,
        ] {
            let program = compose(filter, enabled);
            let verdict = |data: SeccompData| simulate(&program, &data);
            let allowed_with = |features| match enabled.intersects(features) {
                true => SECCOMP_RET_ALLOW,
                false => SECCOMP_RET_TRAP,
            };

            // The untagged rules are unaffected by the enabled features.
            assert_eq!(verdict(syscall(NR_WRITE)), SECCOMP_RET_ALLOW);
            assert_eq!(verdict(ioctl(KVM_RUN)), SECCOMP_RET_ALLOW);
            assert_eq!(verdict(syscall(NR_OPEN)), SECCOMP_RET_TRAP);
            assert_eq!(verdict(ioctl(7)), SECCOMP_RET_TRAP);
            // libseccomp's own arch and x32 checks still come first.
            assert_eq!(
                verdict(SeccompData::new(AUDIT_ARCH_I386, NR_WRITE, [0; 6])),
                SECCOMP_RET_KILL_THREAD
            );
            assert_eq!(
                verdict(syscall(NR_GETPID | X32_SYSCALL_BIT)),
                SECCOMP_RET_KILL_THREAD
            );

            // The tagged rules are only there when one of their features is enabled.
            let net = allowed_with(SeccompFeatures::NET);
            assert_eq!(verdict(ioctl(TUNSETOFFLOAD)), net);
            // musl leaves garbage in the upper half of ioctl's request argument.
            assert_eq!(verdict(ioctl(TUNSETOFFLOAD | 0xdead << 32)), net);
            let pmem = allowed_with(SeccompFeatures::PMEM | SeccompFeatures::MEMORY_HOTPLUG);
            assert_eq!(verdict(syscall(NR_GETPID)), pmem);
            assert_eq!(verdict(syscall(NR_GETPPID)), pmem);
        }
    }

    /// With the default action equal to libseccomp's bad-arch action, the bad-arch returns are
    /// redirected as well; the arch checks of the following parts still keep foreign syscalls out.
    #[test]
    fn test_compile_tagged_filter_default_kill() {
        let json = TAGGED_JSON.replace(r#""trap""#, r#""kill_thread""#);
        let map = compile(&json, "x86_64").unwrap();
        let filter = &map["main"];
        for features in [SeccompFeatures::empty(), SeccompFeatures::all()] {
            let program = compose(filter, features);
            let verdict = |data: SeccompData| simulate(&program, &data);
            assert_eq!(verdict(syscall(NR_WRITE)), SECCOMP_RET_ALLOW);
            assert_eq!(verdict(syscall(NR_OPEN)), SECCOMP_RET_KILL_THREAD);
            assert_eq!(
                verdict(SeccompData::new(AUDIT_ARCH_I386, NR_GETPID, [0; 6])),
                SECCOMP_RET_KILL_THREAD
            );
            assert_eq!(
                verdict(syscall(NR_GETPID | X32_SYSCALL_BIT)),
                SECCOMP_RET_KILL_THREAD
            );
        }
        let everything = compose(filter, SeccompFeatures::all());
        assert_eq!(
            simulate(&everything, &syscall(NR_GETPID)),
            SECCOMP_RET_ALLOW
        );
    }

    /// With identical actions the tags could not make a difference.
    #[test]
    fn test_compile_tagged_filter_same_actions() {
        let json = TAGGED_JSON.replace(r#""trap""#, r#""allow""#);
        assert!(matches!(
            compile(&json, "x86_64"),
            Err(CompilationError::SameActions)
        ));
    }

    /// The default filter of `arch` as JSON text.
    fn default_filter_json(arch: &str) -> String {
        std::fs::read_to_string(format!(
            "{}/../../resources/seccomp/{arch}-unknown-linux-musl.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    /// `json` with every feature tag removed, so that every rule ends up in one program.
    fn untagged(json: &str) -> String {
        let mut value: serde_json::Value = serde_json::from_str(json).unwrap();
        for filter in value.as_object_mut().unwrap().values_mut() {
            for rule in filter["filter"].as_array_mut().unwrap() {
                rule.as_object_mut().unwrap().remove("features");
            }
        }
        value.to_string()
    }

    /// The syscall number of `name` on `arch`.
    fn resolve_syscall_for_arch(arch: &TargetArch, name: &CString) -> i32 {
        // SAFETY: Safe as all args are correct.
        unsafe { seccomp_syscall_resolve_name_arch(arch.to_scmp_type(), name.as_ptr()) }
    }

    /// Every syscall and argument combination the default filters mention, plus the awkward
    /// cases: values next to the ones in the rules, garbage in the upper half of an argument,
    /// the x32 bit, `nr == -1` and a foreign architecture.
    fn default_filter_corpus(json: &str, arch: &TargetArch, audit_arch: u32) -> Vec<SeccompData> {
        let value: serde_json::Value = serde_json::from_str(json).unwrap();
        let mut corpus = vec![
            SeccompData::new(audit_arch, -1, [0; 6]),
            SeccompData::new(audit_arch, NR_WRITE | X32_SYSCALL_BIT, [0; 6]),
            SeccompData::new(AUDIT_ARCH_I386, NR_WRITE, [0; 6]),
            SeccompData::new(AUDIT_ARCH_I386, NR_IOCTL, [3, KVM_RUN, 0, 0, 0, 0]),
        ];
        for filter in value.as_object().unwrap().values() {
            for rule in filter["filter"].as_array().unwrap() {
                let name = CString::new(rule["syscall"].as_str().unwrap()).unwrap();
                let nr = resolve_syscall_for_arch(arch, &name);
                let mut args = [0u64; 6];
                let conditions = rule["args"].as_array().cloned().unwrap_or_default();
                for condition in &conditions {
                    let index = usize::try_from(condition["index"].as_u64().unwrap()).unwrap();
                    args[index] = condition["val"].as_u64().unwrap();
                }
                corpus.push(SeccompData::new(audit_arch, nr, args));
                corpus.push(SeccompData::new(audit_arch, nr, [u64::MAX; 6]));
                for condition in &conditions {
                    let index = usize::try_from(condition["index"].as_u64().unwrap()).unwrap();
                    for variant in [
                        args[index].wrapping_add(1),
                        args[index].wrapping_sub(1),
                        args[index] | 0xdead_beef << 32,
                        args[index] ^ 1 << 31,
                    ] {
                        let mut args = args;
                        args[index] = variant;
                        corpus.push(SeccompData::new(audit_arch, nr, args));
                    }
                }
            }
        }
        corpus
    }

    /// With every part included, a default filter behaves exactly like the single libseccomp
    /// program of the same rules; with no fragment included it is never more permissive.
    #[test]
    fn test_default_filters_match_monolithic_programs() {
        for (arch_name, arch, audit_arch) in [
            ("x86_64", TargetArch::X86_64, AUDIT_ARCH_X86_64),
            ("aarch64", TargetArch::Aarch64, AUDIT_ARCH_AARCH64),
        ] {
            let json = default_filter_json(arch_name);
            let tagged = compile(&json, arch_name).unwrap();
            // Without a tagged rule, the comparison would be of a program with itself.
            assert!(tagged.values().any(|filter| filter.len() > 1));
            let monolithic = compile(&untagged(&json), arch_name).unwrap();
            let corpus = default_filter_corpus(&json, &arch, audit_arch);
            assert!(corpus.len() > 100);

            for (thread, filter) in &tagged {
                let [monolithic] = &monolithic[thread][..] else {
                    panic!("{arch_name}/{thread}: more than one part without tags");
                };
                let everything = compose(filter, SeccompFeatures::all());
                let nothing = compose(filter, SeccompFeatures::empty());

                for data in &corpus {
                    let expected = simulate(&monolithic.code, data);
                    assert_eq!(
                        simulate(&everything, data),
                        expected,
                        "{arch_name}/{thread}: nr {} args {:x?}",
                        data.nr,
                        data.args
                    );
                    let restricted = simulate(&nothing, data);
                    assert!(
                        restricted == expected || restricted == SECCOMP_RET_TRAP,
                        "{arch_name}/{thread}: nr {} args {:x?} gave {restricted:#x} without \
                         fragments but {expected:#x} with all of them",
                        data.nr,
                        data.args
                    );
                }
            }
        }
    }
}
