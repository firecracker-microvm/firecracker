// Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::str::FromStr;

mod bindings;
use bindings::*;

pub mod bpf;
pub mod types;
pub use types::*;

// This byte limit is passed to `bitcode` to guard against a potential memory
// allocation DOS caused by binary filters that are too large.
// This limit can be safely determined since the maximum length of a BPF
// filter is 4096 instructions and Firecracker has a finite number of threads.
const DESERIALIZATION_BYTES_LIMIT: usize = 100_000;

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
    /// Cannot create output file: {0}
    OutputCreate(std::io::Error),
    /// Cannot serialize bfp: {0}
    BitcodeSerialize(bitcode::Error),
    /// Serialized BPF exceeds size limit of {0} bytes
    SizeLimitExceeded(usize),
}

pub fn compile_bpf(
    input_path: &str,
    arch: &str,
    out_path: &str,
    basic: bool,
    split_output: bool,
) -> Result<(), CompilationError> {
    let mut file_content = String::new();
    File::open(input_path)
        .map_err(CompilationError::IntputOpen)?
        .read_to_string(&mut file_content)
        .map_err(CompilationError::InputRead)?;
    let bpf_map_json: BpfJson =
        serde_json::from_str(&file_content).map_err(CompilationError::JsonDeserialize)?;

    let arch = TargetArch::from_str(arch).map_err(CompilationError::ArchParse)?;

    let mut bpf_map: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for (name, filter) in bpf_map_json.0.iter() {
        let program = libseccomp_program(
            name,
            &filter.filter,
            &arch,
            filter.default_action.to_scmp_type(),
            filter.filter_action.to_scmp_type(),
            basic,
        )?;
        bpf_map.insert(name.clone(), program);
    }

    if split_output {
        // Output individual files for each thread (for testing)
        let base_path = Path::new(out_path);
        let parent = base_path.parent().unwrap_or_else(|| Path::new("."));

        for (thread_name, bpf_data) in &bpf_map {
            let thread_file_path = parent.join(format!("{}.bpf", thread_name));
            let mut thread_file =
                File::create(&thread_file_path).map_err(CompilationError::OutputCreate)?;

            // Write raw BPF data as bytes
            use zerocopy::IntoBytes;
            std::io::Write::write_all(&mut thread_file, bpf_data.as_bytes())
                .map_err(CompilationError::OutputCreate)?;
        }
    } else {
        // Create and write the main bitcode output file
        let mut output_file = File::create(out_path).map_err(CompilationError::OutputCreate)?;
        let encoded = bitcode::serialize(&bpf_map).map_err(CompilationError::BitcodeSerialize)?;

        // Check size limit to prevent DOS attacks
        if encoded.len() > DESERIALIZATION_BYTES_LIMIT {
            return Err(CompilationError::SizeLimitExceeded(
                DESERIALIZATION_BYTES_LIMIT,
            ));
        }

        std::io::Write::write_all(&mut output_file, &encoded)
            .map_err(CompilationError::OutputCreate)?;
    }

    Ok(())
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
    rules: &[SyscallRule],
    arch: &TargetArch,
    default_action: u32,
    filter_action: u32,
    basic: bool,
) -> Result<Vec<u64>, CompilationError> {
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
    assert!(len.is_multiple_of(std::mem::size_of::<u64>()));
    // Bpf instructions are 8 byte values and 4 byte alignment.
    // We use u64 to satisfy these requirements.
    let mut bpf = vec![0_u64; len / std::mem::size_of::<u64>()];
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
            false,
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
}
