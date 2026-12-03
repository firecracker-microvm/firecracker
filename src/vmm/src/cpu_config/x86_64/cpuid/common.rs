// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::restriction)]

use crate::arch::x86_64::generated::msr_index::{
    MSR_IA32_BNDCFGS, MSR_IA32_CR_PAT, MSR_IA32_INT_SSP_TAB, MSR_IA32_PL0_SSP, MSR_IA32_PL1_SSP,
    MSR_IA32_PL2_SSP, MSR_IA32_PL3_SSP, MSR_IA32_S_CET, MSR_IA32_U_CET, MSR_IA32_VMX_BASIC,
    MSR_IA32_VMX_CR0_FIXED0, MSR_IA32_VMX_CR4_FIXED0, MSR_IA32_VMX_EPT_VPID_CAP, MSR_IA32_VMX_MISC,
    MSR_IA32_VMX_PROCBASED_CTLS2, MSR_IA32_VMX_TRUE_ENTRY_CTLS, MSR_IA32_VMX_TRUE_EXIT_CTLS,
    MSR_IA32_VMX_TRUE_PINBASED_CTLS, MSR_IA32_VMX_TRUE_PROCBASED_CTLS, MSR_IA32_VMX_VMCS_ENUM,
    MSR_IA32_VMX_VMFUNC, MSR_MTRRdefType, MSR_MTRRfix4K_C0000, MSR_MTRRfix4K_C8000,
    MSR_MTRRfix4K_D0000, MSR_MTRRfix4K_D8000, MSR_MTRRfix4K_E0000, MSR_MTRRfix4K_E8000,
    MSR_MTRRfix4K_F0000, MSR_MTRRfix4K_F8000, MSR_MTRRfix16K_80000, MSR_MTRRfix16K_A0000,
    MSR_MTRRfix64K_00000, MSR_VM_HSAVE_PA,
};

/// Virtual Machine Extensions
const VMX_BITINDEX: u32 = 5;

/// Secure Virtual Machine
const SVM_BITINDEX: u32 = 2;

/// Returns whether the CPUID offers VMX or SVM, i.e. lets the guest run nested guests.
pub(crate) fn cpuid_has_nested_virt(cpuid: &kvm_bindings::CpuId) -> bool {
    cpuid.as_slice().iter().any(|entry| {
        (entry.function == 0x1 && entry.index == 0 && entry.ecx & (1 << VMX_BITINDEX) != 0)
            || (entry.function == 0x8000_0001
                && entry.index == 0
                && entry.ecx & (1 << SVM_BITINDEX) != 0)
    })
}

/// Error type for [`get_cpuid`].
#[derive(Debug, thiserror::Error, displaydoc::Display, PartialEq, Eq)]
pub enum GetCpuidError {
    /// Un-supported leaf: {0}
    UnsupportedLeaf(u32),
    /// Invalid subleaf: {0}
    InvalidSubleaf(u32),
}

/// Extract entry from the cpuid.
///
/// # Errors
///
/// - When the given `leaf` is more than `max_leaf` supported by CPUID.
/// - When the CPUID leaf `sub-leaf` is invalid (all its register equal 0).
pub fn get_cpuid(leaf: u32, subleaf: u32) -> Result<std::arch::x86_64::CpuidResult, GetCpuidError> {
    // TODO: Remove `unsafe` block when Kani nightly toolchain is updated to be >=1.94.0
    #[allow(unused_unsafe)]
    let max_leaf =
        // JUSTIFICATION: There is no safe alternative.
        // SAFETY: This is safe because the host supports the `cpuid` instruction
        unsafe { std::arch::x86_64::__get_cpuid_max(leaf & 0x8000_0000).0 };
    if leaf > max_leaf {
        return Err(GetCpuidError::UnsupportedLeaf(leaf));
    }

    let entry = crate::cpu_config::x86_64::cpuid::cpuid_count(leaf, subleaf);
    if entry.eax == 0 && entry.ebx == 0 && entry.ecx == 0 && entry.edx == 0 {
        return Err(GetCpuidError::InvalidSubleaf(subleaf));
    }

    Ok(entry)
}

/// Extracts the CPU vendor id from leaf 0x0.
///
/// # Errors
///
/// When CPUID leaf 0 is not supported.
pub fn get_vendor_id_from_host() -> Result<[u8; 12], GetCpuidError> {
    // JUSTIFICATION: There is no safe alternative.
    // SAFETY: Always safe.
    get_cpuid(0, 0).map(|vendor_entry| unsafe {
        // The ordering of the vendor string is ebx,edx,ecx this is not a mistake.
        std::mem::transmute::<[u32; 3], [u8; 12]>([
            vendor_entry.ebx,
            vendor_entry.edx,
            vendor_entry.ecx,
        ])
    })
}

/// Shadow Stack
pub(crate) const SHSTK_BITINDEX: u32 = 7;

/// Scans through the CPUID and determines if a feature bit is set.
// TODO: This currently involves a linear search which would be improved
//       when we'll refactor the cpuid crate.
macro_rules! cpuid_is_feature_set {
    ($cpuid:ident, $leaf:expr, $index:expr, $reg:tt, $feature_bit:expr) => {{
        let mut res = false;
        for entry in $cpuid.as_slice().iter() {
            if entry.function == $leaf && entry.index == $index {
                if entry.$reg & (1 << $feature_bit) != 0 {
                    res = true;
                    break;
                }
            }
        }
        res
    }};
}
pub(crate) use cpuid_is_feature_set;

/// Returns MSRs to be saved based on CPUID features that are enabled.
pub(crate) fn msrs_to_save_by_cpuid(cpuid: &kvm_bindings::CpuId) -> Vec<u32> {
    /// Memory Protection Extensions
    const MPX_BITINDEX: u32 = 14;

    /// Indirect Branch Tracking
    const IBT_BITINDEX: u32 = 20;

    /// Memory Type Range Registers
    const MTRR_BITINDEX: u32 = 12;

    /// Memory Check Exception
    const MCE_BITINDEX: u32 = 7;

    let mut msrs = Vec::new();

    // Macro used for easy definition of CPUID-MSR dependencies.
    macro_rules! cpuid_msr_dep {
        ($leaf:expr, $index:expr, $reg:tt, $feature_bit:expr, $msr:expr) => {
            if cpuid_is_feature_set!(cpuid, $leaf, $index, $reg, $feature_bit) {
                msrs.extend($msr)
            }
        };
    }

    // TODO: Add more dependencies.
    cpuid_msr_dep!(0x7, 0, ebx, MPX_BITINDEX, [MSR_IA32_BNDCFGS]);

    // IA32_MTRR_PHYSBASEn, IA32_MTRR_PHYSMASKn
    cpuid_msr_dep!(0x1, 0, edx, MTRR_BITINDEX, 0x200..0x210);

    // Other MTRR MSRs
    cpuid_msr_dep!(
        0x1,
        0,
        edx,
        MTRR_BITINDEX,
        [
            MSR_MTRRfix64K_00000,
            MSR_MTRRfix16K_80000,
            MSR_MTRRfix16K_A0000,
            MSR_MTRRfix4K_C0000,
            MSR_MTRRfix4K_C8000,
            MSR_MTRRfix4K_D0000,
            MSR_MTRRfix4K_D8000,
            MSR_MTRRfix4K_E0000,
            MSR_MTRRfix4K_E8000,
            MSR_MTRRfix4K_F0000,
            MSR_MTRRfix4K_F8000,
            MSR_IA32_CR_PAT,
            MSR_MTRRdefType,
        ]
    );

    // MCE MSRs
    // We are saving 32 MCE banks here as this is the maximum number supported by KVM
    // and configured by default.
    // The physical number of the MCE banks depends on the CPU.
    // The number of emulated MCE banks can be configured via KVM_X86_SETUP_MCE.
    cpuid_msr_dep!(0x1, 0, edx, MCE_BITINDEX, 0x400..0x480);

    // CET MSRs. Keep them out of `SERIALIZABLE_MSR_RANGES`: KVM rejects host writes to them, even
    // of 0, on hosts where it does not advertise CET, so saving them for every guest would break
    // restoring on such hosts.
    cpuid_msr_dep!(
        0x7,
        0,
        ecx,
        SHSTK_BITINDEX,
        [
            MSR_IA32_U_CET,
            MSR_IA32_S_CET,
            MSR_IA32_PL0_SSP,
            MSR_IA32_PL1_SSP,
            MSR_IA32_PL2_SSP,
            MSR_IA32_PL3_SSP,
            MSR_IA32_INT_SSP_TAB,
        ]
    );
    cpuid_msr_dep!(0x7, 0, edx, IBT_BITINDEX, [MSR_IA32_U_CET, MSR_IA32_S_CET]);

    // VMX capability MSRs, so that a restored guest keeps the nested VMX features it saw at boot
    // rather than those the restoring host offers. Only the ones KVM lets userspace write are
    // listed (see `vmx_set_vmx_msr()`); the others are derived from these and from CPUID.
    cpuid_msr_dep!(
        0x1,
        0,
        ecx,
        VMX_BITINDEX,
        [
            MSR_IA32_VMX_BASIC,
            MSR_IA32_VMX_TRUE_PINBASED_CTLS,
            MSR_IA32_VMX_TRUE_PROCBASED_CTLS,
            MSR_IA32_VMX_TRUE_EXIT_CTLS,
            MSR_IA32_VMX_TRUE_ENTRY_CTLS,
            MSR_IA32_VMX_MISC,
            MSR_IA32_VMX_CR0_FIXED0,
            MSR_IA32_VMX_CR4_FIXED0,
            MSR_IA32_VMX_VMCS_ENUM,
            MSR_IA32_VMX_PROCBASED_CTLS2,
            MSR_IA32_VMX_EPT_VPID_CAP,
            MSR_IA32_VMX_VMFUNC,
        ]
    );

    // Host save area of a nested hypervisor using SVM.
    cpuid_msr_dep!(0x8000_0001, 0, ecx, SVM_BITINDEX, [MSR_VM_HSAVE_PA]);

    msrs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_cpuid_unsupported_leaf() {
        // TODO: Remove `unsafe` block when Kani nightly toolchain is updated to be >=1.94.0
        #[allow(unused_unsafe)]
        let max_leaf =
            // JUSTIFICATION: There is no safe alternative.
            // SAFETY: This is safe because the host supports the `cpuid` instruction
            unsafe { std::arch::x86_64::__get_cpuid_max(0).0 };
        let max_leaf_plus_one = max_leaf + 1;

        assert_eq!(
            get_cpuid(max_leaf_plus_one, 0),
            Err(GetCpuidError::UnsupportedLeaf(max_leaf_plus_one))
        );
    }

    fn leaf7_cpuid(ecx: u32, edx: u32) -> kvm_bindings::CpuId {
        kvm_bindings::CpuId::from_entries(&[kvm_bindings::kvm_cpuid_entry2 {
            function: 0x7,
            index: 0,
            ecx,
            edx,
            ..Default::default()
        }])
        .unwrap()
    }

    #[test]
    fn test_msrs_to_save_by_cpuid_cet() {
        const SHSTK: u32 = 1 << 7;
        const IBT: u32 = 1 << 20;
        let u_s_cet = [MSR_IA32_U_CET, MSR_IA32_S_CET];
        let ssp = [
            MSR_IA32_PL0_SSP,
            MSR_IA32_PL1_SSP,
            MSR_IA32_PL2_SSP,
            MSR_IA32_PL3_SSP,
            MSR_IA32_INT_SSP_TAB,
        ];

        // Neither SHSTK nor IBT.
        let msrs = msrs_to_save_by_cpuid(&leaf7_cpuid(!SHSTK, !IBT));
        assert!(u_s_cet.iter().chain(&ssp).all(|msr| !msrs.contains(msr)));

        // IBT only.
        let msrs = msrs_to_save_by_cpuid(&leaf7_cpuid(0, IBT));
        assert!(u_s_cet.iter().all(|msr| msrs.contains(msr)));
        assert!(ssp.iter().all(|msr| !msrs.contains(msr)));

        // SHSTK, with or without IBT.
        for edx in [0, IBT] {
            let cpuid = leaf7_cpuid(SHSTK, edx);
            let msrs = msrs_to_save_by_cpuid(&cpuid);
            assert!(u_s_cet.iter().chain(&ssp).all(|msr| msrs.contains(msr)));
        }
    }

    #[test]
    fn test_msrs_to_save_by_cpuid_nested_virt() {
        let cpuid = |function, ecx| {
            kvm_bindings::CpuId::from_entries(&[kvm_bindings::kvm_cpuid_entry2 {
                function,
                ecx,
                ..Default::default()
            }])
            .unwrap()
        };

        let msrs = msrs_to_save_by_cpuid(&cpuid(0x1, 0));
        assert!(!msrs.contains(&MSR_IA32_VMX_BASIC));

        let msrs = msrs_to_save_by_cpuid(&cpuid(0x1, 1 << VMX_BITINDEX));
        assert!(msrs.contains(&MSR_IA32_VMX_BASIC));
        assert!(msrs.contains(&MSR_IA32_VMX_VMFUNC));

        let msrs = msrs_to_save_by_cpuid(&cpuid(0x8000_0001, 1 << SVM_BITINDEX));
        assert_eq!(msrs, vec![MSR_VM_HSAVE_PA]);
    }
}
