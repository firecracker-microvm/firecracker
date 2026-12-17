# Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests ensuring nested virtualization is not present unless a custom CPU template sets it.

We have tests that ensure CPU templates provide a consistent set of features in
the guest:

- file:../functional/test_cpu_features.py
- file:../functional/test_feat_parity.py
- Commit: 681e781f999e3390b6d46422a3c7b1a7e36e1b24

These already include the absence of VMX/SVM in the guest.

This test is a safety-net to make the test explicit and catch cases where we
start providing the feature by mistake.
"""

import platform

import pytest

from framework.artifacts import pin_pci
from framework.utils_cpu_templates import (
    ALL_CPU_TEMPLATES,
    NESTED_VIRT_CPU_TEMPLATE,
    NESTED_VIRT_CPUID_BIT,
    pin_cpu_template,
)
from framework.utils_cpuid import check_cpuid_feat_flags, get_cpu_vendor
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

pytestmark = pin_vm_backend(VM_BACKEND_KVM)


def nested_virt_flag():
    """Return the CPUID flag that offers nested virtualization."""
    leaf, bit = NESTED_VIRT_CPUID_BIT[get_cpu_vendor()]
    return (leaf, 0x0, "ecx", 1 << bit)


@pin_cpu_template(ALL_CPU_TEMPLATES)
# The transport plays no part in what is asserted: guest CPU state.
@pin_pci(True)
def test_no_nested_virtualization(uvm_booted):
    """Validate that guests don't have Nested Virtualization enabled."""
    uvm_booted.ssh.check_output("[ ! -e /dev/kvm ]")

    # A guest kernel built without KVM has no /dev/kvm whatever the CPUID says,
    # so also check the CPUID bit.
    if platform.machine() == "x86_64":
        check_cpuid_feat_flags(uvm_booted, [], [nested_virt_flag()])


@pytest.mark.skipif(
    platform.machine() != "x86_64", reason="VMX and SVM are x86_64 CPUID bits"
)
@pin_cpu_template(NESTED_VIRT_CPU_TEMPLATE)
@pin_pci(True)
def test_cpu_template_sets_nested_virtualization(uvm_booted):
    """Validate that a custom CPU template can set the bit cleared by default."""
    check_cpuid_feat_flags(uvm_booted, [nested_virt_flag()], [])
