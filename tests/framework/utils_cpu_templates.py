# Copyright 2023 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Utilities for CPU template related functionality."""

# pylint:disable=too-many-return-statements

import json

import pytest

from framework.defs import FC_WORKSPACE_DIR
from framework.properties import global_props
from framework.utils_cpuid import CpuModel, CpuVendor, get_cpu_vendor

# All existing CPU templates available on Intel
INTEL_TEMPLATES = ["C3", "T2", "T2CL", "T2S"]
# All existing CPU templates available on AMD
AMD_TEMPLATES = ["T2A"]
# All existing CPU templates available on ARM
ARM_TEMPLATES = ["V1N1"]


def get_supported_cpu_templates():
    """Return the list of static CPU templates supported by the platform."""
    host_linux = global_props.host_linux_version_tpl
    match get_cpu_vendor(), global_props.cpu_codename:
        case CpuVendor.INTEL, CpuModel.INTEL_CASCADELAKE:
            return INTEL_TEMPLATES
        case CpuVendor.INTEL, CpuModel.INTEL_ICELAKE:
            return sorted(set(INTEL_TEMPLATES) - {"T2S"})
        case CpuVendor.AMD, CpuModel.AMD_MILAN:
            return AMD_TEMPLATES
        case CpuVendor.ARM, CpuModel.ARM_NEOVERSE_V1 if host_linux >= (6, 1):
            return ARM_TEMPLATES
        case _:
            return []


SUPPORTED_CPU_TEMPLATES = get_supported_cpu_templates()


def get_supported_custom_cpu_templates():
    """Return the list of custom CPU templates supported by the platform."""
    host_linux = global_props.host_linux_version_tpl
    match get_cpu_vendor(), global_props.cpu_codename:
        case CpuVendor.INTEL, CpuModel.INTEL_CASCADELAKE:
            return INTEL_TEMPLATES
        case CpuVendor.INTEL, CpuModel.INTEL_ICELAKE:
            return set(INTEL_TEMPLATES) - {"T2S"}
        case CpuVendor.INTEL, CpuModel.INTEL_SAPPHIRE_RAPIDS:
            # Intel AMX is only supported on kernel 5.17+. KVM does not support
            # related CPUID range.
            if host_linux >= (5, 17):
                return ["SPR_TO_T2_6.1"]
            return ["SPR_TO_T2_5.10"]
        case CpuVendor.INTEL, CpuModel.INTEL_GRANITE_RAPIDS:
            # Intel AMX is only supported on kernel 5.17+. KVM does not support
            # related CPUID range.
            if host_linux >= (5, 17):
                return ["GNR_TO_T2_6.1"]
            return ["GNR_TO_T2_5.10"]
        case CpuVendor.AMD, CpuModel.AMD_MILAN:
            return AMD_TEMPLATES
        case CpuVendor.ARM, CpuModel.ARM_NEOVERSE_N1 if host_linux >= (6, 1):
            return ["V1N1"]
        case CpuVendor.ARM, CpuModel.ARM_NEOVERSE_V1 if host_linux >= (6, 1):
            return ["V1N1", "AARCH64_WITH_SVE_AND_PAC"]
        case CpuVendor.ARM, CpuModel.ARM_NEOVERSE_V1:
            return ["AARCH64_WITH_SVE_AND_PAC"]
        case CpuVendor.ARM, CpuModel.ARM_NEOVERSE_V2:
            return ["AARCH64_WITH_SVE_AND_PAC"]
        case _:
            return []


def custom_cpu_templates_params():
    """Return Custom CPU templates as pytest parameters"""
    for name in sorted(get_supported_custom_cpu_templates()):
        tmpl = (
            FC_WORKSPACE_DIR
            / "tests"
            / "data"
            / "custom_cpu_templates"
            / f"{name}.json"
        )
        yield pytest.param(
            {"name": name, "template": json.loads(tmpl.read_text("utf-8"))},
            id="custom_" + name,
        )


def static_cpu_templates_params():
    """Return Static CPU templates as pytest parameters"""
    for name in sorted(get_supported_cpu_templates()):
        yield pytest.param(name, id="static_" + name)


def get_cpu_template_name(cpu_template, with_type=False):
    """Return the CPU template name."""
    if isinstance(cpu_template, str):
        return ("static_" if with_type else "") + cpu_template
    if isinstance(cpu_template, dict):
        return ("custom_" if with_type else "") + cpu_template["name"]
    return "None"


# Catalogues for indirect parametrize values.
STATIC_CPU_TEMPLATES = list(static_cpu_templates_params())
CUSTOM_CPU_TEMPLATES = list(custom_cpu_templates_params())
ALL_CPU_TEMPLATES = [
    pytest.param(None, id="NO_CPU_TMPL"),
    *STATIC_CPU_TEMPLATES,
    *CUSTOM_CPU_TEMPLATES,
]


# CPUID bit that offers nested virtualization, as (leaf, ECX bit).
NESTED_VIRT_CPUID_BIT = {
    CpuVendor.INTEL: (0x1, 5),  # VMX
    CpuVendor.AMD: (0x80000001, 2),  # SVM
}


def nested_virt_cpu_template_params():
    """Return a custom CPU template that sets VMX or SVM as pytest parameters.

    Firecracker clears both bits by default. Empty on aarch64.
    """
    if get_cpu_vendor() not in NESTED_VIRT_CPUID_BIT:
        return
    leaf, bit = NESTED_VIRT_CPUID_BIT[get_cpu_vendor()]
    modifier = {
        "leaf": hex(leaf),
        "subleaf": "0x0",
        "flags": 0,
        "modifiers": [{"register": "ecx", "bitmap": f"0b1{'x' * bit}"}],
    }
    yield pytest.param(
        {"name": "NESTED_VIRT", "template": {"cpuid_modifiers": [modifier]}},
        id="custom_NESTED_VIRT",
    )


NESTED_VIRT_CPU_TEMPLATE = list(nested_virt_cpu_template_params())


def pin_cpu_template(templates):
    """Convenience marker for pinning the `cpu_template` dim.

    Usage:
        pytestmark = pin_cpu_template(ALL_CPU_TEMPLATES)
        @pin_cpu_template(STATIC_CPU_TEMPLATES)
        def test_foo(uvm_configured): ...
    """
    return pytest.mark.parametrize("cpu_template", templates, indirect=True)
