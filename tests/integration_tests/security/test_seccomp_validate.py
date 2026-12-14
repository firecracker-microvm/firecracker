# Copyright 2024 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Test that validates that seccompiler filters work as expected"""

import json
import platform
import resource
from pathlib import Path

import pytest
import seccomp

from framework import utils

ARCH = platform.machine()

FC_FILTER_PATH = Path(f"../resources/seccomp/{ARCH}-unknown-linux-musl.json")
FILTER_THREADS = list(json.loads(FC_FILTER_PATH.read_text(encoding="ascii")))


@pytest.fixture
def bin_test_syscall(tmp_path):
    """Build the test_syscall binary."""
    test_syscall_bin = tmp_path / "test_syscall"
    compile_cmd = f"musl-gcc -static host_tools/test_syscalls.c -o {test_syscall_bin}"
    utils.check_output(compile_cmd)
    assert test_syscall_bin.exists()
    yield test_syscall_bin.resolve()


@pytest.mark.parametrize("thread", FILTER_THREADS)
def test_validate_filter(seccompiler, bin_test_syscall, monkeypatch, tmp_path, thread):
    """Assert that the seccomp filter for one thread matches the JSON description."""

    fc_filter = json.loads(FC_FILTER_PATH.read_text(encoding="ascii"))

    # cd to a tmp dir because we may generate a bunch of intermediate files
    monkeypatch.chdir(tmp_path)
    # prevent coredumps, including piped ones (see `--ulimit core=1` in tools/devtool)
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))

    seccompiler.compile(fc_filter, split_output=True)

    # With split_output=True, individual .bpf files are created for each thread
    arch = seccomp.Arch.X86_64 if ARCH == "x86_64" else seccomp.Arch.AARCH64
    filter_data = fc_filter[thread]
    filter_path = Path(f"{thread}.bpf")
    assert filter_path.exists(), f"Expected {filter_path} to be created by seccompiler"

    # for each rule, run the helper program and execute a syscall
    for rule in filter_data["filter"]:
        print(filter_path, rule)
        syscall = rule["syscall"]
        # this one cannot be called directly
        if syscall in ["rt_sigreturn"]:
            continue
        syscall_id = seccomp.resolve_syscall(arch, syscall)
        cmd = f"{bin_test_syscall} {filter_path} {syscall_id}"
        if "args" not in rule:
            # syscall should be allowed with any arguments and exit 0
            assert utils.run_cmd(cmd).returncode == 0
        else:
            allowed_args = [0] * 4
            # if we call it with allowed args, it should exit 0
            for arg in rule["args"]:
                allowed_args[arg["index"]] = arg["val"]
            allowed_str = " ".join(str(x) for x in allowed_args)
            assert utils.run_cmd(f"{cmd} {allowed_str}").returncode == 0
            # for each allowed arg try a different number
            for arg in rule["args"]:
                bad_args = allowed_args.copy()
                if isinstance(arg["op"], dict) and "masked_eq" in arg["op"]:
                    # For masked_eq, flip the mask bit to violate the check
                    bad_args[arg["index"]] = str(arg["val"] ^ arg["op"]["masked_eq"])
                else:
                    # We just add 1000000 to the allowed arg and assume it
                    # is not something we allow in another rule. While not
                    # perfect it works in practice.
                    bad_args[arg["index"]] = str(arg["val"] + 1_000_000)
                unallowed_str = " ".join(str(x) for x in bad_args)
                outcome = utils.run_cmd(f"{cmd} {unallowed_str}")
                # if we call it with unallowed args, it should exit 159
                # 159 = 128 (abnormal termination) + 31 (SIGSYS)
                assert outcome.returncode == 159


def _rule_args(rule):
    """Arguments that satisfy every condition of a rule."""
    args = [0] * 4
    for arg in rule.get("args", []):
        args[arg["index"]] = arg["val"]
    return args


def _satisfies(value, arg):
    """Whether `value` satisfies the condition `arg` of a rule."""
    if isinstance(arg["op"], dict):
        return value & arg["op"]["masked_eq"] == arg["val"]
    return value == arg["val"]


def _allowed_by_untagged_rule(rule, rules):
    """Whether an always-on rule for the same syscall also lets `rule`'s arguments through."""
    args = _rule_args(rule)
    for other in rules:
        if other["syscall"] != rule["syscall"] or other.get("features"):
            continue
        if all(_satisfies(args[arg["index"]], arg) for arg in other.get("args", [])):
            return True
    return False


@pytest.mark.parametrize("thread", FILTER_THREADS)
def test_validate_feature_gating(
    seccompiler, bin_test_syscall, monkeypatch, tmp_path, thread
):
    """
    Assert that feature-tagged rules are only installed with their feature.

    Compose the filter of one thread with no feature and with each feature on
    its own, and check that a tagged rule's syscall is trapped unless one of
    its features is selected, while the always-on rules keep working.
    """

    fc_filter = json.loads(FC_FILTER_PATH.read_text(encoding="ascii"))

    # cd to a tmp dir because we may generate a bunch of intermediate files
    monkeypatch.chdir(tmp_path)
    # prevent coredumps, including piped ones (see `--ulimit core=1` in tools/devtool)
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))

    arch = seccomp.Arch.X86_64 if ARCH == "x86_64" else seccomp.Arch.AARCH64
    # this one cannot be called directly
    rules = [
        rule
        for rule in fc_filter[thread]["filter"]
        if rule["syscall"] not in ["rt_sigreturn"]
    ]
    features = sorted({tag for rule in rules for tag in rule.get("features", [])})

    def run(rule):
        syscall_id = seccomp.resolve_syscall(arch, rule["syscall"])
        args = " ".join(str(x) for x in _rule_args(rule))
        return utils.run_cmd(f"{bin_test_syscall} {thread}.bpf {syscall_id} {args}")

    # 159 = 128 (abnormal termination) + 31 (SIGSYS)
    def check(selected):
        seccompiler.compile(fc_filter, split_output=True, features=selected)
        for rule in rules:
            tags = set(rule.get("features", []))
            trapped = (
                bool(tags)
                and tags.isdisjoint(selected.split(","))
                and not _allowed_by_untagged_rule(rule, rules)
            )
            expected = 159 if trapped else 0
            assert run(rule).returncode == expected, (selected, rule)

    check("none")
    for feature in features:
        check(feature)
