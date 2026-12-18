# Copyright 2021 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Test kernel commandline behavior."""

from framework.artifacts import GUEST_KERNELS_DEFAULT, pin_guest_kernel
from framework.microvm import Serial


@pin_guest_kernel(GUEST_KERNELS_DEFAULT)
def test_init_params(uvm):
    """Correct propagation of boot args to the kernel's command line.

    Test that init's parameters (the ones present after "--") do not get
    altered or misplaced.
    """
    vm = uvm
    vm.help.enable_console()
    vm.spawn(serial_out_path=None)
    vm.memory_monitor = None

    # We will override the init with /bin/cat so that we try to read the
    # distro info from the /etc/os-release file.
    vm.basic_config(
        vcpu_count=1,
        boot_args="console=ttyS0 reboot=k panic=1 swiotlb=noforce init=/bin/cat -- /etc/os-release",
    )

    vm.start()
    serial = Serial(vm)
    serial.open()
    # If the string does not show up, the test will fail.
    serial.rx(token=vm.distro.os_release_token)
