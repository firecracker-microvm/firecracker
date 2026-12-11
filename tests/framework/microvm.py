# Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
# pylint:disable=too-many-lines

"""Classes for working with microVMs.

This module defines `Microvm`, which can be used to create, test drive, and
destroy microvms.

- Use the Firecracker Open API spec to populate Microvm API resource URLs.
"""

import json
import logging
import os
import re
import select
import shutil
import signal
import socket
import stat
import time
import uuid
from collections import namedtuple
from dataclasses import dataclass
from enum import Enum, auto
from functools import cached_property, lru_cache
from pathlib import Path
from typing import Optional

import psutil
from tenacity import (
    Retrying,
    retry,
    retry_if_exception_message,
    stop_after_attempt,
    stop_after_delay,
    wait_fixed,
)

import host_tools.cargo_build as build_tools
import host_tools.network as net_tools
from framework import utils
from framework.artifacts import GuestKernel
from framework.defs import DEFAULT_BINARY_DIR, MAX_API_CALL_DURATION_MS
from framework.guest import GuestDistro
from framework.http_api import Api
from framework.jailer import JailerContext
from framework.microvm_helpers import MicrovmHelpers
from framework.properties import global_props
from framework.utils_cpu_templates import get_cpu_template_name
from framework.utils_drive import VhostUserBlkBackend, VhostUserBlkBackendType
from framework.utils_hugepages import HugePagesConfig
from framework.utils_uffd import spawn_pf_handler, uffd_handler
from framework.vm_backend import VmBackend
from host_tools.fcmetrics import FCMetricsMonitor
from host_tools.memory import MemoryMonitor

LOG = logging.getLogger("microvm")


class SnapshotType(Enum):
    """Supported snapshot types."""

    FULL = auto()
    DIFF = auto()
    DIFF_MINCORE = auto()

    def __repr__(self):
        cls_name = self.__class__.__name__
        return f"{cls_name}.{self.name}"

    @property
    def needs_rebase(self) -> bool:
        """Does this snapshot type need rebasing on top of a base snapshot before restoration?"""
        return self in [SnapshotType.DIFF, SnapshotType.DIFF_MINCORE]

    @property
    def needs_dirty_page_tracking(self) -> bool:
        """Does taking this snapshot type require dirty page tracking to be enabled?"""
        return self == SnapshotType.DIFF

    @property
    def api_type(self) -> str:
        """Converts this `SnapshotType` to the string value expected by the Firecracker API"""
        match self:
            case SnapshotType.FULL:
                return "Full"
            case SnapshotType.DIFF | SnapshotType.DIFF_MINCORE:
                return "Diff"


def hardlink_or_copy(src, dst):
    """If src is a block device, create a read-only device node for it. If src
    and dst are in the same device, hardlink. Otherwise, copy."""
    if src.is_block_device():
        os.mknod(dst, mode=stat.S_IFBLK | 0o444, device=src.stat().st_rdev)
        return
    dst.touch(exist_ok=False)
    if dst.stat().st_dev == src.stat().st_dev:
        dst.unlink()
        dst.hardlink_to(src)
    else:
        shutil.copyfile(src, dst)


@dataclass(frozen=True, repr=True)
class Snapshot:
    """A Firecracker snapshot"""

    vmstate: Path
    mem: Path
    net_ifaces: list
    disks: dict
    ssh_key: Path
    snapshot_type: SnapshotType
    meta: dict

    def rebase_snapshot(
        self, base, use_snapshot_editor=False, binary_dir=DEFAULT_BINARY_DIR
    ):
        """Rebases current incremental snapshot onto a specified base layer."""
        if not self.snapshot_type.needs_rebase:
            raise ValueError(f"Cannot rebase {self.snapshot_type}")
        if use_snapshot_editor:
            build_tools.run_snap_editor_rebase(
                base.mem, self.mem, binary_dir=binary_dir
            )
        else:
            build_tools.run_rebase_snap_bin(base.mem, self.mem)

        new_args = self.__dict__ | {"mem": base.mem}
        return Snapshot(**new_args)

    def copy_to_chroot(self, chroot) -> "Snapshot":
        """
        Move all the snapshot files into the microvm jail.
        Use different names so a snapshot doesn't overwrite our original snapshot.
        """
        mem_src = chroot / self.mem.with_suffix(".src").name
        hardlink_or_copy(self.mem, mem_src)
        vmstate_src = chroot / self.vmstate.with_suffix(".src").name
        hardlink_or_copy(self.vmstate, vmstate_src)

        return Snapshot(
            vmstate=vmstate_src,
            mem=mem_src,
            net_ifaces=self.net_ifaces,
            disks=self.disks,
            ssh_key=self.ssh_key,
            snapshot_type=self.snapshot_type,
            meta=self.meta,
        )

    @classmethod
    # TBD when Python 3.11: -> Self
    def load_from(cls, src: Path) -> "Snapshot":
        """Load a snapshot saved with `save_to`"""
        snap_json = src / "snapshot.json"
        obj = json.loads(snap_json.read_text())
        return cls(
            vmstate=src / obj["vmstate"],
            mem=src / obj["mem"],
            net_ifaces=[net_tools.NetIfaceConfig(**d) for d in obj["net_ifaces"]],
            disks={dsk: src / p for dsk, p in obj["disks"].items()},
            ssh_key=src / obj["ssh_key"],
            snapshot_type=SnapshotType(obj["snapshot_type"]),
            meta=obj["meta"],
        )

    def save_to(self, dst: Path):
        """Serialize snapshot details to `dst`

        Deserialize the snapshot with `load_from`
        """
        for path in [self.vmstate, self.mem, self.ssh_key]:
            new_path = dst / path.name
            hardlink_or_copy(path, new_path)
        new_disks = {}
        for disk_id, path in self.disks.items():
            new_path = dst / path.name
            hardlink_or_copy(path, new_path)
            new_disks[disk_id] = new_path.name
        obj = {
            "vmstate": self.vmstate.name,
            "mem": self.mem.name,
            "net_ifaces": [x.__dict__ for x in self.net_ifaces],
            "disks": new_disks,
            "ssh_key": self.ssh_key.name,
            "snapshot_type": self.snapshot_type.value,
            "meta": self.meta,
        }
        snap_json = dst / "snapshot.json"
        snap_json.write_text(json.dumps(obj))

    def delete(self):
        """Delete the backing files from disk."""
        self.mem.unlink()
        self.vmstate.unlink()


# pylint: disable=R0904
class Microvm:
    """Class to represent a Firecracker microvm.

    A microvm is described by a unique identifier, a path to all the resources
    it needs in order to be able to start and the binaries used to spawn it.
    Besides keeping track of microvm resources and exposing microvm API
    methods, `spawn()` and `kill()` can be used to start/end the microvm
    process.
    """

    def __init__(
        self,
        microvm_id: str,
        fc_binary_path: Path,
        jailer_binary_path: Path,
        netns: net_tools.NetNs,
        backend: VmBackend,
        monitor_memory: bool = True,
        jailer_kwargs: Optional[dict] = None,
        numa_node=None,
        custom_cpu_template: Path = None,
        pci: bool = False,
    ):
        """Set up microVM attributes, paths, and data structures."""
        # pylint: disable=too-many-statements
        # Unique identifier for this machine.
        assert microvm_id is not None
        assert backend is not None
        self._microvm_id = microvm_id

        self.guest_kernel = None
        # Optional concrete image override; set before basic_config().
        self.boot_image = None
        self.rootfs_file = None
        self.distro = None
        self.ssh_key = None
        self.initrd_file = None
        self.boot_args = None
        self.uffd_handler = None

        self.fc_binary_path = Path(fc_binary_path)
        assert fc_binary_path.exists()
        self.jailer_binary_path = Path(jailer_binary_path)
        assert jailer_binary_path.exists()

        jailer_kwargs = jailer_kwargs or {}
        self.netns = netns
        # Create the jailer context associated with this microvm.
        self.jailer = JailerContext(
            jailer_id=self._microvm_id,
            exec_file=self.fc_binary_path,
            netns=netns,
            new_pid_ns=True,
            **jailer_kwargs,
        )
        self.netns.tap_uid = self.jailer.uid
        self.netns.tap_gid = self.jailer.gid

        self.pci_enabled = pci
        if pci:
            self.jailer.extra_args["enable-pci"] = None

        # Copy the /etc/localtime file in the jailer root
        self.jailer.jailed_path("/etc/localtime", subdir="etc")

        self._screen_pid = None

        self.time_api_requests = True
        # disable the HTTP API timings as they cause a lot of false positives
        if int(os.environ.get("PYTEST_XDIST_WORKER_COUNT", 1)) > 1:
            self.time_api_requests = False

        self.monitors = []
        self.memory_monitor = None
        if monitor_memory:
            self.memory_monitor = MemoryMonitor(self)
            self.monitors.append(self.memory_monitor)

        self.api = None
        self.log_file = None
        self.serial_out_path = None
        self.metrics_file = None
        self._spawned = False
        self._killed = False
        self._dumping_debug_information = False

        # The spawn/basic_config/start verbs delegate to the configured backend.
        self.backend = backend
        # Enclave CPU allocation, populated by basic_config() and consumed in
        # start(). Unused on KVM.
        self.enclave_cpu_ids = None

        # device dictionaries
        self.iface = {}
        self.disks = {}
        self.disks_vhost_user = {}
        self.huge_pages = HugePagesConfig.NONE
        self.vcpus_count = None
        self.mem_size_bytes = None
        self.cpu_template_name = "None"
        # Set by start(); None until the VM is started with a net iface.
        self.time_to_ssh_up_us = None
        # The given custom CPU template will be set in basic_config() but could
        # be overwritten via set_cpu_template().
        self.custom_cpu_template = custom_cpu_template

        self._connections = []

        self._pre_cmd = []
        if numa_node:
            node_str = str(numa_node)
            self.add_pre_cmd([["numactl", "-N", node_str, "-m", node_str]])

        # MMDS content from file
        self.metadata_file = None

        self.help = MicrovmHelpers(self)

        self.gdb_socket = None

    def __repr__(self):
        return f"<Microvm id={self.id}>"

    def mark_killed(self, timeout=10.0):
        """
        Marks this `Microvm` as killed, meaning test tear down should not try to kill it

        raises an exception if the Firecracker process managing this VM is not actually dead
        """
        if self.firecracker_pid is not None:
            utils.wait_process_termination(self.firecracker_pid, timeout=timeout)

        self._killed = True

    def kill(self, might_be_dead=False):
        """All clean up associated with this microVM should go here."""
        # pylint: disable=subprocess-run-check
        # if it was already killed, return
        if self._killed:
            return

        # Stop any registered monitors
        for monitor in self.monitors:
            monitor.stop()

        # Kill all background SSH connections
        for connection in self._connections:
            connection.close(strict=not might_be_dead)

        # We start with vhost-user backends,
        # because if we stop Firecracker first, the backend will want
        # to exit as well and this will cause a race condition.
        backend_errors = []
        for drive_id, backend in self.disks_vhost_user.items():
            rc = backend.kill()
            if rc not in (None, 0):
                backend_errors.append(
                    f"vhost-user backend {drive_id} exited with {rc}. "
                    f"Its log:\n{backend.log_data}"
                )
        self.disks_vhost_user.clear()

        assert (
            "Shutting down VM after intercepting signal" not in self.log_data
            or might_be_dead
        ), self.log_data

        # Exiting closes the TAPs one by one and each close takes the RTNL
        # mutex, so when the host is busy tearing down other network
        # namespaces (e.g. containers) the exit can take seconds. With eight
        # test containers on one host, exits of up to 12.4 s were measured.
        kill_timeout = 30.0 + 2.0 * len(self.iface)

        # Kill Firecracker and the screen wrapper independently so that one
        # already being dead (ProcessLookupError) doesn't leak the other.
        for pid_to_kill in (self.firecracker_pid, self.screen_pid):
            if not pid_to_kill:
                continue
            try:
                os.kill(pid_to_kill, signal.SIGKILL)
                try:
                    utils.wait_process_termination(pid_to_kill, kill_timeout)
                except TimeoutError:
                    utils.dump_proc_state(pid_to_kill)
                    raise
            except ProcessLookupError:
                pass
            except OSError:
                if not might_be_dead:
                    msg = (
                        "Failed to kill Firecracker Process. Did it already die (or did the UFFD handler process die and take it down)?"
                        if self.uffd_handler
                        else "Failed to kill Firecracker Process. Did it already die?"
                    )
                    self._dump_debug_information(msg)
                    raise

        # if microvm was spawned then check if it gets killed
        if self._spawned:
            # The following logic guards us against the case where `firecracker_pid` for some
            # reason is the wrong PID, e.g. this is a regression test for
            # https://github.com/firecracker-microvm/firecracker/pull/4442/commits/d63eb7a65ffaaae0409d15ed55d99ecbd29bc572
            # Note: we have to retry a bit because /proc might show killed processes for a brief amount of time.
            for attempt in Retrying(
                wait=wait_fixed(0.01), stop=stop_after_delay(1.0), reraise=True
            ):
                with attempt:
                    # filter ps results for the jailer's unique id
                    _, stdout, _ = utils.check_output(
                        "ps ax --no-headers -o pid,cmd -ww"
                    )

                    offenders = []
                    for proc in stdout.splitlines():
                        _, cmd = proc.lower().split(maxsplit=1)
                        if self.jailer.jailer_id in cmd and "firecracker" in cmd:
                            offenders.append(proc)

                    # make sure firecracker was killed
                    assert not offenders, (
                        f"Firecracker reported its pid {self.firecracker_pid}, which was killed, but there still exist processes using the supposedly dead Firecracker's jailer_id: \n"
                        + "\n".join(offenders)
                    )

        if self.uffd_handler and self.uffd_handler.is_running():
            self.uffd_handler.kill()

        if self.api:
            self.api.session.close()

        # Mark the microVM as not spawned, so we avoid trying to kill twice.
        self._spawned = False
        self._killed = True

        # Firecracker is dead by now, so failing here cannot leak it.
        assert might_be_dead or not backend_errors, "\n".join(backend_errors)

        if self.time_api_requests:
            self._validate_api_response_times()

        if self.memory_monitor:
            self.memory_monitor.check_samples()

    def _validate_api_response_times(self):
        """
        Parses the firecracker logs for information regarding api server request processing times, and asserts they
        are within acceptable bounds.
        """
        # Log messages are either
        # 2023-06-16T07:45:41.767987318 [fc44b23e-ce47-4635-9549-5779a6bd9cee:fc_api] The API server received a Get request on "/mmds".
        # or
        # 2023-06-16T07:47:31.204704732 [2f2427c7-e4de-4226-90e6-e3556402be84:fc_api] The API server received a Put request on "/actions" with body "{\"action_type\": \"InstanceStart\"}".
        api_request_regex = re.compile(
            r"\] The API server received a (?P<method>\w+) request on \"(?P<url>(/(\w|-)*)+)\"( with body (?P<body>.*))?\."
        )
        api_request_times_regex = re.compile(
            r"\] Total previous API call duration: (?P<execution_time>\d+) us.$"
        )

        # Note: Processing of api requests is synchronous, so these messages cannot be torn by concurrency effects
        log_lines = self.log_data.split("\n")

        ApiCall = namedtuple("ApiCall", "method url body")

        current_call = None

        for log_line in log_lines:
            match = api_request_regex.search(log_line)

            if match:
                if current_call is not None:
                    raise Exception(
                        f"API call duration log entry for {current_call.method} {current_call.url} with body {current_call.body} is missing!"
                    )

                current_call = ApiCall(
                    match.group("method"), match.group("url"), match.group("body")
                )

            match = api_request_times_regex.search(log_line)

            if match:
                if current_call is None:
                    raise Exception(
                        "Got API call duration log entry before request entry"
                    )

                # Passthrough device hot-plug and forced hot-unplug reset the device and
                # (un)pin the guest memory, which can take over a second.
                if current_call.url not in [
                    "/snapshot/create",
                    "/snapshot/load",
                ] and not current_call.url.startswith("/device-passthrough"):
                    exec_time = float(match.group("execution_time")) / 1000.0

                    assert (
                        exec_time <= MAX_API_CALL_DURATION_MS
                    ), f"{current_call.method} {current_call.url} API call exceeded maximum duration: {exec_time} ms. Body: {current_call.body}"

                current_call = None

    @property
    def firecracker_version(self):
        """Return the version of the Firecracker executable."""
        _, stdout, _ = utils.check_output(f"{self.fc_binary_path} --version")
        return re.match(r"^Firecracker v(.+)", stdout.partition("\n")[0]).group(1)

    @property
    def path(self):
        """Return the path on disk used that represents this microVM."""
        return self.jailer.chroot_base_with_id()

    # some functions use this
    fsfiles = path

    @property
    def id(self):
        """Return the unique identifier of this microVM."""
        return self._microvm_id

    @property
    def log_data(self):
        """Return the log data."""
        if self.log_file is None:
            return ""
        return self.log_file.read_text()

    @property
    def state(self):
        """Get the InstanceInfo property and return the state field."""
        return self.api.describe.get().json()["state"]

    @cached_property
    def firecracker_pid(self):
        """Return Firecracker's PID

        Reads the pid from a file created by jailer.
        """
        if not self._spawned:
            return None

        # Read the PID from Firecracker's pidfile. Retry if
        # file doesn't exist yet, or doesn't yet contain an integer
        for attempt in Retrying(
            stop=stop_after_attempt(5),
            wait=wait_fixed(0.1),
            reraise=True,
        ):
            with attempt:
                return int(self.jailer.pid_file.read_text(encoding="ascii"))

    @cached_property
    def ps(self):
        """Returns a handle to the psutil.Process for this VM"""
        return psutil.Process(self.firecracker_pid)

    @property
    def dimensions(self):
        """Gets a default set of cloudwatch dimensions describing the configuration of this microvm"""
        return {
            "instance": global_props.instance,
            "cpu_model": global_props.cpu_model,
            "host_kernel": f"linux-{global_props.host_linux_version}",
            "guest_kernel": self.guest_kernel.metric_id,
            "rootfs": self.rootfs_file.name,
            "vcpus": str(self.vcpus_count),
            "guest_memory": f"{self.mem_size_bytes / (1024 * 1024)}MB",
            "pci": f"{self.pci_enabled}",
            "backend": str(self.backend),
        }

    @property
    def kernel_file(self):
        """Concrete boot image this VM boots.

        Uses `boot_image` when explicitly selected; otherwise the backend
        derives the image from the logical `guest_kernel`: KVM boots the
        vmlinux, the enclave backend the EFI image.
        """
        if self.boot_image is not None:
            return Path(self.boot_image)
        if self.guest_kernel is None:
            return None
        return Path(self.backend.kernel_image_for(self.guest_kernel))

    @property
    def guest_kernel_version(self):
        """Return the logical guest kernel version, independent of boot image."""
        return tuple(int(part) for part in self.guest_kernel.version.split("."))

    def get_metrics(self):
        """Return iterator to metric data points written by FC"""
        with self.metrics_file.open() as fd:
            for line in fd:
                if not line.endswith("}\n"):
                    LOG.warning("Line is not a proper JSON object. Partial write?")
                    continue
                yield json.loads(line)

    def get_all_metrics(self):
        """Return all metric data points written by FC."""
        return list(self.get_metrics())

    def flush_metrics(self):
        """Flush the microvm metrics and get the latest datapoint"""
        self.api.actions.put(action_type="FlushMetrics")
        # get the latest metrics
        return self.get_all_metrics()[-1]

    def create_jailed_resource(self, path):
        """Create a hard link to some resource inside this microvm."""
        return self.jailer.jailed_path(path, create=True)

    def get_jailed_resource(self, path):
        """Get the relative jailed path to a resource."""
        return self.jailer.jailed_path(path, create=False)

    def chroot(self):
        """Get the chroot of this microVM."""
        return self.jailer.chroot_path()

    @property
    def screen_session(self):
        """The screen session name

        The id of this microVM, which should be unique.
        """
        return self.id

    @property
    def screen_log(self):
        """Get the screen log file."""
        return f"/tmp/screen-{self.screen_session}.log"

    @property
    def screen_pid(self) -> Optional[int]:
        """Get the screen PID."""
        if self._screen_pid:
            return int(self._screen_pid)
        return None

    def pin_vmm(self, cpu_id: int) -> bool:
        """Pin the firecracker process VMM thread to a cpu list.

        Return True if the VMM thread was found and pinned, False if there is no
        firecracker process or no thread named "firecracker".
        """
        if self.firecracker_pid:
            for thread_name, thread_pids in utils.get_threads(
                self.firecracker_pid
            ).items():
                # the firecracker thread should start with firecracker...
                if thread_name.startswith("firecracker"):
                    for pid in thread_pids:
                        utils.set_cpu_affinity(pid, [cpu_id])
                    return True
        return False

    def pin_vcpu(self, vcpu_id: int, cpu_id: int):
        """Pin the firecracker vcpu thread to a cpu list."""
        if self.firecracker_pid:
            for thread in utils.get_threads(self.firecracker_pid)[f"fc_vcpu {vcpu_id}"]:
                utils.set_cpu_affinity(thread, [cpu_id])
            return True
        return False

    def pin_api(self, cpu_id: int):
        """Pin the firecracker process API server thread to a cpu list."""
        if self.firecracker_pid:
            for thread in utils.get_threads(self.firecracker_pid)["fc_api"]:
                utils.set_cpu_affinity(thread, [cpu_id])
            return True
        return False

    def pin_block_workers(self, drive_id: str, first_cpu: int) -> int:
        """Pin the worker threads of a threaded virtio-block drive to consecutive cores,
        one per queue in queue order, starting with "first_cpu".

        Return next "free" cpu core.
        """
        workers = {}
        for thread_name, thread_pids in utils.get_threads(self.firecracker_pid).items():
            match = re.fullmatch(rf"fc_q(\d+)_{re.escape(drive_id)}", thread_name)
            if match:
                workers[int(match.group(1))] = thread_pids
        for cpu, queue in enumerate(sorted(workers), start=first_cpu):
            for pid in workers[queue]:
                utils.set_cpu_affinity(pid, [cpu])
        return first_cpu + len(workers)

    def pin_threads(self, first_cpu):
        """
        Pins parent Firecracker threads (VMM, API and KVM vCPUs) to consecutive physical cpu core, starting with "first_cpu"

        Return next "free" cpu core.
        """
        next_cpu = first_cpu
        if self.backend.has_parent_vcpu_threads:
            for vcpu, pcpu in enumerate(range(first_cpu, first_cpu + self.vcpus_count)):
                assert self.pin_vcpu(
                    vcpu, pcpu
                ), f"Failed to pin fc_vcpu {vcpu} thread to core {pcpu}."
            next_cpu = first_cpu + self.vcpus_count

        # The cores first_cpu,...,next_cpu - 1 are assigned to individual vCPU threads when the backend exposes them.
        # So the remaining two threads (VMM and API) get next_cpu and next_cpu + 1.
        assert self.pin_vmm(next_cpu), "Failed to pin firecracker thread."
        assert self.pin_api(next_cpu + 1), "Failed to pin fc_api thread."
        return next_cpu + 2

    def add_pre_cmd(self, pre_cmd):
        """Prepends commands to the command line to launch the microVM

        For example, this can be used to pin the VM to a NUMA node or to trace the VM with strace.
        """
        self._pre_cmd = pre_cmd + self._pre_cmd

    def spawn(
        self,
        log_file="fc.log",
        serial_out_path="serial.log",
        log_level="Debug",
        log_show_level=False,
        log_show_origin=False,
        metrics_path="fc.ndjson",
        emit_metrics: bool = False,
        validate_api: bool = True,
        expect_failure: bool = False,
    ):
        """Start a microVM as a daemon or in a screen session.

        Set `expect_failure` when Firecracker is meant to exit during startup:
        no readiness check is then performed, and it is up to the caller to
        assert on the failure.

        Spawning is backend-agnostic apart from the API timing policy declared by
        ``backend.enforces_api_timing``. A KVM VM and a Nitro Enclave start the
        same parent process; an enclave diverges later, in ``start``.
        """
        # pylint: disable=subprocess-run-check
        # pylint: disable=too-many-branches
        # Firecracker matches `--level` case-insensitively, so normalise the
        # value to the one spelling the comparisons below are written against.
        log_level = log_level.capitalize()
        if not self.backend.enforces_api_timing:
            self.time_api_requests = False

        self.jailer.setup()
        self.api = Api(
            self.jailer.api_socket_path(),
            validate=validate_api,
            on_error=lambda verb, uri, err_msg: self._dump_debug_information(
                f"Error during {verb} {uri}: {err_msg}"
            ),
        )

        if log_file is not None:
            self.log_file = Path(self.path) / log_file
            self.log_file.touch()
            self.create_jailed_resource(self.log_file)
            # The default value for `level`, when configuring the logger via cmd
            # line, is `Info`. We set the level to `Debug` to also have the boot
            # time printed in the log.
            self.jailer.extra_args.update({"log-path": log_file, "level": log_level})
            if log_show_level:
                self.jailer.extra_args["show-level"] = None
            if log_show_origin:
                self.jailer.extra_args["show-log-origin"] = None

        if serial_out_path is not None:
            self.serial_out_path = Path(self.path) / serial_out_path
            self.serial_out_path.touch()
            self.create_jailed_resource(self.serial_out_path)

        if metrics_path is not None:
            self.metrics_file = Path(self.path) / metrics_path
            self.metrics_file.touch()
            self.create_jailed_resource(self.metrics_file)
            self.jailer.extra_args.update({"metrics-path": self.metrics_file.name})
        else:
            assert not emit_metrics

        if self.metadata_file:
            if os.path.exists(self.metadata_file):
                LOG.debug("metadata file exists, adding as a jailed resource")
                self.create_jailed_resource(self.metadata_file)
            self.jailer.extra_args.update(
                {"metadata": os.path.basename(self.metadata_file)}
            )

        if log_level != "Debug":
            # Checking the timings requires DEBUG level log messages
            self.time_api_requests = False

        cmd = [
            *self._pre_cmd,
            str(self.jailer_binary_path),
            *self.jailer.construct_param_list(),
        ]

        # When the daemonize flag is on, we want to clone-exec into the
        # jailer rather than executing it via spawning a shell.
        if self.jailer.daemonize:
            utils.check_output(cmd, shell=False)
        else:
            # Run Firecracker under screen. This is used when we want to access
            # the serial console. The file will collect the output from
            # 'screen'ed Firecracker.
            screen_pid = utils.start_screen_process(
                self.screen_log,
                self.screen_session,
                cmd[0],
                cmd[1:],
            )
            self._screen_pid = screen_pid

        # If `--new-pid-ns` is used, the Firecracker process will detach from
        # the screen and the screen process will exit. We do not want to
        # attempt to kill it in that case to avoid a race condition.
        if self.jailer.new_pid_ns:
            self._screen_pid = None

        self._spawned = True

        if emit_metrics:
            self.monitors.append(FCMetricsMonitor(self))

        if expect_failure:
            # Firecracker is meant to exit during startup, so there is no API to
            # wait for. The caller asserts on how it failed.
            return

        # Ensure Firecracker is in as good a state as possible wrts guest
        # responsiveness / API availability.
        # If we are using a config file and it has a network device specified,
        # use SSH to wait until guest userspace is available. If we are
        # using the API, wait until the API socket accepts connections.
        # If none of these apply, do a last ditch effort to make sure the
        # Firecracker process itself at least came up by checking
        # for the startup log message. Otherwise, you're on your own kid.
        if "config-file" in self.jailer.extra_args and self.iface:
            assert not serial_out_path
            self.wait_for_ssh_up()
        elif "no-api" not in self.jailer.extra_args:
            self._wait_for_api_socket()

            if serial_out_path is not None:
                self.api.serial.put(serial_out_path=serial_out_path)
        elif self.log_file and log_level in ("Trace", "Debug", "Info"):
            assert not serial_out_path
            self.check_log_message("Running Firecracker")

    @retry(wait=wait_fixed(0.01), stop=stop_after_delay(3.0), reraise=True)
    def _wait_for_api_socket(self):
        """Wait until the API socket accepts connections."""
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(self.jailer.api_socket_path()))

    def check_log_message(self, message):
        """Wait until `message` appears in logging output."""
        self.check_any_log_message([message])

    @retry(wait=wait_fixed(0.2), stop=stop_after_attempt(5), reraise=True)
    def get_exit_code(self):
        """Get exit code from logging output"""
        exit_msg_pattern = (
            r"Firecracker exiting (with error|successfully). exit_code=(\d+)"
        )
        match = re.search(exit_msg_pattern, self.log_data)
        if match:
            exit_code = int(match.group(2))
            return exit_code
        raise AssertionError(f"unable to find exit code from the log: {self.log_data}")

    # Firecracker typically prints these within a few milliseconds of being
    # spawned, so poll frequently: a coarse fixed delay here adds directly to
    # the wall time of every test that boots a VM. Keep the total budget at
    # ~1 second.
    @retry(wait=wait_fixed(0.01), stop=stop_after_delay(1.0), reraise=True)
    def check_any_log_message(self, messages):
        """Wait until any message in `messages` appears in logging output."""
        for message in messages:
            if message in self.log_data:
                return
        raise AssertionError(
            f"None of {messages} was found in this log: {self.log_data}"
        )

    def serial_input(self, input_string):
        """Send a string to the Firecracker serial console via screen."""
        input_cmd = f'screen -S {self.screen_session} -p 0 -X stuff "{input_string}"'
        return utils.check_output(input_cmd)

    def basic_config(self, *args, **kwargs):
        """Configure the microVM, delegating to the configured backend."""
        return self.backend.basic_config(self, *args, **kwargs)

    def set_cpu_template(self, cpu_template):
        """Set guest CPU template."""
        self.cpu_template_name = get_cpu_template_name(cpu_template)
        if cpu_template is None:
            return
        # static CPU template
        if isinstance(cpu_template, str):
            self.api.machine_config.patch(cpu_template=cpu_template)
        # custom CPU template
        elif isinstance(cpu_template, dict):
            self.api.cpu_config.put(**cpu_template["template"])

    def add_drive(
        self,
        drive_id,
        path_on_host,
        is_root_device=False,
        is_read_only=False,
        discard=None,
        partuuid=None,
        cache_type=None,
        io_engine=None,
        topology=None,
        blk_size=None,
        num_queues=None,
        image_format=None,
        **kwargs,
    ):
        """Add a block device."""

        path_on_jail = self.create_jailed_resource(path_on_host)
        self.api.drive.put(
            drive_id=drive_id,
            path_on_host=path_on_jail,
            is_root_device=is_root_device,
            is_read_only=is_read_only,
            discard=discard,
            partuuid=partuuid,
            cache_type=cache_type,
            io_engine=io_engine,
            topology=topology,
            blk_size=blk_size,
            num_queues=num_queues,
            image_format=image_format,
            **kwargs,
        )
        self.disks[drive_id] = path_on_host

    def add_vhost_user_drive(
        self,
        drive_id,
        path_on_host,
        partuuid=None,
        is_root_device=False,
        is_read_only=False,
        cache_type=None,
        backend_type=VhostUserBlkBackendType.CROSVM,
    ):
        """Add a vhost-user block device."""

        # It is possible that the user adds another drive
        # with the same ID. In that case, we should clean
        # the previous backend up first.
        prev = self.disks_vhost_user.pop(drive_id, None)
        if prev:
            prev.kill()

        backend = VhostUserBlkBackend.with_backend(
            backend_type, path_on_host, self.chroot(), drive_id, is_read_only
        )

        socket_path = backend.spawn(self.jailer.uid, self.jailer.gid)
        # Registered before the PUT, so that a failed PUT still kills the backend.
        self.disks_vhost_user[drive_id] = backend

        # The socket file appears when the backend binds it, just before it listens, and a
        # connection in between is refused: retry until the backend listens.
        for attempt in Retrying(
            retry=retry_if_exception_message(match=".*Connection refused.*"),
            wait=wait_fixed(0.1),
            stop=stop_after_delay(5),
            reraise=True,
        ):
            with attempt:
                self.api.drive.put(
                    drive_id=drive_id,
                    socket=socket_path,
                    partuuid=partuuid,
                    is_root_device=is_root_device,
                    cache_type=cache_type,
                )

    def add_vhost_user_generic_device(
        self,
        device_id,
        path_on_host,
        device_type,
        num_queues,
        is_read_only=False,
        queue_size=None,
        backend_type=VhostUserBlkBackendType.CROSVM,
    ):
        """Add a generic vhost-user device backed by an external process."""

        prev = self.disks_vhost_user.pop(device_id, None)
        if prev:
            prev.kill()

        backend = VhostUserBlkBackend.with_backend(
            backend_type, path_on_host, self.chroot(), device_id, is_read_only
        )

        socket = backend.spawn(self.jailer.uid, self.jailer.gid)
        # Registered before the PUT, so that a failed PUT still kills the backend.
        self.disks_vhost_user[device_id] = backend

        kwargs = {
            "id": device_id,
            "device_type": device_type,
            "socket": socket,
            "num_queues": num_queues,
        }
        if queue_size is not None:
            kwargs["queue_size"] = queue_size

        # Same race as for a vhost-user drive: retry until the backend listens.
        for attempt in Retrying(
            retry=retry_if_exception_message(match=".*Connection refused.*"),
            wait=wait_fixed(0.1),
            stop=stop_after_delay(5),
            reraise=True,
        ):
            with attempt:
                self.api.vhost_user_device.put(**kwargs)

    def patch_drive(self, drive_id, file=None):
        """Modify/patch an existing block device."""
        if file:
            self.api.drive.patch(
                drive_id=drive_id,
                path_on_host=self.create_jailed_resource(file.path),
            )
            self.disks[drive_id] = Path(file.path)
        else:
            self.api.drive.patch(drive_id=drive_id)

    def add_net_iface(self, iface=None, api=True, **kwargs):
        """Add a network interface"""
        if iface is None:
            iface = net_tools.NetIfaceConfig.with_id(len(self.iface))
        tap = self.netns.add_tap(
            iface.tap_name, ip=f"{iface.host_ip}/{iface.netmask_len}"
        )
        self.iface[iface.dev_name] = {
            "iface": iface,
            "tap": tap,
        }

        # If api, call it... there may be cases when we don't want it, for
        # example during restore
        if api:
            self.api.network.put(
                iface_id=iface.dev_name,
                host_dev_name=iface.tap_name,
                guest_mac=iface.guest_mac,
                **kwargs,
            )

        return iface

    def add_passthrough_device(self, dev_id, sbdf):
        """Pass the host PCI device `sbdf`, bound to vfio-pci, through to the guest"""
        self.jailer.add_vfio_device(sbdf)
        self.api.device_passthrough.put(id=dev_id, sbdf=sbdf)

    def add_pmem(
        self,
        pmem_id,
        path_on_host,
        root_device=False,
        read_only=False,
    ):
        """Add a pmem device."""

        path_on_jail = self.create_jailed_resource(path_on_host)
        self.api.pmem.put(
            id=pmem_id,
            path_on_host=path_on_jail,
            root_device=root_device,
            read_only=read_only,
        )
        self.disks[pmem_id] = path_on_host

    def start(self, *args, **kwargs):
        """Prepare and start the microVM."""
        assert self.state == "Not started"

        self.backend.prepare_start(self, *args, **kwargs)
        started_at = time.perf_counter()
        self.api.actions.put(action_type="InstanceStart")

        # Check that the VM has started
        assert self.state == "Running"

        if self.iface:
            self.wait_for_ssh_up()
            # Covers guest boot plus sshd coming up, so it is only comparable
            # against itself - but it is the only boot signal enclaves have.
            self.time_to_ssh_up_us = int((time.perf_counter() - started_at) * 1_000_000)

    def spawn_mem_backend(self, handler_name: str = "on_demand") -> dict:
        """Start an example UFFD handler as a memory backend for a boot.

        Returns the `mem_backend` object to pass to `PUT /machine-config`. The
        handler receives only the guest memory memfd during boot (there are no
        page faults to serve) and holds on to it.
        """
        assert self.uffd_handler is None
        self.uffd_handler = spawn_pf_handler(
            self,
            uffd_handler(handler_name, binary_dir=self.fc_binary_path.parent),
            None,
        )
        return {
            "backend_type": "SharedMemfd",
            "backend_path": str(self.uffd_handler.socket_path),
        }

    def pause(self):
        """Pauses the microVM"""
        self.api.vm.patch(state="Paused")

    def resume(self):
        """Resume the microVM"""
        self.api.vm.patch(state="Resumed")

    def make_snapshot(
        self,
        snapshot_type: SnapshotType,
        *,
        mem_path: str = "mem",
        vmstate_path="vmstate",
        sync_snapshot_files: Optional[bool] = None,
    ):
        """Create a Snapshot object from a microvm.

        The snapshot's memory and vstate files will be saved at the specified paths
        relative to the Microvm's chroot.

        It pauses the microvm before taking the snapshot.

        If ``sync_snapshot_files`` is left as ``None`` the field is omitted from the
        request, exercising the API default. Otherwise it is sent explicitly.
        """
        self.pause()
        # Notify monitor that snapshot is being created
        if self.memory_monitor:
            self.memory_monitor.set_threshold_for_snapshot()
        self.api.snapshot_create.put(
            mem_file_path=str(mem_path),
            snapshot_path=str(vmstate_path),
            snapshot_type=snapshot_type.api_type,
            sync_snapshot_files=sync_snapshot_files,
        )
        root = Path(self.chroot())
        return Snapshot(
            vmstate=root / vmstate_path,
            mem=root / mem_path,
            disks=self.disks,
            net_ifaces=[x["iface"] for ifname, x in self.iface.items()],
            ssh_key=self.ssh_key,
            snapshot_type=snapshot_type,
            meta={
                # Restore needs kernel identity, not the image used for boot.
                "kernel_file": str(self.guest_kernel.vmlinux),
                "rootfs_file": str(self.rootfs_file) if self.rootfs_file else None,
                "vcpus_count": self.vcpus_count,
                "pci_enabled": self.pci_enabled,
            },
        )

    def snapshot_diff(self, *, mem_path: str = "mem", vmstate_path="vmstate"):
        """Make a Diff snapshot"""
        return self.make_snapshot(
            SnapshotType.DIFF, mem_path=mem_path, vmstate_path=vmstate_path
        )

    def snapshot_full(self, *, mem_path: str = "mem", vmstate_path="vmstate"):
        """Make a Full snapshot"""
        return self.make_snapshot(
            SnapshotType.FULL, mem_path=mem_path, vmstate_path=vmstate_path
        )

    def restore_from_snapshot(
        self,
        snapshot: Snapshot,
        resume: bool = False,
        rename_interfaces: dict = None,
        vsock_override: str = None,
        clock_realtime: bool = False,
        *,
        drive_overrides: Optional[dict] = None,
        pmem_overrides: Optional[dict] = None,
        huge_pages: Optional[HugePagesConfig] = None,
        uffd_handler_name: str = None,
        mem_backend: bool = False,
    ):
        """Restore a snapshot

        `drive_overrides` and `pmem_overrides` map drive and pmem device IDs to
        the host paths of the files that back them instead of the files recorded
        in the snapshot.

        With `uffd_handler_name`, guest memory is populated by that example
        handler through UFFD. With `mem_backend` as well, the restore uses
        `backend_type: SharedMemfd`: the handler additionally receives the
        guest memory memfd.
        """
        self.backend.require_restore_support()

        jailed_snapshot = snapshot.copy_to_chroot(Path(self.chroot()))

        backend_type = "SharedMemfd" if mem_backend else "Uffd"
        if mem_backend:
            assert uffd_handler_name, "a memory backend needs a handler"
        if uffd_handler_name:
            self.uffd_handler = spawn_pf_handler(
                self,
                uffd_handler(uffd_handler_name, binary_dir=self.fc_binary_path.parent),
                jailed_snapshot,
            )

        jailed_mem = Path("/") / jailed_snapshot.mem.name
        jailed_vmstate = Path("/") / jailed_snapshot.vmstate.name

        # Jail overridden disks only from their new paths, so that the restored
        # microVM cannot fall back on the paths recorded in the snapshot.
        drive_overrides = drive_overrides or {}
        pmem_overrides = pmem_overrides or {}
        self.disks = jailed_snapshot.disks | drive_overrides | pmem_overrides
        assert len(self.disks) > 0, "Snapshot requires at least one disk."
        jailed_disks = {
            disk_id: self.create_jailed_resource(path)
            for disk_id, path in self.disks.items()
        }
        self.ssh_key = jailed_snapshot.ssh_key

        # Create network interfaces.
        for iface in jailed_snapshot.net_ifaces:
            self.add_net_iface(iface, api=False)

        mem_backend_config = {"backend_type": "File", "backend_path": str(jailed_mem)}
        if self.uffd_handler is not None:
            mem_backend_config = {
                "backend_type": backend_type,
                "backend_path": str(self.uffd_handler.socket_path),
            }

        for key, value in jailed_snapshot.meta.items():
            if key == "kernel_file":
                # Recover the logical kernel identity saved in snapshot metadata.
                try:
                    self.guest_kernel = GuestKernel.from_vmlinux(Path(value))
                except ValueError as exc:
                    raise ValueError(
                        f"snapshot {snapshot.vmstate.parent} records guest kernel "
                        f"{value!r}, which is not a recognised artifact"
                    ) from exc
                continue
            setattr(self, key, value)
        if self.rootfs_file:
            self.rootfs_file = Path(self.rootfs_file)
            self.distro = GuestDistro.from_rootfs(self.rootfs_file)

        iface_overrides = []
        if rename_interfaces is not None:
            iface_overrides = [
                {"iface_id": k, "host_dev_name": v}
                for k, v in rename_interfaces.items()
            ]

        optional_kwargs = {}
        if iface_overrides:
            # For backwards compatibility ab testing we want to avoid adding
            # new parameters until we have a release baseline with the new
            # parameter. Once the release baseline has moved, this assignment
            # can be inline in the snapshot_load command below
            optional_kwargs["network_overrides"] = iface_overrides

        if vsock_override is not None:
            optional_kwargs["vsock_override"] = {"uds_path": vsock_override}

        if drive_overrides:
            optional_kwargs["drive_overrides"] = [
                {"drive_id": drive_id, "path_on_host": jailed_disks[drive_id]}
                for drive_id in drive_overrides
            ]

        if pmem_overrides:
            optional_kwargs["pmem_overrides"] = [
                {"id": pmem_id, "path_on_host": jailed_disks[pmem_id]}
                for pmem_id in pmem_overrides
            ]

        if clock_realtime:
            optional_kwargs["clock_realtime"] = clock_realtime

        if huge_pages is not None:
            optional_kwargs["huge_pages"] = huge_pages

        self.api.snapshot_load.put(
            mem_backend=mem_backend_config,
            snapshot_path=str(jailed_vmstate),
            enable_diff_snapshots=jailed_snapshot.snapshot_type.needs_dirty_page_tracking,
            resume_vm=resume,
            **optional_kwargs,
        )

        if huge_pages is not None:
            self.huge_pages = huge_pages

        response = self.api.machine_config.get()
        self.mem_size_bytes = int(response.json()["mem_size_mib"]) * 2**20
        self.vcpus_count = response.json()["vcpu_count"]

        if self.memory_monitor:
            # Notify monitor that this is a restored VM
            self.memory_monitor.set_threshold_for_restored_vm()
            self.memory_monitor.start()

        # This is not a "wait for boot", but rather a "VM still works after restoration"
        if jailed_snapshot.net_ifaces and resume:
            self.wait_for_ssh_up()
        return jailed_snapshot

    def enable_entropy_device(self):
        """Enable entropy device for microVM"""
        self.api.entropy.put()

    def restore_from_path(self, snap_dir: Path, **kwargs):
        """Restore snapshot from a path"""
        return self.restore_from_snapshot(Snapshot.load_from(snap_dir), **kwargs)

    @lru_cache
    def ssh_iface(self, iface_idx=0):
        """Return a cached SSH connection on a given interface id."""
        guest_ip = list(self.iface.values())[iface_idx]["iface"].guest_ip
        self.ssh_key = Path(self.ssh_key)
        connection = net_tools.SSHConnection(
            netns=self.netns.id,
            ssh_key=self.ssh_key,
            user="root",
            host=guest_ip,
            control_path=Path(self.chroot()) / f"ssh-{iface_idx}.sock",
            on_error=lambda exc: self._dump_debug_information(
                f"Failure executing command via SSH in microVM: {exc}"
            ),
        )
        self._connections.append(connection)
        return connection

    @property
    def ssh(self):
        """Return a cached SSH connection on the 1st interface"""
        return self.ssh_iface(0)

    @property
    def thread_backtraces(self):
        """Return backtraces of all threads"""
        return utils.thread_backtraces(self.firecracker_pid)

    def _dump_debug_information(self, what: str):
        """
        Dumps debug information about this microvm

        Used for example when running a command inside the guest via `SSHConnection.check_output` fails.
        """
        # This runs from the SSH error hook, and it issues SSH commands of its
        # own, which reach the same hook when they fail.
        if self._dumping_debug_information:
            return
        self._dumping_debug_information = True
        try:
            self._dump_debug_information_inner(what)
        finally:
            self._dumping_debug_information = False

    def _dump_debug_information_inner(self, what: str):
        LOG.error(what)
        LOG.error("Firecracker logs:\n%s", self.log_data)
        if self.uffd_handler:
            LOG.error("Uffd logs:\n%s", self.uffd_handler.log_data)
        if not self._killed:
            LOG.error("Thread backtraces:\n%s", self.thread_backtraces)
        # A vhost-user drive serves its queues from a separate process, so a
        # request the guest is still waiting for is only visible there.
        for drive_id, backend in self.disks_vhost_user.items():
            LOG.error("vhost-user backend %s logs:\n%s", drive_id, backend.log_data)
            LOG.error(
                "vhost-user backend %s thread backtraces:\n%s",
                drive_id,
                backend.thread_backtraces,
            )
        LOG.error("Guest blocked tasks:\n%s", self._guest_blocked_tasks())

    def _guest_blocked_tasks(self):
        """Only for `_dump_debug_information`, whose guard stops the SSH error
        hook that a failed query triggers."""
        # A new connection would sit through SSHConnection's retry loop, ~60s
        # against a guest that does not answer.
        if not self._connections:
            return "no SSH connection was ever established"
        # A guest that cannot run would only make the query wait out its
        # timeout.
        try:
            state = self.state
        except Exception as exc:  # pylint: disable=broad-except
            return f"Firecracker did not answer: {exc}"
        if state == "Paused":
            return "microVM is paused"
        # A guest waiting on a request that never completed is in
        # uninterruptible sleep, and sysrq-w prints the stack of every task in
        # that state. The guest's log keeps every earlier report, and only the
        # newest belongs to this failure.
        cmd = "echo w > /proc/sysrq-trigger && dmesg | tac | sed '/sysrq: Show Blocked State/q' | tac"
        try:
            return self._connections[0].check_output(cmd, timeout=5).stdout
        except Exception as exc:  # pylint: disable=broad-except
            # A guest that cannot answer is worth recording too, and raising
            # here would replace the original failure.
            return f"unavailable: {exc}"

    def wait_for_ssh_up(self):
        """Wait for guest running inside the microVM to come up and respond."""
        # Ensure that we have an initialized SSH connection to the guest that can
        # run commands. The actual connection retry loop happens in SSHConnection._init_connection
        _ = self.ssh_iface(0)

    def enable_gdb(self):
        """Enables GDB debugging"""
        self.gdb_socket = "gdb.socket"
        self.api.machine_config.patch(gdb_socket_path=self.gdb_socket)

    def hotplug_memory(
        self, requested_size_mib: int, timeout: int = 60, poll: float = 0.1
    ):
        """Send a hot(un)plug request and wait up to timeout seconds for completion polling every poll seconds

        Returns: api latency (secs), total latency (secs)
        """
        api_start = time.time()
        self.api.memory_hotplug.patch(requested_size_mib=requested_size_mib)
        api_end = time.time()
        # Wait for the hotplug to complete
        deadline = time.time() + timeout
        while time.time() < deadline:
            if (
                self.api.memory_hotplug.get().json()["plugged_size_mib"]
                == requested_size_mib
            ):
                plug_end = time.time()
                return api_end - api_start, plug_end - api_start
            time.sleep(poll)
        raise TimeoutError(f"Hotplug did not complete within {timeout} seconds")


class MicroVMFactory:
    """MicroVM factory"""

    def __init__(self, binary_path: Path, backend: VmBackend, **kwargs):
        assert backend is not None
        self.vms = []
        self.binary_path = binary_path
        self.backend = backend
        self.netns_factory = kwargs.pop("netns_factory", net_tools.NetNs)
        self.kwargs = kwargs

        assert self.fc_binary_path.exists(), "missing firecracker binary"
        assert self.jailer_binary_path.exists(), "missing jailer binary"

    @property
    def fc_binary_path(self):
        """The path to the firecracker binary from which this factory will build VMs"""
        return self.binary_path / "firecracker"

    @property
    def jailer_binary_path(self):
        """The path to the jailer binary using which this factory will build VMs"""
        return self.binary_path / "jailer"

    def build(self, kernel: GuestKernel = None, rootfs=None, **kwargs):
        """Build a microvm"""
        kwargs = self.kwargs | kwargs
        microvm_id = kwargs.pop("microvm_id", str(uuid.uuid4()))
        backend = kwargs.pop("backend", self.backend)
        vm = Microvm(
            microvm_id=microvm_id,
            fc_binary_path=kwargs.pop("fc_binary_path", self.fc_binary_path),
            jailer_binary_path=kwargs.pop(
                "jailer_binary_path", self.jailer_binary_path
            ),
            netns=kwargs.pop("netns", self.netns_factory(microvm_id)),
            backend=backend,
            **kwargs,
        )
        vm.netns.setup()
        self.vms.append(vm)
        if kernel is not None:
            vm.guest_kernel = kernel
            # Resolve eagerly so an impossible kernel/backend combination
            # surfaces at build time (normally deselected at collection).
            backend.kernel_image_for(kernel)
        if rootfs is not None:
            ssh_key = rootfs.with_suffix(".id_rsa")
            # copy only iff not a read-only rootfs
            rootfs_path = rootfs
            if rootfs_path.suffix != ".squashfs":
                rootfs_path = Path(vm.path) / rootfs.name
                shutil.copyfile(rootfs, rootfs_path)
            vm.rootfs_file = rootfs_path
            vm.distro = GuestDistro.from_rootfs(rootfs_path)
            vm.ssh_key = ssh_key
        return vm

    def build_from_snapshot(
        self,
        snapshot: Snapshot,
        uffd_handler_name=None,
        clock_realtime=False,
        mem_backend=False,
    ):
        """Build a microvm from a snapshot

        Backends that cannot restore raise here before anything is spawned.
        """
        self.backend.require_restore_support()
        vm = self.build()
        vm.spawn()
        vm.restore_from_snapshot(
            snapshot,
            resume=True,
            uffd_handler_name=uffd_handler_name,
            clock_realtime=clock_realtime,
            mem_backend=mem_backend,
        )
        return vm

    def build_booted(
        self, kernel, rootfs, *, pci=False, backend=None, **basic_config_kwargs
    ):
        """Build, spawn, basic_config, add a default net iface, start.

        `backend` defaults to the factory backend.
        Extra keyword arguments are forwarded to `Microvm.basic_config`.
        """
        build_kwargs = {"backend": backend} if backend is not None else {}
        vm = self.build(kernel, rootfs, pci=pci, **build_kwargs)
        vm.spawn()
        vm.basic_config(**basic_config_kwargs)
        vm.add_net_iface()
        vm.start()
        return vm

    def build_restored(self, kernel, rootfs, *, pci=False, **basic_config_kwargs):
        """build_booted, then snapshot + kill + restore.

        Raises before booting on backends that cannot restore.
        Extra keyword arguments are forwarded to `Microvm.basic_config`.
        """
        self.backend.require_restore_support()
        booted = self.build_booted(kernel, rootfs, pci=pci, **basic_config_kwargs)
        snapshot = booted.snapshot_full()
        booted.kill()
        restored = self.build_from_snapshot(snapshot)
        restored.cpu_template_name = booted.cpu_template_name
        return restored

    def build_n_from_snapshot(
        self,
        current_snapshot,
        nr_vms,
        *,
        uffd_handler_name=None,
        incremental=False,
        use_snapshot_editor=True,
        no_netns_reuse=False,
    ):
        """A generator of `n` microvms restored, either all restored from the same given snapshot
        (incremental=False), or created by taking successive snapshots of restored VMs
        """
        self.backend.require_restore_support()

        last_snapshot = None
        for _ in range(nr_vms):
            microvm = self.build(
                **(
                    {"netns": net_tools.NetNs(str(uuid.uuid4()))}
                    if no_netns_reuse
                    else {}
                )
            )
            microvm.spawn()

            snapshot_copy = microvm.restore_from_snapshot(
                current_snapshot, resume=True, uffd_handler_name=uffd_handler_name
            )

            yield microvm

            if incremental:
                # When doing diff snapshots, we continuously overwrite the same base snapshot file from the first
                # iteration in-place with successive snapshots, so don't delete it!
                if (
                    last_snapshot is not None
                    and not last_snapshot.snapshot_type.needs_rebase
                ):
                    last_snapshot.delete()

                next_snapshot = microvm.make_snapshot(current_snapshot.snapshot_type)

                if current_snapshot.snapshot_type.needs_rebase:
                    next_snapshot = next_snapshot.rebase_snapshot(
                        current_snapshot,
                        use_snapshot_editor,
                        binary_dir=microvm.fc_binary_path.parent,
                    )

                last_snapshot = current_snapshot
                current_snapshot = next_snapshot

            microvm.kill()
            snapshot_copy.delete()

        if last_snapshot is not None and not last_snapshot.snapshot_type.needs_rebase:
            last_snapshot.delete()
        current_snapshot.delete()

    def kill(self):
        """Clean up all built VMs.

        Every VM is cleaned up even if a step fails for one of them, and the
        first failure is raised at the end. A Firecracker process or a chroot
        that is left behind keeps using /srv, the tmpfs that all workers
        share, for the rest of the session.
        """
        errors = []

        def attempt(step):
            try:
                step()
            except Exception as exc:  # pylint: disable=broad-except
                errors.append(exc)

        def kill_processes(vm):
            try:
                vm.kill()
            except Exception:  # pylint: disable=broad-except
                # kill() can fail one of its checks before it has killed the
                # processes. They keep the files of the chroot allocated even
                # after it is removed, so kill them without the checks.
                attempt(lambda: vm.kill(might_be_dead=True))
                raise

        def remove_chroot(vm):
            chroot_base_with_id = vm.jailer.chroot_base_with_id()
            if len(vm.jailer.jailer_id) > 0 and chroot_base_with_id.exists():
                shutil.rmtree(chroot_base_with_id)

        for vm in self.vms:
            attempt(lambda vm=vm: kill_processes(vm))
            attempt(vm.jailer.cleanup)
            attempt(lambda vm=vm: remove_chroot(vm))
            attempt(vm.netns.cleanup)

        self.vms.clear()

        if errors:
            raise errors[0]


class Serial:
    """Class for serial console communication with a Microvm."""

    RX_TIMEOUT_S = 60

    def __init__(self, vm):
        """Initialize a new Serial object."""
        self._poller = None
        self._vm = vm

    def open(self):
        """Open a serial connection."""
        # Open the screen log file.
        if self._poller is not None:
            # serial already opened
            return

        for attempt in Retrying(
            wait=wait_fixed(0.1), stop=stop_after_delay(5.0), reraise=True
        ):
            with attempt:
                assert Path(self._vm.screen_log).exists(), "screen log not created"
        serial_log_fd = os.open(self._vm.screen_log, os.O_RDONLY)
        self._poller = select.poll()
        self._poller.register(serial_log_fd, select.POLLIN | select.POLLHUP)

    def tx(self, input_string, end="\n"):
        # pylint: disable=invalid-name
        # No need to have a snake_case naming style for a single word.
        r"""Send a string terminated by an end token (defaulting to "\n")."""
        self._vm.serial_input(input_string + end)

    def rx_char(self):
        """Read a single character."""
        result = self._poller.poll(0.1)

        for fd, flag in result:
            if flag & select.POLLHUP:
                assert False, "Oh! The console vanished before test completed."

            if flag & select.POLLIN:
                output_char = str(os.read(fd, 1), encoding="utf-8", errors="ignore")
                return output_char

        return ""

    def rx(self, token="\n"):
        # pylint: disable=invalid-name
        # No need to have a snake_case naming style for a single word.
        r"""Read a string delimited by an end token (defaults to "\n")."""
        rx_str = ""
        start = time.time()
        while True:
            rx_str += self.rx_char()
            if rx_str.endswith(token):
                break
            if (time.time() - start) >= self.RX_TIMEOUT_S:
                self._vm.kill()
                assert False

        return rx_str

    def drain_until_idle(self, idle_seconds=1):
        """Read and discard serial output until the console is idle.

        Returns once no new output has arrived for idle_seconds.
        Used after snapshot restore to let kernel messages (e.g. crng reseeded)
        finish before sending input, avoiding the input being swallowed while
        the kernel holds the console lock.
        """
        last_activity = time.time()
        start = time.time()
        while True:
            now = time.time()
            if (now - start) >= self.RX_TIMEOUT_S:
                break
            ch = self.rx_char()
            if ch:
                last_activity = now
            elif now - last_activity >= idle_seconds:
                break
