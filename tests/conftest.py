# Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Imported by pytest at the start of every test session.

# Fixture Goals

Fixtures herein are made available to every test collected by pytest. They are
designed with the following goals in mind:

- Running a test on a microvm is as easy as importing a microvm fixture.

- Adding a new microvm image (kernel, rootfs) for tests to run on is as easy as
  creating a fixture that references some local paths

# Notes

- Reading up on pytest fixtures is probably needed when editing this file.
  https://docs.pytest.org/en/7.2.x/explanation/fixtures.html
"""

import ctypes
import inspect
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

import host_tools.cargo_build as build_tools
from framework import defs, utils, utils_block_device
from framework.artifacts import ALL_GUEST_KERNELS, disks
from framework.defs import ARTIFACT_DIR, DEFAULT_BINARY_DIR
from framework.microvm import MicroVMFactory, SnapshotType
from framework.properties import global_props
from framework.utils_cpu_templates import get_cpu_template_name
from framework.utils_hugepages import HugePagesConfig
from framework.utils_vfio import (
    NVME_PCI_CLASS,
    vfio_nvme_check_unused,
    vfio_nvme_driver_name,
    vfio_nvme_find_pci_device,
    vfio_nvme_has_iommu_group,
    vfio_nvme_pci_class,
    vfio_nvme_rebind,
    vfio_nvme_unbind,
)
from framework.vm_backend import (
    available_vm_backend_params,
    available_vm_backends,
    get_vm_backend,
    vm_backend_probe_report,
)
from framework.vm_lifecycle import VmLifecycle
from host_tools.metrics import get_metrics_logger
from host_tools.network import NetNs

# This codebase uses Python features available in Python 3.10 or above
if sys.version_info < (3, 10):
    raise SystemError("This codebase requires Python 3.10 or above.")


# Some tests create system-level resources; ensure we run as root.
if os.geteuid() != 0:
    raise PermissionError("Test session needs to be run as root.")


# Become a child subreaper so that orphaned descendants (Firecracker, after
# its jailer parent exits) reparent to us instead of init. This lets us
# waitpid() on the firecracker PID directly, avoiding the pidfd notification
# race for multi-threaded processes on kernels older than 6.15.
_PR_SET_CHILD_SUBREAPER = 36
_libc = ctypes.CDLL("libc.so.6", use_errno=True)
if _libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), "prctl(PR_SET_CHILD_SUBREAPER) failed")


def reap_orphaned_children():
    """Reap descendants that have reparented to this subreaper session.

    Non-blocking; safe to call repeatedly. Returns the number reaped.
    """
    reaped = 0
    while True:
        try:
            pid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid == 0:
            break
        reaped += 1
    return reaped


METRICS = get_metrics_logger()
PHASE_REPORT_KEY = pytest.StashKey[dict[str, pytest.CollectReport]]()


def pytest_addoption(parser):
    """Pytest hook. Add command line options."""
    parser.addoption(
        "--binary-dir",
        action="store",
        help="use firecracker/jailer binaries from this directory instead of compiling from source",
    )

    parser.addoption(
        "--custom-cpu-template",
        action="store",
        help="Path to custom CPU template to be applied unless overwritten by a test",
        default=None,
        type=Path,
    )

    parser.addoption(
        "--vfio-nvme",
        action="store",
        help="NVMe block device (e.g. /dev/sdf) or PCI SBDF (e.g. 0003:13:00.0) to bind to "
        "vfio-pci for VFIO passthrough tests",
        default=None,
    )

    parser.addoption(
        "--all-snapshot-artifacts",
        action="store_true",
        help="Restore every snapshot from a same-instance tarball without filtering CPU templates",
    )


def pytest_report_header():
    """Pytest hook to print relevant metadata in the logs"""
    return "\n".join(
        [
            f"EC2 AMI: {global_props.ami}",
            f"EC2 Instance ID: {global_props.instance_id}",
            *vm_backend_probe_report(),
        ]
    )


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config, items):
    """Remove unsupported VM parameterisations from collection.

    Fail cleanly when selected tests require a VM backend but this host has
    none. Otherwise deselect what cannot run here: availability is a host
    fact decided below, and each backend answers for the parametrisations it
    cannot express.
    """
    available_backends = set(available_vm_backends())
    if not available_backends and any(
        "vm_backend" in getattr(item, "fixturenames", ()) for item in items
    ):
        pytest.exit(
            "No VM backends are available on this host\n"
            + "\n".join(vm_backend_probe_report()),
            returncode=5,
        )

    selected = []
    deselected = []

    for item in items:
        callspec = getattr(item, "callspec", None)
        params = callspec.params if callspec is not None else {}
        backend = params.get("vm_backend")

        # Tests that don't require a VM to run (e.g. style tests) should always be collected.
        if backend is None:
            selected.append(item)
            continue

        backend = get_vm_backend(backend)
        if backend not in available_backends:
            deselected.append(item)
        elif backend.deselect_reason(
            kernel=params.get("guest_kernel"),
            pci_enabled=params.get("pci_enabled"),
            huge_pages=params.get("huge_pages"),
            lifecycle=params.get("uvm_lifecycle"),
            cpu_template=params.get("cpu_template"),
        ):
            deselected.append(item)
        else:
            selected.append(item)

    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = selected


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(item, call):  # pylint:disable=unused-argument
    """Plugin to get test results in fixtures

    https://docs.pytest.org/en/latest/example/simple.html#making-test-result-information-available-in-fixtures
    """
    # execute all other hooks to obtain the report object
    rep = yield

    # store test results for each phase of a call, which can
    # be "setup", "call", "teardown"
    item.stash.setdefault(PHASE_REPORT_KEY, {})[rep.when] = rep

    return rep


@pytest.fixture(scope="function", autouse=True)
def record_props(request, record_property):
    """Decorate test results with additional properties.

    Note: there is no need to call this fixture explicitly
    """
    # Augment test result with global properties
    for prop_name, prop_val in global_props.__dict__.items():
        # if record_testsuite_property worked with xdist we could use that
        # https://docs.pytest.org/en/7.1.x/reference/reference.html#record-testsuite-property
        # to record the properties once per report. But here we record each
        # prop per test. It just results in larger report files.
        record_property(prop_name, prop_val)

    # Extract attributes from the docstrings
    function_docstring = inspect.getdoc(request.function)
    record_property("description", function_docstring)


@pytest.fixture(scope="function")
def reap_orphans():
    """Reap orphaned descendants after each test.

    Teardown runs after the microVM is killed because `microvm_factory`
    depends on this fixture (fixtures finalize in reverse setup order).
    """
    yield
    reap_orphaned_children()


def pytest_runtest_logreport(report):
    """Send general test metrics to CloudWatch"""

    # only publish metrics from the main process
    worker_id = os.environ.get("PYTEST_XDIST_WORKER")
    if worker_id is not None:
        return

    # The pytest's test protocol has three phases for each test item: setup,
    # call and teardown. At the end of each phase, pytest_runtest_logreport()
    # is called.
    # https://github.com/pytest-dev/pytest/blob/d489247505a953885a156e61d4473497cbc167ea/src/_pytest/hookspec.py#L643
    # https://github.com/pytest-dev/pytest/blob/d489247505a953885a156e61d4473497cbc167ea/src/_pytest/hookspec.py#L800
    METRICS.set_dimensions(
        # fine-grained
        {
            "test": report.nodeid,
            "instance": global_props.instance,
            "cpu_model": global_props.cpu_model,
            "host_kernel": "linux-" + global_props.host_linux_version,
            "phase": report.when,
        },
        # per test
        {
            "test": report.nodeid,
            "instance": global_props.instance,
            "cpu_model": global_props.cpu_model,
            "host_kernel": "linux-" + global_props.host_linux_version,
        },
        # per coarse-grained test name, dropping parameters and other dimensions to reduce metric count for dashboard
        # Note: noideid is formatted as below
        # - with parameters: "path/to/test.py::test_name[parameter0,parameter1]"
        # - without parameters: "path/to/test.py::test_name"
        {
            "test_name": report.nodeid.split("[")[0],
        },
        # per phase
        {"phase": report.when},
        # per host kernel
        {"host_kernel": "linux-" + global_props.host_linux_version},
        # per CPU
        {"cpu_model": global_props.cpu_model},
        # and global
        {},
    )
    METRICS.set_property("pytest_xdist_worker", worker_id)
    METRICS.set_property("result", report.outcome)
    METRICS.set_property("location", report.location)
    for prop_name, prop_val in report.user_properties:
        METRICS.set_property(prop_name, prop_val)
    METRICS.put_metric(
        "duration",
        report.duration,
        unit="Seconds",
    )
    METRICS.put_metric(
        "failed",
        1 if report.outcome == "failed" else 0,
        unit="Count",
    )
    METRICS.flush()


@pytest.fixture()
def metrics(results_dir, request):
    """Fixture to pass the metrics scope

    We use a fixture instead of the @metrics_scope decorator as that conflicts
    with tests.

    Due to how aws-embedded-metrics works, this fixture is per-test rather
    than per-session, and we flush the metrics after each test.

    Ref: https://github.com/awslabs/aws-embedded-metrics-python
    """
    metrics_logger = get_metrics_logger()
    for prop_name, prop_val in request.node.user_properties:
        metrics_logger.set_property(prop_name, prop_val)
    yield metrics_logger
    metrics_logger.flush()
    if results_dir:
        metrics_logger.store_data(results_dir, nodeid=request.node.nodeid)


@pytest.fixture
def record_property(record_property, metrics):
    """Override pytest's record_property to also set a property in our metrics context."""

    def sub(key, value):
        record_property(key, value)
        metrics.set_property(key, value)

    return sub


@pytest.fixture(autouse=True, scope="session")
def test_fc_session_root_path():
    """Ensure and yield the fc session root directory.

    Create a unique temporary session directory. This is important, since the
    scheduler will run multiple pytest sessions concurrently.
    """
    os.makedirs(defs.DEFAULT_TEST_SESSION_ROOT_PATH, exist_ok=True)
    fc_session_root_path = tempfile.mkdtemp(
        prefix="fctest-", dir=defs.DEFAULT_TEST_SESSION_ROOT_PATH
    )
    yield fc_session_root_path


@pytest.fixture(scope="session")
def bin_vsock_path(test_fc_session_root_path):
    """Build a simple vsock client/server application."""
    vsock_helper_bin_path = os.path.join(test_fc_session_root_path, "vsock_helper")
    build_tools.gcc_compile("host_tools/vsock_helper.c", vsock_helper_bin_path)
    yield vsock_helper_bin_path


@pytest.fixture(scope="session")
def bin_sysgenid_path(test_fc_session_root_path):
    """Build a simple util for test SysGenID device"""
    sysgenid_helper_bin_path = os.path.join(test_fc_session_root_path, "sysgenid")
    build_tools.gcc_compile("host_tools/sysgenid.c", sysgenid_helper_bin_path)
    yield sysgenid_helper_bin_path


@pytest.fixture(scope="session")
def bin_vmclock_path(test_fc_session_root_path):
    """Build a simple util for test VMclock device"""
    vmclock_helper_bin_path = os.path.join(test_fc_session_root_path, "vmclock")
    build_tools.gcc_compile("host_tools/vmclock.c", vmclock_helper_bin_path)
    yield vmclock_helper_bin_path


@pytest.fixture(scope="session")
def devmem_bin(test_fc_session_root_path):
    """Build a minimal /dev/mem read/write tool."""
    bin_path = os.path.join(test_fc_session_root_path, "devmem")
    build_tools.gcc_compile(
        "host_tools/devmem.c",
        bin_path,
        extra_flags="-static",
    )
    yield bin_path


@pytest.fixture(scope="session")
def waitpkg_bin(test_fc_session_root_path):
    """Build a binary that attempts to use WAITPKG (UMONITOR / UMWAIT)"""
    waitpkg_bin_path = os.path.join(test_fc_session_root_path, "waitpkg")
    build_tools.gcc_compile(
        "host_tools/waitpkg.c",
        waitpkg_bin_path,
        extra_flags="-mwaitpkg",
    )
    yield waitpkg_bin_path


@pytest.fixture(scope="session")
def msr_reader_bin(test_fc_session_root_path):
    """Build a binary that reads msrs"""
    msr_reader_bin_path = os.path.join(test_fc_session_root_path, "msr_reader")
    build_tools.gcc_compile(
        "data/msr/msr_reader.c",
        msr_reader_bin_path,
    )
    yield msr_reader_bin_path


@pytest.fixture(scope="session")
def jailer_time_bin(test_fc_session_root_path):
    """Build a binary that fakes fc"""
    jailer_time_bin_path = os.path.join(test_fc_session_root_path, "jailer_time")
    build_tools.gcc_compile(
        "host_tools/jailer_time.c",
        jailer_time_bin_path,
    )
    yield jailer_time_bin_path


@pytest.fixture
def bin_seccomp_paths():
    """Build jailers and jailed binaries to test seccomp.

    They currently consist of:

    * a jailer that receives filter generated using seccompiler-bin;
    * a jailed binary that follows the seccomp rules;
    * a jailed binary that breaks the seccomp rules.
    """
    demos = {
        f"demo_{example}": build_tools.get_example(f"seccomp_{example}")
        for example in ["jailer", "harmless", "malicious", "panic"]
    }
    yield demos


@pytest.fixture(scope="session")
def netns_factory(worker_id):
    """A network namespace factory

    Network namespaces are created once per test session and re-used in subsequent tests.
    """
    # pylint:disable=protected-access

    class NetNsFactory:
        """A Network namespace factory that reuses namespaces."""

        def __init__(self, prefix: str):
            self._all = []
            self._returned = []
            self.prefix = prefix

        def get(self, _netns_id):
            """Get a free network namespace"""
            if len(self._returned) > 0:
                ns = self._returned.pop(0)
                while ns.is_used():
                    pass
                return ns
            ns = NetNs(self.prefix + str(len(self._all)))
            # change the cleanup function so it is returned to the pool
            ns._cleanup_orig = ns.cleanup
            ns.cleanup = lambda: self._returned.append(ns)
            self._all.append(ns)
            return ns

    netns_fcty = NetNsFactory(f"netns-{worker_id}-")
    yield netns_fcty.get

    for netns in netns_fcty._all:
        netns._cleanup_orig()


@pytest.fixture()
# pylint: disable=unused-argument
def microvm_factory(
    request, record_property, results_dir, netns_factory, reap_orphans, vm_backend
):
    """Fixture to create microvms simply.

    `reap_orphans` is requested only for teardown ordering (reaping runs
    after the VMs are killed), so it is intentionally not referenced in
    the body.
    """

    binary_dir = request.config.getoption("--binary-dir") or DEFAULT_BINARY_DIR
    if isinstance(binary_dir, str):
        binary_dir = Path(binary_dir)

    record_property("firecracker_bin", str(binary_dir / "firecracker"))

    # If `--custom-cpu-template` option is provided, the given CPU template will
    # be applied afterwards unless overwritten.
    custom_cpu_template_path = request.config.getoption("--custom-cpu-template")
    custom_cpu_template = (
        {
            "name": custom_cpu_template_path.stem,
            "template": json.loads(custom_cpu_template_path.read_text("utf-8")),
        }
        if custom_cpu_template_path
        else None
    )
    # We could override the chroot base like so
    # jailer_kwargs={"chroot_base": "/srv/jailo"}
    uvm_factory = MicroVMFactory(
        binary_dir,
        netns_factory=netns_factory,
        custom_cpu_template=custom_cpu_template,
        backend=vm_backend,
    )
    yield uvm_factory

    try:
        # if the test failed, save important files from the root of the uVM into `test_results` for troubleshooting
        report = request.node.stash[PHASE_REPORT_KEY]
        if "call" in report and report["call"].failed:
            dump_full = os.environ.get("FC_TEST_DUMP_ON_FAILURE") == "1"
            for uvm in uvm_factory.vms:
                # This is best effort. We want to proceed even if the VM is not responding.
                try:
                    uvm.flush_metrics()
                except:  # pylint: disable=bare-except
                    pass

                uvm_data = results_dir / uvm.id
                uvm_data.mkdir()
                uvm_data.joinpath("host-dmesg.log").write_text(
                    utils.run_cmd(["dmesg", "-dPx"]).stdout
                )
                if Path(uvm.screen_log).exists():
                    shutil.copy(uvm.screen_log, uvm_data)

                if not dump_full:
                    continue

                # A full snapshot writes all of the guest memory into the chroot.
                # Skip it if it does not fit in /srv, so that it does not fill up
                # the tmpfs and fail the tests running in parallel.
                free_bytes = shutil.disk_usage(uvm.chroot()).free
                if (uvm.mem_size_bytes or 0) < free_bytes:
                    try:
                        uvm.snapshot_full(
                            mem_path="post_failure.mem",
                            vmstate_path="post_failure.vmstate",
                        )
                    except:  # pylint: disable=bare-except
                        pass

                shutil.copy(ARTIFACT_DIR / "id_rsa", uvm_data)

                uvm_root = Path(uvm.chroot())
                for item in os.listdir(uvm_root):
                    src = uvm_root / item
                    if not os.path.isfile(src):
                        continue
                    dst = uvm_data / item
                    # Copy with read() and write() instead of shutil.copy(). The
                    # latter uses sendfile(), which on host kernels older than
                    # 5.18 allocates the holes of a sparse file when reading it
                    # from a tmpfs, so copying a diff snapshot out of the chroot
                    # could fill up /srv.
                    with open(src, "rb") as fsrc, open(dst, "wb") as fdst:
                        shutil.copyfileobj(fsrc, fdst)
                    shutil.copymode(src, dst)
    finally:
        # Kill the microVMs and remove their chroots even if saving the files
        # above failed. Otherwise the chroots stay in /srv, the tmpfs all workers
        # share, for the rest of the session.
        uvm_factory.kill()


@pytest.fixture
def cpu_template(request, record_property):
    """CPU template applied to the VM in `uvm_configured`. Default: None.

    Override with parametrize("cpu_template", ALL_CPU_TEMPLATES |
    STATIC_CPU_TEMPLATES | CUSTOM_CPU_TEMPLATES | [<dict>], indirect=True),
    or use `@pin_cpu_template(...)`.
    """
    template = getattr(request, "param", None)
    record_property("cpu_template", get_cpu_template_name(template, with_type=True))
    return template


@pytest.fixture(params=["Sync", "Async"])
def io_engine(request):
    """All supported io_engines"""
    return request.param


@pytest.fixture(params=[None, 1], ids=["inline", "threaded"])
def num_queues(request):
    """Block device queue count. `None` keeps the queue on the VMM thread."""
    return request.param


@pytest.fixture(
    params=[SnapshotType.DIFF, SnapshotType.DIFF_MINCORE, SnapshotType.FULL]
)
def snapshot_type(request):
    """All possible snapshot types"""
    return request.param


@pytest.fixture
def results_dir(request, pytestconfig):
    """
    Fixture yielding the path to a directory into which the test can dump its results

    Directories are unique per test, and their names include test name and test parameters.
    Everything the tests puts into its directory will to be uploaded to S3.
    Directory will be placed inside defs.TEST_RESULTS_DIR.

    For example
    ```py
    @pytest.mark.parametrize("p", ["a", "b"])
    def test_my_file(p, results_dir):
        (results_dir / "output.txt").write_text("Hello World")
    ```
    will result in:
    - `defs.TEST_RESULTS_DIR`/test_my_file/test_my_file[a]/output.txt.
    - `defs.TEST_RESULTS_DIR`/test_my_file/test_my_file[b]/output.txt.

    When this fixture is called with DoctestItem as a request.node
    during doc tests, it will return None.
    """
    try:
        report_file = pytestconfig.getoption("--json-report-file")
        parent = Path(report_file).parent.absolute()
        results_dir = parent / request.node.originalname / request.node.name
    except AttributeError:
        return None
    results_dir.mkdir(parents=True, exist_ok=True)
    return results_dir


@pytest.fixture
def artifact_dir():
    """Return the location of the CI artifacts"""
    return defs.ARTIFACT_DIR


@pytest.fixture
def vcpu_count(request):
    """Return default vcpu_count. Use indirect parametrization to override."""
    return getattr(request, "param", 2)


@pytest.fixture
def mem_size_mib(request):
    """Return memory size. Use indirect parametrization to override."""
    return getattr(request, "param", 256)


@pytest.fixture(params=[True, False], ids=["PCI_ON", "PCI_OFF"])
def pci_enabled(request):
    """Fixture that allows configuring whether a microVM will have PCI enabled or not"""
    yield request.param


@pytest.fixture
def pcie_hotplug_ports(request):
    """Number of PCIe root ports to reserve for hot-plug."""
    return getattr(request, "param", 0)


@pytest.fixture
def huge_pages(request):
    """Fixture that allows configuring whether a microVM will have huge pages enabled or not"""
    return getattr(request, "param", HugePagesConfig.NONE)


@pytest.fixture(scope="session")
def vfio_nvme(request):
    """
    SBDF of the `--vfio-nvme` device, bound to vfio-pci for the session.
    Afterwards the device is handed back to the host driver. In CI it is left
    without a driver instead, since cancelled builds leave it on vfio-pci and
    later runs must still find it.
    """
    device = request.config.getoption("--vfio-nvme")
    if device is None:
        pytest.skip("No VFIO device configured (set --vfio-nvme)")
    # Only 1 VFIO device is available, so tests using it can not run in parallel
    worker_count = os.environ.get("PYTEST_XDIST_WORKER_COUNT", "1")
    assert worker_count == "1", f"VFIO tests can not run on {worker_count} workers"

    is_ci = os.environ.get("BUILDKITE") == "true"
    pci_device_path = vfio_nvme_find_pci_device(device, allow_unclaimed=is_ci)
    pci_class = vfio_nvme_pci_class(pci_device_path)
    assert pci_class == NVME_PCI_CLASS, f"{device} is not an NVMe PCI device"
    if not vfio_nvme_has_iommu_group(pci_device_path):
        # Metal CI hosts boot with the IOMMU enabled, so a missing group is a failure
        if is_ci and not global_props.is_ec2_virt:
            pytest.fail(f"{device} has no IOMMU group")
        pytest.skip(f"{device} has no IOMMU group, so vfio-pci can not claim it")
    vfio_nvme_check_unused(pci_device_path)

    try:
        if vfio_nvme_driver_name(pci_device_path) != "vfio-pci":
            vfio_nvme_rebind(pci_device_path, "vfio-pci")
        driver_name = vfio_nvme_driver_name(pci_device_path)
        assert driver_name == "vfio-pci", f"Can not bind {device} to vfio-pci"
        yield pci_device_path.name
    finally:
        if is_ci:
            # `driver_override` stays set, so the host driver does not claim
            # the device before the next run
            vfio_nvme_unbind(pci_device_path)
        else:
            vfio_nvme_rebind(pci_device_path, "")


@pytest.fixture(scope="session")
def host_block_device():
    """
    Host block device named by `FC_TEST_BLOCK_DEVICE`, for tests that back a
    drive with a real device instead of a file.

    It is an environment variable, since the A/B runner re-runs tests by node
    id without the other pytest options.
    """
    device = os.environ.get("FC_TEST_BLOCK_DEVICE")
    if device is None:
        pytest.skip("No host block device configured (set FC_TEST_BLOCK_DEVICE)")
    # Tests share the device, so they can not run in parallel
    worker_count = os.environ.get("PYTEST_XDIST_WORKER_COUNT", "1")
    assert worker_count == "1", f"{device} can not be used by {worker_count} workers"

    is_ci = os.environ.get("BUILDKITE") == "true"
    with utils_block_device.host_block_device(device, allow_unclaimed=is_ci) as dev:
        yield dev


@pytest.fixture(params=available_vm_backend_params())
def vm_backend(request, record_property):
    """Backend used by the `uvm*` fixtures.

    By default a test is auto-multiplied only over the backends this host can
    actually run (`available_vm_backends`), so e.g. a KVM-only host generates no
    enclave variants. A test pinned with `pin_vm_backend` to a backend the host
    lacks is deselected during collection, so an unavailable backend reaching
    fixture setup means that filtering failed: fail loudly rather than skip.
    """
    if request.param not in available_vm_backends():
        pytest.fail(f"Backend {request.param!r} not available on this host")
    backend = get_vm_backend(request.param)
    record_property("vm_backend", str(backend))
    return backend


# =============================================================================
# Composable uvm fixture system
# =============================================================================
#
# Tests get a microVM by requesting one of:
#
#   uvm             — a built (chroot only) microVM
#   uvm_configured  — spawned + basic_config + cpu_template applied
#   uvm_booted      — uvm_configured + add_net_iface + start (ready to ssh)
#   uvm_restored    — uvm_booted, snapshotted, restored from the snapshot
#   uvm_any         — booted or restored, parametrized via `uvm_lifecycle`
#
# Each consumer fixture is composed from independent dimension fixtures with
# defaults baked into their bodies. Override a dim with
# `@pytest.mark.parametrize(<dim>, [...], indirect=True)` or use the helpers
# from `framework.artifacts` (`pin_guest_kernel`, `pin_rootfs_mode`,
# `pin_pci`), `framework.vm_backend` (`pin_vm_backend`), and
# `framework.utils_cpu_templates` (`pin_cpu_template`).
#
# Module-level `pytestmark` works for tests that don't override that same
# dim per-test — pytest's parametrize markers do NOT merge: a pytestmark +
# per-test parametrize on the same argname raises "duplicate parametrization".
#
# Modules may also customise a lifecycle *stage* by defining a fixture with
# the same name as `uvm_configured` or `uvm_booted` (fixture shadowing).
# Pytest resolves the module-local fixture when the shared later stages
# (`uvm_restored`, `uvm_any`) request that name, so booted and restored
# variants both pick up the customisation. The override may request the
# stage it replaces (same-name chaining) to decorate rather than
# reimplement it, e.g. `def uvm_booted(uvm_booted): ...`.
#
# Shadow a stage only when every lifecycle-aware test in the module wants
# the identical customisation; files with several boot configurations
# should keep explicitly named fixtures. Prefer overriding a dimension
# over shadowing a stage when the customisation is a plain configuration
# value with an existing dimension; knobs too rare to be worth a dimension
# (e.g. `boot_args`) shadow `uvm_configured` instead. See `test_rng.py`
# (stage overrides), `test_sysgenid.py` (stage decoration) and
# `test_fips.py` (custom boot args via a `uvm_configured` override).
#
# Backend ownership is local to the test file or test case: by default tests run
# on every VM backend, and KVM-only coverage should opt out with
# `pin_vm_backend(VM_BACKEND_KVM)`.
#
# Dimensions:
#   guest_kernel  Logical guest kernel variant                 auto-multiplied
#                                                              over ALL_GUEST_KERNELS
#   rootfs_mode   "ro" | "rw"                                  default "ro"
#   rootfs        Path to a rootfs disk, composed from         (composed)
#                 guest_kernel + rootfs_mode (Ubuntu for 5.10, AL2023 otherwise)
#   pci_enabled   True / False                                 auto-multiplied;
#                                                              enclaves PCI_ON only
#   vm_backend    "kvm" | "enclave-direct" |                   auto-multiplied
#                 "enclave-confidential"
#   pcie_hotplug_ports  int                                    default 0
#   cpu_template  None | static name | custom dict             default None
#   huge_pages    HugePagesConfig                              default NONE
#   vcpu_count    int                                          default 2
#   mem_size_mib  int                                          default 256


@pytest.fixture(params=ALL_GUEST_KERNELS)
def guest_kernel(request, record_property):
    """Logical guest kernel variant.

    Default: parametrized over every supported kernel, so every test that
    requests this fixture (directly or via `uvm` etc.) runs once per kernel.

    Override with `@pin_guest_kernel(<catalogue or pytest.param>)` (from
    `framework.artifacts`) to restrict to one kernel or a smaller subset —
    e.g. for tests of Firecracker functionality that don't depend on the
    guest kernel, use `@pin_guest_kernel(GUEST_KERNEL_DEFAULT)`.
    """
    kernel = request.param
    if kernel is None:
        pytest.fail(f"No kernel artifacts found in {ARTIFACT_DIR}")
    record_property("guest_kernel", kernel.metric_id)
    return kernel


@pytest.fixture
def rootfs_mode(request):
    """Rootfs access mode: "ro" (squashfs) or "rw" (ext4). Default: "ro"."""
    mode = getattr(request, "param", "ro")
    if mode not in ("ro", "rw"):
        pytest.fail(f"rootfs_mode must be 'ro' or 'rw'; got {mode!r}")
    return mode


@pytest.fixture
def rootfs(guest_kernel, rootfs_mode):
    """Path to a rootfs disk matching `guest_kernel` and `rootfs_mode`.

    Ubuntu for 5.10, AL2023 otherwise (AL2023 does not officially support 5.10).
    """
    distro = "ubuntu" if guest_kernel.version.startswith("5.10") else "amazonlinux"
    suffix = {"ro": "squashfs", "rw": "ext4"}[rootfs_mode]
    disk_list = disks(f"{distro}*.{suffix}")
    if not disk_list:
        pytest.fail(f"No {distro} {suffix} found in {ARTIFACT_DIR}")
    return disk_list[0]


@pytest.fixture
def uvm(microvm_factory, vm_backend, guest_kernel, rootfs, pci_enabled):
    """Built microVM (chroot only). Caller drives spawn/basic_config/start.

    The VM is bound to `vm_backend`, so its spawn/basic_config/start verbs drive
    either the KVM or the Nitro Enclave lifecycle transparently.
    """
    return microvm_factory.build(
        guest_kernel,
        rootfs,
        pci=pci_enabled,
        backend=vm_backend,
    )


@pytest.fixture
def uvm_configured(
    uvm, vcpu_count, mem_size_mib, huge_pages, cpu_template, pcie_hotplug_ports
):
    """Spawned + basic_config + cpu_template applied. Caller adds devices and starts."""
    uvm.spawn()
    uvm.basic_config(
        vcpu_count=vcpu_count,
        mem_size_mib=mem_size_mib,
        huge_pages=huge_pages,
        cpu_template=cpu_template,
        pcie_hotplug_ports=pcie_hotplug_ports,
    )
    return uvm


@pytest.fixture
def uvm_booted(uvm_configured):
    """Booted microVM with a default net iface. Ready to ssh."""
    uvm_configured.add_net_iface()
    uvm_configured.start()
    return uvm_configured


@pytest.fixture
def uvm_restored(vm_backend, uvm_booted, microvm_factory):
    """Booted microVM, snapshotted, restored from the snapshot.

    Enclave `uvm_any` restored variants are deselected at collection. Keep the
    backend guard for direct `uvm_restored` consumers, which should fail loudly
    rather than be silently skipped.
    """
    vm_backend.require_restore_support()
    snapshot = uvm_booted.snapshot_full()
    uvm_booted.kill()
    restored = microvm_factory.build_from_snapshot(snapshot)
    restored.cpu_template_name = uvm_booted.cpu_template_name
    return restored


@pytest.fixture(params=tuple(VmLifecycle), ids=lambda lifecycle: lifecycle.value)
def uvm_lifecycle(request):
    """Parametrized over the two lifecycle end-states a test may want.

    Tests that depend on it (directly, or transitively via `uvm_any`) run
    once per state. Use this as the synchronisation point when a test
    needs to build a secondary VM that matches the same lifecycle as
    `uvm_any` (e.g. an A/B test against a different firecracker revision).
    """
    return request.param


@pytest.fixture
def uvm_any(
    uvm_lifecycle,
    request,
    vm_backend,
    guest_kernel,
    rootfs,
    pci_enabled,
    cpu_template,
    vcpu_count,
    mem_size_mib,
    huge_pages,
    pcie_hotplug_ports,
):
    """A microVM in either the booted or restored lifecycle state.

    Parametrized over both states via `uvm_lifecycle` — every test that
    requests `uvm_any` runs twice (booted + restored). Replaces the old
    `uvm_any` fixture which used function refs in `params=`.

    Explicitly declares dependencies on every dim fixture used by the
    underlying `uvm_booted` / `uvm_restored` fixtures so pytest puts them
    all in the test's fixture closure (otherwise indirect parametrize on
    those names would error with "function uses no fixture").
    """
    # pylint: disable=unused-argument
    return request.getfixturevalue(f"uvm_{uvm_lifecycle.value}")
