# Firecracker Integration Tests

The tests herein are meant to uphold the security, quality, and performance
contracts of Firecracker.

## Running

The testing system is built around [pytest](https://docs.pytest.org/en/latest/).
Our `tools/devtool` script is a convenience wrapper which automatically
downloads necessary test artifacts from S3, before invoking pytest inside a
docker container. For detailed help on usage, see `tools/devtool help`.

To run all available tests that would also run as part of our PR CI (e.g.
excluding tests marked with `pytest.mark.nonci`):

```sh
tools/devtool -y test
```

Note: some performance tests require host performance tuning (e.g. dedicating
some memory for `hugetlbfs`). For those tests, the `--performance` flag is also
required:

```sh
tools/devtool -y test --performance
```

A few functional tests need a `hugetlbfs` pool too, without the rest of the
tuning. For those, `--huge-pages` is enough; `--performance` implies it. Without
a pool, their `2M` variants fail when Firecracker allocates guest memory, for
example

```sh
tools/devtool -y test --huge-pages -- integration_tests/functional/test_memory_backend.py
```

To run only tests from specific directories and/or files:

```sh
tools/devtool -y test -- integration_tests/performance/test_boottime.py
# Or
tools/devtool -y test --performance -- integration_tests/performance/test_huge_pages.py
```

To run a single specific test from a file:

```sh
tools/devtool -y test -- integration_tests/performance/test_boottime.py::test_boottime
```

Note that all paths should be specified relative to the `tests` directory, _not_
the repository root.

Alternatively, pytest provides the option to run all tests where the test name
contains some substring via the `-k` option:

```sh
tools/devtool -y test -- -k 1024 integration_tests/performance/test_boottime.py::test_boottime
```

This is particularly useful for specifying parameters of test functions. For
example, the above command will run all boottime tests with a microVM size of
1024MB.

If you are not interested in the capabilities of `devtool`, use pytest directly,
either from inside the container:

```sh
tools/devtool -y shell -p
pytest [<pytest argument>...]
```

or natively on your dev box:

```sh
python3 -m pytest [<pytest argument>...]
```

### Environment variables

A handful of `FC_TEST_*` environment variables tweak runtime behaviour of the
test framework. They are allowlisted by `tools/devtool` and forwarded into the
dev container automatically, so setting them on the host before invoking
`tools/devtool -y test` is enough.

- `FC_TEST_SKIP_ARTIFACT_COPY=1` — skip copying CI artifacts into
  `/srv/test_artifacts` (used by `devtool test_debug`).
- `FC_TEST_DUMP_ON_FAILURE=1` — on test failure, also collect the heavy
  post-failure artifacts: a full memory snapshot (`post_failure.mem` +
  `post_failure.vmstate`), a copy of the test `id_rsa`, and every regular file
  at the uVM chroot root. The cheap artifacts (`host-dmesg.log` and the guest
  serial console) are always collected. Default off. The nightly performance
  pipeline sets this.
- `FC_TEST_DEVELOPMENT_ENVIRONMENT=1` — skip tests that depend on specific host
  configurations that don't add any value when running on a development
  environment.
- `FC_TEST_BLOCK_DEVICE=<path>` — the host block device which the
  [host block device tests](#host-block-device-tests) read. They are skipped
  without it.

### VFIO passthrough tests

Tests marked with `pytest.mark.vfio` pass a host NVMe device through to the
guest. They are skipped unless the device is given with `--vfio-nvme`, either as
a block device or as a PCI SBDF:

```sh
tools/devtool -y test --vfio-nvme /dev/nvme1n1 -- -m vfio integration_tests/functional/
# Or
tools/devtool -y test --vfio-nvme 0000:01:00.0 -- -m vfio integration_tests/functional/
```

The tests are also skipped if the device is not in an IOMMU group, as on EC2
instances that are not bare metal or on hosts whose kernel does not enable the
IOMMU (some kernels only enable it with `intel_iommu=on`). In CI on a bare-metal
instance they fail instead.

**WARNING: the tests overwrite data on the device.** Only use a spare NVMe
device which the host does not need. The tests fail if any of its namespaces is
in use, e.g. mounted.

`tools/devtool` loads the `vfio` and `vfio-pci` kernel modules. The tests bind
the device to `vfio-pci` for the test session and hand it back to the host
driver afterwards. In CI the device is left without a driver instead, with its
`driver_override` still set to `vfio-pci`, and the only NVMe device left like
that is used if the block device can not be found. If a run is interrupted, the
device can stay on `vfio-pci`. To give it back to the host driver:

```sh
echo | sudo tee /sys/bus/pci/devices/<SBDF>/driver_override
echo <SBDF> | sudo tee /sys/bus/pci/drivers/vfio-pci/unbind
echo <SBDF> | sudo tee /sys/bus/pci/drivers_probe
```

### Host block device tests

`test_block_device_read_performance` in
`integration_tests/performance/test_block.py` backs a drive with a whole host
block device instead of a file. It is skipped unless the device is named in
`FC_TEST_BLOCK_DEVICE`:

```sh
FC_TEST_BLOCK_DEVICE=/dev/nvme1n1 tools/devtool -y test -- -m nonci integration_tests/performance/test_block.py::test_block_device_read_performance
```

The test only reads from the device.

The device can be the one the VFIO passthrough tests use, as long as the two do
not run at the same time. In CI, where those tests leave it without a driver, it
is given back to the host driver and stays there.

### Output

Output, including testrun results, goes to `stdout`. Errors go to `stderr`. By
default, stdout and stderr are captured while tests are running and are printed
in the final failure report only if they fail. To print them while running
regardless of success or failure, pass the `-s` flag, e.g.
`tools/devtool -y test -- -s`.

### Dependencies

- A bare-metal `Linux` host with `uname -r` >= 5.10 and KVM enabled (`/dev/kvm`
  device node exists)
- Docker
- `awscli` version 2

## Rust Integration Tests

The `pytest`-powered integration tests rely on Firecracker's HTTP API for
configuring and communicating with the VMM. Alongside these, the `vmm` crate
also includes several [native-Rust integration tests](../src/vmm/tests/), which
exercise its programmatic API without the HTTP integration. `Cargo`
automatically picks up these tests when `cargo test` is issued. They also count
towards code coverage.

To run *only* the Rust integration tests:

```bash
cargo test --test integration_tests --all
```

Unlike unit tests, Rust integration tests are each run in a separate process.
`cargo` also packages them in a new crate. This has several known side effects:

1. Only the `pub` functions can be called. This is fine, as it allows the VMM to
   be consumed as a programmatic user would. If any function is necessary but
   not `pub`, please consider carefully whether it conceptually *needs* to be in
   the public interface before making it so.

1. The correct functioning scenario of the `vmm` implies that it `exit`s with
   code `0`. This is necessary for proper resource cleanup. However, `cargo`
   doesn't expect the test process to initiate its own demise, therefore it will
   not be able to properly collect test output.

   Example:

   ```bash
   cargo test --test integration_tests
   running 3 tests
   test test_setup_serial_device ... ok
   ```

To learn more about Rust integration test, see
[the Rust book](https://doc.rust-lang.org/book/ch11-03-test-organization.html#integration-tests).

## Sanitizer Runs

Firecracker also has a dedicated build test that runs Rust integration tests
under sanitizers:

```bash
tools/devtool -y test -- -m nonci integration_tests/build/test_sanitizers.py
```

The Buildkite sanitizer pipeline is generated by
[`pipeline_sanitizers.py`](../.buildkite/pipeline_sanitizers.py).

## A/B-Tests

A/B-Testing is a testing strategy where some test function is executed twice in
different environments (the _A_ and _B_ environments), and the overall test
result depends on a comparison of these outputs of the test function in these
two environments. The advantage of A/B-testing is that it does not require the
specification of a ground truth to compare against. It is instead dynamically
generated by running the test function in environment _A_. Firecracker's
A/B-testing generally compares Firecracker binaries compiled from two separate
commits (e.g. an _A_ binary which is compiled from the HEAD of the main branch,
and a _B_ binary which is compiled from the HEAD of a pull request opened
against main).

We use this testing approach if a test's ground truth...

- ...can change due to influence external to the code base (e.g. a security test
  that fails if a CVE is published for one of our dependencies), or
- ...is too complex/changes too often to reasonably be contained in the code
  base (e.g. extensive performance benchmark results).

For examples of how to utilize A/B-testing inside an integration test, have a
look at our [A/B-Testing module](framework/ab_test.py) or our
[`cargo audit` test](integration_tests/security/test_sec_audit.py).

If such an A/B-Test is executed outside of the context of a PR (meaning there is
no canonical choice of _A_ and _B_ to be made), it will simply try to assert the
state of the environment in which it was executed (e.g. the `cargo audit` test
above when run on a PR will fail iff a newly added dependency has a known open
RustSec advisory. If run outside a PR, it will fail if any existing dependency
has an open RustSec advisory).

### Functional A/B-Tests

Firecracker has some functional A/B-tests (for example, in
`test_vulnerabilities.py`), which generally compare the state of the pull
request target branch (e.g. `main`), with the PR head. In merge queue builds,
they compare against the queue's base commit
(`BUILDKITE_MERGE_QUEUE_BASE_COMMIT`) instead. However, when running these
locally, pytest does not know anything about potential PRs that the commit the
tests are being run on are contained in, and as such cannot do this A/B-Test. To
run functional A/B-Tests locally, you need to create a "fake" PR environment by
setting the `BUILDKITE_PULL_REQUEST` and `BUILDKITE_PULL_REQUEST_BASE_BRANCH`
environment variables:

```
BUILDKITE_PULL_REQUEST=true BUILDKITE_PULL_REQUEST_BASE_BRANCH=main ./tools/devtool test -- integration_tests/security/test_vulnerabilities.py
```

### Performance A/B-Tests

Firecracker has a special framework for orchestrating long-running A/B-tests
which run outside the pre-PR CI. Instead, these tests are scheduled to run
post-merge. Specific tests, such as our
[snapshot restore latency tests](integration_tests/performance/test_snapshot.py)
contain no assertions themselves, but rather they emit data series using the
`aws_embedded_metrics` library. When executed by the
[`tools/ab_test.py`](../tools/ab_test.py) orchestration script, these data
series are collected. The orchestration script executes each test twice with
different Firecracker binaries, and then matches up corresponding data series
from the _A_ and _B_ run. For each data series, it performs a non-parametric
test. For each data series where the difference between the _A_ and _B_ run is
considered statically significant, it will print out the associated metric.
Please see `tools/ab_test.py --help` for information on how to configure what
the script considers significant.

Writing your own A/B-Test is easy: Simply write a test that outputs a data
series and has no functional assertions. Then, when this test is run under the
A/B-Test orchestrator, all data series emitted will be picked up automatically
for statistical analysis.

To add a new A/B-Test to our post-PR test suite, add the corresponding test
function to [`.buildkite/pipeline_perf.py`](../.buildkite/pipeline_perf.py). To
manually run an A/B-Test, use

```sh
tools/devtool -y test --ab [optional arguments to ab_test.py] run --binaries-a <dir A> --binaries-b <dir B> [optional --artifacts-a <name A> --artifacts-b <name B>] --pytest-opts <test specification>
```

- _dir A_ and _dir B_ are directories containing firecracker and jailer binaries
  whose performance characteristics you wish to compare
- _name A_ and _name B_ are names of artifacts A and B run will to use
  respectively

You can use `./tools/devtool build --rev <revision> --release` to compile
binaries from an arbitrary git object (commit SHAs, branches, tags etc.). This
will create sub-directories in `build` containing the binaries. For example, to
compare boottime of microVMs between Firecracker binaries compiled from the
`main` branch and the `HEAD` of your current branch, run

```sh
tools/devtool -y build --rev main --release
tools/devtool -y build --rev HEAD --release
tools/devtool -y test --no-build --ab -- run --binaries-a build/main --binaries-b build/HEAD --pytest-opts integration_tests/performance/test_boottime.py::test_boottime
```

To download custom artifacts use
`./tools/devtool download_ci_artifacts <S3 URI>...`. This will place artifacts
into `build/artifacts` directory.

#### How to Write an A/B-Compatible Test and Common Pitfalls

First, **A/B-Compatible tests need to emit more than one data point for each
metric for which they wish to support A/B-testing**. This is because
non-parametric tests operate on data series instead of individual data points.

When emitting metrics with `aws_embedded_metrics`, each metric (data series) is
associated with a set of dimensions. The `tools/ab_test.py` script uses these
dimension to match up data series between two test runs. It only matches up two
data series with the same name if their dimensions match.

Special care needs to be taken when pytest expands the argument passed to
`tools/ab_test.py`'s `--pytest-opts` option into multiple individual test cases.
If two test cases use the same dimensions for different data series, the script
will fail and print out the names of the violating data series. For this reason,
**A/B-Compatible tests should include a `performance_test` key in their
dimension set whose value is set to the name of the test**.

In addition to the above, care should be taken that the dimensions of the data
series emitted by some test case are unique to that test case. For example, if
we have a boottime test parameterized by number of vcpus, but the emitted
boottime data series' dimension set is just
`{"performance_test": "test_boottime"}`, then `tools/ab_test.py` will not be
able to tell apart data series belonging to different microVM sizes, and instead
combine them (which is probably not desired). For this reason **A/B-Compatible
tests should always include all pytest parameters in their dimension set.**

Lastly, performance A/B-Testing through `tools/ab_test.py` can only detect
performance differences that are present in the Firecracker binary. The
`tools/ab_test.py` script only checks out the revisions it is passed to execute
`cargo build` to generate a Firecracker binary. It does not run integration
tests in the context of the checked out revision. In particular, both the _A_
and the _B_ run will be triggered from within the same docker container, and
using the same revision of the integration test code. This means it is not
possible to use orchestrated A/B-Testing to assess the impact of, say, changing
only python code (such as enabling logging). Only Rust code can be A/B-Tested.
The exception to this are toolchain differences. If both specified revisions
have `rust-toolchain.toml` files, then `tools/ab_test.py` will compile using the
toolchain specified by the revision, instead of the toolchain installed in the
docker container from which the script is executed.

### A/B-Testing in Buildkite

We run automated A/B-Tests on every pull request after merge, if the pull
request touches any rust code. The pipeline is generated by the
[`pipeline_perf.py`](../.buildkite/pipeline_perf.py) script. To manually
schedule an A/B-Test in buildkite, the `REVISION_A` and `REVISION_B` environment
variables need to be set in the "Environment Variables" field under "Options" in
buildkite's "New Build" modal.

### Beyond commit comparisons

While our automated A/B-Testing suite only supports A/B-Tests across commit
ranges, you can also use the scripts to manually run A/B-comparisons for
arbitrary environment (such as comparison how the same Firecracker binary
behaves on different hosts).

For this, run the desired tests in your environments using `devtool` as you
would for a non-A/B test. This will produce `test_results` directories which
will contain `metrics.json` files for each run test.

The `tools/ab_test.py` script can find and use these `metrics.json` files in the
provided directories to compare runs:

```sh
tools/ab_test.py analyze <path to A `test_results`> <path to B `test_results`>
```

This will then print the same analysis described in the previous sections.

#### Visualization

To create visualization of A/B runs use `tools/ab_plot.py` script. It supports
creating `pdf` and `table` outputs using same `metrics.json` files used by
`tools/ab_test.py`. Example usage:

```sh
 ./tools/ab_plot.py <path to A `test_results`> <path to B `test_results`> --output_type pdf
```

Alternatively using `devtool` running the script in the dev container with
pre-installed dependencies.

```sh
 ./tools/devtool sh ./tools/ab_plot.py <path to A `test_results`> <path to B `test_results`> --output_type pdf
```

> [!NOTE] Generating `pdf` output may take some time for tests with a lot of
> permutations.

#### Troubleshooting

If during `tools/ab_test.py analyze` you get an error like

```bash
$ tools/ab_test.py analyze <first test-report.json> <second test-report.json>
Traceback (most recent call last):
  File "/firecracker/tools/ab_test.py", line 412, in <module>
    data_a = load_data_series(args.report_a)
  File "/firecracker/tools/ab_test.py", line 122, in load_data_series
    for line in test["teardown"]["stdout"].splitlines():
KeyError: 'stdout'
```

double check that the `AWS_EMF_ENVIRONMENT` and `AWS_EMF_NAMESPACE` environment
variables are set to `local`. Particularly, when collecting data from buildkite
pipelines generated from `.buildkite/pipeline_perf.py`, ensure you pass
`--step-param env/AWS_EMF_NAMESPACE=local --step-param env/AWS_EMF_SERVICE_NAME=local`!

## Adding Python Tests

Tests can be added in any (existing or new) sub-directory of `tests/`, in files
named `test_*.py`.

### Fixtures

By default, `pytest` makes all fixtures in [`conftest.py`](../tests/conftest.py)
available to all test functions. You can also create `conftest.py` in
sub-directories containing tests, or define fixtures directly in test files. See
the [`pytest` documentation](https://docs.pytest.org/en/6.2.x/fixture.html) for
details.

Most integration tests use fixtures that abstract away the creation and teardown
of Firecracker processes. There are two layers:

- **Consumer fixtures** spawn microVMs at progressively later lifecycle stages.
  Pick one based on how much setup you want done for you:

  - `uvm` — a built (chroot only) microVM. Caller drives
    `spawn`/`basic_config`/`start`.
  - `uvm_configured` — `uvm` plus `spawn` and `basic_config` (and `cpu_template`
    if applicable). Caller adds devices and calls `start`.
  - `uvm_booted` — `uvm_configured` plus `add_net_iface` and `start`. Ready to
    ssh.
  - `uvm_restored` — `uvm_booted`, snapshotted and restored from the snapshot.
  - `uvm_any` — booted *or* restored, automatically parametrized over both via
    `uvm_lifecycle`. Use when a test should exercise both lifecycles.

- **Dimension fixtures** control the parameters of the microVM. They are
  composed by the consumer fixtures above; tests can also request them directly.
  The defaults are:

  - `guest_kernel` — auto-parametrized over all
    [supported](../docs/kernel-policy.md) guest kernels.
  - `rootfs_mode` — `"ro"` (squashfs, default) or `"rw"` (ext4).
  - `rootfs` — the rootfs disk path, composed from `guest_kernel` +
    `rootfs_mode` (Ubuntu 24.04 for 5.10, Amazon Linux 2023 otherwise).
  - `pci_enabled` — auto-parametrized over `True`/`False`.
  - `vm_backend` — auto-parametrized over `"kvm"`, `"enclave-direct"`, and
    `"enclave-confidential"` unless the test restricts the backend explicitly.
  - `cpu_template` — `None` by default.
  - `huge_pages` — `HugePagesConfig.NONE` by default. See note below.
  - `vcpu_count`, `mem_size_mib` — `2` and `256` by default.

`guest_kernel` describes the logical kernel; `uvm.kernel_file` is the read-only
image selected by the backend. Tests that exercise another image format can set
`uvm.boot_image` before calling `basic_config()`. For x86 bzImage direct boot,
assert that `uvm.guest_kernel.bzimage` exists and select it as the override.
This also covers no-ACPI kernels and keeps debug images paired with debug
kernels; bzImage direct boot does not imply EFI boot. Changing the override
after `basic_config()` does not update Firecracker's boot-source configuration.

Snapshot metadata preserves the logical `vmlinux` identity, not the boot-image
override: restoring a snapshot resumes guest state without loading a kernel.

To restrict a dimension to a specific value or subset, use the helpers from
`framework.artifacts`, `framework.vm_backend`, and
`framework.utils_cpu_templates`:

```python
from framework.artifacts import pin_guest_kernel, GUEST_KERNEL_DEFAULT, ACPI_GUEST_KERNELS
from framework.vm_backend import VM_BACKEND_KVM, pin_vm_backend

@pin_guest_kernel(GUEST_KERNEL_DEFAULT)  # single kernel, e.g. for non-guest-dependent tests
def test_foo(uvm): ...

@pin_guest_kernel(ACPI_GUEST_KERNELS)    # subset
def test_bar(uvm): ...

@pin_vm_backend(VM_BACKEND_KVM)         # restrict a KVM-only test/file
def test_baz(uvm_booted): ...
```

The same pattern works at module level via `pytestmark = pin_guest_kernel(...)`,
but use it sparingly: prefer per-test decorators by default and reserve
`pytestmark` for files where the *subject of the file* makes the restriction
necessary, so that any future test added to the file would be subject to the
same restriction by construction. Examples where `pytestmark` is appropriate:

- A file dedicated to a single feature whose support implies the pin (e.g.
  `test_vmclock.py` requires ACPI; `performance/test_hotplug_memory.py` requires
  kernel ≥ 6.1 because virtio-mem support is matured there).
- A file dedicated to enumerating a dimension (e.g. `test_cpu_all.py` — the
  file's purpose is to run every CPU template).
- A performance test file: measurements need a fixed substrate so that results
  are comparable over time.

For "convenience" pins (e.g. "this test doesn't depend on the guest kernel,
let's pin to default to keep CI fast"), prefer the per-test decorator. A
module-level `pytestmark` on a kernel-independent file silently inherits onto
the next test someone adds, even if that next test legitimately wants
multi-kernel coverage.

Note: pytest's `parametrize` markers do not merge — combining a module-level
`pytestmark` with a per-test `parametrize` on the same dimension raises a
"duplicate parametrization" error. Pick one.

For tests of Firecracker functionality that don't depend on the guest kernel,
prefer `@pin_guest_kernel(GUEST_KERNEL_DEFAULT)` to keep CI fast. Tests that
exercise guest-Firecracker interactions should leave `guest_kernel` at the
default so they run against every supported kernel.

#### Huge pages

`huge_pages` defaults to `HugePagesConfig.NONE` (anonymous memory). The
distinction between `NONE` and `HUGETLBFS_2MB` only matters for performance
characteristics — fault granularity, UFFD population time, EPT-violation counts
— not functional correctness. Performance tests exercising the memory subsystem
(memory hotplug, balloon page reporting/hinting, snapshot/UFFD restore, EPT)
should parametrize over both variants explicitly:

```python
@pytest.mark.parametrize("huge_pages", HugePagesConfig)
def test_my_perf_thing(uvm_booted, huge_pages):
    ...
```

Functional tests can leave `huge_pages` at the default and don't need to declare
it. The exception is a feature whose behaviour depends on what backs guest
memory, such as sharing it with a memory backend (shmem or hugetlbfs): those
tests parametrize over the variants they support.

### Markers

Firecracker uses two special
[pytest markers](https://pytest.org/en/7.4.x/example/markers.html) to determine
which tests are run in which context:

- Tests marked as `nonci` are not run in the PR CI pipelines. Instead, they run
  in separate pipelines according to various cron schedules.
- Tests marked as `no_block_pr` are run in the "optional" PR CI pipeline. This
  pipeline is not required to pass for merging a PR.

All tests without markers are run for every pull request, and are required to
pass for the PR to be merged.

## Adding Rust Tests

Add a new function annotated with `#[test]` in
[`integration_tests.rs`](../src/vmm/tests/integration_tests.rs).

## Working With Guest Files

There are helper methods for writing to and reading from a guest filesystem. For
example, to overwrite the guest init process and later extract a log:

```python
def test_with_any_microvm_and_my_init(test_microvm_any):
    # [...]
    test_microvm_any.slot.fsfiles['mounted_root_fs'].copy_to(my_init, 'sbin/')
    # [...]
    test_microvm_any.slot.fsfiles['mounted_root_fs'].copy_from('logs/', 'log')
```

`copy_to()` source paths are relative to the host root and destination paths are
relative to the `mounted_root_fs` root. Vice versa for `copy_from()`.

Copying files to/from a guest file system while the guest is running results in
undefined behavior.

## Example Manual Testrun

Running on an EC2 `.metal` instance with an `Amazon Linux 2` AMI:

```sh
# Get firecracker
yum install -y git
git clone https://github.com/firecracker-microvm/firecracker.git

# Run all tests
cd firecracker
tools/devtool test
```

## CI Environment

In our CI, integration tests are run on EC2 `.metal` instances. We list the
instance types and host operating systems we test in
[our `README`](../README.md#tested-platforms). Multiple test runs can share a
`.metal` instance, meaning it is possible to observe noisy neighbor effects when
running the integration test suite (and particularly, tests should not assume
the ability to configure host-global resources). The exception to this are
integration tests found in
[`integration_tests/performance`](integration_tests/performance). These tests
are always executed single-tenant, and additionally tweak various host-level
setting to achieve consistent performance. Please see the `test` section of
`tools/devtool help` for more information.

## Terminology

- **Testrun**: A sandboxed run of all (or a selection of) integration tests.
- **Test Session**: A `pytest` testing session. One per **testrun**. A
  **Testrun** will start a **Test Session** once the sandbox is created.
- **Test**: A function named `test_` from this tree, that ensures a feature,
  functional parameter, or quality metric of Firecracker. Should assert or raise
  an exception if it fails.
- **Fixture**: A function that returns an object that makes it very easy to add
  **Tests**: E.g., a spawned Firecracker microvm. Fixtures are functions marked
  with `@pytest.fixture` from a files named either `conftest.py`, or from files
  where tests are found. See `pytest` documentation on fixtures.
- **Test Case**: An element from the cartesian product of a **Test** and all
  possible states of its parameters (including its fixtures).

## FAQ

`Q1:` *I have a shell script that runs my tests and I don't want to rewrite
it.*\
`A1:` Insofar as it makes sense, you should write it as a python test function.
However, you can always call the script from a shim python test function. You
can also add it as a microvm image resource in the s3 bucket (and it will be
made available under `microvm.slot.path`) or copy it over to a guest filesystem
as part of your test.

`Q2:` *I want to add more tests that I don't want to commit to the Firecracker
repository.*\
`A2:` Before a testrun or test session, just add your test directory under
`tests/`. `pytest` will discover all tests in this tree.

`Q3:` *I want to have my own test fixtures, and not commit them in the repo.*\
`A3:` Add a `conftest.py` file in your test directory, and place your fixtures
there. `pytest` will bring them into scope for all your tests.

`Q4:` *I want to use more/other microvm test images, but I don't want to add
them to the common s3 bucket.*\
`A4:` Add your custom images to the `build/artifacts` subdirectory in the
Firecracker source tree. This directory is bind-mounted in the container and
used as a local image cache.

`Q5:` *How can I get live logger output from the tests?*\
`A5:` Accessing **pytest.ini** will allow you to modify logger settings.

`Q6:` *Is there a way to speed up integration tests execution time?*\
`A6:` You can narrow down the test selection as described in the **Running**
section. For example:

1. Pass the `-k substring` option to pytest to only run a subset of tests by
   specifying a part of their name.
1. Only run the tests contained in a file or directory.

## Implementation Goals

- Easily run tests manually on a development/test machine, and in a continuous
  integration environments.
- Each test should be independent, and self-contained. Tests will time out,
  expect a clean environment, and leave a clean environment behind.
- Always run with the latest dependencies and resources.

### Choice of Pytest & Dependencies

Pytest was chosen because:

- Python makes it easy to work in the clouds.
- Python has built-in sandbox (virtual environment) support.
- `pytest` has great test discovery and allows for simple, function-like tests.
- `pytest` has powerful test fixture support.

## Test System TODOs

**Note**: The below TODOs are also mentioned in their respective code files.

### Features

- Use the Firecracker Open API spec to populate Microvm API resource URLs.
- Event-based monitoring of microvm socket file creation to avoid while spins.
- Self-tests (e.g., Tests that test the testing system).

### Implementation

- Looking into `pytest-ordering` to ensure test order.
- Create an integrated, layered `say` system across the test runner and pytest
  (probably based on an environment variable).
- Per test function dependency installation would make tests easier to write.
- Type hinting is used sparsely across tests/\* python module. The code would be
  more easily understood with consistent type hints everywhere.

### Bug fixes

## Further Reading

Contributing to this testing system requires a dive deep on `pytest`.

## Troubleshooting tests

When troubleshooting tests, it is important to only narrow down the ones that
are of interest. One can use the `--last-failed` parameter to only run the tests
that failed from the previous run. Useful when several tests fail after making
large changes.

### Run tests from within the container

To avoid having to enter/exit Docker every test run, you can run the tests
directly within a Docker session:

```sh
tools/devtool -y shell --privileged
tools/test.sh integration_tests/functional/test_api.py
```

### How to use the Python debugger (pdb) for debugging

Just append `--pdb`, and when a test fails it will drop you in pdb, where you
can examine local variables and the stack, and can use the normal Python REPL.

```
tools/devtool -y test -- -k 1024 integration_tests/performance/test_boottime.py::test_boottime --pdb
```

### How to use ipython's ipdb instead of pdb

```sh
tools/devtool -y shell --privileged
export PYTEST_ADDOPTS=--pdbcls=IPython.terminal.debugger:TerminalPdb
tools/test.sh -k 1024 integration_tests/performance/test_boottime.py::test_boottime
```

There is a helper command in devtool that does just that, and is easier to type:

```sh
tools/devtool -y test_debug -k 1024 integration_tests/performance/test_boottime.py::test_boottime
```

### How to connect to the console interactively

There is a helper to enable the console, but it has to be run **before**
spawning the Firecracker process:

```python
uvm.help.enable_console()
uvm.spawn()
uvm.basic_config()
uvm.start()
...
```

Once that is done, if you get dropped into pdb, you can do this to open a `tmux`
tab connected to the console (via `screen`).

```python
uvm.help.tmux_console()
```

### How to reproduce intermittent (aka flaky) tests

Just run the test in a loop, and make it drop you into pdb when it fails.

```sh
while true; do
    tools/devtool -y test -- integration_tests/functional/test_balloon.py::test_deflate_on_oom -k False --pdb
done
```

### How to run tests in parallel with `-n`

We can run the tests in parallel via `pytest-xdist`. Not all tests can run in
parallel (the ones in `build` and `performance` are not supposed to run in
parallel).

By default, the tests run sequentially. One can use the `-n` to control the
parallelism. Just `-n` will run as many workers as CPUs, which may be too many.
As a rough heuristic, use half the available CPUs. I use -n4 for my 8 CPU
(HT-enabled) laptop. In metals 8 is a good number; more than that just gives
diminishing returns.

```sh
tools/devtool -y test -- integration_tests/functional -n$(expr $(nproc) / 2) --dist worksteal
```

### How to attach gdb to a running uvm

First, make the test fail and drop you into PDB. For example:

```sh
tools/devtool -y test_debug integration_tests/functional/test_api.py::test_api_happy_start --pdb
```

Then,

```
ipdb> test_microvm.help.gdbserver()
```

You get some instructions on how to run GDB to attach to gdbserver.

## How to run tests with a different version of Firecracker

The integration tests usually compile Firecracker as part of the test
initialization. But there's an option in case we want to run the tests against a
different version of Firecracker, for example a previous release:

```sh
./tools/devtool test -- --binary-dir ../v1.8.0
```

The directory specified with `--binary-dir` should contain at least two
binaries: `firecracker` and `jailer`.

## How to run tests outside of Docker

Tested in Ubuntu 22.04 and AL2023. AL2 does not work due to an old Python (3.8).

```sh
# replace with yum in Fedora/AmazonLinux
sudo apt install python3-pip
sudo pip3 install pytest ipython requests psutil tenacity filelock "urllib3<2.0" requests_unixsocket aws_embedded_metrics pytest-json-report pytest-timeout
cd tests
sudo env /usr/local/bin/pytest integration_tests/functional/test_api.py
```

> :warning: **Notice this runs the tests as root!**

## Sandbox

```sh
tools/devtool -y sandbox
```

That should drop you in an IPython REPL, where you can interact with a microvm:

```python
uvm.help.print_log()
uvm.get_all_metrics()
uvm.ssh.run("ls")
snap = uvm.snapshot_full()
uvm.help.tmux_ssh()
```

It supports a number of options, you can check with `devtool sandbox -- --help`.

### Running outside of Docker

Running without Docker

```
source /etc/os-release
case $ID-$VERSION_ID in
amzn-2)
    sudo yum remove -y python3
    sudo amazon-linux-extras install -y python3.8
    sudo ln -sv /usr/bin/python3.8 /usr/bin/python3
    sudo ln -sv /usr/bin/pip3.8 /usr/bin/pip3
esac

sudo pip3 install pytest ipython requests psutil tenacity filelock "urllib3<2.0" requests_unixsocket

sudo env PYTHONPATH=tests HOME=$HOME ~/.local/bin/ipython3 -i tools/sandbox.py -- --binary-dir ../repro/v1.4.1
```

> [!WARNING]
>
> **Notice this runs as root!**
