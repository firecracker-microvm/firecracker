# Contributions Welcome

Firecracker is running serverless workloads at scale within AWS, but it's still
day 1 on the journey guided by our [mission](CHARTER.md). There's a lot more to
build and we welcome all contributions.

There's a lot to contribute to in Firecracker. We've opened issues for all the
features we want to build and improvements we want to make. Good first issues
are labeled accordingly. We're also keen to hearing about your use cases and how
we can support them, your ideas, and your feedback for what's already here.

If you're just looking for quick feedback for an idea or proposal, chat with us
on the [Firecracker Slack workspace](README.md#faq--contact) or start a
[GitHub Discussion](https://github.com/firecracker-microvm/firecracker/discussions)
rather than opening an issue.

Follow the [contribution workflow](#contribution-workflow) for submitting your
changes to the Firecracker codebase. If you want feedback for a contribution
proposal before building it, follow the
[request for comments](#request-for-comments) steps instead.

## Before Opening an Issue or a Pull Request

Maintainer time spent triaging speculative, duplicated, or machine-generated
submissions is time not spent reviewing real contributions. Every issue and pull
request must follow the rules below — maintainer workflows such as release
backports and automated dependency updates excepted. Submissions that don't may
be closed without detailed feedback, and repeat offenders may be blocked from
the repository.

- **Only report problems that affect you directly.** Open an issue or a pull
  request for a problem you actually hit while using Firecracker, or for a
  feature your use case needs, and describe that real-world impact in the
  submission. Findings produced by reading the source, by static analysis, or by
  an AI tool — where you have not observed the problem affecting a real workload
  — are not actionable for us. A unit test crafted to drive the code into the
  failing state is not by itself evidence of impact: show that the problem is
  reachable with a real Firecracker configuration and workload. If you believe
  such a finding has security impact, follow our [security policy](SECURITY.md)
  instead of opening a public issue; otherwise, raise it on the
  [Firecracker Slack workspace](README.md#faq--contact) first.

- **Open an issue _or_ a pull request, not both.** If you have a fix, open a
  pull request directly and describe the problem it solves in the pull request
  itself. File an issue only when you are not planning to fix the problem
  yourself. Do not file an issue and immediately follow it with your own fix —
  that doubles the triage work. (Fixing an _existing_ issue is fine, subject to
  the next rule — including your own, if it has been triaged and no one else has
  picked it up.) For a feature or a larger change you intend to build, seek
  alignment first — see [request for comments](#request-for-comments) for which
  channel to use.

- **Don't claim-jump fresh issues.** If someone else just reported an issue,
  give the reporter and the maintainers time to triage it and decide on a fix.
  Before working on an issue you didn't report that hasn't been triaged yet,
  comment on it and wait for a maintainer to confirm it is up for grabs. Issues
  already labeled `good first issue` or otherwise marked as available are, of
  course, free to pick up.

- **One problem per pull request, and pace yourself.** Don't bundle unrelated
  fixes into one pull request, and don't file batches of issues or pull requests
  in one sitting. Open your strongest one or two, and wait for feedback on those
  before submitting more.

- **You must understand and have tested what you submit.** Using AI tools to
  help write a contribution is fine, but you are the author: you must have built
  and tested the change yourself, you must be able to explain it and respond to
  review comments without pasting them back into a model, and you must disclose
  non-trivial AI assistance in the pull request description. Your
  `Signed-off-by` line certifies the
  [Developer Certificate of Origin](#developer-certificate-of-origin) for the
  whole contribution, however it was produced. Submissions that appear
  machine-generated and whose authors cannot engage with review will be closed.

## Contribution Workflow

Firecracker uses the “fork-and-pull” development model. Follow these steps if
you want to merge your changes to Firecracker:

1. Within your fork of
   [Firecracker](https://github.com/firecracker-microvm/firecracker), create a
   branch for your contribution. Use a meaningful name.
1. Create your contribution, meeting all
   [contribution quality standards](#contribution-quality-standards)
1. [Create a pull request](https://help.github.com/articles/creating-a-pull-request-from-a-fork/)
   against the main branch of the Firecracker repository.
1. Add two reviewers to your pull request (a maintainer will do that for you if
   you're new). Work with your reviewers to address any comments and obtain a
   minimum of 2 approvals from [maintainers](MAINTAINERS.md). To update your
   pull request, amend existing commits whenever applicable. Then force-push the
   new changes to your pull request branch. Address all review comments you
   receive.
1. Once the pull request is approved, one of the maintainers will merge it.

## Request for Comments

If you want feedback for a contribution proposal before building it, pick the
channel that fits the proposal. Either way, reach alignment with the maintainers
on the design before opening a pull request that implements it — implementation
pull requests for proposals that were never aligned on may be closed.

For design-level feedback — a new feature, an architectural change, anything
that can be discussed in prose — start a
[GitHub Discussion](https://github.com/firecracker-microvm/firecracker/discussions).

For a very technical proposal that is best evaluated as concrete changes to the
codebase — an API draft, a prototype — open an “RFC” (“Request for Comments”)
pull request:

1. On your fork of
   [Firecracker](https://github.com/firecracker-microvm/firecracker), create a
   branch for the contribution you want feedback on. Use a meaningful name.
1. Create your proposal based on the existing codebase.
1. [Create a pull request](https://help.github.com/articles/creating-a-pull-request-from-a-fork/)
   against the main branch of the Firecracker repository. Prefix your pull
   request name with `[RFC]`, and link the GitHub Discussion if one exists.
1. Discuss your proposal with the community on the pull request page (or on any
   other channel). Add the conclusion(s) of this discussion to the pull request
   page.

## Building Firecracker

Firecracker is built inside a development container, driven by `tools/devtool`,
so the only requirements on the host are `bash` and Docker:

```bash
tools/devtool build
```

This builds the `firecracker` and `jailer` binaries in `debug` mode and places
them under `build/cargo_target/$(uname -m)-unknown-linux-musl/debug`. To build
release binaries pass `--release`, e.g. `tools/devtool build --release`.

SSH can be used to work with libraries from private git repos by passing the
`--ssh-keys` flag to specify the paths to your public and private SSH keys on
the host. Both are required for git authentication when fetching the
repositories.

```bash
tools/devtool build --ssh-keys ~/.ssh/id_rsa.pub ~/.ssh/id_rsa
```

Only a single set of credentials is supported. `devtool` cannot fetch multiple
private repos which rely on different credentials.

Documentation on `devtool` can be seen with `tools/devtool --help`. To run the
binaries you built, see the [getting started guide](docs/getting-started.md); to
run the tests, see [tests/README.md](tests/README.md).

## Contribution Quality Standards

Most quality and style standards are enforced automatically during integration
testing. For ease of use you can set up a git pre-commit hook by running the
following in the Firecracker root directory:

```
cat >> .git/hooks/pre-commit << EOF
./tools/devtool checkstyle --no-clippy || exit 1
./tools/devtool checkbuild --all || exit 1
EOF
```

The first command will automatically lint your Rust, markdown and python changes
when running `git commit`, as well as running any other checks our CI validates
as part of its 'Style' step. Most reported violations can be automatically fixed
using `./tools/devtool fmt`. The second command will then check that the code
correctly compiles on all supported architectures, and that it passes Rust
clippy rules defined for the project. `--no-clippy` skips the clippy runs that
the second command covers too; drop it if you run `checkstyle` on its own.

While working on a change you may also find these useful:
[debugging the guest with GDB](docs/gdb-debugging.md),
[tracing](docs/tracing.md), [fuzzing](docs/fuzzing.md) and
[formal verification](docs/formal-verification.md). When changing the HTTP API
or the command line, the [API change runbook](docs/api-change-runbook.md)
describes how we version and deprecate them.

Your contribution needs to meet the following standards:

- Separate each **logical change** into its own commit.

- Each commit must pass all unit & code style tests, and the full pull request
  must pass all integration tests. See [tests/README.md](tests/README.md) for
  information on how to run tests.

- Unit test coverage must _increase_ the overall project code coverage.

- Include integration tests for any new functionality in your pull request.

- Document all your public functions.

- Add a descriptive message for each commit. Follow
  [commit message best practices](https://github.com/erlang/otp/wiki/writing-good-commit-messages).

- A good commit message may look like

  ```
  A descriptive title of 72 characters or fewer

  A concise description where each line is 72 characters or fewer.

  Signed-off-by: <A full name> <A email>
  Co-authored-by: <B full name> <B email>
  ```

- **Usage of `unsafe` is heavily discouraged**. If `unsafe` is required, it
  should be accompanied by a comment detailing its...

  - Justification, potentially including quantifiable reasons why safe
    alternatives were not used (e.g. via a benchmark showing a valuable[^1]
    performance improvements).
  - Safety, as per
    [`clippy::undocumented_unsafe_blocks`](https://rust-lang.github.io/rust-clippy/master/#undocumented_unsafe_blocks).
    This comment must list all invariants of the called function, and explain
    why there are upheld. If relevant, it must also prove that
    [undefined behavior](https://doc.rust-lang.org/reference/behavior-considered-undefined.html)
    is not possible.

  E.g.

  ```rust
  // Test creating a resource.
  // JUSTIFICATION: This cannot be accomplished without unsafe as
  // `external_function()` returns `RawFd`. An alternative here still uses
  // unsafe e.g. `drop(unsafe { OwnedFd::from_raw_fd(external_function()) });`.
  // SAFETY: `external_function()` returns a valid file descriptor.
  unsafe {
      libc::close(external_function());
  }
  ```

- Avoid using `Option::unwrap`/`Result::unwrap`. Prefer propagating errors
  instead of aborting execution, or using `Option::expect`/`Result::except` if
  no alternative exists. Leave a comment explaining why the code will not panic
  in practice. Often, `unwrap`s are used because a previous check ensures they
  are safe, e.g.

  ```rs
  let my_value: u32 = ...;
  if my_value <= u16::MAX {
      Ok(my_value.try_into::<u16>().unwrap())
  } else {
      Err(Error::Overflow)
  }
  ```

  These can often be rewritten using `.map`/`.map_err` or `match`/`if let`
  constructs such as

  ```rs
  my_value.try_into::<u16>()
      .map_err(|_| Error::Overflow)
  ```

  See also
  [this PR](https://github.com/firecracker-microvm/firecracker/pull/3557) for a
  lot of examples.

- Document your pull requests. Include the reasoning behind each change, and the
  testing done.

- Acknowledge Firecracker's [Apache 2.0 license](LICENSE) and certify that no
  part of your contribution contravenes this license by signing off on all your
  commits with `git -s`. Ensure that every file in your pull request has a
  header referring to the repository license file.

## Developer Certificate of Origin

Firecracker is an open source product released under the
[Apache 2.0 license](LICENSE).

We respect intellectual property rights of others and we want to make sure all
incoming contributions are correctly attributed and licensed. A Developer
Certificate of Origin (DCO) is a lightweight mechanism to do that.

The DCO is a declaration attached to every contribution made by every developer.
In the commit message of the contribution, the developer simply adds a
`Signed-off-by` statement and thereby agrees to the DCO, which you can find
below or at DeveloperCertificate.org (<http://developercertificate.org/>).

```
Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the
    best of my knowledge, is covered under an appropriate open
    source license and I have the right under that license to
    submit that work with modifications, whether created in whole
    or in part by me, under the same open source license (unless
    I am permitted to submit under a different license), as
    Indicated in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including
    all personal information I submit with it, including my
    sign-off) is maintained indefinitely and may be redistributed
    consistent with this project or the open source license(s)
    involved.
```

We require that every contribution to Firecracker is signed with a Developer
Certificate of Origin. DCO checks are enabled via <https://github.com/apps/dco>,
and your PR will fail CI without it.

Additionally, we kindly ask you to use your real name. We do not accept
anonymous contributors, nor those utilizing pseudonyms. Each commit must include
a DCO which looks like this:

```
Signed-off-by: Jane Smith <jane.smith@email.com>
```

You may type this line on your own when writing your commit messages. However,
if your `user.name` and `user.email` are set in your git config, you can use
`-s` or `--signoff` to add the `Signed-off-by` line to the end of the commit
message automatically.

Forgot to add DCO to a commit? Amend it with `git commit --amend -s`.

[^1]: Performance improvements in non-hot paths are unlikely to be considered
    valuable.
