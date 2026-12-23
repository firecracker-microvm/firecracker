# Backing Guest Memory by Huge Pages

> [!NOTE]
>
> Huge pages do not apply to a [Nitro Sandbox](nitro-sandboxes/README.md): its
> guest memory is donated by the Nitro Enclaves driver, so `huge_pages` is
> rejected at `InstanceStart`.

Firecracker supports three modes for the `huge_pages` field of `PUT` or `PATCH`
requests to the `/machine-config` endpoint:

- `None` (default): Uses the host's default page size (typically 4K) with no
  huge page behavior.
- `Transparent`: Uses `madvise(MADV_HUGEPAGE)` to request transparent huge pages
  for guest memory. Guest memory size must be a multiple of 2MB.
- `2M`: Backs guest memory by 2MB hugetlbfs pages.

## Transparent Huge Pages (THP)

Setting `huge_pages` to `Transparent` enables transparent huge pages for guest
memory via `madvise(MADV_HUGEPAGE)`. This allows the kernel to opportunistically
back guest memory with huge pages without requiring a pre-allocated hugetlbfs
pool.

Note that while traditional THP uses PMD-sized pages (2MB on x86_64), the actual
THP size depends on the CPU architecture. Modern kernels also support
"multi-size THP" (mTHP), which can allocate pages in various power-of-2 sizes
between the base page size and PMD size (e.g. 16K, 32K, 64K). Firecracker
requires guest memory size to be a multiple of 2MB regardless of the THP size
used by the host kernel.

Limitations:

- When vhost-user-blk devices are in use, or a
  [memory backend](snapshotting/shared-memfd.md) is configured, guest memory is
  memfd-backed (shared memory). THP for shared/shmem memory is controlled
  separately from anonymous memory via
  `/sys/kernel/mm/transparent_hugepage/shmem_enabled` and may not be enabled by
  default. Refer to the [Linux Documentation on shmem THP][thp_shmem_docs] for
  details on how to configure it.
- THP does not integrate with UFFD; no transparent huge pages will be allocated
  during userfault-handling while resuming from a snapshot. With `SharedMemfd`
  on hosts before Linux 6.4, `khugepaged` can also zero pages the handler has
  not populated yet; see
  [the shared memfd document](snapshotting/shared-memfd.md#huge-pages).

Please refer to the [Linux Documentation][thp_docs] for more information.

## Hugetlbfs (2M)

Setting `huge_pages` to `2M` backs guest memory by 2MB hugetlbfs pages. This can
bring performance improvements for specific workloads, due to less TLB
contention and less overhead during virtual->physical address resolution. It can
also help reduce the number of KVM_EXITS required to rebuild extended page
tables post snapshot restore, as well as improve boot times (by up to 50% as
measured by Firecracker's
[boot time performance tests](../tests/integration_tests/performance/test_boottime.py))

Using hugetlbfs requires the host running Firecracker to have a pre-allocated
pool of 2M pages. Should this pool be too small, Firecracker may behave
erratically or receive the `SIGBUS` signal. This is because Firecracker uses the
`MAP_NORESERVE` flag when mapping guest memory. This flag means the kernel will
not try to reserve sufficient hugetlbfs pages at the time of the `mmap` call,
trying to claim them from the pool on-demand. For details on how to manage this
pool, please refer to the [Linux Documentation][hugetlbfs_docs].

### Huge Pages and Snapshotting

The `huge_pages` field on `PUT /snapshot/load` selects the page configuration
for the restored microVM. `Snapshot` reuses the configuration serialized in the
snapshot and is the default when the field is omitted. `None` uses the host's
default memory-mapping behavior, while `Transparent` and `2M` select their
corresponding huge page configurations.

Explicit `2M` hugetlbfs pages require a page fault handler (`Uffd` or
`SharedMemfd`), so combining `2M` with file-backed restore returns an error.
`Transparent` is accepted with UFFD, although UFFD may limit the effectiveness
of transparent huge pages.

A file-backed restore maps the memory file `MAP_PRIVATE`, and the kernel does
not back a private file mapping with transparent huge pages. With `Transparent`,
Firecracker therefore maps the 2MB-aligned runs of holes in the memory file as
anonymous memory advised for THP, so the guest's first write there can be backed
by a huge page. Pages that hold data stay file-backed at 4K. This applies
without asking for it at load: `huge_pages` defaults to the snapshot's value, so
a microVM booted with `Transparent` and restored from a sparse memory file gets
it. A few things follow from that:

- It only helps if the memory file is sparse. A Full snapshot writes every page,
  zeros included (apart from unplugged virtio-mem slots, which are skipped),
  while a Diff snapshot leaves the pages it skips as holes. A Full snapshot can
  be made sparse afterwards, e.g. with `fallocate --dig-holes`. A preallocated
  memory file is treated as dense and gets no huge pages.
- To keep the number of mappings bounded, a fragmented memory file only gets its
  largest 1024 runs of holes mapped anonymously.
- Nothing else may write to the memory file after the load. A hole mapped
  anonymously no longer reads from the file, so a later write to that part of
  the file never reaches the guest. Firecracker writing a snapshot of the same
  microVM there (a Full snapshot to the same path, or a Diff merged in place) is
  fine, as it writes the guest's own content.
- A whole 2MB block the guest gives back through the balloon device is backed
  by a huge page again as soon as the guest reuses a page of it, as on a booted
  microVM.
- A Full snapshot of the restored microVM writes the zeros back as data, so the
  next restore from it is dense again, and a Diff snapshot without dirty page
  tracking counts a whole 2MB block once one page in it has been touched.

When restoring snapshots via UFFD, Firecracker will send the configured page
size (in bytes) for each memory region as part of the initial handshake, as
described in our documentation on
[UFFD-assisted snapshot-restore](snapshotting/handling-page-faults-on-snapshot-resume.md).

## Known Limitations

Enabling dirty page tracking for hugepage memory negates the performance
benefits of using huge pages. This is because KVM will unconditionally establish
guest page tables at 4K granularity if dirty page tracking is enabled, even if
the host uses huge mappings.

The traditional balloon cannot free hugetlbfs memory. A huge page can only be
freed whole, but Linux guests inflate the traditional balloon at most 1 MiB at a
time. Firecracker zeroes the inflated pages rather than freeing them. If the
huge page holding an inflated page was not backed yet, zeroing takes it from the
pool, so inflating can increase host memory use. Use free page hinting or free
page reporting instead. Free page reporting needs the guest to report ranges of
at least 2 MiB, which Linux guests do by default. See the
[balloon documentation](ballooning.md#security-disclaimer) for details.

Freeing anonymous hugetlbfs memory needs a host kernel of 5.18 or later. Older
kernels, such as 5.10, reject `MADV_DONTNEED` on hugetlbfs mappings, so
Firecracker cannot free this memory on those hosts. Hugetlbfs memory shared with
vhost-user devices or a [memory backend](snapshotting/shared-memfd.md) is not
affected, because Firecracker frees it with `MADV_REMOVE`.

[hugetlbfs_docs]: https://docs.kernel.org/admin-guide/mm/hugetlbpage.html
[thp_docs]: https://www.kernel.org/doc/html/next/admin-guide/mm/transhuge.html#hugepages-in-tmpfs-shmem
[thp_shmem_docs]: https://www.kernel.org/doc/html/latest/admin-guide/mm/transhuge.html#shmem-internal-tmpfs
