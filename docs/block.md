# Using the Firecracker Virtio-block Device

> [!NOTE]
>
> Virtio-block devices also work in a
> [Nitro Sandbox](nitro-sandboxes/README.md). In a confidential sandbox a drive
> additionally accepts `dmb_size_mib`; see
> [DMB size](nitro-sandboxes/features.md#dmb-size).

### Kernel config

- Guest kernel config has: `CONFIG_VIRTIO_BLK=y`

To confirm that the block device is exposed to the guest, run the following
inside the guest:

```bash
ls /sys/class/block/
```

and confirm that a `vd<x>` entry (e.g. `vda`, `vdb`) exists for each drive
attached to the microVM.

Example guest kernel configuration that Firecracker uses in its CI can be found
[here](../resources/guest_configs/).

## Firecracker Virtio-block

Firecracker implements the
[virtio-blk device model](https://docs.oasis-open.org/virtio/virtio/v1.2/cs01/virtio-v1.2-cs01.html#x1-2740002)
as defined by the VirtIO specification. Each drive is backed by a file (or a
block device) on the host and exposed to the guest as a `/dev/vd<x>` device.

Drives are attached before the microVM boots via the `/drives/{drive_id}` API
endpoint or configured through the config file. The first drive marked as
`is_root_device` becomes `/dev/vda` in the guest; the remaining drives appear in
the order they were configured.

Host IO is performed either synchronously (via blocking `read`/`write`/`fsync`
system calls) or asynchronously (via `io_uring`). The engine is selectable per
drive; see [IO Engine](#io-engine).

## Setting up the Virtio-block Device

A drive requires at minimum a `drive_id`, a `path_on_host` and the
`is_root_device` flag:

```bash
curl --unix-socket /tmp/firecracker.socket -i \
  -X PUT 'http://localhost/drives/rootfs' \
  -H 'Accept: application/json' \
  -H 'Content-Type: application/json' \
  -d '{
      "drive_id": "rootfs",
      "path_on_host": "./rootfs.ext4",
      "is_root_device": true,
      "is_read_only": false
  }'
```

The equivalent block in a JSON configuration file will look like this:

```json
"drives": [
    {
        "drive_id": "rootfs",
        "path_on_host": "./rootfs.ext4",
        "is_root_device": true,
        "is_read_only": false
    }
]
```

The `path_on_host` must be readable (and writable, when `is_read_only` is
`false`) by the Firecracker process.

## Configuration Options

### Caching Strategy

The `cache_type` field on a drive controls whether guest flush requests are
honoured by the host. Two values are accepted:

- `Unsafe` (default) — the device does not advertise `VIRTIO_BLK_F_FLUSH`. Guest
  flushes are ignored.
- `Writeback` — the device advertises `VIRTIO_BLK_F_FLUSH`. Each guest flush
  translates into an `fsync` on the backing file.

See [block-caching.md](api_requests/block-caching.md) for more information.

### IO Engine

The `io_engine` field selects the host-side IO backend:

- `Sync` (default) — blocking `read`/`write` syscalls.
- `Async` — `io_uring`-based, supports multiple in-flight requests. Requires
  host kernel >= 5.10.51. Currently in **developer preview**.

See [block-io-engine.md](api_requests/block-io-engine.md) for more information.

### Threaded Mode and Multiqueue

By default, Firecracker processes block requests on the VMM thread and exposes
one queue for each drive. Set `num_queues` to process requests on dedicated host
worker threads instead: Firecracker exposes that number of queues to the guest
and creates one worker thread for each of them. Worker threads support both the
`Sync` and `Async` IO engines. This moves block processing off the VMM thread,
and a value greater than `1` enables virtio-blk multiqueue so requests from
separate queues are processed in parallel.

> [!NOTE]
>
> Setting `num_queues` to `1` is not the same as omitting it. In both cases the
> guest sees a single queue, but with `num_queues` set to `1` the queue is
> processed on a dedicated worker thread, while omitting it keeps the queue on
> the shared VMM thread.

The queue count cannot exceed the configured vCPU count. Firecracker also
rejects a machine configuration update that would reduce the vCPU count below an
existing drive's queue count.

Firecracker creates a worker thread for each configured queue, including queues
that the guest does not use. All queues share the drive's rate limiter, so its
limits apply to the total traffic for the drive.

Each worker thread is named `fc_q<index>_<drive_id>`, for example `fc_q0_data`.
Linux limits thread names to 15 bytes, so longer names are truncated in tools
that read the kernel thread name (`top`, `ps`, `perf`, ...). The queue index
comes first so truncation applies to the end of the `drive_id`. Drives whose
`drive_id` share a long prefix might still collide. Firecracker logs keep the
full name. To keep names distinct across drives, use a `drive_id` of at most 9
bytes when using up to 10 queues, and at most 8 bytes for more than 10 queues.

The following configuration creates a drive with 4 queues and 4 worker threads:

```json
{
    "drive_id": "data",
    "path_on_host": "./data.ext4",
    "is_root_device": false,
    "is_read_only": false,
    "num_queues": 4
}
```

The microVM must have at least 4 vCPUs before Firecracker accepts this drive. If
a custom seccomp filter is used, it must include the `blk_worker` thread
category described in the
[seccompiler documentation](seccompiler.md#json-file-format).

### Read-only Devices

Setting `is_read_only` to `true` causes Firecracker to open the backing file
`O_RDONLY` and tell the guest to mark the device as read-only as well.

### Direct IO

Setting `direct_io` to `true` causes Firecracker to open the backing file with
`O_DIRECT`, bypassing the host page cache for both reads and writes. This is
supported for both the `Sync` and `Async` IO engines on `Raw` virtio-block
drives (it is not supported for `Vmdk` images or `vhost-user-block` devices).

When `direct_io` is enabled:

- The backing filesystem or block device must support `O_DIRECT` (for example,
  `tmpfs` does not).
- Guest I/O offsets, lengths, and memory buffers must satisfy the host
  filesystem or block device's `O_DIRECT` alignment requirements. For host block
  devices, Firecracker automatically queries and exposes the device's logical
  block size (`blk_size`); for regular files, set `blk_size` explicitly if the
  host filesystem requires a larger alignment than 512 bytes.
- Because the host page cache is bypassed, small unbuffered writes and repeated
  reads are not served from the host page cache.

### Discard

The `discard` field enables the `VIRTIO_BLK_F_DISCARD` feature for a drive.
Discard is disabled by default and is available only for writable drives that
use the `Sync` IO engine. See [block-discard.md](api_requests/block-discard.md)
for configuration details and backend behavior.

### Rate Limiting

The optional `rate_limiter` field caps IO bandwidth and/or request rate:

```json
"rate_limiter": {
    "bandwidth": {
        "size": 1048576,
        "one_time_burst": 0,
        "refill_time": 1000
    },
    "ops": {
        "size": 500,
        "one_time_burst": 0,
        "refill_time": 1000
    }
}
```

`bandwidth` limits bytes/s; `ops` limits requests/s. `size` is the bucket
capacity, `refill_time` the refill interval in milliseconds, `one_time_burst` a
one-shot allowance available at boot.

### Logical Block Size

Firecracker always enables the `VIRTIO_BLK_F_BLK_SIZE` feature which allows the
user to configure the logical block size. The value used in the configuration is
picked in the following order:

1. If the user set the optional `blk_size` field on the drive, that value is
   used.
1. Otherwise, if the backing file is a **host block device** and **no
   [topology](#block-topology) is set**, Firecracker queries the kernel for its
   logical sector size and uses that value instead.
1. Otherwise Firecracker uses default of **512 bytes**, which matches the
   virtio-blk default.

Users can override the default with the optional `blk_size` field on the drive:

```json
"blk_size": 4096
```

The value must be a positive power of two and within a range acceptable to the
kernel (typically [512..4096]). The guest kernel will check this value during
device initialization. Advertising a larger logical block size (e.g. `4096`)
forces the guest to submit all reads and writes aligned to that size.

> [!NOTE]
>
> `blk_size` is also the unit in which every field of the
> [Block Topology](#block-topology) config is expressed. Changing this value
> changes how the guest scales `physical_block_exp`, `min_io_size` and
> `opt_io_size` — see the next section.

### Block Topology

Firecracker always advertises the `VIRTIO_BLK_F_TOPOLOGY` feature to the guest.
All four topology fields are on the wire in units of the
[logical block size](#logical-block-size) (`blk_size`, 512 B by default). The
guest kernel then computes:

- `physical_block_size = blk_size << physical_block_exp`
- `minimum_io_size     = blk_size * min_io_size`
- `optimal_io_size     = blk_size * opt_io_size`

and exposes those values under `/sys/block/vd<x>/queue/`.

#### How topology values are chosen

The values placed in the config space are picked in the following order:

1. If the user set the optional `topology` field on the drive (see below), those
   values are used.
1. Otherwise, if the backing file is a **host block device** and **no
   [blk_size](#logical-block-size) is set**, Firecracker derives
   `physical_block_exp`, `min_io_size` and `opt_io_size` from the kernel. Each
   byte value is divided by the device's logical sector size to convert bytes
   into wire units. `alignment_offset` is always reported as `0`.
1. Otherwise (regular file, or obtaining values from the kernel fails)
   Firecracker falls back to a fixed set of defaults, described next.

#### Default values

Values below assume the default `blk_size` of 512 B; the byte figures scale with
`blk_size` if it is overridden.

```
physical_block_exp: 0    # guest will default to physical size of 512
alignment_offset:   0
min_io_size:        0    # guest keeps its own default (no hint)
opt_io_size:        128  # 128 *  512 B  = 64 KiB optimal I/O
```

#### Overriding via configuration

Users can overwrite the defaults by setting the optional `topology` field:

```json
"topology": {
    "physical_block_exp": 3,
    "alignment_offset": 0,
    "min_io_size": 8,
    "opt_io_size": 128
}
```

> [!NOTE]
>
> Specifying values as `0` makes the guest use its own defaults

#### Deriving values from a host block device

For a block-device backing this reproduces what Firecracker computes
automatically; the same math is useful when configuring `topology` by hand for a
file-backed drive that should mirror a particular disk. Values can be read from
the host `/sys/block/<name>/queue/` directory; `alignment_offset` will be at the
top level of the block device (`/sys/block/<name>/alignment_offset`):

| Sysfs path (bytes)                    | Topology field       | Wire units (`blk_size` blocks)          |
| ------------------------------------- | -------------------- | --------------------------------------- |
| `queue/logical_block_size`            | -                    | -                                       |
| `queue/physical_block_size`           | `physical_block_exp` | `log2(physical / logical)`              |
| `queue/minimum_io_size`               | `min_io_size`        | `minimum_io_size / logical_block_size`  |
| `queue/optimal_io_size`               | `opt_io_size`        | `optimal_io_size / logical_block_size`  |
| `alignment_offset` (device top-level) | `alignment_offset`   | `alignment_offset / logical_block_size` |

For example, if the backing device is `/dev/nvme0n1`:

```console
# for attr in queue/logical_block_size queue/physical_block_size \
              queue/minimum_io_size    queue/optimal_io_size    \
              alignment_offset; do
      printf '%-30s %s\n' "$attr" "$(cat /sys/block/nvme0n1/$attr)"
  done
queue/logical_block_size       512
queue/physical_block_size      4096
queue/minimum_io_size          4096
queue/optimal_io_size          65536
alignment_offset               0
```

These values can be converted to the `topology` options:

```json
"topology": {
    "physical_block_exp": 3,
    "alignment_offset": 0,
    "min_io_size": 8,
    "opt_io_size": 128
}
```

> [!NOTE]
>
> If **either** `blk_size` or `topology` options are set during configuration,
> the automatic deduction of these values from the kernel is not performed. This
> is done to remove ambiguity when these options are configured.

## Updating a Drive at Runtime

A `PATCH /drives/{drive_id}` request can change the `path_on_host` and/or
`rate_limiter` of an existing virtio drive. See
[patch-block.md](api_requests/patch-block.md) for more information.

> [!NOTE]
>
> Patching a block device does not change the configured `blk_size` or
> `topology` fields.

## Examples

### Root device from a file

```bash
curl --unix-socket ${socket} -i \
     -X PUT "http://localhost/drives/rootfs" \
     -H "Content-Type: application/json" \
     -d '{
         "drive_id": "rootfs",
         "path_on_host": "./rootfs.ext4",
         "is_root_device": true,
         "is_read_only": false
     }'
```

### Read-only scratch drive with `Writeback` caching and `Async` engine

```bash
curl --unix-socket ${socket} -i \
     -X PUT "http://localhost/drives/scratch" \
     -H "Content-Type: application/json" \
     -d '{
         "drive_id": "scratch",
         "path_on_host": "./dummy.ext4",
         "is_root_device": false,
         "is_read_only": true,
         "cache_type": "Writeback",
         "io_engine": "Async"
     }'
```

### Drive with a 1 MiB/s bandwidth cap and 500 ops/s

```bash
curl --unix-socket ${socket} -i \
     -X PUT "http://localhost/drives/throttled" \
     -H "Content-Type: application/json" \
     -d '{
         "drive_id": "throttled",
         "path_on_host": "./dummy.ext4",
         "is_root_device": false,
         "is_read_only": false,
         "rate_limiter": {
             "bandwidth": { "size": 1048576, "one_time_burst": 0, "refill_time": 1000 },
             "ops":       { "size": 500,     "one_time_burst": 0, "refill_time": 1000 }
         }
     }'
```

### Drive with custom topology values

```bash
curl --unix-socket ${socket} -i \
     -X PUT "http://localhost/drives/data" \
     -H "Content-Type: application/json" \
     -d '{
         "drive_id": "data",
         "path_on_host": "./dummy.ext4",
         "is_root_device": false,
         "is_read_only": false,
         "topology": {
             "physical_block_exp": 3,
             "alignment_offset": 0,
             "min_io_size": 8,
             "opt_io_size": 128
         }
     }'
```

### Booting from a PARTUUID

```bash
curl --unix-socket ${socket} -i \
     -X PUT "http://localhost/drives/rootfs" \
     -H "Content-Type: application/json" \
     -d '{
         "drive_id": "rootfs",
         "path_on_host": "./disk.img",
         "is_root_device": true,
         "is_read_only": false,
         "partuuid": "0eaa91a0-01"
     }'
```

The guest's kernel command line must reference `root=PARTUUID=<value>`.

## Known Limitations

- The `Async` IO engine is in [developer preview](RELEASE_POLICY.md) — see the
  [threat sections](api_requests/block-io-engine.md#developer-preview-status)
  before enabling it in production.
- The guest-visible capacity is snapshotted at boot from `stat` on the backing
  file. Extending the file on the host does not grow the guest device until the
  drive is patched (see
  [Updating a Drive at Runtime](#updating-a-drive-at-runtime)).
