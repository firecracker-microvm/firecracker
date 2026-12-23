# Guest panic reporting with pvpanic

> [!NOTE]
>
> The pvpanic device is not available in a
> [Nitro Sandbox](nitro-sandboxes/README.md). Configuring one is rejected at
> `InstanceStart`.

Firecracker provides an optional MMIO pvpanic device on KVM microVMs. It uses
the register interface from the
[QEMU pvpanic specification](https://www.qemu.org/docs/master/specs/pvpanic.html),
allowing a guest driver to report a kernel panic to the host.

## Configuration

Enable the device before boot with `PUT /pvpanic`:

```sh
curl --unix-socket /tmp/firecracker.socket -X PUT \
  -H 'Content-Type: application/json' \
  -d '{"panic_action":"pause"}' http://localhost/pvpanic
```

The supported `panic_action` values are:

| Action  | Behavior on a reported panic                      |
| ------- | ------------------------------------------------- |
| `none`  | Report the panic without pausing guest execution. |
| `pause` | Report the panic and pause the microVM.           |

An empty object `{}` enables the device with `none`. This action does **not**
disable the device.

For configuration-file boot, add the following entry to the full microVM JSON:

```json
{
  "pvpanic": {"panic_action": "pause"}
}
```

Omitting `pvpanic`, or setting it to `null` in the full configuration, leaves
the device disabled. Repeated pre-boot PUT requests replace the configuration.
`PUT /pvpanic` is rejected after boot or successful snapshot load, including
while the microVM is paused. There is no runtime action update, hotplug or
DELETE operation. `GET /vm/config` reports `pvpanic: null` when disabled and the
effective action object when enabled.

## Guest requirements and discovery

Linux supports MMIO pvpanic devices from 5.0. Configure kernels with the driver
as follows:

- 5.0 to 5.12: `CONFIG_PVPANIC=y`.
- From 5.13: `CONFIG_PVPANIC=y` and `CONFIG_PVPANIC_MMIO=y`.

The driver can also be built as a module, which must be loaded before expecting
panic reports. Vendor kernels may backport changes; check the actual driver and
configuration rather than relying only on the version number.

On x86_64, discovery requires guest ACPI support: Firecracker exposes `QEMU0001`
under `_SB_.PVPN` with an MMIO resource. On aarch64, discovery uses the FDT
compatible string `qemu,pvpanic-mmio`. When enabled, the device is mapped at a
fixed 4 KiB MMIO page immediately below the PCI MMCONFIG region, outside the
32-bit PCI MMIO window advertised to the guest. The device is a single-byte
register at offset 0 of that page; accesses outside that byte are ignored.

## Host notification and pause behavior

The first `PANICKED` event successfully signaled to the VMM produces one
`Guest kernel panicked` warning, sets `vmm.guest_panic_count` to 1 and attempts
to flush metrics. Configure a [metrics output](metrics.md) to receive that
metric. It is a 0/1 latch, not a cumulative panic count, and metrics
serialization does not reset it. Further `PANICKED` writes to that device
instance are ignored. A failed eventfd notification does not consume the
allowance or request a pause. If a panic notification races an API `Pause` or an
immediate guest exit (for example `panic=-1` with `none`), Firecracker drains
the pending eventfd once vCPUs stop so the warning and metric are recorded
immediately rather than delayed until `Resume` or lost on shutdown.

The first `CRASH_LOADED` event logs an info message and sets
`vmm.guest_crash_loaded_count` to 1 without setting `vmm.guest_panic_count` or
pausing the guest, regardless of the configured action. Further `CRASH_LOADED`
writes to that device instance are ignored. Like `vmm.guest_panic_count`,
`vmm.guest_crash_loaded_count` is a 0/1 latch emitted on periodic or explicit
metrics flushes and before VM exit. This event does not consume the `PANICKED`
reporting allowance, so a crash kernel that later panics can still report
`PANICKED`. If a write contains both known panic bits, `PANICKED` takes
precedence.

A Linux guest with a crash kernel loaded reports `CRASH_LOADED` instead of
`PANICKED`. The driver emits it from the panic notifier chain, and by default
`panic()` enters the crash kernel before that chain runs. A kdump guest
therefore sends no pvpanic event for that panic unless it boots with
`crash_kexec_post_notifiers`. Do not rely on `CRASH_LOADED` from guests that
omit that option.

For `pause`, the panicking vCPU completes its MMIO access and requests a
self-pause; the eventfd notifies the VMM to coordinate pausing all vCPUs. The
VMM marks the microVM Paused after the vCPU pause operation succeeds. If pausing
fails, Firecracker logs an error and leaves the microVM to the orchestrator
rather than stopping it (the panic warning and metric are already reported). The
handoff is asynchronous: this does not atomically freeze all vCPUs and I/O at
the instant the register is written. Because the panicking vCPU stops inside the
panic notifier chain (before remaining notifiers, `kmsg_dump()` and
`console_flush_on_panic()`), the serial log can miss the tail of the panic
output (such as `Kernel Offset:`, `Rebooting in ...` or buffered lines) and kmsg
dumpers such as `pstore` do not run until the microVM is resumed.

In API mode, once paused, the main loop serves API requests instead of polling
device and periodic metrics events. This does not guarantee that all background
I/O workers stop atomically. `GET /`, `GET /vm/config`, `FlushMetrics`, snapshot
creation and Resume remain available. Panic reporting is guest-controlled (any
guest kernel code can write `PANICKED`), so `pause` should be paired with
monitoring the metric or log to detect the Paused state, capture a
[snapshot](snapshotting/snapshot-support.md#creating-snapshots) if needed, and
resume or terminate the microVM. Firecracker does not automatically write a dump
or snapshot on panic.

With the default boot arguments (`reboot=k panic=1`), the guest resets about a
second after reporting the panic under `none`, or about a second after Resume
under `pause`, causing Firecracker to exit with status 0 like on any guest
reboot. Resuming a panicked microVM does not recover the guest; it only lets
`panic()` finish, so take any snapshot before resuming.

In `--no-api` mode, a panic-induced pause parks the main loop and leaves the
Firecracker process alive. There is no API Resume or snapshot creation endpoint
in that mode; an external supervisor must monitor the metric or log and
terminate the process when appropriate.

## Snapshot restore

The snapshot stores the configured `panic_action` and whether the guest had
already reported a panic (`panicked`). Restore registers the device at its fixed
MMIO page, creates a new notification eventfd and preserves `panicked`: a
snapshot taken before a panic remains armed, while a snapshot taken after a
panic stays disarmed. When loading a snapshot taken after a panic into a fresh
Firecracker process, `vmm.guest_panic_count` starts at 0, no warning is logged
on load, the saved `panicked` state is preserved across subsequent snapshots,
and resuming lets the guest continue and finish its panic path (for example
rebooting under `panic=1`).

By default, `PUT /snapshot/load` preserves the saved action. To replace it, add
an optional override to the load request:

```json
{
  "snapshot_path": "/snapshot",
  "mem_backend": {"backend_type": "File", "backend_path": "/memory"},
  "resume_vm": false,
  "pvpanic_override": {"panic_action": "none"}
}
```

Omitting `pvpanic_override`, or providing `null`, preserves the saved action.
The override must be an object with an explicit `panic_action`; `{}` is invalid.
It changes only an existing device's action and is rejected with HTTP 400 if the
snapshot has no pvpanic device. It cannot create or remove a device.

The action is replaced before device restoration and guest execution, including
when `resume_vm` is true. The original snapshot file is unchanged. A
subsequently created snapshot saves the effective action and the preserved
`panicked` state. `GET /vm/config` reports the effective action after load, and
pre-boot PUT configuration is no longer allowed even when the restored microVM
has not yet resumed.
