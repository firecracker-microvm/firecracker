# GDB Debugging with Firecracker

**The GDB feature is not for production use.**

Firecracker supports debugging the guest kernel via GDB remote serial protocol.
This allows us to connect GDB to the firecracker process and step through debug
the guest kernel.

## Prerequisites

Firstly, to enable GDB debugging we need to compile Firecracker with the `gdb`
feature enabled, this will enable the necessary components for the debugging
process.

To build firecracker with the `gdb` feature enabled we run:

```bash
cargo build --features "gdb"
```

Secondly, we need to compile a kernel with specific features enabled for
debugging to work. The key config options to enable are:

```
CONFIG_FRAME_POINTER=y
CONFIG_DEBUG_INFO=y
```

On AArch64, boot Firecracker with the kernel's `arch/arm64/boot/Image` and load
the unstripped `vmlinux` from the same build in GDB. Use
`CONFIG_ARM64_64K_PAGES=y` for a 64 KiB guest kernel or
`CONFIG_ARM64_4K_PAGES=y` for a 4 KiB guest kernel. If the kernel uses address
randomization, boot with `nokaslr` or relocate the symbols in GDB to match the
running kernel.

For GDB debugging the `gdb_socket_path` option under `machine-config` should be
set. When using the API the socket address must be set before instance start.

In this example we set the address to `/tmp/gdb.socket` in the config file:

```
{
  ...
  "machine-config": {
    ...
    "gdb_socket_path": "/tmp/gdb.socket"
    ...
  }
  ...
}
```

Using the API the socket address can be configured before boot like so:

```
sudo curl -X PATCH --unix-socket "${API_SOCKET}" \
  --data "{
    \"gdb_socket_path\": \"/tmp/gdb.socket\"
  }" "http://localhost/machine-config"
```

## Starting Firecracker with GDB

With all the prerequisites in place you can now start firecracker ready to
connect to GDB. When you start the firecracker binary now you'll notice it'll be
blocked waiting for the GDB connection. This is done to allow us to set
breakpoints before the boot process begins.

With Firecracker running and waiting for GDB we are now able to start GDB and
connect to Firecracker. You may need to set the permissions of your GDB socket
E.g. `/tmp/gdb.socket` to `0666` before connecting.

An example of the steps taken to start GDB, load the symbols and connect to
Firecracker:

1. Start the GDB process, you can attach the symbols by appending the kernel
   blob, for example here `vmlinux`

   ```bash
   gdb vmlinux
   ```

1. When GDB has started set the target remote to `/tmp/gdb.socket` to connect to
   Firecracker

   ```bash
   (gdb) target remote /tmp/gdb.socket
   ```

With these steps completed you'll now see GDB has stopped at the entry point
ready for us to start inserting breakpoints and debugging.

## Notes

### Software breakpoints before the MMU is enabled

On AArch64, Firecracker interprets debugger memory addresses as guest physical
addresses while the selected vCPU's EL1 MMU is disabled. Kernel symbols normally
refer to virtual addresses. Use a hardware breakpoint at `start_kernel` and
continue to it before setting software breakpoints by symbol.

```bash
> hbreak start_kernel
> c
```

### Pausing Firecracker while it's running

While Firecracker is running you can pause vcpu 1 by pressing `Ctrl+C` which
will stop the vcpu and allow you to set breakpoints or inspect the current
location.

### Halting execution of GDB and Firecracker

To end the debugging session and shut down Firecracker you can run the `exit`
command in the GDB session which will terminate both.

## Known limitations

- The multi-core scheduler can in some cases cause issues with GDB, this can be
  mitigated by setting these kernel config values:

  ```
    CONFIG_SCHED_MC=n
    CONFIG_SCHED_MC_PRIO=n
  ```

- Currently we support a limited subset of cpu registers for get and set
  operations, if more are required feel free to contribute.

- On AArch64, with the EL1 MMU enabled, Firecracker walks the selected vCPU's
  `TTBR1_EL1` kernel tables with 4 KiB or 64 KiB granules. The walk supports
  little-endian 64-bit page and block descriptors, 25- to 48-bit virtual address
  widths, and physical address sizes up to 48 bits. Debugger memory reads and
  writes translate each 4 KiB chunk independently.

- AArch64 userspace addresses (`TTBR0_EL1`), 16 KiB granules, and extended
  address and descriptor formats are unsupported.
