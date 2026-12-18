# Creating Custom rootfs and kernel Images

## Creating a Linux kernel Image

### Manual compilation

Currently, on x86_64 Firecracker supports uncompressed ELF (`vmlinux`) kernel
images as well as `bzImage` images, while on aarch64 it supports PE formatted
(`Image`) images. On x86_64 the image format is detected automatically.

> [!NOTE]
>
> On x86_64, `bzImage` support is provided for compatibility; `vmlinux` is
> recommended. A `bzImage` is compressed and is decompressed by the guest at
> boot, which costs additional boot time and guest memory (and therefore host
> memory) compared to booting the equivalent uncompressed `vmlinux`.
>
> A [Nitro Sandbox](nitro-sandboxes/README.md) is the exception: it boots
> through UEFI, so on x86_64 it requires an EFI-stub `bzImage` and cannot boot a
> `vmlinux`. See its
> [guest kernel requirements](nitro-sandboxes/getting-started.md#guest-kernel).

On x86_64, an ELF `vmlinux` built with `CONFIG_PVH=y` is booted in
[PVH direct boot mode](pvh.md) instead of the Linux boot protocol.

Here's a quick step-by-step guide to building your own kernel that Firecracker
can boot:

1. Get the Linux source code:

   ```bash
   git clone https://github.com/torvalds/linux.git linux.git
   cd linux.git
   ```

1. Check out the Linux version you want to build (e.g. we'll be using v4.20
   here):

   ```bash
   git checkout v4.20
   ```

1. You will need to configure your Linux build. You can start from our
   recommended [guest kernel configurations](../resources/guest_configs/) by
   copying the relevant one to `.config` (under the Linux sources dir). You can
   make interactive config adjustments using:

   ```bash
   make menuconfig
   ```

> [!NOTE]
>
> There are many ways of building a kernel config file, other than `menuconfig`.
> You are free to use whichever one you choose.

1. Build the kernel image:

   ```bash
   arch=$(uname -m)
   if [ "$arch" = "x86_64" ]; then
        make vmlinux
   elif [ "$arch" = "aarch64" ]; then
        make Image
   fi
   ```

   On x86_64 you can alternatively build a `bzImage` (`make bzImage`), which
   Firecracker also supports; it is produced under `./arch/x86/boot/bzImage`.

1. Upon a successful build, you can find the kernel image under `./vmlinux` (for
   x86) or `./arch/arm64/boot/Image` (for aarch64).

For a list of currently supported kernel versions, check out the
[kernel support policy](kernel-policy.md).

### Use the provided recipe

The kernel images used in our CI to test Firecracker's features are obtained by
running the script `resources/rebuild.sh`.

Users can build those locally by running:

```bash
./tools/devtool build_ci_artifacts kernels
```

This will build all versions that we currently use in our CI. `kernels`
subcommand allows passing a specific kernel version to build. For example:

```bash
./tools/devtool build_ci_artifacts kernels 6.1
```

will build only the 6.1 kernel.

Currently supported kernel versions are: `5.10`, `5.10-no-acpi` (same as 5.10
but without ACPI support), `6.1` and `6.18`.

After the command finishes, the kernels along with the corresponding KConfig
used will be stored under `resources/$(uname -m)`.

### Additional ARM64 kernels with 64 KiB pages

On an aarch64 build host, the default kernel build also produces additional
Linux 6.1 and 6.18 kernels with 64 KiB base pages. To build either variant:

```bash
./tools/devtool build_ci_artifacts kernels 6.1-64k
./tools/devtool build_ci_artifacts kernels 6.18-64k
./tools/devtool stage_ci_artifacts kernels
```

The images are named `vmlinux-6.1.<patch>-64k` and `vmlinux-6.18.<patch>-64k`,
with matching `.config` files. The `debug/` directory contains the debug variant
and its separate debuginfo. The build merges
`resources/guest_configs/64k-aarch64.config` after the regular ARM64
configuration and verifies that `CONFIG_ARM64_64K_PAGES=y` was selected. The
usual 4 KiB kernels are still built when building all kernels.

Integration tests can select these images using
`@pin_guest_kernel(GUEST_KERNELS_64K)` from `framework.artifacts`, or use
`GUEST_KERNELS_64K_DEBUG` when debug information is needed. The `GuestKernel`
object exposes `page_size` in bytes. The default test catalogues include both
4 KiB and 64 KiB kernels on aarch64, and only 4 KiB kernels on x86_64. Tests
pinned to `GUEST_KERNELS_DEFAULT` or `GUEST_KERNELS_DEFAULT_DEBUG` select both
available page sizes of the default kernel release. Version-specific and ACPI
catalogues retain those restrictions while including both page sizes. These
test artefacts do not extend the supported configurations in
the [kernel support policy](kernel-policy.md).

The test helpers default to 512 MiB of RAM for 64 KiB guests and 256 MiB
for 4 KiB guests. Explicit memory requests retain their specified values.
Memory-intensive tests can scale their budgets with
`guest_kernel.scale_memory_mib()`.

When staging 64 KiB kernels, the setup script also creates writable
`*-64k.ext4` root filesystems with 64 KiB blocks and matching SSH keys.
Tests select these images for writable 64 KiB guests. Separate 4 KiB ext4
images remain available for 4 KiB guests, and squashfs images are shared.
Matching filesystem blocks to guest pages allows ext4 DAX mounts.

After these artefacts are published to the CI bucket, the existing
`./tools/devtool download_ci_artifacts` command downloads them alongside the
other kernels. Until then, build and stage them locally as shown above.

## Creating a Linux rootfs Image

A rootfs image is just a file system image, that hosts at least an init system.
For instance, our getting started guide uses an ext4 filesystem image. Note
that, whichever file system you choose to use, support for it will have to be
compiled into the kernel, so it can be mounted at boot time.

Alternatively, Firecracker can boot the guest from an initrd instead of a root
block device; see [Creating and using an initrd](initrd.md).

In order to obtain an ext4 image that you can use with Firecracker, you have the
following options:

### Manual build

1. Prepare a properly-sized file. We'll use 50MiB here, but this depends on how
   much data you'll want to fit inside:

   ```bash
   dd if=/dev/zero of=rootfs.ext4 bs=1M count=50
   ```

1. Create an empty file system on the file you created:

   ```bash
   mkfs.ext4 rootfs.ext4
   ```

You now have an empty EXT4 image in `rootfs.ext4`, so let's prepare to populate
it. First, you'll need to mount this new file system, so you can easily access
its contents:

```bash
mkdir /tmp/my-rootfs
sudo mount rootfs.ext4 /tmp/my-rootfs
```

The minimal init system would be just an ELF binary, placed at `/sbin/init`. The
final step in the Linux boot process executes `/sbin/init` and expects it to
never exit. More complex init systems build on top of this, providing service
configuration files, startup / shutdown scripts for various services, and many
other features.

For the sake of simplicity, let's set up an Alpine-based rootfs, with OpenRC as
an init system. To that end, we'll use the official Docker image for Alpine
Linux:

1. First, let's start the Alpine container, bind-mounting the EXT4 image created
   earlier, to `/my-rootfs`:

   ```bash
   docker run -it --rm -v /tmp/my-rootfs:/my-rootfs alpine
   ```

1. Then, inside the container, install the OpenRC init system, and some basic
   tools:

   ```bash
   apk add openrc
   apk add util-linux
   ```

1. And set up userspace init (still inside the container shell):

   ```bash
   # Set up a login terminal on the serial console (ttyS0):
   ln -s agetty /etc/init.d/agetty.ttyS0
   echo ttyS0 > /etc/securetty
   rc-update add agetty.ttyS0 default

   # Make sure special file systems are mounted on boot:
   rc-update add devfs boot
   rc-update add procfs boot
   rc-update add sysfs boot

   # Then, copy the newly configured system to the rootfs image:
   for d in bin etc lib root sbin usr; do tar c "/$d" | tar x -C /my-rootfs; done

   # The above command may trigger the following message:
   # tar: Removing leading "/" from member names
   # However, this is just a warning, so you should be able to
   # proceed with the setup process.

   for dir in dev proc run sys var; do mkdir /my-rootfs/${dir}; done

   # All done, exit docker shell.
   exit
   ```

1. Finally, unmount your rootfs image:

   ```bash
   sudo umount /tmp/my-rootfs
   ```

### Use the provided recipe

The disk images used in our CI to test Firecracker's features are obtained by
using the recipe (in a Ubuntu 22.04 host):

```bash
./tools/devtool build_ci_artifacts rootfs
```

The images resulting using this method are minimized Ubuntu 22.04. Feel free to
adjust the script(s) to suit your use case.

You should now have a rootfs image (`ubuntu-22.04.ext4`), that you can boot with
Firecracker.

## Creating FreeBSD rootfs and kernel Images

Here's a quick step-by-step guide to building a FreeBSD rootfs and kernel that
Firecracker can boot:

1. Boot a FreeBSD system. In EC2, the
   [FreeBSD 13 Marketplace image](https://aws.amazon.com/marketplace/pp/prodview-ukzmy5dzc6nbq)
   is a good option; you can also use weekly snapshot AMIs published by the
   FreeBSD project. (Firecracker support is in FreeBSD 14 and later, so you'll
   need FreeBSD 13 or later to build it.)

   The build will require about 50 GB of disk space, so size the disk
   appropriately.

1. Log in to the FreeBSD system and become root. If using EC2, you'll want to
   ssh in as `ec2-user` with your chosen SSH key and then `su` to become root.

1. Install git and check out the FreeBSD src tree:

   ```sh
   pkg install -y git
   git clone https://git.freebsd.org/src.git /usr/src
   ```

   Firecracker support is available since FreeBSD 14.0 (released November 2023).

1. Build FreeBSD:

   ```sh
   make -C /usr/src buildworld buildkernel KERNCONF=FIRECRACKER
   make -C /usr/src/release firecracker DESTDIR=`pwd`
   ```

You should now have a rootfs `freebsd-rootfs.bin` and a kernel
`freebsd-kern.bin` in the current directory (or elsewhere if you change the
`DESTDIR` value) that you can boot with Firecracker. Note that the FreeBSD
rootfs generated in this manner is somewhat minimized compared to "stock"
FreeBSD; it omits utilities which are only relevant on physical systems (e.g.,
utilities related to floppy disks, USB devices, and some network interfaces) and
also debug files and the system compiler.
