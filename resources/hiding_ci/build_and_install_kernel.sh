#!/bin/bash
# Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

# fail if we encounter an error, uninitialized variable or a pipe breaks
set -eu -o pipefail

check_root() {
  # We need sudo privileges to install the kernel
  if [ "$(id -u)" -ne 0 ]; then
    echo "To install, this script must be run as root or with sudo privileges"
    exit 1
  fi
}

check_userspace() {
  # Currently this script only works on Ubuntu and AL2023
  if grep -qi 'ubuntu' /etc/os-release; then
    USERSPACE="UBUNTU"
    return 0
  fi

  if grep -qi 'al2023' /etc/os-release; then
    USERSPACE="AL2023"
    return 0
  fi

  echo "This script currently only works on Ubuntu and Amazon Linux 2023."
  exit 1
}

install_build_deps() {
  case $USERSPACE in
    "UBUNTU")
	    apt-get update && apt-get install -y make bsdmainutils flex yacc bison bc xz-utils libelf-dev elfutils libssl-dev
	    ;;
    "AL2023")
	    yum -y groupinstall "Development Tools"
	    yum -y install make openssl-devel dkms
	    ;;
  esac
}

tidy_up() {
  # Some cleanup after we are done
  echo "Cleaning up.."
  cd $START_DIR
  rm -rf $TMP_BUILD_DIR
}

confirm() {
  if [[ "$*" == *"--no-install"* ]]; then
    echo "Not installing new kernel."

    if [[ "$*" == *"--tidy"* ]]; then
      tidy_up
    fi

    exit 0
  fi

  if [[ "$*" == *"--install"* ]]; then
    return 0
  fi

  while true; do
    read -p "Do you want to install the new kernel? (y/n) " yn
    case $yn in
    [Yy]*) return 0 ;;
    [Nn]*)
      echo "Exiting..."
      exit 1
      ;;
    *) echo "Please answer yes or no." ;;
    esac
  done
}

apply_patch_file() {
  echo "Applying patch:" $(basename $1)

  git apply --allow-empty $1
}

apply_patch_or_series() {
  case "$1" in
  *.patch) apply_patch_file $1 ;;
  *) echo "Skipping non-patch file" $1 ;;
  esac
}

apply_all_patches() {
  if [ ! -d "$1" ]; then
    echo "Not a directory: $1"
    return
  fi

  echo "Applying all patches in $1"

  for f in $1/*; do
    if [ -d $f ]; then
      apply_all_patches $f
    else
      apply_patch_or_series $f
    fi
  done
}

check_new_config() {
  if [[ -e "/boot/config-$KERNEL_VERSION" ]]; then
    return 0;
  fi

  echo "Storing new config in /boot/config-$KERNEL_VERSION"
  cp .config /boot/config-$KERNEL_VERSION
}

check_override_presence() {
  # Build the effective set of overrides across all override files. Later files
  # win, so resolving the last value per CONFIG_* key avoids false failures when
  # a variant deliberately overrides a base value (e.g. base X=y, variant X=n).
  declare -A effective
  local f line key
  for f in "${CONFIG_OVERRIDE_FILES[@]}"; do
    while IFS= read -r line; do
      [ -z "$line" ] && continue
      case "$line" in \#*) continue ;; esac
      key="${line%%=*}"
      effective["$key"]="$line"
    done <"$f"
  done

  for line in "${effective[@]}"; do
    if ! grep -Fxq "$line" .config; then
      echo "Missing config: $line"
      exit 1
    fi
  done

  echo "All overrides correctly applied.."
}

ubuntu_update_boot() {
  echo "Update initramfs"
  update-initramfs -c -k $KERNEL_VERSION
  echo "Updating GRUB..."
  update-grub
}

al2023_update_boot() {
  echo "Installing ENA driver for AL2023"
  $START_DIR/install_ena.sh $KERNEL_VERSION $START_DIR/dkms.conf

  # Just ensure we are back in the build dir
  cd $TMP_BUILD_DIR

  echo "Creating the new ram disk"
  dracut --kver $KERNEL_VERSION -f -v

  # This varies from x86 and ARM so capture what was generated
  # We add the || true here due to the fact that we have pipefail enabled
  # this causes a non 0 exit when ls cant find vmlinux or vmlinux
  VM_LINUX_LOCATION=$(ls /boot/vmlinu{x,z}-$KERNEL_VERSION 2>/dev/null | head -n1 || true)

  echo "Updating GRUB..."
  grubby --grub2 --add-kernel $VM_LINUX_LOCATION \
    --title="Secret Hiding" \
    --initrd=/boot/initramfs-$KERNEL_VERSION.img --copy-default
  grubby --set-default $VM_LINUX_LOCATION
}

update_boot_config() {
  case "$USERSPACE" in
  UBUNTU) ubuntu_update_boot ;;
  AL2023) al2023_update_boot ;;
  *)
    echo "Unknown userspace"
    exit 1
    ;;
  esac
}

list_variants() {
  for d in "$START_DIR"/kernels/*/; do
    [ -d "$d" ] && basename "$d"
  done
}

die_with_variants() {
  echo "$1" >&2
  echo "Available variants:" >&2
  list_variants | sed 's/^/  - /' >&2
  exit 1
}

check_userspace
install_build_deps

START_DIR=$(pwd)

# Separate the variant selector (first positional arg) from the --flags. The
# flags are forwarded verbatim to `confirm`, so the variant name can never be
# mistaken for an --install/--no-install/--tidy flag.
VARIANT=""
FLAGS=()
KVM_SELFTESTS=0
for arg in "$@"; do
  case "$arg" in
  --kvm-selftests) KVM_SELFTESTS=1 ;;
  --*) FLAGS+=("$arg") ;;
  *)
    if [ -z "$VARIANT" ]; then
      VARIANT="$arg"
    else
      echo "Unexpected extra argument: $arg" >&2
      exit 1
    fi
    ;;
  esac
done

# Default to the sole variant if exactly one exists, otherwise require a choice.
if [ -z "$VARIANT" ]; then
  mapfile -t _variants < <(list_variants)
  if [ "${#_variants[@]}" -eq 1 ]; then
    VARIANT="${_variants[0]}"
    echo "No variant specified; defaulting to the only one: $VARIANT"
  else
    die_with_variants "No variant specified and multiple are available."
  fi
fi

VARIANT_DIR="$START_DIR/kernels/$VARIANT"
[ -d "$VARIANT_DIR" ] || die_with_variants "Unknown variant '$VARIANT'."

echo "Building kernel variant: $VARIANT"

# Repository URL: per-variant override falls back to the shared root default.
if [ -f "$VARIANT_DIR/kernel_url" ]; then
  KERNEL_URL=$(cat "$VARIANT_DIR/kernel_url")
else
  KERNEL_URL=$(cat "$START_DIR/kernel_url")
fi

# Commit hash and patches are per-variant.
[ -f "$VARIANT_DIR/kernel_commit_hash" ] ||
  die_with_variants "Variant '$VARIANT' is missing kernel_commit_hash."
KERNEL_COMMIT_HASH=$(cat "$VARIANT_DIR/kernel_commit_hash")
KERNEL_PATCHES_DIR="$VARIANT_DIR/linux_patches"

# Config overrides: shared base first, then optional per-variant file on top.
# Order matters: merge_config.sh -m applies later files over earlier ones.
CONFIG_OVERRIDE_FILES=("$START_DIR/base_config")
if [ -f "$VARIANT_DIR/config_overrides" ]; then
  CONFIG_OVERRIDE_FILES+=("$VARIANT_DIR/config_overrides")
fi

if [ "$KVM_SELFTESTS" -eq 1 ]; then
  CONFIG_OVERRIDE_FILES+=("$START_DIR/kvm_selftests.config")
fi

TMP_BUILD_DIR=$(mktemp -d -t kernel-build-XXXX)

cd $TMP_BUILD_DIR

echo "Cloning kernel repository into" $TMP_BUILD_DIR

# We checkout the repository that way to make it as
# small and fast as possible
git init
git remote add origin $KERNEL_URL
git fetch --depth 1 origin $KERNEL_COMMIT_HASH
git checkout FETCH_HEAD

# Apply our patches on top
apply_all_patches $KERNEL_PATCHES_DIR

echo "Making kernel config ready for build"
# We use olddefconfig to automatically pull in the
# config from the AMI and update to the newest
# defaults
make olddefconfig

# Disable the ubuntu keys
scripts/config --disable SYSTEM_TRUSTED_KEYS
scripts/config --disable SYSTEM_REVOCATION_KEYS

# Apply our config overrides on top of the config (base first, variant on top)
scripts/kconfig/merge_config.sh -m .config "${CONFIG_OVERRIDE_FILES[@]}"

check_override_presence

# We run this again to default options now changed by
# the disabling of the ubuntu keys
make olddefconfig

echo "Building kernel this may take a while"
make -s -j $(nproc)
echo "Building kernel modules"
make modules -s -j $(nproc)
echo "Kernel build complete!"

KERNEL_VERSION=$(KERNELVERSION=$(make -s kernelversion) ./scripts/setlocalversion)

echo "New kernel version:" $KERNEL_VERSION

if [ "$KVM_SELFTESTS" -eq 1 ]; then
  "$START_DIR/run_kvm_selftests.sh" "$TMP_BUILD_DIR" "$START_DIR/../../test_results/kvm-selftests/$VARIANT"
fi

# Make sure a user really wants to install this kernel
# Forward only the --flags, never the variant selector.
confirm "${FLAGS[@]}"

check_root

echo "Installing kernel modules..."
make INSTALL_MOD_STRIP=1 modules_install
echo "Installing kernel..."
make INSTALL_MOD_STRIP=1 install

# Without installkernel, `make install` on x86 writes /boot/vmlinuz with no
# version, but dracut and the grubby call below expect a versioned name.
if [[ $(uname -m) == x86_64 && ! -x /sbin/installkernel && ! -x ~/bin/installkernel ]]; then
  mv /boot/vmlinuz /boot/vmlinuz-$KERNEL_VERSION
  mv /boot/System.map /boot/System.map-$KERNEL_VERSION
fi

update_boot_config

check_new_config

echo "Kernel built and installed successfully!"

tidy_up
