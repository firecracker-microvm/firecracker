// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::env;
use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::ptr::null;

use vmm_sys_util::syscall::SyscallReturnCode;

use super::{JailerError, to_cstring};

const OLD_ROOT_DIR: &CStr = c"old_root";
const ROOT_DIR: &CStr = c"/";
const CURRENT_DIR: &CStr = c".";

// Enters a new mount namespace that contains only the mount tree at `path`, using
// `open_tree(OPEN_TREE_NAMESPACE)` (Linux 7.0+).
//
// `unshare(CLONE_NEWNS)` copies every mount of the caller's namespace under the global
// namespace lock, only for `pivot_root()` and `umount2()` to throw all but the jail away again.
// On hosts with many mounts, and with many jailers starting at once, that copy is what jail
// creation spends its time on. Here the kernel copies the jail's own mounts and nothing else.
//
// Returns `Ok(false)` if the kernel does not support the flag, in which case nothing was changed
// and the caller falls back to `unshare()` + `pivot_root()`.
fn enter_tree_namespace(path: &Path) -> Result<bool, JailerError> {
    let chroot_dir = to_cstring(path)?;

    // SAFETY: Safe because we provide valid parameters.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            chroot_dir.as_ptr(),
            libc::OPEN_TREE_NAMESPACE
                | libc::OPEN_TREE_CLOEXEC
                | libc::AT_RECURSIVE as libc::c_uint,
        )
    };
    if ret < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            // Kernels before 7.0 reject the unknown flag (or lack open_tree() altogether).
            Some(libc::EINVAL) | Some(libc::ENOSYS) => Ok(false),
            _ => Err(JailerError::OpenTreeNamespace(err)),
        };
    }
    // SAFETY: `ret` is a valid file descriptor that nothing else owns.
    #[allow(clippy::cast_possible_truncation)]
    let mnt_ns = unsafe { OwnedFd::from_raw_fd(ret as libc::c_int) };

    // Joining the namespace also moves our root and current directory to its root, which is the
    // copy of the jail directory.
    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe { libc::setns(mnt_ns.as_raw_fd(), libc::CLONE_NEWNS) })
        .into_empty_result()
        .map_err(JailerError::SetMountNs)?;

    // The copied mounts keep the propagation type of the originals. Make them slaves, as the
    // fallback path does, so nothing mounted inside the jail propagates back to the host.
    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe {
        libc::mount(
            null(),
            ROOT_DIR.as_ptr(),
            null(),
            libc::MS_SLAVE | libc::MS_REC,
            null(),
        )
    })
    .into_empty_result()
    .map_err(JailerError::MountPropagationSlave)?;

    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe { libc::chdir(ROOT_DIR.as_ptr()) })
        .into_empty_result()
        .map_err(JailerError::ChdirNewRoot)?;

    Ok(true)
}

// This uses switching to a new mount namespace + pivot_root(), together with the regular chroot,
// to provide a hardened jail (at least compared to only relying on chroot).
pub fn chroot(path: &Path) -> Result<(), JailerError> {
    // On Linux 7.0+ a single call gives us a mount namespace rooted at the jail directory.
    if enter_tree_namespace(path)? {
        return Ok(());
    }

    // Older kernels: we unshare into a new mount namespace.
    // SAFETY: The call is safe because we're invoking a C library
    // function with valid parameters.
    SyscallReturnCode(unsafe { libc::unshare(libc::CLONE_NEWNS) })
        .into_empty_result()
        .map_err(JailerError::UnshareNewNs)?;

    // Recursively change the propagation type of all the mounts in this namespace to SLAVE, so
    // we can call pivot_root.
    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe {
        libc::mount(
            null(),
            ROOT_DIR.as_ptr(),
            null(),
            libc::MS_SLAVE | libc::MS_REC,
            null(),
        )
    })
    .into_empty_result()
    .map_err(JailerError::MountPropagationSlave)?;

    // We need a CString for the following mount call.
    let chroot_dir = to_cstring(path)?;

    // Bind mount the jail root directory over itself, so we can go around a restriction
    // imposed by pivot_root, which states that the new root and the old root should not
    // be on the same filesystem.
    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe {
        libc::mount(
            chroot_dir.as_ptr(),
            chroot_dir.as_ptr(),
            null(),
            libc::MS_BIND | libc::MS_REC,
            null(),
        )
    })
    .into_empty_result()
    .map_err(JailerError::MountBind)?;

    // Change current dir to the chroot dir, so we only need to handle relative paths from now on.
    env::set_current_dir(path).map_err(JailerError::SetCurrentDir)?;

    // Create the old_root folder we're going to use for pivot_root, using a relative path.
    // SAFETY: The call is safe because we provide valid arguments.
    SyscallReturnCode(unsafe { libc::mkdir(OLD_ROOT_DIR.as_ptr(), libc::S_IRUSR | libc::S_IWUSR) })
        .into_empty_result()
        .map_err(JailerError::MkdirOldRoot)?;

    // We are now ready to call pivot_root. We have to use sys_call because there is no libc
    // wrapper for pivot_root.
    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            CURRENT_DIR.as_ptr(),
            OLD_ROOT_DIR.as_ptr(),
        )
    })
    .into_empty_result()
    .map_err(JailerError::PivotRoot)?;

    // pivot_root doesn't guarantee that we will be in "/" at this point, so switch to "/"
    // explicitly.
    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe { libc::chdir(ROOT_DIR.as_ptr()) })
        .into_empty_result()
        .map_err(JailerError::ChdirNewRoot)?;

    // Umount the old_root, thus isolating the process from everything outside the jail root folder.
    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe { libc::umount2(OLD_ROOT_DIR.as_ptr(), libc::MNT_DETACH) })
        .into_empty_result()
        .map_err(JailerError::UmountOldRoot)?;

    // Remove the no longer necessary old_root directory.
    // SAFETY: Safe because we provide valid parameters.
    SyscallReturnCode(unsafe { libc::rmdir(OLD_ROOT_DIR.as_ptr()) })
        .into_empty_result()
        .map_err(JailerError::RmOldRootDir)
}
