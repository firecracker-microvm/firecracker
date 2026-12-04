// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::tests_outside_test_module)]

use vm_memory::GuestAddress;
use vmm::arch::host_page_size;
use vmm::mem_backend::Handshake;
use vmm::vmm_config::machine_config::HugePageConfig;
use vmm_sys_util::tempdir::TempDir;

const CHILD_ENV: &str = "FC_TEST_HOST_PAGE_SIZE_OVERRIDE";
const FAKE_HOST_PAGE_SIZE: usize = 64 * 1024;
const CHILD_OK: &str = "FAKE_HOST_PAGE_SIZE_CHECK_OK";

const FAKE_SYSCONF_C: &str = r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>

static long (*real_sysconf)(int) = 0;

long sysconf(int name) {
    if (!real_sysconf) {
        real_sysconf = dlsym(RTLD_NEXT, "sysconf");
    }
    if (name == _SC_PAGESIZE || name == _SC_PAGE_SIZE) {
        return 65536;
    }
    return real_sysconf(name);
}
"#;

fn check_fault_page_size_on_64k_host() {
    assert_eq!(host_page_size(), FAKE_HOST_PAGE_SIZE);
    for huge_pages in [HugePageConfig::None, HugePageConfig::Transparent] {
        assert_eq!(huge_pages.page_size(), FAKE_HOST_PAGE_SIZE);
    }
    // Hugetlbfs still uses its explicit 2 MiB page size.
    assert_eq!(HugePageConfig::Hugetlbfs2M.page_size(), 2 * 1024 * 1024);

    println!("{CHILD_OK}");
}

fn check_handshake_page_size_fields() {
    let regions = [(GuestAddress(0), 2 * host_page_size())];
    let guest_memory =
        vmm::vstate::memory::anonymous(&regions, false, HugePageConfig::None).unwrap();

    for huge_pages in [
        HugePageConfig::None,
        HugePageConfig::Transparent,
        HugePageConfig::Hugetlbfs2M,
    ] {
        let handshake = Handshake::new(guest_memory.iter(), huge_pages);
        let mapping = &handshake.regions[0];
        assert_eq!(mapping.page_size, huge_pages.page_size());
        #[allow(deprecated)]
        let page_size_kib = mapping.page_size_kib;
        assert_eq!(page_size_kib, huge_pages.page_size());
    }
}

#[test]
fn test_uffd_handshake_uses_host_page_size() {
    // Overriding sysconf in this process is not enough: `host_page_size()` caches its value,
    // and the test harness may already have initialized it. Re-run this check in a child with
    // an LD_PRELOAD shim that makes the host look like it has 64 KiB base pages.
    if std::env::var_os(CHILD_ENV).is_some() {
        check_fault_page_size_on_64k_host();
        return;
    }

    let tmp_dir = TempDir::new().unwrap();
    let c_path = tmp_dir.as_path().join("fake_sysconf.c");
    let so_path = tmp_dir.as_path().join("libfake_sysconf.so");
    std::fs::write(&c_path, FAKE_SYSCONF_C).unwrap();
    let output = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&so_path)
        .arg(&c_path)
        .arg("-ldl")
        .output()
        .expect("failed to invoke cc to build the sysconf override");
    assert!(
        output.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "test_uffd_handshake_uses_host_page_size",
            "--nocapture",
        ])
        .env("LD_PRELOAD", &so_path)
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains(CHILD_OK),
        "the child did not run the page size check"
    );

    check_handshake_page_size_fields();
}
