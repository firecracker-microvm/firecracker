// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! A page-level model of guest memory, as Firecracker sees it through its mapping.

use std::ops::Range;

pub(crate) const PAGES: usize = 4;

/// The pages of the hotpluggable slot. The others are always plugged.
pub(crate) const HOTPLUGGABLE: Range<usize> = 2..4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) enum Backing {
    /// Anonymous memory or a shmem memfd. The host can swap its pages out.
    SmallPages,
    /// hugetlbfs. Pages come in pairs (one huge page) and are never swapped out.
    HugePages,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Page {
    /// The page has memory behind it. Otherwise it reads as zero, or as the base if `unloaded`.
    pub allocated: bool,
    /// The page was swapped out. It is still allocated, but not resident.
    pub swapped: bool,
    /// After a lazy restore, the page has not been loaded from the base snapshot yet.
    pub unloaded: bool,
    /// The data of the page, meaningful when it is allocated. 0 stands for a page of zeros.
    pub content: u8,
}

/// The pages of guest memory, and the base snapshot that unloaded pages are loaded from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuestMemory {
    pub backing: Backing,
    /// Whether the host has swap space.
    pub host_has_swap: bool,
    pub pages: [Page; PAGES],
    /// The base snapshot that unloaded pages are loaded from.
    pub base: [u8; PAGES],
}

impl GuestMemory {
    /// Guest memory of a booted microVM. No page is allocated, and all read as zero.
    pub(crate) fn booted(backing: Backing, host_has_swap: bool) -> Self {
        Self {
            backing,
            host_has_swap,
            pages: [Page::default(); PAGES],
            base: [0; PAGES],
        }
    }

    /// Guest memory of a microVM restored lazily from `base`. No page is loaded yet.
    pub(crate) fn restored(backing: Backing, host_has_swap: bool, base: [u8; PAGES]) -> Self {
        let unloaded = Page {
            unloaded: true,
            ..Page::default()
        };
        Self {
            backing,
            host_has_swap,
            pages: [unloaded; PAGES],
            base,
        }
    }

    /// The pages that back `page`: itself, or its huge page.
    pub(crate) fn backing_pages(&self, page: usize) -> [usize; 2] {
        match self.backing {
            Backing::SmallPages => [page, page],
            Backing::HugePages => [page & !1, page | 1],
        }
    }

    /// What the guest reads from `page`.
    pub(crate) fn guest_reads(&self, page: usize) -> u8 {
        let p = &self.pages[page];
        match (p.allocated, p.unloaded) {
            (true, _) => p.content,
            (false, true) => self.base[page],
            (false, false) => 0,
        }
    }

    /// An access to `page` faults its backing pages in. An unloaded page is loaded from the base,
    /// a freed one is filled with zeros, and a swapped out one is swapped in.
    pub(crate) fn fault_in(&mut self, page: usize) {
        for page in self.backing_pages(page) {
            let base = self.base[page];
            let p = &mut self.pages[page];
            if !p.allocated {
                p.content = if p.unloaded { base } else { 0 };
                p.allocated = true;
                p.unloaded = false;
            }
            p.swapped = false;
        }
    }

    /// The guest, or a device, writes `value` to `page`.
    pub(crate) fn write(&mut self, page: usize, value: u8) {
        self.fault_in(page);
        self.pages[page].content = value;
    }

    /// A discard frees the backing pages of `page`. They read as zero after, and are never loaded
    /// from the base again.
    pub(crate) fn free(&mut self, page: usize) {
        for page in self.backing_pages(page) {
            self.pages[page] = Page::default();
        }
    }

    /// The host swaps `page` out, if it can.
    pub(crate) fn swap_out(&mut self, page: usize) {
        let p = &mut self.pages[page];
        if self.host_has_swap && self.backing == Backing::SmallPages && p.allocated {
            p.swapped = true;
        }
    }

    /// Whether mincore on Firecracker's mapping reports `page` as resident.
    pub(crate) fn resident(&self, page: usize) -> bool {
        let p = &self.pages[page];
        p.allocated && !p.swapped
    }
}
