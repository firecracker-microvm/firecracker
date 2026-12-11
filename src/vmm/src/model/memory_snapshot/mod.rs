// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! A model of diff snapshots of guest memory that the balloon and virtio-mem discard pages of.
//!
//! At a snapshot Firecracker classifies each page with [`class`] and writes the result to the
//! memory file: the content of the page, zeros, or nothing.
//!
//! Two properties are checked. After a snapshot, the memory file merged onto the earlier ones
//! holds what the guest reads, and zeros for an unplugged page, like a full snapshot. And a
//! snapshot reads no page that has no memory behind it, which would allocate it.

#[cfg(kani)]
mod proofs;
#[cfg(test)]
pub(crate) mod tests;

use super::guest_memory::{Backing, GuestMemory, HOTPLUGGABLE, PAGES};

/// Number of operations that the proofs and the tests run before the last snapshot. Plugging a
/// plugged slot changes nothing, so shorter sequences are covered too.
const STEPS: usize = 4;

/// What a diff snapshot does with a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Copy,
    Zero,
    /// Write nothing, as the page did not change since the last snapshot.
    Unchanged,
}

/// The rule for one page. With dirty tracking the page is `written` if it is dirty, and without
/// if it is resident. It is `discarded` if a discard freed it since the last snapshot. A page
/// that is both was written after the discard if it is `resident`, and before it if not.
pub(crate) fn class(written: bool, discarded: bool, resident: bool) -> Class {
    match (written, discarded, resident) {
        (true, false, _) | (true, true, true) => Class::Copy,
        (_, true, _) => Class::Zero,
        (false, false, _) => Class::Unchanged,
    }
}

/// A design for diff snapshots. [`Design::CHOSEN`] is what Firecracker does; the proofs show
/// that each of the others breaks the property.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Design {
    /// A discard is recorded.
    pub records_discards: bool,
    /// A page that is both written and discarded is copied only if it is resident.
    pub looks_up_residency: bool,
    /// With dirty tracking on a host with swap, every written page is copied, whether it is
    /// resident or not.
    pub checks_for_swap: bool,
    /// A snapshot writes zeros for the discarded pages of an unplugged slot. Otherwise it skips
    /// the slot, and the records of its pages wait until it is plugged again.
    pub zeroes_unplugged_pages: bool,
    /// A discard that fails is recorded too.
    pub records_failed_discards: bool,
}

impl Design {
    pub(crate) const CHOSEN: Design = Design {
        records_discards: true,
        looks_up_residency: true,
        checks_for_swap: true,
        zeroes_unplugged_pages: true,
        records_failed_discards: false,
    };
}

/// Something that happens to the microVM. Pages are indices below [`PAGES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) enum Op {
    /// The guest or a device writes `value` to `page`.
    Write {
        page: u8,
        /// The value, 1 or 2.
        value: u8,
    },
    /// The balloon discards `page`, which frees its backing pages.
    Discard { page: u8 },
    /// A discard covering only part of a huge page, which Firecracker zeroes by writing.
    DiscardPart { page: u8 },
    /// A discard of `page` that reports a failure, after freeing its backing pages or not.
    FailedDiscard {
        page: u8,
        /// Whether the backing pages were freed.
        freed: bool,
    },
    /// The guest reads `page`.
    Read { page: u8 },
    /// The host swaps `page` out.
    SwapOut { page: u8 },
    /// virtio-mem unplugs the hotpluggable slot, which discards its pages.
    Unplug,
    /// virtio-mem plugs the hotpluggable slot.
    Plug,
    /// A diff snapshot. One that `fails` puts its records back, except the dirty bit of a page
    /// that its lookup found freed.
    Snapshot {
        /// Whether the snapshot fails.
        fails: bool,
    },
}

impl Op {
    /// Whether the page and value are in range.
    pub(crate) fn is_valid(self) -> bool {
        let page_ok = |page: u8| usize::from(page) < PAGES;
        match self {
            Op::Write { page, value } => page_ok(page) && (1..=2).contains(&value),
            Op::Discard { page }
            | Op::DiscardPart { page }
            | Op::FailedDiscard { page, .. }
            | Op::Read { page }
            | Op::SwapOut { page } => page_ok(page),
            Op::Unplug | Op::Plug | Op::Snapshot { .. } => true,
        }
    }

    fn page(self) -> Option<usize> {
        match self {
            Op::Write { page, .. }
            | Op::Discard { page }
            | Op::DiscardPart { page }
            | Op::FailedDiscard { page, .. }
            | Op::Read { page }
            | Op::SwapOut { page } => Some(usize::from(page)),
            Op::Unplug | Op::Plug | Op::Snapshot { .. } => None,
        }
    }
}

/// A microVM, what Firecracker records about it, and the memory file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Model {
    pub memory: GuestMemory,
    /// Whether Firecracker tracks dirty pages.
    pub tracks_dirty_pages: bool,
    /// How Firecracker takes diff snapshots.
    pub design: Design,
    /// Whether the hotpluggable slot is plugged.
    pub plugged: bool,
    /// The dirty bit of each page, with dirty tracking.
    dirty: [bool; PAGES],
    /// The pages that a discard freed since the last snapshot.
    discarded: [bool; PAGES],
    /// The memory file, which is the base snapshot with every diff since merged onto it in order.
    pub file: [u8; PAGES],
    /// A snapshot read a page that had no memory behind it.
    pub read_unbacked_page: bool,
}

impl Model {
    /// A microVM with `memory`, before any diff snapshot of it.
    pub(crate) fn new(memory: GuestMemory, tracks_dirty_pages: bool, design: Design) -> Self {
        Self {
            file: memory.base,
            memory,
            tracks_dirty_pages,
            design,
            plugged: true,
            dirty: [false; PAGES],
            discarded: [false; PAGES],
            read_unbacked_page: false,
        }
    }

    /// Applies `op`, which must be valid. The guest cannot reach an unplugged page.
    pub(crate) fn step(&mut self, op: Op) {
        debug_assert!(op.is_valid());
        if op.page().is_some_and(|page| !self.is_plugged(page)) {
            return;
        }
        match op {
            Op::Write { page, value } => {
                let page = usize::from(page);
                self.memory.write(page, value);
                self.record_write(page);
            }
            Op::Discard { page } => self.discard(usize::from(page)),
            Op::DiscardPart { page } => {
                let page = usize::from(page);
                if self.memory.backing == Backing::SmallPages {
                    self.discard(page);
                } else {
                    self.memory.write(page, 0);
                    self.record_write(page);
                }
            }
            Op::FailedDiscard { page, freed } => {
                let page = usize::from(page);
                if freed {
                    self.memory.free(page);
                }
                if self.design.records_failed_discards {
                    self.record_discard(page);
                }
            }
            Op::Read { page } => self.memory.fault_in(usize::from(page)),
            Op::SwapOut { page } => self.memory.swap_out(usize::from(page)),
            Op::Unplug => {
                if self.plugged {
                    for page in HOTPLUGGABLE {
                        self.discard(page);
                    }
                    self.plugged = false;
                }
            }
            Op::Plug => self.plugged = true,
            Op::Snapshot { fails: true } => self.fail_snapshot(),
            Op::Snapshot { fails: false } => self.snapshot(),
        }
    }

    /// Whether the memory file holds what the guest reads. An unplugged page was freed, so it
    /// counts as zeros, which is what a full snapshot holds for it.
    pub(crate) fn file_matches_guest(&self) -> bool {
        (0..PAGES).all(|page| self.file[page] == self.memory.guest_reads(page))
    }

    fn is_plugged(&self, page: usize) -> bool {
        self.plugged || !HOTPLUGGABLE.contains(&page)
    }

    fn record_write(&mut self, page: usize) {
        if self.tracks_dirty_pages {
            self.dirty[page] = true;
        }
    }

    fn discard(&mut self, page: usize) {
        self.memory.free(page);
        if self.design.records_discards {
            self.record_discard(page);
        }
    }

    fn record_discard(&mut self, page: usize) {
        for page in self.memory.backing_pages(page) {
            self.discarded[page] = true;
        }
    }

    fn copies_all_written(&self) -> bool {
        self.tracks_dirty_pages
            && (!self.design.looks_up_residency
                || self.design.checks_for_swap && self.memory.host_has_swap)
    }

    /// The lookup runs before the memory file is written, and removes the pages it finds freed
    /// from the dirty pages that are put back.
    fn fail_snapshot(&mut self) {
        if !self.tracks_dirty_pages || self.copies_all_written() {
            return;
        }
        for page in 0..PAGES {
            let freed = self.discarded[page] && !self.memory.resident(page);
            self.dirty[page] &= !freed;
        }
    }

    /// Firecracker classifies every page, writes the memory file and clears the records. Reading
    /// a page for the file faults it in. An unplugged page cannot be read, so it is never copied.
    fn snapshot(&mut self) {
        let copies_all_written = self.copies_all_written();
        for page in 0..PAGES {
            let resident = self.memory.resident(page);
            let written = if self.tracks_dirty_pages {
                self.dirty[page]
            } else {
                resident
            };
            self.dirty[page] = false;
            if !self.is_plugged(page) && !self.design.zeroes_unplugged_pages {
                continue;
            }
            match class(
                written && self.is_plugged(page),
                self.discarded[page],
                resident || copies_all_written,
            ) {
                Class::Copy => {
                    self.read_unbacked_page |= !self.memory.pages[page].allocated;
                    self.memory.fault_in(page);
                    self.file[page] = self.memory.guest_reads(page);
                }
                Class::Zero => self.file[page] = 0,
                Class::Unchanged => (),
            }
            self.discarded[page] = false;
        }
    }
}
