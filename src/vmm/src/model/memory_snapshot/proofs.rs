// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use super::{Design, Model, Op, STEPS};
use crate::model::guest_memory::{Backing, GuestMemory};

/// What the property assumes away: a discard that frees memory but fails, and swap on the host
/// of a microVM without dirty tracking.
#[derive(Clone, Copy)]
struct Allowed {
    freeing_failed_discards: bool,
    swap_without_dirty_tracking: bool,
}

const ASSUMED: Allowed = Allowed {
    freeing_failed_discards: false,
    swap_without_dirty_tracking: false,
};

fn any_memory() -> GuestMemory {
    if kani::any() {
        GuestMemory::restored(kani::any(), kani::any(), kani::any())
    } else {
        GuestMemory::booted(kani::any(), kani::any())
    }
}

/// Runs any `STEPS` valid operations, then a snapshot, and checks the memory file.
fn check(mut model: Model, allowed: Allowed) {
    kani::assume(
        allowed.swap_without_dirty_tracking
            || model.tracks_dirty_pages
            || !model.memory.host_has_swap,
    );
    for _ in 0..STEPS {
        let op: Op = kani::any();
        kani::assume(op.is_valid());
        kani::assume(
            allowed.freeing_failed_discards || !matches!(op, Op::FailedDiscard { freed: true, .. }),
        );
        model.step(op);
    }
    model.step(Op::Snapshot { fails: false });
    kani::cover!();
    assert!(model.file_matches_guest());
}

#[kani::proof]
#[kani::unwind(5)]
fn diff_snapshots_match_guest_memory() {
    check(
        Model::new(any_memory(), kani::any(), Design::CHOSEN),
        ASSUMED,
    );
}

/// A discard is not a write, so nothing else tells a snapshot that the page changed.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(5)]
fn without_recording_discards_old_data_survives() {
    let design = Design {
        records_discards: false,
        ..Design::CHOSEN
    };
    check(Model::new(any_memory(), kani::any(), design), ASSUMED);
}

/// A page that was discarded, written and then swapped out is not resident, like one that was
/// written and then discarded.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(5)]
fn without_the_swap_check_a_swapped_page_is_zeroed() {
    let design = Design {
        checks_for_swap: false,
        ..Design::CHOSEN
    };
    let memory = GuestMemory::booted(Backing::SmallPages, true);
    check(Model::new(memory, true, design), ASSUMED);
}

/// Without dirty tracking, a swapped out page is taken for one that was never written.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(5)]
fn without_dirty_tracking_swapped_pages_are_missed() {
    let allowed = Allowed {
        swap_without_dirty_tracking: true,
        ..ASSUMED
    };
    let memory = GuestMemory::booted(Backing::SmallPages, true);
    check(Model::new(memory, false, Design::CHOSEN), allowed);
}

/// A full snapshot holds zeros for an unplugged slot, so a diff snapshot that skips the slot
/// keeps its old data until it is plugged again.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(5)]
fn skipping_an_unplugged_slot_keeps_old_data() {
    let design = Design {
        zeroes_unplugged_pages: false,
        ..Design::CHOSEN
    };
    check(Model::new(any_memory(), kani::any(), design), ASSUMED);
}

/// A page that a failed discard did not free and a restore has not loaded yet is not resident,
/// so a record of it writes zeros over the base.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(5)]
fn recording_a_failed_discard_zeroes_unloaded_pages() {
    let design = Design {
        records_failed_discards: true,
        ..Design::CHOSEN
    };
    check(Model::new(any_memory(), kani::any(), design), ASSUMED);
}

/// A discard that frees memory but fails is not recorded, so old data survives in its pages.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(5)]
fn a_failed_discard_that_freed_memory_leaves_old_data() {
    let allowed = Allowed {
        freeing_failed_discards: true,
        ..ASSUMED
    };
    check(
        Model::new(any_memory(), kani::any(), Design::CHOSEN),
        allowed,
    );
}

/// Runs any `STEPS` valid operations and a snapshot, and checks that no snapshot read a page
/// with no memory behind it. A failed discard is left out, since one that freed memory leaves a
/// dirty page with none.
fn check_reads(mut model: Model) {
    for _ in 0..STEPS {
        let op: Op = kani::any();
        kani::assume(op.is_valid() && !matches!(op, Op::FailedDiscard { .. }));
        model.step(op);
    }
    model.step(Op::Snapshot { fails: false });
    kani::cover!();
    assert!(!model.read_unbacked_page);
}

#[kani::proof]
#[kani::unwind(5)]
fn diff_snapshots_read_no_freed_page() {
    let model = Model::new(any_memory(), kani::any(), Design::CHOSEN);
    kani::assume(!(model.tracks_dirty_pages && model.memory.host_has_swap));
    check_reads(model);
}

/// A page that was written and then discarded is dirty, so a snapshot reads it back.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(5)]
fn without_the_residency_lookup_a_snapshot_reads_freed_pages() {
    let design = Design {
        looks_up_residency: false,
        ..Design::CHOSEN
    };
    check_reads(Model::new(any_memory(), true, design));
}

/// With dirty tracking on a host with swap, a snapshot reads every dirty page.
#[kani::proof]
#[kani::should_panic]
#[kani::unwind(5)]
fn with_swap_a_snapshot_reads_freed_pages() {
    let memory = GuestMemory::booted(Backing::SmallPages, true);
    check_reads(Model::new(memory, true, Design::CHOSEN));
}
