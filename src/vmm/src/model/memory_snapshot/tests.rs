// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use super::{Design, Model, Op, STEPS};
use crate::model::guest_memory::{Backing, GuestMemory, PAGES};

/// A base snapshot whose pages hold data, so that keeping old data is visible.
const BASE: [u8; PAGES] = [1, 2, 1, 2];

/// Every operation, with or without the failed discards that free memory and those that do not.
fn all_ops(freeing_failed_discards: bool, other_failed_discards: bool) -> Vec<Op> {
    let mut ops = vec![
        Op::Snapshot { fails: false },
        Op::Snapshot { fails: true },
        Op::Unplug,
        Op::Plug,
    ];
    for page in 0..u8::try_from(PAGES).unwrap() {
        ops.extend([
            Op::Discard { page },
            Op::DiscardPart { page },
            Op::Read { page },
            Op::SwapOut { page },
            Op::Write { page, value: 1 },
            Op::Write { page, value: 2 },
        ]);
        if freeing_failed_discards {
            ops.push(Op::FailedDiscard { page, freed: true });
        }
        if other_failed_discards {
            ops.push(Op::FailedDiscard { page, freed: false });
        }
    }
    ops
}

/// Every starting microVM with or without dirty tracking: both backings, booted or restored,
/// with and without swap. Swap without dirty tracking is left out unless asked for.
fn all_models(
    design: Design,
    tracks_dirty_pages: bool,
    swap_without_dirty_tracking: bool,
) -> Vec<Model> {
    let mut models = Vec::new();
    for backing in [Backing::SmallPages, Backing::HugePages] {
        for host_has_swap in [false, true] {
            if host_has_swap && !tracks_dirty_pages && !swap_without_dirty_tracking {
                continue;
            }
            for memory in [
                GuestMemory::booted(backing, host_has_swap),
                GuestMemory::restored(backing, host_has_swap, BASE),
            ] {
                models.push(Model::new(memory, tracks_dirty_pages, design));
            }
        }
    }
    models
}

/// A sequence of `ops`, followed by a snapshot, after which `holds` is false, if there is one.
fn counterexample(models: &[Model], ops: &[Op], holds: fn(&Model) -> bool) -> Option<Vec<Op>> {
    let mut sequence = vec![0; STEPS];
    loop {
        for model in models {
            let mut model = model.clone();
            for &op in &sequence {
                model.step(ops[op]);
            }
            model.step(Op::Snapshot { fails: false });
            if !holds(&model) {
                return Some(sequence.iter().map(|&op| ops[op]).collect());
            }
        }
        let i = sequence.iter().position(|&op| op + 1 < ops.len())?;
        sequence[i] += 1;
        sequence[..i].fill(0);
    }
}

fn mismatch(models: &[Model]) -> Option<Vec<Op>> {
    counterexample(models, &all_ops(false, true), Model::file_matches_guest)
}

#[test]
fn test_diff_snapshots_match_guest_memory() {
    for tracks_dirty_pages in [false, true] {
        let models = all_models(Design::CHOSEN, tracks_dirty_pages, false);
        assert_eq!(mismatch(&models), None);
    }
}

#[test]
fn test_without_recording_discards_old_data_survives() {
    let design = Design {
        records_discards: false,
        ..Design::CHOSEN
    };
    for tracks_dirty_pages in [false, true] {
        let models = all_models(design, tracks_dirty_pages, false);
        mismatch(&models).unwrap();
    }
}

#[test]
fn test_without_the_swap_check_a_swapped_page_is_zeroed() {
    let design = Design {
        checks_for_swap: false,
        ..Design::CHOSEN
    };
    let memory = GuestMemory::booted(Backing::SmallPages, true);
    mismatch(&[Model::new(memory, true, design)]).unwrap();
}

#[test]
fn test_without_dirty_tracking_swapped_pages_are_missed() {
    let memory = GuestMemory::booted(Backing::SmallPages, true);
    mismatch(&[Model::new(memory, false, Design::CHOSEN)]).unwrap();
}

#[test]
fn test_skipping_an_unplugged_slot_keeps_old_data() {
    let design = Design {
        zeroes_unplugged_pages: false,
        ..Design::CHOSEN
    };
    for tracks_dirty_pages in [false, true] {
        let models = all_models(design, tracks_dirty_pages, false);
        mismatch(&models).unwrap();
    }
}

#[test]
fn test_recording_a_failed_discard_zeroes_unloaded_pages() {
    let design = Design {
        records_failed_discards: true,
        ..Design::CHOSEN
    };
    for tracks_dirty_pages in [false, true] {
        let models = all_models(design, tracks_dirty_pages, false);
        mismatch(&models).unwrap();
    }
}

#[test]
fn test_a_failed_discard_that_freed_memory_leaves_old_data() {
    for tracks_dirty_pages in [false, true] {
        let models = all_models(Design::CHOSEN, tracks_dirty_pages, false);
        counterexample(&models, &all_ops(true, true), Model::file_matches_guest).unwrap();
    }
}

fn unbacked_read(models: &[Model]) -> Option<Vec<Op>> {
    counterexample(models, &all_ops(false, false), |model| {
        !model.read_unbacked_page
    })
}

#[test]
fn test_diff_snapshots_read_no_freed_page() {
    for tracks_dirty_pages in [false, true] {
        let mut models = all_models(Design::CHOSEN, tracks_dirty_pages, false);
        models.retain(|model| !model.memory.host_has_swap);
        assert_eq!(unbacked_read(&models), None);
    }
}

#[test]
fn test_without_the_residency_lookup_a_snapshot_reads_freed_pages() {
    let design = Design {
        looks_up_residency: false,
        ..Design::CHOSEN
    };
    unbacked_read(&all_models(design, true, false)).unwrap();
}

#[test]
fn test_with_swap_a_snapshot_reads_freed_pages() {
    let memory = GuestMemory::booted(Backing::SmallPages, true);
    unbacked_read(&[Model::new(memory, true, Design::CHOSEN)]).unwrap();
}
