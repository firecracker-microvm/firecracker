// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::num::Wrapping;
use std::sync::atomic::{Ordering, fence};
use vm_memory::GuestMemoryBackend;

use crate::logger::error;
use crate::utils::u64_to_usize;
use crate::vstate::memory::{ByteValued, GuestAddress};
use crate::vstate::memory_slice::{DirtyTracking, GuestMemorySlice, GuestMemorySliceMut};

pub const VIRTQ_DESC_F_NEXT: u16 = 0x1;
pub const VIRTQ_DESC_F_WRITE: u16 = 0x2;

/// Byte size of the `flags` and `idx` header both the available and the used ring begin with,
/// i.e. the offset of their first ring element.
const RING_HEADER_SIZE: usize = 2 * std::mem::size_of::<u16>();

/// Max size of virtio queues offered by firecracker's virtio devices.
pub(super) const FIRECRACKER_MAX_QUEUE_SIZE: u16 = 256;

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum QueueError {
    /// Descriptor index out of bounds: {0}.
    DescIndexOutOfBounds(u16),
    /// Failed to write value into the virtio queue used ring: {0}
    MemoryError(#[from] vm_memory::GuestMemoryError),
    /// Pointer is not aligned properly: {0:#x} not {1}-byte aligned.
    PointerNotAligned(usize, usize),
    /// Attempt to use virtio queue that is not marked ready
    NotReady,
    /// Virtio queue with invalid size: {0}
    InvalidSize(u16),
}

/// Error type indicating the guest configured a virtio queue such that the avail_idx field would
/// indicate there are more descriptors to process than the queue actually has space for.
///
/// Should this error bubble up to the event loop, we exit Firecracker, since this could be a
/// potential malicious driver scenario. This way we also eliminate the risk of repeatedly
/// logging and potentially clogging the microVM through the log system.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error(
    "The number of available virtio descriptors {reported_len} is greater than queue size: \
     {queue_size}!"
)]
pub struct InvalidAvailIdx {
    queue_size: u16,
    reported_len: u16,
}

/// A virtio descriptor constraints with C representative.
/// Taken from Virtio spec:
/// https://docs.oasis-open.org/virtio/virtio/v1.1/csprd01/virtio-v1.1-csprd01.html#x1-430008
/// 2.6.5 The Virtqueue Descriptor Table
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

// SAFETY: `Descriptor` is a POD and contains no padding.
unsafe impl ByteValued for Descriptor {}

/// A virtio used element in the used ring.
/// Taken from Virtio spec:
/// https://docs.oasis-open.org/virtio/virtio/v1.1/csprd01/virtio-v1.1-csprd01.html#x1-430008
/// 2.6.8 The Virtqueue Used Ring
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct UsedElement {
    pub id: u32,
    pub len: u32,
}

// SAFETY: `UsedElement` is a POD and contains no padding.
unsafe impl ByteValued for UsedElement {}

/// A virtio descriptor chain.
#[derive(Debug, Copy, Clone)]
pub struct DescriptorChain {
    desc_table: GuestMemorySlice,

    queue_size: u16,
    ttl: u16, // used to prevent infinite chain cycles

    /// Index into the descriptor table
    pub index: u16,

    /// Guest physical address of device specific data
    pub addr: GuestAddress,

    /// Length of device specific data
    pub len: u32,

    /// Includes next, write, and indirect bits
    pub flags: u16,

    /// Index into the descriptor table of the next descriptor if flags has
    /// the next bit set
    pub next: u16,
}

impl DescriptorChain {
    /// Creates a new `DescriptorChain` from the given descriptor table.
    ///
    /// Note that the desc_table and queue_size are assumed to be validated by the caller.
    fn checked_new(desc_table: GuestMemorySlice, queue_size: u16, index: u16) -> Option<Self> {
        if queue_size <= index {
            return None;
        }

        // SAFETY: initialization aligns the table, and descriptor-sized offsets preserve
        // alignment. The caller keeps the mapping alive.
        let desc = unsafe {
            desc_table
                .read_obj::<Descriptor>(usize::from(index) * std::mem::size_of::<Descriptor>())
        }
        .expect("virtio ring access outside the range validated at activation");
        let chain = DescriptorChain {
            desc_table,
            queue_size,
            ttl: queue_size,
            index,
            addr: GuestAddress(desc.addr),
            len: desc.len,
            flags: desc.flags,
            next: desc.next,
        };

        if chain.is_valid() { Some(chain) } else { None }
    }

    fn is_valid(&self) -> bool {
        !self.has_next() || self.next < self.queue_size
    }

    /// Gets if this descriptor chain has another descriptor chain linked after it.
    pub fn has_next(&self) -> bool {
        self.flags & VIRTQ_DESC_F_NEXT != 0 && self.ttl > 1
    }

    /// If the driver designated this as a write only descriptor.
    ///
    /// If this is false, this descriptor is read only.
    /// Write only means the emulated device can write and the driver can read.
    pub fn is_write_only(&self) -> bool {
        self.flags & VIRTQ_DESC_F_WRITE != 0
    }

    /// Gets the next descriptor in this descriptor chain, if there is one.
    ///
    /// Note that this is distinct from the next descriptor chain returned by [`Queue::pop`], which
    /// is the head of the next _available_ descriptor chain.
    #[inline(always)]
    pub fn next_descriptor(&self) -> Option<Self> {
        if self.has_next() {
            DescriptorChain::checked_new(self.desc_table, self.queue_size, self.next).map(
                |mut c| {
                    c.ttl = self.ttl - 1;
                    c
                },
            )
        } else {
            None
        }
    }
}

#[derive(Debug)]
pub struct DescriptorIterator(Option<DescriptorChain>);

impl IntoIterator for DescriptorChain {
    type Item = DescriptorChain;
    type IntoIter = DescriptorIterator;

    fn into_iter(self) -> Self::IntoIter {
        DescriptorIterator(Some(self))
    }
}

impl Iterator for DescriptorIterator {
    type Item = DescriptorChain;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.take().inspect(|desc| {
            self.0 = desc.next_descriptor();
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
/// The transport-visible configuration of a virtio queue.
pub struct QueueConfig {
    /// The maximal size in elements offered by the device
    pub max_size: u16,

    /// The queue size in elements the driver selected
    pub size: u16,

    /// Indicates if the queue is finished with configuration
    pub ready: bool,

    /// Guest physical address of the descriptor table
    pub desc_table_address: GuestAddress,

    /// Guest physical address of the available ring
    pub avail_ring_address: GuestAddress,

    /// Guest physical address of the used ring
    pub used_ring_address: GuestAddress,
}

impl QueueConfig {
    /// Constructs an unconfigured virtio queue config with the given maximum size.
    pub fn new(max_size: u16) -> Self {
        Self {
            max_size,
            size: max_size,
            ready: false,
            desc_table_address: GuestAddress(0),
            avail_ring_address: GuestAddress(0),
            used_ring_address: GuestAddress(0),
        }
    }
}

#[derive(Debug)]
/// A virtio queue's configuration and runtime state.
pub struct Queue {
    /// Configuration exposed to the virtio transport.
    pub config: QueueConfig,

    /// Descriptor table in guest memory, resolved by `initialize`.
    /// struct DescriptorTable = [Descriptor; <queue_size>]
    pub(crate) desc_table: GuestMemorySlice,

    /// Available ring in guest memory, resolved by `initialize`.
    /// struct AvailRing {
    ///     flags: u16,
    ///     idx: u16,
    ///     ring: [u16; <queue size>],
    ///     used_event: u16,
    /// }
    pub(crate) avail_ring: GuestMemorySlice,

    /// Used ring in guest memory, resolved by `initialize`. The one ring Firecracker writes to.
    /// struct UsedRing {
    ///     flags: u16,
    ///     idx: u16,
    ///     ring: [UsedElement; <queue size>],
    ///     avail_event: u16,
    /// }
    pub(crate) used_ring: GuestMemorySliceMut,

    pub next_avail: Wrapping<u16>,
    pub next_used: Wrapping<u16>,

    /// VIRTIO_F_RING_EVENT_IDX negotiated (notification suppression enabled)
    pub uses_notif_suppression: bool,
    /// The number of added used buffers since last guest kick
    pub num_added: Wrapping<u16>,
}

#[allow(clippy::len_without_is_empty)]
impl Queue {
    /// Constructs an empty virtio queue with the given `max_size`.
    pub fn new(max_size: u16) -> Queue {
        Queue {
            config: QueueConfig::new(max_size),

            desc_table: GuestMemorySlice::UNRESOLVED,
            avail_ring: GuestMemorySlice::UNRESOLVED,
            used_ring: GuestMemorySliceMut::UNRESOLVED,

            next_avail: Wrapping(0),
            next_used: Wrapping(0),
            uses_notif_suppression: false,
            num_added: Wrapping(0),
        }
    }

    /// Resets both configuration and runtime state while preserving the maximum size.
    pub fn reset(&mut self) {
        *self = Self::new(self.config.max_size);
    }

    fn desc_table_size(&self) -> usize {
        std::mem::size_of::<Descriptor>() * usize::from(self.config.size)
    }

    fn avail_ring_size(&self) -> usize {
        std::mem::size_of::<u16>()
            + std::mem::size_of::<u16>()
            + std::mem::size_of::<u16>() * usize::from(self.config.size)
            + std::mem::size_of::<u16>()
    }

    fn used_ring_size(&self) -> usize {
        std::mem::size_of::<u16>()
            + std::mem::size_of::<u16>()
            + std::mem::size_of::<UsedElement>() * usize::from(self.config.size)
            + std::mem::size_of::<u16>()
    }

    /// Position of a ring index within the ring.
    ///
    /// `initialize` requires a power-of-two `size`, so this is `index % size` without the divide.
    /// The mask is `usize` to keep the load of `index` 16 bits wide. A wider load overlaps the
    /// store that advanced it and loses store forwarding.
    #[inline(always)]
    fn ring_index(&self, index: u16) -> usize {
        usize::from(index) & (usize::from(self.config.size) - 1)
    }

    fn check_alignment(addr: GuestAddress, alignment: u64) -> Result<(), QueueError> {
        // Guest memory base address is page aligned, so as long as alignment divides page size,
        // it suffices to check that the GPA is properly aligned (e.g. we don't need to recheck
        // the HVA).
        if addr.0 & (alignment - 1) != 0 {
            return Err(QueueError::PointerNotAligned(
                u64_to_usize(addr.0),
                u64_to_usize(alignment),
            ));
        }
        Ok(())
    }

    /// Resolve the queue objects in the guest memory.
    pub fn initialize<M: GuestMemoryBackend + DirtyTracking>(
        &mut self,
        mem: &M,
    ) -> Result<(), QueueError> {
        if !self.config.ready {
            return Err(QueueError::NotReady);
        }

        if self.config.size > self.config.max_size
            || self.config.size == 0
            || (self.config.size & (self.config.size - 1)) != 0
        {
            return Err(QueueError::InvalidSize(self.config.size));
        }

        // The ring accessors use aligned volatile accesses, so the addresses below must be
        // aligned. A broken or fuzzed snapshot can restore a misaligned one.
        //
        // Specification of the alignments:
        // https://docs.oasis-open.org/virtio/virtio/v1.2/csd01/virtio-v1.2-csd01.html#x1-350007
        // > ================ ==========
        // > Virtqueue Part    Alignment
        // > ================ ==========
        // > Descriptor Table 16
        // > Available Ring   2
        // > Used Ring        4
        // > ================ ==========
        Self::check_alignment(self.config.desc_table_address, 16)?;
        Self::check_alignment(self.config.avail_ring_address, 2)?;
        Self::check_alignment(self.config.used_ring_address, 4)?;

        self.desc_table =
            GuestMemorySlice::new(mem, self.config.desc_table_address, self.desc_table_size())?;
        self.avail_ring =
            GuestMemorySlice::new(mem, self.config.avail_ring_address, self.avail_ring_size())?;
        self.used_ring =
            GuestMemorySliceMut::new(mem, self.config.used_ring_address, self.used_ring_size())?;

        Ok(())
    }

    // The transports prevent active queue reconfiguration. An out-of-range access indicates
    // invalid device state, so abort as for `InvalidAvailIdx`.

    /// Get AvailRing.idx
    #[inline(always)]
    pub fn avail_ring_idx_get(&self) -> u16 {
        // SAFETY: initialization aligns the ring for u16, the offset is even, and the device
        // keeps the mapping alive.
        unsafe { self.avail_ring.read_obj(std::mem::size_of::<u16>()) }
            .expect("virtio ring access outside the range validated at activation")
    }

    /// Get element from AvailRing.ring at index
    #[inline(always)]
    fn avail_ring_ring_get(&self, index: usize) -> u16 {
        // SAFETY: the ring base, header and stride are u16-aligned, and the device keeps
        // the mapping alive.
        unsafe {
            self.avail_ring
                .read_obj(RING_HEADER_SIZE + std::mem::size_of::<u16>() * index)
        }
        .expect("virtio ring access outside the range validated at activation")
    }

    /// Get AvailRing.used_event, the last `u16` of the ring.
    #[inline(always)]
    pub fn avail_ring_used_event_get(&self) -> u16 {
        // SAFETY: the ring base and retained length are u16-aligned, and the device keeps
        // the mapping alive.
        unsafe { self.avail_ring.read_last() }
            .expect("virtio ring access outside the range validated at activation")
    }

    /// Set UsedRing.idx
    #[inline(always)]
    pub fn used_ring_idx_set(&mut self, val: u16) {
        // SAFETY: initialization aligns the ring for u16, the offset is even, and the device
        // keeps the mapping alive.
        unsafe { self.used_ring.write_obj(val, std::mem::size_of::<u16>()) }
            .expect("virtio ring access outside the range validated at activation")
    }

    /// Set element in UsedRing.ring at index
    #[inline(always)]
    fn used_ring_ring_set(&mut self, index: usize, val: UsedElement) {
        // SAFETY: initialization aligns the ring for UsedElement. The header and stride
        // preserve alignment, and the device keeps the mapping alive.
        unsafe {
            self.used_ring.write_obj(
                val,
                RING_HEADER_SIZE + std::mem::size_of::<UsedElement>() * index,
            )
        }
        .expect("virtio ring access outside the range validated at activation")
    }

    /// Get UsedRing.avail_event, the last `u16` of the ring.
    #[cfg(any(test, kani))]
    #[inline(always)]
    pub fn used_ring_avail_event_get(&mut self) -> u16 {
        // SAFETY: the ring base and retained length are u16-aligned, and the device keeps
        // the mapping alive.
        unsafe { self.used_ring.read_last() }
            .expect("virtio ring access outside the range validated at activation")
    }

    /// Set UsedRing.avail_event, the last `u16` of the ring.
    #[inline(always)]
    pub fn used_ring_avail_event_set(&mut self, val: u16) {
        // SAFETY: the ring base and retained length are u16-aligned, and the device keeps
        // the mapping alive.
        unsafe { self.used_ring.write_last(val) }
            .expect("virtio ring access outside the range validated at activation")
    }

    /// Returns the number of yet-to-be-popped descriptor chains in the avail ring.
    pub fn len(&self) -> u16 {
        (Wrapping(self.avail_ring_idx_get()) - self.next_avail).0
    }

    /// Checks if the driver has made any descriptor chains available in the avail ring.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pop the first available descriptor chain from the avail ring.
    ///
    /// If this function returns an error at runtime, then the guest has requested Firecracker
    /// to process more virtio descriptors than there can possibly be given the queue's size.
    /// This can be a malicious guest driver scenario, and hence a DoS attempt. If encountered
    /// and runtime, correct handling is to panic!
    ///
    /// This function however is also called on paths that can (and should) just report
    /// the error to the user (e.g. loading a corrupt snapshot file), and hence cannot panic on its
    /// own.
    pub fn pop(&mut self) -> Result<Option<DescriptorChain>, InvalidAvailIdx> {
        let len = self.len();
        // The number of descriptor chain heads to process should always
        // be smaller or equal to the queue size, as the driver should
        // never ask the VMM to process a available ring entry more than
        // once. Checking and reporting such incorrect driver behavior
        // can prevent potential hanging and Denial-of-Service from
        // happening on the VMM side.
        if self.config.size < len {
            return Err(InvalidAvailIdx {
                queue_size: self.config.size,
                reported_len: len,
            });
        }

        if len == 0 {
            return Ok(None);
        }

        Ok(self.pop_unchecked())
    }

    /// Try to pop the first available descriptor chain from the avail ring.
    /// If no descriptor is available, enable notifications.
    ///
    /// If this function returns an error at runtime, then the guest has requested Firecracker
    /// to process more virtio descriptors than there can possibly be given the queue's size.
    /// This can be a malicious guest driver scenario, and hence a DoS attempt. If encountered
    /// and runtime, correct handling is to panic!
    ///
    /// This function however is also called on paths that can (and should) just report
    /// the error to the user (e.g. loading a corrupt snapshot file), and hence cannot panic on its
    /// own.
    pub fn pop_or_enable_notification(
        &mut self,
    ) -> Result<Option<DescriptorChain>, InvalidAvailIdx> {
        if !self.uses_notif_suppression {
            return self.pop();
        }

        if self.try_enable_notification()? {
            return Ok(None);
        }

        Ok(self.pop_unchecked())
    }

    /// Pop the first available descriptor chain from the avail ring.
    ///
    /// # Important
    /// This is an internal method that ASSUMES THAT THERE ARE AVAILABLE DESCRIPTORS. Otherwise it
    /// will retrieve a descriptor that contains garbage data (obsolete/empty).
    fn pop_unchecked(&mut self) -> Option<DescriptorChain> {
        // This fence ensures all subsequent reads see the updated driver writes.
        fence(Ordering::Acquire);

        // We'll need to find the first available descriptor, that we haven't yet popped.
        // In a naive notation, that would be:
        // `descriptor_table[avail_ring[next_avail]]`.
        //
        // We use `self.next_avail` to store the position, in `ring`, of the next available
        // descriptor index, with a twist: we always only increment `self.next_avail`, so the
        // actual position will be `self.next_avail % self.config.size`.
        let desc_index = self.avail_ring_ring_get(self.ring_index(self.next_avail.0));

        DescriptorChain::checked_new(self.desc_table, self.config.size, desc_index).inspect(|_| {
            self.next_avail += Wrapping(1);
        })
    }

    /// Undo the effects of the last `self.pop()` call.
    /// The caller can use this, if it was unable to consume the last popped descriptor chain.
    pub fn undo_pop(&mut self) {
        self.next_avail -= Wrapping(1);
    }

    /// Write used element into used_ring ring.
    /// - [`ring_index_offset`] is an offset added to the current [`self.next_used`] to obtain
    ///   actual index into used_ring.
    pub fn write_used_element(
        &mut self,
        ring_index_offset: u16,
        desc_index: u16,
        len: u32,
    ) -> Result<(), QueueError> {
        if self.config.size <= desc_index {
            error!(
                "attempted to add out of bounds descriptor to used ring: {}",
                desc_index
            );
            return Err(QueueError::DescIndexOutOfBounds(desc_index));
        }

        let next_used = self.ring_index((self.next_used + Wrapping(ring_index_offset)).0);
        let used_element = UsedElement {
            id: u32::from(desc_index),
            len,
        };
        self.used_ring_ring_set(next_used, used_element);
        Ok(())
    }

    /// Advance queue and used ring by `n` elements.
    pub fn advance_next_used(&mut self, n: u16) {
        self.num_added += Wrapping(n);
        self.next_used += Wrapping(n);
    }

    /// Set the used ring index to the current `next_used` value.
    /// Should be called once after number of `add_used` calls.
    pub fn advance_used_ring_idx(&mut self) {
        // This fence ensures all descriptor writes are visible before the index update is.
        fence(Ordering::Release);
        self.used_ring_idx_set(self.next_used.0);
    }

    /// Marks dirty the used ring pages written since the last call.
    pub fn commit_dirty(&self) {
        // Only the used-ring; the guest writes the other rings, which KVM tracks.
        self.used_ring.commit_dirty();
    }

    /// Puts an available descriptor head into the used ring for use by the guest.
    pub fn add_used(&mut self, desc_index: u16, len: u32) -> Result<(), QueueError> {
        self.write_used_element(0, desc_index, len)?;
        self.advance_next_used(1);
        Ok(())
    }

    /// Try to enable notification events from the guest driver. Returns true if notifications were
    /// successfully enabled. Otherwise it means that one or more descriptors can still be consumed
    /// from the available ring and we can't guarantee that there will be a notification. In this
    /// case the caller might want to consume the mentioned descriptors and call this method again.
    fn try_enable_notification(&mut self) -> Result<bool, InvalidAvailIdx> {
        // If the device doesn't use notification suppression, we'll continue to get notifications
        // no matter what.
        if !self.uses_notif_suppression {
            return Ok(true);
        }

        let len = self.len();
        if len != 0 {
            // The number of descriptor chain heads to process should always
            // be smaller or equal to the queue size.
            if len > self.config.size {
                return Err(InvalidAvailIdx {
                    queue_size: self.config.size,
                    reported_len: len,
                });
            }
            return Ok(false);
        }

        // Set the next expected avail_idx as avail_event.
        self.used_ring_avail_event_set(self.next_avail.0);

        // Make sure all subsequent reads are performed after we set avail_event.
        fence(Ordering::SeqCst);

        // If the actual avail_idx is different than next_avail one or more descriptors can still
        // be consumed from the available ring.
        Ok(self.next_avail.0 == self.avail_ring_idx_get())
    }

    /// Enable notification suppression.
    pub fn enable_notif_suppression(&mut self) {
        self.uses_notif_suppression = true;
    }

    /// Arm `avail_event` at the current `avail.idx` so the driver's next
    /// publish produces a notification. Unlike [`Self::try_enable_notification`],
    /// does not require the queue to be drained and does not recheck
    /// `avail.idx`; only correct when the driver does not add to the avail
    /// ring until it has observed our used-ring update.
    pub fn enable_notification(&mut self) {
        if !self.uses_notif_suppression {
            return;
        }

        self.used_ring_avail_event_set(self.avail_ring_idx_get());
        fence(Ordering::Release);
    }

    /// Check if we need to kick the guest.
    ///
    /// Please note this method has side effects: once it returns `true`, it considers the
    /// driver will actually be notified, and won't return `true` again until the driver
    /// updates `used_event` and/or the notification conditions hold once more.
    ///
    /// This is similar to the `vring_need_event()` method implemented by the Linux kernel.
    pub fn prepare_kick(&mut self) -> bool {
        // If the device doesn't use notification suppression, always return true
        if !self.uses_notif_suppression {
            return true;
        }

        // We need to expose used array entries before checking the used_event.
        fence(Ordering::SeqCst);

        let new = self.next_used;
        let old = self.next_used - self.num_added;
        let used_event = Wrapping(self.avail_ring_used_event_get());

        self.num_added = Wrapping(0);

        new - used_event - Wrapping(1) < new - old
    }
}

#[cfg(kani)]
#[allow(dead_code)]
pub(crate) mod verification {
    use std::mem::ManuallyDrop;
    use std::num::Wrapping;

    use vm_memory::{GuestMemoryBackend, GuestMemoryRegion, MemoryRegionAddress};

    use super::*;
    use crate::snapshot::Persist;
    use crate::vstate::memory::verification::mmap_region;
    use crate::vstate::memory::{Bytes, GuestAddress};

    /// A made-for-kani version of `vm_memory::GuestMemoryMmap`. Unlike the real
    /// `GuestMemoryMmap`, which manages a list of regions and then does a binary
    /// search to determine which region a specific read or write request goes to,
    /// this only uses a single region. Eliminating this binary search significantly
    /// speeds up all queue proofs, because it eliminates the only loop contained herein,
    /// meaning we can use `kani::unwind(0)` instead of `kani::unwind(2)`. Functionally,
    /// it works identically to `GuestMemoryMmap` with only a single contained region.
    pub struct ProofGuestMemory {
        the_region: vm_memory::GuestRegionMmap,
    }

    impl ProofGuestMemory {
        /// The host addresses guest memory occupies, as `[start, end)`.
        pub(crate) fn host_range(&self) -> std::ops::Range<usize> {
            let start = self.the_region.as_ptr() as usize;
            start..start + self.the_region.size()
        }

        /// Guest memory of `SIZE` arbitrary bytes. The solver's time grows with the size of the
        /// memory, so proofs that do not need it to hold a queue ask for less than
        /// `GUEST_MEMORY_SIZE`.
        pub(crate) fn any_of_size<const SIZE: usize>() -> Self {
            // Non-deterministic Vec that will be used as the guest memory. We use `exact_vec` for
            // now as `any_vec` will likely result in worse performance. We do not loose much from
            // `exact_vec`, as our proofs do not make any assumptions about "filling" guest
            // memory: Since everything is placed at non-deterministic addresses with
            // non-deterministic lengths, we still cover all scenarios that would be covered by
            // smaller guest memory closely. We leak the memory allocated here, so that it
            // doesnt get deallocated at the end of this function. We do not explicitly
            // de-allocate, but since this is a kani proof, that does not matter.
            guest_memory(
                ManuallyDrop::new(kani::vec::exact_vec::<u8, SIZE>()).as_mut_ptr(),
                SIZE,
            )
        }
    }

    impl DirtyTracking for ProofGuestMemory {
        fn dirty_tracking(&self) -> Option<crate::vstate::memory::GuestMemoryMmap> {
            None
        }
    }

    impl GuestMemoryBackend for ProofGuestMemory {
        type R = vm_memory::GuestRegionMmap;

        fn num_regions(&self) -> usize {
            1
        }

        fn find_region(&self, addr: GuestAddress) -> Option<&Self::R> {
            self.the_region
                .to_region_addr(addr)
                .map(|_| &self.the_region)
        }

        fn iter(&self) -> impl Iterator<Item = &Self::R> {
            std::iter::once(&self.the_region)
        }

        fn try_access<F>(
            &self,
            count: usize,
            addr: GuestAddress,
            mut f: F,
        ) -> vm_memory::guest_memory::Result<usize>
        where
            F: FnMut(
                usize,
                usize,
                MemoryRegionAddress,
                &Self::R,
            ) -> vm_memory::guest_memory::Result<usize>,
        {
            // We only have a single region, meaning a lot of the complications of the default
            // try_access implementation for dealing with reads/writes across multiple
            // regions does not apply.
            let region_addr = self
                .the_region
                .to_region_addr(addr)
                .ok_or(vm_memory::guest_memory::Error::InvalidGuestAddress(addr))?;
            self.the_region
                .checked_offset(region_addr, count)
                .ok_or(vm_memory::guest_memory::Error::InvalidGuestAddress(addr))?;
            f(0, count, region_addr, &self.the_region)
        }
    }

    pub struct ProofContext(pub Queue, pub ProofGuestMemory);

    /// We start the first guest memory region at an offset so that harnesses using
    /// Queue::any() will be exposed to queue segments both before and after valid guest memory.
    const GUEST_MEMORY_BASE: u64 = 512;

    // We size our guest memory to fit a properly aligned queue, plus some wiggles bytes
    // to make sure we not only test queues where all segments are consecutively aligned (at least
    // for those proofs that use a completely arbitrary queue structure).
    // We need to give at least 16 bytes of buffer space for the descriptor table to be
    // able to change its address, as it is 16-byte aligned.
    const GUEST_MEMORY_SIZE: usize = (QUEUE_END - QUEUE_BASE_ADDRESS) as usize + 30;

    fn guest_memory(memory: *mut u8, size: usize) -> ProofGuestMemory {
        let region = mmap_region(memory, size, libc::MAP_ANONYMOUS | libc::MAP_PRIVATE, None);
        let guest_region =
            vm_memory::GuestRegionMmap::new(region, GuestAddress(GUEST_MEMORY_BASE)).unwrap();

        // Use a single memory region, just as firecracker does for guests of size < 2GB
        // For largest guests, firecracker uses two regions (due to the MMIO gap being
        // at the top of 32-bit address space)
        ProofGuestMemory {
            the_region: guest_region,
        }
    }

    // can't implement kani::Arbitrary for the relevant types due to orphan rules
    fn setup_kani_guest_memory() -> ProofGuestMemory {
        ProofGuestMemory::any_of_size::<GUEST_MEMORY_SIZE>()
    }

    // Constants describing the in-memory layout of a queue of size FIRECRACKER_MAX_SIZE starting
    // at the beginning of guest memory. These are based on Section 2.6 of the VirtIO 1.1
    // specification.
    const QUEUE_BASE_ADDRESS: u64 = GUEST_MEMORY_BASE;

    /// descriptor table has 16 bytes per entry, avail ring starts right after
    const AVAIL_RING_BASE_ADDRESS: u64 =
        QUEUE_BASE_ADDRESS + FIRECRACKER_MAX_QUEUE_SIZE as u64 * 16;

    /// Used ring starts after avail ring (which has size 6 + 2 * FIRECRACKER_MAX_QUEUE_SIZE),
    /// and needs 2 bytes of padding
    const USED_RING_BASE_ADDRESS: u64 =
        AVAIL_RING_BASE_ADDRESS + 6 + 2 * FIRECRACKER_MAX_QUEUE_SIZE as u64 + 2;

    /// The address of the first byte after the queue (which starts at QUEUE_BASE_ADDRESS).
    /// Note that the used ring structure has size 6 + 8 * FIRECRACKER_MAX_QUEUE_SIZE
    const QUEUE_END: u64 = USED_RING_BASE_ADDRESS + 6 + 8 * FIRECRACKER_MAX_QUEUE_SIZE as u64;

    fn less_arbitrary_queue() -> Queue {
        let mut queue = Queue::new(FIRECRACKER_MAX_QUEUE_SIZE);

        queue.config.size = FIRECRACKER_MAX_QUEUE_SIZE;
        queue.config.ready = true;
        queue.config.desc_table_address = GuestAddress(QUEUE_BASE_ADDRESS);
        queue.config.avail_ring_address = GuestAddress(AVAIL_RING_BASE_ADDRESS);
        queue.config.used_ring_address = GuestAddress(USED_RING_BASE_ADDRESS);
        queue.next_avail = Wrapping(kani::any());
        queue.next_used = Wrapping(kani::any());
        queue.uses_notif_suppression = kani::any();
        queue.num_added = Wrapping(kani::any());

        queue
    }

    impl ProofContext {
        /// Creates a [`ProofContext`] where the queue layout is not arbitrary and instead
        /// fixed to a known valid one
        pub fn bounded_queue() -> Self {
            let mem = setup_kani_guest_memory();
            let mut queue = less_arbitrary_queue();
            queue.initialize(&mem).unwrap();

            ProofContext(queue, mem)
        }
    }

    impl kani::Arbitrary for ProofContext {
        fn any() -> Self {
            let mem = setup_kani_guest_memory();
            let mut queue: Queue = kani::any();

            kani::assume(queue.initialize(&mem).is_ok());

            ProofContext(queue, mem)
        }
    }

    impl kani::Arbitrary for Queue {
        fn any() -> Queue {
            // firecracker statically sets the maximal queue size to 256
            let mut queue = Queue::new(FIRECRACKER_MAX_QUEUE_SIZE);

            queue.config.size = kani::any();
            queue.config.ready = true;
            queue.config.desc_table_address = GuestAddress(kani::any());
            queue.config.avail_ring_address = GuestAddress(kani::any());
            queue.config.used_ring_address = GuestAddress(kani::any());
            queue.next_avail = Wrapping(kani::any());
            queue.next_used = Wrapping(kani::any());
            queue.uses_notif_suppression = kani::any();
            queue.num_added = Wrapping(kani::any());

            queue
        }
    }

    impl kani::Arbitrary for Descriptor {
        fn any() -> Descriptor {
            Descriptor {
                addr: kani::any(),
                len: kani::any(),
                flags: kani::any(),
                next: kani::any(),
            }
        }
    }

    /// Entries in the descriptor table behind `DescriptorChain::any`, and so the longest chain
    /// it yields.
    pub(crate) const ANY_CHAIN_TABLE_LEN: u16 = 4;

    impl kani::Arbitrary for DescriptorChain {
        /// A valid chain starting anywhere in a table of arbitrary descriptors. Cheaper than
        /// popping a chain from an arbitrary queue when the proof is about the chain's consumer.
        /// Filling the table loops once per entry, so harnesses need
        /// `unwind(ANY_CHAIN_TABLE_LEN + 1)` or more.
        fn any() -> DescriptorChain {
            let table = ManuallyDrop::new(kani::vec::exact_vec::<
                Descriptor,
                { ANY_CHAIN_TABLE_LEN as usize },
            >());
            let desc_table = GuestMemorySlice::from_raw_parts(
                table.as_ptr().cast_mut().cast(),
                table.len() * std::mem::size_of::<Descriptor>(),
            );
            let chain = DescriptorChain::checked_new(desc_table, ANY_CHAIN_TABLE_LEN, kani::any());
            kani::assume(chain.is_some());
            chain.unwrap()
        }
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_spec_2_6_7_2() {
        // Section 2.6.7.2 deals with device-to-driver notification suppression.
        // It describes a mechanism by which the driver can tell the device that it does not
        // want notifications (IRQs) about the device finishing processing individual buffers
        // (descriptor chain heads) from the avail ring until a specific number of descriptors
        // has been processed. This is done by the driver
        // defining a "used_event" index, which tells the device "please do not notify me until
        // used.ring[used_event] has been written to by you".
        let ProofContext(mut queue, _) = kani::any();

        let num_added_old = queue.num_added.0;
        let needs_notification = queue.prepare_kick();

        // uses_notif_suppression equivalent to VIRTIO_F_EVENT_IDX negotiated
        if !queue.uses_notif_suppression {
            // The specification here says
            // After the device writes a descriptor index into the used ring:
            // – If flags is 1, the device SHOULD NOT send a notification.
            // – If flags is 0, the device MUST send a notification
            // flags is the first field in the avail_ring_address, which we completely ignore. We
            // always send a notification, and as there only is a SHOULD NOT, that is okay
            assert!(needs_notification);
        } else {
            // next_used - 1 is where the previous descriptor was placed
            if Wrapping(queue.avail_ring_used_event_get()) == queue.next_used - Wrapping(1)
                && num_added_old > 0
            {
                // If the idx field in the used ring (which determined where that descriptor index
                // was placed) was equal to used_event, the device MUST send a
                // notification.
                assert!(needs_notification);

                kani::cover!();
            }

            // The other case is handled by a "SHOULD NOT send a notification" in the spec.
            // So we do not care
        }
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_prepare_kick() {
        // Firecracker's virtio queue implementation is not completely spec conform:
        // According to the spec, we have to check whether to notify the driver after every call
        // to add_used. We don't do that. Instead, we call add_used a bunch of times (with the
        // number of added descriptors being counted in Queue.num_added), and then use
        // "prepare_kick" to check if any of those descriptors should have triggered a
        // notification.
        let ProofContext(mut queue, _) = kani::any();

        queue.enable_notif_suppression();
        assert!(queue.uses_notif_suppression);

        // With firecracker's batching of used IRQs, we need to check if addition of the last
        // queue.num_added buffers is what caused us to cross the used_event index (e.g. if the
        // index used_event was written to since the last call to prepare_kick). We have to
        // take various ring-wrapping behavior into consideration here. This is the case if
        // used_event in [next_used - num_added, next_used - 1]. However, intervals
        // in modular arithmetic are a finicky thing, as we do not have a notion of order
        // (consider for example u16::MAX + 1 = 0. Clearly, x + 1 > x, but that would imply 0 >
        // u16::MAX) This gives us some interesting corner cases: What if our "interval" is
        // "[u16::MAX - 1, 1]"? For these "wrapped" intervals, we can instead consider
        // [next_used - num_added - 1, u16::MAX] ∪ [0, next_used - 1]. Since queue size is at most
        // 2^15, intervals can only wrap at most once. This gives us the following logic:

        let used_event = Wrapping(queue.avail_ring_used_event_get());
        let interval_start = queue.next_used - queue.num_added;
        let interval_end = queue.next_used - Wrapping(1);
        let needs_notification = if queue.num_added.0 == 0 {
            false
        } else if interval_start > interval_end {
            used_event <= interval_end || used_event >= interval_start
        } else {
            used_event >= interval_start && used_event <= interval_end
        };

        assert_eq!(queue.prepare_kick(), needs_notification);
    }

    #[kani::proof]
    #[kani::should_panic]
    #[kani::unwind(0)]
    fn verify_size_raised_after_initialize() {
        let ProofContext(mut queue, _) = kani::any();

        let validated = queue.config.size;
        queue.config.size = kani::any_where(|size: &u16| *size > validated);

        match kani::any::<u8>() % 3 {
            0 => {
                let index = kani::any_where(|index: &u16| {
                    *index >= validated && *index < queue.config.size
                });
                _ = DescriptorChain::checked_new(queue.desc_table, queue.config.size, index);
            }
            1 => {
                let index = kani::any_where(|index: &u16| {
                    *index >= validated && *index < queue.config.size
                });
                queue.used_ring_ring_set(usize::from(index), UsedElement { id: 0, len: 0 });
            }
            // The avail ring ends with `used_event`, so index `validated` is still inside the
            // range and `validated + 1` is the first index past it.
            _ => {
                let index =
                    kani::any_where(|index: &u16| *index > validated && *index < queue.config.size);
                _ = queue.avail_ring_ring_get(usize::from(index));
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_add_used() {
        let ProofContext(mut queue, _) = kani::any();

        // The spec here says (2.6.8.2):
        //
        // The device MUST set len prior to updating the used idx.
        // The device MUST write at least len bytes to descriptor, beginning at the first
        // device-writable buffer, prior to updating the used idx.
        // The device MAY write more than len bytes to descriptor.
        //
        // We can't really verify any of these. We can verify that guest memory is updated correctly
        // though

        // index into used ring at which the index of the descriptor to which
        // the device wrote.
        let used_idx = queue.next_used;

        let used_desc_table_index = kani::any();
        if queue.add_used(used_desc_table_index, kani::any()).is_ok() {
            kani::cover!();
            assert_eq!(queue.next_used, used_idx + Wrapping(1));
        } else {
            assert_eq!(queue.next_used, used_idx);

            // Ideally, here we would want to actually read the relevant values from memory and
            // assert they are unchanged. However, kani will run out of memory if we try to do so,
            // so we instead verify the following "proxy property": If an error happened, then
            // it happened at the very beginning of add_used, meaning no memory accesses were
            // done. This is relying on implementation details of add_used, namely that
            // the check for out-of-bounds descriptor index happens at the very beginning of the
            // function.
            assert!(used_desc_table_index >= queue.config.size);
        }
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_is_empty() {
        let ProofContext(queue, _) = kani::any();

        assert_eq!(queue.len() == 0, queue.is_empty());
    }

    #[kani::proof]
    #[kani::unwind(0)]
    #[kani::solver(cadical)]
    fn verify_initialize() {
        let ProofContext(mut queue, mem) = kani::any();

        if queue.initialize(&mem).is_ok() {
            kani::cover!();
            // Section 2.6: Alignment of descriptor table, available ring and used ring; size of
            // queue
            fn alignment_of(val: u64) -> u64 {
                if val == 0 { u64::MAX } else { val & (!val + 1) }
            }

            assert!(alignment_of(queue.config.desc_table_address.0) >= 16);
            assert!(alignment_of(queue.config.avail_ring_address.0) >= 2);
            assert!(alignment_of(queue.config.used_ring_address.0) >= 4);

            // length of queue must be power-of-two, and at most 2^15
            assert_eq!(queue.config.size.count_ones(), 1);
            assert!(queue.config.size <= 1u16 << 15);
        }
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_avail_ring_idx_get() {
        let ProofContext(queue, _) = kani::any();
        _ = queue.avail_ring_idx_get();
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_avail_ring_ring_get() {
        let ProofContext(queue, _) = kani::any();
        let x: usize = kani::any_where(|x| *x < usize::from(queue.config.size));
        _ = queue.avail_ring_ring_get(x);
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_avail_ring_used_event_get() {
        let ProofContext(queue, _) = kani::any();
        _ = queue.avail_ring_used_event_get();
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_used_ring_idx_set() {
        let ProofContext(mut queue, _) = kani::any();
        queue.used_ring_idx_set(kani::any());
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_used_ring_ring_set() {
        let ProofContext(mut queue, _) = kani::any();
        let x: usize = kani::any_where(|x| *x < usize::from(queue.config.size));
        let used_element = UsedElement {
            id: kani::any(),
            len: kani::any(),
        };
        queue.used_ring_ring_set(x, used_element);
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_used_ring_avail_event() {
        let ProofContext(mut queue, _) = kani::any();
        let x = kani::any();
        queue.used_ring_avail_event_set(x);
        assert_eq!(x, queue.used_ring_avail_event_get());
    }

    #[kani::proof]
    #[kani::unwind(0)]
    #[kani::solver(cadical)]
    fn verify_pop() {
        let ProofContext(mut queue, _) = kani::any();

        // This is an assertion in pop which we use to abort firecracker in a ddos scenario
        // This condition being false means that the guest is asking us to process every element
        // in the queue multiple times. It cannot be checked by initialize, as that function
        // is called when the queue is being initialized, e.g. empty. We compute it using
        // local variables here to make things easier on kani: One less roundtrip through vm-memory.
        let queue_len = queue.len();
        kani::assume(queue_len <= queue.config.size);

        let next_avail = queue.next_avail;

        if let Some(_) = queue.pop().unwrap() {
            kani::cover!();
            // Can't get anything out of an empty queue, assert queue_len != 0
            assert_ne!(queue_len, 0);
            assert_eq!(queue.next_avail, next_avail + Wrapping(1));
        }
    }

    #[kani::proof]
    #[kani::unwind(0)]
    #[kani::solver(cadical)]
    fn verify_undo_pop() {
        let ProofContext(mut queue, _) = kani::any();

        // See verify_pop for explanation
        kani::assume(queue.len() <= queue.config.size);

        let state = queue.save();
        if let Some(_) = queue.pop().unwrap() {
            kani::cover!();
            queue.undo_pop();
            assert_eq!(queue.save(), state);

            // TODO: can we somehow check that guest memory wasn't touched?
        }
    }

    #[kani::proof]
    #[kani::unwind(0)]
    fn verify_try_enable_notification() {
        let ProofContext(mut queue, _) = ProofContext::bounded_queue();

        kani::assume(queue.len() <= queue.config.size);

        if queue.try_enable_notification().unwrap() && queue.uses_notif_suppression {
            kani::cover!();
            // We only require new notifications if the queue is empty (e.g. we've processed
            // everything we've been notified about), or if suppression is disabled.
            assert!(queue.is_empty());

            assert_eq!(Wrapping(queue.avail_ring_idx_get()), queue.next_avail)
        }
    }

    #[kani::proof]
    #[kani::unwind(0)]
    #[kani::solver(cadical)]
    fn verify_checked_new() {
        let ProofContext(queue, mem) = kani::any();

        let index = kani::any();
        let maybe_chain = DescriptorChain::checked_new(queue.desc_table, queue.config.size, index);

        if index >= queue.config.size {
            assert!(maybe_chain.is_none())
        } else {
            // If the index was in-bounds for the descriptor table, we at least should be
            // able to compute the address of the descriptor table entry without going out
            // of bounds anywhere, and also read from that address.
            let desc_head = mem
                .checked_offset(queue.config.desc_table_address, (index as usize) * 16)
                .unwrap();
            mem.checked_offset(desc_head, 16).unwrap();
            let desc = mem.read_obj::<Descriptor>(desc_head).unwrap();

            match maybe_chain {
                None => {
                    kani::cover!();
                    // This assert is the negation of the "is_valid" check in checked_new
                    assert!(desc.flags & VIRTQ_DESC_F_NEXT == 1 && desc.next >= queue.config.size)
                }
                Some(head) => {
                    kani::cover!();
                    assert!(head.is_valid())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use vm_memory::{Address, Bytes};

    pub use super::*;
    use crate::devices::virtio::queue::QueueError::DescIndexOutOfBounds;
    use crate::devices::virtio::test_utils::{VirtQueue, default_mem};
    use crate::test_utils::{
        multi_region_mem, single_region_mem, single_region_mem_dirty_tracking,
    };
    use crate::vstate::memory::GuestAddress;

    #[test]
    fn test_checked_new_descriptor_chain() {
        let m = &multi_region_mem(&[(GuestAddress(0), 0x10000), (GuestAddress(0x20000), 0x2000)]);
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();
        q.initialize(m).unwrap();

        assert!(vq.end().0 < 0x1000);

        // index >= queue_size
        assert!(DescriptorChain::checked_new(q.desc_table, 16, 16).is_none());

        // Let's create an invalid chain.
        {
            // The first desc has a normal len, and the next_descriptor flag is set.
            vq.dtable[0].addr.set(0x1000);
            vq.dtable[0].len.set(0x1000);
            vq.dtable[0].flags.set(VIRTQ_DESC_F_NEXT);
            // .. but the index of the next descriptor is too large
            vq.dtable[0].next.set(16);

            assert!(DescriptorChain::checked_new(q.desc_table, 16, 0).is_none());
        }

        // Finally, let's test an ok chain.
        {
            vq.dtable[0].next.set(1);
            vq.dtable[1].set(0x2000, 0x1000, 0, 0);

            let c = DescriptorChain::checked_new(q.desc_table, 16, 0).unwrap();

            assert_eq!(c.desc_table, q.desc_table);
            assert_eq!(c.queue_size, 16);
            assert_eq!(c.ttl, c.queue_size);
            assert_eq!(c.index, 0);
            assert_eq!(c.addr, GuestAddress(0x1000));
            assert_eq!(c.len, 0x1000);
            assert_eq!(c.flags, VIRTQ_DESC_F_NEXT);
            assert_eq!(c.next, 1);

            assert!(c.next_descriptor().unwrap().next_descriptor().is_none());
        }
    }

    #[test]
    fn test_queue_validation() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        let mut q = vq.create_queue();

        // q is currently valid
        q.initialize(m).unwrap();

        // shouldn't be valid when not marked as ready
        q.config.ready = false;
        assert!(matches!(q.initialize(m).unwrap_err(), QueueError::NotReady));
        q.config.ready = true;

        // or when size > max_size
        q.config.size = q.config.max_size << 1;
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::InvalidSize(_)
        ));
        q.config.size = q.config.max_size;

        // or when size is 0
        q.config.size = 0;
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::InvalidSize(_)
        ));
        q.config.size = q.config.max_size;

        // or when size is not a power of 2
        q.config.size = 11;
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::InvalidSize(_)
        ));
        q.config.size = q.config.max_size;

        // reset dirtied values
        q.config.max_size = 16;
        q.next_avail = Wrapping(0);
        m.write_obj::<u16>(0, q.config.avail_ring_address.unchecked_add(2))
            .unwrap();

        // or if the various addresses are off

        q.config.desc_table_address = GuestAddress(0xffff_ff00);
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::MemoryError(_)
        ));
        q.config.desc_table_address = GuestAddress(0x1001);
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::PointerNotAligned(_, _)
        ));
        q.config.desc_table_address = vq.dtable_start();

        q.config.avail_ring_address = GuestAddress(0xffff_ff00);
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::MemoryError(_)
        ));
        q.config.avail_ring_address = GuestAddress(0x1001);
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::PointerNotAligned(_, _)
        ));
        q.config.avail_ring_address = vq.avail_start();

        q.config.used_ring_address = GuestAddress(0xffff_ff00);
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::MemoryError(_)
        ));
        q.config.used_ring_address = GuestAddress(0x1001);
        assert!(matches!(
            q.initialize(m).unwrap_err(),
            QueueError::PointerNotAligned(_, _)
        ));
    }

    #[test]
    fn test_queue_processing() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        q.config.ready = true;

        // Let's create two simple descriptor chains.

        for j in 0..5 {
            vq.dtable[j as usize].set(0x1000 * u64::from(j + 1), 0x1000, VIRTQ_DESC_F_NEXT, j + 1);
        }

        // the chains are (0, 1) and (2, 3, 4)
        vq.dtable[1].flags.set(0);
        vq.dtable[4].flags.set(0);
        vq.avail.ring[0].set(0);
        vq.avail.ring[1].set(2);
        vq.avail.idx.set(2);

        // We've just set up two chains.
        assert_eq!(q.len(), 2);

        // The first chain should hold exactly two descriptors.
        let d = q.pop().unwrap().unwrap().next_descriptor().unwrap();
        assert!(!d.has_next());
        assert!(d.next_descriptor().is_none());

        // We popped one chain, so there should be only one left.
        assert_eq!(q.len(), 1);

        // The next chain holds three descriptors.
        let d = q
            .pop()
            .unwrap()
            .unwrap()
            .next_descriptor()
            .unwrap()
            .next_descriptor()
            .unwrap();
        assert!(!d.has_next());
        assert!(d.next_descriptor().is_none());

        // We've popped both chains, so the queue should be empty.
        assert!(q.is_empty());
        assert!(q.pop().unwrap().is_none());

        // Undoing the last pop should let us walk the last chain again.
        q.undo_pop();
        assert_eq!(q.len(), 1);

        // Walk the last chain again (three descriptors).
        let d = q
            .pop()
            .unwrap()
            .unwrap()
            .next_descriptor()
            .unwrap()
            .next_descriptor()
            .unwrap();
        assert!(!d.has_next());
        assert!(d.next_descriptor().is_none());

        // Undoing the last pop should let us walk the last chain again.
        q.undo_pop();
        assert_eq!(q.len(), 1);

        // Walk the last chain again (three descriptors) using pop_or_enable_notification().
        let d = q
            .pop_or_enable_notification()
            .unwrap()
            .unwrap()
            .next_descriptor()
            .unwrap()
            .next_descriptor()
            .unwrap();
        assert!(!d.has_next());
        assert!(d.next_descriptor().is_none());

        // There are no more descriptors, but notification suppression is disabled.
        // Calling pop_or_enable_notification() should simply return None.
        assert_eq!(q.used_ring_avail_event_get(), 0);
        assert!(q.pop_or_enable_notification().unwrap().is_none());
        assert_eq!(q.used_ring_avail_event_get(), 0);

        // There are no more descriptors and notification suppression is enabled. Calling
        // pop_or_enable_notification() should enable notifications.
        q.enable_notif_suppression();
        assert!(q.pop_or_enable_notification().unwrap().is_none());
        assert_eq!(q.used_ring_avail_event_get(), 2);
    }

    #[test]
    fn test_invalid_avail_idx_no_notification() {
        // This test ensures constructing a descriptor chain succeeds
        // with valid available ring indexes while it produces an error with invalid
        // indexes.
        // No notification suppression enabled.
        let m = &single_region_mem(0x6000);

        // We set up a queue of size 4.
        let vq = VirtQueue::new(GuestAddress(0), m, 4);
        let mut q = vq.create_queue();

        for j in 0..4 {
            vq.dtable[j as usize].set(0x1000 * u64::from(j + 1), 0x1000, VIRTQ_DESC_F_NEXT, j + 1);
        }

        // Create 2 descriptor chains.
        // the chains are (0, 1) and (2, 3)
        vq.dtable[1].flags.set(0);
        vq.dtable[3].flags.set(0);
        vq.avail.ring[0].set(0);
        vq.avail.ring[1].set(2);
        vq.avail.idx.set(2);

        // We've just set up two chains.
        assert_eq!(q.len(), 2);

        // We process the first descriptor.
        let d = q.pop().unwrap().unwrap().next_descriptor();
        assert!(matches!(d, Some(x) if !x.has_next()));
        // We confuse the device and set the available index as being 6.
        vq.avail.idx.set(6);

        // We've actually just popped a descriptor so 6 - 1 = 5.
        assert_eq!(q.len(), 5);

        // However, since the apparent length set by the driver is more than the queue size,
        // we would be running the risk of going through some descriptors more than once.
        // As such, we expect to panic.
        assert_eq!(
            q.pop().unwrap_err(),
            InvalidAvailIdx {
                reported_len: 5,
                queue_size: 4
            }
        );
    }

    #[test]
    fn test_invalid_avail_idx_with_notification() {
        // This test ensures constructing a descriptor chain succeeds
        // with valid available ring indexes while it produces an error with invalid
        // indexes.
        // Notification suppression is enabled.
        let m = &single_region_mem(0x6000);

        // We set up a queue of size 4.
        let vq = VirtQueue::new(GuestAddress(0), m, 4);
        let mut q = vq.create_queue();

        q.uses_notif_suppression = true;

        // Create 1 descriptor chain of 4.
        for j in 0..4 {
            vq.dtable[j as usize].set(0x1000 * u64::from(j + 1), 0x1000, VIRTQ_DESC_F_NEXT, j + 1);
        }
        // We need to clear the VIRTQ_DESC_F_NEXT for the last descriptor.
        vq.dtable[3].flags.set(0);
        vq.avail.ring[0].set(0);

        // driver sets available index to suspicious value.
        vq.avail.idx.set(6);

        assert_eq!(
            q.pop_or_enable_notification().unwrap_err(),
            InvalidAvailIdx {
                queue_size: 4,
                reported_len: 6
            }
        );
    }

    #[test]
    fn test_used_ring_dirty_tracking() {
        use crate::arch::host_page_size;
        use crate::utils::usize_to_u64;
        use crate::vstate::memory::{Bitmap, GuestMemoryExtension};

        let page_size = host_page_size();
        let mem = single_region_mem_dirty_tracking(page_size * 16);
        // Put each ring on its own page so that marking can be attributed.
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let mut q = vq.create_queue();
        q.config.desc_table_address = GuestAddress(usize_to_u64(page_size));
        q.config.avail_ring_address = GuestAddress(usize_to_u64(2 * page_size));
        q.config.used_ring_address = GuestAddress(usize_to_u64(3 * page_size));
        let region = mem.find_region(GuestAddress(0)).unwrap();
        let dirty_page = |p: usize| region.bitmap().dirty_at(p * page_size);
        let clean = || !(0..16).any(dirty_page);

        // Initializing a queue marks nothing.
        mem.reset_dirty();
        q.initialize(&mem).unwrap();
        q.commit_dirty();
        assert!(clean());

        // Writing used elements and the index marks exactly the used ring's page, once asked.
        q.add_used(1, 0x10).unwrap();
        q.add_used(2, 0x20).unwrap();
        q.advance_used_ring_idx();
        assert!(clean());
        q.commit_dirty();
        assert!(dirty_page(3));
        assert!(!dirty_page(1) && !dirty_page(2) && !dirty_page(4));

        // So does `avail_event`.
        mem.reset_dirty();
        q.commit_dirty();
        assert!(clean());
        q.used_ring_avail_event_set(7);
        q.commit_dirty();
        assert!(dirty_page(3) && !dirty_page(1) && !dirty_page(2));

        // Reading the rings marks nothing.
        mem.reset_dirty();
        let _ = q.len();
        let _ = q.avail_ring_used_event_get();
        q.commit_dirty();
        assert!(clean());
    }

    #[test]
    fn test_add_used() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        let mut q = vq.create_queue();
        assert_eq!(vq.used.idx.get(), 0);

        // Valid queue addresses configuration
        {
            // index too large
            match q.add_used(16, 0x1000) {
                Err(DescIndexOutOfBounds(16)) => (),
                _ => unreachable!(),
            }

            // should be ok
            q.add_used(1, 0x1000).unwrap();
            q.advance_used_ring_idx();
            assert_eq!(vq.used.idx.get(), 1);
            let x = vq.used.ring[0].get();
            assert_eq!(x.id, 1);
            assert_eq!(x.len, 0x1000);
        }
    }

    #[test]
    fn test_used_event() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        let q = vq.create_queue();
        assert_eq!(q.avail_ring_used_event_get(), 0);

        vq.avail.event.set(10);
        assert_eq!(q.avail_ring_used_event_get(), 10);

        vq.avail.event.set(u16::MAX);
        assert_eq!(q.avail_ring_used_event_get(), u16::MAX);
    }

    #[test]
    fn test_set_used_ring_avail_event() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        let mut q = vq.create_queue();
        assert_eq!(vq.used.event.get(), 0);

        q.used_ring_avail_event_set(10);
        assert_eq!(vq.used.event.get(), 10);

        q.used_ring_avail_event_set(u16::MAX);
        assert_eq!(vq.used.event.get(), u16::MAX);
    }

    #[test]
    fn test_needs_kick() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        {
            // If the device doesn't have notification suppression support,
            // `needs_notification()` should always return true.
            q.uses_notif_suppression = false;
            for used_idx in 0..10 {
                for used_event in 0..10 {
                    for num_added in 0..10 {
                        q.next_used = Wrapping(used_idx);
                        vq.avail.event.set(used_event);
                        q.num_added = Wrapping(num_added);
                        assert!(q.prepare_kick());
                    }
                }
            }
        }

        q.enable_notif_suppression();
        {
            // old used idx < used_event < next_used
            q.next_used = Wrapping(10);
            vq.avail.event.set(6);
            q.num_added = Wrapping(5);
            assert!(q.prepare_kick());
        }

        {
            // old used idx = used_event < next_used
            q.next_used = Wrapping(10);
            vq.avail.event.set(6);
            q.num_added = Wrapping(4);
            assert!(q.prepare_kick());
        }

        {
            // used_event < old used idx < next_used
            q.next_used = Wrapping(10);
            vq.avail.event.set(6);
            q.num_added = Wrapping(3);
            assert!(!q.prepare_kick());
        }
    }

    #[test]
    fn test_try_enable_notification() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        q.config.ready = true;

        // We create a simple descriptor chain
        vq.dtable[0].set(0x1000_u64, 0x1000, 0, 0);
        vq.avail.ring[0].set(0);
        vq.avail.idx.set(1);

        assert_eq!(q.len(), 1);

        // Notification suppression is disabled. try_enable_notification shouldn't do anything.
        assert!(q.try_enable_notification().unwrap());
        assert_eq!(q.used_ring_avail_event_get(), 0);

        // Enable notification suppression and check again. There is 1 available descriptor chain.
        // Again nothing should happen.
        q.enable_notif_suppression();
        assert!(!q.try_enable_notification().unwrap());
        assert_eq!(q.used_ring_avail_event_get(), 0);

        // Consume the descriptor. avail_event should be modified
        assert!(q.pop().unwrap().is_some());
        assert!(q.try_enable_notification().unwrap());
        assert_eq!(q.used_ring_avail_event_get(), 1);
    }

    #[test]
    fn test_initialize_with_aligned_pointer() {
        let mut q = Queue::new(FIRECRACKER_MAX_QUEUE_SIZE);

        q.config.ready = true;
        q.config.size = q.config.max_size;

        // Descriptor table must be 16-byte aligned.
        q.config.desc_table_address = GuestAddress(16);
        // Available ring must be 2-byte aligned.
        q.config.avail_ring_address = GuestAddress(2);
        // Used ring must be 4-byte aligned.
        q.config.used_ring_address = GuestAddress(4);

        let mem = single_region_mem(0x10000);
        q.initialize(&mem).unwrap();
    }

    #[test]
    fn test_initialize_with_misaligned_pointer() {
        let mut q = Queue::new(FIRECRACKER_MAX_QUEUE_SIZE);
        q.config.ready = true;
        q.config.size = q.config.max_size;
        let mem = single_region_mem(0x1000);

        // Descriptor table must be 16-byte aligned.
        q.config.desc_table_address = GuestAddress(0xb);
        match q.initialize(&mem) {
            Ok(_) => panic!("Unexpected success"),
            Err(QueueError::PointerNotAligned(addr, alignment)) => {
                assert_eq!(addr % 16, 0xb);
                assert_eq!(alignment, 16);
            }
            Err(e) => panic!("Unexpected error {e:#?}"),
        }
        q.config.desc_table_address = GuestAddress(0x0);

        // Available ring must be 2-byte aligned.
        q.config.avail_ring_address = GuestAddress(0x1);
        match q.initialize(&mem) {
            Ok(_) => panic!("Unexpected success"),
            Err(QueueError::PointerNotAligned(addr, alignment)) => {
                assert_eq!(addr % 2, 0x1);
                assert_eq!(alignment, 2);
            }
            Err(e) => panic!("Unexpected error {e:#?}"),
        }
        q.config.avail_ring_address = GuestAddress(0x0);

        // Used ring must be 4-byte aligned.
        q.config.used_ring_address = GuestAddress(0x3);
        match q.initialize(&mem) {
            Ok(_) => panic!("unexpected success"),
            Err(QueueError::PointerNotAligned(addr, alignment)) => {
                assert_eq!(addr % 4, 0x3);
                assert_eq!(alignment, 4);
            }
            Err(e) => panic!("Unexpected error {e:#?}"),
        }
    }

    #[test]
    fn test_event_indices_ignore_size_changes() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        q.used_ring_avail_event_set(0xbeef);
        vq.avail.event.set(0xcafe);

        q.config.size = 32;
        assert_eq!(q.used_ring_avail_event_get(), 0xbeef);
        assert_eq!(q.avail_ring_used_event_get(), 0xcafe);
    }

    #[test]
    #[should_panic(expected = "outside the range validated at activation")]
    fn test_desc_table_read_past_validated_size_panics() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        q.config.size = 32;
        DescriptorChain::checked_new(q.desc_table, q.config.size, 16);
    }

    #[test]
    #[should_panic(expected = "outside the range validated at activation")]
    fn test_pop_head_index_past_validated_size_panics() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        q.config.size = 32;
        vq.avail.ring[0].set(16);
        vq.avail.idx.set(1);
        let _ = q.pop();
    }

    #[test]
    #[should_panic(expected = "outside the range validated at activation")]
    fn test_next_descriptor_past_validated_size_panics() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();
        vq.dtable[0].set(0x1000, 0x100, VIRTQ_DESC_F_NEXT, 16);

        q.config.size = 32;
        let head = DescriptorChain::checked_new(q.desc_table, q.config.size, 0).unwrap();
        let _ = head.next_descriptor();
    }

    #[test]
    fn test_avail_ring_index_at_validated_size_reads_used_event() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();
        vq.avail.event.set(3);

        q.config.size = 32;
        q.next_avail = Wrapping(16);
        vq.avail.idx.set(17);
        assert_eq!(q.pop().unwrap().unwrap().index, 3);
    }

    #[test]
    #[should_panic(expected = "outside the range validated at activation")]
    fn test_avail_ring_read_past_validated_size_panics() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        q.config.size = 32;
        q.next_avail = Wrapping(17);
        vq.avail.idx.set(18);
        let _ = q.pop();
    }

    #[test]
    #[should_panic(expected = "outside the range validated at activation")]
    fn test_used_ring_write_past_validated_size_panics() {
        let m = &default_mem();
        let vq = VirtQueue::new(GuestAddress(0), m, 16);
        let mut q = vq.create_queue();

        q.config.size = 32;
        q.next_used = Wrapping(16);
        let _ = q.add_used(0, 0);
    }

    #[test]
    fn test_queue_error_display() {
        let err = QueueError::MemoryError(vm_memory::GuestMemoryError::InvalidGuestAddress(
            GuestAddress(0),
        ));
        let _ = format!("{}{:?}", err, err);

        let err = DescIndexOutOfBounds(1);
        let _ = format!("{}{:?}", err, err);
    }
}
