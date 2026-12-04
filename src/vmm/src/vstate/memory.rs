// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the THIRD-PARTY file.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::io::{Seek, SeekFrom};
use std::mem::MaybeUninit;
use std::ops::{Deref, Range};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

use bitvec::vec::BitVec;
use kvm_bindings::{KVM_MEM_LOG_DIRTY_PAGES, kvm_userspace_memory_region};
use serde::{Deserialize, Serialize};
pub use vm_memory::bitmap::{AtomicBitmap, BS, Bitmap, BitmapSlice};
pub use vm_memory::mmap::MmapRegionBuilder;
use vm_memory::mmap::{MmapRegionError, NewBitmap};
pub use vm_memory::{
    Address, ByteValued, Bytes, FileOffset, GuestAddress, GuestMemoryRegion, GuestUsize,
    MemoryRegionAddress, MmapRegion, address,
};
use vm_memory::{
    GuestMemoryBackend, GuestMemoryError, GuestMemoryRegionBytes, VolatileSlice, WriteVolatile,
};

use crate::arch::host_page_size;
use crate::logger::error;
use crate::utils::{mib_to_bytes, u64_to_usize};
use crate::vmm_config::machine_config::HugePageConfig;
use crate::vstate::vm::{KvmVm, VmError};
use crate::{DirtyBitmap, align_down, align_up, warn_unrestricted};

/// Type of GuestMemoryMmap.
pub type GuestMemoryMmap = vm_memory::GuestRegionCollection<GuestRegionMmapExt>;

/// The alignment used to allocate guest memory.
/// Chosen to enable optimizations on host kernel, e.g. allow huge pages at the beginning of the memory space.
const GUEST_MEMORY_ALIGNMENT: usize = mib_to_bytes(2);
/// A mask to extract mmap's flags related to HUGETLB
const HUGETLB_FLAG_MASK: libc::c_int = libc::MAP_HUGETLB | (0x3F << libc::MAP_HUGE_SHIFT);

/// Errors associated with dumping guest memory to file.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum MemoryError {
    /// Cannot dump memory: {0}
    WriteMemory(GuestMemoryError),
    /// Cannot create mmap region: {0}
    MmapRegionError(MmapRegionError),
    /// Cannot create guest memory
    VmMemoryError,
    /// Cannot create memfd: {0}
    Memfd(memfd::Error),
    /// Cannot resize memfd file: {0}
    MemfdSetLen(std::io::Error),
    /// Total sum of memory regions exceeds largest possible file offset
    OffsetTooLarge,
    /// Memory region at {0:#x} starts below the end of the previous one at {1:#x}
    RegionsOutOfOrder(u64, u64),
    /// Cannot retrieve snapshot file metadata: {0}
    FileMetadata(std::io::Error),
    /// Snapshot memory file uses {actual} byte pages, but the huge page configuration requires {expected} byte pages
    SnapshotFilePageSize {
        /// Page size required by the huge page configuration.
        expected: usize,
        /// Page size of the snapshot memory file: the hugetlbfs page size, or 4 KiB otherwise.
        actual: usize,
    },
    /// Cannot punch a hole in the snapshot memory file: {0}
    PunchHole(std::io::Error),
    /// Cannot fault in guest memory to snapshot it: {0}
    PopulateGuestMemory(std::io::Error),
    /// Snapshot memory region at guest address {guest_addr:#x} with size {size} is not aligned to {page_size} bytes
    UnalignedHugetlbfsRegion {
        /// Guest physical start address of the region.
        guest_addr: u64,
        /// Size of the region.
        size: usize,
        /// Required huge page alignment.
        page_size: usize,
    },
    /// Memory region has zero size
    ZeroSize,
    /// Guest memory size of {0} bytes exceeds the architectural maximum of {1} bytes
    GuestMemoryTooLarge(usize, usize),
    /// Memory region has zero slots
    ZeroSlots,
    /// Memory region of {region_size} bytes is not evenly divisible into {slot_count} slots
    Unaligned {
        /// Region size in bytes.
        region_size: u64,
        /// Number of slots declared in the snapshot.
        slot_count: usize,
    },
    /// Error protecting memory slot: {0}
    Mprotect(std::io::Error),
    /// Error calling madvise: {0}
    Madvise(std::io::Error),
    /// Size too large for i64 conversion
    SlotSizeTooLarge,
    /// Seek error: {0}
    SeekError(std::io::Error),
    /// Volatile memory error: {0}
    VolatileMemoryError(vm_memory::VolatileMemoryError),
}

impl From<vm_memory::VolatileMemoryError> for MemoryError {
    fn from(e: vm_memory::VolatileMemoryError) -> Self {
        MemoryError::VolatileMemoryError(e)
    }
}

/// Type of the guest region
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum GuestRegionType {
    /// Guest DRAM
    Dram,
    /// Hotpluggable memory
    Hotpluggable,
}

/// A region of guest memory. Unmapped on drop.
/// This struct doesn't provide any facility to access the memory or read its properties, see [GuestRegionMmap].
#[derive(Debug)]
struct RawGuestRegionMmap {
    mmap_address: *mut u8,
    mmap_size: usize,
}

impl RawGuestRegionMmap {
    /// Allocates a `PROT_NONE` region of memory, aligned to [`GUEST_MEMORY_ALIGNMENT`] (2 MiB).
    ///
    /// To actually use the memory, callers must either re-map it (e.g. with `MAP_FIXED`) or use
    /// [`Self::allocate`] which does this automatically.
    ///
    /// # Size rounding
    ///
    /// The returned `mmap_size` may be **larger** than `requested_size`: it is rounded up to the
    /// nearest multiple of the page size used for the mapping. For regular mappings this is the
    /// host page size (typically 4 KiB); for hugetlb mappings it is the huge page size (2 MiB).
    /// This is because `mmap`/`munmap` operate at page granularity — the kernel cannot map or
    /// protect a partial page. For example, requesting 5000 bytes on a 4 KiB-page host yields
    /// an `mmap_size` of 8192 bytes (2 pages).
    ///
    /// The invariant is: `mmap_size == align_up!(requested_size, page_size)`.
    fn allocate_protected(
        requested_size: usize,
        hugetlb_flags: libc::c_int,
    ) -> Result<Self, MemoryError> {
        // Strategy: over-allocate by up to `GUEST_MEMORY_ALIGNMENT - page_size`, then trim
        // the unaligned head and tail via munmap, leaving a 2 MiB-aligned region of
        // `size_page_multiple` bytes.
        //
        //         ptr                          ptr + alloc_size
        //          |                                  |
        //          v                                  v
        //          +------+------------------+--------+
        //          | head |   guest memory   |  tail  |
        //          +------+------------------+--------+
        //                 ^                  ^
        //                 |                  |
        //           aligned_ptr       aligned_ptr + size_page_multiple
        //          (2 MiB-aligned)
        //
        //  1. Round requested_size up to page size -> `size_page_multiple`.
        //  2. mmap(`size_page_multiple + GUEST_MEMORY_ALIGNMENT - page_size`) -> `ptr`.
        //     `ptr` is page-aligned, so the worst-case distance to the next 2 MiB boundary
        //     is `GUEST_MEMORY_ALIGNMENT - page_size` bytes. This guarantees the allocation
        //     contains at least one 2 MiB-aligned region of `size_page_multiple` bytes.
        //  3. Compute `aligned_ptr` = first 2 MiB boundary ≥ `ptr`.
        //  4. munmap the head (`ptr..aligned_ptr`) and tail (`aligned_ptr + size_page_multiple..end`).
        //  5. Return the 2 MiB-aligned region of `size_page_multiple` bytes.
        //
        // Note: when `hugetlb_flags` is set, `page_size` equals `GUEST_MEMORY_ALIGNMENT` (2 MiB),
        // so `alloc_size == size_page_multiple` (no over-allocation). This is correct because the
        // kernel guarantees hugetlb mappings are already aligned to the huge page size.
        if requested_size == 0 {
            return Err(MemoryError::ZeroSize);
        }
        let page_size = Self::page_size(hugetlb_flags);
        let size_page_multiple = align_up!(requested_size, page_size);

        // Over-allocate to guarantee we can find a 2 MiB-aligned sub-region of the desired size.
        // The over-allocation is `GUEST_MEMORY_ALIGNMENT - page_size` because the mmap return
        // address is page-aligned, so we need at most that many extra bytes to reach the next
        // 2 MiB boundary. For hugetlb (page_size == 2 MiB), this is zero — no over-allocation
        // needed since the kernel already returns 2 MiB-aligned addresses.
        let alloc_size = size_page_multiple + GUEST_MEMORY_ALIGNMENT - page_size;

        // SAFETY: anonymous private mapping with no fd; does not alias existing memory.
        // The returned region is PROT_NONE (inaccessible) until the caller re-maps it.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                alloc_size,
                libc::PROT_NONE,
                hugetlb_flags | libc::MAP_PRIVATE | libc::MAP_NORESERVE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(MemoryError::MmapRegionError(MmapRegionError::Mmap(
                std::io::Error::last_os_error(),
            )));
        }

        // Find the first 2 MiB-aligned address within the allocation.
        let aligned_ptr = align_up!(ptr as usize, GUEST_MEMORY_ALIGNMENT);

        // Compute head/tail sizes to trim. Both are guaranteed to be page-aligned because
        // `ptr` is page-aligned (from mmap), `aligned_ptr` is 2 MiB-aligned (a multiple of
        // page size), and `size_page_multiple` is a page multiple by construction.
        let head_size = aligned_ptr - ptr as usize;
        let tail_size = alloc_size - head_size - size_page_multiple;

        // Sanity checks: the three parts must exactly partition the allocation.
        assert_eq!(
            head_size + size_page_multiple + tail_size,
            alloc_size,
            "Allocated memory is not fully partitioned"
        );
        assert_eq!(
            ptr as usize + head_size,
            aligned_ptr,
            "Head and aligned portion aren't adjacent"
        );
        assert_eq!(
            aligned_ptr + size_page_multiple,
            ptr as usize + alloc_size - tail_size,
            "Tail and aligned portion aren't adjacent"
        );
        assert_eq!(
            head_size % page_size,
            0,
            "head size is not a multiple of page-size"
        );
        assert_eq!(
            tail_size % page_size,
            0,
            "tail size is not a multiple of page-size"
        );

        // Unmap the head and tail to release them back to the kernel.
        // Failures are non-critical (at worst we leak a `PROT_NONE` VMA slot), so we only print a warning.
        if head_size > 0 {
            // SAFETY: `ptr` is page-aligned and `head_size` is a page multiple within our mapping.
            let ret = unsafe { libc::munmap(ptr, head_size) };
            if ret != 0 {
                warn_unrestricted!("munmap failed: {}", std::io::Error::last_os_error(),);
            }
        }
        if tail_size > 0 {
            // SAFETY: address is page-aligned and `tail_size` is a page multiple within our mapping.
            let ret = unsafe {
                libc::munmap((aligned_ptr + size_page_multiple) as *mut c_void, tail_size)
            };
            if ret != 0 {
                warn_unrestricted!("munmap failed: {}", std::io::Error::last_os_error(),);
            }
        }

        Ok(Self {
            mmap_address: aligned_ptr as *mut u8,
            mmap_size: size_page_multiple,
        })
    }

    /// Allocates a region of memory of the given size, aligned with [GUEST_MEMORY_ALIGNMENT].
    ///
    /// Note: the returned region of memory might be bigger than the requested size, as it is aligned to page-size.
    fn allocate(
        size: usize,
        prot: libc::c_int,
        flags: libc::c_int,
        fd: libc::c_int,
        offset: libc::off_t,
    ) -> Result<Self, MemoryError> {
        let hugetlb_flags = Self::extract_huge_tlb_mmap_flags(flags);

        // This function works by doing a mmap fixed over a GuestMmapRegion allocated with PROT_NONE.
        let ret = Self::allocate_protected(size, hugetlb_flags)?;

        // SAFETY: this mmap is performed over the same memory region we just allocated, so it's
        // guarantee it's not in use elsewhere.
        let addr = unsafe {
            libc::mmap(
                ret.mmap_address.cast::<c_void>(),
                ret.mmap_size,
                prot,
                flags | libc::MAP_FIXED,
                fd,
                offset,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(MemoryError::MmapRegionError(MmapRegionError::Mmap(
                std::io::Error::last_os_error(),
            )));
        }
        assert_eq!(
            addr.cast::<u8>(),
            ret.mmap_address,
            "mmap fixed returned a different address"
        );

        Ok(ret)
    }

    /// Given some mmap flags, extracts the ones related to hugetlb
    fn extract_huge_tlb_mmap_flags(flags: libc::c_int) -> libc::c_int {
        flags & HUGETLB_FLAG_MASK
    }

    fn page_size(flags: libc::c_int) -> usize {
        match Self::extract_huge_tlb_mmap_flags(flags) {
            0 => host_page_size(),
            flags if flags == libc::MAP_HUGETLB | libc::MAP_HUGE_2MB => mib_to_bytes(2),
            _ => unreachable!("Only 2MiB hugetlb pages are supported"),
        }
    }
}

impl Drop for RawGuestRegionMmap {
    fn drop(&mut self) {
        // SAFETY: All memory access is done via GuestRegionMmap, and at this point there are no references to that.
        let ret = unsafe { libc::munmap(self.mmap_address.cast::<c_void>(), self.mmap_size) };
        // Panicking if unmapping failed: otherwise the guest memory might still be accessible after drop!
        assert_eq!(
            ret,
            0,
            "munmap of guest region failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// SAFETY: Send and Sync aren't automatically inherited for the raw address pointer.
/// RawGuestRegionMmap exclusively owns the memory region and doesn't expose the raw pointer for concurrent mutation.
unsafe impl Send for RawGuestRegionMmap {}
/// SAFETY: See comment above.
unsafe impl Sync for RawGuestRegionMmap {}

/// A shared, writable mapping of a file that does not reserve backing pages. Unmapped on drop.
#[derive(Debug)]
pub(crate) struct SharedFileMapping(RawGuestRegionMmap);

impl SharedFileMapping {
    /// Maps the first `len` bytes of `file`, which must be at least `len` bytes long and open for
    /// reading and writing.
    pub(crate) fn new(file: &File, len: usize) -> Result<Self, MemoryError> {
        // MAP_NORESERVE: on hugetlbfs, the mapping would otherwise reserve huge pages for the whole
        // file, including its holes.
        RawGuestRegionMmap::allocate(
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_NORESERVE,
            file.as_raw_fd(),
            0,
        )
        .map(Self)
    }

    /// Returns the mapped bytes.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: The mapping is readable and writable for `mmap_size` bytes, lives as long as
        // `self`, and is not shared with a guest, so the exclusive borrow of `self` guarantees no
        // other reference to it.
        unsafe { std::slice::from_raw_parts_mut(self.0.mmap_address, self.0.mmap_size) }
    }
}

/// A region of guest memory. Unmapped on drop.
/// Note: this implements automatic defer for vm_memory::GuestRegionMmap, so it can be used in its place.
#[derive(Debug)]
pub struct GuestRegionMmap {
    /// Held for its `Drop` impl which unmaps the guest memory region.
    _region: RawGuestRegionMmap,
    proxy: vm_memory::GuestRegionMmap<Option<AtomicBitmap>>,
}

impl Deref for GuestRegionMmap {
    type Target = vm_memory::GuestRegionMmap<Option<AtomicBitmap>>;

    fn deref(&self) -> &Self::Target {
        &self.proxy
    }
}

impl GuestRegionMmap {
    /// Creates a new [GuestRegionMmap], by actually allocating the guest memory with the given properties.
    pub(crate) fn allocate(
        guest_base: GuestAddress,
        size: usize,
        prot: libc::c_int,
        flags: libc::c_int,
        file_offset: Option<FileOffset>,
        track_dirty_pages: bool,
    ) -> Result<Self, MemoryError> {
        let (fd, offset) = if let Some(ref f_off) = file_offset {
            let fd = f_off.file().as_raw_fd();
            let offset = f_off
                .start()
                .try_into()
                .map_err(|_| MemoryError::OffsetTooLarge)?;
            (fd, offset)
        } else {
            (-1, 0)
        };
        let region = RawGuestRegionMmap::allocate(size, prot, flags, fd, offset)?;

        let mut builder = MmapRegionBuilder::new_with_bitmap(
            size,
            track_dirty_pages.then(|| AtomicBitmap::with_len(size)),
        )
        .with_mmap_prot(prot)
        .with_mmap_flags(flags);

        if let Some(file_offset) = file_offset {
            builder = builder.with_file_offset(file_offset);
        }

        // SAFETY: the memory mapping is valid, and has the same flags passed to builder.
        unsafe {
            builder = builder.with_raw_mmap_pointer(region.mmap_address);
        }

        let mmap_region = builder.build().map_err(MemoryError::MmapRegionError)?;
        // The memory cannot be double-owned: OwnedRegionMmap should be responsible for deallocation
        assert!(!mmap_region.owned());
        // `region` and `mapping` need to point to the same address.
        assert_eq!(region.mmap_address, mmap_region.as_ptr());
        // Size might differ, as region.mmap_size is page-aligned. But it for sure cannot be smaller.
        assert!(region.mmap_size >= mmap_region.size());

        Ok(GuestRegionMmap {
            _region: region,
            proxy: vm_memory::GuestRegionMmap::new(mmap_region, guest_base)
                .ok_or(MemoryError::VmMemoryError)?,
        })
    }
}

/// An extension to GuestMemoryRegion that can be split into multiple KVM slots of
/// the same slot_size, and stores the type of region, and the starting KVM slot number.
#[derive(Debug)]
pub struct GuestRegionMmapExt {
    /// the wrapped GuestRegionMmap
    pub inner: GuestRegionMmap,
    /// the type of region
    pub region_type: GuestRegionType,
    /// the starting KVM slot number assigned to this region
    pub slot_from: u32,
    /// the size of the slots of this region. Hotpluggable slots are a multiple of 64 host pages
    /// (256 KiB with 4 KiB pages), so each starts on a word of the region's dirty bitmap.
    slot_size: usize,
    /// a bitvec indicating whether slot `i` is plugged into KVM (1) or not (0)
    pub plugged: Mutex<BitVec>,
}

/// A guest memory slot, which is a slice of a guest memory region
#[derive(Debug)]
pub struct GuestMemorySlot<'a> {
    /// KVM memory slot number
    pub(crate) slot: u32,
    /// Start guest address of the slot
    pub(crate) guest_addr: GuestAddress,
    /// Corresponding slice in host memory
    pub(crate) slice: VolatileSlice<'a, BS<'a, Option<AtomicBitmap>>>,
}

impl From<&GuestMemorySlot<'_>> for kvm_userspace_memory_region {
    fn from(mem_slot: &GuestMemorySlot) -> Self {
        let flags = if mem_slot.slice.bitmap().is_some() {
            KVM_MEM_LOG_DIRTY_PAGES
        } else {
            0
        };
        kvm_userspace_memory_region {
            flags,
            slot: mem_slot.slot,
            guest_phys_addr: mem_slot.guest_addr.raw_value(),
            memory_size: mem_slot.slice.len() as u64,
            userspace_addr: mem_slot.slice.ptr_guard().as_ptr() as u64,
        }
    }
}

impl<'a> GuestMemorySlot<'a> {
    /// Dumps the dirty pages in this slot onto the writer
    // Inlined into a large caller, this loop runs out of registers and slows down.
    #[inline(never)]
    pub(crate) fn dump_dirty<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        dirty_bitmap: &[u64],
        page_size: usize,
    ) -> Result<(), MemoryError> {
        // A slot is a whole number of pages: KVM rejects any other size.
        let pages = self.slice.len() / page_size;
        assert_eq!(dirty_bitmap.len(), pages.div_ceil(64));

        // The first page at or after `page` whose bit is `dirty`, or `pages` if there is none. A
        // clean page is a set bit in the inverted word.
        let next = |page: usize, dirty: bool| {
            if page >= pages {
                return pages;
            }
            let invert = if dirty { 0 } else { u64::MAX };
            let mut word = page / 64;
            let mut bits = (dirty_bitmap[word] ^ invert) & (u64::MAX << (page % 64));
            while bits == 0 {
                word += 1;
                if word * 64 >= pages {
                    return pages;
                }
                bits = dirty_bitmap[word] ^ invert;
            }
            (word * 64 + bits.trailing_zeros() as usize).min(pages)
        };
        let seek = |writer: &mut T, count: usize| -> Result<(), MemoryError> {
            let offset =
                i64::try_from(count * page_size).map_err(|_| MemoryError::SlotSizeTooLarge)?;
            writer
                .seek(SeekFrom::Current(offset))
                .map_err(MemoryError::SeekError)?;
            Ok(())
        };

        // Write each run of dirty pages in one call and seek over the clean pages, including the
        // trailing ones, so that the next slot starts writing at the correct offset.
        let mut position = 0;
        loop {
            let start = next(position, true);
            if start > position {
                seek(writer, start - position)?;
            }
            if start == pages {
                break;
            }
            let end = next(start, false);
            let run = self
                .slice
                .subslice(start * page_size, (end - start) * page_size)?;
            writer.write_all_volatile(&run)?;
            position = end;
        }
        Ok(())
    }

    /// Makes the slot host memory PROT_NONE (true) or PROT_READ|PROT_WRITE (false)
    pub(crate) fn protect(&self, protected: bool) -> Result<(), MemoryError> {
        let prot = if protected {
            libc::PROT_NONE
        } else {
            libc::PROT_READ | libc::PROT_WRITE
        };
        // SAFETY: Parameters refer to an existing host memory region
        let ret = unsafe {
            libc::mprotect(
                self.slice.ptr_guard_mut().as_ptr().cast(),
                self.slice.len(),
                prot,
            )
        };
        if ret != 0 {
            Err(MemoryError::Mprotect(std::io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }
}

impl GuestRegionMmapExt {
    /// Whether the mapping is `MAP_SHARED`, so another mapping of the same
    /// file sees the same pages.
    pub fn is_shared(&self) -> bool {
        self.inner.flags() & libc::MAP_SHARED != 0
    }

    /// Adds a DRAM region which only contains a single plugged slot
    pub(crate) fn dram_from_mmap_region(region: GuestRegionMmap, slot: u32) -> Self {
        let slot_size = u64_to_usize(region.len());
        GuestRegionMmapExt {
            inner: region,
            region_type: GuestRegionType::Dram,
            slot_from: slot,
            slot_size,
            plugged: Mutex::new(BitVec::repeat(true, 1)),
        }
    }

    /// Adds an hotpluggable region which can contain multiple slots and is initially unplugged
    pub(crate) fn hotpluggable_from_mmap_region(
        region: GuestRegionMmap,
        slot_from: u32,
        slot_size: usize,
    ) -> Self {
        let slot_cnt = (u64_to_usize(region.len())) / slot_size;
        assert!(
            slot_size.is_multiple_of(64 * host_page_size()),
            "hotpluggable slot size {slot_size} is not a multiple of 64 host pages"
        );

        GuestRegionMmapExt {
            inner: region,
            region_type: GuestRegionType::Hotpluggable,
            slot_from,
            slot_size,
            plugged: Mutex::new(BitVec::repeat(false, slot_cnt)),
        }
    }

    pub(crate) fn from_state(
        region: GuestRegionMmap,
        state: &GuestMemoryRegionState,
        slot_from: u32,
    ) -> Result<Self, MemoryError> {
        let slot_cnt = state.plugged.len();
        let region_len = u64_to_usize(region.len());
        let slot_size = region_len
            .checked_div(slot_cnt)
            .ok_or(MemoryError::ZeroSlots)?;
        if slot_size * slot_cnt != region_len {
            return Err(MemoryError::Unaligned {
                region_size: region.len(),
                slot_count: slot_cnt,
            });
        }

        Ok(GuestRegionMmapExt {
            inner: region,
            slot_size,
            region_type: state.region_type,
            slot_from,
            plugged: Mutex::new(BitVec::from_iter(state.plugged.iter())),
        })
    }

    /// Check whether the given guest address range falls within plugged slots.
    pub(crate) fn check_range_plugged(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
    ) -> Result<(), GuestMemoryError> {
        // caddr is guaranteed to be within the region by the caller
        // (try_for_each_region_in_range and discard_range validate this).
        let from = self
            .start_addr()
            .checked_add(caddr.raw_value())
            .expect("caddr should be within the region");
        if self
            .slots_intersecting_range(from, len)
            .any(|(_, plugged)| !plugged)
        {
            return Err(GuestMemoryError::HostAddressNotAvailable);
        }
        Ok(())
    }

    pub(crate) fn slot_cnt(&self) -> u32 {
        u32::try_from(u64_to_usize(self.len()) / self.slot_size).unwrap()
    }

    /// The words of slot `index` in a bitmap of the whole region, one bit per page.
    pub(crate) fn slot_words(&self, index: usize) -> Range<usize> {
        let pages = self.slot_size / host_page_size();
        assert_eq!(index * pages % 64, 0);
        let first = index * pages / 64;
        first..first + pages.div_ceil(64)
    }

    pub(crate) fn mem_slot(&self, slot: u32) -> GuestMemorySlot<'_> {
        assert!(slot >= self.slot_from && slot < self.slot_from + self.slot_cnt());

        let offset = ((slot - self.slot_from) as u64) * (self.slot_size as u64);

        GuestMemorySlot {
            slot,
            guest_addr: self.start_addr().unchecked_add(offset),
            slice: self
                .inner
                .get_slice(MemoryRegionAddress(offset), self.slot_size)
                .expect("slot range should be valid"),
        }
    }

    /// Returns a snapshot of the slots and their state at the time of calling
    ///
    /// Note: to avoid TOCTOU races use only within VMM thread.
    pub(crate) fn slots(&self) -> impl Iterator<Item = (GuestMemorySlot<'_>, bool)> {
        self.plugged
            .lock()
            .unwrap()
            .iter()
            .enumerate()
            .map(|(i, b)| {
                (
                    self.mem_slot(self.slot_from + u32::try_from(i).unwrap()),
                    *b,
                )
            })
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// Returns a snapshot of the plugged slots at the time of calling
    ///
    /// Note: to avoid TOCTOU races use only within VMM thread.
    pub(crate) fn plugged_slots(&self) -> impl Iterator<Item = GuestMemorySlot<'_>> {
        self.slots()
            .filter(|(_, plugged)| *plugged)
            .map(|(slot, _)| slot)
    }

    pub(crate) fn slots_intersecting_range(
        &self,
        from: GuestAddress,
        len: usize,
    ) -> impl Iterator<Item = (GuestMemorySlot<'_>, bool)> {
        self.slots().filter(move |(slot, _)| {
            // Two intervals [a, b) and [c, d) intersect iff a < d && c < b.
            // This correctly handles the containment case where the slot fully
            // contains the range (or vice versa).
            let slot_start = slot.guest_addr;
            let Some(slot_end) = slot_start.checked_add(slot.slice.len() as u64) else {
                return false;
            };
            let Some(range_end) = from.checked_add(len as u64) else {
                return false;
            };
            slot_start < range_end && from < slot_end
        })
    }

    /// (un)plug a slot from an Hotpluggable memory region
    pub(crate) fn update_slot(
        &self,
        vm: &KvmVm,
        mem_slot: &GuestMemorySlot<'_>,
        plug: bool,
    ) -> Result<(), VmError> {
        // This function can only be called on hotpluggable regions!
        assert!(self.region_type == GuestRegionType::Hotpluggable);

        let mut bitmap_guard = self.plugged.lock().unwrap();
        let idx = (mem_slot.slot - self.slot_from) as usize;
        if bitmap_guard[idx] == plug {
            return Ok(());
        }

        // Commit the bitmap only once the protection and the KVM slot have both changed, rolling
        // back the first step if the second fails. A failed rollback has no way back, so it panics.
        let kvm_region = kvm_userspace_memory_region::from(mem_slot);
        if plug {
            // make it accessible _before_ adding it to KVM
            mem_slot.protect(false)?;
            if let Err(err) = vm.set_user_memory_region(kvm_region) {
                mem_slot
                    .protect(true)
                    .expect("cannot roll back the virtio-mem slot protection");
                return Err(err);
            }
            bitmap_guard.set(idx, true);
        } else {
            // to remove it we need to pass a size of zero
            let mut removed_region = kvm_region;
            removed_region.memory_size = 0;
            vm.set_user_memory_region(removed_region)?;
            // make it protected _after_ removing it from KVM
            if let Err(err) = mem_slot.protect(true) {
                vm.set_user_memory_region(kvm_region)
                    .expect("cannot roll back the virtio-mem slot in KVM");
                return Err(err.into());
            }
            bitmap_guard.set(idx, false);
        }
        Ok(())
    }

    pub(crate) fn discard_range(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
    ) -> Result<(), GuestMemoryError> {
        // The address and length can come straight from a guest descriptor (balloon), so reject
        // ranges that are not host page aligned or that run past the end of the region.
        let page_size = host_page_size() as u64;
        let start = caddr.raw_value();
        let aligned = start.is_multiple_of(page_size) && (len as u64).is_multiple_of(page_size);
        let Some(end) = start
            .checked_add(len as u64)
            .filter(|&end| aligned && end <= self.len())
        else {
            return Err(GuestMemoryError::InvalidGuestAddress(
                self.start_addr().unchecked_add(start),
            ));
        };

        // Only whole backing pages can be freed. With hugetlbfs, the partial huge pages at either
        // end of the range are zeroed instead, which allocates them if they were not backed yet.
        // Linux guests inflate the traditional balloon at most 1 MiB at a time, so with
        // hugetlbfs, inflation frees nothing and can increase host memory use. Free page hinting
        // reports whole huge pages, and so does free page reporting by default.
        let backing_page_size = RawGuestRegionMmap::page_size(self.inner.flags()) as u64;
        let backing_aligned_start = align_up!(start, backing_page_size).min(end);
        let backing_aligned_end = align_down!(end, backing_page_size).max(backing_aligned_start);
        let backing_aligned_addr = MemoryRegionAddress(backing_aligned_start);
        let backing_aligned_len = u64_to_usize(backing_aligned_end - backing_aligned_start);
        match (self.inner.file_offset(), self.inner.flags()) {
            _ if backing_aligned_len == 0 => (),
            // If and only if we are resuming from a snapshot file, we have a file and it's mapped
            // private
            (Some(_), flags) if flags & libc::MAP_PRIVATE != 0 => {
                self.remap_anonymous_range(backing_aligned_addr, backing_aligned_len)?
            }
            // MADV_REMOVE frees the backing pages of a shared file mapping and, unlike fallocate,
            // sends UFFD_EVENT_REMOVE to a registered userfaultfd.
            (Some(_), _) => {
                self.madvise_range(backing_aligned_addr, backing_aligned_len, libc::MADV_REMOVE)?
            }
            (None, _) => self.madvise_range(
                backing_aligned_addr,
                backing_aligned_len,
                libc::MADV_DONTNEED,
            )?,
        }

        for (edge_start, edge_end) in [(start, backing_aligned_start), (backing_aligned_end, end)] {
            let edge_addr = MemoryRegionAddress(edge_start);
            let edge_len = u64_to_usize(edge_end - edge_start);
            // Unplugged slots are PROT_NONE, and snapshots store them as holes.
            if edge_len == 0 || self.check_range_plugged(edge_addr, edge_len).is_err() {
                continue;
            }
            let edge = self.get_slice(edge_addr, edge_len)?;
            // SAFETY: `get_slice` bounds `edge` within this region's mapping,
            // and plugged memory is writable.
            unsafe { std::ptr::write_bytes(edge.ptr_guard_mut().as_ptr(), 0, edge.len()) };
        }
        Ok(())
    }

    fn remap_anonymous_range(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
    ) -> Result<(), GuestMemoryError> {
        // Mmap a new anonymous region over the present one in order to create a hole
        // with zero pages.
        // This workaround is (only) needed after resuming from a snapshot file because the
        // guest memory is mmaped from file as private. In this case, MADV_DONTNEED on the
        // file only drops any anonymous pages in range, but subsequent accesses would read
        // whatever page is stored on the backing file. Mmapping anonymous pages ensures
        // it's zeroed.
        // Keep MAP_NORESERVE to match the flags the region was created with (see `create`).
        // Without it the replacement is subject to overcommit accounting and can fail with
        // ENOMEM, by which point MAP_FIXED has already unmapped the range.
        // Keep the region's hugetlb flags, so restored hugetlbfs memory stays on huge pages.
        // TODO: this does not re-apply the region's madvise flags, so it would drop the
        // MADV_HUGEPAGE hint on a THP + file-restore VM. That combination is unsupported
        // today; revisit if it becomes supported.
        //
        // Map each intersecting slot directly to its final protection: fully unplugged
        // slots get PROT_NONE, plugged (or mixed) slots stay PROT_READ | PROT_WRITE. This
        // avoids mapping the whole range PROT_READ | PROT_WRITE and then reprotecting the
        // unplugged slots.
        let base = self.start_addr().raw_value();
        let from = base
            .checked_add(caddr.raw_value())
            .expect("caddr should be within the region");
        let to = from
            .checked_add(len as u64)
            .expect("range should be within the region");
        let hugetlb_flags = RawGuestRegionMmap::extract_huge_tlb_mmap_flags(self.inner.flags());
        for (slot, plugged) in self.slots_intersecting_range(GuestAddress(from), len) {
            let slot_start = slot.guest_addr.raw_value();
            let slot_end = slot_start
                .checked_add(slot.slice.len() as u64)
                .expect("slot should be within the region");
            let start = slot_start.max(from);
            let end = slot_end.min(to);
            let host = self.get_host_address(MemoryRegionAddress(start - base))?;
            let prot = if plugged {
                libc::PROT_READ | libc::PROT_WRITE
            } else {
                libc::PROT_NONE
            };
            // SAFETY: [start, end) is clamped to this slot, so `host` and the length are
            // within the region's existing mapping. MAP_FIXED replaces exactly that range.
            let ret = unsafe {
                libc::mmap(
                    host.cast(),
                    u64_to_usize(end - start),
                    prot,
                    libc::MAP_FIXED
                        | libc::MAP_ANONYMOUS
                        | libc::MAP_PRIVATE
                        | libc::MAP_NORESERVE
                        | hugetlb_flags,
                    -1,
                    0,
                )
            };
            // MAP_FIXED has already unmapped the old range, so a failure here cannot be
            // recovered from.
            if ret == libc::MAP_FAILED {
                panic!(
                    "discard_range: mmap failed: {:?}",
                    std::io::Error::last_os_error()
                );
            }
        }
        Ok(())
    }

    fn madvise_range(
        &self,
        caddr: MemoryRegionAddress,
        len: usize,
        advice: libc::c_int,
    ) -> Result<(), GuestMemoryError> {
        let host_addr = self.get_host_address(caddr)?;
        // SAFETY: `discard_range` checked that the range is aligned and lies within this region.
        let ret = unsafe { libc::madvise(host_addr.cast(), len, advice) };
        if ret < 0 {
            let os_error = std::io::Error::last_os_error();
            error!("discard_range: madvise failed: {:?}", os_error);
            return Err(GuestMemoryError::IOError(os_error));
        }
        Ok(())
    }
}

impl Deref for GuestRegionMmapExt {
    type Target = MmapRegion<Option<AtomicBitmap>>;

    fn deref(&self) -> &MmapRegion<Option<AtomicBitmap>> {
        &self.inner
    }
}

impl GuestMemoryRegionBytes for GuestRegionMmapExt {}

#[allow(clippy::cast_possible_wrap)]
#[allow(clippy::cast_possible_truncation)]
impl GuestMemoryRegion for GuestRegionMmapExt {
    type B = Option<AtomicBitmap>;

    fn len(&self) -> GuestUsize {
        self.inner.len()
    }

    fn start_addr(&self) -> GuestAddress {
        self.inner.start_addr()
    }

    fn bitmap(&self) -> BS<'_, Self::B> {
        self.inner.bitmap()
    }

    fn get_host_address(
        &self,
        addr: MemoryRegionAddress,
    ) -> vm_memory::guest_memory::Result<*mut u8> {
        self.inner.get_host_address(addr)
    }

    fn file_offset(&self) -> Option<&FileOffset> {
        self.inner.file_offset()
    }

    fn get_slice(
        &self,
        offset: MemoryRegionAddress,
        count: usize,
    ) -> vm_memory::guest_memory::Result<VolatileSlice<'_, BS<'_, Self::B>>> {
        self.inner.get_slice(offset, count)
    }
}

/// Creates a `Vec` of anonymous `GuestRegionMmap` with the given configuration.
pub fn memory_regions_from_ranges(
    regions: &[(GuestAddress, usize)],
    mmap_flags: libc::c_int,
    track_dirty_pages: bool,
    madvise_flags: libc::c_int,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    regions
        .iter()
        .map(|&(start, size)| {
            memory_region_from_range(
                start,
                size,
                mmap_flags,
                None,
                track_dirty_pages,
                madvise_flags,
            )
        })
        .collect()
}

/// Creates a `Vec` of `GuestRegionMmap` mapped from a file: the first region at `file_offset`,
/// each following one right after the previous.
pub fn memory_regions_from_ranges_file_backed(
    regions: &[(GuestAddress, usize)],
    mmap_flags: libc::c_int,
    file_offset: FileOffset,
    track_dirty_pages: bool,
    madvise_flags: libc::c_int,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    let end = regions
        .iter()
        .try_fold(file_offset.start(), |acc, &(_, size)| {
            acc.checked_add(size as u64)
        })
        .ok_or(MemoryError::OffsetTooLarge)?;
    // Use the end offset rather than `fstat`: a block device reports `st_size == 0`.
    let file_size = file_offset
        .file()
        .seek(SeekFrom::End(0))
        .map_err(MemoryError::SeekError)?;

    // Ensure we do not mmap beyond EOF. The kernel would allow that, but a SIGBUS is triggered
    // on an attempted access to a page of the mapping that lies beyond the end of the file.
    if end > file_size {
        return Err(MemoryError::OffsetTooLarge);
    }

    let mut offset = file_offset.start();
    regions
        .iter()
        .map(|&(start, size)| {
            let guest_memory = memory_region_from_range(
                start,
                size,
                mmap_flags,
                Some(FileOffset::from_arc(Arc::clone(file_offset.arc()), offset)),
                track_dirty_pages,
                madvise_flags,
            )?;
            offset += size as u64;
            Ok(guest_memory)
        })
        .collect()
}

/// Creates a single `GuestRegionMmap`, mapped from `file_offset` if given.
fn memory_region_from_range(
    start: GuestAddress,
    size: usize,
    mmap_flags: libc::c_int,
    file_offset: Option<FileOffset>,
    track_dirty_pages: bool,
    madvise_flags: libc::c_int,
) -> Result<GuestRegionMmap, MemoryError> {
    let guest_memory = GuestRegionMmap::allocate(
        start,
        size,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_NORESERVE | mmap_flags,
        file_offset,
        track_dirty_pages,
    )?;
    // SAFETY: The referenced memory was just mapped.
    let ret = unsafe {
        libc::madvise(
            guest_memory.as_ptr().cast(),
            guest_memory.size(),
            madvise_flags,
        )
    };
    if ret != 0 {
        return Err(MemoryError::Madvise(io::Error::last_os_error()));
    }
    Ok(guest_memory)
}

/// Creates a GuestMemoryMmap from raw regions.
pub fn anonymous(
    regions: &[(GuestAddress, usize)],
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    memory_regions_from_ranges(
        regions,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | huge_pages.mmap_flags(),
        track_dirty_pages,
        huge_pages.madvise_flags(),
    )
}

/// A single memfd backing all guest memory regions, laid out like a guest memory snapshot file.
///
/// Regions are allocated in order with [`MemfdBacking::allocate`]. The memfd is sized up front
/// and sealed, so the total size of all regions must be known when creating it.
#[derive(Debug)]
pub struct MemfdBacking {
    /// The memfd. In an [Arc], so it can be placed inside a [FileOffset].
    pub file: Arc<File>,
    /// Size of the part of the memfd that regions have been mapped from so far. The next region
    /// is mapped at this offset.
    allocated_size: u64,
    /// Guest address at which the last allocated region ends. The next region must start at or
    /// after it.
    next_guest_addr: GuestAddress,
}

impl MemfdBacking {
    /// Creates a sealed memfd of `total_size` bytes.
    pub fn new(total_size: u64, huge_pages: HugePageConfig) -> Result<Self, MemoryError> {
        let memfd_file = create_memfd(total_size, huge_pages.into())?.into_file();
        Ok(Self {
            file: Arc::new(memfd_file),
            allocated_size: 0,
            next_guest_addr: GuestAddress(0),
        })
    }

    /// Maps `regions` `MAP_SHARED` from the memfd, one after the other, right after the regions
    /// allocated so far. Fails if they do not fit in what is left of the memfd, if they are not in
    /// increasing guest address order, or if any of them starts below the end of a previously
    /// allocated region.
    pub fn allocate(
        &mut self,
        regions: &[(GuestAddress, usize)],
        track_dirty_pages: bool,
        huge_pages: HugePageConfig,
    ) -> Result<Vec<GuestRegionMmap>, MemoryError> {
        let mut next_guest_addr = self.next_guest_addr;
        for &(start, size) in regions {
            if start < next_guest_addr {
                return Err(MemoryError::RegionsOutOfOrder(start.0, next_guest_addr.0));
            }
            next_guest_addr = start
                .checked_add(size as u64)
                .ok_or(MemoryError::OffsetTooLarge)?;
        }

        let guest_memory = memory_regions_from_ranges_file_backed(
            regions,
            libc::MAP_SHARED | huge_pages.mmap_flags(),
            FileOffset::from_arc(Arc::clone(&self.file), self.allocated_size),
            track_dirty_pages,
            huge_pages.madvise_flags(),
        )?;
        // `memory_regions_from_ranges_file_backed` checked that every region ends within the
        // memfd.
        self.allocated_size += guest_memory.iter().map(|r| r.len()).sum::<u64>();
        self.next_guest_addr = next_guest_addr;
        Ok(guest_memory)
    }
}

/// Faults in the `len` bytes of guest memory at `addr` for reading. A huge page that cannot be
/// allocated fails this call instead of raising `SIGBUS` when the memory is read. Kernels without
/// `MADV_POPULATE_READ` (before 5.14) skip this, so reading the memory can still raise `SIGBUS`.
fn populate_read(addr: *const u8, len: usize) -> Result<(), MemoryError> {
    // SAFETY: `addr` is the page-aligned start of `len` bytes of mapped guest memory, and
    // `MADV_POPULATE_READ` only faults them in, as reading them would.
    let ret = unsafe { libc::madvise(addr.cast_mut().cast(), len, libc::MADV_POPULATE_READ) };
    if ret == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINVAL) {
        return Ok(());
    }
    Err(MemoryError::PopulateGuestMemory(err))
}

/// Returns the huge-page size for a hugetlbfs-backed file, or `None` for other file systems.
pub(crate) fn hugetlbfs_page_size(file: &File) -> Result<Option<usize>, MemoryError> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();

    // SAFETY: `file` owns a valid file descriptor and `stat` points to enough writable memory for
    // `fstatfs` to initialize on success.
    let ret = unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) };
    if ret != 0 {
        return Err(MemoryError::FileMetadata(io::Error::last_os_error()));
    }

    // SAFETY: A successful `fstatfs` initialized the structure.
    let stat = unsafe { stat.assume_init() };
    if i128::from(stat.f_type) != i128::from(libc::HUGETLBFS_MAGIC) {
        return Ok(None);
    }

    // hugetlbfs reports its huge page size as the block size.
    usize::try_from(stat.f_bsize)
        .map(Some)
        .map_err(|err| MemoryError::FileMetadata(io::Error::new(io::ErrorKind::InvalidData, err)))
}

/// Checks that a snapshot memory file with pages of `file_page_size` (see
/// [`hugetlbfs_page_size`]) can hold `regions` with the given huge page configuration.
pub(crate) fn validate_snapshot_file_page_size(
    file_page_size: Option<usize>,
    huge_pages: HugePageConfig,
    regions: &[(GuestAddress, usize)],
) -> Result<(), MemoryError> {
    let expected = huge_pages.page_size();
    let actual = file_page_size.unwrap_or_else(|| HugePageConfig::None.page_size());
    if actual != expected {
        return Err(MemoryError::SnapshotFilePageSize { expected, actual });
    }

    // Regions are laid out back to back in the file, so whole-page sizes also keep every file
    // offset page-aligned.
    for (guest_addr, size) in regions {
        if !size.is_multiple_of(expected) {
            return Err(MemoryError::UnalignedHugetlbfsRegion {
                guest_addr: guest_addr.raw_value(),
                size: *size,
                page_size: expected,
            });
        }
    }

    Ok(())
}

/// Creates a GuestMemoryMmap given a `file` containing the data
/// and a `state` containing mapping information.
pub fn snapshot_file(
    file: File,
    regions: &[(GuestAddress, usize)],
    track_dirty_pages: bool,
    huge_pages: HugePageConfig,
) -> Result<Vec<GuestRegionMmap>, MemoryError> {
    validate_snapshot_file_page_size(hugetlbfs_page_size(&file)?, huge_pages, regions)?;

    memory_regions_from_ranges_file_backed(
        regions,
        libc::MAP_PRIVATE | huge_pages.mmap_flags(),
        FileOffset::new(file, 0),
        track_dirty_pages,
        huge_pages.madvise_flags(),
    )
}

/// Marks as dirty the `len` bytes of guest memory mapped at host address `ptr`.
///
/// `[ptr, ptr + len)` must lie within a single region of `mem`, as ranges resolved with
/// `get_slice` do.
///
/// # Panics
///
/// Panics if `len > 0` and the range does not fall within a single region.
pub fn mark_dirty_host(mem: &GuestMemoryMmap, ptr: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    let start = ptr as usize;
    let end = start.strict_add(len);
    for region in mem.iter() {
        let region_start = region.as_ptr() as usize;
        let region_end = region_start.strict_add(region.size());
        if region_start <= start && end <= region_end {
            region
                .bitmap()
                .mark_dirty(start.strict_sub(region_start), len);
            return;
        }
    }
    unreachable!("host range {ptr:p}+{len:#x} is not within a single guest memory region");
}

/// Marks dirty in `bitmap` the pages whose bits are set in `bits`.
fn set_bits(bitmap: &AtomicBitmap, bits: &[u64]) {
    for (i, &word) in bits.iter().enumerate() {
        let mut word = word;
        while word != 0 {
            bitmap.set_bit(i * 64 + word.trailing_zeros() as usize);
            word &= word - 1;
        }
    }
}

/// Defines the interface for snapshotting memory.
pub trait GuestMemoryExtension
where
    Self: Sized,
{
    /// Describes GuestMemoryMmap through a GuestMemoryState struct.
    fn describe(&self) -> GuestMemoryState;

    /// Mark memory range as dirty
    fn mark_dirty(&self, addr: GuestAddress, len: usize);

    /// Dumps all contents of GuestMemoryMmap to a writer.
    fn dump<T: WriteVolatile + std::io::Seek>(&self, writer: &mut T) -> Result<(), MemoryError>;

    /// Like [`Self::dump`], but skips `chunk_size` chunks that are entirely zero, passing their
    /// file offset and length to `on_zero` instead of writing them.
    ///
    /// Like [`Self::dump`], this reads all plugged memory, which allocates the hugetlb pages the
    /// guest has not touched. Each hugetlb chunk is faulted in first (see [`populate_read`]), so
    /// an exhausted pool fails the dump rather than raising `SIGBUS`.
    fn dump_skipping_zero_chunks<T, F>(
        &self,
        writer: &mut T,
        chunk_size: usize,
        on_zero: F,
    ) -> Result<(), MemoryError>
    where
        T: WriteVolatile + std::io::Seek,
        F: FnMut(u64, usize) -> Result<(), MemoryError>;

    /// Dumps all pages of GuestMemoryMmap present in `dirty_bitmap` to a writer.
    fn dump_dirty<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        dirty_bitmap: &DirtyBitmap,
    ) -> Result<(), MemoryError>;

    /// Takes Firecracker's dirty bits, one bitmap per region, clearing them. Every region must
    /// track dirty pages.
    #[must_use]
    fn take_dirty(&self) -> DirtyBitmap;

    /// Resets all the memory region bitmaps
    #[cfg(test)]
    fn reset_dirty(&self);

    /// ORs into `dirty_bitmap` each plugged slot's log, as `read_log` returns it. Stops at the
    /// first log that fails to read.
    fn merge_slot_kvm_dirty_logs<E, F>(
        &self,
        dirty_bitmap: &mut DirtyBitmap,
        read_log: F,
    ) -> Result<(), E>
    where
        F: FnMut(&GuestMemorySlot<'_>) -> Result<Vec<u64>, E>;

    /// Marks dirty again every page set in `dirty_bitmap`.
    fn store_dirty_bitmap(&self, dirty_bitmap: &DirtyBitmap);

    /// Apply a function to each region in a memory range
    fn try_for_each_region_in_range<F>(
        &self,
        addr: GuestAddress,
        range_len: usize,
        f: F,
    ) -> Result<(), GuestMemoryError>
    where
        F: FnMut(&GuestRegionMmapExt, MemoryRegionAddress, usize) -> Result<(), GuestMemoryError>;

    /// Discards a memory range, freeing the whole backing pages inside it and zeroing the rest
    fn discard_range(&self, addr: GuestAddress, range_len: usize) -> Result<(), GuestMemoryError>;

    /// Check whether the given guest address range falls entirely within plugged memory.
    /// Returns Err if the address is not in any region or is in an unplugged slot.
    fn check_range_plugged(&self, addr: GuestAddress, len: usize) -> Result<(), GuestMemoryError>;
}

/// State of a guest memory region saved to file/buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMemoryRegionState {
    // This should have been named `base_guest_addr` since it's _guest_ addr, but for
    // backward compatibility we have to keep this name. At least this comment should help.
    /// Base GuestAddress.
    pub base_address: u64,
    /// Region size.
    pub size: usize,
    /// Region type
    pub region_type: GuestRegionType,
    /// Plugged/unplugged status of each slot
    pub plugged: Vec<bool>,
}

/// Describes guest memory regions and their snapshot file mappings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMemoryState {
    /// List of regions.
    pub regions: Vec<GuestMemoryRegionState>,
}

impl GuestMemoryState {
    /// Turns this [`GuestMemoryState`] into a description of guest memory regions as understood
    /// by the creation functions of [`GuestMemoryExtensions`]
    pub fn regions(&self) -> Vec<(GuestAddress, usize)> {
        self.regions
            .iter()
            .map(|region| (GuestAddress(region.base_address), region.size))
            .collect()
    }
}

impl GuestMemoryExtension for GuestMemoryMmap {
    /// Describes GuestMemoryMmap through a GuestMemoryState struct.
    fn describe(&self) -> GuestMemoryState {
        let mut guest_memory_state = GuestMemoryState::default();
        self.iter().for_each(|region| {
            guest_memory_state.regions.push(GuestMemoryRegionState {
                base_address: region.start_addr().0,
                size: u64_to_usize(region.len()),
                region_type: region.region_type,
                plugged: region.plugged.lock().unwrap().iter().by_vals().collect(),
            });
        });
        guest_memory_state
    }

    /// Mark memory range as dirty
    fn mark_dirty(&self, addr: GuestAddress, len: usize) {
        // ignore invalid ranges using .flatten()
        for slice in self.get_slices(addr, len).flatten() {
            slice.bitmap().mark_dirty(0, slice.len());
        }
    }

    /// Dumps all contents of GuestMemoryMmap to a writer.
    fn dump<T: WriteVolatile + std::io::Seek>(&self, writer: &mut T) -> Result<(), MemoryError> {
        self.iter()
            .flat_map(|region| region.slots())
            .try_for_each(|(mem_slot, plugged)| {
                if !plugged {
                    let ilen = i64::try_from(mem_slot.slice.len()).unwrap();
                    writer.seek(SeekFrom::Current(ilen)).unwrap();
                } else {
                    writer.write_all_volatile(&mem_slot.slice)?;
                }
                Ok(())
            })
            .map_err(MemoryError::WriteMemory)
    }

    fn dump_skipping_zero_chunks<T, F>(
        &self,
        writer: &mut T,
        chunk_size: usize,
        mut on_zero: F,
    ) -> Result<(), MemoryError>
    where
        T: WriteVolatile + std::io::Seek,
        F: FnMut(u64, usize) -> Result<(), MemoryError>,
    {
        let mut buffer = vec![0u8; chunk_size];
        let mut offset = 0u64;
        for region in self.iter() {
            let hugetlb =
                RawGuestRegionMmap::extract_huge_tlb_mmap_flags(region.inner.flags()) != 0;
            for (mem_slot, plugged) in region.slots() {
                let len = mem_slot.slice.len();
                let mut done = 0;
                while plugged && done < len {
                    let n = (len - done).min(chunk_size);
                    let chunk = mem_slot
                        .slice
                        .subslice(done, n)
                        .map_err(MemoryError::VolatileMemoryError)?;
                    if hugetlb {
                        populate_read(chunk.ptr_guard().as_ptr(), n)?;
                    }
                    let chunk_buffer = &mut buffer[..n];
                    chunk.copy_to(chunk_buffer);

                    let chunk_offset = offset + done as u64;
                    if chunk_buffer.iter().all(|byte| *byte == 0) {
                        on_zero(chunk_offset, n)?;
                    } else {
                        writer
                            .seek(SeekFrom::Start(chunk_offset))
                            .map_err(MemoryError::SeekError)?;
                        writer
                            .write_all_volatile(&VolatileSlice::from(chunk_buffer))
                            .map_err(MemoryError::VolatileMemoryError)?;
                    }
                    done += n;
                }
                offset += len as u64;
            }
        }
        Ok(())
    }

    /// Dumps all pages of GuestMemoryMmap present in `dirty_bitmap` to a writer.
    fn dump_dirty<T: WriteVolatile + std::io::Seek>(
        &self,
        writer: &mut T,
        dirty_bitmap: &DirtyBitmap,
    ) -> Result<(), MemoryError> {
        let page_size = host_page_size();

        assert_eq!(dirty_bitmap.len(), self.num_regions());
        for (region, region_bitmap) in self.iter().zip(dirty_bitmap) {
            assert_eq!(
                region_bitmap.len(),
                (region.size() / page_size).div_ceil(64)
            );
            for (j, (mem_slot, plugged)) in region.slots().enumerate() {
                if !plugged {
                    let ilen = i64::try_from(mem_slot.slice.len())
                        .map_err(|_| MemoryError::SlotSizeTooLarge)?;
                    writer
                        .seek(SeekFrom::Current(ilen))
                        .map_err(MemoryError::SeekError)?;
                } else {
                    let slot_bitmap = &region_bitmap[region.slot_words(j)];
                    mem_slot.dump_dirty(writer, slot_bitmap, page_size)?;
                }
            }
        }
        Ok(())
    }

    /// Takes Firecracker's dirty bits, one bitmap per region, clearing them. Every region must
    /// track dirty pages.
    fn take_dirty(&self) -> DirtyBitmap {
        self.iter()
            .map(|region| {
                (**region)
                    .bitmap()
                    .as_ref()
                    .expect("region should track dirty pages")
                    .get_and_reset()
            })
            .collect()
    }

    /// Resets all the memory region bitmaps
    #[cfg(test)]
    fn reset_dirty(&self) {
        self.iter().for_each(|region| {
            if let Some(bitmap) = (**region).bitmap() {
                bitmap.reset();
            }
        })
    }

    /// ORs into `dirty_bitmap` each plugged slot's log, as `read_log` returns it. Stops at the
    /// first log that fails to read.
    fn merge_slot_kvm_dirty_logs<E, F>(
        &self,
        dirty_bitmap: &mut DirtyBitmap,
        mut read_log: F,
    ) -> Result<(), E>
    where
        F: FnMut(&GuestMemorySlot<'_>) -> Result<Vec<u64>, E>,
    {
        for (region, region_bitmap) in self.iter().zip(dirty_bitmap.iter_mut()) {
            for (i, (mem_slot, plugged)) in region.slots().enumerate() {
                if plugged {
                    let log = read_log(&mem_slot)?;
                    let words = &mut region_bitmap[region.slot_words(i)];
                    assert_eq!(log.len(), words.len());
                    for (word, bits) in words.iter_mut().zip(log) {
                        *word |= bits;
                    }
                }
            }
        }
        Ok(())
    }

    /// Marks dirty again every page set in `dirty_bitmap`.
    fn store_dirty_bitmap(&self, dirty_bitmap: &DirtyBitmap) {
        for (region, region_bitmap) in self.iter().zip(dirty_bitmap) {
            if let Some(bitmap) = (**region).bitmap() {
                set_bits(bitmap, region_bitmap);
            }
        }
    }

    fn try_for_each_region_in_range<F>(
        &self,
        addr: GuestAddress,
        range_len: usize,
        mut f: F,
    ) -> Result<(), GuestMemoryError>
    where
        F: FnMut(&GuestRegionMmapExt, MemoryRegionAddress, usize) -> Result<(), GuestMemoryError>,
    {
        let mut cur = addr;
        let mut remaining = range_len;

        // iterate over all adjacent consecutive regions in range
        while let Some(region) = self.find_region(cur) {
            let start = region.to_region_addr(cur).unwrap();
            let len = std::cmp::min(
                // remaining bytes inside the region
                u64_to_usize(region.len() - start.raw_value()),
                // remaning bytes to discard
                remaining,
            );

            f(region, start, len)?;

            remaining -= len;
            if remaining == 0 {
                return Ok(());
            }

            cur = cur
                .checked_add(len as u64)
                .ok_or(GuestMemoryError::GuestAddressOverflow)?;
        }
        // if we exit the loop because we didn't find a region, return an error
        Err(GuestMemoryError::InvalidGuestAddress(cur))
    }

    fn discard_range(&self, addr: GuestAddress, range_len: usize) -> Result<(), GuestMemoryError> {
        self.try_for_each_region_in_range(addr, range_len, |region, start, len| {
            region.discard_range(start, len)
        })
    }

    fn check_range_plugged(&self, addr: GuestAddress, len: usize) -> Result<(), GuestMemoryError> {
        self.try_for_each_region_in_range(addr, len, |region, offset, chunk_len| {
            region.check_range_plugged(offset, chunk_len)
        })
    }
}

fn create_memfd(
    mem_size: u64,
    hugetlb_size: Option<memfd::HugetlbSize>,
) -> Result<memfd::Memfd, MemoryError> {
    // Create a memfd.
    let opts = memfd::MemfdOptions::default()
        .hugetlb(hugetlb_size)
        .allow_sealing(true);
    let mem_file = opts.create("guest_mem").map_err(MemoryError::Memfd)?;

    // Resize to guest mem size.
    mem_file
        .as_file()
        .set_len(mem_size)
        .map_err(MemoryError::MemfdSetLen)?;

    // Add seals to prevent further resizing.
    let mut seals = memfd::SealsHashSet::new();
    seals.insert(memfd::FileSeal::SealShrink);
    seals.insert(memfd::FileSeal::SealGrow);
    mem_file.add_seals(&seals).map_err(MemoryError::Memfd)?;

    // Prevent further sealing changes.
    mem_file
        .add_seal(memfd::FileSeal::SealSeal)
        .map_err(MemoryError::Memfd)?;

    Ok(mem_file)
}

/// Test utilities
pub mod test_utils {
    use super::*;

    /// Converts a vec of GuestRegionMmap into a GuestMemoryMmap using GuestRegionMmapExt
    pub fn into_region_ext(regions: Vec<GuestRegionMmap>) -> GuestMemoryMmap {
        GuestMemoryMmap::from_regions(
            regions
                .into_iter()
                .zip(0u32..) // assign dummy slots
                .map(|(region, slot)| GuestRegionMmapExt::dram_from_mmap_region(region, slot))
                .collect(),
        )
        .unwrap()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::undocumented_unsafe_blocks)]

    use std::collections::HashMap;
    use std::io::{Read, Seek, Write};
    use std::os::unix::fs::{FileExt, MetadataExt};

    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::arch::host_page_size;
    use crate::snapshot::Snapshot;
    use crate::test_utils::single_region_mem;
    use crate::utils::mib_to_bytes;
    use crate::vstate::memory::test_utils::into_region_ext;

    #[test]
    fn test_anonymous() {
        for dirty_page_tracking in [true, false] {
            let region_size = 0x10000;
            let regions = vec![
                (GuestAddress(0x0), region_size),
                (GuestAddress(0x10000), region_size),
                (GuestAddress(0x20000), region_size),
                (GuestAddress(0x30000), region_size),
            ];

            let guest_memory =
                anonymous(&regions, dirty_page_tracking, HugePageConfig::None).unwrap();
            guest_memory.iter().for_each(|region| {
                assert_eq!(region.bitmap().is_some(), dirty_page_tracking);
            });
        }
    }

    #[test]
    fn test_snapshot_file_success() {
        for dirty_page_tracking in [true, false] {
            let page_size = 0x1000;
            let mut file = TempFile::new().unwrap().into_file();
            file.set_len(page_size as u64).unwrap();
            file.write_all(&vec![0x42u8; page_size]).unwrap();

            let regions = vec![(GuestAddress(0), page_size)];
            let guest_regions =
                snapshot_file(file, &regions, dirty_page_tracking, HugePageConfig::None).unwrap();
            assert_eq!(guest_regions.len(), 1);
            guest_regions.iter().for_each(|region| {
                assert_eq!(region.bitmap().is_some(), dirty_page_tracking);
            });
        }
    }

    #[test]
    fn test_snapshot_file_multiple_regions() {
        let page_size = 0x1000;
        let total_size = 3 * page_size;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(total_size as u64).unwrap();
        file.write_all(&vec![0x42u8; total_size]).unwrap();

        let regions = vec![
            (GuestAddress(0), page_size),
            (GuestAddress(0x10000), page_size),
            (GuestAddress(0x20000), page_size),
        ];
        let guest_regions = snapshot_file(file, &regions, false, HugePageConfig::None).unwrap();
        assert_eq!(guest_regions.len(), 3);
    }

    #[test]
    fn test_snapshot_file_offset_too_large() {
        let page_size = 0x1000;
        let mut file = TempFile::new().unwrap().into_file();
        file.set_len(page_size as u64).unwrap();
        file.write_all(&vec![0x42u8; page_size]).unwrap();

        let regions = vec![(GuestAddress(0), 2 * page_size)];
        let result = snapshot_file(file, &regions, false, HugePageConfig::None);
        assert!(matches!(result.unwrap_err(), MemoryError::OffsetTooLarge));
    }

    #[test]
    fn test_memfd_backing_size_overflow() {
        let mut backing = MemfdBacking::new(0x1000, HugePageConfig::None).unwrap();

        assert!(matches!(
            backing.allocate(&[(GuestAddress(0), 0x1001)], false, HugePageConfig::None),
            Err(MemoryError::OffsetTooLarge)
        ));
    }

    #[test]
    fn test_regular_file_is_not_hugetlbfs() {
        let file = TempFile::new().unwrap().into_file();
        assert_eq!(hugetlbfs_page_size(&file).unwrap(), None);
    }

    #[test]
    fn test_validate_snapshot_file_page_size() {
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        let aligned_regions = [
            (GuestAddress(0), page_size),
            (GuestAddress(page_size as u64), 2 * page_size),
        ];

        validate_snapshot_file_page_size(None, HugePageConfig::None, &aligned_regions).unwrap();
        validate_snapshot_file_page_size(
            Some(page_size),
            HugePageConfig::Hugetlbfs2M,
            &aligned_regions,
        )
        .unwrap();

        // A regular file with 2M pages requested.
        assert!(matches!(
            validate_snapshot_file_page_size(None, HugePageConfig::Hugetlbfs2M, &aligned_regions)
                .unwrap_err(),
            MemoryError::SnapshotFilePageSize { expected, actual: 4096 } if expected == page_size
        ));
        // A hugetlbfs file without 2M pages requested.
        assert!(matches!(
            validate_snapshot_file_page_size(
                Some(page_size),
                HugePageConfig::None,
                &aligned_regions,
            )
            .unwrap_err(),
            MemoryError::SnapshotFilePageSize { expected: 4096, actual } if actual == page_size
        ));
        assert!(matches!(
            validate_snapshot_file_page_size(
                Some(page_size),
                HugePageConfig::Hugetlbfs2M,
                &[(GuestAddress(0), page_size + 1)],
            )
            .unwrap_err(),
            MemoryError::UnalignedHugetlbfsRegion {
                guest_addr: 0,
                size,
                page_size: actual_page_size,
            } if size == page_size + 1 && actual_page_size == page_size
        ));
    }

    #[test]
    fn test_memfd_backing_guest_address_order_across_calls() {
        let page_size = host_page_size();
        let mut backing = MemfdBacking::new(2 * page_size as u64, HugePageConfig::None).unwrap();

        backing
            .allocate(
                &[(GuestAddress(2 * page_size as u64), page_size)],
                false,
                HugePageConfig::None,
            )
            .unwrap();
        // Starts below the end of the previous region.
        assert!(matches!(
            backing.allocate(
                &[(GuestAddress(page_size as u64), page_size)],
                false,
                HugePageConfig::None,
            ),
            Err(MemoryError::RegionsOutOfOrder(start, prev_end))
                if start == page_size as u64 && prev_end == 3 * page_size as u64
        ));
    }

    #[test]
    fn test_memfd_backing_guest_address_order_single_call() {
        let page_size = host_page_size();
        let mut backing = MemfdBacking::new(2 * page_size as u64, HugePageConfig::None).unwrap();

        // Out of order within a single call.
        assert!(matches!(
            backing.allocate(
                &[
                    (GuestAddress(2 * page_size as u64), page_size),
                    (GuestAddress(page_size as u64), page_size),
                ],
                false,
                HugePageConfig::None,
            ),
            Err(MemoryError::RegionsOutOfOrder(start, prev_end))
                if start == page_size as u64 && prev_end == 3 * page_size as u64
        ));
    }

    #[test]
    fn test_memfd_backing_is_a_snapshot_file() {
        let page_size = host_page_size();
        // Two DRAM regions with a gap between them, then a hotplug region.
        let layout = [
            (GuestAddress(0), 2 * page_size),
            (GuestAddress(0x1_0000), 3 * page_size),
            (GuestAddress(0x10_0000), 4 * page_size),
        ];
        let total = 9 * page_size;
        let mut backing = MemfdBacking::new(total as u64, HugePageConfig::None).unwrap();
        let regions = backing
            .allocate(&layout, false, HugePageConfig::None)
            .unwrap();
        let guest_memory = into_region_ext(regions);

        // Each region sits in the memfd where a full snapshot would put it.
        let mut offset = 0;
        for region in guest_memory.iter() {
            let file_offset = region.file_offset().unwrap();
            assert_eq!(file_offset.file().as_raw_fd(), backing.file.as_raw_fd());
            assert_eq!(file_offset.start(), offset);
            offset += region.len();
        }
        assert_eq!(offset, total as u64);

        // So a full snapshot written by Firecracker is byte for byte the memfd.
        for (value, &(addr, size)) in (1u8..).zip(layout.iter()) {
            guest_memory.write(&vec![value; size], addr).unwrap();
        }
        let mut memory_file = TempFile::new().unwrap().into_file();
        guest_memory.dump(&mut memory_file).unwrap();
        let mut dumped = Vec::new();
        memory_file.rewind().unwrap();
        memory_file.read_to_end(&mut dumped).unwrap();
        let mut memfd_contents = vec![0u8; total];
        backing.file.read_exact_at(&mut memfd_contents, 0).unwrap();
        assert_eq!(dumped, memfd_contents);
    }

    #[test]
    fn test_mark_dirty_host() {
        let page_size = host_page_size();
        let region_size = page_size * 3;

        let regions = vec![
            (GuestAddress(0), region_size),                  // pages 0-2
            (GuestAddress(region_size as u64), region_size), // pages 3-5
        ];
        let mem = into_region_ext(anonymous(&regions, true, HugePageConfig::None).unwrap());
        let dirty_at = |page: usize| {
            mem.get_slices(GuestAddress((page * page_size) as u64), 1)
                .flatten()
                .all(|slice| slice.bitmap().dirty_at(0))
        };
        let host_ptr = |page: usize, offset: usize| {
            mem.get_slice(GuestAddress((page * page_size) as u64), 1)
                .unwrap()
                .ptr_guard()
                .as_ptr()
                .wrapping_add(offset)
        };

        // Marking through a host pointer lands on the page it maps, and only that one.
        mark_dirty_host(&mem, host_ptr(1, 100), 10);
        assert!(!dirty_at(0));
        assert!(dirty_at(1));
        assert!(!dirty_at(2));

        // The second region has its own bitmap, indexed from its own start.
        mem.reset_dirty();
        mark_dirty_host(&mem, host_ptr(4, 0), page_size + 1);
        assert!(!dirty_at(3));
        assert!(dirty_at(4));
        assert!(dirty_at(5));

        // A range reaching exactly the end of a region is fine.
        mem.reset_dirty();
        mark_dirty_host(&mem, host_ptr(2, page_size - 1), 1);
        assert!(!dirty_at(1));
        assert!(dirty_at(2));
        assert!(!dirty_at(3));

        // Empty ranges mark nothing, wherever they point.
        mem.reset_dirty();
        mark_dirty_host(&mem, host_ptr(1, 0), 0);
        mark_dirty_host(&mem, host_ptr(2, page_size), 0);
        mark_dirty_host(&mem, std::ptr::null(), 0);
        assert!(!(0..6).any(dirty_at));
    }

    #[test]
    #[should_panic(expected = "is not within a single guest memory region")]
    fn test_mark_dirty_host_crossing_region_end() {
        let page_size = host_page_size();
        let mem = into_region_ext(
            anonymous(&[(GuestAddress(0), page_size)], true, HugePageConfig::None).unwrap(),
        );
        let ptr = mem
            .get_slice(GuestAddress(0), 1)
            .unwrap()
            .ptr_guard()
            .as_ptr();
        mark_dirty_host(&mem, ptr.wrapping_add(page_size - 1), 2);
    }

    #[test]
    #[should_panic(expected = "is not within a single guest memory region")]
    fn test_mark_dirty_host_outside_guest_memory() {
        let page_size = host_page_size();
        let mem = into_region_ext(
            anonymous(&[(GuestAddress(0), page_size)], true, HugePageConfig::None).unwrap(),
        );
        let host_buf = vec![0u8; page_size];
        mark_dirty_host(&mem, host_buf.as_ptr(), 1);
    }

    #[test]
    fn test_mark_dirty() {
        let page_size = host_page_size();
        let region_size = page_size * 3;

        let regions = vec![
            (GuestAddress(0), region_size),                      // pages 0-2
            (GuestAddress(region_size as u64), region_size),     // pages 3-5
            (GuestAddress(region_size as u64 * 2), region_size), // pages 6-8
        ];
        let guest_memory =
            into_region_ext(anonymous(&regions, true, HugePageConfig::None).unwrap());

        let dirty_map = [
            // page 0: not dirty
            (0, page_size, false),
            // pages 1-2: dirty range in one region
            (page_size, page_size * 2, true),
            // page 3: not dirty
            (page_size * 3, page_size, false),
            // pages 4-7: dirty range across 2 regions,
            (page_size * 4, page_size * 4, true),
            // page 8: not dirty
            (page_size * 8, page_size, false),
        ];

        // Mark dirty memory
        for (addr, len, dirty) in &dirty_map {
            if *dirty {
                guest_memory.mark_dirty(GuestAddress(*addr as u64), *len);
            }
        }

        // Check that the dirty memory was set correctly
        for (addr, len, dirty) in &dirty_map {
            for slice in guest_memory
                .get_slices(GuestAddress(*addr as u64), *len)
                .flatten()
            {
                for i in 0..slice.len() {
                    assert_eq!(slice.bitmap().dirty_at(i), *dirty);
                }
            }
        }
    }

    fn check_serde<M: GuestMemoryExtension>(guest_memory: &M) {
        let original_state = guest_memory.describe();

        // Test direct bitcode serialization
        let serialized_data = bitcode::serialize(&original_state).unwrap();
        let restored_state: GuestMemoryState = bitcode::deserialize(&serialized_data).unwrap();
        assert_eq!(original_state, restored_state);

        // Test with Snapshot wrapper
        let snapshot_data = bitcode::serialize(&Snapshot::new(original_state.clone())).unwrap();
        let restored_snapshot = Snapshot::load_without_crc_check(&snapshot_data).unwrap();
        assert_eq!(original_state, restored_snapshot.data);
    }

    #[test]
    fn test_serde() {
        let page_size = host_page_size();
        let region_size = page_size * 3;

        // Test with a single region
        let guest_memory = into_region_ext(
            anonymous(
                &[(GuestAddress(0), region_size)],
                false,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        check_serde(&guest_memory);

        // Test with some regions
        let regions = vec![
            (GuestAddress(0), region_size),                      // pages 0-2
            (GuestAddress(region_size as u64), region_size),     // pages 3-5
            (GuestAddress(region_size as u64 * 2), region_size), // pages 6-8
        ];
        let guest_memory =
            into_region_ext(anonymous(&regions, true, HugePageConfig::None).unwrap());
        check_serde(&guest_memory);
    }

    #[test]
    fn test_describe() {
        let page_size: usize = host_page_size();

        // Two regions of one page each, with a one page gap between them.
        let mem_regions = [
            (GuestAddress(0), page_size),
            (GuestAddress(page_size as u64 * 2), page_size),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());

        let expected_memory_state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    base_address: 0,
                    size: page_size,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
                GuestMemoryRegionState {
                    base_address: page_size as u64 * 2,
                    size: page_size,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
            ],
        };

        let actual_memory_state = guest_memory.describe();
        assert_eq!(expected_memory_state, actual_memory_state);

        // Two regions of three pages each, with a one page gap between them.
        let mem_regions = [
            (GuestAddress(0), page_size * 3),
            (GuestAddress(page_size as u64 * 4), page_size * 3),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());

        let expected_memory_state = GuestMemoryState {
            regions: vec![
                GuestMemoryRegionState {
                    base_address: 0,
                    size: page_size * 3,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
                GuestMemoryRegionState {
                    base_address: page_size as u64 * 4,
                    size: page_size * 3,
                    region_type: GuestRegionType::Dram,
                    plugged: vec![true],
                },
            ],
        };

        let actual_memory_state = guest_memory.describe();
        assert_eq!(expected_memory_state, actual_memory_state);
    }

    #[test]
    fn test_dump() {
        let page_size = host_page_size();

        // Two regions of two pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 3);
        let region_size = page_size * 2;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());
        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(1));
        });

        // Fill the first region with 1s and the second with 2s.
        let first_region = vec![1u8; region_size];
        guest_memory.write(&first_region, region_1_address).unwrap();

        let second_region = vec![2u8; region_size];
        guest_memory
            .write(&second_region, region_2_address)
            .unwrap();

        let memory_state = guest_memory.describe();

        // dump the full memory.
        let mut memory_file = TempFile::new().unwrap().into_file();
        guest_memory.dump(&mut memory_file).unwrap();

        let restored_guest_memory = into_region_ext(
            snapshot_file(
                memory_file,
                &memory_state.regions(),
                false,
                HugePageConfig::None,
            )
            .unwrap(),
        );

        // Check that the region contents are the same.
        let mut restored_region = vec![0u8; page_size * 2];
        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_1_address)
            .unwrap();
        assert_eq!(first_region, restored_region);

        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_2_address)
            .unwrap();
        assert_eq!(second_region, restored_region);
    }

    #[test]
    fn test_dump_dirty() {
        let page_size = host_page_size();

        // Two regions of two pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 3);
        let region_size = page_size * 2;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());
        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(1));
        });

        // Fill the first region with 1s and the second with 2s.
        let first_region = vec![1u8; region_size];
        guest_memory.write(&first_region, region_1_address).unwrap();

        let second_region = vec![2u8; region_size];
        guest_memory
            .write(&second_region, region_2_address)
            .unwrap();

        // Firecracker Dirty Bitmap after the writes:
        // First region pages: [dirty, dirty]
        // Second region pages: [dirty, dirty]

        let memory_state = guest_memory.describe();

        // KVM dirty bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [clean, dirty]
        let mut kvm_logs = vec![vec![0b01], vec![0b10]];

        let take = |kvm_logs: &[Vec<u64>]| {
            let mut dirty_bitmap = guest_memory.take_dirty();
            guest_memory
                .merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |mem_slot| {
                    Ok::<_, ()>(kvm_logs[mem_slot.slot as usize].clone())
                })
                .unwrap();
            dirty_bitmap
        };

        let mut file = TempFile::new().unwrap().into_file();
        guest_memory
            .dump_dirty(&mut file, &take(&kvm_logs))
            .unwrap();

        // We can restore from this because this is the first dirty dump.
        let restored_guest_memory = into_region_ext(
            snapshot_file(file, &memory_state.regions(), false, HugePageConfig::None).unwrap(),
        );

        // Check that the region contents are the same.
        let mut restored_region = vec![0u8; region_size];
        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_1_address)
            .unwrap();
        assert_eq!(first_region, restored_region);

        restored_guest_memory
            .read(restored_region.as_mut_slice(), region_2_address)
            .unwrap();
        assert_eq!(second_region, restored_region);

        // Dirty the memory and dump again
        let file = TempFile::new().unwrap();
        let mut reader = file.into_file();
        let zeros = vec![0u8; page_size];
        let ones = vec![1u8; page_size];
        let twos = vec![2u8; page_size];

        // Firecracker Dirty Bitmap:
        // First region pages: [clean, dirty]
        // Second region pages: [clean, clean]
        guest_memory
            .write(&twos, GuestAddress(page_size as u64))
            .unwrap();
        // KVM dirty bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [clean, dirty]
        kvm_logs = vec![vec![0b01], vec![0b10]];

        guest_memory
            .dump_dirty(&mut reader, &take(&kvm_logs))
            .unwrap();

        // Check that only the dirty regions are dumped.
        let mut diff_file_content = Vec::new();
        let expected_file_contents = [
            ones.as_slice(),
            twos.as_slice(),
            zeros.as_slice(),
            twos.as_slice(),
        ]
        .concat();
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_to_end(&mut diff_file_content).unwrap();
        assert_eq!(expected_file_contents, diff_file_content);

        // Take a 3rd snapshot

        // Firecracker Dirty Bitmap:
        // First region pages: [dirty, clean]
        // Second region pages: [dirty, clean]
        guest_memory.write(&twos, region_1_address).unwrap();
        guest_memory.write(&ones, region_2_address).unwrap();
        // KVM dirty bitmap:
        // First region pages: [clean, clean]
        // Second region pages: [clean, clean]
        kvm_logs = vec![vec![0b00], vec![0b00]];

        let file = TempFile::new().unwrap();
        let logical_size = page_size as u64 * 4;
        file.as_file().set_len(logical_size).unwrap();

        let mut reader = file.into_file();
        guest_memory
            .dump_dirty(&mut reader, &take(&kvm_logs))
            .unwrap();

        // Check that only the dirty regions are dumped.
        let mut diff_file_content = Vec::new();
        // The resulting file is a sparse file with holes.
        let expected_file_contents = [
            twos.as_slice(),
            zeros.as_slice(), // hole
            ones.as_slice(),
            zeros.as_slice(), // hole
        ]
        .concat();
        reader.seek(SeekFrom::Start(0)).unwrap();
        reader.read_to_end(&mut diff_file_content).unwrap();

        assert_eq!(expected_file_contents, diff_file_content);

        // Make sure that only 2 of the pages are written in the file and the
        // other two are holes.
        let metadata = reader.metadata().unwrap();
        let physical_size = metadata.blocks() * 512;
        assert_eq!(physical_size, 2 * page_size as u64);
        assert_ne!(physical_size, logical_size);
    }

    #[test]
    fn test_dump_dirty_with_concurrent_writes() {
        let page_size = host_page_size();
        let pages = 64;
        let guest_memory = into_region_ext(
            anonymous(
                &[(GuestAddress(0), pages * page_size)],
                true,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        let mut file = TempFile::new().unwrap().into_file();
        guest_memory.dump(&mut file).unwrap();
        let diff = |file: &mut File| {
            let dirty_bitmap = guest_memory.take_dirty();
            file.rewind().unwrap();
            guest_memory.dump_dirty(file, &dirty_bitmap).unwrap();
        };

        // A device keeps writing random pages while Diff snapshots are taken.
        let started = std::sync::Barrier::new(2);
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                started.wait();
                let mut version = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    version += 1;
                    let page = vmm_sys_util::rand::xor_pseudo_rng_u32() as usize % pages;
                    guest_memory
                        .write_obj(version, GuestAddress((page * page_size) as u64))
                        .unwrap();
                }
            });
            started.wait();
            for _ in 0..100 {
                diff(&mut file);
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });

        // With the device stopped, one more snapshot must bring the file up to date.
        diff(&mut file);
        let mut memory = vec![0u8; pages * page_size];
        guest_memory.read(&mut memory, GuestAddress(0)).unwrap();
        let mut snapshot = vec![0u8; pages * page_size];
        file.read_exact_at(&mut snapshot, 0).unwrap();
        let stale: Vec<usize> = (0..pages)
            .filter(|page| {
                let range = page * page_size..(page + 1) * page_size;
                memory[range.clone()] != snapshot[range]
            })
            .collect();
        assert!(stale.is_empty(), "stale pages in the snapshot: {stale:?}");
    }

    #[test]
    fn test_take_dirty_with_concurrent_marks() {
        let page_size = host_page_size();
        let pages = 1 << 16;
        let guest_memory = into_region_ext(
            anonymous(
                &[(GuestAddress(0), pages * page_size)],
                true,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        let take = || guest_memory.take_dirty().remove(0);

        // Each page is marked once, so a mark lost by a take never shows up in a later one.
        let run = || {
            let started = std::sync::Barrier::new(2);
            let marking = std::sync::atomic::AtomicBool::new(true);
            let mut taken = vec![0u64; pages / 64];
            let mut takes = 0;
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    started.wait();
                    for page in 0..pages {
                        guest_memory.mark_dirty(GuestAddress((page * page_size) as u64), 1);
                    }
                    marking.store(false, std::sync::atomic::Ordering::Release);
                });
                started.wait();
                while marking.load(std::sync::atomic::Ordering::Acquire) {
                    takes += 1;
                    for (all, word) in taken.iter_mut().zip(take()) {
                        *all |= word;
                    }
                }
            });
            for (all, word) in taken.iter_mut().zip(take()) {
                *all |= word;
            }
            let lost: Vec<usize> = (0..pages)
                .filter(|page| taken[page / 64] & (1 << (page % 64)) == 0)
                .collect();
            assert!(
                lost.is_empty(),
                "{} marks lost, first {:?}",
                lost.len(),
                lost.first()
            );
            takes
        };
        // A run whose takes missed the marking proves nothing, so it is repeated.
        assert!(
            (0..100).any(|_| run() > 1),
            "the takes never overlapped the marking"
        );
    }

    #[test]
    fn test_store_dirty_bitmap() {
        let page_size = host_page_size();

        // Two regions of three pages each, with a one page gap between them.
        let region_1_address = GuestAddress(0);
        let region_2_address = GuestAddress(page_size as u64 * 4);
        let region_size = page_size * 3;
        let mem_regions = [
            (region_1_address, region_size),
            (region_2_address, region_size),
        ];
        let guest_memory =
            into_region_ext(anonymous(&mem_regions, true, HugePageConfig::None).unwrap());

        // Check that Firecracker bitmap is clean.
        guest_memory.iter().for_each(|r| {
            assert!(!r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(page_size));
            assert!(!r.bitmap().dirty_at(page_size * 2));
        });

        guest_memory.store_dirty_bitmap(&vec![vec![0b101], vec![0b101]]);

        // Assert that the bitmap now reports as being dirty maching the dirty bitmap
        guest_memory.iter().for_each(|r| {
            assert!(r.bitmap().dirty_at(0));
            assert!(!r.bitmap().dirty_at(page_size));
            assert!(r.bitmap().dirty_at(page_size * 2));
        });
    }

    #[test]
    fn test_merge_slot_kvm_dirty_logs_keeps_logs_read_before_a_failure() {
        let page_size = host_page_size();
        let size = 3 * 64 * page_size;
        let region = anonymous(&[(GuestAddress(0), size)], true, HugePageConfig::None).unwrap();
        let state = GuestMemoryRegionState {
            base_address: 0,
            size,
            region_type: GuestRegionType::Hotpluggable,
            plugged: vec![true, true, true],
        };
        let region =
            GuestRegionMmapExt::from_state(region.into_iter().next().unwrap(), &state, 0).unwrap();
        let guest_memory = GuestMemoryMmap::from_regions(vec![region]).unwrap();

        let mut dirty_bitmap = guest_memory.take_dirty();
        let mut read = Vec::new();
        let result = guest_memory.merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |mem_slot| {
            read.push(mem_slot.slot);
            match mem_slot.slot {
                0 => Ok(vec![0b1]),
                slot => Err(slot),
            }
        });

        assert_eq!(result, Err(1));
        assert_eq!(read, [0, 1]);
        assert_eq!(dirty_bitmap, [vec![0b1, 0, 0]]);
    }

    #[test]
    fn test_create_memfd() {
        let size_bytes = mib_to_bytes(1) as u64;

        let memfd = create_memfd(size_bytes, None).unwrap();

        assert_eq!(memfd.as_file().metadata().unwrap().len(), size_bytes);
        memfd.as_file().set_len(0x69).unwrap_err();

        let mut seals = memfd::SealsHashSet::new();
        seals.insert(memfd::FileSeal::SealGrow);
        memfd.add_seals(&seals).unwrap_err();
    }

    /// This asserts that $lhs matches $rhs.
    macro_rules! assert_match {
        ($lhs:expr, $rhs:pat) => {{ assert!(matches!($lhs, $rhs)) }};
    }

    #[test]
    fn test_discard_range() {
        let page_size: usize = 0x1000;
        let mem = single_region_mem(2 * page_size);

        // Fill the memory with ones.
        let ones = vec![1u8; 2 * page_size];
        mem.write(&ones[..], GuestAddress(0)).unwrap();

        // Remove the first page.
        mem.discard_range(GuestAddress(0), page_size).unwrap();

        // Check that the first page is zeroed.
        let mut actual_page = vec![0u8; page_size];
        mem.read(actual_page.as_mut_slice(), GuestAddress(0))
            .unwrap();
        assert_eq!(vec![0u8; page_size], actual_page);
        // Check that the second page still contains ones.
        mem.read(actual_page.as_mut_slice(), GuestAddress(page_size as u64))
            .unwrap();
        assert_eq!(vec![1u8; page_size], actual_page);

        // Malformed range: the len is too big.
        assert_match!(
            mem.discard_range(GuestAddress(0), 0x10000).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Region not mapped.
        assert_match!(
            mem.discard_range(GuestAddress(0x10000), 0x10).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Unaligned address is rejected.
        assert_match!(
            mem.discard_range(GuestAddress(0x20), page_size)
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Range running past the end of the region.
        let region = mem.iter().next().unwrap();
        assert_match!(
            region
                .discard_range(MemoryRegionAddress(page_size as u64), 2 * page_size)
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );
    }

    #[test]
    fn test_discard_range_on_file() {
        let page_size: usize = 0x1000;
        let mut memory_file = TempFile::new().unwrap().into_file();
        memory_file.set_len(2 * page_size as u64).unwrap();
        memory_file.write_all(&vec![2u8; 2 * page_size]).unwrap();
        let mem = into_region_ext(
            snapshot_file(
                memory_file,
                &[(GuestAddress(0), 2 * page_size)],
                false,
                HugePageConfig::None,
            )
            .unwrap(),
        );

        // Fill the memory with ones.
        let ones = vec![1u8; 2 * page_size];
        mem.write(&ones[..], GuestAddress(0)).unwrap();

        // Remove the first page.
        mem.discard_range(GuestAddress(0), page_size).unwrap();

        // Check that the first page is zeroed.
        let mut actual_page = vec![0u8; page_size];
        mem.read(actual_page.as_mut_slice(), GuestAddress(0))
            .unwrap();
        assert_eq!(vec![0u8; page_size], actual_page);
        // Check that the second page still contains ones.
        mem.read(actual_page.as_mut_slice(), GuestAddress(page_size as u64))
            .unwrap();
        assert_eq!(vec![1u8; page_size], actual_page);

        // Malformed range: the len is too big.
        assert_match!(
            mem.discard_range(GuestAddress(0), 0x10000).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Region not mapped.
        assert_match!(
            mem.discard_range(GuestAddress(0x10000), 0x10).unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        // Unaligned address is rejected, so the file-backed branch never sees a failing mmap.
        assert_match!(
            mem.discard_range(GuestAddress(0x20), page_size)
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );
    }

    #[test]
    fn test_discard_range_on_hugetlb_zeroes_partial_pages() {
        if free_hugepages_2m() < 2 {
            println!("Skipping: fewer than two free 2 MiB hugepages available");
            return;
        }
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        let mem = into_region_ext(
            anonymous(
                &[(GuestAddress(0), 2 * page_size)],
                false,
                HugePageConfig::Hugetlbfs2M,
            )
            .unwrap(),
        );
        mem.write(&vec![1; 2 * page_size], GuestAddress(0)).unwrap();

        mem.discard_range(GuestAddress(0), host_page_size())
            .unwrap();
        mem.discard_range(GuestAddress(host_page_size() as u64), page_size)
            .unwrap();
        assert_match!(
            mem.discard_range(GuestAddress(0x20), host_page_size())
                .unwrap_err(),
            GuestMemoryError::InvalidGuestAddress(_)
        );

        let discarded_len = page_size + host_page_size();
        let mut actual = vec![0; 2 * page_size];
        mem.read(&mut actual, GuestAddress(0)).unwrap();
        let expected = [
            vec![0; discarded_len],
            vec![1; 2 * page_size - discarded_len],
        ]
        .concat();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_discard_range_on_hugetlb_skips_unplugged_slots() {
        if free_hugepages_2m() < 2 {
            println!("Skipping: fewer than two free 2 MiB hugepages available");
            return;
        }
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        let mmap_region = anonymous(
            &[(GuestAddress(0), 2 * page_size)],
            false,
            HugePageConfig::Hugetlbfs2M,
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
        let region = GuestRegionMmapExt::hotpluggable_from_mmap_region(mmap_region, 0, page_size);
        region.plugged.lock().unwrap().set(0, true);
        region.mem_slot(1).protect(true).unwrap();
        region
            .write_slice(&vec![1; page_size], MemoryRegionAddress(0))
            .unwrap();

        region
            .discard_range(MemoryRegionAddress(host_page_size() as u64), page_size)
            .unwrap();

        let mut actual = vec![0; page_size];
        region
            .read_slice(&mut actual, MemoryRegionAddress(0))
            .unwrap();
        let expected = [
            vec![1; host_page_size()],
            vec![0; page_size - host_page_size()],
        ]
        .concat();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_discard_range_on_memfd() {
        for huge_pages in [HugePageConfig::None, HugePageConfig::Transparent] {
            check_discard_range_on_memfd(huge_pages);
        }
    }

    #[test]
    fn test_discard_range_on_hugetlb_memfd() {
        if free_hugepages_2m() < 3 {
            println!("Skipping: fewer than three free 2 MiB hugepages available");
            return;
        }
        check_discard_range_on_memfd(HugePageConfig::Hugetlbfs2M);
    }

    /// Returns a hugetlbfs file of `pages` 2 MiB pages, where page `i` holds byte `i + 1`.
    fn patterned_hugetlbfs_file(pages: usize) -> File {
        sparse_hugetlbfs_file(pages, &(0..pages).collect::<Vec<_>>())
    }

    /// Returns a hugetlbfs file of `pages` 2 MiB pages, where page `i` holds byte `i + 1` if it
    /// is in `data_pages`, and is a hole otherwise.
    fn sparse_hugetlbfs_file(pages: usize, data_pages: &[usize]) -> File {
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        let len = pages * page_size;
        let file = create_memfd(len as u64, HugePageConfig::Hugetlbfs2M.into())
            .unwrap()
            .into_file();
        // hugetlbfs does not implement write(2), so fill the file through a shared mapping.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        assert_ne!(addr, libc::MAP_FAILED);
        for &page in data_pages {
            let value = u8::try_from(page + 1).unwrap();
            unsafe {
                std::ptr::write_bytes(addr.cast::<u8>().add(page * page_size), value, page_size)
            };
        }
        assert_eq!(unsafe { libc::munmap(addr, len) }, 0);
        file
    }

    /// Returns the `KernelPageSize`, in KiB, of the mapping of this process containing `addr`.
    fn kernel_page_size_kib(addr: usize) -> usize {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut in_mapping = false;
        for line in smaps.lines() {
            let range = line
                .split_once(' ')
                .and_then(|(range, _)| range.split_once('-'));
            if let Some((start, end)) = range
                && let (Ok(start), Ok(end)) = (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                )
            {
                in_mapping = (start..end).contains(&addr);
            } else if in_mapping && let Some(size) = line.strip_prefix("KernelPageSize:") {
                return size.trim().trim_end_matches("kB").trim().parse().unwrap();
            }
        }
        panic!("no mapping contains {addr:#x}");
    }

    #[test]
    fn test_discard_range_on_hugetlbfs_file_keeps_huge_pages() {
        // Two pages for the file and one for the private page that replaces the discarded one.
        if free_hugepages_2m() < 3 {
            println!("Skipping: fewer than three free 2 MiB hugepages available");
            return;
        }
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        let mem = into_region_ext(
            snapshot_file(
                patterned_hugetlbfs_file(2),
                &[(GuestAddress(0), 2 * page_size)],
                false,
                HugePageConfig::Hugetlbfs2M,
            )
            .unwrap(),
        );
        let host_addr = mem.get_host_address(GuestAddress(0)).unwrap() as usize;

        mem.discard_range(GuestAddress(0), page_size).unwrap();

        assert_eq!(kernel_page_size_kib(host_addr), 2048);
        let mut actual = vec![0; 2 * page_size];
        mem.read(&mut actual, GuestAddress(0)).unwrap();
        assert_eq!(actual, [vec![0; page_size], vec![2; page_size]].concat());

        // The guest reuses the discarded page.
        mem.write(&vec![3; page_size], GuestAddress(0)).unwrap();
        mem.read(&mut actual, GuestAddress(0)).unwrap();
        assert_eq!(actual, [vec![3; page_size], vec![2; page_size]].concat());
        assert_eq!(kernel_page_size_kib(host_addr), 2048);
    }

    #[test]
    fn test_dump_skipping_zero_chunks() {
        let page_size = host_page_size();
        let mem = into_region_ext(
            anonymous(
                &[(GuestAddress(0), 4 * page_size)],
                false,
                HugePageConfig::None,
            )
            .unwrap(),
        );
        mem.write(&[7; 8], GuestAddress(page_size as u64 + 16))
            .unwrap();
        mem.write(&[9; 8], GuestAddress(3 * page_size as u64))
            .unwrap();
        let mut buffer = vec![0xaa; 4 * page_size];
        let mut zero_chunks = Vec::new();

        mem.dump_skipping_zero_chunks(
            &mut std::io::Cursor::new(buffer.as_mut_slice()),
            page_size,
            |offset, len| {
                zero_chunks.push((offset, len));
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(
            zero_chunks,
            vec![(0, page_size), (2 * page_size as u64, page_size)]
        );
        // Zero chunks are left untouched for the caller to deallocate.
        assert!(buffer[..page_size].iter().all(|byte| *byte == 0xaa));
        assert!(
            buffer[2 * page_size..3 * page_size]
                .iter()
                .all(|byte| *byte == 0xaa)
        );
        assert_eq!(&buffer[page_size + 16..page_size + 24], &[7; 8]);
        assert_eq!(&buffer[3 * page_size..3 * page_size + 8], &[9; 8]);
        assert!(buffer[3 * page_size + 8..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn test_dump_skipping_zero_chunks_on_hugetlb_memory() {
        // Dumping faults in every page, including the one the guest never touched.
        if free_hugepages_2m() < 3 {
            println!("Skipping: fewer than three free 2 MiB hugepages available");
            return;
        }
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        let mem = into_region_ext(
            anonymous(
                &[(GuestAddress(0), 3 * page_size)],
                false,
                HugePageConfig::Hugetlbfs2M,
            )
            .unwrap(),
        );
        // Page 0 is never touched, page 1 holds data, and page 2 is allocated but zero.
        mem.write(&[7; 8], GuestAddress(page_size as u64)).unwrap();
        mem.write(&[0; 8], GuestAddress(2 * page_size as u64))
            .unwrap();
        let mut buffer = vec![0xaa; 3 * page_size];
        let mut zero_chunks = Vec::new();

        mem.dump_skipping_zero_chunks(
            &mut std::io::Cursor::new(buffer.as_mut_slice()),
            page_size,
            |offset, len| {
                zero_chunks.push((offset, len));
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(
            zero_chunks,
            vec![(0, page_size), (2 * page_size as u64, page_size)]
        );
        assert_eq!(&buffer[page_size..page_size + 8], &[7; 8]);
    }

    #[test]
    fn test_dump_skipping_zero_chunks_after_hugetlbfs_file_restore() {
        // Three pages for the file, and one private page each for the page the guest changes, the
        // page it frees, and the hole, which dumping faults in. Page 0 maps the file's page.
        if free_hugepages_2m() < 6 {
            println!("Skipping: fewer than six free 2 MiB hugepages available");
            return;
        }
        let page_size = HugePageConfig::Hugetlbfs2M.page_size();
        // Page 1 is a hole; pages 0, 2 and 3 hold 1, 3 and 4.
        let mem = into_region_ext(
            snapshot_file(
                sparse_hugetlbfs_file(4, &[0, 2, 3]),
                &[(GuestAddress(0), 4 * page_size)],
                false,
                HugePageConfig::Hugetlbfs2M,
            )
            .unwrap(),
        );
        // The guest changes page 2 and frees page 3, and never touches pages 0 and 1.
        mem.write(&[9; 8], GuestAddress(2 * page_size as u64))
            .unwrap();
        mem.discard_range(GuestAddress(3 * page_size as u64), page_size)
            .unwrap();
        let mut buffer = vec![0xaa; 4 * page_size];
        let mut zero_chunks = Vec::new();

        mem.dump_skipping_zero_chunks(
            &mut std::io::Cursor::new(buffer.as_mut_slice()),
            page_size,
            |offset, len| {
                zero_chunks.push((offset, len));
                Ok(())
            },
        )
        .unwrap();

        // The hole and the discarded page are zero, although the file holds data for the latter.
        assert_eq!(
            zero_chunks,
            vec![
                (page_size as u64, page_size),
                (3 * page_size as u64, page_size)
            ]
        );
        assert!(buffer[..page_size].iter().all(|byte| *byte == 1));
        assert_eq!(&buffer[2 * page_size..2 * page_size + 8], &[9; 8]);
        assert!(
            buffer[2 * page_size + 8..3 * page_size]
                .iter()
                .all(|byte| *byte == 3)
        );
    }

    fn check_discard_range_on_memfd(huge_pages: HugePageConfig) {
        use std::os::unix::fs::FileExt;

        let page_size = huge_pages.page_size();

        // Keep guest addresses distinct from file offsets to exercise offset translation.
        let second_region = GuestAddress((4 * page_size) as u64);
        let discard_addr = second_region.unchecked_add(page_size as u64);
        let regions = [(GuestAddress(0), page_size), (second_region, 2 * page_size)];

        let mem = into_region_ext(
            MemfdBacking::new(3 * page_size as u64, huge_pages)
                .unwrap()
                .allocate(&regions, false, huge_pages)
                .unwrap(),
        );
        mem.write(&vec![1; page_size], GuestAddress(0)).unwrap();
        mem.write(&vec![2; 2 * page_size], second_region).unwrap();

        let region = mem.find_region(second_region).unwrap();
        let file_offset = region.file_offset().unwrap();
        assert_eq!(file_offset.start(), page_size as u64);

        let backing_file = file_offset.file();
        let allocated_before = backing_file.metadata().unwrap().blocks() * 512;
        assert_eq!(allocated_before, (3 * page_size) as u64);

        for (addr, len) in [
            (discard_addr.unchecked_add(1), page_size),
            (discard_addr, page_size - 1),
            (discard_addr.unchecked_add(page_size as u64), page_size),
        ] {
            assert_match!(
                mem.discard_range(addr, len).unwrap_err(),
                GuestMemoryError::InvalidGuestAddress(_)
            );
        }
        assert_eq!(
            backing_file.metadata().unwrap().blocks() * 512,
            allocated_before
        );

        mem.discard_range(discard_addr, page_size).unwrap();
        mem.discard_range(discard_addr, page_size).unwrap();

        // Reading the discarded page can allocate backing again.
        let metadata = backing_file.metadata().unwrap();
        assert_eq!(metadata.blocks() * 512, allocated_before - page_size as u64);
        assert_eq!(metadata.len(), (3 * page_size) as u64);

        let mut page = vec![0; page_size];
        mem.read(&mut page, GuestAddress(0)).unwrap();
        assert_eq!(page, vec![1; page_size]);
        mem.read(&mut page, second_region).unwrap();
        assert_eq!(page, vec![2; page_size]);
        mem.read(&mut page, discard_addr).unwrap();
        assert_eq!(page, vec![0; page_size]);

        mem.write(&vec![3; page_size], discard_addr).unwrap();
        backing_file
            .read_exact_at(&mut page, (2 * page_size) as u64)
            .unwrap();
        assert_eq!(page, vec![3; page_size]);

        if huge_pages == HugePageConfig::Hugetlbfs2M {
            let partial_len = page_size + host_page_size();
            mem.discard_range(second_region, partial_len).unwrap();
            assert_eq!(
                backing_file.metadata().unwrap().blocks() * 512,
                allocated_before - page_size as u64
            );

            let mut pages = vec![0; 2 * page_size];
            mem.read(&mut pages, second_region).unwrap();
            let expected = [vec![0; partial_len], vec![3; 2 * page_size - partial_len]].concat();
            assert_eq!(pages, expected);
        }
    }

    /// Verifies that `slots_intersecting_range` returns the correct slots for
    /// ranges at slot boundaries, interior to a slot, and spanning two slots.
    #[test]
    fn test_slots_intersecting_range() {
        let page_size = host_page_size();
        let slot_size = 64 * page_size;
        let region_size = 2 * slot_size;
        let base = GuestAddress(0);
        let slot1_base = base.unchecked_add(slot_size as u64);

        let mmap_region = anonymous(&[(base, region_size)], false, HugePageConfig::None)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();

        let region = GuestRegionMmapExt::hotpluggable_from_mmap_region(mmap_region, 0, slot_size);
        assert_eq!(region.slot_cnt(), 2);

        // (range_offset_in_pages, range_len_in_pages, expected_slot_addrs)
        let cases: &[(usize, usize, &[GuestAddress])] = &[
            // At slot 0 boundary
            (0, 1, &[base]),
            // Interior to slot 0
            (1, 1, &[base]),
            // Interior to slot 1
            (65, 1, &[slot1_base]),
            // Spanning slot 0 and slot 1
            (63, 2, &[base, slot1_base]),
            // Entire region
            (0, 128, &[base, slot1_base]),
            // Outside the region
            (128, 1, &[]),
            // Zero-length range
            (0, 0, &[]),
        ];

        for &(offset_pages, len_pages, expected) in cases {
            let from = base.unchecked_add((offset_pages * page_size) as u64);
            let len = len_pages * page_size;
            let found: Vec<_> = region.slots_intersecting_range(from, len).collect();
            let addrs: Vec<_> = found.iter().map(|(s, _)| s.guest_addr).collect();
            assert_eq!(
                addrs, expected,
                "offset={offset_pages} pages, len={len_pages} pages"
            );
        }
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    mod prop_tests {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::fs::MetadataExt;

        use proptest::prelude::*;
        use vmm_sys_util::tempfile::TempFile;

        use super::*;

        /// Naive dump_dirty over a full GuestMemoryMmap: iterates all
        /// regions/slots, seeks over unplugged slots, and for plugged slots
        /// writes the pages set in their region's bitmap one at a time. Returns the number of
        /// dirty pages written.
        fn dump_dirty_oracle(
            mem: &GuestMemoryMmap,
            writer: &mut File,
            dirty_bitmap: &DirtyBitmap,
        ) -> usize {
            let page_size = host_page_size();
            let mut dirty_count = 0;
            for (region, region_bitmap) in mem.iter().zip(dirty_bitmap) {
                let slot_pages = region.slot_size / page_size;
                for (slot_idx, (slot, plugged)) in region.slots().enumerate() {
                    if !plugged {
                        writer
                            .seek(SeekFrom::Current(slot.slice.len() as i64))
                            .unwrap();
                        continue;
                    }

                    for page_index in 0..slot_pages {
                        let bit = slot_idx * slot_pages + page_index;
                        let page_offset = page_index * page_size;
                        if ((region_bitmap[bit / 64] >> (bit % 64)) & 1) != 0 {
                            let slice = &slot.slice.subslice(page_offset, page_size).unwrap();
                            writer.write_all_volatile(slice).unwrap();
                            dirty_count += 1;
                        } else {
                            writer.seek(SeekFrom::Current(page_size as i64)).unwrap();
                        }
                    }
                }
            }
            dirty_count
        }

        /// Generate a KVM dirty bitmap for a slot of `num_pages` pages. Words are often all clean
        /// or all dirty, so that dump_dirty skips whole words.
        fn kvm_bitmap_for(num_pages: usize) -> impl Strategy<Value = Vec<u64>> {
            let num_u64s = num_pages.div_ceil(64);
            let last_chunk_valid_bits = num_pages % 64;
            let word = prop_oneof![Just(0u64), Just(u64::MAX), any::<u64>()];

            proptest::collection::vec(word, num_u64s).prop_map(move |mut bm| {
                if last_chunk_valid_bits > 0 {
                    let last = bm.len() - 1;
                    bm[last] &= (1u64 << last_chunk_valid_bits) - 1;
                }
                bm
            })
        }

        /// Generate the pages Firecracker dirties in a slot of `num_pages` pages: few, so that
        /// whole words can stay clean, or about half.
        fn fc_dirty_pages_for(num_pages: usize) -> impl Strategy<Value = Vec<bool>> {
            prop_oneof![Just(0.02), Just(0.5)].prop_flat_map(move |probability| {
                proptest::collection::vec(proptest::bool::weighted(probability), num_pages)
            })
        }

        /// A region descriptor produced by the strategy.
        #[derive(Debug, Clone)]
        struct RegionSpec {
            /// gap (in pages) from the previous region.
            gap_pages: usize,
            /// type of the region
            region_type: GuestRegionType,
            /// size (in pages) of the KVM slots in the region
            pages_per_slot: usize,
            /// array indicating whether each slot is plugged or not
            plugged: Vec<bool>,
            /// mock KVM dirty bitmaps
            /// There is one per slot and each bit of the u64 is a single page
            kvm_bitmaps: Vec<Vec<u64>>,
            /// pages to be accessed by Firecracker during the test.
            /// One bitmap per slot, where each bool is one page
            fc_dirty_pages: Vec<Vec<bool>>,
        }

        /// Strategy for a single region: Dram (1 plugged slot) or
        /// Hotpluggable (1-4 slots, each independently plugged/unplugged). Hotpluggable slots
        /// are a multiple of 64 host pages, so here they are a whole number of bitmap words.
        fn region_spec() -> impl Strategy<Value = RegionSpec> {
            prop_oneof![
                // Dram: 1 slot, always plugged
                (0usize..=8, 1usize..=256).prop_flat_map(|(gap_pages, pages_per_slot)| {
                    (
                        kvm_bitmap_for(pages_per_slot),
                        fc_dirty_pages_for(pages_per_slot),
                    )
                        .prop_map(move |(bm, fc)| RegionSpec {
                            gap_pages,
                            region_type: GuestRegionType::Dram,
                            pages_per_slot,
                            plugged: vec![true],
                            kvm_bitmaps: vec![bm],
                            fc_dirty_pages: vec![fc],
                        })
                }),
                // Hotpluggable: 1-4 slots, each plugged or not
                (0usize..=8, 1usize..=2, 1usize..=4).prop_flat_map(
                    |(gap_pages, words_per_slot, num_slots)| {
                        let pages_per_slot = words_per_slot * 64;
                        (
                            proptest::collection::vec(any::<bool>(), num_slots),
                            proptest::collection::vec(kvm_bitmap_for(pages_per_slot), num_slots),
                            proptest::collection::vec(
                                fc_dirty_pages_for(pages_per_slot),
                                num_slots,
                            ),
                        )
                            .prop_map(
                                move |(plugged, kvm_bitmaps, fc_dirty_pages)| RegionSpec {
                                    gap_pages,
                                    region_type: GuestRegionType::Hotpluggable,
                                    pages_per_slot,
                                    plugged,
                                    kvm_bitmaps,
                                    fc_dirty_pages,
                                },
                            )
                    },
                ),
            ]
        }

        /// Build a GuestMemoryMmap and the KVM dirty log of each plugged slot from region specs.
        fn build_memory(specs: &[RegionSpec]) -> (GuestMemoryMmap, HashMap<u32, Vec<u64>>, usize) {
            let page_size = host_page_size();
            let mut slot_from = 0u32;
            let mut regions = Vec::new();
            let mut kvm_bitmap = HashMap::new();
            let mut total_size = 0usize;
            let mut next_addr = 0u64;

            for spec in specs {
                next_addr += (spec.gap_pages * page_size) as u64;
                let num_slots = spec.plugged.len();
                let region_size = num_slots * spec.pages_per_slot * page_size;

                let mmap_regions = anonymous(
                    &[(GuestAddress(next_addr), region_size)],
                    true,
                    HugePageConfig::None,
                )
                .unwrap();

                let state = GuestMemoryRegionState {
                    base_address: next_addr,
                    size: region_size,
                    region_type: spec.region_type,
                    plugged: spec.plugged.clone(),
                };

                let region = GuestRegionMmapExt::from_state(
                    mmap_regions.into_iter().next().unwrap(),
                    &state,
                    slot_from,
                )
                .unwrap();

                // KVM only logs plugged slots.
                for (i, bm) in spec.kvm_bitmaps.iter().enumerate() {
                    if spec.plugged[i] {
                        kvm_bitmap.insert(slot_from + i as u32, bm.clone());
                    }
                }

                regions.push(region);
                slot_from += num_slots as u32;
                total_size += region_size;
                next_addr += region_size as u64;
            }

            (
                GuestMemoryMmap::from_regions(regions).unwrap(),
                kvm_bitmap,
                total_size,
            )
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(4096))]

            #[test]
            fn dump_dirty_correctness(
                region_specs in proptest::collection::vec(region_spec(), 1..=3),
            ) {
                let page_size = host_page_size();
                let (guest_memory, kvm_bitmap, total_size) =
                    build_memory(&region_specs);

                // Fill backing memory with non-zero data via raw pointer so
                // that KVM-only-dirty pages carry distinguishable content
                // without triggering the firecracker bitmap.
                for region in guest_memory.iter() {
                    let ptr = region
                        .get_host_address(MemoryRegionAddress(0))
                        .unwrap();
                    // SAFETY: ptr is valid for region.len() bytes.
                    unsafe { std::ptr::write_bytes(ptr, 0xAB, u64_to_usize(region.len())) };
                }

                // Dirty selected pages in the firecracker bitmap.
                for (region, spec) in guest_memory.iter().zip(region_specs.iter()) {
                    for (slot_idx, (slot, plugged)) in region.slots().enumerate() {
                        if !plugged {
                            continue;
                        }
                        for (page, dirty) in spec.fc_dirty_pages[slot_idx].iter().enumerate() {
                            if *dirty {
                                let addr = slot.guest_addr.0 + (page * page_size) as u64;
                                guest_memory.write(&[0xCD], GuestAddress(addr)).unwrap();
                            }
                        }
                    }
                }

                let mut dirty_bitmap = guest_memory.take_dirty();
                guest_memory
                    .merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |slot| {
                        Ok::<_, ()>(kvm_bitmap[&slot.slot].clone())
                    })
                    .unwrap();

                let mut oracle_file = TempFile::new().unwrap().into_file();
                oracle_file.set_len(total_size as u64).unwrap();
                let dirty_count = dump_dirty_oracle(&guest_memory, &mut oracle_file, &dirty_bitmap);
                let expected_blocks = (dirty_count * page_size) as u64 / 512;
                let oracle_pos = oracle_file.stream_position().unwrap();

                // sanity check the oracle implementation
                prop_assert_eq!(oracle_pos, total_size as u64);
                prop_assert_eq!(oracle_file.metadata().unwrap().blocks(), expected_blocks);

                // Run the optimized implementation.
                let mut opt_file = TempFile::new().unwrap().into_file();
                opt_file.set_len(total_size as u64).unwrap();
                guest_memory
                    .dump_dirty(&mut opt_file, &dirty_bitmap)
                    .unwrap();
                let opt_pos = opt_file.stream_position().unwrap();

                // check the writer actually moved the cursor to the end and wrote all dirty blocks
                prop_assert_eq!(opt_pos, total_size as u64);
                prop_assert_eq!(opt_file.metadata().unwrap().blocks(), expected_blocks);

                // Read back and compare file contents.
                opt_file.seek(SeekFrom::Start(0)).unwrap();
                oracle_file.seek(SeekFrom::Start(0)).unwrap();
                let mut opt_buf = vec![0u8; total_size];
                let mut oracle_buf = vec![0u8; total_size];
                opt_file.read_exact(&mut opt_buf).unwrap();
                oracle_file.read_exact(&mut oracle_buf).unwrap();
                prop_assert_eq!(&opt_buf, &oracle_buf);
            }

            #[test]
            fn take_dirty_correctness(
                region_specs in proptest::collection::vec(region_spec(), 1..=3),
            ) {
                let page_size = host_page_size();
                let (guest_memory, kvm_bitmap, _) = build_memory(&region_specs);

                // Mark pages in the firecracker bitmap, in unplugged slots too.
                for (region, spec) in guest_memory.iter().zip(region_specs.iter()) {
                    for (slot_idx, (slot, _)) in region.slots().enumerate() {
                        for (page, dirty) in spec.fc_dirty_pages[slot_idx].iter().enumerate() {
                            if *dirty {
                                let addr = slot.guest_addr.0 + (page * page_size) as u64;
                                guest_memory.mark_dirty(GuestAddress(addr), 1);
                            }
                        }
                    }
                }

                let mut dirty_bitmap = guest_memory.take_dirty();
                guest_memory
                    .merge_slot_kvm_dirty_logs(&mut dirty_bitmap, |slot| {
                        Ok::<_, ()>(kvm_bitmap[&slot.slot].clone())
                    })
                    .unwrap();

                // Every region holds its plugged slots' KVM bits OR its firecracker bits, and
                // nothing past its last page; the firecracker bitmap is clear.
                prop_assert_eq!(dirty_bitmap.len(), region_specs.len());
                for ((region, spec), taken) in
                    guest_memory.iter().zip(region_specs.iter()).zip(&dirty_bitmap)
                {
                    let num_pages = region.size() / page_size;
                    prop_assert_eq!(taken.len(), num_pages.div_ceil(64));
                    for bit in 0..taken.len() * 64 {
                        let (slot_idx, page) = (bit / spec.pages_per_slot, bit % spec.pages_per_slot);
                        let in_region = bit < num_pages;
                        let kvm_dirty = in_region
                            && spec.plugged[slot_idx]
                            && ((spec.kvm_bitmaps[slot_idx][page / 64] >> (page % 64)) & 1) == 1;
                        let fc_dirty = in_region && spec.fc_dirty_pages[slot_idx][page];
                        let is_taken = ((taken[bit / 64] >> (bit % 64)) & 1) == 1;
                        prop_assert_eq!(is_taken, kvm_dirty || fc_dirty, "mismatch at bit {}", bit);
                    }
                    for (slot, _) in region.slots() {
                        for page in 0..slot.slice.len() / page_size {
                            prop_assert!(!slot.slice.bitmap().dirty_at(page * page_size));
                        }
                    }
                }
            }

            #[test]
            fn store_dirty_bitmap_correctness(
                region_specs in proptest::collection::vec(region_spec(), 1..=3),
            ) {
                let page_size = host_page_size();
                let (guest_memory, _, _) = build_memory(&region_specs);

                // Every other region gets an empty bitmap. Hotpluggable slots are whole words, so a
                // region's bitmap is its slots' bitmaps one after another, unplugged ones included.
                let dirty_bitmap: DirtyBitmap = region_specs
                    .iter()
                    .enumerate()
                    .map(|(i, spec)| match i % 2 {
                        0 => spec.kvm_bitmaps.concat(),
                        _ => Vec::new(),
                    })
                    .collect();

                guest_memory.store_dirty_bitmap(&dirty_bitmap);

                // The firecracker bitmap starts clean, so it must now match `dirty_bitmap` exactly.
                for (region, region_bitmap) in guest_memory.iter().zip(&dirty_bitmap) {
                    let slot_pages = region.slot_size / page_size;
                    for (slot_idx, (slot, _)) in region.slots().enumerate() {
                        let fc = slot.slice.bitmap();
                        for page in 0..slot_pages {
                            let bit = slot_idx * slot_pages + page;
                            let stored = region_bitmap
                                .get(bit / 64)
                                .is_some_and(|word| ((word >> (bit % 64)) & 1) == 1);
                            prop_assert_eq!(
                                fc.dirty_at(page * page_size), stored, "mismatch at page {}", page
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_check_range_plugged() {
        let region_size = 0x4000usize; // 4 slots of 0x1000
        let regions = anonymous(
            &[(GuestAddress(0x10_0000), region_size)],
            false,
            HugePageConfig::None,
        )
        .unwrap();
        let region = regions.into_iter().next().unwrap();

        let state = GuestMemoryRegionState {
            base_address: 0x10_0000,
            size: region_size,
            region_type: GuestRegionType::Hotpluggable,
            plugged: vec![true, true, false, true],
        };

        let ext = GuestRegionMmapExt::from_state(region, &state, 0).unwrap();

        // Slot 0 (offset 0..0x1000): plugged
        ext.check_range_plugged(MemoryRegionAddress(0), 0x100)
            .unwrap();
        // Slot 1 (offset 0x1000..0x2000): plugged
        ext.check_range_plugged(MemoryRegionAddress(0x1000), 0x100)
            .unwrap();
        // Slot 2 (offset 0x2000..0x3000): unplugged
        assert!(
            ext.check_range_plugged(MemoryRegionAddress(0x2000), 0x100)
                .is_err()
        );
        // Spanning slots 1-2: fails because slot 2 is unplugged
        assert!(
            ext.check_range_plugged(MemoryRegionAddress(0x1800), 0x1000)
                .is_err()
        );
        // Spanning slots 0-1: both plugged
        ext.check_range_plugged(MemoryRegionAddress(0x800), 0x1000)
            .unwrap();
        // Slot 3 (offset 0x3000..0x4000): plugged
        ext.check_range_plugged(MemoryRegionAddress(0x3000), 0x100)
            .unwrap();
        // Zero length: always ok
        ext.check_range_plugged(MemoryRegionAddress(0x2000), 0)
            .unwrap();
    }

    /// Returns the (start, end) of the VMA containing `addr` in `/proc/self/maps`, if any.
    fn find_vma_containing(addr: usize) -> Option<(usize, usize)> {
        use std::io::BufRead;
        let maps = std::fs::File::open("/proc/self/maps").unwrap();
        for line in std::io::BufReader::new(maps).lines() {
            let line = line.unwrap();
            let range = line.split_whitespace().next().unwrap_or("");
            let mut parts = range.split('-');
            let start = usize::from_str_radix(parts.next().unwrap_or("0"), 16).unwrap_or(0);
            let end = usize::from_str_radix(parts.next().unwrap_or("0"), 16).unwrap_or(0);
            if addr >= start && addr < end {
                return Some((start, end));
            }
        }
        None
    }

    #[test]
    fn test_guest_region_errors_when_empty_size() {
        assert!(matches!(
            RawGuestRegionMmap::allocate_protected(0, 0),
            Err(MemoryError::ZeroSize)
        ));
    }

    #[test]
    fn test_extract_huge_tlb_mmap_flags() {
        let cases = [
            (0, 0),
            (
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                0,
            ),
            (libc::MAP_HUGETLB, libc::MAP_HUGETLB),
            (
                libc::MAP_PRIVATE
                    | libc::MAP_ANONYMOUS
                    | libc::MAP_NORESERVE
                    | libc::MAP_HUGETLB
                    | libc::MAP_HUGE_2MB,
                libc::MAP_HUGETLB | libc::MAP_HUGE_2MB,
            ),
            (
                libc::MAP_SHARED | libc::MAP_HUGETLB | libc::MAP_HUGE_1GB,
                libc::MAP_HUGETLB | libc::MAP_HUGE_1GB,
            ),
        ];

        for (input, expected) in cases {
            assert_eq!(
                RawGuestRegionMmap::extract_huge_tlb_mmap_flags(input),
                expected,
                "input={input:#x}"
            );
        }
    }

    /// Returns the number of free 2 MiB hugepages on the system.
    pub(crate) fn free_hugepages_2m() -> usize {
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        meminfo
            .lines()
            .find(|line| line.starts_with("HugePages_Free:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0)
    }

    #[test]
    fn test_guest_region_alignment_and_size_normal() {
        // Note: this covers both the huge_pages = None and THP cases. That's because both allocate the underlying
        // memory using the host page size (e.g. 4KiB).
        test_guest_region_alignment_and_size(host_page_size(), 0);
    }

    #[test]
    fn test_guest_region_alignment_and_size_huge() {
        if free_hugepages_2m() == 0 {
            println!("Skipping: no free 2 MiB hugepages available");
            return;
        }
        test_guest_region_alignment_and_size(
            mib_to_bytes(2),
            libc::MAP_HUGETLB | libc::MAP_HUGE_2MB,
        );
    }

    fn test_guest_region_alignment_and_size(page_size: usize, mmap_hugetlb_flags: libc::c_int) {
        let expected_alignment = GUEST_MEMORY_ALIGNMENT;

        // Base sizes: powers of two from 1 KiB to 16 MiB.
        let base_sizes: Vec<usize> = (10..=24).map(|shift| 1usize << shift).collect();

        // Offsets to apply to each base size.
        // The idea is to test memory allocation for sizes that aren't necessarily page multiples.
        let offsets: &[isize] = &[-1, 0, 1, 1023, 1024, 1025];

        for base in base_sizes {
            for offset in offsets {
                let size = base.checked_add_signed(*offset).unwrap();

                let region =
                    RawGuestRegionMmap::allocate_protected(size, mmap_hugetlb_flags).unwrap();
                let addr = region.mmap_address as usize;

                // Returned address is 2MB-aligned.
                assert_eq!(
                    addr % expected_alignment,
                    0,
                    "Address not 2MB-aligned for base={base:#x} offset={offset}"
                );

                // Returned size is the requested size rounded up to page alignment.
                assert!(
                    region.mmap_size >= size && region.mmap_size < size + page_size,
                    "mmap_size {mmap_size} unexpected for size={size} (base={base:#x} \
                     offset={offset})",
                    mmap_size = region.mmap_size
                );
                assert_eq!(
                    region.mmap_size % page_size,
                    0,
                    "mmap_size not page-aligned for base={base:#x} offset={offset}"
                );

                // Verify the VMA spans exactly the page-aligned size (head/tail unmapped).
                let (vma_start, vma_end) = find_vma_containing(addr).unwrap_or_else(|| {
                    panic!(
                        "Aligned region not in /proc/self/maps for base={base:#x} offset={offset}"
                    )
                });
                let vma_size = vma_end - vma_start;
                // Note: the kernel might merge our VMA with a neighbor, we can only check that our region is
                // contained within the (larger) merged VMA.
                assert!(
                    vma_start <= addr,
                    "VMA start mismatch for base={base:#x} offset={offset}"
                );
                assert!(
                    vma_size >= region.mmap_size,
                    "VMA size mismatch for base={base:#x} offset={offset}"
                );
            }
        }
    }

    #[test]
    fn test_guest_region_drop_reclaims_memory() {
        let size = mib_to_bytes(4);
        let region = RawGuestRegionMmap::allocate_protected(size, 0).unwrap();
        let addr = region.mmap_address as usize;

        // The region should be mapped before drop.
        assert!(find_vma_containing(addr).is_some());

        // Drop the region.
        drop(region);

        // After drop, the memory should no longer be mapped.
        assert!(
            find_vma_containing(addr).is_none(),
            "Memory was not reclaimed after drop"
        );
    }
}

#[cfg(kani)]
mod verification {
    use std::num::NonZeroUsize;

    use super::*;

    fn is_set(bits: &[u64], bit: usize) -> bool {
        bits[bit / 64] & (1 << (bit % 64)) != 0
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn verify_set_bits() {
        const PAGES: usize = 128;
        let bitmap = AtomicBitmap::new(PAGES, NonZeroUsize::MIN);
        let len = kani::any_where(|len: &usize| (1..=PAGES).contains(len));
        // A bitmap never has bits past its last page. Where its bits are is arbitrary, but
        // at most two per word keep the proof small: `set_bits` sets each bit independently.
        let mut bits: [u64; 2] = kani::any();
        for (word, word_bits) in bits.iter_mut().enumerate() {
            let valid = len.saturating_sub(word * 64).min(64);
            *word_bits &= u64::MAX.checked_shr(64 - valid as u32).unwrap_or(0);
            kani::assume(word_bits.count_ones() <= 2);
        }
        // `set_bits` must also keep a page that was marked before it ran.
        let page = kani::any_where(|page: &usize| *page < PAGES);
        let marked: bool = kani::any();
        if marked {
            bitmap.set_bit(page);
        }

        set_bits(&bitmap, &bits[..len.div_ceil(64)]);

        let in_bits = page < len && is_set(&bits, page);
        assert_eq!(bitmap.is_bit_set(page), marked || in_bits);
        kani::cover!(page >= 64 && in_bits);
    }
}
