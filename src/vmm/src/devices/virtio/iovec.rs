// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::VecDeque;
use std::io::{Error as IoError, ErrorKind};
use std::os::fd::AsRawFd;

use libc::{c_int, c_void, iovec, size_t};
use vm_memory::{
    GuestMemoryBackend, GuestMemoryError, ReadVolatile, VolatileMemoryError, VolatileSlice,
    WriteVolatile,
};

use super::iov_deque::{IovDeque, IovDequeError};
use super::queue::FIRECRACKER_MAX_QUEUE_SIZE;
use crate::devices::virtio::queue::DescriptorChain;
use crate::vstate::memory::{GuestMemoryMmap, mark_dirty_host};

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum IoVecError {
    /// Tried to create an `IoVec` from a write-only descriptor chain
    WriteOnlyDescriptor,
    /// Tried to create an 'IoVecMut` from a read-only descriptor chain
    ReadOnlyDescriptor,
    /// Tried to create an `IoVec` or `IoVecMut` from a descriptor chain that was too large
    OverflowedDescriptor,
    /// Tried to push to full IovDeque.
    IovDequeOverflow,
    /// Descriptor chain of {0} bytes is shorter than the required {1} bytes
    ChainTooShort(u32, u32),
    /// Guest memory error: {0}
    GuestMemory(#[from] GuestMemoryError),
    /// Error with underlying `IovDeque`: {0}
    IovDeque(#[from] IovDequeError),
}

/// This is essentially a wrapper of a `Vec<libc::iovec>` which can be passed to `libc::writev`.
///
/// It describes a buffer passed to us by the guest that is scattered across multiple
/// memory regions. Additionally, this wrapper provides methods that allow reading arbitrary ranges
/// of data from that buffer.
#[derive(Debug, Default)]
pub struct IoVecBuffer {
    // container of the memory regions included in this IO vector
    vecs: Vec<iovec>,
    // Total length of the IoVecBuffer
    len: u32,
}

// SAFETY: `IoVecBuffer` doesn't allow for interior mutability and no shared ownership is possible
// as it doesn't implement clone
unsafe impl Send for IoVecBuffer {}

impl IoVecBuffer {
    /// Create an `IoVecBuffer` from a `DescriptorChain`
    ///
    /// # Safety
    ///
    /// The descriptor chain cannot be referencing the same memory location as another chain
    pub unsafe fn load_descriptor_chain<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        head: DescriptorChain,
    ) -> Result<(), IoVecError> {
        self.clear();

        let mut next_descriptor = Some(head);
        while let Some(desc) = next_descriptor {
            if desc.is_write_only() {
                return Err(IoVecError::WriteOnlyDescriptor);
            }

            // We use get_slice instead of `get_host_address` here in order to have the whole
            // range of the descriptor chain checked, i.e. [addr, addr + len) is a valid memory
            // region in the GuestMemoryMmap.
            let iov_base = mem
                .get_slice(desc.addr, desc.len as usize)?
                .ptr_guard_mut()
                .as_ptr()
                .cast::<c_void>();
            self.vecs.push(iovec {
                iov_base,
                iov_len: desc.len as size_t,
            });
            self.len = self
                .len
                .checked_add(desc.len)
                .ok_or(IoVecError::OverflowedDescriptor)?;

            next_descriptor = desc.next_descriptor();
        }

        Ok(())
    }

    /// Create an `IoVecBuffer` from a `DescriptorChain`
    ///
    /// # Safety
    ///
    /// The descriptor chain cannot be referencing the same memory location as another chain
    pub unsafe fn from_descriptor_chain<M: GuestMemoryBackend>(
        mem: &M,
        head: DescriptorChain,
    ) -> Result<Self, IoVecError> {
        let mut new_buffer = Self::default();
        // SAFETY: descriptor chain cannot be referencing the same memory location as another chain
        unsafe {
            new_buffer.load_descriptor_chain(mem, head)?;
        }
        Ok(new_buffer)
    }

    /// Get the total length of the memory regions covered by this `IoVecBuffer`
    pub(crate) fn len(&self) -> u32 {
        self.len
    }

    /// Writes the whole buffer to `fd` with a single `writev`, returning how many bytes were
    /// written.
    pub fn writev_to<F: AsRawFd>(&self, fd: &F) -> Result<usize, IoError> {
        // SAFETY: `writev` is called with a valid fd and `iovec`s that the constructors checked
        // point into valid guest memory; the return value is checked.
        let ret = unsafe {
            libc::writev(
                fd.as_raw_fd(),
                self.vecs.as_ptr(),
                c_int::try_from(self.vecs.len()).unwrap(),
            )
        };
        if ret == -1 {
            return Err(IoError::last_os_error());
        }
        Ok(usize::try_from(ret).unwrap())
    }

    /// Clears the `iovec` array
    pub fn clear(&mut self) {
        self.vecs.clear();
        self.len = 0u32;
    }

    /// Reads a number of bytes from the `IoVecBuffer` starting at a given offset.
    ///
    /// This will try to fill `buf` reading bytes from the `IoVecBuffer` starting from
    /// the given offset.
    ///
    /// # Returns
    ///
    /// `Ok(())` if `buf` was filled by reading from this [`IoVecBuffer`],
    /// `Err(VolatileMemoryError::PartialBuffer)` if only part of `buf` could not be filled, and
    /// `Err(VolatileMemoryError::OutOfBounds)` if `offset >= self.len()`.
    pub fn read_exact_volatile_at(
        &self,
        mut buf: &mut [u8],
        offset: usize,
    ) -> Result<(), VolatileMemoryError> {
        if offset < self.len() as usize {
            let expected = buf.len();
            let bytes_read = self.read_volatile_at(&mut buf, offset, expected)?;

            if bytes_read != expected {
                return Err(VolatileMemoryError::PartialBuffer {
                    expected,
                    completed: bytes_read,
                });
            }

            Ok(())
        } else {
            // If `offset` is past size, there's nothing to read.
            Err(VolatileMemoryError::OutOfBounds { addr: offset })
        }
    }

    /// Reads up to `len` bytes from the `IoVecBuffer` starting at the given offset.
    ///
    /// This will try to write to the given [`WriteVolatile`].
    pub fn read_volatile_at<W: WriteVolatile>(
        &self,
        dst: &mut W,
        mut offset: usize,
        mut len: usize,
    ) -> Result<usize, VolatileMemoryError> {
        let mut total_bytes_read = 0;

        for iov in &self.vecs {
            if len == 0 {
                break;
            }

            if offset >= iov.iov_len {
                offset -= iov.iov_len;
                continue;
            }

            let mut slice =
                // SAFETY: the constructor IoVecBufferMut::from_descriptor_chain ensures that
                // all iovecs contained point towards valid ranges of guest memory
                unsafe { VolatileSlice::new(iov.iov_base.cast(), iov.iov_len).offset(offset)? };
            offset = 0;

            if slice.len() > len {
                slice = slice.subslice(0, len)?;
            }

            match loop {
                match dst.write_volatile(&slice) {
                    Err(VolatileMemoryError::IOError(err))
                        if err.kind() == ErrorKind::Interrupted => {}
                    result => break result,
                }
            } {
                Ok(bytes_read) => {
                    total_bytes_read += bytes_read;

                    if bytes_read < slice.len() {
                        break;
                    }
                    len -= bytes_read;
                }
                // exit successfully if we previously managed to write some bytes
                Err(_) if total_bytes_read > 0 => break,
                Err(err) => return Err(err),
            }
        }

        Ok(total_bytes_read)
    }
}

#[derive(Debug, Clone)]
pub struct ParsedDescriptorChain {
    pub head_index: u16,
    pub length: u32,
    pub nr_iovecs: u16,
}

/// This is essentially a wrapper of a `Vec<libc::iovec>` which can be passed to `libc::readv`.
///
/// It describes a write-only buffer passed to us by the guest that is scattered across multiple
/// memory regions. Additionally, this wrapper provides methods that allow reading and writing
/// arbitrary ranges of data from that buffer.
/// `L` is the most `iovec`s the buffer holds at a time; see [`IovDeque`].
///
/// The buffer can hold several descriptor chains at once, appended at the back and consumed from
/// the front; it remembers which `iovec`s belong to which chain.
///
/// All writes also mark the corresponding pages as dirty.
#[derive(Debug)]
pub struct IoVecBufferMut<const L: u16 = FIRECRACKER_MAX_QUEUE_SIZE> {
    // container of the memory regions included in this IO vector
    vecs: IovDeque<L>,
    // The descriptor chains in `vecs`, front to back. The `nr_iovecs` of the chains sum up to
    // `vecs.len()` and their `length`s to `len`.
    pub chains: VecDeque<ParsedDescriptorChain>,
    // Total length of the IoVecBufferMut
    // We use `u32` here because we use this type in devices which
    // should not give us huge buffers. In any case this
    // value will not overflow as we explicitly check for this case.
    len: u32,
}

// SAFETY: `IoVecBufferMut` doesn't allow for interior mutability and no shared ownership is
// possible as it doesn't implement clone
unsafe impl<const L: u16> Send for IoVecBufferMut<L> {}

impl<const L: u16> IoVecBufferMut<L> {
    /// Append a `DescriptorChain` of at least `min_len` bytes in this `IoVecBufferMut`.
    ///
    /// On error the buffer is left as it was.
    ///
    /// # Safety
    ///
    /// The descriptor chain cannot be referencing the same memory location as another chain
    pub unsafe fn append_descriptor_chain<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        head: DescriptorChain,
        min_len: u32,
    ) -> Result<(), IoVecError> {
        let head_index = head.index;
        let mut next_descriptor = Some(head);
        let mut length = 0u32;
        let mut nr_iovecs = 0u16;
        while let Some(desc) = next_descriptor {
            if !desc.is_write_only() {
                self.vecs.pop_back(nr_iovecs);
                return Err(IoVecError::ReadOnlyDescriptor);
            }

            // We use get_slice instead of `get_host_address` here in order to have the whole
            // range of the descriptor chain checked, i.e. [addr, addr + len) is a valid memory
            // region in the GuestMemoryMmap.
            let slice = mem
                .get_slice(desc.addr, desc.len as usize)
                .inspect_err(|_| {
                    self.vecs.pop_back(nr_iovecs);
                })?;
            let iov_base = slice.ptr_guard_mut().as_ptr().cast::<c_void>();

            if self.vecs.is_full() {
                self.vecs.pop_back(nr_iovecs);
                return Err(IoVecError::IovDequeOverflow);
            }

            self.vecs.push_back(iovec {
                iov_base,
                iov_len: desc.len as size_t,
            });

            nr_iovecs += 1;
            length = length
                .checked_add(desc.len)
                .ok_or(IoVecError::OverflowedDescriptor)
                .inspect_err(|_| {
                    self.vecs.pop_back(nr_iovecs);
                })?;

            next_descriptor = desc.next_descriptor();
        }

        if length < min_len {
            self.vecs.pop_back(nr_iovecs);
            return Err(IoVecError::ChainTooShort(length, min_len));
        }

        self.len = self.len.checked_add(length).ok_or_else(|| {
            self.vecs.pop_back(nr_iovecs);
            IoVecError::OverflowedDescriptor
        })?;

        self.chains.push_back(ParsedDescriptorChain {
            head_index,
            length,
            nr_iovecs,
        });
        Ok(())
    }

    /// Create an empty `IoVecBufferMut`.
    pub fn new() -> Result<Self, IovDequeError> {
        let vecs = IovDeque::new()?;
        Ok(Self {
            vecs,
            chains: VecDeque::with_capacity(usize::from(L)),
            len: 0,
        })
    }

    /// Create an `IoVecBufferMut` from a `DescriptorChain`
    ///
    /// This will clear any previous `iovec` objects in the buffer and load the new
    /// [`DescriptorChain`].
    ///
    /// # Safety
    ///
    /// The descriptor chain cannot be referencing the same memory location as another chain
    pub unsafe fn load_descriptor_chain<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        head: DescriptorChain,
    ) -> Result<(), IoVecError> {
        self.clear();
        // SAFETY: descriptor chain cannot be referencing the same memory location as another chain
        unsafe { self.append_descriptor_chain(mem, head, 0) }
    }

    /// Drop the first descriptor chain from the `IoVecBufferMut`.
    ///
    /// # Panics
    ///
    /// Panics if the buffer holds no chain.
    pub fn drop_chain_front(&mut self) {
        let chain = self.chains.pop_front().expect("no chain to drop");
        self.vecs.pop_front(chain.nr_iovecs);
        self.len -= chain.length;
    }

    /// Reads from `fd` with a single `readv` into as few `iovec`s from the front of the buffer
    /// as hold at least `min_capacity` bytes, or into all of them if the buffer holds less, and
    /// marks the bytes read dirty in `mem`.
    ///
    /// The read can fill all of these `iovec`s, so it can return more than `min_capacity` bytes.
    /// `readv` gets no more `iovec`s than these because the kernel copies in and checks every
    /// `iovec` it is given, however short the read.
    pub fn readv_from<F: AsRawFd>(
        &mut self,
        mem: &GuestMemoryMmap,
        fd: &F,
        min_capacity: usize,
    ) -> Result<usize, IoError> {
        let vecs = self.vecs.as_slice();
        let mut nr_iovecs = 0;
        let mut held = 0;
        for iov in vecs {
            if held >= min_capacity {
                break;
            }
            held += iov.iov_len;
            nr_iovecs += 1;
        }
        let iovs = &vecs[..nr_iovecs];

        // SAFETY: `readv` is called with a valid fd and `iovec`s that the constructors checked
        // point into valid guest memory; the return value is checked.
        let ret = unsafe {
            libc::readv(
                fd.as_raw_fd(),
                iovs.as_ptr(),
                c_int::try_from(iovs.len()).unwrap(),
            )
        };
        if ret == -1 {
            return Err(IoError::last_os_error());
        }
        let read = usize::try_from(ret).unwrap();

        // `readv` fills the `iovec`s in order, so the bytes written are the first `read` bytes of
        // `iovs`.
        let mut remaining = read;
        for iov in iovs {
            if remaining == 0 {
                break;
            }
            let len = remaining.min(iov.iov_len);
            mark_dirty_host(mem, iov.iov_base.cast(), len);
            remaining -= len;
        }
        assert_eq!(remaining, 0, "readv returned more than the iovecs hold");
        Ok(read)
    }

    /// Create an `IoVecBuffer` from a `DescriptorChain`
    ///
    /// # Safety
    ///
    /// The descriptor chain cannot be referencing the same memory location as another chain
    pub unsafe fn from_descriptor_chain<M: GuestMemoryBackend>(
        mem: &M,
        head: DescriptorChain,
    ) -> Result<Self, IoVecError> {
        let mut new_buffer = Self::new()?;
        // SAFETY: descriptor chain cannot be referencing the same memory location as another chain
        unsafe {
            new_buffer.load_descriptor_chain(mem, head)?;
        }
        Ok(new_buffer)
    }

    /// Get the total length of the memory regions covered by this `IoVecBuffer`
    #[inline(always)]
    pub fn len(&self) -> u32 {
        self.len
    }

    /// Returns true if buffer is empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clears the `iovec` array and the descriptor chains
    pub fn clear(&mut self) {
        self.vecs.clear();
        self.chains.clear();
        self.len = 0;
    }

    /// Writes a number of bytes into the `IoVecBufferMut` starting at a given offset.
    ///
    /// This will try to fill `IoVecBufferMut` writing bytes from the `buf` starting from
    /// the given offset. It will write as many bytes from `buf` as they fit inside the
    /// `IoVecBufferMut` starting from `offset`. The written bytes are marked dirty in `mem`.
    ///
    /// # Returns
    ///
    /// `Ok(())` if the entire contents of `buf` could be written to this [`IoVecBufferMut`],
    /// `Err(VolatileMemoryError::PartialBuffer)` if only part of `buf` could be transferred, and
    /// `Err(VolatileMemoryError::OutOfBounds)` if `offset >= self.len()`.
    pub fn write_all_volatile_at(
        &mut self,
        mem: &GuestMemoryMmap,
        mut buf: &[u8],
        offset: usize,
    ) -> Result<(), VolatileMemoryError> {
        if offset < self.len() as usize {
            let expected = buf.len();
            let bytes_written = self.write_volatile_at(mem, &mut buf, offset, expected)?;

            if bytes_written != expected {
                return Err(VolatileMemoryError::PartialBuffer {
                    expected,
                    completed: bytes_written,
                });
            }

            Ok(())
        } else {
            // We cannot write past the end of the `IoVecBufferMut`.
            Err(VolatileMemoryError::OutOfBounds { addr: offset })
        }
    }

    /// Writes up to `len` bytes into the `IoVecBuffer` starting at the given offset.
    ///
    /// This will try to write to the given [`WriteVolatile`]. The written bytes are marked dirty
    /// in `mem`, which must be the guest memory the chains were parsed from.
    pub fn write_volatile_at<W: ReadVolatile>(
        &mut self,
        mem: &GuestMemoryMmap,
        src: &mut W,
        mut offset: usize,
        mut len: usize,
    ) -> Result<usize, VolatileMemoryError> {
        let mut total_bytes_read = 0;

        for iov in self.vecs.as_slice() {
            if len == 0 {
                break;
            }

            if offset >= iov.iov_len {
                offset -= iov.iov_len;
                continue;
            }

            let mut slice =
                // SAFETY: the constructor IoVecBufferMut::from_descriptor_chain ensures that
                // all iovecs contained point towards valid ranges of guest memory
                unsafe { VolatileSlice::new(iov.iov_base.cast(), iov.iov_len).offset(offset)? };
            offset = 0;

            if slice.len() > len {
                slice = slice.subslice(0, len)?;
            }

            match loop {
                // `slice` carries no bitmap, so vm-memory marks nothing; the bytes read are
                // marked below, and a failed read marks nothing.
                #[expect(clippy::disallowed_methods)]
                match src.read_volatile(&mut slice) {
                    Err(VolatileMemoryError::IOError(err))
                        if err.kind() == ErrorKind::Interrupted => {}
                    result => break result,
                }
            } {
                Ok(bytes_read) => {
                    // Mark what landed in this slice right away, so that nothing written is left
                    // unmarked whichever way the loop exits.
                    mark_dirty_host(mem, slice.ptr_guard().as_ptr(), bytes_read);
                    total_bytes_read += bytes_read;

                    if bytes_read < slice.len() {
                        break;
                    }
                    len -= bytes_read;
                }
                // exit successfully if we previously managed to read some bytes
                Err(_) if total_bytes_read > 0 => break,
                Err(err) => return Err(err),
            }
        }

        Ok(total_bytes_read)
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use std::io::Write;

    use libc::{c_void, iovec};
    use vm_memory::{GuestMemoryBackend, VolatileMemoryError};

    use super::{IoVecBuffer, IoVecError};
    // Redefine `IoVecBufferMut` with specific length. Otherwise
    // Rust will not know what to do.
    type IoVecBufferMutDefault = super::IoVecBufferMut<FIRECRACKER_MAX_QUEUE_SIZE>;

    use crate::devices::virtio::queue::{
        FIRECRACKER_MAX_QUEUE_SIZE, Queue, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    };
    use crate::devices::virtio::test_utils::VirtQueue;
    use crate::test_utils::{multi_region_mem, single_region_mem_dirty_tracking};
    use crate::vstate::memory::{Bytes, GuestAddress, GuestMemoryMmap};

    impl<'a> From<&'a [u8]> for IoVecBuffer {
        fn from(buf: &'a [u8]) -> Self {
            Self {
                vecs: vec![iovec {
                    iov_base: buf.as_ptr() as *mut c_void,
                    iov_len: buf.len(),
                }],
                len: buf.len().try_into().unwrap(),
            }
        }
    }

    impl<'a> From<Vec<&'a [u8]>> for IoVecBuffer {
        fn from(buffer: Vec<&'a [u8]>) -> Self {
            let mut len = 0_u32;
            let vecs = buffer
                .into_iter()
                .map(|slice| {
                    len += TryInto::<u32>::try_into(slice.len()).unwrap();
                    iovec {
                        iov_base: slice.as_ptr() as *mut c_void,
                        iov_len: slice.len(),
                    }
                })
                .collect();

            Self { vecs, len }
        }
    }

    fn default_mem() -> GuestMemoryMmap {
        multi_region_mem(&[
            (GuestAddress(0), 0x10000),
            (GuestAddress(0x20000), 0x10000),
            (GuestAddress(0x40000), 0x10000),
        ])
    }

    fn chain(m: &GuestMemoryMmap, is_write_only: bool) -> (Queue, VirtQueue<'_>) {
        let vq = VirtQueue::new(GuestAddress(0), m, 16);

        let mut q = vq.create_queue();
        q.config.ready = true;

        let flags = if is_write_only {
            VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE
        } else {
            VIRTQ_DESC_F_NEXT
        };

        for j in 0..4 {
            vq.dtable[j as usize].set(0x20000 + 64 * u64::from(j), 64, flags, j + 1);
        }

        // one chain: (0, 1, 2, 3)
        vq.dtable[3].flags.set(flags & !VIRTQ_DESC_F_NEXT);
        vq.avail.ring[0].set(0);
        vq.avail.idx.set(1);

        (q, vq)
    }

    fn read_only_chain(mem: &GuestMemoryMmap) -> (Queue, VirtQueue<'_>) {
        let v: Vec<u8> = (0..=255).collect();
        mem.write_slice(&v, GuestAddress(0x20000)).unwrap();

        chain(mem, false)
    }

    fn write_only_chain(mem: &GuestMemoryMmap) -> (Queue, VirtQueue<'_>) {
        let v = vec![0; 256];
        mem.write_slice(&v, GuestAddress(0x20000)).unwrap();

        chain(mem, true)
    }

    #[test]
    fn test_access_mode() {
        let mem = default_mem();
        let (mut q, _) = read_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();
        // SAFETY: This descriptor chain is only loaded into one buffer
        unsafe { IoVecBuffer::from_descriptor_chain(&mem, head).unwrap() };

        let (mut q, _) = write_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();
        // SAFETY: This descriptor chain is only loaded into one buffer
        unsafe { IoVecBuffer::from_descriptor_chain(&mem, head).unwrap_err() };

        let (mut q, _) = read_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();
        // SAFETY: This descriptor chain is only loaded into one buffer
        unsafe { IoVecBufferMutDefault::from_descriptor_chain(&mem, head).unwrap_err() };

        let (mut q, _) = write_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();
        // SAFETY: This descriptor chain is only loaded into one buffer
        unsafe { IoVecBufferMutDefault::from_descriptor_chain(&mem, head).unwrap() };
    }

    #[test]
    fn test_iovec_length() {
        let mem = default_mem();
        let (mut q, _) = read_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();

        // SAFETY: This descriptor chain is only loaded once in this test
        let iovec = unsafe { IoVecBuffer::from_descriptor_chain(&mem, head).unwrap() };
        assert_eq!(iovec.len(), 4 * 64);
    }

    #[test]
    fn test_iovec_mut_dirty_tracking() {
        use crate::arch::host_page_size;
        use crate::vstate::memory::{Bitmap, GuestMemoryExtension};

        let page_size = host_page_size();
        let mem = single_region_mem_dirty_tracking(page_size * 8);
        let dirty_at = |page: usize| {
            mem.find_region(GuestAddress(0))
                .unwrap()
                .bitmap()
                .dirty_at(page * page_size)
        };
        let clean = || !(0..8).any(dirty_at);

        // A write-only chain of two descriptors of 64 bytes each on pages 4 and 5, and another
        // chain of one descriptor on page 6.
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let mut q = vq.create_queue();
        q.config.ready = true;
        let flags = VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE;
        vq.dtable[0].set((4 * page_size) as u64, 64, flags, 1);
        vq.dtable[1].set((5 * page_size) as u64, 64, VIRTQ_DESC_F_WRITE, 0);
        vq.dtable[2].set((6 * page_size) as u64, 64, VIRTQ_DESC_F_WRITE, 0);
        vq.avail.ring[0].set(0);
        vq.avail.ring[1].set(2);
        vq.avail.idx.set(2);

        mem.reset_dirty();
        let mut iovec = IoVecBufferMutDefault::new().unwrap();
        // SAFETY: the two chains do not overlap.
        unsafe {
            iovec
                .append_descriptor_chain(&mem, q.pop().unwrap().unwrap(), 0)
                .unwrap();
            iovec
                .append_descriptor_chain(&mem, q.pop().unwrap().unwrap(), 0)
                .unwrap();
        }
        assert_eq!(iovec.len(), 3 * 64);
        assert_eq!(iovec.chains.len(), 2);
        // Parsing a descriptor chain does not mark anything dirty.
        assert!(clean());

        // Writing into it marks the written bytes, and only those.
        iovec
            .write_all_volatile_at(&mem, &[1u8; 64 + 10], 0)
            .unwrap();
        assert!(dirty_at(4));
        assert!(dirty_at(5));
        assert!(!dirty_at(6));

        // A write past the first descriptor leaves that descriptor's page alone.
        mem.reset_dirty();
        iovec.write_all_volatile_at(&mem, &[2u8; 10], 64).unwrap();
        assert!(!dirty_at(4));
        assert!(dirty_at(5));
        assert!(!dirty_at(6));

        // `readv` into the first chain marks as many bytes as were read, and only those: a pipe
        // holding 64 + 8 bytes fills the first descriptor and 8 bytes of the second.
        mem.reset_dirty();
        let (rx, mut tx) = std::io::pipe().unwrap();
        tx.write_all(&[3u8; 64 + 8]).unwrap();
        assert_eq!(iovec.readv_from(&mem, &rx, 2 * 64).unwrap(), 64 + 8);
        vq.dtable[0].check_data(&[3u8; 64]);
        vq.dtable[1].check_data(&[3u8; 8]);
        assert!(dirty_at(4));
        assert!(dirty_at(5));
        assert!(!dirty_at(6));

        // With more bytes in the pipe than the first chain holds, reading into all chains spills
        // into the second one...
        mem.reset_dirty();
        tx.write_all(&[4u8; 2 * 64 + 10]).unwrap();
        assert_eq!(
            iovec.readv_from(&mem, &rx, usize::MAX).unwrap(),
            2 * 64 + 10
        );
        vq.dtable[1].check_data(&[4u8; 64]);
        vq.dtable[2].check_data(&[4u8; 10]);
        assert!(dirty_at(4));
        assert!(dirty_at(5));
        assert!(dirty_at(6));

        // ...while reading into the first chain only stops at its end.
        mem.reset_dirty();
        tx.write_all(&[5u8; 2 * 64 + 10]).unwrap();
        assert_eq!(iovec.readv_from(&mem, &rx, 2 * 64).unwrap(), 2 * 64);
        vq.dtable[1].check_data(&[5u8; 64]);
        vq.dtable[2].check_data(&[4u8; 10]);
        assert!(dirty_at(4));
        assert!(dirty_at(5));
        assert!(!dirty_at(6));
        assert_eq!(iovec.readv_from(&mem, &rx, usize::MAX).unwrap(), 10);

        // A minimum capacity ending inside a descriptor takes the whole descriptor and nothing
        // past it, and one ending on a descriptor boundary stops there.
        tx.write_all(&[6u8; 4 * 64]).unwrap();
        assert_eq!(iovec.readv_from(&mem, &rx, 64 + 1).unwrap(), 2 * 64);
        assert_eq!(iovec.readv_from(&mem, &rx, 64).unwrap(), 64);
        assert_eq!(iovec.readv_from(&mem, &rx, usize::MAX).unwrap(), 64);
        vq.dtable[0].check_data(&[6u8; 64]);
        vq.dtable[1].check_data(&[6u8; 64]);

        // A read that returns nothing (the pipe is drained and closed) marks nothing.
        drop(tx);
        mem.reset_dirty();
        assert_eq!(iovec.readv_from(&mem, &rx, usize::MAX).unwrap(), 0);
        assert!(clean());

        // Dropping chains marks nothing.
        iovec.drop_chain_front();
        assert_eq!(iovec.len(), 64);
        assert_eq!(iovec.chains.len(), 1);
        iovec.drop_chain_front();
        assert!(iovec.is_empty());
        assert_eq!(iovec.chains.len(), 0);
        assert!(clean());
    }

    #[test]
    fn test_iovec_mut_rejects_chain_crossing_regions() {
        // Two regions, adjacent in guest memory. A descriptor may not straddle them, since their
        // host mappings need not be adjacent, so every `iovec` lies within a single region.
        let mem = multi_region_mem(&[(GuestAddress(0), 0x10000), (GuestAddress(0x10000), 0x10000)]);
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        let mut q = vq.create_queue();
        q.config.ready = true;
        // A one-descriptor chain, then a chain whose second descriptor crosses the boundary.
        vq.dtable[0].set(0x8000, 64, VIRTQ_DESC_F_WRITE, 0);
        vq.dtable[1].set(0x8100, 64, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT, 2);
        vq.dtable[2].set(0x10000 - 32, 64, VIRTQ_DESC_F_WRITE, 0);
        vq.avail.ring[0].set(0);
        vq.avail.ring[1].set(1);
        vq.avail.idx.set(2);

        let mut iovec = IoVecBufferMutDefault::new().unwrap();
        // SAFETY: the two chains do not overlap.
        unsafe {
            iovec
                .append_descriptor_chain(&mem, q.pop().unwrap().unwrap(), 0)
                .unwrap();
        }
        let before = (iovec.len(), iovec.vecs.len(), iovec.chains.len());

        let head = q.pop().unwrap().unwrap();
        // SAFETY: as above.
        let result = unsafe { iovec.append_descriptor_chain(&mem, head, 0) };
        assert!(matches!(result, Err(IoVecError::GuestMemory(_))));
        // The failed append rolled back the descriptor it had already pushed.
        assert_eq!((iovec.len(), iovec.vecs.len(), iovec.chains.len()), before);
    }

    #[test]
    fn test_iovec_mut_rejects_short_chain() {
        let mem = default_mem();
        let (mut q, _) = write_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();
        let mut iovec = IoVecBufferMutDefault::new().unwrap();
        // SAFETY: the chain is loaded only once.
        let result = unsafe { iovec.append_descriptor_chain(&mem, head, 4 * 64 + 1) };
        assert!(matches!(result, Err(IoVecError::ChainTooShort(256, 257))));
        assert!(iovec.is_empty());
        assert_eq!(iovec.chains.len(), 0);
        assert_eq!(iovec.vecs.len(), 0);

        // The same on a buffer already holding a chain leaves that chain untouched.
        let (mut q, _) = write_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();
        // SAFETY: it is actually unsafe, as the chain was already loaded above, but we only check
        // the bookkeeping of the `IoVecBufferMut`.
        unsafe { iovec.append_descriptor_chain(&mem, head, 0).unwrap() };
        let (mut q, _) = write_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();
        // SAFETY: as above.
        let result = unsafe { iovec.append_descriptor_chain(&mem, head, 4 * 64 + 1) };
        assert!(matches!(result, Err(IoVecError::ChainTooShort(256, 257))));
        assert_eq!(iovec.len(), 4 * 64);
        assert_eq!(iovec.chains.len(), 1);
        assert_eq!(iovec.vecs.len(), 4);
    }

    #[test]
    fn test_iovec_mut_length() {
        let mem = default_mem();
        let (mut q, _) = write_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();

        // SAFETY: This descriptor chain is only loaded once in this test
        let mut iovec =
            unsafe { IoVecBufferMutDefault::from_descriptor_chain(&mem, head).unwrap() };
        assert_eq!(iovec.len(), 4 * 64);

        // We are creating a new queue where we can get descriptors from. Probably, this is not
        // something that we will ever want to do, as `IoVecBufferMut`s are typically
        // (concpetually) associated with a single `Queue`. We just do this here to be able to test
        // the appending logic.
        let (mut q, _) = write_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();
        // SAFETY: it is actually unsafe, but we just want to check the length of the
        // `IoVecBufferMut` after appending.
        unsafe { iovec.append_descriptor_chain(&mem, head, 0).unwrap() };
        assert_eq!(iovec.len(), 8 * 64);
    }

    #[test]
    fn test_iovec_read_at() {
        let mem = default_mem();
        let (mut q, _) = read_only_chain(&mem);
        let head = q.pop().unwrap().unwrap();

        // SAFETY: This descriptor chain is only loaded once in this test
        let iovec = unsafe { IoVecBuffer::from_descriptor_chain(&mem, head).unwrap() };

        let mut buf = vec![0u8; 257];
        assert_eq!(
            iovec
                .read_volatile_at(&mut buf.as_mut_slice(), 0, 257)
                .unwrap(),
            256
        );
        assert_eq!(buf[0..256], (0..=255).collect::<Vec<_>>());
        assert_eq!(buf[256], 0);

        let mut buf = vec![0; 5];
        iovec.read_exact_volatile_at(&mut buf[..4], 0).unwrap();
        assert_eq!(buf, vec![0u8, 1, 2, 3, 0]);

        iovec.read_exact_volatile_at(&mut buf, 0).unwrap();
        assert_eq!(buf, vec![0u8, 1, 2, 3, 4]);

        iovec.read_exact_volatile_at(&mut buf, 1).unwrap();
        assert_eq!(buf, vec![1u8, 2, 3, 4, 5]);

        iovec.read_exact_volatile_at(&mut buf, 60).unwrap();
        assert_eq!(buf, vec![60u8, 61, 62, 63, 64]);

        assert_eq!(
            iovec
                .read_volatile_at(&mut buf.as_mut_slice(), 252, 5)
                .unwrap(),
            4
        );
        assert_eq!(buf[0..4], vec![252u8, 253, 254, 255]);

        assert!(matches!(
            iovec.read_exact_volatile_at(&mut buf, 252),
            Err(VolatileMemoryError::PartialBuffer {
                expected: 5,
                completed: 4
            })
        ));
        assert!(matches!(
            iovec.read_exact_volatile_at(&mut buf, 256),
            Err(VolatileMemoryError::OutOfBounds { addr: 256 })
        ));
    }

    #[test]
    fn test_iovec_mut_write_at() {
        let mem = default_mem();
        let (mut q, vq) = write_only_chain(&mem);

        // This is a descriptor chain with 4 elements 64 bytes long each.
        let head = q.pop().unwrap().unwrap();

        // SAFETY: This descriptor chain is only loaded into one buffer
        let mut iovec =
            unsafe { IoVecBufferMutDefault::from_descriptor_chain(&mem, head).unwrap() };
        let buf = vec![0u8, 1, 2, 3, 4];

        // One test vector for each part of the chain
        let mut test_vec1 = vec![0u8; 64];
        let mut test_vec2 = vec![0u8; 64];
        let test_vec3 = vec![0u8; 64];
        let mut test_vec4 = vec![0u8; 64];

        // Control test: Initially all three regions should be zero
        iovec.write_all_volatile_at(&mem, &test_vec1, 0).unwrap();
        iovec.write_all_volatile_at(&mem, &test_vec2, 64).unwrap();
        iovec.write_all_volatile_at(&mem, &test_vec3, 128).unwrap();
        iovec.write_all_volatile_at(&mem, &test_vec4, 192).unwrap();
        vq.dtable[0].check_data(&test_vec1);
        vq.dtable[1].check_data(&test_vec2);
        vq.dtable[2].check_data(&test_vec3);
        vq.dtable[3].check_data(&test_vec4);

        // Let's initialize test_vec1 with our buffer.
        test_vec1[..buf.len()].copy_from_slice(&buf);
        // And write just a part of it
        iovec.write_all_volatile_at(&mem, &buf[..3], 0).unwrap();
        // Not all 5 bytes from buf should be written in memory,
        // just 3 of them.
        vq.dtable[0].check_data(&[0u8, 1, 2, 0, 0]);
        vq.dtable[1].check_data(&test_vec2);
        vq.dtable[2].check_data(&test_vec3);
        vq.dtable[3].check_data(&test_vec4);
        // But if we write the whole `buf` in memory then all
        // of it should be observable.
        iovec.write_all_volatile_at(&mem, &buf, 0).unwrap();
        vq.dtable[0].check_data(&test_vec1);
        vq.dtable[1].check_data(&test_vec2);
        vq.dtable[2].check_data(&test_vec3);
        vq.dtable[3].check_data(&test_vec4);

        // We are now writing with an offset of 1. So, initialize
        // the corresponding part of `test_vec1`
        test_vec1[1..buf.len() + 1].copy_from_slice(&buf);
        iovec.write_all_volatile_at(&mem, &buf, 1).unwrap();
        vq.dtable[0].check_data(&test_vec1);
        vq.dtable[1].check_data(&test_vec2);
        vq.dtable[2].check_data(&test_vec3);
        vq.dtable[3].check_data(&test_vec4);

        // Perform a write that traverses two of the underlying
        // regions. Writing at offset 60 should write 4 bytes on the
        // first region and one byte on the second
        test_vec1[60..64].copy_from_slice(&buf[0..4]);
        test_vec2[0] = 4;
        iovec.write_all_volatile_at(&mem, &buf, 60).unwrap();
        vq.dtable[0].check_data(&test_vec1);
        vq.dtable[1].check_data(&test_vec2);
        vq.dtable[2].check_data(&test_vec3);
        vq.dtable[3].check_data(&test_vec4);

        test_vec4[63] = 3;
        test_vec4[62] = 2;
        test_vec4[61] = 1;
        // Now perform a write that does not fit in the buffer. Try writing
        // 5 bytes at offset 252 (only 4 bytes left).
        test_vec4[60..64].copy_from_slice(&buf[0..4]);
        assert_eq!(
            iovec
                .write_volatile_at(&mem, &mut &*buf, 252, buf.len())
                .unwrap(),
            4
        );
        vq.dtable[0].check_data(&test_vec1);
        vq.dtable[1].check_data(&test_vec2);
        vq.dtable[2].check_data(&test_vec3);
        vq.dtable[3].check_data(&test_vec4);

        // Trying to add past the end of the buffer should not write anything
        assert!(matches!(
            iovec.write_all_volatile_at(&mem, &buf, 256),
            Err(VolatileMemoryError::OutOfBounds { addr: 256 })
        ));
        vq.dtable[0].check_data(&test_vec1);
        vq.dtable[1].check_data(&test_vec2);
        vq.dtable[2].check_data(&test_vec3);
        vq.dtable[3].check_data(&test_vec4);
    }
}

#[cfg(kani)]
#[allow(dead_code)] // Avoid warning when using stubs
mod verification {
    use std::collections::VecDeque;
    use std::mem::ManuallyDrop;

    use libc::{c_void, iovec};
    use vm_memory::VolatileSlice;
    use vm_memory::bitmap::BitmapSlice;

    use super::{IoVecBuffer, IoVecError};
    use crate::arch::GUEST_PAGE_SIZE;
    use crate::devices::virtio::iov_deque::IovDeque;
    use crate::vstate::memory::GuestMemoryMmap;
    // Redefine `IoVecBufferMut` and `IovDeque` with specific length. Otherwise
    // Rust will not know what to do.
    type IoVecBufferMutDefault = super::IoVecBufferMut<FIRECRACKER_MAX_QUEUE_SIZE>;
    type IovDequeDefault = IovDeque<FIRECRACKER_MAX_QUEUE_SIZE>;

    use crate::devices::virtio::queue::verification::{ANY_CHAIN_TABLE_LEN, ProofGuestMemory};
    use crate::devices::virtio::queue::{DescriptorChain, FIRECRACKER_MAX_QUEUE_SIZE};

    // Maximum memory size to use for our buffers. For the time being 1KB.
    const GUEST_MEMORY_SIZE: usize = 1 << 10;

    // Maximum number of descriptors in a chain to use in our proofs. The value is selected upon
    // experimenting with the execution time. Typically, in our virtio devices we use queues of up
    // to 256 entries which is the theoretical maximum length of a `DescriptorChain`, but in reality
    // our code does not make any assumption about the length of the chain, apart from it being
    // >= 1.
    const MAX_DESC_LENGTH: usize = 4;

    mod stubs {
        use super::*;

        /// This is a stub for `crate::vstate::memory::mark_dirty_host`. The `iovec`s under proof
        /// point into a plain host allocation rather than guest memory, so the real function
        /// would refuse them; proofs that are not about dirty tracking just skip the marking.
        pub fn mark_dirty_host(_mem: &GuestMemoryMmap, _ptr: *const u8, _len: usize) {}

        /// This is a stub for the `IovDeque::push_back` method.
        ///
        /// `IovDeque` relies on a special allocation of two pages of virtual memory, where both of
        /// these point to the same underlying physical page. This way, the contents of the first
        /// page of virtual memory are automatically mirrored in the second virtual page. We do
        /// that in order to always have the elements that are currently in the ring buffer in
        /// consecutive (virtual) memory.
        ///
        /// To build this particular memory layout we create a new `memfd` object, allocate memory
        /// with `mmap` and call `mmap` again to make sure both pages point to the page allocated
        /// via the `memfd` object. These ffi calls make kani complain, so here we mock the
        /// `IovDeque` object memory with a normal memory allocation that holds the ring twice.
        ///
        /// This stub helps imitate the effect of mirroring without all the elaborate memory
        /// allocation trick.
        pub fn push_back<const L: u16>(deque: &mut IovDeque<L>, iov: iovec) {
            // This should NEVER happen, since our ring buffer is as big as the maximum queue size.
            // We also check for the sanity of the VirtIO queues, in queue.rs, which means that if
            // we ever try to add something in a full ring buffer, there is an internal
            // bug in the device emulation logic. Panic here because the device is
            // hopelessly broken.
            assert!(
                !deque.is_full(),
                "The number of `iovec` objects is bigger than the available space"
            );

            let offset = (deque.start + deque.len) as usize;
            let mirror = if offset >= L as usize {
                offset - L as usize
            } else {
                offset + L as usize
            };

            // SAFETY: self.iov is a valid pointer and `self.start + self.len` is within range (we
            // asserted before that the buffer is not full).
            unsafe { deque.iov.add(offset).write_volatile(iov) };
            unsafe { deque.iov.add(mirror).write_volatile(iov) };
            deque.len += 1;
        }
    }

    fn create_iovecs(mem: *mut u8, size: usize, nr_descs: usize) -> (Vec<iovec>, u32) {
        let mut vecs: Vec<iovec> = Vec::with_capacity(nr_descs);
        let mut len = 0u32;
        for _ in 0..nr_descs {
            // The `IoVecBuffer` constructors ensure that the memory region described by every
            // `Descriptor` in the chain is a valid, i.e. it is memory with then guest's memory
            // mmap. The assumption, here, that the last address is within the memory object's
            // bound substitutes these checks that `IoVecBuffer::new() performs.`
            let addr: usize = kani::any();
            let iov_len: usize =
                kani::any_where(|&len| matches!(addr.checked_add(len), Some(x) if x <= size));
            let iov_base = unsafe { mem.offset(addr.try_into().unwrap()) } as *mut c_void;

            vecs.push(iovec { iov_base, iov_len });
            len += u32::try_from(iov_len).unwrap();
        }

        (vecs, len)
    }

    impl IoVecBuffer {
        fn any_of_length(nr_descs: usize) -> Self {
            // We only read from `IoVecBuffer`, so create here a guest memory object, with arbitrary
            // contents and size up to GUEST_MEMORY_SIZE.
            let mut mem = ManuallyDrop::new(kani::vec::exact_vec::<u8, GUEST_MEMORY_SIZE>());
            let (vecs, len) = create_iovecs(mem.as_mut_ptr(), mem.len(), nr_descs);
            Self { vecs, len }
        }
    }

    fn create_iov_deque() -> IovDequeDefault {
        // SAFETY: safe because the layout has non-zero size
        let mem = unsafe {
            std::alloc::alloc(std::alloc::Layout::from_size_align_unchecked(
                2 * GUEST_PAGE_SIZE,
                GUEST_PAGE_SIZE,
            ))
        };
        IovDequeDefault {
            iov: mem.cast(),
            start: kani::any_where(|&start| start < FIRECRACKER_MAX_QUEUE_SIZE),
            len: 0,
            capacity: FIRECRACKER_MAX_QUEUE_SIZE,
        }
    }

    fn create_iovecs_mut(mem: *mut u8, size: usize, nr_descs: usize) -> (IovDequeDefault, u32) {
        let mut vecs = create_iov_deque();
        let mut len = 0u32;
        for _ in 0..nr_descs {
            // The `IoVecBufferMut` constructors ensure that the memory region described by every
            // `Descriptor` in the chain is a valid, i.e. it is memory with then guest's memory
            // mmap. The assumption, here, that the last address is within the memory object's
            // bound substitutes these checks that `IoVecBufferMut::new() performs.`
            let addr: usize = kani::any();
            let iov_len: usize =
                kani::any_where(|&len| matches!(addr.checked_add(len), Some(x) if x <= size));
            let iov_base = unsafe { mem.offset(addr.try_into().unwrap()) } as *mut c_void;

            vecs.push_back(iovec { iov_base, iov_len });
            len += u32::try_from(iov_len).unwrap();
        }

        (vecs, len)
    }

    impl IoVecBufferMutDefault {
        fn any_of_length(nr_descs: usize) -> Self {
            // We only write into `IoVecBufferMut` objects, so we can simply create a guest memory
            // object initialized to zeroes, trying to be nice to Kani.
            let mem = unsafe {
                std::alloc::alloc_zeroed(std::alloc::Layout::from_size_align_unchecked(
                    GUEST_MEMORY_SIZE,
                    16,
                ))
            };

            let (vecs, len) = create_iovecs_mut(mem, GUEST_MEMORY_SIZE, nr_descs);
            Self {
                vecs,
                // The harnesses never look at the chains, so leave them out of the model.
                chains: VecDeque::new(),
                len: len.try_into().unwrap(),
            }
        }
    }

    // A mock for the Read-/WriteVolatile implementation for u8 slices that does
    // not go through rust-vmm's machinery (which would cause kani get stuck during post processing)
    struct KaniBuffer<'a>(&'a mut [u8]);

    impl vm_memory::ReadVolatile for KaniBuffer<'_> {
        fn read_volatile<B: BitmapSlice>(
            &mut self,
            buf: &mut VolatileSlice<B>,
        ) -> Result<usize, vm_memory::VolatileMemoryError> {
            let count = buf.len().min(self.0.len());
            unsafe {
                std::ptr::copy_nonoverlapping(self.0.as_ptr(), buf.ptr_guard_mut().as_ptr(), count);
            }
            self.0 = std::mem::take(&mut self.0).split_at_mut(count).1;
            Ok(count)
        }
    }

    impl vm_memory::WriteVolatile for KaniBuffer<'_> {
        fn write_volatile<B: BitmapSlice>(
            &mut self,
            buf: &VolatileSlice<B>,
        ) -> Result<usize, vm_memory::VolatileMemoryError> {
            let count = buf.len().min(self.0.len());
            unsafe {
                std::ptr::copy_nonoverlapping(
                    buf.ptr_guard_mut().as_ptr(),
                    self.0.as_mut_ptr(),
                    count,
                );
            }
            self.0 = std::mem::take(&mut self.0).split_at_mut(count).1;
            Ok(count)
        }
    }

    /// Every `iovec` loaded from a descriptor chain lies within guest memory, and their lengths
    /// add up to the buffer's. This is what `writev`, `pwritev` and io_uring are handed, and
    /// what the other harnesses assume when they build their `iovec`s directly.
    #[kani::proof]
    #[kani::unwind(5)]
    fn verify_load_descriptor_chain_in_guest_memory() {
        // The loader checks ranges against guest memory without reading it, so a small one keeps
        // the solver fast. It only bounds the lengths of the descriptors the loader accepts.
        let mem = ProofGuestMemory::any_of_size::<64>();
        let chain: DescriptorChain = kani::any();
        let mut buffer = IoVecBuffer::default();
        // Never dropped: Kani would otherwise model the drop glue of every error it can hold.
        // SAFETY: the chain is the only one loaded.
        let loaded = ManuallyDrop::new(unsafe { buffer.load_descriptor_chain(&mem, chain) });
        if loaded.is_err() {
            return;
        }
        kani::cover!(buffer.vecs.len() > 1);

        let host = mem.host_range();
        let mut len = 0u32;
        for iov in &buffer.vecs {
            let start = iov.iov_base as usize;
            assert!(host.start <= start && start + iov.iov_len <= host.end);
            len += u32::try_from(iov.iov_len).unwrap();
        }
        assert_eq!(len, buffer.len());
    }

    /// The same for the `iovec`s a descriptor chain appends to an `IoVecBufferMut`, which
    /// `readv` and io_uring write guest memory through, however many `iovec`s and bytes the
    /// buffer already holds. The chain is appended only if it holds `min_len` bytes and the ring
    /// and the buffer's length have room for it; a rejected chain leaves the buffer's lengths as
    /// they were. Guest memory is too small here for the length of the chain itself to overflow.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::stub(IovDeque::push_back, stubs::push_back)]
    fn verify_append_descriptor_chain_in_guest_memory() {
        // The loader checks ranges against guest memory without reading it, so a small one keeps
        // the solver fast. It only bounds the lengths of the descriptors the loader accepts.
        let mem = ProofGuestMemory::any_of_size::<64>();
        // A ring as long as the longest chain, already holding any number of `iovec`s: a chain
        // can then fit, fill the ring or find it too full, and a small ring keeps the solver
        // fast. The stub of `push_back` does not need the page-sized ring the real one mirrors.
        const RING_LEN: u16 = ANY_CHAIN_TABLE_LEN;
        let held: u16 = kani::any_where(|&held| held <= RING_LEN);
        let held_len: u32 = kani::any();
        let chain: DescriptorChain = kani::any();
        let min_len: u32 = kani::any();
        let layout = std::alloc::Layout::array::<iovec>(2 * usize::from(RING_LEN)).unwrap();
        // SAFETY: the layout has non-zero size. Zeroed, so that the `iovec`s held are initialized.
        let ring = unsafe { std::alloc::alloc_zeroed(layout) };
        let mut buffer = super::IoVecBufferMut::<RING_LEN> {
            // Where the ring starts only matters to the ring itself; fixing it keeps the proof
            // small.
            vecs: IovDeque {
                iov: ring.cast(),
                start: 0,
                len: held,
                capacity: RING_LEN,
            },
            // The loader only pushes to the chains, so those of the `iovec`s held are left out.
            chains: VecDeque::new(),
            len: held_len,
        };
        // Never dropped: Kani would otherwise model the drop glue of every error it can hold.
        // SAFETY: the chain is the only one loaded, and the `iovec`s held are empty.
        let appended =
            ManuallyDrop::new(unsafe { buffer.append_descriptor_chain(&mem, chain, min_len) });
        // Dropping the ring would `munmap` memory the harness allocated.
        let buffer = ManuallyDrop::new(buffer);
        if let Err(err) = &*appended {
            // The ring fills up after the chain has pushed to it.
            kani::cover!(matches!(err, IoVecError::IovDequeOverflow) && held < RING_LEN);
            kani::cover!(matches!(err, IoVecError::OverflowedDescriptor));
            assert_eq!(buffer.vecs.len(), held);
            assert!(buffer.chains.is_empty());
            assert_eq!(buffer.len(), held_len);
            return;
        }
        let appended_vecs = &buffer.vecs.as_slice()[usize::from(held)..];
        kani::cover!(held > 0 && appended_vecs.len() > 1);
        kani::cover!(held > 0 && buffer.vecs.is_full());

        let host = mem.host_range();
        let mut len = 0u32;
        for iov in appended_vecs {
            let start = iov.iov_base as usize;
            assert!(host.start <= start && start + iov.iov_len <= host.end);
            len += u32::try_from(iov.iov_len).unwrap();
        }
        assert_eq!(Some(buffer.len()), held_len.checked_add(len));
        assert!(len >= min_len);
        let parsed = buffer.chains.back().unwrap();
        assert_eq!(parsed.length, len);
        assert_eq!(usize::from(parsed.nr_iovecs), appended_vecs.len());
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn verify_read_from_iovec() {
        for nr_descs in 0..MAX_DESC_LENGTH {
            let iov = IoVecBuffer::any_of_length(nr_descs);

            let mut buf = vec![0; GUEST_MEMORY_SIZE];
            let offset: u32 = kani::any();

            // We can't really check the contents that the operation here writes into `buf`, because
            // our `IoVecBuffer` being completely arbitrary can contain overlapping memory regions,
            // so checking the data copied is not exactly trivial.
            //
            // What we can verify is the bytes that we read out from guest memory:
            //    - `buf.len()`, if `offset + buf.len() < iov.len()`;
            //    - `iov.len() - offset`, otherwise.
            // Furthermore, we know our Read-/WriteVolatile implementation above is infallible, so
            // provided that the logic inside read_volatile_at is correct, we should always get
            // Ok(...)
            assert_eq!(
                iov.read_volatile_at(
                    &mut KaniBuffer(&mut buf),
                    offset as usize,
                    GUEST_MEMORY_SIZE
                )
                .unwrap(),
                buf.len().min(iov.len().saturating_sub(offset) as usize)
            );
        }
    }

    /// `write_volatile_at` into a buffer of `nr_descs` arbitrary `iovec`s writes exactly as many
    /// bytes as its inputs allow.
    /// This allows to split the harness per number of `iovec`s, so that they verify in parallel
    /// and each solver run remains small.
    fn check_write_to_iovec(nr_descs: usize) {
        let mut iov_mut = IoVecBufferMutDefault::any_of_length(nr_descs);

        let mut buf = kani::vec::any_vec::<u8, GUEST_MEMORY_SIZE>();
        let offset: u32 = kani::any();

        // We can't really check the contents that the operation here writes into
        // `IoVecBufferMut`, because our `IoVecBufferMut` being completely arbitrary
        // can contain overlapping memory regions, so checking the data copied is
        // not exactly trivial.
        //
        // What we can verify is the bytes that we write into guest memory:
        //    - `buf.len()`, if `offset + buf.len() < iov.len()`;
        //    - `iov.len() - offset`, otherwise.
        // Furthermore, we know our Read-/WriteVolatile implementation above is infallible, so
        // provided that the logic inside write_volatile_at is correct, we should always get
        // Ok(...)
        // Dirty tracking is not part of this proof; `mark_dirty_host` is stubbed out.
        let mem = GuestMemoryMmap::new();
        assert_eq!(
            iov_mut
                .write_volatile_at(
                    &mem,
                    &mut KaniBuffer(&mut buf),
                    offset as usize,
                    GUEST_MEMORY_SIZE
                )
                .unwrap(),
            buf.len().min(iov_mut.len().saturating_sub(offset) as usize)
        );
        std::mem::forget(iov_mut.vecs);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    #[kani::stub(IovDeque::push_back, stubs::push_back)]
    #[kani::stub(crate::vstate::memory::mark_dirty_host, stubs::mark_dirty_host)]
    fn verify_write_to_iovec_0() {
        check_write_to_iovec(0);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    #[kani::stub(IovDeque::push_back, stubs::push_back)]
    #[kani::stub(crate::vstate::memory::mark_dirty_host, stubs::mark_dirty_host)]
    fn verify_write_to_iovec_1() {
        check_write_to_iovec(1);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    #[kani::stub(IovDeque::push_back, stubs::push_back)]
    #[kani::stub(crate::vstate::memory::mark_dirty_host, stubs::mark_dirty_host)]
    fn verify_write_to_iovec_2() {
        check_write_to_iovec(2);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    #[kani::stub(IovDeque::push_back, stubs::push_back)]
    #[kani::stub(crate::vstate::memory::mark_dirty_host, stubs::mark_dirty_host)]
    fn verify_write_to_iovec_3() {
        check_write_to_iovec(MAX_DESC_LENGTH - 1);
    }
}
