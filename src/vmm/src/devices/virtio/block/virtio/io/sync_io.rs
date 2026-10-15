// Copyright 2021 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;

use vm_memory::{
    GuestMemoryBackend, GuestMemoryError, ReadVolatile, VolatileMemoryError, VolatileSlice,
    WriteVolatile,
};

use crate::utils::usize_to_u64;
use crate::vstate::memory::{BitmapSlice, GuestAddress, GuestMemoryMmap};

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum SyncIoError {
    /// Discard: {0}
    Discard(std::io::Error),
    /// Flush: {0}
    Flush(std::io::Error),
    /// SyncAll: {0}
    SyncAll(std::io::Error),
    /// Transfer: {0}
    Transfer(GuestMemoryError),
}

#[derive(Debug)]
pub struct SyncFileEngine {
    file: File,
}

// SAFETY: `File` is send and ultimately a POD.
unsafe impl Send for SyncFileEngine {}

const BLKDISCARD: libc::Ioctl = 0x1277;
const FALLOC_FL_KEEP_SIZE: libc::c_int = 0x01;
const FALLOC_FL_PUNCH_HOLE: libc::c_int = 0x02;

pub(super) fn file_discard_range(file: &File, range: (u64, u32)) -> Result<u32, std::io::Error> {
    let file_type = file.metadata()?.file_type();
    let (offset, len) = range;

    if len == 0 {
        return Ok(0);
    }
    let discarded = len;
    let len = u64::from(len);

    if file_type.is_block_device() {
        let mut range = [offset, len];
        // SAFETY: file is a valid fd, BLKDISCARD expects a pointer to two u64 values
        // representing byte offset and byte length.
        let ret = unsafe { libc::ioctl(file.as_raw_fd(), BLKDISCARD, range.as_mut_ptr()) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
    } else {
        let off = libc::off_t::try_from(offset).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "discard offset overflow")
        })?;
        let len = libc::off_t::try_from(len).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "discard length overflow")
        })?;
        // SAFETY: file is a valid fd and fallocate does not retain the passed values.
        let ret = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE,
                off,
                len,
            )
        };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }

    Ok(discarded)
}

/// A cursor over `file` that reads and writes at `offset` with `pread`/`pwrite`, so that it
/// neither depends on nor moves the file position.
#[derive(Debug)]
struct FileAt<'a> {
    file: &'a File,
    offset: u64,
}

impl FileAt<'_> {
    fn raw_offset(&self) -> Result<libc::off_t, VolatileMemoryError> {
        libc::off_t::try_from(self.offset).map_err(|_| {
            VolatileMemoryError::IOError(std::io::Error::from_raw_os_error(libc::EOVERFLOW))
        })
    }

    /// Turns the return value of `pread`/`pwrite` into a byte count and advances past it.
    fn advance(&mut self, ret: isize) -> Result<usize, VolatileMemoryError> {
        let count = usize::try_from(ret)
            .map_err(|_| VolatileMemoryError::IOError(std::io::Error::last_os_error()))?;
        self.offset += usize_to_u64(count);
        Ok(count)
    }
}

impl ReadVolatile for FileAt<'_> {
    /// Marks dirty only the bytes read. A failed `pread` copies nothing, so it marks nothing,
    /// unlike the implementation for `File`.
    fn read_volatile<B: BitmapSlice>(
        &mut self,
        buf: &mut VolatileSlice<B>,
    ) -> Result<usize, VolatileMemoryError> {
        let offset = self.raw_offset()?;
        let guard = buf.ptr_guard_mut();
        // JUSTIFICATION: There is no safe way to read into guest memory at a file offset.
        // SAFETY: `guard` points to `buf.len()` bytes of mapped memory, valid for writes for as long
        // as `guard` lives.
        let ret = unsafe {
            libc::pread(
                self.file.as_raw_fd(),
                guard.as_ptr().cast(),
                buf.len(),
                offset,
            )
        };
        let count = self.advance(ret)?;
        buf.bitmap().mark_dirty(0, count);
        Ok(count)
    }
}

impl WriteVolatile for FileAt<'_> {
    fn write_volatile<B: BitmapSlice>(
        &mut self,
        buf: &VolatileSlice<B>,
    ) -> Result<usize, VolatileMemoryError> {
        let offset = self.raw_offset()?;
        let guard = buf.ptr_guard();
        // JUSTIFICATION: There is no safe way to write from guest memory at a file offset.
        // SAFETY: `guard` points to `buf.len()` bytes of mapped memory, valid for reads for as long
        // as `guard` lives.
        let ret = unsafe {
            libc::pwrite(
                self.file.as_raw_fd(),
                guard.as_ptr().cast(),
                buf.len(),
                offset,
            )
        };
        self.advance(ret)
    }
}

impl SyncFileEngine {
    pub fn from_file(file: File) -> SyncFileEngine {
        SyncFileEngine { file }
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    /// Update the backing file of the engine
    pub fn update_file(&mut self, file: File) {
        self.file = file
    }

    pub fn read(
        &mut self,
        offset: u64,
        mem: &GuestMemoryMmap,
        addr: GuestAddress,
        count: u32,
    ) -> Result<u32, SyncIoError> {
        let mut file = FileAt {
            file: &self.file,
            offset,
        };
        let mut slice = mem
            .get_slice(addr, count as usize)
            .map_err(SyncIoError::Transfer)?;
        // The lint guards against `File`, which marks the whole slice dirty on a failed read.
        // `FileAt` marks only what each read filled.
        #[expect(clippy::disallowed_methods)]
        file.read_exact_volatile(&mut slice)
            .map_err(|err| SyncIoError::Transfer(err.into()))?;
        Ok(count)
    }

    pub fn write(
        &mut self,
        offset: u64,
        mem: &GuestMemoryMmap,
        addr: GuestAddress,
        count: u32,
    ) -> Result<u32, SyncIoError> {
        let mut file = FileAt {
            file: &self.file,
            offset,
        };
        mem.get_slice(addr, count as usize)
            .and_then(|slice| Ok(file.write_all_volatile(&slice)?))
            .map_err(SyncIoError::Transfer)?;
        Ok(count)
    }

    pub fn flush(&mut self) -> Result<(), SyncIoError> {
        // flush() first to force any cached data out of rust buffers.
        self.file.flush().map_err(SyncIoError::Flush)?;
        // Sync data out to physical media on host.
        self.file.sync_all().map_err(SyncIoError::SyncAll)
    }

    pub fn discard(&mut self, range: (u64, u32)) -> Result<u32, SyncIoError> {
        file_discard_range(&self.file, range).map_err(SyncIoError::Discard)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Seek, SeekFrom, Write};

    use vm_memory::GuestMemoryError;
    use vmm_sys_util::tempfile::TempFile;

    use super::{File, SyncFileEngine, SyncIoError, file_discard_range};
    use crate::vmm_config::machine_config::HugePageConfig;
    use crate::vstate::memory::{self, Bytes, GuestAddress, GuestMemoryMmap, GuestRegionMmapExt};

    #[test]
    fn test_discard_regular_file() {
        let mut file = TempFile::new().unwrap().into_file();
        file.write_all(&vec![0x5a; 4096]).unwrap();

        match file_discard_range(&file, (1024, 2048)) {
            Ok(discarded) => assert_eq!(discarded, 2048),
            // Some filesystems do not support hole punching; that is a host/filesystem
            // capability limitation, not a test failure for the regular discard path.
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EOPNOTSUPP) | Some(libc::ENOSYS)
                ) =>
            {
                return;
            }
            Err(err) => panic!("discard failed: {err}"),
        }

        file.seek(SeekFrom::Start(0)).unwrap();
        let mut data = vec![0u8; 4096];
        file.read_exact(&mut data).unwrap();

        assert_eq!(&data[..1024], vec![0x5a; 1024].as_slice());
        assert_eq!(&data[1024..3072], vec![0; 2048].as_slice());
        assert_eq!(&data[3072..], vec![0x5a; 1024].as_slice());
    }

    fn test_mem() -> GuestMemoryMmap {
        GuestMemoryMmap::from_regions(
            memory::anonymous(&[(GuestAddress(0), 4096)], false, HugePageConfig::None)
                .unwrap()
                .into_iter()
                .map(|region| GuestRegionMmapExt::dram_from_mmap_region(region, 0))
                .collect(),
        )
        .unwrap()
    }

    fn os_error(err: SyncIoError) -> Option<i32> {
        match err {
            SyncIoError::Transfer(GuestMemoryError::IOError(err)) => err.raw_os_error(),
            _ => None,
        }
    }

    #[test]
    fn test_positional_io_keeps_file_position() {
        let mem = test_mem();
        let mut file = TempFile::new().unwrap().into_file();
        file.write_all(&[0u8; 1024]).unwrap();
        file.seek(SeekFrom::Start(7)).unwrap();
        let mut engine = SyncFileEngine::from_file(file);

        mem.write_slice(&[0xab; 100], GuestAddress(0)).unwrap();
        assert_eq!(engine.write(512, &mem, GuestAddress(0), 100).unwrap(), 100);
        assert_eq!(engine.read(512, &mem, GuestAddress(200), 100).unwrap(), 100);
        let mut buf = [0u8; 100];
        mem.read_slice(&mut buf, GuestAddress(200)).unwrap();
        assert_eq!(buf, [0xab; 100]);

        // Reading past the end of the file fails rather than returning a short read.
        engine.read(1000, &mem, GuestAddress(0), 100).unwrap_err();

        // Positional I/O neither uses nor moves the file position.
        let mut file = engine.file();
        assert_eq!(file.stream_position().unwrap(), 7);
    }

    #[test]
    fn test_positional_io_errors() {
        let mem = test_mem();
        let temp_file = TempFile::new().unwrap();
        let read_only = File::open(temp_file.as_path()).unwrap();
        let mut engine = SyncFileEngine::from_file(temp_file.into_file());

        // An offset that does not fit in `off_t` is rejected before any syscall.
        let err = engine.read(u64::MAX, &mem, GuestAddress(0), 100);
        assert_eq!(os_error(err.unwrap_err()), Some(libc::EOVERFLOW));
        let err = engine.write(u64::MAX, &mem, GuestAddress(0), 100);
        assert_eq!(os_error(err.unwrap_err()), Some(libc::EOVERFLOW));

        // A failed `pwrite` is reported with its errno.
        let mut engine = SyncFileEngine::from_file(read_only);
        let err = engine.write(0, &mem, GuestAddress(0), 100);
        assert_eq!(os_error(err.unwrap_err()), Some(libc::EBADF));
    }

    #[test]
    fn test_positional_io_shares_file_description() {
        const REGION: u64 = 4096;
        const ROUNDS: usize = 2000;

        // Two engines on one open file description, hence one file position: each reads and
        // writes its own region from its own thread, which only works without that position.
        // Block workers each open the file themselves; sharing the position is the stricter case.
        let file = TempFile::new().unwrap().into_file();
        file.set_len(2 * REGION).unwrap();
        let threads: Vec<_> = [0u8, 1]
            .into_iter()
            .map(|id| {
                let mut engine = SyncFileEngine::from_file(file.try_clone().unwrap());
                std::thread::spawn(move || {
                    let mem = test_mem();
                    let offset = u64::from(id) * REGION;
                    let mut buf = [0u8; 512];
                    for round in (0..=u8::MAX).cycle().take(ROUNDS) {
                        let pattern = [id ^ round; 512];
                        mem.write_slice(&pattern, GuestAddress(0)).unwrap();
                        engine.write(offset, &mem, GuestAddress(0), 512).unwrap();
                        engine.read(offset, &mem, GuestAddress(1024), 512).unwrap();
                        mem.read_slice(&mut buf, GuestAddress(1024)).unwrap();
                        assert_eq!(buf, pattern);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }
}
