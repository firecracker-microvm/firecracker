// Copyright 2020 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Configurations used in the snapshotting context.

use std::path::PathBuf;
use std::{fmt, io};

use base64::engine::general_purpose::STANDARD;
use base64::write::EncoderWriter;
use roaring::RoaringBitmap;
/// For crates that depend on `vmm` we export.
use serde::{Deserialize, Serialize, Serializer};

use super::machine_config::HugePageConfig;

/// The snapshot type options that are available when
/// creating a new snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
pub enum SnapshotType {
    /// Diff snapshot.
    Diff,
    /// Full snapshot.
    #[default]
    Full,
    /// External snapshot: Firecracker writes the microVM state but no guest memory. The response
    /// lists the pages of guest memory that changed, so that another process can copy them.
    External,
}

/// Specifies the method through which guest memory will get populated when
/// resuming from a snapshot:
/// 1) A file that contains the guest memory to be loaded,
/// 2) An UDS where a custom page-fault handler process is listening for the UFFD set up by
///    Firecracker to handle its guest memory page faults,
/// 3) Like 2), but guest memory is backed by a memfd which is also handed to the process.
///    This one is also valid at boot (`machine-config.mem_backend`), without the UFFD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum MemBackendType {
    /// Guest memory contents will be loaded from a file.
    File,
    /// Guest memory will be served through UFFD by a separate process.
    Uffd,
    /// Guest memory is backed by a memfd shared with a separate process. On restore, that
    /// process also serves page faults through UFFD.
    SharedMemfd,
}

/// Stores the configuration that will be used for creating a snapshot.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotParams {
    /// This marks the type of snapshot we want to create.
    /// The default value is `Full`, which means a full snapshot.
    #[serde(default = "SnapshotType::default")]
    pub snapshot_type: SnapshotType,
    /// Path to the file that will contain the microVM state.
    pub snapshot_path: PathBuf,
    /// Path to the file that will contain the guest memory. Required for `Full` and `Diff`
    /// snapshots, not allowed for `External` ones.
    pub mem_file_path: Option<PathBuf>,
    /// Whether to fsync the snapshot state and guest memory files.
    /// Activated virtio-block devices are always fsync'd, independently of this.
    #[serde(default = "default_sync_snapshot_files")]
    pub sync_snapshot_files: bool,
}

/// Default value for [CreateSnapshotParams::sync_snapshot_files].
fn default_sync_snapshot_files() -> bool {
    true
}

/// How the page sets of a [`SnapshotMemoryLayout`] are serialized.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BitmapEncoding {
    /// Roaring bitmap in the portable serialization format
    /// (<https://github.com/RoaringBitmap/RoaringFormatSpec>), then standard base64.
    #[default]
    Roaring,
}

/// The pages of guest memory that make up an `External` snapshot.
///
/// Page `i` is the `page_size` bytes at offset `i * page_size` of a memory snapshot file, and of
/// the memfd when guest memory is shared with a backend. A page in neither set did not change
/// since the previous snapshot, or since the boot or restore if there was none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnapshotMemoryLayout {
    /// Granularity of both sets, in bytes: the host page size, also with huge pages.
    pub page_size: usize,
    /// How `pages_to_copy` and `pages_to_discard` are serialized.
    pub bitmap_encoding: BitmapEncoding,
    /// The pages that changed. A memory backend copies them from the memfd.
    #[serde(serialize_with = "serialize_pages")]
    pub pages_to_copy: RoaringBitmap,
    /// The pages the guest discarded, which read as zero. Disjoint from `pages_to_copy`.
    #[serde(serialize_with = "serialize_pages")]
    pub pages_to_discard: RoaringBitmap,
}

impl SnapshotMemoryLayout {
    /// Run-length encodes the two sets of page indices where that is smaller, so that long runs
    /// (a freshly written buffer, a released balloon) cost a few bytes once serialized.
    pub fn new(
        page_size: usize,
        mut pages_to_copy: RoaringBitmap,
        mut pages_to_discard: RoaringBitmap,
    ) -> Self {
        pages_to_copy.optimize();
        pages_to_discard.optimize();
        Self {
            page_size,
            bitmap_encoding: BitmapEncoding::Roaring,
            pages_to_copy,
            pages_to_discard,
        }
    }
}

/// Serializes `pages` as a string, as [`BitmapEncoding::Roaring`] describes.
fn serialize_pages<S: Serializer>(pages: &RoaringBitmap, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&Base64Pages(pages))
}

/// Displays a set of pages as [`BitmapEncoding::Roaring`] describes. Encodes straight into the
/// formatter, without building a string first.
struct Base64Pages<'a>(&'a RoaringBitmap);

impl fmt::Display for Base64Pages<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// Writes base64 text, which is ASCII, to a formatter.
        struct AsciiWriter<'a, 'b>(&'a mut fmt::Formatter<'b>);

        impl io::Write for AsciiWriter<'_, '_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let text = str::from_utf8(buf).map_err(io::Error::other)?;
                self.0.write_str(text).map_err(io::Error::other)?;
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // Roaring writes runs two bytes at a time, and the base64 encoder is slow with such
        // small writes, so buffer them.
        let encoder = EncoderWriter::new(AsciiWriter(f), &STANDARD);
        let mut writer = io::BufWriter::with_capacity(1024, encoder);
        self.0.serialize_into(&mut writer).map_err(|_| fmt::Error)?;
        let mut encoder = writer.into_inner().map_err(|_| fmt::Error)?;
        encoder.finish().map_err(|_| fmt::Error)?;
        Ok(())
    }
}

/// The page indices that a backend decodes from the serialization of `pages`.
#[cfg(test)]
pub(crate) fn decode_serialized_pages(pages: &RoaringBitmap) -> RoaringBitmap {
    use base64::Engine;

    let bytes = STANDARD.decode(Base64Pages(pages).to_string()).unwrap();
    RoaringBitmap::deserialize_from(&bytes[..]).unwrap()
}

/// Body of the response to an `External` `PUT /snapshot/create`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SnapshotMemoryResponse {
    /// The pages of guest memory that make up the snapshot.
    pub memory: SnapshotMemoryLayout,
}

/// Allows for changing the mapping between tap devices and host devices
/// during snapshot restore
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct NetworkOverride {
    /// The index of the interface to modify
    pub iface_id: String,
    /// The new name of the interface to be assigned
    pub host_dev_name: String,
}

/// Allows for changing the host UDS of the vsock backend during snapshot restore
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct VsockOverride {
    /// The path to the UDS that will be used for the vsock interface
    pub uds_path: String,
}

/// Allows for changing the backing file of a block device during snapshot restore
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriveOverride {
    /// The ID of the drive to modify
    pub drive_id: String,
    /// The new path of the drive's backing file
    pub path_on_host: String,
}

/// Allows for changing the backing file of a pmem device during snapshot restore
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PmemOverride {
    /// The ID of the pmem device to modify
    pub id: String,
    /// The new path of the pmem device's backing file
    pub path_on_host: String,
}

/// Selects the huge-page configuration to use when loading a snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum SnapshotLoadHugePageConfig {
    /// Reuse the huge-page configuration serialized in the snapshot.
    #[default]
    Snapshot,
    /// Use the host's default memory-mapping behavior.
    None,
    /// Advise the kernel to use transparent huge pages for guest memory.
    Transparent,
    /// Back guest memory by 2 MiB hugetlbfs pages.
    #[serde(rename = "2M")]
    Hugetlbfs2M,
}

impl SnapshotLoadHugePageConfig {
    /// Resolves the configuration against the value serialized in the snapshot.
    pub fn resolve(self, snapshot: HugePageConfig) -> HugePageConfig {
        match self {
            Self::Snapshot => snapshot,
            Self::None => HugePageConfig::None,
            Self::Transparent => HugePageConfig::Transparent,
            Self::Hugetlbfs2M => HugePageConfig::Hugetlbfs2M,
        }
    }
}

/// Stores the configuration that will be used for loading a snapshot.
#[derive(Debug, PartialEq, Eq)]
pub struct LoadSnapshotParams {
    /// Path to the file that contains the microVM state to be loaded.
    pub snapshot_path: PathBuf,
    /// Specifies guest memory backend configuration.
    pub mem_backend: MemBackendConfig,
    /// Whether KVM dirty page tracking should be enabled, to space optimization
    /// of differential snapshots.
    pub track_dirty_pages: bool,
    /// When set to true, the vm is also resumed if the snapshot load
    /// is successful.
    pub resume_vm: bool,
    /// The network devices to override on load.
    pub network_overrides: Vec<NetworkOverride>,
    /// When set, the vsock backend UDS path will be overridden
    pub vsock_override: Option<VsockOverride>,
    /// The block devices whose backing files to override on load.
    pub drive_overrides: Vec<DriveOverride>,
    /// The pmem devices whose backing files to override on load.
    pub pmem_overrides: Vec<PmemOverride>,
    /// [x86_64 only] When set to true, passes `KVM_CLOCK_REALTIME` to `KVM_SET_CLOCK` on restore,
    /// advancing kvmclock by the wall-clock time elapsed since the snapshot was taken. When false
    /// (default), kvmclock resumes from where it was at snapshot time.
    pub clock_realtime: bool,
    /// Selects the huge-page configuration to use for the restored microVM.
    pub huge_pages: SnapshotLoadHugePageConfig,
}

/// Stores the configuration for loading a snapshot that is provided by the user.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoadSnapshotConfig {
    /// Path to the file that contains the microVM state to be loaded.
    pub snapshot_path: PathBuf,
    /// Path to the file that contains the guest memory to be loaded. To be used only if
    /// `mem_backend` is not specified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_file_path: Option<PathBuf>,
    /// Guest memory backend configuration. Is not to be used in conjunction with `mem_file_path`.
    /// None value is allowed only if `mem_file_path` is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_backend: Option<MemBackendConfig>,
    /// Whether or not to enable KVM dirty page tracking.
    #[serde(default)]
    #[deprecated]
    pub enable_diff_snapshots: bool,
    /// Whether KVM dirty page tracking should be enabled.
    #[serde(default)]
    pub track_dirty_pages: bool,
    /// Whether or not to resume the vm post snapshot load.
    #[serde(default)]
    pub resume_vm: bool,
    /// The network devices to override on load.
    #[serde(default)]
    pub network_overrides: Vec<NetworkOverride>,
    /// Whether or not to override the vsock backend UDS path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vsock_override: Option<VsockOverride>,
    /// The block devices whose backing files to override on load.
    #[serde(default)]
    pub drive_overrides: Vec<DriveOverride>,
    /// The pmem devices whose backing files to override on load.
    #[serde(default)]
    pub pmem_overrides: Vec<PmemOverride>,
    /// [x86_64 only] When set to true, passes `KVM_CLOCK_REALTIME` to `KVM_SET_CLOCK` on restore.
    #[serde(default)]
    pub clock_realtime: bool,
    /// Selects the huge-page configuration to use for the restored microVM.
    #[serde(default)]
    pub huge_pages: SnapshotLoadHugePageConfig,
}

/// Stores the configuration used for managing snapshot memory.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemBackendConfig {
    /// Path to the backend used to handle the guest memory.
    pub backend_path: PathBuf,
    /// Specifies the guest memory backend type.
    pub backend_type: MemBackendType,
}

/// The microVM state options.
#[derive(Debug, Deserialize, Serialize)]
pub enum VmState {
    /// The microVM is paused, which means that we can create a snapshot of it.
    Paused,
    /// The microVM is resumed; this state should be set after we load a snapshot.
    Resumed,
}

/// Keeps the microVM state necessary in the snapshotting context.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Vm {
    /// The microVM state, which can be `paused` or `resumed`.
    pub state: VmState,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_memory_layout_encoding() {
        // `pages_to_copy` is the example of docs/snapshotting/shared-memfd.md.
        let mut pages_to_copy = RoaringBitmap::new();
        for range in [
            0..2,
            9..13,
            40..41,
            58..68,
            100..101,
            130..132,
            157..158,
            170..181,
        ] {
            pages_to_copy.insert_range(range);
        }
        let mut pages_to_discard = RoaringBitmap::new();
        pages_to_discard.insert_range(192..256);

        let response = SnapshotMemoryResponse {
            memory: SnapshotMemoryLayout::new(4096, pages_to_copy.clone(), pages_to_discard),
        };
        assert_eq!(
            serde_json::to_string(&response).unwrap(),
            r#"{"memory":{"page_size":4096,"bitmap_encoding":"roaring","pages_to_copy":"OzAAAAEAAB8ACAAAAAEACQADACgAAAA6AAkAZAAAAIIAAQCdAAAAqgAKAA==","pages_to_discard":"OzAAAAEAAD8AAQDAAD8A"}}"#
        );

        assert_eq!(
            decode_serialized_pages(&response.memory.pages_to_copy),
            pages_to_copy
        );
    }

    #[test]
    fn test_snapshot_memory_layout_size() {
        // 64 GiB of 4 KiB pages (in KiB) in one run, such as an unplugged hotplug region.
        let mut pages = RoaringBitmap::new();
        pages.insert_range(0..(64 << 20) / 4);
        let layout = SnapshotMemoryLayout::new(4096, RoaringBitmap::new(), pages);
        assert!(Base64Pages(&layout.pages_to_discard).to_string().len() < 8192);
        assert!(Base64Pages(&layout.pages_to_copy).to_string().len() < 16);
    }

    /// The pages of a 1 GiB guest, in 4 KiB pages.
    const GIB_PAGES: u32 = 1 << 18;

    /// Upper bound on the encoded length of any set of page indices below `pages`. It depends
    /// only on `pages`, not on which pages are in the set.
    ///
    /// Roaring stores each group of 65536 pages in the smallest of three forms: a list, a
    /// bitmap or runs. None is larger than the bitmap.
    fn max_encoded_len(pages: u32) -> usize {
        let groups = usize::try_from(pages.div_ceil(1 << 16)).unwrap();
        // A cookie, the number of groups or which of them are runs, and for each group its
        // key and cardinality, its offset and its pages.
        let serialized = 8 + groups.div_ceil(8) + groups * (4 + 4 + 8192);
        serialized.div_ceil(3) * 4
    }

    /// Encodes `pages` as a response does and checks what a backend gets from it.
    fn check_encoding(pages: RoaringBitmap, guest_pages: u32) {
        let layout = SnapshotMemoryLayout::new(4096, pages.clone(), RoaringBitmap::new());
        let encoded = Base64Pages(&layout.pages_to_copy).to_string();
        let max_length = max_encoded_len(guest_pages);
        assert!(
            encoded.len() <= max_length,
            "{} > {}",
            encoded.len(),
            max_length
        );
        assert_eq!(decode_serialized_pages(&layout.pages_to_copy), pages);
    }

    /// The guest chooses which of its pages are dirty. It must not be able to choose how large
    /// the response is. This checks that the patterns that Roaring compresses worst stay
    /// within `max_encoded_len`, which depends only on the size of guest memory, and that they
    /// decode to the same pages.
    #[test]
    fn test_snapshot_memory_layout_worst_cases() {
        // Single pages. One page in two is stored as a bitmap. One page in 16 is 4096 pages
        // per group, the most that Roaring stores as a list.
        for step in [2, 3, 15, 16, 17, 4096] {
            check_encoding((0..4 * GIB_PAGES).step_by(step).collect(), 4 * GIB_PAGES);
        }
        // Runs of pages. Roaring stores up to 2047 runs per group as runs, and more as a
        // bitmap: (16, 32) gives 2048 runs per group, (16, 33) gives 1986.
        for (len, period) in [(16, 32), (16, 33), (1, 31), (31, 32), (63, 64)] {
            let pages = (0..4 * GIB_PAGES).filter(|page| page % period < len);
            check_encoding(pages.collect(), 4 * GIB_PAGES);
        }
    }

    /// The documentation says that a response takes at most 86 KiB per GiB of guest memory.
    /// This checks it on the whole JSON body of the largest response for 1 GiB.
    #[test]
    fn test_snapshot_memory_response_size() {
        // The largest response: every page is in a set, and no two neighbours are in the
        // same one.
        let response = SnapshotMemoryResponse {
            memory: SnapshotMemoryLayout::new(
                4096,
                (0..GIB_PAGES).step_by(2).collect(),
                (1..GIB_PAGES).step_by(2).collect(),
            ),
        };
        let body = serde_json::to_string(&response).unwrap();
        // docs/snapshotting/shared-memfd.md: at most 86 KiB per GiB of guest memory
        assert!(body.len() <= 86 * 1024, "{}", body.len());
    }

    mod prop_tests {
        use proptest::prelude::*;

        use super::*;

        /// The pages of one group of 65536: `count` runs of `len` pages, one every `period`
        /// pages.
        #[derive(Debug, Clone)]
        struct Group {
            period: u32,
            len: u32,
            count: u32,
        }

        /// Groups of every form that Roaring has, and around where it changes form.
        fn group() -> impl Strategy<Value = Group> {
            prop_oneof![
                // No page
                Just(Group {
                    period: 1,
                    len: 1,
                    count: 0
                }),
                // Anything: lists, bitmaps and runs
                (1u32..=64).prop_flat_map(|period| {
                    (1..=period, 0..=(1 << 16) / period).prop_map(move |(len, count)| Group {
                        period,
                        len,
                        count,
                    })
                }),
                // Around the 4096 pages that a list holds
                (4090u32..=4100).prop_map(|count| Group {
                    period: 15,
                    len: 1,
                    count
                }),
                // Around the 2047 runs that take less than a bitmap
                (2040u32..=2048).prop_map(|count| Group {
                    period: 32,
                    len: 16,
                    count
                }),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            /// For any set of pages, in any mix of the forms in which Roaring stores them:
            /// - a backend decodes exactly the set that was encoded;
            /// - the encoding is no longer than `max_encoded_len`, so the guest cannot
            ///   choose how large the response is.
            #[test]
            fn snapshot_memory_layout_encoding(
                groups in proptest::collection::vec(group(), 1..=4),
            ) {
                let mut pages = RoaringBitmap::new();
                for (group_index, group) in (0u32..).zip(&groups) {
                    for run in 0..group.count {
                        let start = (group_index << 16) + run * group.period;
                        pages.insert_range(start..start + group.len);
                    }
                }
                check_encoding(pages, u32::try_from(groups.len()).unwrap() << 16);
            }
        }
    }
}
