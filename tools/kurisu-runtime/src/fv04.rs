//! Read-only parser for the uncompressed Kurisu FV04 volume.
//!
//! The volume is memory-mapped flash, so parsing operates directly on a raw
//! slice and stores relative offsets.  No allocation is needed for the byte
//! data itself; the small `Vec<FfsFile>` index is allocated from the crate's
//! UEFI allocator.

use alloc::vec::Vec;
use core::fmt;
use core::slice;
use uefi::Guid;

use crate::FV04_FS_GUID;

pub const FV_SIGNATURE: &[u8; 4] = b"_FVH";
pub const SECTION_PE32: u8 = 0x10;
pub const SECTION_VERSION: u8 = 0x14;
pub const SECTION_UI: u8 = 0x15;
pub const SECTION_RAW: u8 = 0x19;

/// An FFS section, with the header stripped.
#[derive(Clone, Copy, Debug)]
pub struct Section {
    pub typ: u8,
    /// Offset from `Fv04::base`, pointing at the section body.
    pub data_off: usize,
    pub data_len: usize,
}

/// An FFS file and its parsed section table.
#[derive(Clone, Debug)]
pub struct FfsFile {
    pub guid: Guid,
    pub typ: u8,
    pub state: u8,
    /// Offset from `Fv04::base`.
    pub off: usize,
    pub size: usize,
    pub hdr_len: usize,
    pub sections: Vec<Section>,
}

impl FfsFile {
    pub fn section(&self, typ: u8) -> Option<&Section> {
        self.sections.iter().find(|section| section.typ == typ)
    }
}

/// Parsed FV04 header plus file index.
#[derive(Clone, Debug)]
pub struct Fv04 {
    pub base: usize,
    pub len: usize,
    pub attr: u32,
    pub hdr_len: usize,
    pub files: Vec<FfsFile>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FvError(pub &'static str);

impl fmt::Display for FvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

pub type Result<T> = core::result::Result<T, FvError>;

fn u16le(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

fn u24le(data: &[u8], off: usize) -> usize {
    data[off] as usize | ((data[off + 1] as usize) << 8) | ((data[off + 2] as usize) << 16)
}

fn u32le(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn u64le(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ])
}

fn align8(value: usize) -> usize {
    (value + 7) & !7
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

impl Fv04 {
    /// Parse and validate an FV at `base` with the expected length.
    ///
    /// Checks:
    /// * `_FVH` at +0x28
    /// * file-system GUID at +0x10 equals [`FV04_FS_GUID`]
    /// * `FvLength` at +0x20 equals `len`
    /// * `FvHeaderLength` is sane and the 16-bit header checksum sums to zero
    /// * every FFS header/section chain stays inside the volume
    pub fn parse(base: usize, len: usize) -> Result<Self> {
        if base == 0 || len < 0x38 || base.checked_add(len).is_none() {
            return Err(FvError("FV04 range is invalid"));
        }
        if !crate::platform::is_mmio_readable(base, len) {
            return Err(FvError("FV04 MMIO range is not mapped/readable in GCD"));
        }

        // SAFETY: `is_mmio_readable` verified that `[base, base + len)` is
        // backed by a readable GCD memory region without EFI_MEMORY_RP.
        let data = unsafe { slice::from_raw_parts(base as *const u8, len) };

        if &data[0x28..0x2c] != FV_SIGNATURE {
            return Err(FvError("FV04 signature _FVH not found"));
        }

        let mut fs_guid_bytes = [0u8; 16];
        fs_guid_bytes.copy_from_slice(&data[0x10..0x20]);
        let fs_guid = Guid::from_bytes(fs_guid_bytes);
        if fs_guid != FV04_FS_GUID {
            return Err(FvError("FV04 file-system GUID mismatch"));
        }

        let fv_len = u64le(data, 0x20) as usize;
        if fv_len != len {
            return Err(FvError("FV04 FvLength mismatch"));
        }

        let hdr_len = u16le(data, 0x30) as usize;
        if hdr_len < 0x38 || hdr_len % 2 != 0 || hdr_len > len {
            return Err(FvError("FV04 header length is invalid"));
        }

        let mut checksum: u16 = 0;
        for off in (0..hdr_len).step_by(2) {
            checksum = checksum.wrapping_add(u16le(data, off));
        }
        if checksum != 0 {
            return Err(FvError("FV04 header checksum mismatch"));
        }

        let attr = u32le(data, 0x2c);
        let files = parse_files(data, hdr_len)?;
        if files.is_empty() {
            return Err(FvError("FV04 contains no FFS files"));
        }

        Ok(Fv04 {
            base,
            len,
            attr,
            hdr_len,
            files,
        })
    }

    /// Direct view of the mapped volume.
    pub fn data(&self) -> &[u8] {
        // SAFETY: the range was validated by `parse`.
        unsafe { slice::from_raw_parts(self.base as *const u8, self.len) }
    }

    pub fn file(&self, guid: &Guid) -> Option<&FfsFile> {
        self.files.iter().find(|file| &file.guid == guid)
    }

    pub fn section_bytes(&self, section: &Section) -> &[u8] {
        let data = self.data();
        &data[section.data_off..section.data_off + section.data_len]
    }

    /// Locate a section by file GUID and section type.
    pub fn section(&self, guid: &Guid, typ: u8) -> Option<&[u8]> {
        let file = self.file(guid)?;
        let section = file.section(typ)?;
        Some(self.section_bytes(section))
    }

    /// PE32 image inside an FFS file.
    pub fn pe32(&self, guid: &Guid) -> Option<&[u8]> {
        self.section(guid, SECTION_PE32)
    }
}

fn parse_files(data: &[u8], hdr_len: usize) -> Result<Vec<FfsFile>> {
    let end = data.len();
    let mut files = Vec::new();
    let mut off = align8(hdr_len);

    while off + 24 <= end {
        // Free space is erased flash.
        if data[off..off + 24].iter().all(|byte| *byte == 0xFF) {
            break;
        }
        // Volume top file / other non-FFS structures terminate the walk.
        if &data[off..off + 4] == b"$VSS" {
            break;
        }

        let mut size = u24le(data, off + 20);
        let mut hdr = 24usize;
        if size == 0xFF_FFFF {
            if off + 32 > end {
                return Err(FvError("FFS extended header truncated"));
            }
            size = u64le(data, off + 24) as usize;
            hdr = 32;
        }
        if size < hdr || off.checked_add(size).map_or(true, |stop| stop > end) {
            return Err(FvError("FFS size is outside FV04"));
        }

        let mut guid_bytes = [0u8; 16];
        guid_bytes.copy_from_slice(&data[off..off + 16]);
        let guid = Guid::from_bytes(guid_bytes);
        let typ = data[off + 18];
        let state = data[off + 23];

        // PAD files (0xF0) have no sections.  Mark them but keep the walk.
        let sections = if typ == 0xF0 || typ == 0x01 {
            Vec::new()
        } else {
            parse_sections(data, off, size, hdr)?
        };

        files.push(FfsFile {
            guid,
            typ,
            state,
            off,
            size,
            hdr_len: hdr,
            sections,
        });

        off = align8(off + size);
    }

    Ok(files)
}

fn parse_sections(data: &[u8], file_off: usize, file_size: usize, hdr: usize) -> Result<Vec<Section>> {
    let end = file_off + file_size;
    let mut sections = Vec::new();
    let mut off = file_off + hdr;

    while off + 4 <= end {
        let mut size = u24le(data, off);
        let typ = data[off + 3];
        let mut sec_hdr = 4usize;
        if size == 0xFF_FFFF {
            if off + 8 > end {
                return Err(FvError("extended section header truncated"));
            }
            size = u32le(data, off + 4) as usize;
            sec_hdr = 8;
        }
        if size < sec_hdr || off.checked_add(size).map_or(true, |stop| stop > end) {
            return Err(FvError("section size is outside its FFS file"));
        }

        // Keep the section types needed by FrontPage / Setup / runtime.  Unknown
        // sections are skipped but still walked.
        if matches!(typ, SECTION_PE32 | SECTION_RAW | SECTION_UI | SECTION_VERSION) {
            sections.push(Section {
                typ,
                data_off: off + sec_hdr,
                data_len: size - sec_hdr,
            });
        }

        off = align4(off + size);
    }

    Ok(sections)
}
