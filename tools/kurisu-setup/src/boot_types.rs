//! Pure `no_std` + `alloc` UEFI Boot Manager (`EFI_LOAD_OPTION`) & FAT File Browser types.

use alloc::string::String;
use alloc::vec::Vec;

use crate::hii_pkg::RawGuid;

#[derive(Clone, Debug)]
pub struct BootEntry {
    pub id: u16,
    pub attributes: u32,
    pub description: String,
    pub device_path: Vec<u8>,
    pub optional_data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct FsVolume {
    pub index: usize,
    pub label: String,
}

#[derive(Clone, Debug)]
pub struct FsEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

impl FsEntry {
    pub fn is_efi(&self) -> bool {
        if self.is_dir || self.name.len() < 4 {
            return false;
        }
        let tail = &self.name[self.name.len() - 4..];
        tail.eq_ignore_ascii_case(".efi")
    }
}

/// Parses a standard UEFI `EFI_LOAD_OPTION` binary blob (from `Boot####` NVRAM variable).
pub fn parse_efi_load_option(id: u16, raw: &[u8]) -> Option<BootEntry> {
    if raw.len() < 8 {
        return None;
    }
    let attributes = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let fp_len = u16::from_le_bytes([raw[4], raw[5]]) as usize;

    // Description is NUL-terminated UTF-16LE starting at offset 6.
    let mut pos = 6usize;
    let mut units = Vec::new();
    let mut found_nul = false;
    while pos + 2 <= raw.len() {
        let u = u16::from_le_bytes([raw[pos], raw[pos + 1]]);
        pos += 2;
        if u == 0 {
            found_nul = true;
            break;
        }
        units.push(u);
    }
    if !found_nul {
        return None;
    }
    let description = String::from_utf16_lossy(&units);
    let dp_end = pos.saturating_add(fp_len).min(raw.len());
    let device_path = raw[pos..dp_end].to_vec();
    let optional_data = if dp_end < raw.len() {
        raw[dp_end..].to_vec()
    } else {
        Vec::new()
    };

    Some(BootEntry {
        id,
        attributes,
        description,
        device_path,
        optional_data,
    })
}

/// Backend abstraction for real UEFI Boot Manager & Boot From File operations.
pub trait BootBackend {
    fn list_boot_entries(&mut self) -> Vec<BootEntry>;
    fn boot_entry(&mut self, entry: &BootEntry) -> Result<(), u64>;
    fn list_volumes(&mut self) -> Vec<FsVolume>;
    fn list_dir(&mut self, vol_idx: usize, path: &str) -> Result<Vec<FsEntry>, u64>;
    fn boot_efi_file(&mut self, vol_idx: usize, full_path: &str) -> Result<(), u64>;
    fn launch_vendor_formset(&mut self, formset_guid: RawGuid) -> Result<(), u64>;
}
