//! Real UEFI Boot Manager (`BootOrder`/`Boot####`) & Boot From File (`SimpleFileSystem`) backend.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use kurisu_setup_core::boot_types::{
    parse_efi_load_option, BootBackend, BootEntry, FsEntry, FsVolume,
};
use kurisu_setup_core::hii_pkg::RawGuid;
use uefi::boot::{self, LoadImageSource};
use uefi::proto::device_path::DevicePath;
use uefi::proto::media::file::{Directory, File, FileAttribute, FileInfo, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::runtime::{self, VariableVendor};
use uefi::{CString16, Guid, Handle};

use crate::fallback;

#[derive(Default)]
pub struct UefiBootBackend {
    vol_handles: Vec<Handle>,
}

impl UefiBootBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn refresh_volumes(&mut self) {
        self.vol_handles = boot::find_handles::<SimpleFileSystem>().unwrap_or_default();
    }
}

impl BootBackend for UefiBootBackend {
    fn list_boot_entries(&mut self) -> Vec<BootEntry> {
        let mut out = Vec::new();
        let Ok(order_name) = CString16::try_from("BootOrder") else {
            return out;
        };
        let Ok((order_bytes, _)) =
            runtime::get_variable_boxed(&order_name, &VariableVendor::GLOBAL_VARIABLE)
        else {
            return out;
        };

        for chunk in order_bytes.chunks_exact(2) {
            let id = u16::from_le_bytes([chunk[0], chunk[1]]);
            let var_name = format!("Boot{:04X}", id);
            let Ok(v16) = CString16::try_from(var_name.as_str()) else {
                continue;
            };
            if let Ok((raw, _)) =
                runtime::get_variable_boxed(&v16, &VariableVendor::GLOBAL_VARIABLE)
            {
                if let Some(entry) = parse_efi_load_option(id, &raw) {
                    out.push(entry);
                }
            }
        }
        out
    }

    fn boot_entry(&mut self, entry: &BootEntry) -> Result<(), u64> {
        if entry.device_path.len() < 4 {
            return Err(uefi::Status::INVALID_PARAMETER.0 as u64);
        }
        let dp: &DevicePath = unsafe {
            DevicePath::from_ffi_ptr(entry.device_path.as_ptr() as *const _)
        };
        let img = boot::load_image(
            boot::image_handle(),
            LoadImageSource::FromDevicePath {
                device_path: dp,
                boot_policy: uefi::proto::BootPolicy::ExactMatch,
            },
        )
        .map_err(|e| e.status().0 as u64)?;

        boot::start_image(img).map_err(|e| e.status().0 as u64)
    }

    fn list_volumes(&mut self) -> Vec<FsVolume> {
        self.refresh_volumes();
        let mut vols = Vec::with_capacity(self.vol_handles.len());
        for (i, _) in self.vol_handles.iter().enumerate() {
            vols.push(FsVolume {
                index: i,
                label: format!("FS{}: (FAT Volume)", i),
            });
        }
        vols
    }

    fn list_dir(&mut self, vol_idx: usize, path: &str) -> Result<Vec<FsEntry>, u64> {
        if self.vol_handles.is_empty() {
            self.refresh_volumes();
        }
        let &handle = self
            .vol_handles
            .get(vol_idx)
            .ok_or(uefi::Status::NOT_FOUND.0 as u64)?;

        let mut fs = boot::open_protocol_exclusive::<SimpleFileSystem>(handle)
            .map_err(|e| e.status().0 as u64)?;
        let mut root = fs.open_volume().map_err(|e| e.status().0 as u64)?;

        let mut dir: Directory = if path.is_empty() || path == "\\" || path == "/" {
            root
        } else {
            let norm = path.replace('/', "\\");
            let p16 = CString16::try_from(norm.as_str())
                .map_err(|_| uefi::Status::INVALID_PARAMETER.0 as u64)?;
            let f = root
                .open(&p16, FileMode::Read, FileAttribute::empty())
                .map_err(|e| e.status().0 as u64)?;
            f.into_directory()
                .ok_or(uefi::Status::UNSUPPORTED.0 as u64)?
        };

        let mut entries = Vec::new();
        let mut info_buf = vec![0u8; 1024];
        loop {
            match dir.read_entry(&mut info_buf) {
                Ok(Some(info)) => {
                    let name = String::from_utf16_lossy(info.file_name().to_u16_slice());
                    if name == "." || name == ".." || name.is_empty() {
                        continue;
                    }
                    let is_dir = info.is_directory();
                    let size = info.file_size();
                    entries.push(FsEntry { name, is_dir, size });
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        // Directories first, then .efi files, then alphabetical
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| b.is_efi().cmp(&a.is_efi()))
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(entries)
    }

    fn boot_efi_file(&mut self, vol_idx: usize, full_path: &str) -> Result<(), u64> {
        if self.vol_handles.is_empty() {
            self.refresh_volumes();
        }
        let &handle = self
            .vol_handles
            .get(vol_idx)
            .ok_or(uefi::Status::NOT_FOUND.0 as u64)?;

        let mut fs = boot::open_protocol_exclusive::<SimpleFileSystem>(handle)
            .map_err(|e| e.status().0 as u64)?;
        let mut root = fs.open_volume().map_err(|e| e.status().0 as u64)?;

        let norm = full_path.replace('/', "\\");
        let p16 = CString16::try_from(norm.as_str())
            .map_err(|_| uefi::Status::INVALID_PARAMETER.0 as u64)?;
        let f = root
            .open(&p16, FileMode::Read, FileAttribute::empty())
            .map_err(|e| e.status().0 as u64)?;
        let mut reg = f
            .into_regular_file()
            .ok_or(uefi::Status::UNSUPPORTED.0 as u64)?;

        let mut info_buf = vec![0u8; 512];
        let fsize = reg
            .get_info::<FileInfo>(&mut info_buf)
            .map(|i| i.file_size() as usize)
            .unwrap_or(0);
        if fsize == 0 || fsize > 32 * 1024 * 1024 {
            return Err(uefi::Status::LOAD_ERROR.0 as u64);
        }
        let mut efi_buf = vec![0u8; fsize];
        let mut read_total = 0usize;
        while read_total < fsize {
            let n = reg
                .read(&mut efi_buf[read_total..])
                .map_err(|e| e.status().0 as u64)?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        efi_buf.truncate(read_total);

        let img = boot::load_image(
            boot::image_handle(),
            LoadImageSource::FromBuffer {
                buffer: &efi_buf,
                file_path: None,
            },
        )
        .map_err(|e| e.status().0 as u64)?;

        boot::start_image(img).map_err(|e| e.status().0 as u64)
    }

    fn launch_vendor_formset(&mut self, formset_guid: RawGuid) -> Result<(), u64> {
        let g = Guid::from_bytes(formset_guid.0);
        fallback::launch_vendor_formset(g).map_err(|e| e.status.0 as u64)
    }
}
