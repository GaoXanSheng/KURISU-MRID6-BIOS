//! Runtime loader for external `FREEFORM` RAW FFS files via `EFI_FIRMWARE_VOLUME2_PROTOCOL`.
//!
//! Fixed GUIDs used by Kurisu Setup:
//! - `KURISU_FONT_FFS_GUID`: `7a1f4b20-9c3e-4d51-a826-10c9e3b74d01` (TTF/OTF font binary)
//! - `KURISU_LANG_FFS_GUID`: `7a1f4b20-9c3e-4d51-a826-10c9e3b74d02` (UTF-8 override dictionary)

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use uefi::boot::{self, SearchType};
use uefi::{guid, Guid, Status};

pub const EFI_FIRMWARE_VOLUME2_PROTOCOL_GUID: Guid =
    guid!("220e73b6-6bdb-4413-8405-b974b108619a");

pub const KURISU_FONT_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d01");
pub const KURISU_LANG_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d02");
pub const KURISU_BG_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d03");

const EFI_SECTION_RAW: u8 = 0x19;

type ReadSectionFn = unsafe extern "efiapi" fn(
    this: *const EfiFirmwareVolume2Protocol,
    name_guid: *const Guid,
    section_type: u8,
    section_instance: usize,
    buffer: *mut *mut c_void,
    buffer_size: *mut usize,
    authentication_status: *mut u32,
) -> Status;

/// Partial PI Spec layout of `EFI_FIRMWARE_VOLUME2_PROTOCOL` up to `ReadSection`.
#[repr(C)]
struct EfiFirmwareVolume2Protocol {
    _get_volume_attributes: *const c_void,
    _set_volume_attributes: *const c_void,
    _read_file: *const c_void,
    read_section: ReadSectionFn,
}

/// Searches all Firmware Volumes for a `FREEFORM` FFS with `file_guid` and reads its
/// `EFI_SECTION_RAW` payload into an owned `Vec<u8>`.
pub fn read_raw_ffs(file_guid: &Guid) -> Option<Vec<u8>> {
    let handles =
        boot::locate_handle_buffer(SearchType::ByProtocol(&EFI_FIRMWARE_VOLUME2_PROTOCOL_GUID))
            .ok()?;

    let st = uefi::table::system_table_raw()?;
    let bs = unsafe { (*st.as_ptr()).boot_services };
    if bs.is_null() {
        return None;
    }

    for &handle in handles.iter() {
        let mut fv_iface: *mut c_void = ptr::null_mut();
        let st_hp = unsafe {
            ((*bs).handle_protocol)(
                handle.as_ptr(),
                &EFI_FIRMWARE_VOLUME2_PROTOCOL_GUID as *const Guid as *const _,
                &mut fv_iface,
            )
        };
        if st_hp != Status::SUCCESS || fv_iface.is_null() {
            continue;
        }

        let fv = fv_iface as *const EfiFirmwareVolume2Protocol;
        let mut sec_buf: *mut c_void = ptr::null_mut();
        let mut sec_size: usize = 0;
        let mut auth_status: u32 = 0;

        let st_rs = unsafe {
            ((*fv).read_section)(
                fv,
                file_guid,
                EFI_SECTION_RAW,
                0,
                &mut sec_buf,
                &mut sec_size,
                &mut auth_status,
            )
        };

        if st_rs == Status::SUCCESS && !sec_buf.is_null() && sec_size > 0 {
            let slice = unsafe { core::slice::from_raw_parts(sec_buf as *const u8, sec_size) };
            let out = slice.to_vec();
            let _ = unsafe { ((*bs).free_pool)(sec_buf as *mut u8) };
            return Some(out);
        }
        if !sec_buf.is_null() {
            let _ = unsafe { ((*bs).free_pool)(sec_buf as *mut u8) };
        }
    }

    None
}
