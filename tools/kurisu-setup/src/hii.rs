//! UEFI HII Database Protocol bindings for M1 diagnostics & M2 full FormSet export.
//!
//! UEFI Spec: EFI_HII_DATABASE_PROTOCOL_GUID = {ef9fc172-a1b2-4693-b327-6d32fc416042}

use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use kurisu_setup_core::category::{classify_with_overrides, FormSetEntry};
use kurisu_setup_core::hii_pkg::parse_package_list;
use kurisu_setup_core::ifr::parse_forms_package;
use kurisu_setup_core::override_pack::OverridePack;
use uefi::{guid, Guid, Status};

pub const EFI_HII_DATABASE_PROTOCOL_GUID: Guid = guid!("ef9fc172-a1b2-4693-b327-6d32fc416042");

pub const EFI_HII_PACKAGE_TYPE_ALL: u8 = 0x00;
pub const EFI_HII_PACKAGE_FORMS: u8 = 0x02;
pub const EFI_HII_PACKAGE_STRINGS: u8 = 0x04;
pub const EFI_HII_PACKAGE_FONTS: u8 = 0x05;
pub const EFI_HII_PACKAGE_IMAGES: u8 = 0x06;
pub const EFI_HII_PACKAGE_SIMPLE_FONTS: u8 = 0x07;

pub type EfiHiiHandle = *mut c_void;

type ListPackageListsFn = unsafe extern "efiapi" fn(
    this: *const EfiHiiDatabaseProtocol,
    package_type: u8,
    package_guid: *const Guid,
    handle_buffer_length: *mut usize,
    handle: *mut EfiHiiHandle,
) -> Status;

type ExportPackageListsFn = unsafe extern "efiapi" fn(
    this: *const EfiHiiDatabaseProtocol,
    handle: EfiHiiHandle,
    buffer_size: *mut usize,
    buffer: *mut c_void,
) -> Status;

/// Partial layout of `EFI_HII_DATABASE_PROTOCOL` up to `ExportPackageLists`.
#[repr(C)]
pub struct EfiHiiDatabaseProtocol {
    _new_package_list: *const c_void,
    _remove_package_list: *const c_void,
    _update_package_list: *const c_void,
    pub list_package_lists: ListPackageListsFn,
    pub export_package_lists: ExportPackageListsFn,
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct HiiProbeReport {
    pub available: bool,
    pub status: Status,
    pub total_lists: usize,
    pub form_lists: usize,
    pub string_lists: usize,
    pub font_lists: usize,
    pub simple_font_lists: usize,
    pub image_lists: usize,
}

impl HiiProbeReport {
    pub fn unavailable(status: Status) -> Self {
        Self {
            available: false,
            status,
            total_lists: 0,
            form_lists: 0,
            string_lists: 0,
            font_lists: 0,
            simple_font_lists: 0,
            image_lists: 0,
        }
    }
}

/// Locates `EFI_HII_DATABASE_PROTOCOL` via BootServices::LocateProtocol.
pub fn locate_hii_database() -> Result<*const EfiHiiDatabaseProtocol, Status> {
    let st = uefi::table::system_table_raw().ok_or(Status::NOT_READY)?;
    let bs = unsafe { (*st.as_ptr()).boot_services };
    if bs.is_null() {
        return Err(Status::NOT_READY);
    }
    let mut iface: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).locate_protocol)(
            &EFI_HII_DATABASE_PROTOCOL_GUID as *const Guid as *const _,
            ptr::null_mut(),
            &mut iface,
        )
    };
    if status != Status::SUCCESS || iface.is_null() {
        return Err(if status == Status::SUCCESS {
            Status::NOT_FOUND
        } else {
            status
        });
    }
    Ok(iface as *const EfiHiiDatabaseProtocol)
}

/// Lists all HII handles matching `package_type` (`EFI_HII_PACKAGE_*`).
pub fn list_package_lists(
    db: *const EfiHiiDatabaseProtocol,
    package_type: u8,
) -> Result<Vec<EfiHiiHandle>, Status> {
    let mut buf_bytes: usize = 0;
    let st = unsafe {
        ((*db).list_package_lists)(db, package_type, ptr::null(), &mut buf_bytes, ptr::null_mut())
    };
    if st == Status::NOT_FOUND || buf_bytes == 0 {
        return Ok(Vec::new());
    }
    if st != Status::BUFFER_TOO_SMALL && st != Status::SUCCESS {
        return Err(st);
    }

    let count = buf_bytes / core::mem::size_of::<EfiHiiHandle>();
    let mut handles = vec![ptr::null_mut(); count];
    let st2 = unsafe {
        ((*db).list_package_lists)(
            db,
            package_type,
            ptr::null(),
            &mut buf_bytes,
            handles.as_mut_ptr(),
        )
    };
    if st2 != Status::SUCCESS {
        return Err(st2);
    }
    let actual = buf_bytes / core::mem::size_of::<EfiHiiHandle>();
    handles.truncate(actual);
    Ok(handles)
}

/// Exports raw `EFI_HII_PACKAGE_LIST` bytes for a single HII handle.
pub fn export_package_list(
    db: *const EfiHiiDatabaseProtocol,
    handle: EfiHiiHandle,
) -> Result<Vec<u8>, Status> {
    let mut size: usize = 0;
    let st = unsafe { ((*db).export_package_lists)(db, handle, &mut size, ptr::null_mut()) };
    if st != Status::BUFFER_TOO_SMALL && st != Status::SUCCESS {
        return Err(st);
    }
    if size == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; size];
    let st2 =
        unsafe { ((*db).export_package_lists)(db, handle, &mut size, buf.as_mut_ptr() as *mut c_void) };
    if st2 != Status::SUCCESS {
        return Err(st2);
    }
    buf.truncate(size);
    Ok(buf)
}

/// Exports and parses all FormSets currently registered in the firmware HII Database.
pub fn export_all_form_sets(overrides: Option<&OverridePack>) -> Result<Vec<FormSetEntry>, Status> {
    let db = locate_hii_database()?;
    let handles = list_package_lists(db, EFI_HII_PACKAGE_FORMS)?;
    let mut entries = Vec::new();

    for handle in handles {
        let Ok(raw) = export_package_list(db, handle) else {
            continue;
        };
        let Some(pkg_list) = parse_package_list(&raw) else {
            continue;
        };
        for form_pkg in &pkg_list.form_packages {
            for fs in parse_forms_package(form_pkg) {
                if fs.forms.is_empty() {
                    continue;
                }
                let cat = classify_with_overrides(&fs, &pkg_list.strings, overrides);
                entries.push(FormSetEntry {
                    form_set: fs,
                    strings: pkg_list.strings.clone(),
                    category: cat,
                    device_path: pkg_list.device_path.clone().unwrap_or_default(),
                });
            }
        }
    }

    Ok(entries)
}

/// Probes the HII Database and summarizes package counts.
pub fn probe() -> HiiProbeReport {
    let db = match locate_hii_database() {
        Ok(p) => p,
        Err(st) => return HiiProbeReport::unavailable(st),
    };

    let total_lists = list_package_lists(db, EFI_HII_PACKAGE_TYPE_ALL)
        .map(|v| v.len())
        .unwrap_or(0);
    let form_lists = list_package_lists(db, EFI_HII_PACKAGE_FORMS)
        .map(|v| v.len())
        .unwrap_or(0);
    let string_lists = list_package_lists(db, EFI_HII_PACKAGE_STRINGS)
        .map(|v| v.len())
        .unwrap_or(0);
    let font_lists = list_package_lists(db, EFI_HII_PACKAGE_FONTS)
        .map(|v| v.len())
        .unwrap_or(0);
    let simple_font_lists = list_package_lists(db, EFI_HII_PACKAGE_SIMPLE_FONTS)
        .map(|v| v.len())
        .unwrap_or(0);
    let image_lists = list_package_lists(db, EFI_HII_PACKAGE_IMAGES)
        .map(|v| v.len())
        .unwrap_or(0);

    HiiProbeReport {
        available: true,
        status: Status::SUCCESS,
        total_lists,
        form_lists,
        string_lists,
        font_lists,
        simple_font_lists,
        image_lists,
    }
}
