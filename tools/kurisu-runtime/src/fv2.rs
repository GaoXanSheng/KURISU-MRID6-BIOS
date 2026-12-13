//! Minimal `EFI_FIRMWARE_VOLUME2_PROTOCOL` for FV04.
//!
//! FrontPageDxe locates firmware-volume handles by protocol and calls
//! `ReadSection` with the Setup app GUID (`...4D20`) and the Setup app calls it
//! for the font/lang/background assets (`...4D01/02/03`).  The volume is
//! read-only, so `SetVolumeAttributes`, `SetInfo`, `WriteFile` and `EraseBlock`
//! return `EFI_UNSUPPORTED`.
//!
//! PI 1.7 layout (x86_64, all members naturally aligned):
//!
//! ```c
//! typedef struct _EFI_FIRMWARE_VOLUME2_PROTOCOL {
//!   EFI_FV_GET_ATTRIBUTES         GetVolumeAttributes; // +0x00
//!   EFI_FV_SET_ATTRIBUTES         SetVolumeAttributes; // +0x08
//!   EFI_FV_READ_FILE              ReadFile;            // +0x10
//!   EFI_FV_READ_SECTION           ReadSection;         // +0x18
//!   EFI_FV_WRITE_FILE             WriteFile;           // +0x20
//!   EFI_FV_GET_NEXT_FILE          GetNextFile;         // +0x28
//!   UINT32                        KeySize;             // +0x30
//!   EFI_HANDLE                    ParentHandle;        // +0x38
//!   EFI_FV_GET_INFO               GetInfo;             // +0x40
//!   EFI_FV_SET_INFO               SetInfo;             // +0x48
//! } EFI_FIRMWARE_VOLUME2_PROTOCOL;
//! ```
//!
//! `EFI_FV_ATTRIBUTES` is `UINT64`; `EFI_FV_FILE_ATTRIBUTES` and the
//! authentication status are `UINT32`.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};
use uefi::{Guid, Handle, Status};

use crate::fv04::{Fv04, SECTION_RAW};
use crate::platform;
use crate::{
    EFI_FIRMWARE_VOLUME2_PROTOCOL_GUID, KURISU_FV_INFO_GUID, KURISU_RUNTIME_FFS_GUID,
};

const EFI_FV_FILETYPE_ALL: u8 = 0x00;

/// Implementation-specific payload for `GetInfo(KURISU_FV_INFO_GUID)`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KurisuFvInfo {
    pub base: u64,
    pub length: u64,
    pub attributes: u64,
    pub header_length: u32,
    pub file_count: u32,
}

type GetVolumeAttributesFn =
    unsafe extern "efiapi" fn(*const EfiFirmwareVolume2Protocol, *mut u64) -> Status;
type SetVolumeAttributesFn =
    unsafe extern "efiapi" fn(*const EfiFirmwareVolume2Protocol, *mut u64) -> Status;
type ReadFileFn = unsafe extern "efiapi" fn(
    *const EfiFirmwareVolume2Protocol,
    *const Guid,
    *mut *mut u8,
    *mut usize,
    *mut u8,
    *mut u32,
    *mut u32,
) -> Status;
type ReadSectionFn = unsafe extern "efiapi" fn(
    *const EfiFirmwareVolume2Protocol,
    *const Guid,
    u8,
    usize,
    *mut *mut c_void,
    *mut usize,
    *mut u32,
) -> Status;
type WriteFileFn = unsafe extern "efiapi" fn(
    *const EfiFirmwareVolume2Protocol,
    u32,
    u32,
    *const c_void,
) -> Status;
type GetNextFileFn = unsafe extern "efiapi" fn(
    *const EfiFirmwareVolume2Protocol,
    *mut c_void,
    *mut u8,
    *mut Guid,
    *mut u32,
    *mut usize,
) -> Status;
type GetInfoFn = unsafe extern "efiapi" fn(
    *const EfiFirmwareVolume2Protocol,
    *const Guid,
    *mut usize,
    *mut c_void,
) -> Status;
type SetInfoFn = unsafe extern "efiapi" fn(
    *const EfiFirmwareVolume2Protocol,
    *const Guid,
    usize,
    *const c_void,
) -> Status;

#[repr(C)]
pub struct EfiFirmwareVolume2Protocol {
    get_volume_attributes: GetVolumeAttributesFn,
    set_volume_attributes: SetVolumeAttributesFn,
    read_file: ReadFileFn,
    read_section: ReadSectionFn,
    write_file: WriteFileFn,
    get_next_file: GetNextFileFn,
    key_size: u32,
    parent_handle: *mut c_void,
    get_info: GetInfoFn,
    set_info: SetInfoFn,
}

// Compile-time ABI guard against PI 1.7 `EFI_FIRMWARE_VOLUME2_PROTOCOL` on x86_64.
const _: () = {
    assert!(size_of::<EfiFirmwareVolume2Protocol>() == 0x50);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, get_volume_attributes) == 0x00);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, set_volume_attributes) == 0x08);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, read_file) == 0x10);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, read_section) == 0x18);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, write_file) == 0x20);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, get_next_file) == 0x28);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, key_size) == 0x30);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, parent_handle) == 0x38);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, get_info) == 0x40);
    assert!(offset_of!(EfiFirmwareVolume2Protocol, set_info) == 0x48);
};

static FV04_PTR: AtomicPtr<Fv04> = AtomicPtr::new(ptr::null_mut());

fn volume() -> Option<&'static Fv04> {
    let ptr = FV04_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: the pointer is a leaked Box created in `install`; it lives
        // until reset/power-off.
        Some(unsafe { &*ptr })
    }
}

/// Install the read-only FV2 protocol for `fv` on a new handle.
pub fn install(fv: Fv04) -> Result<Handle, Status> {
    let volume_ptr = Box::into_raw(Box::new(fv));
    // Ordered for visibility if a callback is entered on another processor.
    FV04_PTR.store(volume_ptr, Ordering::Release);

    // The vtable must remain valid for the rest of the boot; leak it.
    let protocol = Box::leak(Box::new(EfiFirmwareVolume2Protocol {
        get_volume_attributes,
        set_volume_attributes,
        read_file,
        read_section,
        write_file,
        get_next_file,
        key_size: 4, // GetNextFile keys are u32 indices.
        parent_handle: ptr::null_mut(),
        get_info,
        set_info,
    }));

    platform::install_protocol(
        None,
        &EFI_FIRMWARE_VOLUME2_PROTOCOL_GUID,
        protocol as *mut EfiFirmwareVolume2Protocol as *const c_void,
    )
}

unsafe extern "efiapi" fn get_volume_attributes(
    _this: *const EfiFirmwareVolume2Protocol,
    attributes: *mut u64,
) -> Status {
    if attributes.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let Some(fv) = volume() else {
        return Status::NOT_READY;
    };
    *attributes = fv.attr as u64;
    Status::SUCCESS
}

unsafe extern "efiapi" fn set_volume_attributes(
    _this: *const EfiFirmwareVolume2Protocol,
    _attributes: *mut u64,
) -> Status {
    // Read-only flash window: the PI spec requires EFI_UNSUPPORTED when the
    // attributes cannot be changed.
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn read_file(
    _this: *const EfiFirmwareVolume2Protocol,
    name_guid: *const Guid,
    buffer: *mut *mut u8,
    buffer_size: *mut usize,
    found_type: *mut u8,
    file_attributes: *mut u32,
    authentication_status: *mut u32,
) -> Status {
    if name_guid.is_null() || buffer_size.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if !authentication_status.is_null() {
        *authentication_status = 0;
    }

    let Some(fv) = volume() else {
        return Status::NOT_READY;
    };
    let Some(file) = fv.file(&*name_guid) else {
        return Status::NOT_FOUND;
    };

    // PI 1.7: ReadFile returns the file body without the FFS header.
    let data = fv.data();
    let body_start = file.off.saturating_add(file.hdr_len);
    let body_end = file.off.saturating_add(file.size);
    if body_start > body_end || body_end > data.len() {
        return Status::VOLUME_CORRUPTED;
    }
    let file_bytes = &data[body_start..body_end];

    if !found_type.is_null() {
        *found_type = file.typ;
    }
    if !file_attributes.is_null() {
        *file_attributes = 0;
    }

    // PI 1.7: Buffer == NULL queries size/type/attributes only.
    if buffer.is_null() {
        *buffer_size = file_bytes.len();
        return Status::SUCCESS;
    }

    let caller_buf = *buffer;
    if caller_buf.is_null() {
        let Some(pool) = platform::pool_copy(file_bytes) else {
            *buffer_size = 0;
            return Status::OUT_OF_RESOURCES;
        };
        *buffer = pool;
        *buffer_size = file_bytes.len();
        return Status::SUCCESS;
    }

    if *buffer_size < file_bytes.len() {
        *buffer_size = file_bytes.len();
        return Status::BUFFER_TOO_SMALL;
    }
    ptr::copy_nonoverlapping(file_bytes.as_ptr(), caller_buf, file_bytes.len());
    *buffer_size = file_bytes.len();
    Status::SUCCESS
}

unsafe extern "efiapi" fn read_section(
    _this: *const EfiFirmwareVolume2Protocol,
    name_guid: *const Guid,
    section_type: u8,
    section_instance: usize,
    buffer: *mut *mut c_void,
    buffer_size: *mut usize,
    authentication_status: *mut u32,
) -> Status {
    if name_guid.is_null() || buffer.is_null() || buffer_size.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if !authentication_status.is_null() {
        *authentication_status = 0;
    }

    let Some(fv) = volume() else {
        return Status::NOT_READY;
    };
    let Some(file) = fv.file(&*name_guid) else {
        return Status::NOT_FOUND;
    };
    let Some(section) = file
        .sections
        .iter()
        .filter(|section| section.typ == section_type)
        .nth(section_instance)
    else {
        return Status::NOT_FOUND;
    };

    let bytes = fv.section_bytes(section);
    let caller_buf = *buffer;
    if caller_buf.is_null() {
        let Some(pool) = platform::pool_copy(bytes) else {
            *buffer_size = 0;
            return Status::OUT_OF_RESOURCES;
        };
        *buffer = pool as *mut c_void;
        *buffer_size = bytes.len();
        return Status::SUCCESS;
    }

    if *buffer_size < bytes.len() {
        *buffer_size = bytes.len();
        return Status::BUFFER_TOO_SMALL;
    }
    ptr::copy_nonoverlapping(bytes.as_ptr(), caller_buf as *mut u8, bytes.len());
    *buffer_size = bytes.len();
    Status::SUCCESS
}

unsafe extern "efiapi" fn get_next_file(
    _this: *const EfiFirmwareVolume2Protocol,
    key: *mut c_void,
    file_type: *mut u8,
    name_guid: *mut Guid,
    attributes: *mut u32,
    size: *mut usize,
) -> Status {
    if key.is_null() || file_type.is_null() || name_guid.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let Some(fv) = volume() else {
        return Status::NOT_READY;
    };

    // Key format is implementation-specific: a 4-byte LE index starting at 0.
    let mut index = ptr::read_unaligned(key as *const u32) as usize;
    let wanted_type = *file_type;

    while let Some(file) = fv.files.get(index) {
        index = index.saturating_add(1);
        // Hide KurisuRuntimeDxe from FV2 enumeration so DxeCore's
        // FwVolEventProtocolNotify does not dispatch it a second time after
        // KurisuLoaderDxe already starts it directly.
        if file.guid == KURISU_RUNTIME_FFS_GUID {
            continue;
        }
        if wanted_type != EFI_FV_FILETYPE_ALL && file.typ != wanted_type {
            continue;
        }
        *file_type = file.typ;
        ptr::write(name_guid, file.guid);
        if !attributes.is_null() {
            *attributes = 0;
        }
        if !size.is_null() {
            *size = file.size.saturating_sub(file.hdr_len);
        }
        ptr::write_unaligned(key as *mut u32, index as u32);
        return Status::SUCCESS;
    }

    ptr::write_unaligned(key as *mut u32, index as u32);
    Status::NOT_FOUND
}

unsafe extern "efiapi" fn get_info(
    _this: *const EfiFirmwareVolume2Protocol,
    information_type: *const Guid,
    buffer_size: *mut usize,
    buffer: *mut c_void,
) -> Status {
    if information_type.is_null() || buffer_size.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if *information_type != KURISU_FV_INFO_GUID {
        return Status::UNSUPPORTED;
    }

    let required = size_of::<KurisuFvInfo>();
    if buffer.is_null() || *buffer_size < required {
        *buffer_size = required;
        return Status::BUFFER_TOO_SMALL;
    }

    let Some(fv) = volume() else {
        return Status::NOT_READY;
    };
    let info = KurisuFvInfo {
        base: fv.base as u64,
        length: fv.len as u64,
        attributes: fv.attr as u64,
        header_length: fv.hdr_len as u32,
        file_count: fv.files.len() as u32,
    };
    ptr::write_unaligned(buffer as *mut KurisuFvInfo, info);
    *buffer_size = required;
    Status::SUCCESS
}

unsafe extern "efiapi" fn set_info(
    _this: *const EfiFirmwareVolume2Protocol,
    _information_type: *const Guid,
    _buffer_size: usize,
    _buffer: *const c_void,
) -> Status {
    Status::UNSUPPORTED
}

unsafe extern "efiapi" fn write_file(
    _this: *const EfiFirmwareVolume2Protocol,
    _number_of_files: u32,
    _write_policy: u32,
    _file_data: *const c_void,
) -> Status {
    Status::UNSUPPORTED
}

/// Helper for the runtime: copy a RAW section out of the installed volume.
pub fn read_raw_section(file_guid: &Guid) -> Option<alloc::vec::Vec<u8>> {
    let fv = volume()?;
    let file = fv.file(file_guid)?;
    let section = file.section(SECTION_RAW)?;
    Some(fv.section_bytes(section).to_vec())
}
