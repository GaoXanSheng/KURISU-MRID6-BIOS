//! Minimal raw boot-services helpers.
//!
//! The FV2 protocol vtable cannot use high-level wrappers (the callbacks only
//! receive a raw `This` pointer), so pool and protocol installation are done
//! through the raw table exactly like `tools/kurisu-setup/src/fallback.rs`.

use alloc::string::String;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;
use uefi::table::system_table_raw;
use uefi::{CString16, Guid, Handle, Status};
use uefi_raw::table::boot::{BootServices, MemoryType};
use uefi_raw::table::Header as EfiTableHeader;

use crate::EFI_DXE_SERVICES_TABLE_GUID;

// PI 1.7 DXE Services Table signature ("DXE_SERV", little-endian).
const DXE_SERVICES_SIGNATURE: u64 = 0x5652_4553_5F45_5844;
// UEFI 2.10 §7.2 EFI_MEMORY_RP (read-protected).
const EFI_MEMORY_RP: u64 = 0x0000_0000_0000_2000;
// PI 1.7 EFI_GCD_MEMORY_TYPE readable types.
const EFI_GCD_MEMORY_TYPE_RESERVED: u32 = 1;
const EFI_GCD_MEMORY_TYPE_SYSTEM_MEMORY: u32 = 2;
const EFI_GCD_MEMORY_TYPE_MMIO: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct EfiGcdMemorySpaceDescriptor {
    base_address: u64,
    length: u64,
    capabilities: u64,
    attributes: u64,
    gcd_memory_type: u32,
    image_handle: *mut c_void,
    device_handle: *mut c_void,
}

type GetMemorySpaceDescriptorFn =
    unsafe extern "efiapi" fn(u64, *mut EfiGcdMemorySpaceDescriptor) -> Status;

/// Partial PI 1.7 `DXE_SERVICES` layout up to `GetMemorySpaceDescriptor`.
#[repr(C)]
struct DxeServicesPartial {
    hdr: EfiTableHeader,
    _add_memory_space: *const c_void,
    _allocate_memory_space: *const c_void,
    _free_memory_space: *const c_void,
    _remove_memory_space: *const c_void,
    get_memory_space_descriptor: Option<GetMemorySpaceDescriptorFn>,
}

const _: () = {
    assert!(size_of::<EfiTableHeader>() == 0x18);
    assert!(size_of::<EfiGcdMemorySpaceDescriptor>() == 0x38);
    assert!(offset_of!(EfiGcdMemorySpaceDescriptor, base_address) == 0x00);
    assert!(offset_of!(EfiGcdMemorySpaceDescriptor, length) == 0x08);
    assert!(offset_of!(EfiGcdMemorySpaceDescriptor, capabilities) == 0x10);
    assert!(offset_of!(EfiGcdMemorySpaceDescriptor, attributes) == 0x18);
    assert!(offset_of!(EfiGcdMemorySpaceDescriptor, gcd_memory_type) == 0x20);
    assert!(offset_of!(EfiGcdMemorySpaceDescriptor, image_handle) == 0x28);
    assert!(offset_of!(EfiGcdMemorySpaceDescriptor, device_handle) == 0x30);
    assert!(offset_of!(DxeServicesPartial, get_memory_space_descriptor) == 0x38);
};

fn find_dxe_services() -> Option<&'static DxeServicesPartial> {
    let st = system_table_raw()?;
    let (count, tables) = unsafe {
        let st_ref = st.as_ref();
        (st_ref.number_of_configuration_table_entries, st_ref.configuration_table)
    };
    if tables.is_null() || count == 0 {
        return None;
    }
    let slice = unsafe { core::slice::from_raw_parts(tables, count) };
    let target = EFI_DXE_SERVICES_TABLE_GUID.to_bytes();
    for entry in slice {
        if entry.vendor_guid.to_bytes() == target && !entry.vendor_table.is_null() {
            let ds = unsafe { &*(entry.vendor_table as *const DxeServicesPartial) };
            if ds.hdr.signature == DXE_SERVICES_SIGNATURE
                && (ds.hdr.size as usize) >= size_of::<DxeServicesPartial>()
            {
                return Some(ds);
            }
        }
    }
    None
}

/// Verify via PI 1.7 `DXE_SERVICES.GetMemorySpaceDescriptor` that every byte of
/// `[base, base + len)` is backed by a readable GCD memory region
/// (Reserved / SystemMemory / MemoryMappedIo) without `EFI_MEMORY_RP`.
///
/// Fails closed (`false`) if `DXE_SERVICES` is absent or any sub-range is
/// `NonExistent`, `Unaccepted`, or read-protected, so the caller can skip FV04
/// instead of faulting on an unmapped physical window.
pub fn is_mmio_readable(base: usize, len: usize) -> bool {
    let Some(end) = (base as u64).checked_add(len as u64) else {
        return false;
    };
    if len == 0 {
        return false;
    }
    let Some(ds) = find_dxe_services() else {
        return false;
    };
    let Some(get_desc) = ds.get_memory_space_descriptor else {
        return false;
    };

    let mut cursor = base as u64;
    // Cap iterations to prevent an infinite loop on malformed firmware tables.
    for _ in 0..256 {
        if cursor >= end {
            return true;
        }
        let mut desc = EfiGcdMemorySpaceDescriptor {
            base_address: 0,
            length: 0,
            capabilities: 0,
            attributes: 0,
            gcd_memory_type: 0,
            image_handle: ptr::null_mut(),
            device_handle: ptr::null_mut(),
        };
        let status = unsafe { get_desc(cursor, &mut desc) };
        if status != Status::SUCCESS || desc.length == 0 {
            return false;
        }
        let readable_type = matches!(
            desc.gcd_memory_type,
            EFI_GCD_MEMORY_TYPE_RESERVED
                | EFI_GCD_MEMORY_TYPE_SYSTEM_MEMORY
                | EFI_GCD_MEMORY_TYPE_MMIO
        );
        if !readable_type || (desc.attributes & EFI_MEMORY_RP) != 0 {
            return false;
        }
        let Some(desc_end) = desc.base_address.checked_add(desc.length) else {
            return false;
        };
        if cursor < desc.base_address || desc_end <= cursor {
            return false;
        }
        cursor = desc_end;
    }
    cursor >= end
}

/// Borrow the raw boot-services table.
pub fn boot_services() -> Option<&'static BootServices> {
    let st = system_table_raw()?;
    let bs = unsafe { (*st.as_ptr()).boot_services };
    if bs.is_null() {
        None
    } else {
        Some(unsafe { &*bs })
    }
}

/// Allocate `size` bytes of loader data.  The caller owns the buffer and must
/// return it with `free_pool`.
pub fn allocate_pool(size: usize) -> Option<*mut u8> {
    let bs = boot_services()?;
    let mut buffer: *mut u8 = ptr::null_mut();
    let status = unsafe {
        (bs.allocate_pool)(MemoryType::LOADER_DATA, size.max(1), &mut buffer)
    };
    if status == Status::SUCCESS && !buffer.is_null() {
        Some(buffer)
    } else {
        None
    }
}

/// Free a buffer returned by [`allocate_pool`].
pub fn free_pool(buffer: *mut u8) {
    if buffer.is_null() {
        return;
    }
    if let Some(bs) = boot_services() {
        let _ = unsafe { (bs.free_pool)(buffer) };
    }
}

/// `LocateProtocol` on the raw table.
pub fn locate_protocol_raw(protocol: &Guid) -> Option<*mut c_void> {
    let bs = boot_services()?;
    let mut interface: *mut c_void = ptr::null_mut();
    let status = unsafe {
        (bs.locate_protocol)(
            protocol as *const Guid as *const _,
            ptr::null_mut(),
            &mut interface,
        )
    };
    if status == Status::SUCCESS && !interface.is_null() {
        Some(interface)
    } else {
        None
    }
}

/// Install a protocol interface on a new handle (or `handle` when supplied).
pub fn install_protocol(
    handle: Option<Handle>,
    protocol: &Guid,
    interface: *const c_void,
) -> Result<Handle, Status> {
    unsafe { uefi::boot::install_protocol_interface(handle, protocol, interface) }
        .map_err(|err| err.status())
}

/// Copy bytes into a firmware pool allocation.
pub fn pool_copy(bytes: &[u8]) -> Option<*mut u8> {
    let buffer = allocate_pool(bytes.len())?;
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len());
    }
    Some(buffer)
}

// ---------------------------------------------------------------------------
// ConOut logging.  Only errors are printed by the loader; the runtime uses the
// same helper for its confirmation page.
// ---------------------------------------------------------------------------

pub fn conout(text: &str) {
    let Ok(string) = CString16::try_from(text) else {
        return;
    };
    uefi::system::with_stdout(|out| {
        let _ = out.output_string(&string);
    });
}

pub fn conout_line(text: &str) {
    conout(text);
    conout("\r\n");
}

/// `format_args!` logging without pulling in `uefi::println!`.
pub fn log(args: core::fmt::Arguments<'_>) {
    let text: String = alloc::fmt::format(args);
    conout_line(&text);
}
