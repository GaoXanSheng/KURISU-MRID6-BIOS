//! One-key fallback to the vendor Insyde H2O Setup UI.
//!
//! Protocol sequence verified by disassembling original `SetupUtilityApp.efi`
//! (`3935b0a1-a182-4887-bc56-675528e78877`, `.text` 0x10d8..0x1360):
//!
//! 1. Install `gEfiSetupUtilityApplicationProtocolGuid` (`e7a97370-00ff-4bba-bba0-d0bc200cce98`)
//!    with `VfrDriverState = 0` (InitializeSetupUtility) to notify Insyde Setup backends.
//! 2. Primary path: Locate `gH2OFormBrowserProtocolGuid` (`e1c17f13-ba6b-42e5-985a-b4187ca01a3f`)
//!    and `gEfiFormBrowser2ProtocolGuid` (`b9d4c360-bcfb-4f9b-9298-53c136982258`), collect all
//!    `EFI_HII_PACKAGE_FORMS` handles via `EFI_HII_DATABASE_PROTOCOL`, and invoke:
//!      `FormBrowser2->SendForm(this, handles, count, &ZERO_GUID, 1, NULL, &action_request)`
//!    If `action_request == EFI_BROWSER_ACTION_REQUEST_RESET (1)`, perform a cold reset.
//! 3. Secondary path (if FormBrowser2 / HII handles are unavailable): Locate
//!    `gEfiSetupUtilityProtocolGuid` (`fe3542fe-c1d3-4ef8-657c-8048606ff670`) and call
//!    `SetupUtility->StartEntry(this)` (vtable offset +0x08).
//! 4. On exit, set `VfrDriverState = 1` (ShutdownSetupUtility), reinstall & uninstall
//!    `gEfiSetupUtilityApplicationProtocolGuid`.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use uefi::runtime::ResetType;
use uefi::{guid, Guid, Handle, Status};

use crate::hii::{list_package_lists, locate_hii_database, EfiHiiHandle, EFI_HII_PACKAGE_FORMS};

pub const EFI_FORM_BROWSER2_PROTOCOL_GUID: Guid = guid!("b9d4c360-bcfb-4f9b-9298-53c136982258");
pub const H2O_FORM_BROWSER_PROTOCOL_GUID: Guid = guid!("e1c17f13-ba6b-42e5-985a-b4187ca01a3f");
pub const EFI_SETUP_UTILITY_PROTOCOL_GUID: Guid = guid!("fe3542fe-c1d3-4ef8-657c-8048606ff670");
pub const EFI_SETUP_UTILITY_APPLICATION_PROTOCOL_GUID: Guid =
    guid!("e7a97370-00ff-4bba-bba0-d0bc200cce98");

const ZERO_GUID: Guid = guid!("00000000-0000-0000-0000-000000000000");
const EFI_BROWSER_ACTION_REQUEST_RESET: usize = 1;

#[repr(C)]
struct EfiSetupUtilityApplicationProtocol {
    vfr_driver_state: u32,
}

type SendFormFn = unsafe extern "efiapi" fn(
    this: *const EfiFormBrowser2Protocol,
    handles: *const EfiHiiHandle,
    handle_count: usize,
    form_set_guid: *const Guid,
    form_id: u16,
    screen_dimensions: *const c_void,
    action_request: *mut usize,
) -> Status;

#[repr(C)]
struct EfiFormBrowser2Protocol {
    send_form: SendFormFn,
}

type SetupUtilityStartEntryFn =
    unsafe extern "efiapi" fn(this: *const EfiSetupUtilityProtocol) -> Status;

#[repr(C)]
struct EfiSetupUtilityProtocol {
    _unused_or_do_first: *const c_void,
    start_entry: Option<SetupUtilityStartEntryFn>,
}

#[derive(Clone, Copy, Debug)]
pub struct FallbackError {
    pub stage: &'static str,
    pub status: Status,
}

fn locate_raw_protocol(protocol_guid: &Guid) -> Result<*mut c_void, Status> {
    let st = uefi::table::system_table_raw().ok_or(Status::NOT_READY)?;
    let bs = unsafe { (*st.as_ptr()).boot_services };
    if bs.is_null() {
        return Err(Status::NOT_READY);
    }
    let mut iface: *mut c_void = ptr::null_mut();
    let status = unsafe {
        ((*bs).locate_protocol)(
            protocol_guid as *const Guid as *const _,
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
    Ok(iface)
}

/// RAII guard that announces Setup entry (`vfr_driver_state = 0`) and cleanly notifies
/// shutdown (`vfr_driver_state = 1`) on drop, matching original `SetupUtilityApp.efi`.
struct SetupAppProtocolGuard {
    handle: *mut c_void,
    proto: *mut EfiSetupUtilityApplicationProtocol,
    installed: bool,
}

impl SetupAppProtocolGuard {
    fn install() -> Self {
        let mut guard = Self {
            handle: ptr::null_mut(),
            proto: ptr::null_mut(),
            installed: false,
        };
        // Skip if already installed (prevents re-entrancy failure on non-Insyde OVMF).
        if locate_raw_protocol(&EFI_SETUP_UTILITY_APPLICATION_PROTOCOL_GUID).is_ok() {
            return guard;
        }
        let Some(st) = uefi::table::system_table_raw() else {
            return guard;
        };
        let bs = unsafe { (*st.as_ptr()).boot_services };
        if bs.is_null() {
            return guard;
        }
        let boxed = alloc::boxed::Box::new(EfiSetupUtilityApplicationProtocol {
            vfr_driver_state: 0,
        });
        let raw_proto = alloc::boxed::Box::into_raw(boxed);
        let status = unsafe {
            ((*bs).install_protocol_interface)(
                &mut guard.handle,
                &EFI_SETUP_UTILITY_APPLICATION_PROTOCOL_GUID as *const Guid as *const _,
                uefi_raw::table::boot::InterfaceType::NATIVE_INTERFACE,
                raw_proto as *mut c_void,
            )
        };
        if status == Status::SUCCESS {
            guard.proto = raw_proto;
            guard.installed = true;
        } else {
            unsafe {
                drop(alloc::boxed::Box::from_raw(raw_proto));
            }
        }
        guard
    }
}

impl Drop for SetupAppProtocolGuard {
    fn drop(&mut self) {
        if !self.installed || self.proto.is_null() {
            return;
        }
        if let Some(st) = uefi::table::system_table_raw() {
            let bs = unsafe { (*st.as_ptr()).boot_services };
            if !bs.is_null() {
                unsafe {
                    (*self.proto).vfr_driver_state = 1;
                    let _ = ((*bs).reinstall_protocol_interface)(
                        self.handle,
                        &EFI_SETUP_UTILITY_APPLICATION_PROTOCOL_GUID as *const Guid as *const _,
                        self.proto as *mut c_void,
                        self.proto as *mut c_void,
                    );
                    let _ = ((*bs).uninstall_protocol_interface)(
                        self.handle,
                        &EFI_SETUP_UTILITY_APPLICATION_PROTOCOL_GUID as *const Guid as *const _,
                        self.proto as *mut c_void,
                    );
                }
            }
        }
        unsafe {
            drop(alloc::boxed::Box::from_raw(self.proto));
        }
        self.proto = ptr::null_mut();
        self.installed = false;
    }
}

/// Launches the vendor Setup UI, returning `Ok(())` once the user exits it,
/// or `Err(FallbackError)` without hanging if protocols are unavailable.
pub fn launch_vendor_setup() -> Result<(), FallbackError> {
    launch_vendor_formset(ZERO_GUID)
}

/// Launches a specific vendor FormSet GUID (or `ZERO_GUID` for full Setup) via FormBrowser2.
pub fn launch_vendor_formset(target_guid: Guid) -> Result<(), FallbackError> {
    let _guard = SetupAppProtocolGuard::install();

    // Try primary FormBrowser2 path first.
    let handles: Vec<EfiHiiHandle> = match locate_hii_database() {
        Ok(db) => list_package_lists(db, EFI_HII_PACKAGE_FORMS).unwrap_or_default(),
        Err(_) => Vec::new(),
    };

    if !handles.is_empty() {
        let _has_h2o = locate_raw_protocol(&H2O_FORM_BROWSER_PROTOCOL_GUID).is_ok();

        if let Ok(fb2_ptr) = locate_raw_protocol(&EFI_FORM_BROWSER2_PROTOCOL_GUID) {
            let fb2 = fb2_ptr as *const EfiFormBrowser2Protocol;
            let mut action_request: usize = 0;
            let status = unsafe {
                ((*fb2).send_form)(
                    fb2,
                    handles.as_ptr(),
                    handles.len(),
                    &target_guid,
                    0,
                    ptr::null(),
                    &mut action_request,
                )
            };

            if action_request == EFI_BROWSER_ACTION_REQUEST_RESET {
                uefi::runtime::reset(ResetType::COLD, Status::SUCCESS, None);
            }

            if status == Status::SUCCESS {
                return Ok(());
            }

            if target_guid == ZERO_GUID && try_setup_utility_start_entry().is_ok() {
                return Ok(());
            }
            return Err(FallbackError {
                stage: "FormBrowser2::SendForm",
                status,
            });
        }
    }

    try_setup_utility_start_entry()
}

fn try_setup_utility_start_entry() -> Result<(), FallbackError> {
    let su_ptr = locate_raw_protocol(&EFI_SETUP_UTILITY_PROTOCOL_GUID).map_err(|status| {
        FallbackError {
            stage: "LocateProtocol(FormBrowser2 & SetupUtility)",
            status,
        }
    })?;
    let su = su_ptr as *const EfiSetupUtilityProtocol;
    let start_entry = unsafe { (*su).start_entry }.ok_or(FallbackError {
        stage: "SetupUtility::StartEntry(null)",
        status: Status::UNSUPPORTED,
    })?;
    let status = unsafe { start_entry(su) };
    if status == Status::SUCCESS {
        Ok(())
    } else {
        Err(FallbackError {
            stage: "SetupUtility::StartEntry",
            status,
        })
    }
}

#[allow(dead_code)]
fn _assert_handle_size(_h: Handle) {}
