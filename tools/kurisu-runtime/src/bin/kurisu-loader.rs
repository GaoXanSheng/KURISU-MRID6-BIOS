//! `KurisuLoaderDxe` — early DXE driver that exposes FV04 and starts the
//! recovery runtime.
//!
//! This module lives in the vendor FV1 as a single DRIVER FFS
//! (`7A1F4B20-...-10C9E3B74D11`).  If FV04 is absent or invalid it returns
//! `EFI_SUCCESS` without touching anything, so an official image still boots
//! exactly as before.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use core::ffi::c_void;
use kurisu_runtime::fv04::Fv04;
use kurisu_runtime::load;
use kurisu_runtime::{fv2, platform};
use kurisu_runtime::{
    KurisuFvProtocol, FV04_BASE, FV04_LEN, KURISU_FV_PROTOCOL_GUID, KURISU_RUNTIME_FFS_GUID,
};
use uefi::prelude::*;

#[entry]
fn main() -> Status {
    let _ = uefi::helpers::init();

    let fv = match Fv04::parse(FV04_BASE, FV04_LEN) {
        Ok(fv) => fv,
        Err(err) => {
            // No FV04 (official image) or an invalid build: leave boot alone.
            platform::log(format_args!("KurisuLoader: FV04 unavailable: {}", err));
            return Status::SUCCESS;
        }
    };

    // Copy the runtime PE32 before moving the parsed volume into the global
    // FV2 protocol context.  A missing runtime must not prevent FrontPage from
    // seeing the Setup app, so keep going and only skip the StartImage step.
    // Note: fv2::get_next_file hides KURISU_RUNTIME_FFS_GUID so DxeCore's
    // FwVolEventProtocolNotify will not dispatch it a second time.
    let runtime_image = match fv.pe32(&KURISU_RUNTIME_FFS_GUID) {
        Some(image) => Some(image.to_vec()),
        None => {
            platform::log(format_args!(
                "KurisuLoader: KurisuRuntimeDxe FFS ...4D10 has no PE32 section"
            ));
            None
        }
    };

    if let Err(status) = fv2::install(fv) {
        platform::log(format_args!(
            "KurisuLoader: InstallProtocol(FV2) failed: 0x{:X}",
            status.0
        ));
        return Status::SUCCESS;
    }

    // Publish the location so the runtime can find FV04 without hard-coding the
    // physical address (it still falls back to FV04_BASE).
    let protocol = Box::leak(Box::new(KurisuFvProtocol {
        base: FV04_BASE as u64,
        length: FV04_LEN as u64,
        version: 1,
    }));
    if let Err(status) = platform::install_protocol(
        None,
        &KURISU_FV_PROTOCOL_GUID,
        protocol as *mut KurisuFvProtocol as *const c_void,
    ) {
        platform::log(format_args!(
            "KurisuLoader: InstallProtocol(KurisuFv) failed: 0x{:X}",
            status.0
        ));
        // FV2 is still installed; continue and start the runtime.
    }

    if let Some(runtime_image) = runtime_image.as_deref() {
        match load::load_and_start(runtime_image) {
            Ok(_) => {}
            Err(status) => platform::log(format_args!(
                "KurisuLoader: LoadImage/StartImage(KurisuRuntimeDxe) failed: 0x{:X}",
                status.0
            )),
        }
    }

    Status::SUCCESS
}
