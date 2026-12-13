//! `KurisuRuntimeDxe` — boot-time recovery helper.
//!
//! This driver is loaded from FV04 by `KurisuLoaderDxe`.  It deliberately does
//! **not** touch SPI:
//!
//! 1. at `EFI_EVENT_GROUP_READY_TO_BOOT` it scans SimpleFileSystem handles for
//!    a FAT32 root containing `\Crisis.BIN`;
//! 2. it validates the file shape (32 MiB raw payload or one of the two known
//!    wrapper sizes with the `$_IFLASH_BIOSCER` trailer);
//! 3. it asks for confirmation on ConOut/ConIn (F10/Enter = proceed,
//!    ESC = skip), unless `KurisuRecoveryRequested` is present;
//! 4. it writes `SecureFlashCertData` / `SecureFlashSetupMode`, sets the file
//!    capsule delivery indication when supported, and resets so the vendor
//!    boot block / BDS recovery path can consume the file.
//!
//! The Fn+B path is a best-effort DXE-side hook: on many Insyde builds Fn is
//! consumed by the EC and never appears as a normal key.  If
//! `EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL` or the configured key is unavailable,
//! this driver returns success and the native boot-block Fn+B handler remains
//! the fallback.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use core::ffi::c_void;
use core::mem::{offset_of, size_of};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU16, AtomicU32, Ordering};
use core::time::Duration;
use kurisu_runtime::fv04::{Fv04, FV_SIGNATURE, SECTION_RAW};
use kurisu_runtime::platform;
use kurisu_runtime::{
    KurisuFvProtocol, EFI_EVENT_GROUP_READY_TO_BOOT_GUID, EFI_GLOBAL_VARIABLE_GUID,
    EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED,
    EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL_GUID, FV04_BASE, FV04_LEN, KURISU_ESL_FFS_GUID,
    KURISU_FV_PROTOCOL_GUID, KURISU_NVRAM_GUID, SECUREFLASH_VENDOR_GUID,
};
use uefi::boot::{self, EventType, Tpl};
use uefi::prelude::*;
use uefi::proto::console::text::{Key, ScanCode};
use uefi::proto::media::block::BlockIO;
use uefi::proto::media::file::{
    Directory, File, FileAttribute, FileInfo, FileMode, RegularFile,
};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::runtime::{self, ResetType, VariableAttributes, VariableVendor};
use uefi::{CString16, Event, Guid, Handle, Status};

// Crisis.BIN shapes:
// - RAW_IMAGE_SIZE (32 MiB): bare SPI payload (must contain `_FVH` at FV0 +0x28).
// - Wrapper capsule: 32 MiB payload + Insyde wrapper/certificate envelope
//   containing the `$_IFLASH_BIOSCER` signature trailer near the end.
const RAW_IMAGE_SIZE: u64 = 0x0200_0000;
const RAW_FV0_SIG_OFF: u64 = 0x0100_0028;
const WRAPPER_MIN_SIZE: u64 = RAW_IMAGE_SIZE + 0x1000;
const WRAPPER_MAX_SIZE: u64 = RAW_IMAGE_SIZE + 0x0040_0000;
const TRAILER: &[u8] = b"$_IFLASH_BIOSCER";
// EFI_SIGNATURE_LIST (28B) + SignatureOwner GUID (16B) precede the X.509 DER cert.
const ESL_X509_CERT_OFFSET: usize = 28 + 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CrisisKind {
    RawPayload,
    SelfSignedWrapper,
    VendorWrapper,
}

// Blind-flash key configuration.  NVRAM variable `KurisuBlindFlashKey`
// (GUID ...4D13) layout:
//   u16 scan_code, u16 unicode_char, u32 key_shift_state   (8 bytes, LE)
//
// Fn is normally consumed by the EC and never appears as a standard
// EFI_INPUT_KEY, so there is no reliable default.  Keep the DXE hook disabled
// until a real scan-code pair has been calibrated on the target machine; the
// boot block's native hotkey (if the ODM provides one) remains independent.
const BLIND_KEY_DEFAULT_SCAN: u16 = 0;
const BLIND_KEY_DEFAULT_CHAR: u16 = 0;
const BLIND_KEY_DEFAULT_SHIFT: u32 = 0;

static BLIND_SCAN: AtomicU16 = AtomicU16::new(BLIND_KEY_DEFAULT_SCAN);
static BLIND_CHAR: AtomicU16 = AtomicU16::new(BLIND_KEY_DEFAULT_CHAR);
static BLIND_SHIFT: AtomicU32 = AtomicU32::new(BLIND_KEY_DEFAULT_SHIFT);
static BLIND_REGISTERED: AtomicBool = AtomicBool::new(false);
static BLIND_NOTIFY_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

#[entry]
fn main() -> Status {
    let _ = uefi::helpers::init();

    register_ready_to_boot();
    register_blind_flash_key();

    Status::SUCCESS
}

// ---------------------------------------------------------------------------
// ReadyToBoot
// ---------------------------------------------------------------------------

fn register_ready_to_boot() {
    // EFI_EVENT_GROUP_READY_TO_BOOT is the EDK2 event group
    // 7CE88FB3-4BD7-4679-87A8-A8D8DEE50D2B.  Per UEFI 2.10 §7.1 / EDK2
    // CoreCreateEventInternal, EVT_NOTIFY_SIGNAL requires TPL_CALLBACK or
    // TPL_NOTIFY (TPL_APPLICATION returns EFI_INVALID_PARAMETER).
    let event = unsafe {
        boot::create_event_ex(
            EventType::NOTIFY_SIGNAL,
            Tpl::CALLBACK,
            Some(ready_to_boot_notify),
            None,
            Some(&EFI_EVENT_GROUP_READY_TO_BOOT_GUID),
        )
    };

    match event {
        Ok(event) => {
            // Keep the event alive for the rest of boot.  Event is an opaque
            // handle wrapper; forgetting it prevents any drop-side cleanup.
            core::mem::forget(event);
        }
        Err(err) => platform::log(format_args!(
            "KurisuRuntime: CreateEventEx(ReadyToBoot) failed: 0x{:X}",
            err.status().0
        )),
    }
}

unsafe extern "efiapi" fn ready_to_boot_notify(
    _event: Event,
    _context: Option<core::ptr::NonNull<c_void>>,
) {
    on_ready_to_boot();
}

fn on_ready_to_boot() {
    let skip_confirmation = variable_exists("KurisuRecoveryRequested", KURISU_NVRAM_GUID);
    if skip_confirmation {
        // Clear the one-shot request immediately so a failed or unconsumed
        // recovery handoff can never trap the machine in an infinite cold-reset loop.
        let _ = delete_variable("KurisuRecoveryRequested", KURISU_NVRAM_GUID);
        platform::conout_line("KurisuRuntime: KurisuRecoveryRequested set (cleared), skipping confirmation.");
    }

    let handles = match boot::find_handles::<SimpleFileSystem>() {
        Ok(handles) => handles,
        Err(err) => {
            platform::log(format_args!(
                "KurisuRuntime: no SimpleFileSystem handles: 0x{:X}",
                err.status().0
            ));
            return;
        }
    };

    for (index, handle) in handles.iter().enumerate() {
        let Some((size, mut file)) = open_crisis(*handle) else {
            continue;
        };

        platform::log(format_args!(
            "KurisuRuntime: found \\Crisis.BIN on volume {} ({} bytes)",
            index, size
        ));

        let Some(kind) = validate_crisis_file(&mut file, size) else {
            platform::conout_line("KurisuRuntime: Crisis.BIN structure is not recognized; skipped.");
            continue;
        };

        if !skip_confirmation && !confirm(index, size) {
            platform::conout_line("KurisuRuntime: recovery skipped by user.");
            return;
        }

        if !handoff(kind) {
            platform::conout_line("KurisuRuntime: handoff variables could not be written.");
            return;
        }

        // No SPI write here.  The vendor boot block / BDS recovery path is
        // expected to pick up the SecureFlash variables and perform the actual
        // flash after reset.  This exact flag sequence must be validated on
        // hardware.
        platform::conout_line("KurisuRuntime: resetting for SecureFlash recovery.");
        runtime::reset(ResetType::COLD, Status::SUCCESS, None);
        return;
    }

    platform::conout_line("KurisuRuntime: no FAT32 volume with \\Crisis.BIN.");
}

// ---------------------------------------------------------------------------
// File-system discovery and validation
// ---------------------------------------------------------------------------

fn open_crisis(handle: Handle) -> Option<(u64, RegularFile)> {
    if !is_fat32(handle) {
        return None;
    }

    // Use GetProtocol rather than Exclusive so we never contend with BDS or
    // another driver holding SimpleFileSystem on the same handle.
    let mut fs = unsafe {
        boot::open_protocol::<SimpleFileSystem>(
            boot::OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            boot::OpenProtocolAttributes::GetProtocol,
        )
    }
    .ok()?;
    let mut root = fs.open_volume().ok()?;
    let mut file = open_case_insensitive(&mut root, "crisis.bin")?;
    let info = file.get_boxed_info::<FileInfo>().ok()?;
    Some((info.file_size(), file))
}

/// Verify FAT32 by reading LBA 0 through BlockIO.
fn is_fat32(handle: Handle) -> bool {
    // Do not open BlockIO exclusively: the SimpleFileSystem driver normally
    // owns it with BY_DRIVER.  GET_PROTOCOL is enough for a read-only peek.
    let block = unsafe {
        boot::open_protocol::<BlockIO>(
            boot::OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            boot::OpenProtocolAttributes::GetProtocol,
        )
    };
    let Ok(mut block) = block else {
        return false;
    };
    let media_id = block.media().media_id();
    let block_size = block.media().block_size() as usize;
    if block_size < 512 {
        return false;
    }

    let mut sector = vec![0u8; block_size];
    if block.read_blocks(media_id, 0, &mut sector).is_err() {
        return false;
    }

    if sector.len() < 512 || sector[510] != 0x55 || sector[511] != 0xAA {
        return false;
    }
    if &sector[0x52..0x57] != b"FAT32" {
        return false;
    }

    let fat_size_32 = u32::from_le_bytes([sector[0x24], sector[0x25], sector[0x26], sector[0x27]]);
    let root_cluster =
        u32::from_le_bytes([sector[0x2C], sector[0x2D], sector[0x2E], sector[0x2F]]);
    let bytes_per_sector = u16::from_le_bytes([sector[0x0B], sector[0x0C]]);

    fat_size_32 != 0
        && root_cluster >= 2
        && bytes_per_sector.is_power_of_two()
        && (512..=4096).contains(&bytes_per_sector)
}

fn open_case_insensitive(root: &mut Directory, wanted: &str) -> Option<RegularFile> {
    // Fast path: the normal on-disk spelling.
    if let Ok(exact) = CString16::try_from("\\Crisis.BIN") {
        if let Ok(handle) = root.open(&exact, FileMode::Read, FileAttribute::empty()) {
            if let Some(file) = handle.into_regular_file() {
                return Some(file);
            }
        }
    }

    // Slow path: enumerate and compare ASCII case-insensitively.
    root.reset_entry_readout().ok()?;
    loop {
        let info = root.read_entry_boxed().ok()??;
        if eq_ascii_ignore_case(info.file_name().to_u16_slice(), wanted) {
            let handle = root
                .open(info.file_name(), FileMode::Read, FileAttribute::empty())
                .ok()?;
            return handle.into_regular_file();
        }
    }
}

fn eq_ascii_ignore_case(name: &[u16], wanted: &str) -> bool {
    let mut chars = wanted.bytes();
    for &unit in name {
        if unit > 0x7F {
            return false;
        }
        let Some(expected) = chars.next() else {
            return false;
        };
        if (unit as u8).to_ascii_lowercase() != expected.to_ascii_lowercase() {
            return false;
        }
    }
    chars.next().is_none()
}

fn validate_crisis_file(file: &mut RegularFile, size: u64) -> Option<CrisisKind> {
    if size == RAW_IMAGE_SIZE {
        // Confirm the 32 MiB image carries a valid FV0 `_FVH` signature at +0x1000028.
        file.set_position(RAW_FV0_SIG_OFF).ok()?;
        let mut sig = [0u8; 4];
        let mut read_total = 0usize;
        while read_total < sig.len() {
            match file.read(&mut sig[read_total..]) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(_) => return None,
            }
        }
        return if read_total == 4 && &sig == FV_SIGNATURE {
            Some(CrisisKind::RawPayload)
        } else {
            None
        };
    }

    if !(WRAPPER_MIN_SIZE..=WRAPPER_MAX_SIZE).contains(&size) {
        return None;
    }

    let tail_len = core::cmp::min(size, 0x4000) as usize;
    file.set_position(size - tail_len as u64).ok()?;

    let mut tail = vec![0u8; tail_len];
    let mut read_total = 0usize;
    while read_total < tail.len() {
        match file.read(&mut tail[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(_) => return None,
        }
    }

    let tail_slice = &tail[..read_total];
    if !contains(tail_slice, TRAILER) {
        return None;
    }

    // Distinguish our self-signed capsule from a vendor-signed official capsule
    // (such as Crisis.fd) by checking whether the trailer contains the DER cert
    // embedded in FV04's SecureFlash ESL (...4D21).
    let is_self_signed = fv04_esl_der_cert()
        .map(|cert| !cert.is_empty() && contains(tail_slice, &cert))
        .unwrap_or(false);

    Some(if is_self_signed {
        CrisisKind::SelfSignedWrapper
    } else {
        CrisisKind::VendorWrapper
    })
}

fn fv04_esl_der_cert() -> Option<alloc::vec::Vec<u8>> {
    let (base, length) = fv04_bounds();
    let fv = Fv04::parse(base, length).ok()?;
    let esl = fv.section(&KURISU_ESL_FFS_GUID, SECTION_RAW)?;
    if esl.len() <= ESL_X509_CERT_OFFSET {
        return None;
    }
    Some(esl[ESL_X509_CERT_OFFSET..].to_vec())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return needle.is_empty();
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn confirm(volume_index: usize, size: u64) -> bool {
    uefi::system::with_stdout(|out| {
        let _ = out.clear();
    });

    platform::conout_line("");
    platform::conout_line("KURISU Recovery");
    platform::conout_line("----------------");
    platform::log(format_args!("Volume: {}   Crisis.BIN: {} bytes (0x{:X})", volume_index, size, size));
    platform::conout_line("");
    platform::conout_line("[F10] or [Enter]  proceed with SecureFlash handoff");
    platform::conout_line("[ESC]             skip recovery and continue boot (auto-skip in 30s)");
    platform::conout_line("");

    // Bounded poll (~30s at 20ms/tick) so an unattended boot or broken ConIn
    // cannot hang indefinitely or trip the UEFI watchdog.
    for _ in 0..1500 {
        let key = uefi::system::with_stdin(|stdin| stdin.read_key().ok().flatten());
        match key {
            Some(Key::Special(ScanCode::FUNCTION_10)) => return true,
            Some(Key::Special(ScanCode::ESCAPE)) => return false,
            Some(Key::Printable(ch)) => match char::from(ch) {
                '\r' | '\n' => return true,
                '\u{1b}' => return false,
                _ => {}
            },
            Some(_) => {}
            None => boot::stall(Duration::from_millis(20)),
        }
    }
    platform::conout_line("KurisuRuntime: confirmation timed out; skipping recovery.");
    false
}

// ---------------------------------------------------------------------------
// SecureFlash handoff (variables only, never SPI)
// ---------------------------------------------------------------------------

fn handoff(kind: CrisisKind) -> bool {
    // HARDWARE TODO: the exact boot-block/BDS recovery trigger still has to be
    // validated on the real MRID6-23 (see docs/crisis-recovery.md).  This code
    // only prepares SecureFlash NVRAM variables and resets; it never erases or
    // programs SPI itself.
    match kind {
        CrisisKind::SelfSignedWrapper => {
            // Self-signed capsule: install our ESL into SecureFlashCertData so
            // SecurityStubDxe trusts the signature on the next boot.
            let (base, length) = fv04_bounds();
            let fv = match Fv04::parse(base, length) {
                Ok(fv) => fv,
                Err(err) => {
                    platform::log(format_args!("KurisuRuntime: FV04 parse failed: {}", err));
                    return false;
                }
            };

            let Some(esl) = fv.section(&KURISU_ESL_FFS_GUID, SECTION_RAW) else {
                platform::conout_line("KurisuRuntime: FV04 has no SecureFlash ESL (...4D21).");
                return false;
            };

            if let Err(status) = set_variable_bytes(
                "SecureFlashCertData",
                SECUREFLASH_VENDOR_GUID,
                esl,
            ) {
                platform::log(format_args!(
                    "KurisuRuntime: SetVariable(SecureFlashCertData) failed: 0x{:X}",
                    status.0
                ));
                return false;
            }
        }
        CrisisKind::VendorWrapper | CrisisKind::RawPayload => {
            // Official vendor capsule or raw 32 MiB payload: do NOT overwrite
            // SecureFlashCertData with our self-signed ESL, or vendor signature
            // verification could fail.
            platform::conout_line(
                "KurisuRuntime: vendor/raw Crisis.BIN detected; keeping vendor SecureFlashCertData.",
            );
        }
    }

    if let Err(status) = set_variable_bytes(
        "SecureFlashSetupMode",
        SECUREFLASH_VENDOR_GUID,
        &[1u8],
    ) {
        platform::log(format_args!(
            "KurisuRuntime: SetVariable(SecureFlashSetupMode) failed: 0x{:X}",
            status.0
        ));
        return false;
    }

    // Best-effort UEFI file-capsule indication (applies to \EFI\UpdateCapsule\;
    // root \Crisis.BIN consumption depends on the vendor boot block / BDS).
    set_os_indications();
    true
}

fn fv04_bounds() -> (usize, usize) {
    if let Some(ptr) = platform::locate_protocol_raw(&KURISU_FV_PROTOCOL_GUID) {
        // SAFETY: the loader installed a leaked `KurisuFvProtocol`.
        let protocol = unsafe { &*(ptr as *const KurisuFvProtocol) };
        if protocol.base != 0 && protocol.length >= 0x38 {
            return (protocol.base as usize, protocol.length as usize);
        }
    }
    (FV04_BASE, FV04_LEN)
}

fn nv_attributes() -> VariableAttributes {
    VariableAttributes::NON_VOLATILE
        | VariableAttributes::BOOTSERVICE_ACCESS
        | VariableAttributes::RUNTIME_ACCESS
}

fn set_variable_bytes(name: &str, guid: Guid, data: &[u8]) -> core::result::Result<(), Status> {
    let Ok(name) = CString16::try_from(name) else {
        return Err(Status::INVALID_PARAMETER);
    };
    runtime::set_variable(&name, &VariableVendor(guid), nv_attributes(), data)
        .map_err(|err| err.status())
}

fn delete_variable(name: &str, guid: Guid) -> core::result::Result<(), Status> {
    let Ok(name) = CString16::try_from(name) else {
        return Err(Status::INVALID_PARAMETER);
    };
    runtime::set_variable(&name, &VariableVendor(guid), nv_attributes(), &[])
        .map_err(|err| err.status())
}

fn variable_exists(name: &str, guid: Guid) -> bool {
    let Ok(name) = CString16::try_from(name) else {
        return false;
    };
    runtime::get_variable_boxed(&name, &VariableVendor(guid)).is_ok()
}

/// Set EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED only when the
/// firmware advertises support through OsIndicationsSupported.
fn set_os_indications() {
    let Ok(supported_name) = CString16::try_from("OsIndicationsSupported") else {
        return;
    };
    let vendor = VariableVendor(EFI_GLOBAL_VARIABLE_GUID);
    let Ok((supported, _)) = runtime::get_variable_boxed(&supported_name, &vendor) else {
        return;
    };
    if supported.len() < 8 {
        return;
    }
    let supported_bits = u64::from_le_bytes([
        supported[0],
        supported[1],
        supported[2],
        supported[3],
        supported[4],
        supported[5],
        supported[6],
        supported[7],
    ]);
    if supported_bits & EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED == 0 {
        return;
    }

    let Ok(name) = CString16::try_from("OsIndications") else {
        return;
    };
    let current = match runtime::get_variable_boxed(&name, &vendor) {
        Ok((data, _)) if data.len() >= 8 => u64::from_le_bytes([
            data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        ]),
        _ => 0,
    };
    let updated = current | EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED;
    let _ = runtime::set_variable(&name, &vendor, nv_attributes(), &updated.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Best-effort Fn+B hook
// ---------------------------------------------------------------------------

// Raw EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL layout.  Only RegisterKeyNotify is
// called; the other members are kept so offsets match PI 1.7.
//
// typedef struct _EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL {
//   EFI_INPUT_RESET_EX             Reset;                  // +0x00
//   EFI_INPUT_READ_KEY_EX          ReadKeyStrokeEx;        // +0x08
//   EFI_EVENT                      WaitForKeyEx;           // +0x10
//   EFI_SET_STATE                  SetState;               // +0x18
//   EFI_REGISTER_KEYSTROKE_NOTIFY  RegisterKeyNotify;      // +0x20
//   EFI_UNREGISTER_KEYSTROKE_NOTIFY UnregisterKeyNotify;   // +0x28
// } EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL;

#[repr(C)]
#[derive(Clone, Copy)]
struct EfiInputKey {
    scan_code: u16,
    unicode_char: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EfiKeyState {
    key_shift_state: u32,
    key_toggle_state: u8,
}

/// UEFI 2.10 §12.2.3 `EFI_KEY_DATA`: `Key` precedes `KeyState`.
#[repr(C)]
#[derive(Clone, Copy)]
struct EfiKeyData {
    key: EfiInputKey,
    key_state: EfiKeyState,
}

const _: () = {
    assert!(size_of::<EfiInputKey>() == 4);
    assert!(size_of::<EfiKeyState>() == 8);
    assert!(size_of::<EfiKeyData>() == 12);
    assert!(offset_of!(EfiKeyData, key) == 0);
    assert!(offset_of!(EfiKeyData, key_state) == 4);
};

type KeyNotifyFn = unsafe extern "efiapi" fn(*mut EfiKeyData) -> Status;

type RegisterKeyNotifyFn = unsafe extern "efiapi" fn(
    *const EfiSimpleTextInputExProtocol,
    *const EfiKeyData,
    KeyNotifyFn,
    *mut *mut c_void,
) -> Status;

#[repr(C)]
struct EfiSimpleTextInputExProtocol {
    _reset: *const c_void,
    _read_key_stroke_ex: *const c_void,
    _wait_for_key_ex: *const c_void,
    _set_state: *const c_void,
    register_key_notify: Option<RegisterKeyNotifyFn>,
    _unregister_key_notify: *const c_void,
}

fn register_blind_flash_key() {
    let (scan, unicode_char, shift) = read_blind_key_config();
    BLIND_SCAN.store(scan, Ordering::Release);
    BLIND_CHAR.store(unicode_char, Ordering::Release);
    BLIND_SHIFT.store(shift, Ordering::Release);

    // No configured combo -> do not register anything.  A guessed key (for
    // example scan=0 + 'b') would fire on ordinary typing and reset the
    // machine, so the safe default is "disabled".
    if scan == 0 && unicode_char == 0 {
        platform::conout_line(
            "KurisuRuntime: DXE blind-flash hotkey disabled (no KurisuBlindFlashKey); \
             native boot-block hotkey, if present, is unchanged.",
        );
        return;
    }

    if try_register_blind_flash_key_now() {
        return;
    }

    // SimpleTextInputEx is typically installed later during BDS console
    // connection.  Defer registration via RegisterProtocolNotify.
    let event = unsafe {
        boot::create_event(
            EventType::NOTIFY_SIGNAL,
            Tpl::CALLBACK,
            Some(simple_text_input_ex_notify),
            None,
        )
    };
    let Ok(event) = event else {
        platform::conout_line(
            "KurisuRuntime: CreateEvent(SimpleTextInputEx notify) failed; native Fn+B remains.",
        );
        return;
    };

    let Some(bs) = platform::boot_services() else {
        return;
    };
    let mut registration: *mut c_void = ptr::null_mut();
    let status = unsafe {
        (bs.register_protocol_notify)(
            &EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL_GUID as *const Guid as *const _,
            event.as_ptr(),
            &mut registration,
        )
    };
    if status == Status::SUCCESS {
        core::mem::forget(event);
    } else {
        platform::log(format_args!(
            "KurisuRuntime: RegisterProtocolNotify(SimpleTextInputEx) failed: 0x{:X}; native Fn+B remains.",
            status.0
        ));
    }
}

unsafe extern "efiapi" fn simple_text_input_ex_notify(
    _event: Event,
    _context: Option<core::ptr::NonNull<c_void>>,
) {
    let _ = try_register_blind_flash_key_now();
}

fn try_register_blind_flash_key_now() -> bool {
    if BLIND_REGISTERED.load(Ordering::Acquire) {
        return true;
    }
    let Some(protocol_ptr) = platform::locate_protocol_raw(&EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL_GUID)
    else {
        return false;
    };

    let scan = BLIND_SCAN.load(Ordering::Acquire);
    let unicode_char = BLIND_CHAR.load(Ordering::Acquire);
    let shift = BLIND_SHIFT.load(Ordering::Acquire);
    if scan == 0 && unicode_char == 0 {
        return true;
    }

    // The key data is copied by RegisterKeyNotify in EDK2, but leaking one
    // small allocation removes any doubt across implementations.
    let key_data = Box::leak(Box::new(EfiKeyData {
        key: EfiInputKey {
            scan_code: scan,
            unicode_char,
        },
        key_state: EfiKeyState {
            key_shift_state: shift,
            key_toggle_state: 0,
        },
    }));

    let protocol = unsafe { &*(protocol_ptr as *const EfiSimpleTextInputExProtocol) };
    let Some(register) = protocol.register_key_notify else {
        platform::conout_line(
            "KurisuRuntime: RegisterKeyNotify missing; native boot-block Fn+B remains.",
        );
        return false;
    };

    let mut notify_handle: *mut c_void = ptr::null_mut();
    let status = unsafe {
        register(
            protocol as *const EfiSimpleTextInputExProtocol,
            key_data as *const EfiKeyData,
            blind_flash_notify,
            &mut notify_handle,
        )
    };

    if status == Status::SUCCESS {
        BLIND_NOTIFY_HANDLE.store(notify_handle, Ordering::Release);
        BLIND_REGISTERED.store(true, Ordering::Release);
        platform::log(format_args!(
            "KurisuRuntime: blind-flash key registered (scan=0x{:X}, char=0x{:X}, shift=0x{:X})",
            scan, unicode_char, shift
        ));
        true
    } else {
        platform::log(format_args!(
            "KurisuRuntime: RegisterKeyNotify failed: 0x{:X}; native Fn+B remains.",
            status.0
        ));
        false
    }
}

fn read_blind_key_config() -> (u16, u16, u32) {
    let default = (
        BLIND_KEY_DEFAULT_SCAN,
        BLIND_KEY_DEFAULT_CHAR,
        BLIND_KEY_DEFAULT_SHIFT,
    );
    let Ok(name) = CString16::try_from("KurisuBlindFlashKey") else {
        return default;
    };
    let Ok((data, _)) = runtime::get_variable_boxed(&name, &VariableVendor(KURISU_NVRAM_GUID))
    else {
        return default;
    };
    if data.len() < 8 {
        return default;
    }
    (
        u16::from_le_bytes([data[0], data[1]]),
        u16::from_le_bytes([data[2], data[3]]),
        u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
    )
}

unsafe extern "efiapi" fn blind_flash_notify(key_data: *mut EfiKeyData) -> Status {
    let Some(key) = key_data.as_ref() else {
        return Status::SUCCESS;
    };

    let matches = key.key.scan_code == BLIND_SCAN.load(Ordering::Acquire)
        && key.key.unicode_char == BLIND_CHAR.load(Ordering::Acquire)
        && key.key_state.key_shift_state == BLIND_SHIFT.load(Ordering::Acquire);

    if matches {
        trigger_blind_flash();
    }
    Status::SUCCESS
}

fn trigger_blind_flash() {
    let _ = set_variable_bytes("KurisuRecoveryRequested", KURISU_NVRAM_GUID, &[1u8]);
    // ConOut BEL is the only beep available without a vendor beep protocol.
    platform::conout("\u{7}");
    runtime::reset(ResetType::COLD, Status::SUCCESS, None);
}
