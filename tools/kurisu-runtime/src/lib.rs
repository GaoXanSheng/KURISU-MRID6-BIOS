//! Shared support library for the Kurisu FV04 loader and boot-time runtime.
//!
//! FV04 is an uncompressed firmware volume placed in the 4 MiB slot
//! (`0x01680000..0x01A80000`, inside HFDM[39]) after the vendor DXE volume
//! (FV1, `0x0107D000..0x0167D000`).  The vendor dispatcher never sees it;
//! `kurisu-loader` validates the volume, installs a read-only
//! `EFI_FIRMWARE_VOLUME2_PROTOCOL` for it, and starts the runtime driver from
//! inside the volume.

#![no_std]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod fv04;
pub mod fv2;
pub mod load;
pub mod platform;

use uefi::{guid, Guid};

/// FV04 offset inside the 32 MiB BIOS update payload (`work/release/custom.fd`).
pub const FV04_PAYLOAD_OFF: usize = 0x0168_0000;
/// FV04 length (4 MiB: `0x0168_0000..0x01A8_0000`, matching HFDM[39] end `0x01A8_0000`).
/// Mapped in GCD MMIO at `0xFF68_0000..0xFFA8_0000`.
pub const FV04_LEN: usize = 0x40_0000;

/// FV04 address in the CPU's flash mapping.
///
/// The 32 MiB update payload is the SPI image.  Its upper 16 MiB is the BIOS
/// region, mapped to `0xFF00_0000..0x1_0000_0000` (reset vector at
/// `0xFFFF_FFF0`).  Payload offset `0x0168_0000` therefore appears at
/// `0xFF00_0000 + (0x0168_0000 - 0x0100_0000) = 0xFF68_0000`.
pub const FV04_BASE: usize = 0xFF68_0000;

/// FV04 file-system GUID (also the volume GUID).
pub const FV04_FS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d00");

pub const KURISU_RUNTIME_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d10");
pub const KURISU_LOADER_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d11");
pub const KURISU_FV_PROTOCOL_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d12");
pub const KURISU_NVRAM_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d13");
/// Implementation-specific `GetInfo` type for the read-only FV2 protocol.
pub const KURISU_FV_INFO_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d14");
pub const KURISU_SETUP_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d20");
pub const KURISU_ESL_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d21");

pub const KURISU_FONT_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d01");
pub const KURISU_LANG_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d02");
pub const KURISU_BG_FFS_GUID: Guid = guid!("7a1f4b20-9c3e-4d51-a826-10c9e3b74d03");

/// Insyde SecureFlash trust-anchor variable namespace.
pub const SECUREFLASH_VENDOR_GUID: Guid =
    guid!("382af2bb-ffff-abcd-aaee-cce099338877");

pub const EFI_FIRMWARE_VOLUME2_PROTOCOL_GUID: Guid =
    guid!("220e73b6-6bdb-4413-8405-b974b108619a");

/// `gEfiEventReadyToBootGuid` from `MdeModulePkg/Include/Guid/EventGroup.h`.
///
/// `7CE88FB3-4BD7-4679-87A8-A8D8DEE50D2B`.  Confirmed against the V40 DXE
/// image (117 occurrences); the earlier guessed value did not exist there.
pub const EFI_EVENT_GROUP_READY_TO_BOOT_GUID: Guid =
    guid!("7ce88fb3-4bd7-4679-87a8-a8d8dee50d2b");

/// `gEfiSimpleTextInputExProtocolGuid`.
pub const EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL_GUID: Guid =
    guid!("dd9e7534-7762-4698-8c14-f58517a625aa");

/// Global variable namespace (`EFI_GLOBAL_VARIABLE`).
pub const EFI_GLOBAL_VARIABLE_GUID: Guid =
    guid!("8be4df61-93ca-11d2-aa0d-00e098032b8c");

/// PI 1.7 `gEfiDxeServicesTableGuid` in `EFI_SYSTEM_TABLE.ConfigurationTable`.
pub const EFI_DXE_SERVICES_TABLE_GUID: Guid =
    guid!("05ad34ba-6f02-4214-952e-4da0398e2bb9");

/// `EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED`.
pub const EFI_OS_INDICATIONS_FILE_CAPSULE_DELIVERY_SUPPORTED: u64 = 0x0000_0000_0000_0008;

/// Published by `kurisu-loader` so the runtime can find FV04 without relying on
/// the fixed physical address.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KurisuFvProtocol {
    pub base: u64,
    pub length: u64,
    pub version: u32,
}
