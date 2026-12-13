//! UEFI 2.x HII ConfigResp / ConfigRequest encoding & decoding (UEFI Spec 33.2.6).
//!
//! Pure `no_std` + `alloc` module with full host unit-test coverage:
//! - `GUID=` : 16 bytes of `EFI_GUID` memory layout as 32 lowercase hex chars
//! - `NAME=` : each UTF-16 code unit as 4 uppercase/lowercase big-endian hex chars
//! - `PATH=` : raw `EFI_DEVICE_PATH_PROTOCOL` bytes as lowercase hex chars
//! - `VALUE=`: **MSB-first (big-endian)** hex representation of the little-endian VarStore slice

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::hii_pkg::RawGuid;

/// Encodes a 16-byte `EFI_GUID` (in UEFI binary memory layout) into 32 lowercase hex characters.
pub fn encode_guid_hex(guid: RawGuid) -> String {
    let mut out = String::with_capacity(32);
    for b in guid.0 {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Encodes a UEFI variable name into UTF-16 big-endian 4-hex-digit units (`NAME=`).
pub fn encode_name_hex(name: &str) -> String {
    let mut out = String::with_capacity(name.len() * 4);
    for u in name.encode_utf16() {
        out.push_str(&format!("{:04x}", u));
    }
    out
}

/// Encodes raw `EFI_DEVICE_PATH_PROTOCOL` bytes into lowercase hex (`PATH=`).
/// Falls back to `"00"` if no device path was provided.
pub fn encode_device_path_hex(dp: &[u8]) -> String {
    if dp.is_empty() {
        return String::from("00");
    }
    let mut out = String::with_capacity(dp.len() * 2);
    for &b in dp {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Builds the `GUID=...&NAME=...&PATH=...` ConfigHdr prefix.
pub fn build_config_hdr(guid: RawGuid, name: &str, device_path: &[u8]) -> String {
    format!(
        "GUID={}&NAME={}&PATH={}",
        encode_guid_hex(guid),
        encode_name_hex(name),
        encode_device_path_hex(device_path)
    )
}

/// Encodes a little-endian VarStore byte slice into UEFI `VALUE=` MSB-first (big-endian) hex.
///
/// Per UEFI Spec 33.2.6, a 2-byte little-endian integer `0x1234` stored in memory as `[0x34, 0x12]`
/// is represented in `VALUE=` as `"1234"` (highest-offset byte first).
pub fn encode_value_msb_hex(le_bytes: &[u8]) -> String {
    let mut out = String::with_capacity(le_bytes.len() * 2);
    for &b in le_bytes.iter().rev() {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Decodes a UEFI `VALUE=<msb_hex>` field from a ConfigResp string into a little-endian buffer.
pub fn decode_value_msb_hex(resp: &str, expected_len: usize) -> Option<Vec<u8>> {
    let pos = resp.find("VALUE=")?;
    let hex_part = &resp[pos + 6..];
    let end = hex_part.find('&').unwrap_or(hex_part.len());
    let hex = hex_part[..end].trim();
    if hex.is_empty() || expected_len == 0 {
        return None;
    }

    let mut bytes = vec![0u8; expected_len];
    let raw = hex.as_bytes();
    let mut idx = raw.len();
    let mut bi = 0usize;

    while idx >= 2 && bi < expected_len {
        idx -= 2;
        let hi = hex_nibble(raw[idx])?;
        let lo = hex_nibble(raw[idx + 1])?;
        bytes[bi] = (hi << 4) | lo;
        bi += 1;
    }
    if idx == 1 && bi < expected_len {
        bytes[bi] = hex_nibble(raw[0])?;
    }
    Some(bytes)
}

/// Builds a `ConfigRequest` string for `EFI_HII_CONFIG_ROUTING_PROTOCOL.ExtractConfig`.
pub fn build_config_request(
    guid: RawGuid,
    name: &str,
    device_path: &[u8],
    offset: usize,
    width: usize,
) -> String {
    format!(
        "{}&OFFSET={:x}&WIDTH={:x}",
        build_config_hdr(guid, name, device_path),
        offset,
        width
    )
}

/// Builds a `ConfigResp` string for `EFI_HII_CONFIG_ROUTING_PROTOCOL.RouteConfig`.
pub fn build_config_resp(
    guid: RawGuid,
    name: &str,
    device_path: &[u8],
    offset: usize,
    data_le: &[u8],
) -> String {
    format!(
        "{}&OFFSET={:x}&WIDTH={:x}&VALUE={}",
        build_config_hdr(guid, name, device_path),
        offset,
        data_le.len(),
        encode_value_msb_hex(data_le)
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
