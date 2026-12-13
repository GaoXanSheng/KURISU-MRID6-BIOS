//! UEFI HII Package List & String Package (`EFI_HII_PACKAGE_STRINGS`) parser.
//!
//! Pure `no_std` + `alloc` module so it can be unit-tested on the host against real firmware binaries.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const PKG_TYPE_FORMS: u8 = 0x02;
pub const PKG_TYPE_STRINGS: u8 = 0x04;
pub const PKG_TYPE_FONTS: u8 = 0x05;
pub const PKG_TYPE_IMAGES: u8 = 0x06;
pub const PKG_TYPE_SIMPLE_FONTS: u8 = 0x07;
pub const PKG_TYPE_DEVICE_PATH: u8 = 0x08;
pub const PKG_TYPE_END: u8 = 0xDF;

const SIBT_END: u8 = 0x00;
const SIBT_STRING_SCSU: u8 = 0x10;
const SIBT_STRING_SCSU_FONT: u8 = 0x11;
const SIBT_STRINGS_SCSU: u8 = 0x12;
const SIBT_STRINGS_SCSU_FONT: u8 = 0x13;
const SIBT_STRING_UCS2: u8 = 0x14;
const SIBT_STRING_UCS2_FONT: u8 = 0x15;
const SIBT_STRINGS_UCS2: u8 = 0x16;
const SIBT_STRINGS_UCS2_FONT: u8 = 0x17;
const SIBT_DUPLICATE: u8 = 0x20;
const SIBT_SKIP2: u8 = 0x21;
const SIBT_SKIP1: u8 = 0x22;
const SIBT_EXT1: u8 = 0x30;
const SIBT_EXT2: u8 = 0x31;
const SIBT_EXT4: u8 = 0x32;
const SIBT_FONT: u8 = 0x40;

/// Raw 16-byte UEFI GUID in standard mixed-endian binary layout.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Debug)]
pub struct RawGuid(pub [u8; 16]);

impl RawGuid {
    pub const ZERO: Self = Self([0u8; 16]);

    pub fn from_slice(b: &[u8]) -> Option<Self> {
        if b.len() < 16 {
            return None;
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&b[..16]);
        Some(Self(arr))
    }

    pub fn format_lower(&self) -> String {
        let d1 = u32::from_le_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]);
        let d2 = u16::from_le_bytes([self.0[4], self.0[5]]);
        let d3 = u16::from_le_bytes([self.0[6], self.0[7]]);
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            d1, d2, d3, self.0[8], self.0[9], self.0[10], self.0[11], self.0[12], self.0[13], self.0[14], self.0[15]
        )
    }
}

/// Multi-language HII string table for a package list.
#[derive(Clone, Default, Debug)]
pub struct StringTable {
    /// language tag (e.g. "en-US", "zh-CN") -> (StringId -> UTF-8 String)
    pub langs: BTreeMap<String, BTreeMap<u16, String>>,
}

impl StringTable {
    pub fn merge_package(&mut self, pkg_bytes: &[u8]) {
        if let Some((lang, map)) = parse_string_package(pkg_bytes) {
            let entry = self.langs.entry(lang).or_default();
            for (k, v) in map {
                entry.insert(k, v);
            }
        }
    }

    /// Look up `string_id` preferring `preferred_lang`, then `en-US`, then any available language.
    pub fn get(&self, preferred_lang: &str, string_id: u16) -> Option<&str> {
        if string_id == 0 {
            return None;
        }
        if let Some(m) = self.langs.get(preferred_lang) {
            if let Some(s) = m.get(&string_id) {
                if !s.is_empty() {
                    return Some(s.as_str());
                }
            }
        }
        // Prefix match (e.g. "zh-CN" matches "zh-Hans" or "zh")
        let pref_prefix = preferred_lang.split('-').next().unwrap_or(preferred_lang);
        for (lang, m) in &self.langs {
            if lang.eq_ignore_ascii_case(preferred_lang)
                || lang.split('-').next().unwrap_or("").eq_ignore_ascii_case(pref_prefix)
            {
                if let Some(s) = m.get(&string_id) {
                    if !s.is_empty() {
                        return Some(s.as_str());
                    }
                }
            }
        }
        if let Some(m) = self.langs.get("en-US") {
            if let Some(s) = m.get(&string_id) {
                if !s.is_empty() {
                    return Some(s.as_str());
                }
            }
        }
        for m in self.langs.values() {
            if let Some(s) = m.get(&string_id) {
                if !s.is_empty() {
                    return Some(s.as_str());
                }
            }
        }
        None
    }

    pub fn language_list(&self) -> Vec<&str> {
        self.langs.keys().map(|s| s.as_str()).collect()
    }
}

/// Parsed view of a single exported `EFI_HII_PACKAGE_LIST`.
#[derive(Clone, Debug)]
pub struct ParsedPackageList<'a> {
    pub guid: RawGuid,
    pub form_packages: Vec<&'a [u8]>,
    pub strings: StringTable,
    pub device_path: Option<Vec<u8>>,
}

/// Parses a standard `EFI_HII_PACKAGE_LIST_HEADER` buffer (as returned by `ExportPackageLists`).
pub fn parse_package_list(buf: &[u8]) -> Option<ParsedPackageList<'_>> {
    if buf.len() < 20 {
        return None;
    }
    let guid = RawGuid::from_slice(&buf[0..16])?;
    let total_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]) as usize;
    let end = total_len.min(buf.len());
    if end < 20 {
        return None;
    }
    let (form_packages, strings, device_path) = parse_package_stream(&buf[20..end]);
    Some(ParsedPackageList {
        guid,
        form_packages,
        strings,
        device_path,
    })
}

/// Parses a raw stream of concatenated `EFI_HII_PACKAGE_HEADER` packages until `PKG_TYPE_END` or EOF.
pub fn parse_package_stream(stream: &[u8]) -> (Vec<&[u8]>, StringTable, Option<Vec<u8>>) {
    let mut forms = Vec::new();
    let mut strings = StringTable::default();
    let mut device_path: Option<Vec<u8>> = None;
    let mut pos = 0usize;

    while pos + 4 <= stream.len() {
        let hdr = u32::from_le_bytes([
            stream[pos],
            stream[pos + 1],
            stream[pos + 2],
            stream[pos + 3],
        ]);
        let plen = (hdr & 0x00FF_FFFF) as usize;
        let ptype = ((hdr >> 24) & 0xFF) as u8;
        if ptype == PKG_TYPE_END {
            break;
        }
        if plen < 4 || pos + plen > stream.len() {
            break;
        }
        let pkg = &stream[pos..pos + plen];
        match ptype {
            PKG_TYPE_FORMS => forms.push(pkg),
            PKG_TYPE_STRINGS => strings.merge_package(pkg),
            PKG_TYPE_DEVICE_PATH if plen > 4 => {
                device_path = Some(pkg[4..].to_vec());
            }
            _ => {}
        }
        pos += plen;
    }

    (forms, strings, device_path)
}

/// Parses a single `EFI_HII_PACKAGE_STRINGS` package (including its 4-byte package header).
pub fn parse_string_package(pkg: &[u8]) -> Option<(String, BTreeMap<u16, String>)> {
    if pkg.len() < 48 {
        return None;
    }
    let hdr_size = u32::from_le_bytes([pkg[4], pkg[5], pkg[6], pkg[7]]) as usize;
    let str_info_off = u32::from_le_bytes([pkg[8], pkg[9], pkg[10], pkg[11]]) as usize;
    let start_off = if str_info_off >= 46 && str_info_off <= pkg.len() {
        str_info_off
    } else if hdr_size >= 46 && hdr_size <= pkg.len() {
        hdr_size
    } else {
        return None;
    };

    // Language tag is ASCII null-terminated starting at offset 46.
    let lang_end = pkg[46..start_off]
        .iter()
        .position(|&b| b == 0)
        .map(|i| 46 + i)
        .unwrap_or(start_off);
    let lang = core::str::from_utf8(&pkg[46..lang_end])
        .unwrap_or("en-US")
        .trim()
        .to_string();
    let lang = if lang.is_empty() {
        String::from("en-US")
    } else {
        lang
    };

    let mut out = BTreeMap::new();
    let mut pos = start_off;
    let mut cur_id: u16 = 1;

    while pos < pkg.len() {
        let btype = pkg[pos];
        pos += 1;
        match btype {
            SIBT_END => break,
            SIBT_STRING_UCS2 => {
                if let Some((s, next)) = read_ucs2(pkg, pos) {
                    out.insert(cur_id, s);
                    cur_id = cur_id.saturating_add(1);
                    pos = next;
                } else {
                    break;
                }
            }
            SIBT_STRING_UCS2_FONT => {
                if pos >= pkg.len() {
                    break;
                }
                pos += 1; // FontId
                if let Some((s, next)) = read_ucs2(pkg, pos) {
                    out.insert(cur_id, s);
                    cur_id = cur_id.saturating_add(1);
                    pos = next;
                } else {
                    break;
                }
            }
            SIBT_STRINGS_UCS2 => {
                if pos + 2 > pkg.len() {
                    break;
                }
                let count = u16::from_le_bytes([pkg[pos], pkg[pos + 1]]);
                pos += 2;
                for _ in 0..count {
                    if let Some((s, next)) = read_ucs2(pkg, pos) {
                        out.insert(cur_id, s);
                        cur_id = cur_id.saturating_add(1);
                        pos = next;
                    } else {
                        pos = pkg.len();
                        break;
                    }
                }
            }
            SIBT_STRINGS_UCS2_FONT => {
                if pos + 3 > pkg.len() {
                    break;
                }
                pos += 1; // FontId
                let count = u16::from_le_bytes([pkg[pos], pkg[pos + 1]]);
                pos += 2;
                for _ in 0..count {
                    if let Some((s, next)) = read_ucs2(pkg, pos) {
                        out.insert(cur_id, s);
                        cur_id = cur_id.saturating_add(1);
                        pos = next;
                    } else {
                        pos = pkg.len();
                        break;
                    }
                }
            }
            SIBT_STRING_SCSU => {
                if let Some((s, next)) = read_scsu_approx(pkg, pos) {
                    out.insert(cur_id, s);
                    cur_id = cur_id.saturating_add(1);
                    pos = next;
                } else {
                    break;
                }
            }
            SIBT_STRING_SCSU_FONT => {
                if pos >= pkg.len() {
                    break;
                }
                pos += 1;
                if let Some((s, next)) = read_scsu_approx(pkg, pos) {
                    out.insert(cur_id, s);
                    cur_id = cur_id.saturating_add(1);
                    pos = next;
                } else {
                    break;
                }
            }
            SIBT_STRINGS_SCSU => {
                if pos + 2 > pkg.len() {
                    break;
                }
                let count = u16::from_le_bytes([pkg[pos], pkg[pos + 1]]);
                pos += 2;
                for _ in 0..count {
                    if let Some((s, next)) = read_scsu_approx(pkg, pos) {
                        out.insert(cur_id, s);
                        cur_id = cur_id.saturating_add(1);
                        pos = next;
                    } else {
                        pos = pkg.len();
                        break;
                    }
                }
            }
            SIBT_STRINGS_SCSU_FONT => {
                if pos + 3 > pkg.len() {
                    break;
                }
                pos += 1;
                let count = u16::from_le_bytes([pkg[pos], pkg[pos + 1]]);
                pos += 2;
                for _ in 0..count {
                    if let Some((s, next)) = read_scsu_approx(pkg, pos) {
                        out.insert(cur_id, s);
                        cur_id = cur_id.saturating_add(1);
                        pos = next;
                    } else {
                        pos = pkg.len();
                        break;
                    }
                }
            }
            SIBT_DUPLICATE => {
                if pos + 2 > pkg.len() {
                    break;
                }
                let src_id = u16::from_le_bytes([pkg[pos], pkg[pos + 1]]);
                pos += 2;
                if let Some(existing) = out.get(&src_id).cloned() {
                    out.insert(cur_id, existing);
                }
                cur_id = cur_id.saturating_add(1);
            }
            SIBT_SKIP2 => {
                if pos + 2 > pkg.len() {
                    break;
                }
                let skip = u16::from_le_bytes([pkg[pos], pkg[pos + 1]]);
                pos += 2;
                cur_id = cur_id.saturating_add(skip);
            }
            SIBT_SKIP1 => {
                if pos >= pkg.len() {
                    break;
                }
                let skip = pkg[pos] as u16;
                pos += 1;
                cur_id = cur_id.saturating_add(skip);
            }
            SIBT_EXT1 => {
                if pos + 2 > pkg.len() {
                    break;
                }
                let len = pkg[pos + 1] as usize;
                let next = (pos - 1).saturating_add(len);
                if next <= pos || next > pkg.len() {
                    break;
                }
                pos = next;
            }
            SIBT_EXT2 => {
                if pos + 3 > pkg.len() {
                    break;
                }
                let len = u16::from_le_bytes([pkg[pos + 1], pkg[pos + 2]]) as usize;
                let next = (pos - 1).saturating_add(len);
                if next <= pos || next > pkg.len() {
                    break;
                }
                pos = next;
            }
            SIBT_EXT4 => {
                if pos + 5 > pkg.len() {
                    break;
                }
                let len = u32::from_le_bytes([pkg[pos + 1], pkg[pos + 2], pkg[pos + 3], pkg[pos + 4]])
                    as usize;
                let next = (pos - 1).saturating_add(len);
                if next <= pos || next > pkg.len() {
                    break;
                }
                pos = next;
            }
            SIBT_FONT => {
                // u8 font_id, u16 font_size, ucs2 font_name (null-terminated)
                if pos + 3 > pkg.len() {
                    break;
                }
                pos += 3;
                if let Some((_, next)) = read_ucs2(pkg, pos) {
                    pos = next;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }

    Some((lang, out))
}

fn read_ucs2(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut units = Vec::new();
    while pos + 2 <= buf.len() {
        let u = u16::from_le_bytes([buf[pos], buf[pos + 1]]);
        pos += 2;
        if u == 0 {
            let s = String::from_utf16_lossy(&units);
            return Some((s, pos));
        }
        // Strip UEFI HII narrow/wide glyph width control codes (0xFFF0 / 0xFFF1)
        if u != 0xFFF0 && u != 0xFFF1 {
            units.push(u);
        }
    }
    None
}

fn read_scsu_approx(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut s = String::new();
    while pos < buf.len() {
        let b = buf[pos];
        pos += 1;
        if b == 0 {
            return Some((s, pos));
        }
        if (0x20..=0x7E).contains(&b) {
            s.push(b as char);
        }
    }
    None
}
