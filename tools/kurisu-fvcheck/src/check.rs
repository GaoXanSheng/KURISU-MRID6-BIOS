use anyhow::Result;
use std::path::Path;

use crate::findings::{hex32, Finding, JsonReport, Summary};
use crate::fvscan::{
    self, align4, align8, header_checksum, u16le, u32le, u64le, FfsInfo, FvHeader,
};
use crate::hfdm_report::{self, EntryKind, HfdmInfo};
use crate::payload::{
    expected_slot_len, FV04_LEN, FV04_OFF, FV1_LEN, FV1_OFF, FV2_LEN, FV2_OFF, FV3_LEN, FV3_OFF,
};

pub struct CheckResult {
    pub findings: Vec<Finding>,
    pub fv_count: usize,
    pub hfdm_entries: usize,
}

impl CheckResult {
    pub fn errors(&self) -> usize {
        self.findings.iter().filter(|f| f.level == "error").count()
    }

    pub fn warnings(&self) -> usize {
        self.findings.iter().filter(|f| f.level == "warning").count()
    }
}

pub fn run(
    path: &Path,
    offset: Option<usize>,
    len: usize,
    max_inner: usize,
    json: bool,
) -> Result<u8> {
    let loaded = crate::payload::load(path, offset, len)?;
    let result = check_payload(loaded.payload(), max_inner);
    let errors = result.errors();
    let warnings = result.warnings();
    if json {
        let summary = Summary {
            image: loaded.path.clone(),
            payload_offset: loaded.offset,
            payload_len: loaded.len,
            fv_count: result.fv_count,
            hfdm_entries: result.hfdm_entries,
            errors,
            warnings,
            max_inner,
            result: if errors == 0 {
                "PASS".to_string()
            } else {
                "FAIL".to_string()
            },
        };
        let doc = JsonReport {
            findings: &result.findings,
            summary,
        };
        println!("{}", serde_json::to_string_pretty(&doc)?);
    } else {
        println!(
            "image: {} ({} bytes)",
            loaded.path,
            loaded.data.len()
        );
        println!(
            "payload: @0x{:X} len 0x{:X}{}",
            loaded.offset,
            loaded.len,
            if loaded.wrapper { " (wrapper)" } else { " (raw)" }
        );
        for f in &result.findings {
            print_finding(f);
        }
        println!(
            "summary: {} FV(s), {} HFDM entry/entries, {} error(s), {} warning(s), {}",
            result.fv_count,
            result.hfdm_entries,
            errors,
            warnings,
            if errors == 0 { "PASS" } else { "FAIL" }
        );
    }
    Ok(if errors == 0 { 0 } else { 1 })
}

pub fn print_finding(f: &Finding) {
    let at = f
        .offset
        .map(|o| format!(" @0x{:08X}", o))
        .unwrap_or_default();
    println!(
        "{:<5}{}{}: expected {}, actual {}: {}",
        f.level.to_uppercase(),
        f.code,
        at,
        f.expected,
        f.actual,
        f.message
    );
}

pub fn check_payload(payload: &[u8], max_inner: usize) -> CheckResult {
    let mut findings = Vec::new();
    let headers = fvscan::scan_fv_headers(payload);
    if headers.is_empty() {
        findings.push(Finding::error(
            "FV_NOT_FOUND",
            Some(crate::payload::FV0_OFF),
            "at least one _FVH volume",
            "none",
            "no firmware volume header was found in the payload",
        ));
    }
    for h in &headers {
        check_fv_header(payload, h, &mut findings);
        check_block_map(h, &mut findings);
    }
    for h in &headers {
        let (files, issues) = fvscan::walk_ffs(payload, h);
        for issue in &issues {
            findings.push(Finding::error(
                issue.code,
                Some(issue.off),
                issue.expected.clone(),
                issue.actual.clone(),
                issue.message.clone(),
            ));
        }
        check_outer_ffs(h, &files, &mut findings);
        check_fv_ext_used_size(payload, h, &files, &mut findings);
    }

    let img = rseze::fv::parse(payload);
    for v in &img.volumes {
        check_volume(payload, v, &headers, max_inner, &mut findings);
    }

    let mut hfdm_entries = 0usize;
    let hfdm = hfdm_report::parse(payload);
    check_hfdm(payload, &headers, &hfdm, &mut findings, &mut hfdm_entries);
    let hfdm_info = hfdm.as_ref().ok().and_then(|o| o.as_ref());
    check_fv04(payload, &headers, hfdm_info, &mut findings);

    CheckResult {
        findings,
        fv_count: headers.len(),
        hfdm_entries,
    }
}

fn check_fv_header(payload: &[u8], h: &FvHeader, f: &mut Vec<Finding>) {
    if &payload[h.off + 0x28..h.off + 0x2c] == crate::payload::FV_SIG {
        f.push(Finding::info(
            "FV_SIGNATURE",
            Some(h.off + 0x28),
            "_FVH",
            "_FVH",
            format!("{} signature", h.label()),
        ));
    } else {
        f.push(Finding::error(
            "FV_SIGNATURE",
            Some(h.off + 0x28),
            "_FVH",
            hex32_prefix(&payload[h.off + 0x28..h.off + 0x2c]),
            format!("{} signature is invalid", h.label()),
        ));
    }

    if h.length < 0x38 {
        f.push(Finding::error(
            "FV_LENGTH",
            Some(h.off + 0x20),
            "FvLength >= 0x38",
            format!("0x{:X}", h.length),
            format!("{} FvLength is too small", h.label()),
        ));
    } else if h.end() > payload.len() {
        f.push(Finding::error(
            "FV_LENGTH",
            Some(h.off + 0x20),
            format!("FvLength end <= payload end 0x{:X}", payload.len()),
            format!("FvLength end 0x{:X}", h.end()),
            format!("{} FvLength runs past the payload", h.label()),
        ));
    } else {
        f.push(Finding::info(
            "FV_LENGTH",
            Some(h.off + 0x20),
            format!("0x{:X}", h.length),
            format!("0x{:X}", h.length),
            format!("{} FvLength", h.label()),
        ));
    }

    let hdr_ok = h.hdr_len >= 0x38
        && h.hdr_len % 2 == 0
        && h.off.saturating_add(h.hdr_len) <= payload.len();
    if !hdr_ok {
        f.push(Finding::error(
            "FV_HDR_LEN",
            Some(h.off + 0x30),
            "HeaderLength >= 0x38, even, and inside payload",
            format!("0x{:X}", h.hdr_len),
            format!("{} header length is invalid", h.label()),
        ));
    } else {
        f.push(Finding::info(
            "FV_HDR_LEN",
            Some(h.off + 0x30),
            format!("0x{:X}", h.hdr_len),
            format!("0x{:X}", h.hdr_len),
            format!("{} header length", h.label()),
        ));
    }

    if h.ext_off == 0 {
        f.push(Finding::info(
            "FV_EXT_HEADER",
            Some(h.off + 0x34),
            "0 (no extension header)",
            "0",
            format!("{} extension header offset", h.label()),
        ));
    } else {
        let ext_off = h.ext_off as usize;
        let eoff = h.off.saturating_add(ext_off);
        let fv_end = h.end().min(payload.len());
        if ext_off < 0x38 || eoff.saturating_add(4) > fv_end {
            f.push(Finding::error(
                "FV_EXT_HEADER",
                Some(h.off + 0x34),
                format!("extension header offset inside FV 0x38..0x{:X}", fv_end.saturating_sub(h.off)),
                format!("0x{:X}", h.ext_off),
                format!("{} extension header offset is outside the FV", h.label()),
            ));
        } else if ext_off < h.hdr_len {
            let elen = u16le(payload, eoff) as usize;
            let eok = elen >= 4
                && elen % 2 == 0
                && eoff.saturating_add(elen) <= h.off.saturating_add(h.hdr_len)
                && ext_header_checksum_ok(payload, eoff, elen);
            if eok {
                f.push(Finding::info(
                    "FV_EXT_HEADER",
                    Some(eoff),
                    format!("PI extension header length 0x{:X} and checksum 0", elen),
                    format!("length 0x{:X}", elen),
                    format!("{} extension header", h.label()),
                ));
            } else {
                f.push(Finding::error(
                    "FV_EXT_HEADER",
                    Some(eoff),
                    "PI extension header length/checksum valid",
                    format!("length 0x{:X}", elen),
                    format!("{} extension header is invalid", h.label()),
                ));
            }
        } else {
            let elen = u16le(payload, eoff) as usize;
            f.push(Finding::info(
                "FV_EXT_HEADER",
                Some(eoff),
                "vendor-specific extension header",
                format!("offset 0x{:X}, first u16 0x{:X}", ext_off, elen),
                format!(
                    "{} extension header is outside HeaderLength; PI checksum not applied",
                    h.label()
                ),
            ));
        }
    }

    if hdr_ok {
        let sum = header_checksum(payload, h.off, h.hdr_len);
        if sum == 0 {
            f.push(Finding::info(
                "FV_CHECKSUM",
                Some(h.off + 0x32),
                "header u16 sum == 0",
                "0",
                format!("{} header checksum", h.label()),
            ));
        } else {
            f.push(Finding::error(
                "FV_CHECKSUM",
                Some(h.off + 0x32),
                "header u16 sum == 0",
                format!("0x{:04X}", sum),
                format!("{} header checksum mismatch", h.label()),
            ));
        }
    }

    if let Some(expected) = expected_slot_len(h.off) {
        if h.length != expected as u64 {
            f.push(Finding::error(
                "OUTER_FV_SLOT",
                Some(h.off + 0x20),
                format!("FvLength 0x{:X} (slot length)", expected),
                format!("0x{:X}", h.length),
                format!("{} does not fill its known slot", h.label()),
            ));
        } else {
            f.push(Finding::info(
                "OUTER_FV_SLOT",
                Some(h.off),
                format!("0x{:X}..0x{:X}", h.off, h.off.saturating_add(expected)),
                format!("0x{:X}..0x{:X}", h.off, h.end()),
                format!("{} occupies its slot", h.label()),
            ));
        }
    }
}

fn ext_header_checksum_ok(payload: &[u8], off: usize, len: usize) -> bool {
    if len < 4 || len % 2 != 0 || off.saturating_add(len) > payload.len() {
        return false;
    }
    let mut sum = 0u16;
    for i in (0..len).step_by(2) {
        sum = sum.wrapping_add(u16le(payload, off + i));
    }
    sum == 0
}

fn check_fv_ext_used_size(
    payload: &[u8],
    h: &FvHeader,
    files: &[FfsInfo],
    f: &mut Vec<Finding>,
) {
    if h.ext_off == 0 {
        return;
    }
    let eoff = h.off.saturating_add(h.ext_off as usize);
    let fv_end = h.end().min(payload.len());
    if eoff.saturating_add(20) > fv_end {
        return;
    }
    let ext_size = u32le(payload, eoff + 16) as usize;
    let Some(ext_end) = eoff.checked_add(ext_size) else {
        return;
    };
    if ext_size < 20 || ext_end > fv_end {
        return;
    }
    let mut p = eoff + 20;
    while p + 4 <= ext_end {
        let entry_size = u16le(payload, p) as usize;
        let entry_type = u16le(payload, p + 2);
        if entry_size < 4 || p.saturating_add(entry_size) > ext_end {
            break;
        }
        if entry_type == 0x0003 && entry_size == 8 {
            let actual = u32le(payload, p + 4) as usize;
            let expected = files
                .last()
                .map(|file| align8((file.off - h.off) + file.size))
                .unwrap_or_else(|| align8(h.hdr_len));
            if actual != expected {
                f.push(Finding::error(
                    "FV_EXT_USED_SIZE",
                    Some(p + 4),
                    format!("0x{:X}", expected),
                    format!("0x{:X}", actual),
                    format!(
                        "{} EFI_FV_EXT_TYPE_USED_SIZE_TYPE does not match actual used end",
                        h.label()
                    ),
                ));
            } else {
                f.push(Finding::info(
                    "FV_EXT_USED_SIZE",
                    Some(p + 4),
                    format!("0x{:X}", expected),
                    format!("0x{:X}", actual),
                    format!(
                        "{} EFI_FV_EXT_TYPE_USED_SIZE_TYPE matches actual used end",
                        h.label()
                    ),
                ));
            }
            return;
        }
        p += entry_size;
    }
}

fn hex32_prefix(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        s.push_str(&format!("{:02x}", x));
        s
    })
}

fn check_block_map(h: &FvHeader, f: &mut Vec<Finding>) {
    if h.hdr_len < 0x40 {
        f.push(Finding::error(
            "FV_BLOCK_MAP",
            Some(h.off + 0x38),
            "header length >= 0x40 for a block map",
            format!("0x{:X}", h.hdr_len),
            format!("{} has no room for a block map", h.label()),
        ));
        return;
    }
    if h.block_map.is_empty() {
        f.push(Finding::error(
            "FV_BLOCK_MAP",
            Some(h.off + 0x38),
            "at least one non-zero block map entry",
            "none",
            format!("{} block map is empty", h.label()),
        ));
    }
    if !h.block_map_terminated {
        f.push(Finding::error(
            "FV_BLOCK_MAP_TERM",
            Some(h.off + 0x38),
            "block map terminator (0,0)",
            "missing",
            format!("{} block map has no terminator", h.label()),
        ));
    }
    let sum: u128 = h
        .block_map
        .iter()
        .map(|b| b.blocks as u128 * b.len as u128)
        .sum();
    if sum != h.length as u128 {
        f.push(Finding::error(
            "FV_BLOCK_MAP",
            Some(h.off + 0x38),
            format!("sum(num_blocks*block_len) == FvLength 0x{:X}", h.length),
            format!("0x{:X}", sum),
            format!("{} block map does not cover FvLength", h.label()),
        ));
    }
    let mut aligned = true;
    for b in &h.block_map {
        if b.len == 0 {
            f.push(Finding::error(
                "FV_BLOCK_MAP_ALIGN",
                Some(h.off + 0x38),
                "block length > 0",
                "0",
                format!("{} block map contains a zero block length", h.label()),
            ));
            aligned = false;
            continue;
        }
        let rem = h.length % b.len as u64;
        if rem != 0 {
            f.push(Finding::warning(
                "FV_BLOCK_MAP_ALIGN",
                Some(h.off + 0x38),
                format!("FvLength divisible by block length 0x{:X}", b.len),
                format!(
                    "FvLength 0x{:X} % block 0x{:X} = 0x{:X}",
                    h.length, b.len, rem
                ),
                format!("{} has a non-divisible block length", h.label()),
            ));
            aligned = false;
        }
    }
    if !h.block_map.is_empty() && h.block_map_terminated && sum == h.length as u128 && aligned {
        f.push(Finding::info(
            "FV_BLOCK_MAP",
            Some(h.off + 0x38),
            format!("sum == FvLength 0x{:X}", h.length),
            format!("0x{:X}", sum),
            format!("{} block map", h.label()),
        ));
    }
}

fn check_outer_ffs(h: &FvHeader, files: &[FfsInfo], f: &mut Vec<Finding>) {
    for file in files {
        for sec in &file.sections {
            if !sec.is_compressed() || !sec.data_off_valid {
                continue;
            }
            if file.sections.len() == 1 && sec.off.saturating_add(sec.size) != file.off + file.size
            {
                f.push(Finding::error(
                    "SECTION_SIZE",
                    Some(sec.off),
                    format!("section end == FFS end {:#x}", file.off + file.size),
                    format!("section end {:#x}", sec.off.saturating_add(sec.size)),
                    format!(
                        "{} compressed section declared size does not reach the FFS end",
                        h.label()
                    ),
                ));
            }
            let expected_ffs = if file.sections.len() == 1 {
                file.hdr_len + sec.size
            } else {
                file.hdr_len
                    + file
                        .sections
                        .iter()
                        .map(|s| align4(s.size))
                        .sum::<usize>()
            };
            if file.size != expected_ffs {
                f.push(Finding::error(
                    "OUTER_FFS_SIZE",
                    Some(file.off),
                    format!(
                        "FFS size 0x{:X} (header 0x{:X} + section 0x{:X})",
                        expected_ffs, file.hdr_len, sec.size
                    ),
                    format!("0x{:X}", file.size),
                    format!("{} compressed FFS size is stale", h.label()),
                ));
            } else {
                f.push(Finding::info(
                    "OUTER_FFS_SIZE",
                    Some(file.off),
                    format!("0x{:X}", expected_ffs),
                    format!("0x{:X}", file.size),
                    format!("{} compressed FFS size", h.label()),
                ));
            }
            f.push(Finding::info(
                "SECTION_BLOB",
                Some(sec.off),
                format!(
                    "declared 0x{:X} = header 0x{:X} + blob 0x{:X}",
                    sec.size, sec.data_off, sec.blob_len()
                ),
                format!("0x{:X}", sec.size),
                format!("{} compressed section layout", h.label()),
            ));
        }
    }
}

fn check_volume(
    payload: &[u8],
    v: &rseze::fv::Volume,
    headers: &[FvHeader],
    max_inner: usize,
    f: &mut Vec<Finding>,
) {
    if v.off.saturating_add(v.len) > payload.len() {
        f.push(Finding::error(
            "FV_OVERRUN",
            Some(v.off),
            format!("FV end <= payload end 0x{:X}", payload.len()),
            format!("FV end 0x{:X}", v.off.saturating_add(v.len)),
            format!("{} runs past the payload", crate::payload::fv_label(v.off)),
        ));
    }
    for p in &v.problems {
        f.push(Finding::error(
            "RSEZE_PROBLEM",
            Some(v.off.saturating_add(p.offset)),
            "valid FV structure",
            p.message.clone(),
            format!("{} parser problem", crate::payload::fv_label(v.off)),
        ));
    }

    let inner = match v.inner.as_ref() {
        Some(i) => i,
        None => return,
    };
    // RSEZE stores the decompressed blob length on the inner volume itself
    // (`fv.rs`: `inner.decompressed_len = blob.len()`); the outer volume's
    // field stays zero.
    let decompressed_len = if inner.decompressed_len != 0 {
        inner.decompressed_len
    } else {
        v.decompressed_len
    };
    let end = inner.off.saturating_add(inner.len);
    if end != decompressed_len {
        let code = if end < decompressed_len {
            "INNER_STALE"
        } else {
            "INNER_OVERRUN"
        };
        f.push(Finding::error(
            code,
            Some(v.off),
            format!("inner.off + inner.FvLength == decompressed_len 0x{:X}", decompressed_len),
            format!(
                "0x{:X} (inner.off 0x{:X} + FvLength 0x{:X})",
                end, inner.off, inner.len
            ),
            format!(
                "{} inner FV length does not match the decompressed blob; re-pack required",
                crate::payload::fv_label(v.off)
            ),
        ));
    } else {
        f.push(Finding::info(
            "INNER_SIZE",
            Some(v.off),
            format!("0x{:X}", decompressed_len),
            format!("0x{:X}", end),
            format!("{} inner FV length", crate::payload::fv_label(v.off)),
        ));
    }
    if inner.len > max_inner {
        f.push(Finding::error(
            "INNER_24MB_OVERFLOW",
            Some(v.off),
            format!("inner FvLength <= 0x{:X}", max_inner),
            format!("0x{:X}", inner.len),
            format!(
                "{} inner FV exceeds the configured maximum",
                crate::payload::fv_label(v.off)
            ),
        ));
    } else {
        f.push(Finding::info(
            "INNER_MAX",
            Some(v.off),
            format!("<= 0x{:X}", max_inner),
            format!("0x{:X}", inner.len),
            format!("{} inner FV size limit", crate::payload::fv_label(v.off)),
        ));
    }

    let h = match headers.iter().find(|h| h.off == v.off) {
        Some(h) => h,
        None => return,
    };
    let (files, _) = fvscan::walk_ffs(payload, h);
    for file in &files {
        for sec in &file.sections {
            if !sec.data_off_valid {
                continue;
            }
            if sec.is_lzma_guided() {
                let blob = sec.blob_off();
                let blen = sec.blob_len();
                if blen < 13 {
                    f.push(Finding::error(
                        "SECTION_BLOB",
                        Some(sec.off),
                        "LZMA-alone stream >= 0x0D bytes",
                        format!("0x{:X}", blen),
                        format!("{} compressed blob is truncated", crate::payload::fv_label(v.off)),
                    ));
                    continue;
                }
                let declared = u64le(payload, blob + 5);
                if declared != u64::MAX && declared != decompressed_len as u64 {
                    f.push(Finding::error(
                        "SECTION_BLOB",
                        Some(blob),
                        format!(
                            "LZMA uncompressed size == decompressed_len 0x{:X}",
                            decompressed_len
                        ),
                        format!("0x{:X}", declared),
                        format!(
                            "{} compressed stream header disagrees with decompressed length",
                            crate::payload::fv_label(v.off)
                        ),
                    ));
                } else {
                    f.push(Finding::info(
                        "SECTION_BLOB",
                        Some(blob),
                        format!("0x{:X}", decompressed_len),
                        format!("0x{:X}", declared),
                        format!("{} LZMA uncompressed size", crate::payload::fv_label(v.off)),
                    ));
                }
            } else if sec.typ == 0x17 {
                let blob = sec.blob_off();
                let blen = sec.blob_len();
                if blob.saturating_add(blen) <= payload.len() {
                    let slice = &payload[blob..blob + blen];
                    if let Some(inner_off) = rseze::fv::find_inner_fv(slice) {
                        if inner_off.saturating_add(0x2c) <= slice.len()
                            && &slice[inner_off + 0x28..inner_off + 0x2c] == crate::payload::FV_SIG
                        {
                            let inner_len = u64le(slice, inner_off + 0x20);
                            let actual = (inner_off as u64).saturating_add(inner_len);
                            if actual != blen as u64 {
                                f.push(Finding::error(
                                    "SECTION_BLOB",
                                    Some(blob),
                                    format!("section 0x17 blob length 0x{:X}", blen),
                                    format!(
                                        "inner.off 0x{:X} + FvLength 0x{:X} = 0x{:X}",
                                        inner_off, inner_len, actual
                                    ),
                                    format!(
                                        "{} section 0x17 declared size does not match the inner FV",
                                        crate::payload::fv_label(v.off)
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn check_hfdm(
    payload: &[u8],
    headers: &[FvHeader],
    hfdm: &Result<Option<HfdmInfo>>,
    f: &mut Vec<Finding>,
    entry_count: &mut usize,
) {
    let info = match hfdm {
        Ok(Some(info)) => info,
        Ok(None) => {
            f.push(Finding::error(
                "HFDM_MISSING",
                Some(crate::payload::HFDM_SCAN_START),
                "HFDM header in 0x1000000..0x1100000",
                "not found",
                "HFDM was not found in the payload",
            ));
            return;
        }
        Err(e) => {
            let at = hfdm_report::find_hfdm(payload).unwrap_or(crate::payload::HFDM_SCAN_START);
            f.push(Finding::error(
                "HFDM_HEADER",
                Some(at),
                "valid HFDM header",
                format!("{:#}", e),
                "HFDM header is invalid",
            ));
            return;
        }
    };
    *entry_count = info.entries.len();
    f.push(Finding::info(
        "HFDM_HEADER",
        Some(info.off),
        format!("size 0x{:X}, entries 0x{:X}, entry size 0x{:X}", info.size, info.entries_off, info.entry_size),
        format!("format {}", info.format),
        "HFDM header",
    ));
    if info.format != 0 {
        f.push(Finding::error(
            "HFDM_HEADER",
            Some(info.off + 16),
            "entry format 0",
            format!("{}", info.format),
            "unsupported HFDM entry format",
        ));
    }
    if !info.checksum_ok {
        f.push(Finding::error(
            "HFDM_CHECKSUM",
            Some(info.off + 19),
            "sum(header[0..0x1C]) & 0xFF == 0",
            format!("0x{:02X}", info.header_sum & 0xff),
            "HFDM header checksum mismatch",
        ));
    } else {
        f.push(Finding::info(
            "HFDM_CHECKSUM",
            Some(info.off + 19),
            "0",
            "0",
            "HFDM header checksum",
        ));
    }
    if info.trailer_bytes != 0 {
        f.push(Finding::warning(
            "HFDM_TRAILER",
            Some(info.off),
            "HFDM size is entries_off + N*entry_size",
            format!("{} trailing byte(s)", info.trailer_bytes),
            "HFDM table has trailing bytes",
        ));
    }
    if info.entries_truncated {
        f.push(Finding::error(
            "HFDM_ENTRY_TRUNCATED",
            Some(info.off),
            "all HFDM entries inside payload",
            "truncated",
            "HFDM entry table is truncated",
        ));
    }

    for ec in hfdm_report::check_entries(payload, info) {
        match ec.kind {
            EntryKind::Empty => {
                f.push(Finding::info(
                    "HFDM_ENTRY_EMPTY",
                    Some(ec.entry_off),
                    "unused entry",
                    "zero hash",
                    format!("HFDM entry [{}] is unused", ec.index),
                ));
            }
            EntryKind::OutOfBounds => {
                f.push(Finding::error(
                    "HFDM_ENTRY_RANGE",
                    Some(ec.entry_off),
                    format!("region inside payload 0x{:X}", payload.len()),
                    format!("{:#x}..{:#x}", ec.roff, ec.roff.saturating_add(ec.rsz)),
                    format!("HFDM entry [{}] region is outside the payload", ec.index),
                ));
            }
            EntryKind::SelfEntry => {
                if ec.ok {
                    f.push(Finding::info(
                        "HFDM_SELF",
                        Some(ec.entry_off),
                        hex32(&ec.expected),
                        hex32(&ec.actual),
                        format!(
                            "HFDM entry [{}] self hash covers {:#x}..{:#x}",
                            ec.index,
                            ec.roff,
                            ec.roff.saturating_add(ec.rsz)
                        ),
                    ));
                } else {
                    f.push(Finding::error(
                        "HFDM_SELF",
                        Some(ec.entry_off),
                        hex32(&ec.expected),
                        hex32(&ec.actual),
                        format!("HFDM entry [{}] self hash mismatch", ec.index),
                    ));
                }
            }
            EntryKind::LegacyEmpty => {
                f.push(Finding::info(
                    "HFDM_ENTRY_LEGACY",
                    Some(ec.entry_off),
                    "legacy empty-region hash accepted",
                    format!("{:#x}..{:#x}", ec.roff, ec.roff.saturating_add(ec.rsz)),
                    format!("HFDM entry [{}] keeps the vendor empty-region hash", ec.index),
                ));
            }
            EntryKind::Region => {
                if ec.ok {
                    f.push(Finding::info(
                        "HFDM_ENTRY",
                        Some(ec.entry_off),
                        hex32(&ec.expected),
                        hex32(&ec.actual),
                        format!(
                            "HFDM entry [{}] covers {:#x}..{:#x}",
                            ec.index,
                            ec.roff,
                            ec.roff.saturating_add(ec.rsz)
                        ),
                    ));
                } else {
                    f.push(Finding::error(
                        "HFDM_ENTRY",
                        Some(ec.entry_off),
                        hex32(&ec.expected),
                        hex32(&ec.actual),
                        format!(
                            "HFDM entry [{}] hash mismatch for {:#x}..{:#x}",
                            ec.index,
                            ec.roff,
                            ec.roff.saturating_add(ec.rsz)
                        ),
                    ));
                }
            }
        }
    }
    if info.self_index.is_none() {
        f.push(Finding::error(
            "HFDM_SELF",
            Some(info.off),
            "one entry covering the HFDM header itself",
            "none",
            "HFDM has no self entry",
        ));
    }

    match kurisu_sign::hfdm::verify_hfdm_strict(payload) {
        Ok(n) => {
            f.push(Finding::info(
                "HFDM_VERIFY",
                Some(info.off),
                "PASS",
                format!("{} entries", n),
                "kurisu_sign::hfdm::verify_hfdm_strict",
            ));
        }
        Err(e) => {
            f.push(Finding::error(
                "HFDM_VERIFY",
                Some(info.off),
                "PASS",
                format!("{:#}", e),
                "kurisu_sign::hfdm::verify_hfdm_strict failed",
            ));
        }
    }

    let cov = hfdm_report::coverage(&info.entries);
    for h in headers {
        let end = h.end();
        if end <= h.off || end > payload.len() {
            continue;
        }
        for (a, b) in hfdm_report::uncovered_range(h.off, end, &cov, payload.len()) {
            f.push(Finding::error(
                "HFDM_UNCOVERED",
                Some(a),
                "covered by an HFDM entry",
                format!("uncovered {:#x}..{:#x}", a, b),
                format!(
                    "{} range {:#x}..{:#x} is not fully covered",
                    h.label(),
                    h.off,
                    end
                ),
            ));
        }
    }
}

fn check_fv04(
    payload: &[u8],
    headers: &[FvHeader],
    hfdm: Option<&HfdmInfo>,
    f: &mut Vec<Finding>,
) {
    let fv04 = match headers.iter().find(|h| h.off == FV04_OFF) {
        Some(h) => h,
        None => {
            f.push(Finding::info(
                "FV04_ABSENT",
                Some(FV04_OFF),
                "optional volume at 0x1680000",
                "absent",
                "FV04 is not present in this image",
            ));
            return;
        }
    };
    let end = fv04.end();
    if fv04.length != FV04_LEN as u64 {
        f.push(Finding::warning(
            "FV04_SLOT",
            Some(FV04_OFF + 0x20),
            format!("FvLength 0x{:X}", FV04_LEN),
            format!("0x{:X}", fv04.length),
            "FV04 does not fill the 0x400000 slot",
        ));
    }
    if end > payload.len() {
        f.push(Finding::error(
            "FV04_OVERRUN",
            Some(FV04_OFF + 0x20),
            format!("FV04 end <= payload end 0x{:X}", payload.len()),
            format!("0x{:X}", end),
            "FV04 runs past the payload",
        ));
    }
    if end > FV04_OFF + FV04_LEN {
        f.push(Finding::error(
            "FV04_OVERRUN",
            Some(FV04_OFF + 0x20),
            format!("FV04 end <= 0x{:X}", FV04_OFF + FV04_LEN),
            format!("0x{:X}", end),
            "FV04 extends beyond its slot",
        ));
    }

    let mut ranges: Vec<(&str, usize, usize)> = Vec::new();
    for (name, off, len) in [
        ("FV1", FV1_OFF, FV1_LEN),
        ("FV2", FV2_OFF, FV2_LEN),
        ("FV3", FV3_OFF, FV3_LEN),
    ] {
        let (start, stop) = match headers.iter().find(|h| h.off == off) {
            Some(h) => (h.off, h.end().min(payload.len())),
            None => (off, off.saturating_add(len)),
        };
        ranges.push((name, start, stop));
    }
    for (name, start, stop) in ranges {
        if FV04_OFF < stop && start < end {
            f.push(Finding::error(
                "FV04_OVERLAP",
                Some(FV04_OFF),
                format!("no overlap with {}", name),
                format!("overlaps {} {:#x}..{:#x}", name, start, stop),
                format!("FV04 0x{:X}..0x{:X} overlaps {}", FV04_OFF, end, name),
            ));
        }
    }
    if let Some(info) = hfdm {
        let hend = info.off.saturating_add(info.size);
        if FV04_OFF < hend && info.off < end {
            f.push(Finding::error(
                "FV04_OVERLAP",
                Some(FV04_OFF),
                "no overlap with HFDM",
                format!("overlaps HFDM {:#x}..{:#x}", info.off, hend),
                format!("FV04 0x{:X}..0x{:X} overlaps HFDM", FV04_OFF, end),
            ));
        }
    }
    f.push(Finding::info(
        "FV04_PRESENT",
        Some(FV04_OFF),
        format!("0x{:X}..0x{:X}", FV04_OFF, FV04_OFF + FV04_LEN),
        format!("0x{:X}..0x{:X}", FV04_OFF, end),
        "FV04 is present",
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fvscan::LZMA_GUIDS;
    use crate::payload::{FV0_LEN, FV0_OFF, FV04_LEN, FV04_OFF, FV1_LEN, FV1_OFF, FV2_LEN, FV2_OFF, FV3_LEN, FV3_OFF, PAYLOAD_LEN};
    use sha2::{Digest, Sha256};

    // LZMA-alone streams produced from a 0x2000-byte synthetic inner FV.
    // STALE: inner FvLength 0x1000 while the decompressed blob is 0x2000.
    const LZMA_STALE: &str = "5d0000100000200000000000000008ed5bfb4b778b3ac19f633593aa8f1d86b6784dac9d7dbefae1aaabaa20b2f7a240c2f5077530ccbd43107feddfbb86b5e6055a0b5149c6e71b701fc930ce21b0b225dff930d000";
    // OVER: inner FvLength 0x2000 (matches the blob), used with max_inner 0x1000.
    const LZMA_OVER: &str = "5d0000100000200000000000000008ed5bfb4b77df8eb8aa71310779f7e38db635ae2f9b84f4f3471ebd4067df51f94b405ce7f68a830d1acc446679f5afa5f4d864be65d1e617065eb495abfec2bdbb727fff09fe0000";

    const HFDM_OFF: usize = 0x1054000;

    fn hex_bytes(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len() / 2);
        let mut i = 0;
        while i + 1 < b.len() {
            out.push((hexval(b[i]) << 4) | hexval(b[i + 1]));
            i += 2;
        }
        out
    }

    fn hexval(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0,
        }
    }

    fn write_fv_header(payload: &mut [u8], off: usize, len: usize) {
        payload[off..off + 0x48].fill(0);
        payload[off + 0x10..off + 0x20].fill(0x5a);
        payload[off + 0x20..off + 0x28].copy_from_slice(&(len as u64).to_le_bytes());
        payload[off + 0x28..off + 0x2c].copy_from_slice(b"_FVH");
        payload[off + 0x2c..off + 0x30].fill(0);
        payload[off + 0x30..off + 0x32].copy_from_slice(&0x48u16.to_le_bytes());
        payload[off + 0x32..off + 0x34].fill(0);
        payload[off + 0x34..off + 0x36].fill(0);
        payload[off + 0x37] = 2;
        payload[off + 0x38..off + 0x3c]
            .copy_from_slice(&((len / 0x1000) as u32).to_le_bytes());
        payload[off + 0x3c..off + 0x40].copy_from_slice(&0x1000u32.to_le_bytes());
        payload[off + 0x40..off + 0x48].fill(0);
        crate::fvscan::recompute_header_checksum(payload, off, 0x48).expect("fv checksum");
    }

    fn make_empty_fv(payload: &mut [u8], off: usize, len: usize) {
        payload[off..off + len].fill(0xff);
        write_fv_header(payload, off, len);
    }

    fn make_hfdm(payload: &mut [u8], off: usize, ranges: &[(usize, usize)]) -> usize {
        let esz = 0x54usize;
        let size = 0x28 + (ranges.len() + 1) * esz;
        payload[off..off + size].fill(0);
        payload[off..off + 4].copy_from_slice(b"HFDM");
        payload[off + 4..off + 8].copy_from_slice(&(size as u32).to_le_bytes());
        payload[off + 8..off + 12].copy_from_slice(&0x28u32.to_le_bytes());
        payload[off + 12..off + 16].copy_from_slice(&(esz as u32).to_le_bytes());
        payload[off + 16] = 0;
        for (i, (ro, rz)) in ranges.iter().enumerate() {
            let eo = off + 0x28 + i * esz;
            payload[eo + 32..eo + 40].copy_from_slice(&(*ro as u64).to_le_bytes());
            payload[eo + 40..eo + 48].copy_from_slice(&(*rz as u64).to_le_bytes());
            let h = crate::hfdm_report::sha256(&payload[*ro..*ro + *rz]);
            payload[eo + 52..eo + 84].copy_from_slice(&h);
        }
        let self_eo = off + 0x28 + ranges.len() * esz;
        payload[self_eo + 32..self_eo + 40].copy_from_slice(&(off as u64).to_le_bytes());
        payload[self_eo + 40..self_eo + 48].copy_from_slice(&(size as u64).to_le_bytes());
        let mut sum = 0u32;
        for i in 0..0x1c {
            if i == 19 {
                continue;
            }
            sum = sum.wrapping_add(payload[off + i] as u32);
        }
        payload[off + 19] = (0u32.wrapping_sub(sum) & 0xff) as u8;
        let h = crate::hfdm_report::sha256(&payload[off..off + size]);
        payload[self_eo + 52..self_eo + 84].copy_from_slice(&h);
        size
    }

    fn correct_payload() -> Vec<u8> {
        let mut p = vec![0xffu8; PAYLOAD_LEN];
        make_empty_fv(&mut p, FV0_OFF, FV0_LEN);
        make_empty_fv(&mut p, FV1_OFF, FV1_LEN);
        make_empty_fv(&mut p, FV2_OFF, FV2_LEN);
        make_empty_fv(&mut p, FV3_OFF, FV3_LEN);
        make_hfdm(
            &mut p,
            HFDM_OFF,
            &[
                (FV0_OFF, FV0_LEN),
                (FV1_OFF, FV1_LEN),
                (FV2_OFF, FV2_LEN),
                (FV3_OFF, FV3_LEN),
            ],
        );
        p
    }

    fn make_compressed_fv(payload: &mut [u8], blob: &[u8]) {
        let off = FV1_OFF;
        payload[off..off + FV1_LEN].fill(0xff);
        write_fv_header(payload, off, FV1_LEN);

        let ffs_off = off + 0x48;
        let sec_off = ffs_off + 24;
        let sec_len = 24 + blob.len();
        let ffs_len = 24 + sec_len;
        payload[ffs_off..ffs_off + 16].fill(0x44);
        payload[ffs_off + 16] = 0;
        payload[ffs_off + 17] = 0;
        payload[ffs_off + 18] = 0x0b;
        payload[ffs_off + 19] = 0;
        payload[ffs_off + 20..ffs_off + 23]
            .copy_from_slice(&[(ffs_len & 0xff) as u8, ((ffs_len >> 8) & 0xff) as u8, ((ffs_len >> 16) & 0xff) as u8]);
        payload[ffs_off + 23] = 0x07;

        payload[sec_off..sec_off + 3]
            .copy_from_slice(&[(sec_len & 0xff) as u8, ((sec_len >> 8) & 0xff) as u8, ((sec_len >> 16) & 0xff) as u8]);
        payload[sec_off + 3] = 0x02;
        payload[sec_off + 4..sec_off + 20].copy_from_slice(&LZMA_GUIDS[0]);
        payload[sec_off + 20..sec_off + 22].copy_from_slice(&0x18u16.to_le_bytes());
        payload[sec_off + 22..sec_off + 24].fill(0);
        payload[sec_off + 0x18..sec_off + 0x18 + blob.len()].copy_from_slice(blob);
        crate::fvscan::recompute_header_checksum(payload, off, 0x48).expect("fv checksum");
    }

    fn codes(r: &CheckResult) -> Vec<String> {
        r.findings.iter().map(|f| f.code.clone()).collect()
    }

    fn has_error(r: &CheckResult, code: &str) -> bool {
        r.findings
            .iter()
            .any(|f| f.code == code && f.level == "error")
    }

    #[test]
    fn correct_image_passes() {
        let p = correct_payload();
        let r = check_payload(&p, crate::payload::MAX_INNER_DEFAULT);
        assert_eq!(
            r.errors(),
            0,
            "unexpected findings: {:#?}",
            r.findings
        );
        assert!(codes(&r).iter().any(|c| c.as_str() == "HFDM_VERIFY"));
    }

    #[test]
    fn stale_inner_fvlength_is_reported() {
        let mut p = vec![0xffu8; PAYLOAD_LEN];
        make_compressed_fv(&mut p, &hex_bytes(LZMA_STALE));
        let r = check_payload(&p, crate::payload::MAX_INNER_DEFAULT);
        assert!(
            has_error(&r, "INNER_STALE"),
            "expected INNER_STALE, got {:?}",
            codes(&r)
        );
        assert!(!has_error(&r, "INNER_24MB_OVERFLOW"));
    }

    #[test]
    fn inner_over_max_is_reported() {
        let mut p = vec![0xffu8; PAYLOAD_LEN];
        make_compressed_fv(&mut p, &hex_bytes(LZMA_OVER));
        let r = check_payload(&p, 0x1000);
        assert!(
            has_error(&r, "INNER_24MB_OVERFLOW"),
            "expected INNER_24MB_OVERFLOW, got {:?}",
            codes(&r)
        );
        assert!(!has_error(&r, "INNER_STALE"));
    }

    #[test]
    fn block_map_mismatch_is_reported() {
        let mut p = vec![0xffu8; PAYLOAD_LEN];
        make_empty_fv(&mut p, FV0_OFF, 0x2000);
        p[FV0_OFF + 0x38..FV0_OFF + 0x3c].copy_from_slice(&1u32.to_le_bytes());
        crate::fvscan::recompute_header_checksum(&mut p, FV0_OFF, 0x48).expect("checksum");
        let r = check_payload(&p, crate::payload::MAX_INNER_DEFAULT);
        assert!(
            has_error(&r, "FV_BLOCK_MAP"),
            "expected FV_BLOCK_MAP, got {:?}",
            codes(&r)
        );
        let f = r
            .findings
            .iter()
            .find(|f| f.code == "FV_BLOCK_MAP" && f.level == "error")
            .expect("finding");
        assert!(f.expected.contains("0x2000"), "{}", f.expected);
        assert!(f.actual.contains("0x1000"), "{}", f.actual);
    }

    #[test]
    fn hfdm_tamper_is_reported() {
        let mut p = correct_payload();
        p[0x1100000] ^= 0x01;
        let r = check_payload(&p, crate::payload::MAX_INNER_DEFAULT);
        assert!(
            has_error(&r, "HFDM_ENTRY") || has_error(&r, "HFDM_VERIFY"),
            "expected an HFDM error, got {:?}",
            codes(&r)
        );
    }

    #[test]
    fn hfdm_cover_extends_without_shrinking() {
        let mut p = correct_payload();
        let info = crate::hfdm_report::parse(&p)
            .expect("parse")
            .expect("hfdm");
        let res = crate::hfdm_report::extend_cover(&mut p, &info, FV04_OFF, FV04_LEN)
            .expect("extend cover");
        assert!(res.changed);
        assert_eq!(res.roff, FV1_OFF);
        assert_eq!(res.new_rsz, FV04_OFF + FV04_LEN - FV1_OFF);

        let info2 = crate::hfdm_report::parse(&p)
            .expect("parse")
            .expect("hfdm");
        let res2 = crate::hfdm_report::extend_cover(&mut p, &info2, FV04_OFF, 0x1000)
            .expect("second cover");
        assert!(!res2.changed, "cover must never shrink an entry");

        let (updated, n) = kurisu_sign::hfdm::update_hfdm(&p, false).expect("update hfdm");
        assert!(n > 0);
        assert!(
            kurisu_sign::hfdm::verify_hfdm_strict(&updated).is_ok(),
            "updated HFDM must verify"
        );
    }

    #[test]
    fn sha256_matches_sha2() {
        let mut h = Sha256::new();
        h.update(b"kurisu");
        let digest = h.finalize();
        let mut a = [0u8; 32];
        a.copy_from_slice(&digest);
        assert_eq!(crate::hfdm_report::sha256(b"kurisu"), a);
    }
}

