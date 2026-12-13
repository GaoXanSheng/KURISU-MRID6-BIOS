use anyhow::{bail, Context, Result};
use std::path::Path;

use crate::check;
use crate::findings::Finding;
use crate::fvscan::{self, FvHeader};
use crate::payload::{self, expected_slot_len};

pub fn run(
    image: &Path,
    out: &Path,
    offset: Option<usize>,
    len: usize,
    max_inner: usize,
) -> Result<u8> {
    let loaded = payload::load(image, offset, len)?;
    let mut pl = loaded.payload_vec();
    let headers = fvscan::scan_fv_headers(&pl);
    let img = rseze::fv::parse(&pl);
    let mut findings = Vec::new();
    let mut changes = 0usize;
    let mut blocked = false;
    if headers.is_empty() {
        blocked = true;
        findings.push(Finding::error(
            "FIX_NO_FV",
            Some(payload::FV0_OFF),
            "at least one _FVH volume",
            "none",
            "no firmware volume header was found in the payload",
        ));
    }

    for h in &headers {
        let volume = img.volumes.iter().find(|v| v.off == h.off);
        let compressed = fvscan::has_compressed_section(&pl, h)
            || volume.map(|v| v.inner.is_some()).unwrap_or(false);
        if compressed {
            let mut stale = false;
            if let Some(v) = volume {
                for p in &v.problems {
                    stale = true;
                    findings.push(Finding::error(
                        "FIX_REPACK_REQUIRED",
                        Some(v.off.saturating_add(p.offset)),
                        "valid compressed FV structure",
                        p.message.clone(),
                        format!(
                            "{} compressed FV needs `rseze pack --shrink-inner`",
                            payload::fv_label(v.off)
                        ),
                    ));
                }
                match v.inner.as_ref() {
                    Some(inner) => {
                        if inner.off.saturating_add(inner.len) != v.decompressed_len {
                            stale = true;
                            findings.push(Finding::error(
                                "FIX_REPACK_REQUIRED",
                                Some(v.off),
                                format!(
                                    "inner.off + FvLength == decompressed_len 0x{:X}",
                                    v.decompressed_len
                                ),
                                format!(
                                    "0x{:X}",
                                    inner.off.saturating_add(inner.len)
                                ),
                                format!(
                                    "{} inner length is stale; run `rseze pack --shrink-inner`",
                                    payload::fv_label(v.off)
                                ),
                            ));
                        }
                        if inner.len > max_inner {
                            stale = true;
                            findings.push(Finding::error(
                                "FIX_REPACK_REQUIRED",
                                Some(v.off),
                                format!("inner FvLength <= 0x{:X}", max_inner),
                                format!("0x{:X}", inner.len),
                                format!(
                                    "{} inner FV is over the configured maximum; run `rseze pack --shrink-inner`",
                                    payload::fv_label(v.off)
                                ),
                            ));
                        }
                    }
                    None => {
                        stale = true;
                        findings.push(Finding::error(
                            "FIX_REPACK_REQUIRED",
                            Some(v.off),
                            "compressible inner volume that parses",
                            "decompression failed",
                            format!(
                                "{} compressed inner FV cannot be inspected; run `rseze pack --shrink-inner`",
                                payload::fv_label(v.off)
                            ),
                        ));
                    }
                }
            } else {
                stale = true;
                findings.push(Finding::error(
                    "FIX_REPACK_REQUIRED",
                    Some(h.off),
                    "compressed FV that rseze can parse",
                    "not parsed",
                    format!(
                        "{} looks compressed but does not parse; run `rseze pack --shrink-inner`",
                        h.label()
                    ),
                ));
            }
            findings.push(Finding::info(
                "FIX_COMPRESSED_SKIP",
                Some(h.off),
                "leave compressed stream untouched",
                "skipped",
                format!(
                    "{} is compressed; structural fixes are limited to uncompressed FVs and HFDM",
                    h.label()
                ),
            ));
            if stale {
                blocked = true;
            }
            continue;
        }

        match fix_uncompressed_header(&mut pl, h, &headers) {
            Ok(true) => changes += 1,
            Ok(false) => {}
            Err(e) => {
                blocked = true;
                findings.push(Finding::error(
                    "FIX_FV_HEADER",
                    Some(h.off),
                    "repairable FV header/block map/checksum",
                    format!("{:#}", e),
                    format!("{} was left unchanged", h.label()),
                ));
            }
        }
    }

    let (updated, n) = kurisu_sign::hfdm::update_hfdm_strict(&pl, true)?;
    if n > 0 {
        changes += 1;
        println!("hfdm updated {} entries", n);
    }
    match kurisu_sign::hfdm::verify_hfdm_strict(&updated) {
        Ok(count) => findings.push(Finding::info(
            "FIX_HFDM_VERIFY",
            None,
            "PASS",
            format!("{} entries", count),
            "HFDM verify after fix",
        )),
        Err(e) => {
            blocked = true;
            findings.push(Finding::error(
                "FIX_HFDM_VERIFY",
                None,
                "PASS",
                format!("{:#}", e),
                "HFDM verify failed after fix",
            ));
        }
    }

    let data = loaded.replace_payload(&updated)?;
    std::fs::write(out, &data).with_context(|| format!("{}", out.display()))?;

    for f in &findings {
        check::print_finding(f);
    }
    let errors = findings.iter().filter(|f| f.level == "error").count();
    println!(
        "fix summary: {} change(s), {} error(s), {}; written {}",
        changes,
        errors,
        if blocked || errors > 0 { "FAIL" } else { "PASS" },
        out.display()
    );
    Ok(if blocked || errors > 0 { 1 } else { 0 })
}

fn fix_uncompressed_header(
    payload: &mut [u8],
    h: &FvHeader,
    headers: &[FvHeader],
) -> Result<bool> {
    let off = h.off;
    if h.hdr_len < 0x38 || h.hdr_len % 2 != 0 || off.saturating_add(h.hdr_len) > payload.len() {
        bail!("header length 0x{:X} is invalid", h.hdr_len);
    }
    let old_len = usize::try_from(h.length).unwrap_or(usize::MAX);
    let mut new_len = old_len;
    let mut length_changed = false;
    let slot = expected_slot_len(off);

    if new_len < 0x38 || off.checked_add(new_len).map(|e| e > payload.len()).unwrap_or(true) {
        let candidate = match slot {
            Some(s) => s,
            None => next_fv_len(off, h.hdr_len, headers)
                .ok_or_else(|| anyhow::anyhow!("cannot infer FvLength for unknown FV at {:#x}", off))?,
        };
        new_len = candidate;
        length_changed = true;
    }

    if let Some(slot_len) = slot {
        if new_len != slot_len {
            bail!(
                "FvLength 0x{:X} does not match known slot length 0x{:X}",
                new_len,
                slot_len
            );
        }
    }

    let preferred = h
        .block_map
        .iter()
        .find(|b| b.len > 0)
        .map(|b| b.len as usize)
        .unwrap_or(0x1000);
    let mut block_len = choose_block_len(new_len, preferred);
    if block_len == 0 {
        if preferred == 0 {
            bail!("no usable block length");
        }
        let rounded = round_up(new_len, preferred)?;
        if !can_extend(headers, off, old_len, rounded) || off.saturating_add(rounded) > payload.len()
        {
            bail!(
                "FvLength 0x{:X} is not divisible by block length 0x{:X} and cannot be rounded",
                new_len,
                preferred
            );
        }
        new_len = rounded;
        block_len = preferred;
        length_changed = true;
    }
    if off.saturating_add(new_len) > payload.len() {
        bail!(
            "FvLength 0x{:X} runs past payload size 0x{:X}",
            new_len,
            payload.len()
        );
    }
    if length_changed && !can_extend(headers, off, old_len, new_len) {
        bail!("extending FvLength to 0x{:X} would overlap the next FV", new_len);
    }

    let sum: u128 = h
        .block_map
        .iter()
        .map(|b| b.blocks as u128 * b.len as u128)
        .sum();
    let block_ok = h.block_map_terminated
        && !h.block_map.is_empty()
        && sum == new_len as u128
        && h.block_map
            .iter()
            .all(|b| b.len > 0 && (new_len as u64) % b.len as u64 == 0);
    let checksum_ok = fvscan::header_checksum_ok(payload, off, h.hdr_len);
    let mut changed = false;

    if !block_ok {
        if h.hdr_len < 0x48 {
            bail!(
                "header length 0x{:X} cannot hold a block map entry and terminator",
                h.hdr_len
            );
        }
        let blocks = new_len / block_len;
        if blocks > u32::MAX as usize {
            bail!("block count 0x{:X} does not fit u32", blocks);
        }
        payload[off + 0x38..off + 0x3c].copy_from_slice(&(blocks as u32).to_le_bytes());
        payload[off + 0x3c..off + 0x40].copy_from_slice(&(block_len as u32).to_le_bytes());
        payload[off + 0x40..off + 0x48].fill(0);
        changed = true;
    }
    if length_changed || new_len != old_len {
        payload[off + 0x20..off + 0x28].copy_from_slice(&(new_len as u64).to_le_bytes());
        changed = true;
    }
    if !checksum_ok || changed {
        fvscan::recompute_header_checksum(payload, off, h.hdr_len)?;
        changed = true;
    }
    Ok(changed)
}

fn choose_block_len(len: usize, preferred: usize) -> usize {
    for cand in [preferred, 0x1000, 0x100, 0x8] {
        if cand > 0 && len % cand == 0 {
            return cand;
        }
    }
    0
}

fn round_up(value: usize, align: usize) -> Result<usize> {
    if align == 0 {
        bail!("alignment is zero");
    }
    value
        .checked_add(align - 1)
        .map(|v| (v / align) * align)
        .ok_or_else(|| anyhow::anyhow!("alignment overflow"))
}

fn can_extend(headers: &[FvHeader], off: usize, old_len: usize, new_len: usize) -> bool {
    if new_len <= old_len {
        return true;
    }
    let old_end = off.saturating_add(old_len);
    let new_end = off.saturating_add(new_len);
    !headers
        .iter()
        .any(|h| h.off > old_end && h.off < new_end)
}

fn next_fv_len(off: usize, hdr_len: usize, headers: &[FvHeader]) -> Option<usize> {
    let next = headers
        .iter()
        .filter(|h| h.off > off)
        .map(|h| h.off)
        .min()?;
    let len = next.saturating_sub(off);
    if len >= hdr_len {
        Some(len)
    } else {
        None
    }
}
