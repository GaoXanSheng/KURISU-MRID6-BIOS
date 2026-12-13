use anyhow::{bail, Result};
use sha2::{Digest, Sha256};

use crate::fvscan::{u32le, u64le};
use crate::payload::{HFDM_SCAN_END, HFDM_SCAN_START};

#[derive(Clone, Debug)]
pub struct HfdmEntry {
    pub index: usize,
    pub entry_off: usize,
    pub roff: usize,
    pub rsz: usize,
    pub hash: [u8; 32],
    pub self_entry: bool,
    pub in_bounds: bool,
}

#[derive(Clone, Debug)]
pub struct HfdmInfo {
    pub off: usize,
    pub size: usize,
    pub entries_off: usize,
    pub entry_size: usize,
    pub format: u8,
    pub header_sum: u32,
    pub checksum_ok: bool,
    pub entries: Vec<HfdmEntry>,
    pub self_index: Option<usize>,
    pub trailer_bytes: usize,
    pub entries_truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    Empty,
    SelfEntry,
    LegacyEmpty,
    Region,
    OutOfBounds,
}

#[derive(Clone, Debug)]
pub struct EntryCheck {
    pub kind: EntryKind,
    pub index: usize,
    pub entry_off: usize,
    pub roff: usize,
    pub rsz: usize,
    pub expected: [u8; 32],
    pub actual: [u8; 32],
    pub ok: bool,
    pub skipped: bool,
}

pub fn find_hfdm(data: &[u8]) -> Option<usize> {
    let start = HFDM_SCAN_START.min(data.len());
    let end = HFDM_SCAN_END.min(data.len());
    if start >= end {
        return None;
    }
    data[start..end]
        .windows(4)
        .position(|w| w == b"HFDM")
        .map(|p| start + p)
}

pub fn parse(data: &[u8]) -> Result<Option<HfdmInfo>> {
    let off = match find_hfdm(data) {
        Some(o) => o,
        None => return Ok(None),
    };
    if off.saturating_add(0x1c) > data.len() {
        bail!("HFDM header at {:#x} is truncated", off);
    }
    let size = u32le(data, off + 4) as usize;
    let entries_off = u32le(data, off + 8) as usize;
    let entry_size = u32le(data, off + 12) as usize;
    let format = data[off + 16];
    let header_sum = data[off..off + 0x1c]
        .iter()
        .map(|b| *b as u32)
        .sum::<u32>();
    let checksum_ok = (header_sum & 0xff) == 0;
    if size < entries_off {
        bail!(
            "HFDM header at {:#x} has size 0x{:X} below entries offset 0x{:X}",
            off,
            size,
            entries_off
        );
    }
    if entry_size < 84 {
        bail!(
            "HFDM header at {:#x} has entry size 0x{:X} below 0x54",
            off,
            entry_size
        );
    }

    let mut entries = Vec::new();
    let mut self_index = None;
    let mut truncated = false;
    if entries_off <= size {
        let count = (size - entries_off) / entry_size;
        let trailer = (size - entries_off) % entry_size;
        for i in 0..count {
            let eo = match off
                .checked_add(entries_off)
                .and_then(|v| v.checked_add(i.saturating_mul(entry_size)))
            {
                Some(v) => v,
                None => {
                    truncated = true;
                    break;
                }
            };
            if eo.saturating_add(84) > data.len() {
                truncated = true;
                break;
            }
            let roff64 = u64le(data, eo + 32);
            let rsz64 = u64le(data, eo + 40);
            let roff = usize::try_from(roff64).unwrap_or(usize::MAX);
            let rsz = usize::try_from(rsz64).unwrap_or(usize::MAX);
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&data[eo + 52..eo + 84]);
            let end = roff.checked_add(rsz);
            let in_bounds = end.map(|e| e <= data.len()).unwrap_or(false);
            let self_entry = roff <= off && off < end.unwrap_or(0);
            if self_entry && self_index.is_none() {
                self_index = Some(i);
            }
            entries.push(HfdmEntry {
                index: i,
                entry_off: eo,
                roff,
                rsz,
                hash,
                self_entry,
                in_bounds,
            });
        }
        return Ok(Some(HfdmInfo {
            off,
            size,
            entries_off,
            entry_size,
            format,
            header_sum,
            checksum_ok,
            entries,
            self_index,
            trailer_bytes: trailer,
            entries_truncated: truncated,
        }));
    }

    Ok(Some(HfdmInfo {
        off,
        size,
        entries_off,
        entry_size,
        format,
        header_sum,
        checksum_ok,
        entries,
        self_index,
        trailer_bytes: 0,
        entries_truncated: truncated,
    }))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn sha256_fill(byte: u8, len: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    let buf = [byte; 8192];
    let mut left = len;
    while left > 0 {
        let n = left.min(buf.len());
        h.update(&buf[..n]);
        left -= n;
    }
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn check_entries(data: &[u8], info: &HfdmInfo) -> Vec<EntryCheck> {
    let mut out = Vec::new();
    for e in &info.entries {
        let mut check = EntryCheck {
            kind: EntryKind::Region,
            index: e.index,
            entry_off: e.entry_off,
            roff: e.roff,
            rsz: e.rsz,
            expected: e.hash,
            actual: [0u8; 32],
            ok: false,
            skipped: false,
        };
        if e.hash.iter().all(|b| *b == 0) {
            check.kind = EntryKind::Empty;
            check.skipped = true;
            check.ok = true;
            out.push(check);
            continue;
        }
        if !e.in_bounds {
            check.kind = EntryKind::OutOfBounds;
            out.push(check);
            continue;
        }
        if e.self_entry {
            check.kind = EntryKind::SelfEntry;
            let mut region = data[e.roff..e.roff + e.rsz].to_vec();
            let rel = e.entry_off + 52 - e.roff;
            if rel + 32 <= region.len() {
                region[rel..rel + 32].fill(0);
            }
            check.actual = sha256(&region);
            check.ok = check.actual == check.expected;
            out.push(check);
            continue;
        }
        let region = &data[e.roff..e.roff + e.rsz];
        let empty_hash = sha256_fill(0xff, e.rsz);
        if check.expected == empty_hash && region.iter().any(|b| *b != 0xff) {
            check.kind = EntryKind::LegacyEmpty;
            check.actual = empty_hash;
            check.ok = true;
            check.skipped = true;
            out.push(check);
            continue;
        }
        check.actual = sha256(region);
        check.ok = check.actual == check.expected;
        out.push(check);
    }
    out
}

pub fn coverage(entries: &[HfdmEntry]) -> Vec<(usize, usize)> {
    let mut ranges: Vec<(usize, usize)> = entries
        .iter()
        .filter(|e| e.rsz > 0 && e.in_bounds && e.hash.iter().any(|b| *b != 0))
        .map(|e| (e.roff, e.roff + e.rsz))
        .collect();
    ranges.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (a, b) in ranges {
        if let Some(last) = out.last_mut() {
            if a <= last.1 {
                if b > last.1 {
                    last.1 = b;
                }
                continue;
            }
        }
        out.push((a, b));
    }
    out
}

pub fn uncovered_range(
    start: usize,
    end: usize,
    cov: &[(usize, usize)],
    limit: usize,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let end = end.min(limit);
    let mut p = start.min(end);
    for &(a, b) in cov {
        if b <= p {
            continue;
        }
        if a >= end {
            break;
        }
        if a > p {
            out.push((p, a.min(end)));
        }
        p = p.max(b);
        if p >= end {
            break;
        }
    }
    if p < end {
        out.push((p, end));
    }
    out
}

#[derive(Clone, Debug)]
pub struct CoverResult {
    pub index: usize,
    pub entry_off: usize,
    pub roff: usize,
    pub old_rsz: usize,
    pub new_rsz: usize,
    pub changed: bool,
}

/// Extend one existing HFDM entry to cover `start..start+len`.
///
/// Preference order:
/// 1. the entry with the largest region end at or before `start`,
/// 2. the entry containing `start`.
/// Entries are never shrunk. The HFDM header checksum is recomputed.
pub fn extend_cover(
    payload: &mut [u8],
    info: &HfdmInfo,
    start: usize,
    len: usize,
) -> Result<CoverResult> {
    let end = start
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("cover range overflows usize"))?;
    if end > payload.len() {
        bail!(
            "cover range {:#x}..{:#x} exceeds payload size {:#x}",
            start,
            end,
            payload.len()
        );
    }
    let usable = |e: &HfdmEntry| {
        !e.self_entry && e.rsz > 0 && e.hash.iter().any(|b| *b != 0) && e.in_bounds
    };

    // If the union of existing entries already covers the whole range there is
    // nothing to extend; extending one entry would only create an overlap.
    let mut covered_until = start;
    let mut spans: Vec<(usize, usize)> = info
        .entries
        .iter()
        .filter(|e| usable(*e))
        .map(|e| (e.roff, e.roff.saturating_add(e.rsz)))
        .collect();
    spans.sort_unstable();
    for (rs, re) in spans {
        if rs > covered_until {
            break;
        }
        covered_until = covered_until.max(re);
        if covered_until >= end {
            break;
        }
    }
    if covered_until >= end {
        return Ok(CoverResult {
            index: usize::MAX,
            entry_off: 0,
            roff: start,
            old_rsz: end - start,
            new_rsz: end - start,
            changed: false,
        });
    }

    let before = info
        .entries
        .iter()
        .filter(|e| usable(*e))
        .filter(|e| e.roff.saturating_add(e.rsz) <= start)
        .max_by_key(|e| e.roff.saturating_add(e.rsz));
    let containing = info
        .entries
        .iter()
        .filter(|e| usable(*e))
        .filter(|e| e.roff <= start && start < e.roff.saturating_add(e.rsz))
        .max_by_key(|e| e.roff);
    // Prefer the entry that already contains the range start: extending it is
    // monotonic.  Falling back to an entry that merely ends before the range
    // would pick a smaller region and look like growth even when the range is
    // already covered by a later entry.
    let target = match containing.or(before) {
        Some(t) => t,
        None => bail!(
            "no usable HFDM entry ends at/before {:#x} or contains it; cannot cover {:#x}..{:#x}",
            start,
            start,
            end
        ),
    };
    let new_rsz = end - target.roff;
    if new_rsz <= target.rsz {
        return Ok(CoverResult {
            index: target.index,
            entry_off: target.entry_off,
            roff: target.roff,
            old_rsz: target.rsz,
            new_rsz: target.rsz,
            changed: false,
        });
    }
    if target.entry_off.saturating_add(48) > payload.len() {
        bail!("HFDM entry {:#x} is outside payload", target.entry_off);
    }
    payload[target.entry_off + 40..target.entry_off + 48]
        .copy_from_slice(&(new_rsz as u64).to_le_bytes());

    let hoff = info.off;
    if hoff.saturating_add(0x1c) > payload.len() {
        bail!("HFDM header at {:#x} is outside payload", hoff);
    }
    let mut sum = 0u32;
    for i in 0..0x1c {
        if i == 19 {
            continue;
        }
        sum = sum.wrapping_add(payload[hoff + i] as u32);
    }
    payload[hoff + 19] = (0u32.wrapping_sub(sum) & 0xff) as u8;

    Ok(CoverResult {
        index: target.index,
        entry_off: target.entry_off,
        roff: target.roff,
        old_rsz: target.rsz,
        new_rsz,
        changed: true,
    })
}
