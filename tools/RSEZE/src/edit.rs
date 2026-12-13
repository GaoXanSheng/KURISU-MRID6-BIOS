use crate::fv::{self, File, Image, Section};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const PAYLOAD_LEN: usize = 0x2000000;
pub const MAX_INNER_FV: usize = 0x1800000;
const PAYLOAD_BASE_HINT: usize = 0x1000000;
/// Project FV04: independent 4 MiB volume (`0x01680000..0x01A80000`, inside HFDM[39]).
pub const FV04_OFF: usize = 0x0168_0000;
pub const FV04_LEN: usize = 0x40_0000;
const FV_BLOCK_MAP_OFF: usize = 0x38;

#[derive(Serialize, Deserialize)]
pub struct ImageJson {
    pub base: String,
    pub base_size: usize,
    pub payload_offset: usize,
    pub payload_length: usize,
    pub volumes: Vec<VolJson>,
}

#[derive(Serialize, Deserialize)]
pub struct VolJson {
    #[serde(default)]
    pub index: Option<usize>,
    pub off: usize,
    pub len: usize,
    pub kind: String,
    pub path: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PackOptions {
    pub allow_over_24mb: bool,
    pub shrink_inner: bool,
}

#[derive(Debug, Deserialize)]
pub struct MkFvManifest {
    pub guid: String,
    pub attr: u32,
    #[serde(default = "default_hdr_len")]
    pub hdr_len: usize,
    #[serde(default = "default_block_len")]
    pub block_len: u32,
    pub size: u64,
    pub entries: Vec<MkFvEntry>,
}

#[derive(Debug, Deserialize)]
pub struct MkFvEntry {
    pub file: String,
    #[serde(default)]
    pub typ: Option<u8>,
    #[serde(default)]
    pub pad: bool,
}

fn default_hdr_len() -> usize {
    0x48
}

fn default_block_len() -> u32 {
    0x1000
}

#[derive(Serialize, Deserialize)]
pub struct FvJson {
    pub index: usize,
    pub hdr_len: usize,
    pub attr: u32,
    pub fs_guid: String,
    pub inner_off: usize,
    pub inner_len: usize,
    pub entries: Vec<EntryJson>,
}

#[derive(Serialize, Deserialize)]
pub struct EntryJson {
    pub guid: String,
    pub typ: u8,
    pub state: u8,
    pub name: String,
    pub off: usize,
    pub size: usize,
    pub pad: bool,
    pub file: Option<String>,
}

pub struct Edit {
    pub replace: Option<(usize, Vec<u8>)>,
    pub delete: Option<usize>,
    pub append: Option<Vec<u8>>,
}

impl Edit {
    pub fn none() -> Self {
        Edit { replace: None, delete: None, append: None }
    }
}

fn fix_fv_checksum(fv: &mut [u8], hdr_len: usize) {
    if hdr_len < 0x38 || hdr_len % 2 != 0 || hdr_len > fv.len() {
        return;
    }
    fv[0x32..0x34].fill(0);
    let mut sum: u16 = 0;
    for i in (0..hdr_len).step_by(2) {
        sum = sum.wrapping_add(u16::from_le_bytes([fv[i], fv[i + 1]]));
    }
    let fix = 0u16.wrapping_sub(sum);
    fv[0x32..0x34].copy_from_slice(&fix.to_le_bytes());
}

fn fix_ffs_checksum(ffs: &mut [u8], hdr_len: usize) {
    if hdr_len < 24 || hdr_len > ffs.len() {
        return;
    }
    // PI spec: the header checksum (byte 16) excludes the IntegrityCheck.Data
    // marker (byte 17) and the State byte (byte 23).  Every vendor FFS in the
    // V40 image follows this rule.  Zero the checksum byte before summing so
    // the fixer is idempotent.
    ffs[16] = 0;
    let mut sum: u8 = 0;
    for i in 0..hdr_len {
        if i == 17 || i == 23 {
            continue;
        }
        sum = sum.wrapping_add(ffs[i]);
    }
    ffs[16] = 0u8.wrapping_sub(sum);
}

fn align4k(v: usize) -> usize {
    (v + 0xFFF) & !0xFFF
}

fn le_u24(data: &[u8], off: usize) -> Option<usize> {
    if off + 3 > data.len() {
        return None;
    }
    Some(data[off] as usize | ((data[off + 1] as usize) << 8) | ((data[off + 2] as usize) << 16))
}

fn le_u32(data: &[u8], off: usize) -> Option<u32> {
    if off + 4 > data.len() {
        return None;
    }
    Some(u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]))
}

fn le_u64(data: &[u8], off: usize) -> Option<u64> {
    if off + 8 > data.len() {
        return None;
    }
    Some(u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ]))
}

#[derive(Clone, Copy)]
struct BlockMapEntry {
    off: usize,
    num_blocks: u32,
    block_len: u32,
}

/// Parse the FV block map at 0x38: a sequence of (NumBlocks, BlockLength)
/// pairs terminated by a zero NumBlocks. Entries with a zero block length
/// cannot describe a size and are skipped.
fn parse_block_map(fv: &[u8], hdr_len: usize) -> Result<Vec<BlockMapEntry>, String> {
    let mut out = Vec::new();
    if hdr_len < 0x40 {
        return Ok(out);
    }
    let limit = hdr_len.min(fv.len());
    let mut off = FV_BLOCK_MAP_OFF;
    while off + 4 <= limit {
        let num_blocks = u32::from_le_bytes([fv[off], fv[off + 1], fv[off + 2], fv[off + 3]]);
        if num_blocks == 0 {
            break;
        }
        if off + 8 > limit {
            return Err(format!(
                "FV block map entry at 0x{:X} is truncated by header length 0x{:X}",
                off, hdr_len
            ));
        }
        let block_len =
            u32::from_le_bytes([fv[off + 4], fv[off + 5], fv[off + 6], fv[off + 7]]);
        if block_len != 0 {
            out.push(BlockMapEntry { off, num_blocks, block_len });
        }
        off += 8;
    }
    Ok(out)
}

fn block_map_total(entries: &[BlockMapEntry]) -> Result<u64, String> {
    let mut total: u64 = 0;
    for e in entries {
        let add = (e.num_blocks as u64)
            .checked_mul(e.block_len as u64)
            .ok_or_else(|| "FV block map entry overflows u64".to_string())?;
        total = total
            .checked_add(add)
            .ok_or_else(|| "FV block map total overflows u64".to_string())?;
    }
    Ok(total)
}

/// Compute a final FvLength that the current block map can describe. If the
/// requested length differs from the existing block-map total, round it up to
/// a multiple of the last block length and verify the last entry can absorb
/// the difference. Multi-entry maps keep all but the last entry untouched.
fn adjust_fv_len(fv: &[u8], hdr_len: usize, requested: usize) -> Result<usize, String> {
    let entries = parse_block_map(fv, hdr_len)?;
    let last = match entries.last() {
        Some(e) => *e,
        None => return Ok(requested),
    };
    let total = block_map_total(&entries)?;
    if total == requested as u64 {
        return Ok(requested);
    }
    let last_bytes = last.num_blocks as u64 * last.block_len as u64;
    let sum_prior = total - last_bytes;
    let mut target = requested as u64;
    if target < sum_prior {
        return Err(format!(
            "FV block map cannot represent FvLength 0x{:X}: fixed block map entries consume 0x{:X} bytes",
            requested, sum_prior
        ));
    }
    let block_len = last.block_len as u64;
    let rem = target % block_len;
    if rem != 0 {
        target = target
            .checked_add(block_len - rem)
            .ok_or_else(|| "FV block map size overflow".to_string())?;
    }
    if (target - sum_prior) % block_len != 0 {
        return Err(format!(
            "FV block map cannot represent FvLength 0x{:X}: fixed entries end at 0x{:X}, last block length is 0x{:X}",
            target, sum_prior, block_len
        ));
    }
    let count = (target - sum_prior) / block_len;
    if count > u32::MAX as u64 {
        return Err(format!("FV block map entry count {} exceeds u32", count));
    }
    usize::try_from(target).map_err(|_| format!("FvLength 0x{:X} does not fit this platform", target))
}

/// Write the adjusted count into the last block-map entry and verify that the
/// map still sums to `new_len`. The terminator entry is left untouched.
fn write_fv_block_map(out: &mut [u8], hdr_len: usize, new_len: usize) -> Result<(), String> {
    let entries = parse_block_map(out, hdr_len)?;
    let last = match entries.last() {
        Some(e) => *e,
        None => return Ok(()),
    };
    let total = block_map_total(&entries)?;
    if total == new_len as u64 {
        return Ok(());
    }
    let last_bytes = last.num_blocks as u64 * last.block_len as u64;
    let sum_prior = total - last_bytes;
    let block_len = last.block_len as u64;
    if (new_len as u64) < sum_prior || ((new_len as u64) - sum_prior) % block_len != 0 {
        return Err(format!(
            "FV block map cannot describe FvLength 0x{:X}: fixed entries end at 0x{:X}, last block length is 0x{:X}",
            new_len, sum_prior, block_len
        ));
    }
    let count = ((new_len as u64) - sum_prior) / block_len;
    if count > u32::MAX as u64 {
        return Err(format!("FV block map entry count {} exceeds u32", count));
    }
    let end = last.off + 4;
    if end > out.len() {
        return Err("FV block map entry lies outside volume header".into());
    }
    out[last.off..end].copy_from_slice(&(count as u32).to_le_bytes());
    if sum_prior + count * block_len != new_len as u64 {
        return Err(format!("FV block map does not sum to FvLength 0x{:X}", new_len));
    }
    Ok(())
}

/// Locate the section-17 header whose body starts at `inner_off`. Both the
/// ordinary 4-byte header and the extended 8-byte header are recognised.
fn find_section_17(data: &[u8], inner_off: usize) -> Option<(usize, usize)> {
    let mut off = 0usize;
    while off + 4 <= data.len() && off + 4 <= inner_off {
        let mut size = le_u24(data, off)?;
        let typ = data[off + 3];
        let hdr = if size == 0xFFFFFF {
            if off + 8 > data.len() {
                return None;
            }
            size = le_u32(data, off + 4)? as usize;
            8
        } else {
            4
        };
        if size < hdr {
            return None;
        }
        if typ == 0x17 && off + hdr == inner_off {
            return Some((off, hdr));
        }
        let next = fv::align4(off + size);
        if next <= off || next > data.len() {
            return None;
        }
        off = next;
    }
    None
}

fn section_17_total(data: &[u8], off: usize, hdr: usize) -> Option<usize> {
    if hdr == 8 {
        le_u32(data, off + 4).map(|v| v as usize)
    } else {
        le_u24(data, off)
    }
}

fn set_section_17_total(
    image: &mut [u8],
    off: usize,
    hdr: usize,
    total: usize,
) -> Result<(), String> {
    if hdr == 8 {
        if off + 8 > image.len() {
            return Err("section-17 header is truncated".into());
        }
        let value = u32::try_from(total)
            .map_err(|_| format!("section 0x17 total 0x{:X} exceeds u32", total))?;
        image[off + 4..off + 8].copy_from_slice(&value.to_le_bytes());
    } else {
        if off + 4 > image.len() {
            return Err("section-17 header is truncated".into());
        }
        if total >= 0xFFFFFF {
            return Err(format!(
                "section 0x17 total 0x{:X} needs an extended header",
                total
            ));
        }
        image[off..off + 3].copy_from_slice(&(total as u32).to_le_bytes()[..3]);
    }
    Ok(())
}

pub fn rebuild_fv(fv: &[u8], files: &[File], edit: &Edit) -> Result<Vec<u8>, String> {
    let hdr_len = u16::from_le_bytes([fv[0x30], fv[0x31]]) as usize;
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    for (i, f) in files.iter().enumerate() {
        if edit.delete == Some(i) {
            continue;
        }
        if let Some((idx, bytes)) = &edit.replace {
            if *idx == i {
                let mut b = bytes.clone();
                if b.len() < 24 {
                    return Err("replacement FFS shorter than 24 bytes".into());
                }
                if b.len() > 0xFFFFFF {
                    return Err("replacement FFS exceeds 16MB".into());
                }
                let sz = (b.len() as u32).to_le_bytes();
                if b[20..23] != sz[..3] {
                    b[20..23].copy_from_slice(&sz[..3]);
                    fix_ffs_checksum(&mut b, 24);
                }
                bodies.push(b);
                continue;
            }
        }
        bodies.push(fv[f.off..f.off + f.size].to_vec());
    }
    if let Some(b) = &edit.append {
        let mut b = b.clone();
        if b.len() < 24 {
            return Err("appended FFS shorter than 24 bytes".into());
        }
        let sz = (b.len() as u32).to_le_bytes();
        if b[20..23] != sz[..3] {
            b[20..23].copy_from_slice(&sz[..3]);
            fix_ffs_checksum(&mut b, 24);
        }
        bodies.push(b);
    }

    let mut pos = hdr_len;
    for b in &bodies {
        pos = fv::align8(pos + b.len());
    }
    let old_len = fv.len();
    let mut new_len = old_len.max(pos);
    if new_len > old_len && parse_block_map(fv, hdr_len)?.is_empty() {
        new_len = align4k(new_len);
    }
    new_len = adjust_fv_len(fv, hdr_len, new_len)?;
    let mut out = vec![0xFFu8; new_len];
    out[..hdr_len].copy_from_slice(&fv[..hdr_len]);
    let mut p = hdr_len;
    for b in &bodies {
        out[p..p + b.len()].copy_from_slice(b);
        p = fv::align8(p + b.len());
    }
    out[0x20..0x28].copy_from_slice(&(new_len as u64).to_le_bytes());
    write_fv_block_map(&mut out, hdr_len, new_len)?;
    fix_fv_checksum(&mut out, hdr_len);
    Ok(out)
}

fn seven_zip() -> String {
    if let Ok(p) = std::env::var("SEVEN_ZIP") {
        return p;
    }
    let default = r"C:\Program Files\7-Zip\7z.exe";
    if std::path::Path::new(default).exists() {
        return default.to_string();
    }
    "7z".to_string()
}

fn lzma_compress(data: &[u8]) -> Result<Vec<u8>, String> {
    let dir = std::env::temp_dir().join(format!(
        "rseze-lzma-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    let inp = dir.join("in.bin");
    let arc = dir.join("a.7z");
    std::fs::write(&inp, data).map_err(|e| format!("{}: {}", inp.display(), e))?;
    let seven = seven_zip();
    let out = std::process::Command::new(&seven)
        .args([
            "a",
            "-mf=off",
            "-m0=lzma:d=16m:lc=3:lp=0:pb=2",
            "-mx=5",
        ])
        .arg(&arc)
        .arg(&inp)
        .output()
        .map_err(|e| format!("{}: {} (set SEVEN_ZIP)", seven, e))?;
    let result = (|| -> Result<Vec<u8>, String> {
        if !out.status.success() {
            return Err(format!(
                "7z failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let b = std::fs::read(&arc).map_err(|e| format!("{}: {}", arc.display(), e))?;
        if b.len() < 32 || &b[..6] != b"7z\xbc\xaf\x27\x1c" {
            return Err("7z output is not a 7z archive".into());
        }
        let next = u64::from_le_bytes(b[12..20].try_into().unwrap()) as usize;
        if 32 + next > b.len() {
            return Err("7z packed stream overruns archive".into());
        }
        let mut alone = Vec::with_capacity(13 + next);
        alone.push(0x5d);
        alone.extend_from_slice(&(1u32 << 24).to_le_bytes());
        alone.extend_from_slice(&(data.len() as u64).to_le_bytes());
        alone.extend_from_slice(&b[32..32 + next]);
        let mut check = Vec::new();
        lzma_rs::lzma_decompress(&mut std::io::Cursor::new(&alone), &mut check)
            .map_err(|e| format!("recompressed stream does not decode: {}", e))?;
        if check != data {
            return Err("recompressed stream decodes to different bytes".into());
        }
        Ok(alone)
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn outer_section(files: &[File]) -> Option<(usize, &File, &Section)> {
    for (i, f) in files.iter().enumerate() {
        for s in &f.sections {
            if s.typ == 0x02 {
                return Some((i, f, s));
            }
        }
    }
    None
}

pub fn rewrite_compressed(fd: &[u8], img: &Image, vol_idx: usize, new_inner: &[u8]) -> Result<Vec<u8>, String> {
    let v = &img.volumes[vol_idx];
    let inner = v.inner.as_ref().ok_or("volume is not compressed")?;
    let (_, outer_file, sec) = outer_section(&v.files).ok_or("outer GUIDed section not found")?;

    // Check the decompressed image before compressing it. If any of these
    // lengths are stale we must not write a partially updated wrapper.
    let inner_fv_hdr = inner
        .off
        .checked_add(0x20)
        .ok_or_else(|| format!("inner FV offset 0x{:X} overflows", inner.off))?;
    let inner_fv_len = le_u64(new_inner, inner_fv_hdr)
        .ok_or("post-pack check: decompressed inner FV header is truncated")?
        as usize;
    let inner_expect = new_inner
        .len()
        .checked_sub(inner.off)
        .ok_or_else(|| format!("inner FV offset 0x{:X} lies outside decompressed image 0x{:X}", inner.off, new_inner.len()))?;
    if inner_fv_len != inner_expect {
        return Err(format!(
            "post-pack check: inner FvLength 0x{:X} != decompressed inner size 0x{:X}",
            inner_fv_len, inner_expect
        ));
    }
    let (sec17_off, sec17_hdr) = find_section_17(new_inner, inner.off)
        .ok_or("post-pack check: inner FV is not wrapped by a section-17 header")?;
    let sec17_total = section_17_total(new_inner, sec17_off, sec17_hdr)
        .ok_or("post-pack check: section-17 size is truncated")?;
    let sec17_expect = new_inner.len() - sec17_off;
    if sec17_total != sec17_expect {
        return Err(format!(
            "post-pack check: section 0x17 total 0x{:X} != decompressed blob length 0x{:X}",
            sec17_total, sec17_expect
        ));
    }

    let blob = lzma_compress(new_inner)?;
    let new_sec_len = sec.hdr + 16 + 4 + blob.len();
    let new_ffs_len = 24 + new_sec_len;
    if new_ffs_len >= 0xFFFFFF {
        return Err("recompressed payload exceeds 16MB FFS limit".into());
    }
    let fv_len = v.len;
    let ffs_off = outer_file.off;
    if v.off.checked_add(fv_len).map(|end| end > fd.len()).unwrap_or(true) {
        return Err(format!(
            "post-pack check: outer FV{} range 0x{:X}..0x{:X} lies outside the image",
            vol_idx,
            v.off,
            v.off.saturating_add(fv_len)
        ));
    }
    if ffs_off + new_ffs_len > fv_len {
        return Err(format!(
            "recompressed payload needs 0x{:X} bytes but only 0x{:X} remain in FV{}",
            new_ffs_len,
            fv_len - ffs_off,
            vol_idx
        ));
    }

    let mut out = fd.to_vec();
    let vol = &mut out[v.off..v.off + fv_len];
    let ffs = &mut vol[ffs_off..ffs_off + new_ffs_len];
    ffs.fill(0);
    ffs[..16].copy_from_slice(&outer_file.guid);
    ffs[16] = 0;
    ffs[17] = 0xAA;
    ffs[18] = outer_file.typ;
    ffs[19] = 0;
    ffs[20..23].copy_from_slice(&(new_ffs_len as u32).to_le_bytes()[..3]);
    ffs[23] = outer_file.state;
    let sh = &mut ffs[24..24 + new_sec_len];
    let sec_body = sec.hdr + 20;
    let guid_src = &fd[sec.off + sec.hdr..sec.off + sec.hdr + 16];
    let attrs_src = &fd[sec.off + sec.hdr + 18..sec.off + sec.hdr + 20];
    if sec.hdr == 8 {
        sh[0..3].fill(0xFF);
        sh[3] = sec.typ;
        sh[4..8].copy_from_slice(&(new_sec_len as u32).to_le_bytes());
        sh[8..24].copy_from_slice(guid_src);
        sh[24..26].copy_from_slice(&(sec_body as u16).to_le_bytes());
        sh[26..28].copy_from_slice(attrs_src);
    } else {
        sh[0..3].copy_from_slice(&(new_sec_len as u32).to_le_bytes()[..3]);
        sh[3] = sec.typ;
        sh[4..20].copy_from_slice(guid_src);
        sh[20..22].copy_from_slice(&(sec_body as u16).to_le_bytes());
        sh[22..24].copy_from_slice(attrs_src);
    }
    sh[sec_body..sec_body + blob.len()].copy_from_slice(&blob);

    let remain = fv_len - ffs_off - new_ffs_len;
    vol[ffs_off + new_ffs_len..ffs_off + new_ffs_len + remain].fill(0xFF);
    let updated_used_size = sync_fv_ext_used_size(vol, ffs_off + new_ffs_len);
    fix_ffs_checksum(&mut out[v.off + ffs_off..v.off + ffs_off + new_ffs_len], 24);
    fix_fv_checksum(&mut out[v.off..v.off + fv_len], v.hdr_len);

    // Read the bytes back and verify the whole wrapper chain.
    if v.off + fv_len > out.len() {
        return Err("post-pack check: outer FV lies outside the image".into());
    }
    let check_vol = &out[v.off..v.off + fv_len];
    if ffs_off + new_ffs_len > check_vol.len() {
        return Err(format!(
            "post-pack check: FFS chain needs 0x{:X} bytes but only 0x{:X} fit in FV{}",
            new_ffs_len,
            check_vol.len().saturating_sub(ffs_off),
            vol_idx
        ));
    }
    let ffs = &check_vol[ffs_off..ffs_off + new_ffs_len];
    let ffs_size_field = le_u24(ffs, 20).ok_or("post-pack check: outer FFS header truncated")?;
    let ffs_hdr = if ffs_size_field == 0xFFFFFF { 32 } else { 24 };
    let ffs_size = if ffs_hdr == 32 {
        le_u64(ffs, 24).ok_or("post-pack check: extended FFS header truncated")? as usize
    } else {
        ffs_size_field
    };
    if ffs_size != new_ffs_len {
        return Err(format!(
            "post-pack check: outer FFS size 0x{:X} != expected 0x{:X}",
            ffs_size, new_ffs_len
        ));
    }
    if ffs_hdr + new_sec_len > new_ffs_len {
        return Err("post-pack check: outer section overruns its FFS".into());
    }
    let sec_size_field = le_u24(ffs, ffs_hdr).ok_or("post-pack check: outer section header truncated")?;
    let sec_size = if sec_size_field == 0xFFFFFF {
        le_u32(ffs, ffs_hdr + 4).ok_or("post-pack check: extended section header truncated")? as usize
    } else {
        sec_size_field
    };
    if sec_size != new_sec_len {
        return Err(format!(
            "post-pack check: outer section size 0x{:X} != recompressed section 0x{:X}",
            sec_size, new_sec_len
        ));
    }
    if ffs_hdr + sec_size != ffs_size {
        return Err(format!(
            "post-pack check: outer FFS size 0x{:X} != header 0x{:X} + section 0x{:X}",
            ffs_size, ffs_hdr, sec_size
        ));
    }
    if let Some((used_off, expected_used)) = updated_used_size {
        let actual_used = le_u32(check_vol, used_off)
            .ok_or("post-pack check: FV ext USED_SIZE field truncated")?;
        if actual_used != expected_used {
            return Err(format!(
                "post-pack check: FV ext USED_SIZE 0x{:X} != expected 0x{:X}",
                actual_used, expected_used
            ));
        }
    }
    Ok(out)
}

/// Update `EFI_FV_EXT_TYPE_USED_SIZE_TYPE` (entry type `0x0003`, size `8`) in the
/// FV extended header when present. Per UEFI PI 1.7 Vol. 3 §3.2.1.4, `UsedSize`
/// is the 8-byte-aligned number of bytes used from the start of the FV header
/// (e.g. `(0x80 + ffs_size + 7) & ~7` for FV1 at `0x107D000`).
fn sync_fv_ext_used_size(vol: &mut [u8], used_end: usize) -> Option<(usize, u32)> {
    if vol.len() < 0x38 {
        return None;
    }
    let ext_off = u16::from_le_bytes([vol[0x34], vol[0x35]]) as usize;
    if ext_off == 0 || ext_off.checked_add(20)? > vol.len() {
        return None;
    }
    let ext_size = u32::from_le_bytes([
        vol[ext_off + 16],
        vol[ext_off + 17],
        vol[ext_off + 18],
        vol[ext_off + 19],
    ]) as usize;
    let ext_end = ext_off.checked_add(ext_size)?;
    if ext_size < 20 || ext_end > vol.len() {
        return None;
    }
    let mut p = ext_off + 20;
    while p + 4 <= ext_end {
        let entry_size = u16::from_le_bytes([vol[p], vol[p + 1]]) as usize;
        let entry_type = u16::from_le_bytes([vol[p + 2], vol[p + 3]]);
        if entry_size < 4 || p.checked_add(entry_size)? > ext_end {
            break;
        }
        if entry_type == 0x0003 && entry_size == 8 {
            let aligned = ((used_end + 7) & !7) as u32;
            vol[p + 4..p + 8].copy_from_slice(&aligned.to_le_bytes());
            return Some((p + 4, aligned));
        }
        p += entry_size;
    }
    None
}

pub fn apply_edit(fd: &[u8], img: &Image, vol_idx: usize, edit: &Edit) -> Result<Vec<u8>, String> {
    let v = &img.volumes[vol_idx];
    if let Some(inner) = &v.inner {
        let buf = v.inner_bytes.as_deref().ok_or("inner bytes missing")?;
        let new_inner_fv = rebuild_fv(&buf[inner.off..inner.off + inner.len], &inner.files, edit)?;
        if new_inner_fv == buf[inner.off..inner.off + inner.len] {
            return Ok(fd.to_vec());
        }
        let mut image = buf.to_vec();
        if new_inner_fv.len() != inner.len {
            let (sec_off, sec_hdr) = find_section_17(&image, inner.off)
                .ok_or("inner FV is not wrapped by a section-17 header")?;
            let total = image.len() - sec_off + new_inner_fv.len() - inner.len;
            set_section_17_total(&mut image, sec_off, sec_hdr, total)?;
        }
        image.splice(inner.off..inner.off + inner.len, new_inner_fv);
        return rewrite_compressed(fd, img, vol_idx, &image);
    }
    let fv = &fd[v.off..v.off + v.len];
    let new_fv = rebuild_fv(fv, &v.files, edit)?;
    if new_fv == fv {
        return Ok(fd.to_vec());
    }
    if new_fv.len() > v.len {
        return Err(format!("FV{} would grow past its slot (0x{:X} > 0x{:X})", vol_idx, new_fv.len(), v.len));
    }
    let mut out = fd.to_vec();
    out[v.off..v.off + new_fv.len()].copy_from_slice(&new_fv);
    out[v.off + new_fv.len()..v.off + v.len].fill(0xFF);
    Ok(out)
}

fn safe_name(txt: &str, guid: &str, max_len: usize) -> String {
    let mut s: String = txt
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    s = s.trim_matches('_').to_string();
    if s.is_empty() {
        s = guid.chars().take(8).collect();
    }
    if s.len() > max_len {
        s.truncate(max_len);
    }
    s
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{}: {}", path.display(), e))
}

fn rebuild_fv_from(fv: &[u8], bodies: &[Vec<u8>], shrink: bool) -> Result<Vec<u8>, String> {
    if fv.len() < 0x40 {
        return Err("inner FV shorter than its header".into());
    }
    let hdr_len = u16::from_le_bytes([fv[0x30], fv[0x31]]) as usize;
    if hdr_len < 0x38 || hdr_len > fv.len() {
        return Err(format!("bad inner FV header length 0x{:X}", hdr_len));
    }
    let mut pos = hdr_len;
    for b in bodies {
        pos = fv::align8(pos + b.len());
    }
    let old_len = fv.len();
    let mut new_len = if shrink {
        align4k(hdr_len.max(pos))
    } else {
        let mut n = old_len.max(pos);
        if n > old_len && parse_block_map(fv, hdr_len)?.is_empty() {
            n = align4k(n);
        }
        n
    };
    new_len = adjust_fv_len(fv, hdr_len, new_len)?;
    let mut out = vec![0xFFu8; new_len];
    out[..hdr_len].copy_from_slice(&fv[..hdr_len]);
    let mut p = hdr_len;
    for b in bodies {
        if p + b.len() > out.len() {
            return Err("inner FV body overruns volume".into());
        }
        out[p..p + b.len()].copy_from_slice(b);
        p = fv::align8(p + b.len());
    }
    out[0x20..0x28].copy_from_slice(&(new_len as u64).to_le_bytes());
    write_fv_block_map(&mut out, hdr_len, new_len)?;
    fix_fv_checksum(&mut out, hdr_len);
    Ok(out)
}

fn rebuild_inner(
    vol: &fv::Volume,
    fj: &FvJson,
    vol_dir: &Path,
    allow_over_24mb: bool,
    shrink_inner: bool,
) -> Result<Vec<u8>, String> {
    let inner = vol.inner.as_ref().ok_or("volume is not compressed")?;
    let blob = vol.inner_bytes.as_deref().ok_or("inner bytes missing")?;
    let fv = blob
        .get(inner.off..inner.off + inner.len)
        .ok_or("inner FV range outside decompressed image")?;
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    let mut known: Vec<String> = Vec::new();
    let mut insert_at = 0usize;
    for e in &fj.entries {
        if e.pad {
            let start = inner.off + e.off;
            let pad = blob
                .get(start..start + e.size)
                .ok_or("pad range outside decompressed image")?;
            bodies.push(pad.to_vec());
            continue;
        }
        let fname = e.file.as_ref().ok_or("manifest entry without file")?;
        known.push(fname.clone());
        let mut b = std::fs::read(vol_dir.join(fname))
            .map_err(|er| format!("{}: {}", vol_dir.join(fname).display(), er))?;
        if b.len() < 24 {
            return Err(format!("{}: shorter than an FFS header", fname));
        }
        let sz = (b.len() as u32).to_le_bytes();
        if b[20..23] != sz[..3] {
            b[20..23].copy_from_slice(&sz[..3]);
            fix_ffs_checksum(&mut b, 24);
        }
        bodies.push(b);
        insert_at = bodies.len();
    }
    let mut extra: Vec<String> = std::fs::read_dir(vol_dir)
        .map_err(|e| format!("{}: {}", vol_dir.display(), e))?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(".ffs") && !known.iter().any(|k| k == n))
        .collect();
    extra.sort();
    for name in extra {
        let mut b = std::fs::read(vol_dir.join(&name))
            .map_err(|e| format!("{}: {}", vol_dir.join(&name).display(), e))?;
        if b.len() < 24 {
            return Err(format!("{}: shorter than an FFS header", name));
        }
        let sz = (b.len() as u32).to_le_bytes();
        if b[20..23] != sz[..3] {
            b[20..23].copy_from_slice(&sz[..3]);
            fix_ffs_checksum(&mut b, 24);
        }
        bodies.insert(insert_at, b);
        insert_at += 1;
    }
    let new_fv = rebuild_fv_from(fv, &bodies, shrink_inner)?;
    if new_fv.len() > MAX_INNER_FV && !allow_over_24mb {
        return Err(format!(
            "inner FV would be 0x{:X} bytes ({}), over the 24 MiB limit 0x{:X} ({}); \
             remove or move modules out of the inner volume, or pass --allow-over-24mb",
            new_fv.len(),
            new_fv.len(),
            MAX_INNER_FV,
            MAX_INNER_FV
        ));
    }
    let mut image = blob.to_vec();
    if new_fv != fv {
        if new_fv.len() != inner.len {
            let (sec_off, sec_hdr) = find_section_17(&image, inner.off)
                .ok_or("inner FV is not wrapped by a section-17 header")?;
            let total = image.len() - sec_off + new_fv.len() - inner.len;
            set_section_17_total(&mut image, sec_off, sec_hdr, total)?;
        }
        image.splice(inner.off..inner.off + inner.len, new_fv);
    }
    Ok(image)
}

fn rel_path(p: &Path) -> String {
    let q = if p.is_absolute() {
        match std::env::current_dir().ok().and_then(|cwd| p.strip_prefix(&cwd).ok().map(|r| r.to_path_buf())) {
            Some(r) => r,
            None => p.to_path_buf(),
        }
    } else {
        p.to_path_buf()
    };
    q.to_string_lossy().replace('\\', "/")
}

pub fn unpack(img: &Image, base_path: &str, dir: &Path, force: bool) -> Result<(), String> {
    unpack_with(img, base_path, dir, force, false)
}

/// Unpack the base image.  When `with_fv04` is set, the generated IMAGE.json
/// also contains the project's `raw-new` FV04 entry so that a subsequent
/// `pack` keeps the independent volume instead of silently dropping it.
pub fn unpack_with(
    img: &Image,
    base_path: &str,
    dir: &Path,
    force: bool,
    with_fv04: bool,
) -> Result<(), String> {
    if dir.exists() {
        if !force {
            return Err(format!("{} exists; pass --force to re-unpack", dir.display()));
        }
        std::fs::remove_dir_all(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {}", dir.display(), e))?;
    let first = img.volumes.first().ok_or("no firmware volume found")?;
    let payload_offset = first.off.saturating_sub(PAYLOAD_BASE_HINT);
    if payload_offset + PAYLOAD_LEN > img.data.len() {
        return Err(format!(
            "payload 0x{:X}..0x{:X} outside image ({} bytes)",
            payload_offset,
            payload_offset + PAYLOAD_LEN,
            img.data.len()
        ));
    }
    let mut ij = ImageJson {
        base: rel_path(Path::new(base_path)),
        base_size: img.data.len(),
        payload_offset,
        payload_length: PAYLOAD_LEN,
        volumes: Vec::new(),
    };
    let mut total_ffs = 0usize;
    for (i, v) in img.volumes.iter().enumerate() {
        let name = format!("FV{:02}", i);
        let editable = v
            .inner
            .as_ref()
            .map(|inn| inn.files.iter().any(|f| f.typ != 0xF0))
            .unwrap_or(false);
        if editable {
            let inn = v.inner.as_ref().unwrap();
            let blob = v.inner_bytes.as_deref().ok_or("inner bytes missing")?;
            let vol_dir = dir.join(&name);
            std::fs::create_dir_all(&vol_dir).map_err(|e| format!("{}: {}", vol_dir.display(), e))?;
            let mut entries = Vec::new();
            let mut n = 0usize;
            for f in &inn.files {
                let guid = fv::guid_str(&f.guid).to_lowercase();
                let pad = f.typ == 0xF0 || f.guid.iter().all(|b| *b == 0xFF);
                let file = if pad {
                    None
                } else {
                    let fname = format!(
                        "{:03}_T{:02X}_{}_{}.ffs",
                        n,
                        f.typ,
                        safe_name(&f.name, &guid, 40),
                        guid
                    );
                    let start = inn.off + f.off;
                    let bytes = blob
                        .get(start..start + f.size)
                        .ok_or_else(|| format!("{}: FFS range outside inner image", fname))?;
                    std::fs::write(vol_dir.join(&fname), bytes)
                        .map_err(|e| format!("{}: {}", vol_dir.join(&fname).display(), e))?;
                    n += 1;
                    total_ffs += 1;
                    Some(fname)
                };
                entries.push(EntryJson {
                    guid,
                    typ: f.typ,
                    state: f.state,
                    name: f.name.clone(),
                    off: f.off,
                    size: f.size,
                    pad,
                    file,
                });
            }
            let fj = FvJson {
                index: i,
                hdr_len: inn.hdr_len,
                attr: v.attr,
                fs_guid: fv::guid_str(&v.fs_guid).to_lowercase(),
                inner_off: inn.off,
                inner_len: inn.len,
                entries,
            };
            write_json(&vol_dir.join("fv.json"), &fj)?;
            ij.volumes.push(VolJson {
                index: Some(i),
                off: v.off,
                len: v.len,
                kind: "ffs".to_string(),
                path: name,
            });
        } else {
            let raw = img
                .data
                .get(v.off..v.off + v.len)
                .ok_or("volume range outside image")?;
            let file = format!("{}.bin", name);
            std::fs::write(dir.join(&file), raw)
                .map_err(|e| format!("{}: {}", dir.join(&file).display(), e))?;
            ij.volumes.push(VolJson {
                index: Some(i),
                off: v.off,
                len: v.len,
                kind: "raw".to_string(),
                path: file,
            });
        }
    }
    if with_fv04 && !img.volumes.iter().any(|v| v.off == FV04_OFF) {
        ij.volumes.push(VolJson {
            index: None,
            off: FV04_OFF,
            len: FV04_LEN,
            kind: "raw-new".to_string(),
            path: "../work/release/FV04.bin".to_string(),
        });
    }
    write_json(&dir.join("IMAGE.json"), &ij)?;
    println!(
        "unpacked {} volume(s), {} FFS -> {} (payload @0x{:X})",
        img.volumes.len(),
        total_ffs,
        dir.display(),
        payload_offset
    );
    Ok(())
}

pub fn pack(base: &Path, dir: &Path, out: &Path, cfg: Option<&crate::textcfg::Config>) -> Result<(), String> {
    pack_with_options(base, dir, out, cfg, &PackOptions::default())
}

pub fn pack_with_options(
    base: &Path,
    dir: &Path,
    out: &Path,
    cfg: Option<&crate::textcfg::Config>,
    opts: &PackOptions,
) -> Result<(), String> {
    let fd = std::fs::read(base).map_err(|e| format!("{}: {}", base.display(), e))?;
    let img = fv::parse(&fd);
    let ij_text = std::fs::read_to_string(dir.join("IMAGE.json"))
        .map_err(|e| format!("{}: {}", dir.join("IMAGE.json").display(), e))?;
    let ij: ImageJson = serde_json::from_str(&ij_text).map_err(|e| format!("IMAGE.json: {}", e))?;
    if ij.payload_offset + ij.payload_length > fd.len() {
        return Err("IMAGE.json payload range outside base image".into());
    }
    let mut cur = fd.clone();
    let mut raw_new: Vec<&VolJson> = Vec::new();
    for vj in &ij.volumes {
        match vj.kind.as_str() {
            "raw-new" => raw_new.push(vj),
            "ffs" => {
                let idx = vj
                    .index
                    .ok_or_else(|| format!("{}: kind ffs requires index", vj.path))?;
                let v = img
                    .volumes
                    .get(idx)
                    .ok_or_else(|| format!("FV{} not present in base image", idx))?;
                let fv_dir = dir.join(&vj.path);
                let text = std::fs::read_to_string(fv_dir.join("fv.json"))
                    .map_err(|e| format!("{}: {}", fv_dir.join("fv.json").display(), e))?;
                let fj: FvJson = serde_json::from_str(&text).map_err(|e| format!("fv.json: {}", e))?;
                let mut blob = rebuild_inner(v, &fj, &fv_dir, opts.allow_over_24mb, opts.shrink_inner)?;
                if let Some(c) = cfg {
                    for line in crate::textcfg::apply_inner(&mut blob, c).map_err(|e| e.to_string())? {
                        println!("  config {}", line);
                    }
                }
                let have = v.inner_bytes.as_deref().ok_or("inner bytes missing")?;
                if blob != have {
                    cur = rewrite_compressed(&cur, &img, idx, &blob)?;
                }
            }
            _ => {
                let idx = vj
                    .index
                    .ok_or_else(|| format!("{}: kind {} requires index", vj.path, vj.kind))?;
                let v = img
                    .volumes
                    .get(idx)
                    .ok_or_else(|| format!("FV{} not present in base image", idx))?;
                let bytes = std::fs::read(dir.join(&vj.path))
                    .map_err(|e| format!("{}: {}", dir.join(&vj.path).display(), e))?;
                if bytes.len() != v.len {
                    return Err(format!(
                        "{} length 0x{:X} != volume length 0x{:X}",
                        vj.path,
                        bytes.len(),
                        v.len
                    ));
                }
                if bytes != fd[v.off..v.off + v.len] {
                    cur[v.off..v.off + v.len].copy_from_slice(&bytes);
                }
            }
        }
    }
    for vj in raw_new {
        let start = ij
            .payload_offset
            .checked_add(vj.off)
            .ok_or_else(|| format!("{}: raw-new offset overflows", vj.path))?;
        let end = start
            .checked_add(vj.len)
            .ok_or_else(|| format!("{}: raw-new length overflows", vj.path))?;
        if end > fd.len() {
            return Err(format!(
                "{}: raw-new range 0x{:X}..0x{:X} outside wrapper image (0x{:X} bytes)",
                vj.path,
                start,
                end,
                fd.len()
            ));
        }
        let bytes = std::fs::read(dir.join(&vj.path))
            .map_err(|e| format!("{}: {}", dir.join(&vj.path).display(), e))?;
        if bytes.len() != vj.len {
            return Err(format!(
                "{}: raw-new length 0x{:X} != manifest length 0x{:X}",
                vj.path,
                bytes.len(),
                vj.len
            ));
        }
        if bytes != cur[start..end] {
            cur[start..end].copy_from_slice(&bytes);
        }
    }
    if let Some(c) = cfg {
        let start = ij.payload_offset;
        let end = start + ij.payload_length;
        for line in crate::textcfg::apply_raw(&mut cur[start..end], c).map_err(|e| e.to_string())? {
            println!("  config {}", line);
        }
    }
    let payload = &cur[ij.payload_offset..ij.payload_offset + ij.payload_length];
    std::fs::write(out, payload).map_err(|e| format!("{}: {}", out.display(), e))?;
    println!("packed payload {} bytes -> {}", payload.len(), out.display());
    Ok(())
}

pub fn mkfv(manifest_path: &Path, out: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(manifest_path)
        .map_err(|e| format!("{}: {}", manifest_path.display(), e))?;
    let manifest: MkFvManifest =
        serde_json::from_str(&text).map_err(|e| format!("{}: {}", manifest_path.display(), e))?;
    let base_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let fv = build_fv(&manifest, base_dir)?;
    std::fs::write(out, &fv).map_err(|e| format!("{}: {}", out.display(), e))?;
    println!("built FV 0x{:X} bytes -> {}", fv.len(), out.display());
    Ok(())
}

pub fn build_fv(manifest: &MkFvManifest, base_dir: &Path) -> Result<Vec<u8>, String> {
    let fs_guid = fv::parse_guid(&manifest.guid)
        .ok_or_else(|| format!("manifest: invalid guid {}", manifest.guid))?;
    if manifest.hdr_len < 0x48
        || manifest.hdr_len > u16::MAX as usize
        || manifest.hdr_len % 2 != 0
    {
        return Err(format!(
            "manifest: hdr_len 0x{:X} must be at least 0x48, even, and fit u16",
            manifest.hdr_len
        ));
    }
    if manifest.block_len == 0 {
        return Err("manifest: block_len must be non-zero".into());
    }
    let size = usize::try_from(manifest.size)
        .map_err(|_| format!("manifest: size 0x{:X} does not fit this platform", manifest.size))?;
    if size < manifest.hdr_len {
        return Err(format!(
            "manifest: size 0x{:X} is smaller than hdr_len 0x{:X}",
            size, manifest.hdr_len
        ));
    }
    let block_len = manifest.block_len as u64;
    let num_blocks = if manifest.size % block_len == 0 {
        manifest.size / block_len
    } else {
        (manifest.size / block_len)
            .checked_add(1)
            .ok_or_else(|| "manifest: block count overflows u64".to_string())?
    };
    if num_blocks == 0 || num_blocks > u32::MAX as u64 {
        return Err(format!(
            "manifest: size 0x{:X} with block_len 0x{:X} needs {} blocks, exceeding u32",
            manifest.size, manifest.block_len, num_blocks
        ));
    }

    let mut out = vec![0xFFu8; size];
    out[..manifest.hdr_len].fill(0);
    out[0x10..0x20].copy_from_slice(&fs_guid);
    out[0x20..0x28].copy_from_slice(&manifest.size.to_le_bytes());
    out[0x28..0x2C].copy_from_slice(fv::FV_SIG);
    out[0x2C..0x30].copy_from_slice(&manifest.attr.to_le_bytes());
    out[0x30..0x32].copy_from_slice(&(manifest.hdr_len as u16).to_le_bytes());
    out[0x34..0x36].copy_from_slice(&0u16.to_le_bytes());
    out[0x36] = 0;
    out[0x37] = 2;
    out[0x38..0x3C].copy_from_slice(&(num_blocks as u32).to_le_bytes());
    out[0x3C..0x40].copy_from_slice(&manifest.block_len.to_le_bytes());
    out[0x40..0x48].fill(0);

    let mut pos = fv::align8(manifest.hdr_len);
    if pos > size {
        return Err(format!(
            "manifest: aligned header length 0x{:X} exceeds FV size 0x{:X}",
            pos, size
        ));
    }
    for (idx, entry) in manifest.entries.iter().enumerate() {
        let path = base_dir.join(&entry.file);
        let mut bytes = std::fs::read(&path).map_err(|e| format!("{}: {}", path.display(), e))?;
        if !entry.pad {
            if bytes.len() < 24 {
                return Err(format!("{}: shorter than an FFS header", entry.file));
            }
            if bytes.len() >= 0xFFFFFF {
                return Err(format!(
                    "{}: 0x{:X} bytes exceeds the 3-byte FFS size field",
                    entry.file,
                    bytes.len()
                ));
            }
            if let Some(typ) = entry.typ {
                bytes[18] = typ;
            }
            let sz = (bytes.len() as u32).to_le_bytes();
            bytes[20..23].copy_from_slice(&sz[..3]);
            fix_ffs_checksum(&mut bytes, 24);
        }
        let end = pos
            .checked_add(bytes.len())
            .ok_or_else(|| format!("entry {} size overflow", idx))?;
        if end > size {
            return Err(format!(
                "entry {} ({}) needs 0x{:X} bytes at 0x{:X}, but FV size is only 0x{:X}",
                idx,
                entry.file,
                bytes.len(),
                pos,
                size
            ));
        }
        out[pos..end].copy_from_slice(&bytes);
        pos = fv::align8(end);
        if pos > size {
            return Err(format!(
                "entry {} ({}) alignment overruns FV size 0x{:X}",
                idx, entry.file, size
            ));
        }
    }
    fix_fv_checksum(&mut out, manifest.hdr_len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rseze_edit_test_{}_{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    fn sample_ffs(guid: &str, typ: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 24 + body.len()];
        bytes[..16].copy_from_slice(&fv::parse_guid(guid).expect("guid"));
        bytes[16] = 0;
        bytes[17] = 0xAA;
        bytes[18] = typ;
        bytes[19] = 0;
        let sz = (bytes.len() as u32).to_le_bytes();
        bytes[20..23].copy_from_slice(&sz[..3]);
        bytes[23] = 0xF8;
        bytes[24..].copy_from_slice(body);
        fix_ffs_checksum(&mut bytes, 24);
        bytes
    }

    #[test]
    fn mkfv_header_checksum_and_alignment() {
        let dir = test_dir("mkfv_ok");
        let ffs1 = sample_ffs("7a1f4b20-9c3e-4d51-a826-10c9e3b74d01", 0x07, &[0x41; 37]);
        let ffs2 = sample_ffs("7a1f4b20-9c3e-4d51-a826-10c9e3b74d02", 0x09, &[0x42; 90]);
        std::fs::write(dir.join("a.ffs"), &ffs1).unwrap();
        std::fs::write(dir.join("b.ffs"), &ffs2).unwrap();

        let manifest = MkFvManifest {
            guid: "7a1f4b20-9c3e-4d51-a826-10c9e3b74d00".to_string(),
            attr: 0x4FEFF,
            hdr_len: 0x48,
            block_len: 0x1000,
            size: 0x2000,
            entries: vec![
                MkFvEntry { file: "a.ffs".to_string(), typ: Some(0x0A), pad: false },
                MkFvEntry { file: "b.ffs".to_string(), typ: None, pad: false },
            ],
        };
        let out = build_fv(&manifest, &dir).expect("build fv");

        assert_eq!(out.len(), 0x2000);
        assert_eq!(&out[0x28..0x2C], fv::FV_SIG);
        assert!(fv::fv_header_checksum_ok(&out, 0, 0x48));
        assert_eq!(le_u64(&out, 0x20), Some(0x2000));
        assert_eq!(
            &out[0x10..0x20],
            &fv::parse_guid(&manifest.guid).unwrap()[..]
        );
        assert_eq!(le_u32(&out, 0x2C), Some(manifest.attr));
        assert_eq!(
            u16::from_le_bytes([out[0x34], out[0x35]]),
            0,
            "ExtHeaderOffset must be zero"
        );
        assert_eq!(out[0x36], 0);
        assert_eq!(out[0x37], 2);
        assert_eq!(le_u32(&out, 0x38), Some(2));
        assert_eq!(le_u32(&out, 0x3C), Some(0x1000));
        assert_eq!(le_u32(&out, 0x40), Some(0));
        assert_eq!(le_u32(&out, 0x44), Some(0));

        assert_eq!(le_u24(&out, 0x48 + 20), Some(ffs1.len()));
        assert_eq!(out[0x48 + 18], 0x0A);
        assert!(fv::ffs_header_checksum_ok(&out, 0x48, 24));

        let second = fv::align8(0x48 + ffs1.len());
        assert_eq!(second % 8, 0);
        assert_eq!(le_u24(&out, second + 20), Some(ffs2.len()));
        assert_eq!(out[second + 18], 0x09);
        assert!(fv::ffs_header_checksum_ok(&out, second, 24));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mkfv_rejects_entry_overflow() {
        let dir = test_dir("mkfv_overflow");
        let ffs = sample_ffs("7a1f4b20-9c3e-4d51-a826-10c9e3b74d03", 0x07, &vec![0x55; 0x1000]);
        std::fs::write(dir.join("big.ffs"), &ffs).unwrap();
        let manifest = MkFvManifest {
            guid: "7a1f4b20-9c3e-4d51-a826-10c9e3b74d00".to_string(),
            attr: 0,
            hdr_len: 0x48,
            block_len: 0x1000,
            size: 0x1000,
            entries: vec![MkFvEntry { file: "big.ffs".to_string(), typ: None, pad: false }],
        };
        let err = build_fv(&manifest, &dir).expect_err("must reject overflow");
        assert!(err.contains("needs"), "{}", err);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_fv_50(size: usize, blocks: &[(u32, u32)]) -> Vec<u8> {
        let mut fv = vec![0u8; size];
        fv[0x20..0x28].copy_from_slice(&(size as u64).to_le_bytes());
        fv[0x28..0x2C].copy_from_slice(fv::FV_SIG);
        fv[0x30..0x32].copy_from_slice(&0x50u16.to_le_bytes());
        let mut off = 0x38;
        for (num, len) in blocks {
            fv[off..off + 4].copy_from_slice(&num.to_le_bytes());
            fv[off + 4..off + 8].copy_from_slice(&len.to_le_bytes());
            off += 8;
        }
        fv
    }

    #[test]
    fn block_map_adjusts_only_last_entry() {
        let fv = sample_fv_50(0x3000, &[(1, 0x1000), (2, 0x1000)]);
        let out = rebuild_fv_from(&fv, &[vec![0x5A; 0x3800]], false).expect("rebuild");
        assert_eq!(out.len(), 0x4000);
        assert_eq!(le_u64(&out, 0x20), Some(0x4000));
        assert_eq!(le_u32(&out, 0x38), Some(1));
        assert_eq!(le_u32(&out, 0x3C), Some(0x1000));
        assert_eq!(le_u32(&out, 0x40), Some(3));
        assert_eq!(le_u32(&out, 0x44), Some(0x1000));
        assert_eq!(le_u32(&out, 0x48), Some(0));
        assert_eq!(le_u32(&out, 0x4C), Some(0));
        assert!(fv::fv_header_checksum_ok(&out, 0, 0x50));
    }
}