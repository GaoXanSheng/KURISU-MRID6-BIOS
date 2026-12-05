use crate::fv::{self, File, Image, Section};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const PAYLOAD_LEN: usize = 0x2000000;
const PAYLOAD_BASE_HINT: usize = 0x1000000;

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
    pub index: usize,
    pub off: usize,
    pub len: usize,
    pub kind: String,
    pub path: String,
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
    let mut sum: u8 = 0;
    for i in 0..hdr_len {
        if i == 16 || i == 17 {
            continue;
        }
        sum = sum.wrapping_add(ffs[i]);
    }
    ffs[16] = 0u8.wrapping_sub(sum);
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
    if new_len > old_len {
        new_len = ((new_len + 0xFFF) / 0x1000) * 0x1000;
    }
    let mut out = vec![0xFFu8; new_len];
    out[..hdr_len].copy_from_slice(&fv[..hdr_len]);
    let mut p = hdr_len;
    for b in &bodies {
        out[p..p + b.len()].copy_from_slice(b);
        p = fv::align8(p + b.len());
    }
    out[0x20..0x28].copy_from_slice(&(new_len as u64).to_le_bytes());
    if hdr_len >= 0x40 {
        let bl = u32::from_le_bytes([out[0x3C], out[0x3D], out[0x3E], out[0x3F]]);
        if bl > 0 {
            out[0x38..0x3C].copy_from_slice(&((new_len as u32) / bl).to_le_bytes());
        }
    }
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
    let blob = lzma_compress(new_inner)?;
    let new_sec_len = sec.hdr + 16 + 4 + blob.len();
    let new_ffs_len = 24 + new_sec_len;
    if new_ffs_len > 0xFFFFFF {
        return Err("recompressed payload exceeds 16MB FFS limit".into());
    }
    let fv_len = v.len;
    let ffs_off = outer_file.off;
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
    sh[0..3].copy_from_slice(&(new_sec_len as u32).to_le_bytes()[..3]);
    sh[3] = sec.typ;
    sh[4..20].copy_from_slice(&fd[sec.off + sec.hdr..sec.off + sec.hdr + 16]);
    let data_off = (sec.hdr + 20) as u16;
    sh[20..22].copy_from_slice(&data_off.to_le_bytes());
    sh[22..24].copy_from_slice(&fd[sec.off + sec.hdr + 18..sec.off + sec.hdr + 20]);
    sh[24..24 + blob.len()].copy_from_slice(&blob);

    let remain = fv_len - ffs_off - new_ffs_len;
    vol[ffs_off + new_ffs_len..ffs_off + new_ffs_len + remain].fill(0xFF);
    fix_ffs_checksum(&mut out[v.off + ffs_off..v.off + ffs_off + new_ffs_len], 24);
    fix_fv_checksum(&mut out[v.off..v.off + fv_len], v.hdr_len);
    let _ = inner;
    Ok(out)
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
            let sec_off = inner.off - 8;
            if image.get(sec_off + 3) != Some(&0x17) {
                return Err("inner FV is not wrapped by a section-17 header".into());
            }
            let total = (image.len() as u32 - sec_off as u32)
                + (new_inner_fv.len() as u32 - inner.len as u32);
            image[sec_off + 4..sec_off + 8].copy_from_slice(&total.to_le_bytes());
        }
        image[inner.off..inner.off + new_inner_fv.len()].copy_from_slice(&new_inner_fv);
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

fn rebuild_fv_from(fv: &[u8], bodies: &[Vec<u8>]) -> Result<Vec<u8>, String> {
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
    let mut new_len = old_len.max(pos);
    if new_len > old_len {
        new_len = ((new_len + 0xFFF) / 0x1000) * 0x1000;
    }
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
    if hdr_len >= 0x40 {
        let bl = u32::from_le_bytes([out[0x3C], out[0x3D], out[0x3E], out[0x3F]]);
        if bl > 0 {
            out[0x38..0x3C].copy_from_slice(&((new_len as u32) / bl).to_le_bytes());
        }
    }
    fix_fv_checksum(&mut out, hdr_len);
    Ok(out)
}

fn rebuild_inner(vol: &fv::Volume, fj: &FvJson, vol_dir: &Path) -> Result<Vec<u8>, String> {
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
    let new_fv = rebuild_fv_from(fv, &bodies)?;
    let mut image = blob.to_vec();
    if new_fv != fv {
        if new_fv.len() != inner.len {
            if let Some(sec_off) = inner.off.checked_sub(8) {
                if image.get(sec_off + 3) != Some(&0x17) {
                    return Err("inner FV is not wrapped by a section-17 header".into());
                }
                let total = (image.len() as u32 - sec_off as u32)
                    + (new_fv.len() as u32 - inner.len as u32);
                image[sec_off + 4..sec_off + 8].copy_from_slice(&total.to_le_bytes());
            } else if new_fv.len() != image.len() {
                return Err("inner FV grew but has no wrapping section header".into());
            }
        }
        image[inner.off..inner.off + new_fv.len()].copy_from_slice(&new_fv);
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
                index: i,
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
                index: i,
                off: v.off,
                len: v.len,
                kind: "raw".to_string(),
                path: file,
            });
        }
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
    let fd = std::fs::read(base).map_err(|e| format!("{}: {}", base.display(), e))?;
    let img = fv::parse(&fd);
    let ij_text = std::fs::read_to_string(dir.join("IMAGE.json"))
        .map_err(|e| format!("{}: {}", dir.join("IMAGE.json").display(), e))?;
    let ij: ImageJson = serde_json::from_str(&ij_text).map_err(|e| format!("IMAGE.json: {}", e))?;
    if ij.payload_offset + ij.payload_length > fd.len() {
        return Err("IMAGE.json payload range outside base image".into());
    }
    let mut cur = fd.clone();
    for vj in &ij.volumes {
        let v = img
            .volumes
            .get(vj.index)
            .ok_or_else(|| format!("FV{} not present in base image", vj.index))?;
        if vj.kind == "ffs" {
            let fv_dir = dir.join(&vj.path);
            let text = std::fs::read_to_string(fv_dir.join("fv.json"))
                .map_err(|e| format!("{}: {}", fv_dir.join("fv.json").display(), e))?;
            let fj: FvJson = serde_json::from_str(&text).map_err(|e| format!("fv.json: {}", e))?;
            let mut blob = rebuild_inner(v, &fj, &fv_dir)?;
            if let Some(c) = cfg {
                for line in crate::textcfg::apply_inner(&mut blob, c).map_err(|e| e.to_string())? {
                    println!("  config {}", line);
                }
            }
            let have = v.inner_bytes.as_deref().ok_or("inner bytes missing")?;
            if blob != have {
                cur = rewrite_compressed(&cur, &img, vj.index, &blob)?;
            }
        } else {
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