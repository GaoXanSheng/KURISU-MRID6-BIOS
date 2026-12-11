use std::fmt::Write as _;

pub const FV_SIG: &[u8; 4] = b"_FVH";
pub const FFS_VALID: u8 = 0x20;
pub const FFS_CONSTRUCTION: u8 = 0x01;

pub const NV_GUID: [u8; 16] = [
    0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c, 0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50,
];

pub const LZMA_GUIDS: [[u8; 16]; 2] = [
    [
        0x98, 0x58, 0x4e, 0xee, 0x14, 0x39, 0x59, 0x42, 0x9d, 0x6e, 0xdc, 0x7b, 0xd7, 0x94, 0x03,
        0xcf,
    ],
    [
        0xbd, 0xe6, 0x2a, 0xd4, 0x52, 0x13, 0xfb, 0x4b, 0x90, 0x9a, 0xca, 0x72, 0xa6, 0xea, 0xe8,
        0x89,
    ],
];

#[derive(Debug, Clone)]
pub struct Problem {
    pub offset: usize,
    pub message: String,
}

impl Problem {
    fn new(offset: usize, message: impl Into<String>) -> Self {
        Problem { offset, message: message.into() }
    }
}

pub fn guid_str(b: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let t: String = s.chars().filter(|c| *c != '{' && *c != '}').collect();
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let mut out = [0u8; 16];
    let a = u32::from_str_radix(parts[0], 16).ok()?;
    let b = u16::from_str_radix(parts[1], 16).ok()?;
    let c = u16::from_str_radix(parts[2], 16).ok()?;
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..6].copy_from_slice(&b.to_le_bytes());
    out[6..8].copy_from_slice(&c.to_le_bytes());
    let tail: String = parts[3..].concat();
    if tail.len() != 16 {
        return None;
    }
    for i in 0..8 {
        out[8 + i] = u8::from_str_radix(&tail[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn type_name(t: u8) -> &'static str {
    match t {
        0x01 => "RAW",
        0x02 => "FREEFORM",
        0x03 => "SECURITY_CORE",
        0x04 => "PEI_CORE",
        0x05 => "DXE_CORE",
        0x06 => "PEIM",
        0x07 => "DRIVER",
        0x08 => "COMBINED_PEIM_DRIVER",
        0x09 => "APPLICATION",
        0x0A => "SMM",
        0x0B => "FIRMWARE_VOLUME_IMAGE",
        0x0C => "COMBINED_SMM_DXE",
        0x0D => "SMM_CORE",
        0x0E => "MM_STANDALONE",
        0x0F => "MM_CORE_STANDALONE",
        0xF0 => "PAD",
        _ => "UNKNOWN",
    }
}

pub fn fv_fs_name(g: &[u8]) -> Option<&'static str> {
    const T: [(&str, &str); 2] = [
        ("1fd0bace-6f0a-4085-901e-f6210385cb6f", "DXE"),
        ("5473c07a-3dcb-4dca-bd6f-1e9689e7349a", "DXE"),
    ];
    let s = guid_str(g).to_lowercase();
    T.iter().find(|(k, _)| *k == s).map(|(_, v)| *v)
}

pub struct Section {
    pub off: usize,
    pub size: usize,
    pub typ: u8,
    pub hdr: usize,
}

impl Section {
    pub fn body(&self) -> usize {
        self.off + self.hdr
    }
}

pub struct File {
    pub off: usize,
    pub size: usize,
    pub hdr_len: usize,
    pub guid: [u8; 16],
    pub typ: u8,
    pub state: u8,
    pub name: String,
    pub sections: Vec<Section>,
}

pub struct Volume {
    pub off: usize,
    pub len: usize,
    pub attr: u32,
    pub hdr_len: usize,
    pub fs_guid: [u8; 16],
    pub files: Vec<File>,
    pub inner: Option<Box<Volume>>,
    pub inner_bytes: Option<Vec<u8>>,
    pub decompressed_len: usize,
    pub problems: Vec<Problem>,
}

pub struct Image {
    pub data: Vec<u8>,
    pub volumes: Vec<Volume>,
}

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u24le(b: &[u8], o: usize) -> usize {
    b[o] as usize | ((b[o + 1] as usize) << 8) | ((b[o + 2] as usize) << 16)
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn u64le(b: &[u8], o: usize) -> u64 {
    let mut t = [0u8; 8];
    t.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(t)
}

pub fn align8(v: usize) -> usize {
    (v + 7) & !7
}

pub fn align4(v: usize) -> usize {
    (v + 3) & !3
}

pub fn fv_header_checksum_ok(data: &[u8], off: usize, hdr_len: usize) -> bool {
    if hdr_len < 0x38 || hdr_len % 2 != 0 || off + hdr_len > data.len() {
        return false;
    }
    let mut sum: u16 = 0;
    for i in (0..hdr_len).step_by(2) {
        sum = sum.wrapping_add(u16le(data, off + i));
    }
    sum == 0
}

pub fn ffs_header_checksum_ok(data: &[u8], off: usize, hdr_len: usize) -> bool {
    if off + hdr_len > data.len() || hdr_len < 24 {
        return false;
    }
    // PI spec: byte 16 is the checksum; bytes 17 (IntegrityCheck.Data) and 23
    // (State) are excluded from the sum.
    let mut sum: u8 = 0;
    for i in 0..hdr_len {
        if i == 17 || i == 23 {
            continue;
        }
        sum = sum.wrapping_add(data[off + i]);
    }
    sum == 0
}

pub fn sections(
    data: &[u8],
    off: usize,
    size: usize,
    hdr_len: usize,
) -> (Vec<Section>, Option<Problem>) {
    let mut out = Vec::new();
    let end = off + size;
    if hdr_len < 24 || off + hdr_len > end {
        return (
            out,
            Some(Problem::new(off, format!("FFS header length {} exceeds file size {}", hdr_len, size))),
        );
    }
    let mut p = off + hdr_len;
    while p + 4 <= end {
        let mut ssz = u24le(data, p);
        let typ = data[p + 3];
        let mut hdr = 4usize;
        if ssz == 0xFFFFFF {
            if p + 8 > end {
                return (out, Some(Problem::new(p, "extended section size truncated")));
            }
            ssz = u32le(data, p + 4) as usize;
            hdr = 8;
        }
        if ssz < hdr {
            return (
                out,
                Some(Problem::new(p, format!("section size 0x{:X} below header size {}", ssz, hdr))),
            );
        }
        if p + ssz > end {
            return (
                out,
                Some(Problem::new(
                    p,
                    format!("section size 0x{:X} overruns file by 0x{:X}", ssz, p + ssz - end),
                )),
            );
        }
        out.push(Section { off: p, size: ssz, typ, hdr });
        p = align4(p + ssz);
    }
    if p < end {
        return (
            out,
            Some(Problem::new(p, format!("section chain ended at 0x{:X}, file ends 0x{:X}", p, end))),
        );
    }
    (out, None)
}

fn ui_name(data: &[u8], s: &Section) -> String {
    let end = s.off + s.size;
    let raw = &data[s.body()..end];
    let mut units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    units.retain(|u| *u >= 0x20 && *u != 0x7f);
    String::from_utf16_lossy(&units).trim().to_string()
}

fn parse_files(data: &[u8], off: usize, len: usize) -> (Vec<File>, Vec<Problem>) {
    let mut out = Vec::new();
    let mut problems = Vec::new();
    let end = off + len;
    let mut p = off + align8(u16le(data, off + 0x30) as usize);
    while p + 24 <= end {
        if data[p..p + 24].iter().all(|b| *b == 0xFF) {
            break;
        }
        if &data[p..p + 4] == b"$VSS" {
            break;
        }
        let mut size = u24le(data, p + 20);
        let mut hdr_len = 24usize;
        if size == 0xFFFFFF {
            if p + 32 > end {
                problems.push(Problem::new(p - off, "extended FFS header truncated"));
                break;
            }
            size = u64le(data, p + 24) as usize;
            hdr_len = 32;
        }
        if size < hdr_len {
            problems.push(Problem::new(p - off, format!("FFS size 0x{:X} below header {}", size, hdr_len)));
            break;
        }
        if p + size > end {
            problems.push(Problem::new(
                p - off,
                format!("FFS size 0x{:X} overruns volume by 0x{:X}", size, p + size - end),
            ));
            break;
        }
        let pad = data[p + 18] == 0xF0 || data[p..p + 16].iter().all(|b| *b == 0xFF);
        let (secs, stop) = if pad { (Vec::new(), None) } else { sections(data, p, size, hdr_len) };
        if let Some(mut pr) = stop {
            pr.offset = pr.offset.saturating_sub(off);
            pr.message = format!("file {}: {}", guid_str(&data[p..p + 16]), pr.message);
            problems.push(pr);
        }
        let name = secs
            .iter()
            .find(|s| s.typ == 0x15)
            .map(|s| ui_name(data, s))
            .unwrap_or_default();
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&data[p..p + 16]);
        out.push(File {
            off: p - off,
            size,
            hdr_len,
            guid,
            typ: data[p + 18],
            state: data[p + 23],
            name,
            sections: secs,
        });
        p = align8(p + size);
    }
    (out, problems)
}

fn lzma_decompress(blob: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match lzma_rs::lzma_decompress(&mut std::io::Cursor::new(blob), &mut out) {
        Ok(()) => return Ok(out),
        Err(e) => {
            if blob.len() <= 13 {
                return Err(format!("lzma: {}", e));
            }
        }
    }
    let mut fixed = blob.to_vec();
    fixed[5..13].copy_from_slice(&u64::MAX.to_le_bytes());
    out.clear();
    lzma_rs::lzma_decompress(&mut std::io::Cursor::new(&fixed[..]), &mut out)
        .map(|()| out)
        .map_err(|e| format!("lzma (unknown size retry): {}", e))
}

pub fn find_inner_fv(data: &[u8]) -> Option<usize> {
    if data.len() > 0x2c && &data[0x28..0x2c] == FV_SIG {
        return Some(0);
    }
    let end = data.len().min(0x10000);
    let mut o = 0usize;
    while o + 4 <= end {
        let ssz = u24le(data, o);
        if data[o + 3] == 0x17 {
            let hdr = if ssz == 0xFFFFFF { 8 } else { 4 };
            return Some(o + hdr);
        }
        if ssz == 0 {
            return None;
        }
        let step = if ssz == 0xFFFFFF { u32le(data, o + 4) as usize } else { ssz };
        if step == 0 {
            return None;
        }
        o = align4(o + step);
    }
    None
}

fn extract_fv_bytes(data: &[u8], s: &Section) -> Result<Vec<u8>, String> {
    if s.typ == 0x17 {
        return Ok(data[s.body()..s.off + s.size].to_vec());
    }
    if s.typ == 0x02 {
        if s.hdr + 20 > s.size {
            return Err("GUIDed header truncated".into());
        }
        let g = &data[s.body()..s.body() + 16];
        let data_off = u16le(data, s.body() + 16) as usize;
        let start = s.off + data_off;
        let stop = s.off + s.size;
        if start >= stop {
            return Err(format!("GUIDed data offset 0x{:X} outside section", data_off));
        }
        if LZMA_GUIDS.iter().any(|k| k == g) {
            return lzma_decompress(&data[start..stop]);
        }
        return Err(format!("unsupported GUIDed section {}", guid_str(g)));
    }
    Err(format!("unsupported section type 0x{:02X}", s.typ))
}

fn parse_volume(data: &[u8], off: usize) -> Option<Volume> {
    if data.len() < off + 0x38 || &data[off + 0x28..off + 0x2c] != FV_SIG {
        return None;
    }
    let len = u64le(data, off + 0x20) as usize;
    if len < 0x48 || off + len > data.len() {
        return None;
    }
    let mut fs_guid = [0u8; 16];
    fs_guid.copy_from_slice(&data[off + 0x10..off + 0x20]);
    let hdr_len = u16le(data, off + 0x30) as usize;
    let (files, problems) = parse_files(data, off, len);
    let mut vol = Volume {
        off,
        len,
        attr: u32le(data, off + 0x2c),
        hdr_len,
        fs_guid,
        files,
        inner: None,
        inner_bytes: None,
        decompressed_len: 0,
        problems,
    };
    if !fv_header_checksum_ok(data, off, hdr_len) {
        vol.problems.push(Problem::new(0, "FV header checksum mismatch"));
    }
    let candidate = vol
        .files
        .iter()
        .filter(|f| f.typ != 0xF0)
        .flat_map(|f| f.sections.iter())
        .find(|s| {
            s.typ == 0x17
                || (s.typ == 0x02
                    && s.hdr + 20 <= s.size
                    && LZMA_GUIDS
                        .iter()
                        .any(|k| k == &data[s.body()..s.body() + 16]))
        });
    if let Some(sec) = candidate {
        match extract_fv_bytes(data, sec) {
            Ok(blob) => match find_inner_fv(&blob) {
                Some(inner_off) => match parse_volume(&blob, inner_off) {
                    Some(mut inner) => {
                        inner.decompressed_len = blob.len();
                        vol.inner_bytes = Some(blob);
                        vol.inner = Some(Box::new(inner));
                    }
                    None => vol.problems.push(Problem::new(
                        sec.off - off,
                        format!("decompressed payload at 0x{:X} is not a firmware volume", inner_off),
                    )),
                },
                None => vol.problems.push(Problem::new(
                    sec.off - off,
                    "decompressed payload has no inner volume".to_string(),
                )),
            },
            Err(e) => vol.problems.push(Problem::new(sec.off - off, format!("decompress failed: {}", e))),
        }
    }
    Some(vol)
}

pub fn parse(fd: &[u8]) -> Image {
    let mut volumes = Vec::new();
    let mut o = 0usize;
    while o + 0x38 <= fd.len() {
        if &fd[o + 0x28..o + 0x2c] == FV_SIG {
            if let Some(v) = parse_volume(fd, o) {
                let next = v.off + v.len;
                o = if next > o { next } else { o + 8 };
                volumes.push(v);
                continue;
            }
        }
        o += 8;
    }
    Image { data: fd.to_vec(), volumes }
}

pub fn validate(img: &Image) -> Vec<Problem> {
    let mut out = Vec::new();
    for (i, v) in img.volumes.iter().enumerate() {
        if !fv_header_checksum_ok(&img.data, v.off, v.hdr_len) {
            out.push(Problem::new(v.off, format!("FV{} header checksum", i)));
        }
        for f in &v.files {
            if f.typ == 0xF0 {
                continue;
            }
            let at = v.off + f.off;
            let fixed = img.data.get(at + 17) == Some(&0xAA);
            if !fixed && !ffs_header_checksum_ok(&img.data, at, f.hdr_len) {
                out.push(Problem::new(at, format!("FV{} {} header checksum", i, guid_str(&f.guid))));
            }
        }
        for p in &v.problems {
            out.push(Problem::new(v.off + p.offset, format!("FV{}: {}", i, p.message)));
        }
    }
    out
}

impl Volume {
    pub fn effective(&self) -> &[File] {
        match &self.inner {
            Some(i) => &i.files,
            None => &self.files,
        }
    }

    pub fn outer_free(&self) -> Option<usize> {
        let hdr = align8(self.hdr_len);
        let used: usize = self.files.iter().map(|f| align8(f.size)).sum();
        self.len.checked_sub(hdr + used)
    }

    pub fn inner_free(&self) -> Option<usize> {
        self.inner.as_ref().and_then(|i| i.outer_free())
    }

    pub fn free_space(&self) -> Option<usize> {
        self.outer_free()
    }

    pub fn is_nv(&self) -> bool {
        self.fs_guid == NV_GUID
    }
}

pub fn dump_ffs(out: &mut String, f: &File) {
    let _ = write!(
        out,
        "  {:<24}{:<45}{:<45}0x{:06X}  0x{:X}\n",
        type_name(f.typ),
        if f.name.is_empty() { "(null)" } else { &f.name },
        guid_str(&f.guid),
        f.size,
        f.off
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_roundtrip() {
        let g = "2848a12f-3f86-47c7-81d8-d3fd47b205b2";
        let b = parse_guid(g).expect("parse");
        assert_eq!(
            b,
            [0x2f, 0xa1, 0x48, 0x28, 0x86, 0x3f, 0xc7, 0x47, 0x81, 0xd8, 0xd3, 0xfd, 0x47, 0xb2, 0x05, 0xb2]
        );
        assert_eq!(guid_str(&b).to_lowercase(), g);
        assert!(parse_guid("not-a-guid").is_none());
        assert!(parse_guid("2848a12f-3f86-47c7-81d8-d3fd47b205b").is_none());
    }

    #[test]
    fn ffs_header2_uses_32_byte_header() {
        let mut d = vec![0u8; 48];
        d[0..16].copy_from_slice(&parse_guid("11111111-2222-3333-4444-555555555555").unwrap());
        d[18] = 0x07;
        d[20..23].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
        d[23] = 0xF8;
        d[24..32].copy_from_slice(&48u64.to_le_bytes());
        d[32..35].copy_from_slice(&[0x10, 0x00, 0x00]);
        d[35] = 0x19;
        let (secs, stop) = sections(&d, 0, 48, 32);
        assert!(stop.is_none(), "{:?}", stop.map(|p| p.message));
        assert_eq!(secs.len(), 1);
        assert_eq!(secs[0].off, 32);
    }

    #[test]
    fn truncated_section_reports_problem() {
        let mut d = vec![0u8; 64];
        d[24..27].copy_from_slice(&[0x10, 0x01, 0x00]);
        d[27] = 0x19;
        let (_, stop) = sections(&d, 0, 64, 24);
        assert!(stop.is_some());
    }

    #[test]
    fn fv_checksum_rejects_bad_header() {
        let mut d = vec![0u8; 0x48];
        d[0x28..0x2c].copy_from_slice(FV_SIG);
        assert!(!fv_header_checksum_ok(&d, 0, 0x48));
        let mut sum: u16 = 0;
        for i in (0..0x48).step_by(2) {
            sum = sum.wrapping_add(u16le(&d, i));
        }
        let fix = 0u16.wrapping_sub(sum);
        d[0x32..0x34].copy_from_slice(&fix.to_le_bytes());
        assert!(fv_header_checksum_ok(&d, 0, 0x48));
    }
}