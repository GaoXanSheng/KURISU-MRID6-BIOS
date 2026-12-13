use crate::payload::{expected_slot_len, fv_label, FV_SIG};

pub const FV_MIN_HEADER_LEN: usize = 0x38;
pub const FV_BLOCK_MAP_OFF: usize = 0x38;

pub const LZMA_GUIDS: [[u8; 16]; 2] = [
    [
        0x98, 0x58, 0x4e, 0xee, 0x14, 0x39, 0x59, 0x42, 0x9d, 0x6e, 0xdc, 0x7b, 0xd7, 0x94, 0x03, 0xcf,
    ],
    [
        0xbd, 0xe6, 0x2a, 0xd4, 0x52, 0x13, 0xfb, 0x4b, 0x90, 0x9a, 0xca, 0x72, 0xa6, 0xea, 0xe8, 0x89,
    ],
];

#[derive(Clone, Debug)]
pub struct BlockMapEntry {
    pub blocks: u32,
    pub len: u32,
}

#[derive(Clone, Debug)]
pub struct FvHeader {
    pub off: usize,
    pub fs_guid: [u8; 16],
    pub length: u64,
    pub attr: u32,
    pub hdr_len: usize,
    pub checksum: u16,
    pub ext_off: u16,
    pub revision: u8,
    pub block_map: Vec<BlockMapEntry>,
    pub block_map_terminated: bool,
}

impl FvHeader {
    pub fn end(&self) -> usize {
        self.off
            .saturating_add(usize::try_from(self.length).unwrap_or(usize::MAX))
    }

    pub fn label(&self) -> String {
        fv_label(self.off)
    }
}

#[derive(Clone, Debug)]
pub struct SectionInfo {
    pub off: usize,
    pub size: usize,
    pub typ: u8,
    pub hdr_len: usize,
    pub data_off: usize,
    pub data_off_valid: bool,
    pub guid: Option<[u8; 16]>,
}

impl SectionInfo {
    pub fn blob_off(&self) -> usize {
        self.off.saturating_add(self.data_off)
    }

    pub fn blob_len(&self) -> usize {
        self.size.saturating_sub(self.data_off)
    }

    pub fn is_lzma_guided(&self) -> bool {
        self.typ == 0x02
            && self
                .guid
                .map(|g| LZMA_GUIDS.iter().any(|k| *k == g))
                .unwrap_or(false)
    }

    pub fn is_compressed(&self) -> bool {
        self.typ == 0x17 || self.is_lzma_guided()
    }
}

#[derive(Clone, Debug)]
pub struct FfsInfo {
    pub off: usize,
    pub size: usize,
    pub hdr_len: usize,
    pub typ: u8,
    pub guid: [u8; 16],
    pub sections: Vec<SectionInfo>,
    pub complete: bool,
}

#[derive(Clone, Debug)]
pub struct Issue {
    pub code: &'static str,
    pub off: usize,
    pub expected: String,
    pub actual: String,
    pub message: String,
}

impl Issue {
    pub fn new(
        code: &'static str,
        off: usize,
        expected: impl Into<String>,
        actual: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Issue {
            code,
            off,
            expected: expected.into(),
            actual: actual.into(),
            message: message.into(),
        }
    }
}

pub fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

pub fn u24le(b: &[u8], o: usize) -> usize {
    b[o] as usize | ((b[o + 1] as usize) << 8) | ((b[o + 2] as usize) << 16)
}

pub fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

pub fn u64le(b: &[u8], o: usize) -> u64 {
    let mut t = [0u8; 8];
    t.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(t)
}

pub fn align8(v: usize) -> usize {
    v.saturating_add(7) & !7
}

pub fn align4(v: usize) -> usize {
    v.saturating_add(3) & !3
}

pub fn header_checksum(data: &[u8], off: usize, hdr_len: usize) -> u16 {
    let mut sum = 0u16;
    for i in (0..hdr_len).step_by(2) {
        if off + i + 1 < data.len() {
            sum = sum.wrapping_add(u16le(data, off + i));
        }
    }
    sum
}

pub fn header_checksum_ok(data: &[u8], off: usize, hdr_len: usize) -> bool {
    hdr_len >= FV_MIN_HEADER_LEN
        && hdr_len % 2 == 0
        && off.saturating_add(hdr_len) <= data.len()
        && header_checksum(data, off, hdr_len) == 0
}

pub fn recompute_header_checksum(
    data: &mut [u8],
    off: usize,
    hdr_len: usize,
) -> anyhow::Result<()> {
    if hdr_len < FV_MIN_HEADER_LEN || hdr_len % 2 != 0 || off.saturating_add(hdr_len) > data.len() {
        anyhow::bail!(
            "cannot recompute FV header checksum at {:#x}: header length {:#x}",
            off,
            hdr_len
        );
    }
    data[off + 0x32..off + 0x34].fill(0);
    let sum = header_checksum(data, off, hdr_len);
    let checksum = 0u16.wrapping_sub(sum);
    data[off + 0x32..off + 0x34].copy_from_slice(&checksum.to_le_bytes());
    Ok(())
}

pub fn parse_fv_header(data: &[u8], off: usize) -> Option<FvHeader> {
    if off.saturating_add(FV_MIN_HEADER_LEN) > data.len() {
        return None;
    }
    if &data[off + 0x28..off + 0x2c] != FV_SIG {
        return None;
    }
    let length = u64le(data, off + 0x20);
    let hdr_len = u16le(data, off + 0x30) as usize;
    let known = expected_slot_len(off).is_some();
    let plausible_len = length >= FV_MIN_HEADER_LEN as u64;
    let plausible_hdr = hdr_len >= FV_MIN_HEADER_LEN
        && hdr_len <= 0x1000
        && hdr_len % 2 == 0
        && off.saturating_add(hdr_len) <= data.len();
    if !known && !(plausible_len && plausible_hdr) {
        return None;
    }

    let mut block_map = Vec::new();
    let mut terminated = false;
    if hdr_len >= 0x40 && off.saturating_add(hdr_len) <= data.len() {
        let limit = off + hdr_len;
        let mut p = off + FV_BLOCK_MAP_OFF;
        while p + 8 <= limit {
            let blocks = u32le(data, p);
            let len = u32le(data, p + 4);
            if blocks == 0 && len == 0 {
                terminated = true;
                break;
            }
            if blocks == 0 || len == 0 {
                break;
            }
            block_map.push(BlockMapEntry { blocks, len });
            p += 8;
            if block_map.len() > 512 {
                break;
            }
        }
    }

    let mut fs_guid = [0u8; 16];
    fs_guid.copy_from_slice(&data[off + 0x10..off + 0x20]);
    Some(FvHeader {
        off,
        fs_guid,
        length,
        attr: u32le(data, off + 0x2c),
        hdr_len,
        checksum: u16le(data, off + 0x32),
        ext_off: u16le(data, off + 0x34),
        revision: data[off + 0x37],
        block_map,
        block_map_terminated: terminated,
    })
}

pub fn scan_fv_headers(data: &[u8]) -> Vec<FvHeader> {
    let mut out = Vec::new();
    if data.len() < FV_MIN_HEADER_LEN + 0x28 {
        return out;
    }
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        let rel = match data[pos..].windows(4).position(|w| w == FV_SIG) {
            Some(r) => r,
            None => break,
        };
        let hit = pos + rel;
        if hit >= 0x28 {
            let off = hit - 0x28;
            if off % 4 == 0 {
                if let Some(h) = parse_fv_header(data, off) {
                    if !out.iter().any(|x: &FvHeader| x.off == off) {
                        out.push(h);
                    }
                }
            }
        }
        pos = hit + 4;
    }
    out.sort_by_key(|h| h.off);
    out
}

pub fn walk_ffs(data: &[u8], fv: &FvHeader) -> (Vec<FfsInfo>, Vec<Issue>) {
    let mut files = Vec::new();
    let mut issues = Vec::new();
    if fv.hdr_len < FV_MIN_HEADER_LEN
        || fv.hdr_len % 2 != 0
        || fv.off.saturating_add(fv.hdr_len) > data.len()
    {
        issues.push(Issue::new(
            "FFS_HEADER",
            fv.off,
            format!("header length >= {:#x} and inside payload", FV_MIN_HEADER_LEN),
            format!("{:#x}", fv.hdr_len),
            format!("{} header length is invalid; cannot walk FFS", fv.label()),
        ));
        return (files, issues);
    }

    let declared_end = fv.end();
    let end = declared_end.min(data.len());
    let mut p = fv.off.saturating_add(align8(fv.hdr_len));
    while p.saturating_add(24) <= end {
        if data[p..p + 24].iter().all(|b| *b == 0xff) {
            break;
        }
        if &data[p..p + 4] == b"$VSS" {
            break;
        }
        let mut size = u24le(data, p + 20);
        let mut hdr_len = 24usize;
        if size == 0xffffff {
            if p.saturating_add(32) > end {
                issues.push(Issue::new(
                    "FFS_TRUNCATED",
                    p,
                    "extended FFS header inside volume",
                    format!("only {:#x} bytes left", end.saturating_sub(p)),
                    "extended FFS header is truncated",
                ));
                break;
            }
            size = u64le(data, p + 24) as usize;
            hdr_len = 32;
        }
        if size < hdr_len {
            issues.push(Issue::new(
                "FFS_SIZE",
                p,
                format!("FFS size >= header length {:#x}", hdr_len),
                format!("{:#x}", size),
                "FFS size is smaller than its header",
            ));
            break;
        }

        let declared_file_end = p.saturating_add(size);
        if declared_file_end > declared_end {
            issues.push(Issue::new(
                "FFS_OVERRUN",
                p,
                format!(
                    "FFS end <= FV end {:#x} (FvLength 0x{:X})",
                    declared_end, fv.length
                ),
                format!("FFS end {:#x}", declared_file_end),
                "FFS offset + size exceeds FvLength",
            ));
        }
        let file_end = declared_file_end.min(end);
        let is_pad = data[p + 18] == 0xF0 || data[p..p + 16].iter().all(|b| *b == 0xff);
        let mut sections = Vec::new();
        let mut stop_reason: Option<&'static str> = None;
        let mut s = p + hdr_len;
        while !is_pad && s.saturating_add(4) <= file_end {
            let mut ssize = u24le(data, s);
            let typ = data[s + 3];
            let mut shdr = 4usize;
            let mut data_off = 4usize;
            if ssize == 0xffffff {
                if s.saturating_add(8) > file_end {
                    issues.push(Issue::new(
                        "SECTION_TRUNCATED",
                        s,
                        "extended section header inside FFS",
                        format!("only {:#x} bytes left", file_end.saturating_sub(s)),
                        "extended section header is truncated",
                    ));
                    stop_reason = Some("SECTION_TRUNCATED");
                    break;
                }
                ssize = u32le(data, s + 4) as usize;
                shdr = 8;
                data_off = 8;
            }
            if ssize < shdr {
                issues.push(Issue::new(
                    "SECTION_SIZE",
                    s,
                    format!("section size >= header length {:#x}", shdr),
                    format!("{:#x}", ssize),
                    "section size is smaller than its header",
                ));
                stop_reason = Some("SECTION_SIZE");
                break;
            }
            let send = s.saturating_add(ssize);
            if send > file_end {
                issues.push(Issue::new(
                    "SECTION_OVERRUN",
                    s,
                    format!("section end <= FFS end {:#x}", file_end),
                    format!("section end {:#x}", send),
                    "section chain overruns the FFS file",
                ));
                sections.push(SectionInfo {
                    off: s,
                    size: ssize,
                    typ,
                    hdr_len: shdr,
                    data_off,
                    data_off_valid: false,
                    guid: None,
                });
                stop_reason = Some("SECTION_OVERRUN");
                break;
            }

            let mut guid = None;
            let mut valid = true;
            if typ == 0x02 {
                if ssize < 24 {
                    issues.push(Issue::new(
                        "SECTION_GUID",
                        s,
                        "GUIDed section size >= 0x18",
                        format!("{:#x}", ssize),
                        "GUIDed section header is truncated",
                    ));
                    valid = false;
                    stop_reason = Some("SECTION_GUID");
                } else {
                    let mut g = [0u8; 16];
                    g.copy_from_slice(&data[s + 4..s + 20]);
                    guid = Some(g);
                    let d = u16le(data, s + 20) as usize;
                    if d < 24 || d > ssize {
                        issues.push(Issue::new(
                            "SECTION_GUID",
                            s,
                            format!("GUIDed data offset within 0x18..{:#x}", ssize),
                            format!("{:#x}", d),
                            "GUIDed section data offset is invalid",
                        ));
                        valid = false;
                        stop_reason = Some("SECTION_GUID");
                    } else {
                        data_off = d;
                    }
                }
            }

            sections.push(SectionInfo {
                off: s,
                size: ssize,
                typ,
                hdr_len: shdr,
                data_off,
                data_off_valid: valid,
                guid,
            });
            if stop_reason.is_some() {
                break;
            }
            s = align4(send);
        }

        if !is_pad && stop_reason.is_none() && s < file_end {
            issues.push(Issue::new(
                "SECTION_CHAIN",
                s,
                format!("section chain ends at FFS end {:#x}", file_end),
                format!("section chain ends at {:#x}", s),
                "section chain does not consume the whole FFS file",
            ));
        }

        let mut guid = [0u8; 16];
        guid.copy_from_slice(&data[p..p + 16]);
        files.push(FfsInfo {
            off: p,
            size,
            hdr_len,
            typ: data[p + 18],
            guid,
            sections,
            complete: declared_file_end <= declared_end,
        });

        let next = align8(declared_file_end);
        if next <= p {
            break;
        }
        p = next;
    }
    (files, issues)
}

pub fn has_compressed_section(data: &[u8], fv: &FvHeader) -> bool {
    let (files, _) = walk_ffs(data, fv);
    files
        .iter()
        .flat_map(|f| f.sections.iter())
        .any(|s| s.is_compressed())
}
