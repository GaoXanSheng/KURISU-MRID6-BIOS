use anyhow::{bail, Context, Result};
use std::path::Path;

pub const PAYLOAD_LEN: usize = 0x2000000;
pub const PAYLOAD_HINTS: [usize; 2] = [0x1DFE90, 0x1DFED0];
pub const BIOSIMG_SIG: &[u8; 16] = b"$_IFLASH_BIOSIMG";
pub const BIOSIMG_HDR_LEN: usize = 0x18;
pub const FV_SIG: &[u8; 4] = b"_FVH";
pub const HFDM_OFF: usize = 0x1054000;
pub const HFDM_SCAN_START: usize = 0x1000000;
pub const HFDM_SCAN_END: usize = 0x1100000;
pub const FV04_OFF: usize = 0x1680000;
pub const FV04_LEN: usize = 0x400000;
pub const MAX_INNER_DEFAULT: usize = 0x1800000;

pub const FV0_OFF: usize = 0x1000000;
pub const FV0_LEN: usize = 0x51000;
pub const FV0B_OFF: usize = 0x104D008;
pub const FV0B_LEN: usize = 0x51000;
pub const FV1_OFF: usize = 0x107D000;
pub const FV1_LEN: usize = 0x600000;
pub const FV2_OFF: usize = 0x1E00000;
pub const FV2_LEN: usize = 0x100000;
pub const FV3_OFF: usize = 0x1F00000;
pub const FV3_LEN: usize = 0x100000;

pub fn parse_hex_usize(s: &str) -> Result<usize, String> {
    let t = s.trim();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    if t.is_empty() {
        return Err(format!("not a hexadecimal number: {}", s));
    }
    usize::from_str_radix(t, 16).map_err(|e| format!("not a hexadecimal number {}: {}", s, e))
}

/// A loaded image. `data` is the whole file; `payload` is a view into it.
pub struct Loaded {
    pub data: Vec<u8>,
    pub offset: usize,
    pub len: usize,
    pub wrapper: bool,
    pub path: String,
}

impl Loaded {
    pub fn payload(&self) -> &[u8] {
        &self.data[self.offset..self.offset + self.len]
    }

    pub fn payload_vec(&self) -> Vec<u8> {
        self.payload().to_vec()
    }

    /// Replace the payload bytes in a copy of the original image.
    pub fn replace_payload(&self, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() != self.len {
            bail!(
                "payload length changed from {} to {} bytes",
                self.len,
                payload.len()
            );
        }
        let mut out = self.data.clone();
        out[self.offset..self.offset + self.len].copy_from_slice(payload);
        Ok(out)
    }
}

/// Locate the 32 MiB SPI payload immediately after the 24-byte `$_IFLASH_BIOSIMG` header.
pub fn find_biosimg_payload_offset(data: &[u8], len: usize) -> Option<usize> {
    let hdr = data.windows(BIOSIMG_SIG.len()).position(|w| w == BIOSIMG_SIG)?;
    let off = hdr.checked_add(BIOSIMG_HDR_LEN)?;
    if looks_like_payload(data, off, len) {
        Some(off)
    } else {
        None
    }
}

/// Explicitly verify the 32 MiB SPI image invariants required for programmer flashing:
/// `HFDM` at SPI `0x1054000` and `_FVH` at SPI `0x107D028`.
pub fn verify_spi_markers(payload: &[u8]) -> Result<()> {
    if payload.len() != PAYLOAD_LEN {
        bail!(
            "SPI image must be exactly 0x{:X} bytes, got 0x{:X}",
            PAYLOAD_LEN,
            payload.len()
        );
    }
    if &payload[HFDM_OFF..HFDM_OFF + 4] != b"HFDM" {
        bail!(
            "SPI offset 0x{:X} does not start with HFDM (got {:02X?})",
            HFDM_OFF,
            &payload[HFDM_OFF..HFDM_OFF + 4]
        );
    }
    let fv1_sig_off = FV1_OFF + 0x28;
    if &payload[fv1_sig_off..fv1_sig_off + 4] != FV_SIG {
        bail!(
            "SPI offset 0x{:X} does not start with _FVH (got {:02X?})",
            fv1_sig_off,
            &payload[fv1_sig_off..fv1_sig_off + 4]
        );
    }
    Ok(())
}

fn looks_like_payload(data: &[u8], off: usize, len: usize) -> bool {
    if off > data.len() || len > data.len() || off.checked_add(len).map(|e| e > data.len()).unwrap_or(true)
    {
        return false;
    }
    let payload = &data[off..off + len];
    let fv1_sig_off = FV1_OFF + 0x28;
    if payload.len() > fv1_sig_off + 4
        && &payload[HFDM_OFF..HFDM_OFF + 4] == b"HFDM"
        && &payload[fv1_sig_off..fv1_sig_off + 4] == FV_SIG
    {
        return true;
    }
    if payload.len() > 0x100002c && &payload[0x1000028..0x100002c] == FV_SIG {
        return true;
    }
    let start = HFDM_SCAN_START.min(payload.len());
    let end = HFDM_SCAN_END.min(payload.len());
    payload[start..end].windows(4).any(|w| w == b"HFDM")
}

pub fn load(path: &Path, offset: Option<usize>, len: usize) -> Result<Loaded> {
    if len == 0 {
        bail!("--payload-len must be greater than zero");
    }
    let data = std::fs::read(path).with_context(|| format!("{}", path.display()))?;
    let (offset, wrapper) = match offset {
        Some(off) => {
            if off
                .checked_add(len)
                .map(|e| e > data.len())
                .unwrap_or(true)
            {
                bail!(
                    "payload offset 0x{:X} + length 0x{:X} exceeds file size 0x{:X}",
                    off,
                    len,
                    data.len()
                );
            }
            (off, off != 0)
        }
        None => {
            if data.len() == len {
                (0, false)
            } else if let Some(off) = find_biosimg_payload_offset(&data, len) {
                (off, true)
            } else {
                let mut hits = Vec::new();
                for off in PAYLOAD_HINTS {
                    if off.saturating_add(len) <= data.len()
                        && looks_like_payload(&data, off, len)
                    {
                        hits.push(off);
                    }
                }
                if hits.is_empty() {
                    bail!(
                        "not a {:#x}-byte payload and no wrapper payload found at $_IFLASH_BIOSIMG+0x18 or {:#x}/{:#x}; use --payload-offset",
                        len,
                        PAYLOAD_HINTS[0],
                        PAYLOAD_HINTS[1]
                    );
                }
                (hits[0], true)
            }
        }
    };
    Ok(Loaded {
        data,
        offset,
        len,
        wrapper,
        path: path.display().to_string(),
    })
}

pub fn fv_label(off: usize) -> String {
    match off {
        FV0_OFF => "FV0".to_string(),
        FV0B_OFF => "FV0B".to_string(),
        FV1_OFF => "FV1".to_string(),
        FV04_OFF => "FV04".to_string(),
        FV2_OFF => "FV2".to_string(),
        FV3_OFF => "FV3".to_string(),
        _ => format!("FV@{:#x}", off),
    }
}

pub fn expected_slot_len(off: usize) -> Option<usize> {
    match off {
        FV0_OFF => Some(FV0_LEN),
        FV0B_OFF => Some(FV0B_LEN),
        FV1_OFF => Some(FV1_LEN),
        FV04_OFF => Some(FV04_LEN),
        FV2_OFF => Some(FV2_LEN),
        FV3_OFF => Some(FV3_LEN),
        _ => None,
    }
}
