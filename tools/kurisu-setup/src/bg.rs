//! Pure `no_std` + `alloc` PNG background image decoder & Cover-fit scaler.
//!
//! Supports standard 8-bit RGB (`color_type = 2`) and RGBA (`color_type = 6`) PNGs
//! with all 5 PNG scanline filters (None, Sub, Up, Average, Paeth) via `miniz_oxide`.

use alloc::vec;
use alloc::vec::Vec;

use crate::canvas::Pixel;

#[derive(Clone)]
pub struct BackgroundImage {
    pub width: usize,
    pub height: usize,
    /// Tightly packed RGB24 pixels (`width * height * 3`).
    rgb: Vec<u8>,
}

impl BackgroundImage {
    /// Decodes a PNG byte slice into an owned `BackgroundImage`.
    pub fn from_png(data: &[u8]) -> Option<Self> {
        const SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
        if data.len() < 33 || data[..8] != SIG {
            return None;
        }

        let mut pos = 8usize;
        let mut width = 0usize;
        let mut height = 0usize;
        let mut color_type = 0u8;
        let mut idat = Vec::new();

        while pos + 12 <= data.len() {
            let chunk_len = u32::from_be_bytes([
                data[pos],
                data[pos + 1],
                data[pos + 2],
                data[pos + 3],
            ]) as usize;
            let tag = &data[pos + 4..pos + 8];
            let body_start = pos + 8;
            let body_end = body_start.checked_add(chunk_len)?;
            if body_end + 4 > data.len() {
                break;
            }
            let body = &data[body_start..body_end];
            match tag {
                b"IHDR" if body.len() >= 13 => {
                    width = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
                    height = u32::from_be_bytes([body[4], body[5], body[6], body[7]]) as usize;
                    let bit_depth = body[8];
                    color_type = body[9];
                    let interlace = body[12];
                    if bit_depth != 8 || (color_type != 2 && color_type != 6) || interlace != 0 {
                        return None;
                    }
                }
                b"IDAT" => {
                    idat.extend_from_slice(body);
                }
                b"IEND" => break,
                _ => {}
            }
            pos = body_end + 4;
        }

        if width == 0 || height == 0 || idat.is_empty() {
            return None;
        }

        let bpp: usize = if color_type == 6 { 4 } else { 3 };
        let stride = width.checked_mul(bpp)?;
        let expected_raw = height.checked_mul(stride + 1)?;
        let raw = miniz_oxide::inflate::decompress_to_vec_zlib(&idat).ok()?;
        if raw.len() < expected_raw {
            return None;
        }

        let mut prev_row = vec![0u8; stride];
        let mut cur_row = vec![0u8; stride];
        let mut rgb = Vec::with_capacity(width * height * 3);

        for y in 0..height {
            let row_off = y * (stride + 1);
            let filter = raw[row_off];
            let src = &raw[row_off + 1..row_off + 1 + stride];

            match filter {
                0 => cur_row.copy_from_slice(src),
                1 => {
                    for x in 0..stride {
                        let a = if x >= bpp { cur_row[x - bpp] } else { 0 };
                        cur_row[x] = src[x].wrapping_add(a);
                    }
                }
                2 => {
                    for x in 0..stride {
                        cur_row[x] = src[x].wrapping_add(prev_row[x]);
                    }
                }
                3 => {
                    for x in 0..stride {
                        let a = if x >= bpp { cur_row[x - bpp] as u16 } else { 0 };
                        let b = prev_row[x] as u16;
                        cur_row[x] = src[x].wrapping_add(((a + b) >> 1) as u8);
                    }
                }
                4 => {
                    for x in 0..stride {
                        let a = if x >= bpp { cur_row[x - bpp] } else { 0 };
                        let b = prev_row[x];
                        let c = if x >= bpp { prev_row[x - bpp] } else { 0 };
                        cur_row[x] = src[x].wrapping_add(paeth(a, b, c));
                    }
                }
                _ => return None,
            }

            if bpp == 3 {
                rgb.extend_from_slice(&cur_row);
            } else {
                for px in cur_row.chunks_exact(4) {
                    rgb.push(px[0]);
                    rgb.push(px[1]);
                    rgb.push(px[2]);
                }
            }
            core::mem::swap(&mut prev_row, &mut cur_row);
        }

        Some(Self { width, height, rgb })
    }

    /// Scales and crops the background to cover `(dst_w, dst_h)` with right-biased horizontal
    /// framing (`align_x = 0.88`) so character art on the right stays cleanly framed.
    pub fn render_cover(&self, dst_w: usize, dst_h: usize) -> Vec<Pixel> {
        let mut out = vec![Pixel::rgb(0x3B, 0x11, 0x0B); dst_w * dst_h];
        if dst_w == 0 || dst_h == 0 || self.width == 0 || self.height == 0 {
            return out;
        }

        let sw = self.width as f32;
        let sh = self.height as f32;
        let dw = dst_w as f32;
        let dh = dst_h as f32;

        // Cover scale: fill the entire destination without letterboxing.
        let scale = (dw / sw).max(dh / sh);
        let vis_sw = dw / scale;
        let vis_sh = dh / scale;
        // Anchor horizontally toward right (0.90) so Kurisu on the right is never clipped.
        let off_x = ((sw - vis_sw) * 0.90).max(0.0);
        let off_y = ((sh - vis_sh) * 0.25).max(0.0);

        let inv_scale = 1.0 / scale;
        let max_sx = self.width - 1;
        let max_sy = self.height - 1;

        for y in 0..dst_h {
            let fy = off_y + (y as f32 + 0.5) * inv_scale - 0.5;
            let sy0 = (libm::floorf(fy).max(0.0) as usize).min(max_sy);
            let sy1 = (sy0 + 1).min(max_sy);
            let wy = (fy - sy0 as f32).clamp(0.0, 1.0);
            let wy_i = (wy * 256.0) as u32;
            let wy_inv = 256 - wy_i;

            let row0 = sy0 * self.width * 3;
            let row1 = sy1 * self.width * 3;
            let dst_row = y * dst_w;

            for x in 0..dst_w {
                let fx = off_x + (x as f32 + 0.5) * inv_scale - 0.5;
                let sx0 = (libm::floorf(fx).max(0.0) as usize).min(max_sx);
                let sx1 = (sx0 + 1).min(max_sx);
                let wx = (fx - sx0 as f32).clamp(0.0, 1.0);
                let wx_i = (wx * 256.0) as u32;
                let wx_inv = 256 - wx_i;

                let i00 = row0 + sx0 * 3;
                let i10 = row0 + sx1 * 3;
                let i01 = row1 + sx0 * 3;
                let i11 = row1 + sx1 * 3;

                let w00 = wx_inv * wy_inv;
                let w10 = wx_i * wy_inv;
                let w01 = wx_inv * wy_i;
                let w11 = wx_i * wy_i;

                let r = ((self.rgb[i00] as u32 * w00
                    + self.rgb[i10] as u32 * w10
                    + self.rgb[i01] as u32 * w01
                    + self.rgb[i11] as u32 * w11)
                    >> 16) as u8;
                let g = ((self.rgb[i00 + 1] as u32 * w00
                    + self.rgb[i10 + 1] as u32 * w10
                    + self.rgb[i01 + 1] as u32 * w01
                    + self.rgb[i11 + 1] as u32 * w11)
                    >> 16) as u8;
                let b = ((self.rgb[i00 + 2] as u32 * w00
                    + self.rgb[i10 + 2] as u32 * w10
                    + self.rgb[i01 + 2] as u32 * w01
                    + self.rgb[i11 + 2] as u32 * w11)
                    >> 16) as u8;

                out[dst_row + x] = Pixel::rgb(r, g, b);
            }
        }
        out
    }
}

#[inline]
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}
