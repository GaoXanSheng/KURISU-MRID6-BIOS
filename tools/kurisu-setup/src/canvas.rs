//! Pure `no_std` + `alloc` offscreen pixel canvas shared by UEFI GOP and Host preview.
//!
//! Supports alpha-blended glassmorphism panels, rounded rectangles, circles/toggles,
//! background blitting, vector mouse cursor, and anti-aliased TTF rendering.

use alloc::vec;
use alloc::vec::Vec;

use crate::font::{glyph_8x16, GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::ttf::FontEngine;

/// 4-byte BGRX pixel matching `uefi::proto::console::gop::BltPixel` layout.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Pixel {
    pub blue: u8,
    pub green: u8,
    pub red: u8,
    pub reserved: u8,
}

impl Pixel {
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self {
            blue: b,
            green: g,
            red: r,
            reserved: 0,
        }
    }
}

pub const fn rgb(r: u8, g: u8, b: u8) -> Pixel {
    Pixel::rgb(r, g, b)
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    pub const fn new(x: usize, y: usize, w: usize, h: usize) -> Self {
        Self { x, y, w, h }
    }

    #[inline]
    pub const fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x as i32
            && py >= self.y as i32
            && px < (self.x + self.w) as i32
            && py < (self.y + self.h) as i32
    }
}

pub struct Canvas {
    pub width: usize,
    pub height: usize,
    pixels: Vec<Pixel>,
}

impl Canvas {
    pub fn new(width: usize, height: usize, bg: Pixel) -> Self {
        Self {
            width,
            height,
            pixels: vec![bg; width.saturating_mul(height)],
        }
    }

    pub fn pixels(&self) -> &[Pixel] {
        &self.pixels
    }

    pub fn clear(&mut self, color: Pixel) {
        self.pixels.fill(color);
    }

    pub fn blit_background(&mut self, bg: &[Pixel]) {
        if bg.len() == self.pixels.len() {
            self.pixels.copy_from_slice(bg);
        }
    }

    #[inline]
    pub fn blend_pixel(&mut self, x: usize, y: usize, fg: Pixel, alpha: u8) {
        if alpha == 0 || x >= self.width || y >= self.height {
            return;
        }
        let idx = y * self.width + x;
        if alpha == 255 {
            self.pixels[idx] = fg;
            return;
        }
        let bg = self.pixels[idx];
        let a = alpha as u16;
        let inv = 255 - a;
        let r = ((fg.red as u16 * a + bg.red as u16 * inv) / 255) as u8;
        let g = ((fg.green as u16 * a + bg.green as u16 * inv) / 255) as u8;
        let b = ((fg.blue as u16 * a + bg.blue as u16 * inv) / 255) as u8;
        self.pixels[idx] = Pixel::rgb(r, g, b);
    }

    pub fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: Pixel) {
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);
        for py in y..y_end {
            let row = py * self.width;
            for px in x..x_end {
                self.pixels[row + px] = color;
            }
        }
    }

    pub fn fill_rect_alpha(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        color: Pixel,
        alpha: u8,
    ) {
        if alpha == 0 {
            return;
        }
        if alpha == 255 {
            self.fill_rect(x, y, w, h, color);
            return;
        }
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);
        let a = alpha as u16;
        let inv = 255 - a;
        let fr = color.red as u16 * a;
        let fg = color.green as u16 * a;
        let fb = color.blue as u16 * a;
        for py in y..y_end {
            let row = py * self.width;
            for px in x..x_end {
                let bg = self.pixels[row + px];
                self.pixels[row + px] = Pixel::rgb(
                    ((fr + bg.red as u16 * inv) / 255) as u8,
                    ((fg + bg.green as u16 * inv) / 255) as u8,
                    ((fb + bg.blue as u16 * inv) / 255) as u8,
                );
            }
        }
    }

    /// Draws a filled rounded rectangle with alpha blending.
    pub fn fill_round_rect_alpha(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        radius: usize,
        color: Pixel,
        alpha: u8,
    ) {
        if w == 0 || h == 0 || alpha == 0 {
            return;
        }
        let r = radius.min(w / 2).min(h / 2);
        if r == 0 {
            self.fill_rect_alpha(x, y, w, h, color, alpha);
            return;
        }
        let rf = r as f32;
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);

        for py in y..y_end {
            let dy_top = py - y;
            let dy_bot = (y + h - 1) - py;
            let in_corner_y = dy_top < r || dy_bot < r;

            if !in_corner_y {
                self.fill_rect_alpha(x, py, x_end - x, 1, color, alpha);
                continue;
            }

            let cy = if dy_top < r {
                rf - (dy_top as f32 + 0.5)
            } else {
                rf - (dy_bot as f32 + 0.5)
            };

            for px in x..x_end {
                let dx_l = px - x;
                let dx_r = (x + w - 1) - px;
                if dx_l >= r && dx_r >= r {
                    self.blend_pixel(px, py, color, alpha);
                    continue;
                }
                let cx = if dx_l < r {
                    rf - (dx_l as f32 + 0.5)
                } else {
                    rf - (dx_r as f32 + 0.5)
                };
                let dist = libm::sqrtf(cx * cx + cy * cy);
                if dist <= rf - 0.5 {
                    self.blend_pixel(px, py, color, alpha);
                } else if dist < rf + 0.5 {
                    let cov = (rf + 0.5 - dist).clamp(0.0, 1.0);
                    let a = ((alpha as f32) * cov) as u8;
                    self.blend_pixel(px, py, color, a);
                }
            }
        }
    }

    /// Draws a 1px rounded rectangle border with alpha blending.
    pub fn stroke_round_rect_alpha(
        &mut self,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
        radius: usize,
        color: Pixel,
        alpha: u8,
    ) {
        if w < 2 || h < 2 || alpha == 0 {
            return;
        }
        let r = radius.min(w / 2).min(h / 2);
        if r == 0 {
            self.fill_rect_alpha(x, y, w, 1, color, alpha);
            self.fill_rect_alpha(x, y + h - 1, w, 1, color, alpha);
            self.fill_rect_alpha(x, y + 1, 1, h - 2, color, alpha);
            self.fill_rect_alpha(x + w - 1, y + 1, 1, h - 2, color, alpha);
            return;
        }
        // Straight edges
        self.fill_rect_alpha(x + r, y, w - 2 * r, 1, color, alpha);
        self.fill_rect_alpha(x + r, y + h - 1, w - 2 * r, 1, color, alpha);
        self.fill_rect_alpha(x, y + r, 1, h - 2 * r, color, alpha);
        self.fill_rect_alpha(x + w - 1, y + r, 1, h - 2 * r, color, alpha);

        // 4 anti-aliased corner arcs
        let rf = r as f32;
        for dy in 0..r {
            for dx in 0..r {
                let cx = rf - (dx as f32 + 0.5);
                let cy = rf - (dy as f32 + 0.5);
                let dist = libm::sqrtf(cx * cx + cy * cy);
                let diff = libm::fabsf(dist - (rf - 0.5));
                if diff < 1.0 {
                    let a = ((alpha as f32) * (1.0 - diff)) as u8;
                    self.blend_pixel(x + dx, y + dy, color, a);
                    self.blend_pixel(x + w - 1 - dx, y + dy, color, a);
                    self.blend_pixel(x + dx, y + h - 1 - dy, color, a);
                    self.blend_pixel(x + w - 1 - dx, y + h - 1 - dy, color, a);
                }
            }
        }
    }

    pub fn draw_rect_outline(&mut self, x: usize, y: usize, w: usize, h: usize, color: Pixel) {
        self.stroke_round_rect_alpha(x, y, w, h, 0, color, 255);
    }

    /// Draws a crisp vector arrow cursor (white outline + crimson core) for UEFI pointer support.
    pub fn draw_cursor(&mut self, x: i32, y: i32, scale: f32) {
        if x < 0 || y < 0 {
            return;
        }
        let s = libm::floorf(scale + 0.5).clamp(1.0, 3.0) as usize;
        const SHAPE: [&str; 14] = [
            "W.............",
            "WW............",
            "WRW...........",
            "WRRW..........",
            "WRRRW.........",
            "WRRRRW........",
            "WRRRRRW.......",
            "WRRRRRRW......",
            "WRRRRRRRW.....",
            "WRRRRWWWWW....",
            "WRRWRW........",
            "WRW.WRW.......",
            "WW..WRW.......",
            ".....WW.......",
        ];
        let white = rgb(0xFF, 0xFA, 0xF5);
        let crimson = rgb(0xD8, 0x2E, 0x3F);
        for (ry, line) in SHAPE.iter().enumerate() {
            for (rx, ch) in line.bytes().enumerate() {
                let col = match ch {
                    b'W' => white,
                    b'R' => crimson,
                    _ => continue,
                };
                self.fill_rect(x as usize + rx * s, y as usize + ry * s, s, s, col);
            }
        }
    }

    /// Draws UTF-8 text clipped to `max_w` pixels using the loaded TTF `FontEngine`
    /// with seamless fallback to the built-in 8x16 ASCII bitmap font.
    pub fn draw_text_utf8(
        &mut self,
        x: usize,
        y: usize,
        max_w: usize,
        text: &str,
        fg: Pixel,
        px_size: u16,
        font: &mut FontEngine,
    ) {
        if max_w == 0 {
            return;
        }
        let limit_x = x.saturating_add(max_w).min(self.width);
        let ascent = font.ascent(px_size);
        let mut cx = x;

        for ch in text.chars() {
            if ch == '\r' || ch == '\n' {
                continue;
            }
            if cx >= limit_x {
                break;
            }

            if font.is_loaded() {
                if let Some(g) = font.rasterize(ch, px_size) {
                    if cx + g.advance > limit_x {
                        break;
                    }
                    let base_x = cx as i32 + g.x_off;
                    let base_y = y as i32 + ascent + g.y_off;
                    for gy in 0..g.height {
                        let py = base_y + gy as i32;
                        if py < 0 || py as usize >= self.height {
                            continue;
                        }
                        let row_off = gy * g.width;
                        for gx in 0..g.width {
                            let px = base_x + gx as i32;
                            if px < 0 || px as usize >= limit_x {
                                continue;
                            }
                            let alpha = g.alpha[row_off + gx];
                            if alpha > 0 {
                                self.blend_pixel(px as usize, py as usize, fg, alpha);
                            }
                        }
                    }
                    cx = cx.saturating_add(g.advance);
                    continue;
                }
            }

            if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u32)) {
                let s = ((px_size as usize) / 14).clamp(1, 3);
                let cw = GLYPH_WIDTH * s;
                if cx + cw > limit_x {
                    break;
                }
                let glyph = glyph_8x16(ch);
                for (row, &bits) in glyph.iter().enumerate() {
                    let py = y + row * s;
                    if py >= self.height {
                        break;
                    }
                    for col in 0..GLYPH_WIDTH {
                        if (bits & (0x80 >> col)) != 0 {
                            self.fill_rect(cx + col * s, py, s, s, fg);
                        }
                    }
                }
                cx = cx.saturating_add(cw);
            } else {
                let box_w = (px_size as usize).clamp(10, 48);
                let box_h = (px_size as usize).clamp(12, 48);
                if cx + box_w > limit_x {
                    break;
                }
                self.draw_rect_outline(cx + 1, y + 1, box_w - 2, box_h - 2, fg);
                cx = cx.saturating_add(box_w);
            }
        }
    }
}

pub fn measure_text_width(text: &str, px_size: u16, font: &mut FontEngine) -> usize {
    let mut w = 0usize;
    for ch in text.chars() {
        if ch == '\r' || ch == '\n' {
            continue;
        }
        if font.is_loaded() {
            if let Some(g) = font.rasterize(ch, px_size) {
                w += g.advance;
                continue;
            }
        }
        if ch.is_ascii() {
            let s = ((px_size as usize) / 14).clamp(1, 3);
            w += GLYPH_WIDTH * s;
        } else {
            w += (px_size as usize).clamp(10, 48);
        }
    }
    w
}

/// Computes an automatic HiDPI UI scale factor relative to a 1280x720 baseline.
pub fn auto_scale_for_resolution(width: usize, height: usize) -> f32 {
    if width == 0 || height == 0 {
        return 1.0;
    }
    let sx = width as f32 / 1280.0;
    let sy = height as f32 / 720.0;
    let raw = if sx < sy { sx } else { sy };
    let clamped = raw.clamp(0.75, 3.0);
    let q = libm::floorf(clamped * 4.0 + 0.5) / 4.0;
    q.clamp(0.75, 3.0)
}

#[inline]
pub fn scale_u(base: usize, scale: f32) -> usize {
    libm::floorf(base as f32 * scale + 0.5).max(1.0) as usize
}

#[inline]
pub fn scale_px(base: u16, scale: f32) -> u16 {
    libm::floorf(base as f32 * scale + 0.5).clamp(10.0, 72.0) as u16
}

pub fn line_height_scaled(px_size: u16, scale: f32) -> usize {
    let base = (px_size as usize).max(GLYPH_HEIGHT);
    base + scale_u(14, scale)
}
