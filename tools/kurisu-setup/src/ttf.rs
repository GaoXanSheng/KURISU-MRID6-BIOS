//! Pure-Rust `no_std` TrueType / OpenType rasterizer backed by `ab_glyph` + `libm`.
//!
//! Caches rasterized alpha bitmaps by `(char, px_size)` in a bounded `BTreeMap` so UEFI
//! memory usage stays strictly capped.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use ab_glyph::{Font, FontVec, GlyphId, PxScale, ScaleFont};

const MAX_CACHE_ENTRIES: usize = 1024;

#[derive(Clone, Debug)]
pub struct RasterGlyph {
    pub width: usize,
    pub height: usize,
    pub x_off: i32,
    pub y_off: i32,
    pub advance: usize,
    pub alpha: Vec<u8>,
}

pub struct FontEngine {
    font: Option<FontVec>,
    cache: BTreeMap<(char, u16), Option<RasterGlyph>>,
}

impl FontEngine {
    pub fn empty() -> Self {
        Self {
            font: None,
            cache: BTreeMap::new(),
        }
    }

    pub fn from_ttf_bytes(bytes: Vec<u8>) -> Option<Self> {
        let font = FontVec::try_from_vec(bytes).ok()?;
        Some(Self {
            font: Some(font),
            cache: BTreeMap::new(),
        })
    }

    pub fn is_loaded(&self) -> bool {
        self.font.is_some()
    }

    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Returns the baseline offset (ascent in pixels) for a given `px_size`.
    pub fn ascent(&self, px_size: u16) -> i32 {
        let Some(ref font) = self.font else {
            return (px_size as i32 * 4) / 5;
        };
        let scaled = font.as_scaled(PxScale::from(px_size as f32));
        libm::ceilf(scaled.ascent()) as i32
    }

    /// Rasterizes `ch` at `px_size` pixels. Returns `None` if no TTF is loaded or the glyph is
    /// missing in the font (caller should fall back to built-in 8x16 ASCII or placeholder box).
    pub fn rasterize(&mut self, ch: char, px_size: u16) -> Option<&RasterGlyph> {
        let key = (ch, px_size);
        if !self.cache.contains_key(&key) {
            if self.cache.len() >= MAX_CACHE_ENTRIES {
                self.cache.clear();
            }
            let glyph = self.rasterize_uncached(ch, px_size);
            self.cache.insert(key, glyph);
        }
        self.cache.get(&key).and_then(|opt| opt.as_ref())
    }

    fn rasterize_uncached(&self, ch: char, px_size: u16) -> Option<RasterGlyph> {
        let font = self.font.as_ref()?;
        let gid = font.glyph_id(ch);
        // GlyphId(0) is .notdef; allow whitespace to succeed with empty bitmap.
        if gid == GlyphId(0) && !ch.is_whitespace() {
            return None;
        }
        let scale = PxScale::from(px_size as f32);
        let scaled = font.as_scaled(scale);
        let adv = libm::ceilf(scaled.h_advance(gid)).max(1.0) as usize;

        let glyph = gid.with_scale(scale);
        let Some(outlined) = font.outline_glyph(glyph) else {
            return Some(RasterGlyph {
                width: 0,
                height: 0,
                x_off: 0,
                y_off: 0,
                advance: adv,
                alpha: Vec::new(),
            });
        };

        let bb = outlined.px_bounds();
        let w = libm::ceilf(bb.width()).max(0.0) as usize;
        let h = libm::ceilf(bb.height()).max(0.0) as usize;
        if w == 0 || h == 0 || w > 128 || h > 128 {
            return Some(RasterGlyph {
                width: 0,
                height: 0,
                x_off: 0,
                y_off: 0,
                advance: adv,
                alpha: Vec::new(),
            });
        }

        let mut alpha = vec![0u8; w * h];
        outlined.draw(|x, y, cov| {
            let xi = x as usize;
            let yi = y as usize;
            if xi < w && yi < h {
                let c = (cov * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
                alpha[yi * w + xi] = c;
            }
        });

        Some(RasterGlyph {
            width: w,
            height: h,
            x_off: libm::floorf(bb.min.x) as i32,
            y_off: libm::floorf(bb.min.y) as i32,
            advance: adv,
            alpha,
        })
    }
}
