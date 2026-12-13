//! UEFI GOP presentation bridge for `kurisu_setup_core::canvas::Canvas` + ConOut fallback.

use core::fmt::Write;
use kurisu_setup_core::canvas::{Canvas, Pixel};
use uefi::boot::{self, ScopedProtocol};
use uefi::proto::console::gop::{BltOp, BltPixel, BltRegion, GraphicsOutput, PixelFormat};

#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct GopInfo {
    pub width: usize,
    pub height: usize,
    pub pixel_format: PixelFormat,
    pub stride: usize,
}

/// Presents a `Canvas` to UEFI GOP via zero-copy `BltOp::BufferToVideo`.
pub fn present_canvas(gop: &mut GraphicsOutput, canvas: &Canvas) -> uefi::Result {
    const _: () = assert!(core::mem::size_of::<Pixel>() == core::mem::size_of::<BltPixel>());
    const _: () = assert!(core::mem::align_of::<Pixel>() == core::mem::align_of::<BltPixel>());
    let pixels = canvas.pixels();
    let blt_slice =
        unsafe { core::slice::from_raw_parts(pixels.as_ptr() as *const BltPixel, pixels.len()) };
    gop.blt(BltOp::BufferToVideo {
        buffer: blt_slice,
        src: BltRegion::Full,
        dest: (0, 0),
        dims: (canvas.width, canvas.height),
    })
}

/// Attempts to open the primary GraphicsOutput protocol.
pub fn open_gop() -> Option<(ScopedProtocol<GraphicsOutput>, GopInfo)> {
    let handle = boot::get_handle_for_protocol::<GraphicsOutput>().ok()?;
    let gop = boot::open_protocol_exclusive::<GraphicsOutput>(handle).ok()?;
    let mode = gop.current_mode_info();
    let (width, height) = mode.resolution();
    let info = GopInfo {
        width,
        height,
        pixel_format: mode.pixel_format(),
        stride: mode.stride(),
    };
    Some((gop, info))
}

/// ConOut fallback renderer when GOP is unavailable.
pub fn render_text_fallback(lines: &[&str]) {
    uefi::system::with_stdout(|stdout| {
        let _ = stdout.clear();
        for line in lines {
            let _ = writeln!(stdout, "{line}");
        }
    });
}
