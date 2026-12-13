//! `LoadImage` / `StartImage` from a memory buffer.
//!
//! No device path is supplied: FV04 is memory-mapped, so the image is loaded
//! with `SourceBuffer` exactly like `tools/kurisu-setup/src/boot_uefi.rs`
//! (`LoadImageSource::FromBuffer { file_path: None }`).

use uefi::boot::{self, LoadImageSource};
use uefi::{Handle, Status};

/// Load an in-memory PE32+ image and transfer control to it.
pub fn load_and_start(image: &[u8]) -> Result<Handle, Status> {
    let loaded = boot::load_image(
        boot::image_handle(),
        LoadImageSource::FromBuffer {
            buffer: image,
            file_path: None,
        },
    )
    .map_err(|err| err.status())?;

    boot::start_image(loaded).map_err(|err| err.status())?;
    Ok(loaded)
}
