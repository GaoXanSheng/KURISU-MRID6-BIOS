#![no_std]
#![no_main]

extern crate alloc;

mod boot_uefi;
mod config;
mod fallback;
mod fv_loader;
mod gfx;
mod hii;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use kurisu_setup_core::bg::BackgroundImage;
use kurisu_setup_core::canvas::{rgb, Canvas};
use kurisu_setup_core::override_pack::OverridePack;
use kurisu_setup_core::ttf::FontEngine;
use kurisu_setup_core::ui_core::{UiCore, UiEvent};
use uefi::boot::{self, ScopedProtocol};
use uefi::prelude::*;
use uefi::proto::console::pointer::Pointer;
use uefi::proto::console::text::{Key, ScanCode};

use crate::boot_uefi::UefiBootBackend;
use crate::config::ConfigStore;
use crate::fv_loader::{
    read_raw_ffs, KURISU_BG_FFS_GUID, KURISU_FONT_FFS_GUID, KURISU_LANG_FFS_GUID,
};
use crate::gfx::{open_gop, present_canvas, render_text_fallback};

fn poll_key() -> Option<Key> {
    uefi::system::with_stdin(|stdin| stdin.read_key().ok().flatten())
}

fn open_pointer() -> Option<ScopedProtocol<Pointer>> {
    let handle = boot::get_handle_for_protocol::<Pointer>().ok()?;
    let mut ptr = boot::open_protocol_exclusive::<Pointer>(handle).ok()?;
    let _ = ptr.reset(false);
    Some(ptr)
}

fn load_external_font() -> FontEngine {
    if let Some(bytes) = read_raw_ffs(&KURISU_FONT_FFS_GUID) {
        if let Some(engine) = FontEngine::from_ttf_bytes(bytes) {
            return engine;
        }
    }
    FontEngine::empty()
}

fn load_external_overrides() -> OverridePack {
    if let Some(bytes) = read_raw_ffs(&KURISU_LANG_FFS_GUID) {
        if let Ok(text) = core::str::from_utf8(&bytes) {
            return OverridePack::parse(text);
        }
    }
    OverridePack::default()
}

fn load_external_background() -> Option<BackgroundImage> {
    let bytes = read_raw_ffs(&KURISU_BG_FFS_GUID)?;
    BackgroundImage::from_png(&bytes)
}

fn render_screen(
    app: &mut UiCore<ConfigStore, UefiBootBackend>,
    hii_report: &hii::HiiProbeReport,
    canvas_opt: &mut Option<Canvas>,
) -> (usize, usize) {
    if let Some((mut gop, info)) = open_gop() {
        let need_new = canvas_opt
            .as_ref()
            .map(|c| c.width != info.width || c.height != info.height)
            .unwrap_or(true);
        if need_new {
            *canvas_opt = Some(Canvas::new(info.width, info.height, rgb(0x3B, 0x11, 0x0B)));
        }
        if let Some(canvas) = canvas_opt.as_mut() {
            app.render_to_canvas(canvas);
            let _ = present_canvas(&mut gop, canvas);
        }
        return (info.width, info.height);
    }

    let l1 = format!(
        "KURISU BIOS | Cat={} | FormSets={} | TTF={} | MOD={}",
        app.current_category().label(),
        app.form_sets.len(),
        app.font.is_loaded(),
        app.config.dirty_store_count()
    );
    let l2 = format!(
        "HII: avail={} total={} forms={} strings={}",
        hii_report.available,
        hii_report.total_lists,
        hii_report.form_lists,
        hii_report.string_lists
    );
    let l3 = format!("Status: {}", app.status_line);
    let lines = [
        l1.as_str(),
        l2.as_str(),
        l3.as_str(),
        "[F9] Vendor Setup | [F10] Save | [ESC] Exit",
    ];
    render_text_fallback(&lines);
    (0, 0)
}

fn launch_vendor_setup_ui(
    app: &mut UiCore<ConfigStore, UefiBootBackend>,
    hii_report: &mut hii::HiiProbeReport,
    canvas_opt: &mut Option<Canvas>,
) {
    let msg = if app.lang_zh {
        String::from("正在启动原厂 Insyde Setup...")
    } else {
        String::from("Launching vendor Insyde Setup...")
    };
    app.set_status(msg, false);
    render_screen(app, hii_report, canvas_opt);
    match fallback::launch_vendor_setup() {
        Ok(()) => {
            *hii_report = hii::probe();
            let ret_msg = if app.lang_zh {
                String::from("已从原厂 Setup 返回。")
            } else {
                String::from("Returned from vendor Setup.")
            };
            app.set_status(ret_msg, false);
        }
        Err(err) => {
            app.set_status(
                format!(
                    "Vendor Setup fallback failed at {}: {:?} (0x{:X})",
                    err.stage, err.status, err.status.0
                ),
                true,
            );
        }
    }
}

#[entry]
fn main() -> Status {
    let _ = uefi::helpers::init();
    let _ = boot::set_watchdog_timer(0, 0x10000, None);

    let mut hii_report = hii::probe();
    let font = load_external_font();
    let overrides = load_external_overrides();
    let form_sets = hii::export_all_form_sets(Some(&overrides)).unwrap_or_else(|_| Vec::new());

    let mut app = UiCore::new(
        form_sets,
        ConfigStore::new(),
        UefiBootBackend::new(),
        font,
        overrides,
    );
    app.set_background(load_external_background());

    let mut pointer = open_pointer();
    let mut canvas_opt: Option<Canvas> = None;
    let (mut scr_w, mut scr_h) = render_screen(&mut app, &hii_report, &mut canvas_opt);

    if pointer.is_some() && scr_w > 0 && scr_h > 0 {
        app.draw_software_cursor = true;
        app.mouse_x = (scr_w / 2) as i32;
        app.mouse_y = (scr_h / 2) as i32;
        render_screen(&mut app, &hii_report, &mut canvas_opt);
    }

    let mut prev_left = false;
    let mut prev_right = false;

    loop {
        let mut dirty = false;

        // 1. Poll UEFI SimplePointer (mouse / touchpad)
        if let Some(ref mut ptr) = pointer {
            if let Ok(Some(st)) = ptr.read_state() {
                let dx = st.relative_movement_x / 2;
                let dy = st.relative_movement_y / 2;
                let dz = st.relative_movement_z;
                if dx != 0 || dy != 0 {
                    let nx = (app.mouse_x + dx).clamp(0, scr_w.saturating_sub(1) as i32);
                    let ny = (app.mouse_y + dy).clamp(0, scr_h.saturating_sub(1) as i32);
                    app.on_mouse_move(nx, ny);
                    dirty = true;
                }
                if dz != 0 {
                    app.on_mouse_scroll(if dz > 0 { 1 } else { -1 });
                    dirty = true;
                }
                let left: bool = st.left_button.into();
                let right: bool = st.right_button.into();
                if left && !prev_left {
                    match app.on_mouse_down(app.mouse_x, app.mouse_y) {
                        UiEvent::RequestExit => {
                            uefi::system::with_stdout(|stdout| {
                                let _ = stdout.clear();
                            });
                            return Status::SUCCESS;
                        }
                        UiEvent::RequestVendorSetup => {
                            launch_vendor_setup_ui(&mut app, &mut hii_report, &mut canvas_opt);
                        }
                        UiEvent::None => {}
                    }
                    dirty = true;
                }
                if right && !prev_right {
                    app.on_mouse_right_click();
                    dirty = true;
                }
                prev_left = left;
                prev_right = right;
            }
        }

        // 2. Poll keyboard (non-blocking)
        if let Some(key) = poll_key() {
            dirty = true;
            match key {
                Key::Special(ScanCode::ESCAPE) => {
                    if app.handle_escape() {
                        uefi::system::with_stdout(|stdout| {
                            let _ = stdout.clear();
                        });
                        return Status::SUCCESS;
                    }
                }
                Key::Special(ScanCode::UP) => app.move_up(),
                Key::Special(ScanCode::DOWN) => app.move_down(),
                Key::Special(ScanCode::LEFT) => app.move_left(),
                Key::Special(ScanCode::RIGHT) => app.move_right(),
                Key::Special(ScanCode::FUNCTION_7) => app.adjust_scale(-0.25),
                Key::Special(ScanCode::FUNCTION_8) => app.adjust_scale(0.25),
                Key::Special(ScanCode::FUNCTION_9) => {
                    launch_vendor_setup_ui(&mut app, &mut hii_report, &mut canvas_opt);
                }
                Key::Special(ScanCode::FUNCTION_10) => app.save_changes(),
                Key::Printable(ch) => {
                    let c = char::from(ch);
                    match c {
                        '\t' => app.toggle_focus(),
                        '\r' | '\n' => match app.activate_enter() {
                            UiEvent::RequestExit => {
                                uefi::system::with_stdout(|stdout| {
                                    let _ = stdout.clear();
                                });
                                return Status::SUCCESS;
                            }
                            UiEvent::RequestVendorSetup => {
                                launch_vendor_setup_ui(&mut app, &mut hii_report, &mut canvas_opt);
                            }
                            UiEvent::None => {}
                        },
                        'h' | 'H' => app.toggle_hidden(),
                        'l' | 'L' => app.toggle_language(),
                        '+' | '=' => app.adjust_scale(0.25),
                        '-' | '_' => app.adjust_scale(-0.25),
                        'r' | 'R' => {
                            hii_report = hii::probe();
                            app.form_sets = hii::export_all_form_sets(Some(&app.overrides))
                                .unwrap_or_else(|_| Vec::new());
                            app.reset_form_selection();
                            app.set_status(
                                format!("Reloaded {} HII FormSet(s).", app.form_sets.len()),
                                false,
                            );
                        }
                        _ => dirty = false,
                    }
                }
                _ => dirty = false,
            }
        }

        if dirty {
            let dims = render_screen(&mut app, &hii_report, &mut canvas_opt);
            scr_w = dims.0;
            scr_h = dims.1;
        } else {
            boot::stall(core::time::Duration::from_millis(16));
        }
    }
}
