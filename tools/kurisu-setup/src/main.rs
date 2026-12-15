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
use uefi::proto::console::gop::GraphicsOutput;
use uefi::proto::console::pointer::{AbsolutePointer, Pointer};
use uefi::proto::console::text::{Key, ScanCode};

use crate::boot_uefi::UefiBootBackend;
use crate::config::ConfigStore;
use crate::fv_loader::{
    read_raw_ffs, KURISU_BG_FFS_GUID, KURISU_FONT_FFS_GUID, KURISU_LANG_FFS_GUID,
};
use crate::gfx::{open_gop, present_canvas, render_text_fallback, GopInfo};

#[cfg(feature = "embed-assets")]
const EMBEDDED_FONT: &[u8] = include_bytes!("../dist/kurisu-font-subset.ttf");
#[cfg(feature = "embed-assets")]
const EMBEDDED_LANG_ZH: &str = include_str!("../assets/lang-zh.txt");
#[cfg(feature = "embed-assets")]
const EMBEDDED_BG: &[u8] = include_bytes!("../../../inputs/custom_ui/background.png");

fn poll_key() -> Option<Key> {
    uefi::system::with_stdin(|stdin| stdin.read_key().ok().flatten())
}

struct SimpleDev {
    proto: ScopedProtocol<Pointer>,
    rem_x: f32,
    rem_y: f32,
    rem_z: f32,
    left: bool,
    right: bool,
}

struct AbsDev {
    proto: ScopedProtocol<AbsolutePointer>,
    left: bool,
    right: bool,
}

struct PointerSet {
    simple: Vec<SimpleDev>,
    absolute: Vec<AbsDev>,
}

struct PointerPollResult {
    abs_pos: Option<(i32, i32)>,
    rel_dx: i32,
    rel_dy: i32,
    scroll_dz: i32,
    left: bool,
    right: bool,
    changed: bool,
}

impl PointerSet {
    fn open_all() -> Self {
        let mut simple = Vec::new();
        if let Ok(handles) = boot::find_handles::<Pointer>() {
            for handle in handles {
                if let Ok(mut proto) = boot::open_protocol_exclusive::<Pointer>(handle) {
                    let _ = proto.reset(false);
                    simple.push(SimpleDev {
                        proto,
                        rem_x: 0.0,
                        rem_y: 0.0,
                        rem_z: 0.0,
                        left: false,
                        right: false,
                    });
                }
            }
        }
        let mut absolute = Vec::new();
        if let Ok(handles) = boot::find_handles::<AbsolutePointer>() {
            for handle in handles {
                if let Ok(mut proto) = boot::open_protocol_exclusive::<AbsolutePointer>(handle) {
                    let _ = proto.reset(false);
                    absolute.push(AbsDev {
                        proto,
                        left: false,
                        right: false,
                    });
                }
            }
        }
        Self { simple, absolute }
    }

    fn has_any(&self) -> bool {
        !self.simple.is_empty() || !self.absolute.is_empty()
    }

    fn reset_all(&mut self) {
        for dev in &mut self.simple {
            let _ = dev.proto.reset(false);
            dev.rem_x = 0.0;
            dev.rem_y = 0.0;
            dev.rem_z = 0.0;
            dev.left = false;
            dev.right = false;
        }
        for dev in &mut self.absolute {
            let _ = dev.proto.reset(false);
            dev.left = false;
            dev.right = false;
        }
    }

    fn poll(&mut self, scr_w: usize, scr_h: usize) -> PointerPollResult {
        let mut res = PointerPollResult {
            abs_pos: None,
            rel_dx: 0,
            rel_dy: 0,
            scroll_dz: 0,
            left: false,
            right: false,
            changed: false,
        };

        for dev in &mut self.simple {
            let mode = *dev.proto.mode();
            let denom_x = ((mode.resolution_x as f32) / 4.0).max(1.0);
            let denom_y = ((mode.resolution_y as f32) / 4.0).max(1.0);
            let denom_z = (mode.resolution_z as f32).max(1.0);

            for _ in 0..64 {
                match dev.proto.read_state() {
                    Ok(Some(st)) => {
                        dev.rem_x += (st.relative_movement_x as f32) / denom_x;
                        dev.rem_y += (st.relative_movement_y as f32) / denom_y;
                        dev.rem_z += (st.relative_movement_z as f32) / denom_z;
                        dev.left = st.left_button.into();
                        dev.right = st.right_button.into();
                        res.changed = true;
                    }
                    _ => break,
                }
            }

            let ix = libm::truncf(dev.rem_x) as i32;
            let iy = libm::truncf(dev.rem_y) as i32;
            let iz = libm::truncf(dev.rem_z) as i32;
            if ix != 0 {
                dev.rem_x -= ix as f32;
                res.rel_dx += ix;
            }
            if iy != 0 {
                dev.rem_y -= iy as f32;
                res.rel_dy += iy;
            }
            if iz != 0 {
                dev.rem_z -= iz as f32;
                res.scroll_dz += iz;
            }
            res.left |= dev.left;
            res.right |= dev.right;
        }

        for dev in &mut self.absolute {
            let mode = *dev.proto.mode();
            let mut last = None;
            for _ in 0..64 {
                match dev.proto.read_state() {
                    Ok(Some(st)) => {
                        last = Some(st);
                        dev.left = (st.active_buttons & 1) != 0;
                        dev.right = (st.active_buttons & 2) != 0;
                        res.changed = true;
                    }
                    _ => break,
                }
            }
            if let Some(st) = last {
                if scr_w > 0 && scr_h > 0 && mode.absolute_max_x > mode.absolute_min_x && mode.absolute_max_y > mode.absolute_min_y {
                    let cx = st.current_x.clamp(mode.absolute_min_x, mode.absolute_max_x) - mode.absolute_min_x;
                    let cy = st.current_y.clamp(mode.absolute_min_y, mode.absolute_max_y) - mode.absolute_min_y;
                    let span_x = (mode.absolute_max_x - mode.absolute_min_x) as u128;
                    let span_y = (mode.absolute_max_y - mode.absolute_min_y) as u128;
                    let sx = ((cx as u128 * scr_w.saturating_sub(1) as u128) / span_x) as i32;
                    let sy = ((cy as u128 * scr_h.saturating_sub(1) as u128) / span_y) as i32;
                    res.abs_pos = Some((sx, sy));
                }
            }
            res.left |= dev.left;
            res.right |= dev.right;
        }

        res
    }
}

fn load_external_font() -> FontEngine {
    if let Some(bytes) = read_raw_ffs(&KURISU_FONT_FFS_GUID) {
        if let Some(engine) = FontEngine::from_ttf_bytes(bytes) {
            return engine;
        }
    }
    #[cfg(feature = "embed-assets")]
    if let Some(engine) = FontEngine::from_static_ttf(EMBEDDED_FONT) {
        return engine;
    }
    FontEngine::empty()
}

fn load_external_overrides() -> OverridePack {
    if let Some(bytes) = read_raw_ffs(&KURISU_LANG_FFS_GUID) {
        if let Ok(text) = core::str::from_utf8(&bytes) {
            return OverridePack::parse(text);
        }
    }
    #[cfg(feature = "embed-assets")]
    {
        return OverridePack::parse(EMBEDDED_LANG_ZH);
    }
    #[cfg(not(feature = "embed-assets"))]
    OverridePack::default()
}

fn load_external_background() -> Option<BackgroundImage> {
    if let Some(bytes) = read_raw_ffs(&KURISU_BG_FFS_GUID) {
        if let Some(bg) = BackgroundImage::from_png(&bytes) {
            return Some(bg);
        }
    }
    #[cfg(feature = "embed-assets")]
    {
        return BackgroundImage::from_png(EMBEDDED_BG);
    }
    #[cfg(not(feature = "embed-assets"))]
    None
}

fn render_screen(
    app: &mut UiCore<ConfigStore, UefiBootBackend>,
    hii_report: &hii::HiiProbeReport,
    gop_opt: &mut Option<(ScopedProtocol<GraphicsOutput>, GopInfo)>,
    canvas_opt: &mut Option<Canvas>,
) -> (usize, usize) {
    if gop_opt.is_none() {
        *gop_opt = open_gop();
    }
    if let Some((ref mut gop, info)) = gop_opt {
        let need_new = canvas_opt
            .as_ref()
            .map(|c| c.width != info.width || c.height != info.height)
            .unwrap_or(true);
        if need_new {
            *canvas_opt = Some(Canvas::new(info.width, info.height, rgb(0x3B, 0x11, 0x0B)));
        }
        if let Some(canvas) = canvas_opt.as_mut() {
            app.render_to_canvas(canvas);
            let _ = present_canvas(gop, canvas);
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
    gop_opt: &mut Option<(ScopedProtocol<GraphicsOutput>, GopInfo)>,
    canvas_opt: &mut Option<Canvas>,
    pointers: &mut PointerSet,
    prev_left: &mut bool,
    prev_right: &mut bool,
) {
    let msg = if app.lang_zh {
        String::from("正在启动原厂 Insyde Setup...")
    } else {
        String::from("Launching vendor Insyde Setup...")
    };
    app.set_status(msg, false);
    render_screen(app, hii_report, gop_opt, canvas_opt);
    gop_opt.take();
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
    *gop_opt = open_gop();
    pointers.reset_all();
    *prev_left = false;
    *prev_right = false;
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

    let mut pointers = PointerSet::open_all();
    let mut gop_opt = open_gop();
    let mut canvas_opt: Option<Canvas> = None;
    let (mut scr_w, mut scr_h) = render_screen(&mut app, &hii_report, &mut gop_opt, &mut canvas_opt);

    if pointers.has_any() && scr_w > 0 && scr_h > 0 {
        app.draw_software_cursor = true;
        app.mouse_x = (scr_w / 2) as i32;
        app.mouse_y = (scr_h / 2) as i32;
        render_screen(&mut app, &hii_report, &mut gop_opt, &mut canvas_opt);
    }

    let mut prev_left = false;
    let mut prev_right = false;

    loop {
        let mut dirty = false;

        // 1. Poll UEFI SimplePointer (mouse / touchpad)
        if pointers.has_any() {
            let poll = pointers.poll(scr_w, scr_h);
            if poll.changed {
                if let Some((ax, ay)) = poll.abs_pos {
                    let nx = ax.clamp(0, scr_w.saturating_sub(1) as i32);
                    let ny = ay.clamp(0, scr_h.saturating_sub(1) as i32);
                    if nx != app.mouse_x || ny != app.mouse_y {
                        app.on_mouse_move(nx, ny);
                        dirty = true;
                    }
                } else if poll.rel_dx != 0 || poll.rel_dy != 0 {
                    let nx = (app.mouse_x + poll.rel_dx).clamp(0, scr_w.saturating_sub(1) as i32);
                    let ny = (app.mouse_y + poll.rel_dy).clamp(0, scr_h.saturating_sub(1) as i32);
                    if nx != app.mouse_x || ny != app.mouse_y {
                        app.on_mouse_move(nx, ny);
                        dirty = true;
                    }
                }
                if poll.scroll_dz != 0 {
                    app.on_mouse_scroll(if poll.scroll_dz > 0 { 1 } else { -1 });
                    dirty = true;
                }
                if poll.left && !prev_left {
                    match app.on_mouse_down(app.mouse_x, app.mouse_y) {
                        UiEvent::RequestExit => {
                            uefi::system::with_stdout(|stdout| {
                                let _ = stdout.clear();
                            });
                            return Status::SUCCESS;
                        }
                        UiEvent::RequestVendorSetup => {
                            launch_vendor_setup_ui(
                                &mut app,
                                &mut hii_report,
                                &mut gop_opt,
                                &mut canvas_opt,
                                &mut pointers,
                                &mut prev_left,
                                &mut prev_right,
                            );
                        }
                        UiEvent::None => {}
                    }
                    dirty = true;
                }
                if poll.right && !prev_right {
                    app.on_mouse_right_click();
                    dirty = true;
                }
                prev_left = poll.left;
                prev_right = poll.right;
            }
        }

        // 2. Poll keyboard (non-blocking)
        if let Some(key) = poll_key() {
            dirty = true;
            if app.is_editing_numeric() {
                match key {
                    Key::Special(ScanCode::ESCAPE) => {
                        app.handle_escape();
                    }
                    Key::Printable(ch) => {
                        let c = char::from(ch);
                        match c {
                            '\r' | '\n' => {
                                app.activate_enter();
                            }
                            _ => {
                                app.handle_numeric_char(c);
                            }
                        }
                    }
                    _ => dirty = false,
                }
            } else {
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
                        launch_vendor_setup_ui(
                            &mut app,
                            &mut hii_report,
                            &mut gop_opt,
                            &mut canvas_opt,
                            &mut pointers,
                            &mut prev_left,
                            &mut prev_right,
                        );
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
                                    launch_vendor_setup_ui(
                                        &mut app,
                                        &mut hii_report,
                                        &mut gop_opt,
                                        &mut canvas_opt,
                                        &mut pointers,
                                        &mut prev_left,
                                        &mut prev_right,
                                    );
                                }
                                UiEvent::None => {}
                            },
                            'h' | 'H' => app.toggle_hidden(),
                            'l' | 'L' => app.toggle_language(),
                            '+' | '=' => app.adjust_selected_item(1),
                            '-' | '_' => app.adjust_selected_item(-1),
                            '0'..='9' | 'a'..='f' | 'A'..='F' => {
                                if !app.handle_numeric_char(c) {
                                    dirty = false;
                                }
                            }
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
        }

        if dirty {
            let dims = render_screen(&mut app, &hii_report, &mut gop_opt, &mut canvas_opt);
            scr_w = dims.0;
            scr_h = dims.1;
        } else {
            boot::stall(core::time::Duration::from_millis(16));
        }
    }
}
