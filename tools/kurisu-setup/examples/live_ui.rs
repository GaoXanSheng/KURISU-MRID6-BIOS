//! Interactive Windows desktop live preview of KURISU Anime Glassmorphism BIOS UI.
//!
//! Full mouse (hover, click, dropdowns, toggles, steppers, scroll wheel, right-click back)
//! + keyboard + live HiDPI window resizing!

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use kurisu_setup_core::bg::BackgroundImage;
use kurisu_setup_core::boot_types::{BootBackend, BootEntry, FsEntry, FsVolume};
use kurisu_setup_core::canvas::{rgb, Canvas};
use kurisu_setup_core::category::{classify_with_overrides, FormSetEntry};
use kurisu_setup_core::hii_pkg::{self, RawGuid};
use kurisu_setup_core::ifr::{self, FormSet, Question, QuestionKind};
use kurisu_setup_core::override_pack::OverridePack;
use kurisu_setup_core::ttf::FontEngine;
use kurisu_setup_core::ui_core::{CommitSummary, ConfigBackend, UiCore, UiEvent};
use minifb::{Key, KeyRepeat, MouseButton, MouseMode, Window, WindowOptions};

#[derive(Default)]
struct MockConfigStore {
    values: BTreeMap<(RawGuid, u16, u16), u64>,
    modified: BTreeMap<(RawGuid, u16, u16), bool>,
}

impl MockConfigStore {
    fn key(fs: &FormSet, q: &Question) -> (RawGuid, u16, u16) {
        (fs.guid, q.var_store_id, q.var_offset)
    }

    fn default_val(q: &Question) -> u64 {
        match &q.kind {
            QuestionKind::OneOf { options, .. } => options.first().map(|o| o.value).unwrap_or(0),
            QuestionKind::CheckBox => 1,
            QuestionKind::Numeric { min, .. } => *min,
            _ => 0,
        }
    }
}

impl ConfigBackend for MockConfigStore {
    fn read_value(&mut self, fs: &FormSet, _dp: &[u8], q: &Question) -> Option<u64> {
        let k = Self::key(fs, q);
        Some(*self.values.entry(k).or_insert_with(|| Self::default_val(q)))
    }

    fn write_value(&mut self, fs: &FormSet, _dp: &[u8], q: &Question, value: u64) -> bool {
        let k = Self::key(fs, q);
        self.values.insert(k, value);
        self.modified.insert(k, true);
        true
    }

    fn is_modified(&self, fs: &FormSet, q: &Question) -> bool {
        self.modified.get(&Self::key(fs, q)).copied().unwrap_or(false)
    }

    fn dirty_store_count(&self) -> usize {
        self.modified.values().filter(|&&m| m).count()
    }

    fn discard_all(&mut self) {
        self.modified.clear();
    }

    fn commit_all(&mut self) -> CommitSummary {
        let n = self.dirty_store_count();
        self.modified.clear();
        CommitSummary {
            routed: n,
            nvram_fallback: 0,
            failed: 0,
            last_err: 0,
        }
    }
}

#[derive(Default)]
struct MockBootBackend;

impl BootBackend for MockBootBackend {
    fn list_boot_entries(&mut self) -> Vec<BootEntry> {
        vec![
            BootEntry {
                id: 0x0001,
                attributes: 1,
                description: String::from("Windows Boot Manager (NVMe0 - Samsung 990 PRO)"),
                device_path: Vec::new(),
                optional_data: Vec::new(),
            },
            BootEntry {
                id: 0x0002,
                attributes: 1,
                description: String::from("Arch Linux (systemd-bootx64.efi)"),
                device_path: Vec::new(),
                optional_data: Vec::new(),
            },
            BootEntry {
                id: 0x0003,
                attributes: 1,
                description: String::from("UEFI USB Drive — Ventoy / Recovery"),
                device_path: Vec::new(),
                optional_data: Vec::new(),
            },
            BootEntry {
                id: 0x0004,
                attributes: 1,
                description: String::from("Internal UEFI Shell (EFI\\Shell\\Shell.efi)"),
                device_path: Vec::new(),
                optional_data: Vec::new(),
            },
        ]
    }

    fn boot_entry(&mut self, _entry: &BootEntry) -> Result<(), u64> {
        Ok(())
    }

    fn list_volumes(&mut self) -> Vec<FsVolume> {
        vec![
            FsVolume {
                index: 0,
                label: String::from("FS0: SYSTEM_ESP (FAT32)"),
            },
            FsVolume {
                index: 1,
                label: String::from("FS1: KURISU_USB (FAT32)"),
            },
        ]
    }

    fn list_dir(&mut self, vol_idx: usize, path: &str) -> Result<Vec<FsEntry>, u64> {
        let entries = match (vol_idx, path) {
            (0, "\\") => vec![
                FsEntry { name: String::from("EFI"), is_dir: true, size: 0 },
                FsEntry { name: String::from("System Volume Information"), is_dir: true, size: 0 },
                FsEntry { name: String::from("README.txt"), is_dir: false, size: 2048 },
            ],
            (0, "\\EFI") => vec![
                FsEntry { name: String::from("Microsoft"), is_dir: true, size: 0 },
                FsEntry { name: String::from("BOOT"), is_dir: true, size: 0 },
                FsEntry { name: String::from("Shell"), is_dir: true, size: 0 },
            ],
            (0, "\\EFI\\Microsoft") => vec![
                FsEntry { name: String::from("Boot"), is_dir: true, size: 0 },
            ],
            (0, "\\EFI\\Microsoft\\Boot") => vec![
                FsEntry { name: String::from("bootmgfw.efi"), is_dir: false, size: 1_642_496 },
                FsEntry { name: String::from("bootmgr.efi"), is_dir: false, size: 1_511_424 },
                FsEntry { name: String::from("BCD"), is_dir: false, size: 65_536 },
            ],
            (0, "\\EFI\\BOOT") => vec![
                FsEntry { name: String::from("BOOTX64.EFI"), is_dir: false, size: 1_642_496 },
            ],
            (0, "\\EFI\\Shell") => vec![
                FsEntry { name: String::from("Shell.efi"), is_dir: false, size: 964_608 },
                FsEntry { name: String::from("RU.efi"), is_dir: false, size: 312_320 },
            ],
            (1, "\\") => vec![
                FsEntry { name: String::from("EFI"), is_dir: true, size: 0 },
                FsEntry { name: String::from("KURISU-MRID6-23.bin"), is_dir: false, size: 33_554_432 },
            ],
            (1, "\\EFI") => vec![
                FsEntry { name: String::from("BOOT"), is_dir: true, size: 0 },
            ],
            (1, "\\EFI\\BOOT") => vec![
                FsEntry { name: String::from("BOOTX64.EFI"), is_dir: false, size: 884_736 },
            ],
            _ => Vec::new(),
        };
        Ok(entries)
    }

    fn boot_efi_file(&mut self, _vol_idx: usize, _full_path: &str) -> Result<(), u64> {
        Ok(())
    }

    fn launch_vendor_formset(&mut self, _formset_guid: RawGuid) -> Result<(), u64> {
        Ok(())
    }
}

fn scan_ffs_formsets(path: &Path, overrides: &OverridePack) -> Vec<FormSetEntry> {
    let Ok(raw) = fs::read(path) else {
        return Vec::new();
    };
    let mut form_sets = Vec::new();
    let mut strings = hii_pkg::StringTable::default();

    let mut i = 0;
    while i + 26 <= raw.len() {
        if raw[i + 3] == hii_pkg::PKG_TYPE_FORMS
            && raw[i + 4] == ifr::OP_FORM_SET
            && (raw[i + 5] & 0x7F) >= 22
        {
            let plen =
                (raw[i] as usize) | ((raw[i + 1] as usize) << 8) | ((raw[i + 2] as usize) << 16);
            if plen >= 30 && i + plen <= raw.len() {
                let parsed = ifr::parse_forms_package(&raw[i..i + plen]);
                if !parsed.is_empty() {
                    form_sets.extend(parsed);
                    i += plen;
                    continue;
                }
            }
        }
        i += 1;
    }

    for tag in [b"en-US\0".as_slice(), b"zh-CN\0".as_slice()] {
        let mut pos = 0;
        while pos + tag.len() <= raw.len() {
            if let Some(rel) = raw[pos..].windows(tag.len()).position(|w| w == tag) {
                let hit = pos + rel;
                if hit >= 46 && raw[hit - 46 + 3] == hii_pkg::PKG_TYPE_STRINGS {
                    let p0 = hit - 46;
                    let plen = (raw[p0] as usize)
                        | ((raw[p0 + 1] as usize) << 8)
                        | ((raw[p0 + 2] as usize) << 16);
                    if plen >= 50 && p0 + plen <= raw.len() {
                        strings.merge_package(&raw[p0..p0 + plen]);
                    }
                }
                pos = hit + 1;
            } else {
                break;
            }
        }
    }

    form_sets
        .into_iter()
        .filter(|fs| !fs.forms.is_empty())
        .map(|fs| {
            let cat = classify_with_overrides(&fs, &strings, Some(overrides));
            FormSetEntry {
                form_set: fs,
                strings: strings.clone(),
                category: cat,
                device_path: Vec::new(),
            }
        })
        .collect()
}

fn load_chinese_ttf() -> FontEngine {
    for path in [
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\simkai.ttf",
    ] {
        if let Ok(bytes) = fs::read(path) {
            if let Some(engine) = FontEngine::from_ttf_bytes(bytes) {
                return engine;
            }
        }
    }
    FontEngine::empty()
}

fn canvas_to_argb(canvas: &Canvas, out: &mut Vec<u32>) {
    let px = canvas.pixels();
    out.resize(px.len(), 0);
    for (dst, p) in out.iter_mut().zip(px.iter()) {
        *dst = ((p.red as u32) << 16) | ((p.green as u32) << 8) | (p.blue as u32);
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fv_dir = manifest_dir.join("../../src/FV01");
    let bg_path = manifest_dir.join("../../inputs/custom_ui/background.png");
    let bg_img = fs::read(&bg_path)
        .ok()
        .and_then(|b| BackgroundImage::from_png(&b));

    let lang_text =
        fs::read_to_string(manifest_dir.join("assets/lang-zh.txt")).unwrap_or_default();
    let overrides = OverridePack::parse(&lang_text);

    let ffs_files = [
        "177_T07_SetupUtility_fe3542fe-c1d3-4ef8-657c-8048606ff670.ffs",
        "326_T07_CbsSetupDxeRPL_2848a12f-3f86-47c7-81d8-d3fd47b205b2.ffs",
        "312_T07_AodDxe_442ba91e-b0a8-499f-94f7-2e922c9aae0d.ffs",
        "302_T07_AmdPbsSetupDxe_bbb77cb9-762d-436c-ac40-8ee4901c3446.ffs",
        "129_T07_BootManagerDxe_847bc3fe-b974-446d-9449-5ad5412e993b.ffs",
        "133_T07_SecureBootMgrDxe_5f53f1de-e647-425d-8b59-2ddee19e8c76.ffs",
    ];

    let mut form_sets = Vec::new();
    for f in ffs_files {
        form_sets.append(&mut scan_ffs_formsets(&fv_dir.join(f), &overrides));
    }

    let mut app = UiCore::new(
        form_sets,
        MockConfigStore::default(),
        MockBootBackend::default(),
        load_chinese_ttf(),
        overrides,
    );
    app.set_background(bg_img);

    let init_w = 1600usize;
    let init_h = 1000usize;
    let mut window = Window::new(
        "KURISU BIOS — LABMEM 004 (1.048596%) 实时交互预览",
        init_w,
        init_h,
        WindowOptions {
            resize: true,
            ..WindowOptions::default()
        },
    )
    .expect("create preview window");

    window.set_target_fps(60);

    let mut cur_w = init_w;
    let mut cur_h = init_h;
    let mut canvas = Canvas::new(cur_w, cur_h, rgb(0x3B, 0x11, 0x0B));
    let mut fb: Vec<u32> = Vec::with_capacity(cur_w * cur_h);
    let mut dirty = true;

    let mut prev_mx: i32 = -1;
    let mut prev_my: i32 = -1;
    let mut prev_left = false;
    let mut prev_right = false;

    while window.is_open() {
        let (win_w, win_h) = window.get_size();
        let win_w = win_w.max(640);
        let win_h = win_h.max(400);
        if win_w != cur_w || win_h != cur_h {
            cur_w = win_w;
            cur_h = win_h;
            canvas = Canvas::new(cur_w, cur_h, rgb(0x3B, 0x11, 0x0B));
            dirty = true;
        }

        // Mouse hover / click / scroll
        if let Some((fx, fy)) = window.get_mouse_pos(MouseMode::Clamp) {
            let mx = fx as i32;
            let my = fy as i32;
            if mx != prev_mx || my != prev_my {
                app.on_mouse_move(mx, my);
                prev_mx = mx;
                prev_my = my;
                dirty = true;
            }
            let left = window.get_mouse_down(MouseButton::Left);
            let right = window.get_mouse_down(MouseButton::Right);
            if left && !prev_left {
                match app.on_mouse_down(mx, my) {
                    UiEvent::RequestExit => return,
                    UiEvent::RequestVendorSetup => {
                        let msg = if app.lang_zh {
                            String::from("[桌面预览] 真机点击原厂 F9 将一键进入 Insyde H2O Setup。")
                        } else {
                            String::from("[Desktop Preview] On hardware, F9 launches vendor Insyde Setup.")
                        };
                        app.set_status(msg, false);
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

        if let Some((_, sy)) = window.get_scroll_wheel() {
            if sy.abs() > 0.01 {
                app.on_mouse_scroll(if sy > 0.0 { 2 } else { -2 });
                dirty = true;
            }
        }

        // Keyboard
        for key in window.get_keys_pressed(KeyRepeat::Yes) {
            dirty = true;
            if app.is_editing_numeric() {
                match key {
                    Key::Escape => {
                        app.handle_escape();
                    }
                    Key::Enter | Key::NumPadEnter => {
                        app.activate_enter();
                    }
                    Key::Backspace => {
                        app.handle_numeric_char('\x08');
                    }
                    Key::Key0 | Key::NumPad0 => { app.handle_numeric_char('0'); }
                    Key::Key1 | Key::NumPad1 => { app.handle_numeric_char('1'); }
                    Key::Key2 | Key::NumPad2 => { app.handle_numeric_char('2'); }
                    Key::Key3 | Key::NumPad3 => { app.handle_numeric_char('3'); }
                    Key::Key4 | Key::NumPad4 => { app.handle_numeric_char('4'); }
                    Key::Key5 | Key::NumPad5 => { app.handle_numeric_char('5'); }
                    Key::Key6 | Key::NumPad6 => { app.handle_numeric_char('6'); }
                    Key::Key7 | Key::NumPad7 => { app.handle_numeric_char('7'); }
                    Key::Key8 | Key::NumPad8 => { app.handle_numeric_char('8'); }
                    Key::Key9 | Key::NumPad9 => { app.handle_numeric_char('9'); }
                    Key::A => { app.handle_numeric_char('A'); }
                    Key::B => { app.handle_numeric_char('B'); }
                    Key::C => { app.handle_numeric_char('C'); }
                    Key::D => { app.handle_numeric_char('D'); }
                    Key::E => { app.handle_numeric_char('E'); }
                    Key::F => { app.handle_numeric_char('F'); }
                    _ => dirty = false,
                }
                continue;
            }
            match key {
                Key::Up => app.move_up(),
                Key::Down => app.move_down(),
                Key::Left => app.move_left(),
                Key::Right => app.move_right(),
                Key::PageUp => {
                    for _ in 0..8 {
                        app.move_up();
                    }
                }
                Key::PageDown => {
                    for _ in 0..8 {
                        app.move_down();
                    }
                }
                Key::Tab => app.toggle_focus(),
                Key::Enter | Key::NumPadEnter => {
                    if let UiEvent::RequestExit = app.activate_enter() {
                        return;
                    }
                }
                Key::Backspace => {
                    if app.dropdown.is_some() {
                        app.dropdown = None;
                    } else if app.form_stack.len() > 1 {
                        app.form_stack.pop();
                        app.item_cursor = 0;
                        app.item_scroll = 0;
                    } else {
                        app.toggle_focus();
                    }
                }
                Key::Key0 | Key::NumPad0 => { if !app.handle_numeric_char('0') { dirty = false; } }
                Key::Key1 | Key::NumPad1 => { if !app.handle_numeric_char('1') { dirty = false; } }
                Key::Key2 | Key::NumPad2 => { if !app.handle_numeric_char('2') { dirty = false; } }
                Key::Key3 | Key::NumPad3 => { if !app.handle_numeric_char('3') { dirty = false; } }
                Key::Key4 | Key::NumPad4 => { if !app.handle_numeric_char('4') { dirty = false; } }
                Key::Key5 | Key::NumPad5 => { if !app.handle_numeric_char('5') { dirty = false; } }
                Key::Key6 | Key::NumPad6 => { if !app.handle_numeric_char('6') { dirty = false; } }
                Key::Key7 | Key::NumPad7 => { if !app.handle_numeric_char('7') { dirty = false; } }
                Key::Key8 | Key::NumPad8 => { if !app.handle_numeric_char('8') { dirty = false; } }
                Key::Key9 | Key::NumPad9 => { if !app.handle_numeric_char('9') { dirty = false; } }
                Key::A => { if !app.handle_numeric_char('A') { dirty = false; } }
                Key::B => { if !app.handle_numeric_char('B') { dirty = false; } }
                Key::C => { if !app.handle_numeric_char('C') { dirty = false; } }
                Key::D => { if !app.handle_numeric_char('D') { dirty = false; } }
                Key::E => { if !app.handle_numeric_char('E') { dirty = false; } }
                Key::F => { if !app.handle_numeric_char('F') { dirty = false; } }
                Key::H => app.toggle_hidden(),
                Key::L => app.toggle_language(),
                Key::Equal | Key::NumPadPlus => app.adjust_selected_item(1),
                Key::Minus | Key::NumPadMinus => app.adjust_selected_item(-1),
                Key::F8 => app.adjust_scale(0.25),
                Key::F7 => app.adjust_scale(-0.25),
                Key::F9 => {
                    let msg = if app.lang_zh {
                        String::from("[桌面预览] 真机按 F9 将一键进入原厂 Insyde H2O Setup。")
                    } else {
                        String::from("[Desktop Preview] On hardware, F9 launches vendor Insyde Setup.")
                    };
                    app.set_status(msg, false);
                }
                Key::F10 => app.save_changes(),
                Key::Escape => {
                    if app.handle_escape() {
                        return;
                    }
                }
                _ => dirty = false,
            }
        }

        if dirty {
            app.render_to_canvas(&mut canvas);
            canvas_to_argb(&canvas, &mut fb);
            dirty = false;
        }

        if window.update_with_buffer(&fb, cur_w, cur_h).is_err() {
            break;
        }
    }
}
