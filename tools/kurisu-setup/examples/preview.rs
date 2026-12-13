//! Host-side exact pixel preview renderer for KURISU Anime Glassmorphism Web-Style BIOS UI.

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
use kurisu_setup_core::ui_core::{CommitSummary, ConfigBackend, FocusPane, UiCore};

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

fn write_canvas_png(canvas: &Canvas, out_path: &Path) {
    let w = canvas.width as u32;
    let h = canvas.height as u32;
    let row_bytes = 1 + canvas.width * 3;
    let mut raw = Vec::with_capacity(row_bytes * canvas.height);
    let px = canvas.pixels();
    for y in 0..canvas.height {
        raw.push(0);
        let row = &px[y * canvas.width..(y + 1) * canvas.width];
        for p in row {
            raw.push(p.red);
            raw.push(p.green);
            raw.push(p.blue);
        }
    }

    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    let mut off = 0usize;
    while off < raw.len() {
        let chunk_len = (raw.len() - off).min(65535);
        let is_final = if off + chunk_len >= raw.len() { 1u8 } else { 0u8 };
        zlib.push(is_final);
        let len16 = chunk_len as u16;
        zlib.extend_from_slice(&len16.to_le_bytes());
        zlib.extend_from_slice(&(!len16).to_le_bytes());
        zlib.extend_from_slice(&raw[off..off + chunk_len]);
        off += chunk_len;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);
    if let Some(parent) = out_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(out_path, &png).expect("write png");
}

fn write_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&out[start..]).to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if (c & 1) != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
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
    panic!("No local Chinese TTF found");
}

fn main() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fv_dir = manifest_dir.join("../../src/FV01");
    let bg_path = manifest_dir.join("../../inputs/custom_ui/background.png");
    let bg_bytes = fs::read(&bg_path).expect("read background.png");
    let bg_img = BackgroundImage::from_png(&bg_bytes).expect("decode background.png");
    println!("Decoded background.png: {}x{}", bg_img.width, bg_img.height);

    let lang_text = fs::read_to_string(manifest_dir.join("assets/lang-zh.txt"))
        .expect("read assets/lang-zh.txt");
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

    let out_dir = PathBuf::from(
        r"C:\Users\admin\.gemini\antigravity\brain\23241fa2-c386-49a0-b050-035536420a41",
    );

    // 0. FrontPage Dashboard (1600x1000, default launch screen — 6 real Insyde tiles!)
    let mut app = UiCore::new(
        form_sets,
        MockConfigStore::default(),
        MockBootBackend::default(),
        load_chinese_ttf(),
        overrides,
    );
    app.set_background(Some(bg_img));

    let mut canvas = Canvas::new(1600, 1000, rgb(0x3B, 0x11, 0x0B));
    app.render_to_canvas(&mut canvas);
    let out0 = out_dir.join("kurisu_ui_frontpage.png");
    write_canvas_png(&canvas, &out0);
    println!("Wrote {}", out0.display());

    // 0b. Boot Manager screen (1600x1000)
    app.open_boot_manager();
    app.render_to_canvas(&mut canvas);
    let out_bm = out_dir.join("kurisu_ui_bootmgr.png");
    write_canvas_png(&canvas, &out_bm);
    println!("Wrote {}", out_bm.display());

    // 0c. Boot From File screen (1600x1000, navigated into \EFI\Microsoft\Boot)
    app.open_boot_from_file();
    app.cur_dir_parts = vec![
        String::from("EFI"),
        String::from("Microsoft"),
        String::from("Boot"),
    ];
    app.load_current_dir();
    app.render_to_canvas(&mut canvas);
    let out_bf = out_dir.join("kurisu_ui_fileboot.png");
    write_canvas_png(&canvas, &out_bf);
    println!("Wrote {}", out_bf.display());

    // 1. Settings screen (1600x1000)
    app.open_category(1);
    app.render_to_canvas(&mut canvas);
    let out1 = out_dir.join("kurisu_ui_home.png");
    write_canvas_png(&canvas, &out1);
    println!("Wrote {}", out1.display());

    // 2. AMD CBS sub-form with open Web Dropdown + [M] modified item + [H] hidden items
    let cbs_list = app.current_category_formsets();
    if let Some(pos) = cbs_list.iter().position(|&idx| {
        app.form_sets[idx].form_set.guid.format_lower() == "c03209ed-5f4b-4631-bd03-8ed627cd9daf"
    }) {
        app.fs_cursor = pos;
        app.reset_form_selection();
    }
    app.focus = FocusPane::Items;

    if let Some(fs_idx) = app.current_formset_index() {
        let best_form = app.form_sets[fs_idx]
            .form_set
            .forms
            .iter()
            .skip(1)
            .find(|f| {
                let has_oneof = f.questions.iter().any(|q| {
                    matches!(&q.kind, QuestionKind::OneOf { options, .. } if options.len() >= 3)
                });
                let has_hid = f.questions.iter().any(|q| q.suppressed);
                has_oneof && has_hid && f.questions.len() >= 8
            })
            .map(|f| f.form_id);
        if let Some(fid) = best_form {
            app.form_stack.push(fid);
            app.item_cursor = 0;
            app.item_scroll = 0;
        }
    }

    // First render pass populates hit_zones so dropdown anchors precisely under the control!
    app.render_to_canvas(&mut canvas);

    let vis = app.visible_question_indices();
    if let Some(fs_idx) = app.current_formset_index() {
        let fid = *app.form_stack.last().unwrap_or(&0);
        if let Some(form) = app.form_sets[fs_idx].form_set.find_form(fid).cloned() {
            // Modify first OneOf to show [M]
            if let Some((vi, _)) = vis.iter().enumerate().find(|(_, &qi)| {
                matches!(form.questions[qi].kind, QuestionKind::OneOf { .. })
            }) {
                app.item_cursor = vi;
                app.adjust_selected_item(1);
            }
            // Open dropdown on a OneOf with >=3 options
            if let Some((vi, _)) = vis.iter().enumerate().find(|(_, &qi)| {
                matches!(&form.questions[qi].kind, QuestionKind::OneOf { options, .. } if options.len() >= 3)
            }) {
                app.open_dropdown_for_vis(vi);
            }
        }
    }

    app.render_to_canvas(&mut canvas);
    let out2 = out_dir.join("kurisu_ui_dropdown.png");
    write_canvas_png(&canvas, &out2);
    println!("Wrote {}", out2.display());
}
