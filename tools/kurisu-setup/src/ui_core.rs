//! KURISU (Makise Kurisu / LABMEM 004) Anime Glassmorphism Web-Style BIOS UI Core.
//!
//! Shared identically between UEFI GOP (+ SimplePointer/AbsolutePointer) and Windows Desktop Preview.
//! Features:
//! - Background wallpaper with right-framed character breathing room
//! - Clickable top Pill Tabs, Breadcrumbs, Toolbar Pills, Dropdown Select Overlay,
//!   Web Toggle Switch, Numeric Stepper, Scrollbar, and Keyboard + Mouse dual-mode input.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::bg::BackgroundImage;
use crate::boot_types::{BootBackend, BootEntry, FsEntry, FsVolume};
use crate::canvas::{
    auto_scale_for_resolution, line_height_scaled, measure_text_width, rgb, scale_px, scale_u,
    Canvas, Pixel, Rect,
};
use crate::category::{filter_by_category, CategoryId, FormSetEntry, ALL_CATEGORIES};
use crate::hii_pkg::{RawGuid, StringTable};
use crate::ifr::{Form, FormSet, OneOfOption, Question, QuestionKind, ValueSize};
use crate::override_pack::OverridePack;
use crate::ttf::FontEngine;

#[derive(Clone, Copy, Default, Debug)]
pub struct CommitSummary {
    pub routed: usize,
    pub nvram_fallback: usize,
    pub failed: usize,
    pub last_err: u64,
}

pub trait ConfigBackend {
    fn read_value(&mut self, fs: &FormSet, device_path: &[u8], q: &Question) -> Option<u64>;
    fn write_value(&mut self, fs: &FormSet, device_path: &[u8], q: &Question, value: u64) -> bool;
    fn is_modified(&self, fs: &FormSet, q: &Question) -> bool;
    fn dirty_store_count(&self) -> usize;
    fn discard_all(&mut self);
    fn commit_all(&mut self) -> CommitSummary;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ViewMode {
    FrontPage,
    BootManager,
    BootFromFile,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FocusPane {
    Sidebar,
    Items,
}

/// High-level action returned to the host/UEFI event loop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UiEvent {
    None,
    RequestVendorSetup,
    RequestExit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HitAction {
    GoFrontPage,
    GoBootManager,
    GoBootFromFile,
    GoSettings,
    FrontTile(usize),
    SelectCategory(usize),
    RefreshBoot,
    SelectBoot(usize),
    LaunchBoot(usize),
    RefreshVolumes,
    SelectVolume(usize),
    DirUp,
    DirBreadcrumb(usize),
    SelectFile(usize),
    ActivateFile(usize),
    LaunchVendorFormSet(RawGuid),
    ToggleHidden,
    ToggleLang,
    ScaleDown,
    ScaleUp,
    SaveF10,
    VendorF9,
    BackBtn,
    ExitBtn,
    SelectFormSet(usize),
    BreadcrumbTo(usize),
    SelectItem(usize),
    OpenDropdown(usize),
    DropdownPick(usize),
    ToggleCheckBox(usize),
    NumericStep(usize, i32),
    EditNumeric(usize),
    EnterRef(usize),
}

#[derive(Clone, Debug)]
pub struct NumericEditState {
    pub vis_idx: usize,
    pub q_idx: usize,
    pub buf: String,
    pub hex: bool,
    pub min: u64,
    pub max: u64,
    pub size: ValueSize,
    pub step: u64,
    pub replace_on_first: bool,
}

#[derive(Clone, Debug)]
pub struct DropdownState {
    pub vis_idx: usize,
    pub q_idx: usize,
    pub anchor: Rect,
    pub options: Vec<OneOfOption>,
    pub cursor: usize,
    pub scroll: usize,
}

pub struct UiCore<C: ConfigBackend, B: BootBackend> {
    pub form_sets: Vec<FormSetEntry>,
    pub config: C,
    pub boot: B,
    pub font: FontEngine,
    pub overrides: OverridePack,
    pub background: Option<BackgroundImage>,
    bg_cache: Vec<Pixel>,
    bg_cache_dims: (usize, usize),

    pub view_mode: ViewMode,
    pub front_cursor: usize,
    pub focus: FocusPane,
    pub cat_idx: usize,
    pub fs_cursor: usize,
    pub fs_scroll: usize,
    pub form_stack: Vec<u16>,
    pub item_cursor: usize,
    pub item_scroll: usize,
    pub dropdown: Option<DropdownState>,
    pub numeric_edit: Option<NumericEditState>,
    numeric_edit_box: Rect,
    last_item_rows: usize,
    last_fs_rows: usize,
    last_boot_rows: usize,
    last_file_rows: usize,

    // Boot Manager state
    pub boot_entries: Vec<BootEntry>,
    pub boot_loaded: bool,
    pub boot_cursor: usize,
    pub boot_scroll: usize,

    // Boot From File state
    pub volumes: Vec<FsVolume>,
    pub volumes_loaded: bool,
    pub vol_cursor: usize,
    pub cur_dir_parts: Vec<String>,
    pub fs_entries: Vec<FsEntry>,
    pub file_cursor: usize,
    pub file_scroll: usize,
    pub file_focus_right: bool,

    pub show_hidden: bool,
    pub lang_zh: bool,
    pub ui_scale: f32,
    pub scale_manual: bool,
    pub confirm_discard_exit: bool,
    pub status_line: String,
    pub status_is_err: bool,

    // Mouse & Hit-testing
    pub mouse_x: i32,
    pub mouse_y: i32,
    pub draw_software_cursor: bool,
    hit_zones: Vec<(Rect, HitAction)>,
    dropdown_zones: Vec<(Rect, HitAction)>,
    dropdown_box: Rect,
    left_pane_rect: Rect,
    right_pane_rect: Rect,
}

impl<C: ConfigBackend, B: BootBackend> UiCore<C, B> {
    pub fn new(
        form_sets: Vec<FormSetEntry>,
        config: C,
        boot: B,
        font: FontEngine,
        overrides: OverridePack,
    ) -> Self {
        let count = form_sets.len();
        let has_ttf = font.is_loaded();
        let dict_n = overrides.entry_count();
        let lang_zh = has_ttf;
        let status_line = if lang_zh {
            format!(
                "LABMEM 004 就绪 | 已加载 {} 个配置集 | 隐藏项默认已解锁 | 词典 {} 条",
                count, dict_n
            )
        } else {
            format!(
                "LABMEM 004 Ready | {} FormSet(s) | Hidden Unlocked | Dict: {}",
                count, dict_n
            )
        };
        let mut app = Self {
            form_sets,
            config,
            boot,
            font,
            overrides,
            background: None,
            bg_cache: Vec::new(),
            bg_cache_dims: (0, 0),
            view_mode: ViewMode::FrontPage,
            front_cursor: 0,
            focus: FocusPane::Sidebar,
            cat_idx: 1,
            fs_cursor: 0,
            fs_scroll: 0,
            form_stack: Vec::new(),
            item_cursor: 0,
            item_scroll: 0,
            dropdown: None,
            numeric_edit: None,
            numeric_edit_box: Rect::default(),
            last_item_rows: 16,
            last_fs_rows: 16,
            last_boot_rows: 16,
            last_file_rows: 16,
            boot_entries: Vec::new(),
            boot_loaded: false,
            boot_cursor: 0,
            boot_scroll: 0,
            volumes: Vec::new(),
            volumes_loaded: false,
            vol_cursor: 0,
            cur_dir_parts: Vec::new(),
            fs_entries: Vec::new(),
            file_cursor: 0,
            file_scroll: 0,
            file_focus_right: true,
            show_hidden: true,
            lang_zh,
            ui_scale: 1.0,
            scale_manual: false,
            confirm_discard_exit: false,
            status_line,
            status_is_err: false,
            mouse_x: -1,
            mouse_y: -1,
            draw_software_cursor: false,
            hit_zones: Vec::new(),
            dropdown_zones: Vec::new(),
            dropdown_box: Rect::default(),
            left_pane_rect: Rect::default(),
            right_pane_rect: Rect::default(),
        };
        if app.current_category_formsets().is_empty() {
            app.cat_idx = ALL_CATEGORIES.len() - 1;
        }
        app.reset_form_selection();
        app
    }

    pub fn set_background(&mut self, bg: Option<BackgroundImage>) {
        self.background = bg;
        self.bg_cache.clear();
        self.bg_cache_dims = (0, 0);
    }

    pub fn lang(&self) -> &'static str {
        if self.lang_zh {
            "zh-CN"
        } else {
            "en-US"
        }
    }

    pub fn adjust_scale(&mut self, delta: f32) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.dropdown = None;
        self.scale_manual = true;
        self.ui_scale = (self.ui_scale + delta).clamp(0.75, 3.0);
        let pct = (self.ui_scale * 100.0 + 0.5) as usize;
        let msg = if self.lang_zh {
            format!("缩放倍率已调整为 {}% ({:.2}x)", pct, self.ui_scale)
        } else {
            format!("UI scale set to {}% ({:.2}x)", pct, self.ui_scale)
        };
        self.set_status(msg, false);
    }

    pub fn current_category(&self) -> CategoryId {
        ALL_CATEGORIES[self.cat_idx.min(ALL_CATEGORIES.len() - 1)]
    }

    pub fn current_category_formsets(&self) -> Vec<usize> {
        filter_by_category(&self.form_sets, self.current_category())
    }

    pub fn current_formset_index(&self) -> Option<usize> {
        let list = self.current_category_formsets();
        if list.is_empty() {
            return None;
        }
        Some(list[self.fs_cursor.min(list.len() - 1)])
    }

    pub fn reset_form_selection(&mut self) {
        self.dropdown = None;
        self.numeric_edit = None;
        self.form_stack.clear();
        self.item_cursor = 0;
        self.item_scroll = 0;
        if let Some(idx) = self.current_formset_index() {
            if let Some(first_form) = self.form_sets[idx].form_set.forms.first() {
                self.form_stack.push(first_form.form_id);
            }
        }
    }

    fn current_form(&self) -> Option<(&FormSetEntry, &Form)> {
        let idx = self.current_formset_index()?;
        let entry = &self.form_sets[idx];
        let form_id = self
            .form_stack
            .last()
            .copied()
            .or_else(|| entry.form_set.forms.first().map(|f| f.form_id))?;
        let form = entry
            .form_set
            .find_form(form_id)
            .or_else(|| entry.form_set.forms.first())?;
        Some((entry, form))
    }

    pub fn visible_question_indices(&self) -> Vec<usize> {
        let Some((entry, form)) = self.current_form() else {
            return Vec::new();
        };
        form.questions
            .iter()
            .enumerate()
            .filter(|(_, q)| {
                if !self.show_hidden && q.suppressed {
                    return false;
                }
                if matches!(q.kind, QuestionKind::Subtitle | QuestionKind::Text { .. }) {
                    let s = Self::resolve_text(
                        &self.overrides,
                        &entry.strings,
                        &entry.form_set,
                        q.question_id,
                        q.prompt_id,
                        self.lang_zh,
                    );
                    if s.trim().is_empty() {
                        return false;
                    }
                }
                true
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn resolve_text<'a>(
        overrides: &'a OverridePack,
        strings: &'a StringTable,
        fs: &FormSet,
        question_id: u16,
        string_id: u16,
        zh: bool,
    ) -> &'a str {
        if zh {
            if let Some(exact) = overrides.translate_question(fs.guid, question_id) {
                return exact;
            }
            if let Some(en) = strings.get("en-US", string_id) {
                if let Some(tr) = overrides.translate_text(en) {
                    return tr;
                }
            }
            if let Some(s) = strings.get("zh-CN", string_id) {
                return s;
            }
        }
        strings.get("en-US", string_id).unwrap_or("")
    }

    pub fn set_status(&mut self, msg: String, is_err: bool) {
        self.status_line = msg;
        self.status_is_err = is_err;
        self.confirm_discard_exit = false;
    }

    pub fn toggle_focus(&mut self) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.dropdown = None;
        self.confirm_discard_exit = false;
        self.focus = match self.focus {
            FocusPane::Sidebar => FocusPane::Items,
            FocusPane::Items => FocusPane::Sidebar,
        };
    }

    pub fn toggle_hidden(&mut self) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.dropdown = None;
        self.show_hidden = !self.show_hidden;
        self.item_cursor = 0;
        self.item_scroll = 0;
        let msg = if self.lang_zh {
            format!(
                "隐藏项 (suppressif): {}",
                if self.show_hidden { "已解锁显示" } else { "已隐藏" }
            )
        } else {
            format!(
                "Hidden (suppressif) items: {}",
                if self.show_hidden { "SHOWN" } else { "HIDDEN" }
            )
        };
        self.set_status(msg, false);
    }

    pub fn toggle_language(&mut self) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.dropdown = None;
        self.lang_zh = !self.lang_zh;
        let msg = if self.lang_zh {
            String::from("已切换至简体中文")
        } else {
            String::from("Switched language to English (en-US)")
        };
        self.set_status(msg, false);
    }

    pub fn open_category(&mut self, cat_idx: usize) {
        self.dropdown = None;
        self.numeric_edit = None;
        self.view_mode = ViewMode::Settings;
        self.cat_idx = cat_idx.min(ALL_CATEGORIES.len() - 1);
        self.fs_cursor = 0;
        self.fs_scroll = 0;
        self.focus = FocusPane::Sidebar;
        self.reset_form_selection();
    }

    pub fn open_secure_boot(&mut self) {
        self.open_category(3); // BootSecurity
        let list = self.current_category_formsets();
        for (vi, &fs_idx) in list.iter().enumerate() {
            let entry = &self.form_sets[fs_idx];
            let title = entry
                .strings
                .get("en-US", entry.form_set.title_id)
                .unwrap_or("");
            if title.to_ascii_lowercase().contains("secure boot") {
                self.fs_cursor = vi;
                self.reset_form_selection();
                self.focus = FocusPane::Items;
                break;
            }
        }
    }

    pub fn open_device_mgmt(&mut self) {
        self.open_category(2); // DevicesIo
    }

    pub fn open_boot_manager(&mut self) {
        self.dropdown = None;
        self.numeric_edit = None;
        self.view_mode = ViewMode::BootManager;
        if !self.boot_loaded {
            self.refresh_boot_entries();
        }
    }

    pub fn refresh_boot_entries(&mut self) {
        self.boot_entries = self.boot.list_boot_entries();
        self.boot_loaded = true;
        self.boot_cursor = 0;
        self.boot_scroll = 0;
        let msg = if self.lang_zh {
            format!("已读取 {} 个 UEFI 启动项 (BootOrder)。", self.boot_entries.len())
        } else {
            format!("Loaded {} UEFI BootOrder option(s).", self.boot_entries.len())
        };
        self.set_status(msg, false);
    }

    pub fn launch_boot_index(&mut self, idx: usize) {
        let Some(entry) = self.boot_entries.get(idx).cloned() else {
            return;
        };
        match self.boot.boot_entry(&entry) {
            Ok(()) => {
                let msg = if self.lang_zh {
                    format!("已执行启动项 Boot{:04X}: {}。", entry.id, entry.description)
                } else {
                    format!("Launched Boot{:04X}: {}.", entry.id, entry.description)
                };
                self.set_status(msg, false);
            }
            Err(code) => {
                let msg = if self.lang_zh {
                    format!(
                        "启动 Boot{:04X} ({}) 失败 (状态码 0x{:X})。",
                        entry.id, entry.description, code
                    )
                } else {
                    format!(
                        "Boot{:04X} ({}) failed (status 0x{:X}).",
                        entry.id, entry.description, code
                    )
                };
                self.set_status(msg, true);
            }
        }
    }

    pub fn open_boot_from_file(&mut self) {
        self.dropdown = None;
        self.numeric_edit = None;
        self.view_mode = ViewMode::BootFromFile;
        if !self.volumes_loaded {
            self.refresh_volumes();
        }
    }

    pub fn refresh_volumes(&mut self) {
        self.volumes = self.boot.list_volumes();
        self.volumes_loaded = true;
        self.vol_cursor = 0;
        self.cur_dir_parts.clear();
        self.load_current_dir();
    }

    pub fn current_dir_path(&self) -> String {
        if self.cur_dir_parts.is_empty() {
            String::from("\\")
        } else {
            let mut s = String::new();
            for p in &self.cur_dir_parts {
                s.push('\\');
                s.push_str(p);
            }
            s
        }
    }

    pub fn load_current_dir(&mut self) {
        self.file_cursor = 0;
        self.file_scroll = 0;
        let Some(vol) = self.volumes.get(self.vol_cursor) else {
            self.fs_entries.clear();
            let msg = if self.lang_zh {
                String::from("未检测到可用 FAT/ESP 存储卷。")
            } else {
                String::from("No FAT/ESP storage volumes detected.")
            };
            self.set_status(msg, false);
            return;
        };
        let path = self.current_dir_path();
        match self.boot.list_dir(vol.index, &path) {
            Ok(entries) => {
                let n = entries.len();
                self.fs_entries = entries;
                let msg = if self.lang_zh {
                    format!("FS{}:{} — 共 {} 项", vol.index, path, n)
                } else {
                    format!("FS{}:{} — {} item(s)", vol.index, path, n)
                };
                self.set_status(msg, false);
            }
            Err(code) => {
                self.fs_entries.clear();
                let msg = if self.lang_zh {
                    format!("读取目录 FS{}:{} 失败 (0x{:X})。", vol.index, path, code)
                } else {
                    format!("Failed to list FS{}:{} (0x{:X}).", vol.index, path, code)
                };
                self.set_status(msg, true);
            }
        }
    }

    pub fn activate_file_index(&mut self, idx: usize) {
        let Some(item) = self.fs_entries.get(idx).cloned() else {
            return;
        };
        if item.is_dir {
            self.cur_dir_parts.push(item.name);
            self.load_current_dir();
            return;
        }
        if !item.is_efi() {
            let msg = if self.lang_zh {
                format!("{} 不是可执行的 .efi 镜像文件。", item.name)
            } else {
                format!("{} is not an executable .efi image.", item.name)
            };
            self.set_status(msg, true);
            return;
        }
        let Some(vol) = self.volumes.get(self.vol_cursor) else {
            return;
        };
        let mut full = self.current_dir_path();
        if !full.ends_with('\\') {
            full.push('\\');
        }
        full.push_str(&item.name);
        match self.boot.boot_efi_file(vol.index, &full) {
            Ok(()) => {
                let msg = if self.lang_zh {
                    format!("已执行 EFI 镜像: FS{}:{}。", vol.index, full)
                } else {
                    format!("Executed EFI image: FS{}:{}.", vol.index, full)
                };
                self.set_status(msg, false);
            }
            Err(code) => {
                let msg = if self.lang_zh {
                    format!("启动 FS{}:{} 失败 (0x{:X})。", vol.index, full, code)
                } else {
                    format!("Failed to boot FS{}:{} (0x{:X}).", vol.index, full, code)
                };
                self.set_status(msg, true);
            }
        }
    }

    pub fn activate_front_tile(&mut self, idx: usize) -> UiEvent {
        self.front_cursor = idx.min(5);
        match self.front_cursor {
            0 => {
                // 01 // Continue
                if self.handle_escape() {
                    return UiEvent::RequestExit;
                }
            }
            1 => {
                // 02 // Boot Manager
                self.open_boot_manager();
            }
            2 => {
                // 03 // Device Management
                self.open_device_mgmt();
            }
            3 => {
                // 04 // Boot From File
                self.open_boot_from_file();
            }
            4 => {
                // 05 // Administer Secure Boot
                self.open_secure_boot();
            }
            _ => {
                // 06 // Setup Utility (Performance & AMD CBS/AOD/PBS)
                self.open_category(1);
            }
        }
        UiEvent::None
    }

    fn ensure_item_visible(&mut self) {
        let rows = self.last_item_rows.max(1);
        if self.item_cursor < self.item_scroll {
            self.item_scroll = self.item_cursor;
        } else if self.item_cursor >= self.item_scroll + rows {
            self.item_scroll = self.item_cursor + 1 - rows;
        }
    }

    fn ensure_fs_visible(&mut self) {
        let rows = self.last_fs_rows.max(1);
        if self.fs_cursor < self.fs_scroll {
            self.fs_scroll = self.fs_cursor;
        } else if self.fs_cursor >= self.fs_scroll + rows {
            self.fs_scroll = self.fs_cursor + 1 - rows;
        }
    }

    fn ensure_boot_visible(&mut self) {
        let rows = self.last_boot_rows.max(1);
        if self.boot_cursor < self.boot_scroll {
            self.boot_scroll = self.boot_cursor;
        } else if self.boot_cursor >= self.boot_scroll + rows {
            self.boot_scroll = self.boot_cursor + 1 - rows;
        }
    }

    fn ensure_file_visible(&mut self) {
        let rows = self.last_file_rows.max(1);
        if self.file_cursor < self.file_scroll {
            self.file_scroll = self.file_cursor;
        } else if self.file_cursor >= self.file_scroll + rows {
            self.file_scroll = self.file_cursor + 1 - rows;
        }
    }

    pub fn is_editing_numeric(&self) -> bool {
        self.numeric_edit.is_some()
    }

    pub fn begin_numeric_edit(&mut self, vis_idx: usize, initial_char: Option<char>) -> bool {
        let vis = self.visible_question_indices();
        let Some(&q_idx) = vis.get(vis_idx) else {
            return false;
        };
        let Some(fs_idx) = self.current_formset_index() else {
            return false;
        };
        let Some(form_id) = self.form_stack.last().copied() else {
            return false;
        };
        let Some(q) = self.form_sets[fs_idx]
            .form_set
            .find_form(form_id)
            .and_then(|f| f.questions.get(q_idx))
            .cloned()
        else {
            return false;
        };
        if q.grayout {
            return false;
        }
        let QuestionKind::Numeric { size, min, max, step, hex } = q.kind else {
            return false;
        };
        if let Some(ch) = initial_char {
            let valid = if hex {
                ch.is_ascii_hexdigit()
            } else {
                ch.is_ascii_digit()
            };
            if !valid {
                return false;
            }
        }
        let fs = &self.form_sets[fs_idx].form_set;
        let dp = &self.form_sets[fs_idx].device_path;
        let Some(cur) = self.config.read_value(fs, dp, &q) else {
            let msg = if self.lang_zh {
                String::from("无法编辑：该变量区不可读取。")
            } else {
                String::from("Cannot edit: VarStore not readable.")
            };
            self.set_status(msg, true);
            return false;
        };
        let (buf, replace_on_first) = match initial_char {
            Some(ch) => {
                let mut s = String::new();
                s.push(if hex { ch.to_ascii_uppercase() } else { ch });
                (s, false)
            }
            None => {
                let s = if hex {
                    format!("{:X}", cur)
                } else {
                    format!("{}", cur)
                };
                (s, true)
            }
        };
        self.focus = FocusPane::Items;
        self.item_cursor = vis_idx;
        self.ensure_item_visible();
        self.dropdown = None;
        self.confirm_discard_exit = false;
        self.numeric_edit = Some(NumericEditState {
            vis_idx,
            q_idx,
            buf,
            hex,
            min,
            max,
            size,
            step,
            replace_on_first,
        });
        let msg = if self.lang_zh {
            if hex {
                format!("十六进制输入 [0x{:X}..0x{:X}]：直接键入，Enter 确认，ESC 取消。", min, max)
            } else {
                format!("数值输入 [{}..{}]：直接键入，Enter 确认，ESC 取消。", min, max)
            }
        } else if hex {
            format!("Hex input [0x{:X}..0x{:X}]: type digits, Enter to apply, ESC to cancel.", min, max)
        } else {
            format!("Numeric input [{}..{}]: type digits, Enter to apply, ESC to cancel.", min, max)
        };
        self.set_status(msg, false);
        true
    }

    pub fn handle_numeric_char(&mut self, ch: char) -> bool {
        if let Some(ref mut ed) = self.numeric_edit {
            if ch == '\x08' {
                ed.replace_on_first = false;
                ed.buf.pop();
                return true;
            }
            let valid = if ed.hex {
                ch.is_ascii_hexdigit()
            } else {
                ch.is_ascii_digit()
            };
            if valid {
                if ed.replace_on_first {
                    ed.buf.clear();
                    ed.replace_on_first = false;
                }
                if ed.buf.len() < 20 {
                    ed.buf.push(if ed.hex { ch.to_ascii_uppercase() } else { ch });
                }
            }
            return true;
        }
        if self.view_mode == ViewMode::Settings
            && self.focus == FocusPane::Items
            && self.dropdown.is_none()
            && ch.is_ascii_hexdigit()
        {
            return self.begin_numeric_edit(self.item_cursor, Some(ch));
        }
        false
    }

    pub fn commit_numeric_edit(&mut self) {
        let Some(ed) = self.numeric_edit.take() else {
            return;
        };
        if ed.buf.is_empty() {
            let msg = if self.lang_zh {
                String::from("已取消数值输入。")
            } else {
                String::from("Numeric edit cancelled.")
            };
            self.set_status(msg, false);
            return;
        }
        let radix = if ed.hex { 16 } else { 10 };
        let parsed = match u64::from_str_radix(&ed.buf, radix) {
            Ok(v) => v,
            Err(_) => {
                if ed.buf.chars().all(|c| c.is_digit(radix)) {
                    u64::MAX
                } else {
                    let msg = if self.lang_zh {
                        String::from("数值格式无效，已取消。")
                    } else {
                        String::from("Invalid numeric format.")
                    };
                    self.set_status(msg, true);
                    return;
                }
            }
        };
        let clamped = parsed.clamp(ed.min, ed.max);
        let Some(fs_idx) = self.current_formset_index() else {
            return;
        };
        let Some(form_id) = self.form_stack.last().copied() else {
            return;
        };
        let Some(q) = self.form_sets[fs_idx]
            .form_set
            .find_form(form_id)
            .and_then(|f| f.questions.get(ed.q_idx))
            .cloned()
        else {
            return;
        };
        if q.grayout {
            return;
        }
        let fs = &self.form_sets[fs_idx].form_set;
        let dp = &self.form_sets[fs_idx].device_path;
        if self.config.write_value(fs, dp, &q, clamped) {
            let dirty = self.config.dirty_store_count();
            let msg = if self.lang_zh {
                format!("已暂存修改，按 F10 通过 RouteConfig/NVRAM 保存（{} 个待保存）。", dirty)
            } else {
                format!("Staged edit. Press F10 to save ({} dirty).", dirty)
            };
            self.set_status(msg, false);
        }
    }

    pub fn cancel_numeric_edit(&mut self) {
        if self.numeric_edit.take().is_some() {
            let msg = if self.lang_zh {
                String::from("已取消数值输入。")
            } else {
                String::from("Numeric edit cancelled.")
            };
            self.set_status(msg, false);
        }
    }

    pub fn move_up(&mut self) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.confirm_discard_exit = false;
        match self.view_mode {
            ViewMode::FrontPage => {
                self.front_cursor = (self.front_cursor + 3) % 6;
                return;
            }
            ViewMode::BootManager => {
                if !self.boot_entries.is_empty() {
                    self.boot_cursor = if self.boot_cursor == 0 {
                        self.boot_entries.len() - 1
                    } else {
                        self.boot_cursor - 1
                    };
                    self.ensure_boot_visible();
                }
                return;
            }
            ViewMode::BootFromFile => {
                if self.file_focus_right {
                    if !self.fs_entries.is_empty() {
                        self.file_cursor = if self.file_cursor == 0 {
                            self.fs_entries.len() - 1
                        } else {
                            self.file_cursor - 1
                        };
                        self.ensure_file_visible();
                    }
                } else if !self.volumes.is_empty() {
                    self.vol_cursor = if self.vol_cursor == 0 {
                        self.volumes.len() - 1
                    } else {
                        self.vol_cursor - 1
                    };
                    self.cur_dir_parts.clear();
                    self.load_current_dir();
                }
                return;
            }
            ViewMode::Settings => {}
        }
        if let Some(ref mut dd) = self.dropdown {
            if !dd.options.is_empty() {
                dd.cursor = if dd.cursor == 0 {
                    dd.options.len() - 1
                } else {
                    dd.cursor - 1
                };
                if dd.cursor < dd.scroll {
                    dd.scroll = dd.cursor;
                } else if dd.cursor >= dd.scroll + 8 {
                    dd.scroll = dd.cursor + 1 - 8;
                }
            }
            return;
        }
        match self.focus {
            FocusPane::Sidebar => {
                let len = self.current_category_formsets().len();
                if len > 0 {
                    self.fs_cursor = if self.fs_cursor == 0 {
                        len - 1
                    } else {
                        self.fs_cursor - 1
                    };
                    self.ensure_fs_visible();
                    self.reset_form_selection();
                }
            }
            FocusPane::Items => {
                let len = self.visible_question_indices().len();
                if len > 0 {
                    self.item_cursor = if self.item_cursor == 0 {
                        len - 1
                    } else {
                        self.item_cursor - 1
                    };
                    self.ensure_item_visible();
                }
            }
        }
    }

    pub fn move_down(&mut self) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.confirm_discard_exit = false;
        match self.view_mode {
            ViewMode::FrontPage => {
                self.front_cursor = (self.front_cursor + 3) % 6;
                return;
            }
            ViewMode::BootManager => {
                if !self.boot_entries.is_empty() {
                    self.boot_cursor = (self.boot_cursor + 1) % self.boot_entries.len();
                    self.ensure_boot_visible();
                }
                return;
            }
            ViewMode::BootFromFile => {
                if self.file_focus_right {
                    if !self.fs_entries.is_empty() {
                        self.file_cursor = (self.file_cursor + 1) % self.fs_entries.len();
                        self.ensure_file_visible();
                    }
                } else if !self.volumes.is_empty() {
                    self.vol_cursor = (self.vol_cursor + 1) % self.volumes.len();
                    self.cur_dir_parts.clear();
                    self.load_current_dir();
                }
                return;
            }
            ViewMode::Settings => {}
        }
        if let Some(ref mut dd) = self.dropdown {
            if !dd.options.is_empty() {
                dd.cursor = (dd.cursor + 1) % dd.options.len();
                if dd.cursor < dd.scroll {
                    dd.scroll = dd.cursor;
                } else if dd.cursor >= dd.scroll + 8 {
                    dd.scroll = dd.cursor + 1 - 8;
                }
            }
            return;
        }
        match self.focus {
            FocusPane::Sidebar => {
                let len = self.current_category_formsets().len();
                if len > 0 {
                    self.fs_cursor = (self.fs_cursor + 1) % len;
                    self.ensure_fs_visible();
                    self.reset_form_selection();
                }
            }
            FocusPane::Items => {
                let len = self.visible_question_indices().len();
                if len > 0 {
                    self.item_cursor = (self.item_cursor + 1) % len;
                    self.ensure_item_visible();
                }
            }
        }
    }

    pub fn move_left(&mut self) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.confirm_discard_exit = false;
        match self.view_mode {
            ViewMode::FrontPage => {
                let row = self.front_cursor / 3;
                let col = self.front_cursor % 3;
                self.front_cursor = row * 3 + (col + 2) % 3;
                return;
            }
            ViewMode::BootManager => return,
            ViewMode::BootFromFile => {
                self.file_focus_right = false;
                return;
            }
            ViewMode::Settings => {}
        }
        if self.dropdown.is_some() {
            self.dropdown = None;
            return;
        }
        match self.focus {
            FocusPane::Sidebar => {
                self.cat_idx = if self.cat_idx == 0 {
                    ALL_CATEGORIES.len() - 1
                } else {
                    self.cat_idx - 1
                };
                self.fs_cursor = 0;
                self.fs_scroll = 0;
                self.reset_form_selection();
            }
            FocusPane::Items => {
                self.adjust_selected_item(-1);
            }
        }
    }

    pub fn move_right(&mut self) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.confirm_discard_exit = false;
        match self.view_mode {
            ViewMode::FrontPage => {
                let row = self.front_cursor / 3;
                let col = self.front_cursor % 3;
                self.front_cursor = row * 3 + (col + 1) % 3;
                return;
            }
            ViewMode::BootManager => return,
            ViewMode::BootFromFile => {
                self.file_focus_right = true;
                return;
            }
            ViewMode::Settings => {}
        }
        if self.dropdown.is_some() {
            return;
        }
        match self.focus {
            FocusPane::Sidebar => {
                self.cat_idx = (self.cat_idx + 1) % ALL_CATEGORIES.len();
                self.fs_cursor = 0;
                self.fs_scroll = 0;
                self.reset_form_selection();
            }
            FocusPane::Items => {
                self.adjust_selected_item(1);
            }
        }
    }

    pub fn activate_enter(&mut self) -> UiEvent {
        if self.numeric_edit.is_some() {
            self.commit_numeric_edit();
            return UiEvent::None;
        }
        if !(self.view_mode == ViewMode::FrontPage && self.front_cursor == 0) {
            self.confirm_discard_exit = false;
        }
        match self.view_mode {
            ViewMode::FrontPage => return self.activate_front_tile(self.front_cursor),
            ViewMode::BootManager => {
                self.launch_boot_index(self.boot_cursor);
                return UiEvent::None;
            }
            ViewMode::BootFromFile => {
                if self.file_focus_right {
                    self.activate_file_index(self.file_cursor);
                } else {
                    self.file_focus_right = true;
                }
                return UiEvent::None;
            }
            ViewMode::Settings => {}
        }
        if let Some(dd) = self.dropdown.take() {
            self.apply_dropdown_pick(&dd, dd.cursor);
            return UiEvent::None;
        }
        match self.focus {
            FocusPane::Sidebar => {
                self.focus = FocusPane::Items;
            }
            FocusPane::Items => {
                let vis = self.visible_question_indices();
                let Some(&q_idx) = vis.get(self.item_cursor) else {
                    return UiEvent::None;
                };
                let kind = self
                    .current_form()
                    .and_then(|(_, f)| f.questions.get(q_idx))
                    .map(|q| q.kind.clone());
                match kind {
                    Some(QuestionKind::Ref { target_form_id }) => {
                        self.form_stack.push(target_form_id);
                        self.item_cursor = 0;
                        self.item_scroll = 0;
                    }
                    Some(QuestionKind::OneOf { .. }) => {
                        self.open_dropdown_for_vis(self.item_cursor);
                    }
                    Some(QuestionKind::Numeric { .. }) => {
                        self.begin_numeric_edit(self.item_cursor, None);
                    }
                    _ => {
                        self.adjust_selected_item(1);
                    }
                }
            }
        }
        UiEvent::None
    }

    pub fn open_dropdown_for_vis(&mut self, vis_idx: usize) {
        let vis = self.visible_question_indices();
        let Some(&q_idx) = vis.get(vis_idx) else {
            return;
        };
        let Some(fs_idx) = self.current_formset_index() else {
            return;
        };
        let form_id = match self.form_stack.last().copied() {
            Some(id) => id,
            None => return,
        };
        let Some(q) = self.form_sets[fs_idx]
            .form_set
            .find_form(form_id)
            .and_then(|f| f.questions.get(q_idx))
            .cloned()
        else {
            return;
        };
        if q.grayout {
            return;
        }
        let QuestionKind::OneOf { options, .. } = &q.kind else {
            return;
        };
        if options.is_empty() {
            return;
        }
        let fs = &self.form_sets[fs_idx].form_set;
        let dp = &self.form_sets[fs_idx].device_path;
        let cur = self.config.read_value(fs, dp, &q).unwrap_or(0);
        let cur_idx = options.iter().position(|o| o.value == cur).unwrap_or(0);

        // Find anchor rect from last render's hit_zones (or compute fallback)
        let anchor = self
            .hit_zones
            .iter()
            .find(|(_, act)| *act == HitAction::OpenDropdown(vis_idx))
            .map(|(r, _)| *r)
            .unwrap_or(Rect::new(
                self.right_pane_rect.x + self.right_pane_rect.w / 2,
                self.right_pane_rect.y + 80,
                220,
                28,
            ));

        self.focus = FocusPane::Items;
        self.item_cursor = vis_idx;
        self.numeric_edit = None;
        let init_scroll = if cur_idx >= 8 { cur_idx + 1 - 8 } else { 0 };
        self.dropdown = Some(DropdownState {
            vis_idx,
            q_idx,
            anchor,
            options: options.clone(),
            cursor: cur_idx,
            scroll: init_scroll,
        });
    }

    fn apply_dropdown_pick(&mut self, dd: &DropdownState, opt_idx: usize) {
        let Some(opt) = dd.options.get(opt_idx) else {
            return;
        };
        let Some(fs_idx) = self.current_formset_index() else {
            return;
        };
        let form_id = match self.form_stack.last().copied() {
            Some(id) => id,
            None => return,
        };
        let Some(q) = self.form_sets[fs_idx]
            .form_set
            .find_form(form_id)
            .and_then(|f| f.questions.get(dd.q_idx))
            .cloned()
        else {
            return;
        };
        let fs = &self.form_sets[fs_idx].form_set;
        let dp = &self.form_sets[fs_idx].device_path;
        if self.config.write_value(fs, dp, &q, opt.value) {
            let dirty = self.config.dirty_store_count();
            let msg = if self.lang_zh {
                format!("已暂存修改，按 F10 通过 RouteConfig/NVRAM 保存（{} 个待保存）。", dirty)
            } else {
                format!("Staged edit. Press F10 to save ({} dirty).", dirty)
            };
            self.set_status(msg, false);
        }
    }

    pub fn handle_escape(&mut self) -> bool {
        if self.numeric_edit.is_some() {
            self.cancel_numeric_edit();
            return false;
        }
        if self.dropdown.is_some() {
            self.dropdown = None;
            return false;
        }
        match self.view_mode {
            ViewMode::BootManager => {
                self.view_mode = ViewMode::FrontPage;
                return false;
            }
            ViewMode::BootFromFile => {
                if !self.cur_dir_parts.is_empty() {
                    self.cur_dir_parts.pop();
                    self.load_current_dir();
                } else {
                    self.view_mode = ViewMode::FrontPage;
                }
                return false;
            }
            ViewMode::Settings => {
                if self.form_stack.len() > 1 {
                    self.form_stack.pop();
                    self.item_cursor = 0;
                    self.item_scroll = 0;
                    self.confirm_discard_exit = false;
                    return false;
                }
                if self.focus == FocusPane::Items && !self.confirm_discard_exit {
                    self.focus = FocusPane::Sidebar;
                    return false;
                }
                self.view_mode = ViewMode::FrontPage;
                return false;
            }
            ViewMode::FrontPage => {}
        }
        let dirty = self.config.dirty_store_count();
        if dirty > 0 && !self.confirm_discard_exit {
            self.confirm_discard_exit = true;
            self.status_line = if self.lang_zh {
                format!("有 {} 个变量区未保存！按 F10 保存，或再按一次 ESC 放弃并退出。", dirty)
            } else {
                format!(
                    "{} unsaved VarStore(s)! Press F10 to Save, or ESC again to Discard & Exit.",
                    dirty
                )
            };
            self.status_is_err = true;
            return false;
        }
        if dirty > 0 {
            self.config.discard_all();
        }
        true
    }

    pub fn save_changes(&mut self) {
        if self.numeric_edit.is_some() {
            return;
        }
        self.dropdown = None;
        let dirty = self.config.dirty_store_count();
        if dirty == 0 {
            let msg = if self.lang_zh {
                String::from("当前没有待保存的更改。")
            } else {
                String::from("No unsaved changes.")
            };
            self.set_status(msg, false);
            return;
        }
        let sum = self.config.commit_all();
        let is_err = sum.failed > 0;
        let msg = if self.lang_zh {
            if sum.failed == 0 {
                format!(
                    "保存成功: RouteConfig {} 个 (NVRAM+APCB) / NVRAM 回退 {} 个。",
                    sum.routed, sum.nvram_fallback
                )
            } else {
                format!(
                    "部分保存失败: RouteConfig {} / NVRAM {} / 失败 {} (0x{:X})",
                    sum.routed, sum.nvram_fallback, sum.failed, sum.last_err
                )
            }
        } else if sum.failed == 0 {
            format!(
                "Saved: {} via RouteConfig (NVRAM+APCB), {} via NVRAM fallback.",
                sum.routed, sum.nvram_fallback
            )
        } else {
            format!(
                "Save error: routed={} nvram={} failed={} (0x{:X})",
                sum.routed, sum.nvram_fallback, sum.failed, sum.last_err
            )
        };
        self.set_status(msg, is_err);
    }

    pub fn adjust_selected_item(&mut self, delta: i32) {
        if self.view_mode != ViewMode::Settings
            || self.focus != FocusPane::Items
            || self.dropdown.is_some()
            || self.numeric_edit.is_some()
        {
            return;
        }
        self.adjust_item_by_vis(self.item_cursor, delta);
    }

    fn adjust_item_by_vis(&mut self, vis_idx: usize, delta: i32) {
        let vis = self.visible_question_indices();
        let Some(&q_idx) = vis.get(vis_idx) else {
            return;
        };
        let Some(fs_idx) = self.current_formset_index() else {
            return;
        };
        let form_id = match self.form_stack.last().copied() {
            Some(id) => id,
            None => return,
        };
        let Some(q) = self.form_sets[fs_idx]
            .form_set
            .find_form(form_id)
            .and_then(|f| f.questions.get(q_idx))
            .cloned()
        else {
            return;
        };
        if q.grayout {
            return;
        }
        let fs = &self.form_sets[fs_idx].form_set;
        let dp = &self.form_sets[fs_idx].device_path;
        let Some(cur) = self.config.read_value(fs, dp, &q) else {
            let msg = if self.lang_zh {
                String::from("无法编辑：该变量区不可读取。")
            } else {
                String::from("Cannot edit: VarStore not readable.")
            };
            self.set_status(msg, true);
            return;
        };

        let next_val = match &q.kind {
            QuestionKind::OneOf { options, .. } => {
                if options.is_empty() {
                    return;
                }
                let pos = options.iter().position(|o| o.value == cur).unwrap_or(0);
                let next_pos = if delta >= 0 {
                    (pos + 1) % options.len()
                } else if pos == 0 {
                    options.len() - 1
                } else {
                    pos - 1
                };
                options[next_pos].value
            }
            QuestionKind::CheckBox => {
                if cur == 0 {
                    1
                } else {
                    0
                }
            }
            QuestionKind::Numeric { min, max, step, .. } => {
                let s = (*step).max(1);
                if delta >= 0 {
                    cur.saturating_add(s).min(*max)
                } else {
                    cur.saturating_sub(s).max(*min)
                }
            }
            _ => return,
        };

        if self.config.write_value(fs, dp, &q, next_val) {
            let dirty = self.config.dirty_store_count();
            let msg = if self.lang_zh {
                format!("已暂存修改，按 F10 通过 RouteConfig/NVRAM 保存（{} 个待保存）。", dirty)
            } else {
                format!("Staged edit. Press F10 to save ({} dirty).", dirty)
            };
            self.set_status(msg, false);
        }
    }

    // ---- Mouse input API ----

    pub fn on_mouse_move(&mut self, x: i32, y: i32) {
        self.mouse_x = x;
        self.mouse_y = y;
        if let Some(ref mut dd) = self.dropdown {
            for (r, act) in &self.dropdown_zones {
                if r.contains(x, y) {
                    if let HitAction::DropdownPick(idx) = *act {
                        dd.cursor = idx;
                    }
                    break;
                }
            }
        }
    }

    pub fn on_mouse_right_click(&mut self) {
        if self.numeric_edit.is_some() {
            self.cancel_numeric_edit();
            return;
        }
        if self.dropdown.is_some() {
            self.dropdown = None;
        } else if self.view_mode == ViewMode::BootFromFile {
            if !self.cur_dir_parts.is_empty() {
                self.cur_dir_parts.pop();
                self.load_current_dir();
            } else {
                self.view_mode = ViewMode::FrontPage;
            }
        } else if self.view_mode == ViewMode::BootManager {
            self.view_mode = ViewMode::FrontPage;
        } else if self.form_stack.len() > 1 {
            self.form_stack.pop();
            self.item_cursor = 0;
            self.item_scroll = 0;
        }
    }

    pub fn on_mouse_scroll(&mut self, delta_lines: i32) {
        if delta_lines == 0 || self.numeric_edit.is_some() {
            return;
        }
        if let Some(ref mut dd) = self.dropdown {
            let max_vis = 8usize;
            if dd.options.len() > max_vis {
                let max_scroll = dd.options.len() - max_vis;
                if delta_lines < 0 {
                    dd.scroll = (dd.scroll + 1).min(max_scroll);
                } else {
                    dd.scroll = dd.scroll.saturating_sub(1);
                }
            }
            return;
        }

        let step = delta_lines.unsigned_abs() as usize;
        match self.view_mode {
            ViewMode::BootManager => {
                let len = self.boot_entries.len();
                let max_scroll = len.saturating_sub(self.last_boot_rows.max(1));
                if delta_lines < 0 {
                    self.boot_scroll = (self.boot_scroll + step).min(max_scroll);
                } else {
                    self.boot_scroll = self.boot_scroll.saturating_sub(step);
                }
                return;
            }
            ViewMode::BootFromFile => {
                let len = self.fs_entries.len();
                let max_scroll = len.saturating_sub(self.last_file_rows.max(1));
                if delta_lines < 0 {
                    self.file_scroll = (self.file_scroll + step).min(max_scroll);
                } else {
                    self.file_scroll = self.file_scroll.saturating_sub(step);
                }
                return;
            }
            ViewMode::FrontPage => return,
            ViewMode::Settings => {}
        }

        if self.left_pane_rect.contains(self.mouse_x, self.mouse_y) {
            let len = self.current_category_formsets().len();
            let max_scroll = len.saturating_sub(self.last_fs_rows.max(1));
            if delta_lines < 0 {
                self.fs_scroll = (self.fs_scroll + step).min(max_scroll);
            } else {
                self.fs_scroll = self.fs_scroll.saturating_sub(step);
            }
        } else {
            let len = self.visible_question_indices().len();
            let max_scroll = len.saturating_sub(self.last_item_rows.max(1));
            if delta_lines < 0 {
                self.item_scroll = (self.item_scroll + step).min(max_scroll);
            } else {
                self.item_scroll = self.item_scroll.saturating_sub(step);
            }
        }
    }

    pub fn on_mouse_down(&mut self, x: i32, y: i32) -> UiEvent {
        self.mouse_x = x;
        self.mouse_y = y;

        if self.numeric_edit.is_some() {
            if !self.numeric_edit_box.contains(x, y) {
                self.cancel_numeric_edit();
            }
            return UiEvent::None;
        }

        // 1. If dropdown overlay is open, handle it exclusively
        if self.dropdown.is_some() {
            self.confirm_discard_exit = false;
            for (r, act) in self.dropdown_zones.clone() {
                if r.contains(x, y) {
                    if let HitAction::DropdownPick(idx) = act {
                        if let Some(dd) = self.dropdown.take() {
                            self.apply_dropdown_pick(&dd, idx);
                        }
                        return UiEvent::None;
                    }
                }
            }
            // Clicked outside dropdown -> close it
            if !self.dropdown_box.contains(x, y) {
                self.dropdown = None;
            }
            return UiEvent::None;
        }

        // 2. Normal hit-testing (reverse order so foreground controls take priority over row)
        let mut hit = None;
        for (r, act) in self.hit_zones.iter().rev() {
            if r.contains(x, y) {
                hit = Some(*act);
                break;
            }
        }

        let Some(action) = hit else {
            self.confirm_discard_exit = false;
            return UiEvent::None;
        };

        if !matches!(action, HitAction::ExitBtn | HitAction::FrontTile(0)) {
            self.confirm_discard_exit = false;
        }

        match action {
            HitAction::GoFrontPage => {
                self.dropdown = None;
                self.view_mode = ViewMode::FrontPage;
            }
            HitAction::GoBootManager => {
                self.open_boot_manager();
            }
            HitAction::GoBootFromFile => {
                self.open_boot_from_file();
            }
            HitAction::GoSettings => {
                self.dropdown = None;
                self.view_mode = ViewMode::Settings;
            }
            HitAction::FrontTile(idx) => {
                return self.activate_front_tile(idx);
            }
            HitAction::SelectCategory(i) => {
                self.open_category(i);
            }
            HitAction::RefreshBoot => {
                self.refresh_boot_entries();
            }
            HitAction::SelectBoot(i) => {
                self.boot_cursor = i;
            }
            HitAction::LaunchBoot(i) => {
                self.boot_cursor = i;
                self.launch_boot_index(i);
            }
            HitAction::RefreshVolumes => {
                self.refresh_volumes();
            }
            HitAction::SelectVolume(i) => {
                if i < self.volumes.len() {
                    self.vol_cursor = i;
                    self.cur_dir_parts.clear();
                    self.load_current_dir();
                }
            }
            HitAction::DirUp => {
                if !self.cur_dir_parts.is_empty() {
                    self.cur_dir_parts.pop();
                    self.load_current_dir();
                }
            }
            HitAction::DirBreadcrumb(depth) => {
                self.cur_dir_parts.truncate(depth);
                self.load_current_dir();
            }
            HitAction::SelectFile(i) => {
                self.file_focus_right = true;
                self.file_cursor = i;
            }
            HitAction::ActivateFile(i) => {
                self.file_focus_right = true;
                self.file_cursor = i;
                self.activate_file_index(i);
            }
            HitAction::LaunchVendorFormSet(guid) => {
                match self.boot.launch_vendor_formset(guid) {
                    Ok(()) => {
                        let msg = if self.lang_zh {
                            String::from("已从原厂子菜单返回。")
                        } else {
                            String::from("Returned from vendor FormSet.")
                        };
                        self.set_status(msg, false);
                    }
                    Err(code) => {
                        let msg = if self.lang_zh {
                            format!("启动原厂子菜单失败 (0x{:X})，可按 F9 进入完整原厂 Setup。", code)
                        } else {
                            format!("Vendor FormSet failed (0x{:X}); press F9 for full vendor Setup.", code)
                        };
                        self.set_status(msg, true);
                    }
                }
            }
            HitAction::ToggleHidden => self.toggle_hidden(),
            HitAction::ToggleLang => self.toggle_language(),
            HitAction::ScaleDown => self.adjust_scale(-0.25),
            HitAction::ScaleUp => self.adjust_scale(0.25),
            HitAction::SaveF10 => self.save_changes(),
            HitAction::VendorF9 => return UiEvent::RequestVendorSetup,
            HitAction::BackBtn => {
                if self.view_mode == ViewMode::BootFromFile && !self.cur_dir_parts.is_empty() {
                    self.cur_dir_parts.pop();
                    self.load_current_dir();
                } else if self.view_mode == ViewMode::BootManager || self.view_mode == ViewMode::BootFromFile {
                    self.view_mode = ViewMode::FrontPage;
                } else if self.form_stack.len() > 1 {
                    self.form_stack.pop();
                    self.item_cursor = 0;
                    self.item_scroll = 0;
                } else {
                    self.view_mode = ViewMode::FrontPage;
                }
            }
            HitAction::ExitBtn => {
                if self.handle_escape() {
                    return UiEvent::RequestExit;
                }
            }
            HitAction::SelectFormSet(vi) => {
                self.fs_cursor = vi;
                self.focus = FocusPane::Sidebar;
                self.reset_form_selection();
            }
            HitAction::BreadcrumbTo(depth) => {
                if depth == 0 {
                    self.focus = FocusPane::Sidebar;
                    if self.form_stack.len() > 1 {
                        self.form_stack.truncate(1);
                        self.item_cursor = 0;
                        self.item_scroll = 0;
                    }
                } else if depth < self.form_stack.len() {
                    self.form_stack.truncate(depth);
                    self.item_cursor = 0;
                    self.item_scroll = 0;
                }
            }
            HitAction::SelectItem(vi) => {
                self.focus = FocusPane::Items;
                self.item_cursor = vi;
            }
            HitAction::OpenDropdown(vi) => {
                self.open_dropdown_for_vis(vi);
            }
            HitAction::ToggleCheckBox(vi) => {
                self.focus = FocusPane::Items;
                self.item_cursor = vi;
                self.adjust_item_by_vis(vi, 1);
            }
            HitAction::NumericStep(vi, delta) => {
                self.focus = FocusPane::Items;
                self.item_cursor = vi;
                self.adjust_item_by_vis(vi, delta);
            }
            HitAction::EditNumeric(vi) => {
                self.begin_numeric_edit(vi, None);
            }
            HitAction::EnterRef(vi) => {
                self.focus = FocusPane::Items;
                self.item_cursor = vi;
                let _ = self.activate_enter();
            }
            HitAction::DropdownPick(_) => {}
        }

        UiEvent::None
    }

    // ---- Rendering ----

    pub fn render_to_canvas(&mut self, canvas: &mut Canvas) {
        let w = canvas.width;
        let h = canvas.height;
        if !self.scale_manual {
            self.ui_scale = auto_scale_for_resolution(w, h);
        }
        let sc = self.ui_scale;

        self.hit_zones.clear();
        self.dropdown_zones.clear();
        self.dropdown_box = Rect::default();
        self.numeric_edit_box = Rect::default();
        let overlay_open = self.dropdown.is_some() || self.numeric_edit.is_some();

        // 1. Wallpaper background (cached Cover-fit)
        if let Some(ref bg) = self.background {
            if self.bg_cache_dims != (w, h) {
                self.bg_cache = bg.render_cover(w, h);
                self.bg_cache_dims = (w, h);
            }
            canvas.blit_background(&self.bg_cache);
        } else {
            canvas.clear(rgb(0x3B, 0x11, 0x0B));
        }

        // Makise Kurisu / LABMEM 004 Palette
        let glass_top = rgb(0x18, 0x09, 0x0B);
        let glass_card = rgb(0x16, 0x09, 0x0B);
        let ctrl_bg = rgb(0x2B, 0x14, 0x18);
        let ctrl_hover = rgb(0x45, 0x1E, 0x25);
        let row_hover = rgb(0x38, 0x18, 0x1E);
        let row_sel = rgb(0x4A, 0x1B, 0x24);
        let border_dim = rgb(0x78, 0x3A, 0x42);
        let crimson = rgb(0xD6, 0x32, 0x42);
        let crimson_hi = rgb(0xF0, 0x4A, 0x5A);
        let nixie = rgb(0xFF, 0x9F, 0x2E); // Divergence meter amber glow
        let ivory = rgb(0xFA, 0xF3, 0xEE);
        let muted = rgb(0xC2, 0xA8, 0xA8);
        let ok_col = rgb(0x6C, 0xE0, 0xA2);
        let hid_col = rgb(0xC8, 0xA2, 0xFF);
        let err_col = rgb(0xFF, 0x7A, 0x85);

        let f_title = scale_px(18, sc);
        let f_body = scale_px(15, sc);
        let f_small = scale_px(13, sc);

        let pad = scale_u(14, sc);
        let rad_card = scale_u(10, sc);
        let rad_pill = scale_u(6, sc);
        let zh = self.lang_zh;

        // ---- 2. Top Glass Navigation Bar ----
        let header_h = scale_u(50, sc);
        canvas.fill_rect_alpha(0, 0, w, header_h, glass_top, 224);
        canvas.fill_rect(0, 0, w, scale_u(2, sc), crimson);
        canvas.fill_rect_alpha(0, header_h, w, 1, border_dim, 160);

        // Brand + Divergence Meter badge
        let mut hx = pad;
        let brand = "KURISU BIOS";
        let bw = measure_text_width(brand, f_title, &mut self.font);
        canvas.draw_text_utf8(
            hx,
            scale_u(14, sc),
            bw + 6,
            brand,
            ivory,
            f_title,
            &mut self.font,
        );
        hx += bw + scale_u(10, sc);

        let div_str = "1.048596%";
        let dw = measure_text_width(div_str, f_small, &mut self.font);
        let d_rect = Rect::new(
            hx,
            scale_u(13, sc),
            dw + scale_u(14, sc),
            scale_u(24, sc),
        );
        canvas.fill_round_rect_alpha(d_rect.x, d_rect.y, d_rect.w, d_rect.h, rad_pill, rgb(0x30, 0x16, 0x0A), 220);
        canvas.stroke_round_rect_alpha(d_rect.x, d_rect.y, d_rect.w, d_rect.h, rad_pill, nixie, 200);
        canvas.draw_text_utf8(
            d_rect.x + scale_u(7, sc),
            d_rect.y + scale_u(5, sc),
            dw + 4,
            div_str,
            nixie,
            f_small,
            &mut self.font,
        );
        hx += d_rect.w + scale_u(16, sc);

        // Top Pill Tabs: 4 Primary Modes (FrontPage | Boot Manager | Boot From File | BIOS Setup)
        let tab_h = scale_u(28, sc);
        let tab_y = scale_u(11, sc);
        let primary_tabs: [(&str, ViewMode, HitAction); 4] = if zh {
            [
                ("首页", ViewMode::FrontPage, HitAction::GoFrontPage),
                ("启动管理", ViewMode::BootManager, HitAction::GoBootManager),
                ("文件启动", ViewMode::BootFromFile, HitAction::GoBootFromFile),
                ("BIOS 设置", ViewMode::Settings, HitAction::GoSettings),
            ]
        } else {
            [
                ("FrontPage", ViewMode::FrontPage, HitAction::GoFrontPage),
                ("Boot", ViewMode::BootManager, HitAction::GoBootManager),
                ("File", ViewMode::BootFromFile, HitAction::GoBootFromFile),
                ("Setup", ViewMode::Settings, HitAction::GoSettings),
            ]
        };

        for (lbl, mode, act) in primary_tabs {
            let lw = measure_text_width(lbl, f_body, &mut self.font);
            let tw = lw + scale_u(22, sc);
            let tr = Rect::new(hx, tab_y, tw, tab_h);
            let active = self.view_mode == mode;
            let hovered = tr.contains(self.mouse_x, self.mouse_y) && !overlay_open;

            if active {
                canvas.fill_round_rect_alpha(tr.x, tr.y, tr.w, tr.h, rad_pill, crimson, 240);
                canvas.draw_text_utf8(
                    tr.x + scale_u(11, sc),
                    tr.y + scale_u(6, sc),
                    lw + 4,
                    lbl,
                    ivory,
                    f_body,
                    &mut self.font,
                );
            } else {
                canvas.fill_round_rect_alpha(
                    tr.x,
                    tr.y,
                    tr.w,
                    tr.h,
                    rad_pill,
                    if hovered { ctrl_hover } else { ctrl_bg },
                    185,
                );
                canvas.stroke_round_rect_alpha(tr.x, tr.y, tr.w, tr.h, rad_pill, border_dim, 120);
                canvas.draw_text_utf8(
                    tr.x + scale_u(11, sc),
                    tr.y + scale_u(6, sc),
                    lw + 4,
                    lbl,
                    if hovered { ivory } else { muted },
                    f_body,
                    &mut self.font,
                );
            }
            self.hit_zones.push((tr, act));
            hx += tw + scale_u(8, sc);
        }

        // Right Toolbar Pill Buttons (clickable!)
        let dirty_n = self.config.dirty_store_count();
        let save_lbl = if zh {
            if dirty_n > 0 {
                format!("保存({}) F10", dirty_n)
            } else {
                String::from("保存 F10")
            }
        } else if dirty_n > 0 {
            format!("Save({}) F10", dirty_n)
        } else {
            String::from("Save F10")
        };
        let hid_lbl = if zh {
            if self.show_hidden { "隐藏:开" } else { "隐藏:关" }
        } else if self.show_hidden {
            "Hid:ON"
        } else {
            "Hid:OFF"
        };
        let lang_lbl = if zh { "中文" } else { "EN" };
        let vendor_lbl = if zh { "原厂 F9" } else { "Vendor F9" };

        let right_btns: [(&str, HitAction, bool); 6] = [
            (vendor_lbl, HitAction::VendorF9, false),
            (&save_lbl, HitAction::SaveF10, dirty_n > 0),
            ("+", HitAction::ScaleUp, false),
            ("-", HitAction::ScaleDown, false),
            (lang_lbl, HitAction::ToggleLang, false),
            (hid_lbl, HitAction::ToggleHidden, self.show_hidden),
        ];
        let mut rx = w.saturating_sub(pad);
        for (lbl, act, highlight) in right_btns {
            let lw = measure_text_width(lbl, f_small, &mut self.font);
            let bw_btn = lw + scale_u(14, sc);
            rx = rx.saturating_sub(bw_btn);
            let br = Rect::new(rx, scale_u(12, sc), bw_btn, scale_u(26, sc));
            let hov = br.contains(self.mouse_x, self.mouse_y) && !overlay_open;
            let (bg_c, fg_c, brd_c) = if highlight && act == HitAction::SaveF10 {
                (nixie, rgb(0x18, 0x0A, 0x08), nixie)
            } else if highlight && act == HitAction::ToggleHidden {
                (rgb(0x3A, 0x22, 0x4A), hid_col, hid_col)
            } else if hov {
                (ctrl_hover, ivory, crimson_hi)
            } else {
                (ctrl_bg, muted, border_dim)
            };
            canvas.fill_round_rect_alpha(br.x, br.y, br.w, br.h, rad_pill, bg_c, 220);
            canvas.stroke_round_rect_alpha(br.x, br.y, br.w, br.h, rad_pill, brd_c, 160);
            canvas.draw_text_utf8(
                br.x + scale_u(7, sc),
                br.y + scale_u(6, sc),
                lw + 4,
                lbl,
                fg_c,
                f_small,
                &mut self.font,
            );
            self.hit_zones.push((br, act));
            rx = rx.saturating_sub(scale_u(6, sc));
        }

        // ---- 3. Main Body (Left 74% Glass UI, Right 24% Clear for Kurisu Character Art!) ----
        let footer_h = scale_u(64, sc);
        let body_y = header_h + scale_u(12, sc);
        let body_h = h.saturating_sub(body_y + footer_h + scale_u(12, sc));
        let gap = scale_u(12, sc);

        // Leave right ~25% open so Kurisu on background.png shines clearly!
        let ui_total_w = (w * 73) / 100;
        let left_w = ((ui_total_w * 28) / 100).clamp(scale_u(210, sc), scale_u(340, sc));
        let mid_x = pad + left_w + gap;
        let mid_w = ui_total_w.saturating_sub(left_w + gap);

        let mut help_text = String::new();

        match self.view_mode {
            ViewMode::FrontPage => {
                self.render_front_page(
                    canvas,
                    Rect::new(pad, body_y, ui_total_w, body_h),
                    sc,
                    f_title,
                    f_body,
                    f_small,
                    rad_card,
                    rad_pill,
                    zh,
                );
            }
            ViewMode::BootManager => {
                self.render_boot_manager(
                    canvas,
                    Rect::new(pad, body_y, ui_total_w, body_h),
                    sc,
                    f_title,
                    f_body,
                    f_small,
                    rad_card,
                    rad_pill,
                    zh,
                );
            }
            ViewMode::BootFromFile => {
                self.render_boot_from_file(
                    canvas,
                    Rect::new(pad, body_y, ui_total_w, body_h),
                    sc,
                    f_body,
                    f_small,
                    rad_card,
                    rad_pill,
                    zh,
                );
            }
            ViewMode::Settings => {
        // Secondary Category Pill Strip inside Setup Utility
        let sub_h = scale_u(34, sc);
        let sub_gap = scale_u(8, sc);
        let mut sx = pad;
        for (i, cat) in ALL_CATEGORIES.iter().enumerate() {
            let lbl = cat.label_localized(zh);
            let lw = measure_text_width(lbl, f_small, &mut self.font);
            let tw = lw + scale_u(18, sc);
            let tr = Rect::new(sx, body_y, tw, scale_u(26, sc));
            let active = i == self.cat_idx;
            let hovered = tr.contains(self.mouse_x, self.mouse_y) && !overlay_open;
            canvas.fill_round_rect_alpha(
                tr.x,
                tr.y,
                tr.w,
                tr.h,
                rad_pill,
                if active {
                    crimson
                } else if hovered {
                    ctrl_hover
                } else {
                    ctrl_bg
                },
                if active { 235 } else { 195 },
            );
            if !active {
                canvas.stroke_round_rect_alpha(tr.x, tr.y, tr.w, tr.h, rad_pill, border_dim, 130);
            }
            canvas.draw_text_utf8(
                tr.x + scale_u(9, sc),
                tr.y + scale_u(6, sc),
                lw + 4,
                lbl,
                if active || hovered { ivory } else { muted },
                f_small,
                &mut self.font,
            );
            self.hit_zones.push((tr, HitAction::SelectCategory(i)));
            sx += tw + scale_u(6, sc);
        }

        // Contextual [Vendor Sub-Page] button on right of category strip (for DeviceManager / SecureBootMgrDxe)
        if let Some(fs_idx) = self.current_formset_index() {
            let fs_guid = self.form_sets[fs_idx].form_set.guid;
            let v_lbl = if zh { "打开原厂当前页" } else { "Vendor FormSet" };
            let v_lw = measure_text_width(v_lbl, f_small, &mut self.font);
            let v_w = v_lw + scale_u(18, sc);
            let vx = pad + ui_total_w.saturating_sub(v_w);
            if vx > sx + scale_u(8, sc) {
                let vr = Rect::new(vx, body_y, v_w, scale_u(26, sc));
                let vhov = vr.contains(self.mouse_x, self.mouse_y) && !overlay_open;
                canvas.fill_round_rect_alpha(
                    vr.x,
                    vr.y,
                    vr.w,
                    vr.h,
                    rad_pill,
                    if vhov { rgb(0x4E, 0x24, 0x10) } else { rgb(0x30, 0x16, 0x0C) },
                    220,
                );
                canvas.stroke_round_rect_alpha(vr.x, vr.y, vr.w, vr.h, rad_pill, nixie, 180);
                canvas.draw_text_utf8(
                    vr.x + scale_u(9, sc),
                    vr.y + scale_u(6, sc),
                    v_lw + 4,
                    v_lbl,
                    nixie,
                    f_small,
                    &mut self.font,
                );
                self.hit_zones.push((vr, HitAction::LaunchVendorFormSet(fs_guid)));
            }
        }

        let set_y = body_y + sub_h + sub_gap;
        let set_h = body_h.saturating_sub(sub_h + sub_gap);

        // -- 3a. Left FormSet Glass Card --
        let left_rect = Rect::new(pad, set_y, left_w, set_h);
        self.left_pane_rect = left_rect;
        canvas.fill_round_rect_alpha(
            left_rect.x,
            left_rect.y,
            left_rect.w,
            left_rect.h,
            rad_card,
            glass_card,
            204,
        );
        canvas.stroke_round_rect_alpha(
            left_rect.x,
            left_rect.y,
            left_rect.w,
            left_rect.h,
            rad_card,
            if self.focus == FocusPane::Sidebar {
                crimson_hi
            } else {
                border_dim
            },
            185,
        );

        let pane_hdr_h = scale_u(36, sc);
        let left_hdr = if zh { "配置模块" } else { "FormSets" };
        canvas.draw_text_utf8(
            left_rect.x + scale_u(14, sc),
            left_rect.y + scale_u(10, sc),
            left_rect.w.saturating_sub(scale_u(28, sc)),
            left_hdr,
            nixie,
            f_body,
            &mut self.font,
        );
        canvas.fill_rect_alpha(
            left_rect.x + scale_u(10, sc),
            left_rect.y + pane_hdr_h,
            left_rect.w.saturating_sub(scale_u(20, sc)),
            1,
            border_dim,
            130,
        );

        let row_h = line_height_scaled(f_body, sc);
        let list_top = left_rect.y + pane_hdr_h + scale_u(8, sc);
        let max_rows = set_h.saturating_sub(pane_hdr_h + scale_u(16, sc)) / row_h;
        self.last_fs_rows = max_rows.max(1);
        let fs_list = self.current_category_formsets();
        let max_fs_scroll = fs_list.len().saturating_sub(max_rows.max(1));
        if self.fs_scroll > max_fs_scroll {
            self.fs_scroll = max_fs_scroll;
        }

        for (slot, &fs_idx) in fs_list
            .iter()
            .skip(self.fs_scroll)
            .take(max_rows)
            .enumerate()
        {
            let vi = self.fs_scroll + slot;
            let ry = list_top + slot * row_h;
            let r_rect = Rect::new(
                left_rect.x + scale_u(8, sc),
                ry,
                left_rect.w.saturating_sub(scale_u(16, sc)),
                row_h.saturating_sub(scale_u(4, sc)),
            );
            let selected = vi == self.fs_cursor;
            let hov = r_rect.contains(self.mouse_x, self.mouse_y) && !overlay_open;
            if selected {
                canvas.fill_round_rect_alpha(
                    r_rect.x,
                    r_rect.y,
                    r_rect.w,
                    r_rect.h,
                    rad_pill,
                    row_sel,
                    220,
                );
                canvas.fill_round_rect_alpha(
                    r_rect.x,
                    r_rect.y + scale_u(4, sc),
                    scale_u(3, sc),
                    r_rect.h.saturating_sub(scale_u(8, sc)),
                    2,
                    crimson_hi,
                    255,
                );
            } else if hov {
                canvas.fill_round_rect_alpha(
                    r_rect.x,
                    r_rect.y,
                    r_rect.w,
                    r_rect.h,
                    rad_pill,
                    row_hover,
                    175,
                );
            }
            let entry = &self.form_sets[fs_idx];
            let title = Self::resolve_text(
                &self.overrides,
                &entry.strings,
                &entry.form_set,
                0,
                entry.form_set.title_id,
                zh,
            )
            .to_string();
            let disp = if title.is_empty() {
                String::from("(Untitled)")
            } else {
                title
            };
            canvas.draw_text_utf8(
                r_rect.x + scale_u(12, sc),
                r_rect.y + scale_u(5, sc),
                r_rect.w.saturating_sub(scale_u(18, sc)),
                &disp,
                if selected || hov { ivory } else { muted },
                f_body,
                &mut self.font,
            );
            self.hit_zones.push((r_rect, HitAction::SelectFormSet(vi)));
        }

        // -- 3b. Center Main Settings Glass Card --
        let mid_rect = Rect::new(mid_x, set_y, mid_w, set_h);
        self.right_pane_rect = mid_rect;
        canvas.fill_round_rect_alpha(
            mid_rect.x,
            mid_rect.y,
            mid_rect.w,
            mid_rect.h,
            rad_card,
            glass_card,
            214,
        );
        canvas.stroke_round_rect_alpha(
            mid_rect.x,
            mid_rect.y,
            mid_rect.w,
            mid_rect.h,
            rad_card,
            if self.focus == FocusPane::Items {
                crimson_hi
            } else {
                border_dim
            },
            185,
        );

        // Clickable Breadcrumb Bar
        let mut bx = mid_rect.x + scale_u(14, sc);
        let by = mid_rect.y + scale_u(9, sc);
        let cat_lbl = self.current_category().label_localized(zh);
        let cw = measure_text_width(cat_lbl, f_body, &mut self.font);
        let bc0 = Rect::new(bx, by, cw + scale_u(6, sc), scale_u(22, sc));
        canvas.draw_text_utf8(
            bc0.x,
            bc0.y,
            cw + 4,
            cat_lbl,
            if bc0.contains(self.mouse_x, self.mouse_y) {
                ivory
            } else {
                muted
            },
            f_body,
            &mut self.font,
        );
        self.hit_zones.push((bc0, HitAction::BreadcrumbTo(0)));
        bx += cw + scale_u(6, sc);

        if let Some(fs_idx) = self.current_formset_index() {
            let entry_clone = self.form_sets[fs_idx].clone();
            let stack_clone = self.form_stack.clone();
            for (depth_i, &fid) in stack_clone.iter().enumerate() {
                let sep = " > ";
                let sw = measure_text_width(sep, f_body, &mut self.font);
                canvas.draw_text_utf8(bx, by, sw + 4, sep, border_dim, f_body, &mut self.font);
                bx += sw;

                let seg_str = entry_clone
                    .form_set
                    .find_form(fid)
                    .map(|f| {
                        let t = Self::resolve_text(
                            &self.overrides,
                            &entry_clone.strings,
                            &entry_clone.form_set,
                            0,
                            f.title_id,
                            zh,
                        );
                        if t.is_empty() {
                            Self::resolve_text(
                                &self.overrides,
                                &entry_clone.strings,
                                &entry_clone.form_set,
                                0,
                                entry_clone.form_set.title_id,
                                zh,
                            )
                        } else {
                            t
                        }
                    })
                    .unwrap_or("Form")
                    .to_string();

                let avail = (mid_rect.x + mid_rect.w).saturating_sub(bx + scale_u(14, sc));
                if avail < scale_u(30, sc) {
                    break;
                }
                let tw = measure_text_width(&seg_str, f_body, &mut self.font).min(avail);
                let is_last = depth_i + 1 == stack_clone.len();
                let bcr = Rect::new(bx, by, tw + 4, scale_u(22, sc));
                let col = if is_last {
                    nixie
                } else if bcr.contains(self.mouse_x, self.mouse_y) {
                    ivory
                } else {
                    muted
                };
                canvas.draw_text_utf8(bx, by, avail, &seg_str, col, f_body, &mut self.font);
                if !is_last {
                    self.hit_zones
                        .push((bcr, HitAction::BreadcrumbTo(depth_i + 1)));
                }
                bx += tw + scale_u(4, sc);
            }
        }
        canvas.fill_rect_alpha(
            mid_rect.x + scale_u(10, sc),
            mid_rect.y + pane_hdr_h,
            mid_rect.w.saturating_sub(scale_u(20, sc)),
            1,
            border_dim,
            130,
        );

        // Settings Items List + Web Controls
        let vis = self.visible_question_indices();
        self.last_item_rows = max_rows.max(1);
        if !vis.is_empty() {
            if self.item_cursor >= vis.len() {
                self.item_cursor = vis.len() - 1;
            }
            let max_item_scroll = vis.len().saturating_sub(max_rows.max(1));
            if self.item_scroll > max_item_scroll {
                self.item_scroll = max_item_scroll;
            }
        } else {
            self.item_cursor = 0;
            self.item_scroll = 0;
        }

        let sb_w = scale_u(6, sc);
        let row_x = mid_rect.x + scale_u(10, sc);
        let row_w = mid_rect.w.saturating_sub(scale_u(26, sc) + sb_w);
        let ctrl_w = ((row_w * 36) / 100).clamp(scale_u(150, sc), scale_u(260, sc));
        let ctrl_x = row_x + row_w - ctrl_w - scale_u(8, sc);
        let prompt_max_w = ctrl_x.saturating_sub(row_x + scale_u(20, sc));

        if let Some(fs_idx) = self.current_formset_index() {
            let form_id = self.form_stack.last().copied().unwrap_or(0);
            if let Some(form) = self.form_sets[fs_idx]
                .form_set
                .find_form(form_id)
                .or_else(|| self.form_sets[fs_idx].form_set.forms.first())
                .cloned()
            {
                let strings = self.form_sets[fs_idx].strings.clone();
                let fs_clone = self.form_sets[fs_idx].form_set.clone();
                let dp_clone = self.form_sets[fs_idx].device_path.clone();

                for (slot, &q_idx) in vis
                    .iter()
                    .skip(self.item_scroll)
                    .take(max_rows)
                    .enumerate()
                {
                    let ry = list_top + slot * row_h;
                    let abs_idx = self.item_scroll + slot;
                    let r_rect = Rect::new(row_x, ry, row_w, row_h.saturating_sub(scale_u(4, sc)));
                    let selected = abs_idx == self.item_cursor && self.focus == FocusPane::Items;
                    let hov = r_rect.contains(self.mouse_x, self.mouse_y) && !overlay_open;
                    let q = &form.questions[q_idx];

                    if selected || hov {
                        let hs = Self::resolve_text(
                            &self.overrides,
                            &strings,
                            &fs_clone,
                            0,
                            q.help_id,
                            zh,
                        );
                        if !hs.is_empty() && (hov || help_text.is_empty()) {
                            help_text = hs.to_string();
                        }
                    }

                    if selected {
                        canvas.fill_round_rect_alpha(
                            r_rect.x,
                            r_rect.y,
                            r_rect.w,
                            r_rect.h,
                            rad_pill,
                            row_sel,
                            225,
                        );
                        canvas.fill_round_rect_alpha(
                            r_rect.x,
                            r_rect.y + scale_u(4, sc),
                            scale_u(3, sc),
                            r_rect.h.saturating_sub(scale_u(8, sc)),
                            2,
                            crimson_hi,
                            255,
                        );
                    } else if hov {
                        canvas.fill_round_rect_alpha(
                            r_rect.x,
                            r_rect.y,
                            r_rect.w,
                            r_rect.h,
                            rad_pill,
                            row_hover,
                            170,
                        );
                    }

                    // Row click action
                    match q.kind {
                        QuestionKind::Ref { .. } => {
                            self.hit_zones.push((r_rect, HitAction::EnterRef(abs_idx)));
                        }
                        _ => {
                            self.hit_zones.push((r_rect, HitAction::SelectItem(abs_idx)));
                        }
                    }

                    let mut full_prompt = String::new();
                    let is_mod = self.config.is_modified(&fs_clone, q);
                    if is_mod {
                        full_prompt.push_str("[M] ");
                    }
                    if q.suppressed {
                        full_prompt.push_str("[H] ");
                    }
                    let raw_prompt = Self::resolve_text(
                        &self.overrides,
                        &strings,
                        &fs_clone,
                        q.question_id,
                        q.prompt_id,
                        zh,
                    );
                    full_prompt.push_str(raw_prompt);

                    let p_col = if selected || hov {
                        ivory
                    } else if q.suppressed {
                        hid_col
                    } else if matches!(q.kind, QuestionKind::Subtitle) {
                        nixie
                    } else {
                        muted
                    };
                    canvas.draw_text_utf8(
                        r_rect.x + scale_u(12, sc),
                        r_rect.y + scale_u(5, sc),
                        prompt_max_w,
                        &full_prompt,
                        p_col,
                        f_body,
                        &mut self.font,
                    );

                    // Right-side Web Controls!
                    let cy = r_rect.y + scale_u(2, sc);
                    let ch = r_rect.h.saturating_sub(scale_u(4, sc));
                    match &q.kind {
                        QuestionKind::OneOf { options, .. } => {
                            let val_opt = self.config.read_value(&fs_clone, &dp_clone, q);
                            let val_txt = match val_opt {
                                Some(v) => options
                                    .iter()
                                    .find(|o| o.value == v)
                                    .map(|o| {
                                        Self::resolve_text(
                                            &self.overrides,
                                            &strings,
                                            &fs_clone,
                                            0,
                                            o.option_str_id,
                                            zh,
                                        )
                                        .to_string()
                                    })
                                    .unwrap_or_else(|| format!("0x{:X}", v)),
                                None => String::from("N/A"),
                            };
                            let dd_r = Rect::new(ctrl_x, cy, ctrl_w, ch);
                            let dd_hov =
                                dd_r.contains(self.mouse_x, self.mouse_y) && !overlay_open;
                            let dd_open = self
                                .dropdown
                                .as_ref()
                                .map(|d| d.vis_idx == abs_idx)
                                .unwrap_or(false);
                            canvas.fill_round_rect_alpha(
                                dd_r.x,
                                dd_r.y,
                                dd_r.w,
                                dd_r.h,
                                rad_pill,
                                if dd_open || dd_hov { ctrl_hover } else { ctrl_bg },
                                235,
                            );
                            canvas.stroke_round_rect_alpha(
                                dd_r.x,
                                dd_r.y,
                                dd_r.w,
                                dd_r.h,
                                rad_pill,
                                if dd_open {
                                    crimson_hi
                                } else if is_mod {
                                    ok_col
                                } else {
                                    border_dim
                                },
                                200,
                            );
                            canvas.draw_text_utf8(
                                dd_r.x + scale_u(10, sc),
                                dd_r.y + scale_u(3, sc),
                                dd_r.w.saturating_sub(scale_u(30, sc)),
                                &val_txt,
                                if is_mod { ok_col } else { ivory },
                                f_small,
                                &mut self.font,
                            );
                            let arrow = if dd_open { "^" } else { "v" };
                            canvas.draw_text_utf8(
                                dd_r.x + dd_r.w.saturating_sub(scale_u(18, sc)),
                                dd_r.y + scale_u(3, sc),
                                scale_u(14, sc),
                                arrow,
                                nixie,
                                f_small,
                                &mut self.font,
                            );
                            self.hit_zones.push((dd_r, HitAction::OpenDropdown(abs_idx)));
                        }
                        QuestionKind::CheckBox => {
                            let on = self
                                .config
                                .read_value(&fs_clone, &dp_clone, q)
                                .map(|v| v != 0)
                                .unwrap_or(false);
                            let sw_w = scale_u(44, sc);
                            let sw_h = ch.min(scale_u(22, sc));
                            let sw_x = ctrl_x + ctrl_w - sw_w;
                            let sw_y = r_rect.y + (r_rect.h.saturating_sub(sw_h)) / 2;
                            let sw_r = Rect::new(sw_x, sw_y, sw_w, sw_h);
                            canvas.fill_round_rect_alpha(
                                sw_r.x,
                                sw_r.y,
                                sw_r.w,
                                sw_r.h,
                                sw_h / 2,
                                if on { crimson } else { rgb(0x3A, 0x26, 0x2A) },
                                245,
                            );
                            let knob = sw_h.saturating_sub(scale_u(4, sc));
                            let kx = if on {
                                sw_r.x + sw_r.w - knob - scale_u(2, sc)
                            } else {
                                sw_r.x + scale_u(2, sc)
                            };
                            canvas.fill_round_rect_alpha(
                                kx,
                                sw_r.y + scale_u(2, sc),
                                knob,
                                knob,
                                knob / 2,
                                ivory,
                                255,
                            );
                            self.hit_zones
                                .push((sw_r, HitAction::ToggleCheckBox(abs_idx)));
                        }
                        QuestionKind::Numeric { hex, .. } => {
                            let editing_this = self
                                .numeric_edit
                                .as_ref()
                                .filter(|e| e.vis_idx == abs_idx)
                                .cloned();
                            let val_txt = if let Some(ref ed) = editing_this {
                                if *hex {
                                    format!("0x{}_", ed.buf)
                                } else {
                                    format!("{}_", ed.buf)
                                }
                            } else {
                                match self.config.read_value(&fs_clone, &dp_clone, q) {
                                    Some(v) if *hex => format!("0x{:X}", v),
                                    Some(v) => format!("{}", v),
                                    None => String::from("N/A"),
                                }
                            };
                            let btn_w = scale_u(26, sc);
                            let minus_r = Rect::new(ctrl_x, cy, btn_w, ch);
                            let plus_r = Rect::new(ctrl_x + ctrl_w - btn_w, cy, btn_w, ch);
                            let mid_v = Rect::new(
                                ctrl_x + btn_w + scale_u(4, sc),
                                cy,
                                ctrl_w.saturating_sub(btn_w * 2 + scale_u(8, sc)),
                                ch,
                            );
                            for (br, sym, delta) in [(minus_r, "-", -1), (plus_r, "+", 1)] {
                                let bh = br.contains(self.mouse_x, self.mouse_y)
                                    && !overlay_open
                                    && !q.grayout;
                                canvas.fill_round_rect_alpha(
                                    br.x,
                                    br.y,
                                    br.w,
                                    br.h,
                                    rad_pill,
                                    if bh { crimson } else { ctrl_bg },
                                    230,
                                );
                                canvas.stroke_round_rect_alpha(
                                    br.x, br.y, br.w, br.h, rad_pill, border_dim, 170,
                                );
                                canvas.draw_text_utf8(
                                    br.x + scale_u(9, sc),
                                    br.y + scale_u(3, sc),
                                    scale_u(14, sc),
                                    sym,
                                    ivory,
                                    f_small,
                                    &mut self.font,
                                );
                                self.hit_zones
                                    .push((br, HitAction::NumericStep(abs_idx, delta)));
                            }
                            let mid_hov = mid_v.contains(self.mouse_x, self.mouse_y)
                                && !overlay_open
                                && !q.grayout;
                            if editing_this.is_some() {
                                self.numeric_edit_box = mid_v;
                                canvas.fill_round_rect_alpha(
                                    mid_v.x,
                                    mid_v.y,
                                    mid_v.w,
                                    mid_v.h,
                                    rad_pill,
                                    rgb(0x4E, 0x20, 0x28),
                                    245,
                                );
                                canvas.stroke_round_rect_alpha(
                                    mid_v.x, mid_v.y, mid_v.w, mid_v.h, rad_pill, nixie, 250,
                                );
                            } else {
                                canvas.fill_round_rect_alpha(
                                    mid_v.x,
                                    mid_v.y,
                                    mid_v.w,
                                    mid_v.h,
                                    rad_pill,
                                    if mid_hov { ctrl_hover } else { ctrl_bg },
                                    210,
                                );
                                if mid_hov || is_mod {
                                    canvas.stroke_round_rect_alpha(
                                        mid_v.x,
                                        mid_v.y,
                                        mid_v.w,
                                        mid_v.h,
                                        rad_pill,
                                        if mid_hov { crimson_hi } else { ok_col },
                                        190,
                                    );
                                }
                                if !q.grayout {
                                    self.hit_zones
                                        .push((mid_v, HitAction::EditNumeric(abs_idx)));
                                }
                            }
                            canvas.draw_text_utf8(
                                mid_v.x + scale_u(10, sc),
                                mid_v.y + scale_u(3, sc),
                                mid_v.w.saturating_sub(scale_u(12, sc)),
                                &val_txt,
                                if editing_this.is_some() {
                                    nixie
                                } else if is_mod {
                                    ok_col
                                } else {
                                    ivory
                                },
                                f_small,
                                &mut self.font,
                            );
                        }
                        QuestionKind::Ref { .. } => {
                            let lbl = if zh { "进入 >" } else { "Open >" };
                            let lw = measure_text_width(lbl, f_small, &mut self.font);
                            let bw_ref = lw + scale_u(16, sc);
                            let rr = Rect::new(ctrl_x + ctrl_w - bw_ref, cy, bw_ref, ch);
                            canvas.fill_round_rect_alpha(
                                rr.x,
                                rr.y,
                                rr.w,
                                rr.h,
                                rad_pill,
                                if selected || hov { crimson } else { ctrl_bg },
                                210,
                            );
                            canvas.draw_text_utf8(
                                rr.x + scale_u(8, sc),
                                rr.y + scale_u(3, sc),
                                lw + 4,
                                lbl,
                                ivory,
                                f_small,
                                &mut self.font,
                            );
                        }
                        QuestionKind::Text { text_two_id } => {
                            let t2 = Self::resolve_text(
                                &self.overrides,
                                &strings,
                                &fs_clone,
                                0,
                                *text_two_id,
                                zh,
                            );
                            if !t2.is_empty() {
                                canvas.draw_text_utf8(
                                    ctrl_x,
                                    r_rect.y + scale_u(5, sc),
                                    ctrl_w,
                                    t2,
                                    ivory,
                                    f_small,
                                    &mut self.font,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        // Scrollbar on right edge of Center Card
        if vis.len() > max_rows && max_rows > 0 {
            let sb_x = mid_rect.x + mid_rect.w - sb_w - scale_u(6, sc);
            let sb_y = list_top;
            let sb_h = max_rows * row_h;
            canvas.fill_round_rect_alpha(sb_x, sb_y, sb_w, sb_h, sb_w / 2, ctrl_bg, 160);
            let thumb_h = ((sb_h * max_rows) / vis.len()).max(scale_u(24, sc));
            let max_scroll = vis.len().saturating_sub(max_rows).max(1);
            let thumb_y = sb_y + ((sb_h - thumb_h) * self.item_scroll.min(max_scroll)) / max_scroll;
            canvas.fill_round_rect_alpha(sb_x, thumb_y, sb_w, thumb_h, sb_w / 2, crimson_hi, 230);
        }
            } // end ViewMode::Settings
        } // end match self.view_mode

        // -- 3c. Compact LABMEM 004 Telemetry Card (bottom-right corner, never blocks Kurisu's face!) --
        let info_w = w.saturating_sub(mid_x + mid_w + gap + pad);
        let info_h = scale_u(96, sc);
        if info_w >= scale_u(150, sc) && body_h > info_h + scale_u(40, sc) {
            let ix = mid_x + mid_w + gap;
            let iy = body_y + body_h - info_h;
            canvas.fill_round_rect_alpha(ix, iy, info_w, info_h, rad_card, glass_card, 178);
            canvas.stroke_round_rect_alpha(ix, iy, info_w, info_h, rad_card, border_dim, 150);
            canvas.draw_text_utf8(
                ix + scale_u(12, sc),
                iy + scale_u(10, sc),
                info_w.saturating_sub(scale_u(24, sc)),
                "LABMEM 004 // KURISU",
                nixie,
                f_small,
                &mut self.font,
            );
            let l_res = format!("{}x{} ({:.2}x)", w, h, sc);
            let l_ttf = format!(
                "TTF:{}  DICT:{}",
                if self.font.is_loaded() { "OK" } else { "ASCII" },
                self.overrides.entry_count()
            );
            let l_mod = format!("FORMSETS:{}  MOD:{}", self.form_sets.len(), dirty_n);
            canvas.draw_text_utf8(
                ix + scale_u(12, sc),
                iy + scale_u(32, sc),
                info_w.saturating_sub(scale_u(24, sc)),
                &l_res,
                ivory,
                f_small,
                &mut self.font,
            );
            canvas.draw_text_utf8(
                ix + scale_u(12, sc),
                iy + scale_u(52, sc),
                info_w.saturating_sub(scale_u(24, sc)),
                &l_ttf,
                muted,
                f_small,
                &mut self.font,
            );
            canvas.draw_text_utf8(
                ix + scale_u(12, sc),
                iy + scale_u(72, sc),
                info_w.saturating_sub(scale_u(24, sc)),
                &l_mod,
                if dirty_n > 0 { nixie } else { ok_col },
                f_small,
                &mut self.font,
            );
        }

        // ---- 4. Bottom Glass Help & Action Bar ----
        let foot_y = h.saturating_sub(footer_h);
        canvas.fill_rect_alpha(0, foot_y, w, footer_h, glass_top, 228);
        canvas.fill_rect_alpha(0, foot_y, w, 1, border_dim, 160);

        let foot_btns_w = scale_u(170, sc);
        let foot_text_w = w.saturating_sub(pad * 2 + foot_btns_w);
        let help_disp = if help_text.is_empty() {
            if zh {
                String::from("提示: 鼠标点击/滚轮或键盘操作；点击下拉框展开选项，右键/ESC 返回。")
            } else {
                String::from("Tip: Use mouse or keyboard; click dropdowns to select, right-click/ESC to go back.")
            }
        } else if zh {
            format!("说明: {}", help_text)
        } else {
            format!("Help: {}", help_text)
        };
        canvas.draw_text_utf8(
            pad,
            foot_y + scale_u(10, sc),
            foot_text_w,
            &help_disp,
            muted,
            f_small,
            &mut self.font,
        );
        canvas.draw_text_utf8(
            pad,
            foot_y + scale_u(36, sc),
            foot_text_w,
            &self.status_line,
            if self.status_is_err { err_col } else { ok_col },
            f_small,
            &mut self.font,
        );

        // Bottom-right clickable Back & Exit buttons
        let mut frx = w.saturating_sub(pad);
        let exit_lbl = if zh { "退出 ESC" } else { "Exit ESC" };
        let back_lbl = if zh { "返回" } else { "Back" };
        for (lbl, act) in [(exit_lbl, HitAction::ExitBtn), (back_lbl, HitAction::BackBtn)] {
            let lw = measure_text_width(lbl, f_small, &mut self.font);
            let bw_b = lw + scale_u(20, sc);
            frx = frx.saturating_sub(bw_b);
            let br = Rect::new(frx, foot_y + scale_u(18, sc), bw_b, scale_u(28, sc));
            let hov = br.contains(self.mouse_x, self.mouse_y) && !overlay_open;
            canvas.fill_round_rect_alpha(
                br.x,
                br.y,
                br.w,
                br.h,
                rad_pill,
                if hov { crimson } else { ctrl_bg },
                225,
            );
            canvas.stroke_round_rect_alpha(br.x, br.y, br.w, br.h, rad_pill, border_dim, 170);
            canvas.draw_text_utf8(
                br.x + scale_u(10, sc),
                br.y + scale_u(6, sc),
                lw + 4,
                lbl,
                ivory,
                f_small,
                &mut self.font,
            );
            self.hit_zones.push((br, act));
            frx = frx.saturating_sub(scale_u(8, sc));
        }

        // ---- 5. Floating Web Dropdown Menu Overlay (always topmost!) ----
        if let Some(dd) = self.dropdown.clone() {
            self.render_dropdown_overlay(canvas, &dd, sc, f_small, rad_pill, zh);
        }

        // ---- 6. Vector Cursor (UEFI mode) ----
        if self.draw_software_cursor && self.mouse_x >= 0 && self.mouse_y >= 0 {
            canvas.draw_cursor(self.mouse_x, self.mouse_y, sc);
        }
    }

    fn render_dropdown_overlay(
        &mut self,
        canvas: &mut Canvas,
        dd: &DropdownState,
        sc: f32,
        f_small: u16,
        rad_pill: usize,
        zh: bool,
    ) {
        let Some(fs_idx) = self.current_formset_index() else {
            return;
        };
        let strings = self.form_sets[fs_idx].strings.clone();
        let fs_clone = self.form_sets[fs_idx].form_set.clone();

        let item_h = line_height_scaled(f_small, sc);
        let max_vis = dd.options.len().min(8);
        let pad_y = scale_u(6, sc);
        let pop_w = dd.anchor.w.max(scale_u(180, sc));
        let pop_h = max_vis * item_h + pad_y * 2;
        let pop_x = dd.anchor.x.min(canvas.width.saturating_sub(pop_w + 8));

        // Open below anchor, or flip upward if near bottom of screen
        let pop_y = if dd.anchor.y + dd.anchor.h + pop_h + 8 <= canvas.height {
            dd.anchor.y + dd.anchor.h + scale_u(4, sc)
        } else {
            dd.anchor.y.saturating_sub(pop_h + scale_u(4, sc))
        };

        let pop_rect = Rect::new(pop_x, pop_y, pop_w, pop_h);
        self.dropdown_box = pop_rect;

        // Drop shadow + opaque dark crimson glass card
        let sh = scale_u(6, sc);
        canvas.fill_round_rect_alpha(
            pop_rect.x + sh / 2,
            pop_rect.y + sh,
            pop_rect.w,
            pop_rect.h,
            rad_pill,
            rgb(0x05, 0x02, 0x03),
            165,
        );
        canvas.fill_round_rect_alpha(
            pop_rect.x,
            pop_rect.y,
            pop_rect.w,
            pop_rect.h,
            rad_pill,
            rgb(0x1F, 0x0D, 0x11),
            248,
        );
        canvas.stroke_round_rect_alpha(
            pop_rect.x,
            pop_rect.y,
            pop_rect.w,
            pop_rect.h,
            rad_pill,
            rgb(0xF0, 0x4A, 0x5A),
            235,
        );

        let scroll = dd.scroll.min(dd.options.len().saturating_sub(max_vis));
        for (slot, opt) in dd.options.iter().skip(scroll).take(max_vis).enumerate() {
            let idx = scroll + slot;
            let oy = pop_rect.y + pad_y + slot * item_h;
            let or = Rect::new(
                pop_rect.x + scale_u(6, sc),
                oy,
                pop_rect.w.saturating_sub(scale_u(12, sc)),
                item_h.saturating_sub(scale_u(2, sc)),
            );
            let active = idx == dd.cursor;
            if active {
                canvas.fill_round_rect_alpha(
                    or.x,
                    or.y,
                    or.w,
                    or.h,
                    rad_pill,
                    rgb(0xD6, 0x32, 0x42),
                    240,
                );
            }
            let lbl = Self::resolve_text(
                &self.overrides,
                &strings,
                &fs_clone,
                0,
                opt.option_str_id,
                zh,
            );
            let disp = if lbl.is_empty() {
                format!("0x{:X}", opt.value)
            } else {
                lbl.to_string()
            };
            canvas.draw_text_utf8(
                or.x + scale_u(10, sc),
                or.y + scale_u(4, sc),
                or.w.saturating_sub(scale_u(16, sc)),
                &disp,
                if active {
                    rgb(0xFA, 0xF3, 0xEE)
                } else {
                    rgb(0xD8, 0xC4, 0xC4)
                },
                f_small,
                &mut self.font,
            );
            self.dropdown_zones.push((or, HitAction::DropdownPick(idx)));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_front_page(
        &mut self,
        canvas: &mut Canvas,
        area: Rect,
        sc: f32,
        f_title: u16,
        f_body: u16,
        f_small: u16,
        rad_card: usize,
        rad_pill: usize,
        zh: bool,
    ) {
        let glass_card = rgb(0x16, 0x09, 0x0B);
        let tile_bg = rgb(0x21, 0x0E, 0x12);
        let tile_hov = rgb(0x3B, 0x17, 0x20);
        let border_dim = rgb(0x78, 0x3A, 0x42);
        let crimson = rgb(0xD6, 0x32, 0x42);
        let crimson_hi = rgb(0xF0, 0x4A, 0x5A);
        let nixie = rgb(0xFF, 0x9F, 0x2E);
        let ivory = rgb(0xFA, 0xF3, 0xEE);
        let muted = rgb(0xC2, 0xA8, 0xA8);
        let ok_col = rgb(0x6C, 0xE0, 0xA2);
        let hid_col = rgb(0xC8, 0xA2, 0xFF);
        let cyan_col = rgb(0x66, 0xD2, 0xEE);

        let f_hero = scale_px(21, sc);
        let gap = scale_u(14, sc);

        // 1. Top System Overview Hero Glass Card
        let hero_h = scale_u(104, sc);
        let hero = Rect::new(area.x, area.y, area.w, hero_h);
        canvas.fill_round_rect_alpha(hero.x, hero.y, hero.w, hero.h, rad_card, glass_card, 212);
        canvas.stroke_round_rect_alpha(hero.x, hero.y, hero.w, hero.h, rad_card, border_dim, 185);
        canvas.fill_round_rect_alpha(
            hero.x,
            hero.y + scale_u(14, sc),
            scale_u(4, sc),
            hero.h.saturating_sub(scale_u(28, sc)),
            2,
            crimson_hi,
            255,
        );

        let hero_title = if zh {
            "MECHREVO MRID6  //  KURISU BIOS 首屏"
        } else {
            "MECHREVO MRID6  //  KURISU BIOS FRONTPAGE"
        };
        canvas.draw_text_utf8(
            hero.x + scale_u(20, sc),
            hero.y + scale_u(14, sc),
            hero.w.saturating_sub(scale_u(40, sc)),
            hero_title,
            ivory,
            f_hero,
            &mut self.font,
        );

        let sub_line = if zh {
            "Future Gadget Lab · LABMEM 004 牧濑红莉栖主题固件  |  对齐原厂 Insyde FrontPage 6 大功能"
        } else {
            "Future Gadget Lab · LABMEM 004 Makise Kurisu Edition  |  Full 6-Module Insyde FrontPage"
        };
        canvas.draw_text_utf8(
            hero.x + scale_u(20, sc),
            hero.y + scale_u(46, sc),
            hero.w.saturating_sub(scale_u(40, sc)),
            sub_line,
            nixie,
            f_small,
            &mut self.font,
        );

        let total_forms: usize = self.form_sets.iter().map(|e| e.form_set.forms.len()).sum();
        let total_q: usize = self
            .form_sets
            .iter()
            .flat_map(|e| e.form_set.forms.iter())
            .map(|f| f.questions.len())
            .sum();
        let total_hid: usize = self
            .form_sets
            .iter()
            .flat_map(|e| e.form_set.forms.iter())
            .flat_map(|f| f.questions.iter())
            .filter(|q| q.suppressed)
            .count();

        let stats_str = if zh {
            format!(
                "配置模块: {}  |  表单: {}  |  选项: {}  |  已解锁隐藏项: {}  |  字库: {}",
                self.form_sets.len(),
                total_forms,
                total_q,
                total_hid,
                if self.font.is_loaded() { "TTF 抗锯齿" } else { "ASCII" }
            )
        } else {
            format!(
                "FormSets: {}  |  Forms: {}  |  Options: {}  |  Hidden Unlocked: {}  |  Font: {}",
                self.form_sets.len(),
                total_forms,
                total_q,
                total_hid,
                if self.font.is_loaded() { "TTF" } else { "ASCII" }
            )
        };
        canvas.draw_text_utf8(
            hero.x + scale_u(20, sc),
            hero.y + scale_u(72, sc),
            hero.w.saturating_sub(scale_u(40, sc)),
            &stats_str,
            ok_col,
            f_small,
            &mut self.font,
        );

        // 2. Middle 2x3 Interactive Real Insyde FrontPage Tiles (6 modules)
        let action_h = scale_u(42, sc);
        let grid_y = hero.y + hero.h + gap;
        let grid_h = area.h.saturating_sub(hero.h + action_h + gap * 2);
        let tile_w = (area.w.saturating_sub(gap * 2)) / 3;
        let tile_h = (grid_h.saturating_sub(gap)) / 2;

        let tiles: [(&str, &str, &str, &str, &str, Pixel); 6] = if zh {
            [
                (
                    "01 // CONTINUE",
                    "继续启动系统",
                    "退出当前 BIOS 界面",
                    "交还 BDS 正常引导操作系统",
                    "继续引导 (ESC) >",
                    ok_col,
                ),
                (
                    "02 // BOOT MANAGER",
                    "启动项管理",
                    "读取 NVRAM BootOrder",
                    "一键选择并启动 Boot#### 系统",
                    "打开启动菜单 >",
                    nixie,
                ),
                (
                    "03 // DEVICE MGMT",
                    "设备管理",
                    "PCIe / ReBAR / USB / NVMe",
                    "板级外设与原厂设备子页",
                    "进入设备管理 >",
                    hid_col,
                ),
                (
                    "04 // BOOT FROM FILE",
                    "从文件启动",
                    "浏览本地 FAT / ESP 分区",
                    "直接加载运行任意 .efi 镜像",
                    "浏览 EFI 文件 >",
                    cyan_col,
                ),
                (
                    "05 // SECURE BOOT",
                    "安全启动管理",
                    "管理 Secure Boot 与 TPM",
                    "配置 PK / KEK / db 签名密钥",
                    "配置安全启动 >",
                    crimson_hi,
                ),
                (
                    "06 // SETUP UTILITY",
                    "BIOS 高级设置",
                    "AMD CBS / AOD / PBS 超频",
                    "含 181+ 已解锁隐藏高级选项",
                    "进入完整设置 >",
                    crimson,
                ),
            ]
        } else {
            [
                (
                    "01 // CONTINUE",
                    "Continue Boot",
                    "Exit KURISU BIOS UI",
                    "Return to BDS default OS boot",
                    "Continue (ESC) >",
                    ok_col,
                ),
                (
                    "02 // BOOT MANAGER",
                    "Boot Manager",
                    "Read NVRAM BootOrder",
                    "Launch any Boot#### OS entry",
                    "Open Boot Menu >",
                    nixie,
                ),
                (
                    "03 // DEVICE MGMT",
                    "Device Management",
                    "PCIe / ReBAR / USB / NVMe",
                    "Peripherals & vendor forms",
                    "Manage Devices >",
                    hid_col,
                ),
                (
                    "04 // BOOT FROM FILE",
                    "Boot From File",
                    "Browse FAT / ESP volumes",
                    "Execute any .efi image directly",
                    "Browse EFI Files >",
                    cyan_col,
                ),
                (
                    "05 // SECURE BOOT",
                    "Administer Secure Boot",
                    "Secure Boot mode & TPM",
                    "Manage PK / KEK / db keys",
                    "Configure Security >",
                    crimson_hi,
                ),
                (
                    "06 // SETUP UTILITY",
                    "Setup Utility",
                    "AMD CBS / AOD / PBS tuning",
                    "Full setup + 181+ hidden items",
                    "Open Full Setup >",
                    crimson,
                ),
            ]
        };

        for (i, (tag, title, desc1, desc2, cta, accent_c)) in tiles.iter().enumerate() {
            let col = i % 3;
            let row = i / 3;
            let tr = Rect::new(
                area.x + col * (tile_w + gap),
                grid_y + row * (tile_h + gap),
                tile_w,
                tile_h,
            );
            let sel = i == self.front_cursor;
            let hov = tr.contains(self.mouse_x, self.mouse_y);

            canvas.fill_round_rect_alpha(
                tr.x,
                tr.y,
                tr.w,
                tr.h,
                rad_card,
                if sel || hov { tile_hov } else { tile_bg },
                216,
            );
            canvas.stroke_round_rect_alpha(
                tr.x,
                tr.y,
                tr.w,
                tr.h,
                rad_card,
                if sel || hov { *accent_c } else { border_dim },
                if sel || hov { 245 } else { 155 },
            );
            canvas.fill_round_rect_alpha(
                tr.x,
                tr.y + scale_u(14, sc),
                scale_u(4, sc),
                tr.h.saturating_sub(scale_u(28, sc)),
                2,
                *accent_c,
                255,
            );

            let tx = tr.x + scale_u(16, sc);
            let tw = tr.w.saturating_sub(scale_u(28, sc));
            canvas.draw_text_utf8(tx, tr.y + scale_u(14, sc), tw, tag, *accent_c, f_small, &mut self.font);
            canvas.draw_text_utf8(tx, tr.y + scale_u(40, sc), tw, title, ivory, f_title, &mut self.font);
            canvas.draw_text_utf8(tx, tr.y + scale_u(76, sc), tw, desc1, muted, f_small, &mut self.font);
            canvas.draw_text_utf8(tx, tr.y + scale_u(98, sc), tw, desc2, muted, f_small, &mut self.font);

            let cta_y = tr.y + tr.h.saturating_sub(scale_u(30, sc));
            canvas.draw_text_utf8(
                tx,
                cta_y,
                tw,
                cta,
                if sel || hov { ivory } else { *accent_c },
                f_small,
                &mut self.font,
            );

            self.hit_zones.push((tr, HitAction::FrontTile(i)));
        }

        // 3. Bottom 2 Utility Pill Buttons (Save F10 + Vendor Insyde BIOS F9)
        let act_y = area.y + area.h.saturating_sub(action_h);
        let btn_w = (area.w.saturating_sub(gap)) / 2;
        let acts: [(&str, HitAction, Pixel, Pixel); 2] = if zh {
            [
                ("保存全部配置修改 (RouteConfig / NVRAM · F10)", HitAction::SaveF10, crimson, crimson_hi),
                ("回退进入原厂 Insyde Setup (F9 安全回退)", HitAction::VendorF9, rgb(0x36, 0x1A, 0x0C), nixie),
            ]
        } else {
            [
                ("Save All Changes (RouteConfig / NVRAM · F10)", HitAction::SaveF10, crimson, crimson_hi),
                ("Launch Vendor Insyde Setup (F9 Fallback)", HitAction::VendorF9, rgb(0x36, 0x1A, 0x0C), nixie),
            ]
        };

        for (i, (lbl, act, bg_c, brd_c)) in acts.iter().enumerate() {
            let br = Rect::new(area.x + i * (btn_w + gap), act_y, btn_w, action_h);
            let hov = br.contains(self.mouse_x, self.mouse_y);
            canvas.fill_round_rect_alpha(
                br.x,
                br.y,
                br.w,
                br.h,
                rad_pill,
                if hov { crimson_hi } else { *bg_c },
                235,
            );
            canvas.stroke_round_rect_alpha(br.x, br.y, br.w, br.h, rad_pill, *brd_c, 210);
            let lw = measure_text_width(lbl, f_body, &mut self.font);
            let lx = br.x + br.w.saturating_sub(lw) / 2;
            let ly = br.y + br.h.saturating_sub(f_body as usize) / 2;
            canvas.draw_text_utf8(lx, ly, br.w.saturating_sub(16), lbl, ivory, f_body, &mut self.font);
            self.hit_zones.push((br, *act));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_boot_manager(
        &mut self,
        canvas: &mut Canvas,
        area: Rect,
        sc: f32,
        f_title: u16,
        f_body: u16,
        f_small: u16,
        rad_card: usize,
        rad_pill: usize,
        zh: bool,
    ) {
        let glass_card = rgb(0x16, 0x09, 0x0B);
        let ctrl_bg = rgb(0x2B, 0x14, 0x18);
        let row_hover = rgb(0x38, 0x18, 0x1E);
        let row_sel = rgb(0x4A, 0x1B, 0x24);
        let border_dim = rgb(0x78, 0x3A, 0x42);
        let crimson = rgb(0xD6, 0x32, 0x42);
        let crimson_hi = rgb(0xF0, 0x4A, 0x5A);
        let nixie = rgb(0xFF, 0x9F, 0x2E);
        let ivory = rgb(0xFA, 0xF3, 0xEE);
        let muted = rgb(0xC2, 0xA8, 0xA8);
        let ok_col = rgb(0x6C, 0xE0, 0xA2);

        canvas.fill_round_rect_alpha(area.x, area.y, area.w, area.h, rad_card, glass_card, 216);
        canvas.stroke_round_rect_alpha(area.x, area.y, area.w, area.h, rad_card, crimson_hi, 185);

        let hdr_h = scale_u(48, sc);
        let hdr_title = if zh {
            "启动项管理  //  UEFI Boot Manager (BootOrder)"
        } else {
            "BOOT MANAGER  //  UEFI NVRAM BootOrder"
        };
        canvas.draw_text_utf8(
            area.x + scale_u(18, sc),
            area.y + scale_u(14, sc),
            area.w.saturating_sub(scale_u(160, sc)),
            hdr_title,
            ivory,
            f_title,
            &mut self.font,
        );

        // Refresh button
        let ref_lbl = if zh { "刷新启动项" } else { "Refresh" };
        let ref_lw = measure_text_width(ref_lbl, f_small, &mut self.font);
        let ref_w = ref_lw + scale_u(20, sc);
        let ref_r = Rect::new(
            area.x + area.w.saturating_sub(ref_w + scale_u(16, sc)),
            area.y + scale_u(10, sc),
            ref_w,
            scale_u(28, sc),
        );
        let ref_hov = ref_r.contains(self.mouse_x, self.mouse_y);
        canvas.fill_round_rect_alpha(
            ref_r.x,
            ref_r.y,
            ref_r.w,
            ref_r.h,
            rad_pill,
            if ref_hov { crimson } else { ctrl_bg },
            225,
        );
        canvas.stroke_round_rect_alpha(ref_r.x, ref_r.y, ref_r.w, ref_r.h, rad_pill, border_dim, 170);
        canvas.draw_text_utf8(
            ref_r.x + scale_u(10, sc),
            ref_r.y + scale_u(6, sc),
            ref_lw + 4,
            ref_lbl,
            ivory,
            f_small,
            &mut self.font,
        );
        self.hit_zones.push((ref_r, HitAction::RefreshBoot));

        canvas.fill_rect_alpha(
            area.x + scale_u(14, sc),
            area.y + hdr_h,
            area.w.saturating_sub(scale_u(28, sc)),
            1,
            border_dim,
            140,
        );

        let list_y = area.y + hdr_h + scale_u(12, sc);
        let row_h = scale_u(44, sc);
        let max_rows = area.h.saturating_sub(hdr_h + scale_u(24, sc)) / row_h;
        self.last_boot_rows = max_rows.max(1);

        if self.boot_entries.is_empty() {
            let empty_msg = if zh {
                "未读取到 NVRAM BootOrder 启动项，请点击右上角“刷新启动项”或使用“从文件启动”。"
            } else {
                "No NVRAM BootOrder entries found. Click Refresh or use Boot From File."
            };
            canvas.draw_text_utf8(
                area.x + scale_u(24, sc),
                list_y + scale_u(16, sc),
                area.w.saturating_sub(scale_u(48, sc)),
                empty_msg,
                muted,
                f_body,
                &mut self.font,
            );
            return;
        }

        if self.boot_cursor >= self.boot_entries.len() {
            self.boot_cursor = self.boot_entries.len() - 1;
        }
        let max_boot_scroll = self.boot_entries.len().saturating_sub(max_rows.max(1));
        if self.boot_scroll > max_boot_scroll {
            self.boot_scroll = max_boot_scroll;
        }

        let entries = self.boot_entries.clone();
        for (slot, entry) in entries
            .iter()
            .skip(self.boot_scroll)
            .take(max_rows)
            .enumerate()
        {
            let idx = self.boot_scroll + slot;
            let ry = list_y + slot * row_h;
            let rr = Rect::new(
                area.x + scale_u(16, sc),
                ry,
                area.w.saturating_sub(scale_u(32, sc)),
                row_h.saturating_sub(scale_u(6, sc)),
            );
            let sel = idx == self.boot_cursor;
            let hov = rr.contains(self.mouse_x, self.mouse_y);

            canvas.fill_round_rect_alpha(
                rr.x,
                rr.y,
                rr.w,
                rr.h,
                rad_pill,
                if sel {
                    row_sel
                } else if hov {
                    row_hover
                } else {
                    rgb(0x22, 0x0F, 0x13)
                },
                220,
            );
            canvas.stroke_round_rect_alpha(
                rr.x,
                rr.y,
                rr.w,
                rr.h,
                rad_pill,
                if sel { crimson_hi } else { border_dim },
                if sel { 220 } else { 120 },
            );
            if sel {
                canvas.fill_round_rect_alpha(
                    rr.x,
                    rr.y + scale_u(6, sc),
                    scale_u(4, sc),
                    rr.h.saturating_sub(scale_u(12, sc)),
                    2,
                    nixie,
                    255,
                );
            }

            let tag = format!("Boot{:04X}", entry.id);
            let tag_w = scale_u(92, sc);
            let tag_r = Rect::new(
                rr.x + scale_u(14, sc),
                rr.y + scale_u(7, sc),
                tag_w,
                rr.h.saturating_sub(scale_u(14, sc)),
            );
            canvas.fill_round_rect_alpha(
                tag_r.x,
                tag_r.y,
                tag_r.w,
                tag_r.h,
                rad_pill,
                rgb(0x32, 0x18, 0x0C),
                220,
            );
            canvas.draw_text_utf8(
                tag_r.x + scale_u(10, sc),
                tag_r.y + scale_u(4, sc),
                tag_w.saturating_sub(scale_u(12, sc)),
                &tag,
                nixie,
                f_small,
                &mut self.font,
            );

            let btn_lbl = if zh { "立即启动 >" } else { "Boot Now >" };
            let btn_lw = measure_text_width(btn_lbl, f_small, &mut self.font);
            let btn_w = btn_lw + scale_u(22, sc);
            let btn_r = Rect::new(
                rr.x + rr.w.saturating_sub(btn_w + scale_u(10, sc)),
                rr.y + scale_u(5, sc),
                btn_w,
                rr.h.saturating_sub(scale_u(10, sc)),
            );
            let btn_hov = btn_r.contains(self.mouse_x, self.mouse_y);

            let desc_x = tag_r.x + tag_r.w + scale_u(14, sc);
            let desc_w = btn_r.x.saturating_sub(desc_x + scale_u(14, sc));
            let active_flag = if (entry.attributes & 1) != 0 { "" } else { " [Inactive]" };
            let desc_str = format!("{}{}", entry.description, active_flag);
            canvas.draw_text_utf8(
                desc_x,
                rr.y + scale_u(10, sc),
                desc_w,
                &desc_str,
                if sel || hov { ivory } else { ok_col },
                f_body,
                &mut self.font,
            );

            self.hit_zones.push((rr, HitAction::SelectBoot(idx)));

            canvas.fill_round_rect_alpha(
                btn_r.x,
                btn_r.y,
                btn_r.w,
                btn_r.h,
                rad_pill,
                if btn_hov || sel { crimson } else { ctrl_bg },
                235,
            );
            canvas.stroke_round_rect_alpha(btn_r.x, btn_r.y, btn_r.w, btn_r.h, rad_pill, crimson_hi, 185);
            canvas.draw_text_utf8(
                btn_r.x + scale_u(11, sc),
                btn_r.y + scale_u(5, sc),
                btn_lw + 4,
                btn_lbl,
                ivory,
                f_small,
                &mut self.font,
            );
            self.hit_zones.push((btn_r, HitAction::LaunchBoot(idx)));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_boot_from_file(
        &mut self,
        canvas: &mut Canvas,
        area: Rect,
        sc: f32,
        f_body: u16,
        f_small: u16,
        rad_card: usize,
        rad_pill: usize,
        zh: bool,
    ) {
        let glass_card = rgb(0x16, 0x09, 0x0B);
        let ctrl_bg = rgb(0x2B, 0x14, 0x18);
        let row_hover = rgb(0x38, 0x18, 0x1E);
        let row_sel = rgb(0x4A, 0x1B, 0x24);
        let border_dim = rgb(0x78, 0x3A, 0x42);
        let crimson = rgb(0xD6, 0x32, 0x42);
        let crimson_hi = rgb(0xF0, 0x4A, 0x5A);
        let nixie = rgb(0xFF, 0x9F, 0x2E);
        let ivory = rgb(0xFA, 0xF3, 0xEE);
        let muted = rgb(0xC2, 0xA8, 0xA8);
        let ok_col = rgb(0x6C, 0xE0, 0xA2);
        let cyan_col = rgb(0x66, 0xD2, 0xEE);

        let gap = scale_u(12, sc);
        let left_w = ((area.w * 28) / 100).clamp(scale_u(210, sc), scale_u(320, sc));
        let right_x = area.x + left_w + gap;
        let right_w = area.w.saturating_sub(left_w + gap);

        // Left Pane: FAT/ESP Volumes
        let left_r = Rect::new(area.x, area.y, left_w, area.h);
        self.left_pane_rect = left_r;
        canvas.fill_round_rect_alpha(left_r.x, left_r.y, left_r.w, left_r.h, rad_card, glass_card, 208);
        canvas.stroke_round_rect_alpha(
            left_r.x,
            left_r.y,
            left_r.w,
            left_r.h,
            rad_card,
            if !self.file_focus_right { crimson_hi } else { border_dim },
            185,
        );

        let hdr_h = scale_u(40, sc);
        let vol_hdr = if zh { "存储卷 (FAT/ESP)" } else { "FAT / ESP Volumes" };
        canvas.draw_text_utf8(
            left_r.x + scale_u(12, sc),
            left_r.y + scale_u(11, sc),
            left_r.w.saturating_sub(scale_u(80, sc)),
            vol_hdr,
            nixie,
            f_body,
            &mut self.font,
        );
        let ref_lbl = if zh { "刷新" } else { "Reload" };
        let ref_lw = measure_text_width(ref_lbl, f_small, &mut self.font);
        let ref_r = Rect::new(
            left_r.x + left_r.w.saturating_sub(ref_lw + scale_u(22, sc)),
            left_r.y + scale_u(8, sc),
            ref_lw + scale_u(14, sc),
            scale_u(24, sc),
        );
        canvas.fill_round_rect_alpha(
            ref_r.x,
            ref_r.y,
            ref_r.w,
            ref_r.h,
            rad_pill,
            if ref_r.contains(self.mouse_x, self.mouse_y) { crimson } else { ctrl_bg },
            220,
        );
        canvas.draw_text_utf8(
            ref_r.x + scale_u(7, sc),
            ref_r.y + scale_u(5, sc),
            ref_lw + 4,
            ref_lbl,
            ivory,
            f_small,
            &mut self.font,
        );
        self.hit_zones.push((ref_r, HitAction::RefreshVolumes));

        canvas.fill_rect_alpha(
            left_r.x + scale_u(10, sc),
            left_r.y + hdr_h,
            left_r.w.saturating_sub(scale_u(20, sc)),
            1,
            border_dim,
            135,
        );

        let row_h = line_height_scaled(f_body, sc) + scale_u(4, sc);
        let list_y = left_r.y + hdr_h + scale_u(10, sc);
        let vols = self.volumes.clone();
        for (i, vol) in vols.iter().enumerate() {
            let ry = list_y + i * row_h;
            if ry + row_h > left_r.y + left_r.h - scale_u(8, sc) {
                break;
            }
            let vr = Rect::new(
                left_r.x + scale_u(8, sc),
                ry,
                left_r.w.saturating_sub(scale_u(16, sc)),
                row_h.saturating_sub(scale_u(4, sc)),
            );
            let sel = i == self.vol_cursor;
            let hov = vr.contains(self.mouse_x, self.mouse_y);
            if sel {
                canvas.fill_round_rect_alpha(vr.x, vr.y, vr.w, vr.h, rad_pill, row_sel, 225);
                canvas.fill_round_rect_alpha(
                    vr.x,
                    vr.y + scale_u(4, sc),
                    scale_u(3, sc),
                    vr.h.saturating_sub(scale_u(8, sc)),
                    2,
                    cyan_col,
                    255,
                );
            } else if hov {
                canvas.fill_round_rect_alpha(vr.x, vr.y, vr.w, vr.h, rad_pill, row_hover, 175);
            }
            canvas.draw_text_utf8(
                vr.x + scale_u(12, sc),
                vr.y + scale_u(6, sc),
                vr.w.saturating_sub(scale_u(20, sc)),
                &vol.label,
                if sel || hov { ivory } else { muted },
                f_body,
                &mut self.font,
            );
            self.hit_zones.push((vr, HitAction::SelectVolume(i)));
        }

        // Right Pane: Directory Breadcrumb + Entries
        let right_r = Rect::new(right_x, area.y, right_w, area.h);
        self.right_pane_rect = right_r;
        canvas.fill_round_rect_alpha(right_r.x, right_r.y, right_r.w, right_r.h, rad_card, glass_card, 216);
        canvas.stroke_round_rect_alpha(
            right_r.x,
            right_r.y,
            right_r.w,
            right_r.h,
            rad_card,
            if self.file_focus_right { crimson_hi } else { border_dim },
            185,
        );

        // Up button
        let up_lbl = if zh { "上级 .." } else { "Up .." };
        let up_lw = measure_text_width(up_lbl, f_small, &mut self.font);
        let up_r = Rect::new(
            right_r.x + right_r.w.saturating_sub(up_lw + scale_u(24, sc)),
            right_r.y + scale_u(8, sc),
            up_lw + scale_u(16, sc),
            scale_u(24, sc),
        );
        canvas.fill_round_rect_alpha(
            up_r.x,
            up_r.y,
            up_r.w,
            up_r.h,
            rad_pill,
            if up_r.contains(self.mouse_x, self.mouse_y) { crimson } else { ctrl_bg },
            220,
        );
        canvas.draw_text_utf8(
            up_r.x + scale_u(8, sc),
            up_r.y + scale_u(5, sc),
            up_lw + 4,
            up_lbl,
            ivory,
            f_small,
            &mut self.font,
        );
        self.hit_zones.push((up_r, HitAction::DirUp));

        // Clickable Path Breadcrumb
        let mut bx = right_r.x + scale_u(14, sc);
        let by = right_r.y + scale_u(10, sc);
        let root_lbl = match self.volumes.get(self.vol_cursor) {
            Some(v) => format!("FS{}:\\", v.index),
            None => String::from("\\"),
        };
        let rw = measure_text_width(&root_lbl, f_body, &mut self.font);
        let root_r = Rect::new(bx, by, rw + scale_u(6, sc), scale_u(22, sc));
        canvas.draw_text_utf8(bx, by, rw + 4, &root_lbl, cyan_col, f_body, &mut self.font);
        self.hit_zones.push((root_r, HitAction::DirBreadcrumb(0)));
        bx += rw + scale_u(4, sc);

        let parts = self.cur_dir_parts.clone();
        for (pi, part) in parts.iter().enumerate() {
            let sep = " > ";
            let sw = measure_text_width(sep, f_body, &mut self.font);
            canvas.draw_text_utf8(bx, by, sw + 4, sep, border_dim, f_body, &mut self.font);
            bx += sw;
            let avail = up_r.x.saturating_sub(bx + scale_u(8, sc));
            if avail < scale_u(24, sc) {
                break;
            }
            let pw = measure_text_width(part, f_body, &mut self.font).min(avail);
            let pr = Rect::new(bx, by, pw + 4, scale_u(22, sc));
            let is_last = pi + 1 == parts.len();
            canvas.draw_text_utf8(
                bx,
                by,
                avail,
                part,
                if is_last { nixie } else { ivory },
                f_body,
                &mut self.font,
            );
            if !is_last {
                self.hit_zones.push((pr, HitAction::DirBreadcrumb(pi + 1)));
            }
            bx += pw + scale_u(4, sc);
        }

        canvas.fill_rect_alpha(
            right_r.x + scale_u(10, sc),
            right_r.y + hdr_h,
            right_r.w.saturating_sub(scale_u(20, sc)),
            1,
            border_dim,
            135,
        );

        let max_rows = right_r.h.saturating_sub(hdr_h + scale_u(20, sc)) / row_h;
        self.last_file_rows = max_rows.max(1);
        if self.fs_entries.is_empty() {
            let empty_msg = if zh {
                "当前目录为空。"
            } else {
                "Directory is empty."
            };
            canvas.draw_text_utf8(
                right_r.x + scale_u(18, sc),
                list_y + scale_u(10, sc),
                right_r.w.saturating_sub(scale_u(36, sc)),
                empty_msg,
                muted,
                f_body,
                &mut self.font,
            );
            return;
        }

        if self.file_cursor >= self.fs_entries.len() {
            self.file_cursor = self.fs_entries.len() - 1;
        }
        let max_file_scroll = self.fs_entries.len().saturating_sub(max_rows.max(1));
        if self.file_scroll > max_file_scroll {
            self.file_scroll = max_file_scroll;
        }

        let entries = self.fs_entries.clone();
        for (slot, item) in entries
            .iter()
            .skip(self.file_scroll)
            .take(max_rows)
            .enumerate()
        {
            let idx = self.file_scroll + slot;
            let ry = list_y + slot * row_h;
            let rr = Rect::new(
                right_r.x + scale_u(10, sc),
                ry,
                right_r.w.saturating_sub(scale_u(20, sc)),
                row_h.saturating_sub(scale_u(4, sc)),
            );
            let sel = self.file_focus_right && idx == self.file_cursor;
            let hov = rr.contains(self.mouse_x, self.mouse_y);

            if sel {
                canvas.fill_round_rect_alpha(rr.x, rr.y, rr.w, rr.h, rad_pill, row_sel, 225);
                canvas.fill_round_rect_alpha(
                    rr.x,
                    rr.y + scale_u(4, sc),
                    scale_u(3, sc),
                    rr.h.saturating_sub(scale_u(8, sc)),
                    2,
                    crimson_hi,
                    255,
                );
            } else if hov {
                canvas.fill_round_rect_alpha(rr.x, rr.y, rr.w, rr.h, rad_pill, row_hover, 175);
            }

            let is_efi = item.is_efi();
            let (badge, b_col) = if item.is_dir {
                ("[DIR]", nixie)
            } else if is_efi {
                ("[EFI]", ok_col)
            } else {
                ("[FILE]", muted)
            };

            let badge_w = scale_u(56, sc);
            canvas.draw_text_utf8(
                rr.x + scale_u(10, sc),
                rr.y + scale_u(6, sc),
                badge_w,
                badge,
                b_col,
                f_small,
                &mut self.font,
            );

            let act_w = scale_u(108, sc);
            let name_x = rr.x + scale_u(14, sc) + badge_w;
            let name_w = rr.w.saturating_sub(badge_w + act_w + scale_u(28, sc));
            let name_col = if item.is_dir {
                ivory
            } else if is_efi {
                ok_col
            } else {
                muted
            };
            canvas.draw_text_utf8(
                name_x,
                rr.y + scale_u(5, sc),
                name_w,
                &item.name,
                name_col,
                f_body,
                &mut self.font,
            );

            if item.is_dir || is_efi {
                self.hit_zones.push((rr, HitAction::ActivateFile(idx)));
                let btn_lbl = if item.is_dir {
                    if zh { "打开 >" } else { "Open >" }
                } else if zh {
                    "运行 EFI >"
                } else {
                    "Run EFI >"
                };
                let blw = measure_text_width(btn_lbl, f_small, &mut self.font);
                let bw_b = blw + scale_u(16, sc);
                let br = Rect::new(
                    rr.x + rr.w.saturating_sub(bw_b + scale_u(8, sc)),
                    rr.y + scale_u(3, sc),
                    bw_b,
                    rr.h.saturating_sub(scale_u(6, sc)),
                );
                canvas.fill_round_rect_alpha(
                    br.x,
                    br.y,
                    br.w,
                    br.h,
                    rad_pill,
                    if is_efi { crimson } else { ctrl_bg },
                    220,
                );
                canvas.draw_text_utf8(
                    br.x + scale_u(8, sc),
                    br.y + scale_u(4, sc),
                    blw + 4,
                    btn_lbl,
                    ivory,
                    f_small,
                    &mut self.font,
                );
            } else {
                self.hit_zones.push((rr, HitAction::SelectFile(idx)));
                let kb = (item.size + 1023) / 1024;
                let sz_str = format!("{} KB", kb);
                let slw = measure_text_width(&sz_str, f_small, &mut self.font);
                canvas.draw_text_utf8(
                    rr.x + rr.w.saturating_sub(slw + scale_u(12, sc)),
                    rr.y + scale_u(6, sc),
                    slw + 4,
                    &sz_str,
                    muted,
                    f_small,
                    &mut self.font,
                );
            }
        }
    }
}
