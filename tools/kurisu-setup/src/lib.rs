#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod bg;
pub mod boot_types;
pub mod canvas;
pub mod category;
pub mod config_resp;
pub mod font;
pub mod hii_pkg;
pub mod ifr;
pub mod override_pack;
pub mod ttf;
pub mod ui_core;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use std::path::PathBuf;

    fn scan_embedded_hii(raw: &[u8]) -> (Vec<ifr::FormSet>, hii_pkg::StringTable) {
        let mut form_sets = Vec::new();
        let mut strings = hii_pkg::StringTable::default();

        // Scan EFI_HII_PACKAGE_FORMS: 4B header (type 0x02) + OP_FORM_SET (0x0E)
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

        // Scan EFI_HII_PACKAGE_STRINGS (en-US and zh-CN)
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

        (form_sets, strings)
    }

    #[test]
    fn parse_real_amd_cbs_firmware_ffs() {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("../../src/FV01/326_T07_CbsSetupDxeRPL_2848a12f-3f86-47c7-81d8-d3fd47b205b2.ffs");
        if !p.exists() {
            return;
        }
        let raw = std::fs::read(&p).expect("read CbsSetupDxeRPL.ffs");
        let (form_sets, strings) = scan_embedded_hii(&raw);

        assert!(!form_sets.is_empty(), "expected at least 1 FormSet in CBS");
        let fs = &form_sets[0];
        let title = strings.get("en-US", fs.title_id).unwrap_or("");
        let cat = category::classify_form_set(fs, &strings);

        let total_q: usize = fs.forms.iter().map(|f| f.questions.len()).sum();
        let suppressed_q: usize = fs
            .forms
            .iter()
            .flat_map(|f| f.questions.iter())
            .filter(|q| q.suppressed)
            .count();

        println!(
            "[CBS] title={:?} guid={} cat={:?} varstores={} forms={} questions={} suppressed={} langs={:?}",
            title,
            fs.guid.format_lower(),
            cat,
            fs.var_stores.len(),
            fs.forms.len(),
            total_q,
            suppressed_q,
            strings.language_list()
        );

        assert_eq!(cat, category::CategoryId::PerformanceAmd);
        assert!(fs.forms.len() >= 10, "expected many CBS forms");
        assert!(total_q >= 50, "expected many CBS questions");
        assert!(!fs.var_stores.is_empty(), "expected CBS VarStore");
    }

    #[test]
    fn parse_real_insyde_setup_utility_ffs() {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("../../src/FV01/177_T07_SetupUtility_fe3542fe-c1d3-4ef8-657c-8048606ff670.ffs");
        if !p.exists() {
            return;
        }
        let raw = std::fs::read(&p).expect("read SetupUtility.ffs");
        let (form_sets, strings) = scan_embedded_hii(&raw);

        println!(
            "[SetupUtility] form_sets={} langs={:?}",
            form_sets.len(),
            strings.language_list()
        );
        for fs in &form_sets {
            let title_en = strings.get("en-US", fs.title_id).unwrap_or("(none)");
            let title_zh = strings.get("zh-CN", fs.title_id).unwrap_or("(none)");
            let total_q: usize = fs.forms.iter().map(|f| f.questions.len()).sum();
            println!(
                "  FormSet guid={} en={:?} zh={:?} cat={:?} forms={} questions={} varstores={}",
                fs.guid.format_lower(),
                title_en,
                title_zh,
                category::classify_form_set(fs, &strings),
                fs.forms.len(),
                total_q,
                fs.var_stores.len()
            );
        }

        assert!(form_sets.len() >= 3, "expected multiple SetupUtility FormSets");
        assert!(strings.langs.contains_key("en-US"));
        assert!(strings.langs.contains_key("zh-CN"));
    }

    #[test]
    fn parse_assets_lang_zh_override_pack() {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("assets/lang-zh.txt");
        let text = std::fs::read_to_string(&p).expect("read assets/lang-zh.txt");
        let pack = override_pack::OverridePack::parse(&text);
        println!(
            "[OverridePack] entries={} guid_cats={}",
            pack.entry_count(),
            pack.guid_category.len()
        );
        assert!(pack.entry_count() >= 30);
        assert_eq!(
            pack.translate_text("AMD CBS"),
            Some("AMD 平台高级配置 (CBS)")
        );
        assert_eq!(
            pack.translate_text("precision boost overdrive"),
            Some("精准频率提升超频 (PBO)")
        );
        assert_eq!(
            pack.guid_category.get("c03209ed-5f4b-4631-bd03-8ed627cd9daf"),
            Some(&category::CategoryId::PerformanceAmd)
        );
    }

    #[test]
    fn rasterize_real_firmware_ttf_glyphs() {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("../../src/FV01/138_T02_2132d258_2132d258-dcb6-42e9-a243-064a9568d512.ffs");
        if !p.exists() {
            return;
        }
        let raw = std::fs::read(&p).expect("read 2132d258.ffs");
        let ttf_off = 28 + 0x4500;
        assert!(raw.len() > ttf_off + 64);
        let ttf_bytes = raw[ttf_off..].to_vec();

        let mut engine = ttf::FontEngine::from_ttf_bytes(ttf_bytes)
            .expect("parse embedded MI LANTING TTF");
        assert!(engine.is_loaded());

        let g_a = engine.rasterize('A', 18).expect("rasterize 'A'");
        assert!(g_a.width > 0 && g_a.height > 0);
        assert!(g_a.alpha.iter().any(|&a| a > 128), "expected opaque pixels for 'A'");
        println!(
            "[TTF Firmware MI LANTING] 'A' -> {}x{}, adv={}, nonzero_px={}",
            g_a.width,
            g_a.height,
            g_a.advance,
            g_a.alpha.iter().filter(|&&a| a > 0).count()
        );

        // Also test a CJK glyph if Windows SimHei TTF exists locally
        let simhei = PathBuf::from(r"C:\Windows\Fonts\simhei.ttf");
        if simhei.exists() {
            let bytes = std::fs::read(&simhei).expect("read simhei.ttf");
            let mut zh_engine =
                ttf::FontEngine::from_ttf_bytes(bytes).expect("parse simhei.ttf");
            let g_zh = zh_engine.rasterize('中', 18).expect("rasterize '中'");
            assert!(g_zh.width > 0 && g_zh.height > 0);
            assert!(g_zh.alpha.iter().any(|&a| a > 128));
            println!(
                "[TTF SimHei] '中' -> {}x{}, adv={}, nonzero_px={}",
                g_zh.width,
                g_zh.height,
                g_zh.advance,
                g_zh.alpha.iter().filter(|&&a| a > 0).count()
            );
        }
    }

    #[test]
    fn config_resp_uefi_spec_roundtrip() {
        // Test GUID memory bytes (little-endian Data1/2/3 + raw Data4)
        let guid = hii_pkg::RawGuid([
            0xf4, 0x27, 0x4a, 0xa0, 0x00, 0xdf, 0x42, 0x4d, 0xb5, 0x52, 0x39, 0x51, 0x13, 0x02,
            0x11, 0x3d,
        ]);
        assert_eq!(
            config_resp::encode_guid_hex(guid),
            "f4274aa000df424db55239511302113d"
        );
        assert_eq!(
            config_resp::encode_name_hex("Setup"),
            "00530065007400750070"
        );
        // Little-endian buffer [0x34, 0x12, 0x00, 0xAB] -> MSB-first "ab001234"
        let le = [0x34u8, 0x12, 0x00, 0xAB];
        assert_eq!(config_resp::encode_value_msb_hex(&le), "ab001234");
        let dp = [0x01u8, 0x04, 0x14, 0x00, 0x7f, 0xff, 0x04, 0x00];
        let resp = config_resp::build_config_resp(guid, "Setup", &dp, 0x10, &le);
        assert!(resp.contains("PATH=010414007fff0400"));
        assert!(resp.contains("OFFSET=10&WIDTH=4&VALUE=ab001234"));
        let decoded = config_resp::decode_value_msb_hex(&resp, 4).expect("decode VALUE");
        assert_eq!(decoded, le);
    }

    #[test]
    fn hidpi_auto_scale_targets() {
        assert!((canvas::auto_scale_for_resolution(1024, 768) - 0.75).abs() < 0.01);
        assert!((canvas::auto_scale_for_resolution(1280, 720) - 1.0).abs() < 0.01);
        assert!((canvas::auto_scale_for_resolution(1920, 1080) - 1.5).abs() < 0.01);
        assert!((canvas::auto_scale_for_resolution(2560, 1600) - 2.0).abs() < 0.01);
        assert!((canvas::auto_scale_for_resolution(3840, 2160) - 3.0).abs() < 0.01);
    }

    #[test]
    fn parse_efi_load_option_valid() {
        // Attributes=1 (LOAD_OPTION_ACTIVE), FilePathListLength=4, Description="Win11\0", DP=[0x7F,0xFF,0x04,0x00], Opt=[0xAA,0xBB]
        let mut raw = Vec::new();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&4u16.to_le_bytes());
        for ch in "Win11\0".encode_utf16() {
            raw.extend_from_slice(&ch.to_le_bytes());
        }
        raw.extend_from_slice(&[0x7F, 0xFF, 0x04, 0x00]);
        raw.extend_from_slice(&[0xAA, 0xBB]);

        let entry = boot_types::parse_efi_load_option(0x0001, &raw).expect("parse EFI_LOAD_OPTION");
        assert_eq!(entry.id, 0x0001);
        assert_eq!(entry.attributes, 1);
        assert_eq!(entry.description, "Win11");
        assert_eq!(entry.device_path, vec![0x7F, 0xFF, 0x04, 0x00]);
        assert_eq!(entry.optional_data, vec![0xAA, 0xBB]);
    }

    #[derive(Default)]
    struct TestConfig {
        vals: alloc::collections::BTreeMap<u16, u64>,
        dirty: alloc::collections::BTreeSet<u16>,
    }

    impl ui_core::ConfigBackend for TestConfig {
        fn read_value(&mut self, _fs: &ifr::FormSet, _dp: &[u8], q: &ifr::Question) -> Option<u64> {
            Some(*self.vals.get(&q.question_id).unwrap_or(&10))
        }

        fn write_value(
            &mut self,
            _fs: &ifr::FormSet,
            _dp: &[u8],
            q: &ifr::Question,
            value: u64,
        ) -> bool {
            self.vals.insert(q.question_id, value);
            self.dirty.insert(q.question_id);
            true
        }

        fn is_modified(&self, _fs: &ifr::FormSet, q: &ifr::Question) -> bool {
            self.dirty.contains(&q.question_id)
        }

        fn dirty_store_count(&self) -> usize {
            self.dirty.len()
        }

        fn discard_all(&mut self) {
            self.dirty.clear();
        }

        fn commit_all(&mut self) -> ui_core::CommitSummary {
            let n = self.dirty.len();
            self.dirty.clear();
            ui_core::CommitSummary {
                routed: n,
                nvram_fallback: 0,
                failed: 0,
                last_err: 0,
            }
        }
    }

    #[derive(Default)]
    struct TestBoot {
        entries: Vec<boot_types::BootEntry>,
    }

    impl boot_types::BootBackend for TestBoot {
        fn list_boot_entries(&mut self) -> Vec<boot_types::BootEntry> {
            self.entries.clone()
        }

        fn boot_entry(&mut self, _entry: &boot_types::BootEntry) -> Result<(), u64> {
            Ok(())
        }

        fn list_volumes(&mut self) -> Vec<boot_types::FsVolume> {
            Vec::new()
        }

        fn list_dir(&mut self, _vol_idx: usize, _path: &str) -> Result<Vec<boot_types::FsEntry>, u64> {
            Ok(Vec::new())
        }

        fn boot_efi_file(&mut self, _vol_idx: usize, _full_path: &str) -> Result<(), u64> {
            Ok(())
        }

        fn launch_vendor_formset(&mut self, _formset_guid: hii_pkg::RawGuid) -> Result<(), u64> {
            Ok(())
        }
    }

    fn make_test_app(questions: Vec<ifr::Question>, boot_entries: Vec<boot_types::BootEntry>) -> ui_core::UiCore<TestConfig, TestBoot> {
        let mut strings = hii_pkg::StringTable::default();
        let mut en = alloc::collections::BTreeMap::new();
        en.insert(1, alloc::string::String::from("Test FormSet"));
        en.insert(2, alloc::string::String::from("Main Form"));
        en.insert(3, alloc::string::String::from("Item"));
        strings.langs.insert(alloc::string::String::from("en-US"), en);

        let form_set = ifr::FormSet {
            guid: hii_pkg::RawGuid([1; 16]),
            title_id: 1,
            help_id: 0,
            var_stores: Vec::new(),
            forms: vec![ifr::Form {
                form_id: 1,
                title_id: 2,
                suppressed: false,
                questions,
            }],
        };

        let entry = category::FormSetEntry {
            form_set,
            strings,
            category: category::CategoryId::PerformanceAmd,
            device_path: Vec::new(),
        };

        let mut app = ui_core::UiCore::new(
            vec![entry],
            TestConfig::default(),
            TestBoot { entries: boot_entries },
            ttf::FontEngine::empty(),
            override_pack::OverridePack::default(),
        );
        app.open_category(1);
        app.focus = ui_core::FocusPane::Items;
        app
    }

    #[test]
    fn numeric_edit_decimal_and_hex_and_grayout() {
        let qs = vec![
            ifr::Question {
                prompt_id: 3,
                help_id: 0,
                question_id: 1,
                var_store_id: 1,
                var_offset: 0,
                suppressed: false,
                grayout: false,
                kind: ifr::QuestionKind::Numeric {
                    size: ifr::ValueSize::U16,
                    min: 5,
                    max: 100,
                    step: 1,
                    hex: false,
                },
            },
            ifr::Question {
                prompt_id: 3,
                help_id: 0,
                question_id: 2,
                var_store_id: 1,
                var_offset: 2,
                suppressed: false,
                grayout: false,
                kind: ifr::QuestionKind::Numeric {
                    size: ifr::ValueSize::U16,
                    min: 0,
                    max: 0xFF,
                    step: 1,
                    hex: true,
                },
            },
            ifr::Question {
                prompt_id: 3,
                help_id: 0,
                question_id: 3,
                var_store_id: 1,
                var_offset: 4,
                suppressed: false,
                grayout: true,
                kind: ifr::QuestionKind::Numeric {
                    size: ifr::ValueSize::U8,
                    min: 0,
                    max: 50,
                    step: 1,
                    hex: false,
                },
            },
        ];

        let mut app = make_test_app(qs, Vec::new());

        assert!(app.handle_numeric_char('2'));
        assert!(app.is_editing_numeric());
        app.handle_numeric_char('5');
        app.handle_numeric_char('\x08');
        app.handle_numeric_char('0');
        let scale_before = app.ui_scale;
        app.move_down();
        app.adjust_scale(0.5);
        assert_eq!(app.item_cursor, 0);
        assert_eq!(app.ui_scale, scale_before);
        app.activate_enter();
        assert!(!app.is_editing_numeric());
        assert_eq!(app.config.vals.get(&1), Some(&20));

        app.activate_enter();
        assert!(app.is_editing_numeric());
        app.handle_numeric_char('9');
        app.handle_numeric_char('9');
        app.handle_numeric_char('9');
        app.activate_enter();
        assert_eq!(app.config.vals.get(&1), Some(&100));

        app.activate_enter();
        app.handle_numeric_char('7');
        assert!(!app.handle_escape());
        assert!(!app.is_editing_numeric());
        assert_eq!(app.config.vals.get(&1), Some(&100));

        app.move_down();
        assert_eq!(app.item_cursor, 1);
        assert!(app.handle_numeric_char('a'));
        app.handle_numeric_char('f');
        app.activate_enter();
        assert_eq!(app.config.vals.get(&2), Some(&0xAF));

        app.move_down();
        assert_eq!(app.item_cursor, 2);
        app.adjust_selected_item(1);
        assert!(!app.begin_numeric_edit(2, None));
        assert_eq!(app.config.vals.get(&3), None);
    }

    #[test]
    fn scroll_wheel_decoupled_from_cursor_and_dropdown_scroll() {
        let mut qs = Vec::new();
        let opts: Vec<ifr::OneOfOption> = (0..12)
            .map(|i| ifr::OneOfOption {
                option_str_id: 3,
                flags: 0,
                value: i as u64,
            })
            .collect();
        qs.push(ifr::Question {
            prompt_id: 3,
            help_id: 0,
            question_id: 1,
            var_store_id: 1,
            var_offset: 0,
            suppressed: false,
            grayout: false,
            kind: ifr::QuestionKind::OneOf {
                size: ifr::ValueSize::U8,
                options: opts,
            },
        });
        for i in 2..=30 {
            qs.push(ifr::Question {
                prompt_id: 3,
                help_id: 0,
                question_id: i,
                var_store_id: 1,
                var_offset: i,
                suppressed: false,
                grayout: false,
                kind: ifr::QuestionKind::CheckBox,
            });
        }
        let boots: Vec<boot_types::BootEntry> = (0..25)
            .map(|i| boot_types::BootEntry {
                id: i as u16,
                attributes: 1,
                description: alloc::format!("Boot {}", i),
                device_path: Vec::new(),
                optional_data: Vec::new(),
            })
            .collect();

        let mut app = make_test_app(qs, boots);
        let mut canvas = canvas::Canvas::new(1280, 720, canvas::rgb(0, 0, 0));
        app.render_to_canvas(&mut canvas);

        app.mouse_x = 600;
        app.mouse_y = 300;
        app.on_mouse_scroll(-3);
        assert_eq!(app.item_cursor, 0);
        assert_eq!(app.item_scroll, 3);
        app.render_to_canvas(&mut canvas);
        assert_eq!(app.item_scroll, 3);

        app.move_down();
        assert_eq!(app.item_cursor, 1);
        assert_eq!(app.item_scroll, 1);

        app.item_cursor = 0;
        app.open_dropdown_for_vis(0);
        let dd_init = app.dropdown.as_ref().expect("dropdown open");
        assert_eq!(dd_init.cursor, 10);
        assert_eq!(dd_init.scroll, 3);
        for _ in 0..10 {
            app.move_up();
        }
        let dd_top = app.dropdown.as_ref().expect("dropdown open");
        assert_eq!(dd_top.cursor, 0);
        assert_eq!(dd_top.scroll, 0);
        for _ in 0..9 {
            app.move_down();
        }
        let dd = app.dropdown.as_ref().expect("dropdown open");
        assert_eq!(dd.cursor, 9);
        assert_eq!(dd.scroll, 2);
        app.dropdown = None;

        app.open_boot_manager();
        app.render_to_canvas(&mut canvas);
        app.on_mouse_scroll(-2);
        assert_eq!(app.boot_cursor, 0);
        assert_eq!(app.boot_scroll, 2);
        app.render_to_canvas(&mut canvas);
        assert_eq!(app.boot_scroll, 2);
    }

    #[test]
    fn mouse_double_click_confirm_discard_exit() {
        use ui_core::ConfigBackend;
        let qs = vec![ifr::Question {
            prompt_id: 3,
            help_id: 0,
            question_id: 1,
            var_store_id: 1,
            var_offset: 0,
            suppressed: false,
            grayout: false,
            kind: ifr::QuestionKind::CheckBox,
        }];
        let mut app = make_test_app(qs, Vec::new());
        app.adjust_selected_item(1);
        assert_eq!(app.config.dirty_store_count(), 1);

        app.view_mode = ui_core::ViewMode::FrontPage;
        let mut canvas = canvas::Canvas::new(1280, 720, canvas::rgb(0, 0, 0));
        app.render_to_canvas(&mut canvas);

        let exit_x = 1230;
        let exit_y = 688;
        assert_eq!(app.on_mouse_down(exit_x, exit_y), ui_core::UiEvent::None);
        assert!(app.confirm_discard_exit);
        assert_eq!(app.on_mouse_down(exit_x, exit_y), ui_core::UiEvent::RequestExit);
        assert_eq!(app.config.dirty_store_count(), 0);
    }

    #[test]
    fn static_embedded_font_loads_cjk() {
        static FONT_BYTES: &[u8] = include_bytes!("../dist/kurisu-font-subset.ttf");
        let mut engine = ttf::FontEngine::from_static_ttf(FONT_BYTES).expect("load static font");
        assert!(engine.is_loaded());
        let g = engine.rasterize('中', 18).expect("rasterize CJK glyph");
        assert!(g.width > 0 && g.height > 0);
    }
}
