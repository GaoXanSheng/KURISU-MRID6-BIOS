//! External UTF-8 language translation & virtual category override pack parser.
//!
//! File format (`assets/lang-zh.txt`, packaged as `KURISU_LANG_FFS_GUID` FREEFORM RAW FFS):
//! ```text
//! # Comments start with '#'
//! [translate]
//! Exact English Text = 中文翻译
//! c03209ed-5f4b-4631-bd03-8ed627cd9daf:0x0001 = 按 FormSetGuid:QuestionId 精确覆盖
//!
//! [category]
//! c03209ed-5f4b-4631-bd03-8ed627cd9daf = performance
//! keyword_match = devices
//! ```

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::category::CategoryId;
use crate::hii_pkg::RawGuid;

#[derive(Clone, Default, Debug)]
pub struct OverridePack {
    /// Exact `(formset_guid_lower, question_id)` -> translated text
    pub exact_question: BTreeMap<(String, u16), String>,
    /// Normalized lowercase English text -> translated text
    pub text_map: BTreeMap<String, String>,
    /// FormSet GUID (lowercase) -> forced CategoryId
    pub guid_category: BTreeMap<String, CategoryId>,
    /// Lowercase title substring -> forced CategoryId
    pub keyword_category: Vec<(String, CategoryId)>,
}

impl OverridePack {
    pub fn parse(input: &str) -> Self {
        let mut pack = Self::default();
        let mut section = "";

        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1];
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if key.is_empty() || val.is_empty() {
                continue;
            }

            match section {
                "translate" | "" => {
                    if let Some((g, qid)) = parse_guid_qid(key) {
                        pack.exact_question.insert((g, qid), val.to_string());
                    } else {
                        pack.text_map.insert(to_lower_ascii(key), val.to_string());
                    }
                }
                "category" => {
                    if let Some(cat) = parse_category_id(val) {
                        let kl = to_lower_ascii(key);
                        if is_guid_str(&kl) {
                            pack.guid_category.insert(kl, cat);
                        } else {
                            pack.keyword_category.push((kl, cat));
                        }
                    }
                }
                _ => {}
            }
        }

        pack
    }

    pub fn entry_count(&self) -> usize {
        self.exact_question.len() + self.text_map.len()
    }

    pub fn translate_question(&self, fs_guid: RawGuid, question_id: u16) -> Option<&str> {
        if question_id == 0 || self.exact_question.is_empty() {
            return None;
        }
        let g = fs_guid.format_lower();
        self.exact_question.get(&(g, question_id)).map(|s| s.as_str())
    }

    pub fn translate_text(&self, en_text: &str) -> Option<&str> {
        if en_text.is_empty() || self.text_map.is_empty() {
            return None;
        }
        let key = to_lower_ascii(en_text.trim());
        self.text_map.get(&key).map(|s| s.as_str())
    }

    pub fn override_category(&self, fs_guid: RawGuid, en_title: &str) -> Option<CategoryId> {
        let g = fs_guid.format_lower();
        if let Some(&cat) = self.guid_category.get(&g) {
            return Some(cat);
        }
        if !self.keyword_category.is_empty() && !en_title.is_empty() {
            let tl = to_lower_ascii(en_title);
            for (kw, cat) in &self.keyword_category {
                if tl.contains(kw.as_str()) {
                    return Some(*cat);
                }
            }
        }
        None
    }
}

fn parse_guid_qid(s: &str) -> Option<(String, u16)> {
    let (g, q) = s.split_once(':')?;
    let gl = to_lower_ascii(g.trim());
    if !is_guid_str(&gl) {
        return None;
    }
    let q_str = q.trim();
    let qid = if let Some(hex) = q_str.strip_prefix("0x").or_else(|| q_str.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).ok()?
    } else {
        q_str.parse::<u16>().ok()?
    };
    Some((gl, qid))
}

fn is_guid_str(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b[8] == b'-' && b[13] == b'-' && b[18] == b'-' && b[23] == b'-'
}

fn parse_category_id(s: &str) -> Option<CategoryId> {
    match to_lower_ascii(s).as_str() {
        "overview" | "main" => Some(CategoryId::Overview),
        "performance" | "amd" | "perf" => Some(CategoryId::PerformanceAmd),
        "devices" | "io" | "device" => Some(CategoryId::DevicesIo),
        "boot" | "security" | "boot_security" => Some(CategoryId::BootSecurity),
        "raw" | "all" => Some(CategoryId::AllRaw),
        _ => None,
    }
}

fn to_lower_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}
