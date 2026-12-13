//! Virtual category engine for reorganizing scattered HII FormSets into clean groups.

use alloc::string::String;
use alloc::vec::Vec;

use crate::hii_pkg::StringTable;
use crate::ifr::FormSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CategoryId {
    Overview = 0,
    PerformanceAmd = 1,
    DevicesIo = 2,
    BootSecurity = 3,
    AllRaw = 4,
}

pub const ALL_CATEGORIES: [CategoryId; 5] = [
    CategoryId::Overview,
    CategoryId::PerformanceAmd,
    CategoryId::DevicesIo,
    CategoryId::BootSecurity,
    CategoryId::AllRaw,
];

impl CategoryId {
    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::PerformanceAmd => "Performance & AMD",
            Self::DevicesIo => "Devices & I/O",
            Self::BootSecurity => "Boot & Security",
            Self::AllRaw => "All Raw FormSets",
        }
    }

    pub fn label_localized(self, zh: bool) -> &'static str {
        if !zh {
            return self.label();
        }
        match self {
            Self::Overview => "概览",
            Self::PerformanceAmd => "性能与 AMD",
            Self::DevicesIo => "设备与 I/O",
            Self::BootSecurity => "启动与安全",
            Self::AllRaw => "全部原始项",
        }
    }
}

/// Complete parsed HII FormSet bundle paired with its StringTable and Driver DevicePath.
#[derive(Clone, Debug)]
pub struct FormSetEntry {
    pub form_set: FormSet,
    pub strings: StringTable,
    pub category: CategoryId,
    pub device_path: Vec<u8>,
}

impl FormSetEntry {
    pub fn title<'a>(&'a self, lang: &str) -> &'a str {
        self.strings
            .get(lang, self.form_set.title_id)
            .unwrap_or("(Untitled FormSet)")
    }
}

/// Classifies a FormSet into a virtual category using optional external overrides first,
/// then built-in GUID and title heuristics.
pub fn classify_with_overrides(
    fs: &FormSet,
    strings: &StringTable,
    overrides: Option<&crate::override_pack::OverridePack>,
) -> CategoryId {
    let en_title = strings.get("en-US", fs.title_id).unwrap_or("");
    if let Some(pack) = overrides {
        if let Some(cat) = pack.override_category(fs.guid, en_title) {
            return cat;
        }
    }
    classify_form_set(fs, strings)
}

/// Classifies a FormSet into a virtual category using its GUID and English/localized title.
pub fn classify_form_set(fs: &FormSet, strings: &StringTable) -> CategoryId {
    let guid_str = fs.guid.format_lower();
    let title = strings
        .get("en-US", fs.title_id)
        .or_else(|| strings.get("zh-CN", fs.title_id))
        .unwrap_or("");
    let t = to_lower_ascii(title);

    // 1. Performance & AMD (CBS / AOD / PBS / Overclocking / Power)
    if t.contains("amd cbs")
        || t.contains("amd overclock")
        || t.contains("amd pbs")
        || t.contains("aod")
        || t.contains("cbs")
        || t.contains("power")
        || t.contains("advanced")
        || t.contains("cpu")
        || t.contains("memory")
        || guid_str == "b04535e3-3004-4946-9eb7-149428983053" // AMD CBS
        || guid_str == "442ba91e-b0a8-499f-94f7-2e922c9aae0d" // AMD AOD
        || guid_str == "bbb77cb9-762d-436c-ac40-8ee4901c3446" // AMD PBS
    {
        return CategoryId::PerformanceAmd;
    }

    // 2. Boot & Security
    if t.contains("boot")
        || t.contains("security")
        || t.contains("secure boot")
        || t.contains("password")
        || t.contains("tpm")
        || t.contains("tcg")
    {
        return CategoryId::BootSecurity;
    }

    // 3. Devices & I/O
    if t.contains("device")
        || t.contains("network")
        || t.contains("ip4")
        || t.contains("ip6")
        || t.contains("raid")
        || t.contains("sata")
        || t.contains("nvme")
        || t.contains("usb")
        || t.contains("pci")
        || t.contains("realtek")
        || t.contains("broadcom")
        || t.contains("driver health")
    {
        return CategoryId::DevicesIo;
    }

    // 4. Overview / Main
    if t.contains("main")
        || t.contains("information")
        || t.contains("system")
        || t.contains("front page")
        || t.contains("exit")
    {
        return CategoryId::Overview;
    }

    CategoryId::AllRaw
}

/// Returns indices into `entries` belonging to `cat` (`AllRaw` returns every FormSet).
pub fn filter_by_category(entries: &[FormSetEntry], cat: CategoryId) -> Vec<usize> {
    if cat == CategoryId::AllRaw {
        return (0..entries.len()).collect();
    }
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.category == cat)
        .map(|(i, _)| i)
        .collect()
}

fn to_lower_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        out.push(b.to_ascii_lowercase() as char);
    }
    out
}
