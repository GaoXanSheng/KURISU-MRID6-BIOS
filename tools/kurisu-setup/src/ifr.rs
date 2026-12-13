//! Standard UEFI 2.x IFR (`EFI_HII_PACKAGE_FORMS`) parser.
//!
//! Parses FormSets, Forms, Buffer/EFI VarStores, Questions (OneOf, CheckBox, Numeric,
//! Subtitle, Text, Ref, String), and tracks `SUPPRESS_IF` / `GRAY_OUT_IF` / `DISABLE_IF`
//! scopes without dropping hidden items.

use alloc::string::String;
use alloc::vec::Vec;

use crate::hii_pkg::RawGuid;

pub const OP_FORM: u8 = 0x01;
pub const OP_SUBTITLE: u8 = 0x02;
pub const OP_TEXT: u8 = 0x03;
pub const OP_ONE_OF: u8 = 0x05;
pub const OP_CHECKBOX: u8 = 0x06;
pub const OP_NUMERIC: u8 = 0x07;
pub const OP_ONE_OF_OPTION: u8 = 0x09;
pub const OP_SUPPRESS_IF: u8 = 0x0A;
pub const OP_FORM_SET: u8 = 0x0E;
pub const OP_REF: u8 = 0x0F;
pub const OP_GRAY_OUT_IF: u8 = 0x19;
pub const OP_STRING: u8 = 0x1C;
pub const OP_DISABLE_IF: u8 = 0x1E;
pub const OP_VARSTORE: u8 = 0x24;
pub const OP_VARSTORE_EFI: u8 = 0x26;
pub const OP_END: u8 = 0x29;
pub const OP_FORM_MAP: u8 = 0x5D;

#[derive(Clone, Debug)]
pub struct VarStore {
    pub var_store_id: u16,
    pub guid: RawGuid,
    pub size: u16,
    pub attributes: Option<u32>,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct OneOfOption {
    pub option_str_id: u16,
    pub flags: u8,
    pub value: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ValueSize {
    U8,
    U16,
    U32,
    U64,
}

impl ValueSize {
    pub fn from_flags(flags: u8) -> Self {
        match flags & 0x03 {
            0 => Self::U8,
            1 => Self::U16,
            2 => Self::U32,
            _ => Self::U64,
        }
    }

    pub fn byte_len(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }
}

#[derive(Clone, Debug)]
pub enum QuestionKind {
    OneOf {
        size: ValueSize,
        options: Vec<OneOfOption>,
    },
    CheckBox,
    Numeric {
        size: ValueSize,
        min: u64,
        max: u64,
        step: u64,
        hex: bool,
    },
    Subtitle,
    Text {
        text_two_id: u16,
    },
    Ref {
        target_form_id: u16,
    },
    StringVal {
        min_size: u8,
        max_size: u8,
    },
}

#[derive(Clone, Debug)]
pub struct Question {
    pub prompt_id: u16,
    pub help_id: u16,
    pub question_id: u16,
    pub var_store_id: u16,
    pub var_offset: u16,
    pub suppressed: bool,
    pub grayout: bool,
    pub kind: QuestionKind,
}

#[derive(Clone, Debug)]
pub struct Form {
    pub form_id: u16,
    pub title_id: u16,
    pub suppressed: bool,
    pub questions: Vec<Question>,
}

#[derive(Clone, Debug)]
pub struct FormSet {
    pub guid: RawGuid,
    pub title_id: u16,
    pub help_id: u16,
    pub var_stores: Vec<VarStore>,
    pub forms: Vec<Form>,
}

impl FormSet {
    pub fn find_var_store(&self, id: u16) -> Option<&VarStore> {
        self.var_stores.iter().find(|v| v.var_store_id == id)
    }

    pub fn find_form(&self, form_id: u16) -> Option<&Form> {
        self.forms.iter().find(|f| f.form_id == form_id)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    FormSet,
    Form,
    OneOf,
    SuppressIf,
    GrayOrDisableIf,
    Other,
}

/// Parses an `EFI_HII_PACKAGE_FORMS` package (including its 4-byte `EFI_HII_PACKAGE_HEADER`).
pub fn parse_forms_package(pkg: &[u8]) -> Vec<FormSet> {
    if pkg.len() <= 4 {
        return Vec::new();
    }
    parse_ifr_stream(&pkg[4..])
}

/// Parses a raw IFR opcode stream (without the 4-byte HII package header).
pub fn parse_ifr_stream(stream: &[u8]) -> Vec<FormSet> {
    let mut form_sets: Vec<FormSet> = Vec::new();
    let mut scopes: Vec<ScopeKind> = Vec::new();
    let mut suppress_depth: usize = 0;
    let mut grayout_depth: usize = 0;

    let mut pos = 0usize;
    while pos + 2 <= stream.len() {
        let opcode = stream[pos];
        let b1 = stream[pos + 1];
        let has_scope = (b1 & 0x80) != 0;
        let len = (b1 & 0x7F) as usize;
        if len < 2 || pos + len > stream.len() {
            break;
        }
        let op = &stream[pos..pos + len];
        pos += len;

        if opcode == OP_END {
            if let Some(popped) = scopes.pop() {
                match popped {
                    ScopeKind::SuppressIf => suppress_depth = suppress_depth.saturating_sub(1),
                    ScopeKind::GrayOrDisableIf => grayout_depth = grayout_depth.saturating_sub(1),
                    _ => {}
                }
            }
            continue;
        }

        let mut pushed_scope = ScopeKind::Other;

        match opcode {
            OP_FORM_SET if len >= 22 => {
                let guid = RawGuid::from_slice(&op[2..18]).unwrap_or(RawGuid::ZERO);
                let title_id = u16::from_le_bytes([op[18], op[19]]);
                let help_id = u16::from_le_bytes([op[20], op[21]]);
                form_sets.push(FormSet {
                    guid,
                    title_id,
                    help_id,
                    var_stores: Vec::new(),
                    forms: Vec::new(),
                });
                pushed_scope = ScopeKind::FormSet;
            }
            OP_VARSTORE if len >= 23 => {
                if let Some(fs) = form_sets.last_mut() {
                    let guid = RawGuid::from_slice(&op[2..18]).unwrap_or(RawGuid::ZERO);
                    let var_store_id = u16::from_le_bytes([op[18], op[19]]);
                    let size = u16::from_le_bytes([op[20], op[21]]);
                    let name = read_ascii_nul(&op[22..]);
                    fs.var_stores.push(VarStore {
                        var_store_id,
                        guid,
                        size,
                        attributes: None,
                        name,
                    });
                }
            }
            OP_VARSTORE_EFI if len >= 26 => {
                if let Some(fs) = form_sets.last_mut() {
                    let var_store_id = u16::from_le_bytes([op[2], op[3]]);
                    let guid = RawGuid::from_slice(&op[4..20]).unwrap_or(RawGuid::ZERO);
                    let attributes = u32::from_le_bytes([op[20], op[21], op[22], op[23]]);
                    let size = u16::from_le_bytes([op[24], op[25]]);
                    let name = if len > 26 {
                        read_ascii_nul(&op[26..])
                    } else {
                        String::new()
                    };
                    fs.var_stores.push(VarStore {
                        var_store_id,
                        guid,
                        size,
                        attributes: Some(attributes),
                        name,
                    });
                }
            }
            OP_FORM if len >= 6 => {
                if let Some(fs) = form_sets.last_mut() {
                    let form_id = u16::from_le_bytes([op[2], op[3]]);
                    let title_id = u16::from_le_bytes([op[4], op[5]]);
                    fs.forms.push(Form {
                        form_id,
                        title_id,
                        suppressed: suppress_depth > 0,
                        questions: Vec::new(),
                    });
                    pushed_scope = ScopeKind::Form;
                }
            }
            OP_FORM_MAP if len >= 4 => {
                if let Some(fs) = form_sets.last_mut() {
                    let form_id = u16::from_le_bytes([op[2], op[3]]);
                    let title_id = if len >= 6 {
                        u16::from_le_bytes([op[4], op[5]])
                    } else {
                        0
                    };
                    fs.forms.push(Form {
                        form_id,
                        title_id,
                        suppressed: suppress_depth > 0,
                        questions: Vec::new(),
                    });
                    pushed_scope = ScopeKind::Form;
                }
            }
            OP_SUPPRESS_IF => {
                if has_scope {
                    suppress_depth += 1;
                    pushed_scope = ScopeKind::SuppressIf;
                }
            }
            OP_GRAY_OUT_IF | OP_DISABLE_IF => {
                if has_scope {
                    grayout_depth += 1;
                    pushed_scope = ScopeKind::GrayOrDisableIf;
                }
            }
            OP_ONE_OF if len >= 14 => {
                if let Some(form) = form_sets.last_mut().and_then(|fs| fs.forms.last_mut()) {
                    let qh = parse_question_hdr(op);
                    let size = ValueSize::from_flags(op[13]);
                    form.questions.push(Question {
                        prompt_id: qh.0,
                        help_id: qh.1,
                        question_id: qh.2,
                        var_store_id: qh.3,
                        var_offset: qh.4,
                        suppressed: suppress_depth > 0,
                        grayout: grayout_depth > 0,
                        kind: QuestionKind::OneOf {
                            size,
                            options: Vec::new(),
                        },
                    });
                    pushed_scope = ScopeKind::OneOf;
                }
            }
            OP_ONE_OF_OPTION if len >= 7 => {
                if scopes.iter().rev().any(|&s| s == ScopeKind::OneOf) {
                    if let Some(q) = form_sets
                        .last_mut()
                        .and_then(|fs| fs.forms.last_mut())
                        .and_then(|f| f.questions.last_mut())
                    {
                        if let QuestionKind::OneOf { options, .. } = &mut q.kind {
                            let option_str_id = u16::from_le_bytes([op[2], op[3]]);
                            let flags = op[4];
                            let val_type = op[5];
                            let value = read_ifr_typed_val(&op[6..], val_type);
                            options.push(OneOfOption {
                                option_str_id,
                                flags,
                                value,
                            });
                        }
                    }
                }
            }
            OP_CHECKBOX if len >= 14 => {
                if let Some(form) = form_sets.last_mut().and_then(|fs| fs.forms.last_mut()) {
                    let qh = parse_question_hdr(op);
                    form.questions.push(Question {
                        prompt_id: qh.0,
                        help_id: qh.1,
                        question_id: qh.2,
                        var_store_id: qh.3,
                        var_offset: qh.4,
                        suppressed: suppress_depth > 0,
                        grayout: grayout_depth > 0,
                        kind: QuestionKind::CheckBox,
                    });
                }
            }
            OP_NUMERIC if len >= 14 => {
                if let Some(form) = form_sets.last_mut().and_then(|fs| fs.forms.last_mut()) {
                    let qh = parse_question_hdr(op);
                    let flags = op[13];
                    let size = ValueSize::from_flags(flags);
                    let hex = ((flags >> 4) & 0x03) == 2;
                    let (min, max, step) = read_numeric_bounds(&op[14..], size);
                    form.questions.push(Question {
                        prompt_id: qh.0,
                        help_id: qh.1,
                        question_id: qh.2,
                        var_store_id: qh.3,
                        var_offset: qh.4,
                        suppressed: suppress_depth > 0,
                        grayout: grayout_depth > 0,
                        kind: QuestionKind::Numeric {
                            size,
                            min,
                            max,
                            step: step.max(1),
                            hex,
                        },
                    });
                }
            }
            OP_SUBTITLE if len >= 6 => {
                if let Some(form) = form_sets.last_mut().and_then(|fs| fs.forms.last_mut()) {
                    let prompt_id = u16::from_le_bytes([op[2], op[3]]);
                    let help_id = u16::from_le_bytes([op[4], op[5]]);
                    form.questions.push(Question {
                        prompt_id,
                        help_id,
                        question_id: 0,
                        var_store_id: 0,
                        var_offset: 0,
                        suppressed: suppress_depth > 0,
                        grayout: grayout_depth > 0,
                        kind: QuestionKind::Subtitle,
                    });
                }
            }
            OP_TEXT if len >= 8 => {
                if let Some(form) = form_sets.last_mut().and_then(|fs| fs.forms.last_mut()) {
                    let prompt_id = u16::from_le_bytes([op[2], op[3]]);
                    let help_id = u16::from_le_bytes([op[4], op[5]]);
                    let text_two_id = u16::from_le_bytes([op[6], op[7]]);
                    form.questions.push(Question {
                        prompt_id,
                        help_id,
                        question_id: 0,
                        var_store_id: 0,
                        var_offset: 0,
                        suppressed: suppress_depth > 0,
                        grayout: grayout_depth > 0,
                        kind: QuestionKind::Text { text_two_id },
                    });
                }
            }
            OP_REF if len >= 15 => {
                if let Some(form) = form_sets.last_mut().and_then(|fs| fs.forms.last_mut()) {
                    let qh = parse_question_hdr(op);
                    let target_form_id = u16::from_le_bytes([op[13], op[14]]);
                    form.questions.push(Question {
                        prompt_id: qh.0,
                        help_id: qh.1,
                        question_id: qh.2,
                        var_store_id: qh.3,
                        var_offset: qh.4,
                        suppressed: suppress_depth > 0,
                        grayout: grayout_depth > 0,
                        kind: QuestionKind::Ref { target_form_id },
                    });
                }
            }
            OP_STRING if len >= 16 => {
                if let Some(form) = form_sets.last_mut().and_then(|fs| fs.forms.last_mut()) {
                    let qh = parse_question_hdr(op);
                    form.questions.push(Question {
                        prompt_id: qh.0,
                        help_id: qh.1,
                        question_id: qh.2,
                        var_store_id: qh.3,
                        var_offset: qh.4,
                        suppressed: suppress_depth > 0,
                        grayout: grayout_depth > 0,
                        kind: QuestionKind::StringVal {
                            min_size: op[13],
                            max_size: op[14],
                        },
                    });
                }
            }
            _ => {}
        }

        if has_scope {
            scopes.push(pushed_scope);
        }
    }

    form_sets
}

fn parse_question_hdr(op: &[u8]) -> (u16, u16, u16, u16, u16) {
    let prompt_id = u16::from_le_bytes([op[2], op[3]]);
    let help_id = u16::from_le_bytes([op[4], op[5]]);
    let question_id = u16::from_le_bytes([op[6], op[7]]);
    let var_store_id = u16::from_le_bytes([op[8], op[9]]);
    let var_offset = u16::from_le_bytes([op[10], op[11]]);
    (prompt_id, help_id, question_id, var_store_id, var_offset)
}

fn read_ifr_typed_val(b: &[u8], val_type: u8) -> u64 {
    match val_type {
        0 | 4 => b.first().copied().unwrap_or(0) as u64,
        1 if b.len() >= 2 => u16::from_le_bytes([b[0], b[1]]) as u64,
        2 if b.len() >= 4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64,
        3 if b.len() >= 8 => u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        _ => b.first().copied().unwrap_or(0) as u64,
    }
}

fn read_numeric_bounds(b: &[u8], size: ValueSize) -> (u64, u64, u64) {
    let sz = size.byte_len();
    if b.len() < sz * 3 {
        return (0, u64::MAX, 1);
    }
    let r = |off: usize| -> u64 {
        match size {
            ValueSize::U8 => b[off] as u64,
            ValueSize::U16 => u16::from_le_bytes([b[off], b[off + 1]]) as u64,
            ValueSize::U32 => {
                u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as u64
            }
            ValueSize::U64 => u64::from_le_bytes([
                b[off],
                b[off + 1],
                b[off + 2],
                b[off + 3],
                b[off + 4],
                b[off + 5],
                b[off + 6],
                b[off + 7],
            ]),
        }
    };
    (r(0), r(sz), r(sz * 2))
}

fn read_ascii_nul(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let mut s = String::new();
    for &c in &b[..end] {
        if (0x20..=0x7E).contains(&c) {
            s.push(c as char);
        }
    }
    s
}
