use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub level: String,
    pub code: String,
    pub offset: Option<usize>,
    pub expected: String,
    pub actual: String,
    pub message: String,
}

impl Finding {
    pub fn new(
        level: &str,
        code: &str,
        offset: Option<usize>,
        expected: impl Into<String>,
        actual: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Finding {
            level: level.to_string(),
            code: code.to_string(),
            offset,
            expected: expected.into(),
            actual: actual.into(),
            message: message.into(),
        }
    }

    pub fn error(
        code: &str,
        offset: Option<usize>,
        expected: impl Into<String>,
        actual: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::new("error", code, offset, expected, actual, message)
    }

    pub fn warning(
        code: &str,
        offset: Option<usize>,
        expected: impl Into<String>,
        actual: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::new("warning", code, offset, expected, actual, message)
    }

    pub fn info(
        code: &str,
        offset: Option<usize>,
        expected: impl Into<String>,
        actual: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self::new("info", code, offset, expected, actual, message)
    }
}

#[derive(Serialize)]
pub struct Summary {
    pub image: String,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub fv_count: usize,
    pub hfdm_entries: usize,
    pub errors: usize,
    pub warnings: usize,
    pub max_inner: usize,
    pub result: String,
}

#[derive(Serialize)]
pub struct JsonReport<'a> {
    pub findings: &'a [Finding],
    pub summary: Summary,
}

pub fn hex32(h: &[u8; 32]) -> String {
    h.iter().fold(String::with_capacity(64), |mut s, b| {
        s.push_str(&format!("{:02x}", b));
        s
    })
}
