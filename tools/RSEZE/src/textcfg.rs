use anyhow::{bail, Result};
use serde::Deserialize;

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub bios: Bios,
    pub system: System,
    pub board: Board,
    pub ec: Ec,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Bios {
    pub version: Option<String>,
    pub platform: Option<String>,
    pub revision: Option<String>,
    pub vendor: Option<String>,
    pub smbios_version: Option<String>,
    pub release_date: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct System {
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub serial: Option<String>,
    pub sku: Option<String>,
    pub family: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Board {
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub serial: Option<String>,
    pub asset_tag: Option<String>,
    pub chassis_location: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Ec {
    pub oem: Option<String>,
    pub guest: Option<String>,
    pub project: Option<String>,
    pub version: Option<String>,
    pub date: Option<String>,
}

pub fn load(path: &str) -> Result<Config> {
    let text = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("{}: {}", path, e))?;
    serde_yaml::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {}", path, e))
}

fn bytes<'a>(v: &'a Option<String>, name: &str, sep: u8) -> Result<Option<&'a [u8]>> {
    let v = match v {
        Some(v) => v,
        None => return Ok(None),
    };
    if !v.is_ascii() {
        bail!("{}: value must be ASCII", name);
    }
    if v.as_bytes().contains(&sep) {
        bail!("{}: value must not contain {:?}", name, sep as char);
    }
    Ok(Some(v.as_bytes()))
}

fn find_unique(hay: &[u8], needle: &[u8], what: &str) -> Result<usize> {
    let mut hits = hay.windows(needle.len()).enumerate().filter(|(_, w)| *w == needle);
    match (hits.next(), hits.next()) {
        (Some((i, _)), None) => Ok(i),
        (None, _) => bail!("{}: pattern {:?} not found", what, String::from_utf8_lossy(needle)),
        _ => bail!("{}: pattern {:?} is not unique", what, String::from_utf8_lossy(needle)),
    }
}

fn cstr_at(buf: &[u8], start: usize, end: usize) -> String {
    let stop = buf[start..end].iter().position(|b| *b == 0).map(|p| start + p).unwrap_or(end);
    String::from_utf8_lossy(&buf[start..stop]).to_string()
}

fn rewrite_list(
    inner: &mut [u8],
    anchor: &[u8],
    overrides: &[(&str, &Option<String>)],
    label: &str,
    log: &mut Vec<String>,
) -> Result<()> {
    if overrides.iter().all(|(_, v)| v.is_none()) {
        return Ok(());
    }
    let pos = find_unique(inner, anchor, label)?;
    let mut start = pos;
    while start > 0 && inner[start - 1] != 0 {
        start -= 1;
    }
    let end = inner[pos..]
        .iter()
        .position(|b| *b == 0)
        .map(|p| pos + p)
        .ok_or_else(|| anyhow::anyhow!("{}: unterminated text block", label))?;
    let text = std::str::from_utf8(&inner[start..end])
        .map_err(|_| anyhow::anyhow!("{}: block is not ASCII", label))?;
    let mut fields: Vec<String> = text.split(';').map(str::to_string).collect();
    if fields.last().map(|s| s.is_empty()).unwrap_or(false) {
        fields.pop();
    }
    for (i, (name, value)) in overrides.iter().enumerate() {
        let b = match bytes(value, name, b';')? {
            Some(b) => b,
            None => continue,
        };
        if i >= fields.len() {
            bail!("{}: no field #{}", label, i);
        }
        log.push(format!("{}: {} -> {}", name, fields[i], String::from_utf8_lossy(b)));
        fields[i] = String::from_utf8_lossy(b).to_string();
    }
    let new_text = fields.join(";") + ";";
    if new_text.len() > end - start {
        bail!(
            "{}: replacement needs {} bytes, block holds {}",
            label,
            new_text.len(),
            end - start
        );
    }
    let b = new_text.as_bytes();
    inner[start..start + b.len()].copy_from_slice(b);
    inner[start + b.len()..=end].fill(0);
    Ok(())
}

pub fn apply_inner(inner: &mut [u8], cfg: &Config) -> Result<Vec<String>> {
    let mut log = Vec::new();
    rewrite_list(
        inner,
        b"Insyde Corp.;",
        &[
            ("bios.vendor", &cfg.bios.vendor),
            ("bios.smbios_version", &cfg.bios.smbios_version),
            ("bios.release_date", &cfg.bios.release_date),
        ],
        "bios",
        &mut log,
    )?;
    rewrite_list(
        inner,
        b"MECHREVO;Jiaolong Series MRID6-23;",
        &[
            ("system.manufacturer", &cfg.system.manufacturer),
            ("system.product", &cfg.system.product),
            ("system.version", &cfg.system.version),
            ("system.serial", &cfg.system.serial),
            ("system.sku", &cfg.system.sku),
            ("system.family", &cfg.system.family),
        ],
        "system",
        &mut log,
    )?;
    rewrite_list(
        inner,
        b"MECHREVO;MRID6-23;Base Board Version;",
        &[
            ("board.manufacturer", &cfg.board.manufacturer),
            ("board.product", &cfg.board.product),
            ("board.version", &cfg.board.version),
            ("board.serial", &cfg.board.serial),
            ("board.asset_tag", &cfg.board.asset_tag),
            ("board.chassis_location", &cfg.board.chassis_location),
        ],
        "board",
        &mut log,
    )?;
    Ok(log)
}

fn bvdt_slot(payload: &mut [u8], start: usize, len: usize, value: &Option<String>, name: &str, log: &mut Vec<String>) -> Result<()> {
    let b = match bytes(value, name, 0)? {
        Some(b) => b,
        None => return Ok(()),
    };
    if start + len > payload.len() {
        bail!("{}: BVDT slot outside payload", name);
    }
    if payload[start] != b'$' {
        bail!("{}: BVDT layout mismatch (slot does not start with '$')", name);
    }
    if b.len() > len - 1 {
        bail!("{}: value is {} bytes, slot allows {}", name, b.len(), len - 1);
    }
    let old = cstr_at(payload, start + 1, start + len);
    payload[start + 1..start + 1 + b.len()].copy_from_slice(b);
    payload[start + 1 + b.len()..start + len].fill(0);
    log.push(format!("{}: {} -> {}", name, old, String::from_utf8_lossy(b)));
    Ok(())
}

pub fn apply_raw(payload: &mut [u8], cfg: &Config) -> Result<Vec<String>> {
    let mut log = Vec::new();

    if cfg.bios.version.is_some() || cfg.bios.platform.is_some() || cfg.bios.revision.is_some() {
        let base = find_unique(payload, b"$BVDT$", "bios.version")?;
        bvdt_slot(payload, base + 0x0d, 25, &cfg.bios.version, "bios.version", &mut log)?;
        bvdt_slot(payload, base + 0x26, 26, &cfg.bios.platform, "bios.platform", &mut log)?;
        bvdt_slot(payload, base + 0x40, 38, &cfg.bios.revision, "bios.revision", &mut log)?;
    }

    let entries: [(&str, &Option<String>, &str); 5] = [
        ("OEM:", &cfg.ec.oem, "ec.oem"),
        ("Guest:", &cfg.ec.guest, "ec.guest"),
        ("Project:", &cfg.ec.project, "ec.project"),
        ("ECVer:", &cfg.ec.version, "ec.version"),
        ("Date:", &cfg.ec.date, "ec.date"),
    ];
    for (prefix, value, name) in entries {
        let b = match bytes(value, name, b'$')? {
            Some(b) => b,
            None => continue,
        };
        let pos = find_unique(payload, prefix.as_bytes(), name)?;
        let end = payload[pos..]
            .iter()
            .position(|x| *x == 0)
            .map(|p| pos + p)
            .ok_or_else(|| anyhow::anyhow!("{}: unterminated entry", name))?;
        let val_start = pos + prefix.len();
        let dollar = payload[val_start..end]
            .iter()
            .position(|x| *x == b'$')
            .map(|p| val_start + p)
            .ok_or_else(|| anyhow::anyhow!("{}: missing '$' terminator", name))?;
        let room = dollar - val_start;
        if b.len() > room {
            bail!("{}: value is {} bytes, field allows {}", name, b.len(), room);
        }
        let old = String::from_utf8_lossy(&payload[val_start..dollar]).to_string();
        payload[val_start..val_start + b.len()].copy_from_slice(b);
        payload[val_start + b.len()..dollar].fill(b' ');
        log.push(format!("{}: {} -> {}", name, old, String::from_utf8_lossy(b)));
    }
    Ok(log)
}