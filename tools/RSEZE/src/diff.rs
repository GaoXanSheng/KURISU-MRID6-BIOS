use crate::fv::{self, File, Image};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

type Key = (usize, [u8; 16]);

struct Entry {
    name: String,
    size: usize,
    digest: u64,
}

fn digest(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn volume_keys(img: &Image) -> Vec<String> {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    img.volumes
        .iter()
        .map(|v| {
            let base = fv::guid_str(&v.fs_guid);
            let n = seen.entry(base.clone()).or_insert(0);
            let key = format!("{}#{}", base, n);
            *n += 1;
            key
        })
        .collect()
}

fn collect(img: &Image) -> BTreeMap<Key, Entry> {
    let mut m = BTreeMap::new();
    for (vi, v) in img.volumes.iter().enumerate() {
        let (base, files): (usize, &[File]) = match &v.inner {
            Some(i) => (i.off, &i.files),
            None => (v.off, &v.files),
        };
        let buf: &[u8] = v.inner_bytes.as_deref().unwrap_or(&img.data);
        for f in files {
            if f.typ == 0xF0 {
                continue;
            }
            let start = base + f.off;
            if start + f.size > buf.len() {
                continue;
            }
            m.insert(
                (vi, f.guid),
                Entry {
                    name: f.name.clone(),
                    size: f.size,
                    digest: digest(&buf[start..start + f.size]),
                },
            );
        }
    }
    m
}

pub fn report(a_path: &Path, a: &Image, b_path: &Path, b: &Image) -> Result<String, String> {
    let ka = volume_keys(a);
    let kb = volume_keys(b);
    if ka != kb {
        return Err(format!(
            "volume layout differs: {} vs {} volumes\n  1st: {}\n  2nd: {}",
            ka.len(),
            kb.len(),
            ka.join(", "),
            kb.join(", ")
        ));
    }

    let mut s = String::new();
    let _ = writeln!(s, "[1st BIOS Image]");
    let _ = writeln!(s, "{}  ({} bytes)", a_path.display(), a.data.len());
    let _ = writeln!(s, "[2nd BIOS Image]");
    let _ = writeln!(s, "{}  ({} bytes)", b_path.display(), b.data.len());
    let _ = writeln!(s);
    for (i, v) in a.volumes.iter().enumerate() {
        let _ = writeln!(s, "<FV:{} Data Offset:0x{:X} Size:0x{:X}>", i, v.off, v.len);
    }
    let _ = writeln!(s);

    let va = collect(a);
    let vb = collect(b);

    let _ = writeln!(s, "{:<5} {:<44} {:<40} {:<22} {}", "FV", "Name", "GUID", "Size", "Status");
    let mut changed = 0usize;
    for (k, ea) in &va {
        match vb.get(k) {
            Some(eb) if eb.size == ea.size && eb.digest == ea.digest => continue,
            Some(eb) => {
                changed += 1;
                let size = if eb.size == ea.size {
                    format!("0x{:06X}", ea.size)
                } else {
                    format!("0x{:06X} -> 0x{:06X}", ea.size, eb.size)
                };
                let _ = writeln!(
                    s,
                    "{:<5} {:<44} {:<40} {:<22} Modify",
                    k.0,
                    if ea.name.is_empty() { "(null)" } else { &ea.name },
                    fv::guid_str(&k.1),
                    size
                );
            }
            None => {
                changed += 1;
                let _ = writeln!(
                    s,
                    "{:<5} {:<44} {:<40} {:<22} Delete",
                    k.0,
                    if ea.name.is_empty() { "(null)" } else { &ea.name },
                    fv::guid_str(&k.1),
                    format!("0x{:06X}", ea.size)
                );
            }
        }
    }
    for (k, eb) in &vb {
        if !va.contains_key(k) {
            changed += 1;
            let _ = writeln!(
                s,
                "{:<5} {:<44} {:<40} {:<22} Add",
                k.0,
                if eb.name.is_empty() { "(null)" } else { &eb.name },
                fv::guid_str(&k.1),
                format!("0x{:06X}", eb.size)
            );
        }
    }
    let _ = writeln!(s);
    let _ = writeln!(s, "{} module(s) differ, {} unchanged", changed, va.len().saturating_sub(changed));
    Ok(s)
}