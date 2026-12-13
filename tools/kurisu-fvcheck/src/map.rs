use anyhow::{bail, Result};
use std::path::Path;

use crate::fvscan::align8;
use crate::hfdm_report;
use crate::payload;

pub fn run(path: &Path, offset: Option<usize>, len: usize) -> Result<u8> {
    let loaded = payload::load(path, offset, len)?;
    let pl = loaded.payload();
    let img = rseze::fv::parse(pl);
    if img.volumes.is_empty() {
        bail!("no firmware volume found in payload");
    }
    println!(
        "image: {} ({} bytes)",
        loaded.path,
        loaded.data.len()
    );
    println!(
        "payload: @0x{:X} len 0x{:X}{}",
        loaded.offset,
        loaded.len,
        if loaded.wrapper { " (wrapper)" } else { " (raw)" }
    );
    for (i, v) in img.volumes.iter().enumerate() {
        println!(
            "FV{} {} @0x{:08X}..0x{:08X} len 0x{:X} hdr 0x{:X} attr 0x{:X} fs {}",
            i,
            payload::fv_label(v.off),
            v.off,
            v.off.saturating_add(v.len),
            v.len,
            v.hdr_len,
            v.attr,
            rseze::fv::guid_str(&v.fs_guid)
        );
        print_layout(v.off, v.len, v.hdr_len, &v.files, "  ");
        if let Some(inner) = v.inner.as_ref() {
            println!(
                "  inner (decompressed) @+0x{:X} len 0x{:X} decompressed_len 0x{:X}",
                inner.off, inner.len, v.decompressed_len
            );
            print_layout(inner.off, inner.len, inner.hdr_len, &inner.files, "    ");
        }
    }

    let mut ranges: Vec<(usize, usize)> = img
        .volumes
        .iter()
        .map(|v| (v.off, v.off.saturating_add(v.len)))
        .collect();
    if let Ok(Some(info)) = hfdm_report::parse(pl) {
        ranges.push((info.off, info.off.saturating_add(info.size)));
        println!(
            "HFDM @0x{:08X}..0x{:08X} len 0x{:X} entries {}",
            info.off,
            info.off.saturating_add(info.size),
            info.size,
            info.entries.len()
        );
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (a, b) in ranges {
        if let Some(last) = merged.last_mut() {
            if a <= last.1 {
                if b > last.1 {
                    last.1 = b;
                }
                continue;
            }
        }
        merged.push((a, b));
    }
    println!("payload gaps (not covered by an FV or HFDM):");
    let mut p = 0usize;
    for (a, b) in merged {
        if a > p {
            println!(
                "  0x{:08X}..0x{:08X} (0x{:X} bytes)",
                p,
                a.min(pl.len()),
                a.min(pl.len()).saturating_sub(p)
            );
        }
        p = p.max(b);
    }
    if p < pl.len() {
        println!(
            "  0x{:08X}..0x{:08X} (0x{:X} bytes)",
            p,
            pl.len(),
            pl.len() - p
        );
    }
    Ok(0)
}

fn print_layout(base: usize, len: usize, hdr_len: usize, files: &[rseze::fv::File], indent: &str) {
    let end = base.saturating_add(len);
    let declared_range = format!("0x{:08X}..0x{:08X}", base, end);
    let start = base.saturating_add(align8(hdr_len));
    let mut cur = start;
    let mut used = align8(hdr_len);
    let mut gaps = Vec::new();
    for f in files {
        let fs = base.saturating_add(f.off);
        let fe = fs.saturating_add(align8(f.size));
        if fs > cur {
            gaps.push((cur, fs.min(end)));
        }
        cur = cur.max(fe);
        used = used.saturating_add(align8(f.size));
    }
    if cur < end {
        gaps.push((cur, end));
    }
    println!(
        "{}declared: {} (0x{:X} bytes)",
        indent, declared_range, len
    );
    println!(
        "{}used: 0x{:08X}..0x{:08X} (0x{:X} bytes, {} file(s))",
        indent,
        base,
        cur.min(end),
        used,
        files.len()
    );
    for f in files {
        let fs = base.saturating_add(f.off);
        let fe = fs.saturating_add(f.size);
        println!(
            "{}  {:<22} 0x{:08X}..0x{:08X} size 0x{:X} {}",
            indent,
            rseze::fv::type_name(f.typ),
            fs,
            fe,
            f.size,
            rseze::fv::guid_str(&f.guid)
        );
    }
    for (a, b) in gaps {
        println!(
            "{}free: 0x{:08X}..0x{:08X} (0x{:X} bytes)",
            indent,
            a,
            b,
            b.saturating_sub(a)
        );
    }
}
