use crate::fv::{self, Image, Volume};
use std::fmt::Write;

pub fn fmt_free(v: Option<usize>) -> String {
    match v {
        Some(n) => format!("0x{:X}", n),
        None => "OVERFLOW".to_string(),
    }
}

pub fn simple(img: &Image) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        " FD   Size:      {:>9}k ({:>10} bytes)",
        img.data.len() / 1024,
        img.data.len()
    );
    for (i, v) in img.volumes.iter().enumerate() {
        let tag = if v.is_nv() { " (NvStorage)" } else { "" };
        let _ = writeln!(s, " FV{:02} Size:      {:>9}k ({:>10} bytes){}", i, v.len / 1024, v.len, tag);
        let f = v.free_space();
        let _ = writeln!(
            s,
            " FV{:02} Freespace: {:>9}k ({:>10} bytes){}",
            i,
            f.map(|x| x / 1024).unwrap_or(0),
            f.unwrap_or(0),
            tag
        );
    }
    s
}

pub fn volume_header(i: usize, v: &Volume) -> String {
    let mut s = String::new();
    let fs = fv::guid_str(&v.fs_guid);
    let named = fv::fv_fs_name(&v.fs_guid);
    let compress = if v.inner.is_some() { "TRUE" } else { "FALSE" };
    match named {
        Some(n) => {
            let _ = write!(
                s,
                "<FV:{}, GUID:{} ({}), Attribute:0x{:X}, Data Offset:0x{:X}, Size:0x{:X}, Free Space:{}, NV Storage:{}, Compress:{}>\n",
                i, fs, n, v.attr, v.off, v.len, fmt_free(v.free_space()),
                if v.is_nv() { "TRUE" } else { "FALSE" }, compress
            );
        }
        None => {
            let _ = write!(
                s,
                "<FV:{}, Attribute:0x{:X}, Data Offset:0x{:X}, Size:0x{:X}, Free Space:{}, NV Storage:{}, Compress:{}>\n",
                i, v.attr, v.off, v.len, fmt_free(v.free_space()),
                if v.is_nv() { "TRUE" } else { "FALSE" }, compress
            );
        }
    }
    if let Some(n) = v.inner_free() {
        let inner_len = v.inner.as_ref().map(|x| x.len).unwrap_or(0);
        let _ = write!(s, "  Inner Volume Size:0x{:X}, Free Space:0x{:X}\n", inner_len, n);
    }
    for p in &v.problems {
        let _ = write!(s, "  ! FV{} +0x{:X}: {}\n", i, p.offset, p.message);
    }
    s
}

pub fn file_header() -> &'static str {
    "  Type                    Name                                         GUID                                         Size      Offset\n"
}

pub fn detail(img: &Image) -> String {
    let mut s = String::new();
    for (i, v) in img.volumes.iter().enumerate() {
        if i > 0 {
            let _ = writeln!(s);
        }
        s.push_str(&volume_header(i, v));
        let files = v.effective();
        if files.is_empty() {
            continue;
        }
        s.push_str(file_header());
        for f in files {
            fv::dump_ffs(&mut s, f);
        }
    }
    s
}

pub fn problems(img: &Image) -> Vec<String> {
    let mut out = Vec::new();
    for (i, v) in img.volumes.iter().enumerate() {
        for p in &v.problems {
            out.push(format!("FV{} +0x{:X}: {}", i, p.offset, p.message));
        }
    }
    out
}