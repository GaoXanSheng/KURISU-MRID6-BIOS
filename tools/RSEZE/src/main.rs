use clap::{Parser, Subcommand};
use rseze::edit::{self, Edit};
use rseze::fv::{self, Image};
use rseze::{diff, report};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "rseze", about = "RS-EZE: firmware volume editor for Insyde H2O images")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Info {
        fd: PathBuf,
        #[arg(long)]
        detail: bool,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    List {
        fd: PathBuf,
        #[arg(long)]
        fv: Option<usize>,
        #[arg(long)]
        typ: Option<String>,
    },
    Validate {
        fd: PathBuf,
    },
    Extract {
        fd: PathBuf,
        #[arg(long)]
        guid: String,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long)]
        fv: Option<usize>,
        #[arg(long)]
        outer: bool,
    },
    Diff {
        a: PathBuf,
        b: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    Unpack {
        fd: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    Pack {
        base: PathBuf,
        dir: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    Replace {
        fd: PathBuf,
        #[arg(long)]
        guid: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        fv: Option<usize>,
        #[arg(short, long)]
        out: PathBuf,
    },
    Delete {
        fd: PathBuf,
        #[arg(long)]
        guid: String,
        #[arg(long)]
        fv: Option<usize>,
        #[arg(short, long)]
        out: PathBuf,
    },
    Insert {
        fd: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        fv: usize,
        #[arg(short, long)]
        out: PathBuf,
    },
}

fn read_image(p: &Path) -> Result<Image, String> {
    let data = std::fs::read(p).map_err(|e| format!("{}: {}", p.display(), e))?;
    if data.len() < 0x1000 {
        return Err(format!("{}: file too small", p.display()));
    }
    let img = fv::parse(&data);
    if img.volumes.is_empty() {
        return Err(format!("{}: no firmware volume found", p.display()));
    }
    Ok(img)
}

fn warn(img: &Image) {
    for p in report::problems(img) {
        eprintln!("warning: {}", p);
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let r = match &cli.cmd {
        Cmd::Info { fd, detail, out } => run_info(fd, *detail, out.as_ref()),
        Cmd::List { fd, fv, typ } => run_list(fd, *fv, typ.as_deref()),
        Cmd::Validate { fd } => run_validate(fd),
        Cmd::Extract { fd, guid, out, fv, outer } => run_extract(fd, guid, out, *fv, *outer),
        Cmd::Diff { a, b, out } => run_diff(a, b, out.as_ref()),
        Cmd::Unpack { fd, out, force } => run_unpack(fd, out, *force),
        Cmd::Pack { base, dir, out, config } => run_pack(base, dir, out, config.as_deref()),
        Cmd::Replace { fd, guid, file, fv, out } => run_replace(fd, guid, file, *fv, out),
        Cmd::Delete { fd, guid, fv, out } => run_delete(fd, guid, *fv, out),
        Cmd::Insert { fd, file, fv, out } => run_insert(fd, file, *fv, out),
    };
    match r {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::FAILURE
        }
    }
}

fn emit(text: String, out: Option<&PathBuf>) -> Result<(), String> {
    match out {
        Some(p) => std::fs::write(p, text).map_err(|e| format!("{}: {}", p.display(), e)),
        None => {
            print!("{}", text);
            Ok(())
        }
    }
}

fn run_info(fd: &PathBuf, detail: bool, out: Option<&PathBuf>) -> Result<u8, String> {
    let img = read_image(fd)?;
    warn(&img);
    let text = if detail { report::detail(&img) } else { report::simple(&img) };
    emit(text, out)?;
    Ok(if report::problems(&img).is_empty() { 0 } else { 2 })
}

fn run_list(fd: &PathBuf, only_fv: Option<usize>, typ: Option<&str>) -> Result<u8, String> {
    let img = read_image(fd)?;
    warn(&img);
    let mut s = String::new();
    for (i, v) in img.volumes.iter().enumerate() {
        if let Some(n) = only_fv {
            if n != i {
                continue;
            }
        }
        s.push_str(&report::volume_header(i, v));
        s.push_str(report::file_header());
        for f in v.effective() {
            if let Some(t) = typ {
                if !fv::type_name(f.typ).eq_ignore_ascii_case(t) {
                    continue;
                }
            }
            fv::dump_ffs(&mut s, f);
        }
        s.push('\n');
    }
    emit(s, None)?;
    Ok(if report::problems(&img).is_empty() { 0 } else { 2 })
}

fn run_validate(fd: &PathBuf) -> Result<u8, String> {
    let img = read_image(fd)?;
    let issues = fv::validate(&img);
    for p in &issues {
        println!("0x{:08X}  {}", p.offset, p.message);
    }
    println!(
        "{} volume(s), {} file(s), {} issue(s)",
        img.volumes.len(),
        img.volumes.iter().map(|v| v.files.len()).sum::<usize>(),
        issues.len()
    );
    Ok(if issues.is_empty() { 0 } else { 1 })
}

fn run_extract(
    fd: &PathBuf,
    guid: &str,
    out: &PathBuf,
    only_fv: Option<usize>,
    outer: bool,
) -> Result<u8, String> {
    let want = fv::parse_guid(guid).ok_or_else(|| format!("invalid GUID: {}", guid))?;
    let img = read_image(fd)?;
    warn(&img);
    for (vi, v) in img.volumes.iter().enumerate() {
        if let Some(n) = only_fv {
            if n != vi {
                continue;
            }
        }
        let (base, buf): (usize, &[u8]) = if outer || v.inner.is_none() {
            (v.off, &img.data)
        } else {
            let inner = v.inner.as_ref().unwrap();
            (inner.off, v.inner_bytes.as_deref().unwrap_or(&img.data))
        };
        let files = if outer { &v.files } else { v.effective() };
        for f in files {
            if f.guid != want {
                continue;
            }
            let start = base + f.off;
            if start + f.size > buf.len() {
                return Err(format!(
                    "file range 0x{:X}..0x{:X} outside image",
                    start,
                    start + f.size
                ));
            }
            std::fs::write(out, &buf[start..start + f.size])
                .map_err(|e| format!("{}: {}", out.display(), e))?;
            println!(
                "FV{} {} {} -> {} ({} bytes)",
                vi,
                fv::type_name(f.typ),
                fv::guid_str(&f.guid),
                out.display(),
                f.size
            );
            return Ok(0);
        }
    }
    Err(format!("module not found: {}", guid))
}

fn run_diff(a: &PathBuf, b: &PathBuf, out: Option<&PathBuf>) -> Result<u8, String> {
    let ia = read_image(a)?;
    let ib = read_image(b)?;
    let text = diff::report(a, &ia, b, &ib)?;
    emit(text, out)?;
    Ok(0)
}

fn locate(img: &Image, guid: &str, only_fv: Option<usize>) -> Result<(usize, usize), String> {
    let want = fv::parse_guid(guid).ok_or_else(|| format!("invalid GUID: {}", guid))?;
    let mut hits = Vec::new();
    for (vi, v) in img.volumes.iter().enumerate() {
        if let Some(n) = only_fv {
            if n != vi {
                continue;
            }
        }
        for (fi, f) in v.effective().iter().enumerate() {
            if f.guid == want {
                hits.push((vi, fi));
            }
        }
    }
    match hits.len() {
        0 => Err(format!("module not found: {}", guid)),
        1 => Ok(hits[0]),
        _ => Err(format!(
            "{} copies of {}; pass --fv to choose ({})",
            hits.len(),
            guid,
            hits.iter().map(|(v, _)| v.to_string()).collect::<Vec<_>>().join(", ")
        )),
    }
}

fn read_ffs(p: &std::path::Path) -> Result<Vec<u8>, String> {
    let b = std::fs::read(p).map_err(|e| format!("{}: {}", p.display(), e))?;
    if b.len() < 24 {
        return Err(format!("{}: shorter than an FFS header", p.display()));
    }
    Ok(b)
}

fn run_unpack(fd: &PathBuf, out: &PathBuf, force: bool) -> Result<u8, String> {
    let img = read_image(fd)?;
    edit::unpack(&img, fd.to_str().unwrap_or(""), out, force)?;
    Ok(0)
}

fn run_pack(base: &PathBuf, dir: &PathBuf, out: &PathBuf, config: Option<&std::path::Path>) -> Result<u8, String> {
    let cfg = match config {
        Some(p) => Some(rseze::textcfg::load(p.to_str().unwrap_or("")).map_err(|e| e.to_string())?),
        None => None,
    };
    edit::pack(base, dir, out, cfg.as_ref())?;
    Ok(0)
}

fn run_replace(fd: &PathBuf, guid: &str, file: &PathBuf, only_fv: Option<usize>, out: &PathBuf) -> Result<u8, String> {
    let data = std::fs::read(fd).map_err(|e| format!("{}: {}", fd.display(), e))?;
    let img = fv::parse(&data);
    let (vi, fi) = locate(&img, guid, only_fv)?;
    let bytes = read_ffs(file)?;
    let ed = Edit { replace: Some((fi, bytes)), delete: None, append: None };
    let new = edit::apply_edit(&data, &img, vi, &ed)?;
    std::fs::write(out, &new).map_err(|e| format!("{}: {}", out.display(), e))?;
    println!("replaced {} in FV{} -> {}", guid, vi, out.display());
    Ok(0)
}

fn run_delete(fd: &PathBuf, guid: &str, only_fv: Option<usize>, out: &PathBuf) -> Result<u8, String> {
    let data = std::fs::read(fd).map_err(|e| format!("{}: {}", fd.display(), e))?;
    let img = fv::parse(&data);
    let (vi, fi) = locate(&img, guid, only_fv)?;
    let ed = Edit { replace: None, delete: Some(fi), append: None };
    let new = edit::apply_edit(&data, &img, vi, &ed)?;
    std::fs::write(out, &new).map_err(|e| format!("{}: {}", out.display(), e))?;
    println!("deleted {} from FV{} -> {}", guid, vi, out.display());
    Ok(0)
}

fn run_insert(fd: &PathBuf, file: &PathBuf, vol: usize, out: &PathBuf) -> Result<u8, String> {
    let data = std::fs::read(fd).map_err(|e| format!("{}: {}", fd.display(), e))?;
    let img = fv::parse(&data);
    if vol >= img.volumes.len() {
        return Err(format!("FV{} does not exist ({} volumes)", vol, img.volumes.len()));
    }
    let bytes = read_ffs(file)?;
    let ed = Edit { replace: None, delete: None, append: Some(bytes) };
    let new = edit::apply_edit(&data, &img, vol, &ed)?;
    std::fs::write(out, &new).map_err(|e| format!("{}: {}", out.display(), e))?;
    println!("inserted {} into FV{} -> {}", file.display(), vol, out.display());
    Ok(0)
}
