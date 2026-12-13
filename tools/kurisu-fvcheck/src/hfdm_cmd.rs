use anyhow::{bail, Context, Result};
use std::path::Path;

use crate::hfdm_report;
use crate::payload;

pub fn run(
    image: &Path,
    verify_only: bool,
    update: bool,
    cover: Option<(usize, usize)>,
    out: Option<&Path>,
    offset: Option<usize>,
    len: usize,
) -> Result<u8> {
    let loaded = payload::load(image, offset, len)?;
    let mut pl = loaded.payload_vec();
    let info = match hfdm_report::parse(&pl) {
        Ok(Some(info)) => info,
        Ok(None) => {
            eprintln!("hfdm verify FAIL: HFDM not found in payload");
            return Ok(1);
        }
        Err(e) => {
            eprintln!("hfdm verify FAIL: {:#}", e);
            return Ok(1);
        }
    };
    println!(
        "HFDM @0x{:X} size 0x{:X} entries {} entry size 0x{:X}",
        info.off,
        info.size,
        info.entries.len(),
        info.entry_size
    );

    let do_update = update || cover.is_some();
    if do_update {
        if let Some((start, clen)) = cover {
            let res = hfdm_report::extend_cover(&mut pl, &info, start, clen)?;
            if res.changed {
                println!(
                    "cover: entry [{}] region 0x{:X}..0x{:X} rsz 0x{:X} -> 0x{:X}",
                    res.index,
                    res.roff,
                    res.roff.saturating_add(res.new_rsz),
                    res.old_rsz,
                    res.new_rsz
                );
            } else {
                println!(
                    "cover: 0x{:X}..0x{:X} already covered by existing entries",
                    start,
                    start.saturating_add(clen)
                );
            }
        }
        let (updated, n) = kurisu_sign::hfdm::update_hfdm_strict(&pl, true)?;
        println!("hfdm updated {} entries", n);
        let checked = match kurisu_sign::hfdm::verify_hfdm_strict(&updated) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("hfdm verify FAIL: {:#}", e);
                return Ok(1);
            }
        };
        println!("hfdm verify PASS (strict): {} entries", checked);
        // Writing in place is convenient for work/release/custom.fd, but the
        // pristine vendor image must never be mutated by accident.
        let target = match out {
            Some(p) => p,
            None => {
                let text = image.to_string_lossy();
                if text.contains("inputs/base") || text.contains("inputs\\base") {
                    bail!("refusing to modify a base image in place; pass -o <out>");
                }
                image
            }
        };
        let data = loaded.replace_payload(&updated)?;
        std::fs::write(target, &data).with_context(|| format!("{}", target.display()))?;
        println!("written {}", target.display());
        return Ok(0);
    }

    let _ = verify_only;
    match kurisu_sign::hfdm::verify_hfdm_strict(&pl) {
        Ok(n) => {
            println!("hfdm verify PASS (strict): {} entries", n);
            Ok(0)
        }
        Err(e) => {
            eprintln!("hfdm verify FAIL: {:#}", e);
            Ok(1)
        }
    }
}
