use std::path::PathBuf;
use std::process::Command;

const NEED_IMAGE: &str = "requires RSEZE_FD (or ../../inputs/base/Crisis.fd)";
const PAYLOAD_OFF: usize = 0x1DFE90;
const PAYLOAD_LEN: usize = 0x2000000;

fn base_fd() -> PathBuf {
    if let Some(p) = std::env::var_os("RSEZE_FD") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../inputs/base/Crisis.fd")
}

fn run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_rseze"))
        .args(args)
        .output()
        .expect("spawn rseze");
    assert!(
        out.status.success(),
        "rseze {:?} failed (code {:?}): {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn unpack_to(dir: &PathBuf, fd: &PathBuf) {
    let _ = std::fs::remove_dir_all(dir);
    run(&["unpack", fd.to_str().unwrap(), "-o", dir.to_str().unwrap(), "--force"]);
}

fn splice_payload(base: &PathBuf, payload: &PathBuf, out: &PathBuf) {
    let mut img = std::fs::read(base).unwrap();
    let pay = std::fs::read(payload).unwrap();
    img[PAYLOAD_OFF..PAYLOAD_OFF + PAYLOAD_LEN].copy_from_slice(&pay);
    std::fs::write(out, img).unwrap();
}

#[test]
#[ignore = "requires a signed Insyde FD via RSEZE_FD"]
fn volumes_and_module_count() {
    let fd = base_fd();
    assert!(fd.exists(), "{} not found", fd.display());
    let text = run(&["list", fd.to_str().unwrap()]);
    assert!(text.contains("Data Offset:0x11DFE90"));
    assert!(text.contains("Data Offset:0x125CE90"));
    assert!(text.contains("GUID:5473C07A-3DCB-4DCA-BD6F-1E9689E7349A (DXE)"));
    let fv1 = run(&["list", fd.to_str().unwrap(), "--fv", "1"]);
    let n = fv1
        .lines()
        .filter(|l| {
            l.split_whitespace()
                .nth(2)
                .map(|t| t.len() == 36 && t.matches('-').count() == 4)
                .unwrap_or(false)
        })
        .count();
    assert_eq!(n, 341, "inner DXE volume file count");
}

#[test]
#[ignore = "requires a signed Insyde FD via RSEZE_FD"]
fn module_line_and_extract_agree() {
    let fd = base_fd();
    assert!(fd.exists(), "{} not found", fd.display());
    let fv1 = run(&["list", fd.to_str().unwrap(), "--fv", "1"]);
    assert!(fv1.contains("SetupUtility"));
    let line = fv1
        .lines()
        .find(|l| l.contains("2848A12F-3F86-47C7-81D8-D3FD47B205B2"))
        .expect("CbsSetupDxeRPL present");
    let cols: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(cols[0], "DRIVER");
    assert_eq!(cols[1], "CbsSetupDxeRPL");
    let size = usize::from_str_radix(cols[cols.len() - 2].trim_start_matches("0x"), 16).unwrap();

    let tmp = std::env::temp_dir().join("rseze_test_cbs.ffs");
    run(&[
        "extract",
        fd.to_str().unwrap(),
        "--guid",
        "2848a12f-3f86-47c7-81d8-d3fd47b205b2",
        "--fv",
        "1",
        "-o",
        tmp.to_str().unwrap(),
    ]);
    let bytes = std::fs::read(&tmp).expect("read extract output");
    assert_eq!(bytes.len(), size);
    assert_eq!(
        &bytes[..16],
        &[0x2f, 0xa1, 0x48, 0x28, 0x86, 0x3f, 0xc7, 0x47, 0x81, 0xd8, 0xd3, 0xfd, 0x47, 0xb2, 0x05, 0xb2]
    );
    let _ = std::fs::remove_file(&tmp);
}

#[test]
#[ignore = "requires a signed Insyde FD via RSEZE_FD"]
fn validate_accepts_stock_image() {
    let fd = base_fd();
    assert!(fd.exists(), "{} not found", fd.display());
    let out = Command::new(env!("CARGO_BIN_EXE_rseze"))
        .args(["validate", fd.to_str().unwrap()])
        .output()
        .expect("spawn rseze");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "validate reported issues:\n{}\n{}",
        text,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("0 issue(s)"), "{}", text);
}

#[test]
#[ignore = "requires a signed Insyde FD via RSEZE_FD"]
fn truncated_image_is_rejected() {
    let fd = base_fd();
    assert!(fd.exists(), "{} not found", fd.display());
    let data = std::fs::read(&fd).expect("read fd");
    let cut = data.len() / 2;
    let tmp = std::env::temp_dir().join("rseze_test_truncated.fd");
    std::fs::write(&tmp, &data[..cut]).expect("write truncated");
    let out = Command::new(env!("CARGO_BIN_EXE_rseze"))
        .args(["validate", tmp.to_str().unwrap()])
        .output()
        .expect("spawn rseze");
    assert!(!out.status.success(), "truncated image must not validate");
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn cli_rejects_missing_file() {
    let out = Command::new(env!("CARGO_BIN_EXE_rseze"))
        .args(["info", "definitely-not-here.fd"])
        .output()
        .expect("spawn rseze");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("error:"));
    let _ = NEED_IMAGE;
}

#[test]
#[ignore = "requires a signed Insyde FD via RSEZE_FD"]
fn unpack_pack_payload_is_identical() {
    let fd = base_fd();
    assert!(fd.exists(), "{} not found", fd.display());
    let dir = std::env::temp_dir().join("rseze_test_unpack");
    unpack_to(&dir, &fd);
    assert!(dir.join("IMAGE.json").exists());
    assert!(dir.join("FV01").is_dir());
    let out = std::env::temp_dir().join("rseze_test_payload.bin");
    run(&["pack", fd.to_str().unwrap(), dir.to_str().unwrap(), "-o", out.to_str().unwrap()]);

    let base = std::fs::read(&fd).unwrap();
    let packed = std::fs::read(&out).unwrap();
    assert_eq!(packed.len(), PAYLOAD_LEN);
    assert_eq!(&base[PAYLOAD_OFF..PAYLOAD_OFF + PAYLOAD_LEN], &packed[..]);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&out);
}

#[test]
#[ignore = "requires a signed Insyde FD via RSEZE_FD"]
fn config_rewrites_bvdt_version() {
    let fd = base_fd();
    assert!(fd.exists(), "{} not found", fd.display());
    let dir = std::env::temp_dir().join("rseze_test_cfg_src");
    unpack_to(&dir, &fd);
    let yml = std::env::temp_dir().join("rseze_test_cfg.yml");
    std::fs::write(&yml, "bios:\n  version: KURISU_TEST_V1\n").unwrap();
    let payload = std::env::temp_dir().join("rseze_test_cfg_payload.bin");
    run(&[
        "pack",
        fd.to_str().unwrap(),
        dir.to_str().unwrap(),
        "-o",
        payload.to_str().unwrap(),
        "--config",
        yml.to_str().unwrap(),
    ]);
    let p = std::fs::read(&payload).unwrap();
    assert!(p.windows(19).any(|w| w == b"$KURISU_TEST_V1\x00\x00\x00\x00"));
    assert!(!p.windows(13).any(|w| w == b"$MRID6_23_V40"));

    std::fs::write(&yml, "bios:\n  version: KURISU_MRID6_23_V01_TOO_LONG\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_rseze"))
        .args([
            "pack",
            fd.to_str().unwrap(),
            dir.to_str().unwrap(),
            "-o",
            payload.to_str().unwrap(),
            "--config",
            yml.to_str().unwrap(),
        ])
        .output()
        .expect("spawn rseze");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("slot allows 24"));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&yml);
    let _ = std::fs::remove_file(&payload);
}

#[test]
#[ignore = "requires a signed Insyde FD via RSEZE_FD"]
fn one_module_edit_changes_one_module() {
    let fd = base_fd();
    assert!(fd.exists(), "{} not found", fd.display());
    let dir = std::env::temp_dir().join("rseze_test_edit");
    unpack_to(&dir, &fd);
    let module = std::fs::read_dir(dir.join("FV01"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "ffs").unwrap_or(false))
        .find(|p| std::fs::metadata(p).map(|m| m.len() > 200_000).unwrap_or(false))
        .expect("large module present");
    let mut bytes = std::fs::read(&module).unwrap();
    bytes[0x200] ^= 0x41;
    std::fs::write(&module, &bytes).unwrap();

    let payload = std::env::temp_dir().join("rseze_test_edit_payload.bin");
    run(&["pack", fd.to_str().unwrap(), dir.to_str().unwrap(), "-o", payload.to_str().unwrap()]);
    let full = std::env::temp_dir().join("rseze_test_edit_full.bin");
    splice_payload(&fd, &payload, &full);

    let check = Command::new(env!("CARGO_BIN_EXE_rseze"))
        .args(["validate", full.to_str().unwrap()])
        .output()
        .expect("spawn rseze");
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stdout)
    );

    let diff = run(&["diff", fd.to_str().unwrap(), full.to_str().unwrap()]);
    assert!(diff.contains("1 module(s) differ"), "{}", diff);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&payload);
    let _ = std::fs::remove_file(&full);
}