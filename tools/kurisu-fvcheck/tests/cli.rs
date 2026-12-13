use std::process::Command;

#[test]
#[ignore = "requires RSEZE_FD pointing at a signed 35.5MB wrapper or 32MB payload"]
fn real_image_check_runs() {
    let fd = std::env::var("RSEZE_FD").expect("RSEZE_FD must point at an image");
    let out = Command::new(env!("CARGO_BIN_EXE_kurisu-fvcheck"))
        .args(["check", fd.as_str()])
        .output()
        .expect("spawn kurisu-fvcheck");
    let code = out.status.code().unwrap_or(-1);
    assert!(
        code == 0 || code == 1,
        "unexpected exit code {}: {}",
        code,
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("summary:"), "{}", text);
    assert!(text.contains("HFDM"), "{}", text);
}
