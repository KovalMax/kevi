use assert_cmd::prelude::*;
use std::process::Command;

#[test]
fn kevi_version_reports_build_metadata() {
    let mut cmd = Command::cargo_bin("kevi").unwrap();
    cmd.arg("--version");
    let output = cmd.assert().success();
    let stdout = std::str::from_utf8(&output.get_output().stdout).unwrap();
    assert!(stdout.contains(concat!("version: ", env!("CARGO_PKG_VERSION"))));
    let revision = stdout
        .lines()
        .find_map(|line| line.strip_prefix("revision: "))
        .expect("revision line");
    if let Some(tag) = option_env!("KEVI_RELEASE_TAG") {
        assert_eq!(revision, tag);
    } else {
        assert!(
            revision == "unknown"
                || (revision.len() >= 12 && revision.bytes().all(|byte| byte.is_ascii_hexdigit()))
        );
    }
    for field in ["build time (UTC):", "target:", "features:"] {
        assert!(stdout.contains(field));
    }
}
