use assert_cmd::Command;
use kevi::api::{save_file_config, save_vault_file, FileConfig, VaultData};
use predicates::prelude::*;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use tempfile::tempdir;

#[path = "support/private_config.rs"]
mod private_config;
use private_config::write_private_config;

fn cli() -> Command {
    let mut command = Command::cargo_bin("kevi").unwrap();
    command.env_clear();
    command
}

fn profile(base: &Path, args: &[&str]) -> Command {
    let mut command = cli();
    command
        .env("KEVI_CONFIG_DIR", base)
        .arg("profile")
        .args(args);
    command
}

#[test]
fn queries_do_not_create_or_replace_config() {
    let fixture = tempdir().unwrap();
    let base = fixture.path().join("config");
    profile(&base, &["list"]).assert().success();
    profile(&base, &["default"]).assert().success();
    profile(&base, &["show", "missing"]).assert().failure();
    assert!(!base.exists());

    let path = base.join("kevi/config.toml");
    let original =
        b"# preserve me\ndefault_profile = 'work'\n[profiles.work]\nvault_path = 'vault'\n";
    write_private_config(&path, original);
    let inode = fs::metadata(&path).unwrap().ino();
    for args in [&["list"][..], &["default"], &["show", "work"]] {
        profile(&base, args).assert().success();
    }
    assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[tokio::test]
async fn malformed_config_is_preserved_through_cli_and_public_save() {
    let fixture = tempdir().unwrap();
    let path = fixture.path().join("kevi/config.toml");
    let original = b"sensitive-marker = [";
    write_private_config(&path, original);
    profile(fixture.path(), &["add", "work", "--path", "dummy-vault"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("not valid TOML"))
        .stderr(predicate::str::contains("sensitive-marker").not());
    assert!(save_file_config(&path, &FileConfig::default())
        .await
        .is_err());
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn explicit_override_requires_a_private_directory_and_file() {
    let fixture = tempdir().unwrap();
    let path = fixture.path().join("kevi/config.toml");
    write_private_config(&path, b"# fixture");
    let parent = path.parent().unwrap();
    for (object, unsafe_mode, safe_mode) in [(path.as_path(), 0o644, 0o600), (parent, 0o755, 0o700)]
    {
        fs::set_permissions(object, fs::Permissions::from_mode(unsafe_mode)).unwrap();
        profile(fixture.path(), &["add", "work", "--path", "dummy-vault"])
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains("KEVI_CONFIG_DIR"));
        assert_eq!(fs::metadata(object).unwrap().mode() & 0o777, unsafe_mode);
        assert_eq!(fs::read(&path).unwrap(), b"# fixture");
        fs::set_permissions(object, fs::Permissions::from_mode(safe_mode)).unwrap();
    }
}

#[test]
fn profile_save_commits_private_config_without_creating_backups() {
    let fixture = tempdir().unwrap();
    let base = fixture.path().join("config");
    let path = base.join("kevi/config.toml");
    profile(&base, &["add", "work", "--path", "dummy-vault"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Profile \"work\" set"));
    profile(&base, &["default", "work"]).assert().success();
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    let parent = path.parent().unwrap();
    assert_eq!(fs::metadata(parent).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::read_dir(parent).unwrap().count(), 1);
}

#[test]
fn config_symlink_leaf_is_not_read_or_replaced() {
    let fixture = tempdir().unwrap();
    let path = fixture.path().join("kevi/config.toml");
    let target = fixture.path().join("kevi/target");
    write_private_config(&target, b"# fixture");
    symlink(&target, &path).unwrap();
    profile(fixture.path(), &["list"]).assert().failure();
    profile(fixture.path(), &["default", "--clear"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());
    assert_eq!(fs::read_link(&path).unwrap(), target);
    assert_eq!(fs::read(&target).unwrap(), b"# fixture");
}

#[test]
fn unavailable_config_and_data_locations_never_discover_cwd() {
    let fixture = tempdir().unwrap();
    // A relative HOME is not a usable platform default location; the child has no
    // XDG or KEVI directory overrides, and both bait files belong to the fixture.
    let path = fixture.path().join("kevi/config.toml");
    write_private_config(&path, b"invalid config in CWD [");
    let vault = fixture.path().join("fixture.vault");
    save_vault_file(&VaultData::default(), &vault, "fixture-password").unwrap();
    let command = || {
        let mut command = cli();
        command
            .env("HOME", "relative-home")
            .current_dir(fixture.path());
        command
    };
    command()
        .arg("header")
        .arg("--path")
        .arg(&vault)
        .assert()
        .success();
    command()
        .arg("header")
        .arg("--path")
        .arg("fixture.vault")
        .assert()
        .success();
    command()
        .arg("header")
        .assert()
        .failure()
        .stderr(predicate::str::contains("specify --path"));
    command()
        .args(["--profile", "work", "header"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("KEVI_CONFIG_DIR"));
    command()
        .args(["profile", "list"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("KEVI_CONFIG_DIR"));
    assert_eq!(fs::read(&path).unwrap(), b"invalid config in CWD [");
}

#[test]
fn relative_override_is_explicit_but_cannot_cross_a_missing_parent() {
    let fixture = tempdir().unwrap();
    let configure = |selector: &str| {
        let mut command = cli();
        command
            .current_dir(fixture.path())
            .env("KEVI_CONFIG_DIR", selector)
            .arg("profile");
        command
    };
    configure("relative").arg("list").assert().success();
    assert!(!fixture.path().join("relative").exists());
    configure("relative")
        .args(["add", "work", "--path", "vault"])
        .assert()
        .success();
    let path = fixture.path().join("relative/kevi/config.toml");
    let original = fs::read(&path).unwrap();
    configure("missing/../relative")
        .arg("list")
        .assert()
        .failure();
    configure("missing/../relative")
        .args(["default", "work"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());
    assert!(!fixture.path().join("missing").exists());
    assert_eq!(fs::read(&path).unwrap(), original);
}

#[test]
fn cli_rejects_backup_count_and_overflow_before_creating_a_vault() {
    let fixture = tempdir().unwrap();
    let parent = fixture.path().join("absent");
    for count in ["101", "999999999999999999999999999999"] {
        cli()
            .env("KEVI_CONFIG_DIR", fixture.path())
            .env("KEVI_BACKUPS", count)
            .env("KEVI_PASSWORD", "fixture-password")
            .env("KEVI_INSECURE_CACHE_FALLBACK", "1")
            .arg("init")
            .arg(parent.join("vault"))
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::contains("between 0 and 100"));
        assert!(!parent.exists());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn config_verifies_extended_acl_without_rejecting_deny_only_entries() {
    let fixture = tempdir().unwrap();
    let path = fixture.path().join("kevi/config.toml");
    write_private_config(&path, b"# fixture");
    let acl = |entry: &str| {
        assert!(std::process::Command::new("/bin/chmod")
            .env_clear()
            .args(["+a", entry])
            .arg(path.parent().unwrap())
            .status()
            .unwrap()
            .success());
    };
    acl("group:everyone deny delete");
    profile(fixture.path(), &["add", "work", "--path", "dummy-vault"])
        .assert()
        .success();
    let original = fs::read(&path).unwrap();
    acl("group:everyone allow list,search");
    profile(fixture.path(), &["list"]).assert().failure();
    profile(fixture.path(), &["default", "--clear"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty());
    assert_eq!(fs::read(&path).unwrap(), original);
}
