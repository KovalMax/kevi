use crossterm::event::KeyCode;
use kevi::api::{
    load_vault_file, render_confirm, render_form, save_vault_file, App, ByteStore, Config,
    DerivedKey, FileByteStore, HeaderParams, KeviError, KeviHeader, KeyResolver, OtpAddOptions,
    OtpAlgorithm, OtpHandlers, OtpRemoveOptions, RonCodec, VaultCodec, VaultData, VaultEntry,
    VaultResult, VaultService, View,
};
use ratatui::{backend::TestBackend, Terminal};
use secrecy::SecretString;
use serial_test::serial;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;

#[test]
#[serial]
fn vault_alias_is_readable_but_neither_save_path_can_change_it() {
    let fixture = tempdir().unwrap();
    let target = fixture.path().join("target");
    let alias = fixture.path().join("alias");
    let vault = VaultData::default();
    save_vault_file(&vault, &target, "fixture-password").unwrap();
    let original = fs::read(&target).unwrap();
    symlink(&target, &alias).unwrap();

    assert!(load_vault_file(&alias, "fixture-password").is_ok());
    assert!(save_vault_file(&vault, &alias, "fixture-password")
        .unwrap_err()
        .to_string()
        .contains("target"));
    let store = FileByteStore::new_with_backups(alias.clone(), 2);
    assert_eq!(store.read().unwrap(), original);
    assert!(store.write(b"fixture ciphertext").is_err());
    assert_eq!(fs::read_link(&alias).unwrap(), target);
    assert_eq!(fs::read(&target).unwrap(), original);
    assert!(!fixture.path().join("alias.1").exists());
    assert!(!fixture.path().join("target.1").exists());
}

#[test]
#[serial]
fn backup_failure_preserves_the_primary_and_existing_parent_mode() {
    let fixture = tempdir().unwrap();
    let parent = fixture.path().join("vaults");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o750)).unwrap();
    let primary = parent.join("vault");
    let vault = VaultData::default();
    let prior = std::env::var_os("KEVI_BACKUPS");
    std::env::set_var("KEVI_BACKUPS", "2");
    save_vault_file(&vault, &primary, "fixture-password").unwrap();
    let original = fs::read(&primary).unwrap();
    fs::create_dir(parent.join("vault.1")).unwrap();
    let replacement = save_vault_file(&vault, &primary, "fixture-password");
    match prior {
        Some(value) => std::env::set_var("KEVI_BACKUPS", value),
        None => std::env::remove_var("KEVI_BACKUPS"),
    }

    assert!(replacement.unwrap_err().to_string().contains("backup"));
    assert_eq!(fs::read(&primary).unwrap(), original);
    assert!(load_vault_file(&primary, "fixture-password").is_ok());
    assert_eq!(
        fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o750
    );
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 2);
}

#[test]
#[serial]
fn public_save_helper_rejects_overflow_before_creating_the_parent() {
    let fixture = tempdir().unwrap();
    let parent = fixture.path().join("absent");
    let prior = std::env::var_os("KEVI_BACKUPS");
    std::env::set_var("KEVI_BACKUPS", "999999999999999999999999999999");
    let result = save_vault_file(
        &VaultData::default(),
        &parent.join("vault"),
        "fixture-password",
    );
    match prior {
        Some(value) => std::env::set_var("KEVI_BACKUPS", value),
        None => std::env::remove_var("KEVI_BACKUPS"),
    }
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("between 0 and 100"));
    assert!(!parent.exists());
}

#[test]
fn explicit_backup_count_is_checked_before_creating_a_destination() {
    let fixture = tempdir().unwrap();
    let parent = fixture.path().join("absent");
    let store = FileByteStore::new_with_backups(parent.join("vault"), 101);
    let error = store.write(b"fixture bytes").unwrap_err();
    assert!(matches!(error, KeviError::Vault(_)));
    assert!(error.to_string().contains("100"));
    assert!(!parent.exists());
}

#[test]
fn maximum_count_rotates_to_100_in_order_and_zero_does_not_rotate() {
    let fixture = tempdir().unwrap();
    let primary = fixture.path().join("vault");
    let store = FileByteStore::new_with_backups(primary.clone(), 100);
    store.write(b"original primary").unwrap();
    // Seed just the occupied boundary slots, using the same private write adapter.
    for index in [98, 99, 100] {
        let path = fixture.path().join(format!("vault.{index}"));
        FileByteStore::new_with_backups(path, 0)
            .write(&[index])
            .unwrap();
    }
    store.write(b"new primary").unwrap();
    for (suffix, expected) in [(1, &b"original primary"[..]), (99, &[98]), (100, &[99])] {
        let path = fixture.path().join(format!("vault.{suffix}"));
        assert_eq!(fs::read(&path).unwrap(), expected);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(!fixture.path().join("vault.101").exists());
    FileByteStore::new_with_backups(primary, 0)
        .write(b"no rotation")
        .unwrap();
    assert_eq!(
        fs::read(fixture.path().join("vault.1")).unwrap(),
        b"original primary"
    );
}

#[test]
fn new_vault_write_never_replaces_an_existing_file() {
    let fixture = tempdir().unwrap();
    let primary = fixture.path().join("vault");
    let store = FileByteStore::new_with_backups(primary.clone(), 2);
    store.write(b"existing").unwrap();
    assert!(store.write_new(b"new").is_err());
    assert_eq!(fs::read(&primary).unwrap(), b"existing");
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 1);
}

#[test]
fn unresolved_parent_traversal_is_an_error_in_read_and_write_plans() {
    let fixture = tempdir().unwrap();
    let paths = [
        fixture.path().join("missing/../new"),
        fixture.path().join("alias/new"),
    ];
    symlink("other-missing/..", fixture.path().join("alias")).unwrap();
    for path in paths {
        let store = FileByteStore::new_with_backups(path, 2);
        assert!(store
            .read_for_update()
            .unwrap_err()
            .to_string()
            .contains("parent traversal"));
        assert!(store
            .write(b"fixture")
            .unwrap_err()
            .to_string()
            .contains("parent traversal"));
    }
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 1);
}

#[test]
fn hard_linked_backup_is_refused_without_rotating_either_name() {
    let fixture = tempdir().unwrap();
    let primary = fixture.path().join("vault");
    let elsewhere = fixture.path().join("other");
    let backup = fixture.path().join("vault.1");
    let store = FileByteStore::new(primary.clone());
    store.write(b"first").unwrap();
    FileByteStore::new(elsewhere.clone())
        .write(b"independent")
        .unwrap();
    fs::hard_link(&elsewhere, &backup).unwrap();
    assert!(store
        .write(b"second")
        .unwrap_err()
        .to_string()
        .contains("backup"));
    assert_eq!(fs::read(&primary).unwrap(), b"first");
    assert_eq!(fs::read(&elsewhere).unwrap(), b"independent");
    assert_eq!(fs::read(&backup).unwrap(), b"independent");
}

#[derive(Default)]
struct CountingResolver {
    acquisitions: AtomicUsize,
    publications: AtomicUsize,
}

impl KeyResolver for CountingResolver {
    fn resolve_for_header(&self, _: &KeviHeader) -> VaultResult<DerivedKey> {
        self.acquisitions.fetch_add(1, Ordering::Relaxed);
        Err(KeviError::vault("unexpected fixture key acquisition"))
    }

    fn resolve_for_new_vault(&self, _: HeaderParams, _: [u8; 16]) -> VaultResult<DerivedKey> {
        self.acquisitions.fetch_add(1, Ordering::Relaxed);
        Err(KeviError::vault("unexpected fixture key acquisition"))
    }

    fn publish(&self, _: &KeviHeader, _: &kevi::api::AcquiredKey) {
        self.publications.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn alias_entry_and_otp_mutations_stop_before_key_resolution() {
    let fixture = tempdir().unwrap();
    let target = fixture.path().join("target");
    let alias = fixture.path().join("alias");
    let original = kevi::api::encrypt_vault(
        &RonCodec.encode(&VaultData::default()).unwrap(),
        "fixture-password",
    )
    .unwrap();
    FileByteStore::new(target.clone()).write(&original).unwrap();
    symlink(&target, &alias).unwrap();
    let store: Arc<dyn ByteStore> = Arc::new(FileByteStore::new(alias.clone()));
    let codec: Arc<dyn VaultCodec> = Arc::new(RonCodec);
    let resolver = Arc::new(CountingResolver::default());
    let key_resolver: Arc<dyn KeyResolver> = resolver.clone();
    let service = Arc::new(VaultService::new(store, codec, key_resolver));
    let entry = VaultEntry {
        label: "fixture".into(),
        username: None,
        password: SecretString::from("fixture"),
        notes: None,
    };
    assert!(service
        .add_entry(entry)
        .unwrap_err()
        .to_string()
        .contains("target path"));
    assert!(service
        .remove_entry("fixture")
        .unwrap_err()
        .to_string()
        .contains("target path"));
    let config = Config {
        vault_path: alias.clone().into(),
        clipboard_ttl: None,
        backups: Some(2),
        generator_length: None,
        generator_words: None,
        generator_sep: None,
        avoid_ambiguous: None,
        default_profile: None,
        profiles: Default::default(),
    };
    let otp = OtpHandlers::create(&config, service.clone());
    let add = OtpAddOptions {
        name: "fixture".into(),
        secret: Some("JBSWY3DPEHPK3PXP".into()),
        from_uri: None,
        issuer: None,
        username: None,
        digits: 6,
        period: 30,
        algorithm: OtpAlgorithm::Sha1,
        notes: None,
        on_duplicate_override: false,
    };
    let remove = OtpRemoveOptions {
        name: "fixture".into(),
        yes: true,
    };
    assert!(otp
        .handle_add(&add)
        .await
        .unwrap_err()
        .to_string()
        .contains("target path"));
    assert!(otp
        .handle_remove(remove)
        .await
        .unwrap_err()
        .to_string()
        .contains("target path"));
    let mut app = App::new(Vec::new());
    app.enter_add();
    app.form_label = "fixture".into();
    app.form_password = "fixture".into();
    app.handle_key_event(KeyCode::Enter, 0, service.clone())
        .await
        .unwrap();
    assert!(matches!(app.view, View::AddModal));
    assert!(app.toast_message().unwrap().contains("target path"));
    let mut terminal = Terminal::new(TestBackend::new(100, 18)).unwrap();
    let draw = terminal.draw(|frame| render_form(frame, &app)).unwrap();
    assert!(draw
        .buffer
        .content
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>()
        .contains("Save failed:"));

    let dummy_entry = VaultEntry {
        label: "fixture".into(),
        username: None,
        password: SecretString::from("fixture"),
        notes: None,
    };
    let mut app = App::new(vec![dummy_entry]);
    app.enter_confirm_delete();
    app.handle_key_event(KeyCode::Char('y'), 0, service)
        .await
        .unwrap();
    assert!(matches!(app.view, View::ConfirmDelete));
    let draw = terminal.draw(|frame| render_confirm(frame, &app)).unwrap();
    assert!(draw
        .buffer
        .content
        .iter()
        .map(|cell| cell.symbol())
        .collect::<String>()
        .contains("Delete failed:"));
    assert_eq!(resolver.acquisitions.load(Ordering::Relaxed), 0);
    assert_eq!(resolver.publications.load(Ordering::Relaxed), 0);
    assert_eq!(fs::read_link(&alias).unwrap(), target);
    assert_eq!(fs::read(&target).unwrap(), original);
    assert_eq!(fs::read_dir(fixture.path()).unwrap().count(), 2);
}
