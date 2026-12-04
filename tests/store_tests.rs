use kevi::api::{
    load_vault_file, save_vault_file, ByteStore, FileByteStore, VaultData, VaultEntry,
};
use secrecy::{ExposeSecret, SecretString};
use tempfile::tempdir;

#[test]
fn test_add_and_get_entry() {
    let dir = tempdir().unwrap();
    let _path = dir.path().join("vault.ron");
    let pw = "testpw";

    let entry = VaultEntry {
        label: "testsite".into(),
        username: Some(SecretString::new("tester".into())),
        password: SecretString::new("1234".into()),
        notes: None,
    };

    let vault = VaultData {
        entries: vec![entry.clone()],
        otps: vec![],
    };
    save_vault_file(&vault, &_path, pw).unwrap();

    let loaded = load_vault_file(&_path, pw).unwrap();
    assert_eq!(loaded.entries.len(), 1);
    assert_eq!(loaded.entries[0].label, "testsite");
    assert_eq!(
        loaded.entries[0].username.as_ref().unwrap().expose_secret(),
        "tester"
    );
    assert_eq!(loaded.entries[0].password.expose_secret(), "1234");
}

#[test]
fn test_remove_entry() {
    let dir = tempdir().unwrap();
    let _path = dir.path().join("vault.ron");
    let pw = "testpw";

    let mut vault = VaultData {
        entries: vec![
            VaultEntry {
                label: "one".into(),
                username: None,
                password: SecretString::new("p1".into()),
                notes: None,
            },
            VaultEntry {
                label: "two".into(),
                username: None,
                password: SecretString::new("p2".into()),
                notes: None,
            },
        ],
        otps: vec![],
    };
    save_vault_file(&vault, &_path, pw).unwrap();

    vault.entries.retain(|e| e.label != "one");
    save_vault_file(&vault, &_path, pw).unwrap();

    let reloaded = load_vault_file(&_path, pw).unwrap();
    assert_eq!(reloaded.entries.len(), 1);
    assert_eq!(reloaded.entries[0].label, "two");
}

#[test]
#[cfg(unix)]
fn file_byte_store_reports_open_and_read_errors() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();

    // Reading a directory succeeds on File::open but fails on read_to_end
    let dir_path = dir.path().join("vault-dir");
    std::fs::create_dir(&dir_path).unwrap();
    let dir_store = FileByteStore::new(dir_path);
    let read_err = dir_store.read().unwrap_err();
    assert!(read_err.to_string().contains("Failed to read vault file"));

    // Reading a 000-mode file fails on File::open with non-NotFound error
    let unreadable = dir.path().join("unreadable.ron");
    std::fs::write(&unreadable, b"data").unwrap();
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable_store = FileByteStore::new(unreadable.clone());
    let open_err = unreadable_store.read().unwrap_err();
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(open_err.to_string().contains("Failed to open vault file"));
}
