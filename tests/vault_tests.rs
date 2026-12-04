use kevi::api::{
    dk_session_file_for, load_vault_file, path_identity, save_vault_file, AddOptions, Config,
    DerivedKeyStored, GetField, Vault, VaultData, VaultEntry,
};
use secrecy::SecretString;
use std::env;
use std::path::PathBuf;
use tempfile::tempdir;

fn setup_vault_path(file_name: &str) -> PathBuf {
    let dir = tempdir().unwrap();
    dir.path().join(file_name)
}

#[tokio::test]
#[serial_test::serial]
async fn test_handle_get_existing_entry() {
    let path = setup_vault_path("vault.ron");
    let pw = "testpw";
    let entry = VaultData {
        entries: vec![VaultEntry {
            label: "gettest".into(),
            username: Some(SecretString::new("user".into())),
            password: SecretString::new("secret".into()),
            notes: Some("note".into()),
        }],
        otps: vec![],
    };

    save_vault_file(&entry, &path, pw).unwrap();
    let config = Config::create(Some(path.clone()), None).unwrap();
    let vault = Vault::create(&config);
    env::set_var("KEVI_PASSWORD", pw);
    let result = vault
        .handle_get("gettest", GetField::Password, true, None, false, false)
        .await;
    assert!(result.is_ok());
    vault
        .handle_get("gettest", GetField::Password, true, None, true, false)
        .await
        .unwrap();
}

#[tokio::test]
#[serial_test::serial]
async fn test_handle_rm_existing_entry() {
    let path = setup_vault_path("vault.ron");
    let pw = "testpw";
    let entry = VaultData {
        entries: vec![VaultEntry {
            label: "rmtest".into(),
            username: None,
            password: SecretString::new("pw".into()),
            notes: None,
        }],
        otps: vec![],
    };

    save_vault_file(&entry, &path, pw).unwrap();
    let config = Config::create(Some(path.clone()), None).unwrap();
    let vault = Vault::create(&config);
    env::set_var("KEVI_PASSWORD", pw);
    let result = vault.handle_rm("rmtest", true).await;
    assert!(result.is_ok());

    let loaded = load_vault_file(&path, pw).unwrap();
    assert!(!loaded.entries.iter().any(|e| e.label == "rmtest"));
}

#[tokio::test]
#[serial_test::serial]
async fn test_handle_get_missing_entry_is_ok() {
    let path = setup_vault_path("vault.ron");
    let pw = "testpw";
    let entry = VaultData {
        entries: vec![],
        otps: vec![],
    };

    save_vault_file(&entry, &path, pw).unwrap();
    let config = Config::create(Some(path.clone()), None).unwrap();
    let vault = Vault::create(&config);
    env::set_var("KEVI_PASSWORD", pw);
    let result = vault
        .handle_get("missing", GetField::Password, true, None, false, false)
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
#[serial_test::serial]
async fn test_handle_get_empty_optional_field_is_ok() {
    let path = setup_vault_path("vault.ron");
    let pw = "testpw";
    let entry = VaultData {
        entries: vec![VaultEntry {
            label: "no-notes".into(),
            username: None,
            password: SecretString::new("secret".into()),
            notes: None,
        }],
        otps: vec![],
    };

    save_vault_file(&entry, &path, pw).unwrap();
    let config = Config::create(Some(path.clone()), None).unwrap();
    let vault = Vault::create(&config);
    env::set_var("KEVI_PASSWORD", pw);
    let result = vault
        .handle_get("no-notes", GetField::Notes, true, None, false, false)
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
#[serial_test::serial]
async fn show_and_list_cover_optional_values_json_and_missing_entries() {
    #[cfg(target_os = "linux")]
    let directory = tempfile::tempdir_in(
        std::env::var_os("HOME").expect("CI provides a protected home directory"),
    )
    .unwrap();
    #[cfg(not(target_os = "linux"))]
    let directory = tempdir().unwrap();
    let path = directory.path().join("vault.ron");
    let password = "test-password";
    let data = VaultData {
        entries: vec![
            VaultEntry {
                label: "GitHub".into(),
                username: Some(SecretString::new("alice".into())),
                password: SecretString::new("hidden-secret".into()),
                notes: Some("work account".into()),
            },
            VaultEntry {
                label: "Local".into(),
                username: Some(SecretString::new("".into())),
                password: SecretString::new("other-secret".into()),
                notes: None,
            },
        ],
        otps: vec![],
    };
    save_vault_file(&data, &path, password).unwrap();
    let config = Config::create(Some(path.clone()), None).unwrap();
    let vault = Vault::create(&config);
    env::set_var("KEVI_PASSWORD", password);
    vault.handle_unlock(Some(0)).await.unwrap();

    vault.handle_show("GitHub", false).await.unwrap();
    vault.handle_show("GitHub", true).await.unwrap();
    vault.handle_show("Local", false).await.unwrap();
    vault
        .handle_get("Local", GetField::User, true, None, true, false)
        .await
        .unwrap();
    assert!(vault.handle_show("missing", false).await.is_err());

    vault.handle_list(None, false, true).await.unwrap();
    vault.handle_list(None, true, true).await.unwrap();
    vault
        .handle_list(Some("git".into()), true, false)
        .await
        .unwrap();
    vault
        .handle_list(Some("absent".into()), false, false)
        .await
        .unwrap();

    struct FilesOnly;
    impl kevi::api::CacheCleanup for FilesOnly {
        fn native(&self, _: &str) -> kevi::api::VaultResult<()> {
            Ok(())
        }
        fn file(&self, path: &std::path::Path) -> kevi::api::VaultResult<()> {
            match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(_) => Err(kevi::api::CacheError::Delete.into()),
            }
        }
    }
    let session_path = dk_session_file_for(&path).unwrap();
    let session = DerivedKeyStored {
        schema: 1,
        identity: path_identity(&path).unwrap(),
        header_fingerprint_hex: "ab".repeat(32),
        issued_at_unix: 100,
        expires_at_unix: 200,
        key_b64: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
    }
    .encode()
    .unwrap();
    std::fs::write(&session_path, session).unwrap();
    let lock_result = vault.handle_lock_with(&FilesOnly);
    #[cfg(target_os = "linux")]
    {
        lock_result.unwrap();
        assert!(!session_path.exists());
    }
    #[cfg(target_os = "macos")]
    assert!(lock_result.is_err(), "macOS file cleanup fails closed");
}

#[tokio::test]
#[serial_test::serial]
async fn add_rejects_duplicate_and_rm_missing_entry_without_mutation() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("vault.ron");
    let password = "test-password";
    let data = VaultData {
        entries: vec![VaultEntry {
            label: "existing".into(),
            username: None,
            password: SecretString::new("secret".into()),
            notes: None,
        }],
        otps: vec![],
    };
    save_vault_file(&data, &path, password).unwrap();
    let config = Config::create(Some(path.clone()), None).unwrap();
    let vault = Vault::create(&config);
    env::set_var("KEVI_PASSWORD", password);
    vault
        .handle_add(AddOptions {
            generate: true,
            length: None,
            no_lower: false,
            no_upper: false,
            no_digits: false,
            no_symbols: false,
            allow_ambiguous: false,
            passphrase: false,
            words: None,
            sep: None,
            label: Some("existing".into()),
            user: Some("alice".into()),
            notes: Some("note".into()),
        })
        .await
        .unwrap();
    vault.handle_rm("absent", true).await.unwrap();
    assert_eq!(load_vault_file(&path, password).unwrap().entries.len(), 1);
}

#[tokio::test]
#[serial_test::serial]
async fn vault_handlers_cover_default_init_empty_user_allow_ambiguous_show_and_dir_read() {
    let directory = tempdir().unwrap();
    let cfg_dir = directory.path().join("cfg");
    let path = directory.path().join("vault.ron");
    let password = "test-password";

    let prev_cfg = env::var_os("KEVI_CONFIG_DIR");
    let prev_pw = env::var_os("KEVI_PASSWORD");
    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);
    env::set_var("KEVI_PASSWORD", password);

    let config = Config::create(Some(path.clone()), None).unwrap();
    let vault = Vault::create(&config);

    // handle_init(None) uses self.config.vault_path
    vault.handle_init(None).await.unwrap();
    assert!(path.exists());

    // handle_add with allow_ambiguous: true and empty username
    vault
        .handle_add(AddOptions {
            generate: true,
            length: Some(16),
            no_lower: false,
            no_upper: false,
            no_digits: false,
            no_symbols: false,
            allow_ambiguous: true,
            passphrase: false,
            words: None,
            sep: None,
            label: Some("anon".into()),
            user: Some(String::new()),
            notes: Some(String::new()),
        })
        .await
        .unwrap();

    // handle_show prints Username: (none) and Notes: (none)
    vault.handle_show("anon", false).await.unwrap();

    // load_vault_file on a directory fails on read_to_end
    #[cfg(unix)]
    {
        let dir_err = load_vault_file(directory.path(), password).unwrap_err();
        assert!(dir_err.to_string().contains("Failed to read vault file"));
    }

    match prev_pw {
        Some(v) => env::set_var("KEVI_PASSWORD", v),
        None => env::remove_var("KEVI_PASSWORD"),
    }
    match prev_cfg {
        Some(v) => env::set_var("KEVI_CONFIG_DIR", v),
        None => env::remove_var("KEVI_CONFIG_DIR"),
    }
}
