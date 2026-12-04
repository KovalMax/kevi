use kevi::api::{
    load_file_config_with_path, save_file_config, Config, ConfigError, ConfigLoadError, FileConfig,
};
use serial_test::serial;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tempfile::tempdir;

#[path = "support/private_config.rs"]
mod private_config;
use private_config::write_private_config;

#[test]
#[serial]
fn create_fails_for_unknown_cli_profile() {
    let td = tempdir().expect("tempdir");
    env::set_var("KEVI_CONFIG_DIR", td.path().join("cfg"));
    env::remove_var("KEVI_VAULT_PATH");

    let legacy_create: fn(Option<PathBuf>, Option<String>) -> Result<Config, ConfigError> =
        Config::create;
    let err = legacy_create(None, Some("missing".into())).unwrap_err();
    assert_eq!(legacy_profile_name(&err), "missing");
    let expected = "profile \"missing\" is not defined in config.toml";
    assert_eq!(err.to_string(), expected);
    let err = Config::try_create(None, Some("missing".into())).unwrap_err();
    assert_eq!(err.to_string(), expected);
    assert!(matches!(
        err,
        ConfigLoadError::Profile(ConfigError::UnknownProfile(name)) if name == "missing"
    ));
    let invalid = ConfigError::InvalidProfile("work".into());
    assert_eq!(legacy_profile_name(&invalid), "work");
    assert_eq!(
        invalid.to_string(),
        "profile \"work\" is missing a vault_path"
    );
}

// Downstream exhaustive matches and tuple constructors must still compile.
fn legacy_profile_name(error: &ConfigError) -> &str {
    match error {
        ConfigError::UnknownProfile(name) | ConfigError::InvalidProfile(name) => name,
    }
}

#[test]
#[serial]
fn load_file_config_defaults_on_invalid_toml() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    let cfg_path = cfg_dir.join("kevi").join("config.toml");
    write_private_config(&cfg_path, "not = [valid toml");
    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);

    let (_path, cfg) = load_file_config_with_path();
    assert!(cfg.vault_path.is_none());
    assert!(cfg.profiles.is_none());
    let path = td.path().join("vault");
    let error = Config::try_create(Some(path.clone()), None).unwrap_err();
    assert!(matches!(error, ConfigLoadError::MalformedConfig));
    assert_eq!(
        error.to_string(),
        "Kevi config is not valid TOML for this application"
    );
    assert!(!error.to_string().contains("not = ["));
    assert!(matches!(
        Config::create(Some(path), None),
        Err(ConfigError::InvalidProfile(message)) if message == error.to_string()
    ));
}

#[test]
#[serial]
fn load_file_config_defaults_on_invalid_utf8() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    let cfg_path = cfg_dir.join("kevi").join("config.toml");
    write_private_config(&cfg_path, [0xff, 0xfe, 0xfd]);
    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);

    let (_path, cfg) = load_file_config_with_path();
    assert!(cfg.vault_path.is_none());
    assert!(cfg.profiles.is_none());
    let error = Config::try_create(Some(td.path().join("vault")), None).unwrap_err();
    assert!(matches!(error, ConfigLoadError::MalformedConfig));
}

#[test]
#[serial]
fn try_create_reports_unsafe_storage_without_exposing_path_or_content() {
    let td = tempdir().unwrap();
    let cfg_path = td.path().join("kevi/config.toml");
    write_private_config(&cfg_path, "# fixture-content");
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o644)).unwrap();
    env::set_var("KEVI_CONFIG_DIR", td.path());

    let error = Config::try_create(Some(td.path().join("vault")), None).unwrap_err();
    assert!(matches!(error, ConfigLoadError::UnsafeConfig));
    let message = error.to_string();
    assert!(message.contains("KEVI_CONFIG_DIR"));
    assert!(!message.contains("fixture-content"));
    assert!(!message.contains(td.path().to_str().unwrap()));
}

#[test]
#[serial]
fn try_create_distinguishes_unavailable_vault_location_and_invalid_count() {
    let td = tempdir().unwrap();
    env::set_var("KEVI_CONFIG_DIR", td.path());
    env::remove_var("KEVI_VAULT_PATH");
    env::set_var("KEVI_DATA_DIR", "");
    let no_location = Config::try_create(None, None).unwrap_err();
    env::remove_var("KEVI_DATA_DIR");
    assert!(matches!(no_location, ConfigLoadError::NoVaultLocation));
    assert!(no_location.to_string().contains("specify --path"));

    let over_limit = "999999999999999999999999999999";
    env::set_var("KEVI_BACKUPS", over_limit);
    let error = Config::try_create(Some(td.path().join("vault")), None).unwrap_err();
    env::remove_var("KEVI_BACKUPS");
    assert!(matches!(error, ConfigLoadError::InvalidBackups(_)));
    assert_eq!(error.to_string(), "backup count must be between 0 and 100");
    assert!(!error.to_string().contains(over_limit));
}

#[test]
#[serial]
fn try_create_requires_config_location_only_for_an_explicit_profile() {
    let td = tempdir().unwrap();
    let home = env::var_os("HOME");
    let xdg = env::var_os("XDG_CONFIG_HOME");
    let config_dir = env::var_os("KEVI_CONFIG_DIR");
    env::set_var("HOME", "relative-home");
    env::remove_var("XDG_CONFIG_HOME");
    env::remove_var("KEVI_CONFIG_DIR");
    let explicit = Config::try_create(Some(td.path().join("vault")), None);
    let profile = Config::try_create(None, Some("work".into()));
    for (name, value) in [
        ("HOME", home),
        ("XDG_CONFIG_HOME", xdg),
        ("KEVI_CONFIG_DIR", config_dir),
    ] {
        match value {
            Some(value) => env::set_var(name, value),
            None => env::remove_var(name),
        }
    }

    assert_eq!(explicit.unwrap().vault_path, td.path().join("vault"));
    let error = profile.unwrap_err();
    assert!(matches!(error, ConfigLoadError::NoConfigDirectory));
    assert_eq!(
        error.to_string(),
        "Kevi config location is unavailable; set KEVI_CONFIG_DIR"
    );
}

#[tokio::test]
#[serial]
async fn save_file_config_creates_parent_and_persists() {
    let td = tempdir().expect("tempdir");
    let path = td.path().join("nested").join("kevi").join("config.toml");
    let cfg = FileConfig {
        vault_path: Some("/tmp/vault.ron".to_string()),
        backups: Some(3),
        ..FileConfig::default()
    };

    save_file_config(&PathBuf::from(&path), &cfg)
        .await
        .expect("save config");
    let content = fs::read_to_string(&path).expect("read config");
    assert!(content.contains("vault_path = \"/tmp/vault.ron\""));
    assert!(content.contains("backups = 3"));
}

#[test]
#[serial]
fn cli_profile_resolves_to_profile_vault_path() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    let cfg_path = cfg_dir.join("kevi").join("config.toml");
    write_private_config(
        &cfg_path,
        "[profiles.work]\nvault_path = \"/tmp/work-vault.ron\"\n",
    );
    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);

    let cfg = Config::create(None, Some("work".to_string())).expect("profile config");
    assert_eq!(cfg.vault_path, PathBuf::from("/tmp/work-vault.ron"));
}

#[test]
#[serial]
fn default_profile_missing_falls_back_to_file_vault_path() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    let cfg_path = cfg_dir.join("kevi").join("config.toml");
    write_private_config(
        &cfg_path,
        "default_profile = \"missing\"\nvault_path = \"/tmp/fallback-vault.ron\"\n",
    );
    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);
    env::remove_var("KEVI_VAULT_PATH");

    let cfg = Config::create(None, None).expect("fallback config");
    assert_eq!(cfg.vault_path, PathBuf::from("/tmp/fallback-vault.ron"));
}

#[test]
#[serial]
fn invalid_env_values_fall_back_to_config_values() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    let cfg_path = cfg_dir.join("kevi").join("config.toml");
    write_private_config(&cfg_path, "clipboard_ttl = 25\nbackups = 4\n");
    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);
    env::set_var("KEVI_CLIP_TTL", "not-a-number");
    env::set_var("KEVI_BACKUPS", "bad-value");

    let cfg = Config::create(None, None).expect("config with fallback values");
    assert_eq!(cfg.clipboard_ttl, Some(25));
    assert_eq!(cfg.backups, Some(4));
    env::remove_var("KEVI_BACKUPS");
    env::remove_var("KEVI_CLIP_TTL");
}

#[test]
#[serial]
fn default_profile_resolves_to_profile_path_when_present() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    let cfg_path = cfg_dir.join("kevi").join("config.toml");
    write_private_config(
        &cfg_path,
        "default_profile = \"work\"\n[profiles.work]\nvault_path = \"/tmp/work-default.ron\"\n",
    );
    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);
    env::remove_var("KEVI_VAULT_PATH");

    let cfg = Config::create(None, None).expect("config with default profile");
    assert_eq!(cfg.vault_path, PathBuf::from("/tmp/work-default.ron"));
}

#[test]
#[serial]
fn generator_env_overrides_are_applied() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);
    env::set_var("KEVI_GEN_LENGTH", "24");
    env::set_var("KEVI_GEN_WORDS", "7");
    env::set_var("KEVI_GEN_SEP", "-");
    env::set_var("KEVI_AVOID_AMBIGUOUS", "true");

    let cfg = Config::create(None, None).expect("config with env generator overrides");
    assert_eq!(cfg.generator_length, Some(24));
    assert_eq!(cfg.generator_words, Some(7));
    assert_eq!(cfg.generator_sep.as_deref(), Some("-"));
    assert_eq!(cfg.avoid_ambiguous, Some(true));

    env::remove_var("KEVI_GEN_LENGTH");
    env::remove_var("KEVI_GEN_WORDS");
    env::remove_var("KEVI_GEN_SEP");
    env::remove_var("KEVI_AVOID_AMBIGUOUS");
}

#[test]
#[serial]
fn load_file_config_with_empty_config_dir_returns_empty_path_and_default() {
    let previous = env::var_os("KEVI_CONFIG_DIR");
    env::set_var("KEVI_CONFIG_DIR", "");

    let (path, cfg) = load_file_config_with_path();
    assert!(path.as_os_str().is_empty());
    assert!(cfg.vault_path.is_none());

    match previous {
        Some(value) => env::set_var("KEVI_CONFIG_DIR", value),
        None => env::remove_var("KEVI_CONFIG_DIR"),
    }
}

#[test]
#[serial]
fn default_vault_path_reports_unavailable_when_data_and_home_dirs_are_unset() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    let previous = [
        ("KEVI_CONFIG_DIR", env::var_os("KEVI_CONFIG_DIR")),
        ("KEVI_VAULT_PATH", env::var_os("KEVI_VAULT_PATH")),
        ("KEVI_DATA_DIR", env::var_os("KEVI_DATA_DIR")),
        ("XDG_DATA_HOME", env::var_os("XDG_DATA_HOME")),
        ("HOME", env::var_os("HOME")),
    ];

    env::set_var("KEVI_CONFIG_DIR", &cfg_dir);
    env::remove_var("KEVI_VAULT_PATH");
    env::remove_var("KEVI_DATA_DIR");
    env::set_var("XDG_DATA_HOME", "relative-data");
    env::set_var("HOME", "relative-home");

    let result = Config::try_create(None, None);

    for (key, value) in previous {
        match value {
            Some(v) => env::set_var(key, v),
            None => env::remove_var(key),
        }
    }

    assert!(matches!(result, Err(ConfigLoadError::NoVaultLocation)));
}

#[tokio::test]
#[serial]
async fn save_file_config_rejects_out_of_range_backups_and_unsafe_directory() {
    let td = tempdir().expect("tempdir");
    let cfg_dir = td.path().join("cfg");
    let cfg_path = cfg_dir.join("kevi").join("config.toml");

    let invalid_cfg = FileConfig {
        backups: Some(101),
        ..FileConfig::default()
    };
    let err = save_file_config(&cfg_path, &invalid_cfg)
        .await
        .expect_err("out-of-range backup count should fail");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let unsafe_kevi_dir = td.path().join("unsafe").join("kevi");
        std::fs::create_dir_all(&unsafe_kevi_dir).expect("create unsafe dir");
        std::fs::set_permissions(&unsafe_kevi_dir, std::fs::Permissions::from_mode(0o777))
            .expect("chmod 0777");
        let unsafe_cfg_path = unsafe_kevi_dir.join("config.toml");

        let save_err = save_file_config(&unsafe_cfg_path, &FileConfig::default())
            .await
            .expect_err("unsafe directory should fail save");
        assert_eq!(save_err.kind(), std::io::ErrorKind::PermissionDenied);

        let previous = env::var_os("KEVI_CONFIG_DIR");
        env::set_var("KEVI_CONFIG_DIR", td.path().join("unsafe"));
        let (_, loaded) = load_file_config_with_path();
        assert!(loaded.vault_path.is_none());
        match previous {
            Some(value) => env::set_var("KEVI_CONFIG_DIR", value),
            None => env::remove_var("KEVI_CONFIG_DIR"),
        }

        std::fs::set_permissions(&unsafe_kevi_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore permissions");
    }
}
