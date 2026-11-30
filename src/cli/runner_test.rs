use super::lock_with;
use crate::error::{CacheError, KeviError};
use crate::session_management::{cleanup::CacheCleanup, identity::path_identity};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;

#[derive(Default)]
struct RecordingCleanup(Mutex<Vec<String>>);

impl CacheCleanup for RecordingCleanup {
    fn native(&self, account: &str) -> Result<(), KeviError> {
        self.0.lock().unwrap().push(account.to_owned());
        Err(CacheError::Denied.into())
    }

    fn file(&self, _: &Path) -> Result<(), KeviError> {
        Ok(())
    }
}

#[test]
fn explicit_lock_uses_guarded_cleanup_even_when_config_cannot_be_loaded() {
    let fixture = tempfile::tempdir().unwrap();
    let config_dir = fixture.path().join("kevi");
    let config_path = config_dir.join("config.toml");
    std::fs::create_dir(&config_dir).unwrap();
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&config_path, b"fixture-invalid = [").unwrap();
    std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let old_config = std::env::var_os("KEVI_CONFIG_DIR");
    let old_backups = std::env::var_os("KEVI_BACKUPS");
    std::env::set_var("KEVI_CONFIG_DIR", fixture.path());
    std::env::set_var("KEVI_BACKUPS", "101");

    let path = fixture.path().join("vault");
    let explicit = RecordingCleanup::default();
    let explicit_error =
        lock_with(Some(path.clone()), Some("ignored".into()), &explicit).unwrap_err();
    let inferred = RecordingCleanup::default();
    let invalid_count = lock_with(None, None, &inferred).unwrap_err();
    std::env::set_var("KEVI_BACKUPS", "2");
    let invalid_config = lock_with(None, None, &inferred).unwrap_err();

    for (name, value) in [
        ("KEVI_CONFIG_DIR", old_config),
        ("KEVI_BACKUPS", old_backups),
    ] {
        match value {
            Some(value) => std::env::set_var(name, value),
            None => std::env::remove_var(name),
        }
    }
    assert!(matches!(
        explicit_error,
        KeviError::CacheCleanup(errors) if errors.contains(&CacheError::Denied)
    ));
    assert_eq!(*explicit.0.lock().unwrap(), [path_identity(&path).unwrap()]);
    assert!(invalid_count.to_string().contains("between 0 and 100"));
    assert!(invalid_config.to_string().contains("not valid TOML"));
    assert!(inferred.0.lock().unwrap().is_empty());
}
