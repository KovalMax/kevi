use super::{classify, clear_entry, load_from_entry, save_to_entry, LinuxKeyringSessionStore};
use crate::domain::VaultResult;
use crate::error::{CacheError, KeviError};
use crate::session_management::envelope::Clock;
use crate::session_management::resolver::DerivedKeyStored;
use keyring_core::api::CredentialStoreApi;
use keyring_core::{mock, Error};
use secrecy::SecretBox;
use std::io;
use std::time::Duration;

struct FixedClock(u64);
impl Clock for FixedClock {
    fn now(&self) -> VaultResult<u64> {
        Ok(self.0)
    }
}

fn platform_error(message: &str) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(io::Error::other(message))
}

fn sample_stored() -> DerivedKeyStored {
    DerivedKeyStored::issue(
        "identity".into(),
        "ab".repeat(32),
        &SecretBox::new(Box::new(vec![42; 32])),
        Duration::from_secs(60),
        &FixedClock(100),
    )
    .unwrap()
}

fn mock_entry(account: &str) -> keyring_core::Entry {
    let store = mock::Store::new().expect("create mock keyring store");
    store
        .build("kevi.dk", account, None)
        .expect("build mock keyring entry")
}

#[test]
fn keyring_error_classification_is_typed_without_contacting_secret_service() {
    let cases = [
        (Error::NoEntry, CacheError::Missing),
        (
            Error::NoStorageAccess(platform_error("locked")),
            CacheError::Denied,
        ),
        (Error::BadEncoding(vec![0xff]), CacheError::Malformed),
        (
            Error::BadDataFormat(vec![1, 2], platform_error("corrupt")),
            CacheError::Malformed,
        ),
        (Error::BadStoreFormat("bad".into()), CacheError::Malformed),
        (
            Error::PlatformFailure(platform_error("dbus unavailable")),
            CacheError::Unavailable,
        ),
        (Error::TooLong("secret".into(), 64), CacheError::Unavailable),
        (
            Error::Invalid("account".into(), "empty".into()),
            CacheError::Unavailable,
        ),
        (Error::NoDefaultStore, CacheError::Unavailable),
        (
            Error::NotSupportedByStore("unsupported".into()),
            CacheError::Unavailable,
        ),
    ];

    for (error, expected) in cases {
        assert_eq!(classify(error), expected);
    }
}

#[test]
fn mock_entry_roundtrips_and_handles_missing_and_malformed_values() {
    let _store = LinuxKeyringSessionStore::for_account("test-account");
    let entry = mock_entry("roundtrip");
    assert!(load_from_entry(&entry).unwrap().is_none());

    let stored = sample_stored();
    save_to_entry(&entry, &stored).unwrap();
    let loaded = load_from_entry(&entry).unwrap().unwrap();
    assert_eq!(loaded.encode().unwrap(), stored.encode().unwrap());

    clear_entry(&entry).unwrap();
    assert!(load_from_entry(&entry).unwrap().is_none());
    clear_entry(&entry).unwrap();

    entry.set_password("not-valid-json").unwrap();
    assert!(matches!(
        load_from_entry(&entry),
        Err(KeviError::Cache(CacheError::Malformed))
    ));
}

#[test]
fn mock_entry_propagates_typed_errors_on_load_save_and_clear() {
    let entry = mock_entry("errors");
    let stored = sample_stored();
    let cred: &mock::Cred = entry
        .as_any()
        .downcast_ref()
        .expect("downcast mock credential");

    cred.set_error(Error::NoStorageAccess(platform_error("locked")));
    assert!(matches!(
        load_from_entry(&entry),
        Err(KeviError::Cache(CacheError::Denied))
    ));

    cred.set_error(Error::PlatformFailure(platform_error("offline")));
    assert!(matches!(
        load_from_entry(&entry),
        Err(KeviError::Cache(CacheError::Unavailable))
    ));

    cred.set_error(Error::NoStorageAccess(platform_error("locked")));
    assert!(matches!(
        save_to_entry(&entry, &stored),
        Err(KeviError::Cache(CacheError::Denied))
    ));

    cred.set_error(Error::PlatformFailure(platform_error("offline")));
    assert!(matches!(
        save_to_entry(&entry, &stored),
        Err(KeviError::Cache(CacheError::Unavailable))
    ));

    cred.set_error(Error::NoEntry);
    assert!(clear_entry(&entry).is_ok());

    cred.set_error(Error::NoStorageAccess(platform_error("locked")));
    assert!(matches!(
        clear_entry(&entry),
        Err(KeviError::Cache(CacheError::Denied))
    ));

    cred.set_error(Error::PlatformFailure(platform_error("offline")));
    assert!(matches!(
        clear_entry(&entry),
        Err(KeviError::Cache(CacheError::Delete))
    ));
}
