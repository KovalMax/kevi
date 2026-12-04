#[cfg(target_os = "linux")]
use crate::{
    domain::VaultResult,
    error::CacheError,
    session_management::resolver::{DerivedKeySessionStore, DerivedKeyStored},
};

#[cfg(target_os = "linux")]
pub struct LinuxKeyringSessionStore {
    account: String,
}

#[cfg(target_os = "linux")]
fn classify(error: keyring_core::Error) -> CacheError {
    match error {
        keyring_core::Error::NoEntry => CacheError::Missing,
        keyring_core::Error::NoStorageAccess(_) => CacheError::Denied,
        keyring_core::Error::BadEncoding(_)
        | keyring_core::Error::BadDataFormat(_, _)
        | keyring_core::Error::BadStoreFormat(_) => CacheError::Malformed,
        _ => CacheError::Unavailable,
    }
}

#[cfg(target_os = "linux")]
impl LinuxKeyringSessionStore {
    pub fn for_account(account: &str) -> Self {
        Self {
            account: account.into(),
        }
    }
    fn entry(&self) -> VaultResult<keyring_core::Entry> {
        static INITIALIZED: std::sync::OnceLock<Result<(), CacheError>> =
            std::sync::OnceLock::new();
        let result = INITIALIZED.get_or_init(|| {
            let result = keyring::use_named_store("secret-service");
            result.map_err(classify)
        });
        (*result)?;
        keyring_core::Entry::new("kevi.dk", &self.account).map_err(|error| classify(error).into())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "linux_keyring_store_test.rs"]
mod tests;

#[cfg(target_os = "linux")]
fn load_from_entry(entry: &keyring_core::Entry) -> VaultResult<Option<DerivedKeyStored>> {
    match entry.get_password() {
        Ok(value) => DerivedKeyStored::decode(value.as_bytes()).map(Some),
        Err(error) => match classify(error) {
            CacheError::Missing => Ok(None),
            kind => Err(kind.into()),
        },
    }
}

#[cfg(target_os = "linux")]
fn save_to_entry(entry: &keyring_core::Entry, stored: &DerivedKeyStored) -> VaultResult<()> {
    let payload = stored.encode()?;
    let text = std::str::from_utf8(&payload).map_err(|_| CacheError::Malformed)?;
    entry
        .set_password(text)
        .map_err(|error| classify(error).into())
}

#[cfg(target_os = "linux")]
fn clear_entry(entry: &keyring_core::Entry) -> VaultResult<()> {
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(error) => match classify(error) {
            CacheError::Missing => Ok(()),
            CacheError::Denied => Err(CacheError::Denied.into()),
            _ => Err(CacheError::Delete.into()),
        },
    }
}

#[cfg(target_os = "linux")]
impl DerivedKeySessionStore for LinuxKeyringSessionStore {
    fn load_cached(&self) -> VaultResult<Option<DerivedKeyStored>> {
        load_from_entry(&self.entry()?)
    }
    fn save_cached(&self, stored: &DerivedKeyStored, _ttl: std::time::Duration) -> VaultResult<()> {
        save_to_entry(&self.entry()?, stored)
    }
    fn clear_cached(&self) -> VaultResult<()> {
        clear_entry(&self.entry()?)
    }
}
