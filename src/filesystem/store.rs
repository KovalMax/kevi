use crate::domain::VaultResult;
use crate::error::KeviError;
use crate::filesystem::secure;
use crate::vault::backup_count;
use crate::vault::ports::{ByteStore, CoreByteStore};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::PathBuf;

pub struct FileByteStore {
    path: PathBuf,
    backups: usize,
}

impl FileByteStore {
    /// Construct with the default backup count. Does not read the environment.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            backups: backup_count::DEFAULT,
        }
    }

    /// Preferred: construct with explicit backups count to avoid env coupling.
    pub fn new_with_backups(path: PathBuf, backups: usize) -> Self {
        Self { path, backups }
    }
}

impl CoreByteStore for FileByteStore {
    type Error = KeviError;

    fn read(&self) -> VaultResult<Vec<u8>> {
        match File::open(&self.path) {
            Ok(file) => read_bytes(file),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(_) => Err(KeviError::vault("Failed to open vault file")),
        }
    }

    fn write(&self, bytes: &[u8]) -> VaultResult<()> {
        secure::write_with_backups_n(&self.path, bytes, self.backups).map_err(store_error)
    }
}

impl ByteStore for FileByteStore {
    fn read(&self) -> VaultResult<Vec<u8>> {
        CoreByteStore::read(self)
    }

    fn write(&self, bytes: &[u8]) -> VaultResult<()> {
        CoreByteStore::write(self, bytes)
    }

    fn read_for_update(&self) -> VaultResult<Option<Vec<u8>>> {
        secure::open_for_update(&self.path, self.backups)
            .map_err(store_error)?
            .map(read_bytes)
            .transpose()
    }

    fn write_new(&self, bytes: &[u8]) -> VaultResult<()> {
        secure::write_new(&self.path, bytes, self.backups).map_err(store_error)
    }
}

fn read_bytes(mut file: File) -> VaultResult<Vec<u8>> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| KeviError::vault("Failed to read vault file into buffer"))?;
    Ok(bytes)
}

fn store_error(error: KeviError) -> KeviError {
    match error {
        KeviError::Vault(_) => error,
        other => KeviError::vault(other.to_string()),
    }
}
