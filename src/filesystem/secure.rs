use super::replacement::{Destination, ParentPolicy};
use crate::domain::VaultResult;
use crate::error::KeviError;
use crate::vault::backup_count::validate;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const VAULT_SYMLINK: &str = "vault path is a symbolic link; save using the target path instead";
const BACKUP_SYMLINK: &str = "backup path is a symbolic link";

/// Stage the new ciphertext, secure the previous ciphertext, then replace the primary.
pub(crate) fn write_with_backups_n(path: &Path, bytes: &[u8], count: usize) -> VaultResult<()> {
    persist(path, bytes, count, false)
}

pub(crate) fn write_new(path: &Path, bytes: &[u8], count: usize) -> VaultResult<()> {
    persist(path, bytes, count, true)
}

pub(crate) fn open_for_update(path: &Path, count: usize) -> VaultResult<Option<File>> {
    validate(count).map_err(KeviError::vault)?;
    let Some(destination) =
        Destination::open(path, false, ParentPolicy::Vault).map_err(directory_error)?
    else {
        return Ok(None);
    };
    open_primary(&destination)
}

fn open_primary(destination: &Destination) -> VaultResult<Option<File>> {
    destination
        .open_regular(destination.name(), false, VAULT_SYMLINK)
        .map_err(|error| KeviError::io(format!("cannot verify vault destination: {error}")))
}

fn directory_error(error: io::Error) -> KeviError {
    KeviError::io(format!("cannot verify vault directory: {error}"))
}

fn persist(path: &Path, bytes: &[u8], count: usize, new_only: bool) -> VaultResult<()> {
    let count = validate(count).map_err(KeviError::vault)?;
    let destination = Destination::open(path, true, ParentPolicy::Vault)
        .and_then(|destination| destination.ok_or_else(|| io::Error::other("missing destination")))
        .map_err(directory_error)?;
    let name = destination.name();
    let original = open_primary(&destination)?;
    if new_only && original.is_some() {
        return Err(KeviError::vault(
            "vault already exists; authenticate it before replacing it",
        ));
    }
    let primary = destination
        .prepare(|file| file.write_all(bytes))
        .map_err(|error| KeviError::io(format!("cannot prepare vault replacement: {error}")))?;

    let backup_result = match original {
        Some(original) if count > 0 => secure_previous(&destination, original, count),
        _ => Ok(()),
    };
    if let Err(error) = backup_result {
        let error = primary.abort(error);
        return Err(KeviError::io(format!(
            "vault backup failed; the primary was not replaced: {error}"
        )));
    }
    let replacement = if new_only {
        primary.commit_new(name)
    } else {
        primary.commit(name)
    };
    replacement.map_err(|error| KeviError::io(format!("vault replacement: {error}")))
}

fn secure_previous(destination: &Destination, mut original: File, count: usize) -> io::Result<()> {
    let backup_name = |index| {
        let mut name = OsString::from(destination.name());
        name.push(format!(".{index}"));
        name
    };
    // Refuse unsafe numbered objects before rotating; copying the current ciphertext
    // into a separate private file never moves or changes the current primary.
    let mut present = Vec::with_capacity(count);
    for index in 1..=count {
        let backup = destination.open_regular(&backup_name(index), true, BACKUP_SYMLINK)?;
        if let Some(file) = &backup {
            if file.metadata()?.nlink() != 1 {
                return Err(io::Error::other(
                    "numbered backup has another filesystem link",
                ));
            }
        }
        present.push(backup.is_some());
    }
    let backup = destination.prepare(|temporary| {
        io::copy(&mut original, temporary)?;
        Ok(())
    })?;
    for index in (1..count).rev() {
        if present[index - 1] {
            if let Err(error) = destination.rotate(&backup_name(index), &backup_name(index + 1)) {
                return Err(backup.abort(error));
            }
        }
    }
    backup.commit(&backup_name(1))
}
