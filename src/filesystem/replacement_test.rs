use super::{Destination, ParentPolicy};
use std::fs;
use std::io::{self, Write};
use tempfile::tempdir;

#[test]
fn create_only_commit_keeps_an_existing_destination() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("file");
    fs::write(&path, b"existing").unwrap();
    let destination = Destination::open(&path, false, ParentPolicy::Vault)
        .unwrap()
        .unwrap();
    let staged = destination.prepare(|file| file.write_all(b"new")).unwrap();
    assert_eq!(
        staged.commit_new(destination.name()).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists,
    );
    assert_eq!(fs::read(&path).unwrap(), b"existing");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn failed_staging_removes_only_the_temporary_file() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("file");
    fs::write(&path, b"original").unwrap();
    let destination = Destination::open(&path, false, ParentPolicy::Vault)
        .unwrap()
        .unwrap();
    assert!(destination
        .prepare(|file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("injected staging failure"))
        })
        .is_err());
    assert_eq!(fs::read(&path).unwrap(), b"original");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn failed_directory_sync_after_rename_reports_uncertainty() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("file");
    fs::write(&path, b"original").unwrap();
    let destination = Destination::open(&path, false, ParentPolicy::Vault)
        .unwrap()
        .unwrap();
    let prepared = destination
        .prepare(|file| file.write_all(b"replacement"))
        .unwrap();
    let error = prepared
        .commit_with(destination.name(), false, |_| {
            Err(io::Error::other("injected directory sync failure"))
        })
        .unwrap_err();
    assert!(error.to_string().contains("durability is uncertain"));
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}
