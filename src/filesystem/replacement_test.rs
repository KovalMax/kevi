use super::{Destination, ParentPolicy};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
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

#[test]
fn destination_rejects_unsafe_names_and_missing_parent_traversal() {
    let directory = tempdir().unwrap();
    for suffix in ["", ".", ".."] {
        let path = format!("{}/{}", directory.path().display(), suffix);
        assert_eq!(
            Destination::open(path.as_ref(), true, ParentPolicy::Vault)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    let path = directory.path().join("missing/../file");
    assert_eq!(
        Destination::open(&path, true, ParentPolicy::Vault)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(!directory.path().join("missing").exists());
}

#[test]
fn missing_parent_is_not_created_for_read_and_is_private_when_created() {
    let directory = tempdir().unwrap();
    let parent = directory.path().join("new/nested");
    let path = parent.join("file");
    assert!(Destination::open(&path, false, ParentPolicy::Config)
        .unwrap()
        .is_none());
    assert!(!parent.exists());
    assert!(Destination::open(&path, true, ParentPolicy::Config)
        .unwrap()
        .is_some());
    assert_eq!(
        fs::metadata(parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[test]
fn destination_rejects_unsafe_directory_permissions() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("file");
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(
        Destination::open(&path, false, ParentPolicy::Vault)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        Destination::open(&path, false, ParentPolicy::Config)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn replacement_rejects_a_swapped_temporary_name_without_removing_it() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("file");
    fs::write(&path, b"original").unwrap();
    let destination = Destination::open(&path, false, ParentPolicy::Vault)
        .unwrap()
        .unwrap();
    let prepared = destination.prepare(|file| file.write_all(b"new")).unwrap();
    let temporary = directory.path().join(&prepared.name);
    let displaced = directory.path().join("displaced");
    fs::rename(&temporary, &displaced).unwrap();
    fs::write(&temporary, b"unrelated").unwrap();
    let error = prepared.commit(destination.name()).unwrap_err();
    assert!(error.to_string().contains("temporary file cleanup failed"));
    assert_eq!(fs::read(&path).unwrap(), b"original");
    assert_eq!(fs::read(&temporary).unwrap(), b"unrelated");
    assert_eq!(fs::read(&displaced).unwrap(), b"new");
}

#[test]
fn destination_rejects_symlink_and_non_regular_file() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("file");
    let destination = Destination::open(&path, false, ParentPolicy::Vault)
        .unwrap()
        .unwrap();
    symlink("target", &path).unwrap();
    let error = destination
        .open_regular(destination.name(), false, "refuse symlink")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "refuse symlink");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let error = destination
        .open_regular(destination.name(), false, "refuse symlink")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn destination_resolves_parent_and_curdir_and_rejects_non_dir_or_symlink_loop() {
    let directory = tempdir().unwrap();
    let sub = directory.path().join("sub");
    fs::create_dir(&sub).unwrap();
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o700)).unwrap();

    // `.` and `..` traversal through an existing trusted directory succeeds
    let dot_parent_path = directory
        .path()
        .join(".")
        .join("sub")
        .join("..")
        .join("file");
    assert!(
        Destination::open(&dot_parent_path, false, ParentPolicy::Vault)
            .unwrap()
            .is_some()
    );

    // Ancestor component that is a regular file returns an error (ENOTDIR)
    let blocker = directory.path().join("blocker");
    fs::write(&blocker, b"file").unwrap();
    assert!(Destination::open(&blocker.join("vault.ron"), false, ParentPolicy::Vault).is_err());

    // Self-referencing symlink loop hits the ancestor symlink depth limit
    let loop_link = directory.path().join("loop");
    symlink("loop", &loop_link).unwrap();
    let loop_err = Destination::open(&loop_link.join("vault.ron"), false, ParentPolicy::Vault)
        .err()
        .expect("symlink loop should fail");
    assert_eq!(loop_err.kind(), io::ErrorKind::PermissionDenied);
}
