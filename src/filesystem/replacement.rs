//! Descriptor-relative private file replacement for trusted local storage.

use ring::rand::{SecureRandom, SystemRandom};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::geteuid;
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

#[derive(Clone, Copy)]
pub(crate) enum ParentPolicy {
    Vault,
    Config,
}

pub(crate) struct Destination {
    dir: File,
    name: OsString,
}

impl Destination {
    /// Missing directories are allowed only in read mode. Unsafe directories are errors.
    pub(crate) fn open(
        path: &Path,
        create: bool,
        policy: ParentPolicy,
    ) -> io::Result<Option<Self>> {
        let raw_leaf = path
            .as_os_str()
            .as_bytes()
            .rsplit(|byte| *byte == b'/')
            .next();
        if matches!(raw_leaf, None | Some(b"" | b"." | b"..")) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "expected a file path",
            ));
        }
        let name = path
            .file_name()
            .ok_or_else(|| denied("expected a file name"))?;
        let absolute = std::path::absolute(path)?;
        let parent = absolute
            .parent()
            .ok_or_else(|| denied("expected a parent directory"))?;
        let Some(dir) = walk_directories(parent, create)? else {
            return Ok(None);
        };
        let info = dir.metadata()?;
        if info.mode() & 0o022 != 0 {
            return Err(denied("destination directory is writable by other users"));
        }
        if matches!(policy, ParentPolicy::Config)
            && (info.uid() != geteuid().as_raw()
                || info.mode() & 0o7077 != 0
                || info.mode() & 0o500 != 0o500)
        {
            return Err(denied("config directory must be owner-only and usable"));
        }
        Ok(Some(Self {
            dir,
            name: name.to_owned(),
        }))
    }

    pub(crate) fn name(&self) -> &OsStr {
        &self.name
    }

    pub(crate) fn open_regular(
        &self,
        name: &OsStr,
        private: bool,
        symlink_diagnostic: &'static str,
    ) -> io::Result<Option<File>> {
        let stat = match fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => return Err(denied(symlink_diagnostic)),
            FileType::RegularFile => {}
            _ => return Err(denied("destination is not a regular file")),
        }
        let file = File::from(fs::openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        let opened = fs::fstat(&file)?;
        if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
            || opened.st_dev != stat.st_dev
            || opened.st_ino != stat.st_ino
        {
            return Err(denied("file changed while being opened"));
        }
        check_trusted_owner(opened.st_uid)?;
        if private {
            verify_private_file(&file, 0o400)?;
        } else {
            if opened.st_mode & 0o022 != 0 {
                return Err(denied("vault file is writable by other users"));
            }
            verify_acl(&file)?;
        }
        Ok(Some(file))
    }

    pub(crate) fn prepare(
        &self,
        write: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<Prepared<'_>> {
        let mut random = [0; 16];
        for _ in 0..8 {
            SystemRandom::new()
                .fill(&mut random)
                .map_err(|_| io::Error::other("could not generate private temporary filename"))?;
            let name = OsString::from(format!(".kevi-{}.tmp", hex::encode(random)));
            let file = match fs::openat(
                &self.dir,
                &name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => File::from(fd),
                Err(Errno::EXIST) => continue,
                Err(error) => return Err(error.into()),
            };
            let mut prepared = Prepared {
                destination: self,
                name,
                file,
                temporary_exists: true,
            };
            let result = (|| {
                verify_private_file(&prepared.file, 0o600)?;
                write(&mut prepared.file)?;
                prepared.file.sync_all()
            })();
            return match result {
                Ok(()) => Ok(prepared),
                Err(error) => Err(prepared.cleanup_after(error)),
            };
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "could not reserve a private temporary file",
        ))
    }

    pub(crate) fn rotate(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        fs::renameat(&self.dir, from, &self.dir, to)?;
        Ok(())
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        // Rust's File::sync_all uses F_FULLFSYNC on macOS, which is for file data.
        // Sync the directory entries with fsync on the directory descriptor.
        Ok(fs::fsync(&self.dir)?)
    }
}

pub(crate) struct Prepared<'destination> {
    destination: &'destination Destination,
    name: OsString,
    file: File,
    temporary_exists: bool,
}

impl Prepared<'_> {
    pub(crate) fn commit(self, name: &OsStr) -> io::Result<()> {
        self.commit_with(name, false, Destination::sync)
    }

    pub(crate) fn commit_new(self, name: &OsStr) -> io::Result<()> {
        self.commit_with(name, true, Destination::sync)
    }

    fn commit_with(
        mut self,
        name: &OsStr,
        no_replace: bool,
        sync: impl FnOnce(&Destination) -> io::Result<()>,
    ) -> io::Result<()> {
        let dir = &self.destination.dir;
        let replacement = self.verify_name().and_then(|()| {
            if no_replace {
                fs::renameat_with(dir, &self.name, dir, name, fs::RenameFlags::NOREPLACE)?;
                Ok(())
            } else {
                self.destination.rotate(&self.name, name)
            }
        });
        if let Err(error) = replacement {
            return Err(self.cleanup_after(error));
        }
        self.temporary_exists = false;
        sync(self.destination).map_err(|error| {
            io::Error::other(format!(
                "file was replaced; durability is uncertain: {error}"
            ))
        })
    }

    fn cleanup_after(&mut self, error: io::Error) -> io::Error {
        match self.remove_temp() {
            Ok(()) => error,
            Err(cleanup) => {
                io::Error::other(format!("{error}; temporary file cleanup failed: {cleanup}"))
            }
        }
    }

    pub(crate) fn abort(mut self, error: io::Error) -> io::Error {
        self.cleanup_after(error)
    }

    fn remove_temp(&mut self) -> io::Result<()> {
        if self.temporary_exists {
            self.verify_name()?;
            fs::unlinkat(&self.destination.dir, &self.name, AtFlags::empty())?;
            self.temporary_exists = false;
        }
        Ok(())
    }

    fn verify_name(&self) -> io::Result<()> {
        let opened = fs::fstat(&self.file)?;
        let named = fs::statat(&self.destination.dir, &self.name, AtFlags::SYMLINK_NOFOLLOW)?;
        if opened.st_dev != named.st_dev || opened.st_ino != named.st_ino {
            return Err(denied(
                "temporary filename no longer identifies the created file",
            ));
        }
        Ok(())
    }
}

impl Drop for Prepared<'_> {
    fn drop(&mut self) {
        let _ = self.remove_temp();
    }
}

fn denied(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, message)
}

fn check_trusted_owner(uid: u32) -> io::Result<()> {
    if uid == 0 || uid == geteuid().as_raw() {
        Ok(())
    } else {
        Err(denied(
            "filesystem object is not owned by the effective user or root",
        ))
    }
}

fn verify_private_file(file: &File, required_mode: u32) -> io::Result<()> {
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != geteuid().as_raw()
        || info.mode() & 0o7177 != 0
        || info.mode() & required_mode != required_mode
    {
        return Err(denied(
            "file must be owned by the effective user and owner-only",
        ));
    }
    verify_acl(file)
}

#[cfg(target_os = "macos")]
use super::macos_acl::verify as verify_acl;

#[cfg(not(target_os = "macos"))]
fn verify_acl(_: &File) -> io::Result<()> {
    // On Linux, the group mode bits include the effective POSIX ACL mask.
    Ok(())
}

fn verify_ancestor(dir: &File) -> io::Result<bool> {
    let info = dir.metadata()?;
    check_trusted_owner(info.uid())?;
    verify_acl(dir)?;
    let shared = info.mode() & 0o022 != 0;
    if shared && (info.uid() != 0 || info.mode() & 0o1000 == 0) {
        return Err(denied(
            "directory traversal would cross an untrusted writable ancestor",
        ));
    }
    Ok(shared)
}

fn walk_directories(path: &Path, create: bool) -> io::Result<Option<File>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = File::from(fs::open("/", flags, Mode::empty())?);
    let shared = verify_ancestor(&root)?;
    let mut dirs = vec![(root, shared)];
    let mut pending = VecDeque::new();
    prepend_components(&mut pending, path);
    let mut links = 0;
    while let Some(child) = pending.pop_front() {
        if child == "/" {
            dirs.truncate(1);
            continue;
        }
        if child == ".." {
            if dirs.len() > 1 {
                dirs.pop();
            }
            continue;
        }
        let (dir, shared) = &dirs[dirs.len() - 1];
        let next = match fs::openat(dir, &child, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(open_error) => match fs::statat(dir, &child, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                    // A privileged sticky ancestor can host owned directory entries, but
                    // never trust indirection from its shared namespace.
                    if *shared || links >= 40 {
                        return Err(denied("cannot verify ancestor symbolic link"));
                    }
                    check_trusted_owner(stat.st_uid)?;
                    let link = fs::readlinkat(dir, &child, Vec::new())?;
                    prepend_components(&mut pending, Path::new(OsStr::from_bytes(link.as_bytes())));
                    links += 1;
                    continue;
                }
                Err(Errno::NOENT) if open_error == Errno::NOENT => {
                    // A missing component cannot be walked or created just to
                    // climb out of it; this also covers expanded link targets.
                    if pending.iter().any(|part| part == "..") {
                        return Err(denied("parent traversal crosses a missing directory"));
                    }
                    if !create {
                        return Ok(None);
                    }
                    fs::mkdirat(dir, &child, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
                    let child_dir = File::from(fs::openat(dir, &child, flags, Mode::empty())?);
                    verify_ancestor(&child_dir)?;
                    fs::fsync(dir)?;
                    child_dir
                }
                _ => return Err(open_error.into()),
            },
        };
        let shared = verify_ancestor(&next)?;
        dirs.push((next, shared));
    }
    let (dir, _) = dirs.pop().ok_or_else(|| denied("missing root directory"))?;
    Ok(Some(dir))
}

fn prepend_components(pending: &mut VecDeque<OsString>, path: &Path) {
    for component in path.components().rev() {
        match component {
            Component::RootDir => pending.push_front(OsString::from("/")),
            Component::ParentDir => pending.push_front(OsString::from("..")),
            Component::Normal(part) => pending.push_front(part.to_owned()),
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "replacement_test.rs"]
mod tests;
