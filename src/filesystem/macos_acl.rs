use std::ffi::{c_int, c_void};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::{null_mut, NonNull};

// Darwin sys/acl.h, sys/mount.h, and errno.h.
const ACL_TYPE_EXTENDED: c_int = 0x100;
const ACL_EXTENDED_DENY: c_int = 2;
const ACL_FIRST_ENTRY: c_int = 0;
const ACL_NEXT_ENTRY: c_int = -1;
const MNT_LOCAL: u32 = 0x0000_1000;
const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;

extern "C" {
    fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
    fn acl_valid(acl: *mut c_void) -> c_int;
    fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
    fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_int) -> c_int;
    fn acl_free(acl: *mut c_void) -> c_int;
}

struct Acl(NonNull<c_void>);

impl Drop for Acl {
    fn drop(&mut self) {
        // SAFETY: acl_get_fd_np returned this owned ACL; it is freed exactly once.
        unsafe { acl_free(self.0.as_ptr()) };
    }
}

pub(super) fn verify(file: &File) -> io::Result<()> {
    let flags = rustix::fs::fstatfs(file)?.f_flags;
    if flags & (MNT_LOCAL | MNT_IGNORE_OWNERSHIP) != MNT_LOCAL {
        return Err(unverified());
    }
    // SAFETY: file keeps the descriptor live for the call; no pathname is reopened.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    let Some(acl) = NonNull::new(acl).map(Acl) else {
        // Darwin reports ENOENT when a live descriptor has no extended ACL.
        return if io::Error::last_os_error().raw_os_error() == Some(Errno::NOENT.raw_os_error()) {
            Ok(())
        } else {
            Err(unverified())
        };
    };
    // SAFETY: the ACL is a live private copy; entries returned by the API borrow it,
    // and the output arguments point to appropriately typed writable storage.
    unsafe {
        if acl_valid(acl.0.as_ptr()) != 0 {
            return Err(unverified());
        }
        let mut index = ACL_FIRST_ENTRY;
        loop {
            let mut entry = null_mut();
            if acl_get_entry(acl.0.as_ptr(), index, &mut entry) != 0 {
                // For a validated ACL and a valid cursor, EINVAL means end of list.
                return if io::Error::last_os_error().raw_os_error()
                    == Some(Errno::INVAL.raw_os_error())
                {
                    Ok(())
                } else {
                    Err(unverified())
                };
            }
            let mut tag = 0;
            if entry.is_null() || acl_get_tag_type(entry, &mut tag) != 0 || tag != ACL_EXTENDED_DENY
            {
                return Err(unverified());
            }
            index = ACL_NEXT_ENTRY;
        }
    }
}

fn unverified() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "cannot verify local filesystem ownership and a deny-only extended ACL",
    )
}
use rustix::io::Errno;
