//! Looking up a user and dropping root privileges to it.
//!
//! On Windows there is no such user, the command line refuses `-u` there.

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

#[cfg(unix)]
mod unix {
    use crate::os_error::check;
    use std::ffi::CString;
    use std::io::{self, ErrorKind};
    use std::{mem, ptr};

    /// A system user's uid and primary group.
    #[derive(Clone, Copy, Debug)]
    pub struct SystemUser {
        pub uid: libc::uid_t,
        pub gid: libc::gid_t,
    }

    /// Looks up a user by name. Returns `None` if there is no such user.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if `name` contains a NUL byte, otherwise the OS
    /// error.
    pub fn lookup_user(name: &str) -> io::Result<Option<SystemUser>> {
        let name = CString::new(name)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "user name contains NUL"))?;
        let mut buffer: Vec<libc::c_char> = vec![0; 1024];

        loop {
            // SAFETY: `passwd` is a C struct, all zeros is a valid value.
            let mut passwd: libc::passwd = unsafe { mem::zeroed() };
            let mut result = ptr::null_mut();

            // SAFETY: All pointers are valid, and `buffer` has room for
            // `buffer.len()` bytes.
            let err = unsafe {
                libc::getpwnam_r(
                    name.as_ptr(),
                    &raw mut passwd,
                    buffer.as_mut_ptr(),
                    buffer.len(),
                    &raw mut result,
                )
            };

            match err {
                0 if result.is_null() => return Ok(None),
                0 => {
                    return Ok(Some(SystemUser {
                        uid: passwd.pw_uid,
                        gid: passwd.pw_gid,
                    }));
                }
                libc::ERANGE => buffer.resize(buffer.len() * 2, 0),
                err => return Err(io::Error::from_raw_os_error(err)),
            }
        }
    }

    /// Drops all supplementary groups and switches to the user's uid and gid.
    /// Returns whether privileges were dropped.
    ///
    /// Like Hans 1.1, this does nothing for root, instead of still dropping
    /// root's supplementary groups.
    ///
    /// # Errors
    ///
    /// Returns the OS error of the step that failed, with the step named in the
    /// message.
    pub fn drop_to(user: SystemUser) -> io::Result<bool> {
        if user.uid == 0 {
            return Ok(false);
        }

        log::info!("dropping privileges");

        // SAFETY: An empty group list needs no valid pointer.
        check(
            unsafe { libc::setgroups(0, ptr::null()) },
            "failed to drop supplementary groups",
        )?;
        // SAFETY: `setgid` takes a plain integer.
        check(unsafe { libc::setgid(user.gid) }, "failed to set group id")?;
        // SAFETY: `setuid` takes a plain integer.
        check(unsafe { libc::setuid(user.uid) }, "failed to set user id")?;
        Ok(true)
    }
}

#[cfg(windows)]
mod windows {
    /// No user exists on Windows, so `drop_to` is never called.
    #[derive(Clone, Copy, Debug)]
    pub enum SystemUser {}

    #[allow(clippy::unnecessary_wraps)]
    pub fn drop_to(user: SystemUser) -> std::io::Result<bool> {
        match user {}
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn lookup_root() {
        let user = lookup_user("root").unwrap().unwrap();
        assert_eq!(user.uid, 0);
    }

    #[test]
    fn lookup_missing_user() {
        assert!(lookup_user("hans-no-such-user").unwrap().is_none());
    }
}
