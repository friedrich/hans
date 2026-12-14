//! OS errors with a description of what failed.

use std::io;

/// Puts `message` in front of the error's message. The error kind stays the
/// same.
pub fn context(err: impl Into<io::Error>, message: &str) -> io::Error {
    let err = err.into();
    io::Error::new(err.kind(), format!("{message}: {err}"))
}

/// Checks the result of a libc call that returns -1 and sets `errno` on
/// failure. On failure, the error message starts with `message`.
#[cfg(unix)]
pub fn check(result: libc::c_int, message: &str) -> io::Result<()> {
    if result == -1 {
        return Err(context(io::Error::last_os_error(), message));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn context_keeps_kind() {
        let err = context(ErrorKind::PermissionDenied, "failed to do it");
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(err.to_string().starts_with("failed to do it: "));
    }

    #[cfg(unix)]
    #[test]
    fn check_success() {
        assert!(check(0, "failed to do it").is_ok());
    }
}
