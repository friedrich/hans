//! Helpers for configuring network interfaces, shared by the platforms.

use super::TunDevice;
use crate::os_error::context;
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::ioctl::{Opcode, Updater};
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;

/// The open device.
pub type Device = OwnedFd;

impl AsFd for TunDevice {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

/// Makes the device's reads and writes non-blocking.
pub fn set_non_blocking(device: &Device) -> io::Result<()> {
    rustix::io::ioctl_fionbio(device, true)
        .map_err(|err| context(err, "failed to make tun device non-blocking"))
}

/// Returns whether writing to the device failed only because the kernel was
/// short of buffers, which is transient.
pub fn is_short_of_buffers(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::ENOBUFS)
}

/// Creates a zeroed `ifreq`, without an interface name.
pub fn zeroed_ifreq() -> libc::ifreq {
    // SAFETY: `ifreq` is a C struct, all zeros is a valid value. Linux's libc
    // does not implement `Default` for it because of the union.
    unsafe { std::mem::zeroed() }
}

/// Creates a zeroed `ifreq` for the interface with the given name.
pub fn ifreq(name: &str) -> io::Result<libc::ifreq> {
    let mut request = zeroed_ifreq();
    copy_name(&mut request.ifr_name, name)?;
    Ok(request)
}

/// Copies an interface name into a C array, leaving a terminating NUL.
pub fn copy_name(destination: &mut [libc::c_char], name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= destination.len() || name.contains('\0') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid name \"{name}\""),
        ));
    }
    for (c, byte) in destination.iter_mut().zip(name.bytes()) {
        *c = libc::c_char::from_ne_bytes([byte]);
    }
    Ok(())
}

/// Reads a NUL-terminated interface name from a C array.
// OpenBSD knows the name before opening the device.
#[cfg_attr(target_os = "openbsd", allow(dead_code))]
pub fn read_name(source: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = source
        .iter()
        .map(|c| c.to_ne_bytes()[0])
        .take_while(|&byte| byte != 0)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Returns the number in a device name of the form `<prefix><number>`, or an
/// `InvalidInput` error naming the expected form.
#[cfg(not(target_os = "linux"))]
pub fn device_number(name: &str, prefix: &str) -> io::Result<u32> {
    name.strip_prefix(prefix)
        .filter(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|number| number.parse().ok())
        .ok_or_else(|| invalid_device_name(name, prefix))
}

/// Returns the error for a device name that is not of the form
/// `<prefix><number>`.
#[cfg(not(target_os = "linux"))]
pub fn invalid_device_name(name: &str, prefix: &str) -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        format!("invalid device name \"{name}\", expected the form {prefix}<number>"),
    )
}

/// Creates a `sockaddr` holding an IPv4 address, laid out like `sockaddr_in`:
/// 2 bytes of port, then the address.
pub fn sockaddr(address: Ipv4Addr) -> libc::sockaddr {
    let mut sockaddr = libc::sockaddr {
        #[cfg(not(target_os = "linux"))]
        sa_len: u8::try_from(size_of::<libc::sockaddr_in>())
            .expect("sockaddr_in size should fit in u8"),
        sa_family: libc::sa_family_t::try_from(libc::AF_INET)
            .expect("AF_INET should fit in sa_family_t"),
        sa_data: [0; 14],
    };
    for (c, byte) in sockaddr.sa_data[2..6].iter_mut().zip(address.octets()) {
        *c = libc::c_char::from_ne_bytes([byte]);
    }
    sockaddr
}

/// Calls an ioctl that takes a pointer to a `T`. On failure, the error message
/// starts with `message`.
///
/// # Safety
///
/// `OPCODE` must be an ioctl that takes a pointer to a `T`.
pub unsafe fn ioctl<const OPCODE: Opcode, T>(
    fd: impl AsFd,
    value: &mut T,
    message: &str,
) -> io::Result<()> {
    // SAFETY: The caller guarantees that `OPCODE` takes a pointer to a `T`.
    unsafe { rustix::ioctl::ioctl(fd, Updater::<OPCODE, T>::new(value)) }
        .map_err(|err| context(err, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_round_trip() {
        let request = ifreq("tun7").unwrap();
        assert_eq!(read_name(&request.ifr_name), "tun7");
    }

    #[test]
    fn name_too_long() {
        let name = "x".repeat(libc::IFNAMSIZ);
        assert_eq!(ifreq(&name).unwrap_err().kind(), ErrorKind::InvalidInput);
        assert!(ifreq(&name[1..]).is_ok());
    }

    #[test]
    fn name_empty() {
        assert_eq!(ifreq("").unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn name_with_nul() {
        assert_eq!(ifreq("a\0b").unwrap_err().kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn sockaddr_is_sockaddr_in() {
        let address = Ipv4Addr::new(10, 1, 2, 3);
        // SAFETY: Both are C structs of the same size.
        let sockaddr: libc::sockaddr_in = unsafe { std::mem::transmute(sockaddr(address)) };
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            usize::from(sockaddr.sin_len),
            size_of::<libc::sockaddr_in>()
        );
        assert_eq!(i32::from(sockaddr.sin_family), libc::AF_INET);
        assert_eq!(sockaddr.sin_port, 0);
        assert_eq!(u32::from_be(sockaddr.sin_addr.s_addr), u32::from(address));
    }
}
