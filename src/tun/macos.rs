//! Opening tun devices on macOS, via utun control sockets. The rest is in
//! bsd.rs.

use crate::os_error::{check, context};
use crate::tun::common::{copy_name, device_number, invalid_device_name, ioctl, read_name};
use rustix::fd::{AsRawFd, OwnedFd};
use rustix::io::FdFlags;
use rustix::net::{AddressFamily, SocketType, socket, sysproto};
use std::{io, ptr};

const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";

/// Returns the utun unit for a device name. The unit is n + 1 for `utun<n>`, or
/// 0 to let the system choose if there is no name.
fn unit(name: Option<&str>) -> io::Result<u32> {
    let Some(name) = name else {
        return Ok(0);
    };
    device_number(name, "utun")?
        .checked_add(1)
        .ok_or_else(|| invalid_device_name(name, "utun"))
}

pub fn open(name: Option<&str>) -> io::Result<(OwnedFd, String)> {
    let unit = unit(name)?;

    let fd = socket(
        AddressFamily::SYSTEM,
        SocketType::DGRAM,
        Some(sysproto::CONTROL),
    )
    .map_err(|err| context(err, "failed to create utun socket"))?;

    rustix::io::fcntl_setfd(&fd, FdFlags::CLOEXEC)
        .map_err(|err| context(err, "failed to set close-on-exec on utun socket"))?;

    let mut info = libc::ctl_info::default();
    copy_name(&mut info.ctl_name, UTUN_CONTROL_NAME)?;

    // SAFETY: CTLIOCGINFO takes a pointer to a `ctl_info`.
    unsafe { ioctl::<{ libc::CTLIOCGINFO }, _>(&fd, &mut info, "failed to find utun control")? };

    let address = libc::sockaddr_ctl {
        sc_len: u8::try_from(size_of::<libc::sockaddr_ctl>())
            .expect("sockaddr_ctl size should fit in u8"),
        sc_family: u8::try_from(libc::AF_SYSTEM).expect("AF_SYSTEM should fit in u8"),
        ss_sysaddr: u16::try_from(libc::AF_SYS_CONTROL).expect("AF_SYS_CONTROL should fit in u16"),
        sc_id: info.ctl_id,
        sc_unit: unit,
        sc_reserved: [0; 5],
    };

    // SAFETY: `address` is a valid `sockaddr_ctl` of the given size.
    let result = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            ptr::from_ref(&address).cast(),
            libc::socklen_t::try_from(size_of::<libc::sockaddr_ctl>())
                .expect("sockaddr_ctl size should fit in socklen_t"),
        )
    };
    check(result, "failed to create utun device")?;

    let mut interface_name = [0; libc::IFNAMSIZ];
    let mut len =
        libc::socklen_t::try_from(interface_name.len()).expect("IFNAMSIZ should fit in socklen_t");

    // SAFETY: `interface_name` has room for `len` bytes.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            libc::UTUN_OPT_IFNAME,
            interface_name.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    check(result, "failed to get utun device name")?;

    Ok((fd, read_name(&interface_name)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[test]
    fn unit_from_name() {
        assert_eq!(unit(None).unwrap(), 0);
        assert_eq!(unit(Some("utun0")).unwrap(), 1);
        assert_eq!(unit(Some("utun12")).unwrap(), 13);
        assert_eq!(unit(Some("utun4294967294")).unwrap(), u32::MAX);
        for name in [
            "",
            "utun",
            "utun+3",
            "utun-1",
            "utun 3",
            "tun3",
            "utun3x",
            "utun4294967295",
        ] {
            assert_eq!(
                unit(Some(name)).unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{name}"
            );
        }
    }
}
