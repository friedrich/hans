//! Tun devices on macOS, FreeBSD and OpenBSD. Only opening the device differs
//! between them. All three configure the interface with the same ioctls, as a
//! point-to-point link, and put the same header in front of every packet.

pub use super::common::{Device, is_short_of_buffers};
use super::common::{copy_name, ifreq, ioctl, set_non_blocking, sockaddr};
use crate::os_error::context;
use crate::protocol::v1::address_in;
use rustix::fd::OwnedFd;
use rustix::ioctl::{Opcode, opcode};
use rustix::net::{AddressFamily, SocketType, socket};
use std::io::{self, ErrorKind, IoSlice, IoSliceMut};
use std::net::Ipv4Addr;

/// Header in front of every packet: the address family `AF_INET` as a
/// big-endian 32-bit number. utun devices, and OpenBSD's tun devices, always
/// use it. FreeBSD's do once `open` has turned it on.
pub const AF_INET_HEADER: [u8; 4] = (libc::AF_INET as u32).to_be_bytes();

// Opening the device, the only part that differs.
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod device;
#[cfg(target_os = "freebsd")]
#[path = "freebsd.rs"]
mod device;
#[cfg(target_os = "openbsd")]
#[path = "openbsd.rs"]
mod device;

/// Opens the device with the given name, or a free one without a name.
pub fn open(name: Option<&str>) -> io::Result<(Device, String)> {
    let (device, name) = device::open(name)?;
    set_non_blocking(&device)?;
    Ok((device, name))
}

/// Opens `/dev/<name>`, or without a name the first `/dev/tun<number>` that is
/// not in use. Opening the device creates its interface if needed. Used on
/// FreeBSD and OpenBSD.
///
/// Reusing a free device matters on FreeBSD, where an interface stays after its
/// device is closed. Cloning a new one through `/dev/tun` would leave one more
/// interface behind on every run.
#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
fn open_tun_device(name: Option<&str>) -> io::Result<(std::fs::File, String)> {
    use super::common::device_number;

    let open = |path: &str| {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
    };

    // OpenBSD has device nodes for tun0 to tun3 only, unless more were made.
    // FreeBSD creates them on demand.
    let missing = |message: String, name: &str| {
        let hint = if cfg!(target_os = "openbsd") {
            format!(" (create it with `cd /dev && sh MAKEDEV {name}`)")
        } else {
            String::new()
        };
        io::Error::new(ErrorKind::NotFound, format!("{message}{hint}"))
    };

    if let Some(name) = name {
        device_number(name, "tun")?;
        let path = format!("/dev/{name}");
        let file = open(&path).map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                missing(format!("failed to open {path}, it does not exist"), name)
            } else {
                context(err, &format!("failed to open {path}"))
            }
        })?;
        return Ok((file, name.to_owned()));
    }

    for number in 0_u32.. {
        let name = format!("tun{number}");
        let path = format!("/dev/{name}");
        match open(&path) {
            Ok(file) => return Ok((file, name)),
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(missing(
                    format!("failed to find a free tun device, there is no {path}"),
                    &name,
                ));
            }
            Err(err) => return Err(context(err, &format!("failed to open {path}"))),
        }
    }
    unreachable!("there are fewer than u32::MAX device nodes")
}

// `struct ifaliasreq` from <net/if.h>. libc has it for macOS and FreeBSD,
// whose version has an extra field, but not for OpenBSD.
#[cfg(not(target_os = "openbsd"))]
use libc::ifaliasreq;
#[cfg(target_os = "openbsd")]
#[allow(non_camel_case_types, clippy::struct_field_names)]
#[repr(C)]
struct ifaliasreq {
    ifra_name: [libc::c_char; libc::IFNAMSIZ],
    ifra_addr: libc::sockaddr,
    ifra_broadaddr: libc::sockaddr,
    ifra_mask: libc::sockaddr,
}

// Missing from libc, see <sys/sockio.h>.
const SIOCDIFADDR: Opcode = opcode::write::<libc::ifreq>(b'i', 25);
#[cfg(target_os = "freebsd")]
const SIOCAIFADDR: Opcode = opcode::write::<ifaliasreq>(b'i', 43);
#[cfg(not(target_os = "freebsd"))]
const SIOCAIFADDR: Opcode = opcode::write::<ifaliasreq>(b'i', 26);
#[cfg(target_os = "openbsd")]
const SIOCSIFMTU: Opcode = opcode::write::<libc::ifreq>(b'i', 127);
#[cfg(not(target_os = "openbsd"))]
const SIOCSIFMTU: Opcode = opcode::write::<libc::ifreq>(b'i', 52);

/// Configures the interface. SIOCAIFADDR adds an address instead of replacing
/// it, so `old_address` is deleted first, unless it is already gone.
///
/// The interface does not have to be brought up: utun and OpenBSD's tun devices
/// start out up, and FreeBSD's come up when they get an address.
pub fn configure(
    _device: &Device,
    name: &str,
    old_address: Option<Ipv4Addr>,
    address: Ipv4Addr,
    mtu: u16,
) -> io::Result<()> {
    let socket = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|err| context(err, "failed to create configuration socket"))?;

    if let Some(old_address) = old_address {
        let mut request = ifreq(name)?;
        request.ifr_ifru.ifru_addr = sockaddr(old_address);
        // SAFETY: SIOCDIFADDR takes a pointer to an `ifreq`.
        match unsafe {
            ioctl::<SIOCDIFADDR, _>(&socket, &mut request, "failed to delete old address")
        } {
            // For example deleted by an earlier attempt that failed later on.
            Err(err) if err.kind() == ErrorKind::AddrNotAvailable => {}
            result => result?,
        }
    }

    // SAFETY: `ifaliasreq` is a C struct, all zeros is a valid value.
    let mut alias: ifaliasreq = unsafe { std::mem::zeroed() };
    copy_name(&mut alias.ifra_name, name)?;
    alias.ifra_addr = sockaddr(address);
    // The other end of the point-to-point link is the server, at .1. Only the
    // client runs on these systems.
    alias.ifra_broadaddr = sockaddr(address_in(address, 1));
    alias.ifra_mask = sockaddr(Ipv4Addr::BROADCAST);
    // SAFETY: SIOCAIFADDR takes a pointer to an `ifaliasreq`.
    unsafe { ioctl::<SIOCAIFADDR, _>(&socket, &mut alias, "failed to set address")? };

    let mut request = ifreq(name)?;
    // OpenBSD's ifreq has no MTU field, its <net/if.h> puts the MTU into the
    // metric's.
    #[cfg(target_os = "openbsd")]
    {
        request.ifr_ifru.ifru_metric = libc::c_int::from(mtu);
    }
    #[cfg(not(target_os = "openbsd"))]
    {
        request.ifr_ifru.ifru_mtu = libc::c_int::from(mtu);
    }
    // SAFETY: SIOCSIFMTU takes a pointer to an `ifreq`.
    unsafe { ioctl::<SIOCSIFMTU, _>(&socket, &mut request, "failed to set MTU")? };

    Ok(())
}

/// Reads a packet, stripping the header. The header is not checked, the caller
/// looks at the IP version instead.
///
/// Returns [`ErrorKind::UnexpectedEof`] when the kernel has closed the device.
pub fn read(fd: &OwnedFd, buffer: &mut [u8]) -> io::Result<usize> {
    let mut header = [0; 4];
    let len = rustix::io::readv(
        fd,
        &mut [IoSliceMut::new(&mut header), IoSliceMut::new(buffer)],
    )?;
    // Checked before stripping the header, after which a 4-byte packet would
    // also have length 0.
    if len == 0 {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(len.saturating_sub(header.len()))
}

pub fn write(fd: &OwnedFd, packet: &[u8]) -> io::Result<()> {
    rustix::io::writev(fd, &[IoSlice::new(&AF_INET_HEADER), IoSlice::new(packet)])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn read_reports_end_of_file() {
        let (fd, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd = OwnedFd::from(fd);
        let mut buffer = [0; 16];

        // A packet of nothing but the header is empty, not the end.
        (&peer).write_all(&AF_INET_HEADER).unwrap();
        assert_eq!(read(&fd, &mut buffer).unwrap(), 0);

        drop(peer);
        assert_eq!(
            read(&fd, &mut buffer).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    /// The numbers that the macros in `<sys/sockio.h>` expand to. They include
    /// the struct sizes.
    #[test]
    fn ioctl_numbers_match_sockio_h() {
        assert_eq!(SIOCDIFADDR, 0x8020_6919);
        #[cfg(target_os = "freebsd")]
        {
            assert_eq!(SIOCAIFADDR, 0x8044_692b);
            assert_eq!(SIOCSIFMTU, 0x8020_6934);
        }
        #[cfg(target_os = "openbsd")]
        {
            assert_eq!(SIOCAIFADDR, 0x8040_691a);
            assert_eq!(SIOCSIFMTU, 0x8020_697f);
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(SIOCAIFADDR, 0x8040_691a);
            assert_eq!(SIOCSIFMTU, 0x8020_6934);
        }
    }
}
