//! Tun devices on Linux, via `/dev/net/tun`.

pub use super::common::{Device, is_short_of_buffers};
use super::common::{ifreq, ioctl, read_name, set_non_blocking, sockaddr, zeroed_ifreq};
use crate::os_error::context;
use rustix::fd::OwnedFd;
use rustix::ioctl::{Opcode, opcode};
use rustix::net::{AddressFamily, SocketType, socket};
use std::fs::OpenOptions;
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;

/// Netmask of the tunnel network.
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

/// See `<linux/if_tun.h>`.
const TUNSETIFF: Opcode = opcode::write::<libc::c_int>(b'T', 202);

const SIOCSIFADDR: Opcode = sockios(libc::SIOCSIFADDR);
const SIOCSIFNETMASK: Opcode = sockios(libc::SIOCSIFNETMASK);
const SIOCSIFMTU: Opcode = sockios(libc::SIOCSIFMTU);
const SIOCGIFFLAGS: Opcode = sockios(libc::SIOCGIFFLAGS);
const SIOCSIFFLAGS: Opcode = sockios(libc::SIOCSIFFLAGS);

#[allow(clippy::cast_possible_truncation)]
const fn sockios(number: libc::c_ulong) -> Opcode {
    number as Opcode
}

/// Creates the device. Without a name, the kernel chooses one.
pub fn open(name: Option<&str>) -> io::Result<(OwnedFd, String)> {
    // An empty `ifr_name` lets the kernel choose.
    let mut request = match name {
        Some(name) => ifreq(name)?,
        None => zeroed_ifreq(),
    };
    request.ifr_ifru.ifru_flags = libc::c_short::try_from(libc::IFF_TUN | libc::IFF_NO_PI)
        .expect("tun flags should fit in c_short");

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|err| context(err, "failed to open /dev/net/tun"))?;

    // SAFETY: TUNSETIFF takes a pointer to an `ifreq`.
    unsafe { ioctl::<TUNSETIFF, _>(&file, &mut request, "failed to create tun device")? };

    let device = file.into();
    set_non_blocking(&device)?;
    Ok((device, read_name(&request.ifr_name)))
}

/// Configures the interface. SIOCSIFADDR replaces the previous address, so
/// `_old_address` is not needed.
pub fn configure(
    _device: &Device,
    name: &str,
    _old_address: Option<Ipv4Addr>,
    address: Ipv4Addr,
    mtu: u16,
) -> io::Result<()> {
    let socket = socket(AddressFamily::INET, SocketType::DGRAM, None)
        .map_err(|err| context(err, "failed to create configuration socket"))?;
    let mut request = ifreq(name)?;

    request.ifr_ifru.ifru_addr = sockaddr(address);
    // SAFETY: SIOCSIFADDR takes a pointer to an `ifreq`.
    unsafe { ioctl::<SIOCSIFADDR, _>(&socket, &mut request, "failed to set address")? };

    request.ifr_ifru.ifru_netmask = sockaddr(NETMASK);
    // SAFETY: SIOCSIFNETMASK takes a pointer to an `ifreq`.
    unsafe { ioctl::<SIOCSIFNETMASK, _>(&socket, &mut request, "failed to set netmask")? };

    request.ifr_ifru.ifru_mtu = libc::c_int::from(mtu);
    // SAFETY: SIOCSIFMTU takes a pointer to an `ifreq`.
    unsafe { ioctl::<SIOCSIFMTU, _>(&socket, &mut request, "failed to set MTU")? };

    bring_up(&socket, name)
}

/// Brings the interface up. Tun devices start out down.
fn bring_up(socket: &OwnedFd, name: &str) -> io::Result<()> {
    let mut request = ifreq(name)?;

    // SAFETY: SIOCGIFFLAGS takes a pointer to an `ifreq`.
    unsafe { ioctl::<SIOCGIFFLAGS, _>(socket, &mut request, "failed to get flags")? };
    // SAFETY: SIOCGIFFLAGS has set `ifru_flags`.
    let flags = unsafe { request.ifr_ifru.ifru_flags };
    request.ifr_ifru.ifru_flags =
        flags | libc::c_short::try_from(libc::IFF_UP).expect("IFF_UP should fit in c_short");

    // SAFETY: SIOCSIFFLAGS takes a pointer to an `ifreq`.
    unsafe { ioctl::<SIOCSIFFLAGS, _>(socket, &mut request, "failed to bring up interface") }
}

/// Reads a packet. Returns [`ErrorKind::UnexpectedEof`] at end of file.
pub fn read(fd: &OwnedFd, buffer: &mut [u8]) -> io::Result<usize> {
    match rustix::io::read(fd, buffer)? {
        0 => Err(ErrorKind::UnexpectedEof.into()),
        len => Ok(len),
    }
}

pub fn write(fd: &OwnedFd, packet: &[u8]) -> io::Result<()> {
    rustix::io::write(fd, packet)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunsetiff_matches_libc() {
        // libc's type differs between C libraries, c_ulong on glibc and c_int
        // on musl.
        assert_eq!(Opcode::try_from(libc::TUNSETIFF).ok(), Some(TUNSETIFF));
    }
}
