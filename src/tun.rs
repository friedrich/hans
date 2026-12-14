//! Virtual network interface (tun device) carrying the tunneled IPv4 packets.

#[cfg(target_os = "linux")]
#[path = "tun/linux.rs"]
mod platform;

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
#[path = "tun/bsd.rs"]
mod platform;

#[cfg(windows)]
#[path = "tun/windows.rs"]
mod platform;

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    windows
)))]
compile_error!("tun devices are only supported on Linux, macOS, FreeBSD, OpenBSD and Windows");

#[cfg(unix)]
#[path = "tun/common.rs"]
mod common;

use platform::Device;
pub use platform::is_short_of_buffers;
use std::io;
use std::net::Ipv4Addr;

/// A tun device.
pub struct TunDevice {
    device: Device,
    name: String,
    address: Option<Ipv4Addr>,
}

impl TunDevice {
    /// Creates a tun device with the given name, or with a name chosen by the
    /// system if `name` is `None`.
    ///
    /// The process must run as root or have the `CAP_NET_ADMIN` capability, or
    /// as Administrator on Windows.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` if `name` is not a valid device name, otherwise
    /// the OS error of the step that failed, with the step named in the
    /// message.
    pub fn open(name: Option<&str>) -> io::Result<Self> {
        let (device, name) = platform::open(name)?;
        Ok(Self {
            device,
            name,
            address: None,
        })
    }

    /// Returns the name of the interface.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sets the interface's address and MTU and makes sure it is up. On Linux
    /// and Windows the /24 network of `address` is routed through it. On the
    /// BSDs, where only the client runs, it is a point-to-point link to the
    /// server at .1, and nothing else is routed through it.
    ///
    /// Calling this again replaces the previous address.
    ///
    /// # Errors
    ///
    /// Returns the OS error of the step that failed, with the step named in the
    /// message. Earlier steps stay in effect, so the interface can be left
    /// partially configured.
    pub fn configure(&mut self, address: Ipv4Addr, mtu: u16) -> io::Result<()> {
        platform::configure(&self.device, &self.name, self.address, address, mtu)?;
        self.address = Some(address);
        Ok(())
    }

    /// Reads one packet into `buffer`, if one is waiting.
    ///
    /// Returns the packet's length if it is an IPv4 packet, or `None` if it is
    /// another packet.
    ///
    /// `buffer` must hold at least the MTU, otherwise packets are truncated.
    ///
    /// # Errors
    ///
    /// Returns the OS error.
    ///
    /// # Panics
    ///
    /// Panics if `buffer` is empty.
    pub fn read(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        assert!(!buffer.is_empty(), "tun read buffer is empty");

        let len = platform::read(&self.device, buffer)?;
        Ok((len > 0 && buffer[0] >> 4 == 4).then_some(len))
    }

    /// Writes an IPv4 packet to the device. Other packets, including empty
    /// ones, are dropped, as [`TunDevice::read`] ignores them.
    ///
    /// # Errors
    ///
    /// Returns the OS error.
    pub fn write(&self, packet: &[u8]) -> io::Result<()> {
        // Linux would reject the packet with EINVAL. It is dropped without an
        // error, so that it does not count as a failed write.
        if packet.first().is_none_or(|byte| byte >> 4 != 4) {
            log::debug!("dropped packet for the tun device that is not an IPv4 packet");
            return Ok(());
        }
        platform::write(&self.device, packet)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[test]
    fn write_drops_packets_that_are_not_ipv4() {
        let (fd, mut peer) = UnixStream::pair().unwrap();
        let device = TunDevice {
            device: fd.into(),
            name: String::new(),
            address: None,
        };

        device.write(b"").unwrap();
        device.write(b"\x60 an IPv6 packet").unwrap();
        drop(device);

        let mut written = Vec::new();
        peer.read_to_end(&mut written).unwrap();
        assert_eq!(written, b"");
    }
}
