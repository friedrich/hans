//! Opening tun devices on OpenBSD. The rest is in bsd.rs.

use rustix::fd::OwnedFd;
use std::io;

pub fn open(name: Option<&str>) -> io::Result<(OwnedFd, String)> {
    let (file, name) = super::open_tun_device(name)?;
    Ok((file.into(), name))
}
