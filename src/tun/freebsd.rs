//! Opening tun devices on FreeBSD. The rest is in bsd.rs.

use crate::tun::common::{ioctl, read_name, zeroed_ifreq};
use rustix::fd::OwnedFd;
use rustix::ioctl::{Opcode, opcode};
use std::io;

// Missing from libc, see <net/if_tun.h>.
const TUNGIFNAME: Opcode = opcode::read::<libc::ifreq>(b't', 93);
const TUNSIFHEAD: Opcode = opcode::write::<libc::c_int>(b't', 96);

pub fn open(name: Option<&str>) -> io::Result<(OwnedFd, String)> {
    let (file, _) = super::open_tun_device(name)?;

    // Puts the address family in front of every packet, as on the other BSDs.
    let mut on: libc::c_int = 1;
    // SAFETY: TUNSIFHEAD takes a pointer to a `c_int`.
    unsafe { ioctl::<TUNSIFHEAD, _>(&file, &mut on, "failed to turn on the packet header")? };

    // The interface can have been renamed, and keeps that name when /dev/tunN
    // is opened again.
    let mut request = zeroed_ifreq();
    // SAFETY: TUNGIFNAME takes a pointer to an `ifreq`.
    unsafe { ioctl::<TUNGIFNAME, _>(&file, &mut request, "failed to get tun device name")? };

    Ok((file.into(), read_name(&request.ifr_name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers that the macros in `<net/if_tun.h>` expand to.
    #[test]
    fn ioctl_numbers_match_if_tun_h() {
        assert_eq!(TUNGIFNAME, 0x4020_745d);
        assert_eq!(TUNSIFHEAD, 0x8004_7460);
    }
}
