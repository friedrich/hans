//! Waiting for packets on the ICMP socket and the tun device.

#[cfg(unix)]
pub use unix::wait;
#[cfg(windows)]
pub use windows::wait;

#[cfg(unix)]
mod unix {
    use crate::echo::EchoSocket;
    use crate::tun::TunDevice;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::io;
    use std::time::Duration;

    /// Waits until a packet is waiting or `timeout` has passed.
    pub fn wait(echo: &EchoSocket, tun: &TunDevice, timeout: Option<Duration>) -> io::Result<()> {
        let timeout =
            timeout.map(|delay| Timespec::try_from(delay).expect("timeout should fit in Timespec"));

        let mut fds = [
            PollFd::new(echo, PollFlags::IN),
            PollFd::new(tun, PollFlags::IN),
        ];
        poll(&mut fds, timeout.as_ref())?;
        Ok(())
    }
}

#[cfg(windows)]
mod windows {
    use crate::echo::EchoSocket;
    use crate::tun::TunDevice;
    use std::io;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        INFINITE, WaitForMultipleObjects, WaitForSingleObject,
    };

    /// Waits until a packet is waiting or `timeout` has passed.
    pub fn wait(echo: &EchoSocket, tun: &TunDevice, timeout: Option<Duration>) -> io::Result<()> {
        // Wintun's event is only meant to be waited for once a read found no
        // packet, so after a successful read, read again without waiting.
        let timeout = if tun.may_have_more() {
            Some(Duration::ZERO)
        } else {
            timeout
        };
        // Rounded up, so that the deadline has passed when the wait ends.
        let millis = timeout.map_or(INFINITE, |timeout| {
            u32::try_from(timeout.as_nanos().div_ceil(1_000_000))
                .map_or(INFINITE - 1, |millis| millis.min(INFINITE - 1))
        });

        let handles = [echo.read_event(), tun.read_event()];
        // SAFETY: Both handles are valid events.
        let result = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, millis) };
        if result == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }

        // The socket's event stays signaled until reset. It is reset before
        // the reads, so that a packet arriving after them signals it again.
        // SAFETY: The handle is a valid event.
        if unsafe { WaitForSingleObject(handles[0], 0) } == WAIT_OBJECT_0 {
            echo.reset_read_event();
        }
        Ok(())
    }
}
