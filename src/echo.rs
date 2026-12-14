//! ICMP echo packets over a raw socket.

use rustix::fd::OwnedFd;
use rustix::io;
#[cfg(unix)]
use rustix::net::{AddressFamily, SocketType, ipproto, socket};
use rustix::net::{recvfrom, sockopt};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::ops::Range;
#[cfg(unix)]
use unix::{RECV_FLAGS, send_to};
#[cfg(windows)]
use windows::{RECV_FLAGS, send_to};

/// Length of an IPv4 header without options, which is the shortest valid
/// header and the one the kernel puts in front of sent packets.
pub const IPV4_HEADER_LEN: usize = 20;

/// Length of the ICMP echo header: type, code, checksum, id and sequence
/// number.
pub const ECHO_HEADER_LEN: usize = 8;

/// Size of a receive buffer that holds the largest IPv4 packet.
pub const RECEIVE_BUFFER_LEN: usize = 65535;

/// Size of the socket's receive buffer in the kernel that Hans asks for.
const SOCKET_RECEIVE_BUFFER_SIZE: usize = 4 << 20;

/// Smallest receive buffer size that Hans tries before it keeps the default.
const MIN_SOCKET_RECEIVE_BUFFER_SIZE: usize = 64 << 10;

/// Kind of echo packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EchoKind {
    Request,
    Reply,
}

impl EchoKind {
    /// Returns the value of the ICMP type field.
    pub fn icmp_type(self) -> u8 {
        match self {
            Self::Request => 8,
            Self::Reply => 0,
        }
    }
}

/// Converts the value of the ICMP type field.
impl TryFrom<u8> for EchoKind {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, u8> {
        Ok(match value {
            8 => Self::Request,
            0 => Self::Reply,
            _ => return Err(value),
        })
    }
}

/// The echo id and sequence number, which together match an echo reply to its
/// request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EchoKey {
    pub id: u16,
    pub seq: u16,
}

/// A received echo packet, borrowing its payload from the receive buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct Echo<'a> {
    pub source: Ipv4Addr,
    pub kind: EchoKind,
    pub id: u16,
    pub seq: u16,
    pub payload: &'a [u8],
}

/// Raw ICMP socket for sending and receiving echo packets.
///
/// Receiving never blocks, so a receive after `poll` reports the socket as
/// readable cannot hang if no packet is waiting after all.
///
/// Sending blocks while the kernel's send buffer is full, except on Windows,
/// where it fails with `Errno::WOULDBLOCK`.
pub struct EchoSocket {
    fd: OwnedFd,
    #[cfg(windows)]
    read_event: windows::Event,
}

impl EchoSocket {
    /// Opens the socket.
    ///
    /// The process must run as root or have the `CAP_NET_RAW` capability, or as
    /// Administrator on Windows.
    ///
    /// # Errors
    ///
    /// Returns the OS error.
    pub fn new() -> io::Result<Self> {
        #[cfg(unix)]
        let fd = socket(AddressFamily::INET, SocketType::RAW, Some(ipproto::ICMP))?;
        #[cfg(windows)]
        let (fd, read_event) = windows::open()?;

        request_receive_buffer(&fd);
        match sockopt::socket_recv_buffer_size(&fd) {
            Ok(size) => log::debug!("ICMP socket receive buffer is {size} bytes"),
            Err(err) => log::debug!("failed to get ICMP socket receive buffer size: {err}"),
        }

        Ok(Self {
            fd,
            #[cfg(windows)]
            read_event,
        })
    }

    /// Sends an echo packet.
    ///
    /// # Errors
    ///
    /// Returns the OS error.
    pub fn send(
        &self,
        destination: Ipv4Addr,
        kind: EchoKind,
        id: u16,
        seq: u16,
        payload: &[u8],
    ) -> io::Result<()> {
        let header = echo_header(kind, id, seq, payload);
        send_to(&self.fd, destination, [&header, payload])
    }

    /// Answers an echo request as an ordinary echo reply. Other ICMP packets
    /// are ignored.
    ///
    /// # Errors
    ///
    /// Returns the OS error.
    pub fn answer(&self, request: &Echo) -> io::Result<()> {
        if request.kind != EchoKind::Request {
            return Ok(());
        }
        self.send(
            request.source,
            EchoKind::Reply,
            request.id,
            request.seq,
            request.payload,
        )
    }

    /// Receives one ICMP packet into `buffer`, if one is waiting.
    ///
    /// Returns the packet if it is an echo packet, or `None` if it is another
    /// ICMP packet.
    ///
    /// The buffer receives the whole IP packet. Packets that do not fit are
    /// truncated, so it should be [`RECEIVE_BUFFER_LEN`] long.
    ///
    /// # Errors
    ///
    /// Returns the OS error.
    pub fn receive<'a>(&self, buffer: &'a mut [u8]) -> io::Result<Option<Echo<'a>>> {
        let (len, _, source) = recvfrom(&self.fd, &mut *buffer, RECV_FLAGS)?;

        let Some(source) = source.and_then(|s| SocketAddrV4::try_from(s).ok()) else {
            return Ok(None);
        };

        Ok(parse_ip_packet(&buffer[..len]).map(|header| Echo {
            source: *source.ip(),
            kind: header.kind,
            id: header.id,
            seq: header.seq,
            payload: &buffer[header.payload],
        }))
    }
}

/// Echo header fields of a received packet, and where its payload is.
#[derive(Debug, PartialEq, Eq)]
struct EchoHeader {
    kind: EchoKind,
    id: u16,
    seq: u16,
    payload: Range<usize>,
}

/// Asks for a receive buffer of [`SOCKET_RECEIVE_BUFFER_SIZE`] bytes. If the
/// system refuses every size, the socket keeps its default size.
///
/// On Linux, a plain request is capped at `net.core.rmem_max`, so it forces
/// the size, which needs the `CAP_NET_ADMIN` capability that root has. On
/// other systems, a request above the system's limit fails, so it halves the
/// size until one is accepted.
fn request_receive_buffer(fd: &OwnedFd) {
    #[cfg(target_os = "linux")]
    if sockopt::set_socket_recv_buffer_size_force(fd, SOCKET_RECEIVE_BUFFER_SIZE).is_ok() {
        return;
    }

    let mut size = SOCKET_RECEIVE_BUFFER_SIZE;
    while size >= MIN_SOCKET_RECEIVE_BUFFER_SIZE
        && sockopt::set_socket_recv_buffer_size(fd, size).is_err()
    {
        size /= 2;
    }
}

/// Parses an IPv4 packet as received from a raw socket. Returns `None` unless
/// it is an echo request or reply with a valid checksum.
fn parse_ip_packet(packet: &[u8]) -> Option<EchoHeader> {
    let first = *packet.first()?;
    let ip_header_len = usize::from(first & 0x0f) * 4;
    if first >> 4 != 4 || ip_header_len < IPV4_HEADER_LEN {
        return None;
    }

    let icmp = packet.get(ip_header_len..)?;
    let header: &[u8; ECHO_HEADER_LEN] = icmp.first_chunk()?;

    let kind = EchoKind::try_from(header[0]).ok()?;
    if header[1] != 0 || checksum(icmp) != 0 {
        return None;
    }

    Some(EchoHeader {
        kind,
        id: u16::from_be_bytes([header[4], header[5]]),
        seq: u16::from_be_bytes([header[6], header[7]]),
        payload: ip_header_len + ECHO_HEADER_LEN..packet.len(),
    })
}

/// Returns the ICMP echo header for a packet with the given payload, including
/// the checksum.
fn echo_header(kind: EchoKind, id: u16, seq: u16, payload: &[u8]) -> [u8; ECHO_HEADER_LEN] {
    let [id_high, id_low] = id.to_be_bytes();
    let [seq_high, seq_low] = seq.to_be_bytes();
    let mut header = [
        kind.icmp_type(),
        0,
        0,
        0,
        id_high,
        id_low,
        seq_high,
        seq_low,
    ];

    // The header has an even length, so the payload's sum can be added to it.
    let checksum = fold(sum(&header) + sum(payload));
    header[2..4].copy_from_slice(&checksum.to_be_bytes());
    header
}

/// Computes the Internet checksum (RFC 1071). Over data that contains a
/// correct checksum, the result is 0.
fn checksum(data: &[u8]) -> u16 {
    fold(sum(data))
}

/// Adds up `data` as big-endian 16-bit words, padding an odd last byte with
/// zero.
fn sum(data: &[u8]) -> u32 {
    let (words, remainder) = data.as_chunks::<2>();
    let mut sum: u32 = words
        .iter()
        .map(|&word| u32::from(u16::from_be_bytes(word)))
        .sum();
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    sum
}

/// Folds a [`sum`] into 16 bits with end-around carry and complements it.
fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).expect("sum should fit in u16")
}

#[cfg(unix)]
mod unix {
    use super::EchoSocket;
    use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
    use rustix::io::{self, Errno, IoSlice};
    use rustix::net::{RecvFlags, SendAncillaryBuffer, SendFlags, sendmsg_addr};
    use std::net::{Ipv4Addr, SocketAddrV4};

    /// Flags for receiving, which must not block.
    pub const RECV_FLAGS: RecvFlags = RecvFlags::DONTWAIT;

    impl AsFd for EchoSocket {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.fd.as_fd()
        }
    }

    /// Sends the concatenated `parts` as one packet.
    pub fn send_to(fd: &OwnedFd, destination: Ipv4Addr, parts: [&[u8]; 2]) -> io::Result<()> {
        let iov = parts.map(IoSlice::new);
        loop {
            match sendmsg_addr(
                fd,
                &SocketAddrV4::new(destination, 0),
                &iov,
                &mut SendAncillaryBuffer::default(),
                SendFlags::empty(),
            ) {
                Ok(_) => return Ok(()),
                Err(Errno::INTR) => {}
                Err(err) => return Err(err),
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::EchoSocket;
    use rustix::fd::OwnedFd;
    use rustix::io::{self, Errno};
    use rustix::net::{AddressFamily, RecvFlags, SocketType, ipproto, socket};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, FD_READ, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKET, SOCKET_ERROR, WSA_INVALID_EVENT,
        WSABUF, WSACloseEvent, WSACreateEvent, WSAEVENT, WSAEventSelect, WSAGetLastError,
        WSAResetEvent, WSASendTo,
    };

    /// Flags for receiving. `WSAEventSelect` already made the socket
    /// non-blocking.
    pub const RECV_FLAGS: RecvFlags = RecvFlags::empty();

    impl EchoSocket {
        /// Returns the event that is signaled when a packet arrives. It stays
        /// signaled until [`EchoSocket::reset_read_event`], which has to come
        /// before the next receive.
        pub fn read_event(&self) -> HANDLE {
            self.read_event.handle()
        }

        /// Resets the event of [`EchoSocket::read_event`]. Windows signals it
        /// again after the next receive if more packets are waiting.
        pub fn reset_read_event(&self) {
            self.read_event.reset();
        }
    }

    /// Opens a raw ICMP socket, and an event that is signaled when a packet
    /// arrives at it.
    pub fn open() -> io::Result<(OwnedFd, Event)> {
        rustix::net::wsa_startup()?;
        let fd = socket(AddressFamily::INET, SocketType::RAW, Some(ipproto::ICMP))?;
        // Windows cannot receive on a socket that is not bound.
        rustix::net::bind(&fd, &SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))?;
        let read_event = Event::select_read(&fd)?;
        Ok((fd, read_event))
    }

    /// Sends the concatenated `parts` as one packet.
    pub fn send_to(fd: &OwnedFd, destination: Ipv4Addr, parts: [&[u8]; 2]) -> io::Result<()> {
        let buffers = parts.map(|part| WSABUF {
            len: u32::try_from(part.len()).expect("packet should fit in u32"),
            // WSASendTo only reads from it.
            buf: part.as_ptr().cast_mut(),
        });
        let address = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from(destination).to_be(),
                },
            },
            sin_zero: [0; 8],
        };
        let mut sent = 0;

        // SAFETY: The buffers and the address are valid for the call, and
        // without an OVERLAPPED the call completes before returning.
        let result = unsafe {
            WSASendTo(
                socket_handle(fd),
                buffers.as_ptr(),
                2,
                &raw mut sent,
                0,
                (&raw const address).cast(),
                i32::try_from(size_of::<SOCKADDR_IN>()).expect("SOCKADDR_IN should fit in i32"),
                std::ptr::null_mut(),
                None,
            )
        };
        if result == SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(())
    }

    /// Returns the Winsock handle of a socket.
    fn socket_handle(fd: &OwnedFd) -> SOCKET {
        SOCKET::try_from(fd.as_raw_socket()).expect("socket handle should fit in SOCKET")
    }

    /// Returns the error of the last failed Winsock call.
    fn last_error() -> Errno {
        // SAFETY: Takes no arguments.
        Errno::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    /// A Winsock event, closed when dropped.
    pub struct Event(WSAEVENT);

    impl Event {
        /// Creates an event that is signaled when a packet arrives at the
        /// socket. This makes the socket non-blocking.
        fn select_read(fd: &OwnedFd) -> io::Result<Self> {
            // SAFETY: Takes no arguments.
            let event = Self(unsafe { WSACreateEvent() });
            if event.0 == WSA_INVALID_EVENT {
                return Err(last_error());
            }
            #[allow(clippy::cast_possible_wrap)]
            // SAFETY: Socket and event are valid.
            if unsafe { WSAEventSelect(socket_handle(fd), event.0, FD_READ as i32) } == SOCKET_ERROR
            {
                return Err(last_error());
            }
            Ok(event)
        }

        /// Returns the event as a handle for the wait functions.
        pub fn handle(&self) -> HANDLE {
            std::ptr::with_exposed_provenance_mut(self.0.cast_unsigned())
        }

        pub fn reset(&self) {
            // SAFETY: The event is valid. It can only fail for an invalid
            // event.
            unsafe { WSAResetEvent(self.0) };
        }
    }

    impl Drop for Event {
        fn drop(&mut self) {
            if self.0 != WSA_INVALID_EVENT {
                // SAFETY: The event is valid and not used afterwards.
                unsafe { WSACloseEvent(self.0) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns an ICMP echo packet, as `EchoSocket::send` would send it.
    fn echo(kind: EchoKind, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = echo_header(kind, id, seq, payload).to_vec();
        packet.extend_from_slice(payload);
        packet
    }

    /// Prepends a minimal IPv4 header with `options_len` bytes of options.
    fn ip_packet(icmp: &[u8], options_len: usize) -> Vec<u8> {
        let header_len = 20 + options_len;
        let mut packet = vec![0; header_len];
        packet[0] = 0x40 | u8::try_from(header_len / 4).unwrap();
        packet.extend_from_slice(icmp);
        packet
    }

    #[test]
    fn checksum_rfc_1071_example() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), !0xddf2);
    }

    #[test]
    fn checksum_odd_length() {
        assert_eq!(checksum(&[0x12, 0x34, 0x56]), !(0x1234 + 0x5600));
    }

    #[test]
    fn echo_request() {
        let packet = echo(EchoKind::Request, 0x1234, 0x5678, b"abc");
        assert_eq!(&packet[..2], [8, 0]);
        assert_eq!(&packet[4..], b"\x12\x34\x56\x78abc");
        assert_eq!(checksum(&packet), 0);
    }

    #[test]
    fn echo_kind_round_trip() {
        for kind in [EchoKind::Request, EchoKind::Reply] {
            assert_eq!(EchoKind::try_from(kind.icmp_type()), Ok(kind));
        }
        assert_eq!(EchoKind::try_from(3), Err(3));
    }

    #[test]
    fn parse_written_echo() {
        let icmp = echo(EchoKind::Reply, 7, 9, b"payload");

        for options_len in [0, 4] {
            let packet = ip_packet(&icmp, options_len);
            let header = parse_ip_packet(&packet).unwrap();
            assert_eq!(header.kind, EchoKind::Reply);
            assert_eq!(header.id, 7);
            assert_eq!(header.seq, 9);
            assert_eq!(&packet[header.payload], b"payload");
        }
    }

    #[test]
    fn parse_rejects_bad_checksum() {
        let mut icmp = echo(EchoKind::Request, 1, 1, b"x");
        icmp[8] ^= 1;
        assert_eq!(parse_ip_packet(&ip_packet(&icmp, 0)), None);
    }

    #[test]
    fn parse_rejects_other_icmp_types() {
        // Destination unreachable, with a valid checksum.
        let mut icmp = vec![3, 1, 0, 0, 0, 0, 0, 0];
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(parse_ip_packet(&ip_packet(&icmp, 0)), None);
    }

    #[test]
    fn parse_rejects_truncated_packets() {
        let packet = ip_packet(&echo(EchoKind::Request, 1, 1, b""), 0);
        assert_eq!(parse_ip_packet(&packet[..27]), None);
        assert_eq!(parse_ip_packet(&packet[..19]), None);
        assert_eq!(parse_ip_packet(&[]), None);
    }

    #[test]
    fn parse_rejects_non_ipv4() {
        let mut packet = ip_packet(&echo(EchoKind::Request, 1, 1, b""), 0);
        packet[0] = 0x65;
        assert_eq!(parse_ip_packet(&packet), None);
    }
}
