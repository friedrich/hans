//! The event loop shared by client and server.

use crate::echo::{self, Echo, EchoKey, EchoSocket};
use crate::failure_streak::FailureStreak;
use crate::poll::wait;
use crate::privileges::{self, SystemUser};
use crate::protocol::v1::{self, Message, Side};
use crate::tun::TunDevice;
use anyhow::Context;
use rustix::io::Errno;
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Maximum number of rounds per wait, each reading one packet from both the
/// ICMP socket and the tun device.
const READ_ROUNDS: usize = 64;

/// The protocol logic of client or server, driven by [`Worker::run`]. An error
/// returned by any method is returned by [`Worker::run`] and ends the program.
pub trait Handler {
    /// Starts the client or server. Called once by [`Worker::run`] before it
    /// waits for packets.
    fn start(&mut self, io: &mut impl Io) -> anyhow::Result<()>;

    /// Handles a received echo packet.
    fn handle_echo(&mut self, io: &mut impl Io, echo: &Echo) -> anyhow::Result<()>;

    /// Handles an IPv4 packet read from the tun device.
    fn handle_tun(&mut self, io: &mut impl Io, packet: &[u8]) -> anyhow::Result<()>;

    /// Handles the timeout set with [`Io::set_timeout`].
    fn handle_timeout(&mut self, io: &mut impl Io) -> anyhow::Result<()>;
}

/// Everything a [`Handler`] does outside its own state. [`Worker`] implements
/// it with the real ICMP socket, tun device, clock and random numbers, so that
/// tests can use a fake instead.
pub trait Io {
    /// Returns the current time.
    fn now(&self) -> Instant;

    /// Fills `bytes` with random bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the operating system cannot provide them.
    fn fill_random(&mut self, bytes: &mut [u8]) -> Result<(), getrandom::Error>;

    /// Configures the tun device with the tunnel MTU, see
    /// [`TunDevice::configure`].
    ///
    /// # Errors
    ///
    /// Returns the error of [`TunDevice::configure`].
    fn configure_tun(&mut self, address: Ipv4Addr) -> io::Result<()>;

    /// Drops privileges to `user`, see [`privileges::drop_to`].
    ///
    /// # Errors
    ///
    /// Returns the error of [`privileges::drop_to`].
    fn drop_privileges(&mut self, user: SystemUser) -> io::Result<bool>;

    /// Calls [`Handler::handle_timeout`] once `delay` has passed, replacing
    /// any earlier timeout.
    fn set_timeout(&mut self, delay: Duration);

    /// Sends a Hans packet, in an echo request or reply depending on
    /// `side`.
    ///
    /// Each destination needs its own `failures` streak.
    fn send(
        &mut self,
        destination: Ipv4Addr,
        failures: &mut FailureStreak,
        side: Side,
        key: EchoKey,
        message: Message,
    );

    /// Answers an echo request as an ordinary ping, see [`EchoSocket::answer`].
    fn answer_ping(&mut self, echo: &Echo);

    /// Writes a packet received through the tunnel to the tun device. Packets
    /// larger than the tunnel MTU are dropped.
    fn write_tun(&mut self, packet: &[u8]);
}

/// The event loop over the tun device and the ICMP socket, with the packet
/// handling shared by client and server.
pub struct Worker {
    tun: TunDevice,
    echo: EchoSocket,
    /// Largest packet carried through the tunnel.
    tunnel_mtu: u16,
    deadline: Option<Instant>,
    packet_buffer: Vec<u8>,
    receive_failures: FailureStreak,
    write_failures: FailureStreak,
}

impl Worker {
    /// Opens the ICMP socket and the tun device.
    ///
    /// The process must run as root or have the `CAP_NET_RAW` and
    /// `CAP_NET_ADMIN` capabilities.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket or the device cannot be opened.
    pub fn new(device: Option<&str>, tunnel_mtu: u16) -> anyhow::Result<Self> {
        let echo = EchoSocket::new().context("failed to open ICMP socket")?;
        let tun = TunDevice::open(device).context("failed to open tun device")?;
        log::info!("opened tun device {}", tun.name());

        Ok(Self {
            tun,
            echo,
            tunnel_mtu,
            deadline: None,
            packet_buffer: Vec::new(),
            receive_failures: FailureStreak::default(),
            write_failures: FailureStreak::default(),
        })
    }

    /// Runs the event loop. Returns only on a fatal error.
    pub fn run(&mut self, handler: &mut impl Handler) -> anyhow::Result<()> {
        handler.start(self)?;

        let mut echo_buffer = vec![0; echo::RECEIVE_BUFFER_LEN];
        let mut tun_buffer = vec![0; usize::from(self.tunnel_mtu)];

        loop {
            let timeout = self
                .deadline
                .map(|deadline| deadline.saturating_duration_since(Instant::now()));

            match wait(&self.echo, &self.tun, timeout) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err).context("failed to wait for packets"),
            }

            // Reads both until both are empty, also one that was empty in an
            // earlier round.
            for _ in 0..READ_ROUNDS {
                let echo_read = self.receive_echo(handler, &mut echo_buffer)?;
                let tun_read = self.read_tun(handler, &mut tun_buffer)?;
                if !echo_read && !tun_read {
                    break;
                }
            }

            if self
                .deadline
                .is_some_and(|deadline| deadline <= Instant::now())
            {
                self.deadline = None;
                handler.handle_timeout(self)?;
            }
        }
    }

    /// Receives and handles one ICMP packet. Returns whether to keep reading,
    /// which is false once no packet is waiting or receiving failed.
    fn receive_echo(
        &mut self,
        handler: &mut impl Handler,
        buffer: &mut [u8],
    ) -> anyhow::Result<bool> {
        match self.echo.receive(buffer) {
            Ok(Some(echo)) => {
                self.receive_failures.success();
                handler.handle_echo(self, &echo)?;
                Ok(true)
            }
            Ok(None) => Ok(true),
            Err(Errno::WOULDBLOCK) => Ok(false),
            Err(err) => {
                self.receive_failures
                    .failure(err, format_args!("failed to receive ICMP packet"));
                Ok(false)
            }
        }
    }

    /// Reads and handles one packet from the tun device. Returns whether to
    /// keep reading, which is false once no packet is waiting.
    fn read_tun(&mut self, handler: &mut impl Handler, buffer: &mut [u8]) -> anyhow::Result<bool> {
        match self.tun.read(buffer) {
            Ok(Some(len)) => {
                handler.handle_tun(self, &buffer[..len])?;
                Ok(true)
            }
            Ok(None) => Ok(true),
            Err(err) if err.kind() == ErrorKind::WouldBlock => Ok(false),
            // Every read error ends the program, since none of them are
            // temporary.
            Err(err) => Err(err).context("failed to read from tun device"),
        }
    }
}

impl Io for Worker {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn fill_random(&mut self, bytes: &mut [u8]) -> Result<(), getrandom::Error> {
        getrandom::fill(bytes)
    }

    fn configure_tun(&mut self, address: Ipv4Addr) -> io::Result<()> {
        self.tun.configure(address, self.tunnel_mtu)
    }

    fn drop_privileges(&mut self, user: SystemUser) -> io::Result<bool> {
        privileges::drop_to(user)
    }

    fn set_timeout(&mut self, delay: Duration) {
        self.deadline = Some(Instant::now() + delay);
    }

    fn send(
        &mut self,
        destination: Ipv4Addr,
        failures: &mut FailureStreak,
        side: Side,
        key: EchoKey,
        message: Message,
    ) {
        log::trace!("sending {message:?} to {destination}");

        v1::write(&mut self.packet_buffer, side, message);

        match self.echo.send(
            destination,
            side.echo_kind(),
            key.id,
            key.seq,
            &self.packet_buffer,
        ) {
            Ok(()) => failures.success(),
            // These errors alternate with successes under load. They are not
            // an outage, so they must not start a failure streak. Only Windows
            // returns WOULDBLOCK, since its socket is non-blocking.
            Err(err @ (Errno::NOBUFS | Errno::WOULDBLOCK)) => {
                log::debug!("failed to send ICMP packet to {destination}: {err}");
            }
            Err(err) => failures.failure(
                err,
                format_args!("failed to send ICMP packet to {destination}"),
            ),
        }
    }

    fn answer_ping(&mut self, echo: &Echo) {
        if let Err(err) = self.echo.answer(echo) {
            log::debug!("failed to answer ping from {}: {err}", echo.source);
        }
    }

    fn write_tun(&mut self, packet: &[u8]) {
        if packet.len() > usize::from(self.tunnel_mtu) {
            log::debug!(
                "dropped {}-byte data packet, tunnel MTU is {} (MTU mismatch?)",
                packet.len(),
                self.tunnel_mtu
            );
            return;
        }

        match self.tun.write(packet) {
            Ok(()) => self.write_failures.success(),
            // Like `Errno::NOBUFS` when sending, this is transient and not an
            // outage.
            Err(err) if crate::tun::is_short_of_buffers(&err) => {
                log::debug!("failed to write to tun device: {err}");
            }
            Err(err) => self
                .write_failures
                .failure(err, format_args!("failed to write to tun device")),
        }
    }
}
