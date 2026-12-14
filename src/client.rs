//! The client, see [`Client`].

use crate::config::ClientConfig;
use crate::echo::{Echo, EchoKey, EchoKind};
use crate::failure_streak::FailureStreak;
use crate::privileges::SystemUser;
use crate::protocol::v1::{
    self, CHALLENGE_LEN, ConnectionAccept, ConnectionRequest, KEEP_ALIVE_INTERVAL, Message, Side,
};
use crate::worker::{Handler, Io};
use anyhow::{Context, bail};
use std::net::Ipv4Addr;
use std::num::NonZeroU8;
use std::time::Duration;

/// Time to wait for an answer to a connection request or challenge response.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Interval of the polls that replace polls the server may have lost.
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Added to the echo id and sequence number with -i and -q.
const ECHO_STEP: u16 = 38543;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    ConnectionRequestSent,
    ChallengeResponseSent,
    Established,
}

/// The client, which connects to the server, configures the tun device and
/// forwards packets.
pub struct Client {
    config: ClientConfig,
    passphrase: String,
    user: Option<SystemUser>,
    privileges_dropped: bool,
    state: State,
    /// Inner address the tun device is configured with.
    inner_ip: Option<Ipv4Addr>,
    next_echo_id: u16,
    next_echo_seq: u16,
    send_failures: FailureStreak,
}

impl Client {
    /// Creates the client. [`Handler::start`] sends the first connection
    /// request.
    pub fn new(config: ClientConfig, passphrase: String, user: Option<SystemUser>) -> Self {
        Self {
            config,
            passphrase,
            user,
            privileges_dropped: false,
            state: State::ConnectionRequestSent,
            inner_ip: None,
            next_echo_id: 0,
            next_echo_seq: 0,
            send_failures: FailureStreak::default(),
        }
    }

    fn send_connection_request(&mut self, io: &mut impl Io) {
        log::debug!("sending connection request");

        let request = ConnectionRequest {
            polls: self.config.polls,
            requested_ip: self.config.requested_ip,
        };
        self.state = State::ConnectionRequestSent;
        self.send(io, Message::ConnectionRequest(request));
        io.set_timeout(RESPONSE_TIMEOUT);
    }

    fn send_challenge_response(&mut self, io: &mut impl Io, challenge: [u8; CHALLENGE_LEN]) {
        log::debug!("sending challenge response");

        let response = v1::challenge_response(&self.passphrase, challenge);
        self.state = State::ChallengeResponseSent;
        self.send(io, Message::ChallengeResponse(response));
        io.set_timeout(RESPONSE_TIMEOUT);
    }

    fn accept_connection(
        &mut self,
        io: &mut impl Io,
        accept: ConnectionAccept,
    ) -> anyhow::Result<()> {
        let ip = accept.inner_ip;

        log::info!("connection established, tunnel address {ip}");

        if self.inner_ip != Some(ip) {
            if self.privileges_dropped {
                bail!(
                    "got a different tunnel address ({ip}), and changing it needs root privileges"
                );
            }

            io.configure_tun(ip)
                .context("failed to configure tun device")?;

            self.inner_ip = Some(ip);
            // Ask for the same address after reconnecting.
            self.config.requested_ip = Some(ip);
        }

        self.state = State::Established;

        if let Some(user) = self.user
            && !self.privileges_dropped
        {
            self.privileges_dropped = io
                .drop_privileges(user)
                .context("failed to drop privileges")?;
        }

        self.start_polling(io);
        Ok(())
    }

    fn start_polling(&mut self, io: &mut impl Io) {
        for _ in 0..self.config.polls.map_or(0, NonZeroU8::get) {
            self.send(io, Message::Poll);
        }
        io.set_timeout(self.established_timeout());
    }

    /// Returns the timeout once the connection is established. With polling, it
    /// is for replacing lost polls, otherwise for sending keep-alives.
    fn established_timeout(&self) -> Duration {
        if self.config.polls.is_some() {
            POLL_INTERVAL
        } else {
            KEEP_ALIVE_INTERVAL
        }
    }

    fn handle_data(&mut self, io: &mut impl Io, packet: &[u8]) {
        io.write_tun(packet);

        // Replace the poll the server used up.
        if self.config.polls.is_some() {
            self.send(io, Message::Poll);
        }
    }

    fn send(&mut self, io: &mut impl Io, message: Message) {
        if self.config.polls.is_none() && self.state == State::Established {
            io.set_timeout(KEEP_ALIVE_INTERVAL);
        }

        io.send(
            self.config.server,
            &mut self.send_failures,
            Side::Client,
            EchoKey {
                id: self.next_echo_id,
                seq: self.next_echo_seq,
            },
            message,
        );

        if self.config.rotate_echo_id {
            self.next_echo_id = self.next_echo_id.wrapping_add(ECHO_STEP);
        }
        if self.config.rotate_echo_seq {
            self.next_echo_seq = self.next_echo_seq.wrapping_add(ECHO_STEP);
        }
    }
}

impl Handler for Client {
    fn start(&mut self, io: &mut impl Io) -> anyhow::Result<()> {
        self.next_echo_id = random_u16(io)?;
        self.next_echo_seq = random_u16(io)?;
        self.send_connection_request(io);
        Ok(())
    }

    fn handle_echo(&mut self, io: &mut impl Io, echo: &Echo) -> anyhow::Result<()> {
        if echo.source != self.config.server || echo.kind != EchoKind::Reply {
            return Ok(());
        }

        let Some(packet) = v1::parse(echo.payload) else {
            return Ok(());
        };
        if packet.side != Side::Server {
            return Ok(());
        }

        let message = packet.message;
        log::trace!("received {message:?}");

        match (message, self.state) {
            (Message::ResetConnection, _) => {
                log::debug!("reset received");
                self.send_connection_request(io);
            }
            (Message::ServerFull, State::ConnectionRequestSent) => {
                bail!("the server is full");
            }
            (Message::Challenge(challenge), State::ConnectionRequestSent) => {
                log::debug!("challenge received");
                self.send_challenge_response(io, challenge);
            }
            (Message::ConnectionAccept(accept), State::ChallengeResponseSent) => {
                self.accept_connection(io, accept)?;
            }
            (Message::ChallengeError, State::ChallengeResponseSent) => {
                bail!("the server rejected the passphrase");
            }
            (Message::Data(packet), State::Established) => {
                self.handle_data(io, packet);
            }
            (message, state) => {
                log::debug!("unexpected packet {message:?} in state {state:?}");
            }
        }

        Ok(())
    }

    fn handle_tun(&mut self, io: &mut impl Io, packet: &[u8]) -> anyhow::Result<()> {
        if self.state == State::Established {
            self.send(io, Message::Data(packet));
        }
        Ok(())
    }

    fn handle_timeout(&mut self, io: &mut impl Io) -> anyhow::Result<()> {
        match self.state {
            State::ConnectionRequestSent | State::ChallengeResponseSent => {
                self.send_connection_request(io);
            }
            State::Established => {
                self.send(io, Message::Poll);
                io.set_timeout(self.established_timeout());
            }
        }
        Ok(())
    }
}

fn random_u16(io: &mut impl Io) -> anyhow::Result<u16> {
    let mut bytes = [0; 2];
    io.fill_random(&mut bytes)
        .context("failed to get random bytes")?;
    Ok(u16::from_ne_bytes(bytes))
}
