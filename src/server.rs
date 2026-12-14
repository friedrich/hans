//! The server, see [`Server`].

use crate::config::ServerConfig;
use crate::echo::{Echo, EchoKey, EchoKind};
use crate::failure_streak::FailureStreak;
use crate::privileges::SystemUser;
use crate::protocol::v1::{
    self, CHALLENGE_LEN, CLIENT_TIMEOUT, ConnectionAccept, KEEP_ALIVE_INTERVAL, Message,
    RESPONSE_LEN, Side, address_in,
};
use crate::worker::{Handler, Io};
use anyhow::Context;
use std::collections::{HashMap, VecDeque};
use std::iter;
use std::net::Ipv4Addr;
use std::num::NonZeroU8;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

/// Packets queued per client while it has no poll left to answer.
const MAX_QUEUED_PACKETS: usize = 20;

/// Maximum number of polls kept per client, if it polls with identical echo
/// requests.
const MAX_SAVED_POLLS: usize = 1000;

/// Age after which a poll is no longer used to send a packet, since a NAT or
/// firewall on the way may have forgotten it.
const MAX_POLL_AGE: Duration = Duration::from_secs(20);

/// Last bytes of the inner addresses assigned to clients that do not request
/// one.
const AUTO_ASSIGNED_IP_RANGE: RangeInclusive<u8> = 100..=254;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    New,
    ChallengeSent { challenge: [u8; CHALLENGE_LEN] },
    Established,
}

/// A poll waiting for an answer.
struct SavedPoll {
    key: EchoKey,
    received: Instant,
}

impl SavedPoll {
    /// Returns whether the poll is too old to answer, see [`MAX_POLL_AGE`].
    fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.received) > MAX_POLL_AGE
    }
}

struct ClientData {
    outer_ip: Ipv4Addr,
    inner_ip: Ipv4Addr,
    state: State,
    /// Polls the client keeps outstanding, `None` if it does not poll.
    polls: Option<NonZeroU8>,
    /// Polls not answered yet, oldest first.
    poll_keys: VecDeque<SavedPoll>,
    /// Whether the client's latest poll differed in echo id or sequence number
    /// from the newest kept one.
    varies_keys: bool,
    /// Data packets waiting for a poll.
    queue: VecDeque<Vec<u8>>,
    /// Packets dropped because the queue was full, since the last report.
    dropped: u64,
    send_failures: FailureStreak,
    last_activity: Instant,
}

impl ClientData {
    fn new(outer_ip: Ipv4Addr, now: Instant) -> Self {
        Self {
            outer_ip,
            inner_ip: Ipv4Addr::UNSPECIFIED,
            state: State::New,
            polls: NonZeroU8::new(1),
            poll_keys: VecDeque::new(),
            varies_keys: false,
            queue: VecDeque::new(),
            dropped: 0,
            // Each packet from an unknown, possibly spoofed address gets a new
            // `ClientData`, so its sends must not warn before one has worked.
            send_failures: FailureStreak::quiet_until_success(),
            last_activity: now,
        }
    }

    /// Stores a poll, and answers it right away with a queued packet if there
    /// is one.
    fn poll_received(&mut self, io: &mut impl Io, key: EchoKey) {
        // Detect a client whose echo requests vary in id or sequence number.
        // This is checked again with every poll, so a client whose id changes
        // just once, for example because a NAT assigned a new one, is only
        // limited until its next poll.
        if let Some(last) = self.poll_keys.back() {
            self.varies_keys = last.key != key;
        }

        // A NAT that tracks echo id or sequence number sees identical polls as
        // one request, so many can be kept. Otherwise only as many as the
        // client keeps outstanding, like 1.1.
        let max_saved = match self.polls {
            None => 1,
            Some(polls) if self.varies_keys => usize::from(polls.get()),
            Some(_) => MAX_SAVED_POLLS,
        };

        self.poll_keys.push_back(SavedPoll {
            key,
            received: io.now(),
        });

        if let Some(packet) = self.queue.pop_front() {
            self.send(io, Message::Data(&packet));
        }

        let excess = self.poll_keys.len().saturating_sub(max_saved);
        self.poll_keys.drain(..excess);

        self.last_activity = io.now();
    }

    /// Sends a message to the client. Data is queued if no poll is left.
    fn send(&mut self, io: &mut impl Io, message: Message) {
        // Without polling, the client's latest echo request is answered
        // repeatedly.
        let key = if self.polls.is_none() {
            self.poll_keys.front().map(|poll| poll.key)
        } else {
            // Takes the oldest poll that is not too old, dropping older ones.
            let now = io.now();
            iter::from_fn(|| self.poll_keys.pop_front())
                .find(|poll| !poll.is_expired(now))
                .map(|poll| poll.key)
        };

        if let Some(key) = key {
            io.send(
                self.outer_ip,
                &mut self.send_failures,
                Side::Server,
                key,
                message,
            );
            return;
        }

        if let Message::Data(packet) = message {
            if self.queue.len() == MAX_QUEUED_PACKETS {
                self.queue.pop_front();
                self.dropped += 1;
            }
            self.queue.push_back(packet.to_vec());
        }
    }

    fn send_challenge(&mut self, io: &mut impl Io, challenge: [u8; CHALLENGE_LEN]) {
        log::debug!("sending challenge to {}", self.outer_ip);
        self.send(io, Message::Challenge(challenge));
    }

    fn send_reset(&mut self, io: &mut impl Io) {
        log::debug!("sending reset to {}", self.outer_ip);
        self.send(io, Message::ResetConnection);
    }

    /// Answers a challenge response with an accept or an error. Returns whether
    /// the response was right.
    fn check_challenge_response(
        &mut self,
        io: &mut impl Io,
        passphrase: &str,
        challenge: [u8; CHALLENGE_LEN],
        response: [u8; RESPONSE_LEN],
    ) -> bool {
        if !v1::verify_response(passphrase, challenge, response) {
            log::debug!("wrong challenge response from {}", self.outer_ip);
            self.send(io, Message::ChallengeError);
            return false;
        }

        let accept = ConnectionAccept {
            inner_ip: self.inner_ip,
        };
        self.send(io, Message::ConnectionAccept(accept));
        self.state = State::Established;

        log::info!(
            "connection established to {}, tunnel address {}",
            self.outer_ip,
            self.inner_ip
        );
        true
    }
}

/// The clients, findable by outer and by inner address.
#[derive(Default)]
struct Clients {
    by_outer: HashMap<Ipv4Addr, ClientData>,
    /// Map from tunnel address to outer address.
    outer_by_inner: HashMap<Ipv4Addr, Ipv4Addr>,
}

impl Clients {
    /// Adds a client under its outer and inner address, replacing any client
    /// with the same outer address.
    fn insert(&mut self, client: ClientData) {
        self.remove(client.outer_ip);
        self.outer_by_inner.insert(client.inner_ip, client.outer_ip);
        self.by_outer.insert(client.outer_ip, client);
    }

    fn remove(&mut self, outer_ip: Ipv4Addr) -> Option<ClientData> {
        let client = self.by_outer.remove(&outer_ip)?;
        self.outer_by_inner.remove(&client.inner_ip);
        Some(client)
    }

    fn by_outer(&mut self, outer_ip: Ipv4Addr) -> Option<&mut ClientData> {
        self.by_outer.get_mut(&outer_ip)
    }

    fn by_inner(&mut self, inner_ip: Ipv4Addr) -> Option<&mut ClientData> {
        let outer_ip = self.outer_by_inner.get(&inner_ip)?;
        self.by_outer.get_mut(outer_ip)
    }

    fn is_taken(&self, inner_ip: Ipv4Addr) -> bool {
        self.outer_by_inner.contains_key(&inner_ip)
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut ClientData> {
        self.by_outer.values_mut()
    }
}

/// The server, which authenticates clients, assigns their tunnel addresses and
/// forwards their packets.
pub struct Server {
    config: ServerConfig,
    passphrase: String,
    /// User to drop privileges to, taken by [`Handler::start`].
    user: Option<SystemUser>,
    clients: Clients,
    /// Last byte of the next address to try for automatic assignment.
    next_assigned: u8,
}

impl Server {
    /// Creates the server. [`Handler::start`] configures the tun device and
    /// drops privileges.
    pub fn new(config: ServerConfig, passphrase: String, user: Option<SystemUser>) -> Self {
        Self {
            config,
            passphrase,
            user,
            clients: Clients::default(),
            next_assigned: *AUTO_ASSIGNED_IP_RANGE.start(),
        }
    }

    fn handle_unknown_client(
        &mut self,
        io: &mut impl Io,
        outer_ip: Ipv4Addr,
        key: EchoKey,
        message: Message,
    ) -> anyhow::Result<()> {
        let mut client = ClientData::new(outer_ip, io.now());
        client.poll_received(io, key);

        let Message::ConnectionRequest(request) = message else {
            log::debug!("invalid request from {outer_ip}");
            client.send_reset(io);
            return Ok(());
        };

        client.polls = request.polls;

        let Some(inner_ip) = self.reserve_inner_ip(request.requested_ip) else {
            log::debug!("server full, rejecting {outer_ip}");
            client.send(io, Message::ServerFull);
            return Ok(());
        };

        log::debug!("new client {outer_ip} with tunnel address {inner_ip}");

        client.inner_ip = inner_ip;
        let mut challenge = [0; CHALLENGE_LEN];
        io.fill_random(&mut challenge)
            .context("failed to get random bytes")?;
        client.send_challenge(io, challenge);
        client.state = State::ChallengeSent { challenge };

        self.clients.insert(client);
        Ok(())
    }

    fn remove_client(&mut self, outer_ip: Ipv4Addr) {
        if let Some(client) = self.clients.remove(outer_ip) {
            log::debug!(
                "removing client {outer_ip} with tunnel address {}",
                client.inner_ip
            );
        }
    }

    /// Reserves the requested inner address if it is free and in the network,
    /// otherwise the next free one from [`AUTO_ASSIGNED_IP_RANGE`]. Returns
    /// `None` if none is free.
    fn reserve_inner_ip(&mut self, requested: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        let network = self.config.network;

        if let Some(ip) = requested {
            let last = ip.octets()[3];
            if ip == address_in(network, last)
                && (2..=254).contains(&last)
                && !self.clients.is_taken(ip)
            {
                return Some(ip);
            }
        }

        for _ in AUTO_ASSIGNED_IP_RANGE {
            let ip = address_in(network, self.next_assigned);

            self.next_assigned = if self.next_assigned >= *AUTO_ASSIGNED_IP_RANGE.end() {
                *AUTO_ASSIGNED_IP_RANGE.start()
            } else {
                self.next_assigned + 1
            };

            if !self.clients.is_taken(ip) {
                return Some(ip);
            }
        }

        None
    }

    /// Handles a received echo packet if it is a Hans packet from a client.
    /// Returns `false` otherwise.
    fn handle_hans_packet(&mut self, io: &mut impl Io, echo: &Echo) -> anyhow::Result<bool> {
        if echo.kind != EchoKind::Request {
            return Ok(false);
        }
        let Some(packet) = v1::parse(echo.payload) else {
            return Ok(false);
        };
        if packet.side != Side::Client {
            return Ok(false);
        }

        let outer_ip = echo.source;
        let key = EchoKey {
            id: echo.id,
            seq: echo.seq,
        };

        let Some(client) = self.clients.by_outer(outer_ip) else {
            self.handle_unknown_client(io, outer_ip, key, packet.message)?;
            return Ok(true);
        };

        client.poll_received(io, key);

        let message = packet.message;
        log::trace!("received {message:?} from {outer_ip}");

        match (message, client.state) {
            (Message::ConnectionRequest(_), State::ChallengeSent { challenge }) => {
                client.send_challenge(io, challenge);
            }
            (Message::ConnectionRequest(_), _) => {
                log::debug!("reconnecting {outer_ip}");
                // The reset answers the request itself, like in 1.1. Older
                // polls may carry the echo id of the client's previous run, and
                // a NAT would drop a reply to them.
                client.poll_keys.clear();
                client.poll_keys.push_back(SavedPoll {
                    key,
                    received: io.now(),
                });
                client.send_reset(io);
                self.remove_client(outer_ip);
            }
            (Message::ChallengeResponse(response), State::ChallengeSent { challenge }) => {
                if !client.check_challenge_response(io, &self.passphrase, challenge, response) {
                    self.remove_client(outer_ip);
                }
            }
            (Message::Data(packet), State::Established) => io.write_tun(packet),
            (Message::Poll, _) => {}
            (message, state) => {
                log::debug!("unexpected packet {message:?} from {outer_ip} in state {state:?}");
            }
        }

        Ok(true)
    }
}

impl Handler for Server {
    fn start(&mut self, io: &mut impl Io) -> anyhow::Result<()> {
        io.configure_tun(address_in(self.config.network, 1))
            .context("failed to configure tun device")?;

        if let Some(user) = self.user.take() {
            io.drop_privileges(user)
                .context("failed to drop privileges")?;
        }

        io.set_timeout(KEEP_ALIVE_INTERVAL);
        Ok(())
    }

    fn handle_echo(&mut self, io: &mut impl Io, echo: &Echo) -> anyhow::Result<()> {
        if !self.handle_hans_packet(io, echo)? && self.config.respond_to_pings {
            io.answer_ping(echo);
        }
        Ok(())
    }

    fn handle_tun(&mut self, io: &mut impl Io, packet: &[u8]) -> anyhow::Result<()> {
        let Some(&[a, b, c, d]) = packet.get(16..20) else {
            return Ok(());
        };
        let destination = Ipv4Addr::new(a, b, c, d);

        match self.clients.by_inner(destination) {
            Some(client) if client.state == State::Established => {
                client.send(io, Message::Data(packet));
            }
            Some(_) => log::debug!("data received for unauthenticated client {destination}"),
            None => log::debug!("data received for unknown client {destination}"),
        }
        Ok(())
    }

    fn handle_timeout(&mut self, io: &mut impl Io) -> anyhow::Result<()> {
        for client in self.clients.iter_mut().filter(|client| client.dropped != 0) {
            log::debug!(
                "queue for {} full, dropped {} packets",
                client.inner_ip,
                client.dropped
            );
            client.dropped = 0;
        }

        let now = io.now();
        let timed_out: Vec<Ipv4Addr> = self
            .clients
            .iter_mut()
            .filter(|client| client.last_activity + CLIENT_TIMEOUT < now)
            .map(|client| client.outer_ip)
            .collect();

        for outer_ip in timed_out {
            log::debug!("client {outer_ip} timed out");
            self.remove_client(outer_ip);
        }

        io.set_timeout(KEEP_ALIVE_INTERVAL);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(network: Ipv4Addr) -> Server {
        let config = ServerConfig {
            network,
            respond_to_pings: false,
        };
        Server::new(config, String::new(), None)
    }

    fn reserve(server: &mut Server, requested: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        let ip = server.reserve_inner_ip(requested)?;
        // A distinct outer address per client, here the same as the inner one.
        let mut client = ClientData::new(ip, Instant::now());
        client.inner_ip = ip;
        server.clients.insert(client);
        Some(ip)
    }

    #[test]
    fn assigns_from_100() {
        let mut server = server(Ipv4Addr::new(10, 1, 2, 0));
        assert_eq!(
            reserve(&mut server, None),
            Some(Ipv4Addr::new(10, 1, 2, 100))
        );
        assert_eq!(
            reserve(&mut server, None),
            Some(Ipv4Addr::new(10, 1, 2, 101))
        );
    }

    #[test]
    fn assigns_requested_address() {
        let mut server = server(Ipv4Addr::new(10, 1, 2, 0));
        let requested = Some(Ipv4Addr::new(10, 1, 2, 7));
        assert_eq!(reserve(&mut server, requested), requested);
        // Taken now, so the next one is assigned automatically.
        assert_eq!(
            reserve(&mut server, requested),
            Some(Ipv4Addr::new(10, 1, 2, 100))
        );
    }

    #[test]
    fn ignores_invalid_requests() {
        let mut server = server(Ipv4Addr::new(10, 1, 2, 0));
        for requested in [
            Ipv4Addr::new(10, 1, 2, 1),
            Ipv4Addr::new(10, 1, 2, 255),
            Ipv4Addr::new(10, 1, 3, 7),
        ] {
            assert_eq!(
                server.reserve_inner_ip(Some(requested)),
                Some(Ipv4Addr::new(10, 1, 2, 100))
            );
            server.next_assigned = *AUTO_ASSIGNED_IP_RANGE.start();
        }
    }

    #[test]
    fn wraps_around_and_fills_up() {
        let mut server = server(Ipv4Addr::new(10, 1, 2, 0));
        for last in AUTO_ASSIGNED_IP_RANGE {
            assert_eq!(
                reserve(&mut server, None),
                Some(Ipv4Addr::new(10, 1, 2, last))
            );
        }
        assert_eq!(reserve(&mut server, None), None);

        server.clients.remove(Ipv4Addr::new(10, 1, 2, 150));
        assert_eq!(
            reserve(&mut server, None),
            Some(Ipv4Addr::new(10, 1, 2, 150))
        );
    }
}
