//! Tests that run a client and a server against each other in memory.

use crate::client::Client;
use crate::config::{ClientConfig, ServerConfig};
use crate::echo::{Echo, EchoKey, EchoKind};
use crate::failure_streak::FailureStreak;
use crate::privileges::SystemUser;
use crate::protocol::v1::{
    self, CLIENT_TIMEOUT, ConnectionRequest, KEEP_ALIVE_INTERVAL, Message, Side,
};
use crate::server::Server;
use crate::worker::{Handler, Io};
use std::io;
use std::net::Ipv4Addr;
use std::num::NonZeroU8;
use std::time::{Duration, Instant};

const CLIENT_OUTER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const SERVER_OUTER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const OTHER_CLIENT_OUTER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const NETWORK: Ipv4Addr = Ipv4Addr::new(10, 1, 2, 0);
const SERVER_INNER_IP: Ipv4Addr = Ipv4Addr::new(10, 1, 2, 1);
const CLIENT_INNER_IP: Ipv4Addr = Ipv4Addr::new(10, 1, 2, 100);
const PASSPHRASE: &str = "secret";

/// An echo packet sent through [`FakeIo`].
struct Sent {
    destination: Ipv4Addr,
    kind: EchoKind,
    key: EchoKey,
    packet: Vec<u8>,
}

impl Sent {
    fn echo_from(&self, source: Ipv4Addr) -> Echo<'_> {
        Echo {
            source,
            kind: self.kind,
            id: self.key.id,
            seq: self.key.seq,
            payload: &self.packet,
        }
    }
}

/// [`Io`] that records what a handler does, with a clock the test advances.
struct FakeIo {
    now: Instant,
    deadline: Option<Instant>,
    tun_address: Option<Ipv4Addr>,
    sent: Vec<Sent>,
    tun_written: Vec<Vec<u8>>,
    /// Value for the next [`Io::fill_random`] call.
    next_random: u8,
}

impl FakeIo {
    fn new(now: Instant) -> Self {
        Self {
            now,
            deadline: None,
            tun_address: None,
            sent: Vec::new(),
            tun_written: Vec::new(),
            next_random: 0,
        }
    }
}

impl Io for FakeIo {
    fn now(&self) -> Instant {
        self.now
    }

    /// Fills `bytes` with a value that changes with every call, so that a
    /// restarted client gets other echo ids.
    fn fill_random(&mut self, bytes: &mut [u8]) -> Result<(), getrandom::Error> {
        bytes.fill(self.next_random);
        self.next_random = self.next_random.wrapping_add(1);
        Ok(())
    }

    fn configure_tun(&mut self, address: Ipv4Addr) -> io::Result<()> {
        self.tun_address = Some(address);
        Ok(())
    }

    fn drop_privileges(&mut self, _user: SystemUser) -> io::Result<bool> {
        Ok(true)
    }

    fn set_timeout(&mut self, delay: Duration) {
        self.deadline = Some(self.now + delay);
    }

    fn send(
        &mut self,
        destination: Ipv4Addr,
        _failures: &mut FailureStreak,
        side: Side,
        key: EchoKey,
        message: Message,
    ) {
        let mut packet = Vec::new();
        v1::write(&mut packet, side, message);
        self.sent.push(Sent {
            destination,
            kind: side.echo_kind(),
            key,
            packet,
        });
    }

    fn answer_ping(&mut self, _echo: &Echo) {
        unreachable!("the tests do not enable answering pings");
    }

    fn write_tun(&mut self, packet: &[u8]) {
        self.tun_written.push(packet.to_vec());
    }
}

/// A client and a server connected by a link that can be cut.
struct Net {
    client: Client,
    client_io: FakeIo,
    server: Server,
    server_io: FakeIo,
    /// Whether packets get through. Packets sent while it is down are lost.
    link_up: bool,
    /// Connection requests the client sent through [`Net::deliver`], so that
    /// tests can tell a kept connection from a reconnect.
    connection_requests: usize,
}

impl Net {
    fn new(polls: Option<NonZeroU8>, server_passphrase: &str) -> Self {
        let now = Instant::now();
        Self {
            client: new_client(polls),
            client_io: FakeIo::new(now),
            server: new_server(server_passphrase),
            server_io: FakeIo::new(now),
            link_up: true,
            connection_requests: 0,
        }
    }

    /// Starts server and client, and delivers what they send.
    fn start(&mut self) -> anyhow::Result<()> {
        self.server.start(&mut self.server_io)?;
        self.client.start(&mut self.client_io)?;
        self.deliver()
    }

    /// Replaces the server with a new one, as if it was restarted.
    fn restart_server(&mut self) -> anyhow::Result<()> {
        self.server = new_server(PASSPHRASE);
        self.server_io = FakeIo::new(self.client_io.now);
        self.server.start(&mut self.server_io)
    }

    /// Replaces the client with a new one and starts it, as if it was
    /// restarted. Its connection request is not delivered yet.
    fn restart_client(&mut self, polls: Option<NonZeroU8>) -> anyhow::Result<()> {
        self.client = new_client(polls);
        let next_random = self.client_io.next_random;
        self.client_io = FakeIo::new(self.client_io.now);
        // Keeps the random values going, so that the new client gets other
        // echo ids than the old one.
        self.client_io.next_random = next_random;
        self.client.start(&mut self.client_io)
    }

    /// Delivers sent packets in both directions until none are left.
    fn deliver(&mut self) -> anyhow::Result<()> {
        loop {
            let to_server = std::mem::take(&mut self.client_io.sent);
            let to_client = std::mem::take(&mut self.server_io.sent);
            if to_server.is_empty() && to_client.is_empty() {
                return Ok(());
            }
            self.connection_requests += to_server
                .iter()
                .filter(|sent| {
                    v1::parse(&sent.packet).is_some_and(|packet| {
                        matches!(packet.message, Message::ConnectionRequest(_))
                    })
                })
                .count();
            if !self.link_up {
                continue;
            }

            for sent in to_server {
                assert_eq!(sent.destination, SERVER_OUTER_IP);
                let echo = sent.echo_from(CLIENT_OUTER_IP);
                self.server.handle_echo(&mut self.server_io, &echo)?;
            }
            for sent in to_client {
                assert_eq!(sent.destination, CLIENT_OUTER_IP);
                let echo = sent.echo_from(SERVER_OUTER_IP);
                self.client.handle_echo(&mut self.client_io, &echo)?;
            }
        }
    }

    /// Advances both clocks by `duration`, firing the timeouts that fall into
    /// it and delivering what they send.
    fn advance(&mut self, duration: Duration) -> anyhow::Result<()> {
        let end = self.client_io.now + duration;
        while let Some(next) = [self.client_io.deadline, self.server_io.deadline]
            .into_iter()
            .flatten()
            .filter(|deadline| *deadline <= end)
            .min()
        {
            self.client_io.now = next;
            self.server_io.now = next;
            if self.client_io.deadline == Some(next) {
                self.client_io.deadline = None;
                self.client.handle_timeout(&mut self.client_io)?;
            }
            if self.server_io.deadline == Some(next) {
                self.server_io.deadline = None;
                self.server.handle_timeout(&mut self.server_io)?;
            }
            self.deliver()?;
        }
        self.client_io.now = end;
        self.server_io.now = end;
        Ok(())
    }

    /// Sends `packet` from the server's tun device to the client.
    fn server_tun(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        self.server.handle_tun(&mut self.server_io, packet)?;
        self.deliver()
    }

    /// Sends `packet` from the client's tun device to the server.
    fn client_tun(&mut self, packet: &[u8]) -> anyhow::Result<()> {
        self.client.handle_tun(&mut self.client_io, packet)?;
        self.deliver()
    }
}

fn new_client(polls: Option<NonZeroU8>) -> Client {
    let config = ClientConfig {
        server: SERVER_OUTER_IP,
        polls,
        requested_ip: None,
        rotate_echo_id: false,
        rotate_echo_seq: false,
    };
    Client::new(config, PASSPHRASE.to_owned(), None)
}

fn new_server(passphrase: &str) -> Server {
    let config = ServerConfig {
        network: NETWORK,
        respond_to_pings: false,
    };
    Server::new(config, passphrase.to_owned(), None)
}

/// Returns an IPv4 header with the given destination and `marker` as its
/// identification, so that packets can be told apart.
fn ip_packet(destination: Ipv4Addr, marker: u8) -> Vec<u8> {
    let mut packet = vec![0; 20];
    packet[0] = 0x45;
    packet[5] = marker;
    packet[16..20].copy_from_slice(&destination.octets());
    packet
}

#[test]
fn connects_and_forwards_both_ways() -> anyhow::Result<()> {
    let mut net = Net::new(NonZeroU8::new(1), PASSPHRASE);
    net.start()?;
    assert_eq!(net.client_io.tun_address, Some(CLIENT_INNER_IP));
    assert_eq!(net.server_io.tun_address, Some(SERVER_INNER_IP));

    let to_server = ip_packet(SERVER_INNER_IP, 1);
    net.client_tun(&to_server)?;
    assert_eq!(net.server_io.tun_written, [to_server]);

    let to_client = ip_packet(CLIENT_INNER_IP, 2);
    net.server_tun(&to_client)?;
    assert_eq!(net.client_io.tun_written, [to_client]);
    Ok(())
}

#[test]
fn wrong_passphrase_ends_the_client() {
    let mut net = Net::new(NonZeroU8::new(1), "other");
    let err = net.start().unwrap_err();
    assert_eq!(err.to_string(), "the server rejected the passphrase");
}

#[test]
fn queued_packets_follow_the_polls() -> anyhow::Result<()> {
    let mut net = Net::new(NonZeroU8::new(1), PASSPHRASE);
    net.start()?;

    // One poll is outstanding, so the server queues the other two packets
    // until the client replaces the poll.
    let packets: Vec<_> = (1..=3)
        .map(|marker| ip_packet(CLIENT_INNER_IP, marker))
        .collect();
    for packet in &packets {
        net.server.handle_tun(&mut net.server_io, packet)?;
    }
    assert_eq!(net.server_io.sent.len(), 1);

    net.deliver()?;
    assert_eq!(net.client_io.tun_written, packets);
    Ok(())
}

#[test]
fn server_keeps_more_polls_than_outstanding() -> anyhow::Result<()> {
    let mut net = Net::new(NonZeroU8::new(1), PASSPHRASE);
    net.start()?;

    // The client keeps one poll outstanding, and two more arrive, like its
    // TCP ACKs do. They carry the same echo id and sequence number, so the
    // server keeps all three.
    net.client.handle_timeout(&mut net.client_io)?;
    net.client.handle_timeout(&mut net.client_io)?;
    net.deliver()?;
    for marker in 1..=3 {
        net.server
            .handle_tun(&mut net.server_io, &ip_packet(CLIENT_INNER_IP, marker))?;
    }
    assert_eq!(net.server_io.sent.len(), 3);
    Ok(())
}

#[test]
fn server_keeps_outstanding_polls_only_when_keys_vary() -> anyhow::Result<()> {
    let mut net = Net::new(NonZeroU8::new(1), PASSPHRASE);
    net.start()?;

    // Polls with other echo ids, as with -i, may each be a NAT entry, so the
    // server keeps only the one the client keeps outstanding.
    send_poll(&mut net, 1001)?;
    send_poll(&mut net, 1002)?;
    for marker in 1..=3 {
        net.server
            .handle_tun(&mut net.server_io, &ip_packet(CLIENT_INNER_IP, marker))?;
    }
    assert_eq!(net.server_io.sent.len(), 1);
    Ok(())
}

#[test]
fn server_keeps_more_polls_again_after_a_new_id() -> anyhow::Result<()> {
    let mut net = Net::new(NonZeroU8::new(1), PASSPHRASE);
    net.start()?;

    // A NAT gives the client a new echo id once. After that its polls are
    // identical again, and the server keeps all of them. The first new poll
    // differs from the client's poll that `start` left kept.
    for _ in 0..3 {
        send_poll(&mut net, 1001)?;
    }
    for marker in 1..=3 {
        net.server
            .handle_tun(&mut net.server_io, &ip_packet(CLIENT_INNER_IP, marker))?;
    }
    assert_eq!(net.server_io.sent.len(), 3);
    Ok(())
}

#[test]
fn server_does_not_answer_old_polls() -> anyhow::Result<()> {
    let mut net = Net::new(NonZeroU8::new(1), PASSPHRASE);
    net.start()?;

    // The client's poll is too old to answer, so the packet waits for a new
    // one.
    net.server_io.now += Duration::from_secs(21);
    net.client_io.now = net.server_io.now;
    let packet = ip_packet(CLIENT_INNER_IP, 1);
    net.server.handle_tun(&mut net.server_io, &packet)?;
    assert!(net.server_io.sent.is_empty());

    net.client.handle_timeout(&mut net.client_io)?;
    net.deliver()?;
    assert_eq!(net.client_io.tun_written, [packet]);
    Ok(())
}

#[test]
fn keep_alives_keep_a_non_polling_client() -> anyhow::Result<()> {
    let mut net = Net::new(None, PASSPHRASE);
    net.start()?;
    net.advance(10 * CLIENT_TIMEOUT)?;
    assert_eq!(
        net.connection_requests, 1,
        "the client should not reconnect"
    );

    let packet = ip_packet(CLIENT_INNER_IP, 1);
    net.server_tun(&packet)?;
    assert_eq!(net.client_io.tun_written, [packet]);
    Ok(())
}

#[test]
fn tolerates_two_lost_keep_alives() -> anyhow::Result<()> {
    let mut net = Net::new(None, PASSPHRASE);
    net.start()?;

    // Silent as long as a 1.1 client that loses two keep-alives, which it
    // sends every 60 seconds.
    net.link_up = false;
    net.advance(Duration::from_secs(181))?;
    net.link_up = true;
    net.advance(CLIENT_TIMEOUT)?;
    assert_eq!(
        net.connection_requests, 1,
        "the client should not reconnect"
    );

    let packet = ip_packet(CLIENT_INNER_IP, 1);
    net.server_tun(&packet)?;
    assert_eq!(net.client_io.tun_written, [packet]);
    Ok(())
}

#[test]
fn removes_a_silent_client() -> anyhow::Result<()> {
    let mut net = Net::new(None, PASSPHRASE);
    net.start()?;

    // The server checks once per keep-alive interval, so removal can take
    // one interval longer than the timeout.
    net.link_up = false;
    net.advance(CLIENT_TIMEOUT + KEEP_ALIVE_INTERVAL)?;

    net.server
        .handle_tun(&mut net.server_io, &ip_packet(CLIENT_INNER_IP, 1))?;
    assert!(net.server_io.sent.is_empty(), "the client should be gone");
    Ok(())
}

#[test]
fn reconnects_after_a_server_restart() -> anyhow::Result<()> {
    let mut net = Net::new(NonZeroU8::new(1), PASSPHRASE);

    // Another client takes the first address, so that ours gets the next one,
    // which a new server would not hand out first.
    net.server.start(&mut net.server_io)?;
    send_connection_request(&mut net, OTHER_CLIENT_OUTER_IP)?;
    net.server_io.sent.clear();
    net.client.start(&mut net.client_io)?;
    net.deliver()?;
    let address = Ipv4Addr::new(10, 1, 2, 101);
    assert_eq!(net.client_io.tun_address, Some(address));

    net.restart_server()?;

    // The new server answers this packet with a reset, and the client
    // reconnects, asking for its previous address.
    net.client_tun(&ip_packet(SERVER_INNER_IP, 1))?;
    assert_eq!(net.client_io.tun_address, Some(address));

    let packet = ip_packet(SERVER_INNER_IP, 2);
    net.client_tun(&packet)?;
    assert_eq!(net.server_io.tun_written, [packet]);
    Ok(())
}

#[test]
fn reconnects_after_a_client_restart() -> anyhow::Result<()> {
    let polls = NonZeroU8::new(3);
    let mut net = Net::new(polls, PASSPHRASE);
    net.start()?;
    net.restart_client(polls)?;

    // The server still knows the client, and answers its new connection
    // request with a reset, on the request's own echo. The polls it has
    // stored are from the old run, with other echo ids.
    let [request] = std::mem::take(&mut net.client_io.sent)
        .try_into()
        .unwrap_or_else(|_| panic!("the client should send exactly one packet"));
    net.server
        .handle_echo(&mut net.server_io, &request.echo_from(CLIENT_OUTER_IP))?;
    let [reply] = net.server_io.sent.as_slice() else {
        panic!("the server should send exactly one packet");
    };
    assert_eq!(reply.key, request.key);
    let reply = v1::parse(&reply.packet).expect("the reply should be a Hans packet");
    assert!(matches!(reply.message, Message::ResetConnection));

    net.deliver()?;
    let packet = ip_packet(SERVER_INNER_IP, 1);
    net.client_tun(&packet)?;
    assert_eq!(net.server_io.tun_written, [packet]);
    Ok(())
}

#[test]
fn recovers_from_a_stale_connection_request() -> anyhow::Result<()> {
    let mut net = Net::new(NonZeroU8::new(1), PASSPHRASE);
    net.start()?;

    // A duplicate of the client's connection request arrives late. The
    // server answers it with a reset, and the client reconnects.
    send_connection_request(&mut net, CLIENT_OUTER_IP)?;
    net.deliver()?;
    assert_eq!(net.connection_requests, 2, "the client should reconnect");

    let packet = ip_packet(CLIENT_INNER_IP, 1);
    net.server_tun(&packet)?;
    assert_eq!(net.client_io.tun_written, [packet]);
    Ok(())
}

/// Delivers a poll from the client with echo id `id` to the server, without
/// delivering the server's answers.
fn send_poll(net: &mut Net, id: u16) -> anyhow::Result<()> {
    let mut packet = Vec::new();
    v1::write(&mut packet, Side::Client, Message::Poll);
    let echo = Echo {
        source: CLIENT_OUTER_IP,
        kind: EchoKind::Request,
        id,
        seq: 1,
        payload: &packet,
    };
    net.server.handle_echo(&mut net.server_io, &echo)
}

/// Delivers a connection request from `source` to the server.
fn send_connection_request(net: &mut Net, source: Ipv4Addr) -> anyhow::Result<()> {
    let request = ConnectionRequest {
        polls: NonZeroU8::new(1),
        requested_ip: None,
    };
    let mut packet = Vec::new();
    v1::write(
        &mut packet,
        Side::Client,
        Message::ConnectionRequest(request),
    );
    let echo = Echo {
        source,
        kind: EchoKind::Request,
        id: 1,
        seq: 1,
        payload: &packet,
    };
    net.server.handle_echo(&mut net.server_io, &echo)
}
