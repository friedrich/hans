//! Version 1 of the Hans protocol, used by Hans 1.x.
//!
//! Every packet is the payload of an ICMP echo request (client to server) or
//! echo reply (server to client). It starts with a 5-byte header: a 4-byte
//! magic identifying the side that sent it, followed by the packet type.

use crate::echo;
use sha1::{Digest, Sha1};
use std::fmt;
use std::net::Ipv4Addr;
use std::num::NonZeroU8;
use std::time::Duration;

/// Magic of packets sent by the client.
pub const CLIENT_MAGIC: [u8; 4] = *b"hanc";

/// Magic of packets sent by the server.
pub const SERVER_MAGIC: [u8; 4] = *b"hans";

/// Length of the header in front of every packet's payload.
pub const HEADER_LEN: usize = 5;

/// Bytes an echo packet adds in front of a tunneled packet: the IPv4, ICMP
/// and protocol headers.
pub const OVERHEAD: usize = echo::IPV4_HEADER_LEN + echo::ECHO_HEADER_LEN + HEADER_LEN;

/// Length of the challenge the server sends.
pub const CHALLENGE_LEN: usize = 20;

/// Length of the client's response to the challenge.
pub const RESPONSE_LEN: usize = 20;

/// Length of the connection request payload.
const CONNECTION_REQUEST_LEN: usize = 8;

/// Interval of the client's keep-alive polls when polling is disabled.
///
/// Short enough that NATs and firewalls keep the ICMP state, so that the server
/// can still reach an idle client. Linux conntrack forgets it after 30 seconds,
/// so at 10 seconds one keep-alive can get lost without the state expiring.
/// Hans 1.1 used 60 seconds.
pub const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Time without a packet after which the server removes a client. Long enough
/// that a 1.1 client, which sends a keep-alive every 60 seconds, can lose two
/// in a row.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(240);

/// Returns the address in the /24 `network` that ends in `last`.
pub fn address_in(network: Ipv4Addr, last: u8) -> Ipv4Addr {
    let [a, b, c, _] = network.octets();
    Ipv4Addr::new(a, b, c, last)
}

/// Side of the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    fn magic(self) -> [u8; 4] {
        match self {
            Side::Client => CLIENT_MAGIC,
            Side::Server => SERVER_MAGIC,
        }
    }

    /// Returns the kind of echo packet this side sends. Clients send requests,
    /// and the server replies to them.
    pub fn echo_kind(self) -> echo::EchoKind {
        match self {
            Side::Client => echo::EchoKind::Request,
            Side::Server => echo::EchoKind::Reply,
        }
    }
}

/// The packet type with its payload, borrowing data from the receive buffer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Message<'a> {
    ResetConnection,
    ConnectionRequest(ConnectionRequest),
    Challenge([u8; CHALLENGE_LEN]),
    ChallengeResponse([u8; RESPONSE_LEN]),
    ConnectionAccept(ConnectionAccept),
    ChallengeError,
    Data(&'a [u8]),
    Poll,
    ServerFull,
}

impl Message<'_> {
    /// Returns the packet type, the byte following the magic.
    fn type_byte(self) -> u8 {
        match self {
            Message::ResetConnection => 1,
            Message::ConnectionRequest(_) => 2,
            Message::Challenge(_) => 3,
            Message::ChallengeResponse(_) => 4,
            Message::ConnectionAccept(_) => 5,
            Message::ChallengeError => 6,
            Message::Data(_) => 7,
            Message::Poll => 8,
            Message::ServerFull => 9,
        }
    }

    /// Decodes a packet from its type byte and the bytes after the header.
    /// Returns `None` if the type is unknown or the payload has the wrong
    /// length.
    fn decode(type_byte: u8, payload: &[u8]) -> Option<Message<'_>> {
        let empty = payload.is_empty();
        Some(match type_byte {
            1 if empty => Message::ResetConnection,
            2 => Message::ConnectionRequest(ConnectionRequest::decode(payload)?),
            3 => Message::Challenge(payload.try_into().ok()?),
            4 => Message::ChallengeResponse(payload.try_into().ok()?),
            5 => Message::ConnectionAccept(ConnectionAccept::decode(payload)?),
            6 if empty => Message::ChallengeError,
            7 => Message::Data(payload),
            8 if empty => Message::Poll,
            9 if empty => Message::ServerFull,
            _ => return None,
        })
    }

    /// Appends the payload to `out`.
    fn encode(self, out: &mut Vec<u8>) {
        match self {
            Message::ConnectionRequest(request) => out.extend_from_slice(&request.encode()),
            Message::Challenge(challenge) => out.extend_from_slice(&challenge),
            Message::ChallengeResponse(response) => out.extend_from_slice(&response),
            Message::ConnectionAccept(accept) => out.extend_from_slice(&accept.encode()),
            Message::Data(packet) => out.extend_from_slice(packet),
            Message::ResetConnection
            | Message::ChallengeError
            | Message::Poll
            | Message::ServerFull => {}
        }
    }
}

/// Leaves out the bytes of challenges and responses.
impl fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Message::ResetConnection => f.write_str("ResetConnection"),
            Message::ConnectionRequest(request) => {
                f.debug_tuple("ConnectionRequest").field(request).finish()
            }
            Message::Challenge(_) => f.write_str("Challenge"),
            Message::ChallengeResponse(_) => f.write_str("ChallengeResponse"),
            Message::ConnectionAccept(accept) => {
                f.debug_tuple("ConnectionAccept").field(accept).finish()
            }
            Message::ChallengeError => f.write_str("ChallengeError"),
            Message::Data(packet) => write!(f, "Data({} bytes)", packet.len()),
            Message::Poll => f.write_str("Poll"),
            Message::ServerFull => f.write_str("ServerFull"),
        }
    }
}

/// A received packet, borrowing data from the receive buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    pub side: Side,
    pub message: Message<'a>,
}

/// Parses the payload of an ICMP echo packet. Returns `None` if it is not a
/// valid Hans packet: too short, or with an unknown magic or packet type, or a
/// payload of the wrong length. This is probably an ordinary ping.
pub fn parse(data: &[u8]) -> Option<Packet<'_>> {
    let (header, payload) = data.split_first_chunk::<HEADER_LEN>()?;

    let [m0, m1, m2, m3, type_byte] = *header;
    let side = match [m0, m1, m2, m3] {
        CLIENT_MAGIC => Side::Client,
        SERVER_MAGIC => Side::Server,
        _ => return None,
    };

    Some(Packet {
        side,
        message: Message::decode(type_byte, payload)?,
    })
}

/// Writes a packet into `out`, replacing its previous content.
pub fn write(out: &mut Vec<u8>, side: Side, message: Message) {
    out.clear();
    out.extend_from_slice(&side.magic());
    out.push(message.type_byte());
    message.encode(out);
}

/// Payload of a connection request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionRequest {
    /// Number of echo requests the client keeps outstanding for the server to
    /// reply to, `None` if it does not poll.
    pub polls: Option<NonZeroU8>,
    /// Inner address the client requested, if any.
    pub requested_ip: Option<Ipv4Addr>,
}

impl ConnectionRequest {
    /// Value of the requested IP address meaning "no preference".
    const NO_REQUESTED_IP: u32 = u32::MAX;

    /// Encodes the request.
    ///
    /// The layout is the C struct `{ uint8_t; uint32_t; }` of Hans 1.1: the
    /// poll count, 3 padding bytes, and the IP address. Hans 1.1 sends the
    /// address in host byte order, which is little-endian on all common
    /// platforms.
    fn encode(self) -> [u8; CONNECTION_REQUEST_LEN] {
        let ip = self
            .requested_ip
            .map_or(Self::NO_REQUESTED_IP, u32::from)
            .to_le_bytes();
        let mut data = [0; CONNECTION_REQUEST_LEN];
        data[0] = self.polls.map_or(0, NonZeroU8::get);
        data[4..].copy_from_slice(&ip);
        data
    }

    /// Decodes a request, returning `None` if the length is wrong.
    fn decode(data: &[u8]) -> Option<Self> {
        let data: &[u8; CONNECTION_REQUEST_LEN] = data.try_into().ok()?;
        let ip = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        Some(Self {
            polls: NonZeroU8::new(data[0]),
            requested_ip: (ip != Self::NO_REQUESTED_IP).then(|| Ipv4Addr::from(ip)),
        })
    }
}

/// Payload of a connection accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionAccept {
    /// Inner address assigned to the client.
    pub inner_ip: Ipv4Addr,
}

impl ConnectionAccept {
    /// Encodes the accept: the IP address in network byte order.
    fn encode(self) -> [u8; 4] {
        self.inner_ip.octets()
    }

    /// Decodes an accept, returning `None` if the length is wrong.
    fn decode(data: &[u8]) -> Option<Self> {
        let octets: [u8; 4] = data.try_into().ok()?;
        Some(Self {
            inner_ip: Ipv4Addr::from(octets),
        })
    }
}

/// Computes the response to a challenge: SHA-1 of the passphrase followed by
/// the challenge.
pub fn challenge_response(passphrase: &str, challenge: [u8; CHALLENGE_LEN]) -> [u8; RESPONSE_LEN] {
    Sha1::new()
        .chain_update(passphrase)
        .chain_update(challenge)
        .finalize()
        .into()
}

/// Checks a challenge response.
///
/// The comparison does not need to take constant time. Every challenge is
/// used for a single response only, so timing reveals nothing useful.
pub fn verify_response(
    passphrase: &str,
    challenge: [u8; CHALLENGE_LEN],
    response: [u8; RESPONSE_LEN],
) -> bool {
    response == challenge_response(passphrase, challenge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_client_packet() {
        let packet = parse(b"hanc\x07abc").unwrap();
        assert_eq!(packet.side, Side::Client);
        assert_eq!(packet.message, Message::Data(b"abc"));
    }

    #[test]
    fn parse_server_packet_without_payload() {
        let packet = parse(b"hans\x08").unwrap();
        assert_eq!(packet.side, Side::Server);
        assert_eq!(packet.message, Message::Poll);
    }

    #[test]
    fn parse_decodes_payload() {
        let packet = parse(b"hans\x05\x0a\x01\x02\x64").unwrap();
        assert_eq!(
            packet.message,
            Message::ConnectionAccept(ConnectionAccept {
                inner_ip: Ipv4Addr::new(10, 1, 2, 100)
            })
        );
    }

    #[test]
    fn parse_rejects_other_packets() {
        assert_eq!(parse(b""), None);
        assert_eq!(parse(b"hanc"), None);
        assert_eq!(parse(b"abcdefghijklmnop"), None);
        assert_eq!(parse(b"hanc\x00"), None);
        assert_eq!(parse(b"hans\x0a"), None);
        // A challenge one byte short.
        assert_eq!(parse(&[b"hans\x03".as_slice(), &[0; 19]].concat()), None);
        // A poll with a payload.
        assert_eq!(parse(b"hanc\x08x"), None);
    }

    #[test]
    fn write_and_parse_round_trip() {
        let messages = [
            Message::ResetConnection,
            Message::ConnectionRequest(ConnectionRequest {
                polls: NonZeroU8::new(4),
                requested_ip: None,
            }),
            Message::Challenge([3; CHALLENGE_LEN]),
            Message::ChallengeResponse([4; RESPONSE_LEN]),
            Message::ConnectionAccept(ConnectionAccept {
                inner_ip: Ipv4Addr::new(10, 1, 2, 100),
            }),
            Message::ChallengeError,
            Message::Data(b"packet"),
            Message::Poll,
            Message::ServerFull,
        ];
        let mut out = Vec::new();
        for message in messages {
            write(&mut out, Side::Client, message);
            let packet = parse(&out).unwrap();
            assert_eq!(packet.side, Side::Client);
            assert_eq!(packet.message, message);
        }
    }

    #[test]
    fn debug_hides_secrets_and_data() {
        assert_eq!(format!("{:?}", Message::Challenge([1; 20])), "Challenge");
        assert_eq!(
            format!("{:?}", Message::ChallengeResponse([2; 20])),
            "ChallengeResponse"
        );
        assert_eq!(format!("{:?}", Message::Data(b"abc")), "Data(3 bytes)");
    }

    #[test]
    fn write_packet() {
        let mut out = b"previous content".to_vec();
        write(&mut out, Side::Server, Message::Data(b"xyz"));
        assert_eq!(out, b"hans\x07xyz");
    }

    #[test]
    fn connection_request_with_ip() {
        let request = ConnectionRequest {
            polls: NonZeroU8::new(10),
            requested_ip: Some(Ipv4Addr::new(10, 1, 2, 5)),
        };
        let data = request.encode();
        assert_eq!(data, [10, 0, 0, 0, 5, 2, 1, 10]);
        assert_eq!(ConnectionRequest::decode(&data), Some(request));
    }

    #[test]
    fn connection_request_without_ip() {
        let request = ConnectionRequest {
            polls: None,
            requested_ip: None,
        };
        let data = request.encode();
        assert_eq!(data, [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(ConnectionRequest::decode(&data), Some(request));
    }

    #[test]
    fn connection_request_ignores_padding() {
        let request = ConnectionRequest::decode(&[3, 0xaa, 0xbb, 0xcc, 1, 0, 0, 10]).unwrap();
        assert_eq!(request.polls, NonZeroU8::new(3));
        assert_eq!(request.requested_ip, Some(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn connection_request_wrong_length() {
        assert_eq!(ConnectionRequest::decode(&[0; 7]), None);
        assert_eq!(ConnectionRequest::decode(&[0; 9]), None);
    }

    #[test]
    fn connection_accept() {
        let accept = ConnectionAccept {
            inner_ip: Ipv4Addr::new(10, 1, 2, 100),
        };
        let data = accept.encode();
        assert_eq!(data, [10, 1, 2, 100]);
        assert_eq!(ConnectionAccept::decode(&data), Some(accept));
        assert_eq!(ConnectionAccept::decode(&data[..3]), None);
    }

    #[test]
    fn response_matches_hans_1_1() {
        // Computed with auth.cpp and sha1.cpp from Hans 1.1.
        let challenge = std::array::from_fn(|i| u8::try_from(i * 13 + 7).unwrap());
        assert_eq!(
            challenge_response("secret passphrase", challenge),
            [
                0xd3, 0x8f, 0x5f, 0x57, 0x6e, 0xbf, 0x8a, 0xbf, 0x56, 0x71, 0x6d, 0xc9, 0x5a, 0x46,
                0x85, 0x55, 0x66, 0x26, 0xbf, 0x0e
            ]
        );
    }

    #[test]
    fn verify() {
        let challenge = [7; CHALLENGE_LEN];
        let response = challenge_response("secret", challenge);
        assert!(verify_response("secret", challenge, response));
        assert!(!verify_response("Secret", challenge, response));
    }
}
