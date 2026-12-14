//! The resolved configuration, built from the command line options.

use crate::privileges::SystemUser;
use std::net::Ipv4Addr;
use std::num::NonZeroU8;

/// Client and server configuration, with names resolved and values checked.
pub struct Config {
    pub passphrase: String,
    /// Name of the tun device, or `None` to let the system choose one.
    pub device: Option<String>,
    /// Largest packet carried through the tunnel: the echo packet size minus
    /// the IPv4, ICMP and Hans headers.
    pub tunnel_mtu: u16,
    /// User to drop privileges to after setup.
    pub user: Option<SystemUser>,
    pub mode: ModeConfig,
}

pub enum ModeConfig {
    Client(ClientConfig),
    Server(ServerConfig),
}

pub struct ClientConfig {
    pub server: Ipv4Addr,
    /// Polls to keep outstanding, `None` to not poll.
    pub polls: Option<NonZeroU8>,
    pub requested_ip: Option<Ipv4Addr>,
    pub rotate_echo_id: bool,
    pub rotate_echo_seq: bool,
}

pub struct ServerConfig {
    /// The /24 tunnel network, with the last byte 0.
    pub network: Ipv4Addr,
    pub respond_to_pings: bool,
}
