use crate::config::{ClientConfig, Config, ModeConfig, ServerConfig};
#[cfg(unix)]
use crate::privileges;
use crate::protocol::v1;
use anyhow::Context;
use clap::builder::NonEmptyStringValueParser;
use clap::error::ErrorKind;
use clap::{ArgAction, ArgGroup, CommandFactory, Parser};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::num::NonZeroU8;
use std::path::PathBuf;
use std::{env, fs};

/// Environment variable holding the passphrase.
const PASSPHRASE_ENV: &str = "HANS_PASSPHRASE";

/// [`v1::OVERHEAD`] as a `u16`.
#[allow(clippy::cast_possible_truncation)]
const OVERHEAD: u16 = v1::OVERHEAD as u16;

/// Smallest usable echo packet size: the overhead + the 68 bytes every IPv4
/// link must carry (RFC 791).
#[cfg(unix)]
const MIN_MTU: u16 = OVERHEAD + 68;

/// Smallest usable echo packet size: the overhead + the 576 bytes that Windows
/// requires as the smallest IPv4 MTU of an interface.
#[cfg(windows)]
const MIN_MTU: u16 = OVERHEAD + 576;

/// Help headings of the options that only apply to one side.
const CLIENT_OPTIONS: &str = "Client options";
const SERVER_OPTIONS: &str = "Server options";

/// Tunnel IPv4 through ICMP echo packets.
///
/// The passphrase is read from the HANS_PASSPHRASE environment variable or from
/// the file given with --passphrase-file. Exactly one of them has to be set.
#[derive(Parser)]
#[command(
    name = "hans",
    version,
    max_term_width = 80,
    group(ArgGroup::new("mode").required(true).args(["client", "server"]))
)]
#[allow(clippy::struct_excessive_bools)]
#[allow(clippy::doc_markdown)]
pub struct Options {
    /// Run as client and connect to the server at the given host name or
    /// address.
    #[arg(
        id = "client",
        short,
        long = "client",
        value_name = "host",
        help_heading = CLIENT_OPTIONS
    )]
    server_host: Option<String>,

    /// Run as server and assign tunnel addresses from the given /24 network.
    ///
    /// The network address has to end in .0. The server uses the address ending
    /// in .1. Clients get addresses from .100 to .254, unless they request
    /// another one with -a.
    ///
    /// Only available on Linux.
    #[arg(
        id = "server",
        short,
        long = "server",
        value_name = "network",
        value_parser = parse_network,
        help_heading = SERVER_OPTIONS
    )]
    network: Option<Ipv4Addr>,

    /// Read the passphrase from the given file.
    ///
    /// A trailing newline is ignored.
    #[arg(long, value_name = "path")]
    passphrase_file: Option<PathBuf>,

    /// Drop privileges to the given user after setup.
    ///
    /// The client cannot change its tunnel address afterwards. Not available on
    /// Windows.
    #[arg(short, long, value_name = "username")]
    user: Option<String>,

    /// Request assignment of the given tunnel address from the server.
    ///
    /// It must be in the server's network and end in .2 to .254, otherwise the
    /// server assigns one.
    #[arg(
        short = 'a',
        long,
        value_name = "ip",
        conflicts_with = "server",
        help_heading = CLIENT_OPTIONS
    )]
    request_ip: Option<Ipv4Addr>,

    /// Respond to ordinary pings.
    #[arg(short, long, conflicts_with = "client", help_heading = SERVER_OPTIONS)]
    respond_to_pings: bool,

    /// Use the given tun device.
    ///
    /// On macOS, the name has to be utun followed by a number, like utun3. On
    /// FreeBSD and OpenBSD, it has to be tun followed by a number, like tun3.
    /// On Windows, it is the name of the network adapter that Hans creates,
    /// which is "hans" if not given.
    #[arg(short, long, value_name = "device", value_parser = NonEmptyStringValueParser::new())]
    device: Option<String>,

    /// Set maximum echo packet size.
    ///
    /// This should correspond to the MTU of the network between client and
    /// server, which is usually 1500 over Ethernet. Has to be the same on
    /// client and server. The default is the right choice in most cases.
    #[arg(
        short,
        long,
        value_name = "mtu",
        default_value_t = 1500,
        value_parser = clap::value_parser!(u16).range(i64::from(MIN_MTU)..)
    )]
    mtu: u16,

    /// Send the given number of echo requests in advance, so that the server
    /// always has some to reply to.
    ///
    /// With 0, the client sends no echo requests in advance, and the server
    /// sends as many echo replies per request as it needs. This only works if
    /// the network lets more than one reply per request through, and is then
    /// the best choice.
    #[arg(
        short = 'w',
        long,
        value_name = "polls",
        default_value_t = 10,
        conflicts_with = "server",
        help_heading = CLIENT_OPTIONS
    )]
    polls: u8,

    /// Change echo id on every echo request.
    ///
    /// Can help with buggy routers. May also reduce performance with some
    /// routers.
    #[arg(short = 'i', long, conflicts_with = "server", help_heading = CLIENT_OPTIONS)]
    rotate_echo_id: bool,

    /// Change echo sequence number on every echo request.
    ///
    /// Can help with buggy routers. May also reduce performance with some
    /// routers.
    #[arg(short = 'q', long, conflicts_with = "server", help_heading = CLIENT_OPTIONS)]
    rotate_echo_seq: bool,

    /// Increase verbosity (default log level is "info").
    ///
    /// Use -v for "debug" and -vv for "trace". Without -v, the log level is
    /// taken from the HANS_LOG environment variable if set (error, warn, info,
    /// debug or trace).
    #[arg(short, long, action = ArgAction::Count)]
    pub verbose: u8,

    /// No effect. Hans always runs in the foreground since version 2.0.
    #[arg(short, long, hide = true)]
    foreground: bool,

    /// Removed in version 2.0.
    #[arg(short = 'p', hide = true, value_name = "passphrase")]
    removed_passphrase: Option<String>,
}

impl Options {
    /// Resolves the options into a [`Config`]. Exits with a usage error for
    /// invalid options.
    ///
    /// # Errors
    ///
    /// Returns an error if the server name or the user cannot be looked up.
    pub fn into_config(self) -> anyhow::Result<Config> {
        // The server needs Linux. The BSD kernels, macOS's included, answer
        // echo requests themselves and never pass them to raw sockets, so the
        // server would not see any client.
        if cfg!(not(target_os = "linux")) && self.network.is_some() {
            usage_error("server mode is only available on Linux");
        }

        if self.foreground {
            log::warn!("-f has no effect, Hans always runs in the foreground");
        }

        let passphrase = self.passphrase();

        let user = match &self.user {
            None => None,
            #[cfg(windows)]
            Some(_) => usage_error("-u is not available on Windows"),
            #[cfg(unix)]
            Some(name) => Some(
                privileges::lookup_user(name)
                    .with_context(|| format!("failed to look up user {name}"))?
                    .with_context(|| format!("user {name} not found"))?,
            ),
        };

        let mode = match (self.server_host, self.network) {
            (Some(host), None) => ModeConfig::Client(ClientConfig {
                server: resolve(&host)?,
                polls: NonZeroU8::new(self.polls),
                requested_ip: self.request_ip,
                rotate_echo_id: self.rotate_echo_id,
                rotate_echo_seq: self.rotate_echo_seq,
            }),
            (None, Some(network)) => ModeConfig::Server(ServerConfig {
                network,
                respond_to_pings: self.respond_to_pings,
            }),
            _ => unreachable!("clap requires exactly one of -c and -s"),
        };

        Ok(Config {
            passphrase,
            device: self.device,
            tunnel_mtu: self.mtu - OVERHEAD,
            user,
            mode,
        })
    }

    /// Returns the passphrase from the environment or the passphrase file, or
    /// exits with an error.
    fn passphrase(&self) -> String {
        if self.removed_passphrase.is_some() {
            usage_error(&format!(
                "-p has been removed. Set the {PASSPHRASE_ENV} environment variable or use \
                 --passphrase-file instead."
            ));
        }

        let from_env = env::var_os(PASSPHRASE_ENV);

        let passphrase = match (from_env, &self.passphrase_file) {
            (Some(_), Some(_)) => usage_error(&format!(
                "both {PASSPHRASE_ENV} and --passphrase-file are set, use only one"
            )),
            (None, None) => usage_error(&format!(
                "no passphrase, set {PASSPHRASE_ENV} or use --passphrase-file"
            )),
            (Some(value), None) => value
                .into_string()
                .unwrap_or_else(|_| usage_error(&format!("{PASSPHRASE_ENV} is not valid UTF-8"))),
            (None, Some(path)) => {
                let content = fs::read_to_string(path).unwrap_or_else(|err| {
                    usage_error(&format!("failed to read {}: {err}", path.display()))
                });
                let content = content.strip_suffix('\n').unwrap_or(&content);
                content.strip_suffix('\r').unwrap_or(content).to_owned()
            }
        };

        if passphrase.is_empty() {
            usage_error("the passphrase is empty");
        }

        passphrase
    }
}

/// Parses a /24 network address, which has to end in .0.
fn parse_network(value: &str) -> Result<Ipv4Addr, String> {
    let address: Ipv4Addr = value.parse().map_err(|err| format!("{err}"))?;
    if address != v1::address_in(address, 0) {
        return Err(format!(
            "the network address has to end in .0, not .{}",
            address.octets()[3]
        ));
    }
    Ok(address)
}

/// Resolves a host name or address to its first IPv4 address.
fn resolve(host: &str) -> anyhow::Result<Ipv4Addr> {
    (host, 0)
        .to_socket_addrs()
        .with_context(|| format!("failed to resolve {host}"))?
        .find_map(|address| match address.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
        .with_context(|| format!("{host} has no IPv4 address"))
}

fn usage_error(message: &str) -> ! {
    Options::command()
        .error(ErrorKind::ValueValidation, message)
        .exit()
}
