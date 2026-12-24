# Hans – IP over ICMP

Hans is a ping tunnel that carries IPv4 traffic over ICMP echo packets. This can
be useful when Internet access is restricted by a firewall but pings are
allowed.

Hans runs on Linux as both a client and a server, and on macOS, FreeBSD, OpenBSD
and Windows as a client.

> [!IMPORTANT]
> Upgrading from version 1.1 is [recommended](#upgrading-from-version-11).

## Features

- Works even on networks that permit only one echo reply per request.
- Authenticates clients with a challenge-response mechanism.
- Supports up to 253 clients on one server.
- Assigns tunnel addresses automatically.

## Install

Download the archive for your system from the
[releases page](https://github.com/friedrich/hans/releases) and unpack it, for
example with `tar -xzf hans-<version>-x86_64-unknown-linux-musl.tar.gz`. The
Windows archive contains `hans.exe` and `wintun.dll`, which must remain in the
same directory.

To build Hans yourself, install Rust with [rustup](https://rustup.rs) or your
system's package manager. Then build and install Hans with:

```sh
cargo install --git https://github.com/friedrich/hans
```

On Windows, a self-built `hans.exe` requires a copy of `wintun.dll` from
[wintun.net](https://www.wintun.net) in the same directory. The DLL must match
the architecture of `hans.exe`.

Nix users can use the flake at `github:friedrich/hans`.

## Run

Hans requires elevated privileges to open the ICMP socket and create the TUN
device: root privileges on Unix-like systems or the `CAP_NET_RAW` and
`CAP_NET_ADMIN` capabilities on Linux. On Windows, run PowerShell as
Administrator. On Linux, macOS, FreeBSD and OpenBSD, `-u` makes Hans switch to
the specified user.

The client and server must use the same passphrase. It can be specified through
the `HANS_PASSPHRASE` environment variable or in a file given with
`--passphrase-file`.

### Server (Linux only)

Disable the kernel's ICMP echo replies, as they would compete with those from
Hans. Then start the server. Specify a network address with `-s`, such as
10.1.2.0 for the address range 10.1.2.0 to 10.1.2.255. With `-r`, Hans responds
to ordinary pings in place of the kernel.

```sh
sysctl -w net.ipv4.icmp_echo_ignore_all=1
HANS_PASSPHRASE=secret hans -s 10.1.2.0 -r
```

The server uses 10.1.2.1 and assigns clients addresses starting at 10.1.2.100.

### Client

Start the client with the server's hostname or address and the same passphrase.

On Linux, macOS, FreeBSD and OpenBSD:

```sh
HANS_PASSPHRASE=secret hans -c server.example.com
```

On Windows, in PowerShell:

```powershell
$env:HANS_PASSPHRASE = "secret"
.\hans.exe -c server.example.com
```

The client connects, creates a TUN device and configures it with the address
assigned by the server. The server is then reachable at 10.1.2.1.

When using `-u`, the client can no longer change its tunnel address after
dropping root privileges, so it exits if the server assigns a different address
upon reconnection.

### Internet access through the server

The tunnel itself only connects the client and server. To allow clients to
access the Internet through the server, enable IP forwarding and NAT on the
server. The following example uses nftables, where `eth0` is the server's
outgoing interface:

```sh
sysctl -w net.ipv4.ip_forward=1
nft add table ip nat
nft add chain ip nat postrouting '{ type nat hook postrouting priority 100; }'
nft add rule ip nat postrouting ip saddr 10.1.2.0/24 oifname "eth0" masquerade
```

If clients still cannot reach the Internet, check that the firewall permits
forwarding between the TUN device and the outgoing interface. Docker, for
example, may block forwarding if IP forwarding was not already enabled when
Docker started.

On the client, add a default route via 10.1.2.1 to send IPv4 traffic through the
tunnel, and ensure that the server's public address remains reachable outside
the tunnel.

Alternatively, run a proxy on the server.

## Tune

`-v` enables debug output, and `-vv` also logs every packet Hans sends and
receives. This can help diagnose tunnel problems.

By default, the client sends 10 echo requests in advance so that the server
always has requests available to reply to. `-w` sets the number of outstanding
requests. With `-w 0`, the client sends no echo requests in advance, and the
server sends as many replies per request as needed. This mode requires a network
that permits multiple replies per request. Where supported, it provides the best
performance.

Some routers require the ICMP echo sequence number or identifier to change with
every request. `-q` changes the sequence number and `-i` changes the identifier.
Try `-q` first. Both options can reduce performance.

On FreeBSD, the TUN device queues only 50 packets by default, which limits
uploads on connections with a longer round trip. To raise it, add
`net.link.ifqmaxlen=1000` to `/boot/loader.conf` and reboot.

`hans --help` lists all options.

## Limitations

Hans does not encrypt or authenticate tunnel packets, so anyone on the network
path can read them and inject their own. The login uses a SHA-1 challenge.
Traffic that is already encrypted, such as HTTPS or SSH traffic, remains
protected.

The server tells clients apart by their IP address. Two clients on the same
machine, or on machines behind the same NAT, must not connect to the same server
at the same time. Hans reports no error in that case, but the connections
interfere with each other.

## Upgrading from version 1.1

Hans 2.0 is a rewrite in Rust, whose memory safety protects against bugs such as
buffer overflows. The protocol is unchanged, so clients and servers running
version 1.1 work with 2.0 and can be upgraded independently. The following
command-line options have changed:

- `-p` has been removed. The passphrase is read from `HANS_PASSPHRASE` or a file
  specified with `--passphrase-file`.
- `-s` requires a network address ending in `.0`.
- `-f` has no effect, as Hans now always runs in the foreground.

On Windows, Hans uses Wintun from `wintun.dll` instead of a TAP driver.
