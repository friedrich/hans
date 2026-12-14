#![warn(clippy::all, clippy::pedantic)]

mod cli;
mod client;
mod config;
mod echo;
mod failure_streak;
mod logger;
mod os_error;
mod poll;
mod privileges;
mod protocol;
mod server;
mod tun;
mod worker;

#[cfg(test)]
mod tests;

use clap::Parser;
use cli::Options;
use client::Client;
use config::{Config, ModeConfig};
use server::Server;
use std::num::NonZeroU8;
use std::process::ExitCode;
use worker::Worker;

fn main() -> ExitCode {
    let options = Options::parse();

    logger::init(options.verbose);

    match options.into_config().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // With `#`, the causes follow the message, separated by colons.
            log::error!("{err:#}");
            ExitCode::FAILURE
        }
    }
}

/// Opens the ICMP socket and the tun device and runs client or server. Returns
/// only on a fatal error.
fn run(config: Config) -> anyhow::Result<()> {
    match &config.mode {
        ModeConfig::Client(client) => log::info!(
            "client for server {}, {} polls, tunnel MTU {}",
            client.server,
            client.polls.map_or(0, NonZeroU8::get),
            config.tunnel_mtu
        ),
        ModeConfig::Server(server) => log::info!(
            "server for {}/24, tunnel MTU {}",
            server.network,
            config.tunnel_mtu
        ),
    }

    let mut worker = Worker::new(config.device.as_deref(), config.tunnel_mtu)?;

    match config.mode {
        ModeConfig::Client(client) => {
            worker.run(&mut Client::new(client, config.passphrase, config.user))
        }
        ModeConfig::Server(server) => {
            worker.run(&mut Server::new(server, config.passphrase, config.user))
        }
    }
}
