// SPDX-License-Identifier: AGPL-3.0-only

//! `fileos`: run a fileOS node, and use its kernel from the command line.
//!
//! The commands are in groups: `node`, `fs`, `space`, `identity` and `app`,
//! and `fileos curl` runs curl against the gateway.
//! They are about the kernel only: what an app or a plugin does is not here,
//! but packing and installing them is. `fileos node init` and `fileos node run`
//! work on the data directory, and `fileos app pack` on the files it is given.
//! The other commands talk to a running node through its gateway on this
//! machine.
//!
//! The command line keeps no state: it saves nothing of its own, and there
//! is no login. It reads the address and the token of the gateway from the
//! data directory of the node.
//!
//! Each group has its own file in `cli/`, with its commands and what they
//! do. A new command in a group changes only that file.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use fileos_core::Error;

mod cli;
mod client;

use cli::{app, curl, fs, identity, node, space};

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(
    name = "fileos",
    version,
    about = "fileOS: a file system that syncs between your nodes"
)]
struct Cli {
    /// The data directory of the node.
    #[arg(long, env = "FILEOS_DIR", default_value_os_t = default_dir(), global = true)]
    dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// This node: make it, run it, see what it does, connect it to others.
    Node {
        #[command(subcommand)]
        command: node::NodeCommand,
    },
    /// Files, by path.
    Fs {
        #[command(subcommand)]
        command: fs::FsCommand,
    },
    /// Spaces: make them, mount them, give and take back access.
    Space {
        #[command(subcommand)]
        command: space::SpaceCommand,
    },
    /// The identity (a did:fileos DID) that this node is a node of. With no
    /// command, show it.
    #[command(visible_alias = "id")]
    Identity {
        #[command(subcommand)]
        command: Option<identity::IdentityCommand>,
    },
    /// Apps: pack them, install them.
    App {
        #[command(subcommand)]
        command: app::AppCommand,
    },
    /// Run curl with this node's token, against its gateway. Every
    /// connection goes to the gateway, so the token never leaves this
    /// machine. A last argument that is only a path, such as /v0/status, is
    /// a request to the kernel API.
    Curl {
        /// The arguments for curl.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

fn default_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from(".fileos"),
        |home| PathBuf::from(home).join(".fileos"),
    )
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,libp2p=warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fileos: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), Error> {
    let dir = cli.dir;
    match cli.command {
        Command::Node { command } => node::run(command, &dir),
        Command::Fs { command } => fs::run(command, &dir),
        Command::Space { command } => space::run(command, &dir),
        Command::Identity { command } => identity::run(command, &dir),
        Command::App { command } => app::run(command, &dir),
        Command::Curl { args } => curl::run(&dir, args),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;
    use crate::app::AppCommand;

    #[test]
    fn the_commands_are_well_made() {
        Cli::command().debug_assert();
    }

    #[test]
    fn arguments_do_not_take_the_place_of_dir() {
        let cli = Cli::try_parse_from(["fileos", "--dir", "/data", "app", "install", "Photos.app"])
            .unwrap();
        assert_eq!(cli.dir, PathBuf::from("/data"));
        let Command::App {
            command: AppCommand::Install { app },
        } = cli.command
        else {
            panic!("not app install");
        };
        assert_eq!(app, PathBuf::from("Photos.app"));
        let cli = Cli::try_parse_from(["fileos", "id"]).unwrap();
        assert!(matches!(cli.command, Command::Identity { command: None }));
    }
}
