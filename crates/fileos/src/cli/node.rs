// SPDX-License-Identifier: AGPL-3.0-only

//! `fileos node`: make this node, run it, see what it does, connect it to
//! others.

use std::path::Path;

use clap::Subcommand;
use fileos_core::Error;
use fileos_node::{NetConfig, Node};

use crate::client::{Client, print};

#[derive(Subcommand)]
pub enum NodeCommand {
    /// Make a new node, with its home space.
    Init,
    /// Run the node: the network, the apps and the gateway.
    Run {
        /// libp2p addresses to listen on.
        #[arg(long, default_values = ["/ip4/0.0.0.0/tcp/0", "/ip6/::/tcp/0"])]
        listen: Vec<String>,
        /// Nodes to connect to at the start.
        #[arg(long)]
        peer: Vec<String>,
        /// The port of the gateway, on this machine only. 0 is any free port.
        #[arg(long, default_value_t = fileos_gateway::DEFAULT_PORT)]
        port: u16,
        /// Do not look for nodes on the home network.
        #[arg(long)]
        no_mdns: bool,
        /// Whom this node keeps rendezvous records for: `owner` (the nodes
        /// of its identity and the ones it trusts), `everyone` (to be a
        /// rendezvous node for many people), or `off`.
        #[arg(long, default_value = "owner")]
        rendezvous: String,
        /// The most rendezvous records this node keeps in memory. A record
        /// is about 1 KiB.
        #[arg(long, default_value_t = 10_000)]
        rendezvous_records: usize,
    },
    /// What the node is doing: its key, addresses, peers and spaces.
    Status,
    /// Connect to another node by its multiaddr, which ends with
    /// `/p2p/<node>`.
    Connect { addr: String },
    /// Say if this node is always on, such as a VPS or a box at home. Nodes
    /// that are always on come first in the default lists of nodes for
    /// `change` and `schedule` events.
    AlwaysOn {
        #[arg(value_parser = ["yes", "no"])]
        on: String,
    },
}

pub fn run(command: NodeCommand, dir: &Path) -> Result<(), Error> {
    match command {
        NodeCommand::Init => {
            let key = Node::init(dir)?;
            println!("made a node in {}\nnode key {key}", dir.display());
            Ok(())
        }
        NodeCommand::Run {
            listen,
            peer,
            port,
            no_mdns,
            rendezvous,
            rendezvous_records,
        } => {
            let rendezvous = fileos_node::RendezvousConfig {
                help: rendezvous.parse()?,
                limits: fileos_node::RendezvousLimits {
                    records: rendezvous_records,
                    ..fileos_node::RendezvousLimits::default()
                },
            };
            serve(dir, listen, peer, port, !no_mdns, rendezvous)
        }
        NodeCommand::Status => print(&Client::new(dir)?.call("GET", "/v0/status", &[])?),
        NodeCommand::Connect { addr } => Client::new(dir)?
            .call("POST", "/v0/dial", addr.as_bytes())
            .map(drop),
        NodeCommand::AlwaysOn { on } => Client::new(dir)?
            .call(
                if on == "yes" { "PUT" } else { "DELETE" },
                "/v0/always-on",
                &[],
            )
            .map(drop),
    }
}

/// Waits for Ctrl-C, or (on Unix) for SIGTERM, which service managers send.
async fn stopped() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn serve(
    dir: &Path,
    listen: Vec<String>,
    peers: Vec<String>,
    port: u16,
    mdns: bool,
    rendezvous: fileos_node::RendezvousConfig,
) -> Result<(), Error> {
    let config = NetConfig {
        listen,
        peers,
        mdns,
    };
    let runtime = tokio::runtime::Runtime::new().map_err(|e| Error::invalid(e.to_string()))?;
    runtime.block_on(async {
        let node = Node::open(dir)?;
        let token = fileos_node::token(dir)?;
        node.set_rendezvous(rendezvous);
        node.start_net(config)?;
        node.start_schedules();
        node.start_watches();
        let port = fileos_gateway::start(node.clone(), port, token).await?;
        fileos_node::write_gateway_addr(dir, Some(port))?;
        eprintln!(
            "node {}\ngateway http://fileos.localhost:{port}\n(stop with Ctrl-C)",
            node.key()
        );
        stopped().await;
        fileos_node::write_gateway_addr(dir, None)
    })
}
