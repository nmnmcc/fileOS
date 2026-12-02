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

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use fileos_core::Error;
use fileos_node::{NetConfig, Node};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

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
        command: NodeCommand,
    },
    /// Files, by path.
    Fs {
        #[command(subcommand)]
        command: FsCommand,
    },
    /// Spaces: make them, mount them, give and take back access.
    Space {
        #[command(subcommand)]
        command: SpaceCommand,
    },
    /// The identity (a did:fileos DID) that this node is a node of. With no
    /// command, show it.
    #[command(visible_alias = "id")]
    Identity {
        #[command(subcommand)]
        command: Option<IdentityCommand>,
    },
    /// Apps: pack them, install them.
    App {
        #[command(subcommand)]
        command: AppCommand,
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

#[derive(Subcommand)]
enum NodeCommand {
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
    /// Connect to another node by its multiaddr.
    Connect { addr: String },
    /// Say if this node is always on, such as a VPS or a box at home. Nodes
    /// that are always on come first in the default lists of nodes for
    /// `change` and `schedule` events.
    AlwaysOn {
        #[arg(value_parser = ["yes", "no"])]
        on: String,
    },
}

#[derive(Subcommand)]
enum FsCommand {
    /// The names under a path.
    Ls {
        #[arg(default_value = "/")]
        path: String,
    },
    /// Print a file.
    Cat { path: String },
    /// Put a file. With no FILE, it reads standard input.
    Put { path: String, file: Option<PathBuf> },
    /// Add a line to the end of a file.
    Append { path: String, text: String },
    /// Take a file or mount away. Old versions stay in the history.
    Rm { path: String },
}

#[derive(Subcommand)]
enum SpaceCommand {
    /// Make a space and mount it at a path. Prints its ID.
    New { at: String },
    /// Mount a space from other nodes at a path.
    Mount { id: String, at: String },
    /// Give a node key, or a person (`did:fileos:…`, for all their nodes),
    /// permissions on a path: on the file there, or on every
    /// name under it. PERMISSIONS are exact names (files.read, access.give,
    /// and so on) or templates (read, read-write, manage, relay), with
    /// commas. Prints the ID of the grant.
    Grant {
        path: String,
        key: String,
        permissions: String,
    },
    /// The grants in the space that has a path.
    Grants {
        #[arg(default_value = "/")]
        path: String,
    },
    /// Take back a grant, by its ID, in the space that has a path. What was
    /// given on from it is taken back too.
    Take { path: String, id: String },
    /// Make a checkpoint of the space that has a path, and drop the entries
    /// before it.
    Checkpoint { path: String },
}

#[derive(Subcommand)]
enum IdentityCommand {
    /// Make a new identity. This node holds its keys and is its first node.
    New,
    /// Add a node to the identity. Only the node that holds the signing key can.
    AddNode { key: String },
    /// Take a node away from the identity.
    RemoveNode { key: String },
    /// Make a one-time link to add a passkey, which signs you in to the apps
    /// of this node. Open it on this machine within 10 minutes.
    Passkey,
    /// Join an identity, with the space ID that `fileos identity add-node` gave.
    Join { space: String },
    /// Add a rotation key (a did:key, for example of another device). A
    /// rotation key can change everything about the identity. Needs a
    /// rotation key and the signing key on this node.
    AddRotationKey {
        key: String,
        /// Put it first, with the highest priority. At a fork, the key with
        /// the higher priority wins.
        #[arg(long)]
        first: bool,
    },
    /// Take a rotation key out of the identity.
    RemoveRotationKey { key: String },
    /// Make a recovery key to keep on paper: 24 words. It becomes the
    /// rotation key with the highest priority. No device keeps it.
    NewRecoveryKey,
    /// Take back the identity with the 24 words of the recovery key, read
    /// from standard input. This node gets a new signing key and a new
    /// rotation key; all other rotation keys are taken out.
    Recover,
    /// Make a new signing key on this node, with its rotation key. The
    /// identity moves to a new identity space, and every node gets a new
    /// certificate. Use it when the old signing key is lost or stolen.
    NewSigningKey,
    /// Give the identity a domain name, such as alice.example. It prints
    /// the DNS record to make.
    AddName { domain: String },
    /// Take a domain name away from the identity.
    RemoveName { domain: String },
    /// Check a domain name: where DNS and the web point it, and if the DID
    /// points back.
    CheckName { domain: String },
    /// Find the nodes of an identity, and connect to them: by its DID, its
    /// link (with hints) or its domain name.
    Find { identity: String },
    /// Add a rendezvous node (a multiaddr) to the list of the identity.
    /// The nodes of the identity send their addresses there, and people who
    /// look for the identity ask there.
    AddRendezvous {
        addr: String,
        /// Put it first, for example for a node of yours with a public
        /// address.
        #[arg(long)]
        first: bool,
    },
    /// Take a rendezvous node out of the list, the one of the project too.
    RemoveRendezvous { addr: String },
}

#[derive(Subcommand)]
enum AppCommand {
    /// Install an app from an .app file (or an .app folder, while you make it).
    Install { app: PathBuf },
    /// Pack an .app folder into an .app file. Works with no running node.
    Pack {
        /// The .app folder.
        folder: PathBuf,
        /// The .app file to make. It must not be there yet.
        file: PathBuf,
    },
    /// Give an app permissions on a path. The app sees it at `/granted/<handle>`,
    /// or at NAME with --as; it never sees where it really is. Prints the
    /// path in the app's view.
    Grant {
        /// The ID in the app's manifest, such as `photos`.
        app: String,
        path: String,
        /// Exact names (files.read, …) or templates (read, read-write, manage).
        permissions: String,
        /// The name in the app's view. A mount there now is taken back first.
        #[arg(long = "as")]
        name: Option<String>,
    },
    /// What an app sees: the mounts in its view, and what each stands for.
    Grants { app: String },
    /// Take a mount away from an app's view, and take back its grant.
    Take { app: String, name: String },
    /// The requests of apps for access, waiting for you.
    Requests,
    /// Answer a request: give the app what it asked for, on the path you
    /// pick. It sees it at `/granted/<handle>`, never the path itself. For
    /// a share, give the ID of the app to send the file to.
    Answer {
        id: String,
        /// A path, or for a share, an app.
        path: String,
    },
    /// Say no to a request.
    Refuse { id: String },
    /// The ordered list of nodes that may handle one kind of event of an
    /// app: `fetch` (HTTP requests), `change` (files it watches) or
    /// `schedule`. The first online node in the list handles the event; the
    /// next one takes over when it does not. With NODE keys, set the list for
    /// every node of the person; with --default, use the default again; with
    /// neither, show the list.
    Nodes {
        /// The ID of the app, such as `photos`.
        app: String,
        /// fetch, change or schedule.
        kind: String,
        /// Node keys, in order.
        nodes: Vec<String>,
        /// Use the default list again.
        #[arg(long, conflicts_with = "nodes")]
        default: bool,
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

fn enc(text: &str) -> String {
    utf8_percent_encode(text, NON_ALPHANUMERIC).to_string()
}

/// A node path in a URL: each part encoded, the slashes kept.
fn url_path(path: &str) -> String {
    path.split('/').map(enc).collect::<Vec<_>>().join("/")
}

fn run(cli: Cli) -> Result<(), Error> {
    let dir = cli.dir;
    match cli.command {
        Command::Node { command } => node(command, &dir),
        Command::Fs { command } => fs(&Client::new(&dir)?, command),
        Command::Space { command } => space(&Client::new(&dir)?, command),
        Command::Identity { command } => identity(&Client::new(&dir)?, command, &dir),
        Command::Curl { args } => curl(&dir, args),
        Command::App {
            command: AppCommand::Pack { folder, file },
        } => {
            let data = fileos_node::pack_app(&folder)?;
            // Writes only the file that was asked for, and never over another one.
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&file)
                .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?;
            out.write_all(&data)
                .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?;
            println!("packed {} ({} bytes)", file.display(), data.len());
            Ok(())
        }
        Command::App {
            command:
                AppCommand::Grant {
                    app,
                    path,
                    permissions,
                    name,
                },
        } => {
            let mut url = format!(
                "/v0/apps/{}/view?path={}&permissions={}",
                enc(&app),
                enc(&path),
                enc(&permissions)
            );
            if let Some(name) = name {
                url.push_str(&format!("&as={}", enc(&name)));
            }
            print(&Client::new(&dir)?.call("POST", &url, &[])?)
        }
        Command::App {
            command: AppCommand::Grants { app },
        } => {
            print(&Client::new(&dir)?.call("GET", &format!("/v0/apps/{}/view", enc(&app)), &[])?)
        }
        Command::App {
            command: AppCommand::Take { app, name },
        } => Client::new(&dir)?
            .call(
                "DELETE",
                &format!("/v0/apps/{}/view?name={}", enc(&app), enc(&name)),
                &[],
            )
            .map(drop),
        Command::App {
            command: AppCommand::Requests,
        } => print(&Client::new(&dir)?.call("GET", "/v0/requests", &[])?),
        Command::App {
            command: AppCommand::Answer { id, path },
        } => print(&Client::new(&dir)?.call(
            "POST",
            &format!("/v0/requests/{}?path={}", enc(&id), enc(&path)),
            &[],
        )?),
        Command::App {
            command:
                AppCommand::Nodes {
                    app,
                    kind,
                    nodes,
                    default,
                },
        } => {
            let url = format!("/v0/apps/{}/nodes/{}", enc(&app), enc(&kind));
            let client = Client::new(&dir)?;
            if default {
                client.call("DELETE", &url, &[]).map(drop)
            } else if nodes.is_empty() {
                print(&client.call("GET", &url, &[])?)
            } else {
                client
                    .call("PUT", &url, nodes.join("\n").as_bytes())
                    .map(drop)
            }
        }
        Command::App {
            command: AppCommand::Refuse { id },
        } => Client::new(&dir)?
            .call("DELETE", &format!("/v0/requests/{}", enc(&id)), &[])
            .map(drop),
        Command::App {
            command: AppCommand::Install { app },
        } => {
            let app = std::fs::canonicalize(&app)
                .map_err(|e| Error::invalid(format!("{}: {e}", app.display())))?;
            let client = Client::new(&dir)?;
            let answer = client.call(
                "POST",
                &format!("/v0/install?dir={}", enc(&app.to_string_lossy())),
                &[],
            )?;
            let answer = String::from_utf8_lossy(&answer);
            let mut lines = answer.lines();
            let (key, id) = (
                lines.next().unwrap_or_default(),
                lines.next().unwrap_or_default(),
            );
            let port = client.addr.rsplit(':').next().unwrap_or_default();
            println!("installed\napp key {key}\nopen    http://{id}.localhost:{port}/");
            Ok(())
        }
    }
}

fn node(command: NodeCommand, dir: &Path) -> Result<(), Error> {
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

fn fs(client: &Client, command: FsCommand) -> Result<(), Error> {
    match command {
        FsCommand::Ls { path } => {
            print(&client.call("GET", &format!("/v0/fs{}?list", url_path(&path)), &[])?)
        }
        FsCommand::Cat { path } => client.call_into(
            "GET",
            &format!("/v0/fs{}", url_path(&path)),
            &[],
            &mut std::io::stdout().lock(),
        ),
        FsCommand::Put { path, file } => {
            let data = if let Some(file) = file {
                std::fs::read(&file)
                    .map_err(|e| Error::invalid(format!("{}: {e}", file.display())))?
            } else {
                let mut data = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut data)
                    .map_err(|e| Error::invalid(e.to_string()))?;
                data
            };
            client
                .call("PUT", &format!("/v0/fs{}", url_path(&path)), &data)
                .map(drop)
        }
        FsCommand::Append { path, text } => client
            .call(
                "POST",
                &format!("/v0/fs{}?append", url_path(&path)),
                format!("{text}\n").as_bytes(),
            )
            .map(drop),
        FsCommand::Rm { path } => client
            .call("DELETE", &format!("/v0/fs{}", url_path(&path)), &[])
            .map(drop),
    }
}

fn space(client: &Client, command: SpaceCommand) -> Result<(), Error> {
    match command {
        SpaceCommand::New { at } => {
            print(&client.call("POST", &format!("/v0/space?at={}", enc(&at)), &[])?)
        }
        SpaceCommand::Mount { id, at } => client
            .call(
                "POST",
                &format!("/v0/mount?id={}&at={}", enc(&id), enc(&at)),
                &[],
            )
            .map(drop),
        SpaceCommand::Grant {
            path,
            key,
            permissions,
        } => print(&client.call(
            "POST",
            &format!(
                "/v0/grants{}?to={}&permissions={}",
                url_path(&path),
                enc(&key),
                enc(&permissions)
            ),
            &[],
        )?),
        SpaceCommand::Grants { path } => {
            print(&client.call("GET", &format!("/v0/grants{}", url_path(&path)), &[])?)
        }
        SpaceCommand::Take { path, id } => client
            .call(
                "DELETE",
                &format!("/v0/grants{}?id={}", url_path(&path), enc(&id)),
                &[],
            )
            .map(drop),
        SpaceCommand::Checkpoint { path } => client
            .call("POST", &format!("/v0/checkpoint{}", url_path(&path)), &[])
            .map(drop),
    }
}

fn identity(client: &Client, command: Option<IdentityCommand>, dir: &Path) -> Result<(), Error> {
    let text = |data: Vec<u8>| String::from_utf8_lossy(&data).trim().to_string();
    match command {
        None => print(&client.call("GET", "/v0/id", &[])?),
        Some(IdentityCommand::New) => {
            let did = text(client.call("POST", "/v0/id/new", &[])?);
            println!(
                "identity {did}\nThis node holds the keys of the identity:\n  {}\n  {}\n\
                 Keep a copy of them in a safe place. With the rotation key you can \
                 change everything; without it, the identity cannot be changed.",
                dir.join("identity-rotation.key").display(),
                dir.join("identity-signing.key").display()
            );
            Ok(())
        }
        Some(IdentityCommand::AddNode { key }) => {
            let space =
                text(client.call("POST", &format!("/v0/id/node?key={}", enc(&key)), &[])?);
            println!("added node {key}\nOn that node, run: fileos identity join {space}");
            Ok(())
        }
        Some(IdentityCommand::RemoveNode { key }) => {
            client.call("DELETE", &format!("/v0/id/node?key={}", enc(&key)), &[])?;
            println!(
                "took away node {key}\nIts certificate is deleted and revoked: it is no \
                 longer a node of the identity in any space."
            );
            Ok(())
        }
        Some(IdentityCommand::Passkey) => {
            let code = text(client.call("POST", "/v0/auth/setup", &[])?);
            let port = client.addr.rsplit(':').next().unwrap_or_default();
            println!(
                "Open this link on this machine to add a passkey (it works once, for 10 \
                 minutes):\n  http://fileos.localhost:{port}/setup#{code}"
            );
            Ok(())
        }
        Some(IdentityCommand::Join { space }) => client
            .call("POST", &format!("/v0/id/join?space={}", enc(&space)), &[])
            .map(drop),
        Some(IdentityCommand::AddRotationKey { key, first }) => client
            .call(
                "POST",
                &format!(
                    "/v0/id/rotation?key={}&first={}",
                    enc(&key),
                    u8::from(first)
                ),
                &[],
            )
            .map(drop),
        Some(IdentityCommand::RemoveRotationKey { key }) => client
            .call("DELETE", &format!("/v0/id/rotation?key={}", enc(&key)), &[])
            .map(drop),
        Some(IdentityCommand::NewRecoveryKey) => {
            let words = text(client.call("POST", "/v0/id/recovery", &[])?);
            println!(
                "Write these 24 words on paper, in order, and keep them in a safe place:\n\n  \
                 {words}\n\nThey are a rotation key with the highest priority. With them, \
                 `fileos identity recover` takes back the identity, even when all other \
                 keys are lost or stolen. No device keeps them: fileOS cannot show them again."
            );
            Ok(())
        }
        Some(IdentityCommand::Recover) => {
            eprintln!("Type the 24 words of the recovery key, then Ctrl-D:");
            let mut words = String::new();
            std::io::stdin()
                .read_to_string(&mut words)
                .map_err(|e| Error::invalid(e.to_string()))?;
            let space = text(client.call("POST", "/v0/id/recover", words.as_bytes())?);
            println!(
                "took back the identity\nThis node holds a new signing key and a new rotation \
                 key. The new identity space is {space}; the other nodes move to it."
            );
            Ok(())
        }
        Some(IdentityCommand::NewSigningKey) => {
            let space = text(client.call("POST", "/v0/id/signing", &[])?);
            println!(
                "made a new signing key on this node\nThe new identity space is {space}; the \
                 other nodes move to it."
            );
            Ok(())
        }
        Some(IdentityCommand::AddName { domain }) => {
            let domain =
                text(client.call("POST", &format!("/v0/id/name?name={}", enc(&domain)), &[])?);
            let id = String::from_utf8_lossy(&client.call("GET", "/v0/id", &[])?).into_owned();
            let did = id
                .lines()
                .find_map(|l| l.strip_prefix("did"))
                .map_or_else(String::new, |d| d.trim().to_string());
            println!(
                "added the name {domain}\nNow make the domain point to the identity, with \
                 one of these:\n  a DNS TXT record at _fileos.{domain} with the text \
                 \"did={did}\"\n  a file at https://{domain}/.well-known/fileos-did with the \
                 text {did}\nThen check it with: fileos identity check-name {domain}"
            );
            Ok(())
        }
        Some(IdentityCommand::RemoveName { domain }) => client
            .call("DELETE", &format!("/v0/id/name?name={}", enc(&domain)), &[])
            .map(drop),
        Some(IdentityCommand::CheckName { domain }) => {
            print(&client.call("GET", &format!("/v0/id/name?name={}", enc(&domain)), &[])?)
        }
        Some(IdentityCommand::Find { identity }) => {
            print(&client.call("GET", &format!("/v0/id/find?q={}", enc(&identity)), &[])?)
        }
        Some(IdentityCommand::AddRendezvous { addr, first }) => client
            .call(
                "POST",
                &format!(
                    "/v0/id/rendezvous?addr={}&first={}",
                    enc(&addr),
                    u8::from(first)
                ),
                &[],
            )
            .map(drop),
        Some(IdentityCommand::RemoveRendezvous { addr }) => client
            .call(
                "DELETE",
                &format!("/v0/id/rendezvous?addr={}", enc(&addr)),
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

fn curl(dir: &Path, mut args: Vec<String>) -> Result<(), Error> {
    let config = dir.join("gateway.curl");
    let addr = std::fs::read_to_string(dir.join("gateway.addr"))
        .ok()
        .filter(|_| config.exists())
        .ok_or_else(|| {
            Error::invalid(format!(
                "no node is running for {}: start it with `fileos node run`",
                dir.display()
            ))
        })?;
    let port = addr.trim().rsplit(':').next().unwrap_or_default();
    if let Some(last) = args.last_mut()
        && last.starts_with('/')
    {
        *last = format!("http://fileos.localhost:{port}{last}");
    }
    let status = std::process::Command::new("curl")
        .arg("--config")
        .arg(&config)
        .args(&args)
        .status()
        .map_err(|e| Error::invalid(format!("fileos curl needs curl: {e}")))?;
    std::process::exit(status.code().unwrap_or(1));
}

fn print(data: &[u8]) -> Result<(), Error> {
    std::io::stdout()
        .write_all(data)
        .map_err(|e| Error::invalid(e.to_string()))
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

/// A small HTTP/1.1 client for the gateway on this machine.
struct Client {
    addr: String,
    token: String,
}

impl Client {
    fn new(dir: &Path) -> Result<Self, Error> {
        let addr = std::fs::read_to_string(dir.join("gateway.addr")).map_err(|e| {
            Error::invalid(format!(
                "no node is running for {} ({e}): start it with `fileos node run`",
                dir.display()
            ))
        })?;
        Ok(Self {
            addr: addr.trim().to_string(),
            token: fileos_node::token(dir)?,
        })
    }

    fn call(&self, method: &str, target: &str, body: &[u8]) -> Result<Vec<u8>, Error> {
        let mut response = Vec::new();
        self.call_into(method, target, body, &mut response)?;
        Ok(response)
    }

    fn call_into(
        &self,
        method: &str,
        target: &str,
        body: &[u8],
        out: &mut dyn std::io::Write,
    ) -> Result<(), Error> {
        let io = |e: std::io::Error| Error::from(e).context(format_args!("gateway {}", self.addr));
        let mut stream = TcpStream::connect(&self.addr).map_err(io)?;
        let head = format!(
            "{method} {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            self.token,
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body))
            .map_err(io)?;
        let mut response = BufReader::new(stream);
        let mut line = String::new();
        response.read_line(&mut line).map_err(io)?;
        let broken = || Error::internal("a broken answer from the node".into());
        let status = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(broken)?;
        let mut length = None;
        loop {
            line.clear();
            if response.read_line(&mut line).map_err(io)? == 0 {
                return Err(broken());
            }
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = Some(
                    value
                        .trim()
                        .parse::<u64>()
                        .map_err(|e| broken().with_source(e))?,
                );
            }
        }
        if status == 200 {
            let read = if let Some(length) = length {
                std::io::copy(&mut response.take(length), out).map_err(io)?
            } else {
                std::io::copy(&mut response, out).map_err(io)?
            };
            if length.is_some_and(|length| length != read) {
                return Err(broken());
            }
            Ok(())
        } else {
            let mut message = String::new();
            response.read_to_string(&mut message).map_err(io)?;
            Err(Error::invalid(message.trim().to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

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
