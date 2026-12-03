// SPDX-License-Identifier: AGPL-3.0-only

//! `fileos identity`: the identity (a did:fileos DID) that this node is a
//! node of, its keys, names and rendezvous nodes.

use std::io::Read as _;
use std::path::Path;

use clap::Subcommand;
use fileos_core::Error;

use crate::client::{Client, enc, print};

#[derive(Subcommand)]
pub enum IdentityCommand {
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

pub fn run(command: Option<IdentityCommand>, dir: &Path) -> Result<(), Error> {
    let client = Client::new(dir)?;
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
