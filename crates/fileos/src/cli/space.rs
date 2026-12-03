// SPDX-License-Identifier: AGPL-3.0-only

//! `fileos space`: make spaces, mount them, give and take back access.

use std::path::Path;

use clap::Subcommand;
use fileos_core::Error;

use crate::client::{Client, enc, print, url_path};

#[derive(Subcommand)]
pub enum SpaceCommand {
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

pub fn run(command: SpaceCommand, dir: &Path) -> Result<(), Error> {
    let client = Client::new(dir)?;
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
