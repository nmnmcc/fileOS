// SPDX-License-Identifier: AGPL-3.0-only

//! `fileos fs`: files, by path.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use fileos_core::Error;

use crate::client::{Client, print, url_path};

#[derive(Subcommand)]
pub enum FsCommand {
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

pub fn run(command: FsCommand, dir: &Path) -> Result<(), Error> {
    let client = Client::new(dir)?;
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
