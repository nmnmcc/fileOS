// SPDX-License-Identifier: AGPL-3.0-only

//! `fileos app`: pack apps, install them, and say what they may see.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use fileos_core::Error;

use crate::client::{Client, enc, print};

#[derive(Subcommand)]
pub enum AppCommand {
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

pub fn run(command: AppCommand, dir: &Path) -> Result<(), Error> {
    match command {
        AppCommand::Pack { folder, file } => {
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
        AppCommand::Grant {
            app,
            path,
            permissions,
            name,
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
            print(&Client::new(dir)?.call("POST", &url, &[])?)
        }
        AppCommand::Grants { app } => {
            print(&Client::new(dir)?.call("GET", &format!("/v0/apps/{}/view", enc(&app)), &[])?)
        }
        AppCommand::Take { app, name } => Client::new(dir)?
            .call(
                "DELETE",
                &format!("/v0/apps/{}/view?name={}", enc(&app), enc(&name)),
                &[],
            )
            .map(drop),
        AppCommand::Requests => print(&Client::new(dir)?.call("GET", "/v0/requests", &[])?),
        AppCommand::Answer { id, path } => print(&Client::new(dir)?.call(
            "POST",
            &format!("/v0/requests/{}?path={}", enc(&id), enc(&path)),
            &[],
        )?),
        AppCommand::Nodes {
            app,
            kind,
            nodes,
            default,
        } => {
            let url = format!("/v0/apps/{}/nodes/{}", enc(&app), enc(&kind));
            let client = Client::new(dir)?;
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
        AppCommand::Refuse { id } => Client::new(dir)?
            .call("DELETE", &format!("/v0/requests/{}", enc(&id)), &[])
            .map(drop),
        AppCommand::Install { app } => {
            let app = std::fs::canonicalize(&app)
                .map_err(|e| Error::invalid(format!("{}: {e}", app.display())))?;
            let client = Client::new(dir)?;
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
