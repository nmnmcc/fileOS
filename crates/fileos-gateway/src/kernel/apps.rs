// SPDX-License-Identifier: AGPL-3.0-only

//! Apps: install them, say what they see and where their events run, and
//! answer their requests for access.
//!
//! | Request                                           | What it does                         |
//! | ------------------------------------------------- | ------------------------------------ |
//! | `POST /v0/install?dir=<dir>`                      | Install an app from a directory      |
//! | `GET /v0/apps/<app>/view`                         | The mounts in an app's view          |
//! | `POST /v0/apps/<app>/view?path=&permissions=&as=` | Give an app a path, in its view      |
//! | `DELETE /v0/apps/<app>/view?name=<name>`          | Take a mount away from an app's view |
//! | `GET /v0/apps/<app>/nodes/<kind>`                 | The list of nodes for an event       |
//! | `PUT /v0/apps/<app>/nodes/<kind>`                 | Set it: node keys, one a line        |
//! | `DELETE /v0/apps/<app>/nodes/<kind>`              | Use the default list again           |
//! | `GET /v0/requests`                                | Requests of apps for access          |
//! | `POST /v0/requests/<id>?path=<path>`              | Answer a request with a path         |
//! | `DELETE /v0/requests/<id>`                        | Say no to a request                  |

use std::path::PathBuf;

use fileos_node::{EventKind, Node, parse_permissions};
use hyper::Method;

use super::{Answer, Call, not_allowed, ok};

pub fn route(node: &Node, call: &Call<'_>) -> Answer {
    let (method, path) = (call.method, call.path);
    if let Some(app) = path
        .strip_prefix("/v0/apps/")
        .and_then(|p| p.strip_suffix("/view"))
    {
        return match *method {
            Method::GET => ok(node
                .app_view(app)
                .into_iter()
                .map(|v| format!("/{}\t{} {:?}\n", v.name, v.space, v.prefix))
                .collect()),
            Method::POST => {
                let at = node.app_grant(
                    app,
                    &call.arg("path")?,
                    &parse_permissions(&call.arg("permissions")?)?,
                    call.query.get("as").map(String::as_str),
                )?;
                ok(format!("{at}\n"))
            }
            Method::DELETE => node
                .app_take(app, &call.arg("name")?)
                .and_then(|()| ok(String::new())),
            _ => not_allowed(),
        };
    }
    if let Some(rest) = path.strip_prefix("/v0/apps/")
        && let Some((app, kind)) = rest.split_once("/nodes/")
    {
        let kind: EventKind = kind.parse()?;
        return match *method {
            Method::GET => {
                let (list, set) = node.event_nodes(app, kind);
                let mut out = fileos_node::node_list_text(&list);
                if !set {
                    out.push_str("(the default)\n");
                }
                ok(out)
            }
            Method::PUT => {
                let list = fileos_node::parse_node_list(call.text()?)?;
                node.set_event_nodes(app, kind, Some(&list))
                    .and_then(|()| ok(String::new()))
            }
            Method::DELETE => node
                .set_event_nodes(app, kind, None)
                .and_then(|()| ok(String::new())),
            _ => not_allowed(),
        };
    }
    if path == "/v0/requests" {
        return ok(node
            .requests()
            .into_iter()
            .map(|r| format!("{}\t{}\t{}\t{}\n", r.id, r.app, r.permissions, r.purpose))
            .collect());
    }
    if let Some(id) = path.strip_prefix("/v0/requests/") {
        return match *method {
            Method::POST => ok(format!("{}\n", node.answer(id, &call.arg("path")?)?)),
            Method::DELETE => node.refuse(id).and_then(|()| ok(String::new())),
            _ => not_allowed(),
        };
    }
    match (method, path) {
        (&Method::POST, "/v0/install") => {
            let app = node.install(&PathBuf::from(call.arg("dir")?))?;
            ok(format!("{}\n{}\n", app.key, app.id))
        }
        _ => Ok(None),
    }
}
