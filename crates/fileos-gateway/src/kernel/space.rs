// SPDX-License-Identifier: AGPL-3.0-only

//! Spaces: make them, mount them, give and take back access.
//!
//! | Request                                        | What it does                          |
//! | ---------------------------------------------- | ------------------------------------- |
//! | `POST /v0/space?at=<path>`                     | Make a space and mount it             |
//! | `POST /v0/mount?id=<id>&at=<path>`             | Mount a space from other nodes        |
//! | `GET /v0/grants/<path>`                        | The grants in the space of a path     |
//! | `POST /v0/grants/<path>?to=<key>&permissions=` | Give permissions; prints the grant ID |
//! | `DELETE /v0/grants/<path>?id=<grant>`          | Take back a grant                     |
//! | `POST /v0/checkpoint/<path>`                   | Checkpoint and compact a space        |

use fileos_node::{Node, parse_grant, parse_permissions, parse_principal};
use hyper::Method;

use super::{Answer, Call, not_allowed, ok};

pub fn route(node: &Node, call: &Call<'_>) -> Answer {
    if let Some(at) = call.path.strip_prefix("/v0/grants") {
        let at = if at.is_empty() { "/" } else { at };
        return match *call.method {
            Method::GET => ok(node.grants(at).into_iter().map(|l| l + "\n").collect()),
            Method::POST => {
                let to = parse_principal(&call.arg("to")?)?;
                let id = node.grant_to(at, to, &parse_permissions(&call.arg("permissions")?)?)?;
                ok(format!("{id}\n"))
            }
            Method::DELETE => node
                .take(at, parse_grant(&call.arg("id")?)?)
                .and_then(|()| ok(String::new())),
            _ => not_allowed(),
        };
    }
    if let Some(at) = call.path.strip_prefix("/v0/checkpoint") {
        let at = if at.is_empty() { "/" } else { at };
        return node.checkpoint(at).and_then(|()| ok(String::new()));
    }
    match (call.method, call.path) {
        (&Method::POST, "/v0/space") => ok(format!("{}\n", node.create(&call.arg("at")?)?)),
        (&Method::POST, "/v0/mount") => {
            node.mount(call.arg("id")?.parse()?, &call.arg("at")?)?;
            ok(String::new())
        }
        _ => Ok(None),
    }
}
