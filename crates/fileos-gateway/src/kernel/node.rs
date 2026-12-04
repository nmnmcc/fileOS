// SPDX-License-Identifier: AGPL-3.0-only

//! This node: what it does, and its connections to others.
//!
//! | Request                                     | What it does                                   |
//! | ------------------------------------------- | ---------------------------------------------- |
//! | `GET /v0/status`                            | The status, as text                            |
//! | `POST /v0/dial`                             | Connect to a multiaddr with `/p2p/` (the body) |
//! | `PUT /v0/always-on`, `DELETE /v0/always-on` | Say if this node is always on                  |

use fileos_node::Node;
use hyper::Method;

use super::{Answer, Call, not_allowed, ok};

pub fn route(node: &Node, call: &Call<'_>) -> Answer {
    if call.path == "/v0/always-on" {
        return match *call.method {
            Method::PUT => node.set_always_on(true).and_then(|()| ok(String::new())),
            Method::DELETE => node.set_always_on(false).and_then(|()| ok(String::new())),
            _ => not_allowed(),
        };
    }
    match (call.method, call.path) {
        (&Method::GET, "/v0/status") => ok(node.status().to_string()),
        (&Method::POST, "/v0/dial") => {
            node.dial(call.text()?.trim())?;
            ok(String::new())
        }
        _ => Ok(None),
    }
}
