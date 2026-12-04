// SPDX-License-Identifier: AGPL-3.0-only

//! This node: what it does, and its connections to others.
//!
//! | Request           | What it does                                   |
//! | ----------------- | ---------------------------------------------- |
//! | `GET /v0/status`  | The status, as text                            |
//! | `POST /v0/dial`   | Connect to a multiaddr with `/p2p/` (the body) |

use fileos_node::Node;
use hyper::Method;

use super::{Answer, Call, ok};

pub fn route(node: &Node, call: &Call<'_>) -> Answer {
    match (call.method, call.path) {
        (&Method::GET, "/v0/status") => ok(node.status().to_string()),
        (&Method::POST, "/v0/dial") => {
            node.dial(call.text()?.trim())?;
            ok(String::new())
        }
        _ => Ok(None),
    }
}
