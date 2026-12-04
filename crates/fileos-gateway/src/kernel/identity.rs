// SPDX-License-Identifier: AGPL-3.0-only

//! The identity that this node is a node of: its nodes, keys, names and
//! rendezvous nodes, and the passkeys that sign people in.
//!
//! | Request                                      | What it does                      |
//! | -------------------------------------------- | --------------------------------- |
//! | `GET /v0/id`                                 | The identity, as text             |
//! | `POST /v0/id/new`                            | Make a new identity               |
//! | `POST /v0/id/node?key=`, `DELETE`            | Add a node, or take it away       |
//! | `POST /v0/id/join?space=<id>`                | Join an identity                  |
//! | `POST /v0/id/rotation?key=&first=`, `DELETE` | Add a rotation key, or take it out |
//! | `POST /v0/id/recovery`                       | Make a recovery key               |
//! | `POST /v0/id/recover`                        | Take back the identity (the body) |
//! | `POST /v0/id/signing`                        | Make a new signing key            |
//! | `POST /v0/id/name?name=`, `DELETE`, `GET`    | Add, take away or check a name    |
//! | `GET /v0/id/find?q=<identity>`               | Find the nodes of an identity     |
//! | `POST /v0/id/rendezvous?addr=&first=`, `DELETE` | Add a rendezvous node, or take it out |
//! | `POST /v0/auth/setup`                        | A link to add a passkey (one use) |

use fileos_node::{Node, parse_key};
use hyper::Method;

use super::{Answer, Call, ok};
use crate::signin;

pub fn route(node: &Node, call: &Call<'_>) -> Answer {
    let query = call.query;
    match (call.method, call.path) {
        (&Method::GET, "/v0/id") => ok(node.identity().map_or_else(
            || "no identity: make one with `fileos identity new`, or join one with `fileos identity join`\n".into(),
            |id| id.to_string(),
        )),
        (&Method::POST, "/v0/id/new") => ok(format!("{}\n", node.identity_new()?)),
        (&Method::POST, "/v0/id/node") => ok(format!(
            "{}\n",
            node.identity_add_node(call.arg("key")?.parse()?)?
        )),
        (&Method::DELETE, "/v0/id/node") => {
            node.identity_remove_node(call.arg("key")?.parse()?)?;
            ok(String::new())
        }
        (&Method::POST, "/v0/id/rotation") => {
            let first = query.get("first").is_some_and(|v| v == "1");
            node.identity_add_rotation_key(parse_key(&call.arg("key")?)?, first)?;
            ok(String::new())
        }
        (&Method::DELETE, "/v0/id/rotation") => {
            node.identity_remove_rotation_key(parse_key(&call.arg("key")?)?)?;
            ok(String::new())
        }
        (&Method::POST, "/v0/id/recovery") => ok(format!("{}\n", node.identity_new_recovery_key()?)),
        (&Method::POST, "/v0/id/recover") => {
            ok(format!("{}\n", node.identity_recover(call.text()?)?))
        }
        (&Method::POST, "/v0/id/signing") => ok(format!("{}\n", node.identity_new_signing_key()?)),
        (&Method::POST, "/v0/id/name") => ok(format!("{}\n", node.identity_add_name(&call.arg("name")?)?)),
        (&Method::DELETE, "/v0/id/name") => {
            node.identity_remove_name(&call.arg("name")?)?;
            ok(String::new())
        }
        (&Method::GET, "/v0/id/name") => ok(node.identity_check_name(&call.arg("name")?)?.to_string()),
        (&Method::GET, "/v0/id/find") => ok(node.identity_find(&call.arg("q")?)?.to_string()),
        (&Method::POST, "/v0/id/rendezvous") => {
            let first = query.get("first").is_some_and(|v| v == "1");
            node.identity_add_rendezvous(&call.arg("addr")?, first)?;
            ok(String::new())
        }
        (&Method::DELETE, "/v0/id/rendezvous") => {
            node.identity_remove_rendezvous(&call.arg("addr")?)?;
            ok(String::new())
        }
        (&Method::POST, "/v0/id/join") => {
            node.identity_join(call.arg("space")?.parse()?)?;
            ok(String::new())
        }
        (&Method::POST, "/v0/auth/setup") => {
            let code = node.sign_in(|a| Ok(a.setup_code(signin::now())))?;
            ok(format!("{code}\n"))
        }
        _ => Ok(None),
    }
}
