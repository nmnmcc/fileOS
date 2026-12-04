// SPDX-License-Identifier: AGPL-3.0-only

//! Files, by path.
//!
//! | Request                     | What it does                        |
//! | --------------------------- | ----------------------------------- |
//! | `GET /v0/fs/<path>`         | Read a file                         |
//! | `GET /v0/fs/<path>?list`    | The names under a path, one a line  |
//! | `PUT /v0/fs/<path>`         | Put a file                          |
//! | `POST /v0/fs/<path>?append` | Add to the end of a file            |
//! | `DELETE /v0/fs/<path>`      | Delete a file, or take a mount away |

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use fileos_core::Error;
use fileos_node::Node;
use http_body_util::BodyExt as _;
use hyper::body::Frame;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Response};
use tokio::sync::mpsc;

use super::{Answer, Call, not_allowed, ok};
use crate::{BodyError, Reply};

pub fn route(node: &Node, call: &Call<'_>) -> Answer {
    let Some(fs_path) = call.path.strip_prefix("/v0/fs") else {
        return Ok(None);
    };
    let fs_path = if fs_path.is_empty() { "/" } else { fs_path };
    match *call.method {
        Method::GET if call.query.contains_key("list") => ok(node.list(fs_path)?.join("\n") + "\n"),
        Method::GET => read_file(node, fs_path).map(Some),
        Method::PUT => node
            .put(fs_path, call.body)
            .and_then(|()| ok(String::new())),
        Method::POST if call.query.contains_key("append") => node
            .append(fs_path, call.body)
            .and_then(|()| ok(String::new())),
        Method::DELETE => node.delete(fs_path).and_then(|()| ok(String::new())),
        _ => not_allowed(),
    }
}

struct FileBody(mpsc::Receiver<Result<Frame<Bytes>, BodyError>>);

impl hyper::body::Body for FileBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        self.get_mut().0.poll_recv(cx)
    }
}

fn read_file(node: &Node, path: &str) -> Result<Reply, Error> {
    let file = node.open_file(path)?;
    let len = file.len();
    // The reader can stay at most two chunks ahead of the connection.
    let (send, recv) = mpsc::channel(2);
    tokio::task::spawn_blocking(move || {
        let result =
            file.read(|chunk| send.blocking_send(Ok(Frame::data(Bytes::from(chunk)))).ok());
        if let Err(error) = result {
            let _ = send.blocking_send(Err(Box::new(error) as BodyError));
        }
    });
    let mut response = Response::new(FileBody(recv).boxed_unsync());
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    Ok(response)
}
