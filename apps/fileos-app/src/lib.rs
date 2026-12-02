// SPDX-License-Identifier: MIT OR Apache-2.0

//! The SDK for fileOS apps.
//!
//! An app is an HTTP server: it implements
//! `app::exports::wasi::http::incoming_handler::Guest`, calls [`http::serve`]
//! from it, and calls [`app::export_app!`]. The interfaces are in
//! `wit/fileos.wit`.
//!
//! Build an app for `wasm32-wasip2`. Then the standard library works on the
//! app's view through `wasi:filesystem`: `std::fs::read("/photos/a.jpg")`
//! reads a file, and the kernel checks every call. A file that is written
//! gets its new version when it is closed or synced. Files under `/cache`
//! are cache files: on this node only, and the kernel may delete them.
//!
//! Watches send their changes over HTTP; [`watch::parse`] reads them.

/// Bindings for the `app` world.
#[expect(
    clippy::same_length_and_capacity,
    reason = "wit-bindgen wraps buffers passed in by the host"
)]
pub mod app {
    wit_bindgen::generate!({
        path: "../../wit",
        world: "app",
        // The WASI types that `wasi:http` uses come with these bindings.
        generate_all,
        pub_export_macro: true,
        export_macro_name: "export_app",
        default_bindings_module: "fileos_app::app",
    });
}

/// HTTP for apps, on top of `wasi:http`.
///
/// The kernel gives an app the requests for its own origin. Implement
/// `incoming_handler::Guest` for the app and call [`http::serve`] from it,
/// with a function that makes a [`http::Response`] from a [`http::Request`]:
///
/// ```ignore
/// use fileos_app::app::exports::wasi::http::incoming_handler::Guest as Http;
/// use fileos_app::app::wasi::http::types::{IncomingRequest, ResponseOutparam};
///
/// impl Http for MyApp {
///     fn handle(request: IncomingRequest, out: ResponseOutparam) {
///         fileos_app::http::serve(request, out, |req| {
///             fileos_app::http::Response::text(200, format!("hello, {:?}", req.user()))
///         });
///     }
/// }
/// ```
pub mod http {
    use crate::app::wasi::http::types::{
        Fields, IncomingBody, IncomingRequest, Method, OutgoingBody, OutgoingResponse,
        ResponseOutparam,
    };
    use crate::app::wasi::io::streams::StreamError;

    /// The most bytes of a request body that [`serve`] reads.
    pub const MAX_BODY: usize = 64 << 20;

    /// An HTTP request, with all of its body.
    #[derive(Clone, Debug, Default)]
    pub struct Request {
        /// `GET`, `POST` and so on.
        pub method: String,
        /// The path and the query, for example `/photos?page=2`.
        pub path: String,
        /// The headers, with names in lowercase.
        pub headers: Vec<(String, Vec<u8>)>,
        pub body: Vec<u8>,
    }

    impl Request {
        /// The first header with this name, as text.
        #[must_use]
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .and_then(|(_, v)| std::str::from_utf8(v).ok())
        }

        /// The person who made the request, as the kernel says: their DID.
        /// `None` when no one is signed in.
        #[must_use]
        pub fn user(&self) -> Option<&str> {
            self.header("fileos-user")
        }
    }

    /// An HTTP response.
    #[derive(Clone, Debug)]
    pub struct Response {
        pub status: u16,
        pub headers: Vec<(String, Vec<u8>)>,
        pub body: Vec<u8>,
    }

    impl Response {
        /// A response with a body of this content type.
        #[must_use]
        pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
            Self {
                status,
                headers: vec![("content-type".into(), content_type.as_bytes().to_vec())],
                body: body.into(),
            }
        }

        /// A response with plain text.
        #[must_use]
        pub fn text(status: u16, body: impl Into<String>) -> Self {
            Self::new(status, "text/plain; charset=utf-8", body.into())
        }

        /// A response with HTML.
        #[must_use]
        pub fn html(status: u16, body: impl Into<String>) -> Self {
            Self::new(status, "text/html; charset=utf-8", body.into())
        }
    }

    fn method(method: &Method) -> String {
        match method {
            Method::Get => "GET".into(),
            Method::Head => "HEAD".into(),
            Method::Post => "POST".into(),
            Method::Put => "PUT".into(),
            Method::Delete => "DELETE".into(),
            Method::Connect => "CONNECT".into(),
            Method::Options => "OPTIONS".into(),
            Method::Trace => "TRACE".into(),
            Method::Patch => "PATCH".into(),
            Method::Other(other) => other.clone(),
        }
    }

    fn read_body(request: &IncomingRequest) -> Option<Vec<u8>> {
        let body = request.consume().ok()?;
        let mut data = Vec::new();
        {
            let stream = body.stream().ok()?;
            loop {
                match stream.blocking_read(64 * 1024) {
                    Ok(chunk) => {
                        if data.len() + chunk.len() > MAX_BODY {
                            return None;
                        }
                        data.extend_from_slice(&chunk);
                    }
                    Err(StreamError::Closed) => break,
                    Err(StreamError::LastOperationFailed(_)) => return None,
                }
            }
        }
        IncomingBody::finish(body);
        Some(data)
    }

    /// Reads the request, calls `handle`, and sends its response.
    pub fn serve(
        request: IncomingRequest,
        out: ResponseOutparam,
        handle: impl FnOnce(&Request) -> Response,
    ) {
        let Some(body) = read_body(&request) else {
            send(
                out,
                &Response::text(400, "the request body could not be read\n"),
            );
            return;
        };
        let req = Request {
            method: method(&request.method()),
            path: request.path_with_query().unwrap_or_else(|| "/".into()),
            headers: request.headers().entries(),
            body,
        };
        drop(request);
        send(out, &handle(&req));
    }

    fn send(out: ResponseOutparam, response: &Response) {
        let Ok(headers) = Fields::from_list(&response.headers) else {
            send(out, &Response::text(500, "the app gave a bad header\n"));
            return;
        };
        let outgoing = OutgoingResponse::new(headers);
        if outgoing.set_status_code(response.status).is_err() {
            send(out, &Response::text(500, "the app gave a bad status\n"));
            return;
        }
        let Ok(body) = outgoing.body() else { return };
        ResponseOutparam::set(out, Ok(outgoing));
        if let Ok(stream) = body.write() {
            for chunk in response.body.chunks(4096) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    break;
                }
            }
        }
        let _ = OutgoingBody::finish(body, None);
    }
}

/// The changes that a watch sends (`[[watch]]` in the manifest).
///
/// The kernel sends them to the app's own `wasi:http` handler, as
/// `POST /.well-known/fileos/watch/<name>`, in batches. Answer with a status
/// below 400 when they are done: then the position moves on. With another
/// status, the same changes come again later.
///
/// ```ignore
/// fn route(req: &Request) -> Response {
///     if let Some(batch) = fileos_app::watch::parse(req) {
///         for change in &batch.changes {
///             // change.path, change.kind, change.meta, change.content
///         }
///         return Response::text(200, "done\n");
///     }
///     // ...
/// }
/// ```
pub mod watch {
    use crate::http::Request;

    /// Where the kernel sends the changes of a watch.
    pub const PATH: &str = "/.well-known/fileos/watch/";

    /// What happened to a path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Kind {
        Made,
        Changed,
        Deleted,
    }

    /// What the kernel knows of the newest version of a file
    /// (`include = "meta"` or `"content"`).
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Meta {
        /// The size in bytes.
        pub size: u64,
        /// The ID of the version. It changes with every new version.
        pub version: String,
        /// The key that wrote it.
        pub author: String,
        /// When, in milliseconds since 1970.
        pub time: u64,
    }

    /// One change.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Change {
        /// The path in the app's view.
        pub path: String,
        pub kind: Kind,
        /// With `include = "meta"` or `"content"`, when the file is there.
        pub meta: Option<Meta>,
        /// With `include = "content"`: the bytes of the file.
        pub content: Option<Vec<u8>>,
        /// With `include = "content"`: true when the file is larger than
        /// the `limit` of the watch, so it came without its content.
        pub too_large: bool,
    }

    /// One call of a watch.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Batch {
        /// The name of the watch.
        pub name: String,
        /// The position after these changes.
        pub position: String,
        pub changes: Vec<Change>,
    }

    /// The changes in a request, when it is a call of a watch from the
    /// kernel. `None` for every other request.
    #[must_use]
    pub fn parse(req: &Request) -> Option<Batch> {
        if req.method != "POST" || req.header("fileos-event") != Some("watch") {
            return None;
        }
        let name = req.path.strip_prefix(PATH)?.to_string();
        let boundary = req
            .header("content-type")?
            .split(';')
            .find_map(|p| p.trim().strip_prefix("boundary="))?;
        let changes = parts(&req.body, boundary)?
            .into_iter()
            .map(|(head, body)| change(head, body))
            .collect::<Option<Vec<_>>>()?;
        Some(Batch {
            name,
            position: req.header("fileos-position").unwrap_or_default().into(),
            changes,
        })
    }

    fn find(data: &[u8], what: &[u8]) -> Option<usize> {
        data.windows(what.len()).position(|w| w == what)
    }

    /// The parts of a `multipart/mixed` body: their headers, as text, and
    /// their bodies.
    fn parts<'a>(body: &'a [u8], boundary: &str) -> Option<Vec<(&'a str, &'a [u8])>> {
        let first = format!("--{boundary}");
        let next = format!("\r\n--{boundary}");
        let mut rest = body.strip_prefix(first.as_bytes())?;
        let mut out = Vec::new();
        loop {
            if rest.starts_with(b"--") {
                return Some(out);
            }
            rest = rest.strip_prefix(b"\r\n")?;
            let end = find(rest, next.as_bytes())?;
            let part = &rest[..end];
            let split = find(part, b"\r\n\r\n")?;
            let head = std::str::from_utf8(&part[..split]).ok()?;
            out.push((head, &part[split + 4..]));
            rest = &rest[end + next.len()..];
        }
    }

    fn change(head: &str, body: &[u8]) -> Option<Change> {
        let header = |name: &str| {
            head.split("\r\n").find_map(|line| {
                let (n, v) = line.split_once(':')?;
                n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
            })
        };
        let kind = match header("fileos-change")? {
            "made" => Kind::Made,
            "changed" => Kind::Changed,
            "deleted" => Kind::Deleted,
            _ => return None,
        };
        let meta = header("fileos-version").map(|version| Meta {
            size: header("fileos-size")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            version: version.into(),
            author: header("fileos-author").unwrap_or_default().into(),
            time: header("fileos-time")
                .and_then(|t| t.parse().ok())
                .unwrap_or(0),
        });
        let content = header("fileos-content");
        Some(Change {
            path: unescape(header("fileos-path")?),
            kind,
            meta,
            content: (content == Some("yes")).then(|| body.to_vec()),
            too_large: content == Some("too-large"),
        })
    }

    /// A path with `%` escapes, as text.
    fn unescape(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let hex = (bytes[i] == b'%')
                .then(|| bytes.get(i + 1..i + 3))
                .flatten()
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(byte) = hex {
                out.push(byte);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[cfg(test)]
    mod tests {
        use super::{Kind, parse};
        use crate::http::Request;

        #[test]
        fn a_batch_is_read() {
            let body = "--B\r\nfileos-path: /photos/a%20b.png\r\nfileos-change: made\r\n\
                        fileos-size: 3\r\nfileos-version: v1\r\nfileos-author: k\r\nfileos-time: 7\r\n\
                        fileos-content: yes\r\ncontent-length: 3\r\n\r\na\r\n\r\n\
                        --B\r\nfileos-path: /photos/old.png\r\nfileos-change: deleted\r\n\r\n\r\n\
                        --B--\r\n";
            let req = Request {
                method: "POST".into(),
                path: "/.well-known/fileos/watch/photos".into(),
                headers: vec![
                    ("fileos-event".into(), b"watch".to_vec()),
                    ("fileos-position".into(), b"p1".to_vec()),
                    (
                        "content-type".into(),
                        b"multipart/mixed; boundary=B".to_vec(),
                    ),
                ],
                body: body.as_bytes().to_vec(),
            };
            let batch = parse(&req).unwrap();
            assert_eq!(
                (batch.name.as_str(), batch.position.as_str()),
                ("photos", "p1")
            );
            assert_eq!(batch.changes.len(), 2);
            let a = &batch.changes[0];
            assert_eq!((a.path.as_str(), a.kind), ("/photos/a b.png", Kind::Made));
            assert_eq!(a.meta.as_ref().unwrap().size, 3);
            assert_eq!(a.content.as_deref(), Some(&b"a\r\n"[..]));
            assert_eq!(batch.changes[1].kind, Kind::Deleted);
            assert_eq!(batch.changes[1].content, None);
            // Not from the kernel: no batch.
            let mut other = req;
            other.headers.remove(0);
            assert!(parse(&other).is_none());
        }
    }
}
