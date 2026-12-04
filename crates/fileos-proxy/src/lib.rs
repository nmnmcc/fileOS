// SPDX-License-Identifier: AGPL-3.0-only

//! The reverse proxy for outside services, on the authority.
//!
//! An outside service is a program the admin already runs at home, such
//! as Immich at `http://127.0.0.1:2283`. People open it in fileos.app at
//! its own origin, `https://<name>--<family>.<app domain>`. The Service
//! Worker of that origin sends each request over the WebRTC line to the
//! authority, and this crate sends it on to the service and the answer
//! back. See the design page "Self-hosting: the authority, access and
//! accounts" (`dev/selfhost`).
//!
//! **Nothing is rewritten.** No HTML, JS or CSS is changed, and no
//! `Location`, `Content-Location`, CSP or `X-Frame-Options` header. The
//! service has its fileOS origin set as its public address, and the proxy
//! sets `Host` and `X-Forwarded-*` as Caddy does. The only change ever
//! made to a page is the WebSocket switch of a service ([`shim`]), and it
//! is off by default.
//!
//! - [`service`]: the table of services. Where a request goes comes only
//!   from the table, never from the request.
//! - [`headers`]: the header rules both ways (sans-IO).
//! - [`jar`]: the cookie jars, one for each session family and service
//!   (sans-IO).
//! - [`forward`]: the streamed forward over hyper's HTTP/1.1 client.
//! - [`shim`]: the WebSocket switch.
//!
//! Only `http` services for now. WebSocket frames on the line, and the
//! bridge to the service's WebSocket, come later.

pub mod forward;
pub mod headers;
pub mod jar;
pub mod service;
pub mod shim;

pub use forward::{Body, BoxError, Error, Forwarded, Limits, Proxy};
pub use headers::{Session, Visible};
pub use jar::{Caps, CookieChange, Family, Jars, ScriptCookie};
pub use service::{Auth, HeaderNames, Ident, Service, Services};
