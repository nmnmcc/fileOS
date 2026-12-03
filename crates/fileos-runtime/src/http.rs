// SPDX-License-Identifier: AGPL-3.0-only

//! Apps as HTTP servers, with `wasi:http`.

use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use fileos_core::Error;
use http_body_util::BodyExt as _;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use wasmtime::Store;
use wasmtime::component::{Linker, Resource};
use wasmtime_wasi_http::WasiHttpView as _;
use wasmtime_wasi_http::p2::bindings::ProxyPre;
use wasmtime_wasi_http::p2::bindings::http::types::Scheme;
use wasmtime_wasi_http::p2::body::HyperOutgoingBody;
use wasmtime_wasi_http::p2::types::HostIncomingRequest as IncomingRequest;

use crate::{APP_FUEL, AppCtx, AppHost, Bundle, Caller, Host, Kind, Runtime, Who, wasm_error};

mod imports {
    wasmtime::component::bindgen!({
        path: "../../wit",
        world: "app",
        require_store_data_send: true,
        imports: { default: async | trappable },
        with: {
            "wasi:http": wasmtime_wasi_http::p2::bindings::http,
            "wasi:io": wasmtime_wasi::p2::bindings::io,
            "wasi:clocks": wasmtime_wasi::p2::bindings::clocks,
            "wasi:cli": wasmtime_wasi::p2::bindings::cli,
            "wasi:random": wasmtime_wasi::p2::bindings::random,
            "wasi:filesystem": crate::bindings::app::wasi::filesystem,
        },
    });
}

use imports::fileos::app::{access, log};
use wasmtime::component::HasSelf;

fn add_host(linker: &mut Linker<AppCtx>) -> Result<(), Error> {
    log::add_to_linker::<AppCtx, HasSelf<AppCtx>>(linker, |c| c).map_err(wasm_error)?;
    access::add_to_linker::<AppCtx, HasSelf<AppCtx>>(linker, |c| c).map_err(wasm_error)?;
    // Files are sync calls: they wait for the host with `block_in_place`.
    crate::add_wasi_to_linker(linker)
}

impl AppCtx {
    fn blocking<T, F>(&self, call: F) -> impl Future<Output = wasmtime::Result<T>> + use<T, F>
    where
        T: Send + 'static,
        F: FnOnce(&dyn AppHost, &Caller) -> T + Send + 'static,
    {
        let host = self.host.clone();
        let who = Arc::clone(&self.who);
        let workers = Arc::clone(&self.host_workers);
        async move {
            let worker = workers
                .acquire_owned()
                .await
                .map_err(wasmtime::Error::new)?;
            tokio::task::spawn_blocking(move || {
                let _worker = worker;
                call(host.0.as_ref(), &who.caller())
            })
            .await
            .map_err(wasmtime::Error::new)
        }
    }
}

impl log::Host for AppCtx {
    async fn info(&mut self, message: String) -> wasmtime::Result<()> {
        self.blocking(move |host, caller| host.log(caller, &message))
            .await
    }
}

impl access::Host for AppCtx {
    async fn ask(
        &mut self,
        purpose: String,
        permissions: String,
    ) -> wasmtime::Result<Result<String, String>> {
        self.blocking(move |host, caller| host.ask(caller, &purpose, &permissions))
            .await
    }

    async fn share(&mut self, path: String) -> wasmtime::Result<Result<String, String>> {
        self.blocking(move |host, caller| host.share(caller, &path))
            .await
    }
}

/// The most time one request may take.
const REQUEST_TIME: Duration = Duration::from_secs(30);

/// How much fuel an app may use before it lets other work run. With this,
/// the time limit works even when an app does not stop.
const FUEL_SLICE: u64 = 1_000_000;

/// The stream of bytes and trailers from an app.
pub struct Body(HyperOutgoingBody);

impl std::fmt::Debug for Body {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Body")
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Error>>> {
        Pin::new(&mut self.get_mut().0).poll_frame(cx).map(|frame| {
            frame.map(|frame| frame.map_err(|e| Error::internal(e.to_string()).with_source(e)))
        })
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }
}

/// A whole HTTP response, with all of its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// The headers, with names in lowercase.
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Answer {
    /// The first header with this name, as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    }
}

/// The origin of an app, as the browser has it.
///
/// It is a scheme and a host, with a port when it is not the usual one.
/// Every request comes to the app with
/// this scheme and host in its URL, as `wasi:http` gives them, so that an
/// app that makes whole URLs makes the right ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    /// `https` when true, `http` when false.
    pub https: bool,
    /// The host name, with `:<port>` when there is one, such as
    /// `photos.localhost:7341`.
    pub host: String,
}

impl Origin {
    /// `https` or `http`.
    pub fn scheme(&self) -> &'static str {
        if self.https { "https" } else { "http" }
    }

    fn wasi_scheme(&self) -> Scheme {
        if self.https {
            Scheme::Https
        } else {
            Scheme::Http
        }
    }

    /// Says no when the host is not a good host name with an optional port.
    fn check(&self) -> Result<hyper::http::uri::Authority, Error> {
        let bad = || Error::invalid(format!("not a good host for an origin: {:?}", self.host));
        if self.host.is_empty() || self.host.contains('@') {
            return Err(bad());
        }
        self.host
            .parse()
            .map_err(|e: hyper::http::uri::InvalidUri| bad().with_source(e))
    }
}

impl std::fmt::Display for Origin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", self.scheme(), self.host)
    }
}

/// The header in which the kernel says who made a request.
const USER: &str = "fileos-user";

/// The person of a request, from its `fileos-user` header. Only the kernel
/// puts this header in a request: the gateway takes away any that comes from
/// outside.
fn user_of(headers: &hyper::HeaderMap) -> Result<Option<String>, Error> {
    let mut values = headers.get_all(USER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::invalid(format!(
            "a request has more than one {USER} header"
        )));
    }
    let user = value
        .to_str()
        .map_err(|e| Error::invalid(format!("the {USER} header is not text")).with_source(e))?;
    Ok(Some(user.to_string()))
}

/// Puts the scheme and the host of `origin` in the URL of a request.
fn at_origin(origin: &Origin, parts: &mut hyper::http::request::Parts) -> Result<(), Error> {
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", hyper::http::uri::PathAndQuery::as_str);
    parts.uri = hyper::Uri::builder()
        .scheme(origin.scheme())
        .authority(origin.check()?)
        .path_and_query(path)
        .build()
        .map_err(|e| Error::invalid(format!("not a good request: {e}")))?;
    Ok(())
}

/// An app, ready to take HTTP requests for its origin.
///
/// Clones are the same app: [`HttpApp::set_origin`] on one is seen by all.
#[derive(Clone)]
pub struct HttpApp {
    id: String,
    origin: Arc<RwLock<Origin>>,
    host: Host,
    requests: Arc<tokio::sync::Semaphore>,
    host_workers: Arc<tokio::sync::Semaphore>,
    pre: ProxyPre<AppCtx>,
}

impl std::fmt::Debug for HttpApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HttpApp({})", self.id)
    }
}

impl Runtime {
    /// Makes an app ready for HTTP requests at `origin`. Its calls go to
    /// `host`.
    ///
    /// # Errors
    ///
    /// When the bundle is not an app, its component does not export
    /// `wasi:http/incoming-handler`, or the host of `origin` is not good.
    pub fn http_app(&self, bundle: &Bundle, host: Host, origin: Origin) -> Result<HttpApp, Error> {
        origin.check()?;
        let component = self.component(bundle, Kind::App)?;
        let mut linker = Linker::new(&self.engine);
        add_host(&mut linker)?;
        wasmtime_wasi_http::p2::add_to_linker_async(&mut linker).map_err(wasm_error)?;
        let pre = ProxyPre::new(linker.instantiate_pre(&component).map_err(wasm_error)?)
            .map_err(wasm_error)?;
        Ok(HttpApp {
            id: bundle.manifest.id.clone(),
            origin: Arc::new(RwLock::new(origin)),
            host,
            requests: Arc::clone(&self.requests),
            host_workers: Arc::clone(&self.host_workers),
            pre,
        })
    }
}

impl HttpApp {
    /// The origin that the app takes requests for.
    pub fn origin(&self) -> Origin {
        self.origin
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Changes the origin of the app, such as when the port of the gateway
    /// is known. Requests that come after this get the new origin.
    ///
    /// # Errors
    ///
    /// When the host of `origin` is not good. Then the origin stays as it
    /// was.
    pub fn set_origin(&self, origin: Origin) -> Result<(), Error> {
        origin.check()?;
        *self.origin.write().unwrap_or_else(PoisonError::into_inner) = origin;
        Ok(())
    }

    /// Gives one request, made of bytes, to the app, and gives back all of
    /// its response. Tests use it, and so can a node that sends a request on
    /// for another node.
    ///
    /// # Errors
    ///
    /// When the request is not valid, or as [`HttpApp::handle`].
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<Answer, Error> {
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.origin()));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = http_body_util::Full::new(Bytes::from(body));
        let request = request
            .body(body)
            .map_err(|e| Error::invalid(format!("not a good request: {e}")))?;
        let response = self.handle(request).await?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
            .collect();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| Error::invalid(format!("the app {} failed in its body: {e}", self.id)))?
            .to_bytes()
            .to_vec();
        Ok(Answer {
            status,
            headers,
            body,
        })
    }

    /// Gives one request to a new instance of the app, and gives back its
    /// response. Call it inside a Tokio runtime.
    ///
    /// The app gets the request with the scheme and host of its
    /// [`Origin`] in the URL; the headers are not changed. The person in the
    /// `fileos-user` header is the [`Caller::user`] of every call that the
    /// app makes to the host while it works on this request.
    ///
    /// # Errors
    ///
    /// When the request has more than one `fileos-user` header, or one that
    /// is not text, or when the app traps, runs out of fuel, memory or
    /// time, or gives no response.
    pub async fn handle<B>(
        &self,
        request: hyper::Request<B>,
    ) -> Result<hyper::Response<Body>, Error>
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        B::Error: std::error::Error,
    {
        let slot = Arc::clone(&self.requests)
            .try_acquire_owned()
            .map_err(|e| Error::unavailable("the app runtime is busy".into()).with_source(e))?;
        let (mut store, req) = self.instance(request)?;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let out = store
            .data_mut()
            .http()
            .new_response_outparam(sender)
            .map_err(wasm_error)?;
        let pre = self.pre.clone();
        let task = tokio::spawn(tokio::time::timeout(REQUEST_TIME, async move {
            let _slot = slot;
            let proxy = pre.instantiate_async(&mut store).await?;
            proxy
                .wasi_http_incoming_handler()
                .call_handle(&mut store, req, out)
                .await
        }));
        match receiver.await {
            Ok(Ok(response)) => Ok(response.map(Body)),
            Ok(Err(e)) => Err(Error::invalid(format!("the app {} failed: {e:?}", self.id))),
            Err(_) => Err(match task.await {
                Ok(Ok(Ok(()))) => Error::invalid(format!("the app {} gave no response", self.id)),
                Ok(Ok(Err(e))) => Error::invalid(format!("the app {} failed: {e:#}", self.id)),
                Ok(Err(_)) => Error::invalid(format!("the app {} took too long", self.id)),
                Err(e) => Error::invalid(format!("the app {} failed: {e}", self.id)),
            }),
        }
    }

    /// The state of a new instance for `request`, and the request as the
    /// app gets it, at the app's origin and with the person of the request
    /// as the caller of host calls.
    fn instance<B>(
        &self,
        request: hyper::Request<B>,
    ) -> Result<(Store<AppCtx>, Resource<IncomingRequest>), Error>
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        B::Error: std::error::Error,
    {
        let (mut parts, body) = request.into_parts();
        let user = user_of(&parts.headers)?;
        let origin = self.origin();
        at_origin(&origin, &mut parts)?;
        let request = hyper::Request::from_parts(parts, body);
        let who = Who {
            app: self.id.clone(),
            user,
        };
        let mut store = Store::new(
            self.pre.engine(),
            AppCtx::new(who, self.host.clone(), Arc::clone(&self.host_workers)),
        );
        store.limiter(|ctx| &mut ctx.limits);
        store.set_fuel(APP_FUEL).map_err(wasm_error)?;
        store
            .fuel_async_yield_interval(Some(FUEL_SLICE))
            .map_err(wasm_error)?;
        let request = request.map(|body| {
            body.map_err(|error| wasmtime_wasi_http::Error::InternalError(Some(error.to_string())))
        });
        let req = store
            .data_mut()
            .http()
            .new_incoming_request(origin.wasi_scheme(), request)
            .map_err(wasm_error)?;
        Ok((store, req))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use bytes::Bytes;
    use wasmtime::component::Resource;
    use wasmtime_wasi_http::WasiHttpView as _;
    use wasmtime_wasi_http::p2::bindings::http::types::{HostIncomingRequest as _, Scheme};

    use super::{HttpApp, Origin};
    use crate::{AppHost, Bundle, Caller, FsError, Host, Runtime};

    /// A host with no files.
    struct Nothing;

    impl AppHost for Nothing {
        fn read(&self, _: &Caller, _: &str) -> Result<Vec<u8>, FsError> {
            Err(FsError::NotFound)
        }
        fn write(&self, _: &Caller, _: &str, _: Vec<u8>) -> Result<(), FsError> {
            Ok(())
        }
        fn delete(&self, _: &Caller, _: &str) -> Result<(), FsError> {
            Err(FsError::NotFound)
        }
        fn list(&self, _: &Caller, _: &str) -> Result<Vec<String>, FsError> {
            Ok(Vec::new())
        }
        fn log(&self, _: &Caller, _: &str) {}
    }

    fn photos(origin: Origin) -> Result<HttpApp, fileos_core::Error> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/apps/Photos.app");
        assert!(
            dir.exists(),
            "{} is missing: run `apps` first",
            dir.display()
        );
        let bundle = Bundle::read_dir(&dir).unwrap();
        Runtime::new()
            .unwrap()
            .http_app(&bundle, Host::new(Nothing), origin)
    }

    fn origin(https: bool, host: &str) -> Origin {
        Origin {
            https,
            host: host.into(),
        }
    }

    fn get(uri: &str, headers: &[(&str, &[u8])]) -> hyper::Request<http_body_util::Empty<Bytes>> {
        let mut request = hyper::Request::builder().uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(http_body_util::Empty::new()).unwrap()
    }

    #[test]
    fn an_app_gets_the_origin_it_was_given() {
        let app = photos(origin(true, "photos.family.example")).unwrap();
        assert_eq!(app.origin().to_string(), "https://photos.family.example");
        // As the gateway gives it: a path, and the host in a header. And as
        // a request made with a whole URL. The app gets its own origin in
        // both, and the headers as they were.
        for uri in [
            "/photo?path=/photos/a.png",
            "http://other.localhost:1/photo?path=/photos/a.png",
        ] {
            let request = get(uri, &[("host", b"photos.localhost:7341")]);
            let (mut store, req) = app.instance(request).unwrap();
            let mut http = store.data_mut().http();
            let at = || Resource::new_borrow(req.rep());
            assert!(matches!(http.scheme(at()).unwrap(), Some(Scheme::Https)));
            assert_eq!(
                http.authority(at()).unwrap().as_deref(),
                Some("photos.family.example")
            );
            assert_eq!(
                http.path_with_query(at()).unwrap().as_deref(),
                Some("/photo?path=/photos/a.png")
            );
        }

        // Plain HTTP, with a port.
        let app = photos(origin(false, "photos.localhost:7341")).unwrap();
        let (mut store, req) = app.instance(get("/", &[])).unwrap();
        let mut http = store.data_mut().http();
        let at = || Resource::new_borrow(req.rep());
        assert!(matches!(http.scheme(at()).unwrap(), Some(Scheme::Http)));
        assert_eq!(
            http.authority(at()).unwrap().as_deref(),
            Some("photos.localhost:7341")
        );
    }

    #[test]
    fn a_new_origin_is_seen_by_every_clone_of_an_app() {
        let app = photos(origin(false, "photos.localhost")).unwrap();
        let clone = app.clone();
        app.set_origin(origin(false, "photos.localhost:7341"))
            .unwrap();
        assert_eq!(clone.origin().to_string(), "http://photos.localhost:7341");
        let (mut store, req) = clone.instance(get("/", &[])).unwrap();
        let mut http = store.data_mut().http();
        assert_eq!(
            http.authority(Resource::new_borrow(req.rep()))
                .unwrap()
                .as_deref(),
            Some("photos.localhost:7341")
        );
        // A bad host is refused, and the origin stays as it was.
        assert!(
            app.set_origin(origin(false, "a@photos.localhost"))
                .unwrap_err()
                .is_invalid()
        );
        assert_eq!(clone.origin().to_string(), "http://photos.localhost:7341");
    }

    #[test]
    fn an_origin_with_a_bad_host_is_refused() {
        for host in [
            "",
            "a@photos.localhost",
            "photos.localhost/x",
            "photos .localhost",
        ] {
            let error = photos(origin(true, host)).unwrap_err();
            assert!(error.is_invalid(), "{host:?}: {error}");
        }
    }

    #[test]
    fn the_person_of_a_request_is_the_caller_of_its_host_calls() {
        let app = photos(origin(false, "photos.localhost")).unwrap();
        let caller = |headers: &[(&str, &[u8])]| {
            app.instance(get("/", headers))
                .map(|(store, _)| store.data().who.user.clone())
        };
        assert_eq!(
            caller(&[("fileos-user", b"did:fileos:ann")])
                .unwrap()
                .as_deref(),
            Some("did:fileos:ann")
        );
        assert_eq!(caller(&[]).unwrap(), None);
        assert_eq!(
            app.instance(get("/", &[])).unwrap().0.data().who.app,
            "photos"
        );
        // Two people, or one that is not text: not clear who it is.
        let two: &[(&str, &[u8])] = &[
            ("fileos-user", b"did:fileos:ann"),
            ("fileos-user", b"did:fileos:bob"),
        ];
        assert!(caller(two).unwrap_err().is_invalid());
        assert!(
            caller(&[("fileos-user", b"\xff")])
                .unwrap_err()
                .is_invalid()
        );
    }
}
