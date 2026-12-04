// SPDX-License-Identifier: AGPL-3.0-only

//! The forward: one request to an outside service, streamed both ways.
//!
//! It uses hyper's HTTP/1.1 client, with a few open connections for each
//! service ([`Limits::connections`]). Bodies are streamed both ways: hyper
//! reads the request body only as fast as the service takes it, and the
//! answer body only as fast as the caller reads it, so memory stays
//! small for any size of body. `Range` and `206` pass as they are, and so
//! does `Accept-Encoding` (but see [`crate::shim`]). Trailers of the
//! answer are dropped, and hyper drops informational answers (1xx).
//!
//! The time to send the request body does not count against
//! [`Limits::head`]: a service such as Immich reads all of an upload
//! before it answers, and a large upload may take an hour. While the body
//! is sent, only [`Limits::idle`] counts; `head` starts when the body has
//! been sent.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Limited};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http1::{self, SendRequest};
use hyper::http::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::TokioIo;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

use crate::headers::{self, Session, Visible};
use crate::jar::{Caps, Family, Jars, ScriptCookie};
use crate::service::{Ident, Service, Services};
use crate::shim::{self, Inserter};

/// An error in a body.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A body of a request or an answer.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

/// The size and time limits of the proxy. This is a policy: the defaults
/// suit a home server, and the caller may give others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Open connections to one service at a time. Requests over this wait
    /// for a connection (up to `head`). Default 16.
    pub connections: usize,
    /// Time to connect to the service. Default 10 s.
    pub connect: Duration,
    /// Time from the end of the request body to the head of the answer.
    /// The time to send the body does not count, so an upload may take as
    /// long as it needs while bytes keep going (see `idle`). It is also the
    /// most time to wait for a connection before the body starts. Default
    /// 60 s.
    pub head: Duration,
    /// Time with no bytes of a body, in either way, before the exchange is
    /// cut: no bytes of the request body taken while it is sent, or no
    /// bytes of the answer body. Default 120 s.
    pub idle: Duration,
    /// The largest request body in bytes, or `None`. Default `None`:
    /// uploads of video may be very large, and bodies are streamed.
    pub request_body: Option<usize>,
    /// The largest answer body in bytes, or `None`. Default `None`.
    pub answer_body: Option<u64>,
    /// The read buffer of a connection in bytes. It is also the limit of
    /// the head of an answer. Default 128 KiB.
    pub read_buffer: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 16,
            connect: Duration::from_secs(10),
            head: Duration::from_secs(60),
            idle: Duration::from_secs(120),
            request_body: None,
            answer_body: None,
            read_buffer: 128 * 1024,
        }
    }
}

/// Why a request was not forwarded.
#[derive(Debug)]
pub enum Error {
    /// No service of this name is in the table.
    NoSuchService,
    /// The person may not use the service.
    NotAllowed,
    /// The request target is not a path (`/...`), or the method is
    /// `CONNECT`.
    BadRequest,
    /// The service could not be reached.
    Connect(std::io::Error),
    /// A limit of time was reached.
    Timeout,
    /// The service broke the exchange.
    Upstream(hyper::Error),
}

impl Error {
    /// The status code for an answer to the browser.
    pub fn status(&self) -> StatusCode {
        match self {
            Self::NoSuchService => StatusCode::NOT_FOUND,
            Self::NotAllowed => StatusCode::FORBIDDEN,
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::Connect(_) | Self::Upstream(_) => StatusCode::BAD_GATEWAY,
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchService => f.write_str("no such service"),
            Self::NotAllowed => f.write_str("this person may not use the service"),
            Self::BadRequest => f.write_str("the request target is not a path"),
            Self::Connect(e) => write!(f, "could not connect to the service: {e}"),
            Self::Timeout => f.write_str("the service did not answer in time"),
            Self::Upstream(e) => write!(f, "the service broke the exchange: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(e) => Some(e),
            Self::Upstream(e) => Some(e),
            _ => None,
        }
    }
}

/// The answer of a service.
#[derive(Debug)]
pub struct Forwarded {
    /// The answer for the browser, its body streamed.
    pub response: Response<Body>,
    /// What changes for page scripts (for the Cookie Store API).
    pub visible: Visible,
}

/// The reverse proxy for outside services: the table, the cookie jars and
/// the connections.
#[derive(Clone, Debug)]
pub struct Proxy {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    services: RwLock<Arc<Services>>,
    jars: Mutex<Jars>,
    pools: Mutex<HashMap<String, Arc<Pool>>>,
    limits: Limits,
}

/// The connections to one service.
#[derive(Debug)]
struct Pool {
    upstream: Uri,
    permits: Arc<Semaphore>,
    idle: Mutex<Vec<SendRequest<Body>>>,
}

/// One connection, used by one request at a time.
struct Slot {
    sender: SendRequest<Body>,
    pool: Arc<Pool>,
    _permit: OwnedSemaphorePermit,
}

impl Slot {
    /// Gives the connection back for the next request.
    fn give_back(self) {
        if !self.sender.is_closed() {
            lock(&self.pool.idle).push(self.sender);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Proxy {
    /// A proxy for the services in the table.
    pub fn new(services: Services, limits: Limits, caps: Caps) -> Self {
        Self {
            inner: Arc::new(Inner {
                services: RwLock::new(Arc::new(services)),
                jars: Mutex::new(Jars::new(caps)),
                pools: Mutex::new(HashMap::new()),
                limits,
            }),
        }
    }

    /// Puts a new table in the place of the old one. Open connections are
    /// closed when their requests end.
    pub fn set_services(&self, services: Services) {
        *self
            .inner
            .services
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(services);
        lock(&self.inner.pools).clear();
    }

    /// The cookies of a service that page scripts may read, for the Cookie
    /// Store API. `now` is in seconds since 1970.
    pub fn visible(&self, family: &Family, service: &str, now: u64) -> Vec<ScriptCookie> {
        lock(&self.inner.jars).visible(family, service, now)
    }

    /// Drops every cookie jar of a session family, when the session is
    /// taken back.
    pub fn drop_family(&self, family: &Family) {
        lock(&self.inner.jars).drop_family(family);
    }

    /// How many cookie jars there are.
    pub fn jars(&self) -> usize {
        lock(&self.inner.jars).len()
    }

    /// Forwards one request to the service with this name, for a person.
    /// Only the path and query of the request are used: where it goes
    /// comes only from the table. `now` is in seconds since 1970.
    ///
    /// # Errors
    ///
    /// When the service is not in the table, the person may not use it,
    /// the request is bad, or the service cannot be reached in time.
    pub async fn forward(
        &self,
        service: &str,
        session: &Session,
        ident: Option<&Ident>,
        request: Request<Body>,
        now: u64,
    ) -> Result<Forwarded, Error> {
        Box::pin(self.forward_inner(service, session, ident, request, now)).await
    }

    async fn forward_inner(
        &self,
        service: &str,
        session: &Session,
        ident: Option<&Ident>,
        request: Request<Body>,
        now: u64,
    ) -> Result<Forwarded, Error> {
        let inner = &self.inner;
        let services = Arc::clone(
            &inner
                .services
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let svc = services.get(service).ok_or(Error::NoSuchService)?;
        if !svc.admits(ident) {
            return Err(Error::NotAllowed);
        }
        let (mut head, body) = request.into_parts();
        let target = head
            .uri
            .path_and_query()
            .filter(|p| p.as_str().starts_with('/'))
            .cloned()
            .ok_or(Error::BadRequest)?;
        if head.method == Method::CONNECT {
            return Err(Error::BadRequest);
        }
        let original = head.headers.clone();
        let method = head.method.clone();
        let path = target.path().to_owned();
        headers::to_upstream(svc, session, ident, &mut head, &mut lock(&inner.jars), now);
        head.uri = Uri::from(target);
        head.version = Version::HTTP_11;
        let body = match inner.limits.request_body {
            Some(n) => Limited::new(body, n).boxed_unsync(),
            None => body,
        };
        let progress = Arc::new(Progress::new());
        let body = Upload {
            body,
            progress: Arc::clone(&progress),
        }
        .boxed_unsync();
        let request = Request::from_parts(head, body);
        let pool = self.pool(svc);
        let (answer, slot) = tokio::select! {
            biased;
            sent = send(&pool, &inner.limits, request) => sent?,
            timeout = progress.watch(&inner.limits) => return Err(timeout),
        };
        let (mut head, incoming) = answer.into_parts();
        let visible =
            headers::from_upstream(svc, session, &path, &mut head, &mut lock(&inner.jars), now)
                .unwrap_or_default();
        let insert = shim::prepare(svc, &method, &original, &mut head);
        let body = Streamed {
            incoming,
            slot: Some(slot),
            pending: VecDeque::new(),
            inserter: insert.then(Inserter::new),
            idle: inner.limits.idle,
            last: Instant::now(),
            timer: Box::pin(tokio::time::sleep(inner.limits.idle)),
            left: inner.limits.answer_body,
            ended: false,
        };
        Ok(Forwarded {
            response: Response::from_parts(head, body.boxed_unsync()),
            visible,
        })
    }

    fn pool(&self, svc: &Service) -> Arc<Pool> {
        let mut pools = lock(&self.inner.pools);
        let pool = pools.entry(svc.name.clone()).or_insert_with(|| {
            Arc::new(Pool {
                upstream: svc.upstream.clone(),
                permits: Arc::new(Semaphore::new(self.inner.limits.connections.max(1))),
                idle: Mutex::new(Vec::new()),
            })
        });
        Arc::clone(pool)
    }
}

/// Where the sending of a request body is, for the timers before the
/// head of the answer comes.
#[derive(Debug)]
struct Progress {
    state: Mutex<Sending>,
    changed: Notify,
}

#[derive(Clone, Copy, Debug)]
enum Sending {
    /// Waiting for a connection, or sending the head; since this time.
    Waiting(Instant),
    /// Sending the body; the last bytes went at this time.
    Body(Instant),
    /// The body was sent, or hyper dropped it, at this time.
    Done(Instant),
}

impl Progress {
    fn new() -> Self {
        Self {
            state: Mutex::new(Sending::Waiting(Instant::now())),
            changed: Notify::new(),
        }
    }

    /// hyper asked for the body for the first time: the head went out.
    fn started(&self) {
        let mut state = lock(&self.state);
        if matches!(*state, Sending::Waiting(_)) {
            *state = Sending::Body(Instant::now());
            self.changed.notify_one();
        }
    }

    /// Bytes of the body went out.
    fn moved(&self) {
        let mut state = lock(&self.state);
        match *state {
            Sending::Waiting(_) => {
                *state = Sending::Body(Instant::now());
                self.changed.notify_one();
            }
            Sending::Body(_) => *state = Sending::Body(Instant::now()),
            Sending::Done(_) => {}
        }
    }

    /// The body is at its end.
    fn done(&self) {
        let mut state = lock(&self.state);
        if !matches!(*state, Sending::Done(_)) {
            *state = Sending::Done(Instant::now());
            self.changed.notify_one();
        }
    }

    fn deadline(&self, limits: &Limits) -> Instant {
        match *lock(&self.state) {
            Sending::Waiting(at) | Sending::Done(at) => at + limits.head,
            Sending::Body(last) => last + limits.idle,
        }
    }

    /// Ends with [`Error::Timeout`] when a timer runs out: `head` while
    /// waiting and after the body, `idle` while the body is sent.
    async fn watch(&self, limits: &Limits) -> Error {
        loop {
            // A change between here and the wait keeps a permit in the
            // `Notify`, so it is not lost.
            let deadline = self.deadline(limits);
            if deadline <= Instant::now() {
                return Error::Timeout;
            }
            tokio::select! {
                () = tokio::time::sleep_until(deadline) => {}
                () = self.changed.notified() => {}
            }
        }
    }
}

/// The request body, as hyper sends it. It tells [`Progress`] how far
/// it is.
struct Upload {
    body: Body,
    progress: Arc<Progress>,
}

impl hyper::body::Body for Upload {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.body).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(_))) => {
                this.progress.moved();
                if this.body.is_end_stream() {
                    this.progress.done();
                }
            }
            Poll::Ready(None | Some(Err(_))) => this.progress.done(),
            // No bytes from the browser yet: the timer goes on.
            Poll::Pending => this.progress.started(),
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Upload {
    // hyper drops the body when it has sent all of it (when the length is
    // known, it may not ask for the end), and when the exchange ends.
    fn drop(&mut self) {
        self.progress.done();
    }
}

/// Sends the request on an idle connection, or on a new one. When an idle
/// connection was closed by the service before the request went out, the
/// request goes again on a new connection.
async fn send(
    pool: &Arc<Pool>,
    limits: &Limits,
    mut request: Request<Body>,
) -> Result<(Response<Incoming>, Slot), Error> {
    let permit = Arc::clone(&pool.permits)
        .acquire_owned()
        .await
        .map_err(|_closed| Error::Timeout)?;
    loop {
        let idle = lock(&pool.idle).pop();
        let Some(mut sender) = idle else { break };
        if !sender.is_ready() {
            continue;
        }
        match sender.try_send_request(request).await {
            Ok(answer) => {
                return Ok((
                    answer,
                    Slot {
                        sender,
                        pool: Arc::clone(pool),
                        _permit: permit,
                    },
                ));
            }
            Err(mut e) => match e.take_message() {
                Some(r) => request = r,
                None => return Err(Error::Upstream(e.into_error())),
            },
        }
    }
    let mut sender = connect(&pool.upstream, limits).await?;
    let answer = sender
        .send_request(request)
        .await
        .map_err(Error::Upstream)?;
    Ok((
        answer,
        Slot {
            sender,
            pool: Arc::clone(pool),
            _permit: permit,
        },
    ))
}

async fn connect(upstream: &Uri, limits: &Limits) -> Result<SendRequest<Body>, Error> {
    let authority = upstream.authority().ok_or(Error::NoSuchService)?;
    let address = (authority.host(), authority.port_u16().unwrap_or(80));
    let stream = tokio::time::timeout(limits.connect, tokio::net::TcpStream::connect(address))
        .await
        .map_err(|_elapsed| Error::Timeout)?
        .map_err(Error::Connect)?;
    stream.set_nodelay(true).map_err(Error::Connect)?;
    let (sender, connection) = http1::Builder::new()
        .max_buf_size(limits.read_buffer.max(8192))
        .handshake(TokioIo::new(stream))
        .await
        .map_err(Error::Upstream)?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!(name: "proxy.connection.closed", %error, "a connection to a service ended with an error");
        }
    });
    Ok(sender)
}

/// The answer body: streamed from the service, with no trailers, within
/// the limits, and with the script put in when the switch says so. The
/// connection goes back to the pool at the end.
struct Streamed {
    incoming: Incoming,
    slot: Option<Slot>,
    pending: VecDeque<Bytes>,
    inserter: Option<Inserter>,
    idle: Duration,
    last: Instant,
    timer: Pin<Box<Sleep>>,
    left: Option<u64>,
    ended: bool,
}

/// An error in an answer body that the proxy made.
#[derive(Debug)]
enum BodyError {
    Idle,
    TooLarge,
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Idle => "the service sent no bytes for too long",
            Self::TooLarge => "the answer body is over the limit",
        })
    }
}

impl std::error::Error for BodyError {}

impl hyper::body::Body for Streamed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        loop {
            if let Some(data) = this.pending.pop_front() {
                if data.is_empty() {
                    continue;
                }
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
            if this.ended {
                return Poll::Ready(None);
            }
            match Pin::new(&mut this.incoming).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    this.last = Instant::now();
                    // Trailers are dropped.
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if let Some(left) = &mut this.left {
                        let Some(l) = left.checked_sub(data.len() as u64) else {
                            this.ended = true;
                            this.slot = None;
                            return Poll::Ready(Some(Err(Box::new(BodyError::TooLarge))));
                        };
                        *left = l;
                    }
                    match &mut this.inserter {
                        Some(ins) => ins.push(data, &mut this.pending),
                        None => this.pending.push_back(data),
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    this.ended = true;
                    this.slot = None;
                    return Poll::Ready(Some(Err(Box::new(e))));
                }
                Poll::Ready(None) => {
                    this.ended = true;
                    if let Some(ins) = &mut this.inserter {
                        ins.finish(&mut this.pending);
                    }
                    if let Some(slot) = this.slot.take() {
                        slot.give_back();
                    }
                }
                Poll::Pending => {
                    let deadline = this.last + this.idle;
                    if this.timer.deadline() != deadline {
                        this.timer.as_mut().reset(deadline);
                    }
                    if this.timer.as_mut().poll(cx).is_ready() {
                        this.ended = true;
                        this.slot = None;
                        return Poll::Ready(Some(Err(Box::new(BodyError::Idle))));
                    }
                    return Poll::Pending;
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.ended && self.pending.is_empty()
    }
}
