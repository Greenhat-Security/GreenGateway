//! The local first-run wizard, `ggctl init --web` (issue #242 PR 7;
//! ADR-0008, "Local first-run wizard"): the same initializer as `ggctl init`,
//! with its answers taken from a browser on this machine.
//!
//! An HTTP server inside this process, never part of a gateway:
//!
//! - It listens on `127.0.0.1`, and on `[::1]` where there is one, on a port
//!   the system chooses. Nothing can make it listen elsewhere.
//! - A request is answered only when its one `Host` is a loopback name, and
//!   anything but a `GET` only when `Origin` is exactly that host and
//!   `Sec-Fetch-Site` is `same-origin`. That refuses another site's page and
//!   a DNS name rebound to loopback.
//! - Nothing but the code form is served until the one-time setup code has
//!   been entered. The code goes to the terminal, or to a new owner-only
//!   file, and only its digest is kept. It works once, for ten minutes, and
//!   the fifth wrong code ends the wizard.
//! - The code buys one session: a random cookie, `HttpOnly` and
//!   `SameSite=Strict`, with a separate random token in every form. The
//!   cookie is not `Secure`: this is plain HTTP on loopback, where not every
//!   browser would return it.
//! - The browser chooses the typed answers and nothing else. They pass
//!   through the reader `--answers` uses, and the bundle is written where
//!   the command line says. No form takes a secret.
//! - Each connection serves one bounded request under one deadline, and the
//!   server ends when the bundle is written, on cancel, after 15 minutes
//!   without a request in the session, or after an hour.

mod pages;
#[cfg(test)]
mod tests;

use std::{
    convert::Infallible,
    future::poll_fn,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
    time::Duration,
};

use gateway_config::bundle::{
    init::{self, Answers, AnswersSyntax},
    sha256_pin, Profile,
};
use http::{
    header::{self, HeaderMap, HeaderValue},
    Method, Request, Response, StatusCode,
};
use serde_json::json;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::JoinSet,
    time::{sleep_until, timeout, Instant},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    diagnostic::{Code, Diagnostic},
    output,
    report::Io,
};

/// Crockford's base 32: 32 symbols, so one random byte gives one symbol
/// without bias, and no `I`, `L`, `O` or `U` to misread.
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 75 bits.
const CODE_SYMBOLS: usize = 15;
const CODE_GROUP: usize = 5;
const CODE_ATTEMPTS: u8 = 5;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONNECTIONS: usize = 32;
const MAX_FIELDS: usize = 32;
const STYLE: &str = include_str!("web/style.css");

/// How long each part of the wizard may take.
#[derive(Clone, Copy, Debug)]
struct Limits {
    code: Duration,
    idle: Duration,
    total: Duration,
    /// One connection, from its first byte to its last.
    request: Duration,
    /// After the last page, for the stylesheet it links.
    linger: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            code: Duration::from_secs(10 * 60),
            idle: Duration::from_secs(15 * 60),
            total: Duration::from_secs(60 * 60),
            request: Duration::from_secs(15),
            linger: Duration::from_secs(2),
        }
    }
}

/// Binds the listeners, delivers the setup code and serves the wizard until
/// it ends. The address and, without `--code-file`, the code go to standard
/// error: standard output is the report's.
pub(super) fn run(
    initial_profile: Profile,
    code_file: Option<(usize, &Path)>,
    create: Create,
    io: &mut Io<'_>,
) -> Result<End, Diagnostic> {
    if code_file.is_none() && !io.stderr_is_terminal {
        return Err(Diagnostic::new(Code::WizardNoTerminal));
    }
    let unavailable = || Diagnostic::new(Code::WizardUnavailable);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| unavailable())?;
    runtime.block_on(async {
        let listeners = Listeners::bind().await.map_err(|_| unavailable())?;
        let code = SetupCode::new().ok_or_else(unavailable)?;
        let mut _file = None;
        let mut text = Zeroizing::new(format!(
            "Open http://127.0.0.1:{}/ in a browser on this machine.\n",
            listeners.port
        ));
        match code_file {
            Some((position, path)) => {
                let line = Zeroizing::new(format!("{}\n", code.0.as_str()));
                output::write_owner_only(path, line.as_bytes())
                    .map_err(|()| Diagnostic::at(Code::WizardCodeFileUnusable, position))?;
                _file = Some(CodeFile(path));
                text.push_str("The setup code is in the --code-file file.\n");
            }
            None => {
                text.push_str("Setup code: ");
                text.push_str(&code.0);
                text.push('\n');
            }
        }
        text.push_str("It works once, within 10 minutes. Press Ctrl+C to stop.\n");
        io.stderr
            .write_all(text.as_bytes())
            .and_then(|()| io.stderr.flush())
            .map_err(|_| Diagnostic::new(Code::WriteFailed))?;
        Ok(serve(listeners, code, initial_profile, Limits::default(), create).await)
    })
}

/// The `--code-file` this process created, removed when the wizard ends.
struct CodeFile<'a>(&'a Path);

impl Drop for CodeFile<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

/// The one-time setup code, as it is shown.
struct SetupCode(Zeroizing<String>);

impl SetupCode {
    fn new() -> Option<Self> {
        let mut bytes = Zeroizing::new([0u8; CODE_SYMBOLS]);
        getrandom::fill(bytes.as_mut_slice()).ok()?;
        let mut code = Zeroizing::new(String::with_capacity(CODE_SYMBOLS + 2));
        for (index, byte) in bytes.iter().enumerate() {
            if index > 0 && index % CODE_GROUP == 0 {
                code.push('-');
            }
            code.push(char::from(CODE_ALPHABET[usize::from(byte % 32)]));
        }
        Some(Self(code))
    }
}

/// The digest of a code however it was typed: spaces, hyphens and case do
/// not matter, and a letter the alphabet leaves out is the digit it looks
/// like.
fn code_digest(typed: &str) -> String {
    let normal: Zeroizing<String> = Zeroizing::new(
        typed
            .chars()
            .filter(|character| !character.is_whitespace() && *character != '-')
            .map(|character| match character.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            })
            .collect(),
    );
    sha256_pin(normal.as_bytes())
}

/// 256 random bits in hexadecimal.
fn token() -> Option<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut_slice()).ok()?;
    let mut text = Zeroizing::new(String::with_capacity(64));
    for byte in bytes.iter() {
        for digit in [byte >> 4, byte & 15] {
            text.push(char::from(b"0123456789abcdef"[usize::from(digit)]));
        }
    }
    Some(text)
}

/// The listeners, bound before the code is shown.
struct Listeners {
    v4: TcpListener,
    v6: Option<TcpListener>,
    port: u16,
}

impl Listeners {
    async fn bind() -> std::io::Result<Self> {
        let v4 = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let port = v4.local_addr()?.port();
        // A host without IPv6 loopback, or with that port taken there, is
        // served on IPv4 alone.
        let v6 = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
            .await
            .ok();
        Ok(Self { v4, v6, port })
    }

    async fn accept(&self) -> std::io::Result<TcpStream> {
        let v6 = async {
            match &self.v6 {
                Some(listener) => listener.accept().await,
                None => std::future::pending().await,
            }
        };
        let (stream, _) = tokio::select! {
            accepted = self.v4.accept() => accepted?,
            accepted = v6 => accepted?,
        };
        Ok(stream)
    }
}

/// How the wizard ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum End {
    /// The bundle was written; the caller holds what the writer reported.
    Finished,
    /// The bundle writer failed; the caller holds why.
    NotWritten,
    Refused(Code),
}

/// Writes the bundle for the answers and says whether it did. Called at most
/// once.
pub(super) type Create = Box<dyn FnMut(Profile, &Answers) -> bool + Send>;

/// What the browser chose, once it was read as answers.
struct Choice {
    profile: Profile,
    answers: Answers,
    form: Form,
}

/// The settings form's fields as text, to show them again.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Form {
    profile: String,
    name: String,
    topology: String,
    issuer: String,
    auth_methods: Vec<String>,
}

struct Session {
    cookie: Zeroizing<String>,
    form_token: Zeroizing<String>,
}

struct State {
    code_digest: Option<String>,
    attempts_left: u8,
    session: Option<Session>,
    initial_profile: Profile,
    choice: Option<Choice>,
    /// The session's last request, or the start.
    last_used: Instant,
    create: Create,
    end: Option<End>,
}

struct Wizard {
    cookie_name: String,
    state: Mutex<State>,
    changed: Notify,
    limits: Limits,
    started: Instant,
}

impl Wizard {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When the wizard ends if nothing else happens.
    fn deadline(&self) -> Instant {
        let state = self.state();
        let total = self.started + self.limits.total;
        let next = if state.session.is_some() {
            state.last_used + self.limits.idle
        } else {
            self.started + self.limits.code
        };
        total.min(next)
    }

    fn end(&self, end: End) {
        self.state().end.get_or_insert(end);
        self.changed.notify_one();
    }
}

/// Serves the wizard until it ends.
async fn serve(
    listeners: Listeners,
    code: SetupCode,
    initial_profile: Profile,
    limits: Limits,
    create: Create,
) -> End {
    let Some(name) = token() else {
        return End::Refused(Code::WizardUnavailable);
    };
    let started = Instant::now();
    let digest = code_digest(&code.0);
    drop(code);
    let wizard = Arc::new(Wizard {
        // Loopback cookies are shared by every port, so another local
        // server's cookies must not collide with this one's.
        cookie_name: format!("ggctl_setup_{}", &name[..16]),
        state: Mutex::new(State {
            code_digest: Some(digest),
            attempts_left: CODE_ATTEMPTS,
            session: None,
            initial_profile,
            choice: None,
            last_used: started,
            create,
            end: None,
        }),
        changed: Notify::new(),
        limits,
        started,
    });
    let mut connections = JoinSet::new();
    let end = loop {
        if let Some(end) = wizard.state().end {
            break end;
        }
        tokio::select! {
            accepted = listeners.accept(), if connections.len() < MAX_CONNECTIONS => {
                match accepted {
                    Ok(stream) => {
                        connections.spawn(connection(stream, Arc::clone(&wizard)));
                    }
                    // Out of descriptors, for example: do not spin on it.
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            () = wizard.changed.notified() => {}
            () = sleep_until(wizard.deadline()) => {
                // A request may have moved it meanwhile.
                if Instant::now() >= wizard.deadline() {
                    wizard.end(End::Refused(Code::WizardExpired));
                }
            }
        }
    };
    // The answer that ended it, and the stylesheet that page links.
    let _ = timeout(limits.linger, async {
        loop {
            tokio::select! {
                Ok(stream) = listeners.accept(), if connections.len() < MAX_CONNECTIONS => {
                    connections.spawn(connection(stream, Arc::clone(&wizard)));
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    })
    .await;
    connections.shutdown().await;
    end
}

async fn connection(stream: TcpStream, wizard: Arc<Wizard>) {
    let limit = wizard.limits.request;
    let service = hyper::service::service_fn(move |request| {
        let wizard = Arc::clone(&wizard);
        async move { Ok::<_, Infallible>(answer(&wizard, request).await) }
    });
    // One request and one deadline for the whole connection, so a client
    // that sends slowly holds it no longer than one that sends nothing.
    let served = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_HEADER_BYTES)
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
    let _ = timeout(limit, served).await;
}

/// A response body held in memory.
struct Page(Option<hyper::body::Bytes>);

impl hyper::body::Body for Page {
    type Data = hyper::body::Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<hyper::body::Bytes>, Infallible>>> {
        Poll::Ready(
            self.0
                .take()
                .map(|bytes| Ok(hyper::body::Frame::data(bytes))),
        )
    }
}

fn respond(status: StatusCode, content_type: &'static str, body: String) -> Response<Page> {
    let mut response = Response::new(Page(Some(hyper::body::Bytes::from(body))));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, "no-store"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        // Not `no-referrer`: a browser then sends `Origin: null` with a form,
        // which would refuse every form here. No URL here holds anything.
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    for (name, value) in [
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn html(status: StatusCode, body: String) -> Response<Page> {
    respond(status, "text/html; charset=utf-8", body)
}

fn see_other(location: &'static str) -> Response<Page> {
    let mut response = html(StatusCode::SEE_OTHER, String::new());
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static(location));
    response
}

fn refused(status: StatusCode, message: &str) -> Response<Page> {
    html(status, pages::notice("Request refused", message))
}

/// The value of a header given exactly once.
fn only<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

/// `127.0.0.1`, `[::1]` or `localhost`, with any port: an SSH tunnel's local
/// port is not this server's.
fn is_loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix("[::1]") {
        return match rest.strip_prefix(':') {
            Some(port) => is_port(port),
            None => rest.is_empty(),
        };
    } else {
        match host.split_once(':') {
            Some((name, port)) if is_port(port) => name,
            Some(_) => return false,
            None => host,
        }
    };
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

fn is_port(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit()) && text.parse::<u16>().is_ok()
}

/// Whether a request may be answered at all.
fn admitted(request: &Request<hyper::body::Incoming>) -> bool {
    let headers = request.headers();
    let Some(host) = only(headers, "host").filter(|host| is_loopback_host(host)) else {
        return false;
    };
    // An absolute request target names a second host.
    if request.uri().authority().is_some() {
        return false;
    }
    request.method() == Method::GET
        || (only(headers, "origin") == Some(format!("http://{host}").as_str())
            && only(headers, "sec-fetch-site") == Some("same-origin"))
}

async fn answer(wizard: &Wizard, request: Request<hyper::body::Incoming>) -> Response<Page> {
    if !admitted(&request) {
        return refused(
            StatusCode::FORBIDDEN,
            "Open the address ggctl printed, on this machine or through an SSH tunnel.",
        );
    }
    let path = request.uri().path().to_owned();
    if request.uri().query().is_some() {
        return refused(StatusCode::NOT_FOUND, "There is no such page.");
    }
    let known = matches!(
        path.as_str(),
        "/" | "/style.css" | "/code" | "/settings" | "/review" | "/create" | "/cancel"
    );
    match (request.method(), path.as_str()) {
        (&Method::GET, "/style.css") => {
            respond(StatusCode::OK, "text/css; charset=utf-8", STYLE.to_owned())
        }
        (&Method::GET, "/" | "/settings" | "/review") => {
            let session = signed_in(wizard, request.headers());
            page(wizard, &path, session)
        }
        (&Method::POST, "/code" | "/settings" | "/create" | "/cancel") => {
            let session = signed_in(wizard, request.headers());
            if path != "/code" && !session {
                return see_other("/");
            }
            if only(request.headers(), "content-type") != Some("application/x-www-form-urlencoded")
            {
                return refused(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "Use the form on the page.",
                );
            }
            match fields(request.into_body()).await {
                Ok(fields) => submitted(wizard, &path, fields),
                Err(status) => refused(status, "The form could not be read."),
            }
        }
        _ if known => {
            let allow = match path.as_str() {
                "/settings" => "GET, POST",
                "/" | "/style.css" | "/review" => "GET",
                _ => "POST",
            };
            let mut response = refused(StatusCode::METHOD_NOT_ALLOWED, "Use the form on the page.");
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static(allow));
            response
        }
        _ => refused(StatusCode::NOT_FOUND, "There is no such page."),
    }
}

/// Whether the request carries the session's cookie. Compared as digests, so
/// the time taken says nothing about the cookie.
fn signed_in(wizard: &Wizard, headers: &HeaderMap) -> bool {
    let mut state = wizard.state();
    let Some(session) = &state.session else {
        return false;
    };
    let expected = sha256_pin(session.cookie.as_bytes());
    let found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .any(|(name, value)| {
            name == wizard.cookie_name && sha256_pin(value.as_bytes()) == expected
        });
    if found {
        state.last_used = Instant::now();
    }
    found
}

fn page(wizard: &Wizard, path: &str, signed_in: bool) -> Response<Page> {
    let state = wizard.state();
    if let Some(end) = state.end {
        return html(StatusCode::OK, pages::ended(end));
    }
    let Some(session) = state.session.as_ref().filter(|_| signed_in) else {
        return if state.session.is_some() {
            refused(
                StatusCode::FORBIDDEN,
                "The setup code was used in another browser. Continue there, or stop ggctl and start it again.",
            )
        } else if path == "/" {
            html(StatusCode::OK, pages::code(None))
        } else {
            see_other("/")
        };
    };
    match (path, &state.choice) {
        ("/settings", choice) => {
            let form = choice.as_ref().map_or_else(
                || Form::starting(state.initial_profile),
                |choice| choice.form.clone(),
            );
            html(
                StatusCode::OK,
                pages::settings(&form, &[], &session.form_token),
            )
        }
        ("/review", Some(choice)) => {
            html(StatusCode::OK, pages::review(choice, &session.form_token))
        }
        _ => see_other("/settings"),
    }
}

/// Reads a bounded form body into its fields.
async fn fields(mut body: hyper::body::Incoming) -> Result<Vec<(String, String)>, StatusCode> {
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(frame) =
        poll_fn(|context| hyper::body::Body::poll_frame(Pin::new(&mut body), context)).await
    {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Some(data) = frame.data_ref() {
            if bytes.len() + data.len() > MAX_BODY_BYTES {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            bytes.extend_from_slice(data);
        }
    }
    let fields: Vec<_> = url::form_urlencoded::parse(&bytes)
        .take(MAX_FIELDS + 1)
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    if fields.len() > MAX_FIELDS {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(fields)
}

/// The values of the named fields, in `names` order, when the form holds
/// each exactly once and nothing else.
fn exactly<const N: usize>(fields: Vec<(String, String)>, names: [&str; N]) -> Option<[String; N]> {
    if fields.len() != N {
        return None;
    }
    let mut found: [Option<String>; N] = std::array::from_fn(|_| None);
    for (name, value) in fields {
        let index = names.iter().position(|known| *known == name)?;
        if found[index].replace(value).is_some() {
            return None;
        }
    }
    let values = found.map(Option::unwrap_or_default);
    Some(values)
}

fn submitted(wizard: &Wizard, path: &str, mut fields: Vec<(String, String)>) -> Response<Page> {
    let malformed = || refused(StatusCode::BAD_REQUEST, "Use the form on the page.");
    if path == "/code" {
        return match exactly(fields, ["code"]) {
            Some([mut code]) => {
                let response = exchange(wizard, &code);
                code.zeroize();
                response
            }
            None => malformed(),
        };
    }
    // Every form of the session carries its token, first.
    let given = match fields.first() {
        Some((name, _)) if name == "form_token" => fields.remove(0).1,
        _ => return malformed(),
    };
    {
        let state = wizard.state();
        let valid = state.session.as_ref().is_some_and(|session| {
            sha256_pin(session.form_token.as_bytes()) == sha256_pin(given.as_bytes())
        });
        if !valid {
            return refused(
                StatusCode::FORBIDDEN,
                "This form is not from the current session. Open the start page again.",
            );
        }
        if let Some(end) = state.end {
            return html(StatusCode::OK, pages::ended(end));
        }
    }
    match path {
        "/settings" => match Form::read(fields) {
            Some(form) => settings(wizard, form),
            None => malformed(),
        },
        "/create" if fields.is_empty() => create(wizard),
        "/cancel" if fields.is_empty() => {
            wizard.end(End::Refused(Code::WizardCancelled));
            html(
                StatusCode::OK,
                pages::ended(End::Refused(Code::WizardCancelled)),
            )
        }
        _ => malformed(),
    }
}

/// Exchanges the setup code for the session.
fn exchange(wizard: &Wizard, typed: &str) -> Response<Page> {
    let mut state = wizard.state();
    if let Some(end) = state.end {
        return html(StatusCode::OK, pages::ended(end));
    }
    if Instant::now() >= wizard.started + wizard.limits.code {
        state.code_digest = None;
    }
    let Some(expected) = &state.code_digest else {
        return refused(
            StatusCode::FORBIDDEN,
            "The setup code was already used or has expired.",
        );
    };
    if code_digest(typed) != *expected {
        state.attempts_left = state.attempts_left.saturating_sub(1);
        let left = state.attempts_left;
        if left == 0 {
            state.code_digest = None;
            drop(state);
            let end = End::Refused(Code::WizardCodeRefused);
            wizard.end(end);
            return html(StatusCode::FORBIDDEN, pages::ended(end));
        }
        return html(StatusCode::FORBIDDEN, pages::code(Some(left)));
    }
    let (Some(cookie), Some(form_token)) = (token(), token()) else {
        return refused(StatusCode::SERVICE_UNAVAILABLE, "Try again.");
    };
    let Ok(mut value) = HeaderValue::from_str(&format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict",
        wizard.cookie_name,
        cookie.as_str()
    )) else {
        return refused(StatusCode::SERVICE_UNAVAILABLE, "Try again.");
    };
    value.set_sensitive(true);
    state.code_digest = None;
    state.session = Some(Session { cookie, form_token });
    state.last_used = Instant::now();
    drop(state);
    // The deadline moved.
    wizard.changed.notify_one();
    let mut response = see_other("/settings");
    response.headers_mut().insert(header::SET_COOKIE, value);
    response
}

impl Form {
    fn starting(profile: Profile) -> Self {
        Self {
            profile: profile.as_str().to_owned(),
            name: init::DEFAULT_NAME.to_owned(),
            topology: init::Topology::Standalone.as_str().to_owned(),
            ..Self::default()
        }
    }

    /// The submitted fields: one each of the single ones, any number of
    /// methods, and nothing else.
    fn read(fields: Vec<(String, String)>) -> Option<Self> {
        let (methods, single): (Vec<_>, Vec<_>) = fields
            .into_iter()
            .partition(|(name, _)| name == "auth_method");
        let [profile, name, topology, issuer] =
            exactly(single, ["profile", "name", "topology", "issuer"])?;
        Some(Self {
            profile,
            name: name.trim().to_owned(),
            topology,
            issuer: issuer.trim().to_owned(),
            auth_methods: methods.into_iter().map(|(_, value)| value).collect(),
        })
    }

    /// The answers, through the reader `--answers` uses, or the fields it
    /// refused.
    fn answers(&self) -> Result<(Profile, Answers), Vec<Problem>> {
        let mut problems = Vec::new();
        let profile = Profile::ALL
            .iter()
            .copied()
            .find(|profile| profile.as_str() == self.profile);
        if profile.is_none() {
            problems.push(Problem::Profile);
        }
        let mut spec = json!({ "name": self.name, "topology": self.topology });
        if !self.issuer.is_empty() || !self.auth_methods.is_empty() {
            spec["operator"] = json!({
                "issuer": self.issuer,
                "auth_methods": self.auth_methods,
            });
        }
        let document = json!({
            "apiVersion": gateway_config::documents::API_VERSION_V1ALPHA1,
            "kind": gateway_config::documents::INIT_ANSWERS_KIND,
            "spec": spec,
        });
        match init::read_answers(document.to_string().as_bytes(), AnswersSyntax::Json) {
            Ok(answers) => {
                if let Some(profile) = profile {
                    return Ok((profile, answers));
                }
            }
            Err(found) => {
                for diagnostic in found {
                    let problem = Problem::at(&diagnostic.pointer.to_string());
                    if !problems.contains(&problem) {
                        problems.push(problem);
                    }
                }
            }
        }
        problems.sort();
        Err(problems)
    }
}

/// A field of the settings form that was refused, in the form's order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Problem {
    Profile,
    Name,
    Topology,
    /// An operator role was given for a cluster.
    Operator,
    Issuer,
    AuthMethods,
    /// Not one field: text no document may hold.
    Text,
}

impl Problem {
    fn at(pointer: &str) -> Self {
        match pointer {
            "/spec/name" => Self::Name,
            "/spec/topology" => Self::Topology,
            "/spec/operator" => Self::Operator,
            "/spec/operator/issuer" => Self::Issuer,
            _ if pointer.starts_with("/spec/operator/auth_methods") => Self::AuthMethods,
            _ => Self::Text,
        }
    }
}

fn settings(wizard: &Wizard, form: Form) -> Response<Page> {
    let mut state = wizard.state();
    match form.answers() {
        Ok((profile, answers)) => {
            state.choice = Some(Choice {
                profile,
                answers,
                form,
            });
            see_other("/review")
        }
        Err(problems) => {
            let token = state
                .session
                .as_ref()
                .map_or("", |session| session.form_token.as_str());
            html(
                StatusCode::UNPROCESSABLE_ENTITY,
                pages::settings(&form, &problems, token),
            )
        }
    }
}

/// Writes the bundle and ends the wizard, whatever came of it.
fn create(wizard: &Wizard) -> Response<Page> {
    let mut guard = wizard.state();
    let state = &mut *guard;
    let Some(choice) = &state.choice else {
        return see_other("/settings");
    };
    let (status, end) = match (state.create)(choice.profile, &choice.answers) {
        true => (StatusCode::OK, End::Finished),
        false => (StatusCode::CONFLICT, End::NotWritten),
    };
    drop(guard);
    wizard.end(end);
    html(status, pages::ended(end))
}
