use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinHandle,
};

use super::*;
use crate::{
    diagnostic::Exit,
    validate::tests::{codes, report, run as run_words, Fixture},
};

const CODE: &str = "ABCDE-FGH12-34567";
const HOSTILE: &str = "\"><script>zqcanary</script>&'";

/// One answer, as it came over the wire.
struct Answer {
    status: u16,
    head: String,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (found, value) = line.split_once(':')?;
            found.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    fn location(&self) -> &str {
        self.header("location").unwrap_or_default()
    }

    fn form_token(&self) -> String {
        let (_, rest) = self
            .body
            .split_once("name=\"form_token\" value=\"")
            .expect("a form token");
        rest[..64].to_owned()
    }
}

/// A running wizard whose bundle writer only counts.
struct Running {
    port: u16,
    created: Arc<AtomicUsize>,
    server: JoinHandle<End>,
}

fn quick() -> Limits {
    Limits {
        linger: Duration::from_millis(20),
        ..Limits::default()
    }
}

impl Running {
    async fn start(limits: Limits) -> Self {
        Self::writing(limits, true).await
    }

    async fn writing(limits: Limits, succeeds: bool) -> Self {
        let listeners = Listeners::bind().await.expect("loopback binds");
        let port = listeners.port;
        let created = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&created);
        let server = tokio::spawn(serve(
            listeners,
            SetupCode(Zeroizing::new(CODE.to_owned())),
            Profile::Production,
            limits,
            Box::new(move |_, _| {
                counter.fetch_add(1, Ordering::SeqCst);
                succeeds
            }),
        ));
        Self {
            port,
            created,
            server,
        }
    }

    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    async fn raw(&self, request: &str) -> Answer {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))
            .await
            .expect("the wizard accepts");
        // A refusal may close the connection before all of it is sent.
        let _ = stream.write_all(request.as_bytes()).await;
        let mut bytes = Vec::new();
        let _ = stream.read_to_end(&mut bytes).await;
        let text = String::from_utf8(bytes).expect("UTF-8");
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        Answer {
            status: head
                .split(' ')
                .nth(1)
                .and_then(|status| status.parse().ok())
                .unwrap_or(0),
            head: head.to_owned(),
            body: body.to_owned(),
        }
    }

    async fn get(&self, path: &str, cookie: &str) -> Answer {
        self.raw(&format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nCookie: {cookie}\r\n\r\n",
            self.host()
        ))
        .await
    }

    /// Posts a form as a browser does from the wizard's own page.
    async fn post(&self, path: &str, cookie: &str, fields: &[(&str, &str)]) -> Answer {
        let host = self.host();
        self.post_from(
            path,
            cookie,
            fields,
            &host,
            &format!("http://{host}"),
            "same-origin",
        )
        .await
    }

    async fn post_from(
        &self,
        path: &str,
        cookie: &str,
        fields: &[(&str, &str)],
        host: &str,
        origin: &str,
        site: &str,
    ) -> Answer {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.raw(&format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nSec-Fetch-Site: {site}\r\nCookie: {cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
        .await
    }

    /// Enters the code; the session's cookie and form token.
    async fn sign_in(&self) -> (String, String) {
        let answer = self.post("/code", "", &[("code", CODE)]).await;
        assert_eq!((answer.status, answer.location()), (303, "/settings"));
        let cookie = answer.header("set-cookie").expect("a cookie");
        let cookie = cookie.split(';').next().expect("a pair").to_owned();
        let token = self.get("/settings", &cookie).await.form_token();
        (cookie, token)
    }

    async fn end(self) -> End {
        timeout(Duration::from_secs(10), self.server)
            .await
            .expect("the wizard ends")
            .expect("the wizard does not panic")
    }
}

fn valid<'a>(token: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("form_token", token),
        ("profile", "production"),
        ("name", "payments"),
        ("topology", "standalone"),
        ("issuer", ""),
    ]
}

#[tokio::test]
async fn the_code_buys_one_session_that_creates_one_bundle() {
    let wizard = Running::start(quick()).await;
    let start = wizard.get("/", "").await;
    assert_eq!(start.status, 200);
    assert!(start.body.contains("name=\"code\""));

    // Typed in lower case, without its hyphens and with look-alikes.
    let typed = CODE
        .to_ascii_lowercase()
        .replace('-', " ")
        .replace('1', "l");
    let answer = wizard.post("/code", "", &[("code", &typed)]).await;
    assert_eq!(answer.status, 303);
    let set = answer.header("set-cookie").expect("a cookie").to_owned();
    assert!(
        set.ends_with("; Path=/; HttpOnly; SameSite=Strict"),
        "{set}"
    );
    let cookie = set.split(';').next().expect("a pair").to_owned();

    // It is consumed, and says nothing to anyone without the cookie.
    let again = wizard.post("/code", "", &[("code", CODE)]).await;
    assert_eq!(again.status, 403);
    assert!(again.header("set-cookie").is_none());
    assert_eq!(wizard.get("/", "").await.status, 403);

    let token = wizard.get("/settings", &cookie).await.form_token();
    assert_eq!(wizard.get("/review", &cookie).await.location(), "/settings");
    let answer = wizard.post("/settings", &cookie, &valid(&token)).await;
    assert_eq!((answer.status, answer.location()), (303, "/review"));
    let review = wizard.get("/review", &cookie).await;
    assert!(review.body.contains("payments"));
    assert!(!review.body.contains(CODE));
    assert_eq!(wizard.created.load(Ordering::SeqCst), 0);

    let done = wizard
        .post("/create", &cookie, &[("form_token", &token)])
        .await;
    assert_eq!(done.status, 200);
    let created = Arc::clone(&wizard.created);
    assert_eq!(wizard.end().await, End::Finished);
    assert_eq!(created.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn every_answer_is_locked_down_and_unstored() {
    let wizard = Running::start(quick()).await;
    let (cookie, _) = wizard.sign_in().await;
    for answer in [
        wizard.get("/settings", &cookie).await,
        wizard.get("/style.css", "").await,
        wizard.get("/nowhere", "").await,
        wizard.get("/settings", "").await,
        wizard
            .raw("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            .await,
        wizard.post("/code", "", &[("code", CODE)]).await,
    ] {
        for (name, value) in [
            ("cache-control", "no-store"),
            ("content-security-policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "same-origin"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-resource-policy", "same-origin"),
        ] {
            assert_eq!(answer.header(name), Some(value), "{}", answer.head);
        }
        assert!(answer.header("access-control-allow-origin").is_none());
        assert!(!answer.body.contains("<script"), "no page has a script");
        assert!(!answer.body.contains("style=\""), "the CSP would refuse it");
    }
}

#[tokio::test]
async fn only_loopback_hosts_are_answered() {
    let wizard = Running::start(quick()).await;
    let port = wizard.port;
    for host in [
        "127.0.0.1".to_owned(),
        "localhost:9000".to_owned(),
        "LOCALHOST".to_owned(),
        "[::1]".to_owned(),
        format!("[::1]:{port}"),
    ] {
        let answer = wizard
            .raw(&format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"))
            .await;
        assert_eq!(answer.status, 200, "{host}");
    }
    for request in [
        "Host: evil.example\r\n".to_owned(),
        format!("Host: evil.example:{port}\r\n"),
        "Host: 127.0.0.1.evil.example\r\n".to_owned(),
        "Host: localhost.evil.example\r\n".to_owned(),
        "Host: evil.example@127.0.0.1\r\n".to_owned(),
        "Host: 127.0.0.1:80:80\r\n".to_owned(),
        "Host: 127.0.0.1:99999\r\n".to_owned(),
        "Host: [::1].evil.example\r\n".to_owned(),
        "Host: 0.0.0.0\r\n".to_owned(),
        "Host: \r\n".to_owned(),
        String::new(),
        "Host: 127.0.0.1\r\nHost: evil.example\r\n".to_owned(),
        "Host: 127.0.0.1\r\nHost: 127.0.0.1\r\n".to_owned(),
    ] {
        let answer = wizard
            .raw(&format!("GET / HTTP/1.1\r\n{request}\r\n"))
            .await;
        assert!(
            matches!(answer.status, 400 | 403),
            "{request:?}: {}",
            answer.head
        );
        assert!(!answer.body.contains("name=\"code\""), "{request:?}");
    }
    let absolute = wizard
        .raw("GET http://evil.example/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await;
    assert_eq!(absolute.status, 403);
}

#[tokio::test]
async fn a_form_from_another_origin_is_refused_and_costs_no_attempt() {
    let wizard = Running::start(quick()).await;
    let host = wizard.host();
    let own = format!("http://{host}");
    for (origin, site) in [
        ("http://evil.example", "cross-site"),
        ("null", "same-origin"),
        (own.as_str(), "cross-site"),
        (own.as_str(), "same-site"),
        (own.as_str(), "none"),
        ("http://127.0.0.1:1", "same-origin"),
        (&format!("https://{host}"), "same-origin"),
        (&format!("{own}/"), "same-origin"),
    ] {
        for _ in 0..2 {
            let answer = wizard
                .post_from("/code", "", &[("code", "wrong")], &host, origin, site)
                .await;
            assert_eq!(answer.status, 403, "{origin} {site}");
        }
    }
    // Neither header at all, as from an old browser or a plain client.
    let bare = wizard
        .raw(&format!(
            "POST /code HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 6\r\n\r\ncode=x"
        ))
        .await;
    assert_eq!(bare.status, 403);
    // All five attempts are still there, so the right code works.
    wizard.sign_in().await;
}

#[tokio::test]
async fn the_fifth_wrong_code_ends_the_wizard() {
    let wizard = Running::start(quick()).await;
    for left in ["4 attempts", "3 attempts", "2 attempts", "1 attempt"] {
        let answer = wizard.post("/code", "", &[("code", "ABCDE")]).await;
        assert_eq!(answer.status, 403);
        assert!(answer.body.contains(left), "{left}");
    }
    let answer = wizard.post("/code", "", &[("code", "ABCDE")]).await;
    assert!(answer.body.contains("Setup has ended"));
    // The right one is too late.
    let late = wizard.post("/code", "", &[("code", CODE)]).await;
    assert!(late.header("set-cookie").is_none());
    assert_eq!(wizard.end().await, End::Refused(Code::WizardCodeRefused));
}

#[tokio::test]
async fn nothing_is_reachable_without_the_cookie_and_the_form_token() {
    let wizard = Running::start(quick()).await;
    let (cookie, token) = wizard.sign_in().await;
    let (name, value) = cookie.split_once('=').expect("a pair");
    let flipped = if value.starts_with('0') { "1" } else { "0" };
    for wrong in [
        String::new(),
        format!("{name}={flipped}{}", &value[1..]),
        format!("{name}="),
        format!("other={value}"),
    ] {
        for path in ["/settings", "/create", "/cancel"] {
            let answer = wizard.post(path, &wrong, &valid(&token)).await;
            assert_eq!((answer.status, answer.location()), (303, "/"), "{path}");
        }
        assert_ne!(wizard.get("/settings", &wrong).await.status, 200);
    }
    for path in ["/settings", "/create", "/cancel"] {
        let wrong = "0".repeat(64);
        let answer = wizard.post(path, &cookie, &[("form_token", &wrong)]).await;
        assert_eq!(answer.status, 403, "{path}");
        let answer = wizard
            .post(path, &cookie, &[("profile", "production")])
            .await;
        assert_eq!(answer.status, 400, "{path}");
    }
    assert_eq!(wizard.created.load(Ordering::SeqCst), 0);
    assert!(!wizard.server.is_finished());
}

#[tokio::test]
async fn a_form_holds_its_own_fields_once_and_nothing_else() {
    let wizard = Running::start(quick()).await;
    let (cookie, token) = wizard.sign_in().await;
    let mut missing = valid(&token);
    missing.pop();
    let mut twice = valid(&token);
    twice.push(("name", "other"));
    let mut unknown = valid(&token);
    unknown.push(("output", "/etc"));
    let mut many = valid(&token);
    many.extend(std::iter::repeat_n(("auth_method", "bearer_token"), 64));
    for fields in [missing, twice, unknown, many] {
        assert_eq!(wizard.post("/settings", &cookie, &fields).await.status, 400);
    }
    let answer = wizard
        .post("/create", &cookie, &[("form_token", &token), ("name", "x")])
        .await;
    assert_eq!(answer.status, 400);
    let host = wizard.host();
    let json = wizard
        .raw(&format!(
            "POST /settings HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nSec-Fetch-Site: same-origin\r\nCookie: {cookie}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ))
        .await;
    assert_eq!(json.status, 415);
    let answer = wizard.raw(&format!("PUT /settings HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n")).await;
    assert_eq!(
        (answer.status, answer.header("allow")),
        (405, Some("GET, POST"))
    );
    assert_eq!(wizard.get("/?code=x", "").await.status, 404);
}

#[tokio::test]
async fn hostile_text_comes_back_only_as_text() {
    let wizard = Running::start(quick()).await;
    let (cookie, token) = wizard.sign_in().await;
    let fields = [
        ("form_token", token.as_str()),
        ("profile", HOSTILE),
        ("name", HOSTILE),
        ("topology", HOSTILE),
        ("issuer", HOSTILE),
        ("auth_method", HOSTILE),
    ];
    let answer = wizard.post("/settings", &cookie, &fields).await;
    assert_eq!(answer.status, 422);
    assert!(!answer.body.contains("<script"));
    assert_eq!(
        answer
            .body
            .matches("&quot;&gt;&lt;script&gt;zqcanary")
            .count(),
        2,
        "the name and the issuer are shown again, escaped"
    );
    // An issuer may hold an apostrophe or a bracket, and reaches the review.
    let issuer = "https://idp.example.test/<b>'&amp;";
    let mut fields = valid(&token);
    fields[4] = ("issuer", issuer);
    fields.push(("auth_method", "bearer_token"));
    assert_eq!(
        wizard.post("/settings", &cookie, &fields).await.location(),
        "/review"
    );
    let review = wizard.get("/review", &cookie).await;
    assert!(!review.body.contains("<b>"));
    assert!(review.body.contains("&lt;b&gt;&#39;&amp;amp;"));
}

#[test]
fn problems_name_the_fields_the_answers_reader_refused() {
    let form = |name: &str, topology: &str, issuer: &str, methods: &[&str]| Form {
        profile: "production".to_owned(),
        name: name.to_owned(),
        topology: topology.to_owned(),
        issuer: issuer.to_owned(),
        auth_methods: methods.iter().map(|method| (*method).to_owned()).collect(),
    };
    let issuer = "https://idp.example.test";
    for (given, expected) in [
        (form("Bad Name", "standalone", "", &[]), vec![Problem::Name]),
        (form("ok", "both", "", &[]), vec![Problem::Topology]),
        (
            form(
                "ok",
                "standalone",
                "http://idp.example.test",
                &["bearer_token"],
            ),
            vec![Problem::Issuer],
        ),
        (
            form("ok", "standalone", "", &["bearer_token"]),
            vec![Problem::Issuer],
        ),
        (
            form("ok", "standalone", issuer, &[]),
            vec![Problem::AuthMethods],
        ),
        (
            form("ok", "standalone", issuer, &["password"]),
            vec![Problem::AuthMethods],
        ),
        (
            form("ok", "cluster", issuer, &["bearer_token"]),
            vec![Problem::Operator],
        ),
    ] {
        assert_eq!(given.answers().expect_err("refused"), expected, "{given:?}");
    }
    let mut unknown = form("ok", "standalone", "", &[]);
    unknown.profile = "staging".to_owned();
    assert_eq!(unknown.answers().expect_err("refused"), [Problem::Profile]);
    let (profile, answers) = form("ok", "standalone", issuer, &["bearer_token"])
        .answers()
        .expect("accepted");
    assert_eq!(profile, Profile::Production);
    assert_eq!(answers.operator().expect("an operator").issuer(), issuer);
}

#[tokio::test]
async fn oversized_and_slow_requests_are_cut_off() {
    let wizard = Running::start(Limits {
        request: Duration::from_millis(300),
        ..quick()
    })
    .await;
    let host = wizard.host();
    let head = format!(
        "POST /code HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\n"
    );
    let large = format!("code={}", "x".repeat(MAX_BODY_BYTES));
    let answer = wizard
        .raw(&format!(
            "{head}Content-Length: {}\r\n\r\n{large}",
            large.len()
        ))
        .await;
    assert_eq!(answer.status, 413);
    let answer = wizard
        .raw(&format!(
            "GET / HTTP/1.1\r\nHost: {host}\r\nX: {}\r\n\r\n",
            "x".repeat(2 * MAX_HEADER_BYTES)
        ))
        .await;
    assert_ne!(answer.status, 200);
    // Headers or a body that never finish: the deadline closes both.
    for partial in [
        format!("GET / HTTP/1.1\r\nHost: {host}\r\n"),
        format!("{head}Content-Length: 100\r\n\r\ncode="),
    ] {
        let answer = timeout(Duration::from_secs(5), wizard.raw(&partial))
            .await
            .expect("the connection closes");
        assert_eq!(answer.status, 0, "{}", answer.head);
    }
    // Idle connections beyond the bound do not end it.
    let mut idle = Vec::new();
    for _ in 0..MAX_CONNECTIONS + 4 {
        idle.push(TcpStream::connect(("127.0.0.1", wizard.port)).await);
    }
    assert_eq!(wizard.get("/", "").await.status, 200);
}

#[tokio::test]
async fn it_ends_when_the_code_the_session_or_its_life_runs_out() {
    let short = Duration::from_millis(150);
    let expired = End::Refused(Code::WizardExpired);
    let wizard = Running::start(Limits {
        code: short,
        ..quick()
    })
    .await;
    assert_eq!(wizard.end().await, expired, "no code was entered");

    let wizard = Running::start(Limits {
        idle: short,
        ..quick()
    })
    .await;
    let _ = wizard.sign_in().await;
    assert_eq!(wizard.end().await, expired, "the session was left idle");

    // Use keeps the session, but not beyond the total.
    let started = Instant::now();
    let wizard = Running::start(Limits {
        idle: Duration::from_millis(400),
        total: Duration::from_millis(900),
        ..quick()
    })
    .await;
    let (cookie, _) = wizard.sign_in().await;
    while !wizard.server.is_finished() && started.elapsed() < Duration::from_secs(5) {
        if started.elapsed() < Duration::from_millis(800) {
            assert_eq!(wizard.get("/settings", &cookie).await.status, 200);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(wizard.end().await, expired);
}

#[tokio::test]
async fn cancelling_or_a_failed_write_ends_it_without_a_bundle() {
    let wizard = Running::start(quick()).await;
    let (cookie, token) = wizard.sign_in().await;
    let answer = wizard
        .post("/cancel", &cookie, &[("form_token", &token)])
        .await;
    assert!(answer.body.contains("No bundle was written"));
    let created = Arc::clone(&wizard.created);
    assert_eq!(wizard.end().await, End::Refused(Code::WizardCancelled));
    assert_eq!(created.load(Ordering::SeqCst), 0);

    let wizard = Running::writing(quick(), false).await;
    let (cookie, token) = wizard.sign_in().await;
    wizard.post("/settings", &cookie, &valid(&token)).await;
    let answer = wizard
        .post("/create", &cookie, &[("form_token", &token)])
        .await;
    assert_eq!(answer.status, 409);
    assert_eq!(wizard.end().await, End::NotWritten);
}

#[test]
fn setup_codes_are_random_and_typeable() {
    let codes: std::collections::BTreeSet<_> = (0..64)
        .map(|_| SetupCode::new().expect("random").0.to_string())
        .collect();
    assert_eq!(codes.len(), 64);
    for code in codes {
        let groups: Vec<_> = code.split('-').collect();
        assert_eq!(groups.len(), CODE_SYMBOLS / CODE_GROUP);
        assert!(groups.iter().all(|group| group.len() == CODE_GROUP
            && group.bytes().all(|byte| CODE_ALPHABET.contains(&byte))));
        assert_eq!(code_digest(&code), code_digest(&code.to_ascii_lowercase()));
    }
}

#[test]
fn the_command_refuses_before_it_listens() {
    let parent = Fixture::empty();
    let output = parent.root.join("out");
    let output = output.to_str().expect("UTF-8");
    // Standard error is not a terminal here, and the code is not put in a log.
    let (exit, captured) = run_words(&["init", "--web", "--output", output, "--format", "json"]);
    assert_eq!(exit, Exit::Usage);
    assert_eq!(codes(&report(&captured)), ["init.web_no_terminal"]);
    assert!(captured.stderr().is_empty());

    let taken: PathBuf = parent.root.join("code");
    std::fs::write(&taken, "kept").expect("writes");
    let taken_text = taken.to_str().expect("UTF-8");
    let (exit, _) = run_words(&[
        "init",
        "--web",
        "--output",
        output,
        "--code-file",
        taken_text,
    ]);
    assert_eq!(exit, Exit::Failure);
    assert_eq!(std::fs::read_to_string(&taken).expect("reads"), "kept");

    for words in [
        &["init", "--web", "--output", output, "--answers", taken_text][..],
        &[
            "init",
            "--profile",
            "production",
            "--output",
            output,
            "--code-file",
            taken_text,
        ],
        &["init", "--output", output],
    ] {
        assert_eq!(run_words(words).0, Exit::Usage, "{words:?}");
    }
    let used = parent.path();
    let (exit, _) = run_words(&["init", "--web", "--output", used, "--code-file", output]);
    assert_eq!(exit, Exit::Conflict, "a used directory is refused first");
    assert!(!PathBuf::from(output).exists());
}

#[test]
fn the_wizard_connects_to_nothing_and_binds_only_loopback() {
    let source = include_str!("../web.rs");
    assert!(!source.contains("connect("));
    assert_eq!(source.matches("TcpListener::bind(").count(), 2);
    assert_eq!(source.matches("::LOCALHOST").count(), 2);
}
