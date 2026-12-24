//! Header hardening middleware.
//!
//! Goals:
//! - Strip spoofable identity headers coming from the client.
//! - Add baseline security headers to every HTTP response.
//!
//! This middleware should run near the edge so downstream layers cannot be
//! confused by attacker-controlled identity metadata.
//!
//! Response headers fall into two classes. A *floor* is a guarantee the gateway
//! makes about its own origin, so it is written even when the response already
//! carries a value: a proxied upstream must not be able to lower it. A
//! *default* is a policy only the application behind the route can size, so an
//! explicit value from the route wins and the baseline covers the responses
//! that express nothing.

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use http::{header, HeaderMap, HeaderName, HeaderValue, Uri};

use crate::{config::Config, inbound_tls::ConnectionScheme, upstream_route};

/// How long a browser keeps using HTTPS for the gateway's host after it has
/// seen one response: one year, the shortest period OWASP ASVS 3.4.1 accepts.
const HSTS_MAX_AGE_SECS: u64 = 31_536_000;
const HSTS_VALUE: &str = "max-age=31536000; includeSubDomains";

/// Which responses tell the browser to come back over HTTPS only.
///
/// A response does when the listener that carried its request terminated TLS,
/// or when `GATEWAY_PUBLIC_URL` says a proxy in front of the gateway did. The
/// request's own forwarding headers never decide it.
#[derive(Clone, Copy, Debug, Default)]
pub struct TransportSecurityPolicy {
    public_url_is_https: bool,
}

impl TransportSecurityPolicy {
    pub fn from_config(config: &Config) -> Self {
        Self {
            public_url_is_https: config
                .gateway_public_url
                .as_deref()
                .and_then(|url| url.parse::<Uri>().ok())
                .is_some_and(|url| url.scheme() == Some(&http::uri::Scheme::HTTPS)),
        }
    }

    /// `localhost` names are left out: a browser applies the policy to every
    /// port of a host, so one TLS test on a workstation would otherwise break
    /// each plain-HTTP development server on it for a year.
    fn applies_to(self, req: &Request) -> bool {
        let https = self.public_url_is_https
            || req.extensions().get::<ConnectionScheme>() == Some(&ConnectionScheme::Https);
        https
            && !upstream_route::request_host_without_port(req.uri(), req.headers()).is_some_and(
                |host| {
                    let host = host.trim_end_matches('.').to_ascii_lowercase();
                    host == "localhost" || host.ends_with(".localhost")
                },
            )
    }
}

/// The baseline `permissions-policy`. It denies the asynchronous clipboard
/// API (`clipboard-read`, `clipboard-write`) along with the device and
/// payment features, and the admin UI serves this same value explicitly
/// (issue #242): nothing in the console reads or writes the clipboard, so a
/// token, a template or any other value leaves the page only when the
/// operator selects it and copies it with the keyboard or a context menu.
pub(crate) const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(), camera=(), clipboard-read=(), clipboard-write=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()";

/// Request headers that must never be trusted from untrusted clients.
///
/// These are stripped to prevent privilege escalation via header spoofing,
/// including identity, authorization, proxy-auth, and method/URL override
/// metadata.
///
/// Note: `x-forwarded-for` and `x-real-ip` are intentionally preserved because
/// canonical client-IP extraction accepts them only when the direct connection
/// peer belongs to an explicitly configured trusted proxy CIDR. The
/// reverse-proxy fallback removes both before upstream egress and emits
/// gateway-controlled values instead.
///
/// `x-forwarded-host` and `x-forwarded-proto` are stripped because spoofed
/// values can poison URL generation, auth redirects, and cookie domains.
const SPOOFABLE_REQUEST_HEADERS: &[&str] = &[
    // Forwarded routing metadata that can influence URL generation.
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
    // User and organization identity claims injected by auth gateways.
    "x-user-id",
    "x-user",
    "x-user-email",
    "x-email",
    "x-org-id",
    "x-org",
    "x-roles",
    "x-role",
    "x-permissions",
    "x-session-id",
    "x-auth-user",
    "x-auth-email",
    "x-auth-roles",
    "x-forwarded-user",
    "x-forwarded-email",
    "x-forwarded-roles",
    // Reverse-proxy, SSO, OAuth2 Proxy, and mTLS identity assertions.
    "x-remote-user",
    "x-authenticated-user",
    "x-auth-request-user",
    "x-auth-request-email",
    "x-auth-request-groups",
    "x-forwarded-client-cert",
    "x-ssl-client-cert",
    // Client-certificate assertions, in every spelling the common TLS
    // terminators use: nginx (`ssl-client-*`), HAProxy and Traefik
    // (`x-forwarded-tls-client-cert*`), and the hand-rolled `x-client-*` pairs
    // that appear in front of internal services. GreenGateway never reads any
    // of these -- a certificate identity here can only come from a handshake
    // this process terminated -- but an upstream behind it very well might, and
    // an upstream that trusts its front proxy is exactly the reader these
    // headers are aimed at. Stripping them means a caller cannot borrow the
    // gateway's position in the topology to assert an identity it did not
    // authenticate as.
    "ssl-client-cert",
    "ssl-client-verify",
    "ssl-client-subject-dn",
    "ssl-client-issuer-dn",
    "x-ssl-client-verify",
    "x-ssl-client-s-dn",
    "x-ssl-client-i-dn",
    "x-ssl-client-subject-dn",
    "x-ssl-client-issuer-dn",
    "x-ssl-client-fingerprint",
    "x-ssl-client-serial",
    "x-client-cert",
    "x-client-verify",
    "x-client-dn",
    "x-client-subject-dn",
    "x-client-fingerprint",
    "x-forwarded-tls-client-cert",
    "x-forwarded-tls-client-cert-info",
    "x-spiffe-id",
    // Authorization scopes, groups, and tenant claims.
    "x-groups",
    "x-group",
    "x-scope",
    "x-scopes",
    "x-tenant-id",
    // Method and URL overrides that can bypass scoped authorization.
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
    // Upstream proxy credentials.
    "proxy-authorization",
];

/// Removes every [`SPOOFABLE_REQUEST_HEADERS`] entry, in whatever mix of `-` and
/// `_` it is spelled: CGI, WSGI and similar upstreams read `X_User_Id` and
/// `X-User-Id` as the same variable.
fn strip_spoofable_headers(headers: &mut HeaderMap) {
    for &header in SPOOFABLE_REQUEST_HEADERS {
        headers.remove(header);
    }
    let respelled = headers
        .keys()
        .filter(|name| {
            name.as_str().contains('_')
                && SPOOFABLE_REQUEST_HEADERS.contains(&name.as_str().replace('_', "-").as_str())
        })
        .cloned()
        .collect::<Vec<_>>();
    for name in respelled {
        headers.remove(name);
    }
}

pub async fn header_hardening_middleware(
    State(transport_security): State<TransportSecurityPolicy>,
    mut req: Request,
    next: Next,
) -> Response {
    let require_https = transport_security.applies_to(&req);
    strip_spoofable_headers(req.headers_mut());

    let mut res = next.run(req).await;
    let headers = res.headers_mut();

    // Floor: `nosniff` is the only value this header has ever meant, so a
    // response carrying anything else is not expressing a policy, it is
    // removing one. MIME confusion lands on the gateway's origin, not the
    // upstream's, so the gateway keeps the decision.
    headers.insert(
        "x-content-type-options",
        "nosniff".parse().expect("static header value should parse"),
    );

    // Floor: framing binds the gateway's origin, where the admin session and
    // CSRF cookies live, so an upstream cannot hand its own responses to an
    // attacker's frame. An upstream that restricts framing itself keeps its
    // value, and one that genuinely wants to be framed says so with
    // `frame-ancestors`, which browsers honour over `x-frame-options`.
    if !restricts_framing(headers) {
        headers.insert(
            "x-frame-options",
            "DENY".parse().expect("static header value should parse"),
        );
    }

    // Floor: the host is the gateway's, and the admin session lives on it, so
    // an upstream may ask for a longer policy but not a shorter or narrower
    // one. It covers subdomains (OWASP ASVS 5.0.0, 3.4.1): a name under the
    // gateway's host that answers over plain HTTP could otherwise be used to
    // set cookies for it.
    if require_https && !keeps_https_strict_enough(headers) {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS_VALUE),
        );
    }

    // The rest are defaults. `referrer-policy` trades privacy against apps that
    // need `Referer` for their own checks, `permissions-policy` gates features a
    // proxied app may legitimately use, and `cross-origin-resource-policy`
    // decides who may embed the route's own resources. The admin UI is the
    // in-tree proof for `content-security-policy`: it serves its own because the
    // baseline `default-src 'none'` would refuse to load its bundle, and every
    // proxied app with a UI is in the same position.
    headers.entry("referrer-policy").or_insert(
        "no-referrer"
            .parse()
            .expect("static header value should parse"),
    );
    headers.entry("permissions-policy").or_insert(
        PERMISSIONS_POLICY
            .parse()
            .expect("static header value should parse"),
    );
    headers.entry("cross-origin-resource-policy").or_insert(
        "same-site"
            .parse()
            .expect("static header value should parse"),
    );
    headers.entry("content-security-policy").or_insert(
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
            .parse()
            .expect("static header value should parse"),
    );

    res
}

/// Whether the response already restricts framing with a directive a browser
/// acts on.
///
/// Browsers honour only `DENY` and `SAMEORIGIN`, and ignore the header entirely
/// when it repeats. Everything else -- `ALLOWALL`, the obsolete `ALLOW-FROM`, a
/// typo -- leaves the response framable, so the gateway reads it as no policy
/// rather than as the application's choice.
fn restricts_framing(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all("x-frame-options").iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }

    value.to_str().is_ok_and(|value| {
        let value = value.trim();
        value.eq_ignore_ascii_case("deny") || value.eq_ignore_ascii_case("sameorigin")
    })
}

/// Whether the response already carries one `strict-transport-security` value
/// that a browser will act on, that lasts at least as long as the gateway's
/// own and that covers subdomains as well.
///
/// A browser may ignore the whole header when any part of it breaks the
/// grammar of RFC 6797 section 6.1, such as a directive that repeats, so a
/// value counts only when all of it is well formed.
fn keeps_https_strict_enough(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::STRICT_TRANSPORT_SECURITY).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut seen = Vec::new();
    let mut lasts = false;
    for directive in value.split(';').map(str::trim) {
        if directive.is_empty() {
            continue;
        }
        let (name, argument) = match directive.split_once('=') {
            Some((name, argument)) => (name.trim_end(), Some(argument.trim_start())),
            None => (directive, None),
        };
        // A directive's name is a token, compared without case, as a header's
        // name is.
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            return false;
        };
        let well_formed = match (name.as_str(), argument) {
            ("max-age", Some(argument)) => {
                let seconds = unquoted(argument);
                lasts = seconds
                    .parse::<u64>()
                    .is_ok_and(|seconds| seconds >= HSTS_MAX_AGE_SECS);
                seconds.bytes().all(|byte| byte.is_ascii_digit())
            }
            ("max-age", None) | ("includesubdomains", Some(_)) => false,
            (_, Some(argument)) => HeaderName::from_bytes(unquoted(argument).as_bytes()).is_ok(),
            (_, None) => true,
        };
        if !well_formed || seen.contains(&name) {
            return false;
        }
        seen.push(name);
    }
    lasts && seen.iter().any(|name| name == "includesubdomains")
}

/// The content of a quoted string, or the argument itself when it has no
/// quotes. An unpaired quote stays, and is then no digit and no token.
fn unquoted(argument: &str) -> &str {
    argument
        .strip_prefix('"')
        .and_then(|argument| argument.strip_suffix('"'))
        .unwrap_or(argument)
}

#[cfg(test)]
#[path = "headers_tests.rs"]
mod tests;
