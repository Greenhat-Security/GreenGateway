//! Shared upstream-route selection used by authorization and proxy forwarding.

use std::net::Ipv6Addr;

use http::{header, HeaderMap, Method, Uri};

use crate::{path_match::path_prefix_matches, request_bounds::MAX_REQUEST_HOST_BYTES};

/// Fixed bounds for the opt-in GreenPM research transport profile. These are
/// not grants: authentication, route policy and CSRF still run before forwarding.
pub(crate) const GREENPM_EVIDENCE_REQUEST_BYTES: usize = 1_572_864;
pub(crate) const GREENPM_RESEARCH_EXPORT_BYTES: usize = 23_068_672;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GreenPmResearchOperation {
    Upload,
    Export,
}

pub(crate) fn greenpm_research_operation(
    route_id: &str,
    method: &Method,
    uri: &Uri,
) -> Option<GreenPmResearchOperation> {
    // Compare the raw path. Encoded separators, escaped UUIDs, dot segments,
    // suffixes, query switches and method aliases cannot widen either budget.
    if route_id != "greenpm-owned" || uri.query().is_some() {
        return None;
    }
    let parts = uri.path().split('/').collect::<Vec<_>>();
    let ["", "api", "greenpm-owned", resource, id, "research", action] = parts.as_slice() else {
        return None;
    };
    if id.len() != 36
        || !id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
    {
        return None;
    }
    match (*resource, *action, method) {
        ("tasks", "evidence", &Method::POST) => Some(GreenPmResearchOperation::Upload),
        ("projects", "export", &Method::GET) => Some(GreenPmResearchOperation::Export),
        _ => None,
    }
}

pub(crate) trait RouteMatch {
    fn path_prefix(&self) -> Option<&str>;
    fn host(&self) -> Option<&str>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProxyRouteAuthorizationContext {
    pub(crate) route_id: Option<String>,
    pub(crate) host: String,
    pub(crate) path_prefix: Option<String>,
    pub(crate) upstream_origin: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProxyRouteObservationContext {
    pub(crate) route_id: Option<String>,
    pub(crate) route_host: Option<String>,
    pub(crate) route_path_prefix: Option<String>,
    pub(crate) upstream_origin: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProxyRouteClassificationCompleted;

/// The canonical spelling of a percent-encoded request path, present only
/// when route classification admitted it for a route with
/// `allow_encoded_path` (ADR-0012). Rate limiting and authorization judge
/// this spelling; the upstream receives the bytes the client sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CanonicalRequestPath(pub(crate) std::sync::Arc<str>);

impl ProxyRouteObservationContext {
    #[cfg(test)]
    pub(crate) fn new(
        route_host: Option<String>,
        route_path_prefix: Option<String>,
        upstream_origin: String,
    ) -> Self {
        Self {
            route_id: None,
            route_host,
            route_path_prefix,
            upstream_origin,
        }
    }

    pub(crate) fn new_with_route_id(
        route_id: String,
        route_host: Option<String>,
        route_path_prefix: Option<String>,
        upstream_origin: String,
    ) -> Self {
        Self {
            route_id: Some(route_id),
            route_host,
            route_path_prefix,
            upstream_origin,
        }
    }

    pub(crate) fn authorization_context(&self) -> Option<ProxyRouteAuthorizationContext> {
        Some(
            ProxyRouteAuthorizationContext::new(
                self.route_host.clone()?,
                self.route_path_prefix.clone(),
                self.upstream_origin.clone(),
            )
            .with_route_id(self.route_id.clone()),
        )
    }
}

impl ProxyRouteAuthorizationContext {
    pub(crate) fn new(host: String, path_prefix: Option<String>, upstream_origin: String) -> Self {
        Self {
            route_id: None,
            host,
            path_prefix,
            upstream_origin,
        }
    }

    fn with_route_id(mut self, route_id: Option<String>) -> Self {
        self.route_id = route_id;
        self
    }
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthorizationRouteMatch {
    path_prefix: Option<String>,
    host: Option<String>,
}

#[cfg(test)]
impl AuthorizationRouteMatch {
    pub(crate) fn new(path_prefix: Option<String>, host: Option<String>) -> Self {
        Self { path_prefix, host }
    }
}

#[cfg(test)]
impl RouteMatch for AuthorizationRouteMatch {
    fn path_prefix(&self) -> Option<&str> {
        self.path_prefix.as_deref()
    }

    fn host(&self) -> Option<&str> {
        self.host.as_deref()
    }
}

pub(crate) fn matching_route<'a, T: RouteMatch>(
    routes: &'a [T],
    path: &str,
    request_host: Option<&str>,
) -> Option<&'a T> {
    let mut best = None::<(&T, usize, bool)>;

    for route in routes {
        if !route_matches(route, path, request_host) {
            continue;
        }

        let prefix_len = route.path_prefix().map_or(0, str::len);
        let host_specific = route.host().is_some();
        let should_replace = match best {
            Some((_, best_prefix_len, best_host_specific)) => {
                prefix_len > best_prefix_len
                    || (prefix_len == best_prefix_len && host_specific && !best_host_specific)
            }
            None => true,
        };

        if should_replace {
            best = Some((route, prefix_len, host_specific));
        }
    }

    best.map(|(route, _, _)| route)
}

/// The request's host as request admission and routing read it: the `Host`
/// field, or the request target's authority (`:authority` on HTTP/2, the
/// absolute-form target on HTTP/1.1), which RFC 9110 section 7.2 says serves
/// the same purpose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostHeader {
    /// No `Host` field and no authority, or values that are empty. RFC 9110
    /// permits an empty host, so an empty value names no host without being
    /// malformed.
    Absent,
    /// Exactly one syntactically valid host, reduced to its host: port and
    /// IPv6 brackets removed, ASCII lower-cased.
    Present(String),
    /// A value that names no host: a repeated `Host` field, not visible
    /// ASCII, a bracketed value that is not an IPv6 literal, a port that is not
    /// a port, a character RFC 3986 does not allow in a host, or a `Host` field
    /// that disagrees with the request target's authority (RFC 9113 section
    /// 8.3.1).
    Malformed,
    /// A well-formed host longer than [`MAX_REQUEST_HOST_BYTES`].
    TooLong,
}

/// Classifies the request's host from its `Host` field and its target URI.
///
/// Request admission answers `Malformed` with `400` and `TooLong` with `431`,
/// so authorization and the policy kernel, which run after admission, see
/// either no host or a bare one within the bound. Route classification and
/// observation run before admission (`routing.rs` layers them after
/// `validate_request`, so they execute first) and read
/// [`request_host_without_port`], which answers `None` for an absent, malformed
/// and oversized host alike; a request admission then refuses is classified and
/// observed as a host-less request.
///
/// hyper places an HTTP/2 `:authority` on the URI and never copies it into a
/// `Host` field, so reading only the field would leave the gRPC listener's
/// host unbounded and unmatched. Both sources are judged by the same rules,
/// and when both are present they must agree, port included: a `Host` naming a
/// different entity from `:authority` is malformed (RFC 9113 section 8.3.1),
/// and a disagreement is a smuggling signal rather than a client convention.
///
/// The parse is strict where its predecessor was lenient (`[a:b:c]` no longer
/// yields `a:b:c`, and `host:x` no longer yields `host`), because a host that
/// is not a host is malformed input rather than a request for the unbound
/// routes.
pub(crate) fn host_header(uri: &Uri, headers: &HeaderMap) -> HostHeader {
    let (from_field, raw_field) = host_field(headers);
    let (from_authority, raw_authority) = match uri.authority() {
        Some(authority) => classify_host_value(authority.as_str()),
        None => (HostHeader::Absent, String::new()),
    };
    match (from_field, from_authority) {
        (HostHeader::Malformed, _) | (_, HostHeader::Malformed) => HostHeader::Malformed,
        (HostHeader::TooLong, _) | (_, HostHeader::TooLong) => HostHeader::TooLong,
        (HostHeader::Present(host), HostHeader::Present(_)) => {
            if raw_field == raw_authority {
                HostHeader::Present(host)
            } else {
                HostHeader::Malformed
            }
        }
        (HostHeader::Present(host), HostHeader::Absent)
        | (HostHeader::Absent, HostHeader::Present(host)) => HostHeader::Present(host),
        (HostHeader::Absent, HostHeader::Absent) => HostHeader::Absent,
    }
}

/// The `Host` field alone, with its trimmed lower-cased raw value kept for the
/// comparison against the target's authority.
fn host_field(headers: &HeaderMap) -> (HostHeader, String) {
    let mut values = headers.get_all(header::HOST).iter();
    let Some(value) = values.next() else {
        return (HostHeader::Absent, String::new());
    };
    if values.next().is_some() {
        // RFC 9110 section 7.2: more than one Host is a 400, and which one to
        // believe is exactly the question a request smuggler wants answered.
        return (HostHeader::Malformed, String::new());
    }
    let Ok(value) = value.to_str() else {
        return (HostHeader::Malformed, String::new());
    };
    classify_host_value(value)
}

fn classify_host_value(value: &str) -> (HostHeader, String) {
    let value = value.trim();
    if value.is_empty() {
        return (HostHeader::Absent, String::new());
    }
    let classified = match parse_host_without_port(value) {
        Some(host) if host.len() > MAX_REQUEST_HOST_BYTES => HostHeader::TooLong,
        Some(host) => HostHeader::Present(host),
        None => HostHeader::Malformed,
    };
    (classified, value.to_ascii_lowercase())
}

/// The request host with port and brackets removed, or `None` when the request
/// names no usable host.
///
/// Callers that must tell "no host" from "not a host" read [`host_header`].
/// Admission does, so by the time authorization runs the two have already been
/// answered differently; classification and observation, which precede
/// admission, see `None` for both.
pub(crate) fn request_host_without_port(uri: &Uri, headers: &HeaderMap) -> Option<String> {
    match host_header(uri, headers) {
        HostHeader::Present(host) => Some(host),
        HostHeader::Absent | HostHeader::Malformed | HostHeader::TooLong => None,
    }
}

/// Parses `uri-host [ ":" port ]` (RFC 9110 section 7.2) into the lower-cased
/// host.
///
/// The value returned always satisfies [`is_bare_host`]: an unbracketed host
/// is a `reg-name` or an IPv4 literal, neither of which contains a colon or a
/// slash, and a bracketed host is accepted only if it parses as an IPv6
/// address. That is one deliberate narrowing of RFC 3986's `IP-literal`:
/// `IPvFuture` (`[v1.fe80]`) is refused rather than recognized, because no
/// deployed protocol uses it and a future form containing colons is exactly
/// what `is_bare_host` cannot tell from a host that kept its port.
fn parse_host_without_port(value: &str) -> Option<String> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = match &rest[end + 1..] {
            "" => "",
            after => after.strip_prefix(':')?,
        };
        if host.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        (host, port)
    } else {
        let (host, port) = value.split_once(':').unwrap_or((value, ""));
        if host.is_empty() || !is_reg_name(host) {
            return None;
        }
        (host, port)
    };
    // `port = *DIGIT` in the grammar; a value a socket could never bind is
    // refused too. Checked as digits first because `u16::from_str` accepts a
    // sign.
    if !port.is_empty()
        && (!port.bytes().all(|byte| byte.is_ascii_digit()) || port.parse::<u16>().is_err())
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// RFC 3986 `reg-name`: unreserved, percent-encoded and sub-delimiter bytes.
/// IPv4 literals are a subset, so they need no separate rule.
fn is_reg_name(host: &str) -> bool {
    let bytes = host.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            let encoded = bytes.get(index + 1..index + 3);
            if !encoded.is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit)) {
                return false;
            }
            index += 3;
            continue;
        }
        if !(byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&byte)) {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether a value is a host with its port and brackets already removed, the
/// form [`request_host_without_port`] produces.
///
/// Colons cannot simply be refused. That helper strips the brackets from
/// `[2001:db8::1]:8443` and returns `2001:db8::1`, so rejecting every colon
/// would make the policy kernel unable to answer for an IPv6-addressed request
/// at all -- including one whose policy has no host-qualified routes and for
/// which the host could not have changed the decision. A bare IPv6 literal is
/// recognized by parsing it, rather than by guessing at colon counts.
pub(crate) fn is_bare_host(host: &str) -> bool {
    if host.is_empty() || host.contains('/') {
        return false;
    }
    if host.contains(':') {
        return host.parse::<Ipv6Addr>().is_ok();
    }
    true
}

fn route_matches<T: RouteMatch>(route: &T, path: &str, request_host: Option<&str>) -> bool {
    let host_matches = route.host().is_none_or(|host| request_host == Some(host));
    let path_matches = route
        .path_prefix()
        .is_none_or(|path_prefix| path_prefix_matches(path, path_prefix));

    host_matches && path_matches
}

#[cfg(test)]
#[path = "upstream_route_property_tests.rs"]
mod property_tests;

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    /// An origin-form target: no authority, so the `Host` field alone decides.
    fn classify(headers: &HeaderMap) -> HostHeader {
        host_header(&Uri::from_static("/"), headers)
    }

    fn host_of(headers: &HeaderMap) -> Option<String> {
        request_host_without_port(&Uri::from_static("/"), headers)
    }

    #[test]
    fn longest_prefix_and_host_specific_tiebreak_match_proxy_contract() {
        let routes = vec![
            AuthorizationRouteMatch::new(Some("/api".to_owned()), None),
            AuthorizationRouteMatch::new(
                Some("/api".to_owned()),
                Some("admin.example.test".to_owned()),
            ),
            AuthorizationRouteMatch::new(Some("/api/reports".to_owned()), None),
        ];

        let host_specific = matching_route(&routes, "/api/users", Some("admin.example.test"))
            .expect("host-specific route should match equal prefix");
        assert_eq!(host_specific.host(), Some("admin.example.test"));

        let longer_path = matching_route(&routes, "/api/reports/daily", Some("admin.example.test"))
            .expect("longer path route should win");
        assert_eq!(longer_path.path_prefix(), Some("/api/reports"));
        assert_eq!(longer_path.host(), None);
    }

    #[test]
    fn host_parser_lowercases_and_ignores_ports() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "API.EXAMPLE.TEST:8443".parse().unwrap());

        assert_eq!(host_of(&headers).as_deref(), Some("api.example.test"));
    }

    #[test]
    fn host_header_reduces_every_valid_form_to_a_bare_lowercase_host() {
        for (raw, expected) in [
            ("api.example.test", "api.example.test"),
            ("API.EXAMPLE.TEST:8443", "api.example.test"),
            ("api.example.test:", "api.example.test"),
            ("192.0.2.10:80", "192.0.2.10"),
            ("[2001:DB8::1]", "2001:db8::1"),
            ("[2001:db8::1]:8443", "2001:db8::1"),
            ("  api.example.test  ", "api.example.test"),
            ("under_score.example", "under_score.example"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("a%41b.example", "a%41b.example"),
            ("trailing.dot.", "trailing.dot."),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, raw.parse().unwrap());

            assert_eq!(
                classify(&headers),
                HostHeader::Present(expected.to_owned()),
                "{raw:?}"
            );
            // The kernel's predicate must hold for everything admission
            // lets through; a Present host that failed it would be refused
            // at evaluation as malformed after being admitted as fine.
            assert!(is_bare_host(expected), "{raw:?}");
        }
    }

    #[test]
    fn host_header_tells_no_host_from_not_a_host() {
        assert_eq!(classify(&HeaderMap::new()), HostHeader::Absent);
        for raw in ["", "   "] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, raw.parse().unwrap());
            assert_eq!(classify(&headers), HostHeader::Absent, "{raw:?}");
        }

        for raw in [
            // Bracketed but not an IPv6 literal: the lenient parser yielded
            // `a:b:c`, which the kernel refuses as InvalidHost.
            "[a:b:c]",
            "[2001:db8::1",
            "[2001:db8::1]x",
            "[2001:db8::1]:x",
            "[]",
            "api.example.test:x",
            "api.example.test:+80",
            "api.example.test:65536",
            "api.example.test/data",
            "a b",
            "host@evil.example",
            "a%zz.example",
            "a%4",
            // An unbracketed IPv6 literal reads as host `2001` with port
            // `db8::1`, and that is no port. The literal must be bracketed.
            "2001:db8::1",
            ":8443",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, raw.parse().unwrap());
            assert_eq!(classify(&headers), HostHeader::Malformed, "{raw:?}");
            assert_eq!(host_of(&headers), None, "{raw:?}");
        }

        let mut headers = HeaderMap::new();
        headers.append(header::HOST, "a.example".parse().unwrap());
        headers.append(header::HOST, "b.example".parse().unwrap());
        assert_eq!(classify(&headers), HostHeader::Malformed, "two hosts");

        let mut headers = HeaderMap::new();
        headers.insert(
            header::HOST,
            HeaderValue::from_bytes(b"caf\xc3\xa9.example").unwrap(),
        );
        assert_eq!(classify(&headers), HostHeader::Malformed, "non-ASCII");
    }

    #[test]
    fn host_header_bounds_the_host_without_counting_its_port() {
        let at_limit = "a".repeat(MAX_REQUEST_HOST_BYTES);
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, at_limit.parse().unwrap());
        assert_eq!(classify(&headers), HostHeader::Present(at_limit.clone()));

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, format!("{at_limit}:8443").parse().unwrap());
        assert_eq!(classify(&headers), HostHeader::Present(at_limit.clone()));

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, format!("{at_limit}a").parse().unwrap());
        assert_eq!(classify(&headers), HostHeader::TooLong);
        assert_eq!(host_of(&headers), None);
    }

    #[test]
    fn the_target_authority_serves_as_the_host_and_must_agree_with_any_host_field() {
        // HTTP/2 carries `:authority` on the URI and no Host field.
        let h2 = Uri::from_static("https://API.Example.Test:8443/pkg.Service/Method");
        assert_eq!(
            host_header(&h2, &HeaderMap::new()),
            HostHeader::Present("api.example.test".to_owned())
        );
        assert_eq!(
            request_host_without_port(&h2, &HeaderMap::new()).as_deref(),
            Some("api.example.test")
        );

        // An HTTP/1.1 absolute-form target with an agreeing Host field, case
        // aside.
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "api.example.test:8443".parse().unwrap());
        assert_eq!(
            host_header(&h2, &headers),
            HostHeader::Present("api.example.test".to_owned())
        );

        // RFC 9113 section 8.3.1: a Host that names a different entity from
        // the authority is malformed -- port included, since the entity is
        // the authority.
        for disagreeing in [
            "other.example.test:8443",
            "api.example.test",
            "api.example.test:9443",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, disagreeing.parse().unwrap());
            assert_eq!(
                host_header(&h2, &headers),
                HostHeader::Malformed,
                "{disagreeing}"
            );
        }

        // The authority is judged by the same rules as a Host field.
        assert_eq!(
            host_header(
                &Uri::from_static("http://user@api.example.test/"),
                &HeaderMap::new()
            ),
            HostHeader::Malformed,
            "userinfo"
        );
        let oversized = format!("http://{}.example/", "a".repeat(MAX_REQUEST_HOST_BYTES))
            .parse::<Uri>()
            .unwrap();
        assert_eq!(
            host_header(&oversized, &HeaderMap::new()),
            HostHeader::TooLong
        );
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "[a:b:c]".parse().unwrap());
        assert_eq!(
            host_header(&h2, &headers),
            HostHeader::Malformed,
            "bad field wins"
        );

        // Origin-form: no authority, so the Host field alone decides.
        assert_eq!(classify(&HeaderMap::new()), HostHeader::Absent);
    }
}

#[cfg(test)]
mod greenpm_research_tests {
    use super::{greenpm_research_operation, GreenPmResearchOperation};
    use http::{Method, Uri};

    #[test]
    fn greenpm_research_bounds_require_exact_route_method_and_canonical_path() {
        let id = "11111111-2222-4333-8444-aaaaaaaaaaaa";
        let upload = format!("/api/greenpm-owned/tasks/{id}/research/evidence");
        let export = format!("/api/greenpm-owned/projects/{id}/research/export");
        for (method, path, operation) in [
            (Method::POST, &upload, GreenPmResearchOperation::Upload),
            (Method::GET, &export, GreenPmResearchOperation::Export),
        ] {
            assert_eq!(
                greenpm_research_operation("greenpm-owned", &method, &path.parse::<Uri>().unwrap()),
                Some(operation)
            );
            assert_eq!(
                greenpm_research_operation("other", &method, &path.parse::<Uri>().unwrap()),
                None
            );
            for altered in [
                format!("{path}/"),
                format!("{path}/extra"),
                format!("{path}?download=1"),
                format!("{path}?"),
                path.replace("/research/", "//research/"),
                path.replace("/research/", "/../research/"),
                path.replace("/research/", "/%2e%2e/research/"),
                path.replace(id, &id.to_uppercase()),
                path.replace(id, "not-a-uuid"),
                path.replace("/tasks/", "/%74asks/")
                    .replace("/projects/", "/%70rojects/"),
                path.replace("/research/", "%2Fresearch/"),
                path.replace("/research/", "%5Cresearch/"),
            ] {
                assert_eq!(
                    greenpm_research_operation(
                        "greenpm-owned",
                        &method,
                        &altered.parse::<Uri>().unwrap()
                    ),
                    None,
                    "{altered}"
                );
            }
            for other in [
                Method::HEAD,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ] {
                assert_eq!(
                    greenpm_research_operation(
                        "greenpm-owned",
                        &other,
                        &path.parse::<Uri>().unwrap()
                    ),
                    None
                );
            }
        }
        assert_eq!(
            greenpm_research_operation(
                "greenpm-owned",
                &Method::GET,
                &upload.parse::<Uri>().unwrap()
            ),
            None
        );
        assert_eq!(
            greenpm_research_operation(
                "greenpm-owned",
                &Method::POST,
                &export.parse::<Uri>().unwrap()
            ),
            None
        );
    }
}
