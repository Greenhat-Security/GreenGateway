//! Shared request path matching helpers.

/// Request paths the gateway router serves as fixed, exact routes.
///
/// The proxy fallback reserves these by exact comparison, so anything below
/// them (`/health/v1/orders`) is not gateway-owned and is forwarded upstream.
pub const GATEWAY_EXACT_ROUTE_PATHS: &[&str] = &[
    "/health",
    "/livez",
    "/startupz",
    "/readyz",
    "/version",
    "/metrics",
];

/// Matches a request path against an auth or RBAC exempt-list entry.
///
/// Exempt entries are segment-boundary prefixes so a single entry can cover a
/// subtree the gateway itself serves, such as the admin UI and its assets.
/// Entries naming a fixed probe route are the exception: the router serves
/// those paths exactly and the proxy fallback reserves them exactly, so a
/// prefix exemption there would hand `/health/<anything>` to the upstream with
/// authentication and authorization skipped. Matching those entries exactly
/// keeps every exemption a gateway-owned entry grants inside gateway-owned
/// space, where it can never reach the proxy.
pub fn exempt_path_matches(path: &str, exempt_path: &str) -> bool {
    if GATEWAY_EXACT_ROUTE_PATHS.contains(&exempt_path) {
        return path == exempt_path;
    }

    path_prefix_matches(path, exempt_path)
}

pub fn path_prefix_matches(path: &str, path_prefix: &str) -> bool {
    if !path_prefix.starts_with('/') {
        return false;
    }

    if path == path_prefix {
        return true;
    }

    if path_prefix.ends_with('/') {
        return path.starts_with(path_prefix);
    }

    path.strip_prefix(path_prefix)
        .is_some_and(|remaining| remaining.starts_with('/'))
}

pub fn is_unsafe_request_path(path: &str) -> bool {
    path.contains('%')
        || path.contains('\\')
        // Servlet containers cut everything from a `;` out of each segment
        // before they resolve the path, so `/public/..;/admin` and
        // `/admin;x/secrets` both reach `/admin` there while neither matches
        // that prefix here. Which upstream does this is not known here, so
        // no path parameter is forwarded.
        || path.contains(';')
        // An empty interior segment desynchronizes this gateway's matching
        // from the path the upstream resolves. `path_prefix_matches(
        // "//admin/x", "/admin")` is false, so a rule protecting `/admin`
        // does not match and the request is authorized under whatever weaker
        // rule applies, while an upstream that collapses duplicate slashes
        // serves the protected resource. Each side is individually
        // reasonable; the disagreement is the bypass.
        //
        // Written as a `//` search rather than an empty-segment scan because
        // every absolute path splits with an empty leading segment, and a
        // single trailing slash is ordinary traffic that must keep working.
        || path.contains("//")
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

/// ASCII characters a path may carry literally and that some clients escape
/// anyway. Their escapes are decoded so that each resource has one spelling.
/// None of them is a separator or a dot.
const DECODED_ASCII: &[u8] = b"@:+,=";

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The single spelling of a percent-encoded request path that a route which
/// opted in (`allow_encoded_path`) may serve, or `None` when the path must be
/// refused. ADR-0012.
///
/// An escape is accepted only when it stands for a space, for one of
/// [`DECODED_ASCII`], or for part of a well-formed UTF-8 character outside
/// ASCII. Everything that could change how a path is cut into segments or
/// resolved stays refused: escaped slashes, backslashes, dots, semicolons,
/// percent signs, question marks, hashes, control characters, and escapes of
/// letters and digits (which have a literal spelling and no reason to hide).
///
/// In the result, spaces and non-ASCII bytes stay escaped with upper-case hex
/// and the [`DECODED_ASCII`] escapes are decoded. The result never satisfies
/// [`is_unsafe_request_path`] for any reason but its remaining escapes, and
/// always satisfies [`is_canonical_encoded_path`].
pub fn canonical_encoded_path(path: &str) -> Option<String> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if !path.starts_with('/') || !path.contains('%') {
        return None;
    }
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    // Which decoded bytes came from an escape that is kept as an escape.
    let mut escaped = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte != b'%' {
            // A raw byte outside printable ASCII never reaches here through
            // hyper, and is refused rather than assumed.
            let printable = (0x21..=0x7e).contains(&byte);
            if !printable {
                return None;
            }
            decoded.push(byte);
            escaped.push(false);
            index += 1;
            continue;
        }
        let high = hex_value(*bytes.get(index + 1)?)?;
        let low = hex_value(*bytes.get(index + 2)?)?;
        let value = high << 4 | low;
        if value == b' ' || value >= 0x80 {
            decoded.push(value);
            escaped.push(true);
        } else if DECODED_ASCII.contains(&value) {
            decoded.push(value);
            escaped.push(false);
        } else {
            return None;
        }
        index += 3;
    }
    // Overlong forms, surrogates and stray continuation bytes are not UTF-8.
    str::from_utf8(&decoded).ok()?;
    let mut canonical = String::with_capacity(bytes.len());
    for (byte, escaped) in decoded.iter().zip(&escaped) {
        if *escaped {
            canonical.push('%');
            canonical.push(char::from(HEX[usize::from(byte >> 4)]));
            canonical.push(char::from(HEX[usize::from(byte & 0x0f)]));
        } else {
            canonical.push(char::from(*byte));
        }
    }
    if !is_canonical_encoded_path(&canonical) {
        return None;
    }
    Some(canonical)
}

/// Whether `path` is safe apart from escapes in the one spelling
/// [`canonical_encoded_path`] produces: `%20`, or upper-case escapes that
/// together form well-formed UTF-8 outside ASCII. A space is accepted only
/// inside a segment, never as its first or last character.
///
/// A path without `%` passes exactly when [`is_unsafe_request_path`] is
/// false, so this accepts everything the gateway accepted before and nothing
/// else that a request could not be turned into by an opted-in route.
pub fn is_canonical_encoded_path(path: &str) -> bool {
    if !path.contains('%') {
        return !is_unsafe_request_path(path);
    }
    // A space at either end of a segment is refused. Some servers drop it,
    // and `/files/private%20/secrets` would then reach `/files/private/`
    // past a rule written for that prefix. A space inside a segment has no
    // such second reading.
    if path.contains("/%20") || path.contains("%20/") || path.ends_with("%20") {
        return false;
    }
    let bytes = path.as_bytes();
    let mut literal = String::with_capacity(bytes.len());
    let mut run = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            if !run.is_empty() {
                if str::from_utf8(&run).is_err() {
                    return false;
                }
                run.clear();
            }
            literal.push(char::from(bytes[index]));
            index += 1;
            continue;
        }
        let (Some(high), Some(low)) = (bytes.get(index + 1), bytes.get(index + 2)) else {
            return false;
        };
        let upper = |byte: &u8| byte.is_ascii_digit() || (b'A'..=b'F').contains(byte);
        if !upper(high) || !upper(low) {
            return false;
        }
        let value = hex_value(*high).unwrap_or(0) << 4 | hex_value(*low).unwrap_or(0);
        if value == b' ' {
            if !run.is_empty() && str::from_utf8(&run).is_err() {
                return false;
            }
            run.clear();
        } else if value >= 0x80 {
            run.push(value);
        } else {
            return false;
        }
        // For the structural checks below, an escaped space counts as
        // nothing and any other escape as one segment character. Some
        // servers drop trailing spaces from a segment, so `..%20` must fail
        // as `..` does and a segment of spaces alone as an empty one.
        if value != b' ' {
            literal.push('x');
        }
        index += 3;
    }
    if !run.is_empty() && str::from_utf8(&run).is_err() {
        return false;
    }
    path.is_ascii() && !is_unsafe_request_path(&literal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_probe_paths_keep_exact_lookalike_behavior() {
        for path in ["/health", "/version", "/metrics"] {
            assert!(path_prefix_matches(path, path));
        }

        assert!(!path_prefix_matches("/healthz", "/health"));
        assert!(!path_prefix_matches("/versions", "/version"));
        assert!(!path_prefix_matches("/metrics.json", "/metrics"));
    }

    #[test]
    fn an_encoded_path_has_one_spelling() {
        for (path, canonical) in [
            ("/files/annual%20report.pdf", "/files/annual%20report.pdf"),
            ("/users/ada%40example.com", "/users/ada@example.com"),
            ("/caf%c3%a9/menu", "/caf%C3%A9/menu"),
            ("/caf%C3%A9/menu", "/caf%C3%A9/menu"),
            ("/t/a%2Bb%3Dc%2Cd%3Ae", "/t/a+b=c,d:e"),
            ("/%E6%97%A5%E6%9C%AC/x%20y/", "/%E6%97%A5%E6%9C%AC/x%20y/"),
        ] {
            assert_eq!(
                canonical_encoded_path(path).as_deref(),
                Some(canonical),
                "{path}"
            );
            assert!(is_canonical_encoded_path(canonical), "{canonical}");
            // Canonical paths that still carry an escape canonicalise to themselves.
            if canonical.contains('%') {
                assert_eq!(
                    canonical_encoded_path(canonical).as_deref(),
                    Some(canonical)
                );
            }
        }
    }

    #[test]
    fn escapes_that_could_change_how_a_path_resolves_stay_refused() {
        for path in [
            "/files/a%2Fb",
            "/files/a%2fb",
            "/files/%2e%2e/admin",
            "/files/%2E/admin",
            "/files/.%2E/admin",
            "/files/a%5Cb",
            "/files/a%3Bx",
            "/files/a%25b",
            "/files/a%2520b",
            "/files/a%3Fb",
            "/files/a%23b",
            "/files/a%00b",
            "/files/a%0Ab",
            "/files/a%09b",
            "/files/a%7Fb",
            // A letter or a digit has a literal spelling.
            "/%61dmin",
            "/files/%41",
            "/files/%30",
            // Not an escape at all.
            "/files/a%",
            "/files/a%2",
            "/files/a%zz",
            "/files/100%",
            // Not UTF-8: a lone continuation byte, an overlong slash, a
            // surrogate, a truncated character.
            "/files/%80",
            "/files/%C0%AF",
            "/files/%ED%A0%80",
            "/files/%E6%97",
            "/files/%C3/%A9",
            // Unsafe without any escape, or once trailing spaces are dropped.
            "/files//a%20b",
            "/files/../a%20b",
            "/files/a%20b;x",
            "/files/..%20/admin",
            "/files/.%20/admin",
            "/files/%20/admin",
            "/files/%20%20/admin",
            // A space at either end of a segment: a server that drops it
            // would read a different path than the rules judged.
            "/files/private%20/secrets",
            "/files/%20private/secrets",
            "/files/private/secrets%20",
            "/files/a%20%20/b",
            "/files/caf%C3%A9%20/x",
            // Nothing to canonicalise, and not absolute.
            "/files/plain",
            "files/a%20b",
        ] {
            assert_eq!(canonical_encoded_path(path), None, "{path}");
        }
    }

    #[test]
    fn the_canonical_check_accepts_only_the_one_spelling() {
        for path in [
            "/",
            "/files/plain",
            "/files/a%20b",
            "/caf%C3%A9",
            "/a@b:c+d,e=f",
        ] {
            assert!(is_canonical_encoded_path(path), "{path}");
        }
        for path in [
            "/caf%c3%a9",
            "/users/ada%40example.com",
            "/files/a%2Fb",
            "/files/%C3",
            "/files/%C3%20%A9",
            "/files/%C3x%A9",
            "/files/..%20/x",
            "/files/%20/x",
            "/files/private%20/x",
            "/files/%20private",
            "/files/x%20",
            "/files/a%",
            "/files//x",
            "/files/a;b",
            "/files/caf\u{e9}%20x",
        ] {
            assert!(!is_canonical_encoded_path(path), "{path}");
        }
    }

    #[test]
    fn probe_exempt_entries_cover_only_themselves() {
        for probe in GATEWAY_EXACT_ROUTE_PATHS {
            assert!(exempt_path_matches(probe, probe), "{probe}");

            for suffix in ["/x", "/v1/orders", "/"] {
                let path = format!("{probe}{suffix}");
                assert!(
                    !exempt_path_matches(&path, probe),
                    "{path} must not be exempt via {probe}"
                );
            }
        }
    }
}
