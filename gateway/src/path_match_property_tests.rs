//! Literal path contracts; these properties deliberately do not URL-decode.

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed};

use super::{
    canonical_encoded_path, exempt_path_matches, is_canonical_encoded_path, is_unsafe_request_path,
    path_prefix_matches, GATEWAY_EXACT_ROUTE_PATHS,
};

fn property_config() -> Config {
    Config {
        cases: 128,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(435_003),
        max_shrink_iters: 2_048,
        ..Config::default()
    }
}

fn segments() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec("[a-zA-Z0-9_-]{1,24}", 1..9)
}

proptest! {
    #![proptest_config(property_config())]

    #[test]
    fn safe_segments_match_only_on_literal_segment_boundaries(
        components in segments(), suffix in "[a-zA-Z0-9_-]{1,24}",
    ) {
        let path = format!("/{}", components.join("/"));
        let trailing = format!("{path}/");
        let descendant = format!("{path}/{suffix}");
        let lookalike = format!("{path}{suffix}");
        prop_assert!(!is_unsafe_request_path(&path));
        prop_assert!(!is_unsafe_request_path(&trailing));
        prop_assert!(path_prefix_matches(&path, &path));
        prop_assert!(path_prefix_matches(&descendant, &path));
        prop_assert!(path_prefix_matches(&trailing, &path));
        prop_assert!(!path_prefix_matches(&lookalike, &path));
        prop_assert!(!path_prefix_matches(&path, path.trim_start_matches('/')));
        prop_assert!(!path_prefix_matches(&path, ""));
        prop_assert!(path_prefix_matches(&path, "/"));
    }

    #[test]
    fn ambiguous_representation_insertion_remains_unsafe(
        components in segments(), position in 0usize..9,
    ) {
        let boundary = position % (components.len() + 1);
        // Insert between segments rather than assuming a dot inside a filename is unsafe.
        for marker in [".", "..", "%2e", "%2F", "%", "\\", "", ";", "..;", ";x=1"] {
            let mut altered = components.clone();
            altered.insert(boundary, marker.to_owned());
            let path = format!("/{}/tail", altered.join("/"));
            prop_assert!(is_unsafe_request_path(&path), "missed ambiguity: {path:?}");
        }
    }

    #[test]
    fn exact_probe_exemptions_never_expand_to_generated_descendants(
        components in segments(), lookalike in "[a-z]{1,16}",
    ) {
        for probe in GATEWAY_EXACT_ROUTE_PATHS {
            let descendant = format!("{probe}/{}", components.join("/"));
            let trailing = format!("{probe}/");
            let concatenated = format!("{probe}{lookalike}");
            prop_assert!(exempt_path_matches(probe, probe));
            prop_assert!(!exempt_path_matches(&descendant, probe));
            prop_assert!(!exempt_path_matches(&trailing, probe));
            prop_assert!(!exempt_path_matches(&concatenated, probe));
        }
    }

    #[test]
    fn ordinary_exemption_and_trailing_slash_keep_subtree_semantics(
        components in segments(), child in "[a-z]{1,24}",
    ) {
        // The fixed /synthetic prefix cannot coincide with any exact probe route.
        let prefix = format!("/synthetic/{}", components.join("/"));
        let descendant = format!("{prefix}/{child}");
        let lookalike = format!("{prefix}{child}");
        prop_assert!(exempt_path_matches(&prefix, &prefix));
        prop_assert!(exempt_path_matches(&descendant, &prefix));
        prop_assert!(!exempt_path_matches(&lookalike, &prefix));
        let directory = format!("{prefix}/");
        prop_assert!(path_prefix_matches(&descendant, &directory));
        prop_assert!(!path_prefix_matches(&prefix, &directory));
    }
}

/// Paths built from the pieces an attack on the encoded-path option would
/// use: plain text, separators, dots, and escapes of every kind.
fn encoded_path_soup() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        "[a-zA-Z0-9_@:+,=-]{1,6}",
        Just("/".to_owned()),
        Just(".".to_owned()),
        Just("..".to_owned()),
        Just("%20".to_owned()),
        Just("%".to_owned()),
        Just(";".to_owned()),
        Just("\\".to_owned()),
        (0u8..=255).prop_map(|byte| format!("%{byte:02X}")),
        (0u8..=255).prop_map(|byte| format!("%{byte:02x}")),
        "\\PC".prop_map(|c: String| {
            c.bytes()
                .map(|byte| format!("%{byte:02X}"))
                .collect::<String>()
        }),
    ];
    proptest::collection::vec(piece, 1..12).prop_map(|pieces| format!("/{}", pieces.concat()))
}

proptest! {
    #![proptest_config(Config { cases: 4_096, ..property_config() })]

    /// ADR-0012. Whatever is admitted has one spelling, is stable, and hides
    /// nothing that changes how a path is cut up or resolved.
    #[test]
    fn an_admitted_encoded_path_is_canonical_and_hides_no_structure(path in encoded_path_soup()) {
        let Some(canonical) = canonical_encoded_path(&path) else {
            return Ok(());
        };
        prop_assert!(is_canonical_encoded_path(&canonical), "{path} -> {canonical}");
        // Stable: canonicalising again changes nothing.
        if canonical.contains('%') {
            let again = canonical_encoded_path(&canonical);
            prop_assert_eq!(again.as_deref(), Some(canonical.as_str()));
        }
        // What the escapes stand for, decoded in full, is still a safe path:
        // no separator, dot segment, backslash, semicolon or control
        // character came out of an escape.
        let mut decoded = Vec::new();
        let bytes = canonical.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%' {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).expect("hex");
                decoded.push(u8::from_str_radix(hex, 16).expect("hex"));
                index += 3;
            } else {
                decoded.push(bytes[index]);
                index += 1;
            }
        }
        let decoded = String::from_utf8(decoded).expect("escapes form UTF-8");
        prop_assert!(!decoded.contains('%'), "{canonical}");
        prop_assert!(!decoded.chars().any(|c| c.is_ascii_control()), "{canonical}");
        prop_assert!(!is_unsafe_request_path(&decoded), "{canonical} decodes to {decoded}");
        // Same number of segments before and after: no escape was a slash.
        prop_assert_eq!(decoded.matches('/').count(), path.matches('/').count());
        // Trailing spaces dropped from each segment still leave a safe path.
        let trimmed = decoded
            .split('/')
            .map(|segment| segment.trim_end_matches(' '))
            .collect::<Vec<_>>()
            .join("/");
        prop_assert!(
            !trimmed.split('/').any(|segment| segment == "." || segment == ".."),
            "{canonical}"
        );
    }

    /// A path the old check accepted is still accepted, and nothing with an
    /// escape passes the old check.
    #[test]
    fn the_canonical_check_agrees_with_the_old_one_on_paths_without_escapes(path in encoded_path_soup()) {
        if path.contains('%') {
            prop_assert!(is_unsafe_request_path(&path));
        } else {
            prop_assert_eq!(is_canonical_encoded_path(&path), !is_unsafe_request_path(&path));
        }
    }
}
