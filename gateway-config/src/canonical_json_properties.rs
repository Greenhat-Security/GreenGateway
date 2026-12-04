//! Seeded properties of the RFC 8785 canonical JSON encoder and the ADR-0004
//! digest frame (issue #243, checklist item 22).
//!
//! The examples in `canonical_json.rs` pin the RFC's vectors; these
//! properties pin what the vectors cannot enumerate: the encoding is
//! idempotent and ignores member order, insignificant whitespace and how a
//! number or string is spelled; member names sort by UTF-16 code units;
//! strings are escaped the way ECMAScript escapes them; numbers outside the
//! I-JSON safe range are refused wherever they sit; the digest frame binds its
//! labels injectively; and a v1 policy has one semantic digest however its
//! issuers are spelled. Every property runs a fixed number of cases from a
//! fixed seed, so a failure reproduces exactly.
//!
//! The respelling helper, `respell`, writes valid JSON text for a value with
//! choice-driven whitespace, member order, string escapes and number forms.
//! Every use checks that the text reads back to the same value under a
//! comparison written here (`same`), so a harness bug cannot pass for an
//! encoder defect.

use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, RngSeed, TestCaseError};
use serde_json::{json, Number, Value};

use super::*;
use crate::rbac::policy_document::{accepted_policy_semantic_digest, parse_v1_source};

const ISSUER: &str = "https://idp.example.test";
const SCHEMA_VERSION: &str = "1.0.0";

fn property_config() -> Config {
    Config {
        cases: 128,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(243_023),
        max_shrink_iters: 2_048,
        ..Config::default()
    }
}

/// The largest safe magnitude as a double; every value generated as safe is
/// within it.
fn safe_limit() -> f64 {
    MAX_SAFE_INTEGER as f64
}

fn safe_integer() -> impl Strategy<Value = i64> {
    let limit = MAX_SAFE_INTEGER as i64;
    -limit..=limit
}

/// Doubles at the edges of `ecmascript_number`'s layout: negative zero, the
/// smallest plain fraction and the largest exponent-form value, a short
/// fraction, the smallest subnormal and the largest safe integer.
const FIXED_DOUBLES: [f64; 6] = [-0.0, 1e-6, 1e-7, 0.1, 5e-324, 9_007_199_254_740_991.0];

/// Finite doubles within the safe range that reach every layout branch of
/// `ecmascript_number`: plain integers, integer and fraction, `0.000ddd` and
/// exponent notation.
fn double() -> impl Strategy<Value = f64> {
    use proptest::num::f64 as float;
    prop_oneof![
        (float::POSITIVE | float::NEGATIVE | float::NORMAL | float::SUBNORMAL | float::ZERO)
            .prop_filter("outside the safe range", |x| x.abs() <= safe_limit()),
        (1.0_f64..10.0, -12_i32..=15, any::<bool>())
            .prop_map(|(mantissa, exponent, negative)| {
                let magnitude = mantissa * 10_f64.powi(exponent);
                if negative {
                    -magnitude
                } else {
                    magnitude
                }
            })
            .prop_filter("outside the safe range", |x| x.abs() <= safe_limit()),
        prop::sample::select(FIXED_DOUBLES.to_vec()),
    ]
}

/// K5 for one double: every spelling gives one byte string, which reads back
/// to the double, is `0` for either zero, and uses exponent notation exactly
/// where ECMAScript does.
fn double_has_one_canonical_form(x: f64) -> Result<(), TestCaseError> {
    let first = canonical(&parse(double_spelling(x, 0).as_bytes())?)?;
    for form in 1..3 {
        let read = parse(double_spelling(x, form).as_bytes())?;
        prop_assert_eq!(&canonical(&read)?, &first);
    }
    let text = String::from_utf8(first).map_err(|_| TestCaseError::fail("not UTF-8"))?;
    let back = text
        .parse::<f64>()
        .map_err(|_| TestCaseError::fail("not a double"))?;
    prop_assert_eq!(back, x);
    if x == 0.0 {
        prop_assert_eq!(text.as_str(), "0");
    }
    // ECMAScript writes exponent notation below 10^-6 (and from 10^21,
    // beyond the safe range).
    prop_assert_eq!(
        text.contains('e'),
        x != 0.0 && x.abs() < 1e-6,
        "{} is laid out as {}",
        x,
        text
    );
    Ok(())
}

fn double_value(x: f64) -> Value {
    Value::Number(Number::from_f64(x).expect("generated doubles are finite"))
}

fn text() -> impl Strategy<Value = String> {
    prop::collection::vec(any::<char>(), 0..=16).prop_map(String::from_iter)
}

/// Names whose UTF-16 and UTF-8 orders differ: a character in
/// U+E000..=U+FFFF sorts after one at or above U+10000 by UTF-8 bytes and
/// before it by UTF-16 code units.
fn name() -> impl Strategy<Value = String> {
    "[a-z\u{e000}-\u{ffff}\u{10000}-\u{1ffff}]{0,4}"
}

fn values() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        safe_integer().prop_map(Value::from),
        double().prop_map(double_value),
        text().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 64, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..=6).prop_map(Value::Array),
            prop::collection::vec((name(), inner), 0..=6)
                .prop_map(|members| Value::Object(members.into_iter().collect())),
        ]
    })
}

fn choices() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 1..=64)
}

/// Reads choice bytes in turn, wrapping around.
struct Choices<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Choices<'_> {
    fn pick(&mut self, options: usize) -> usize {
        if self.bytes.is_empty() || options == 0 {
            return 0;
        }
        let byte = self.bytes[self.at % self.bytes.len()];
        self.at += 1;
        usize::from(byte) % options
    }
}

fn is_integer(number: &Number) -> bool {
    number.as_i64().is_some() || number.as_u64().is_some()
}

/// The four spellings of an integer: `n`, `n.0`, `ne0` and `n.0E+0`.
fn integer_spelling(number: &Number, form: usize) -> String {
    match form % 4 {
        0 => number.to_string(),
        1 => format!("{number}.0"),
        2 => format!("{number}e0"),
        _ => format!("{number}.0E+0"),
    }
}

/// The three spellings of a double: `{x:e}`, `{x:?}` and `{x:E}`.
fn double_spelling(x: f64, form: usize) -> String {
    match form % 3 {
        0 => format!("{x:e}"),
        1 => format!("{x:?}"),
        _ => format!("{x:E}"),
    }
}

/// Valid JSON text for `value`, spelled as `choices` direct.
fn respell(value: &Value, choices: &[u8]) -> Vec<u8> {
    let mut choices = Choices {
        bytes: choices,
        at: 0,
    };
    let mut out = String::new();
    respell_value(value, &mut choices, &mut out);
    out.into_bytes()
}

fn whitespace(choices: &mut Choices<'_>, out: &mut String) {
    for _ in 0..choices.pick(3) {
        out.push([' ', '\t', '\n', '\r'][choices.pick(4)]);
    }
}

fn respell_value(value: &Value, choices: &mut Choices<'_>, out: &mut String) {
    whitespace(choices, out);
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) if is_integer(number) => {
            let form = choices.pick(4);
            out.push_str(&integer_spelling(number, form));
        }
        Value::Number(number) => {
            let x = number.as_f64().expect("generated numbers are finite");
            let form = choices.pick(3);
            out.push_str(&double_spelling(x, form));
        }
        Value::String(text) => respell_string(text, choices, out),
        Value::Array(items) => {
            out.push('[');
            if items.is_empty() {
                whitespace(choices, out);
            }
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                respell_value(item, choices, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut members = map.iter().collect::<Vec<_>>();
            for index in (1..members.len()).rev() {
                let other = choices.pick(index + 1);
                members.swap(index, other);
            }
            out.push('{');
            if members.is_empty() {
                whitespace(choices, out);
            }
            for (index, (name, member)) in members.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                whitespace(choices, out);
                respell_string(name, choices, out);
                whitespace(choices, out);
                out.push(':');
                respell_value(member, choices, out);
            }
            out.push('}');
        }
    }
    whitespace(choices, out);
}

fn unicode_escape(character: char, upper: bool, out: &mut String) {
    let mut units = [0_u16; 2];
    for unit in character.encode_utf16(&mut units) {
        if upper {
            out.push_str(&format!("\\u{unit:04X}"));
        } else {
            out.push_str(&format!("\\u{unit:04x}"));
        }
    }
}

fn respell_string(text: &str, choices: &mut Choices<'_>, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        let short = match character {
            '"' => Some("\\\""),
            '\\' => Some("\\\\"),
            '\u{8}' => Some("\\b"),
            '\t' => Some("\\t"),
            '\n' => Some("\\n"),
            '\u{c}' => Some("\\f"),
            '\r' => Some("\\r"),
            _ => None,
        };
        let must_escape = short.is_some() || u32::from(character) < 0x20;
        if must_escape {
            match (short, choices.pick(if short.is_some() { 3 } else { 2 })) {
                (Some(escape), 2) => out.push_str(escape),
                (_, form) => unicode_escape(character, form == 1, out),
            }
        } else if character == '/' {
            if choices.pick(2) == 0 {
                out.push('/');
            } else {
                out.push_str("\\/");
            }
        } else {
            match choices.pick(3) {
                0 => out.push(character),
                form => unicode_escape(character, form == 2, out),
            }
        }
    }
    out.push('"');
}

/// Equality written for these tests: numbers compare by the double they
/// denote, everything else exactly. `Value`'s own equality compares number
/// text under `arbitrary_precision`, so `1.0` and `1` would differ.
fn same(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => match (left.as_f64(), right.as_f64()) {
            (Some(left), Some(right)) => left.to_bits() == right.to_bits(),
            _ => false,
        },
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(l, r)| same(l, r))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len()
                && left
                    .iter()
                    .all(|(name, l)| right.get(name).is_some_and(|r| same(l, r)))
        }
        _ => left == right,
    }
}

fn parse(bytes: &[u8]) -> Result<Value, TestCaseError> {
    serde_json::from_slice(bytes)
        .map_err(|error| TestCaseError::fail(format!("generated JSON did not parse: {error}")))
}

/// `respell(value, choices)` read back, after checking the harness wrote
/// text that denotes `value`.
fn respelled(value: &Value, choices: &[u8]) -> Result<Value, TestCaseError> {
    let read = parse(&respell(value, choices))?;
    prop_assert!(
        same(&read, value),
        "respell changed the value: {value} became {read}"
    );
    Ok(read)
}

fn canonical(value: &Value) -> Result<Vec<u8>, TestCaseError> {
    canonical_json_bytes(value)
        .map_err(|error| TestCaseError::fail(format!("{value} was refused: {error}")))
}

fn integers_only(value: &Value) -> bool {
    match value {
        Value::Number(number) => is_integer(number),
        Value::Array(items) => items.iter().all(integers_only),
        Value::Object(map) => map.values().all(integers_only),
        _ => true,
    }
}

/// Whether `bytes` hold JSON whitespace outside a string.
fn whitespace_outside_strings(bytes: &[u8]) -> bool {
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else if byte == b'"' {
            in_string = true;
        } else if matches!(byte, b'\t' | b'\n' | b'\r' | b' ') {
            return true;
        }
    }
    false
}

/// UTF-16 code units derived by hand from the surrogate formula, for the
/// sort oracle; `encode_utf16` is deliberately not used.
fn utf16_key(name: &str) -> Vec<u32> {
    let mut key = Vec::new();
    for character in name.chars() {
        let code_point = u32::from(character);
        if code_point < 0x1_0000 {
            key.push(code_point);
        } else {
            let offset = code_point - 0x1_0000;
            key.push(0xD800 + (offset >> 10));
            key.push(0xDC00 + (offset & 0x3FF));
        }
    }
    key
}

/// Characters weighted toward the ones an encoder must escape or keep raw.
fn string_character() -> impl Strategy<Value = char> {
    prop_oneof![
        any::<char>(),
        (0_u32..0x20).prop_map(|code| char::from_u32(code).expect("controls are characters")),
        prop::sample::select(vec!['"', '\\', '/', '\u{7f}', '\u{2028}', '\u{10000}']),
    ]
}

/// Puts `inserted` into `value`: into the container at `container` (in
/// pre-order) at `slot`, or, when `value` holds no container, beside it in a
/// new array.
fn insert(mut value: Value, inserted: Value, container: usize, slot: usize) -> Value {
    fn count(value: &Value) -> usize {
        match value {
            Value::Array(items) => 1 + items.iter().map(count).sum::<usize>(),
            Value::Object(map) => 1 + map.values().map(count).sum::<usize>(),
            _ => 0,
        }
    }
    fn place(value: &mut Value, target: &mut usize, inserted: &mut Option<Value>, slot: usize) {
        if inserted.is_none() {
            return;
        }
        match value {
            Value::Array(items) => {
                if *target == 0 {
                    if let Some(item) = inserted.take() {
                        items.insert(slot % (items.len() + 1), item);
                    }
                    return;
                }
                *target -= 1;
                for item in items {
                    place(item, target, inserted, slot);
                }
            }
            Value::Object(map) => {
                if *target == 0 {
                    if let Some(item) = inserted.take() {
                        map.insert(format!("k6-{slot}"), item);
                    }
                    return;
                }
                *target -= 1;
                for member in map.values_mut() {
                    place(member, target, inserted, slot);
                }
            }
            _ => {}
        }
    }
    let containers = count(&value);
    if containers == 0 {
        return if slot.is_multiple_of(2) {
            Value::Array(vec![inserted, value])
        } else {
            Value::Array(vec![value, inserted])
        };
    }
    let mut target = container % containers;
    let mut inserted = Some(inserted);
    place(&mut value, &mut target, &mut inserted, slot);
    value
}

/// Numbers whose magnitude exceeds 2^53 - 1.
fn unsafe_number() -> impl Strategy<Value = Value> {
    prop_oneof![
        prop::sample::select(vec![
            Value::from(9_007_199_254_740_992_u64),
            Value::from(9_007_199_254_740_993_u64),
            Value::from(u64::MAX),
            Value::from(i64::MIN),
            double_value(1e300),
            Value::from(-9_007_199_254_740_992_i64),
        ]),
        (MAX_SAFE_INTEGER + 1..=u64::MAX).prop_map(Value::from),
        (i64::MIN..=-(MAX_SAFE_INTEGER as i64) - 1).prop_map(Value::from),
        (9_007_199_254_740_992.0_f64..1e300, any::<bool>())
            .prop_map(|(x, negative)| double_value(if negative { -x } else { x })),
    ]
}

fn number_text(text: &str) -> Value {
    serde_json::from_str(text).expect("edge number text is JSON")
}

/// A v1 policy of `rules` rules (actions from `actions`), each with a
/// principal issuer list and an issuer-bound condition leaf. `issuer(i)`
/// spells the issuer at its `i`-th occurrence; `duplicate` adds a second
/// spelling to every issuer list.
fn issuer_policy(
    actions: &[u8],
    claims: &[bool],
    duplicate: bool,
    issuer: &dyn Fn(usize) -> String,
) -> Value {
    let mut occurrence = 0;
    let mut next = || {
        let spelled = issuer(occurrence);
        occurrence += 1;
        spelled
    };
    let rules = actions
        .iter()
        .zip(claims)
        .enumerate()
        .map(|(index, (action, claim))| {
            let mut issuers = vec![next()];
            if duplicate {
                issuers.push(next());
            }
            let leaf = if *claim {
                json!({ "claim": { "issuer": next(), "name": "department", "in": ["eng"] } })
            } else {
                json!({ "scope": { "issuer": next(), "in": ["orders.read"] } })
            };
            let action = ["deny", "shadow", "allow"][usize::from(*action) % 3];
            json!({
                "id": format!("rule-{index}"),
                "path": format!("/p{index}"),
                "action": action,
                "principal": { "issuers": issuers },
                "conditions": leaf,
            })
        })
        .collect::<Vec<_>>();
    json!({ "schema_version": SCHEMA_VERSION, "default_action": "deny", "rules": rules })
}

fn policy_digest(source: &[u8]) -> Result<Option<String>, TestCaseError> {
    let document = parse(source)?;
    let policy = parse_v1_source(source, &document).map_err(|issues| {
        TestCaseError::fail(format!("generated policy was refused: {issues:?}"))
    })?;
    accepted_policy_semantic_digest(&policy)
        .map_err(|_| TestCaseError::fail("accepted policy has no canonical form"))
}

#[test]
fn a_member_above_the_basic_plane_sorts_before_one_in_the_private_use_area() {
    let value = json!({ "\u{e000}": null, "\u{10000}": null });
    assert_eq!(
        canonical_json_bytes(&value).expect("names canonicalize"),
        "{\"\u{10000}\":null,\"\u{e000}\":null}".as_bytes()
    );
}

proptest! {
    #![proptest_config(property_config())]

    /// K1.
    #[test]
    fn canonicalization_is_idempotent_and_reads_back_to_the_value(value in values()) {
        let bytes = canonical(&value)?;
        let read = parse(&bytes)?;
        prop_assert_eq!(&canonical(&read)?, &bytes);
        prop_assert!(
            !whitespace_outside_strings(&bytes),
            "insignificant whitespace in {}",
            String::from_utf8_lossy(&bytes)
        );
        if integers_only(&value) {
            prop_assert_eq!(&read, &value);
        }
    }

    /// K2.
    #[test]
    fn member_order_whitespace_and_spelling_do_not_change_the_canonical_bytes(
        value in values(),
        choices in choices(),
    ) {
        let read = respelled(&value, &choices)?;
        prop_assert_eq!(canonical(&read)?, canonical(&value)?);
    }

    /// K3.
    #[test]
    fn member_names_are_ordered_by_utf16_code_units(
        names in prop::collection::btree_set(name(), 0..=8),
    ) {
        let value = Value::Object(names.iter().map(|name| (name.clone(), Value::Null)).collect());
        let mut sorted = names.iter().collect::<Vec<_>>();
        sorted.sort_by_key(|name| utf16_key(name));
        let mut expected = b"{".to_vec();
        for (index, name) in sorted.into_iter().enumerate() {
            if index > 0 {
                expected.push(b',');
            }
            expected.extend(canonical(&Value::String(name.clone()))?);
            expected.extend_from_slice(b":null");
        }
        expected.push(b'}');
        prop_assert_eq!(canonical(&value)?, expected);
    }

    /// K4.
    #[test]
    fn strings_are_escaped_as_ecmascript_json_stringify_escapes_them(
        characters in prop::collection::vec(string_character(), 0..=24),
    ) {
        let text = String::from_iter(characters);
        let bytes = canonical(&Value::String(text.clone()))?;
        prop_assert_eq!(&serde_json::from_slice::<String>(&bytes).ok(), &Some(text.clone()));
        prop_assert!(bytes.iter().all(|byte| *byte >= 0x20), "a control byte is raw");
        let mut index = 1;
        while index + 1 < bytes.len() {
            if bytes[index] != b'\\' {
                index += 1;
                continue;
            }
            match bytes[index + 1] {
                b'"' | b'\\' | b'b' | b't' | b'n' | b'f' | b'r' => index += 2,
                b'u' => {
                    let hex = &bytes[index + 2..index + 6];
                    prop_assert!(
                        hex.starts_with(b"00")
                            && hex[2..].iter().all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f')),
                        "escape \\u{} is not a lower-case \\u00XX",
                        String::from_utf8_lossy(hex)
                    );
                    let code = u8::from_str_radix(&String::from_utf8_lossy(&hex[2..]), 16)
                        .map_err(|_| TestCaseError::fail("escape is not hex"))?;
                    prop_assert!(
                        code < 0x20 && !matches!(code, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d),
                        "\\u00{:02x} has a short escape or needs none",
                        code
                    );
                    index += 6;
                }
                other => {
                    return Err(TestCaseError::fail(format!(
                        "escape \\{} is not one JSON.stringify writes",
                        char::from(other)
                    )));
                }
            }
        }
        let raw = |bytes: &[u8]| bytes.iter().copied().filter(|byte| *byte >= 0x80).collect::<Vec<_>>();
        prop_assert_eq!(raw(&bytes), raw(text.as_bytes()), "non-ASCII is not raw");
        prop_assert_eq!(
            bytes.iter().filter(|byte| **byte == b'/').count(),
            text.matches('/').count(),
            "a solidus is escaped"
        );
    }

    /// K5.
    #[test]
    fn every_spelling_of_a_safe_number_has_one_canonical_form(
        integer in safe_integer(),
        x in double(),
    ) {
        let number = Number::from(integer);
        for form in 0..4 {
            let read = parse(integer_spelling(&number, form).as_bytes())?;
            prop_assert_eq!(canonical(&read)?, integer.to_string().into_bytes());
        }
        // The fixed edge doubles run in every case, whatever the seed draws.
        for edge in FIXED_DOUBLES {
            double_has_one_canonical_form(edge)?;
        }
        double_has_one_canonical_form(x)?;
    }

    /// K6.
    #[test]
    fn a_number_outside_the_safe_range_anywhere_is_refused(
        value in values(),
        big in unsafe_number(),
        container in any::<usize>(),
        slot in any::<usize>(),
    ) {
        prop_assert_eq!(
            canonical_json_bytes(&insert(value.clone(), big.clone(), container, slot)),
            Err(CanonicalJsonError::UnsupportedNumber),
            "{} was accepted",
            big
        );
        for edge in [
            "9007199254740991",
            "-9007199254740991",
            "9007199254740991.0",
            "-9007199254740991e0",
        ] {
            let placed = insert(value.clone(), number_text(edge), container, slot);
            prop_assert!(canonical_json_bytes(&placed).is_ok(), "{} was refused", edge);
        }
        for edge in [
            "9007199254740992",
            "-9007199254740992",
            "9007199254740992.0",
            "-9.007199254740992e15",
        ] {
            let placed = insert(value.clone(), number_text(edge), container, slot);
            prop_assert_eq!(
                canonical_json_bytes(&placed),
                Err(CanonicalJsonError::UnsupportedNumber),
                "{} was accepted",
                edge
            );
        }
    }

    /// K7.
    #[test]
    fn the_digest_frame_binds_kind_media_type_and_schema_version(
        label in "[ -~]{2,12}",
        first in any::<usize>(),
        second in any::<usize>(),
        value in values(),
        choices in choices(),
    ) {
        let i = first % (label.len() + 1);
        let mut j = second % (label.len() + 1);
        if i == j {
            j = (i + 1) % (label.len() + 1);
        }
        let digest = |at: usize, value: &Value| {
            semantic_digest(&label[..at], &label[at..], value)
                .map_err(|_| TestCaseError::fail("generated value was refused"))
        };
        prop_assert_ne!(digest(i, &value)?, digest(j, &value)?);
        let bytes = canonical(&value)?;
        prop_assert_ne!(
            source_digest(&label[..i], &label[i..], &bytes),
            digest(i, &value)?
        );
        let read = respelled(&value, &choices)?;
        prop_assert_eq!(digest(i, &read)?, digest(i, &value)?);
    }

    /// K8.
    #[test]
    fn a_policy_semantic_digest_ignores_how_the_document_is_spelled(
        actions in prop::collection::vec(any::<u8>(), 1..=4),
        claims in prop::collection::vec(any::<bool>(), 4),
        slashes in prop::collection::vec(1_usize..=3, 12),
        choices in choices(),
    ) {
        let plain = issuer_policy(&actions, &claims, false, &|_| ISSUER.to_owned());
        let spelled = issuer_policy(&actions, &claims, true, &|occurrence| {
            format!("{ISSUER}{}", "/".repeat(slashes[occurrence % slashes.len()]))
        });
        let plain_digest = policy_digest(&serde_json::to_vec(&plain).map_err(|_| {
            TestCaseError::fail("policy did not serialize")
        })?)?;
        prop_assert!(plain_digest.is_some(), "a v1 policy has a semantic digest");
        respelled(&spelled, &choices)?;
        prop_assert_eq!(policy_digest(&respell(&spelled, &choices))?, plain_digest);
    }
}
