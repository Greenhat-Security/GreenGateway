# Deterministic properties for pure security parsers

Part of [#435](https://github.com/Greenhat-Security/GreenGateway/issues/435),
including the parser suites and now-available shared evaluator. These tests exercise the
existing production helpers directly. They do not create a second parser,
change accepted inputs, or start a gateway, DNS resolver, provider, or HTTP
client for generated cases.

## Existing coverage

Inventory at the introduction of this suite:

| Source | Existing generated coverage | Configuration |
| --- | --- | --- |
| `gateway/src/rbac/matcher.rs` | Path-pattern matching against a reference; generated nonmatches; optimized rule matcher against first-match scan | Three properties, 160 cases each; an additional generator-coverage test draws 64 pairs |
| `gateway/src/tools/codecs/decimal_scale.rs` | Canonical scaled integer encode/decode round trip | One property using the Proptest default case count |
| `gateway/src/policy_eval/tests.rs` | Requests/principals accepted by admission/authentication are not refused by the kernel for shape | One property, 256 cases; samples across method, path, host, subject and role bounds |
| `gateway/src/egress/tests.rs` | Special-use IP examples, RFC6052 layouts, host wildcards and mixed-answer rejection | Deterministic examples and local transport doubles; not previously a generated pure-parser suite |
| `gateway/src/upstream_route.rs`, `gateway/src/path_match.rs` | Host syntax/authority conflicts, route precedence, exact probe exemptions and unsafe paths | Deterministic examples |

The three existing generated suites use Proptest's default random-seed selection.
They remain unchanged. The admission/kernel property already exists on main;
the generated evaluator suite below extends it rather than duplicating it.

## New invariant boundaries

### Egress addresses and hostname patterns

The generated address properties preserve IPv4 deny classification through
IPv4-mapped IPv6 and each supported RFC6052 layout: `/32`, `/40`, `/48`, `/56`,
`/64`, and `/96`. The encoder in the test uses explicit byte positions rather
than repeating the production extractor's bit-shift algorithm. It tests the
well-known NAT64 prefix and one valid configured prefix at a time.

The extractor rejects unsupported prefix lengths and a nonzero u octet
(`octets()[8]`), including `/96`. It does not currently enforce zero suffix
padding. Configuration rejects overlapping prefixes and invalid reserved
octets; properties do not claim that such configurations are supported or that
arbitrary overlapping prefixes are order-independent.

Synthetic answer sets prove that admission inspects every member, rejects an
empty set, and selects the first answer only after the entire set passes.
Reordering a mixed set cannot make it admissible. A denied error may identify a
different member after reordering. CIDR exceptions apply to the original address
family; an IPv4 CIDR is not an exception for a mapped IPv6 address merely because
it embeds the same IPv4 value.

Generated hostname labels test ASCII case folding and the leading wildcard's
dot boundary, including apex and concatenated lookalikes. These are textual
allowlist properties; they perform no DNS lookup or internationalized-domain
canonicalization.

### Request hosts and route selection

The request-host parser strips a valid numeric port and IPv6 brackets and folds
ASCII case. It preserves percent escapes and trailing dots; it does not decode
escapes or equate different IPv6 spellings. A Host field and URI authority must
agree after the parser's raw trimming/case normalization, including the port's
text: `:080` and `:80` are deliberately not equivalent.

Generated tests cover duplicate/conflicting fields, arbitrary IPv6 literals,
host lengths through the configured bound plus 32 bytes, and bounded arbitrary
Unicode/ASCII input. A present output must be a bounded, bare, ASCII-lowercase
host. Invalid `HeaderValue` bytes are handled without assuming they can enter
the typed host-header API. Route selection retains longest-prefix priority,
host-specific tie breaking and first-in-order behavior for identical ties.

### Literal request paths

Generated safe segments match only at literal segment boundaries. Appending a
non-slash lookalike cannot turn a protected prefix into a match. Inserting
percent escapes, backslashes, dot/dot-dot segments or duplicate slashes remains
unsafe. Fixed probe exemptions match only themselves, never their generated
descendants. Ordinary subtree exemptions and single trailing slashes retain
their existing semantics.

These are properties of literal path helpers. They do not assert that decoding
or collapsing an unsafe representation should produce an equivalent admitted
request. The existing admission/kernel property covers the shared request-size
bounds; path-helper properties do not replace that admission check.

### JWT time claims

The [bounded corpus](security-corpus.md) maps every numeric `exp` and `nbf` to
a fixed distant time, so it reaches neither the leeway edge nor a malformed
number. Fixed examples in `gateway/src/auth/jwt_tests.rs` cover both. They are
not generated properties: the edge moves with the current clock, which a seed
cannot pin. Each calls the production `JwtValidator::decode_with_key`
(jsonwebtoken 12.0.0) with a token signed by the in-memory RSA test key.

- **Leeway edges.** `JWT_EXP_LEEWAY_SECS` (60) applies to `exp` and `nbf`.
  An `exp` that lapsed 10 seconds less than the leeway ago is accepted, and
  one that lapsed 10 seconds more is rejected; an `nbf` 10 seconds less than
  the leeway ahead is accepted, and one 10 seconds more is rejected. The
  margin absorbs the validator reading its whole-second clock after the test
  reads its own, so the tests pin the leeway to within 10 seconds, not the
  exact second of the edge.
- **Malformed NumericDates.** `exp` and `nbf` are read only as JSON
  integers from 0 through `u64::MAX`. RFC 7519 also allows a non-integer
  NumericDate; the gateway does not accept one. For a valid instant `t`, the
  test refuses `-1`, `-t`, `t.5`, `t.0`, exponent forms with an integer and a
  decimal mantissa (`e1`, `E1`, `e9`), `"t"`, `null`, `2^64` and `2^64 + t`.
  The integer `t` in the same payload is accepted first, so only the form can
  refuse it, and every form but a `null` `exp` is what a wrapping, saturating,
  rounding or string-coercing parse, or one that reads `null` as absent, would
  turn into an accepted token. Every
  form is refused with the generic `invalid or expired token`, by
  `decode_with_key` and through `validate_session`. That validator's DNS
  resolver and revocation store are the corpus doubles that count and panic on
  use; neither is reached.
- **Where the refusal happens.** jsonwebtoken refuses every form itself: an
  `exp` it cannot read as a `u64` counts as missing, and `exp` is required;
  an `nbf` it cannot read is an invalid claim format while `validate_nbf` is
  on. `exp` is also read into the validator's own claims as an unsigned
  integer, which fails first. `nbf` has no second check, and jsonwebtoken's
  reader rounds a non-negative JSON float to the nearest second: a fractional
  or exponent-form `nbf` is refused only because the workspace builds
  `serde_json` with `arbitrary_precision`, which hands any number that is not
  a plain integer to that reader as unparsed text. Dropping that feature, or a
  jsonwebtoken change to either behavior, fails the test.
- **Revocation retention.**
  `storage::postgres_jwt_revocations::tests::retention_is_the_validator_exp_leeway_plus_at_least_a_second`
  builds the PostgreSQL revocation store as production does, on a pool it
  never checks out, and requires its retention to be
  `JWT_EXP_LEEWAY_SECS + REVOCATION_RETENTION_MARGIN_SECS`, at least one
  second past the leeway. A leeway changed without the retention fails it. It
  needs no database and runs whenever the `postgres` feature is on.

```sh
cargo test -p gateway --locked auth::jwt::tests::
cargo test -p gateway --locked storage::postgres_jwt_revocations::tests::
```

## Reproduce

Use the exact compiler, Node/npm and Python versions in `build-tools.json`, as
described in [the contribution guide](../../CONTRIBUTING.md). The locked
Proptest version is 1.11.0; no dependency or tool pin changes are needed.

```sh
export RUSTUP_TOOLCHAIN="$(python -c "import json; print(json.load(open('build-tools.json'))['rust_ci'])")"
cargo test -p gateway --locked property_tests:: -- --list
cargo test -p gateway --locked property_tests:: -- --test-threads=1
```

Confirm the list includes all four modules: `egress::property_tests`,
`upstream_route::property_tests`, `path_match::property_tests`, and
`policy_eval::property_tests` (30 properties total). Cargo accepts
an unmatched filter as an empty successful run, so do not treat an empty list
as evidence. The normal `cargo test --workspace --locked` CI job runs these
tests without a filter and already gates image promotion.

The new modules explicitly select the ChaCha RNG, fixed seeds and 128 cases per
property, with at most 2,048 shrink iterations:

| Module | Seed | Properties | Input bounds |
| --- | --- | --- | --- |
| `egress::property_tests` | `435001` | 10 | 4/16-byte addresses; at most 12 answers; DNS labels up to 12 bytes |
| `upstream_route::property_tests` | `435002` | 8 | Bounded host strings, IPv6 literals and small generated route lists |
| `path_match::property_tests` | `435003` | 4 | At most eight 24-byte path segments plus fixed ambiguity markers |
| `policy_eval::property_tests` | `435004` | 8 | At most eight rules/rate overrides; 24 generated label bytes and 16 source-whitespace bytes |

Generated host strings have at most 256 Unicode
characters (1,024 UTF-8 bytes), except the deliberate host-length test at the
4,096-byte boundary. Every generated port in that test visits lengths 4,095,
4,096 and 4,097 as well as its random length, so both sides always run.
Paths contain at most eight generated 24-byte segments;
address/answer generators are separately bounded in the egress module. No
generator uses production identities, credential values or external targets.

These deterministic seeds are part of the regression contract. Proptest's
environment seed/algorithm overrides do not replace the new modules' explicit
selections.
Use the same source, lockfile, seed and toolchain to reproduce a failure; when
deliberately exploring another seed, review that test-only change and record
the chosen seed. Do not silently replace a failing seed to obtain green.
Proptest may persist a minimized failure seed using its normal regression-file
mechanism; inspect and retain a safe deterministic fixture for a confirmed bug.

Run the existing generated suites and ordinary repository gates as well:

```sh
cargo test -p gateway --locked rbac::matcher::tests
cargo test -p gateway --locked canonical_scaled_integers_round_trip
cargo test -p gateway --locked a_request_and_principal_that_pass_admission_and_authentication_cannot_be_refused_by_the_kernel_for_shape
cargo fmt --check
cargo clippy --workspace --locked -- -D warnings
cargo test --workspace --locked
python scripts/transport_guard.py check
python scripts/cargo_policy.py install
python scripts/cargo_policy.py check
```

The first Cargo build still runs the reviewed npm installer and builds the
embedded UI. The pure test bodies do no external I/O per input; this is not a
claim that a fresh repository build requires no downloads. Coverage thresholds,
transport ownership and existing test selectors remain unchanged; existing
promotion gates remain mandatory.

### Condition bounds and canonical JSON (issue #243 item 22)

Two more modules use the same configuration: the ChaCha RNG, a fixed seed,
128 cases per property and at most 2,048 shrink iterations. Their names do
not match the `property_tests::` filter above, so the four-module count there
does not include them; `cargo test --workspace --locked` runs both.

| Module | Seed | Properties | Input bounds |
| --- | --- | --- | --- |
| `policy_eval::condition_properties` (gateway) | `243022` | 7 | Condition trees of at most 4 levels and 32 nodes, groups of 1 to 4 operands, over eight leaf kinds; drawn sizes up to 40 nodes, 20 operands, 40 values, 300 value bytes and 140 name bytes, and in every case the fixed edges 31/32/33 nodes, 0/1/16/17 operands, 31/32/33 values, 255/256/257 value bytes and 127/128/129 name bytes; mutated documents get 1 to 4 edits |
| `canonical_json::properties` (gateway-config) | `243023` | 8 | JSON values with up to 4 nested container levels, a target size of 64 and at most 6 items per array or object; strings of at most 16 characters (24 in the escape property); member names of at most 4 characters; numbers within 2^53 - 1 in magnitude, plus out-of-range numbers and fixed edge spellings; policies of 1 to 4 rules |

The canonical JSON module also holds one fixed example test, so its filter
lists nine tests. Reproduce with:

```sh
cargo test -p gateway --locked policy_eval::condition_properties -- --test-threads=1
cargo test -p gateway-config --locked canonical_json::properties -- --test-threads=1
```

## Evaluator and corpus integration

Eight generated evaluator properties cover deterministic direct/alias
precedence, complete/incomplete facts, source/revision/context and semantics
bindings, captured-fact replay, bounded redacted traces and rate selection.
Missing-fact and binding mutations are forced on every generated case. They
exercise the pure API without runtime, store, resolver or callback handles.

The [bounded corpus harness](security-corpus.md) adds committed synthetic
JWT/policy/host/path seeds, process time/memory limits, exact nonempty execution
checks, redacted evidence and trusted scheduled/manual exploration. Its CI job
is an additional promotion dependency. These remain regression assertions,
not a coverage-guided fuzz campaign or a proof that every input is safe.

Triage recurring failures with the owners of the affected parser and security
tests. Preserve the reproducing seed and toolchain, minimize to synthetic input,
and follow [SECURITY.md](../../SECURITY.md) for a suspected exploitable issue
before publishing raw findings. Keep these properties with the authoritative
helpers if later kernel extraction moves them; do not keep testing retired
implementations just to preserve a green selector.
