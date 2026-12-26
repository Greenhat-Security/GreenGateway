# Signed caller assertions

Use this when you control the API and it can verify a signed token that names the caller. To compare it with the other ways, see [Calling an API as each user](per-caller-credentials.md).

A Connection with a `caller_assertion` block tells its upstream who is
calling. On every tool call and every proxied request made for a caller it
signs a short-lived JWT that names the validated calling principal and sends
it in `header_name`, alongside the Connection's own credential. The credential
says which system is calling; the assertion says on whose behalf. An upstream
the operator controls verifies the assertion against
the gateway's published key set (see [The published JWKS](#the-published-jwks))
and can then apply its own per-user ownership and entitlement checks, which a
single shared credential makes impossible. It is the same shape as Google IAP's
`X-Goog-IAP-JWT-Assertion` and Cloudflare Access's `Cf-Access-Jwt-Assertion`.
What the signing key can do in the wrong hands, and what a verifier must
check, is summarized in the
[per-caller credential trust boundary](per-caller-trust-boundary.md).

## Which calls are attested

Every lane that makes a request for a validated caller, and holds the exact
request before it sends it, attests that caller:

- Manual HTTP tools, whether they are called through the MCP endpoint or the
  admin tool playground.
- Managed OpenAPI tools.
- Managed MCP tool calls. A call opens a session of its own, and every request
  of that session carries its own assertion; see
  [Managed MCP tool calls](#managed-mcp-tool-calls).
- Composite tools. Every request a composite sends, each forward step, each
  iteration of a fan-out and each compensation, carries its own assertion; see
  [Composite tool leaves](#composite-tool-leaves).
- Requests a connection-bound proxy route forwards; see
  [Proxied requests](#proxied-requests).

The lanes that have no calling principal to attest are refused with
`caller_assertion_not_enforced` before any DNS lookup, secret read, OAuth mint
or upstream request, rather than sent without the assertion: fetching an
OpenAPI specification from the upstream on a refresh, MCP catalog refresh,
enum and label source fetches, and stored Connection tests. So is every lane
when the stored block is one only an earlier release accepted (see
[HTTPS only](#https-only) and [Failure reasons](#failure-reasons)). A
`delegated_issuer_token` Connection, whose assertion is the subject token of
the caller's own credential, is served by manual HTTP tools and managed
OpenAPI tools only, and its stored test runs as the principal who asks for
it; see [Which calls are served](delegated-tokens.md#which-calls-are-served).

On the refused lanes the reason appears as follows:

- Managed OpenAPI or MCP tool call on a block only an earlier release
  accepted, or a managed MCP tool call on a delegated Connection: the
  `failure_reason` of
  `tool.invoke_failure` and the `reason` of `tool.upstream_request`. A
  composite tool reports at the tool level: its `failure_reason` is
  `composite_failed`, and the failing step's `caller_assertion_not_enforced` is
  only in the error details returned to the caller, because the step is
  refused before it makes a request; see
  [Composite tool leaves](#composite-tool-leaves).
- Stored Connection test: the `authenticated` stage reason.
- OpenAPI refresh of a catalog whose discovery has a `path`, and MCP catalog
  refresh: the `reason` of a `409 Conflict` response, also audited as
  `connection.refreshed` with outcome `failure` and this reason. OpenAPI
  preview and registration of an uploaded specification, and a refresh of a
  catalog without a discovery `path`, which reads the stored specification,
  fetch nothing and are served.
- Enum source refresh: the `reason` of `connection.enum_source_refresh_failed`.
  An overlay's label and enum sources are fetched through the same refused
  lane, so a preview or registration that needs them fails.
- Proxied request: the caller receives `502` with `{"error":"bad_gateway"}`.
  This refusal is recorded by tracing only: the reason appears as
  `error_category` on the gateway's warning log line, as for every other
  Connection failure on a proxy route.

Manual tools, managed OpenAPI catalogs and proxy routes may be bound to an
attested Connection, and managed MCP tools on it stay listed. Because discovery
has no caller to attest, an OpenAPI catalog whose discovery `path` is set
cannot fetch its specification again, so register an OpenAPI catalog from an
uploaded specification. An MCP catalog has no such path: it is only ever
discovered, and discovery is refused while the block is present. Any save of
a Connection, adding the block included, makes its stored catalog stale until
it is refreshed, and a stale MCP catalog refuses every call with
`catalog_stale`. So the only managed MCP tools an attested Connection can
serve are those of a catalog an earlier release discovered while the block
was already stored, on a Connection not saved since; see
[Managed MCP tool calls](#managed-mcp-tool-calls). A binding to a Connection
whose block no lane honours fails the way a binding to a disabled Connection
does: a proxy route fails startup or the whole reload that contains it, and a
managed OpenAPI catalog is withdrawn from the tool list and kept in storage.

## What the assertion says

The JOSE header carries `alg` (`ES256` or `RS256`, from `algorithm`), `kid`
(from `kid`) and `typ` (from `token_type`). The claims are:

| Claim | Value |
| --- | --- |
| `iss` | `issuer` |
| `aud` | `audience` |
| `sub` | The caller's identity provider issuer, `#`, then the provider's subject, for example `https://idp.example#alice`. The provider issuer scopes the subject because two providers can issue the same subject for different people. |
| `caller_iss`, `caller_sub` | The two halves of `sub`, unscoped. An upstream that matches its own user records reads these and never parses `sub`. |
| `iat`, `exp` | Signing time and `iat` plus `lifetime_seconds`. |
| `jti` | The gateway request ID of the call (`X-Request-Id`), the same ID its audit events carry. A call that sends several requests gives each its own: a managed MCP session's requests and a composite tool's leaves add `.` and a sequence number. |
| `email` | With `email` in `claims`, the principal's email, when it has one. Copied from the principal as its identity provider gave it; see the note below the table. |
| `roles` | With `roles` in `claims`, the principal's roles, as an array. |
| `method`, `path`, `request_sha256` | With `bind_request: true`: the case-sensitive request method as sent, the request target exactly as it appears on the request line (path, then `?` and the query when there is one), and the lowercase hexadecimal SHA-256 of the exact body bytes sent, which is the hash of empty input for a request without a body. |

Every identity claim comes from the authenticated principal, never from a tool
argument or anything a proxied request carries; the bound request claims
describe the request the gateway built or forwards, as sent. The assertion is
signed once per request, after every other header and the body are final, and
written as the last header. The lane removes the header name from anything a
caller supplied, and validation keeps it apart from the Connection's primary
and additional header names, from the headers a tool sets and from a proxy
route's header transforms. If a value were still present at
injection the call would be refused with `caller_assertion_header_conflict`
rather than send two values or replace one. The signing key is read and
loaded on every call, through the same secret resolution and loader that admit
it on a save and publish it in the JWKS, so a key that stops loading stops
signing on the next call. It is loaded before the Connection's credential is
resolved, so a key that cannot sign refuses the call before any OAuth token is
requested.

Identify a user by `caller_iss` and `caller_sub`, or by `sub`, never by
`email`. The gateway copies `email` from the principal without checking that
the identity provider verified it (`email_verified` is not consulted), so it
is advisory: use it for display or notifications, not to look up who the
caller is.

`request_sha256` is over the bytes on the wire, not a canonical form of the
JSON: the upstream hashes exactly what it received. A body that parses to the
same JSON with its keys in another order has a different digest.

## Proxied requests

A connection-bound proxy route attests the caller of every request it
forwards, with the request ID (`X-Request-Id`) as `jti`:

- A value the client sent under `header_name` is removed before anything is
  injected; the upstream receives only the gateway's. A route whose
  `add_request_headers` or `strip_request_headers` names the assertion header
  is refused like one that names a credential header: at startup or reload,
  and with `502` on a request.
- With `bind_request`, the route reads the whole body before it signs, even
  when its `request_body.mode` is `stream`, so the digest covers every byte
  the upstream receives. The body is held in memory up to
  `EGRESS_MAX_REQUEST_BODY_BYTES` and bounded by the route's `timeout_ms`, as
  in buffered mode: a larger body is answered `413` and never signed or
  forwarded in part. Without `bind_request` a streamed body still streams.
- Every attempt sends the same headers, so a retry carries the same assertion
  and `jti`, which is how an upstream recognises a retry. An upstream that
  refuses every `jti` it has already seen refuses the retry too, so leave
  `retry` unset on a route to such an upstream. Keep `lifetime_seconds` longer
  than the Connection's `timeouts.request_timeout_ms`, which bounds the request
  with all of its retries.
- A request without a principal to attest -- anonymous, a service token, or a
  principal without an issuer -- is answered `403` with
  `{"error":"caller_assertion_no_principal"}` before any DNS lookup, secret
  read or upstream request. A signing key whose source cannot be read is
  answered `503` with `{"error":"service_unavailable"}`, and every other
  refusal `502` with `{"error":"bad_gateway"}`.
- Every decision is audited as `connection.caller_assertion` with the caller
  as `actor`, `consumer_kind` `proxy_route` and the route as `consumer_id`:
  outcome `success` with the assertion's `kid` and `jti`, or outcome
  `failure` with the `reason`. A stored block requiring approval records
  `caller_assertion_not_enforced` before reading the mutation body. The
  event omits `auth_type` because target construction failed. A key that cannot be
  read or loaded also raises `connection.secret_resolution_failed`.
- An upstream `401` or `403` is answered `502` without the upstream's body,
  as for every credentialed Connection route. Any other response is returned
  to the client as on any proxy route, so an upstream that echoes request
  headers hands the caller the assertion that names them; have the upstream
  verify the Connection's credential beside it.
- A `delegated_issuer_token` Connection stays refused on a proxy route with
  `caller_assertion_not_enforced`: a proxied request is never served by a
  credential that belongs to its caller.

## Managed MCP tool calls

A managed MCP tool call opens a session of its own: `initialize`, the
`notifications/initialized` notification, the event stream `GET` when the
server offers one, `tools/call`, and the closing `DELETE`. Every one of those
requests carries its own assertion naming the caller, signed with the
Connection's key just before it is sent, so an upstream that checks every
request of a session can.

- The `jti` of the `n`th request of the session is the call's request ID, a
  dot, and `n`, counting from 1 (`6f1c2a4e-....1`, `6f1c2a4e-....2`, ...), so
  a replay cache keyed on `sub` and `jti` accepts the whole session.
- With `bind_request`, each assertion covers its own method, the MCP endpoint's
  request target and the exact JSON-RPC body of that request (empty for `GET`
  and `DELETE`).
- No custom transport header may use the assertion header's name.
- `tool.upstream_request` records what the session signed:
  `"caller_assertion": {"kid": "gw-2026-09", "jti_base": "6f1c2a4e-...",
  "count": 4}`, where the requests carried `jti`s `<jti_base>.1` to
  `<jti_base>.<count>`. Once the call is over the session signs nothing more:
  a request the transport would still send after it is refused instead.

A call is served only while the Connection's MCP catalog is current, and
discovering one is refused while the block is present, because discovery has
no caller to attest. Adding the block is a save of the Connection, which makes
the stored catalog stale, so a Connection that gains the block cannot serve
its MCP tools until discovery can run on it. Attesting discovery itself is not
supported yet.

## Composite tool leaves

A [composite tool](openapi-catalogs.md#composite-tools) sends one request per leaf: each forward
step, each iteration of a `for_each` fan-out, and each compensation. Every
leaf is signed separately, just before it is sent, exactly as a managed
OpenAPI tool call is: the same admission, key load and header rules.

- The `jti` of the `n`th leaf that carries an assertion is the call's request
  ID, a dot, and `n`, counting from 1 in the order the leaves are sent,
  forward steps and compensations alike (`6f1c2a4e-....1`, `6f1c2a4e-....2`,
  ...). A replay cache keyed on `sub` and `jti` therefore accepts every leaf of
  the call, including the compensations that undo earlier leaves. A leaf that
  was refused takes no number.
- With `bind_request`, each assertion covers its own leaf's method, request
  target and exact body.
- Each leaf's `tool.upstream_request` records `"caller_assertion": {"kid",
  "jti"}` for the assertion it sent, so an upstream's log line joins the
  leaf that sent it. The composite itself is recorded on
  `tool.composite_completed`, which carries no assertion.
- A composite that names nobody, a service token included, is refused at its
  first leaf with `caller_assertion_no_principal`, before any DNS lookup,
  secret read or upstream request, so nothing needs to be undone.

A composite reports a refused leaf through its own failure, as for any failed
step: `tool.invoke_failure` has the `failure_reason` `composite_failed`, the
error details returned to the caller name the failed step and carry the leaf's
reason as `failure_reason` (`caller_assertion_no_principal`,
`caller_assertion_key_unavailable`, and so on), and the refused leaf's
`tool.upstream_request` has the reason too. A leaf refused before it makes a
request, such as `caller_assertion_not_enforced` for a block only an earlier
release accepted, has no `tool.upstream_request`. A compensation refused for
any of these reasons sends nothing: `tool.composite_completed` records it as
`skipped` with the reason, and the write it would have undone is returned as a
`confirmed` orphan with the same reason, rather than as
`compensation_transport_error`. Fix what the reason names, then undo the write
by hand.

## Which callers can be attested

A principal that an identity provider vouched for can be attested: a bearer
JWT, a session cookie, a client certificate, or the admin session that runs a
tool in the playground. A call is refused with `caller_assertion_no_principal`
before any DNS lookup, secret read or upstream request when there is nobody to
name: an anonymous call, a service token (a credential the gateway issued to a
system, not a person), or a principal without an issuer to scope its subject
by. The refusal is audited like any other: `tool.invoke_failure` names the
reason and the caller's actor, and `tool.upstream_request` records the
refused request; a proxied request's refusal is `connection.caller_assertion`
with outcome `failure`.

## HTTPS only

An assertion is a bearer credential for its lifetime: anyone who reads it can
present it as the caller until it expires. A new or replacement write of a
Connection that carries the block must use an `https://` `base_url`, or it is
refused with `422`, `endpoint.base_url` and `https_required`, as a credentialed
Connection is. A document stored over plain HTTP by an earlier release still
loads, and every call on it is refused with `caller_assertion_not_enforced`.

## Failure reasons

Each refusal is a fixed string in the `failure_reason` of `tool.invoke_failure`
(its `reason` is `work_error`) and the `reason` of `tool.upstream_request`:

| Reason | Meaning |
| --- | --- |
| `caller_assertion_no_principal` | The call has nobody to attest: anonymous, a service token, or a principal without an issuer. |
| `caller_assertion_key_not_published` | This replica leaves the Connection's keys out of the published JWKS, so no upstream that fetched it could verify what the Connection signed: one of its keys, the signing key or a published key, did not resolve or load at the last check, or another enabled Connection publishes a different key under one of its `kid`s. See [Stored Connections whose keys cannot be used](#stored-connections-whose-keys-cannot-be-used). |
| `caller_assertion_key_unusable` | At call time, the signing key's alias is unknown or refused, or holds material that is not a usable key for `algorithm`. |
| `caller_assertion_key_unavailable` | At call time, the signing key's source could not be read. |
| `caller_assertion_claim_invalid` | A value would not survive as a claim: a subject longer than 256 bytes, an issuer longer than 512 bytes or containing `#`, a role longer than 128 bytes, an email longer than 320 bytes, a request ID (a `jti`, with the sequence suffix of a managed MCP session's request or a composite tool's leaf) longer than 128 bytes or missing, with `bind_request` a request target longer than 2048 bytes or a method longer than 16 bytes, or any of them containing a control character. |
| `caller_assertion_header_conflict` | Another header source had already set the assertion header. |
| `caller_assertion_signature_failed`, `caller_assertion_token_too_long` | Signing failed, including on a host whose clock reads before 1970 and a managed MCP session asked to sign after its call ended, or the assertion would exceed 8 KiB. |
| `caller_assertion_not_enforced` | Discovery and enum or label sources have no caller to attest. Stored tests of ordinary attested Connections are also refused. A delegated issuer token can serve only manual HTTP tools, managed OpenAPI tools and the testing principal's stored test. Any lane refuses a legacy block with `bind_approval: true`, an assertion header that matches an additional header, or a plain HTTP endpoint. |

A signing key that cannot be read or loaded at call time also raises
`connection.secret_resolution_failed` with the same reason. A proxied request
reports each refusal on `connection.caller_assertion` instead of
`tool.invoke_failure`; see [Proxied requests](#proxied-requests). None of
these responses, logs or events carries the assertion, the key or anything
derived from either.

An assertion counts as a credential when the upstream answers. A `401` or
`403` from the upstream of an attested Connection fails the call with
`upstream_authentication_rejected`, as on any Connection with a credential, and
the upstream's body is not returned to the caller: an error body that echoed
the assertion would hand the caller a bearer token it could present to the
upstream directly until it expires. A per-user denial therefore reaches the
caller as that reason rather than as the upstream's message; the upstream's own
log, found by `jti`, has the detail. On an OAuth Connection every upstream
`401` also drops the cached access token, so the next call mints a new one: an
upstream should answer a user it denies with `403`, and keep `401` for a
credential or assertion it cannot verify.

## Audit

`tool.upstream_request` for an HTTP tool request that carried an assertion
records which key signed it and its `jti`, whatever the outcome:

```json
"caller_assertion": { "kid": "gw-2026-09", "jti": "6f1c2a4e-..." }
```

Each leaf of a composite tool has a `tool.upstream_request` of its own, with
its own `jti` (see [Composite tool leaves](#composite-tool-leaves)). A managed
MCP tool call records its session's assertions as `kid`, `jti_base` and
`count` (see [Managed MCP tool calls](#managed-mcp-tool-calls)), and a proxied
request records its assertion on `connection.caller_assertion` (see
[Proxied requests](#proxied-requests)). The attested caller is the event's
`actor`. To find the gateway's record of a request an upstream logged, search
the audit for its `jti`, or for its request ID without the sequence suffix of
a managed MCP session or a composite.

## Verifying an assertion

An upstream verifies the signature against the published JWKS, pins `iss`,
`aud`, `typ` and the algorithm, checks `exp`, and, with `bind_request`, compares
the bound request with the one it received. For example, in Python with PyJWT
2.8 or later:

```python
import hashlib

import jwt

JWKS = jwt.PyJWKClient("https://gateway.example/.well-known/caller-assertion-jwks.json")


def verified_caller(method, request_target, body, headers):
    token = headers["X-Caller-Assertion"]
    if jwt.get_unverified_header(token).get("typ") != "at+jwt":
        raise PermissionError("not a caller assertion")
    claims = jwt.decode(
        token,
        JWKS.get_signing_key_from_jwt(token).key,
        algorithms=["ES256"],  # the Connection's algorithm, never the token's
        issuer="https://gateway.example",
        audience="https://internal.example/api",
        options={"require": ["iss", "aud", "sub", "iat", "exp", "jti"]},
    )
    # With bind_request: the method, the request target as it appeared on the
    # request line, and the exact body bytes received.
    if claims["method"] != method or claims["path"] != request_target:
        raise PermissionError("assertion is for another request")
    if claims["request_sha256"] != hashlib.sha256(body).hexdigest():
        raise PermissionError("body changed after signing")
    # Reject a second use of the same assertion until it expires.
    if not remember_once((claims["sub"], claims["jti"]), until=claims["exp"]):
        raise PermissionError("assertion replayed")
    return claims["caller_iss"], claims["caller_sub"]
```

`remember_once` stands for the upstream's own replay cache. Key it on `sub` and
`jti` together. `jti` is the gateway request ID. The gateway
makes a new one for every request, so a repeated `jti` is a replayed assertion.
On 2.0.0-rc.3 and earlier, a client may supply the ID itself in `X-Request-Id`,
so two callers can send the same one. Keyed on both, a repeat can only be the
same caller's, and a client that reuses an ID sees its own second call rejected.
Compare `path` with the request target before any proxy in front of the
upstream rewrote it. Ordinary assertions expire at `iat` plus
`lifetime_seconds`. Approval-bound assertions can expire sooner. Synchronize
the gateway, storage authority and verifier clocks and enforce their `exp`
with zero expiry leeway.

## The block in the admin UI

The Connection detail page shows the block read only: every field except the
key aliases, which appear only as configured or not, with a note on which
calls are attested and any `key_problem`. The editor shows it the same way
until the operator chooses **Add caller assertion**, **Edit caller assertion**
or **Remove caller assertion**:

- A save that does none of these leaves `caller_assertion` out of the `PUT`.
  A replacement that omits the block keeps it exactly as stored, so a rename,
  a disable or a credential rotation cannot change it or put the Connection
  back into service unattested. The gateway still revalidates the kept block
  on every save, so the editor refuses a primary or additional header name
  that matches the assertion header before it writes. A legacy block with
  `bind_approval: true` and no `approval_mode` needs an explicit enrollment,
  an edit that turns off approval binding, or removal. Editing an enrolled
  block preserves its approval mode and requires request binding.
- Editing sends the whole block. Each key's alias is picked from the aliases
  whose compatible purposes include `assertion_signing_key`: operator aliases
  and external providers, never the encrypted local store. A key the editor
  keeps is sent as `"signing_key_configured": true` instead of its alias,
  which the editor never sees, and the gateway keeps the alias of the stored
  key with the same `kid` and algorithm. Changing a kept key's `kid` or
  algorithm therefore drops its binding until an alias is picked again.
  **Make published key N the signing key** swaps that key with the signing
  key, each with its binding, which is rotation step 3 below.
- Removing sends `"caller_assertion": null`.

A `delegated_issuer_token` Connection's block is its subject token, which the
editor drafts only when it creates the Connection; once it exists the block is
shown read only there (see [In the admin UI](delegated-tokens.md#in-the-admin-ui)).

Each of these needs `admin:connections:secrets:write`; without it the
section's controls are disabled, and so are the endpoint and test target of a
Connection that carries the block. A save the gateway refuses shows each
problem's code beside what it means, on the field that configures it, or in
the section when that field is not on screen. The gateway names a published
key's field without its index, so such a problem is shown beside the list.

A marker on a `PUT` that names no stored key, under that `kid` and algorithm,
is refused with `400`, as are `"signing_key_configured": false` and a marker
beside a `signing_key_id`; a create has nothing to keep and accepts no
marker. Naming any key alias in a `PUT`, even the stored one, needs the
secrets-write permission, so a principal without it cannot test guesses
against a hidden alias.

A write with `bind_approval: true` requires the enrollment described below.
Writes reject a caller-assertion header that matches an additional header
name regardless of case, and reject a plain HTTP endpoint.

A caller assertion binds private keys, so it is credential authority: creating
a Connection that carries one, deleting it, and any change to the block,
including removing it with `null`, needs `admin:connections:secrets:write` as
well as `admin:connections:write`. So does changing the endpoint or test
target of a Connection that carries one, as for any Connection with credential
bindings. A routine save that keeps the block exactly as stored, such as a
rename, does not.

## Preparing and reviewing a mutation

Each approval covers one proposed HTTPS POST, PUT, PATCH or DELETE on a named
operation of a direct managed OpenAPI tool. To enable dispatch, set these
fields together in the Connection's signed caller assertion via the admin API.

```json
{
  "approval_mode": "managed_http_mutation_v1",
  "bind_approval": true,
  "bind_request": true
}
```

Keep the signing key, issuer, audience and header configured as for an ordinary
assertion. Use an HTTPS `http_api` Connection with `managed_openapi`
discovery, with no additional Connection headers. Supported primary
authentication types are `none`, `header_api_key` and `static_bearer`.
Registration can use an operator-supplied API specification. Publish the tool
against the enrolled Connection's current ETag. Ordinary tool execution, proxy
routes, composites, managed MCP, discovery fetches and stored tests cannot
dispatch on that Connection. Cluster enrollment requires schema 34 and every
live replica to advertise `managed_http_mutation_v1`. Enrollment raises the
durable contract fence, which remains in force after removing the enrollment.

1. **Prepare as the requester.** Fetch the tool detail and its execution ETag.
   With `admin:tools:execute`, send
   `POST /v1{ADMIN_PREFIX}/tools/{id}/mutation-approvals` with that ETag in
   `If-Match` and the usual `{"arguments":{…}}` body. The gateway applies tool
   policy and request transforms and returns `201` with the new ID and expiry.
   Preparation reads no credential and sends no upstream request. Two
   preparations of identical arguments produce independent occurrences.
2. **Inspect the exact action.** The requester and a principal with
   `admin:tools:approvals:review` can read
   `GET /v1{ADMIN_PREFIX}/mutation-approvals/{id}`. Compare the requester’s
   issuer and subject, Connection ETag, catalog revision, tool, operation
   and method with the expected mutation. Compare the SHA-256 digests of the
   registered definition, effective absolute URL including the query, and
   exact rendered body bytes against independently expected values. The store
   retains the digests and omits the raw URL and body.
3. **Decide under an independent identity.** An authorized reviewer posts
   `{"decision":"approve"}` or `{"decision":"reject"}` to
   `/v1{ADMIN_PREFIX}/mutation-approvals/{id}/review`. A reviewer can revoke a
   pending or approved occurrence with an empty
   `POST /v1{ADMIN_PREFIX}/mutation-approvals/{id}/revoke`. The requester's
   issuer and subject together must differ from the reviewer's. Assign the
   two identities to independently controlled accounts. Service tokens cannot
   request, review or execute an approval.
4. **Execute as the original requester.** Send
   `POST /v1{ADMIN_PREFIX}/tools/{id}/mutation-approvals/{approval_id}/execute`
   with the execution ETag in `If-Match` and the original arguments. The gateway
   checks current execution permission, renders the request again and compares
   it with the approved action. It atomically consumes the occurrence before
   signing and attempting the request. Only one concurrent caller can consume
   it, including across replicas. A timeout, transport failure or lost response
   after consumption leaves the occurrence spent. The gateway makes no automatic
   resend. Check the upstream outcome before preparing a new occurrence.

PostgreSQL clients that need to reconcile a lost preparation response can send `PUT` to the same tool preparation URL (with `AUTHORITY_EVIDENCE_DURABILITY=required`, only with `AUTHORITY_EVENT_SINK=file` on a Unix build; an `Idempotency-Key` on the ordinary `POST` is refused with `400 idempotency_key_unsupported`). Send one canonical lowercase RFC UUIDv7 in `Idempotency-Key`, the exact strong `If-Match` from the capability, and the original request body. Enable `AUTHORITY_EVENT_FORMAT=qualified_v1` on every replica before creating a keyed preparation. An authorized caller receives HTTP 200 and a private receipt with `operation_id`, `occurrence_id` and two Unix timestamps, `prepared_at` and `expires_at`. A fresh key prepares another occurrence. Separate ordinary POSTs still create independent occurrences in best-effort mode.

Retry with the original provider issuer, subject, authentication method, tool ID, ETag and exact body bytes. The gateway checks current management permission on every request. A matching retry returns the original receipt after catalog changes, Connection deletion or expiry. It reports the original preparation time and never extends the approval window. Use the occurrence read endpoint for the current decision. Reusing a key from another preparation or service-token revocation returns `409`. The gateway commits the pending occurrence, operation reservation, actor evidence and journal entry together. A failed commit or a full evidence journal leaves the operation available for retry.

**Verify at the upstream.** Verify the signature with the gateway's JWKS and
the configured algorithm, key, issuer, audience and token type. Require a valid
`approval_id`, a live `exp`, the expected caller, `method`, `path`,
`request_sha256` and `target_sha256`. The path includes the original query.
Hash the received body bytes, including an empty body, and hash the UTF-8
serialization of the effective absolute HTTPS URL, including its origin,
escaped path and query. Reconstruct it from the trusted public origin and
original request target before an intermediary rewrites either. Preserve
percent encoding, query order and repeated parameters. The gateway caps
`exp` at the review deadline. Atomically record the pair `(iss, approval_id)`
in shared replay storage before applying the mutation. Retain it for at
least the full 15-minute review lifetime from first acceptance, including
when this JWT expires sooner. Where possible, commit the unique replay record and the
business mutation in one transaction across all upstream replicas. A
per-request `jti` identifies the signed call. The approval ID identifies the
reviewed occurrence if a caller repeats a request or a database restore
brings back an older decision.

**Retention and audit.** The authority sets the deadline 15 minutes from
preparation. Standalone uses the Connection SQLite database. Cluster replicas
share PostgreSQL. A new preparation prunes expired records, including terminal
records, and returns `429` when 32 unexpired records for one requester or
1,024 deployment-wide already occupy the store. Deleting the Connection
cascades to its approvals. The gateway emits `connection.mutation_approval`
with the actor, operation and outcome. It records successful consumption
before attempting transport. It excludes token material, request and response
bodies, raw URLs and signing keys from approval events. A consumption event
does not establish that the upstream applied the mutation. With `AUTHORITY_EVIDENCE_DURABILITY=required`, PostgreSQL admits this keyed prepare route when the configured consumer accepts `qualified_v1`. Both modes refuse unkeyed preparation, review, revocation and consumption with `409 authority_evidence_unsupported`. Standalone also refuses keyed preparation in required mode and returns `501` for that route in best-effort mode. Authorized reads remain available. Until #242 evidences configuration activation, a gateway with `AUTHORITY_EVIDENCE_DURABILITY=required` refuses to start in either mode, so these answers are what the mode will give once it can start ([required-durability mode](../authority-evidence.md#required-durability-mode)).

## Signing keys

The `signing_key_id` and the `signing_key_id` of each entry in `published_keys`
name a secret alias that must hold exactly one PKCS#8 PEM private key block
(`-----BEGIN PRIVATE KEY-----`, at most 16 KiB): a P-256 key for `es256`, or an
RSA key of at least 2048 bits for `rs256`. A PKCS#1 (`BEGIN RSA PRIVATE KEY`)
or SEC1 (`BEGIN EC PRIVATE KEY`) key, an encrypted key, a public key, a
certificate, and any second PEM block beside the key are refused. Commentary
outside the block is allowed. `openssl genpkey` writes the accepted form:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out assertion-es256.pem
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out assertion-rs256.pem
```

Keep a key behind an operator alias or an external secret provider. The
encrypted local store cannot hold one: its schema predates the
`assertion_signing_key` purpose, and a local create for that purpose is
refused before anything is written.

Saving an enabled Connection checks every key it configures. Operator aliases
are read and loaded on the save itself; an alias behind a network provider is
read and loaded by the admin API before the save, the same pass that resolves
every other deferred binding. A key that cannot be used refuses the save with
`422` and a problem naming the field and one of these codes:

| Code | Meaning |
| --- | --- |
| `unresolvable_binding` | The alias is not configured, is unknown to its source, is refused by it, or holds material that is not valid for a signing key. |
| `invalid_signing_key` | The material is not exactly one PKCS#8 `PRIVATE KEY` block. |
| `algorithm_mismatch` | The material is a usable key for the other algorithm, so `algorithm` is wrong. |
| `unusable_signing_key` | The key cannot sign with the configured algorithm: an EC key on another curve, an RSA key under 2048 bits, or malformed key material. |
| `duplicate_kid` | Another enabled Connection on this replica publishes a different key under the same `kid`. Two Connections may share one key: the same alias, `kid` and algorithm. |

A source that cannot be read at that moment answers `503` instead, and the save
can be retried. None of these responses, logs or admin views carries the alias,
the material or anything derived from it.

## The published JWKS

The public half of every key an enabled Connection signs with or publishes is
served as one JWK Set at `GET /.well-known/caller-assertion-jwks.json`. The
path is deliberately not `/.well-known/jwks.json`, which an upstream behind the
gateway may publish for itself.

- It is public. A verifier holds no gateway credential, so the path is always
  exempt from authentication and RBAC, whatever `AUTH_EXEMPT_PATHS` and
  `RBAC_EXEMPT_PATHS` say, and it is gateway-owned: a proxy route never answers
  it, even one at `/`. It is served on the data listener, which is the only
  listener when the admin surface shares it, and not on a separate admin
  listener. It is served whether or not any Connection attests its caller
  (`{"keys":[]}` when none does), and there is no setting that turns it off.
  It exposes each published `kid`, its algorithm and how many keys there are.
- It carries public members only: `kty`, `crv`, `x` and `y` for an ES256 key,
  `kty`, `n` and `e` for an RS256 key, plus `kid`, `alg` and `use: "sig"`. The
  public half is derived from the private key rather than configured beside it,
  and is re-encoded from that fixed member list, so no private parameter can
  reach the document.
- It is one set for the whole gateway. A key two Connections share is
  published once. Any principal who can bind a caller assertion can therefore
  add a key every verifier of this set will trust, so a verifier must pin the
  `iss` and `aud` it expects, and each upstream should be given its own
  `audience`.
- A response carries `Cache-Control: public, max-age=300` and a strong `ETag`;
  a request with a matching `If-None-Match` is answered `304 Not Modified`.
- The gateway reads the keys again when the set of configured keys changes (a
  save or reconcile that adds, removes or disables one) and otherwise every
  300 seconds, so a change of material behind an alias reaches a verifier that
  honours `max-age` within about 600 seconds. A set that left a Connection out
  is read again every 30 seconds, by the next fetch or the next tool call on
  that Connection, whichever comes first, and a save of a Connection rebuilds
  that replica's set at the next fetch, so a repaired key comes back promptly.
  However often the set is fetched, the gateway reads each alias at most once
  per build, and a fetch that arrives while the set is being rebuilt for the
  same keys is answered from the previous build rather than held on the secret
  provider. A build reads up to four distinct aliases at a time, each read
  bounded by its provider's own deadline, so a set of many keys does not take
  the sum of every provider round trip to build; an alias that cannot be read
  leaves out only the Connections that name it.
- After a refresh fails to read a key, the gateway does not keep publishing
  what that key held before: the material behind an alias that is not pinned to
  a version may have changed, and the gateway never uses what such an alias
  held as a fallback once it can no longer read it. That Connection is left out
  of the set until a refresh reads the key again. Verifiers should keep their
  last good copy when a fetch fails.
- A fetch that has no set built from the current configuration waits up to 10
  seconds for a build in progress, then gets `503` with
  `Cache-Control: no-store`, so a verifier keeps the set it already holds.

A Connection publishes all of its keys or none of them. Its keys are left out
when one of its aliases is not configured, cannot be read, or does not hold a
usable key for its algorithm, and when it publishes a `kid` that another
enabled Connection publishes for a different key; the save check above
prevents that, but two replicas can each admit one side of it concurrently,
and a document stored before the check was never held to it, so both
Connections are left out. Every other Connection's keys are still published.

When a Connection's keys are left out, the gateway logs a warning,
`an enabled Connection's caller-assertion keys cannot all be used; its keys are
left out of the published JWKS and its tool calls are refused until they load`,
with `connection_id`, `field` and `code`, when it first finds the problem and
whenever the problem changes. The Connection's admin detail reports the same
pair as `configuration.caller_assertion.key_problem`, and the admin UI shows it
as "Keys not published". The codes are those in the table above, plus
`binding_unavailable` when the key's source could not be read. Startup and a
cluster reconcile read the keys behind operator aliases; a key behind a network
provider is only checked there for being configured, and is first read when
the set is built.

## Stored Connections whose keys cannot be used

A stored Connection whose keys cannot be used never stops the gateway starting
and never fails a cluster reconcile. Its keys are left out of the JWKS and the
problem is logged and shown as above.

While a replica leaves a Connection's keys out of the set it publishes, it
refuses every tool call on that Connection with
`caller_assertion_key_not_published`, before any DNS lookup, credential read or
upstream request, even when the signing key itself still loads: an upstream
that fetched that set could not verify what the Connection signs. The verdict
is per replica, from its own last check of exactly the keys the Connection
configures now, so a replica that reads the keys can serve while another that
cannot refuses.

The refusal does not wait for a verifier to fetch the set. A call that finds
the keys left out first reads them again, the way a fetch would and at most
once per 30-second retry interval however many calls arrive, so once every
key loads the set publishes them and the same call is served. Within the
interval a call reads nothing and is refused. A save of the Connection clears
the problem at once, because the save loads every key.

A key that cannot be read or loaded when a call signs, after the keys were
last published, refuses that call with `caller_assertion_key_unusable` or
`caller_assertion_key_unavailable`. Proxied requests are refused the same way.
Every lane that has no caller to attest refuses the Connection with
`caller_assertion_not_enforced`, as it refuses every attested Connection.
Startup and reconcile still refuse a stored Connection whose other bindings
this replica cannot resolve, as they always have.

A save is held to the stricter rule. A save that keeps such a Connection
enabled checks its keys again and is refused until they are usable, including
an admin UI save of another field, because the UI keeps the stored block. To
clear the problem, do one of these:

- Put a usable key behind the alias and save the Connection again. The set
  includes its keys from the next fetch.
- Disable the Connection. A disabled Connection publishes nothing, and saving
  it needs no key.
- Remove the block with `"caller_assertion": null`, which needs
  `admin:connections:secrets:write`.

## Upgrade note: caller assertions stored by earlier releases

Earlier releases stored a `caller_assertion` block without reading its signing
key, so an enabled Connection may carry an alias that is not configured, a
placeholder, or a key in a format this release refuses. After upgrading:

- The gateway starts, and a cluster reconcile succeeds, as before. Each such
  Connection publishes no keys, reports `key_problem`, logs the warning above,
  and its tool calls are refused with `caller_assertion_key_not_published`
  until its keys load.
- Its next save is stricter. A save that keeps it enabled, including an admin
  UI save of another field, loads its keys and is refused with `422` and the
  field and code until they are usable.
- Creating, deleting, or changing a Connection's `caller_assertion`, including
  removing it, now needs `admin:connections:secrets:write`.

Before or after upgrading, put a real PKCS#8 key behind each enabled attested
Connection's aliases, disable the Connection, or remove its block.
`GET /v1{ADMIN_PREFIX}/connections/{id}` reports
`configuration.caller_assertion.key_problem` for every Connection that still
needs attention, and the admin UI shows it on the Connection's page.

## Rotating a signing key

The JWKS lets a key rotate without a flag day, provided every verifier holds a
key before anything is signed with it, and still holds it until everything it
signed has expired:

1. Put the next key behind a new alias. Add it to `published_keys` with a new
   `kid` and its algorithm, and save.
2. Wait at least 300 seconds, the JWKS `max-age`, so every verifier that
   honours it has fetched the next key before it signs anything. Wait longer if
   a verifier caches the set for longer.
3. In one `PUT`, make the next key the signing key (`signing_key_id`, `kid` and
   `algorithm`) and move the previous signing key into `published_keys`. A
   key can keep its alias through the move with `"signing_key_configured":
   true`, which the gateway resolves by `kid` and algorithm; in the admin UI,
   this is **Make published key N the signing key**.
4. Keep the previous key published for at least `lifetime_seconds` plus the
   verifiers' cache time, 300 seconds for one that honours `max-age`, so every
   assertion it signed has expired before a verifier drops it. Then remove it
   from `published_keys` and save.
5. Never change the material behind an alias or `kid` that is published. A
   verifier caches keys by `kid` and would reject what the new material signs
   until its cache expires. To retire a compromised key, remove it from the
   block, which withdraws it at the next fetch, and publish a new key under a
   new `kid`.

The gateway does not enforce these waits. A tool call signs with whichever key
is `signing_key_id` when it runs, so skipping step 2 leaves every verifier that
has not fetched the next key rejecting calls until its cache expires, and
skipping step 4 rejects assertions the previous key signed that have not
expired yet.

## Upgrade note: attested Connections start serving tool calls

Earlier releases refused every lane on a Connection carrying `caller_assertion`
with `caller_assertion_not_enforced`. From this release, manual HTTP tools on
such a Connection are served, and every one of their requests carries the
signed assertion, once its stored block passes every rule a new write is held
to:

- `bind_approval` is `false`;
- the assertion `header_name` matches no primary or additional header name;
- the endpoint is `https://`;
- every key it configures loads, so the replica publishes them, and no other
  enabled Connection publishes a different key under one of its `kid`s;
- the signing key loads for its `algorithm` when the call is made.

A block that fails one of the first three rules stays refused with
`caller_assertion_not_enforced`; a key problem refuses each call with its own
reason (see [Failure reasons](#failure-reasons)). A save of an
attested Connection whose endpoint is still plain HTTP, including an admin UI
save of another field, is now refused with `https_required` until the endpoint
uses HTTPS or the block is removed. A `TOOLS_FILE`
manual tool bound to such a Connection used to fail startup or the reload that
contained it; it now loads.

Before upgrading, check every enabled Connection that carries the block:

- Its upstream verifies the assertion, or at least tolerates the extra header,
  because it starts arriving on the first call.
- Its callers are principals an identity provider vouched for: anonymous calls
  and service tokens are refused with `caller_assertion_no_principal`.
- To keep a Connection refused until its upstream is ready, disable it or
  remove the block with `"caller_assertion": null` before upgrading.

Managed OpenAPI tools, managed MCP tool calls and proxied requests followed in
a later release, and composite tools after them; see the next notes.
Discovery, enum and label sources and stored tests on such a Connection stay
refused, as before.

## Upgrade note: OpenAPI tools, MCP tool calls and proxied requests

From this release, managed OpenAPI tools, managed MCP tool calls and the
requests of connection-bound proxy routes on an attested Connection are
served, and every request carries the signed assertion, under the same rules
as manual tools. Before upgrading, check every enabled Connection that carries
the block:

- A proxy route bound to one used to fail startup or the reload that
  contained it, and now loads. Its requests are answered `403` when they name
  nobody: a route that admits anonymous requests or service tokens now refuses
  them. With `bind_request`, a streaming route holds each body in memory up to
  `EGRESS_MAX_REQUEST_BODY_BYTES` before forwarding it.
- A managed OpenAPI catalog on one used to be withdrawn from the tool list.
  Adding the block changed the Connection, so the stored catalog is stale:
  register it again from an uploaded specification, or refresh it when its
  discovery has no `path` (the refresh reads the stored specification), and
  its tools are served. A refresh that fetches from a discovery `path` is
  still refused.
- Managed MCP tools on one, which stayed listed and were refused, are served
  while their catalog is current, and every request of each call's session
  carries an assertion. A catalog stays stale after any save of the
  Connection, and cannot be refreshed while the block is present; see
  [Managed MCP tool calls](#managed-mcp-tool-calls).
- Delegated Connections, composite tools, discovery, enum and label sources
  and stored tests are unchanged. Composite tools followed; see the next note.

To keep one of these lanes refused until its upstream is ready, disable the
Connection or remove the block with `"caller_assertion": null` before
upgrading.

## Upgrade note: composite tools

From this release, a composite tool on an attested Connection is served
instead of failing at its first step with `caller_assertion_not_enforced`,
and every leaf request it sends, compensations included, carries its own
signed assertion; see [Composite tool leaves](#composite-tool-leaves). Before
upgrading, check every enabled Connection that carries the block and has
composite tools in its managed OpenAPI catalog:

- Its upstream accepts a `jti` it has not seen for every leaf, including the
  compensations, and the extra header on each.
- Its composites are called by principals an identity provider vouched for:
  a composite called anonymously or with a service token is now refused at its
  first leaf with `caller_assertion_no_principal`, inside the
  `composite_failed` error details, instead of
  `caller_assertion_not_enforced`.
- A client or dashboard that reads a composite's orphan reasons can now see a
  `caller_assertion_*` reason on a compensation that could not be signed.

Delegated Connections, discovery, enum and label sources and stored tests are
unchanged. To keep composites refused until the upstream is ready, disable
the Connection or remove the block with `"caller_assertion": null` before
upgrading.
