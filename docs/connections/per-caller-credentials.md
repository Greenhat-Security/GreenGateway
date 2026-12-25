# Calling an API as each user

Normally a Connection has one credential, and the API sees every call as the gateway. This page covers the three ways to tell the API which person is calling. All need HTTPS.

| Use | When |
| --- | --- |
| [Signed caller assertions](#signed-caller-assertions) | You control the API and can verify a signed token that names the caller |
| [Delegated issuer tokens](#delegated-issuer-tokens) | The API's own sign-in service can exchange a caller's identity for a token of theirs |
| [Google domain-wide delegation](#google-domain-wide-delegation) | The API is Google Workspace |

If one credential for everyone is enough, read [one credential per API](one-credential-per-api.md) instead. Setup, secrets and day-to-day operation are in the [operator guide](operator-guide.md), and what each side trusts is in the [trust boundary](per-caller-trust-boundary.md).

## Signed caller assertions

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

### Which calls are attested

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
it; see [Which calls are served](#which-calls-are-served).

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

### What the assertion says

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

### Proxied requests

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

### Managed MCP tool calls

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

### Composite tool leaves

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

### Which callers can be attested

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

### HTTPS only

An assertion is a bearer credential for its lifetime: anyone who reads it can
present it as the caller until it expires. A new or replacement write of a
Connection that carries the block must use an `https://` `base_url`, or it is
refused with `422`, `endpoint.base_url` and `https_required`, as a credentialed
Connection is. A document stored over plain HTTP by an earlier release still
loads, and every call on it is refused with `caller_assertion_not_enforced`.

### Failure reasons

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

### Audit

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

### Verifying an assertion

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
`jti` together: `jti` is the gateway request ID, which a client may supply
itself in `X-Request-Id` (1 to 128 letters, digits and `-_.:/+=`; the gateway
replaces anything else with an ID of its own), so it is not guaranteed unique
per call, and two callers can send the same one. Keyed on both, a repeat can only be the same
caller's, and a client that reuses an ID sees its own second call rejected.
Compare `path` with the request target before any proxy in front of the
upstream rewrote it. Ordinary assertions expire at `iat` plus
`lifetime_seconds`. Approval-bound assertions can expire sooner. Synchronize
the gateway, storage authority and verifier clocks and enforce their `exp`
with zero expiry leeway.

### The block in the admin UI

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
shown read only there (see [In the admin UI](#in-the-admin-ui)).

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

### Preparing and reviewing a mutation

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

### Signing keys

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

### The published JWKS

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

### Stored Connections whose keys cannot be used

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

### Upgrade note: caller assertions stored by earlier releases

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

### Rotating a signing key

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

### Upgrade note: attested Connections start serving tool calls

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

### Upgrade note: OpenAPI tools, MCP tool calls and proxied requests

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

### Upgrade note: composite tools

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

## Delegated issuer tokens

A Connection with `delegated_issuer_token` authentication calls its upstream
as the calling user, with that user's own token, instead of as one service
identity shared by every caller. It is for per-user systems -- a mailbox, a
calendar, a document store, a chat workspace -- where a shared credential
would let every caller read one account.

The trusted issuer stores each user's grant for the upstream. Its exchange
endpoint must accept a gateway-signed JWT as the subject token and
authenticate GreenGateway with `client_secret_basic`. Check that the issuer
supports this combination when configuring [RFC 8693 token exchange](https://www.rfc-editor.org/rfc/rfc8693#section-2.1).
For each caller the gateway asks it for that caller's access token, caches the
answer for that caller only, and sends it upstream as
`Authorization: Bearer`.

```json
"authentication": {
  "type": "delegated_issuer_token",
  "token_exchange_url": "https://issuer.example/oauth2/token-exchange",
  "client_id": "greengateway",
  "client_secret_id": "issuer-exchange-secret",
  "requested_scopes": ["https://www.googleapis.com/auth/gmail.readonly"],
  "audience": "https://gmail.googleapis.com",
  "revocation_url": "https://issuer.example/oauth2/revoke",
  "subject_token_source": "caller_assertion"
},
"caller_assertion": {
  "signing_key_id": "gateway-assertion-key",
  "kid": "gw-2026-10",
  "algorithm": "es256",
  "issuer": "https://gateway.example",
  "audience": "https://issuer.example",
  "token_type": "caller-assertion+jwt",
  "header_name": "x-caller-assertion",
  "lifetime_seconds": 60
}
```

### What the issuer receives

On a cache miss the gateway POSTs a form to `token_exchange_url`,
authenticated with `client_secret_basic` (`client_id` and the secret behind
`client_secret_id`):

| Field | Value |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token` | A caller assertion naming the caller (below). |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt` |
| `requested_token_type` | `urn:ietf:params:oauth:token-type:access_token` |
| `scope` | `requested_scopes`, space-separated, when configured. |
| `audience`, `resource` | As configured, when configured. |

`subject_token_source` has one value, `caller_assertion`: the subject token is
a JWT the gateway signs with the Connection's `caller_assertion` key, built
exactly as a [signed caller assertion](#signed-caller-assertions) is -- `iss`,
`aud` and `typ` from the block, `sub` as the provider issuer, `#` and the
provider subject, `caller_iss` and `caller_sub` beside it, and the configured
`email` and `roles` claims -- with a fresh `jti` and no request binding,
because the token it buys serves many requests. The issuer verifies it against
`/.well-known/caller-assertion-jwks.json`, pins `iss`, `aud` and `typ`, and
looks up the stored grant for `caller_iss` and `caller_sub`. Set the block's
`audience` to the value the issuer expects, never to an upstream's.

The caller's inbound bearer token authenticates the caller to GreenGateway.
Setting `token_exchange_url` and allowing egress to its host do not authorize
that endpoint to receive the token. GreenGateway presents its own client
credentials and the signed subject token minted for that issuer.
See the [delegated issuer token decision](../adr/0006-first-class-connections-and-credentials.md#delegated-issuer-tokens-issue-441-phase-8).

On a delegated Connection the assertion goes to the issuer only. It is not sent
upstream, and its `header_name` is only cleared from anything a caller sends.
The block is otherwise required and checked as usual: a write without one is
refused with `caller_assertion` and `required`, and one with
`bind_request: true` with `caller_assertion.bind_request` and
`unsupported_binding`. The Connection must be `http_api`.

The issuer must answer `200` with JSON carrying `access_token`,
`issued_token_type` `urn:ietf:params:oauth:token-type:access_token`,
`token_type` `Bearer` and a positive `expires_in` of at most seven days.
RFC 8693 only recommends `expires_in`; the gateway requires it, because a
token with no stated lifetime could only be cached on a guess. Other fields,
a `refresh_token` included, are skipped unread and never kept.

### Endpoint, secrets and egress

- `token_exchange_url` must be `https://`, without userinfo, query or
  fragment; anything else is refused on write with
  `authentication.token_exchange_url` and `invalid_token_url` (or
  `invalid_authority`).
- Its host must be in the egress allowlist. Every exchange checks it before
  the signing key or the client secret is read, and a refused host fails the
  call with `delegated_token_egress_denied`. Redirects are not followed.
- `revocation_url` is optional: the issuer's OAuth 2.0 token revocation
  endpoint ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)), where a
  purged token is revoked (see
  [Purging a principal's tokens](#purging-a-principals-tokens)). It follows
  the same rules -- `https://`, no userinfo, query or fragment, refused on
  write with `authentication.revocation_url` -- and its host must be in the
  egress allowlist too, checked before the client secret is read.
- `client_secret_id` is resolved with the `token_exchange_client_secret`
  purpose. As with a signing key, the encrypted local store cannot hold one:
  provision it through an operator alias or an external secret provider. A
  disabled draft may leave it unset.
- The purpose sets the secret's size and encoding rules only. Operator and
  external-provider aliases are not tied to a purpose: one alias resolves
  under any. So the gateway keeps this secret apart itself. A save is refused
  with `422`, the candidate's field and `secret_purpose_conflict` when it would
  bind a token-exchange client secret's alias under any other field -- an
  OAuth client secret, a static bearer or API key, an additional header, TLS
  material or a caller-assertion key -- on the same Connection or any other,
  enabled or not; and when it would bind such a field to an alias any
  Connection exchanges with. Two delegated Connections may share one client
  secret. The check runs inside the store's write transaction, under the lock
  every mutation takes, so in cluster mode two replicas cannot each pass it.
  Still give the token-exchange client secret an alias of its own: a provider
  object behind two aliases is two aliases to the gateway.

### Which calls are served

Manual HTTP tool calls and managed OpenAPI tool calls, whether from `/mcp` or
the admin playground: they are the tool lanes that obtain a caller's own
token, and both run through the same exchange, cache and audit described on
this page. A managed OpenAPI catalog binds to a delegated Connection through
its user-consent OAuth 2.0 and OpenID Connect schemes; see
[Security binding and read-only selection](openapi-catalogs.md#security-binding-and-read-only-selection).
A stored Connection test is also served, as the principal who runs it; see
[Testing a delegated Connection](#testing-a-delegated-connection). Every other
lane -- composite tools, proxied requests, discovery (fetching an OpenAPI
specification from the upstream), enum and label sources -- is refused with
`caller_assertion_not_enforced`, including the lanes that attest the caller
of an ordinary attested Connection. So register a delegated Connection's
OpenAPI catalog from an uploaded specification. There is no service-principal
fallback: a call with no principal, or a service token's, is refused with
`delegated_token_no_principal` before anything is read or sent.

### Testing a delegated Connection

`POST /v1{ADMIN_PREFIX}/connections/{id}/test` on a delegated Connection runs
as the administrator who sends it, exactly as the admin playground calls tools
as them. The gateway signs a subject token naming that principal, exchanges it
at `token_exchange_url` for the administrator's own access token, and sends the
saved `GET` or `HEAD` test request with it. So a passing test shows that the
issuer, the client secret, the signing key, the egress policy and the
upstream work for the tester's own grant; it says nothing about any other
user's.

- The exchange runs inline, within the test's own deadline, and its token is
  used for the one test request and then dropped. It is never cached: a test
  never serves a later call, and a later call's cached token never makes a test
  pass. The issuer still sees an ordinary exchange, and the token it issued stays
  valid there until it expires: a purge never revokes it, since the gateway no
  longer holds it.
- A tester with no principal an issuer could look up -- a service token, or a
  session without an identity-provider issuer -- is refused with
  `delegated_token_no_principal` in the `secret_available` stage before any
  DNS lookup, secret read or request.
- A disabled Connection is refused with `caller_assertion_key_not_published`
  in the `authenticated` stage, before any I/O: the published JWKS carries
  only enabled Connections' keys, so the issuer could not verify the subject
  token. Enable the Connection (with no tool bound to it yet, nothing calls it)
  to test it. The same reason refuses an enabled Connection whose keys this
  replica leaves out of the JWKS.
- An issuer refusal is reported as `delegated_token_denied`, an egress refusal
  of the issuer host as `delegated_token_egress_denied` (in the
  `egress_policy` stage), any other failed exchange as
  `delegated_token_exchange_failed`, and a client secret or signing key that
  cannot be resolved as `credential_invalid` or `credential_unavailable`, in
  the `secret_available` stage, with nothing sent upstream. These are the
  reasons a tool call reports.
- The exchange emits `connection.delegated_token_exchange` with the tester as
  its `actor`, and the test emits `connection.tested` as usual. The status the
  test records on the Connection reflects the tester's grant.

### The cache

- Tokens are cached in memory per Connection revision, per caller (a digest of
  the caller's issuer, subject, email and roles) and per egress policy. Two
  callers never share a token, and a caller whose attested claims changed is
  exchanged for again.
- A token is refreshed shortly before the issuer's `expires_in` -- a fifth of
  its lifetime, at most thirty seconds early, plus up to five seconds of jitter
  -- and is never reused for longer than 900 seconds whatever `expires_in`
  says, which bounds how long a grant the issuer revokes keeps working here.
- Concurrent calls of one caller share one exchange, and an exchange a
  cancelled call started still completes for the others.
- At most 1,024 callers' tokens are held across every delegated Connection. A
  full cache evicts an idle entry, which costs that caller one more exchange,
  and refuses a call with `delegated_token_unavailable` only while every entry
  is held by a call in flight.
- A save that changes the stored Connection, or an egress policy change,
  moves the cache key: the first call afterwards exchanges again and drops
  every idle token held for the Connection's earlier configuration. A save
  that changes nothing is a no-op: the stored document, its ETag and every
  cached token stay as they were.
- Rotating the client secret does not. The gateway cannot see a rotation
  behind an operator alias or an external provider, so tokens already cached
  keep being served until they are refreshed, for at most 900 seconds; the
  next exchange simply uses the new secret. Rotating the secret does not
  revoke the tokens the issuer already handed out, either. After an incident,
  disable the Connection: that changes the stored document, so each replica
  refuses its calls and stops using its cached tokens once it has applied the
  change. Then revoke the grant at the issuer, rotate the client secret, and
  re-enable the Connection.
- An upstream `401` drops the token that request used, so the caller's next
  call exchanges again. The rejected call is not replayed.
- A purge drops every token of one principal at once; see the next section.
- Nothing is persisted. A restart starts with an empty cache.

### Purging a principal's tokens

A purge drops every token the gateway caches for one principal -- an issuer
and a subject -- under every delegated Connection and whatever email or roles
the principal carried, and then revokes each of them at its issuer. Two things
start one:

- **An operator, after disabling the user** at their identity provider:
  `POST /v1{ADMIN_PREFIX}/principal/delegated-tokens/revoke` with
  `{"issuer": "https://idp.example", "subject": "alice"}`, the issuer and
  subject the principal directory and audit actors show. It needs
  `admin:principals:write` and answers `200` with `{"purged_entries": N}` once
  the entries are gone, before any issuer answers; the principal directory need
  not be configured. A body that is not exactly those two non-empty strings is
  refused with `400`. In cluster mode the answer also names the purge's
  `security_revision`, and comes only once the purge is recorded for every
  replica; see [Purges in cluster mode](#purges-in-cluster-mode).
- **A revoked credential.** When a JWT validator refuses a token because its
  `jti` is on the denylist (`gateway revoke-jwt`, cluster mode), it purges the
  principal the token names -- the validator's issuer and the token's `sub`,
  after its signature has been verified -- and records the purge for every
  other replica, so the replica the token happens to reach is not the only
  one that drops its tokens. The same refused token presented again finds
  nothing more to purge.

After a purge:

- No call is served a purged token. The principal's next call exchanges again,
  and the issuer decides: the purge does not stop a user whose credentials
  still validate and whose grant the issuer still holds. Disable the user at
  the identity provider and the grant at the issuer for that.
- A call that already holds its token finishes with it, as do calls already
  waiting on an exchange in flight. A call arriving while the purge runs may be
  refused with `delegated_token_unavailable`.
- Each purged token is revoked once, in the background: the gateway POSTs
  `token=<the token>&token_type_hint=access_token` to the `revocation_url` of
  the Connection revision it was exchanged under, with `client_secret_basic`
  and the same client credentials, through the same egress client as the
  exchange. Revocation is best effort and is not retried. RFC 7009 says an
  issuer answers `200` whether it revoked the token or the token was already
  invalid; the gateway records `revoked` for either.
- Without a `revocation_url` a purged token is only dropped: the gateway never
  uses it again, but it stays valid at the issuer and the upstream until its
  own expiry, which the issuer chose.

#### Purges in cluster mode

Each replica caches the tokens it exchanged, in its own memory, so a purge is
carried to every replica as one shared security revision -- the counter every
policy, tools and Connection commit moves -- and every replica's strict
security gate applies it before it serves another protected request:

- The replica that is asked purges its own cache, then asks the operation
  gate whether every live replica, draining ones included, advertises the
  `delegated_token_purges` capability (operation
  `connections.delegated_token_purge`). If they all do, it commits the purge as
  a `security_outbox` row (`resource_type` `delegated_token_purge`) that takes
  the next shared security revision. The row names the principal only by a
  SHA-256 digest under the deployment ID; the authority never holds the issuer
  or the subject.
- Every replica's gate sees the counter move on its next protected request, or
  within 250 ms from its background reconciler, and before it admits anything
  at that revision it purges every token it holds for the principal --
  delegated issuer tokens, each revoked at its issuer, and Google domain-wide
  delegation tokens, which Google cannot revoke. No replica serves a protected request -- and
  so no delegated token -- at or past the purge's revision before it has
  applied the purge. The replica that recorded the purge applies it too, which
  takes anything its principal was exchanged for between its own purge and
  the record.
- A replica that cannot read the record fails its gate closed with `503`, as
  it does for any shared security state it cannot read, rather than serve
  tokens the record may name. A record whose principal key this build cannot
  read purges every delegated token on the replica that applies it.
- Each token is revoked at its issuer once, by the replica that holds it:
  replicas never share a token, and a token leaves a cache once.
- A call a replica admitted before the purge's revision committed is not
  stopped: it may still be served with a token that replica cached for the
  principal, until the replica applies the purge (on its next protected
  request, or on its background reconciler's next tick, every 250 ms), and one
  that already holds its token finishes with it, as in standalone mode.

An operator's purge answers `200` with
`{"purged_entries": N, "security_revision": R}` once the record is committed;
`purged_entries` counts the answering replica's entries only, and each
replica's `connection.delegated_token_purge` event counts its own. A purge
that cannot be recorded is refused, and the answering replica's entries are
gone anyway: `409` with reason `capability_not_advertised` while a live replica
does not advertise `delegated_token_purges` (finish the rollout, or wait for
the older replicas' rows to go stale, and retry); `503` with the gate's reason
(`roster_unavailable`, `roster_missing_this_replica`, and the other reasons in
[the operation gate](../deployment/postgres.md#membership-and-maintenance))
when it cannot decide; and `503` with `purge_not_recorded` when the authority
did not take the record. The body is
`{"error": ..., "reason": ..., "purged_entries": N}`, and the gate's refusal is
also audited as `cluster.operation_refused`. Asking again purges and records
again: every purge is a revision of its own, so a repeat is safe, and it also
drops whatever the principal was exchanged for since.

A revoked credential's purge is recorded in the background, after the
answering replica's cache is purged, and retried twice -- after 250 ms and
then one second -- when the authority does not answer. Each replica records
the purge one refused credential starts at most once every 900 seconds (the
longest any token is cached), however often that credential is presented:
the first record already retired every token its principal held, and a
refused credential is never exchanged again. Another of the principal's
credentials, revoked later, is recorded on its own. A replica none of whose
Connections is a `delegated_issuer_token` or `google_domain_wide_delegation`
Connection records nothing for a revoked credential, because no replica
serving the same Connections caches a token for anyone. A record the gate refuses
is not retried within those 900 seconds: while a replica built before the
record is live, a revoked credential purges only the replicas it is
presented to, and the others keep their cached tokens for at most 900
seconds, so purge the principal through the endpoint once the rollout is
finished.

Each purge emits `connection.delegated_token_purge` and each token revocation
`connection.delegated_token_revocation`, joined by `purge_id`. An operator's
purge carries the operator as `actor` and the admin request's `request_id`; a
purge a revoked credential started, or one another replica recorded, has no
actor and the `request_id` `connection-delegated-token-purge`. A revoked
credential's purge is emitted only when it purged something or was recorded
for the other replicas, and another replica's record only where it purged
something. An operator's purge is emitted even when it found nothing.
`replication` says what became of the other replicas: `null` in standalone
mode; `recorded` with the `security_revision`, or `not_recorded` with the
reason, for a purge the replica started; `recently_recorded` for a revoked
credential's purge this replica already recorded within the window;
`not_needed` for one on a replica with no such Connection; and
`applied` with the `security_revision` on a replica applying a record, whose
`trigger` is then `replicated`.

```json
{
  "purge_id": "6b0f3d1e-...",
  "trigger": "operator",
  "principal": { "issuer": "https://idp.example", "subject": "alice" },
  "purged_entries": 2,
  "replication": { "outcome": "recorded", "security_revision": 4182 }
}
```

```json
{
  "purge_id": "6b0f3d1e-...",
  "connection_id": "mail",
  "auth_type": "delegated_issuer_token",
  "principal": { "issuer": "https://idp.example", "subject": "alice" },
  "outcome": "failure",
  "reason": "revocation_refused",
  "issuer_status": 400,
  "issuer_error": "unsupported_token_type",
  "latency_ms": 37
}
```

| `outcome` | `reason` | Meaning |
| --- | --- | --- |
| `success` | `revoked` | The issuer answered `200`. |
| `skipped` | `revocation_not_configured` | The revision the token came from names no `revocation_url`. Nothing was read or sent. |
| `failure` | `revocation_egress_denied` | The egress policy refuses the revocation endpoint. The client secret was not read. |
| `failure` | `credential_invalid`, `credential_unavailable` | The client secret could not be resolved. |
| `failure` | `revocation_refused` | The issuer answered with another status; `issuer_error` is its error code when RFC 6749 or RFC 7009 registers it, `unregistered` otherwise. |
| `failure` | `revocation_failed` | The issuer could not be reached, timed out or answered `503`. |
| `failure` | `revocation_cancelled` | The process stopped before the issuer answered. |

`connection_delegated_token_purge_total`, labelled by `trigger` (`operator`,
`credential_revoked` or `replicated`), counts purges that were audited, and `connection_delegated_token_revocation_total`, labelled
by `result` and `reason`, counts revocations. Neither the token nor anything
the issuer said in an error body reaches an event, a metric or a log line.

### Failure reasons

Each refusal is a fixed string in the `failure_reason` of
`tool.invoke_failure` and the `reason` of `tool.upstream_request`, and no
upstream request is made:

| Reason | Meaning |
| --- | --- |
| `delegated_token_no_principal` | The call names nobody: anonymous, or a service token. |
| `delegated_token_egress_denied` | The egress policy refuses `token_exchange_url`. |
| `delegated_token_denied` | The issuer refused this caller: `invalid_grant` or `access_denied` on a `4xx`, or any `403`. Usually the user has not connected the upstream at the issuer, or the grant was revoked; reconnecting there fixes it. |
| `delegated_token_exchange_failed` | No usable token came back for a reason no caller can fix: the issuer was unreachable or failed, rejected the gateway's client authentication (`invalid_client`) or request, or answered with something other than a bounded bearer access token. |
| `delegated_token_unavailable` | Every cache entry is held by a call in flight, or the caller's tokens were being [purged](#purging-a-principals-tokens) as the call arrived; their next call exchanges again. |
| `credential_invalid`, `credential_unavailable` | The client secret or the signing key could not be resolved or loaded. Also raises `connection.secret_resolution_failed`. |

A failed exchange is not cached: the caller's next call asks the issuer again.

### Audit and metrics

Every exchange emits `connection.delegated_token_exchange` with the caller as
its `actor`:

```json
{
  "connection_id": "mail",
  "auth_type": "delegated_issuer_token",
  "outcome": "failure",
  "reason": "delegated_token_denied",
  "subject_token": { "kid": "gw-2026-10", "jti": "3a1f0c9e-..." },
  "issuer_status": 400,
  "issuer_error": "invalid_grant",
  "latency_ms": 41
}
```

`issuer_error` is recorded only when it is one of the error codes RFC 6749 and
RFC 8693 register, and as `unregistered` otherwise, so an issuer's own text
never reaches the audit trail. Search the issuer's log for the
`subject_token.jti` to find its side of an exchange. A tool call served from
the cache emits no exchange event; its `tool.upstream_request` carries the
caller as `actor` as usual. `connection_delegated_token_exchange_total`, labelled
by `result` and `reason`, counts exchanges.

No token -- the subject token, the issued access token, a refresh token, the
client secret or anything the issuer said in an error body -- reaches a caller
error, a log line, a metric or an audit event.

### Trust boundary

Phase 8 moves per-user systems behind the gateway; this credential is where
the trust sits. The
[per-caller credential trust boundary](per-caller-trust-boundary.md) covers
it together with signed caller assertions: what each component can do in the
wrong hands, the bounded caches, the audit of every hand-out, what the issuer
must enforce because the gateway cannot, and what is out of scope. In short:

- **The issuer's grant store is the most sensitive component in the
  deployment.** Whoever holds this Connection's client secret can exchange
  any subject token the issuer accepts for that user's upstream token. With
  the signing key as well, they can obtain a token for any user who has a
  grant. Keep the secret in an external provider, restrict the issuer
  to this client's subject tokens and audience, have it store grants
  encrypted, grant read-only scopes wherever the upstream allows it, and
  have it log every hand-out.
- **The issuer must verify the subject token.** It is the only proof of who
  the caller is. Pin the gateway's `iss`, the `aud` and `typ` the block
  configures, and the JWKS URL; never accept an unsigned subject or one the
  gateway did not sign. Every Connection's assertions verify against the same
  JWKS, so give the delegated Connection's block an `aud` (or `typ`) that
  no other attested Connection uses: otherwise an assertion sent to that
  Connection's upstream is also a subject token the issuer accepts, and only
  the client secret stands between that upstream and the caller's grant.
- **The gateway keeps tokens only in the bounded cache above**, never on disk,
  and for at most 900 seconds; a Connection test's token only for its one
  request.
- **Disabling a user is not something the gateway learns by itself.** A
  disabled user cannot call the gateway once their sign-in no longer validates,
  but a bearer token issued before keeps validating until it expires unless its
  `jti` is revoked. When you disable a user, also
  [purge their tokens](#purging-a-principals-tokens), which in cluster mode
  is recorded for every replica, or revoke their outstanding JWTs, which
  purges every replica the first time one is refused (cluster), and revoke
  the grant at the issuer. Give the Connection
  a `revocation_url` so a purge also revokes the tokens at the issuer;
  without one they stay valid there until they expire.
- **For an immediate stop on every replica, disable the Connection** (or make
  any other real change to it): that moves its cache key, so no token cached
  before it is served, though none is revoked at the issuer. Saving it
  unchanged is a no-op and keeps them. In cluster mode each replica holds its
  own cache and stops using the old tokens only once it has applied the
  change, at its next reconcile; until then it keeps serving them.
- Policy is unchanged: tool policy and `rules[]` apply per principal before any
  exchange, so read-only deny rules and per-tool roles limit what a caller can
  do with their own token.

### In the admin UI

The editor creates and edits delegated Connections:

- **Create.** Choose *Delegated issuer token* on an HTTP API Connection, then
  set the client ID, token exchange URL, requested scopes, audience,
  resource and optional revocation URL, and select the client secret from the
  aliases whose compatible purposes include `token_exchange_client_secret`. The *Subject token* section
  configures the `caller_assertion` block the subject token is signed with:
  the signing key (an alias compatible with `assertion_signing_key`), `kid`,
  algorithm, `iss`, `aud`, `typ`, lifetime, the `email` and `roles` claims, and
  the reserved header name, which carries nothing on a delegated Connection.
  It never sets `bind_request`, `bind_approval` or `published_keys`. Both
  aliases come from operator aliases or external providers; the encrypted local
  store holds neither. Creating such a Connection binds a caller assertion, so
  it needs `admin:connections:secrets:write`.
- **Edit.** Every credential field above can change, and the client secret can
  be kept, replaced or cleared. The credential type cannot: the stored
  `caller_assertion` is kept through every save, and under any other type the
  gateway would start sending it upstream. The editor never sends a
  delegated Connection's block, so it is shown read only; change it, or
  rotate its key, through the admin API, where a `PUT` can keep each key's
  alias by marker (see [The block in the admin UI](#the-block-in-the-admin-ui)).
  The editor does not offer the delegated type on a Connection created with
  another one, whose block names that Connection's upstream as its audience.
- **Test.** *Test connection* runs as you; see
  [Testing a delegated Connection](#testing-a-delegated-connection). The page
  explains each refusal, for example that the issuer has no grant for your
  account.

The detail page shows every field but the client secret's alias, which
appears only as configured or not, the revocation endpoint included, and the
caller assertion as the subject token. An operator can
[purge a principal's cached tokens](#purging-a-principals-tokens) through
the admin API.

## Google domain-wide delegation

A Connection with `google_domain_wide_delegation` authentication calls a
Google Workspace API -- Gmail, Calendar, Drive, the Directory -- as the
calling user, with a Google token minted for that user alone. Unlike a
[delegated issuer token](#delegated-issuer-tokens) it needs no grant store and
no per-user consent: a Workspace super-admin authorises one service account
for a fixed list of scopes, and whoever can sign a JWT as that account can
then obtain a token for any user of the domain by naming the user's email.
The gateway never holds that account's key. Google signs each assertion
itself, through the IAM Credentials `signJwt` method, for a gateway that
authenticates as the federated identity of a
[`CONNECTION_GCP_PROVIDER`](../configuration.md#connection_gcp_provider)
workload identity profile.

Use it for Google-only tenants that do not want a token broker. Slack,
Microsoft 365 and Google accounts outside the Workspace domain need a
delegated issuer token instead.

```json
"kind": "http_api",
"endpoint": {
  "base_url": "https://gmail.googleapis.com",
  "base_path": "/gmail/v1"
},
"authentication": {
  "type": "google_domain_wide_delegation",
  "service_account_email": "gateway-delegate@example-project.iam.gserviceaccount.com",
  "workload_identity_profile": "gateway-wif",
  "scopes": ["https://www.googleapis.com/auth/gmail.readonly"],
  "subject_claim": "email",
  "subject_issuers": ["https://idp.example.com"]
}
```

### Setting it up

1. **Create a dedicated service account** in a Google Cloud project, for this
   Connection and nothing else, and **create no key for it**. The gateway
   cannot use one, and a key would be a second, unaudited way to act as every
   user of the domain. Enforce that with the
   `iam.disableServiceAccountKeyCreation` organisation policy constraint where
   you can.
2. **Configure a workload identity profile** in `CONNECTION_GCP_PROVIDER`:
   an `id`, the pool provider `audience` and the projected token file the
   gateway's platform writes, exactly as for the GCP Secret Manager provider.
   A profile used only for delegation may have no aliases:

   ```json
   {
     "profiles": [
       {
         "id": "gateway-wif",
         "audience": "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/gateway/providers/cluster",
         "token_root": "/var/run/secrets/gcp",
         "token_file": "token"
       }
     ]
   }
   ```

   The Connection names this profile by its `id` only. The audience and the
   token file stay in startup configuration, so nothing an admin API caller
   writes can point the gateway at another identity.
3. **Let the profile sign as the account, and nothing more.** Grant the
   profile's identity -- the federated principal, or the profile's own
   `service_account` when it impersonates one --
   `roles/iam.serviceAccountTokenCreator` on the delegated service account
   itself, never at project or folder scope. Grant the delegated account no
   project roles: the Workspace scopes are all it needs.
4. **Authorise the account in Workspace.** In the Google Admin console's
   domain-wide delegation settings (Security, Access and data control, API
   controls), add the service account's numeric client ID with the scopes the
   Connection will ask for: read-only ones only, and as few as the bound tools
   need. This list, not the Connection's `scopes`, is what Google enforces;
   the Connection can only ask for the same or less. Review it whenever a
   Connection's scopes change, and remove the scopes no Connection uses.
5. **Check restricted scopes.** Google classifies some scopes as sensitive or
   restricted -- most Gmail scopes and full Drive access among them -- and
   requires apps that use restricted scopes for users outside their own
   organisation to pass its verification. An internal app whose delegation
   reaches only users of its own Workspace domain is normally exempt. Google
   decides this, not the gateway: before relying on a restricted scope,
   confirm in the Google Cloud project's OAuth configuration that the app is
   internal to your organisation, and check Google's current policy for each
   scope you authorise.
6. **Allow the endpoints.** Add `sts.googleapis.com`,
   `iamcredentials.googleapis.com` and `oauth2.googleapis.com`, and the
   upstream API host (`gmail.googleapis.com` above), to `EGRESS_ALLOWED_HOSTS`.
7. **List the identity provider that names your users** in `subject_issuers`,
   with its issuer exactly as the principal directory and audit actors show
   it (a trailing slash is ignored), and only the one authoritative for the
   domain. Any configured provider can put any address in its tokens, and the
   gateway copies `email` without checking `email_verified`, so a provider
   that lets users choose or change an unverified address must not be listed.
8. **Save the Connection disabled, test it as yourself** (below), bind its
   tools, and enable it. An enabled save requires the profile to be
   configured, and refuses an unknown one with
   `authentication.workload_identity_profile` and `unresolvable_binding`.
   Writing such a Connection is credential authority: it needs
   `admin:connections:secrets:write`.

### What Google receives

On a cache miss, for one caller, the gateway:

1. Checks both fixed endpoints against the egress policy before anything is
   read or signed.
2. Builds the claim set below and asks Google to sign it as the service
   account:
   `POST https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{service_account_email}:signJwt`,
   with the profile's federated access token as the bearer. A `401`, a
   federated token Google no longer accepts, earns exactly one retry, with a
   fresh federated token. A `403`, the profile's identity lacking Token
   Creator on the account, is final: a new token would not change IAM's
   answer, and replacing the profile's identity on every call would empty
   the profile's cached Secret Manager values each time. A profile replaces a
   refused token at most once every 30 seconds; within that interval a `401`
   is final too.
3. Refuses a signed assertion whose claims are not exactly those it sent, so a
   signer that answered for another user is never exchanged.
4. Exchanges it at `https://oauth2.googleapis.com/token` with
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523), and
   sends the access token upstream as `Authorization: Bearer`.

| Claim | Value |
| --- | --- |
| `iss` | `service_account_email` |
| `sub` | The caller's email, from their validated principal. |
| `scope` | `scopes`, sorted and space-separated. |
| `aud` | `https://oauth2.googleapis.com/token` |
| `iat`, `exp` | Now, and 300 seconds later. Google accepts at most an hour. |

Both endpoints are fixed: the service account's address is the only value
from the Connection that reaches a URL, and nothing a caller sends does.

### Which calls are served

Manual HTTP tool calls, from `/mcp` or the admin playground, on `http_api`
Connections without a `caller_assertion`. A stored test is also served, as the
principal who runs it. Every other lane -- managed OpenAPI and composite
tools, proxied requests, managed MCP, discovery, enum and label sources --
answers `authentication_not_supported`. A save refuses kind
`mcp_streamable_http` (`authentication.type`, `kind_mismatch`) and any
`caller_assertion` block (`caller_assertion`, `unsupported`): Google verifies
no assertion of the gateway's, and one sent there would be a statement about
the caller handed to a third party.

So no managed OpenAPI catalog is served on such a Connection; bind the
operations it should serve as manual HTTP tools. A preview, a registration
that selects a tool, a refresh and an overlay edit on one are answered `409`
with `authentication_not_supported` before anything is fetched or minted, and
a refused registration is audited as `tool_registry.changed` with action
`managed_openapi_catalog_registration_rejected` and that `reason`. A save
that switches a Connection with a live catalog to this credential takes the
catalog's tools off the tool list and keeps the catalog stored, as disabling
does, and records `tool_registry.changed` with action
`managed_openapi_catalog_withdrawn`, `reason` `authentication_not_supported`
and the withdrawn tool names. A restart or a cluster reconcile never
installs a stored catalog on such a Connection. Switching the credential back
leaves the stored catalog stale for the new revision: refresh it, or register
it again.

Only a caller the Connection can name is served. Before anything is read or
sent, on a tool call and on a stored test alike -- ahead of the egress
preflight of the upstream, any DNS lookup and any secret or TLS material --
a call with no principal, a service token included, is refused with
`delegated_token_no_principal`; a caller whose attested issuer is not in
`subject_issuers`, with `google_delegation_issuer_not_trusted`; and a caller
without a single plain email address, with `google_delegation_no_email`.

Policy is unchanged: tool policy and `rules[]` apply per principal before any
token is minted, so read-only deny rules and per-tool roles limit what a caller
can do with their own token.

### Testing a delegation

`POST /v1{ADMIN_PREFIX}/connections/{id}/test` runs as the administrator who
sends it. Google mints a token for that administrator's own Workspace account,
the saved `GET` or `HEAD` test request is sent with it, and the token is
dropped: it is never cached, so a test never serves a later call and a cached
token never makes a test pass. A passing test shows that the profile, its
Token Creator grant, the Workspace authorisation, the egress policy and the
upstream work for you; it says nothing about any other user. A disabled
Connection can be tested.

A test reports the delegated reasons the admin UI already explains:
`delegated_token_no_principal` for a tester Google cannot be asked about (a
service token, an unlisted issuer, no email), `delegated_token_denied` when
Google refused your account, `delegated_token_egress_denied` for a refused
endpoint and `delegated_token_exchange_failed` for every other failure. The
mint's own audit event, below, names the step and Google's error code.

### The cache

The same bounded cache as delegated issuer tokens: per Connection revision,
per caller (issuer, subject and email, so a caller whose email changed is
minted for again) and per egress policy, for at most 1,024 callers per
replica, refreshed shortly before Google's `expires_in` and reused for at most
900 seconds. An upstream `401` drops the token that request used. A save that
changes the Connection, disabling it included, stops each replica serving the
tokens it cached before, once that replica has applied the change. A
[principal purge](#purging-a-principals-tokens) drops the principal's Google
tokens too, counted in `purged_entries` and as `google_delegation_entries` on
`connection.delegated_token_purge`, on every replica in cluster mode
([Purges in cluster mode](#purges-in-cluster-mode)). Google offers no revocation for these
tokens, so a dropped token stays valid at Google until it expires, about an
hour after it was minted; suspending the user in Workspace stops new ones.
Nothing is persisted.

### Failure reasons

Each refusal is a fixed string in the `failure_reason` of
`tool.invoke_failure` and the `reason` of `tool.upstream_request`, and no
upstream request is made:

| Reason | Meaning |
| --- | --- |
| `delegated_token_no_principal` | The call names nobody: anonymous, or a service token. |
| `google_delegation_issuer_not_trusted` | The caller's identity provider is not in `subject_issuers`. |
| `google_delegation_no_email` | The caller carries no single plain email address. |
| `google_delegation_egress_denied` | The egress policy refuses `oauth2.googleapis.com`, `iamcredentials.googleapis.com` or an identity endpoint the profile needs. |
| `google_delegation_identity_failed` | The profile is not configured, or could not obtain its federated token: its token file, Google STS or its own impersonation failed. |
| `google_delegation_signing_failed` | `signJwt` refused or failed, usually because the profile's identity lacks Token Creator on the account, or returned an assertion other than the one asked for. |
| `google_delegation_denied` | Google refused this user: `invalid_grant` or `access_denied`, or any `403`, from the token endpoint. Usually not a user of the domain, or suspended. |
| `google_delegation_exchange_failed` | No usable token, for a reason no caller can fix. This includes `unauthorized_client`, Google's answer when the Workspace administrator has not authorised these scopes for the account. |
| `google_delegation_unavailable` | Every cache entry is held by a call in flight, or the caller's tokens were being purged as the call arrived. |

A failed mint is not cached: the caller's next call asks Google again.

### Audit and metrics

Every mint emits `connection.google_delegation_token` with the caller as its
`actor`. A call served from the cache emits no mint event; its
`tool.upstream_request` carries the caller as usual.

```json
{
  "connection_id": "gmail",
  "auth_type": "google_domain_wide_delegation",
  "outcome": "failure",
  "reason": "google_delegation_exchange_failed",
  "service_account": "gateway-delegate@example-project.iam.gserviceaccount.com",
  "scopes": ["https://www.googleapis.com/auth/gmail.readonly"],
  "stage": "exchange",
  "identity_reason": null,
  "google_status": 401,
  "google_error": "unauthorized_client",
  "latency_ms": 212
}
```

`stage` is the last step attempted (`egress`, `identity`, `sign` or
`exchange`), `identity_reason` the GCP provider's fixed reason when the
federated identity failed, and `google_error` the token endpoint's error
code, recorded only when RFC 6749 or RFC 8693 registers it and as
`unregistered` otherwise. A mint the process stopped before it finished is
recorded with `reason` `google_delegation_cancelled`.
`connection_google_delegation_token_total`, labelled by `result` and `reason`,
counts the same decisions. No federated token, assertion or access token, and
nothing Google said beyond its status and that code, reaches a caller error, a
log line, a metric or an audit event.

Watch for a rising rate of `google_delegation_denied` and
`google_delegation_exchange_failed`, and review changes to the domain-wide
delegation list in the Google Workspace admin audit log beside the gateway's
events.

### Trust boundary

The [per-caller credential trust boundary](per-caller-trust-boundary.md#google-domain-wide-delegation-442)
covers this credential in full. In short:

- **The service account is the most sensitive identity in the deployment.**
  Whoever can sign as it can act as every user of the domain for the
  authorised scopes. Keep it dedicated, keyless and read-only, grant Token
  Creator on it to the profile's identity alone, and keep the Workspace scope
  list as short as the tools allow.
- **`admin:connections:secrets:write` decides whom the gateway acts as**: it
  chooses the account, the profile, the scopes and the issuers trusted to name
  users. Grant it as narrowly as the profile itself.
- **The listed issuers decide who is who.** List only the provider
  authoritative for the domain, and one that asserts only addresses the
  domain owns.
- **Every mint is audited with the caller**, and tokens live only in the
  bounded cache, never on disk.

### In the admin UI

The editor creates and edits these Connections. Choose *Google domain-wide
delegation* as the authentication type of an HTTP API Connection, then set
the delegated service account, the workload identity profile's `id`, the
Google scopes and the subject issuers, one per line. There is no secret to
bind and no caller assertion to configure, and the subject claim is always
`email`. Before anything is written, the editor refuses an account that is not
a dedicated `name@project.iam.gserviceaccount.com` account, a profile ID that
cannot name a profile, an empty or oversized scope list, and an issuer list
that is empty, too long or names one issuer twice. Moving a Connection that
carries a caller assertion to this type removes the block when you save, and
the editor says so; choosing another type again keeps it. Writing the
credential needs `admin:connections:secrets:write`, like every credential.

The detail page shows every field, since none is a secret, explains how calls
are served, and runs *Test connection* as you.
