# Delegated issuer tokens

Use this when the API's own sign-in service can exchange a caller's identity for a token of theirs. To compare it with the other ways, see [Calling an API as each user](per-caller-credentials.md).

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

## What the issuer receives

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
exactly as a [signed caller assertion](caller-assertions.md) is -- `iss`,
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

## Endpoint, secrets and egress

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

## Which calls are served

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

## Testing a delegated Connection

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

## The cache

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

## Purging a principal's tokens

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

### Purges in cluster mode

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

## Failure reasons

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

## Audit and metrics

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

## Trust boundary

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

## In the admin UI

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
  alias by marker (see [The block in the admin UI](caller-assertions.md#the-block-in-the-admin-ui)).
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
