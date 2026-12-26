# Audit log, live events and status

The admin routes behind the Logs page. For a shorter introduction, read [Audit log and SIEM](../audit-and-siem.md).

## Searching the audit log

`GET /v1{ADMIN_PREFIX}/audit` accepts an optional `reason` filter. It matches either top-level string `payload.reason` or `payload.failure_reason` exactly, combines with the other query filters, and preserves newest-first `limit`/`before_id` pagination on both SQLite and PostgreSQL. For example, `GET /v1{ADMIN_PREFIX}/audit?event_type=tool.invoke_failure&reason=invalid_params` finds detailed tool argument failures, while `reason=work_error` still finds the existing broad failure category. Missing, non-string, nested, and unrelated payload fields do not match; substring and case-insensitive matching are not supported.

The reason of an `auth.failure` is often a sentence, such as `token expired`, which this filter does not take; filter by `event_type=auth.failure` instead. A reason must contain 1–64 lowercase ASCII letters, digits, or underscores; invalid values return `400 Bad Request` with `{"error":"invalid query parameter: reason"}`. The filter reads existing JSON payloads, so it requires no audit schema migration. Pair it with an `event_type` or time range to narrow searches through a large audit history.

The `request_id` filter returns every event of one request: its authentication, the policy decision and the observed answer. It matches exactly, and combines and pages like `reason`. The value is the `X-Request-Id` header of the gateway's response, so a caller who reports a failure can give it to you. It must be 1 to 128 letters, digits or `-_.:/+=`; write `+` as `%2B`. The gateway makes this ID itself for every request. Version 2.0.0-rc.3 and earlier keep a valid ID that the caller sends, so there one ID can name more than one request.

The `client_request_id` filter finds requests by the `X-Request-Id` their caller sent. It takes the same characters, and matches only `http.request_observed` events, which keep the value as `payload.client_request_id`. To see everything about such a request, search again with the `request_id` of the event it finds. The gateway keeps the value only when the caller sent one valid header. Callers can send any value, so two requests can share one.

## Exporting events

**Saving events to a file.** On the Logs page, **Export** saves the events that match the applied filters as JSON Lines (one complete event per line) or CSV, newest first, up to 20,000 events; narrow the time range for more. The browser reads them from `GET /v1{ADMIN_PREFIX}/audit` 500 at a time, so an export needs only `admin:audit:read`, and each read appears in the audit log.

The CSV has the common fields in columns and the whole payload as JSON in the last one; a value that a spreadsheet would run as a formula starts with an apostrophe. For a scheduled or complete copy, page the API with `before_id` or use an audit sink instead.

## What the routes need

Audit query, audit live-tail, and status admin routes require a configured `POLICY_FILE`, matching every other admin subsystem. `GET /v1{ADMIN_PREFIX}/audit`, `GET /v1{ADMIN_PREFIX}/events/stream`, and `GET /v1{ADMIN_PREFIX}/status` return `401 Unauthorized` with no authenticated principal, return `404 Not Found` with `{"error":"audit API requires POLICY_FILE to be configured"}` / `{"error":"status API requires POLICY_FILE to be configured"}` when RBAC is not configured, and return `403 Forbidden` when the principal lacks the route's required permission (`admin:audit:read` for the query endpoint, `admin:audit:stream` for the live-tail SSE endpoint, `admin:status:read` for the status endpoint). This replaced an earlier, separate mechanism that checked only for a role literally named `admin` on the principal with no policy file required at all — see the CHANGELOG for upgrade guidance if you relied on that behavior.

`GET /v1{ADMIN_PREFIX}/status`, with its permission, statuses and every response field, is described in the alpha admin API document ([OpenAPI](../openapi/admin.v1alpha1.openapi.json)).

## Live events

An open `GET /v1{ADMIN_PREFIX}/events/stream` stays authorized only for as long as its caller does. Authorizing the request once is not enough for a response that lasts as long as the client keeps reading, so the stream re-checks while it runs. Before every frame it checks `admin:audit:stream` against the live policy, so a policy change that removes the permission stops delivery at the next event.

Every 15 seconds it judges the credential the request was admitted with again, by the same authority: the admin session store and login provider for a gateway-issued admin session, otherwise the configured validator chain (JWT, service token, cookie session or client certificate), with the same protected-resource binding. The principal that re-check yields must be the same identity (`user_id` and issuer) and must still hold the permission.

A re-check that does not answer within 15 seconds counts as one that could not decide. After 30 minutes the stream ends regardless; a client that still wants events reconnects, and the new request passes authentication, the RBAC stage and their audit records again.

When the gateway ends a stream itself, the last frame is `event: stream.closed` with `data: {"reason": ...}` and no `id:`, so a durable stream's `Last-Event-ID` still names the last audit event delivered. The reasons are `session_ended` (the credential was refused -- logged out, expired, revoked or rejected -- or now names another identity), `session_unverifiable` (its authority could not decide, which fails closed), `permission_revoked` and `lifetime_elapsed`.

The closing frame is sent whatever the `event_type` and `path` filters are, and it is not an audit event. The first three are recorded: `session_ended` and `session_unverifiable` as `auth.failure` with the validator's reason (`identity_changed` and `recheck_timed_out` for the two cases that have none), `permission_revoked` as `authz.denied` with `reason: missing_permission`, `permission: admin:audit:stream` and `operation: stream`; each carries `authorization_layer: audit_event_stream`, the stream request's ID, source IP, path and actor.

A re-check records nothing while it succeeds, and it is not activity: it does not move an admin session's idle deadline (`ADMIN_SESSION_IDLE_TIMEOUT_SECS`), so an open stream cannot keep an idle session alive. Limits: a logout, expiry or revocation can still be followed by up to 15 seconds of events, and a role the identity provider removes is seen only once the credential carrying it is judged differently, which for a self-contained JWT is not before it expires.

A reconnect after `lifetime_elapsed` resumes gaplessly in cluster mode when the client sends `Last-Event-ID`; the admin UI's live tail does not send it, so in either mode it can miss events committed while it reconnects, as with any reconnect, and the audit query API holds the full record.

`GET /v1{ADMIN_PREFIX}/audit` and `GET /v1{ADMIN_PREFIX}/events/stream`, with their permissions, parameters and statuses, are described in the same alpha admin API document ([OpenAPI](../openapi/admin.v1alpha1.openapi.json)); events written by this release match the published [audit event schema](../schemas/audit_event.v0.schema.json), rows retained from v0.6.0 and earlier are returned as stored with schema_version "0.1.0", and the document says which parts of the event stream OpenAPI 3.1 cannot describe.
