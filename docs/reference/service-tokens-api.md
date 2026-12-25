# Service tokens

New to them? Start with [Give a service or CI job a credential](../service-credentials.md).

The admin routes that issue, rotate and revoke [service tokens](../configuration.md#service_token_sqlite_path).

## Issuing and listing

Service token admin API: when `SERVICE_TOKEN_SQLITE_PATH` and `POLICY_FILE` are configured (in cluster mode the PostgreSQL authority is the store, and `SERVICE_TOKEN_SQLITE_PATH` is rejected), `POST /v1{ADMIN_PREFIX}/tokens` creates a service token and requires `admin:tokens:write`; `GET /v1{ADMIN_PREFIX}/tokens` and `GET /v1{ADMIN_PREFIX}/tokens/{id}` require `admin:tokens:read`; `DELETE /v1{ADMIN_PREFIX}/tokens/{id}` revokes a token and requires `admin:tokens:write`; `POST /v1{ADMIN_PREFIX}/tokens/{id}/rotate` rotates a token and requires `admin:tokens:write`.

A create request may give the token a `name` of up to 100 characters, trimmed and without control or invisible characters, to tell tokens apart; it is shown in every token response and in audit events, need not be unique, cannot be changed, and is kept by a rotation. Do not put a secret in it.

Create and rotate responses include the plaintext `ggw_` token exactly once with a notice that it will not be shown again, and set `Cache-Control: no-store` so the secret is not stored by a cache. List and get responses return only token metadata. Create, revoke, and rotate emit `service_token.changed` audit events with actor attribution, token id, display prefix, scopes, and lifecycle timestamps, never plaintext tokens or token hashes.

The service-token routes, with their permissions, CSRF and Idempotency-Key rules, bounds and statuses, are described in the same alpha admin API document ([OpenAPI](../openapi/admin.v1alpha1.openapi.json)), which marks the create and rotate responses as the only ones carrying the token secret.

## Revoking

To reconcile a lost revocation response, send `POST /v1{ADMIN_PREFIX}/tokens/{id}/revoke` with one `Idempotency-Key` header containing a fresh, lowercase, hyphenated UUIDv7. Send an empty body and omit query parameters and conditional (`If-*`) headers. The caller needs `admin:tokens:write` and either a provider identity with a canonical issuer or a gateway-issued service token. After a timeout, repeat the request with the same key, token ID and caller (including authentication method).

If a management token revokes itself, its credential loses access as soon as the change commits. Use a different authorized identity to submit the original request when you need to reconcile a lost response.

Both storage modes return a receipt containing the operation UUID, token ID and permanent revocation time with `200` and write evidence once. The request-level `service_token.changed` audit event can repeat on each successful retry. The durable evidence row identifies the single committed change.

Reusing a committed caller key for another token or caller returns `409`. A new key for an already revoked token also returns `409`. Server-generated operation IDs (UUIDv4), including those from earlier releases, cannot be submitted as caller keys. An unknown token with an unused key returns `404` and leaves the key available. Malformed requests return `400`. A body that does not finish within five seconds returns `408`.

During a rolling upgrade, send keyed requests only to replicas that serve this route. Older replicas do not support it. The DELETE endpoint continues to revoke without a caller key; a `DELETE` that carries an `Idempotency-Key` is refused with `400 idempotency_key_unsupported`, because only the keyed `POST` honours one.

## Retrying safely

Issue and rotation take an optional `Idempotency-Key` too: `POST /v1{ADMIN_PREFIX}/tokens` and `POST /v1{ADMIN_PREFIX}/tokens/{id}/rotate` with one header holding a fresh, lowercase, hyphenated UUIDv7. The key is bound to the action, the caller (including issuer and authentication method), the token ID for a rotation, and for an issue the requested `scopes` and `expires_at` as given; it is reserved with the change and its evidence in one transaction.

The first response is the usual one, with the plaintext token. An exact retry with the same key, caller and request is answered `200` with `Cache-Control: no-store` and the receipt `{operation_id, operation, resource_id, revision, committed_at, secret_returned: false}`, where `resource_id` is the token ID; it never carries the plaintext, which was returned once and is not stored, and it changes nothing and emits no audit event.

The same key with another request, caller, token or action is `409` with `reason` `caller_operation_conflict`, and nothing changes. If the first response was lost, a live token exists whose plaintext you never received: revoke it by the ID in the receipt, then issue again with a new key (for a rotation, rotate again with a new key or revoke). A principal without a canonical issuer cannot own a key (`403`).

In cluster mode a key on these routes is honoured only once every live replica advertises the `caller_operation_keys` capability (`409 capability_not_advertised` until then), and the first keyed change raises the contract fence. Under `AUTHORITY_EVIDENCE_DURABILITY=required` issue and rotation are admitted only keyed, by a provider identity with a canonical issuer, with `AUTHORITY_EVENT_FORMAT=qualified_v1`, `AUTHORITY_EVENT_SINK=file` and on a Unix build; every other form, a gateway-issued service token caller included, is `409 authority_evidence_unsupported` naming the first unmet criterion.

Revocation stays admitted in every form.

## What a token may be given

Token scope delegation is bounded by the caller's live RBAC authority for both creation and rotation. A caller with an identity-matched role that grants `*` may delegate any scope. Otherwise, every requested scope (or existing scope when rotating) must name a policy role that the caller both carries and can activate for its current issuer and authentication method. Unknown, unheld, or identity-inactive roles return `403 Forbidden` before a token is created or rotated.

A denied rotation leaves the existing credential and metadata unchanged. Holding `admin:tokens:write` alone is insufficient to rotate a token whose scopes the caller cannot delegate; revocation still requires only that management permission. This also means a non-wildcard caller may create or rotate a token with the `mcp:tools` marker only when it is a defined, active role the caller carries; use a wildcard administrator if the deployment intentionally treats that marker outside the role map.

Rejections emit `service_token.delegation_rejected` with the actor and requested/disallowed role names, but no token secret. Existing tokens are not narrowed automatically; review and revoke any token whose scopes should not have been delegatable by its creator.
