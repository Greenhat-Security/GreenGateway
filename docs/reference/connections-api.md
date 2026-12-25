# Managed Connections

The admin routes that create, test and refresh [managed Connections](../connections/operator-guide.md) and the secrets they use. They need [`CONNECTIONS_SQLITE_PATH`](../configuration.md#connections_sqlite_path), or a PostgreSQL deployment.

## What each change records

Every committed Connection create, replace, and delete, and every committed encrypted-local-secret create, rotate, delete, and non-empty re-encryption batch, also writes one append-only change-evidence row in the same SQLite transaction (issue #425, connection-schema migration 12): `connection_change_evidence` or `connection_local_secret_change_evidence`.

A row holds the acting principal -- its subject, actor kind (`principal` or `service_token`), auth mode and, when it has one, canonical issuer; the maintenance command records `operator:connection-secrets-reencrypt` as a `system` actor with no issuer -- the action (`connection.create`, `connection.replace`, `credential.binding_change`, `connection.delete`, `secret.create`, `secret.rotate`, `secret.delete`, or `secret.reencrypt`), generated event and operation IDs, the Connection ID or local-secret ID, the revision before and after on the action's axis, and the change's commit time; a replacement that changes credential authority adds a `credential.binding_change` row under the same operation ID, and a re-encryption batch records only how many envelopes it rewrote.

Rows hold no specification, endpoint, label, purpose, binding, bound secret ID, secret material, ciphertext, nonce, or key ID, have no foreign key so they survive the deletion they record, and are never pruned. A change whose evidence cannot be written fails and changes nothing (the admin API answers `503`); refused and identical changes write nothing, and an actor the evidence cannot record exactly is refused before anything is written.

With `AUTHORITY_EVENT_SINK` set they are delivered after a cursor kept in the same database ([Standalone delivery](../authority-evidence.md#standalone-delivery)); `import-standalone` does not carry them; see [Standalone evidence](../authority-evidence.md#standalone-evidence) for what they do not provide. A gateway built before migration 12 refuses to open a migrated database, so keep the pre-upgrade backup if a rollback may be needed.

Every committed managed catalog publication -- an MCP refresh, an OpenAPI registration or refresh, and an overlay put or delete -- likewise writes one append-only `catalog_change_evidence` row in its own SQLite transaction (connection-schema migration 13): the publishing principal (subject, actor kind, auth mode and, when it has one, canonical issuer), the action (`catalog.mcp.publish`, `catalog.openapi.publish`, `catalog.overlay.replace`, or `catalog.overlay.delete`, named by what the write did to the overlay), generated event and operation IDs, the Connection ID, the catalog revision before and after, the overlay revision the catalog was compiled from, and the publication's commit time.

Rows hold no specification, digest, tool or resource name, definition, overlay document, source report, or enum value, have no foreign key, and are never pruned. A publication whose evidence cannot be written fails and changes nothing (`503`); a stale or refused publication, an enum-value refresh and a status observation write nothing. A gateway built before migration 13 refuses to open a database migrated with it.

## Creating, changing and deleting

Connection admin API: `GET /v1{ADMIN_PREFIX}/connections` returns a filterable, cursor-paginated safe summary collection and requires `admin:connections:read`. It accepts `limit` (1-100), `cursor`, `enabled`, `kind`, `source`, and `state`; its `ETag` identifies the exact representation while `x-greengateway-connections-etag` identifies the configuration collection used by the page. Mutation responses also return the collection value when their normal `ETag` identifies one connection resource. `GET /v1{ADMIN_PREFIX}/connections/{id}` uses the same permission and returns a redacted detail plus the resource `ETag`.

Read responses report only safe authentication/TLS configuration flags and, for each additional secret header, the normalized header name plus `secret_configured`: they never return secret IDs, provider locators, resolved values, ciphertext, raw errors, or certificate/key material. TLS certificate and private-key bindings have separate configured flags so disabled partial drafts also round-trip without revealing or discarding either hidden ID.

On full `PUT`, omitting a hidden binding ID (or returning its `*_configured: true` redaction marker from the detail DTO) retains the current binding under the required resource `If-Match`; an additional-header marker is matched to the existing entry with the same normalized name. Any explicitly submitted hidden binding field—including the current value or `null`—requires `admin:connections:secrets:write`, preventing redacted-ID equality probing; authentication, additional-header, and TLS authority changes require it as well.

Enabled candidates resolve every referenced binding for its exact credential/TLS purpose before persistence or runtime publication. CA validation parses every PEM entry as valid X.509 DER and rejects the entire bundle if any entry is malformed; client certificate and private-key material must also parse and match. Legacy configuration appears as read-only projections with all mutation actions disabled.

`POST /v1{ADMIN_PREFIX}/connections`, `PUT /v1{ADMIN_PREFIX}/connections/{id}`, and `DELETE /v1{ADMIN_PREFIX}/connections/{id}` require `admin:connections:write`. Binding, clearing, redirecting, or deleting credential/TLS authority additionally requires `admin:connections:secrets:write`; this includes adding, removing, reordering, renaming, binding, or clearing any `additional_headers` entry, changing the destination of a credentialed connection, changing an authenticated discovery target, or adding/removing/changing the method or path of its stored test profile. Expected test status changes alone do not redirect credential use.

A replacement that changes credential authority advances the Connection and credential revisions, creates a new resource ETag, and invalidates the previous current status. A rejected secondary secrets-write check emits a redacted `authz.denied` event with the stable route pattern, operation, and required permission, but no submitted binding ID or target. The request body is capped at the lower of `MAX_BODY_SIZE` and 64 KiB. `POST` requires an exact collection `If-Match`; `PUT` and `DELETE` require the resource `ETag`.

Missing preconditions return `428`, stale state returns `412`, validation returns `400` or structured `422`, an authorized unknown ID returns `404`, retained dependencies return `409`, and unavailable configured storage returns a sanitized `503`. There is no force-delete option. Successful writes publish one immutable runtime snapshot and emit `connection.changed`; sensitive writes also emit `connection.credential_changed`, with stable IDs and changed-field names rather than targets or secret references.

Existing CSRF rules remain active for cookie-authenticated mutations, while bearer authentication retains its CSRF exemption.

## Refreshing a tool catalog

`POST /v1{ADMIN_PREFIX}/connections/{id}/refresh` requires `admin:connections:refresh`, an exact resource `If-Match`, and an empty body. It is available for enabled managed Connections with either `managed_mcp` or `managed_openapi` discovery. At most four refreshes may run at once and the same Connection cannot refresh concurrently; contention returns `409`. A refresh and metadata or catalog-registration mutation for the same Connection are also mutually exclusive.

For managed MCP, GreenGateway initializes the stored endpoint and paginates `tools/list` within fixed page, tool, byte, and timeout bounds. It validates every remote name and input schema, rejects collisions against the complete live registry, commits the durable catalog and managed-tool dependencies transactionally, and then swaps the complete candidate into the live registry.

For managed OpenAPI, refresh fetches only the stored discovery path through the Connection's fixed endpoint, TLS, primary/additional credential, timeout, egress, and response-size policy, then republishes only a previously registered selection when the fetched specification still satisfies that binding. It does not accept a caller URL or silently select new operations.

The primary and additional credentials are both sent only when the discovery profile sets `use_connection_authentication` to `true`; additional headers do not satisfy or alter OpenAPI security-scheme matching.

Any authentication, transport, pagination, schema, collision, limit, revision, or storage failure publishes nothing. The prior catalog remains available as last-known-good and status becomes `degraded/catalog_stale`; without a prior catalog status becomes unavailable. A Connection with retained managed-tool dependencies cannot change to an incompatible kind or remove its discovery configuration; first publish an empty successful catalog so dependency pruning is explicit and atomic.

The following incompatible update or deletion removes that zero-entry catalog from durable and runtime state. Compiled input-schema validators are capped at 4096 entries and the cache is cleared before accepting another unseen schema revision. Successful and failed attempts emit `connection.refreshed` with only the stable Connection ID/kind, bounded outcome/reason/latency, and add/change/remove counts on success.

## Testing a Connection

`POST /v1{ADMIN_PREFIX}/connections/{id}/test` requires `admin:connections:test`, an exact resource `If-Match`, and an empty body. It tests enabled or disabled managed Connections without accepting a caller-supplied URL, method, path, body, header, credential, TLS, timeout, or egress override. HTTP tests use only the stored uppercase `GET` or `HEAD` profile and its expected statuses.

Previously persisted v0 `OPTIONS` profiles remain readable so an upgrade does not turn them into corrupt records, but the test endpoint does not execute them and new or replacement writes must use `GET` or `HEAD`. Managed MCP tests initialize the saved endpoint and request at most one advertised tools or resources metadata page; they never paginate, invoke a tool, read a resource, or publish a catalog.

The endpoint applies bounded global, per-principal, and per-Connection rate/concurrency admission plus a ten-second hard deadline. It runs the normal egress check before resolving saved TLS or application credentials, uses the same exact-pinned production transport and response limits, and never auto-seeds an egress rule. Operational failures still return a `200` test result with only fixed stage names, outcomes, safe reasons, and latency; API, authorization, precondition, and admission failures use their normal HTTP statuses.

Results never include targets, DNS answers, IP addresses, upstream status codes, bodies, headers, OAuth challenges/errors, certificate details, secret references, fingerprints, or raw transport errors. Accepted observations update status only if the captured Connection ETag is still current, and every completed or admission-rejected attempt emits one sanitized `connection.tested` event.

## Registering tools from an OpenAPI document

Managed OpenAPI catalog flow uses the Connection-scoped endpoints, not an arbitrary-fetch API:

- `POST /v1{ADMIN_PREFIX}/connections/{id}/openapi/preview` requires `admin:tools:read` and accepts `{"spec":"<OpenAPI 3.x, Swagger 2.0 or Google Discovery JSON or YAML>"}`. It parses and validates the bounded document without persistence, network access, or tool execution and returns the current Connection ETag, a SHA-256 specification digest, current spec/catalog revisions, typed generated definitions, required security confirmations, incompatibilities, deterministic operation-ID fallbacks, and skipped operations.

  A Swagger 2.0 or Google Discovery document is converted to OpenAPI 3.0 first and the response adds a `conversion` report of its warnings. In cluster mode, registering, refreshing or putting an overlay over a catalog converted from either format waits for that format's operation gate (`409 capability_not_advertised` while a replica built before that format's import is live); see [Importing Swagger 2.0 documents](../connections/openapi-catalogs.md#importing-swagger-20-documents) and [Importing Google Discovery documents](../connections/openapi-catalogs.md#importing-google-discovery-documents).
- `POST /v1{ADMIN_PREFIX}/connections/{id}/openapi/register` requires `admin:tools:write` and the exact Connection `If-Match`. The request repeats the exact specification and preview digest/revisions, explicitly names selected tools and security schemes, and fails stale rather than silently regenerating against a changed Connection or catalog. A successful transaction persists the specification and selected catalog, reconciles dependencies, publishes one complete runtime snapshot, and returns the safe catalog result.
- `POST /v1{ADMIN_PREFIX}/connections/{id}/refresh` later fetches the registered Connection discovery path using the stored target/authentication/TLS policy and re-applies that explicit registration binding. Preview/register bodies are capped by `MAX_BODY_SIZE` and the 2 MiB managed-spec limit plus a bounded JSON envelope. Unknown request fields and ambiguous or unsupported OpenAPI security are rejected.

## Connection secrets

`GET /v1{ADMIN_PREFIX}/connection-secrets` requires `admin:connections:secrets:write` and returns only safe alias metadata, purpose compatibility, dependency counts, availability flags, and safe actions. `POST` on that collection creates an encrypted-local value and requires an exact `If-Match` of `x-greengateway-connection-secrets-etag`; `PUT /v1{ADMIN_PREFIX}/connection-secrets/{id}` rotates one encrypted-local value using its resource ETag; and `DELETE` removes only an unreferenced encrypted-local value using that same precondition. Operator environment/file aliases are read-only through this API.

Create and rotate request bodies contain `label` or `purpose` plus a one-use `value`; bodies are bounded, zeroized on the best-effort paths, never logged, and responses contain metadata only. Missing preconditions return `428`, stale state returns `412`, referenced deletes return `409`, invalid material returns `422`, and an unavailable local provider returns a sanitized `503`. Every response is `Cache-Control: no-store`.

Create, rotate and delete take an optional `Idempotency-Key` (issue #425): one header holding a fresh, lowercase, hyphenated UUIDv7. The key is bound to the action (`secret.create`, `secret.rotate` or `secret.delete`), the caller (including issuer and authentication method), the secret ID for a rotation or delete, the `If-Match` value as sent, and the `label` (create) and `purpose` (create and rotate); the secret `value` is never part of the binding. It is reserved with the change and its evidence in one transaction.

The key is checked after authorization and body validation and before `If-Match` is compared with the current ETag, so a committed retry is answered even after the secret has changed again or been deleted, while an unused key with a stale `If-Match` still gets `412`. The first response is the usual one.

An exact retry is answered `200` with `Cache-Control: no-store` and the receipt `{operation_id, operation, resource_id, revision, committed_at}`, where `resource_id` is the secret ID and `revision` its version after the create or rotation (or the version a delete removed); it changes nothing and emits no audit event.

Because the value is not bound, a create or rotate retry is compared with the stored value instead: while the secret is still at the revision the receipt names, a retry with another value (or purpose) is `409` with `reason` `caller_operation_conflict` and the stored value stays.

Once the secret has been rotated again or deleted, the replayed value no longer exists and cannot be compared, so the receipt is returned as it is; its `revision` shows that it is no longer current. That comparison tells a holder of the same principal and key whether a value they send equals the stored one, which matters for a shared automation identity and a low-entropy value.

The same key with another label, purpose, secret, `If-Match`, action or caller is `409 caller_operation_conflict`, and nothing changes. A principal without a canonical issuer cannot own a key (`403`). Under `AUTHORITY_EVIDENCE_DURABILITY=required` create and rotate are admitted only keyed, by a provider identity with a canonical issuer, with `AUTHORITY_EVENT_FORMAT=qualified_v1`, `AUTHORITY_EVENT_SINK=file` and on a Unix build; every other form, a gateway-issued service token caller included, is `409 authority_evidence_unsupported` naming the first unmet criterion.

Delete stays admitted in every form. Local secrets exist only in standalone mode: a gateway without a local-secret keyring, every cluster replica included, answers a keyed create, rotate or delete exactly as the unkeyed one (`428`, `400` or `412` from `If-Match`, then `503` for a create), before any key is bound or gate asked.
