# Policy admin API

The routes that read and change the live policy. All of them need [`POLICY_FILE`](../configuration.md#policy_file), or a PostgreSQL deployment.

## Reading and permissions

Policy administration APIs are available only when `POLICY_FILE` is configured. When it is unset, `GET /v1{ADMIN_PREFIX}/policy`, `PUT /v1{ADMIN_PREFIX}/policy`, `GET /v1{ADMIN_PREFIX}/policy/history`, `POST /v1{ADMIN_PREFIX}/policy/rollback/{version}`, `POST /v1{ADMIN_PREFIX}/policy/validate`, the rule-management endpoints under `/v1{ADMIN_PREFIX}/policy/rules`, `POST /v1{ADMIN_PREFIX}/policy/rules/preview`, `GET /v1{ADMIN_PREFIX}/policy/rules/hits`, and the draft endpoints under `/v1{ADMIN_PREFIX}/policy/drafts` return `404 Not Found` with `{"error":"policy API requires POLICY_FILE to be configured"}` after the caller is authenticated. `GET /v1{ADMIN_PREFIX}/policy` returns the current in-memory live policy, not a fresh file read, and includes a strong ETag header. The ETag is `"sha256:<hex>"`, where `<hex>` is the SHA-256 digest of the policy serialized as canonical JSON with object keys sorted recursively.

Successful policy reads include `X-GreenGateway-Policy-Write: true|false`, computed from the authenticated principal and the backend's effective RBAC permissions. The admin UI uses this response metadata for write controls, including service tokens and configured alternative JWT role claims. Missing capability metadata is treated as read-only. The header is advisory: every mutation still checks authorization and `If-Match` independently. It is outside the policy document and its ETag; policy reads use `Cache-Control: private, no-store` so another principal cannot reuse cached capability metadata.

Policy administration uses dedicated RBAC permissions. `GET /v1{ADMIN_PREFIX}/policy`, `GET /v1{ADMIN_PREFIX}/policy/history`, `POST /v1{ADMIN_PREFIX}/policy/validate`, `POST /v1{ADMIN_PREFIX}/policy/convert`, and `GET /v1{ADMIN_PREFIX}/policy/rules/hits` require `admin:policy:read`; `POST /v1{ADMIN_PREFIX}/policy/rules/preview` and `GET /v1{ADMIN_PREFIX}/policy/rules/shadow-review` each require both `admin:policy:read` and `admin:audit:read`; `PUT /v1{ADMIN_PREFIX}/policy`, `POST /v1{ADMIN_PREFIX}/policy/rollback/{version}`, `POST /v1{ADMIN_PREFIX}/policy/rules`, `PATCH /v1{ADMIN_PREFIX}/policy/rules/{id}`, `DELETE /v1{ADMIN_PREFIX}/policy/rules/{id}`, and `PUT /v1{ADMIN_PREFIX}/policy/rules/order` require `admin:policy:write`. `GET /v1{ADMIN_PREFIX}/policy/drafts` and `GET /v1{ADMIN_PREFIX}/policy/drafts/{id}` require `admin:policy:read`; `POST /v1{ADMIN_PREFIX}/policy/drafts`, `PATCH /v1{ADMIN_PREFIX}/policy/drafts/{id}`, `DELETE /v1{ADMIN_PREFIX}/policy/drafts/{id}`, and `POST /v1{ADMIN_PREFIX}/policy/drafts/{id}/publish` require `admin:policy:write`, and every draft route is further limited to the draft's owner. Missing authentication returns `401 Unauthorized`, and a principal without every required permission returns `403 Forbidden`.

## Replacing the policy

`PUT /v1{ADMIN_PREFIX}/policy` replaces the whole policy document. It requires an exact `If-Match` header containing the current ETag. Missing `If-Match` returns `428 Precondition Required`; a stale or non-matching ETag returns `412 Precondition Failed`; invalid policy JSON or policy validation errors return `400 Bad Request` with `{"valid":false,"errors":[...]}` (one entry for a 0.x document, as before; every structural problem for a v1 document).

A candidate that changes the policy `egress` section returns `409 Conflict` without writing `POLICY_FILE` or changing the live policy; edit `POLICY_FILE` and restart the gateway to apply egress changes. The gateway writes `POLICY_FILE` pretty-printed, which is larger than the compact JSON a request body is usually sent as, and reads a policy file of at most 1 MiB (1,048,576 bytes); a candidate whose policy file -- the exact pretty-printed bytes the commit would write, final newline included -- would exceed that returns `400 Bad Request` with `{"valid":false,"errors":[...]}` before anything is written, so the gateway never replaces `POLICY_FILE` with a document its own reload and its next start would refuse.

Every policy write the API makes is held to this bound, in cluster mode too, so a committed policy always fits a policy file. On success, the policy is persisted to `POLICY_FILE`, synchronously reloaded into the live RBAC state before the response returns, and the response includes the new ETag. A successful replace emits a `policy.changed` audit event with actor attribution, a lightweight before/after summary, `changed_sections`, and `diff_summary.action="policy_replaced"`. Each summary carries the policy `id` and counts only: `roles`, `identity_mappings` (`null` when the policy has no `identity_mappings` member, so an empty list, which still selects mapped-role mode, reads `0`), `routes`, `rules`, `egress_hosts`, `egress_cidrs`, `egress_ports`, `rate_limits`, and `tools`.

`changed_sections` names, in this order, each top-level member whose value differs between the two policies: `schema_version`, `id`, `default_action`, `enforcement_mode`, `roles`, `identity_mappings`, `routes`, `rules`, `egress`, `rate_limits`, and `tools`; a write that changes only rate limits, for example, reports `["rate_limits"]`. Before any of that, the candidate passes the cross-resource checks described under `POST /v1{ADMIN_PREFIX}/policy/validate` below; a candidate they refuse returns `400 Bad Request` and nothing is written.

Concurrent policy mutations through this API are safely serialized against each other, including whole-policy `PUT` and granular rule create/update/delete/reorder. A losing request with an ETag from the same starting policy receives `412 Precondition Failed`, never a silently-overwritten update. The `If-Match` guard does not order against a direct edit of the `POLICY_FILE` on disk racing an in-flight API mutation.

The file's own atomic write (temp file + rename) means a concurrent reader, including the background file watcher, never observes a torn/partial file, but if something outside this API writes to `POLICY_FILE` at the same moment an API mutation completes, the file watcher's next debounced reload may pick up either write, and the ETag a caller received may no longer describe the live policy a moment later.

Treat the returned `ETag` as best-effort freshness, not a guarantee against external file edits, if anything outside this API also writes to `POLICY_FILE`.

## Checking a policy

`POST /v1{ADMIN_PREFIX}/policy/validate` validates a candidate whole-policy JSON document without persisting it, changing the live policy, or emitting `policy.changed`. It returns `200 OK` with `"valid":true` when the document could be published here, or `400 Bad Request` with `"valid":false` and an `errors` array holding one free-text detail per error, the same text the replace endpoint returns. Both responses also carry `schema_version` (when it names a schema this gateway implements), a `diagnostics` array, and, for a document that parsed clean, `source_digest`: the ADR-0004 `sha256:` digest of the exact request bytes, framed with media type `application/json` and the document's schema version.

A v1 document also gets `semantic_digest`, the same frame of kind `semantic` over the RFC 8785 canonical form of the gateway's own serialization of the parsed policy, so two v1 documents that differ only in member order, whitespace, explicit defaults, or issuer spelling the gateway canonicalizes share one semantic digest. A 0.x document has no normalization contract and so no semantic digest.

Each diagnostic is an object with a stable `code`, a `severity` (`error`, `warning`, or `risk`), an RFC 6901 JSON Pointer `pointer` into the document (empty for the whole document), the `element_id` of the rule, route, rate override, or identity mapping it concerns when that element has a valid id, a fixed `message` and `remediation` that never quote a value from the document, and `blocks`: four booleans saying whether it stands in the way of `simulation`, `tests`, `publication`, and `evidence`.

An error blocks all four, except `document_format_unsupported_in_cluster`, `policy_file_too_large` (the policy file a write would produce exceeds the 1 MiB bound described under `PUT` above, although the document itself may be smaller) and the five cross-resource errors below, which block only publication.

A warning blocks only evidence: a 0.x document gets `stable_ids_unavailable` when any route or rate override exists or any rule lacks an id, `unknown_top_level_member` for each top-level member it ignores, and `duplicate_member` when an object repeats a member name (a v1 document is refused for each of these). A v1 document's structural problems are reported together, up to 100 and then one `too_many_problems`; semantic validation, shared with 0.x, stops at its first problem.

The codes are `invalid_json`, `document_too_large`, `duplicate_member`, `invalid_type`, `invalid_value`, `schema_version_unsupported`, `unknown_member`, `required_member_missing`, `number_out_of_range`, `element_id_missing`, `element_id_invalid`, `element_id_duplicate`, `member_requires_v1`, `too_many_problems`, `path_not_absolute`, `path_capture_malformed`, `rule_target_invalid`, `tool_name_empty`, `tool_name_too_long`, `tool_rule_methods_present`, `tool_rule_dispatch_present`, `dispatch_member_not_allowed`, `dispatch_member_missing`, `dispatch_origin_invalid`, `dispatch_route_id_invalid`, `route_host_invalid`, `route_host_duplicate`, `rate_limit_rate_invalid`, `rate_limit_burst_invalid`, `issuer_empty`, `auth_method_unknown`, `role_description_invalid`, `element_metadata_invalid`, `tool_timeout_invalid`, `egress_host_invalid`, `egress_cidr_invalid`, `egress_port_invalid`, `unknown_top_level_member`, `stable_ids_unavailable`, `dispatch_not_configured` (a rule's dispatch binding does not match this gateway's proxy routing), `document_format_unsupported_in_cluster` (cluster mode, a policy v1 document only: a live replica does not advertise that it reads document format 1, or the roster could not be read, so publication would be refused by the operation gate), `policy_file_too_large`, `conversion_requires_v0` (reported only by the conversion endpoint below), `identity_mappings_too_many`, `identity_mapping_grant_empty`, `identity_mapping_role_unknown`, `identity_mapping_value_invalid`, `condition_operator_invalid`, `condition_too_complex`, `condition_not_applicable`, `condition_value_invalid`, `condition_name_forbidden`, `condition_cidr_invalid`, `condition_pointer_invalid`, and `condition_time_invalid` for the identity mappings and [rule conditions](policy-file.md#identity-mappings-and-conditions), and the cross-resource codes of the next paragraph.

**Cross-resource validation**. A document that parses is also checked against the rest of this deployment, by `POST /v1{ADMIN_PREFIX}/policy/validate` and by every policy write the API makes -- `PUT /v1{ADMIN_PREFIX}/policy`, rollback, the rule-management routes (bound shadow promotion included), policy draft publication, and discovery suggestion acceptance in both modes -- before any authority sees the candidate.

The checks read the live policy from its authority (so in cluster mode validation answers `503` when the control plane cannot be read), the tool registry, the Connections, and the egress controls, and write, resolve, and connect nothing.

Five errors block publication, and only publication:

- **`claim_not_captured`**: an enabled rule's `claim` condition reads a claim that no JWT provider for the condition's issuer lists in `verified_claims`. No principal ever carries it, so every request the condition decides would be refused as undetermined. It is reported at the leaf's `/rules/N/conditions/.../claim/name`. The allowlists are static configuration, which the snapshot's configuration fingerprint identifies, so fixing one means editing `AUTH_PROVIDERS` and restarting.
- **`policy_write_unreachable`**: the live policy lets some principal hold `admin:policy:write` (or `"*"`) and the candidate lets none, so no principal could change the policy through the API afterwards. A live policy that already lets nobody hold it is administered another way, and a successor is not refused for staying that way.

  In claimed-role mode any role that grants it can be held. In mapped-role mode only a role an identity mapping grants counts, for an issuer and authentication method the role's own `issuers` and `auth_methods` admit, and a service token holds no role. So a move to mapped-role mode that leaves every writer unmapped, or leaves only service tokens holding the permission, is refused at `/identity_mappings`.
- **`publisher_policy_write_lost`**: the caller can replace the live policy but could not replace the candidate. Both answers come from the shared policy evaluator: the admin permission check, then the RBAC route lane for the caller's own `PUT /v1{ADMIN_PREFIX}/policy` from the host it used, unless `RBAC_EXEMPT_PATHS` exempts that route. Each is judged by the internal roles the candidate's identity mappings would grant the caller (a service token among them, which holds none).

  The pointer names what refuses it: the deciding `/rules/N` or `/routes/N`, `/default_action`, `/roles`, or `/identity_mappings` when no role its mappings grant would grant the permission.
- **`egress_change_requires_restart`**: the `egress` section differs from the live one. The write endpoints refuse that with `409` before these checks run.
- **`condition_pointer_ineligible`**: a `tool_argument` leaf of a `tool_name` rule has a pointer the named tool's registered input schema does not make eligible (see [Tool arguments](policy-file.md#identity-mappings-and-conditions)). It is reported at the leaf's `pointer` member. A tool the registry does not hold is not judged.

Warnings block nothing. Only `resource_unavailable` blocks evidence.

| Warning | Meaning |
| --- | --- |
| `role_not_defined` | A tool's `allowed_roles`, or a rule's or rate override's `principal.roles`, names a role `roles` does not define |
| `route_permission_ungranted` | No role grants a route's permission, so it refuses every principal |
| `tool_rule_never_decides` | An enabled `tool_name` rule for a tool with no enabled `tools` entry, which the tool lane refuses first |
| `tool_not_registered` | A `tools` key or `tool_name` rule the live tool registry does not hold |
| `connection_endpoint_egress_denied` | The effective static egress controls, judged without DNS, refuse at least one enabled managed Connection's base URL or legacy upstream origin. Reported once, at `/egress`, without naming the Connection, whose identity belongs to the Connections API |
| `name_case_collision` | Two role or two tool names that differ only in ASCII case |
| `issuer_not_configured` | An issuer that no authentication source of this gateway puts on a principal, so it matches none. Reported once per entry and issuer, at the first of the entry's sites: `/roles/NAME/issuers/N`, `/identity_mappings/N/issuer`, `/rules/N/principal/issuers/N` and then the rule's `organization`, `scope` and `claim` leaves at `/rules/N/conditions/.../issuer`, `/rate_limits/N/principal/issuers/N`, and `/tools/NAME/issuers/N` |
| `admin_permission_unknown` | A role grants a permission in the `admin:` namespace, prefix compared in any case, that no admin API route checks and no route of the policy requires. Reported at `/roles/NAME/permissions/N` |
| `resource_unavailable` | A resource could not be read, so the checks that need it did not run |

The risks are `default_action_allow`, `enforcement_mode_shadow`, and `wildcard_permission` (at each `"*"` grant). Publishing a policy draft that carries any needs an acknowledgement of them (see [Acknowledging a draft's risks](policy-drafts-api.md#publishing)); every other policy write only records them.

The issuers principals can carry are each JWT provider's issuer (its configured `issuer`, or `provider:<name>` when it has none), each cookie-session provider's `provider:<name>`, and `provider:client-certificate` when client-certificate authentication is enabled on either listener (`CLIENT_CERT_MODE` or `ADMIN_CLIENT_CERT_MODE`); a service token carries no issuer.

An issuer that a configured provider stamps is not judged further: a `scope` or `organization` leaf bound to an issuer whose principals carry no scopes or organization is still not reported, and is refused as undetermined at request time.

An `admin:` grant is reported only when it is none of the permissions the admin API checks and no `routes[].permission` names it exactly, so a name an operator routes, such as `admin:mcp:use`, is not reported; `"*"` and names outside the namespace never are.

The admin API checks these, each described in [Admin permissions](permissions.md): `admin:audit:read`, `admin:audit:stream`, `admin:status:read`, `admin:config:read`, `admin:config:validate`, `admin:config:export`, `admin:config:write`, `admin:config:secrets:write`, `admin:diagnostics:run`, `admin:mcp:clients:read`, `admin:cluster:read`, `admin:policy:read`, `admin:policy:write`, `admin:policy:approve`, `admin:policy:simulate`, `admin:policy:evidence:read`, `admin:policy:evidence:export`, `admin:policy:analyze`, `admin:tokens:read`, `admin:tokens:write`, `admin:connections:read`, `admin:connections:write`, `admin:connections:secrets:write`, `admin:connections:test`, `admin:connections:refresh`, `admin:tools:read`, `admin:tools:write`, `admin:tools:execute`, `admin:tools:approvals:review`, `admin:schema:read`, `admin:signals:read`, `admin:signals:write`, `admin:suggestions:read`, `admin:suggestions:write`, `admin:traffic:read`, `admin:traffic:write`, `admin:principals:read`, and `admin:principals:write`. The admin permissions are this release's; a permission a later release adds is reported by an earlier one.

Secret references are not checked here, because a policy holds none: a Connection's secret references are checked when it is enabled, and one whose enabled binding names an unconfigured alias is refused. Startup and `POLICY_FILE` reloads run none of these checks, so editing the file remains the way out of a lockout.

For a document that parses, the validation response also carries `resource_snapshot`, the identity of every resource the checks read: `schema_version` (`1.0.0`); `components` -- `gateway_build`, `evaluator` (the semantics and context versions of the HTTP, tool, and egress lanes), `configuration` (the static configuration fingerprint, which covers routing, authentication providers, exempt paths, and the environment's egress restrictions), `egress` (the digest of the effective static egress controls), `tools` (a digest of the registered tool definitions), `connections` (the Connection collection ETag), and, in cluster mode only, `security_revision` (decimal) -- with `null` for a component that could not be read; `unavailable`, naming those components (`admin_routes` is the policy route and its RBAC exemption, which the publisher check needs); `complete`; and `digest`, the ADR-0004 frame of kind `semantic`, media type `application/vnd.greengateway.policy-resource-snapshot+json`, over the RFC 8785 form of `schema_version` and `components`, so two validations that read the same resources share one digest.

A write the checks refuse returns `400 Bad Request` with `valid:false`, `errors` (one detail per error), every `diagnostics` entry, and `resource_snapshot`, writes nothing, and emits a `policy.publication_refused` audit event carrying `action` (the `diff_summary.action` the write would have recorded), the sorted `codes` that refused it, the `policy_etag` it would have replaced, and `resource_snapshot_digest` -- no principals, hosts, paths, or policy contents.

Every successful write's `policy.changed` event also carries `resource_snapshot_digest` and `risks`, the sorted risk codes of the policy it published, and `risks_acknowledged: true` when a draft's publisher acknowledged them. A write may bind itself to the resources it was reviewed against by sending that validation's `resource_snapshot.digest` in `X-GreenGateway-Resource-Snapshot` (at most once; a repeated or non-ASCII value is `400`): when the current snapshot differs, or is not complete, the write returns `409 Conflict` with `"reason":"resource_snapshot_stale"` and the current `resource_snapshot`, writes nothing, and is audited as `policy.publication_refused` with the code `resource_snapshot_stale`.

Without the header a write is checked against whatever the resources are when it arrives.

## Converting a 0.x policy

`POST /v1{ADMIN_PREFIX}/policy/convert` converts the 0.x policy document in the request body to policy v1 and returns the result. It persists nothing, changes nothing live, and emits no `policy.changed`, and nothing else in the gateway converts a document: startup, reload, and replacement read each document under the schema it names.

A conversion returns `200 OK` with `"converted":true`, `source_schema_version`, `schema_version` (`1.0.0`), the `source_digest` of the 0.x request bytes, the `semantic_digest` of the v1 document (the one `POST /v1{ADMIN_PREFIX}/policy/validate` reports for it however it is later formatted), `"parity":"verified"`, a `changes` array, and the v1 document as `policy`. That document is the gateway's own serialization of what the 0.x reader read, with every object's members in the order the v1 schema lists them and every map sorted by name, so one 0.x policy always converts to the same document whatever its formatting; explicit defaults, `null` members, and issuer spellings come out the way the gateway writes them.

`parity` is `verified` because a conversion is refused unless its v1 document, read back by the same v1 reader startup and replacement use, is exactly the policy the 0.x reader read apart from `schema_version` and the ids the conversion adds. Decisions depend only on that policy, so both documents authorize every request identically; the golden tests in `gateway/src/rbac/policy_conversion_tests.rs` also show it through the shared evaluator for the HTTP, rate, tool, and egress lanes.

Every policy route and the rule suggestion routes, with their permissions, statuses and response bodies, are described in the alpha admin API document ([OpenAPI](../openapi/admin.v1alpha1.openapi.json)).

The conversion assigns ids by fixed rules. A rule keeps its effective id when that is a valid v1 id no earlier rule has: its `id`, or for a rule without one its zero-based index in decimal, which is the id audit events, rule hit counts, the shadow review, and the rule-management routes already use for it, so its history stays its own.

Any other rule, and every route and rate override, gets `rule-N`, `route-N`, or `rate-limit-N`, where `N` is its zero-based index in the 0.x document. Kept rule ids are claimed first, in rule order; generated ids are then assigned to routes, rules, and rate overrides, in that order, and one already in use gets the smallest suffix `-2`, `-3`, and so on that makes it unique. Each entry in `changes` has a stable `code`, the `pointer` of what it concerns (it locates the same member in both documents), `element_id` and, for a replaced rule id, `previous_id` where they apply, and a fixed `message`.

The codes are `schema_version_set`; `unknown_member_removed` for each top-level member the 0.x reader ignores (v1 would refuse it); `duplicate_member_resolved` for each repeated member name, keeping the last copy, the one the 0.x reader used (up to 100, then one `more_duplicate_members_resolved`; a repeat in or of a removed top-level member is covered by its removal and not listed again); `rule_id_written` for a rule without an id, whose attribution does not change; `rule_id_replaced` for a rule whose id was not a valid v1 id or repeated an earlier rule's, whose audit attribution changes to the new id; and `element_id_assigned` for each route and rate override.

A document that cannot be converted returns `400 Bad Request` with `"converted":false`, `errors`, and `diagnostics` shaped as validation's: the 0.x document's own errors in the same words, `conversion_requires_v0` for a document that already is v1, or the errors the v1 reader finds in the conversion, at the same pointers. A number above 9007199254740991, which 0.x accepts for a rate or a timeout, is `number_out_of_range`, and a normalized document larger than 1 MiB is `document_too_large`.

Conversion requires `admin:policy:read`, like validation, and does not check the document against this deployment, so validate the result before replacing the policy with it. Keep the 0.x source to roll back to: a release that predates v1 refuses the v1 document. In cluster mode the converted document is committed only while every live replica reads format 1 (see above).

## Changing one rule

Granular rule-management endpoints mutate only the `rules` array but validate the full resulting policy before persisting. Each mutation requires an exact `If-Match` header containing the current ETag. Missing `If-Match` returns `428 Precondition Required`; a stale or non-matching ETag returns `412 Precondition Failed`; invalid JSON, invalid rule shape, invalid reordered policy, or invalid order sets return `400 Bad Request` without partial mutation.

Rules defined directly in the policy file without an explicit `id` still use the legacy array-index fallback (see [Direct rules](policy-file.md#direct-rules)), not the API's generated `rule-<uuid-v4>` scheme. Their effective id shifts whenever an earlier rule in the list is deleted or the list is reordered, through this API or a direct file edit — a script that captures such a rule's effective id and reuses it across separate requests can end up addressing the wrong rule.

Give a rule an explicit `id` in the policy file if you need to address it reliably by id over time; rules created through `POST /v1{ADMIN_PREFIX}/policy/rules` are unaffected, since they always receive a stable id.

`POST /v1{ADMIN_PREFIX}/policy/rules` appends one direct firewall rule. The request body is a single rule object using the documented `rules[]` shape (`methods`, `path`, `principal`, `action`, optional `dispatch`, and optional `id`). If `id` is omitted, the server assigns a stable generated id using the `rule-<uuid-v4>` scheme before persisting, so API-created rules never depend on array-index fallback. If a client supplies an explicit `id` that collides with any current effective rule id, including legacy index fallback ids, the request returns `400 Bad Request`. On success it returns `201 Created` with the created rule, including its assigned or confirmed `id`, and the new ETag.

`PATCH /v1{ADMIN_PREFIX}/policy/rules/{id}` partially updates one existing rule by effective id. The JSON body may include any of `enabled`, `methods`, `path`, `principal`, `action`, `case_insensitive` and `metadata`. `metadata` needs a policy v1 document and replaces what the rule had, and an empty object clears it. `id` is the path identity and `dispatch` is immutable through this endpoint. If the id does not resolve to exactly one current rule, the request returns `404 Not Found` for no match or `400 Bad Request` for an ambiguous duplicate.

On success it returns `200 OK` with the updated rule and the new ETag. The body may also carry an optional `shadow_review` binding, which turns the patch into a promotion or disable bound to a shadow review; see [Promoting a shadow rule](#promoting-a-shadow-rule). A patch without `shadow_review` behaves exactly as described here.

`DELETE /v1{ADMIN_PREFIX}/policy/rules/{id}` removes one existing rule by effective id. If the id does not resolve to exactly one current rule, the request returns `404 Not Found` for no match or `400 Bad Request` for an ambiguous duplicate. On success it returns `200 OK` with `{"deleted_rule_id":"..."}` and the new ETag.

`PUT /v1{ADMIN_PREFIX}/policy/rules/order` reorders the current rules. The request body is a raw JSON array of rule ids in the desired order, for example `["allow-public","deny-admin"]`. The array must be an exact permutation of the current effective rule ids: same length, no duplicates, no missing ids, and no unknown ids. Invalid sets return `400 Bad Request` with errors describing the mismatch. On success it returns `200 OK` with `{"order":[...]}` and the new ETag.

## History and rollback

Every successful policy mutation through the admin API appends one row to policy version history. This includes whole-policy replace, rule create/update/delete/reorder, rollback, and draft publication. History is append-only: rollback never deletes, rewrites, or truncates earlier versions; it restores a stored snapshot and then appends a new version whose `diff_summary` is `{"action":"policy_rolled_back","target_version":N}`. Version rows store a monotonic integer `version`, the acting principal's `user_id`, an RFC 3339 `created_at` timestamp, the structured `diff_summary`, and the full validated policy snapshot after the mutation.

Policy file persistence and live-policy reload are the commit point for policy mutations. Whole-policy replacement and rollback reject an `egress` change with `409 Conflict` before this commit point, so the file and live policy remain unchanged. A hot reload that finds the policy unchanged leaves the live policy and its rate-limit buckets as they are; one that changes the policy starts the policy's rate-limit buckets afresh.

A file-watcher or `SIGHUP` hot reload that replaces the live policy with a different one emits one `policy.file_reloaded` audit event with the `trigger` (`file_watch` or `signal`), the `previous_etag` and the new `etag`, and a refused one emits `policy.file_reload_failed` with its `reason`.

An edit to the file does not pass through the admin API, so it emits no `policy.changed` event and adds no history version: this event is its only record, and the reload that follows an admin write, which finds the file already live, emits nothing.

File-watcher and `SIGHUP` hot reloads that change `egress` are rejected wholesale and log an operator-facing error; the existing live policy, including its startup egress allowlist, remains active until the gateway is restarted. If the policy commit succeeds but the secondary history append fails, the mutation response still uses the normal success status, body, and ETag for that endpoint, and the gateway logs a `tracing::error!` for operators. Those rare responses include `X-GreenGateway-Policy-History-Warning: policy_history_append_failed` so API clients and admin UI code can surface that this mutation may have created a hole in version history.

The header is omitted in the normal case where the history row is appended successfully.

Every successful rule mutation emits `policy.changed` with actor attribution, the same lightweight `before`/`after` policy summaries and `changed_sections` used by whole-policy replace, plus a granular `diff_summary`: `{"action":"rule_created","rule_id":"...","position":N}`, `{"action":"rule_updated","rule_id":"...","changed_fields":[...]}`, `{"action":"rule_deleted","rule_id":"...","position":N}`, or `{"action":"rules_reordered","new_order":[...]}`. Whole-policy replace uses `{"action":"policy_replaced"}`. Rollback uses `{"action":"policy_rolled_back","target_version":N}`. Publishing a draft uses `{"action":"policy_draft_published","draft_id":"...","draft_revision":N,"base_etag":"..."}`. A `rule_updated` made with a shadow-review binding also carries `"shadow_review":{"transition":"promote"|"disable","policy_etag":"...","evidence_window":{...},"evidence_digest":"sha256:..."}`, the binding it was verified against; the same `diff_summary` is stored in policy history.

`GET /v1{ADMIN_PREFIX}/policy/history` lists versions newest first. It accepts `limit` and `cursor` query parameters using the same paginated shape as other admin list APIs; `limit` defaults to 50 and is capped at 500. The response is:

```json
{
  "versions": [
    {
      "version": 12,
      "actor": "user-123",
      "created_at": "2026-07-04T12:00:00Z",
      "diff_summary": {
        "action": "rule_created",
        "rule_id": "rule-...",
        "position": 3
      }
    }
  ],
  "next_cursor": "11"
}
```

By default, list entries omit full policy snapshots. Add `include_policy=true` to include each version's `policy` snapshot for detail views or verification. Invalid `limit`, `cursor`, or `include_policy` values return `400 Bad Request`.

`POST /v1{ADMIN_PREFIX}/policy/rollback/{version}` restores the exact policy snapshot stored at the given version. It is a policy write and requires `admin:policy:write` plus an exact `If-Match` header for the current live policy ETag. Missing `If-Match` returns `428 Precondition Required`; a stale or non-matching ETag returns `412 Precondition Failed`; an unknown version returns `404 Not Found` with `{"error":"policy version was not found"}`. On success, rollback persists to `POLICY_FILE`, reloads live RBAC state, appends a new history version, emits `policy.changed`, returns the restored policy JSON, and includes the new ETag.

## Previews, hits and tests

`POST /v1{ADMIN_PREFIX}/policy/rules/preview` evaluates a candidate direct firewall rule against historical `http.request_observed` rows through the configured audit store (SQLite in standalone mode or PostgreSQL in cluster mode) without persisting it, changing the live policy, or emitting `policy.changed`. The request body is `{"rule":{...},"from":"<RFC3339>","to":"<RFC3339>","sample_limit":20}`; `rule` uses the same `rules[]` shape as the policy document, `from`/`to` are optional RFC 3339 bounds, and `sample_limit` is optional and capped at 100.

A rule with `conditions` is refused with `400 Bad Request` before any observation is read: retained observations do not capture the facts conditions read, so no observation could be judged against one. The response is `{"match_count":N,"scanned_event_count":M,"unevaluated_event_count":U,"unevaluated_reasons":{...},"scan_truncated":false,"deadline_exceeded":false,"complete":true,"sample_strategy":"newest_matches","samples":[...]}`. One preview scans at most 100,000 observations, newest first, however wide the window is, and for at most 10 seconds, its audit-store reads included. Each page of observations is judged on a blocking thread rather than on the async runtime that serves traffic.

At most four previews scan at once per replica, and one at a time per caller (the issuer and subject authentication established); a preview over either bound answers `429 Too Many Requests` with reason `policy_rule_preview_busy` and is not queued. That ceiling, and `scanned_event_count`, count only the observations that pass the audit store's SQL pre-filter: inside the window, with one of the rule's `methods` (any method when `methods` is empty or contains `*`), and on the rule's `path` exactly when the pattern has no `*`, `**`, or `{param}` segment, otherwise under the literal segments before the first such segment (no path filter when the pattern starts with one).

The shared policy evaluator then judges the rule's full path pattern, principal, and dispatch matchers against each scanned observation, alone: no other rule, route or default takes part, and a host-routed observation is not narrowed to denies the way live evaluation narrows it, because the preview counts what the rule's matchers match. Each observation supplies its recorded method and exact path, its actor as a principal in any authentication mode (bearer token, session cookie, service token or client certificate; no actor is an anonymous request), and its recorded routing context.

An observation the evaluator cannot judge the rule against is counted in `unevaluated_event_count` rather than as a non-match, with `unevaluated_reasons` giving the count per reason: `missing_dispatch_fact` for an observation recorded without routing classification against a rule with a `dispatch` binding, `missing_principal_fact` for an actor whose authentication mode no principal carries against a rule with `principal` constraints, and `malformed_observation` for a recorded method, path, principal or routing context the evaluator refuses -- a percent-encoded or dot-segment path, for one, which no served request reaches the policy stage with.

When more observations than the ceiling pass the pre-filter, or the deadline passes with an observation still to judge, the response sets `scan_truncated` to `true` and `complete` to `false`, and `deadline_exceeded` to `true` when the deadline stopped it; `match_count` then covers only the newest `scanned_event_count` of them and is a lower bound for the window, not its count. Any unevaluated observation also sets `complete` to `false`, and `match_count` is again a lower bound.

A scan that reads and judges every pre-filtered observation in the window reports `scan_truncated: false`, `deadline_exceeded: false`, `unevaluated_event_count: 0`, `unevaluated_reasons: {}` and `complete: true`. A `scanned_event_count` of `0` means no observation in the window passed the pre-filter, so there was nothing to evaluate the rule against; the admin UI shows that as no observations in the window, not as zero matches.

Samples include `event_id`, `timestamp`, `request_id`, `source_ip`, `method`, `path`, `actor`, `status`, optional `policy_decision`, and optional historical `matched_rule_id`. Because the response includes audit-history samples and counts, the caller must hold `admin:audit:read` in addition to `admin:policy:read`; a principal missing either permission receives `403 Forbidden`. In standalone mode, preview requires `AUDIT_SQLITE_PATH`. In cluster mode, it uses the shared PostgreSQL audit store and does not require a SQLite path.

If no audit query store is configured, the endpoint returns `503 Service Unavailable` with `{"error":"policy rule preview requires an audit query store","reason":"audit_evidence_unavailable"}`.

`GET /v1{ADMIN_PREFIX}/policy/rules/hits` returns per-rule historical request hit counts for the current live policy as `{"rules":[{"rule_id":"...","hits":0}]}`. Counts are grouped from indexed `http.request_observed.payload_matched_rule_id` values, so each observed request contributes at most one hit and paired `authz.*` audit events are not double-counted. Rules without an explicit `id` use the same zero-based array index fallback as live RBAC audit attribution.

A rule with `hits: 0` was counted and has no recorded matches in retained audit history; that is not proof the rule is unreachable or unused. Counts read the SQLite audit query store. When it is not configured -- `AUDIT_SQLITE_PATH` unset in standalone mode, and always in cluster mode, which does not serve this aggregate yet -- the endpoint returns `503 Service Unavailable` with `{"error":"policy rule hit counts require an audit query store","reason":"audit_evidence_unavailable"}` rather than reporting every rule with `hits: 0`.

The admin UI's rule table reads the counts again after every rule change it makes. Because a count for a rule without an explicit `id` is keyed by position, the table hides those counts after a delete or reorder until the new read lands, and after a `412` until the page is reloaded, rather than show one rule's count beside another.

`POST /v1{ADMIN_PREFIX}/policy/tests/runs` runs a `policy-tests.v1` suite of synthetic cases -- HTTP requests, tool questions, rendered tool requests and rate-override questions, each with explicit identity facts and an expected decision -- through the gateway's compiled policy evaluator, against the active policy or a candidate submitted with the run, and answers JSON, SARIF 2.1.0 or JUnit XML, each naming the policy resource snapshot (`resource_snapshot`, as validation reports it above) the run was evaluated against. It requires both `admin:policy:read` and `admin:policy:simulate`, writes and activates nothing, and records one `policy.tests_run` audit event with digests and counts only.

A suite is submitted with the run, or named as the suite stored beside the policy: `GET`/`PUT /v1{ADMIN_PREFIX}/policy/tests` keep one versioned suite under a strong ETag (reading it needs `admin:policy:read` and `admin:policy:simulate`, replacing it `admin:policy:write` and `If-Match`, or `If-None-Match: *` for the first), in the policy history database standalone and in PostgreSQL migration 29's tables in cluster mode. Nothing is gated on a suite yet.

See [Policy test suites](../policy-tests.md) for the suite format, storage, the result formats, status codes and limits.

`POST /v1{ADMIN_PREFIX}/policy/simulations` evaluates a `policy-simulation.v1` batch of synthetic cases -- the case kinds of a policy test suite, without an expectation -- through the gateway's compiled policy evaluator against the active policy, pinned by `base_etag` (a different active ETag is `412`), and a candidate: the active policy itself, explicit position-aware `insert`, `replace`, `move`, `delete` and `set` edits over it, or an inline document validated like a policy write and never stored. It reports each case as authored and, on request, with every shadow projected as enforced, at a `terminal`, `matched` or `full` trace level, always separating the logical decision, its enforcement and the effective action, and names the policy resource snapshot (`resource_snapshot`) it was evaluated against. It requires both `admin:policy:read` and `admin:policy:simulate`, writes and activates nothing, touches no rate bucket, tool permit, resolver or upstream, and records one `policy.simulation_run` audit event with digests and counts only.

See [Policy simulation](../policy-simulation.md) for the request and result formats, status codes and limits.

`POST /v1{ADMIN_PREFIX}/policy/analyses` runs the conservative structural analyzer over the active policy, pinned by `base_etag` (a different active ETag is `412`), or a candidate given as for a simulation: rules, routes and rate-limit overrides an earlier element always decides first, rules an earlier less restrictive rule decides in part, rules and routes whose written intent never applies or applies differently to MCP alias requests and selected virtual upstreams, tool-name rules their tool entry contradicts, grants by an issuer-bound role without its issuers, allows and shadows broader than one grant should be, wildcard grants, rate overrides looser than their global lane, egress wildcards, non-public CIDRs, unusual ports and egress changes that need a restart, the cross-resource and lockout checks a publication runs, and a permissive default or global shadow mode. Each finding has a stable code and fingerprint, a severity, a proof basis (`proven` claims are confirmed by the compiled policy evaluator on a witness request; `heuristic` and `inconclusive` are labeled as such), the evaluation lanes it holds in, and optionally an advisory patch: `policy-simulation.v1` edits with the access effect the analyzer proved for them, which nothing applies. It answers JSON or SARIF 2.1.0, requires both `admin:policy:read` and `admin:policy:analyze`, writes and activates nothing, reads no retained traffic, and records one `policy.analysis_run` audit event with digests and counts only.

A report without findings is not a statement that the policy is safe. A reviewer holding `admin:policy:write` can suppress one finding of the live policy until a stated time, at most 90 days ahead, through `POST /v1{ADMIN_PREFIX}/policy/analyses/suppressions`; the suppression is bound to the live policy ETag (and v1 semantic digest) and the resource snapshot the analysis reported, so a later analysis marks the finding `suppressed` only while all of them still match, and reports it `suppression_mismatched` or `suppression_expired`, never hidden, otherwise.

Suppressions are kept in the policy history database standalone and in `greengateway.policy_analysis_suppressions` (PostgreSQL migration 31) in cluster mode. See [Policy analysis](../policy-analysis.md) for the finding codes, the false-positive bias, suppressions, bounds and status codes.

`POST /v1{ADMIN_PREFIX}/policy/replays` starts a bounded historical replay job: it decides one window of the standalone audit log (`AUDIT_SQLITE_PATH`), or in cluster mode of the cluster audit stream, again under a candidate -- the active policy, position-aware edits over it, or an inline document, pinned by `base_etag` like a simulation -- through the shared policy evaluator, and reports aggregate counts by stable code, including the candidate's impact against the active policy it was written against -- each record's transition (`newly_allowed`, `newly_denied`, `enforcement_only_change` and the rest) and forwarding change, per lane and per requested projection (`as_authored`, and `enforce_all_shadow` on request) -- and how each recorded result compares with that policy today.

The window's rows are fixed by a high-water mark when the job is created, so later records never enter it; a job reads at most 100,000 records within 60 seconds over its own read-only connection, one job runs per replica, and `GET` and `DELETE /v1{ADMIN_PREFIX}/policy/replays/{id}` poll, cancel or discard it.

Every route requires `admin:policy:read`, `admin:policy:simulate` and `admin:audit:read` and serves a job only to the principal that started it; replay leaves live policies, rate buckets, tool permits and upstreams untouched. A standalone gateway stores bounded jobs in its policy history SQLite database and emits its own `policy.replay_*` lifecycle events. After a restart, confirmed aggregates retain their original expiry and unfinished jobs are interrupted.

In cluster mode a job is a row of PostgreSQL's `greengateway.policy_replay_jobs` (migration 30) that every replica serves: each replica runs one worker that claims jobs under a 30-second fenced lease and checkpoints its position and partial counts after every page, so a job another replica takes over is resumed and counts every record once, and the pending (4) and unexpired (32) bounds hold for the whole deployment.

See [Policy replay](../policy-replay.md#replay-jobs) for the request and result formats, bounds, states and status codes.

`POST /v1{ADMIN_PREFIX}/policy/evidence` assembles a canonical, unsigned evidence package about one policy history version, or about a server-side draft the caller owns at the draft ETag it names (labelled `candidate_kind: draft` and never presented as a publication): its document ETags and policy v1 semantic digests, the approval as the history recorded it (publications only), the candidate revalidated by this build, and optionally a `policy-tests.v1` suite run against it, synthetic cases decided under it and what it replaces, the structural analyzer's findings with their suppression states as a manifest artifact, and a finished replay job of the caller's whose candidate is the packaged document.

Every package also carries a Markdown rendering derived from the report through a fixed template and bound by digest. The package is served as RFC 8785 bytes with `Cache-Control: no-store`, says whether it is `complete` and which limitations remain, and is stored as a run owned by the caller for one hour, within caps of 8 runs per owner and 32 per deployment (`429` over a cap).

The response names the run in `X-GreenGateway-Policy-Evidence-Run-Id` and its expiry in `X-GreenGateway-Policy-Evidence-Run-Expires-At`, and the owner fetches the same bytes again at `GET /v1{ADMIN_PREFIX}/policy/evidence/{id}`, which needs the same permissions plus those of each section the stored package holds and records a `policy.evidence_retrieved` audit event for every fetch.

`GET /v1{ADMIN_PREFIX}/policy/evidence` lists the caller's own unexpired runs as metadata, never a package, with the caps; it falls under the `admin:policy:read` route, also needs `admin:policy:evidence:read` in the handler, is `Cache-Control: no-store` and is not audited.

Generating a package requires `admin:policy:read` and `admin:policy:evidence:read` (plus `admin:policy:simulate` for a suite or cases, `admin:audit:read` for a replay job and `admin:policy:analyze` for the analysis), changes no policy or draft, and is released only once its `policy.evidence_exported` audit event is accepted and its run is stored. See [Policy evidence packages](../policy-evidence.md) for the request and package formats, completeness, status codes and limits.

`POST /v1{ADMIN_PREFIX}/policy/evidence/{id}/attestation` signs one of the caller's stored packages with the key [`POLICY_EVIDENCE_SIGNING_KEY_ALIAS`](../configuration.md#policy_evidence_signing_key_alias) names, as a separate file; it needs `admin:policy:evidence:export` as well, and answers only once `policy.evidence_attested` is recorded.

## Shadow review

`GET /v1{ADMIN_PREFIX}/policy/rules/shadow-review` returns, for each enabled `shadow` rule in the live policy, the rule itself, a `would_deny_count`, the distinct principals it would have denied, and sample `authz.would_deny` events. Because the affected-principal list and the samples carry actor identities read from the audit store -- user ID, issuer, authentication mode, roles, and email -- the caller must hold `admin:audit:read` in addition to `admin:policy:read`, the same pair the rule preview endpoint requires and for the same reason; a principal missing either permission receives `403 Forbidden`.

The response also carries `scanned_event_count` and `scan_truncated`: one review scans at most the newest 100,000 matching `authz.would_deny` events, and when `scan_truncated` is `true` every count, principal list, and sample set covers only those events, so each count is a lower bound. Review reads the SQLite audit query store.

When it is not configured -- `AUDIT_SQLITE_PATH` unset in standalone mode, and always in cluster mode, which does not serve this aggregate yet -- the endpoint returns `503 Service Unavailable` with `{"error":"policy shadow review requires an audit query store","reason":"audit_evidence_unavailable"}` rather than reporting every shadow rule with a zero count, because a zero would-deny count reads as evidence that a rule is safe to promote.

The permission checks run first, so a principal without `admin:audit:read` still receives `403 Forbidden`.

Each review also says what it was read under, so a change can be bound to it. The response carries `policy_etag`, the ETag of the policy revision the review was computed from -- the same value `GET /v1{ADMIN_PREFIX}/policy` returns as `ETag` for that revision -- and every entry carries `evidence_window` and `evidence_digest`:

```json
{
  "policy_etag": "\"sha256:...\"",
  "scanned_event_count": 4,
  "scan_truncated": false,
  "rules": [
    {
      "rule_id": "shadow-reports",
      "rule": { "id": "shadow-reports", "action": "shadow", "...": "..." },
      "would_deny_count": 2,
      "affected_principals": [ ... ],
      "samples": [ ... ],
      "evidence_window": { "from": "2024-06-01T12:00:00Z", "to": "2024-06-01T12:00:03Z" },
      "evidence_digest": "sha256:..."
    }
  ]
}
```

`evidence_window.from` and `evidence_window.to` are the recorded timestamps of the oldest and newest `authz.would_deny` events the review read for that rule, in audit-log order and including events past the sample limit; both are `null` when it read none.

The window describes what the review read, not every event retained: when `scan_truncated` is `true`, a `null` window means none of the newest scanned events were this rule's, and the rule can still have older events the scan never reached. `evidence_digest` is an opaque `sha256:` digest over everything the entry shows -- the rule id and rule, `would_deny_count`, `affected_principals`, `samples`, `evidence_window` -- plus the scan's `scan_truncated` and the review's `policy_etag`. It is computed as the ADR-0004 framed digest of the RFC 8785 (JCS) canonical form of that payload, with media type `application/vnd.greengateway.shadow-review-evidence+json` and schema version `0.1.0`.

Clients copy it unchanged; they do not compute it, and a gateway build that changes what it covers changes the schema version. The scan-wide `scanned_event_count` is deliberately not covered, so while the scan is not truncated another shadow rule recording events does not change this rule's digest.

Near and above the 100,000-event ceiling it can: other rules' events can set `scan_truncated`, which the digest covers, or push this rule's oldest events out of the scan, which moves its window, count, and digest; a binding to the earlier review is then refused as stale. Reading the same policy revision and the same retained events again yields the same `policy_etag`, windows, and digests.

## Promoting a shadow rule

**Shadow-rule promotion bound to a review.** Promoting a shadow rule to `deny`, or disabling it, changes which requests are refused. The shadow review queue does both through `PATCH /v1{ADMIN_PREFIX}/policy/rules/{id}` with a `shadow_review` binding copied from the review entry the operator acted on:

```json
{
  "action": "deny",
  "shadow_review": {
    "policy_etag": "\"sha256:...\"",
    "evidence_window": { "from": "2024-06-01T12:00:00Z", "to": "2024-06-01T12:00:03Z" },
    "evidence_digest": "sha256:..."
  }
}
```

With a binding, the patch must be exactly `{"action":"deny"}` (promote) or `{"enabled":false}` (disable) besides `shadow_review`, and the request still needs `If-Match`; the binding adds to it and never replaces it. The caller needs `admin:audit:read` in addition to `admin:policy:write`, because the gateway re-reads the same audit-derived review to verify the binding.

While holding the policy write lock, the gateway reads the current policy, checks that the bound revision is still current and that the target is still an enabled shadow rule, re-reads the shadow review exactly as `GET .../shadow-review` computes it, and compares that rule's current `evidence_window` and `evidence_digest` with the bound ones. The change is committed only if all of them match; it is never rebased onto newer evidence.

Refusals use the existing `{"error":"...","reason":"..."}` shape with a stable `reason`, and write nothing:

| Status | `reason` | Meaning |
| --- | --- | --- |
| `400` | `shadow_review_transition_unsupported` | The patch is not exactly a promotion or a disable. |
| `400` | `shadow_review_binding_invalid` | A binding field is empty, longer than any review produces, or `evidence_digest` is not `sha256:` and 64 lowercase hexadecimal characters. Unknown binding fields are rejected like any unknown patch field. |
| `403` | -- | The caller lacks `admin:audit:read` (or `admin:policy:write`). |
| `428` | -- | `If-Match` is missing. |
| `412` | `shadow_review_revision_stale` | The policy changed after the review was read: the bound `policy_etag` is not the current ETag. Checked before an `If-Match` mismatch, so a stale review gets this reason even when `If-Match` carries the same old ETag. |
| `412` | -- | The bound revision is current but `If-Match` names a different ETag. |
| `409` | `shadow_review_rule_not_shadow` | The target is not an enabled shadow rule, so no review covers it. |
| `409` | `shadow_evidence_window_stale` | The rule's evidence now spans different events: newer would-deny events were recorded after the review, or older ones left the scan through retention or the scan ceiling. |
| `409` | `shadow_evidence_digest_stale` | The window is unchanged but the evidence summary is not: for example a late-arriving event recorded with an already-reviewed timestamp, or a different digest than the review issued. |
| `503` | `audit_evidence_unavailable` | No audit query store is configured, so there is no evidence to compare against. This is always the case in cluster mode today, so bound promotion and disable are unavailable there. |

A rule that keeps recording would-deny events moves its window with every event, so a bound promotion can only succeed for evidence the operator actually saw; re-read the review and retry. After any successful bound change, every other entry of that review names a revision that is no longer current, so the next bound change needs a fresh review. The re-read of the review holds the policy write lock for at most one bounded review scan.

A refusal with reason `shadow_review_revision_stale`, `shadow_review_rule_not_shadow`, `shadow_evidence_window_stale`, `shadow_evidence_digest_stale`, or `audit_evidence_unavailable` emits a `policy.shadow_transition_refused` audit event with the actor, `transition` (`promote` or `disable`), `rule_id`, `reason`, `reviewed_policy_etag`, `reviewed_evidence_digest`, and, when they were read, `current_policy_etag` and `current_evidence_digest`. It carries no principals, samples, paths, or policy contents. A successful bound change emits the normal `policy.changed` event with the binding in its `diff_summary`.

Because that `diff_summary` is also stored in policy history, which `admin:policy:read` alone can list, a caller without `admin:audit:read` can see the reviewed `evidence_window` -- the timestamps of the oldest and newest would-deny events reviewed for that rule -- and the opaque `evidence_digest`; neither carries principals, samples, paths, or counts.

The binding is what makes a change a reviewed promotion. A `PATCH` without `shadow_review` (which is what the admin UI's rule editor sends), a whole-policy `PUT`, a rollback, or a direct `POLICY_FILE` edit can still change a shadow rule's action; those are ordinary policy edits: the API ones are still checked against `If-Match`, but none of them is verified against shadow evidence.

The admin UI's shadow review queue keeps Promote and Disable disabled, and says why, while this evidence is unavailable. It sends both with the binding of the entry on screen and with that binding's `policy_etag` as `If-Match`, never an ETag fetched just before the change, so a policy change made since the operator reviewed a rule is refused instead of changing whichever rule now holds that rule's id; a rule without an explicit `id` is addressed by position, which any reorder or delete moves. Each entry shows the evidence window it is bound to; after a truncated scan the window, like the count, is marked as covering only the newest scanned events, and an empty one reads as none among them rather than none recorded.

When the review's `policy_etag` is not the ETag of the policy read alongside it, or the two do not list the same shadow rules, or an entry has no binding, the queue blocks the affected actions. After a successful change it reads the review again before allowing another one.

A `412`, `409`, or `503` refusal is shown as its own state -- policy changed, shadow evidence changed, or shadow evidence unavailable -- and blocks both actions until the operator reloads the review.
