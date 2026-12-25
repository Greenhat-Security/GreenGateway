# Configuration and setup

The admin routes that read, check, change and export the gateway's configuration, and the ones behind the Setup Center. [`ggctl`](../ggctl.md) uses the same routes.

## Capabilities

<a id="configuration-capabilities"></a>The configuration capability document (issue #242, ADR-0008) is gated on `admin:config:read`. `GET /v1{ADMIN_PREFIX}/config/capabilities` returns the `GatewayCapabilities` document that `ggctl` reads before any configuration operation ([schema](../schemas/gateway-capabilities.v1alpha1.schema.json), [`ggctl` version handshake](../ggctl.md#version-handshake)): `apiVersion` and `kind`, `gatewayVersion` (this binary's release version), `sourceMode`, `documents` (the configuration document versions the server accepts) and `operations` (the configuration operations it has enabled), with `Cache-Control: no-store`.

`sourceMode` is `environment`, `bundle` when the gateway [started from a mounted bundle](../configuration-bundles.md#starting-from-a-bundle), or `ledger` when it [started from its revision ledger](../configuration-ledger.md#starting-from-the-ledger). `documents` names `GatewayBundle` and `GatewayDeployment` at `greengateway.dev/v1alpha1`. `operations` is `validate` and [`export`](#configuration-exports), in bundle and ledger mode also [`compare`](#configuration-comparisons), and in ledger mode also `plan`, `stage` and `rollback` ([changing the configuration](#configuration-changes)).

The route is read-only, honors a custom `ADMIN_PREFIX` and the split admin listener, and like the status route returns `401 Unauthorized` with no authenticated principal, `404 Not Found` with `{"error":"configuration API requires POLICY_FILE to be configured"}` when RBAC is not configured, and `403 Forbidden` when the principal lacks `admin:config:read`. Under a default-deny policy, route it explicitly, for example `{"methods":["GET"],"path_prefix":"/v1/admin/config","permission":"admin:config:read"}`.

The permission also grants the [configuration state and revision routes](#configuration-state) and reading your own plans, and it never grants a write.

`GET /v1{ADMIN_PREFIX}/config/capabilities` and `GET /v1{ADMIN_PREFIX}/capabilities`, with their permissions and statuses, are described in the same alpha admin API document ([OpenAPI](../openapi/admin.v1alpha1.openapi.json)); the first's body is the published schema above.

## Reading the configuration

<a id="configuration-state"></a>Three more read-only routes need `admin:config:read` and are described in the same document. None returns a setting's value, a path, document content or the name of who made a change.

| Route | Returns |
| --- | --- |
| `GET /v1{ADMIN_PREFIX}/config` | `sourceMode`; `bundle`, the document version and the source and semantic digests of the bundle this gateway serves (`null` in environment mode); in bundle mode `drift`; and in ledger mode `ledger`, with the desired and active revisions and whether a restart is pending; and `settings`, every setting that does not have its default and what supplied it: `environment`, `bundle`, `ledger`, `profile` (the bundle's deployment profile) or `bootstrap` (a host input beside a bundle), by name and never with its value. In ledger mode its `ETag` changes with the desired revision |
| `GET /v1{ADMIN_PREFIX}/config/revisions` | The [ledger's](../configuration-ledger.md) revisions, newest first. `limit` is 1 to 100 (default 50); pass `nextBefore` back as `before` for the next page. Empty outside ledger mode |
| `GET /v1{ADMIN_PREFIX}/config/revisions/{id}` | One revision and its redacted change from its parent, in the form `ggctl diff` reports. `comparison` is `not_comparable` when this gateway no longer accepts the stored content of either one |

## Drift

<a id="configuration-drift"></a>**Drift in bundle mode.** The gateway reads its bundle once, at the start, and compares the mounted files with it once a minute. `drift` is `none` while they are the same, `changed` when any of them differs, and `unreadable` when the bundle is missing or no longer passes the reader's file checks. It is `null` in the other modes.

Drift is reported and nothing else: the gateway keeps serving the bundle it started with and stays ready, because every rollout passes through this state. Restart it to serve the new bundle; a start with an unreadable or invalid one is refused, and [`ggctl validate`](../ggctl.md#validate) says why. The gauge `greengateway_config_bundle_drift{reason="changed"|"unreadable"}` is `1` while that reason applies, and exists only in bundle mode.

A ledger that cannot be read answers `503` with its `ledger.*` code as the `reason`.

## Changing the configuration

<a id="configuration-changes"></a>**Changing the configuration.** Policy and tools edits made through their own routes take effect at once and [become revisions](../configuration-ledger.md#policy-and-tools-edits) in ledger mode. Any other change is planned, then recorded as the ledger's desired revision. The next start activates it, and until then `GET /v1{ADMIN_PREFIX}/config` reports `restartPending`. A plan whose `activation` is `live` can also [take effect at once](#configuration-activation). In environment and bundle modes only `validate` works, and the other routes answer `409` with reason `config_source_read_only`: change the environment or the bundle and restart.

| Route | Needs | Does |
| --- | --- | --- |
| `POST /v1{ADMIN_PREFIX}/config/validate` | `admin:config:validate` | Runs `{"files": {"bundle.yaml": "...", ...}}` through the validators a gateway starts with, and keeps nothing. An invalid bundle is a `200` with `valid: false` and its diagnostics |
| `POST /v1{ADMIN_PREFIX}/config/plans` | `admin:config:validate` and `admin:config:read` | Compares a bundle (`{"files": ...}`) or an earlier revision (`{"rollbackTo": "rev-..."}`) with the desired revision. The plan holds the redacted change, its risk codes, the permissions it needs and the `If-Match` to send. It lasts 15 minutes and only its creator can use it |
| `GET /v1{ADMIN_PREFIX}/config/plans/{id}` | `admin:config:read` | Returns your own plan |
| `POST /v1{ADMIN_PREFIX}/config/plans/{id}/acknowledgements` | `admin:config:write` | Accepts `{"riskCodes": [...]}`, exactly the plan's, for at most 10 minutes. A plan whose `acknowledgeableOnline` is `false` has to go through the deployment channel |
| `POST /v1{ADMIN_PREFIX}/config/revisions` | `admin:config:write` and the plan's `requiredPermissions` | Records the planned bundle: `{"planId": ..., "files": ...}`. With `"stageOnly": false` the gateway also [serves it at once](#configuration-activation) |
| `POST /v1{ADMIN_PREFIX}/config/rollback/{id}` | the same | Records the content of revision `{id}` again as a new revision: `{"planId": ...}`, with a plan made by `rollbackTo`. Takes `stageOnly` too |
| `GET /v1{ADMIN_PREFIX}/config/operations/{id}` | `admin:config:read` | Returns what was recorded under an `Idempotency-Key` |

The two routes that record a revision require `If-Match`, the plan's `baseEtag`, and `Idempotency-Key`; without either they answer `428`. If someone else changed the configuration first the answer is `412`, and the change has to be planned again. Sending the same request again under the same key returns the revision it recorded with `replayed: true`, so a lost answer is safe to retry; a different request under that key is `409`.

A bundle has to fit [`MAX_BODY_SIZE`](../configuration.md#max_body_size). Plans are held in memory, so a restart discards them. Each recorded change emits the audit event `config.revision_staged` or `config.rolled_back`, with revision IDs, section names and risk codes and never a value. One that takes effect at once emits `config.activated`, and the policy's or tools' own event.

<a id="configuration-activation"></a>**Taking effect at once.** A change of the policy alone, or of the tools alone, is `live`: with `"stageOnly": false` the gateway records it as the desired and active revision in one step and serves it without a restart. Before it records anything it holds the document to the checks of its own admin API.

For a policy those are the lockout and cross-resource checks and, with `POLICY_TESTS_REQUIRED`, the stored tests; a failure is `422` with `apply.policy_refused` and that API's answer in `checks`. Tools that clash with the ones served from Connections or MCP servers are `409` with `apply.tools_refused`.

Everything else is `restart`, a change of both documents and any change of the policy's `egress` section included: it is refused with `409` and `apply.restart_required` unless it is staged, and nothing takes effect at once while a restart is pending (`apply.restart_pending`). `stageOnly` is `true` when left out. A staged change skips the checks of the policy or tools API, the stored tests among them: the next start serves it, as it would a new bundle.

Run [the tests](../policy-tests.md) against the policy first.

## Comparing and exporting

<a id="configuration-comparisons"></a>**Comparing a bundle.** `POST /v1{ADMIN_PREFIX}/config/comparisons` takes `{"files": {...}}`, as validating does, and returns how that bundle differs from the one this gateway is configured with: the ledger's desired revision, or the mounted bundle as it was read at the start. It needs `admin:config:validate` and `admin:config:read` and keeps nothing. An invalid bundle is `422` with `plan.candidate_invalid`; a gateway configured by its environment answers `409` with `config_source_not_comparable`. [`ggctl diff --server`](../ggctl.md#diff-server) is its client.

<a id="configuration-exports"></a>**Exporting the configuration.** `POST /v1{ADMIN_PREFIX}/config/exports` with `{}` returns this gateway's configuration as a new [bundle](../configuration-bundles.md) in every source mode: the ledger's desired revision, the mounted bundle, or the documents the environment amounts to, with the policy and tools this gateway serves. It needs `admin:config:export`, `admin:policy:read` and `admin:tools:read`. `files` holds the documents by name. They contain references only: a secret, or a value a bundle cannot hold, is a placeholder that every bundle reader refuses, listed in `unresolved` with its reason.

`bootstrapInputs` and `omittedSettings` name what is set and not exported, never with a value. `{"template": true}` also leaves out every value that names one environment. The audit event `config.exported` is recorded before anything is returned; if it cannot be, the answer is `503` with `config_export_audit_unavailable`. [`ggctl export`](../ggctl.md#export) writes the bundle to a directory.

## Connection checks

<a id="diagnostics"></a>**Connection checks.** `POST /v1{ADMIN_PREFIX}/diagnostics` (`admin:diagnostics:run`) checks that this gateway can reach what it is configured with. `{}` runs every check, `{"checks": ["identity.key_set"]}` only the ones named, and no request can name a target.

| Check | For each | Does | Target sees a request |
| --- | --- | --- | --- |
| `identity.key_set` | `jwt` provider | Fetches its signing keys, through discovery when only its issuer is configured, and drops them | Yes |
| `identity.introspection` | `cookie_session` provider | Resolves the introspection endpoint and applies the egress policy | No |
| `upstream.destination` | Configured upstream endpoint | Resolves it and applies the egress policy | No |
| `mcp_server.session` | `MCP_UPSTREAM_SERVERS` entry | Opens an MCP session and reads one page of what the server lists; calls no tool | Yes |

Each check uses the egress client its traffic uses, so a destination the policy blocks fails here too. A check that sends no request cannot tell whether the target is up: use an upstream's [health check](../configuration.md#upstream_routes) for that. Managed connections have [their own test](../connections/operator-guide.md#tests-and-catalog-refreshes). A failed check names a stable reason, such as `dns_resolution_failed`, `non_global_ip_blocked`, `http_connect`, `unexpected_status` or `invalid_key_set`, and never an address or an error's text.

`skipped` means not requested, nothing configured, or beyond the first 64 targets. One run at a time and one every ten seconds per process; otherwise the answer is `429` with `diagnostics_busy` and `Retry-After`. A run takes at most 20 seconds, and one check at most 5. The audit event `diagnostic.run` is recorded before anything is sent; if it cannot be, the answer is `503` with `diagnostics_audit_unavailable`. [`ggctl doctor --server --network`](../ggctl.md#doctor-network) is its client.

## Setup status

<a id="setup-status"></a>**Setup status.** `GET /v1{ADMIN_PREFIX}/setup/status` (`admin:config:read`) says what is left to do before a gateway is ready for production. `checks` lists each check with `pass`, `warning` or `skipped` and a stable reason, decided from the configuration this process serves, its policy and its ledger: whether sign-in is required, an identity provider, an administrator login and an `https` public URL are configured, the policy denies by default, is enforced and gives no role `*`, CSRF protection and private-address blocking are on, audit records are required and stored, an upstream is configured, and a restart would serve nothing else (a staged ledger revision, or a [changed mounted bundle](#configuration-drift)).

The checks are advice and stop nothing. `skipped` is a check that does not apply or was not made, and never counts as passed. `actions` says whether this source mode offers validating, exporting, planning, staging and rolling back, and the caller holds the permission each always needs; a change can need more, which its plan names. The answer never holds a setting's value, a name or a path.

The admin UI's **Setup Center** page (`{ADMIN_PREFIX}/setup`) shows the checklist, the configuration's source and identity, and an export. In ledger mode it also checks a bundle's files, shows what they would change, records them as a revision once each risk is accepted by name, and rolls back to an earlier revision. A change of the policy alone, or of the tools alone, can be applied at once. It cannot restart the gateway: any other change takes effect at the next start. Under a default-deny policy, route `/v1/admin/setup/status` to `admin:config:read` as well as `/v1/admin/config`.

Under a default-deny policy, route the writes too, for example `{"methods":["POST"],"path_prefix":"/v1/admin/config","permission":"admin:config:validate"}`; each handler checks its own permission as well.

## MCP client templates

<a id="mcp-client-templates"></a>MCP client configuration templates (issue #242, ADR-0008) are gated on their own permission, `admin:mcp:clients:read`, which is neither `admin:config:read` nor a token permission. `GET /v1{ADMIN_PREFIX}/mcp/client-configs` returns the `McpClientConfigs` document ([schema](../schemas/mcp-client-configs.v1alpha1.schema.json), [OpenAPI](../openapi/admin-mcp-client-configs.v1alpha1.openapi.json), [guide](../mcp-clients.md)) with `Cache-Control: no-store`: `mcpUrl`, the gateway's MCP endpoint, computed from `GATEWAY_PUBLIC_URL` exactly as the protected-resource metadata computes its `resource` (never from `Host`, forwarding headers or the request); `serverName`; `oauth`, whether that metadata advertises an authorization server; `tokenVariable`, always `GREENGATEWAY_MCP_TOKEN`; and `templates`, for the `generic`, `claude-desktop`, `cursor` and `vscode` clients an `oauth` template (only when `oauth` is true) holding only the URL, and for every client but Claude Desktop a `token` template that reads the bearer token from that environment variable.

No template holds a credential. The optional `name` query parameter chooses the JSON templates' server entry name (1 to 64 ASCII letters, digits, `-` and `_`, starting with a letter or digit; default `greengateway`); any other parameter, a repeated `name` or a name outside that grammar is `400 Bad Request` with reason `invalid_query` or `invalid_server_name`, and is never echoed.

Without `GATEWAY_PUBLIC_URL` the route answers `409 Conflict` with `{"error":...,"reason":"public_url_not_configured"}` rather than guessing a URL, and a public URL whose MCP endpoint holds `$`, `{`, `}` or `\` or is longer than 16 KiB answers `409` with reason `public_url_not_templatable`.

The route is read-only, honors a custom `ADMIN_PREFIX` and the split admin listener, and returns `401 Unauthorized` with no authenticated principal, `404 Not Found` with `{"error":"MCP client configuration API requires POLICY_FILE to be configured"}` when RBAC is not configured, and `403 Forbidden` when the principal lacks `admin:mcp:clients:read`. Under a default-deny policy, route it explicitly, for example `{"methods":["GET"],"path_prefix":"/v1/admin/mcp","permission":"admin:mcp:clients:read"}`.

`GET /v1{ADMIN_PREFIX}/capabilities` reports the permission to its holder, and the admin UI's **MCP clients** page and `ggctl mcp-config` read this route.
