# Tools file

[`TOOLS_FILE`](../configuration.md#tools_file) turns calls to your HTTP API into MCP tools. Each entry says what the tool is called, which arguments it takes, and which request to send. To define your first tool, read [MCP for agent developers](../mcp-for-agents.md).

## At a glance

A tool that refunds an order. `order_id` goes into the path, `notify` into the query, and `amount_cents` into the JSON body:

```json
{
  "schema_version": "0.1.0",
  "tools": [
    {
      "name": "refund_order",
      "description": "Refund one order.",
      "input_json_schema": {
        "type": "object",
        "required": ["order_id", "amount_cents"],
        "properties": {
          "order_id": { "type": "string" },
          "amount_cents": { "type": "integer", "minimum": 1 },
          "notify": { "type": "boolean" }
        },
        "additionalProperties": false
      },
      "upstream": {
        "method": "POST",
        "path_template": "/orders/{order_id}/refunds",
        "query_params": [{ "arg_name": "notify", "query_name": "notify" }],
        "body": { "mode": "body_args_json" }
      }
    }
  ]
}
```

| Field | What it holds |
| --- | --- |
| `name` | The name agents call and the policy uses. Unique in the file. Required |
| `description` | What the agent reads to decide when to use the tool. Required |
| `title` | A display name |
| `input_json_schema` | A JSON Schema of the arguments. The gateway refuses a call that does not fit it. Required |
| `upstream.method` | The HTTP method. Required |
| `upstream.path_template` | The path, with each argument as `{name}`. Required |
| `upstream.query_params` | Arguments to send in the query |
| `upstream.body.mode` | `body_args_json` sends the arguments that are not in the path or query. `whole_args_json` sends all of them. Without `body`, no body is sent |
| `annotations` | Hints for the MCP client, such as `readOnlyHint`. They grant nothing |
| `target`, `source` | Send the call through a [Connection](#calling-through-a-connection) |
| `composite`, `visibility`, `transform`, `enum_bindings` | Several calls in one tool, hidden tools, reshaped responses and live lists of values. See the [schema](../schemas/tools.v0.schema.json) |

A tool in this file is not available to anyone until the [policy](../policy.md) names it under `tools`:

```json
"tools": { "refund_order": { "allowed_roles": ["support"], "timeout_ms": 10000, "max_concurrent": 4 } }
```

## Changing the file

The gateway watches the file and loads a change within a few seconds, without a restart. A file it can't accept changes nothing: the tools it had stay, and its own log says `tool registry reload rejected` and why.

**In a container, mount the folder and not the single file.** Docker ties a single-file mount to the file that was there at the start, so the gateway doesn't notice an edit, and an editor that saves by replacing the file leaves it reading the old one. The quick start mounts a single file, so restart its gateway after an edit:

```sh
docker compose -f docker-compose.quickstart.yml restart gateway
```

The same goes for `POLICY_FILE`. A gateway with [`AUTHORITY_EVIDENCE_DURABILITY=required`](../configuration.md#authority_evidence_durability) loads either file only when it starts.

## Upstream and roles

- **One API.** Every tool here, and every tool made from a pasted OpenAPI document, calls the address in `UPSTREAM_URL`. The gateway does not start with `TOOLS_FILE` set and `UPSTREAM_URL` unset, and `UPSTREAM_URL` can't be combined with `UPSTREAM_ROUTES`. The `servers` list of an OpenAPI document is not read.
- **Several APIs.** Use a [Connection](#calling-through-a-connection) for each. It carries its own address and credential.
- **Who may call.** The policy can limit a tool by role (`allowed_roles`), identity provider (`issuers`) and way of signing in (`auth_methods`). A caller must pass every list that is not empty. An empty list, or none, allows everyone who can reach `/mcp`.
- **Case matters.** `Admin` from your identity provider is not `admin` in the policy. The call is refused, without an error that points at the spelling.
- **Limits.** A call may take 30 seconds and 8 may run at once, unless the policy sets `timeout_ms` and `max_concurrent`.

## Calling through a Connection

Manually authored HTTP tools can bind to one managed Connection instead of the legacy global `UPSTREAM_URL`. Set `source` to `{"type":"manual"}` and set `target` to an HTTP target containing the stable `connection_id` and the same mapping currently retained in `upstream` for migration compatibility. A registry containing only connection-bound tools does not require `UPSTREAM_URL`.

```json
{
  "schema_version": "0.1.0",
  "tools": [
    {
      "name": "get_charge",
      "description": "Looks up a charge through the billing Connection.",
      "input_json_schema": {
        "type": "object",
        "required": ["charge_id"],
        "properties": {
          "charge_id": {"type": "string"}
        },
        "additionalProperties": false
      },
      "target": {
        "type": "http",
        "connection_id": "7d3f0c52-94b1-4e0a-8f6d-2b1c5a7e9d10",
        "mapping": {
          "method": "GET",
          "path_template": "/charges/{charge_id}"
        }
      },
      "source": {"type":"manual"},
      "upstream": {
        "method": "GET",
        "path_template": "/charges/{charge_id}"
      }
    }
  ]
}
```

`connection_id` is the ID the gateway gave the Connection, not its name. Copy it from the **Connections** list in the admin UI, or from `id` in `GET /v1/admin/connections`. For a walkthrough with two APIs, see [one credential per API](../connections/one-credential-per-api.md).

The connection ID is definition-owned: arguments, headers, query values, and bodies cannot select or replace it. The rendered path must remain origin-relative and is appended beneath the Connection's stored `base_path`; absolute URLs, scheme-relative paths, userinfo, authority changes, dot segments, fragments, and encoded path-confusion forms fail closed. Tool admission, caller identity rules, argument-schema validation, and direct HTTP policy run before Connection lookup.

GreenGateway captures the exact Connection and catalog revision, renders the target, and validates the complete destination through egress policy and pinned DNS before reading any CA, client-certificate, private-key, API-key, bearer, OAuth client-secret, or additional-header provider. It then builds the exact pinned TLS transport, resolves or mints the complete application credential set, rechecks the queued execution precondition and live policy, strips every Connection-owned header supplied by the caller, injects the credentials last, and sends.

A failure at any step denies the call; there is no anonymous, partially authenticated, or legacy-target fallback.

The executor supports manual and managed-OpenAPI HTTP targets plus refreshed managed MCP targets using Connection authentication `none`, `header_api_key`, `static_bearer`, or `oauth2_client_credentials`, up to four additional secret-backed HTTP headers, and Connection-specific CA trust and mTLS. Additional names are normalized to lowercase, must be unique and non-reserved, and cannot collide with the primary credential header. Their secrets use the `header_api_key` purpose and must all resolve before any request is sent. A referenced Connection cannot be deleted while a manual, managed OpenAPI, or managed MCP tool remains published. Binding-validation, catalog-validation, or dependency-reconciliation failure rejects the update and keeps the previous live registry.

## Tool inventory

`GET /v1{ADMIN_PREFIX}/tools` is the unified capability inventory and requires `admin:tools:read`. It combines manual file tools, managed OpenAPI tools, managed MCP tools/resources/templates, and read-only legacy projections. Filters are `kind=tool|resource|resource_template`, `connection_id`, `source=manual_file|openapi|mcp_discovery|projected_legacy_config`, `available`, `availability=available|unavailable|stale`, `text`, `limit` from 1 through 100, and an opaque same-filter `cursor`. Results expose typed source and Connection provenance, safe availability/policy state, digests and timestamps, but never upstream origins, provider locators, secret IDs, credentials, TLS material, or raw dependency errors. The list `ETag` identifies that representation and responses are `Cache-Control: no-store`.

`GET /v1{ADMIN_PREFIX}/tools/{id}` returns the capability's safe detail, typed HTTP/MCP/resource mapping, bounded input schema, and `actions.can_execute`. Its strong `ETag` binds the definition, Connection/catalog revision, and caller-visible policy eligibility. `POST /v1{ADMIN_PREFIX}/tools/{id}/execute` is the constrained admin playground: it requires `admin:tools:execute`, that exact strong ETag in `If-Match`, and only `{"arguments":{...}}`. The request is capped at the lower of `MAX_BODY_SIZE` and 64 KiB; it accepts no URL, header, credential, TLS, timeout, connection, or policy override.

Queued execution rechecks the permission, ETag, Connection/catalog revision, and direct policy immediately before side effects. Projected output is capped at 64 KiB: HTTP success returns only status and a JSON or UTF-8 body (never headers), HTTP non-success bodies are withheld, and MCP returns only supported content blocks. Stable failures use `{"error":"...","reason":"..."}` without targets, credentials, provider details, or upstream bodies.

Managed MCP public names use `{connection_id}:{remote_tool_name}`. The immutable Connection ID keeps names stable across display-name edits and prevents a rename from orphaning policy references. Stored catalog entries carry typed MCP `target` and `source` metadata while retaining the legacy MCP sentinel mapping for migration compatibility. Legacy `MCP_UPSTREAM_SERVERS` names remain exactly `{legacy_server_name}:{remote_tool_name}`.

## Managed MCP calls

For managed MCP traffic, GreenGateway resolves the exact catalog/Connection revision before egress and credential work. A stale, missing, disabled, or wrong-kind Connection fails closed without falling back to a legacy server or anonymous call. When discovery sets `use_connection_authentication` to `true`, the configured primary API key, static bearer token, or OAuth bearer token and every additional secret header are injected last on initialize, every POST message (including notifications, `tools/list`, and `tools/call`), SSE GET, and session DELETE.

A custom transport header whose name collides with any owned credential name is rejected, so neither a bearer value nor an additional-header value can override that authority. Setting the flag to `false` suppresses both the primary and additional credentials. Managed `401`/`403` responses become only `auth_failed`; challenge headers and bodies are discarded before buffering, and OAuth `401` invalidates that token generation without replaying the current request.
