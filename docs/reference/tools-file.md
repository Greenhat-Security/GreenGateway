# Tools file

What a [`TOOLS_FILE`](../configuration.md#tools_file) entry holds, how a call reaches its upstream, and the tool inventory. To define your first tool, read [MCP for agent developers](../mcp-for-agents.md).

## Upstream and roles

Every tool in the file, and every tool registered from a pasted OpenAPI document, calls the one upstream `UPSTREAM_URL` names: the gateway refuses to start with `TOOLS_FILE` set and `UPSTREAM_URL` unset, and `UPSTREAM_URL` cannot be combined with `UPSTREAM_ROUTES`. An OpenAPI document's `servers` list is not read. Tools that call a different service, or several services beside proxied routes, are registered through a managed Connection, which carries its own address.

This is deliberately separate from `POLICY_FILE`. `TOOLS_FILE` defines what a tool is and how the generic executor maps arguments onto an upstream HTTP request. The RBAC policy's `tools` section controls whether a configured tool may run, which roles may invoke it through `allowed_roles`, which identity boundaries may invoke it through `issuers` and `auth_methods`, and its runtime timeout and concurrency limits. Non-empty dimensions are combined with AND semantics. Empty or omitted `allowed_roles`, `issuers`, or `auth_methods` means that dimension is unconstrained beyond `enabled`.

`allowed_roles` matching is exact-string and case-sensitive, consistent with role matching elsewhere in the RBAC system. If your identity provider's role claims don't match your policy file's casing exactly (e.g. an IdP emitting `Admin` against a policy file expecting `admin`), the mismatch will silently deny access rather than error — double-check casing when a tool call is unexpectedly rejected by role policy.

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
        "connection_id": "billing-api",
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
