# The admin API

Status: alpha. The admin API is what the admin UI and `ggctl` use. This page says how to call it. The reference, with every route, permission, body and status, is an OpenAPI 3.1 document.

## The reference

```sh
curl -H "Authorization: Bearer $TOKEN" https://gateway.example.test/v1/admin/openapi.json
```

`GET /v1{ADMIN_PREFIX}/openapi.json` (`admin:config:read`) returns one document for the gateway you ask, with its own `ADMIN_PREFIX` in the paths and every schema inside it. It describes the API and nothing about the deployment. Each operation names the permission it needs as `x-greengateway-permission`.

It is built from three documents in the repository: [the admin API](openapi/admin.v1alpha1.openapi.json), [Connections, secrets and tools](openapi/admin-connections.v1.openapi.json) and [MCP client templates](openapi/admin-mcp-client-configs.v1alpha1.openapi.json). Tests hold them to the gateway: a route without an entry, an entry without a route, or an answer its schema does not describe fails the build.

## Where it is

Routes are under `/v1` and [`ADMIN_PREFIX`](configuration.md#admin_prefix) (default `/admin`). With [`ADMIN_LISTEN_ADDR`](configuration.md#admin_listen_addr) set they are served on that listener only.

## Signing in and permissions

Send a bearer token from a configured identity provider or a [service token](configuration.md#service_token_sqlite_path), or use the browser session of the admin UI. A session's changes also need the CSRF cookie and header; a bearer token's do not.

Each route needs its own permission, which a role in the policy grants. Under a default-deny policy the request must also match a route rule. The gateway checks both, and a `403` changes nothing.

| Permission | Allows |
| --- | --- |
| `admin:config:read` | Reading where the configuration comes from, its revisions and the setup status, and this API's reference |
| `admin:config:validate` | Checking a bundle; with `admin:config:read`, comparing and planning |
| `admin:config:write` | Accepting risks, recording a revision, rolling back. Also needs every permission the change itself needs |
| `admin:config:export` | Exporting the configuration; also needs `admin:policy:read` and `admin:tools:read` |
| `admin:diagnostics:run` | Running connection checks |
| `admin:mcp:clients:read` | Reading MCP client templates |

The permissions of the other routes are in the reference.

## Changing something safely

- **`If-Match`.** A route that changes something others may be changing takes the `ETag` you last read. `412` means it has changed since: read it again and decide again. `428` means the header is missing.
- **`Idempotency-Key`.** Send one with a request you may have to repeat. The same key with the same request returns the first result and changes nothing more. The same key with another request is `409`.
- **A lost answer.** If the connection fails after you sent a change, do not assume either way. Repeat it with the same key, or read the state. `GET /v1{ADMIN_PREFIX}/config/operations/{key}` says what a configuration change with that key recorded.

| Status | Means |
| --- | --- |
| `400` | The request is malformed |
| `401`, `403` | Not signed in, or without the permission |
| `404` | No such thing, or the API needs a policy and none is configured |
| `409` | Not possible in the current state. `reason` says why |
| `412`, `428` | The precondition is stale, or missing |
| `413`, `415` | The body is too large, or of the wrong type |
| `422` | Understood, and not valid |
| `429` | Too many requests. Wait for the seconds in `Retry-After`, which is sent after 2.0.0-rc.3 |
| `503` | Something the gateway needs is unavailable. For a configuration change nothing was recorded, unless the body says otherwise |

A refusal is `{"error": "..."}`. Where one status has several causes, such as `409`, it also has a `reason`. Decide by the status and `reason`, which is stable. `error` is for people and can change.

A `401`, or a `403` from the policy, is only `{"error": "unauthorized"}` or `{"error": "forbidden"}`, for the admin API and for your own APIs alike. The caller is not told which rule refused it. The audit log is: look up the response's `X-Request-Id` under **Logs**. One `403` does say why, `"reason": "unsafe_path"`, because the path itself is at fault.

## Compatibility

The admin API is alpha: a minor release can change it, and the [changelog](../CHANGELOG.md) says so. `ggctl` asks the gateway [what it supports](ggctl.md#version-handshake) before it changes anything and refuses a gateway it does not understand. A client of your own can do the same with `GET /v1{ADMIN_PREFIX}/config/capabilities`.
