# Audit log and SIEM

GreenGateway records every request, every decision and every administrative change as one JSON object. This page shows what an event looks like, how to get events out, and what to alert on.

## One event

A request the policy refused, as `authz.denied`:

```json
{
  "event_id": "755ac77c-5818-4d18-9a85-e5f3fdb9215a",
  "event_type": "authz.denied",
  "timestamp": "2026-12-25T03:57:33.155488068Z",
  "schema_version": "0.2.0",
  "request_id": "fe46ef64-685d-421e-9dae-89ca6e57cb39",
  "source_ip": "203.0.113.7",
  "actor": {
    "user_id": "54fc0d84-290b-41c6-a53b-a3b5002e31a0",
    "issuer": "https://idp.example.com",
    "email": "bob@example.com",
    "roles": ["auditor"],
    "auth_mode": "bearer_token"
  },
  "payload": {
    "method": "GET",
    "path": "/orders/1",
    "path_prefix": "/orders",
    "permission": "orders:read",
    "reason": "missing_permission"
  }
}
```

| Field | Use it to |
| --- | --- |
| `event_id` | Remove duplicates |
| `event_type` | Filter. See the [catalog](#event-catalog) |
| `request_id` | Join the events of one request. The caller sees it as `X-Request-Id` |
| `actor` | Identify the caller. Use `issuer` and `user_id` together. It is `null` when nobody was authenticated |
| `payload` | See what happened. Its fields depend on the event type |

The envelope has a [JSON schema](schemas/audit_event.v0.schema.json). For the fields inside `payload`, see [what each event contains](reference/audit-events.md).

**Request IDs.** After 2.0.0-rc.3, the gateway makes a new ID for every request, whatever the caller sends. If the caller sent its own `X-Request-Id`, that value is on the request's `http.request_observed` event as `client_request_id`. Search for it in **Logs** with **Caller's request ID**. A caller can send any value, so it proves nothing about who called.

> **On 2.0.0-rc.3 and earlier, a caller can choose the request ID.** The gateway keeps the `X-Request-Id` a caller sends, so two requests can share one. Use `event_id` to tell events apart. If a proxy of yours sits in front, have it replace the header.

## Get events out

| Way | Good for | How |
| --- | --- | --- |
| **File** | A log collector on the same host | Set [`AUDIT_LOG_FILE`](configuration.md#audit_log_file). One event per line, and nothing else in the file |
| **Standard output** | Containers | Always on. The gateway's own text log shares it, so keep the lines that start with `{"event_id"` |
| **API** | Scheduled pulls, investigations | `GET /v1/admin/audit` |
| **Live stream** | Dashboards | `GET /v1/admin/events/stream`, as server-sent events |
| **Admin UI** | People | **Logs**, then **Export** as JSON Lines or CSV, up to 20,000 events at a time |

Tool arguments are not recorded, with [one exception](mcp-for-agents.md#what-agents-can-and-cannot-see). There is no built-in syslog, webhook or OpenTelemetry output for audit events. Use the file or standard output with your collector.

After 2.0.0-rc.3, **Logs** explains each event in a sentence above its JSON, and keeps the applied filters in the page address, so you can share a search as a link. It also counts the refusals in the events it has loaded, ranks the callers, addresses and paths refused most, and can show one row per request.

### With a collector

For example, [Vector](https://vector.dev) with the file:

```toml
[sources.greengateway]
type = "file"
include = ["/var/log/greengateway/audit.jsonl"]

[transforms.parsed]
type = "remap"
inputs = ["greengateway"]
source = ". = parse_json!(string!(.message))"
```

The gateway creates the file so that only its own user can read it. If the collector runs as another user, create the file first with the access it needs. Rotate it with your usual tool in copy-and-truncate mode, because the gateway keeps the file open.

### With the API

```sh
curl -H "Authorization: Bearer $TOKEN" \
  'https://gateway.example.com/v1/admin/audit?event_type=authz.denied&from=2026-12-25T00:00:00Z&limit=500'
```

Filters are `from`, `to`, `event_type`, `actor`, `path`, `status`, `reason` and `request_id`. All match exactly. After 2.0.0-rc.3 there is also `method`, in capitals; a `path` ending in `*` matches everything under it, such as `/orders/*`; `client_request_id` finds a request by the ID its caller sent; and a parameter the gateway does not know gets `400`. In 2.0.0-rc.3 a misspelled filter is ignored, so check the names. Events come newest first. For the next page, send the `next_cursor` of the answer as `before_id`, with the same filters.

The caller needs `admin:audit:read`, or `admin:audit:stream` for the stream. Give the collector a role of its own with nothing else.

## Event catalog

These are the events most teams use. [What each event contains](reference/audit-events.md) lists their fields.

| Event | Recorded when |
| --- | --- |
| `http.request_observed` | A request ends. Has the status, latency, decision and upstream |
| `auth.success`, `auth.failure` | A credential is accepted or refused. `reason` says why |
| `authz.allowed`, `authz.denied` | The policy decides |
| `authz.would_deny` | Shadow mode or a shadow rule matched a request it would have refused. The request goes through, unless another part of the policy refuses it, and then `authz.denied` follows |
| `tool.invoke_start`, `tool.invoke_success`, `tool.invoke_failure` | An MCP tool runs |
| `tool.invoke_rejected` | A tool call is refused |
| `policy.changed` | A new policy is live. Names who changed it |
| `policy.file_reloaded`, `policy.file_reload_failed` | The policy file was edited on the host |
| `policy.approval_requested`, `policy.approval_approved`, `policy.approval_rejected`, `policy.approval_withdrawn` | A change waits for a second person, and the outcome |
| `service_token.changed` | A service token is issued, rotated or revoked |
| `connection.changed`, `connection.secret_changed` | An upstream or its credential changes |
| `tool_registry.changed` | The published tools change |
| `admin_login.transaction`, `admin_session.ended` | Someone signs in to the admin UI, or their sessions are ended |
| `signal.opened` | The gateway notices something unusual, such as a new endpoint or a jump in errors. On the live stream only |
| `config.activated`, `config.rolled_back` | A new configuration takes effect |
| `gateway.startup`, `gateway.shutdown_completed` | The gateway starts or stops |

## What to alert on

| Alert | Rule |
| --- | --- |
| Token guessing | Many `auth.failure` events from one `source_ip` |
| An agent out of bounds | Any `tool.invoke_rejected` for a production agent |
| A caller over its limit | After 2.0.0-rc.3: many `http.request_observed` events with `policy_reason` `rate_limited` from one `source_ip` |
| Probing | Many `authz.denied` events for one `actor` on different paths |
| Access was widened | After 2.0.0-rc.3: `policy.changed` or `policy.file_reloaded` where `changes.access_changes` is not empty. [What the codes mean](reference/audit-events.md#what-a-policy-change-did) |
| Policy changed outside the admin UI | Any `policy.file_reloaded` |
| Unexpected administration | `policy.changed`, `service_token.changed` or `connection.changed` outside your change window |
| Lost events | The metric `audit_events_dropped_total` rises |

[Prometheus alert rules and first response](deployment/operational-alerts.md) cover the gateway's own health.

## How complete is it?

- **Sign-in and policy decisions are stored before the request goes on.** If they can't be stored, the request is refused with `503`. This is [`AUDIT_DURABILITY=required`](configuration.md#audit_durability), the default.
- **Other events are written just after.** That includes the final `http.request_observed` and the tool events. A crash can lose the newest ones.
- **The log is not tamper-evident unless you turn that on.** Whoever controls the host can change it. Ship it to a system they don't control, and on a single gateway see [Tamper-evident audit log](#tamper-evident-audit-log).
- **Nothing is deleted by default.** Set [`AUDIT_SQLITE_RETENTION_DAYS`](configuration.md#audit_sqlite_retention_days), or [`AUDIT_POSTGRES_RETENTION_DAYS`](configuration.md#audit_postgres_retention_days) in a cluster.
- **It holds personal data:** names, email addresses and IP addresses. It holds no tokens, passwords, request bodies or tool arguments.

## Tamper-evident audit log

Off by default, and for a single gateway only (`STORAGE_MODE=standalone` with [`AUDIT_SQLITE_PATH`](configuration.md#audit_sqlite_path)). A cluster refuses the setting; ship a cluster's log to a system the database's administrators don't control.

Set [`AUDIT_CHAIN_KEY_FILE`](configuration.md#audit_chain_key_file) to a file of 32 to 4096 random bytes that only the gateway's account can read:

```sh
head -c 48 /dev/urandom > /etc/greengateway/audit-chain.key
chmod 600 /etc/greengateway/audit-chain.key
```

From the next start, every event the gateway writes gets an entry in a chain kept beside it. Each entry is a keyed hash (HMAC-SHA256) over the event and the entry before it. Changing or deleting an event, inserting one, or cutting entries out breaks the chain.

**Check it** with **Logs > Check the log for tampering**, or:

```sh
curl -sS -H "Authorization: Bearer $TOKEN" https://gateway.example.com/v1/admin/audit/integrity
```

The answer says how many events were checked and, when the check fails, the first entry that does not match and why. It needs `admin:audit:read`. The metric `greengateway_audit_chain_verified` is `1` after a check that passed and `0` after one that failed.

What it does and does not show:

- **It shows a change made without the key**, for example by someone who can write the database file but not read the key. Keep the key away from the database file and its backups.
- **It does not stop someone who holds the key.** They can rewrite the log and the chain together. Only shipping events to another system covers that.
- **Events written before you turned it on are not covered.** The check counts them separately.
- **Retention still works.** The gateway removes whole old stretches of the chain and records, under the key, where the chain now starts.
- **Losing or replacing the key** makes every earlier entry fail the check. Move the old database file aside and start a new one when you change the key.

