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

**Request IDs.** The gateway makes a new ID for every request, whatever the caller sends. If the caller sent its own `X-Request-Id`, that value is on the request's `http.request_observed` event as `client_request_id`. Search for it in **Logs** with **Caller's request ID**. A caller can send any value, so it proves nothing about who called.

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

**Logs** explains each event in a sentence above its JSON, and keeps the applied filters in the page address, so you can share a search as a link. It can also show one row per request.

Above the events, **Logs** counts the refusals and ranks the callers, addresses and paths refused most. It starts with the events on the page. **Count every matching record** reads up to 20,000 events that match your filters, and the heading always says which of the two you see.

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

| Filter | Matches |
| --- | --- |
| `from`, `to` | A time range |
| `event_type`, `actor`, `status` | Exactly this value |
| `method` | An HTTP method, in capitals |
| `path` | This path, or everything under it when it ends in `*`, such as `/orders/*` |
| `reason` | A reason code, such as `missing_permission`. It takes only lowercase letters, digits and `_`. The [reasons in words](reference/audit-events.md#sign-in) of a failed sign-in can't be searched here. Filter by `event_type=auth.failure` and read them in the events |
| `request_id`, `client_request_id` | The gateway's ID of a request, or the ID its caller sent |
| `source_ip` | One whole client address, not a range |

A parameter the gateway does not know gets `400`. Version 2.0.0-rc.3 ignores it instead, so check the names there. Events come newest first. For the next page, send the `next_cursor` of the answer as `before_id`, with the same filters.

The caller needs `admin:audit:read`, or `admin:audit:stream` for the stream. Give the collector a role of its own with nothing else.

## Event catalog

These are the events most teams use. See also [every event](reference/audit-events.md#every-event) and [the fields of each](reference/audit-events.md).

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

On 2.0.0-rc.3, three of these never fire, because it does not write what they look for: a caller over its limit, access was widened, and the stored log was changed.

| Alert | Rule |
| --- | --- |
| Token guessing | Many `auth.failure` events from one `source_ip` |
| An agent out of bounds | Any `tool.invoke_rejected` for a production agent |
| A caller over its limit | Many `http.request_observed` events with `policy_reason` `rate_limited` from one `source_ip` |
| Probing | Many `authz.denied` events for one `actor` on different paths |
| Access was widened | `policy.changed` or `policy.file_reloaded` where `changes.access_changes` is not empty. [What the codes mean](reference/audit-events.md#what-a-policy-change-did) |
| The stored log was changed | Any `audit.integrity_failed`. It is written only when someone runs the [check](#tamper-evident-audit-log) |
| Policy changed outside the admin UI | Any `policy.file_reloaded` |
| Unexpected administration | `policy.changed`, `service_token.changed` or `connection.changed` outside your change window |
| Lost events | The metric `audit_events_dropped_total` rises |

[Prometheus alert rules and first response](deployment/operational-alerts.md) cover the gateway's own health.

## How complete is it?

- **Sign-in and policy decisions are stored before the request goes on.** If they can't be stored, the request is refused with `503`. This is [`AUDIT_DURABILITY=required`](configuration.md#audit_durability), the default.
- **Other events are written just after.** That includes the final `http.request_observed` and the tool events. A crash can lose the newest ones.
- **Whoever controls the host can change the log.** Ship it to a system they don't control. A single gateway can also [show that its log was changed](#tamper-evident-audit-log).
- **Nothing is deleted by default.** Set [`AUDIT_SQLITE_RETENTION_DAYS`](configuration.md#audit_sqlite_retention_days), or [`AUDIT_POSTGRES_RETENTION_DAYS`](configuration.md#audit_postgres_retention_days) in a cluster.
- **It holds personal data:** names, email addresses and IP addresses. It holds no tokens, passwords, request bodies or tool arguments.

## Tamper-evident audit log

A single gateway can show whether its stored log was changed. It is off by default, and needs 2.0.0-rc.4 or later: 2.0.0-rc.3 ignores the setting without a word. A cluster doesn't have it yet, and refuses the setting.

It works by chaining: each stored event gets a code made with a secret key from the event and the code before it. Without the key, nobody can change, remove or insert an event and keep the codes right.

1. **Make a key** that only the gateway's account can read. In the published image that account has the ID 10001:

   ```sh
   head -c 48 /dev/urandom > audit-chain.key
   chmod 600 audit-chain.key
   sudo chown 10001 audit-chain.key
   ```

2. **Set** [`AUDIT_CHAIN_KEY_FILE`](configuration.md#audit_chain_key_file) to its path, next to [`AUDIT_SQLITE_PATH`](configuration.md#audit_sqlite_path), and restart. Only events from then on are covered.
3. **Check** with **Logs**, **Check the log for tampering**, or with the API. Both need `admin:audit:read`:

   ```sh
   curl -sS -H "Authorization: Bearer $TOKEN" https://gateway.example.com/v1/admin/audit/integrity
   ```

   ```json
   {
     "enabled": true, "verified": true, "events_checked": 1204, "events_before_chain": 0,
     "pruned_through": 0, "head": { "sequence": 1204, "mac": "5f3c..." }
   }
   ```

4. **Save the answer somewhere else** regularly, such as in your log system, and compare it with the one before. Someone who changes the file while the gateway is stopped can leave a log that passes the check but is shorter or no longer covered. Look into it if:

   - `head.sequence` is lower than last time, which means that the log was cut short or replaced by an older copy; or
   - `events_before_chain` is higher than last time. Those events are not covered, and their number should only fall.

The check reads every covered event, so it takes longer as the log grows. Nothing runs it for you, so call the API on a schedule. A failed check writes `audit.integrity_failed` to the audit log, and the metric `greengateway_audit_chain_verified` holds the last result, `1` or `0`.

If the check fails, `first_failure` names the first place that doesn't match:

| `kind` | What happened |
|---|---|
| `event_altered` | The event was changed after it was stored |
| `event_missing` | The event was removed |
| `event_outside_chain` | An event was stored without the key: inserted by someone, or written while the setting was off |
| `sequence_gap` | Entries were cut out |
| `link_broken` | Entries were changed or moved, or the key is not the one they were made with |
| `anchor_invalid` | The record of where retention stopped was not made with this key |

### If the check fails

The gateway keeps serving and keeps recording, but a chain that is broken stays broken. Every later check fails at the same place. To get a clean log again without losing the evidence:

1. **Save the answer of the check,** with the time. It names the event.
2. **Rule out a mistake.** Was the key file replaced, or the setting off for a while? The table above tells these apart.
3. **Compare with your copy.** Look up the `event_id` in the system you ship events to. The difference is what was changed.
4. **Start a new log.** Stop the gateway, move the database aside and start it again. The same key can stay, unless someone else may have read it:

   ```sh
   docker compose stop gateway
   sudo mkdir state/evidence
   sudo mv state/audit.sqlite* state/evidence/
   docker compose up -d gateway
   ```

5. **Check again.** It should say `"verified": true`. The old events are no longer in **Logs**, so keep the folder and its key as evidence.

Then find out who could write to the file. Someone who can do that can also change the policy.

If callers get `503` with `audit_unavailable`, the gateway can't write to its log at all. That is another problem: see [what to check](staging.md#a-503-with-audit-unavailable). After you copied or edited the file, check first that it still belongs to the gateway's user.

### Before you rely on it

- **Keep the key away from the log and its backups.** Someone with both can rewrite the log so that the check passes. Only a copy in another system covers that.
- **Don't turn it off for a while.** Events stored without the key in between make the check fail with `event_outside_chain`.
- **Don't replace the key on an existing log.** Every earlier entry would fail. Stop the gateway, move the database file away together with its old key, and start with a new file.
- **[Retention](configuration.md#audit_sqlite_retention_days) still works.** `pruned_through` is the last entry it removed.
