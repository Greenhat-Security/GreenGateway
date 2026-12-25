# Watching configuration changes

Status: alpha (issue #242). What a gateway records and reports about its own configuration: audit events, status and metrics, what to alert on, and what none of them ever holds.

## Audit events

They go where every [audit event](configuration.md#audit_sqlite_path) goes, with the signed-in actor, client address and request ID where there was a request.

| Event | When | Payload |
| --- | --- | --- |
| `config.activated` | The gateway starts from a bundle or a ledger revision, or a change takes effect while it runs | Source mode, document version, source and semantic digest; in ledger mode the revision; for a change its parent, changed sections and risk codes |
| `config.revision_staged` | A planned change was recorded for the next start | Revision, parent, plan, document version, changed sections, risk codes, whether a restart is pending |
| `config.rolled_back` | An earlier revision's content was recorded again | The same, and the revision it returns to |
| `config.exported` | Before an export is returned. If it cannot be stored, nothing is returned | Source mode, revision, a digest of the exported manifest, how many files and placeholders |
| `config.restore_detected` | The first start after `ggctl backup restore` | The restore's ID and time, and which stores were restored |
| `diagnostic.run` | Before a connection check sends anything. If it cannot be stored, nothing is sent | How many targets |

A policy or tools change also records its own event, such as `policy.changed`. In environment mode there is no `config.activated`.

**A refused change records no configuration event.** The request itself is in the audit trail like any other, with its path, status and actor. A gateway that refuses to start says why on standard error.

`ggctl` works on files offline and never writes to a gateway's audit trail. What `ggctl ledger seed` and `ggctl ledger rollback` did is in the ledger, recorded as `ggctl-ledger`, and the next start records `config.activated`.

In ledger mode the ledger is itself the record of every change: who, when, what kind, which risks were accepted and which revision came before, in a chain [`ggctl ledger verify`](ggctl.md#ledger-verify) checks.

## Status

`GET /v1{ADMIN_PREFIX}/config`, [`ggctl status`](ggctl.md#status-and-history) and the [Setup Center](setup-center.md) show the source mode, the digests of what is served, the newest and active revisions, whether a restart is pending, whether the mounted bundle has changed, and what supplied each setting ([details](reference/configuration-api.md#configuration-state)). They need `admin:config:read`.

The public probes (`/livez`, `/startupz`, `/readyz`) say nothing about configuration. A changed bundle or a pending restart does not make a gateway unready.

## Metrics

| Metric | Labels | Meaning |
| --- | --- | --- |
| `greengateway_config_bundle_drift` | `reason`: `changed`, `unreadable` | `1` while the mounted bundle is not the one being served. Bundle mode only |
| `greengateway_config_restart_pending` | | `1` while the newest ledger revision waits for a restart. Ledger mode only |
| `greengateway_config_ledger_healthy` | | `1` while the ledger can be read. Ledger mode only |
| `greengateway_config_ledger_revisions` | | How many revisions the ledger holds, of [at most 1,024](configuration-ledger.md#a-full-ledger). Ledger mode only |
| `greengateway_config_changes_total` | `operation`: `apply`, `rollback`; `result`: `recorded`, `refused`, `failed` | Requests to record a planned change |
| `greengateway_config_diagnostics_total` | `check`; `status`: `pass`, `fail`, `skipped` | Connection checks run on request |

The gauges are refreshed once a minute. When the ledger cannot be read, `greengateway_config_restart_pending` and `greengateway_config_ledger_revisions` keep their last value. The counters start when the first such request arrives, count from the start of the process, and do not include edits made through the policy and tools routes. No label holds a revision, digest, path, address, target or actor.

## What to alert on

These are starting points; the [shipped rules](deployment/operational-alerts.md) do not include them.

```yaml
- alert: GreenGatewayConfigLedgerUnreadable
  expr: greengateway_config_ledger_healthy == 0
  for: 5m
- alert: GreenGatewayMountedBundleUnreadable
  expr: greengateway_config_bundle_drift{reason="unreadable"} == 1
  for: 10m
- alert: GreenGatewayConfigNotServed
  expr: greengateway_config_restart_pending == 1 or greengateway_config_bundle_drift{reason="changed"} == 1
  for: 1h
- alert: GreenGatewayConfigLedgerFilling
  expr: greengateway_config_ledger_revisions > 800
- alert: GreenGatewayConfigChangeFailed
  expr: increase(greengateway_config_changes_total{result="failed"}[15m]) > 0
```

The first two matter before the next restart: a gateway that cannot read its ledger or its bundle keeps serving, and will not start again. For the third, choose a time longer than your rollouts take. For the fourth, [start a fresh ledger](configuration-ledger.md#a-full-ledger) at a time that suits you.

## What is never recorded

No event, status answer or metric described here holds:

- a setting's value, or the content of a document;
- a secret, encrypted or not, a digest of one, or the name of a secret alias;
- a token, cookie, certificate, key or key ID;
- a host path, connection string, address or DNS answer;
- the text of an error from a library.

They hold names of settings and sections, stable codes, counts, opaque IDs, and digests of whole documents. A digest identifies a document to someone who already has it. Exports are described [separately](moving-to-a-bundle.md#export-and-import-rules).

Tests plant marked values in configurations and search the answers, events and messages for them.
