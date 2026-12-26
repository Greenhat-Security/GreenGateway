# Run it in staging

One page for the first weeks of a gateway: what to watch, which alerts to set, what a `503` means, and how to get back in. It assumes one gateway, set up as in [Protect your API](protect-an-api.md).

Start in shadow mode, so the policy blocks nothing while you learn what your callers do. When **Logs** shows no surprising `authz.would_deny` events, [turn on enforcement](protect-an-api.md#6-turn-on-enforcement).

## Three addresses to know

None of them needs a sign-in, so keep them off the public internet.

| Address | Answers | Use it for |
| --- | --- | --- |
| `/livez` | `200` while the process runs | Restarting a stuck container |
| `/readyz` | `200` when the gateway can serve, or `503` with a reason | Load balancers. [What each reason means](deployment/operational-alerts.md#readiness-diagnosis) |
| `/metrics` | Prometheus metrics | Alerts and dashboards |

A pool without a [`health_check`](reference/upstream-routes.md) doesn't count toward `/readyz`. Its API can be down while the gateway says it is ready.

## The five alerts that matter

The [sample rules](deployment/alerts/greengateway.rules.yml) have 30 alerts. Send these five to a person first:

| Alert | What it tells you | First step |
| --- | --- | --- |
| `GreenGatewayMetricsTargetDown` | The gateway doesn't answer Prometheus | `docker compose logs gateway` |
| `GreenGatewayNotReady` | The gateway runs, but refuses traffic | Read the reason at `/readyz` |
| `GreenGatewayServerErrors` | More than 5% of answers are server errors | [Is it the API or the gateway?](deployment/operational-alerts.md#not-ready-and-server-errors) |
| `GreenGatewayAuditDurabilityRefusals` | Requests get `503` because they can't be recorded | [See below](#a-503-with-audit-unavailable) |
| `GreenGatewayAuditLoss` | Audit events were lost | Note the time, then fix the storage. [What to do](deployment/operational-alerts.md#audit-delivery) |

On 2.0.0-rc.3, `GreenGatewayNotReady` and `GreenGatewayServerErrors` never fire, because it lacks their metrics. Check `/readyz` from outside there.

To set them up:

1. Copy three files into your Prometheus configuration folder: [the rules](deployment/alerts/greengateway.rules.yml), [the list of gateways you expect](deployment/alerts/targets.example.rules.yml) and [the scrape example](deployment/alerts/prometheus.example.yml).
2. In the scrape example, replace `127.0.0.1:8080` with your gateway's address.
3. In Alertmanager, send the five names above to whoever is on call.

The first alert needs the list of expected gateways, so that a gateway that disappears still raises it.

## A `503` with `audit unavailable`

The gateway records each decision before it acts on it. If the record can't be stored within 5 seconds, it refuses the request:

```json
{"error":"audit unavailable","reason":"audit_unavailable"}
```

- **The request never reached your API.** The caller can retry safely.
- **`/readyz` still says `200`.** Only the alert tells you.
- **The usual causes** are a full disk, a slow disk, or a `state` folder that user 10001 can't write to.
- **It recovers by itself** when the storage works again. Nothing has to be restarted.

[`AUDIT_DURABILITY=best_effort`](configuration.md#audit_durability) lets requests through without a record. Decide who may choose that before you need it.

## Get back in

| What happened | What to do |
| --- | --- |
| A policy change blocks callers, and you can sign in | Open **History** and roll back |
| A policy change locked every administrator out | On the host, correct `state/policy.json` and save it. The gateway reads it again within seconds, without a restart |
| Your correction seems to do nothing | The file isn't valid, so the old policy stays. `docker compose logs gateway` shows `policy.file_reload_failed` and why |
| The gateway doesn't start after a settings change | `docker compose logs gateway` lists every setting it refused |

The admin UI refuses a change that would leave no administrator. Editing the file has no such check, so whoever can write to `state` controls the gateway.

[Recovery and lockout](deployment/recovery-and-lockout.md) covers clusters, bundles and restoring a backup.

## Try these before production

Do each one once, in staging, with the person who will be on call:

- [ ] Stop your API. Watch what callers get, and which alert arrives.
- [ ] Stop the gateway. `GreenGatewayMetricsTargetDown` arrives after about 2 minutes.
- [ ] Take the `*` permission from the `admin` role in `state/policy.json`, see that you are locked out, and get back in.
- [ ] Restore a [backup](protect-an-api.md#back-it-up) on another machine.
- [ ] [Upgrade](upgrade.md) from one version to the next, and roll back.

Then work through the [security guide's checklist](security-guide.md#before-you-rely-on-it).
