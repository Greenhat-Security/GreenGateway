# Operational alerts: acceptance and remaining proof

For contributors. Operators need only [the alert guide](../deployment/operational-alerts.md).

## Remaining operational proof

The pack does not yet cover every security-signal category in #440:

| Category | Current disposition |
| --- | --- |
| Egress denials | No dedicated bounded egress-policy denial counter. Use existing restricted audit evidence for investigation; client-cache or transport failure counters are not denial counts. A safe metric and workload-based informational trend remain follow-up work. |
| Authentication and authorization denials | No dedicated bounded denial counter for a complete trend. Audit outcomes remain the investigation source; denial volume alone does not establish an availability incident. Metric design and informational thresholds remain deferred. |
| Authentication/JWKS dependency availability | No dedicated bounded availability counter for the complete dependency path. Define an appropriate signal separately; do not infer identity-provider health from unrelated errors or expose issuer URLs in labels. |
| Rate-limit denials | `greengateway_rate_limit_shared_decisions_total` exists in cluster mode, with bounded `lane` labels and `outcome` values `allowed`, `denied`, `unavailable`. It covers shared-authority decisions, not every local rejection or standalone traffic. Informational denial-trend thresholds require a workload baseline and are deferred; `unavailable` is an authority failure, distinct from a deliberate denial. |
| Authority-change evidence outside the cluster journal | Every shipped evidence producer that can refuse a change has a refusal signal; see [the producer table](../deployment/operational-alerts.md#evidence-producers-and-their-refusal-signals). Policy, tools and catalog evidence (migration 23) is still neither journaled nor delivered, and standalone mode has no journal or dispatcher, so its SQLite token, Connection and local-secret evidence is never delivered: those rows are read from the files. No authority-evidence durability mode makes an event sink mandatory yet ([issue #425](https://github.com/Greenhat-Security/GreenGateway/issues/425)). Delivery of that evidence has no signal because there is no delivery. The rules prove expression behaviour on synthetic series, not that a downstream system received the events. |

The disposable incident rehearsal for #440 is described in
[the security incident runbook](../deployment/incident-rehearsal.md#what-the-release-gate-rehearses):
the `ha_security_two_replica` release-gate leg withdraws identities, rotates a
Connection's secret reference, checks revision convergence and the audit
evidence for secret material, and replaces a replica, on every pull request.
That rehearsal remains separate from the target-platform production exercise in
[issue #389](https://github.com/Greenhat-Security/GreenGateway/issues/389),
which must prove real alert delivery to the assigned responder and measure
detection, notification, acknowledgement and recovery times; the
[qualification kit's alert drill](../deployment/qualification.md#8-alert-delivery) records
routing and rule timing for that exercise. Neither passing
`promtool` fixtures nor a disposable local rehearsal completes those operational
recovery objectives.

Durable loss records across restarts, independently observable background-task
freshness, and complete readiness reason metrics also require separate signal
design. Until they exist, use retained evidence and external readiness monitoring
for those gaps. Do not infer such signals from unrelated counters or put raw
dependency errors into labels.

## Issue #440 acceptance

Where each acceptance item of [issue #440](https://github.com/Greenhat-Security/GreenGateway/issues/440)
stands in this repository. "Met" means the checked-in rules, fixtures, tests and
runbooks do what the item asks; it never means a notification reached a responder.

| Acceptance item | Status and evidence |
| --- | --- |
| Rule tests prove firing, recovery, startup/drain handling and missing-target/no-data behavior; quiet failures are not healthy zeros | Met for the shipped rules. `scripts/alert_rules.py` refuses an alert without both a firing and a non-firing assertion, and the [fixtures](../deployment/alerts/greengateway.test.yml) cover holds, recovery, counter resets, startup and drain allowances, refusals that are not suppressed while draining, failed and missing targets, a missing job or inventory, each missing mandatory gauge and an unobserved journal. Every counter a single-event rule reads is seeded at `0`, so the first event after a start pages. The counter limits in [Signal contract](../deployment/operational-alerts.md#signal-contract) still apply: an event before the first scrape, or a process that exits before its last scrape, can escape a counter rule. |
| No speculative metric names; each rule links to an existing or newly implemented, tested signal | Met. `scripts/test_alert_rules.py` fails when a rule selects a name the runtime registry does not declare, or when a single-event rule reads a counter the recorder does not seed; `single_event_alert_counters_are_exported_at_zero_right_after_install` pins the seeded series in each mode, and the producers' own tests count each refusal exactly once (the PostgreSQL evidence tests for every evidence table and the journal, the admin session tests for every refused grant, withdrawal and prune step, the SQLite token, Connection and local-secret evidence tests, the required-durability request test for `reason="timeout"`). |
| Users, hostnames, credentials, provider locators and request IDs never become labels or public drill artifacts | Met for the shipped metrics and the gate's rehearsal. Every HA metric label comes from a fixed vocabulary, which `the_ha_metric_registry_never_labels_by_a_caller_influenced_value` enforces; every rule reduces to `job`, `instance` and `deployment_mode`, and the fixtures assert exactly those labels. The [rehearsal](../deployment/incident-rehearsal.md#5-collect-the-evidence-sanitized) keeps them out of incident evidence and its gate leg scans the audit evidence for secret material. |
| The drill states that revocation recalls nothing already admitted, and a hard stop is a controlled drain plus upstream credential or network revocation | Met: [what a withdrawal does not do](../deployment/incident-rehearsal.md#what-a-withdrawal-does-not-do) and [the security incident runbook](../deployment/operational-alerts.md#security-incident). |
| Rollback preserves current revocations and authority revisions; a stale security database is not a safe rollback | Met: [the rollback boundary](../deployment/rollback-boundary.md), [Cluster authority](../deployment/operational-alerts.md#cluster-authority) and the rehearsal's own statement that a stale security database is not a rollback. |
| Local fixtures validate rule and runbook mechanics; #389 still requires real delivery and measured RTO/RPO | Met as a boundary. Nothing here claims delivery or recovery times; [issue #389](https://github.com/Greenhat-Security/GreenGateway/issues/389) remains open for them. |
| Unsupported attestation and durable-event steps stay gated until their implementation issues land | Met. The rehearsal says digest, provenance and SBOM verification are not exercised by the gate and points to the release runbook; [Artifact verification failure](../deployment/operational-alerts.md#artifact-verification-failure) is a release-system signal, not a gateway metric; and every evidence producer either pages on a refused change or is listed below with the reason it has nothing to page on. |

PR 4's durable-event signals are shipped for what #425 has landed: refused
authority changes (journal capacity and evidence writes, including admin session,
policy, tools, catalog and standalone SQLite evidence), journal capacity, delivery
lag and dispatcher failures, and requests refused under `AUDIT_DURABILITY=required`.
