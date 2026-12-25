# Production qualification kit

Repository tests and local rehearsals show how a GreenGateway build behaves on
disposable infrastructure. They cannot show that a deployment meets its
objectives on the platform it will actually run on. [Issue #389](https://github.com/Greenhat-Security/GreenGateway/issues/389)
lists the checks that must pass on the target before rollout. This kit is the
procedure and tooling for running them on any conformant Kubernetes cluster
(EKS, GKE, AKS, k3s and others alike) and recording the results without
recording secrets.

**The kit does not qualify anything by itself, and nothing in this repository
records a qualification result.** The required CI checks exercise the kit only
with fixtures, loopback servers and the shipped example manifests. A manual
[reference run](#reference-run) runs part of it on a throwaway kind cluster;
that shows the kit works, and qualifies no platform. A drill counts when it has
run in your environment, against your identity provider, CNI, database
platform, alerting and SLOs, and its record says it passed.

## What you need

| Tool | Used for |
| --- | --- |
| `kubectl` with a context for the target cluster | every Kubernetes read; the probe Jobs of the NetworkPolicy drill; your own fault and upgrade commands |
| Python, the version in `build-tools.json` | `scripts/qualification.py` (standard library only) |
| Node, the version in `build-tools.json` | the load run (`scripts/run-load-suite.mjs` and `scripts/proxy-load.mjs`) |
| `psql`, or your platform's query console | the audit-marker query of the recovery drills |
| Your database platform's own tooling | failover, backup and point-in-time restore; the kit never drives them itself |
| Access to Alertmanager's v2 API | the alert-delivery drill |

The kit uses only the Kubernetes API, so no cloud CLI is assumed. It reads
cluster state and creates nothing but the short-lived probe Jobs of the
NetworkPolicy drill, which it deletes again. Faults, failovers, restores and
upgrades happen only through a command you pass after `--`, or by hand.

| File | What it is |
| --- | --- |
| `scripts/qualification.py` | the drill CLI: `deploy`, `netpol`, `observe`, `reconcile`, `alert` and `evidence` |
| `scripts/run-load-suite.mjs` | with `--profile`, the representative load and SLO run; without it, the unchanged development suite |
| `docs/deployment/qualification/netpol-cases.example.json` | NetworkPolicy probe cases matching the shipped example policy |
| `docs/deployment/qualification/load-profile.example.json` | a load profile shape; its targets are placeholders, not SLOs |
| `docs/deployment/qualification/evidence-template.json` | the evidence record to copy, fill in and check |

## Ground rules

- **Run the drills on the target platform before rollout**: a qualification
  environment built from the same manifests, identity configuration, CNI,
  database platform and monitoring as production, or production itself before
  it carries traffic. Record which one in the evidence. The project's own
  [reference run](#reference-run) is not such an environment and is labelled
  `reference` in its evidence.
- **Use a dedicated, short-lived drill identity.** The load and observer drills
  send real authenticated requests. Issue a caller credential for the drills
  only, hand it over in `GREENGATEWAY_BEARER_TOKEN`, and withdraw it afterwards
  (see [the security incident runbook](incident-rehearsal.md) for withdrawing a
  JWT or service token). The kit never takes a token as an argument and never
  writes one. It refuses to send a token over plain HTTP to a non-loopback
  host; use HTTPS or a `kubectl port-forward`, or pass `--allow-plain-http`
  only inside a reviewed private network.
- **Records hold identifiers, not secrets.** Each command writes JSON under
  `artifacts/qualification/<run-id>/` (git-ignored; `--output-dir` to change).
  A record holds digests, check names, counts, timestamps and durations. Every
  record `scripts/qualification.py` writes is scanned first, for private keys,
  JWT-shaped values, URLs with user information, PostgreSQL connection strings,
  credential assignments, bearer values, common cloud and SaaS keys,
  high-entropy strings and keys that name a secret, and is refused if anything
  matches. The load run's summary is built from an allowlist of fields instead,
  and the final evidence check scans every listed record again. Secrets are
  never read, and no environment value is copied into a record.
- **Exit status is the verdict.** `0` passed (or, for a pure measurement,
  measured), `1` failed or inconclusive, `2` invalid input or environment:
  nothing was decided. An inconclusive probe never counts as a pass.
- **Tell the affected owners first.** Load reaches real upstreams, failovers
  page database on-call, and the alert drill pages a responder.

## 0. Open the evidence record

Copy `docs/deployment/qualification/evidence-template.json` beside the drill
records, outside the repository if it will hold environment names. Fill in
`environment`, `release` and `slo_source` (where the agreed SLOs, RTO and RPO
are written down). Before anything else, verify the release itself as
[the release guide](../RELEASING.md#verifying-image-provenance-and-retrieving-the-sbom)
describes: resolve the approved tag to its OCI index digest, run
`python scripts/image_evidence.py verify`, and record the verification output's
file name as `release.provenance_record`. Every later drill takes that digest.

Each drill below fills one entry of `drills`. A drill's `status` is `not_run`,
`passed`, `failed` or `waived`; `passed` needs `completed_at`, at least one
record file and every `measured` value; `waived` needs notes saying why and who
accepted it.

## 1. Deploy verification

Check what will be applied before applying it, then check what runs.

```sh
kubectl kustomize deploy/kubernetes > rendered.yaml   # or your overlay
python scripts/qualification.py deploy --manifest rendered.yaml \
  --expected-digest sha256:<verified-index-digest> \
  --repository ghcr.io/greenhat-security/greengateway

python scripts/qualification.py deploy --namespace <namespace> \
  --expected-digest sha256:<verified-index-digest> \
  --repository ghcr.io/greenhat-security/greengateway --min-replicas 2
```

The checks, each recorded by name:

| Area | Required (failing any fails the drill) |
| --- | --- |
| Identity | the gateway container's image is pinned by digest, the digest and repository are the verified ones, every live pod's spec keeps that digest (no admission webhook rewrote it), and every pod's runtime `imageID` reports an accepted digest |
| Hardening | `runAsNonRoot` with a non-root user, `allowPrivilegeEscalation: false`, not privileged, read-only root filesystem, all capabilities dropped and none added, no service-account token mounted, no host namespaces, no `hostPath` volume |
| Lifecycle | startup, liveness and readiness probes on `/startupz`, `/livez` and `/readyz` |
| Management separation | `ADMIN_LISTEN_ADDR` is set where it can be verified without reading a Secret, listens on loopback (or, with `--admin-exposure cluster` for the [management overlay](../../deploy/kubernetes-management), on its own address with ingress to it restricted to named peers), and the data Service does not reach the admin port |
| Network boundary | NetworkPolicies select the pods for ingress and egress, none of them allows every peer on every port, and no egress rule beyond DNS allows any destination |
| Rollout (live only) | the rollout completed, the live pod count matches the replicas, every pod is Ready, and the replica count meets `--min-replicas` |

Advisory findings (seccomp profile, resource limits, the image user,
`linux/amd64` node selection, a non-`ClusterIP` data Service, container
restarts, ingress rules open to any source) are recorded but do not fail the
drill. Some runtimes report a platform manifest or configuration digest as
`imageID` instead of the index digest; pass the digests recorded in the
release's `subjects.json` with `--runtime-digest`. Static checks read policy
objects, not enforcement; enforcement is the next drill. Run
[the pool-sizing check](pool-sizing.md#checking-a-deployment-before-rollout)
against the same rendered manifests for cluster mode.

## 2. NetworkPolicy enforcement

A NetworkPolicy object proves nothing until the CNI enforces it. The `netpol`
drill starts one short-lived Job per case. The Job's pod carries the case's
labels in the case's namespace, so the same policies select it as would select
the workload it imitates, and it tries one TCP connection (`nc -z`) or one DNS
lookup. The pod:

- is never Ready (its readiness probe always fails), so no Service routes
  traffic to a probe that borrows the gateway's labels, and it is owned by its
  Job, so no ReplicaSet adopts it;
- runs as a non-root user with no service-account token, no privilege
  escalation, a read-only root filesystem and every capability dropped, which
  passes the Pod Security `restricted` profile;
- is deleted with its Job as soon as the case finishes, and every Job of the
  run is deleted again at the end, by the `greengateway-qualification-run` label.

Write the cases for your environment, starting from
`docs/deployment/qualification/netpol-cases.example.json`, which matches the
shipped example policy. Replace the placeholder upstream with the real IdP and
JWKS host, upstream APIs, the database, the secret store, node-local DNS if you
use it, and the destinations that must stay unreachable (the Kubernetes API,
other namespaces, the cloud instance metadata endpoint, the public internet).
For the management overlay, add an allow case from a pod labelled
`greengateway-admin-client: "true"` in a namespace labelled
`greengateway-management: "true"` to port 9090 of the management Service, and
deny cases without those labels.

**A denial counts only with a control.** A probe that cannot connect looks the
same whether a policy dropped it or the target name was wrong. So each deny case
names a `control`: an allow case to the same host and port, which must connect
in the same run. If the control fails, the denial is inconclusive. Where no
allowed path to the target exists anywhere (instance metadata on a platform
that does not serve it, for example), the case states `unattributed_reason`
instead, and the record lists it under `unattributed_denials` for review. At
least one allow case is required.

```sh
python scripts/qualification.py netpol --cases cases.json --plan   # review the Jobs; nothing is applied
python scripts/qualification.py netpol --cases cases.json --context <context>
```

The drill needs permission to create, read and delete Jobs and to read pods in
each probe namespace, and a probe image pinned by digest that the cluster can
pull (mirror it if nodes cannot reach Docker Hub). The default commands suit
BusyBox; set `commands` in the cases file for another image. While a probe that
imitates the gateway runs, a PodDisruptionBudget or autoscaler that selects the
same labels counts one extra, never-ready pod for a few seconds. NetworkPolicy
is layer 3 and 4: the drill tests reachability, not TLS identity or HTTP paths,
and a standard policy cannot select external destinations by hostname (see
[the Kubernetes deployment notes](../../deploy/kubernetes/README.md)).

## 3. Representative load and SLO

Run a load profile that represents production traffic against the real
deployment, with SLO targets taken from your agreed objectives.

```sh
node scripts/run-load-suite.mjs --profile profile.json --validate-only   # no traffic
GREENGATEWAY_BASE_URL=https://gateway.example.test \
GREENGATEWAY_BEARER_TOKEN="$(cat /path/to/drill-token)" \
  node scripts/run-load-suite.mjs --profile profile.json
```

A profile names one route, its method and body size, the statuses that count
as served, an optional warm-up, and scenarios. Each scenario either carries an
`slo` (a p95 or p99 latency target and a maximum error rate, optionally p50 and
a minimum throughput) or is `observe_only`, for a saturation ramp that records
where latency bends without claiming a target. A profile with no SLO at all is
refused, as are unknown keys. Each scenario runs `scripts/proxy-load.mjs` with
`--exact-path`, so the route is sent exactly as written, without the
development upstream's query. The error rate counts client errors and
unexpected statuses over completed requests.

The run writes each scenario's `proxy-load` report and an `slo-summary.json`
under `artifacts/qualification/`. The summary records the profile's SHA-256,
the transport, the path without its query, and each scenario's measurements and
verdict; it holds no URL or token. The per-scenario reports name the target
URL, so share the summary. Exit status `0` means every SLO scenario met its
targets.

The example profile's numbers are placeholders. During the run, watch
saturation where it happens: the gateway pods' CPU and memory, and
`greengateway_inflight_requests`, `greengateway_database_pool_waiting`,
`greengateway_database_pool_timeouts_total` and
`greengateway_audit_queue_depth` per replica (see
[operational alerts](operational-alerts.md#signal-contract)). Set
`gateway_metrics: true` only when the base URL reaches one replica's data
listener directly; through a load balancer the metric deltas mix processes.
Rate limits stay on: give the drill identity the limits a representative caller
has, or run several identities, rather than relaxing them. One `proxy-load`
process has its own ceiling; check the generator host's CPU, and run it close
to where real clients connect from.

## 4. Replica loss

The observer drill is the same for every disruption: it samples pod readiness
and runtime digests through the Kubernetes API, sends one audited request per
interval to a protected route, injects the fault (the command after `--`, or
`--manual-fault` and Enter), and waits until both signals have been healthy for
`--stable-seconds` after the last unhealthy sample.

```sh
GREENGATEWAY_PROBE_URL=https://gateway.example.test/<audited-route> \
GREENGATEWAY_BEARER_TOKEN="$(cat /path/to/drill-token)" \
  python scripts/qualification.py observe --drill replica-loss --namespace <namespace> \
  -- kubectl --namespace <namespace> delete pod <one-gateway-pod>
```

It refuses to inject anything if the baseline (`--baseline-seconds`, default
60) was not healthy. The record holds the fault time, detection and recovery
seconds (`rto_seconds`), the longest traffic outage, the status mix before,
during and after, readiness and restart counts, and every request marker. The
drill fails if the fault command did not exit `0`, if recovery did not happen
within `--timeout-seconds`, or if `401` or `403` responses appeared after the
fault: a replica that cannot check answers `503`, never denies. The resolution
is the larger of `--interval` and `--cluster-interval`.

## 5. Database failover (cluster mode)

Rehearse a failover of the writable primary the way your platform performs it,
following [the failover runbook](failover.md#database-primary-failure). The
command is your platform's, for example `aws rds failover-db-cluster` (Aurora),
`aws rds reboot-db-instance --force-failover` (RDS Multi-AZ),
`gcloud sql instances failover`, `az postgres flexible-server restart --failover Forced`,
`kubectl cnpg promote` (CloudNativePG) or `patronictl failover`. Check the exact
form in your platform's documentation.

```sh
python scripts/qualification.py observe --drill db-failover --namespace <namespace> \
  --expect-disruption --stable-seconds 120 --timeout-seconds 1800 \
  -- <your platform's failover command>
```

`--expect-disruption` keeps the drill from declaring recovery before the
failover has visibly happened; choose `--stable-seconds` longer than the
platform's own failover time. While the primary is unavailable every replica
should answer `503` and `/readyz` should report `storage_unavailable`.

**Recovery point.** Every probe request carries an `x-request-id` marker
(`<run-id>-<sequence>`), and the gateway keeps it on the request's audit event
as `client_request_id`. Confirm once, before the drill, that your ingress passes a client
`x-request-id` through unchanged. After recovery, wait until
`greengateway_audit_queue_depth` is back to zero on every replica, run the
`audit-markers.sql` the observer wrote against the new primary with a read-only
or the migration role, and reconcile:

```sh
psql -At -f artifacts/qualification/<run-id>/audit-markers.sql > recorded.txt
python scripts/qualification.py reconcile \
  --observation artifacts/qualification/<run-id>/observe-db-failover.json \
  --recorded recorded.txt --rpo-target-seconds <agreed RPO>
```

`rpo_seconds` is the window of requests that were acknowledged before the fault
but whose audit events did not survive it, to the probe interval's resolution.
The audit log stands in for the database here because every authoritative write
goes to the same primary; it is not a proof for every table. `during_outage`
counts markers sent while the deployment was disrupted and how many of them the
database holds: the input to the decision in section 9. After the drill, run the
five checks in [backup and recovery](backup-and-recovery.md#verify-the-restore-before-you-point-anything-at-it)
against the promoted primary and record that they passed.

## 6. Backup and point-in-time restore

Follow [the restore drill](backup-and-recovery.md#restore-drills): restore into
an isolated scratch database under the backup's own `DEPLOYMENT_ID`, with
separate credentials and network rules, and never point a scratch replica at
the production database.

1. **Mark a window.** Against the source deployment, run
   `observe --drill pitr-markers --duration-seconds 900` (no fault). Choose a
   recovery target time inside the window and write it down in UTC.
2. **Restore and time it.** Run your platform's restore-to-timestamp into the
   scratch environment. To time it from start to a serving replica, wrap the
   restore, the five verification checks and the start of one scratch replica
   in a script and run it under the observer, pointed at the scratch deployment:
   `observe --drill pitr-restore --namespace <scratch> --baseline-seconds 0 --replicas 1 -- ./restore-to-target.sh`.
   Its `rto_seconds` is the restore duration. Otherwise, record the start and
   ready times from the platform's own log.
3. **Verify** with the five checks in
   [backup and recovery](backup-and-recovery.md#verify-the-restore-before-you-point-anything-at-it)
   and record the result as `restore_checks_passed`.
4. **Reconcile against the target** with the marker query from step 1, run
   against the scratch database:
   `reconcile --observation <pitr-markers record> --recorded recorded.txt --cutoff <target time> --rpo-target-seconds <agreed RPO>`.
   Choose a target between a successful probe acknowledged before it and a
   successful probe sent after it. The command refuses a target outside that
   window. To pass, at least one pre-target acknowledged marker must survive.
   Its most recent acknowledgement must be within the agreed RPO
   (`recovery_point_gap_seconds`), and any missing acknowledged markers must
   also fall within that RPO. The observer records probe times to milliseconds.
   A restored marker sent in the target's millisecond or later counts toward
   `restored_past_target` and fails the drill because its write cannot be
   shown to precede the target. Space the probes closely enough to measure
   the agreed gap.
5. **Destroy** the scratch environment and record that you did.

## 7. Upgrade

Qualify the exact pair of releases you will run, by the procedure that pair
allows ([the supported upgrade matrix](postgres.md#the-supported-matrix) says
which, and [Upgrading a cluster](postgres.md#upgrading-a-cluster) has both
Kubernetes procedures); do not infer mixed-version or zero-downtime support
from another pair.

- **Is there a schema change?** If the newer release's changelog says
  *Coordinated upgrade required*, or its schema contract differs from the
  running one ([schema migrations](postgres.md#schema-migrations)), the only
  supported procedure is coordinated: drain and stop the old fleet, run
  `gateway migrate up`, start the new fleet. Put those steps in a script and run
  it under the observer with `--expect-digest <new digest>`; its `rto_seconds`
  is the unavailable window, which is expected to be greater than zero.
- **No schema change, and the document, feature and configuration contracts
  agree?** A rolling update may be rehearsed:
  `observe --drill upgrade --expect-digest <new digest> -- kubectl --namespace <namespace> set image deployment/greengateway gateway=<repository>@<new digest>`.
  A changed static configuration stalls a readiness-gated rollout by design
  ([failover](failover.md#gateway-replica-failure)); that stall is a finding to
  record, not something to work around.

Run the deploy verification against the new digest afterwards. Back up before
every `migrate up` and read [the rollback boundary](rollback-boundary.md) before
the drill: there is no schema downgrade, and a backup is not permission to
rewind security state.

## 8. Alert delivery

Validated rules are not delivered alerts. Prove both halves.

**Routing.** Post a synthetic `GreenGatewayQualificationDrill` alert carrying
the rules' `owner` and `severity` labels, and require that Alertmanager routes
it to the receiver that should page:

```sh
ALERTMANAGER_URL=https://alertmanager.example.test \
  python scripts/qualification.py alert --synthetic --severity critical \
  --expect-receiver <receiver-name>
```

`ALERTMANAGER_BEARER_TOKEN` supplies a bearer credential where Alertmanager
requires one. The alert resolves itself after `--hold-minutes`.

**A real rule, end to end.** In the qualification environment, cause a real
condition and wait for the real rule, for example a missing scrape target
against the reviewed target inventory:

```sh
python scripts/qualification.py alert --expect GreenGatewayMetricsTargetDown --wait-resolved \
  -- kubectl --namespace <namespace> scale deployment/greengateway --replicas=1
```

Restore the replica count once the alert is seen. A rule alert carries no
per-run label, so the drill first requires that no alert with that name and
`--match-label` values is active, silenced and inhibited ones included. If one
is, it refuses without running the fault command: an alert still active from
an earlier incident or drill would otherwise be reported as this fault's. Wait
for it to resolve, or narrow `--match-label`. The drill also fails if the rule's
own `startsAt` is more than 2 seconds before the fault time (or, without a fault
command, before that check), so keep this host's clock synchronised with
Prometheus. The record holds the fault time, the rule's own `startsAt`, when
the alert was seen active, its receivers and whether it resolved. **Delivery to
a person is proved only by the paging system's own record**: copy its
notification and acknowledgement times into the record's `notified_at` and
`acknowledged_at` and the evidence's `alert_delivery.measured`. See
[operational alerts](operational-alerts.md) for the rules and their owners.

**The real-rule drill needs targets with stable names.** The example above
relies on a reviewed target inventory like
`docs/deployment/alerts/targets.example.rules.yml`: one
`greengateway_monitoring:target_expected` record per replica, under an opaque
`instance` that stays when its target leaves service discovery. A Deployment
cannot keep such names. Its pods get new names and addresses on every start, so
`instance` cannot be relabelled to a value that survives a restart, an inventory
written from today's pods is wrong after the next rollout, and a scaled-away pod
simply leaves discovery, so `up` never reads 0 for it. Drill
`GreenGatewayMetricsTargetDown` only where each replica keeps its identity:
StatefulSet ordinals, one Deployment per replica, or static targets. The
[reference run](#reference-run) runs a Deployment, so it routes only a
synthetic alert.

## 9. Audit delivery during a sustained database outage

What the gateway does with its audit records while their store fails depends on
[`AUDIT_DURABILITY`](../configuration.md#audit_durability):

- **`required`, the default.** An authentication or authorization decision is
  acted on only once its audit record has committed. When the record cannot
  commit (the store refuses or fails the write, the audit writer's queue is full
  or closed, or the commit does not finish within `AUDIT_DURABILITY_TIMEOUT_MS`),
  the request is answered `503 audit_unavailable` before any upstream, tool or
  handler work, and `greengateway_audit_durability_refusals_total{reason}`
  counts it by `admission`, `store` or `timeout`. Recovery needs no restart.
- **`best_effort`, the explicit opt-out.** Decisions are queued and acted on at
  once; a record the store later loses is only counted.
- **In both modes,** the records written after a decision is acted on (the
  request's observation, upstream and egress events, tool, lifecycle,
  admin-plane and discovery events) and the decisions the MCP tool runtime and
  the admin handlers take later keep bounded asynchronous delivery: they wait in
  a queue of fixed capacity (`greengateway_audit_queue_capacity`) and are
  counted on `audit_events_dropped_total{reason}` when they are lost.

So the modes differ when the audit store alone fails while the rest of the
database works: `required` refuses what it cannot record, and `best_effort`
serves it unrecorded. During an outage of a cluster-mode primary, in both
modes, readiness fails with `storage_unavailable`, so the Service stops sending
requests to the replicas, and the few that still reach one are refused; what
is lost then are the records written after a decision. In reference runs
48406599713 and 48581084317 ([audit outage counts](#audit-outage-counts-audit-outage)),
of the 303 or 304 probe markers sent during each 300-second primary outage,
301 to 303 failed to connect and 1 or 2 were answered `503`.

Whether that meets your requirements is a decision for the audit or security
owner, not a test result. Supply it with counts per replica, under the mode you
will run: the increase of `greengateway_audit_durability_refusals_total` and
`audit_events_dropped_total` over each fault, read from each replica's
`/metrics`, and how many probe markers were served without an audit row. The
failover drill's `during_outage` counts are one input; the
[reference run](#reference-run)'s `audit-outage` drill shows how to gather the
rest. If your requirements concern longer outages, observe a separate run
(`--manual-fault`) while the qualification database stays unavailable for the
duration you must tolerate. Record the decision and the deciding role in
`audit_outage_decision`.

## 10. Check and sign off

```sh
python scripts/qualification.py evidence evidence.json --records-dir artifacts/qualification
```

The check refuses secret-shaped content in the evidence and in every record it
lists, record paths that are absolute or climb out of the records directory, a
`passed` drill without its measurements or records, a waiver without notes, and
a sign-off while any drill is neither `passed` nor `waived` or while the
environment, release digest or SLO source is missing. Keep the evidence and the
records in your restricted evidence store. A sanitized summary of which drills
passed, with their measured times, is what belongs in a release record or issue.

## Reference run

REFERENCE ONLY - NOT HA, NOT FOR PRODUCTION. The project runs part of this kit
itself, on a throwaway one-node kind cluster on a GitHub-hosted runner, so that
the kit is known to work end to end (#389). The manual workflow
`.github/workflows/qualification-reference.yml` creates the cluster and runs
`scripts/qualification_reference.py`, which deploys a promoted release in
cluster mode from `deploy/qualification-reference/` with credentials generated
for the run, the reference policy `docs/deployment/qualification/reference/policy.json`
and the cases `docs/deployment/qualification/reference/netpol-cases.json`.
Its evidence is labelled `reference` and is never signed off.

The reference cluster's network plugin is Calico, not kind's default kindnet.
In run 47451886218 kindnet blocked every ingress denial but let both egress
denials connect: a new pod that the egress policies already selected was not
covered by them when it started. Kubernetes requires the opposite (a new pod
affected by a NetworkPolicy is isolated before it starts), so the reference
cluster uses Calico, installed by the workflow from its pinned release manifest
with every image the manifest names pinned by digest; before anything is
applied, kubectl's own parse of the pinned manifest (a client dry run) must
name only those pins and hold only objects of the eight kinds that manifest is
known to hold, so an admission webhook configuration, or any other kind of
object that manifest does not hold, stops the run until someone has reviewed
what that kind does and added it to the script's list. The workflow also sets
the Calico CNI
plugin's `policy_setup_timeout_seconds` to 10: Calico documents that its CNI
plugin then holds a new pod's containers until the pod's policy is programmed,
or for at most 10 seconds, and reference run 47561157255 passed every case with
it. The setting relies on Felix's `endpointStatusPathPrefix`, which defaults to
`/var/run/calico` and which the manifest leaves at that default; a Felix
configuration that changes it would leave the setting without effect. The
reference cases keep the kit's single attempt at pod start; no wait is added to
them or to the probe.

Part 1 runs the drills `release` (section 0), `bootstrap`, `deploy-static` and
`deploy-live` (section 1, `deploy_verification`), `netpol` (section 2,
`network_policy`) and `replica-loss` (section 4, `replica_loss`). Part 2 adds
`db-failover` (section 5, `database_failover`), `pitr` (section 6,
`backup_pitr`) and `upgrade` (section 7, `upgrade`), described
[below](#database-failover-db-failover), [after it](#point-in-time-restore-pitr)
and [after that](#upgrade-upgrade). `upgrade` runs only when a promoted
predecessor release is given; without one, its evidence entry stays `not_run`
and says why. Part 3 adds `load` (section 3, `load_slo`), described
[below](#load-load), and `alert` (section 8, `alert_delivery`) and
`audit-outage` (section 9, `audit_outage_decision`), described
[below](#alert-routing-alert); each Part 3 drill runs only when it is named.

- **A reference run proves:** that these drills run end to end on one
  conformant cluster, that one promoted, provenance-verified release deploys in
  cluster mode (two replicas, verified-TLS PostgreSQL, a JWKS issuer, a test
  upstream, the admin listener on its own port) and passes them, and that the
  evidence format works.
- **It does not prove:** capacity; production SLOs; the behaviour of any
  CNI other than Calico, or of any cloud or managed database; automatic
  database HA; an external secret store (Kubernetes Secrets are not one); real
  identity provider behaviour such as key rotation or an outage; an ingress
  controller, TLS on the data path or the `x-request-id` passthrough the
  recovery-point marker relies on; multi-node scheduling or anti-affinity;
  paging delivery to a person; FQDN or layer-7 policy; the shipped 443-only
  egress rule. Each operator still runs the kit on their own platform before
  rollout.

To dispatch a run, pick a commit on `main` whose CI push run succeeded,
including its `Promote checked image` job, within the last 90 days (the image
evidence artifact's retention). Resolve the promoted image's index digest:

```sh
docker buildx imagetools inspect ghcr.io/greenhat-security/greengateway:<source-sha>
gh workflow run qualification-reference.yml --repo Greenhat-Security/GreenGateway --ref main \
  -f release-digest=sha256:<index-digest> -f source-sha=<source-sha> -f source-ref=refs/heads/main
```

The optional `drills` input takes reference drill names separated by spaces;
empty runs the six of Part 1, `db-failover` and `pitr`, and `upgrade` too when
a predecessor is given; Part 3's run only when named. The optional
`upgrade-from-digest`, `upgrade-from-sha` and `upgrade-from-ref` inputs name a
promoted predecessor release for the upgrade drill: a digest and a commit
together or neither, validated like the release's, and the workflow then finds
and downloads that predecessor's image evidence the same way, and the drill
verifies the predecessor against its signed attestations before it deploys it
([the pair](#upgrade-upgrade) the reference run uses). Naming `upgrade` without
them is refused. The workflow validates every input before using it, finds that
CI run, downloads its `image-evidence-<source-sha>` artifact and verifies the
release against its signed attestations with the job's own read-only token. It
uploads one artifact, `qualification-reference-evidence-<run-id>`, holding only
`evidence.json` and, when the `load` drill ran, its `slo-summary.json`, kept for
7 days, and only after `qualification.py evidence --records-dir` has accepted
the evidence and scanned the summary as one of its records. The raw drill
records, the generated credentials and the drill tokens never leave the runner.
The Node.js of `.node-version`, set up by the shared build-tools action, runs
the load suite. On failure the job log shows pod status and events, and the
container logs of an allowlist of workloads chosen by label: the gateway, its
`greengateway-migrate` and `greengateway-import` Jobs (the gateway binary,
which redacts DSNs), the JWKS issuer, the upstream and the deny target, and in
`gg-ref-monitoring` Prometheus, Alertmanager and the alert receiver stub. The
PostgreSQL servers and the role and grant Jobs are never in it, because a
failed statement can carry a generated password into their logs.
When the `db-failover` drill's check Job
fails, the driver prints its containers' states and the last lines of the
gateway binary's log itself, before it deletes the Job. When the `pitr` drill
fails after its restore began, the driver prints the scratch namespace's pods
and events, one line per container (state, reason, exit code, restarts), which
of a fixed list of recovery phrases the scratch PostgreSQL's log holds, never a
line of that log, and the last lines of the scratch gateway binary's log,
before it deletes the namespace. When the `upgrade` drill fails after its
scratch namespace was created, the driver prints that namespace's pods and
events, one line per container and the last lines of the gateway binary's log
in its gateway and Jobs, never a line of PostgreSQL's or psql's log, before it
deletes the namespace. When an observation with a baseline (`db-failover`,
`pitr`'s marker window, `upgrade`, each of `audit-outage`'s four) aborts
because its baseline was not healthy, the driver prints one line from the kit's
record: how many of the baseline's traffic samples failed, with which status
codes or error classes and where, or, when every one succeeded, that a cluster
sample was the unhealthy one, which the record does not keep.

Before the drills, the workflow waits, each with a 300-second limit, for the
`calico-node` DaemonSet, the node, `calico-kube-controllers` and CoreDNS, and
checks that Calico's one IP pool is the pod range of
`docs/deployment/qualification/reference/kind-config.yaml` (Calico takes it
from kubeadm's configuration). If any of that fails, the job log shows the
node, the `kube-system` pods and their events. The run is also the check of
Calico: the `netpol` drill fails and says so when a denial is not enforced, and
the evidence records the CNI found (`calico-node` and its image's tag). The runner's
ingress ipBlock is the whole kind Docker network, which also holds the cluster
node's own address, so it admits more than the runner alone; the runner path is
proved only when `replica-loss` passed in the same run, and the evidence notes
say so. The evidence notes also record the commit and ref of the kit that ran
(the job's own `GITHUB_SHA` and `GITHUB_REF`), so a run dispatched from a branch
other than `main` can be told apart.

On a cluster you supply instead, run the driver yourself. `plan` prints every
drill's commands and contacts nothing; `run` needs `--context`,
`--release-digest`, `--repository`, `--source-sha`, `--source-ref` and
`--evidence-dir`, an authenticated `gh` (or `--trusted-root` with `--gh`),
`kubectl`, `openssl` and Python, and `--runner-cidr` when `docker network
inspect kind` does not describe where the probes come from. Without a loopback
probe URL it needs TLS or `--allow-plain-http`, which the evidence notes. Its
exit status is the kit's: `0` passed, `1` a drill failed or was skipped, `2`
invalid input or environment (that drill is recorded as inconclusive and the
later drills are skipped). It refuses a `--runner-cidr` that overlaps the pod or
Service range of `docs/deployment/qualification/reference/kind-config.yaml`;
on your own cluster, also keep it clear of your cluster's pod and Service
ranges. `--upgrade-from-digest`, `--upgrade-from-sha`, `--upgrade-from-ref` and
`--upgrade-from-evidence-dir` name the upgrade drill's predecessor, all four or
none. The `pitr` drill probes its scratch gateway at
`http://127.0.0.1:30081/readyz`, NodePort 30081, and the `upgrade` drill its
own at `http://127.0.0.1:30082/reference/probe`, NodePort 30082, which the kind
configuration maps to loopback beside 30080; on a cluster you supply, those
addresses must reach them.

Bootstrap and the `upgrade` drill start PostgreSQL servers that the image
initialises itself: the reference primary and the upgrade drill's scratch
server. On its first start the image runs a temporary server on the pod's
socket only and then restarts into the real one, so the pod can be Ready, and a
check over the socket pass, before the real server is up; in reference run
48577060297 the upgrade drill's roles step met that restart (`kubectl exec`
exited 2, psql's code for a failed connection). After the rollout both
therefore wait, every 2 s for at most 120 s, until the server accepts a TLS
connection over TCP inside its pod, verified (`sslmode=verify-full`) against the
run's CA for the name its clients dial, which the temporary server never does,
and reports the same postmaster start time in two reads 3 s apart; the step's
line says how long that took. The `pitr` drill's scratch server and the
reference standby start from a copied data directory, so the image never
initialises them. The upgrade drill also tries its roles transaction again when
psql's connection fails (exit 2), at most five attempts 2 s apart, with a line
each time; an SQL error is never retried.

### Database failover (`db-failover`)

A scripted promotion on one node, not automatic high availability. The drill
finds the current primary through the selector of the Service
`gg-ref-postgres`, never by a fixed name, refuses unless the other PostgreSQL
StatefulSet is a standby streaming from it, and records the five counts of
restore check 5 as the migration role. Then, as the command after `--` of
`qualification.py observe --drill db-failover --expect-disruption --interval 1.0
--request-timeout 5.0` (the kit's defaults for both, given explicitly because
the hold below is derived from them), the driver's internal `failover`
sub-command:

1. scales the primary's StatefulSet to 0 replicas and waits until its pod is
   gone, at most 120 s: the fence;
2. holds that fenced state for 7 s, during which no PostgreSQL serves the
   Service `gg-ref-postgres`, and then checks that no pod of the old primary
   has come back: the hold;
3. promotes the standby with `SELECT pg_promote(true, 60)`;
4. runs restore checks 2 to 5 of
   [backup and recovery](backup-and-recovery.md#verify-the-restore-before-you-point-anything-at-it)
   on the promoted server, inside its pod, before anything can reach it;
5. repoints the Service with a JSON patch that first tests the selector's
   current value, and waits until the Service serves the promoted pod alone.

The hold makes the disruption observable; it is not part of a promotion. The
observer requires a disruption, and a probe that needs the database while it is
away waits for a connection, up to the gateway's `DATABASE_CONNECT_TIMEOUT_MS`
and `DATABASE_ACQUIRE_TIMEOUT_MS` (5 s each in `20-gateway-config.yaml`), and is
answered once the database is back if that comes first. Without the hold, the
outage (the fence wait, the promotion, the checks and the repoint, about 3 s)
was about as long as that wait: in reference run 48577060297 every probe sent
into it waited and succeeded, the observer saw no failed sample, and the drill
failed with "no disruption and recovery within --timeout-seconds", where four
earlier runs of the same release had each seen the outage about 1 s after the
fault and recovery about 2 s after it. The observer sends a probe every second,
or as soon as the one before ends if that is later, and gives up on a probe
after its 5 s request timeout, so a hold of that timeout plus two intervals
lets a probe sent into the outage end inside it, as a failure, with one
interval to spare.

It never scales a StatefulSet up: a promotion that reports nothing may still
complete, and a restarted old primary would be a second writable one. A
failure after the fence leaves the reference deployment down for the rest of
the run. The gateways reconnect through the same Service name with verified
TLS, because the standby serves the same certificate, whose names include
`gg-ref-postgres`. After the observer has seen the outage and 60 s of stable
recovery, the driver checks that the old primary is at 0 replicas with no pod
and that the Service selects the promoted standby, reads the probe markers
from the promoted primary as the migration role until two reads 10 s apart
agree, runs `qualification.py reconcile --rpo-target-seconds 5`, and runs
restore check 1, `gateway migrate check` as the migration role, as the Job of
`deploy/qualification-reference/db-failover/40-migrate-check.yaml`, which it
deletes pass or fail. The same file's NetworkPolicy, applied before the Job,
lets the Job's pod, which holds the migration DSN, reach only DNS and the
reference PostgreSQL on 5432; it stays after the Job is deleted and selects no
other pod. psql runs inside the PostgreSQL pods, over their sockets
as the image's `postgres` user, so the drill uses no database password. Every
step prints one line saying what it did, and the last line gives the measured
times against the reference targets.

`rto_seconds` is the kit's: it runs from the start of the failover command
until the probes and the gateway pods were first healthy again after their last
unhealthy sample. It therefore includes the command's preconditions, the fence
and the wait for the old pod to go, the 7 s hold, the promotion, restore checks
2 to 5, the repoint and the gateways' reconnection and readiness: it times this
scripted procedure with its deliberate hold, not how fast a promotion can be.
The kit dates each probe by when it was sent, so a probe sent during the outage
that the gateway answered once the database was back counts from its sending,
and `rto_seconds` can be shorter than the failover command itself. The
evidence notes give the failover command's duration beside it and say what
`rto_seconds` includes; the kit is unchanged.

- **The reference drill proves:** on the reference cluster, a fenced, scripted
  promotion of a streaming standby with checks before the repoint; that the
  gateways serve again through the repointed Service with
  `DATABASE_TLS_MODE=verify`; the outage's recovery time (`rto_seconds`) and
  recovery point (`rpo_seconds`) against the reference targets below; and how
  many probe markers sent during the outage the promoted primary holds
  (`audit_markers_missing_during_outage`, an input to section 9).
- **It does not prove:** automatic failover, or any platform's own failover
  command; fencing other than scaling a StatefulSet to 0 on one node; zero data
  loss in general (one run, asynchronous replication, the old primary stopped
  by Kubernetes); any managed database's behaviour; how fast a promotion alone
  is, since `rto_seconds` includes the 7 s hold; how the gateways ride out an
  outage shorter than their own database wait, which the hold rules out; that
  the replicas' audit queues were empty when the markers were read, since two
  equal reads 10 s apart stand in for section 5's
  `greengateway_audit_queue_depth`; restore check 1 before the repoint, since
  its DSN names the Service, so it runs once the gateways have reconnected
  while checks 2 to 5 run before.

The evidence notes of `database_failover` say only what that run's records
show: the fence, the hold, the promotion, the checks, the repoint and the
disruption each appear only when their step passed.

Each Part 2 observation uses its own run ID, the run's ID plus a suffix
(`-failover` here, `-pitr-markers` and `-pitr-restore` for `pitr`, `-upgrade`
for `upgrade`), because the marker query selects request IDs by prefix;
`replica-loss` keeps the bare run ID and is never reconciled. A Part 2 drill
therefore needs a run ID of at most 35 characters, and `bootstrap`, with
`release`, in the same run, because its drill token is signed with the key that
run's bootstrap published. A selected drill it builds on that did not pass
skips it.

### Point-in-time restore (`pitr`)

A restore of the reference cluster's own PostgreSQL to a point in time, in the
scratch namespace `gg-ref-pitr`, not a managed database's restore. It runs with
or without `db-failover` before it in the same run: it backs up whichever
StatefulSet the selector of the Service `gg-ref-postgres` selects, which after
a failover is the promoted standby, on the next timeline; a selected
`db-failover` that did not pass skips it. The driver:

1. takes a base backup of that primary inside its pod with `pg_basebackup
   --wal-method=stream`, over the pod's socket as `postgres` (the primary's
   `pg_hba.conf` has a `local replication postgres peer` line for it), into a
   directory beside the data directory, and removes the backup's
   `postgresql.auto.conf`, which after a failover holds the clone's replication
   connection settings;
2. copies the backup to the runner's private work directory with `kubectl cp`;
3. marks a window with `qualification.py observe --drill pitr-markers
   --baseline-seconds 30 --duration-seconds 90`, without a fault, and chooses
   the recovery target midway between the acknowledgement of one served probe
   and the sending of the next, the middle such pair, to the millisecond;
4. closes the WAL segment with `pg_switch_wal()` and waits, at most 120 s,
   until `pg_stat_archiver` reports that segment archived;
5. records the five counts of restore check 5 on the source, after the target;
6. copies through the runner the archived segments of the backup's timeline
   from its start to that segment, each checked to be the server's whole
   `wal_segment_size`, and every timeline history file (after a failover, the
   one a restore needs to follow the promotion), never a later segment;
7. runs its internal `restore` sub-command as the command after `--` of
   `qualification.py observe --drill pitr-restore --anonymous
   --baseline-seconds 0 --replicas 1`, which probes the scratch gateway's
   `/readyz` through NodePort 30081. The sub-command applies
   `deploy/qualification-reference/pitr/`: the namespace (Pod Security
   `restricted`) with default-deny NetworkPolicies, Secrets of its own (a
   scratch CA and server certificate, new DSNs, a new rate-limit key) created
   from stdin, and the scratch PostgreSQL, whose restore init container waits
   for the copy, checks it with `pg_verifybackup` and writes `restore_command`,
   `recovery_target_time`, `recovery_target_timeline = 'current'` (the timeline
   the base backup was taken on: 1 without `db-failover` before it, 2 after it,
   the one the copied segments belong to), `recovery_target_action = 'promote'`
   and `recovery.signal`. It waits until the server has recovered to the target and
   promoted, and requires its last replayed commit at or before the target.
   Before any gateway image runs there it rotates every login role's password:
   `greengateway` and `greengateway_migrator` get SCRAM verifiers of new
   passwords, computed by the driver so that no password reaches PostgreSQL or a
   log, and every other login role gets none. It then runs restore checks 2 to
   5 inside the restored server (no count above the source's), checks that the
   Service the scratch DSNs name serves the restored server alone, runs check 1
   (`gateway migrate check` as the migration role) as a Job, and starts one
   gateway replica under the backup's own `DEPLOYMENT_ID`;
8. reads the probe markers from the restored database as the migration role and
   runs `qualification.py reconcile --cutoff <target> --rpo-target-seconds 5`;
9. deletes the scratch namespace, the backup beside the source's data directory
   and the runner's copies, pass or fail.

`restore_duration_seconds` is the restore observation's `rto_seconds`: from the
restore's first command to a serving scratch replica, the time section 6 asks
for. Every step prints one line saying what it did, the restore sub-command's
lines start `reference restore:`, and the last line gives the measured values
against the reference targets.

- **The reference drill proves:** on the reference cluster, a restore of a
  fresh base backup and its archived WAL to a chosen point in time, timed from
  the first command to a serving replica; that the restored database held the
  probe markers acknowledged before the target and none sent after it, with the
  recovery point gap against the reference target; that the five restore checks
  pass and one gateway starts against the restored database under its own
  `DEPLOYMENT_ID`, with credentials of its own; and, when `db-failover` ran
  before it, that this works on the promoted standby's timeline.
- **It does not prove:** a restore from an object store or a managed database's
  restore-to-timestamp; a restore of a production volume, not the reference one;
  a restore to a point before a promotion, since a promoted standby archives
  only what it writes; that the scratch namespace's NetworkPolicies isolate it,
  since they are applied, not probed in this drill; a restore under load; the
  retention of backups; that every table's rows survived, since the markers
  stand in for the audit log and check 5 compares counts only.

The evidence notes of `backup_pitr` say only what that run's records show: the
copy, the recovery, the rotation, the checks and the serving replica each
appear only when their step passed.

### Upgrade (`upgrade`)

A coordinated upgrade of one promoted pair on one node, in the scratch
namespace `gg-ref-upgrade` (`deploy/qualification-reference/upgrade/`), so that
the reference deployment in `gg-ref` stays as it was for the drills after it.
It runs only when a promoted predecessor release is given: the workflow's
`upgrade-from-digest`, `upgrade-from-sha` and `upgrade-from-ref` inputs, or the
driver's four `--upgrade-from-*` arguments. Without one it is not selected, and
its evidence entry stays `not_run` and says why.

The pair the reference run uses: the predecessor
`f505d474ca775fe1f55c542ac97d5c8ca892a02e` (the tag `v2.0.0-rc.2`), which CI
run 51515987609 built and promoted as
`ghcr.io/greenhat-security/greengateway@sha256:cd6239f5307386d123beb98a6fc1ee8765b087133e2bb97d6ff1027b9a27ba7f`,
at schema 38, upgraded to a promoted release at schema 39, the schema this
checkout's `docs/deployment/upgrade-support-matrix.json` names as this build's.
The matrix lists the step from 38 to 39
(`policy_approvals_and_token_names`) as
coordinated, which is the procedure the drill implements. The predecessor's
`image-evidence` artifact, which the workflow downloads to verify it, expires on
24 March 2027; after that, or once this build's schema moves on, the pair
must be replaced by a newer promoted predecessor whose schema has a coordinated
step to this build's.

```sh
gh workflow run qualification-reference.yml --repo Greenhat-Security/GreenGateway --ref main \
  -f release-digest=sha256:<index-digest> -f source-sha=<source-sha> -f source-ref=refs/heads/main \
  -f upgrade-from-digest=sha256:cd6239f5307386d123beb98a6fc1ee8765b087133e2bb97d6ff1027b9a27ba7f \
  -f upgrade-from-sha=f505d474ca775fe1f55c542ac97d5c8ca892a02e -f upgrade-from-ref=refs/tags/v2.0.0-rc.2
```

The driver:

1. verifies the predecessor with `scripts/image_evidence.py verify`, the
   release's own path, for its digest, commit and ref: its provenance, SBOM
   predicate and SBOM bytes. A predecessor that does not verify, as one the
   registry no longer serves would not, fails the drill, and nothing deploys
   it;
2. refuses a `gg-ref-upgrade` namespace that already exists, renders the
   files (the predecessor into `21-migrate.yaml`, `23-import.yaml` and
   `31-gateway.yaml`, the release into `40-upgrade.yaml` and
   `41-migrate-check.yaml`, the runner's network into `00-namespace.yaml`) and
   generates a scratch CA of its own and a server certificate;
3. builds the predecessor's environment the way bootstrap builds the reference
   deployment's: the namespace (Pod Security `restricted`) with default-deny
   NetworkPolicies, Secrets of its own created from stdin, a PostgreSQL of its
   own on the pinned image with verified TLS, used only once its real server is
   up ([above](#reference-run)), the two application roles created over the
   pod's socket with SCRAM verifiers the driver computes and the grants of
   `11-bootstrap-roles.yaml`, in one transaction tried again only when psql's
   connection fails, the configuration of
   `20-gateway-config.yaml` under its own `DEPLOYMENT_ID`,
   `qualification-reference-upgrade`, the predecessor's own `migrate up`, the
   grants of `22-grants.yaml` (checked on every table), the predecessor's
   import of the reference policy, and two predecessor replicas. A container
   that cannot pull its image for 90 s fails its step and names the image;
4. reads the schema the predecessor's own migrate built from the ledger and
   requires the matrix to list exactly one step from it to this build's
   schema, by the coordinated procedure; any other pair is refused (exit 2)
   before anything is drained;
5. takes runbook step 1, the backup: `pg_dump` of the predecessor's database
   inside its pod, read back with `pg_restore --list`;
6. waits until `http://127.0.0.1:30082/readyz`, the observer's own address
   through NodePort 30082, answers 200 five times in a row, one second apart,
   asked without the token, for at most 120 s, and prints how long that took.
   The rollout's readiness does not show that the NodePort, whose
   `externalTrafficPolicy` is `Local`, already reaches the brand-new replicas,
   and the observer's baseline aborts on any failed sample: in reference run
   48414445366 the baseline, begun half a second after the rollout, was not
   healthy. A scratch gateway that does not answer in time fails the drill
   here, before anything is drained;
7. runs its internal `upgrade-procedure` sub-command as the command after `--`
   of `qualification.py observe --drill upgrade --expect-disruption
   --baseline-seconds 30 --replicas 2 --expect-digest <release>`, which probes
   the scratch gateway's audited probe route through NodePort 30082 with the
   drill token. The sub-command refuses unless the Deployment runs two ready
   predecessor replicas; it then drains the old fleet (scale to 0, and wait
   until no old pod is listed, at most 120 s), runs the release's `migrate up`
   as the Job of `40-upgrade.yaml` and then its `migrate check` as the Job of
   `41-migrate-check.yaml`, and only once both completed sets the release's
   image, starts one replica, waits until it is ready, and scales out to two.
   After the drain a failure leaves the scratch deployment down, as section 7
   says: there is no way back to the predecessor against a migrated database;
8. once the observer has seen the disruption and 60 s of stable recovery with
   both replicas on the release's digest, reads the probe markers from the
   scratch database as the migration role until two reads 10 s apart agree,
   runs `qualification.py reconcile --rpo-target-seconds 0` (no marker
   acknowledged before the procedure began may be missing), and checks the
   ledger at this build's schema, the matrix step's target, so that a release
   at another schema fails here, applied by the migration role, with
   `migrate check` run again while the new replicas serve; the deployment
   binding; the active policy, the same version and document as before; the
   audit stream, gapless and keeping every position from before the upgrade;
   the markers, every one sent after recovery among them; and the runtime
   role's privileges on every table. Then the kit's deploy verification runs
   against the release's digest, as section 7 asks;
9. deletes the scratch namespace, pass or fail, after printing on failure its
   pods and events, one line per container, and the last lines of the gateway
   binary's log in its gateway and Jobs, never a line of PostgreSQL's or psql's
   log.

`unavailable_seconds` is the observation's `rto_seconds`: from the procedure's
first command until the deployment served again on the release's digest, the
unavailable window section 7 asks for, which a coordinated upgrade makes
greater than zero. The drill has no reference target: the window is measured
and recorded, not judged, and only the observer's 600-second limit bounds it.
Every step prints one line saying what it did, the sub-command's lines start
`reference upgrade-procedure:`, and the last line gives the pair, the schema
step, the procedure and the measured window.

- **The reference drill proves:** on the reference cluster, one coordinated
  upgrade of one promoted pair, schema 38 to 39, on one node, by the procedure
  the matrix lists for that step: the predecessor verified before anything ran
  it, every old replica gone before the release's migration, the release's
  `migrate up` and `migrate check` before any new replica, and the deployment
  serving again on the release's digest with its schema current, its active
  policy unchanged and its audit stream continuous across the upgrade, with the
  unavailable window measured.
- **It does not prove:** any other pair, or another release upgraded from this
  predecessor; a rolling upgrade, mixed-version operation or zero-downtime
  operation, which a coordinated upgrade does not attempt; an upgrade under
  load; an upgrade of a production database, not the reference scratch one; a
  way back, since there is no schema downgrade
  ([the rollback boundary](rollback-boundary.md)); that the scratch namespace's
  NetworkPolicies isolate it, since they are applied, not probed in this drill;
  that the registry still serves the predecessor on a later day.

The evidence notes of `upgrade` say only what that run's records show: the
verification, the environment, the matrix step, the backup, the warm-up, each
step of the procedure, the disruption, the checks and the deletion each appear
only when their step passed. The predecessor's replicas are said to have become
ready after their rollout. The warm-up's note says only that the observer's
address answered 200 five times in a row: through a NodePort whose
`externalTrafficPolicy` is `Local`, those answers can all come from one replica,
so the note never says that both replicas served.

### Reference targets

The reference targets come from passing baseline runs of the Part 2 drills on
the hosted runner, two for each drill, dispatched from the branch that built
them on 9 December 2026 (run 48392506221 ran both drills). They hold for that
one hosted runner only: reference targets, not SLOs and not production targets.

| Reference target | Value | Judged against | Baseline runs: measured |
| --- | --- | --- | --- |
| failover RTO | 30 s | `db-failover`: `rto_seconds` | 48380567866: 2.0 s; 48392506221: 1.999 s |
| failover RPO | 5 s | `db-failover`: `rpo_seconds` | 48380567866: 0.0 s; 48392506221: 0.0 s |
| restore RTO | 60 s | `pitr`: `restore_duration_seconds` | 48392538238: 17.998 s; 48392506221: 18.0 s |
| restore RPO | 5 s | `pitr`: `recovery_point_gap_seconds` | 48392538238: 0.485 s; 48392506221: 0.491 s |

Each reference target is twice the larger value its two baseline runs measured,
rounded up to the next 30 s for a recovery time and to the next 5 s for a
recovery point, and never below 30 s and 5 s respectively: twice 2.0 s gives
the 30 s failover RTO, twice 18.0 s the 60 s restore RTO, and both recovery
points stay at the 5 s floor. A drill over its recovery-time target fails,
`reconcile` fails one over its recovery-point target, and a failed drill's
evidence keeps its measurements and its targets. The `upgrade` drill has no
reference target: its `unavailable_seconds` is measured and recorded, not
judged; a target for it would come from baseline runs of its own, by the same
rule.

The failover baseline runs ran before the failover command held the fenced
state for 7 s ([above](#database-failover-db-failover)), so their
`rto_seconds` do not include the hold, and the failover RTO target stayed at
30 s when the hold was added. A run with the hold also counts the hold, and the
gateways' return to readiness after a longer outage, in `rto_seconds`, and must
still meet the 30 s target or the drill fails; the target changes only by the
rule above, from baseline runs that include the hold.

### Load (`load`)

Part 3's `load` drill runs section 3's load suite with the reference profile
`docs/deployment/qualification/reference/load-profile.json` against the
NodePort the probes use, `http://127.0.0.1:30080`, never through a
port-forward. The profile sends `GET /reference/load` through the gateway to
the reference upstream: a 60 s warm-up at concurrency 10, `steady-c25` and
`peak-c100` for 600 s each with reference targets, and `saturation-c400` for
300 s, observe only, which records where latency bends; 26 minutes of traffic
from one generator process on the runner. The drill:

1. validates the profile with `run-load-suite.mjs --validate-only`, which sends
   nothing, and records its sha256;
2. reads, on the current primary found through the Service `gg-ref-postgres`,
   the size of the database, of its `pg_wal` and of its WAL archive, and the
   free space under its data volume, with psql and df inside the pod as the
   image's `postgres` user: every served request writes audit records
   (`auth.success`, `authz.allowed` and `http.request_observed` at least), and
   on the hosted runner its disk is the limit;
3. mints a token for the reference-only `qualification-load` role, valid for at
   most an hour, which reaches the load suite only in
   `GREENGATEWAY_BEARER_TOKEN`;
4. reads each replica's `/metrics` through the API server's pod proxy, not a
   port-forward, before the load, every 15 s during it and after it;
5. runs `node scripts/run-load-suite.mjs --profile ...` from the repository
   root with `GREENGATEWAY_BASE_URL` set to the NodePort, in its own process
   group so that a timeout stops its generators too, and copies its
   `slo-summary.json` beside `evidence.json`;
6. prints one line per scenario with its p95 and p99 latency, error rate and
   throughput against its reference targets; one line per replica with the
   maxima of `greengateway_inflight_requests`,
   `greengateway_database_pool_waiting` and `greengateway_audit_queue_depth`,
   the increases of `greengateway_database_pool_timeouts_total`,
   `audit_events_dropped_total` and
   `greengateway_audit_durability_refusals_total`, and its restarts; and the
   storage again, with its growth.

Every step prints one line saying what it did. The storage and metric reads
never fail the drill; a missed reference target, a suite that could not finish
and a summary that does not match the validated profile do. A suite that stops
after its traffic began fails `load` alone, so the drills after it still run.
The `load_slo` evidence records the reference profile's sha256 and how many
scenarios with reference targets met them, its notes carry the same figures,
and its `slo_source` names the reference profile.

The caller's limits are lifted for this drill, on the throwaway reference
cluster only. The load generator is one client address, and the global read
lane, enforced for every request before authentication and keyed by client
address, defaults to 50 requests a second with a burst of 100, at which almost
every request would be answered `429`. The reference configuration
(`deploy/qualification-reference/20-gateway-config.yaml`) therefore sets
`RATE_LIMIT_READ_RPS` to 10000 and `RATE_LIMIT_READ_BURST` to 20000, and the
reference policy gives the `qualification-load` role its own rate-limit rule on
`/reference/load` at the same values, high enough never to bind on one VM. The
drill role keeps its 50 requests a second with a burst of 100, and the shipped
defaults, examples and gateway code are unchanged; a test keeps the raised
values inside the reference overlay. The reference drill measures the gateway's
request path with the caller's limits lifted, and proves nothing about rate
limiting under load. Section 3's advice for your own run stands: give the drill
identity the limits a representative caller has.

- **The reference drill proves:** that the kit's load mode runs end to end
  against a cluster-mode deployment, and what the gateway's request path
  (authentication, authorization with its audit commits, the shared rate
  limiter and the proxy to the reference upstream) delivered at these
  concurrencies on that one hosted VM: tail latency, error rate and throughput
  against the reference targets below, where latency bends at concurrency 400,
  and each replica's saturation signals meanwhile.
- **It does not prove:** capacity, since one shared hosted VM runs the cluster,
  PostgreSQL and the load generator; production SLOs, since these reference
  targets are reference targets and not SLOs; anything about rate limiting under
  load, since the caller's limits are lifted; the behaviour of many client
  addresses, of an ingress controller or of TLS on the data path; any route but
  `/reference/load`.

#### Load reference targets

The load reference targets come from one baseline run: the reference run's
`load` drill in workflow run 48406570871 (9 December 2026), which ran end to
end and missed only the earlier provisional targets (the #389 specification's
suggested numbers). They are reference targets for that one hosted runner only,
not SLOs and not production targets. One hosted 4-vCPU VM runs the gateway,
PostgreSQL, Calico and the load generator together, so these numbers say
nothing about the gateway's capacity: they only let a later reference run on
the same kind of runner show a regression. The reference profile holds them,
and a test keeps the profile, the driver and this table equal.

The baseline run measured, from its `slo-summary.json`:

| Scenario | Measured p95 | Measured p99 | Measured error rate | Measured throughput |
| --- | --- | --- | --- | --- |
| steady-c25 | 398.0 ms | 611.7 ms | 0.000000 | 137.0 requests a second |
| peak-c100 | 1122.3 ms | 1589.3 ms | 0.000000 | 156.1 requests a second |
| saturation-c400 (observe only) | 3947.5 ms | 4776.6 ms | 0.006325 | 152.5 requests a second |

The rule that turned those measurements into the reference targets: each
latency target becomes twice the baseline's measured value, rounded up to the
next 50 ms and never below 50 ms; each error rate stays the specification's
suggested one, 0.001 steady and 0.005 peak; the throughput floor becomes half
the baseline's measured rate, rounded down to the next 10 requests a second;
and `saturation-c400` stays observe only, as in the example profile. If the
baseline's error rate in a scenario exceeds half its suggested target (0.0005
steady, 0.0025 peak), or half its rate rounds down below 10, no target is
chosen from it and the run is reported instead. Both baseline error rates were
0, so the suggested error rates stand.

| Scenario | Reference target | Reference value |
| --- | --- | --- |
| steady-c25 | p95 | 800 ms |
| steady-c25 | p99 | 1250 ms |
| steady-c25 | error rate | 0.001 |
| peak-c100 | p99 | 3200 ms |
| peak-c100 | error rate | 0.005 |
| peak-c100 | throughput | 70 requests a second at least |
| saturation-c400 | none, observe only | none |

### Alert routing (`alert`)

The drill deploys `deploy/qualification-reference/40-monitoring.yaml` into the
namespace `gg-ref-monitoring`, which bootstrap creates with the others:
Prometheus v3.14.0, the version of the pinned `promtool`, loading the shipped
rules `docs/deployment/alerts/greengateway.rules.yml` byte for byte from a
ConfigMap the driver creates from that file; Alertmanager v0.35.1; and a webhook
stub on the overlay's pinned nginx, which answers `204` and logs only the time,
method, path and status of each request. Both images are pinned by digest (see
[dependency controls](dependency-controls.md#reference-run-tools)). Prometheus
finds the two gateway replicas through the headless Service
`greengateway-metrics` and scrapes each one's `/metrics` on port 8080. The
NetworkPolicy `greengateway-metrics-scrape` admits only the Prometheus pods of
`gg-ref-monitoring` to that port. `gg-ref-monitoring` itself denies every
connection in both directions by default, as the `pitr` and `upgrade` scratch
namespaces do, and its policies admit only the drill's paths: Prometheus out to
the gateway replicas' port 8080 and to Alertmanager on 9093, Alertmanager out
to the stub on 8080, and every pod of the namespace out to the cluster DNS, so
that a NetworkPolicy probe placed there is refused at its connection, never at
its name lookup. They are in `30-network-policies.yaml`, which bootstrap
applies, so they hold before the `netpol` drill places its probes in the
namespace. No rule admits the runner: the drill reaches the Prometheus and
Alertmanager APIs only through `kubectl port-forward`, which the API server and
the kubelet carry into the pod's own network namespace and no NetworkPolicy
governs. Four NetworkPolicy cases cover these rules: an allow
(`metrics-from-prometheus`, which needs both the monitoring namespace's egress
rule and the scrape rule) and three denials, each with an allow to the same
target as its control: the Prometheus label in `gg-ref-deps`
(`metrics-label-wrong-namespace`), an unlabelled pod beside Prometheus
(`metrics-from-unlabelled-pod`, which the namespace's default deny and the
scrape rule both refuse, so it cannot tell which), and a Prometheus-labelled
pod that cannot reach PostgreSQL, which no policy guards
(`prometheus-to-postgres`, with the gateway's own connection there as its
control). Which pods may reach Alertmanager and the stub is not probed: both
start only with this drill, after the `netpol` drill. The stub's log shows that
Alertmanager reached it.

Alertmanager's root route goes to the receiver `discard`, which has no
integration; one child route sends `GreenGatewayQualificationDrill` alone to
`qualification-reference`, whose webhook is the stub. The driver waits at most
180 s until Prometheus has loaded every shipped rule group, has evaluated every
alert rule `ok` and has found the Alertmanager; how many gateway replicas it
scrapes is printed and recorded, never judged, because the synthetic alert's
routing does not depend on it. Then
`qualification.py alert --synthetic --expect-receiver qualification-reference`
posts one alert through a port-forward to the Alertmanager Service and requires
that Alertmanager routes it to `qualification-reference`, and the driver reads
the stub's log, at most 60 s, for the notification. The shipped rules' own
alerts, routed to `discard`, are listed as facts: with no target inventory,
`GreenGatewayExpectedTargetsMissing` and
`GreenGatewayMonitoringConfigurationInvalid` are expected among them (section 8
says why a Deployment gives none). The monitoring stack is left running on the
throwaway cluster.

- **The reference drill proves:** that Prometheus at the pinned version loads
  and evaluates the shipped rules, that an Alertmanager with this routing sends
  the synthetic alert to the intended receiver, and that the receiver's webhook
  was called. That the alert reaches no other receiver holds only as far as the
  routing configuration sends it nowhere else, which a test reads in the file;
  the drill requires the intended receiver among those Alertmanager names and
  does not check that it is the only one.
- **It does not prove:** delivery to a person or to a paging system (the stub is
  not a page); a real rule firing on a real condition, since a Deployment gives
  no stable target inventory (section 8); any operator's Alertmanager routing,
  silences or inhibitions.

`alert_delivery` is recorded `waived`, with notes naming the repository owner's
Part 3 approval of 9 December 2026 of a synthetic-alert-only drill (default (a)
of D13 in the #389 specification); the routing result is still recorded, in
`alert/alert.json`, and printed. When the routing fails, `alert_delivery` is
`failed`.

### Audit outage counts (`audit-outage`)

Counts for the owner's decision of section 9; the drill decides nothing, and
`audit_outage_decision` stays `not_run`. It first requires that the gateway
container sets no `AUDIT_DURABILITY`, in its env or its envFrom ConfigMaps, so
that the gateways run the default, `required`, and removing the setting later
restores it. Then, once per mode, `required` and then `best_effort` (set with
`kubectl set env` on the gateway Deployment: a rolling update, which the
static configuration fingerprint allows because it does not compare the
setting), it runs two faults, each as the command after `--` of
`qualification.py observe` with a 60 s baseline, through the driver's internal
`fault` sub-command:

1. a primary outage: the StatefulSet that the Service `gg-ref-postgres` selects
   (after `db-failover`, the promoted standby; never a fixed name) is scaled to
   0, held at 0 for 300 s once its pod is gone, and scaled back to 1;
2. an audit-only fault: `REVOKE INSERT ON TABLE greengateway.audit_events FROM
   greengateway` on the primary, held for 300 s, then `GRANT` back.

Before each of the four observations, ahead of its first read of the counts
below, the driver waits until `http://127.0.0.1:30080/readyz`, the observer's
own address through NodePort 30080 (the probe URL's origin), answers 200 five
times in a row, one second apart, asked without the token, for at most 120 s,
and prints how long that took. An observation can start right after a rollout
(the switch to `best_effort`, or bootstrap's when `audit-outage` follows it
directly) or a primary scale-back (the fault before it, or the driver's repair
of it). The rollout's readiness does not show that the NodePort, whose
`externalTrafficPolicy` is `Local`, already reaches the new replicas, and the
observer's baseline aborts on any failed sample: in reference run 48851428510
the `best_effort` primary outage's baseline, begun as soon as the switch had
rolled out, was not healthy, and no fault was injected. A gateway that does not
answer in time stops the drill there, before that observation's counts and
fault, and the default is restored as after any stop. Removing
`AUDIT_DURABILITY` at the end needs no warm-up: no observation follows it. As
for `upgrade`, the five answers can all come from one replica, so the warm-up
shows only that the observer's address answered.

The observer expects a disruption from both primary outages and from the
audit-only fault under `required`, which refuses what it cannot record;
`best_effort` serves through its audit-only fault. Each fault is undone in a
`finally`, also when its command is interrupted. A primary scaled back to 1
restarts from the data directory its volume kept, so the image does not
initialise it again: unlike the reference primary's first start at bootstrap
([above](#reference-run)), no temporary first-start server runs, and once its
pod is Ready it is the real server. Afterwards the driver checks that the
primary is back at one ready replica, selected by the Service and out of
recovery, and that the runtime role holds `INSERT` again; it repairs what is
not, says so and fails the drill, or stops the drill when it cannot. It removes
`AUDIT_DURABILITY` again at the end, also after a failure or a stop. If that
fails, the drill's reasons and the evidence say so, and whether the removal
itself failed or the pods were not shown back on the default after it.

Before and after each fault the driver reads every replica's `/metrics`
through a port-forward to its pod, which readiness does not gate:
`greengateway_audit_durability_refusals_total` and
`audit_events_dropped_total` by reason, and `greengateway_audit_queue_depth`,
read again for up to 120 s until the queue is empty. It prints one line per
replica, without pod names, such as
`required primary outage of 300 s, replica-1, counts over the whole observation: refusals admission 0 store 0 timeout 0; dropped closed 0 full 0 control_full 0 disconnected 0 sink_error 0 sqlite 0 postgres 14; restarts 0; queue 0`.
The counts are the increase from a read just before the observation's 60 s
baseline to a read after the recovery, 60 s of stability and the queue's
drain, not over the fault alone. The two reads are paired by pod name, and the
replicas numbered in the order of the read before. A replica whose pod was
replaced or restarted during the observation has no counts, nor has a new pod
that only the read after holds, and the drill fails. It then reads the probe
markers the primary holds, as `db-failover`
does, and runs `qualification.py reconcile` without a target. Over the window
in which the fault command ran it counts the markers sent, served, not served
(by status or error) and served without an audit row; the kit's own
`during_outage` window ends at recovery, which comes at once when nothing was
disrupted, so it cannot show the last. `audit-outage.json` holds every figure,
and the evidence notes give each fault's totals and how long each warm-up took,
or, for a warm-up that did not pass, that its observation was not started.

- **The reference drill proves:** how one release's two replicas answered and
  counted a 300 s primary outage and a 300 s audit-only fault under each mode,
  on the reference cluster.
- **It does not prove:** behaviour under longer outages, under other faults (a
  stalled rather than a refusing store, a partition) or under load; that the
  counts hold elsewhere: they are one run on one shared hosted VM, and the
  drops include the observation events of kubelet probes, of the driver's own
  `/metrics` reads and, when `alert` ran first, of Prometheus's scrapes
  (`AUDIT_SUCCESSFUL_PROBES_METRICS_ONLY` is false).

Each of its four observations runs under its own run ID, the run's ID plus
`-rq-pri`, `-rq-aud`, `-be-pri` or `-be-aud`, so a run that selects
`audit-outage` needs a run ID of at most 41 characters (35 with a Part 2
drill). It needs `bootstrap`, with `release`, in the same run, because its
drill tokens are signed with the key that run's bootstrap published, and a
selected `deploy-live` or `db-failover` that did not pass skips it. `alert`
needs `bootstrap` in the same run too. Both run only when named: the driver's
default selection stays the built Part 1 and Part 2 drills. On a cluster you
supply, they need, beyond what the earlier drills need, the rights to create
and read the monitoring stack's objects (and the Service `greengateway-metrics`
in `gg-ref`), to read the webhook stub's log, to `port-forward` to the gateway
pods and the monitoring workloads, to `exec` into the PostgreSQL pods, to patch
the gateway Deployment (`kubectl set env`) and to scale the PostgreSQL
StatefulSets.

## What CI checks

The required `dev-traffic-smoke` job runs `scripts/test_qualification.py`,
validates the example load profile, renders the example probe Jobs with
`--plan`, and checks the evidence template. The tests exercise the deploy checks
against the shipped base and management manifests and against hardening
regressions, the probe-Job shape and outcome rules, recovery and
recovery-point arithmetic, the observer and alert commands against loopback
servers, the load profile mode end to end against a loopback target, and the
secret scan. The same tests check the reference overlay against the deploy
checks, validate the reference load profile, run the reference driver against
fake tools, and read the reference workflow for its triggers, permissions,
input handling, pins and upload. None
of it contacts a cluster, so none of it is qualification evidence. The
[reference run](#reference-run) is the only workflow that does, and only when
someone dispatches it; it is not a required check.

## Limits

- The NetworkPolicy drill tests TCP reachability and DNS resolution from
  imitating pods; it does not test layer-7 policy, TLS identity or FQDN rules
  beyond what reachability shows.
- Observer times are measured to the sampling interval. Pod readiness comes from
  the Kubernetes API, so a control-plane outage during a drill shows as API
  errors rather than as replica health.
- The recovery point comes from the probe route's audit events; it measures
  what the database kept of those writes, not every table.
- The alert drill proves routing to Alertmanager's receivers; delivery to a
  responder is proved by the paging system's record.
- The load run is one generator process per invocation and judges one route per
  profile; run one profile per representative route.
