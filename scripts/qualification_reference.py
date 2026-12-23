#!/usr/bin/env python3
"""Drive a reference run of the qualification kit on one throwaway cluster (#389).

REFERENCE ONLY - NOT HA, NOT FOR PRODUCTION. A reference run shows that the
kit in docs/deployment/qualification.md runs end to end on one conformant
cluster, that one promoted release deploys in cluster mode and passes its
drills, and that the evidence format works. It qualifies no production
platform, measures no capacity and proves no production SLO; each operator
runs the kit on their own platform.

  plan  print the drills in order and the commands each one runs, contacting
        nothing
  run   run the selected drills against one kubectl context, write their
        records under artifacts/qualification/<run-id>/, then evidence.json, and
        check it with `qualification.py evidence --records-dir`

Part 1's drills are release (provenance of the promoted image), bootstrap
(the overlay in deploy/qualification-reference/ with generated credentials),
deploy-static, deploy-live, netpol and replica-loss. Part 2's db-failover
fences the PostgreSQL primary, holds that fenced state for a fixed time so that
the observer sees the outage, promotes the streaming standby and repoints the
primary Service, under the kit's observer, and reconciles the audit markers
against the promoted primary. Part 2's pitr takes a base backup of the
current primary (whichever the primary Service selects, so it runs with or
without db-failover before it), marks a window with probe markers, closes the
WAL segment after it, copies the backup and the WAL through the runner into
the scratch namespace gg-ref-pitr, restores there to a target time between
two markers under the kit's observer, and reconciles the restored markers
against that target; the scratch namespace is deleted pass or fail. Part 2's
upgrade runs only when a promoted predecessor release is given
(--upgrade-from-*): it verifies the predecessor by the release's own
provenance path, deploys it with a PostgreSQL of its own in the scratch
namespace gg-ref-upgrade, reads the schema the predecessor's own migrate built
and requires docs/deployment/upgrade-support-matrix.json to list the step from
it to this build's schema, which the release must reach, as coordinated, waits
until the scratch gateway answers through its NodePort, then runs the
coordinated upgrade of docs/deployment/postgres.md under the kit's observer
and checks the schema, the active policy and the audit stream after it; the
reference deployment is never touched, and the scratch namespace is deleted
pass or fail. Part 3's load runs the reference load profile through the
NodePort with a token of the reference-only qualification-load role, whose
limits the reference cluster lifts: it measures the gateway's request path and
proves nothing about rate limiting under load. Part 3's drills run only when
they are named. A Part 2 or Part 3 drill needs bootstrap in the same run, and
a selected drill that did not pass skips the drills that build on it.

Part 3's alert drill deploys Prometheus with the shipped rules and an
Alertmanager (deploy/qualification-reference/40-monitoring.yaml) and routes
one synthetic alert to the receiver qualification-reference, whose webhook is
a stub. Its audit-outage drill runs, once per audit durability mode (required,
then best_effort, then back to required), a primary outage and an audit-only
fault under the kit's observer, and records per-replica counts for the owner's
box-5 decision; it decides nothing. Both need bootstrap in the same run.

Four more sub-commands are internal: `failover` is the fault command of the
db-failover drill, `restore` the one of the pitr drill, `upgrade-procedure`
the one of the upgrade drill, and `fault` holds the audit-outage drill's two
fault commands. They run only as the command after `qualification.py observe
... --`, never by hand, and are left out of --help.

Each observation whose markers are reconciled runs under its own run ID,
<run-id><suffix> (MARKER_SUFFIXES: -failover, -pitr-markers, -pitr-restore
and -upgrade; -rq-pri, -rq-aud, -be-pri and -be-aud for the audit-outage
drill's four observations), because the kit's marker query selects the
request IDs LIKE '<its run ID>-%'. replica-loss observes under the bare
run ID, so its query would match every later observation's markers:
it is never reconciled. The load suite's request IDs start with proxy-load-,
so no marker query matches them.

The driver never creates a cluster. Certificates, passwords, DSNs, the
rate-limit key and the drill token's signing key are generated in a private
temporary directory or in memory, reach the cluster only on kubectl's stdin,
and are deleted when the run ends. The drill token reaches `qualification.py
observe` only in GREENGATEWAY_BEARER_TOKEN, and the fault commands pass it to
nothing they start. PostgreSQL is queried with psql inside its own pod, over
the pod's socket as the image's postgres user, so no database password is
used; the pitr and upgrade drills' new passwords reach their scratch
databases only as SCRAM verifiers computed here. The base backup passes
through the runner's private work directory and is deleted there and on the
source. Records hold identifiers only.

Exit status: 0 every selected drill and the evidence check passed, 1 a drill
failed or was skipped, or the evidence check failed, 2 invalid input or
environment. A drill stopped by invalid input or environment (a kit
sub-command that refused its input, a tool that is missing or cannot be
started) is recorded as inconclusive, the later drills are skipped, and the
run exits 2.
"""
import argparse
import base64
from contextlib import contextmanager
from datetime import timezone
import hashlib
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import qualification as q
from qualification import InputError

ROOT = q.ROOT
SCRIPTS = ROOT / "scripts"
OVERLAY = ROOT / "deploy/qualification-reference"
KIT = ROOT / "docs/deployment/qualification"
POLICY = KIT / "reference/policy.json"
CASES = KIT / "reference/netpol-cases.json"
TEMPLATE = KIT / "evidence-template.json"
KIND_CONFIG = KIT / "reference/kind-config.yaml"

NAMESPACE, DEPS = "gg-ref", "gg-ref-deps"
DEPLOYMENT, CONTAINER, SELECTOR, REPLICAS = "greengateway", "gateway", "app=greengateway", 2
PROBE_URL = "http://127.0.0.1:30080/reference/probe"
ISSUER = AUDIENCE = "greengateway-qualification-reference"
DRILL_ROLE = "qualification-drill"
TOKEN_SECONDS = 3600
DATABASE_HOSTS = ("gg-ref-postgres.gg-ref-deps.svc.cluster.local",
                  "gg-ref-postgres-standby.gg-ref-deps.svc.cluster.local")
DATABASE = "greengateway"
RUNTIME_ROLE, MIGRATION_ROLE = "greengateway", "greengateway_migrator"
WAIT_SECONDS = 300
OBSERVE_TIMEOUT_SECONDS = 600
PLACEHOLDER_IMAGE = re.compile(r"ghcr\.io/greenhat-security/greengateway:[0-9a-f]{40}@sha256:[0-9a-f]{64}")
IMAGE_FILES = ("21-migrate.yaml", "23-import.yaml", "31-gateway.yaml")
PLACEHOLDER_CIDR, CIDR_FILE = "cidr: 172.18.0.0/16", "30-network-policies.yaml"

PART1 = ("release", "bootstrap", "deploy-static", "deploy-live", "netpol", "replica-loss")
PART2 = ("db-failover", "pitr", "upgrade")
PART3 = ("load", "alert", "audit-outage")
# Part 3 drills run refuses until they are built: none, since load, alert and audit-outage are all built.
LATER = {}
DRILLS = PART1 + PART2 + PART3
# A drill is skipped when a selected drill it builds on did not pass. pitr finds the primary through the
# Service, but a db-failover that failed may have left none. A Part 3 drill that scales the primary needs
# db-failover here too when that drill is selected; load needs it because a failover that failed leaves the
# deployment down.
NEEDS = {"bootstrap": ("release",), "deploy-live": ("release", "bootstrap"), "netpol": ("bootstrap",),
         "replica-loss": ("release", "bootstrap", "deploy-live"),
         "db-failover": ("release", "bootstrap", "deploy-live"),
         "pitr": ("release", "bootstrap", "deploy-live", "db-failover"), "upgrade": ("release", "bootstrap"),
         "load": ("release", "bootstrap", "deploy-live", "db-failover"),
         "alert": ("bootstrap",), "audit-outage": ("release", "bootstrap", "deploy-live", "db-failover")}
# A drill that cannot run without another one in the same run.
SAME_RUN = {"bootstrap": ("release", "bootstrap deploys only a release this run verified"),
            "replica-loss": ("bootstrap", "the drill token is signed with the key this run's bootstrap published"),
            **{drill: ("bootstrap", "the drill token is signed with the key this run's bootstrap published")
               for drill in PART2},
            "load": ("bootstrap", "the load token is signed with the key this run's bootstrap published"),
            "alert": ("bootstrap", "the monitoring namespace and the gateway it scrapes are this run's"),
            "audit-outage": ("bootstrap", "the drill token is signed with the key this run's bootstrap published")}
EVIDENCE_PARTS = {"deploy_verification": ("release", "bootstrap", "deploy-static", "deploy-live"),
                  "network_policy": ("netpol",), "replica_loss": ("replica-loss",),
                  "database_failover": ("db-failover",), "backup_pitr": ("pitr",), "upgrade": ("upgrade",),
                  "load_slo": ("load",)}
# Evidence entries of the Part 3 drills that are being built: none. alert_delivery and audit_outage_decision
# are written by monitoring_evidence().
LATER_EVIDENCE = {}
CNI_DAEMONSETS = ("kindnet", "calico-node", "cilium", "kube-flannel-ds", "antrea-agent", "weave-net")

# Each observation whose markers are reconciled runs under <run-id><suffix>; the kit allows 48 characters.
MARKER_SUFFIXES = {"db-failover": "-failover", "pitr-markers": "-pitr-markers", "pitr-restore": "-pitr-restore",
                   "upgrade": "-upgrade",
                   "audit-outage-required-primary": "-rq-pri", "audit-outage-required-audit-only": "-rq-aud",
                   "audit-outage-best-effort-primary": "-be-pri", "audit-outage-best-effort-audit-only": "-be-aud"}
KIT_RUN_ID_MAX = 48
PART2_RUN_ID_MAX = KIT_RUN_ID_MAX - max(len(suffix) for suffix in MARKER_SUFFIXES.values())

# Part 3: the alert drill's monitoring stack (40-monitoring.yaml, applied by that drill, not by bootstrap).
MONITORING, MONITORING_FILE = "gg-ref-monitoring", "40-monitoring.yaml"
MONITORING_DEPLOYMENTS = ("gg-ref-prometheus", "gg-ref-alertmanager", "gg-ref-alert-receiver")
RULES = ROOT / "docs/deployment/alerts/greengateway.rules.yml"
RULES_CONFIGMAP = "gg-ref-prometheus-rules"
RECEIVER = "qualification-reference"
PROMETHEUS_PORT, ALERTMANAGER_PORT, METRICS_PORT = 9090, 9093, 8080
PROMETHEUS_SECONDS, WEBHOOK_SECONDS, MONITORING_POLL_SECONDS = 180, 60, 5.0
ALERT_HOLD_MINUTES, ALERT_TIMEOUT_SECONDS, ALERT_POLL_SECONDS = 10, 120, 2
FORWARD_SECONDS, HTTP_SECONDS, HTTP_LIMIT = 30, 10, 4 * 1024 * 1024
FORWARD_ATTEMPTS, FORWARD_RETRY_SECONDS = 5, 1.0
WEBHOOK_LINE = re.compile(r"(\S+) POST /alerts 204")

# Part 3: the audit-outage drill. Each durability mode (its name in drill names, its AUDIT_DURABILITY value;
# None is the committed manifest's default, required) runs each fault under the kit's observer.
DURABILITY_MODES = (("required", None), ("best-effort", "best_effort"))
OUTAGE_FAULTS = ("primary", "audit-only")
FAULT_COMMANDS = {"primary": "primary-outage", "audit-only": "audit-only"}
FAULT_WORDS = {"primary": "primary outage", "audit-only": "audit-only fault"}
OUTAGE_SECONDS = AUDIT_FAULT_SECONDS = 300
OUTAGE_BASELINE_SECONDS = 60
# The observer's --timeout-seconds after each fault command: a restarted primary takes longer to serve again.
OUTAGE_RECOVERY_SECONDS = {"primary": 600, "audit-only": 300}
OUTAGE_RUN_ID_MAX = KIT_RUN_ID_MAX - max(len(MARKER_SUFFIXES[f"audit-outage-{mode}-{fault}"])
                                         for mode, _ in DURABILITY_MODES for fault in OUTAGE_FAULTS)
AUDIT_TABLE = "greengateway.audit_events"
PRIVILEGE_SQL = f"SELECT has_table_privilege('{RUNTIME_ROLE}', '{AUDIT_TABLE}', 'INSERT')"
REVOKE_SQL = f"REVOKE INSERT ON TABLE {AUDIT_TABLE} FROM {RUNTIME_ROLE}"
GRANT_SQL = f"GRANT INSERT ON TABLE {AUDIT_TABLE} TO {RUNTIME_ROLE}"
FAULT_SECONDS_MAX = 1800
REFUSALS_METRIC, DROPPED_METRIC = "greengateway_audit_durability_refusals_total", "audit_events_dropped_total"
QUEUE_METRIC = "greengateway_audit_queue_depth"
# Every reason the gateway exports, each at 0 from startup (gateway/src/audit/durable.rs, audit/mod.rs).
REFUSAL_REASONS = ("admission", "store", "timeout")
DROP_REASONS = ("closed", "full", "control_full", "disconnected", "sink_error", "sqlite", "postgres")
QUEUE_DRAIN_SECONDS = 120
# After a mode switch's rollout, until the live pods are the new ones; old pods may still be terminating.
SETTLE_SECONDS = 60
# One sample of a /metrics answer: its name, its labels if any, its value, and an optional timestamp. The load
# drill's metric_totals() and the audit-outage drill's metric_counts() both read it.
METRIC_LINE = re.compile(r"([A-Za-z_:][A-Za-z0-9_:]*)(\{[^}]*\})?\s+(\S+)(?:\s+\S+)?")

# The reference targets, not SLOs, of docs/deployment/qualification.md#reference-run for the one hosted runner:
# each is reference_target() of the larger value that the two passing baseline runs the section names for it
# measured. The upgrade drill has none; its unavailable window is measured, not judged.
REFERENCE_TARGETS = {"failover_rto_seconds": 30, "failover_rpo_seconds": 5,
                     "restore_rto_seconds": 60, "restore_rpo_seconds": 5}

# The reference PostgreSQL: the Service every client names selects the primary's pods by label.
PRIMARY_SERVICE, POSTGRES_LABEL = "gg-ref-postgres", ("app.kubernetes.io/name", "gg-ref-postgres")
FIRST_PRIMARY = "gg-ref-postgres-primary"
DEPLOYMENT_ID = "qualification-reference"
COUNTED_TABLES = ("audit_events", "connection_records", "discovery_signals", "policy_documents", "service_tokens")
# After a failover these equal the snapshot taken before it; the others grow with the drill's own traffic.
FAILOVER_EQUAL_TABLES = ("connection_records", "policy_documents", "service_tokens")
# Overlay files a drill applies from its own subdirectory, each with its count of gateway image placeholders,
# and the one that holds the runner CIDR placeholder, as 30-network-policies.yaml does for bootstrap.
DRILL_FILES = {"db-failover": {"40-migrate-check.yaml": 1},
               "pitr": {"50-namespace.yaml": 0, "51-postgres.yaml": 0, "52-checks.yaml": 1, "53-gateway.yaml": 1},
               "upgrade": {"00-namespace.yaml": 0, "10-postgres.yaml": 0, "20-gateway-config.yaml": 0,
                           "21-migrate.yaml": 1, "23-import.yaml": 1, "31-gateway.yaml": 1, "40-upgrade.yaml": 1,
                           "41-migrate-check.yaml": 1}}
DRILL_CIDR_FILES = {"pitr": "50-namespace.yaml", "upgrade": "00-namespace.yaml"}
# The upgrade drill's files that run the predecessor; its other gateway files run the release under test.
PREDECESSOR_FILES = ("21-migrate.yaml", "23-import.yaml", "31-gateway.yaml")
CHECK_JOB, CHECK_CONTAINER = "greengateway-migrate-check", "migrate-check"

# The pitr drill: the scratch namespace it restores into, its database, and where the files live.
SCRATCH, SCRATCH_POSTGRES = "gg-ref-pitr", "gg-ref-pitr-postgres"
SCRATCH_POD = f"{SCRATCH_POSTGRES}-0"
SCRATCH_HOST = f"{SCRATCH_POSTGRES}.{SCRATCH}.svc.cluster.local"
SCRATCH_PODS = f"app.kubernetes.io/name={SCRATCH_POSTGRES}"
# The scratch gateway's /readyz, through its NodePort, which the kind configuration maps to loopback.
RESTORE_URL = "http://127.0.0.1:30081/readyz"
DATA_DIRECTORY, WAL_ARCHIVE = "/var/lib/postgresql/data", "/var/lib/postgresql/wal-archive"
RESTORE_DIRECTORY = f"{DATA_DIRECTORY}/restore"
# The marker window: a baseline, then markers only; the target lies between two of them.
MARKER_BASELINE_SECONDS, MARKER_WINDOW_SECONDS = 30, 90
# A target needs this much room between one marker's acknowledgement and the next marker's sending.
TARGET_ROOM_SECONDS = 0.1
ARCHIVE_SECONDS = 120
COPY_SECONDS = 900
# The scratch PostgreSQL: its restore init container running, then recovery to the target and promotion.
STAGE_SECONDS, RECOVERY_SECONDS = 300, 600
RESTORE_STABLE_SECONDS, RESTORE_OBSERVE_TIMEOUT_SECONDS = 30, 120
# The whole restore observation, the restore command included.
RESTORE_OBSERVE_SECONDS = 2400
SWITCH_SQL = "SELECT pg_walfile_name(pg_switch_wal()), pg_size_bytes(current_setting('wal_segment_size'))"
ARCHIVER_SQL = "SELECT coalesce(last_archived_wal, ''), failed_count FROM pg_stat_archiver"
LOGIN_ROLES_SQL = "SELECT rolname FROM pg_authid WHERE rolcanlogin ORDER BY 1"
# The login roles the scratch gateway and its check Job connect as, and which of their new passwords each gets.
APP_ROLES = {"greengateway": "runtime", "greengateway_migrator": "migration"}
ROLE_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}")
WAL_SEGMENT = re.compile(r"[0-9A-F]{24}")
HISTORY_FILE = re.compile(r"[0-9A-F]{8}\.history")
ARCHIVE_NAME = re.compile(r"[0-9A-F]{8}(?:[0-9A-F]{16}(?:\.partial|\.[0-9A-F]{8}\.backup)?|\.history)")
SCRAM_ITERATIONS = 4096
SCRATCH_GENERATED = (("Secret", "gg-ref-pitr-postgres-tls"), ("Secret", "gg-ref-pitr-database-url-runtime"),
                     ("Secret", "gg-ref-pitr-database-url-migration"), ("Secret", "gg-ref-pitr-rate-limit-key"),
                     ("Secret", "gg-ref-pitr-database-ca"), ("ConfigMap", "gg-ref-pitr-target"))
# Fixed phrases the scratch PostgreSQL's and its restore container's logs may hold. On failure the drill names
# which ones it found; it never prints the log lines themselves, where a failed statement could carry a password
# verifier.
LOG_PHRASES = (
    ("restore: no copy arrived", "no copy arrived within 900 s"),
    ("backup successfully verified", "pg_verifybackup verified the base backup"),
    ("pg_verifybackup: error", "pg_verifybackup refused the base backup"),
    ("restore: the base backup was verified", "the init container wrote the recovery settings"),
    ("starting point-in-time recovery", "starting point-in-time recovery"),
    ("restored log file", "WAL restored from the copied archive"),
    ("consistent recovery state reached", "consistent recovery state reached"),
    ("recovery stopping before commit", "recovery stopped before the first commit after the target"),
    ("selected new timeline ID", "promoted onto a new timeline"),
    ("database system is ready to accept connections", "ready to accept connections"),
    ("recovery ended before configured recovery target was reached", "recovery ended before the target was reached"),
    ("requested recovery stop point is before consistent recovery point",
     "the target lies before the backup's consistent point"),
    ("could not locate required checkpoint record", "the backup's checkpoint record was not found"),
    ("invalid checkpoint record", "an invalid checkpoint record"),
    ("unexpected timeline ID", "an unexpected timeline ID in the WAL"),
    ("has invalid permissions", "the data directory has invalid permissions"),
    ("insufficient parameter settings", "a setting below the source server's"),
    ("No space left on device", "no space left on device"),
)

# The upgrade drill: its scratch namespace, database and logical deployment, the support matrix it reads, the
# procedure it implements, and the Jobs of the predecessor's bootstrap and of the upgrade.
UPGRADE, UPGRADE_POSTGRES = "gg-ref-upgrade", "gg-ref-upgrade-postgres"
UPGRADE_POD = f"{UPGRADE_POSTGRES}-0"
UPGRADE_HOST = f"{UPGRADE_POSTGRES}.{UPGRADE}.svc.cluster.local"
UPGRADE_DEPLOYMENT_ID = "qualification-reference-upgrade"
# The scratch gateway's audited probe route, through its NodePort, which the kind configuration maps to loopback.
UPGRADE_URL = "http://127.0.0.1:30082/reference/probe"
# The warm-up before an observation that can start right after a rollout or a primary scale-back: the upgrade's, and
# each of audit-outage's four. The observer's baseline needs every probe to succeed, and a NodePort with
# externalTrafficPolicy Local can reach brand-new pods only some seconds after their rollout reports them ready
# (kube-proxy's rules for their endpoints, Calico's policy for them). So the drill first asks the observer's own
# address anonymously for /readyz (the upgrade: NodePort 30082 on loopback; audit-outage: the probe URL's origin,
# NodePort 30080 on loopback), until it answers 200 WARM_UP_PASSES times in a row, WARM_UP_INTERVAL_SECONDS apart,
# within WARM_UP_SECONDS; each request waits at most as long as the observer's do.
READY_PATH = "/readyz"
UPGRADE_READY_URL = "http://127.0.0.1:30082" + READY_PATH
WARM_UP_PASSES, WARM_UP_INTERVAL_SECONDS, WARM_UP_SECONDS, WARM_UP_REQUEST_SECONDS = 5, 1.0, 120, 5.0
MATRIX = ROOT / "docs/deployment/upgrade-support-matrix.json"
UPGRADE_PROCEDURE = "coordinated"
MIGRATE_JOB, IMPORT_JOB, UPGRADE_JOB = "greengateway-migrate", "greengateway-import", "greengateway-upgrade"
UPGRADE_GENERATED = (("Secret", "gg-ref-upgrade-postgres-tls"), ("Secret", "gg-ref-upgrade-postgres-superuser"),
                     ("Secret", "gg-ref-upgrade-database-url-runtime"),
                     ("Secret", "gg-ref-upgrade-database-url-migration"), ("Secret", "gg-ref-upgrade-rate-limit-key"),
                     ("Secret", "gg-ref-upgrade-database-ca"), ("ConfigMap", "gg-ref-upgrade-reference-policy"))
UPGRADE_BASELINE_SECONDS = 30
DRAIN_SECONDS = 120
UPGRADE_JOB_SECONDS = 600
# A container that cannot pull its image this long fails its wait at once, naming the image.
PULL_SECONDS = 90
PULL_FAILURES = ("ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull")
# The whole upgrade observation, the upgrade procedure included.
UPGRADE_OBSERVE_SECONDS = 2400
GATEWAY_IMAGE = re.compile(r"ghcr\.io/[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*@sha256:[0-9a-f]{64}")
RUNTIME_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE")
# The tables of the gateway's schema, and how many of them the runtime role lacks one of its four privileges on.
GRANTS_CHECK_SQL = ("SELECT 'grants', count(*), count(*) FILTER (WHERE NOT ("
                    + " AND ".join(f"has_table_privilege('{RUNTIME_ROLE}', format('%I.%I', schemaname, tablename), "
                                   f"'{privilege}')" for privilege in RUNTIME_PRIVILEGES)
                    + ")) FROM pg_tables WHERE schemaname = 'greengateway'")
APP_ROLES_SQL = (f"SELECT rolname FROM pg_roles WHERE rolcanlogin AND rolname IN ('{RUNTIME_ROLE}', "
                 f"'{MIGRATION_ROLE}') ORDER BY 1;\n")
PRE_UPGRADE_DUMP = "/var/lib/postgresql/data/pre-upgrade.dump"

POLL_SECONDS = 2.0
FENCE_SECONDS = 120
PROMOTE_SECONDS = 60
ENDPOINT_SECONDS = 30
MARKER_READ_SECONDS, MARKER_READS = 10, 6
STABLE_SECONDS = 60
# The whole db-failover observation, the fault command included: baseline, fault, recovery window.
FAILOVER_OBSERVE_SECONDS = 1800
# The db-failover observer's probe interval and request timeout: the kit's defaults, passed explicitly because the hold
# below is derived from them. The request timeout equals the gateway's own wait for a database connection,
# DATABASE_CONNECT_TIMEOUT_MS and DATABASE_ACQUIRE_TIMEOUT_MS (5000 each in 20-gateway-config.yaml).
FAILOVER_PROBE_INTERVAL_SECONDS, FAILOVER_REQUEST_TIMEOUT_SECONDS = 1.0, 5.0
# The hold: once the old primary's pod is gone, the failover command keeps the fenced state, no PostgreSQL behind the
# Service gg-ref-postgres, this long before pg_promote(). A probe the gateway gets while the database is away waits
# for a database connection and is answered once the database is back, if that is within the gateway's wait, so an
# outage shorter than that wait can pass without one failed probe: reference run 48577060297's did, and the observer,
# which requires a disruption, failed the drill. The observer sends a probe every interval, or as soon as the one
# before ends, and every probe ends within the request timeout, as a failure while the database is away, so the
# request timeout plus two intervals lets it see a probe fail inside the outage, with one interval to spare.
# rto_seconds includes the hold.
FAILOVER_HOLD_SECONDS = FAILOVER_REQUEST_TIMEOUT_SECONDS + 2 * FAILOVER_PROBE_INTERVAL_SECONDS
# A PostgreSQL the image initialises itself (the reference primary at bootstrap, the upgrade drill's scratch server)
# runs a temporary server on the pod's socket only (listen_addresses '') on its first start, then restarts into the
# real one: the pod can be Ready, and a check over the socket pass, against the temporary server, and the next command
# meet the restart, as the upgrade drill's roles step did in reference run 48577060297 (psql exit 2). Such a server
# counts as up only when it also accepts a TLS connection over TCP, verified against the run's CA for the name clients
# dial, which the temporary server never does, and reports the same postmaster start time in two reads
# STABLE_POSTGRES_SECONDS apart; polled every POLL_SECONDS, for at most POSTGRES_READY_SECONDS. The pitr drill's scratch
# server and the reference standby start from a copied data directory, so the image never initialises them.
POSTGRES_READY_SECONDS, STABLE_POSTGRES_SECONDS = 120, 3.0
POSTGRES_CA = "/etc/postgresql/tls/ca.pem"
STARTED_SQL = "SELECT pg_postmaster_start_time()"
STARTED = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?"
                     r"[+-][0-9]{2}(?::[0-9]{2})?")
# psql's exit status when its connection failed or broke; an SQL error under ON_ERROR_STOP is 3. The upgrade drill's
# roles step retries that status alone, at most ROLES_ATTEMPTS times in all, POLL_SECONDS apart.
PSQL_CONNECTION_FAILED, ROLES_ATTEMPTS = 2, 5

STANDBY_SQL = ("SELECT pg_is_in_recovery()::text || ' ' || "
               "coalesce((SELECT status FROM pg_stat_wal_receiver), 'none')")
IN_RECOVERY_SQL = "SELECT pg_is_in_recovery()"
PROMOTE_SQL = f"SELECT pg_promote(true, {PROMOTE_SECONDS})"
# Restore check 5 of docs/deployment/backup-and-recovery.md, one row per table, as the migration role.
COUNTS_SELECT = "\nUNION ALL ".join(f"SELECT 'count', '{table}', count(*) FROM greengateway.{table}"
                                    for table in COUNTED_TABLES) + ";\n"
COUNTS_SQL = f"SET ROLE {MIGRATION_ROLE};\n" + COUNTS_SELECT
# Restore checks 2 to 5 of docs/deployment/backup-and-recovery.md.
CHECKS_SQL = (f"SET ROLE {MIGRATION_ROLE};\n"
              "SELECT 'binding', count(*), coalesce(min(deployment_id), '') FROM greengateway.deployment_binding;\n"
              "SELECT 'policy_active', count(*) FROM greengateway.policy_active;\n"
              "SELECT 'audit_stream', count(*), coalesce(max(position) - min(position) + 1, 0), "
              "coalesce(max(position), 0) FROM greengateway.audit_stream;\n"
              "SELECT 'projector', count(*), coalesce(max(checkpoint_position), 0) "
              "FROM greengateway.discovery_projector_state;\n" + COUNTS_SELECT)

# Bootstrap after the TLS material and the signing key exist: (step, overlay files, waits).
BOOTSTRAP = (
    ("namespaces", ("00-namespaces.yaml",), ()),
    ("generated-objects", (), ()),
    ("primary", ("10-postgres-primary.yaml",), ((DEPS, "rollout", "statefulset/gg-ref-postgres-primary"),)),
    ("roles", ("11-bootstrap-roles.yaml",), ((DEPS, "job", "job/gg-ref-bootstrap-roles"),)),
    ("standby", ("12-postgres-standby.yaml",), ((DEPS, "rollout", "statefulset/gg-ref-postgres-standby"),)),
    ("identity-and-upstream", ("13-identity-and-upstream.yaml", "14-deny-target.yaml"),
     ((DEPS, "rollout", "deployment/gg-ref-jwks"), (DEPS, "rollout", "deployment/gg-ref-upstream"),
      (DEPS, "rollout", "deployment/gg-ref-deny-target"))),
    ("gateway-config", ("20-gateway-config.yaml",), ()),
    ("migrate", ("21-migrate.yaml",), ((NAMESPACE, "job", "job/greengateway-migrate"),)),
    ("grants", ("22-grants.yaml",), ((DEPS, "job", "job/gg-ref-grants"),)),
    ("import", ("23-import.yaml",), ((NAMESPACE, "job", "job/greengateway-import"),)),
    ("network-policies", ("30-network-policies.yaml",), ()),
    ("gateway", ("31-gateway.yaml",), ((NAMESPACE, "rollout", f"deployment/{DEPLOYMENT}"),)),
)
GENERATED = ((DEPS, "Secret", "gg-ref-postgres-tls"), (DEPS, "Secret", "gg-ref-postgres-superuser"),
             (DEPS, "Secret", "gg-ref-role-passwords"), (DEPS, "ConfigMap", "gg-ref-jwks"),
             (NAMESPACE, "Secret", "gg-ref-database-url-runtime"),
             (NAMESPACE, "Secret", "gg-ref-database-url-migration"),
             (NAMESPACE, "Secret", "gg-ref-rate-limit-key"), (NAMESPACE, "Secret", "gg-ref-database-ca"),
             (NAMESPACE, "ConfigMap", "gg-ref-reference-policy"))

# Part 3's load drill (docs/deployment/qualification.md#load-load): the reference load profile through the
# NodePort the probes use, with a token of the reference-only qualification-load role. On the reference cluster
# only, that role's rate-limit rule on /reference/load and the global read lane of 20-gateway-config.yaml are
# set high enough never to bind on one VM: the drill measures the gateway's request path with the caller's
# limits lifted, and proves nothing about rate limiting under load.
PROFILE = KIT / "reference/load-profile.json"
LOAD_SUITE = SCRIPTS / "run-load-suite.mjs"
LOAD_ROLE, LOAD_SUBJECT = "qualification-load", "qualification-reference-load"
LOAD_READ_LANE = {"RATE_LIMIT_READ_RPS": "10000", "RATE_LIMIT_READ_BURST": "20000"}
LOAD_SUMMARY_KIND = "greengateway-qualification-load"
# Bounds beyond the profile's own seconds of traffic: node's start-up, each scenario's metric reads, the summary.
LOAD_VALIDATE_SECONDS, LOAD_SUITE_MARGIN_SECONDS = 120, 600
# Each replica's /metrics (METRICS_PORT), read through the API server's pod proxy: no port-forward, nothing on
# the data path.
LOAD_SAMPLE_SECONDS, LOAD_READ_SECONDS = 15, 20
# The saturation signals of docs/deployment/operational-alerts.md#signal-contract the drill reads: the gauges'
# maxima and the counters' increases, each summed over its label sets.
LOAD_GAUGES = {"inflight": "greengateway_inflight_requests", "pool_waiting": "greengateway_database_pool_waiting",
               "audit_queue": "greengateway_audit_queue_depth"}
LOAD_COUNTERS = {"pool_timeouts": "greengateway_database_pool_timeouts_total",
                 "audit_dropped": "audit_events_dropped_total",
                 "durability_refusals": "greengateway_audit_durability_refusals_total"}
LOAD_SIGNAL_WORDS = {"inflight": "in-flight", "pool_waiting": "pool waiting", "audit_queue": "audit queue",
                     "pool_timeouts": "pool timeouts", "audit_dropped": "audit dropped",
                     "durability_refusals": "durability refusals"}
# Every served request is audited, and on a hosted runner the disk under the database volume is the limit: the
# database, its pg_wal and its WAL archive, as the superuser over the pod's socket, before and after the load.
POSTGRES_DATA = "/var/lib/postgresql/data"
STORAGE_SQL = (f"SELECT pg_database_size('{DATABASE}'), (SELECT coalesce(sum(size), 0) FROM pg_ls_waldir()), "
               f"(SELECT coalesce(sum((pg_stat_file('{WAL_ARCHIVE}/' || name)).size), 0) "
               f"FROM pg_ls_dir('{WAL_ARCHIVE}') AS name)")
# Load reference targets of docs/deployment/qualification.md#load-reference-targets, as the profile holds them:
# what load_reference_targets() gives for the baseline run 48406570871 (9 December 2026); reference targets for
# one shared hosted runner, not SLOs.
LOAD_TARGETS = {"steady-c25": {"p95_ms": 800, "p99_ms": 1250, "max_error_rate": 0.001},
                "peak-c100": {"p99_ms": 3200, "max_error_rate": 0.005, "min_requests_per_second": 70}}
# The specification's suggested error rates, which the baseline rule keeps.
LOAD_ERROR_RATES = {"steady-c25": 0.001, "peak-c100": 0.005}
LOAD_SLO_SOURCE = ("Load: the reference profile docs/deployment/qualification/reference/load-profile.json, "
                   "baseline reference targets of docs/deployment/qualification.md#load-reference-targets; "
                   "reference targets, not SLOs.")
POD_NAME = re.compile(r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?")
SCENARIO_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
SAFE_TEXT = re.compile(r"[A-Za-z0-9 ._:/+-]{1,200}")

CONTEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,252}")
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
SOURCE_SHA = re.compile(r"[0-9a-f]{40}")
SOURCE_REF = re.compile(r"refs/heads/main|refs/tags/v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
                        r"(?:-rc\.[1-9][0-9]*)?")
KIT_REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9._/-]{1,200}")
IDENTITY_DEFAULTS = ("GITHUB_SHA", "GITHUB_REF", "CANDIDATE_DIGEST", "GITHUB_REPOSITORY")


class StepFailed(Exception):
    """A step ran and failed; the message is safe for a public job log. `output` is what a command that
    was stopped had printed so far."""

    def __init__(self, message, output=""):
        super().__init__(message)
        self.output = output


class Unrestored(StepFailed):
    """The audit-outage drill could not establish that a fault was undone, so it runs no further fault."""


class Runner:
    """Runs one external command, or sends the one anonymous HTTP request of the upgrade drill's warm-up. A command's
    stdin and environment never reach the terminal or a record. It is also the clock every wait polls by, so that
    the tests can give the driver one that does not sleep."""

    @staticmethod
    def monotonic():
        return time.monotonic()

    @staticmethod
    def sleep(seconds):
        time.sleep(seconds)

    @staticmethod
    def http_status(url, timeout):
        """One anonymous GET of `url` through the kit's own opener, which follows no redirect, as the observer's probes
        go: the status code, or `error:` and the kit's fixed class of the transport failure, never its text."""
        request = urllib.request.Request(url, method="GET", headers={"user-agent": "greengateway-qualification/1"})
        try:
            with q.http_opener().open(request, timeout=timeout) as response:
                response.read(q.MAX_RESPONSE_BYTES)
                return response.status
        except urllib.error.HTTPError as failure:
            failure.close()
            return failure.code
        except (urllib.error.URLError, OSError, ValueError) as failure:
            return f"error:{q.error_class(failure)}"

    def run(self, command, *, stdin=None, env=None, timeout=WAIT_SECONDS + 60, session=False, cwd=None):
        command = [str(part) for part in command]
        if session:
            return self.run_in_session(command, stdin, env, timeout, cwd)
        try:
            return subprocess.run(command, input=stdin, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", env=env, timeout=timeout, cwd=cwd)
        except FileNotFoundError as error:
            raise InputError(f"{Path(command[0]).name} was not found") from error
        except OSError as error:
            raise InputError(f"{Path(command[0]).name} could not be started: "
                             f"{error.strerror or type(error).__name__}") from error
        except subprocess.TimeoutExpired as error:
            raise StepFailed(f"{Path(command[0]).name} did not finish within {timeout} s") from error

    @staticmethod
    def run_in_session(command, stdin, env, timeout, cwd=None):
        """Run in a new session, so that a timeout stops the whole process group: the kit's observer and
        the fault command it started, or the load suite and its load generators. Without it they would
        outlive the command that was stopped."""
        try:
            process = subprocess.Popen(command, stdin=subprocess.PIPE if stdin is not None else None,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                                       errors="replace", env=env, start_new_session=True, cwd=cwd)
        except FileNotFoundError as error:
            raise InputError(f"{Path(command[0]).name} was not found") from error
        except OSError as error:
            raise InputError(f"{Path(command[0]).name} could not be started: "
                             f"{error.strerror or type(error).__name__}") from error
        try:
            stdout, stderr = process.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            killpg = getattr(os, "killpg", None)
            try:
                if killpg is None:
                    process.kill()
                else:
                    killpg(process.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            except (ProcessLookupError, PermissionError):
                pass
            try:
                stdout, stderr = process.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                stdout, stderr = "", ""
            raise StepFailed(f"{Path(command[0]).name} did not finish within {timeout} s; it was stopped with "
                             "everything it had started", output=(stdout or "") + (stderr or "")) from error
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)

    @staticmethod
    def forward(command):
        """A `kubectl port-forward` that lives until its close(); see Forward."""
        return Forward(command)


class Forward:
    """`kubectl port-forward <target> :<port> --address 127.0.0.1` on a local port kubectl chooses, read from
    its `Forwarding from` line. A thread reads kubectl's output for the whole life of the forward, so its
    `Handling connection` lines never fill the pipe; nothing it prints reaches the terminal."""

    READY = re.compile(r"Forwarding from 127\.0\.0\.1:(\d+) -> \d+")

    def __init__(self, command, seconds=FORWARD_SECONDS):
        command = [str(part) for part in command]
        self.port = None
        try:
            self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                            stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        except FileNotFoundError as error:
            raise InputError(f"{Path(command[0]).name} was not found") from error
        except OSError as error:
            raise InputError(f"{Path(command[0]).name} could not be started: "
                             f"{error.strerror or type(error).__name__}") from error
        found = threading.Event()

        def read():
            for line in self.process.stdout:
                if self.port is None:
                    match = self.READY.search(line)
                    if match:
                        self.port = int(match.group(1))
                        found.set()
            found.set()
        threading.Thread(target=read, daemon=True).start()
        found.wait(seconds)
        if self.port is None:
            self.close()
            raise StepFailed(f"kubectl port-forward to {command[command.index('port-forward') + 1]} reported no "
                             f"local port within {seconds} s")

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(5)


def local_get(port, path):
    """GET http://127.0.0.1:<port><path>, the far end of a port-forward: never through a proxy and never
    redirected. The body as text; a failure is named by its class only."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), q.NoRedirect())
    shown_path = path.split("?")[0]
    try:
        with opener.open(f"http://127.0.0.1:{port}{path}", timeout=HTTP_SECONDS) as response:
            body = response.read(HTTP_LIMIT + 1)
    except urllib.error.HTTPError as error:
        error.close()
        raise StepFailed(f"GET {shown_path} answered HTTP {error.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise StepFailed(f"GET {shown_path} through the port-forward failed ({q.error_class(error)})") from None
    if len(body) > HTTP_LIMIT:
        raise StepFailed(f"GET {shown_path} answered more than {HTTP_LIMIT} bytes")
    return body.decode("utf-8", errors="replace")


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64(data):
    return base64.b64encode(data.encode("utf-8") if isinstance(data, str) else data).decode("ascii")


def cluster_ranges():
    """The reference cluster's pod and Service ranges, as kind-config.yaml fixes them."""
    text = KIND_CONFIG.read_text(encoding="utf-8")
    ranges = {name: ipaddress.ip_network(value, strict=True)
              for name, value in re.findall(r'^\s*(podSubnet|serviceSubnet):\s*"([^"]+)"', text, re.M)}
    if set(ranges) != {"podSubnet", "serviceSubnet"}:
        raise InputError("kind-config.yaml does not name exactly one podSubnet and one serviceSubnet")
    return ranges


def runner_cidr(value):
    """The runner's source range for the ingress ipBlock: a private IPv4 network, never a catch-all,
    and never one that also admits the cluster's own pods or Services."""
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected an IPv4 network such as 172.18.0.0/16") from error
    if network.version != 4 or network.prefixlen < 8 or not network.is_private:
        raise argparse.ArgumentTypeError("the runner CIDR must be a private IPv4 network of /8 or narrower")
    try:
        ranges = cluster_ranges()
    except (OSError, ValueError, InputError) as error:
        raise argparse.ArgumentTypeError("the reference cluster's pod and Service ranges could not be read "
                                         "from kind-config.yaml") from error
    overlapping = [f"{name} {cluster}" for name, cluster in sorted(ranges.items()) if network.overlaps(cluster)]
    if overlapping:
        raise argparse.ArgumentTypeError("the runner CIDR overlaps the reference cluster's "
                                         + " and ".join(overlapping) + " (kind-config.yaml), so the ipBlock "
                                         "would also admit pods or Services")
    return str(network)


def pattern_argument(pattern, message):
    def parse(value):
        if not pattern.fullmatch(value):
            raise argparse.ArgumentTypeError(message)
        return value
    return parse


def drill_name(value):
    if value not in DRILLS:
        raise argparse.ArgumentTypeError("expected one of " + ", ".join(DRILLS))
    return value


def fault_seconds(value):
    if not re.fullmatch(r"[1-9][0-9]{0,3}", value) or int(value) > FAULT_SECONDS_MAX:
        raise argparse.ArgumentTypeError(f"expected whole seconds from 1 to {FAULT_SECONDS_MAX}")
    return int(value)


def reference_target(measured_seconds, kind):
    """The committed reference target for one value a baseline run measured: twice it, rounded up to the
    next 30 s for a recovery time (rto) and to the next 5 s for a recovery point (rpo), never below one
    step."""
    step = {"rto": 30, "rpo": 5}[kind]
    return max(step, math.ceil(2 * measured_seconds / step) * step)


def items_of(document):
    items = document.get("items") if isinstance(document, dict) else None
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def postgres_statefulsets(document):
    """The reference PostgreSQL StatefulSets of a `kubectl get statefulsets -o json` document, by name."""
    found = {}
    for item in items_of(document):
        name = (item.get("metadata") or {}).get("name")
        spec = item.get("spec") or {}
        template = spec.get("template") or {}
        labels = (template.get("metadata") or {}).get("labels") or {}
        if not isinstance(name, str) or labels.get(POSTGRES_LABEL[0]) != POSTGRES_LABEL[1]:
            continue
        containers = (template.get("spec") or {}).get("containers") or []
        found[name] = {"labels": dict(labels),
                       "match": dict((spec.get("selector") or {}).get("matchLabels") or {}),
                       "replicas": spec.get("replicas"),
                       "ready": (item.get("status") or {}).get("readyReplicas") or 0,
                       "image": next((str(c.get("image") or "") for c in containers
                                      if isinstance(c, dict) and c.get("name") == "postgres"), "")}
    return found


def serving(selector, statefulsets):
    """The StatefulSets at one replica whose pods a Service with this selector sends traffic to."""
    if not isinstance(selector, dict) or not selector:
        return []
    return sorted(name for name, facts in statefulsets.items()
                  if facts["replicas"] == 1 and q.selector_matches({"matchLabels": selector}, facts["labels"]))


def label_selector(labels):
    return ",".join(f"{key}={value}" for key, value in sorted(labels.items()))


def json_pointer(key):
    return key.replace("~", "~0").replace("/", "~1")


def psql_arguments(pod, sql=None):
    """psql inside a PostgreSQL pod, over its socket as the image's postgres user (peer authentication:
    no password exists anywhere); the SQL as one -c argument, or on stdin."""
    command = ["exec"] + (["-i"] if sql is None else []) + [pod, "-c", "postgres", "--", "psql", "--no-psqlrc",
                                                            "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres",
                                                            "-d", DATABASE]
    return command + (["-c", sql] if sql is not None else ["-f", "-"])


def tls_ping_arguments(pod, host):
    """pg_isready inside a PostgreSQL pod, over TCP to the pod's own loopback address, with TLS verified (verify-full)
    against the run's CA for `host`, the name clients dial (`hostaddr` only chooses the address). It exits 0 only when
    the server answers on TCP after a verified handshake; an authentication request or refusal counts, and no password
    exists to send. The image's temporary first-start server listens on the socket only, so it never passes."""
    conninfo = (f"host={host} hostaddr=127.0.0.1 port=5432 dbname={DATABASE} user=postgres sslmode=verify-full "
                f"sslrootcert={POSTGRES_CA} gssencmode=disable")
    return ["exec", pod, "-c", "postgres", "--", "pg_isready", "--quiet", "--timeout=5", f"--dbname={conninfo}"]


def psql_rows(output):
    """psql -qAt output as rows of fields; a SET command tag, if one is printed, is no row."""
    return [line.strip().split("|") for line in output.splitlines() if line.strip() and line.strip() != "SET"]


def plain_count(text, what):
    if not re.fullmatch(r"0|[1-9][0-9]*", text):
        raise StepFailed(f"{what} printed a value that is not a count")
    return int(text)


def parse_counts(rows, what="the count query"):
    """Restore check 5's counts as [{"table": ..., "rows": ...}]: a table name is a value, never a key, so
    that `service_tokens` is never read as a key that names a secret."""
    counts = {}
    for row in rows:
        if len(row) != 3 or row[0] != "count" or row[1] not in COUNTED_TABLES or row[1] in counts:
            raise StepFailed(f"{what} printed an unexpected line")
        counts[row[1]] = plain_count(row[2], what)
    if set(counts) != set(COUNTED_TABLES):
        raise StepFailed(f"{what} did not print the five counts")
    return [{"table": table, "rows": counts[table]} for table in COUNTED_TABLES]


def counts_text(counts):
    return ", ".join(f"{entry['table']} {entry['rows']}" for entry in counts)


def read_counts(path):
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InputError("--counts is not the drill's count snapshot") from error
    counts = document.get("counts") if isinstance(document, dict) else None
    if not isinstance(counts, list) or [entry.get("table") if isinstance(entry, dict) else None
                                        for entry in counts] != list(COUNTED_TABLES) \
            or not all(type(entry.get("rows")) is int and entry["rows"] >= 0 for entry in counts):
        raise InputError("--counts does not hold the five counts")
    return counts


def restore_checks(output, before, mode="failover"):
    """Restore checks 2 to 5 of docs/deployment/backup-and-recovery.md from CHECKS_SQL's output. After a
    failover the control-plane counts must equal the snapshot taken before it; after a restore to a target
    (mode "restore") no count may exceed the source's, taken after the target, since a higher one means
    another database. Returns the checks and the counts; details hold counts and fixed words only."""
    what = "the restore checks"
    shapes = {"binding": 3, "policy_active": 2, "audit_stream": 4, "projector": 3}
    values, counted = {}, []
    for row in psql_rows(output):
        if row[0] == "count":
            counted.append(row)
        elif row[0] in shapes and len(row) == shapes[row[0]] and row[0] not in values:
            values[row[0]] = row[1:]
        else:
            raise StepFailed(f"{what} printed an unexpected line")
    if set(values) != set(shapes):
        raise StepFailed(f"{what} did not print every check")
    after = parse_counts(counted, what)
    bound = plain_count(values["binding"][0], what)
    named = values["binding"][1] == DEPLOYMENT_ID
    active = plain_count(values["policy_active"][0], what)
    rows, span, head = (plain_count(value, what) for value in values["audit_stream"])
    checkpoint = plain_count(values["projector"][1], what)
    old = {entry["table"]: entry["rows"] for entry in before}
    new = {entry["table"]: entry["rows"] for entry in after}
    changed = [table for table in FAILOVER_EQUAL_TABLES if old[table] != new[table]]

    def check(index, name, ok, detail):
        return {"check": index, "name": name, "status": "passed" if ok else "failed", "detail": detail}
    if mode == "restore":
        counts = check(5, "counts", all(new[table] <= old[table] for table in COUNTED_TABLES),
                       ", ".join(f"{table} {new[table]} (source {old[table]} after the target)"
                                 for table in COUNTED_TABLES))
    else:
        counts = check(5, "counts", not changed,
                       ", ".join(f"{table} {new[table]} (before {old[table]})" for table in FAILOVER_EQUAL_TABLES)
                       + "; " + ", ".join(f"{table} {new[table]} (before {old[table]}, not judged: the drill's own "
                                          "traffic adds to it)" for table in COUNTED_TABLES
                                          if table not in FAILOVER_EQUAL_TABLES))
    checks = [
        check(2, "deployment binding", bound == 1 and named,
              f"{bound} row{'s' if bound != 1 else ''}, " + (f"naming {DEPLOYMENT_ID}" if named
                                                             else "not naming this deployment")),
        check(3, "active policy", active == 1, f"{active} row{'s' if active != 1 else ''}"),
        check(4, "audit stream and projector checkpoint", rows == span and checkpoint <= head,
              f"{rows} rows, span {span}, head {head}; checkpoint {checkpoint}"),
        counts,
    ]
    return checks, after


def marker_lines(output, run_id):
    """The request IDs the marker query printed, sorted and unique; anything else fails the read."""
    pattern = re.compile(re.escape(run_id) + r"-\d{" + str(q.MARKER_DIGITS) + "}")
    lines = set()
    for line in output.splitlines():
        line = line.strip()
        if not line or line == "SET":
            continue
        if not pattern.fullmatch(line):
            raise StepFailed("the marker query printed a line that is not a marker of this observation")
        lines.add(line)
    return sorted(lines)


def render_drill_files(drill, directory, image, cidr=None, predecessor=None):
    """A drill's own overlay files (deploy/qualification-reference/<drill>/) with the release under test and,
    in the file that holds its placeholder, the runner CIDR bootstrap read. The upgrade drill's
    PREDECESSOR_FILES get the predecessor release instead."""
    expected = DRILL_FILES[drill]
    sources = sorted((OVERLAY / drill).glob("*.yaml"))
    if [source.name for source in sources] != sorted(expected):
        raise InputError(f"the overlay's {drill} files differ from the ones the drill applies")
    if drill == "upgrade" and not predecessor:
        raise InputError("the upgrade drill's files need the predecessor's image")
    directory.mkdir(parents=True, exist_ok=True)
    rendered = {}
    for source in sources:
        text = source.read_text(encoding="utf-8")
        if len(PLACEHOLDER_IMAGE.findall(text)) != expected[source.name]:
            raise InputError(f"{drill}/{source.name} does not hold the gateway image placeholder exactly as expected")
        runs = predecessor if drill == "upgrade" and source.name in PREDECESSOR_FILES else image
        text = PLACEHOLDER_IMAGE.sub(lambda _: runs, text)
        holds_cidr = source.name == DRILL_CIDR_FILES.get(drill)
        if text.count(PLACEHOLDER_CIDR) != (1 if holds_cidr else 0):
            raise InputError(f"{drill}/{source.name} does not hold the runner CIDR placeholder exactly as expected")
        if holds_cidr:
            if not cidr:
                raise InputError(f"{drill}/{source.name} needs the runner CIDR, which this run's bootstrap reads")
            text = text.replace(PLACEHOLDER_CIDR, f"cidr: {cidr}")
        rendered[source.name] = directory / source.name
        rendered[source.name].write_text(text, encoding="utf-8")
    return rendered


def overlay_value(file, configmap, key):
    """One value of a ConfigMap at the reference overlay's top level, which the upgrade drill runs as it is."""
    for item in q.manifest_objects([str(OVERLAY / file)]):
        if item.get("kind") == "ConfigMap" and (item.get("metadata") or {}).get("name") == configmap:
            value = (item.get("data") or {}).get(key)
            if isinstance(value, str) and value.strip():
                return value
    raise InputError(f"{file} holds no ConfigMap {configmap} with {key}")


def bootstrap_grants():
    """The GRANT statements of 11-bootstrap-roles.yaml, which the upgrade drill gives its scratch database's roles."""
    lines = [line.strip() for line in overlay_value("11-bootstrap-roles.yaml", "gg-ref-bootstrap-roles-sql",
                                                    "roles.sql").splitlines() if line.strip().startswith("GRANT ")]
    if not lines:
        raise InputError("11-bootstrap-roles.yaml grants the roles nothing")
    return lines


def read_matrix(path=None):
    """The upgrade support matrix (docs/deployment/upgrade-support-matrix.json) of this checkout: this build's
    schema, which the release under test must be at, and the schema steps it lists."""
    try:
        document = json.loads(Path(MATRIX if path is None else path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InputError("docs/deployment/upgrade-support-matrix.json cannot be read") from error
    build = document.get("this_build") if isinstance(document, dict) else None
    steps = document.get("schema_steps") if isinstance(document, dict) else None
    schema = build.get("manifest_versions") if isinstance(build, dict) else None
    if type(schema) is not int or schema < 1 or not isinstance(steps, list):
        raise InputError("docs/deployment/upgrade-support-matrix.json names no schema of this build or no schema steps")
    return schema, [step for step in steps if isinstance(step, dict) and type(step.get("from")) is int
                    and type(step.get("to")) is int]


def upgrade_step(matrix, from_schema):
    """The one step the upgrade drill runs: the matrix's step from the schema the predecessor's own migrate built
    to the release's, by the coordinated procedure. Any other pair is refused before anything is drained."""
    to, steps = matrix
    if from_schema == to:
        raise InputError(f"the predecessor already runs schema {to}, this build's: a pair without a schema change "
                         "has no coordinated schema step, which is what the reference drill implements; nothing was "
                         "drained")
    found = [step for step in steps if step["from"] == from_schema and step["to"] == to]
    if len(found) != 1:
        raise InputError(f"docs/deployment/upgrade-support-matrix.json lists no step from schema {from_schema}, which "
                         f"the predecessor's own migrate built, to schema {to}, this build's, so the pair has no "
                         "supported procedure; nothing was drained")
    procedure = found[0].get("procedure")
    if procedure != UPGRADE_PROCEDURE:
        shown_procedure = procedure if isinstance(procedure, str) and re.fullmatch(r"[a-z_]{1,32}", procedure) \
            else "unnamed"
        raise InputError(f"the matrix's step from schema {from_schema} to {to} is {shown_procedure}, and the reference "
                         f"drill implements the {UPGRADE_PROCEDURE} procedure only; nothing was drained")
    migration = found[0].get("migration")
    return {"from": from_schema, "to": to, "procedure": procedure,
            "migration": migration if isinstance(migration, str) and re.fullmatch(r"[a-z0-9_]{1,64}", migration)
            else None}


def pull_failures(pods):
    """(container, reason) for every container of these pods that waits because its image cannot be pulled."""
    found = set()
    for pod in pods:
        status = pod.get("status") or {}
        for container in (status.get("initContainerStatuses") or []) + (status.get("containerStatuses") or []):
            if not isinstance(container, dict):
                continue
            reason = safe_word(((container.get("state") or {}).get("waiting") or {}).get("reason"))
            if reason in PULL_FAILURES:
                name = container.get("name")
                found.add((name if q.DNS_LABEL.fullmatch(str(name)) else "a container", reason))
    return sorted(found)


def upgrade_state_sql(to=None, head=None):
    """The scratch database's state the upgrade drill compares across the upgrade, as the migration role: the
    ledger, the deployment binding, the active policy and the audit stream; after it also who applied the release's
    migration and how many audit stream positions from before the upgrade are still there."""
    sql = (f"SET ROLE {MIGRATION_ROLE};\n"
           "SELECT 'ledger', coalesce(max(version), 0) FROM greengateway.schema_migrations;\n"
           "SELECT 'binding', count(*), coalesce(min(deployment_id), '') FROM greengateway.deployment_binding;\n"
           "SELECT 'policy_active', count(*), coalesce(min(active_version), 0), coalesce(min(document_etag), '') "
           "FROM greengateway.policy_active;\n"
           "SELECT 'audit_stream', count(*), coalesce(max(position) - min(position) + 1, 0), "
           "coalesce(max(position), 0) FROM greengateway.audit_stream;\n")
    if to is not None:
        sql += (f"SELECT 'applied_by', coalesce(min(applied_by), '') FROM greengateway.schema_migrations "
                f"WHERE version = {int(to)};\n"
                f"SELECT 'kept', count(*) FROM greengateway.audit_stream WHERE position <= {int(head)};\n")
    return sql


def parse_upgrade_state(output):
    """upgrade_state_sql's answer. The active policy's ETag is kept for comparison only and never recorded."""
    what = "the upgrade's state query"
    shapes = {"ledger": 2, "binding": 3, "policy_active": 4, "audit_stream": 4, "applied_by": 2, "kept": 2}
    values = {}
    for row in psql_rows(output):
        if row[0] not in shapes or len(row) != shapes[row[0]] or row[0] in values:
            raise StepFailed(f"{what} printed an unexpected line")
        values[row[0]] = row[1:]
    if not {"ledger", "binding", "policy_active", "audit_stream"} <= set(values):
        raise StepFailed(f"{what} did not print every value")
    rows, span, head = (plain_count(value, what) for value in values["audit_stream"])
    state = {"ledger": plain_count(values["ledger"][0], what),
             "binding_rows": plain_count(values["binding"][0], what),
             "binding_named": values["binding"][1] == UPGRADE_DEPLOYMENT_ID,
             "policy_rows": plain_count(values["policy_active"][0], what),
             "policy_version": plain_count(values["policy_active"][1], what),
             "policy_etag": values["policy_active"][2],
             "audit_rows": rows, "audit_span": span, "audit_head": head}
    if "applied_by" in values:
        state["applied_by"] = values["applied_by"][0] if ROLE_NAME.fullmatch(values["applied_by"][0]) else "unknown"
    if "kept" in values:
        state["kept"] = plain_count(values["kept"][0], what)
    return state


def recorded_state(state):
    """A state for a record: counts and identifiers, never the policy's ETag."""
    return {key: value for key, value in state.items() if key != "policy_etag"}


def backup_start(label):
    """(start segment, timeline) of a base backup, from its backup_label's text."""
    start = re.search(r"^START WAL LOCATION: [0-9A-F]{1,8}/[0-9A-F]{1,8} \(file ([0-9A-F]{24})\)$", label, re.M)
    timeline = re.search(r"^START TIMELINE: ([1-9][0-9]{0,9})$", label, re.M)
    if not start or not timeline or int(start.group(1)[:8], 16) != int(timeline.group(1)):
        raise StepFailed("the base backup's backup_label does not name its start segment and timeline")
    return start.group(1), int(timeline.group(1))


def segment_number(name, size):
    """A WAL segment's number on its timeline, for segments of `size` bytes."""
    return int(name[8:16], 16) * (0x100000000 // size) + int(name[16:], 16)


def segment_name(timeline, number, size):
    per_id = 0x100000000 // size
    return f"{timeline:08X}{number // per_id:08X}{number % per_id:08X}"


def wal_to_copy(names, start, last, size):
    """What a restore to a target before the end of segment `last` needs from an archive listing: every
    segment of the backup's timeline from its start segment to `last`, which must all be there, and every
    timeline history file. Never a segment after `last` (it may still be being written), of another
    timeline, a .partial or a backup history file."""
    if start[:8] != last[:8]:
        raise StepFailed(f"the closed segment {last} is not on the base backup's timeline")
    first, final = segment_number(start, size), segment_number(last, size)
    if final < first:
        raise StepFailed(f"the closed segment {last} lies before the base backup's start {start}")
    timeline, present = int(start[:8], 16), set(names)
    segments = [segment_name(timeline, number, size) for number in range(first, final + 1)]
    missing = [name for name in segments if name not in present]
    if missing:
        raise StepFailed(f"the archive lacks {len(missing)} of the {len(segments)} segments from {start} to {last}, "
                         f"the first {missing[0]}")
    return segments, sorted(name for name in names if HISTORY_FILE.fullmatch(name))


def recovery_target(markers):
    """The pitr drill's recovery target: midway between the acknowledgement of one served marker and the
    sending of the next one, both served, the middle such pair of the window, truncated to milliseconds and
    strictly between the two. With required audit durability the first one's decision record committed before
    its response, and the second one's after it was sent. Returns (target, first, second)."""
    pairs = []
    for first, second in zip(markers, markers[1:]):
        if not (first.get("ok") and second.get("ok") and second.get("seq") == first.get("seq", 0) + 1):
            continue
        acknowledged = q.parse_iso(first.get("acknowledged_at"), "a marker")
        sent = q.parse_iso(second.get("sent_at"), "a marker")
        if (sent - acknowledged).total_seconds() >= TARGET_ROOM_SECONDS:
            pairs.append((acknowledged, sent, first, second))
    if not pairs:
        raise StepFailed("no two consecutive markers were both served with room for a recovery target between them")
    acknowledged, sent, first, second = pairs[len(pairs) // 2]
    target = acknowledged + (sent - acknowledged) / 2
    target = target.replace(microsecond=target.microsecond // 1000 * 1000)
    if not acknowledged < target < sent:
        raise StepFailed("the recovery target does not lie strictly between the two markers")
    return target, first, second


def postgres_time(moment):
    """A recovery_target_time PostgreSQL reads: UTC, to the millisecond."""
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M:%S") + f".{moment.microsecond // 1000:03d}+00"


def target_argument(value):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value):
        raise argparse.ArgumentTypeError("expected a UTC time to the millisecond, YYYY-MM-DDTHH:MM:SS.mmmZ")
    try:
        return q.parse_iso(value, "--target")
    except InputError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def scram_verifier(password, salt=None, iterations=SCRAM_ITERATIONS):
    """PostgreSQL's SCRAM-SHA-256 verifier of a password (RFC 5802, RFC 7677), which PostgreSQL stores as it
    is: the password itself never reaches the server, its log or psql's error text."""
    salt = secrets.token_bytes(16) if salt is None else salt
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


def generated_item(namespace, kind, name, data, labels):
    """A generated Secret or ConfigMap, for `kubectl create -f -` on stdin."""
    body = {"apiVersion": "v1", "kind": kind, "metadata": {"name": name, "namespace": namespace, "labels": labels}}
    if kind == "Secret":
        body.update(type="Opaque", data={key: b64(value) for key, value in data.items()})
    else:
        body["data"] = data
    return body


def container_status(pod, name, init=False):
    statuses = (pod.get("status") or {}).get("initContainerStatuses" if init else "containerStatuses") or []
    return next((status for status in statuses if isinstance(status, dict) and status.get("name") == name), {})


def safe_word(value):
    """A Kubernetes reason as printed: a plain word, or nothing."""
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z]{1,64}", value) else None


def exit_code(state):
    code = (state or {}).get("exitCode")
    return code if type(code) is int else None


def restore_problem(pod):
    """Why the scratch PostgreSQL pod can no longer reach the target, or None while it still may: its restore
    init container stopped with an error or cannot start, or its server stopped (PostgreSQL stops with FATAL when
    the WAL ends before the target) or cannot start."""
    init = container_status(pod, "restore", init=True)
    for terminated in (((init.get("state") or {}).get("terminated")), ((init.get("lastState") or {}).get("terminated"))):
        if isinstance(terminated, dict) and exit_code(terminated) != 0:
            return f"the restore init container exited {exit_code(terminated)}"
    server = container_status(pod, "postgres")
    terminated = (server.get("lastState") or {}).get("terminated") or (server.get("state") or {}).get("terminated")
    restarts = server.get("restartCount") if type(server.get("restartCount")) is int else 0
    if restarts or terminated:
        return (f"the scratch PostgreSQL stopped during recovery (exit code {exit_code(terminated)}, restarts "
                f"{restarts})")
    for name, status in (("restore init container", init), ("scratch PostgreSQL", server)):
        waiting = safe_word(((status.get("state") or {}).get("waiting") or {}).get("reason"))
        if waiting in q.STARTUP_FAILURES:
            return f"the {name} cannot start ({waiting})"
    return None


def container_lines(pod):
    """One line per container of a pod: its state, reason, exit code and restarts; values are checked words
    and numbers only."""
    status = pod.get("status") or {}
    lines = []
    for container in (status.get("initContainerStatuses") or []) + (status.get("containerStatuses") or []):
        if not isinstance(container, dict):
            continue
        state = container.get("state") or {}
        kind = next(iter(state), "unknown")
        detail = state.get(kind) if isinstance(state.get(kind), dict) else {}
        reason, code = safe_word(detail.get("reason")), exit_code(detail)
        name = container.get("name") if q.DNS_LABEL.fullmatch(str(container.get("name"))) else "a container"
        restarts = container.get("restartCount") if type(container.get("restartCount")) is int else 0
        lines.append(f"{name}: {safe_word(kind) or 'unknown'}" + (f", {reason}" if reason else "")
                     + (f", exit code {code}" if code is not None else "") + f", restarts {restarts}")
    return lines


def log_phrases(text):
    """Which LOG_PHRASES a log holds, and how many FATAL and PANIC lines: fixed words only."""
    found = [said for phrase, said in LOG_PHRASES if phrase in text]
    fatal = sum(1 for line in text.splitlines() if "FATAL:" in line or "PANIC:" in line)
    return found + ([f"{fatal} FATAL or PANIC line{'s' if fatal != 1 else ''}"] if fatal else [])


def number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def shown_answer(status, error=None):
    """What one probe got, safe for a public log: its HTTP status, `error:` and the kit's fixed class of a transport
    failure, or "no answer"."""
    if type(status) is int and 100 <= status <= 599:
        return str(status)
    if isinstance(status, str) and re.fullmatch(r"error:[a-z]{1,16}", status):
        return status
    if isinstance(error, str) and re.fullmatch(r"[a-z]{1,16}", error):
        return f"error:{error}"
    return "no answer"


def answers_text(answers):
    """{answer: count} as `200 (5), error:connection (2)`."""
    return ", ".join(f"{answer} ({count})" for answer, count in sorted(answers.items()))


def baseline_summary(observation):
    """Why an observation aborted on its baseline, as far as the kit's record shows it, safe for a public log: how many
    of its traffic samples failed, what they got (status codes or the kit's error classes, with counts) and where the
    failing ones fell; or, when every traffic sample succeeded, that a cluster sample was the unhealthy one, which the
    record does not keep."""
    samples = [sample for sample in observation.get("markers") or [] if isinstance(sample, dict)]
    if not samples:
        return "its record holds no traffic sample"
    failing = [sample for sample in samples if sample.get("ok") is not True]
    if not failing:
        replicas = (observation.get("parameters") or {}).get("expected_replicas")
        expected = f"exactly {replicas} pods" if type(replicas) is int else "the expected pods"
        return (f"all {len(samples)} traffic samples succeeded, so a cluster sample was the unhealthy one: it did not "
                f"show {expected}, all ready, or its kubectl call failed (the kit's record keeps no cluster samples)")
    answers = {}
    for sample in failing:
        answer = shown_answer(sample.get("status"), sample.get("error"))
        answers[answer] = answers.get(answer, 0) + 1
    numbers = sorted(sample["seq"] for sample in failing if type(sample.get("seq")) is int)
    where = f"; the first failing one was sample {numbers[0]} and the last sample {numbers[-1]}" if numbers else ""
    return f"{len(failing)} of its {len(samples)} traffic samples failed: {answers_text(answers)}{where}"


def url_origin(url):
    """A URL's scheme and authority, as `http://127.0.0.1:30080`."""
    parsed = urllib.parse.urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def warm_up_plan_line(url):
    """The plan's line for a warm-up (see WARM_UP_PASSES and Run.warm_up)."""
    return (f"GET {url}   # the warm-up, without the token: until it answers 200 {WARM_UP_PASSES} times in a row "
            f"{WARM_UP_INTERVAL_SECONDS:g} s apart, at most {WARM_UP_SECONDS} s, through the observer's own address")


def render_overlay(directory, image, cidr):
    """The overlay with the release under test (by digest) and, when known, the runner CIDR written in."""
    directory.mkdir(parents=True, exist_ok=True)
    rendered = []
    for source in sorted(OVERLAY.glob("*.yaml")):
        text = source.read_text(encoding="utf-8")
        expected = 1 if source.name in IMAGE_FILES else 0
        if len(PLACEHOLDER_IMAGE.findall(text)) != expected:
            raise InputError(f"{source.name} does not hold the gateway image placeholder exactly as expected")
        text = PLACEHOLDER_IMAGE.sub(image, text)
        if source.name == CIDR_FILE:
            if text.count(PLACEHOLDER_CIDR) != 1:
                raise InputError(f"{CIDR_FILE} does not hold the runner CIDR placeholder exactly once")
            if cidr:
                text = text.replace(PLACEHOLDER_CIDR, f"cidr: {cidr}")
        target = directory / source.name
        target.write_text(text, encoding="utf-8")
        rendered.append(target)
    return rendered


def kit_revision():
    """Which commit's kit, overlay and workflow ran, from the job's own GITHUB_SHA and GITHUB_REF.

    These never identify the release under test (that is --source-sha and --source-ref); they only say
    whether the evidence came from main's reviewed kit or from another branch."""
    sha, ref = os.environ.get("GITHUB_SHA", ""), os.environ.get("GITHUB_REF", "")
    if not SOURCE_SHA.fullmatch(sha):
        return ""
    return f"Kit revision {sha}" + (f" ({ref})" if KIT_REF.fullmatch(ref) else "") + "."


def shown(part):
    """A command part as the terminal shows it: the interpreter as python, repository paths relative."""
    text = str(part)
    if text == sys.executable:
        return "python"
    if not Path(text).is_absolute():
        return part.as_posix() if isinstance(part, Path) else text
    try:
        return Path(text).resolve().relative_to(ROOT).as_posix()
    except (ValueError, OSError):
        return text


def display(command):
    return shlex.join(shown(part) for part in command)


def described(command):
    """A failed command named safely: the program and its subcommand, never stdin or a value."""
    parts = [str(part) for part in command]
    name = "python" if parts[0] == sys.executable else Path(parts[0]).name
    rest = parts[1:]
    if name == "kubectl":
        while rest[:1] and rest[0] in ("--context", "--namespace"):
            rest = rest[2:]
        if rest[:2] == ["exec", "-i"]:
            rest = rest[:1] + rest[2:]
        return " ".join([name] + rest[:2])
    return " ".join([name] + [shown(part) for part in rest[:2]])


# -- the load drill's readings, formatted for one safe line each ---------------------------------------------

def load_reference_targets(baseline):
    """The load reference targets a baseline run sets, by the #389 Part 3 rule: each latency target twice the
    baseline's measured value, rounded up to the next 50 ms (never below 50 ms); each error rate the #389
    specification's suggested one; the throughput floor half the baseline's measured rate, rounded down to the
    next 10 requests a second. `baseline` maps each scenario of LOAD_TARGETS to its measured p95_ms, p99_ms,
    error_rate and requests_per_second. It chooses nothing, and raises ValueError, when a baseline error rate
    exceeds half its suggested target, or when the floor would be below 10: that run is reported instead."""
    targets = {}
    for scenario, slo in LOAD_TARGETS.items():
        measured, suggested = baseline[scenario], LOAD_ERROR_RATES[scenario]
        if measured["error_rate"] > suggested / 2:
            raise ValueError(f"{scenario}: the baseline error rate {measured['error_rate']} exceeds half of the "
                             f"suggested {suggested}, so no target is chosen from it")
        chosen = {key: max(50, math.ceil(2 * measured[key] / 50) * 50)
                  for key in ("p50_ms", "p95_ms", "p99_ms") if key in slo}
        chosen["max_error_rate"] = suggested
        if "min_requests_per_second" in slo:
            floor = math.floor(measured["requests_per_second"] / 2 / 10) * 10
            if floor < 10:
                raise ValueError(f"{scenario}: half the baseline rate {measured['requests_per_second']} rounds "
                                 "down below 10 requests a second, so no floor is chosen from it")
            chosen["min_requests_per_second"] = floor
        targets[scenario] = chosen
    return targets


def metrics_path(pod):
    """A gateway pod's /metrics through the API server's pod proxy: no port-forward and no local port."""
    return f"/api/v1/namespaces/{NAMESPACE}/pods/{pod}:{METRICS_PORT}/proxy/metrics"


def metric_totals(text):
    """The load drill's signals in one /metrics answer, each summed over its label sets, or None when the
    answer holds none of them. A counter family that is absent counts 0; a gauge that is absent is left out."""
    wanted = {name: key for key, name in {**LOAD_GAUGES, **LOAD_COUNTERS}.items()}
    totals = {}
    for line in (text or "").splitlines():
        match = METRIC_LINE.fullmatch(line.strip())
        if not match or match.group(1) not in wanted:
            continue
        try:
            value = float(match.group(3))
        except ValueError:
            continue
        if math.isfinite(value):
            key = wanted[match.group(1)]
            totals[key] = totals.get(key, 0.0) + value
    if not totals:
        return None
    for key in LOAD_COUNTERS:
        totals.setdefault(key, 0.0)
    return totals


def whole(value):
    return int(value) if isinstance(value, float) and value.is_integer() else value


def size_text(count):
    return f"{count / 2 ** 30:.2f} GiB" if count >= 2 ** 30 else f"{count / 2 ** 20:.1f} MiB"


def storage_line(storage, before=None):
    """The current primary's storage in one line; with `before`, each change since then."""
    def size(key):
        text = size_text(storage[key])
        if before is not None:
            change = storage[key] - before[key]
            text += f" ({'+' if change >= 0 else '-'}{size_text(abs(change))})"
        return text
    return (f"database {DATABASE} {size('database_bytes')}, pg_wal {size('wal_bytes')}, WAL archive "
            f"{size('archive_bytes')} on {storage['pod']}, the current primary; {size('available_bytes')} free of "
            f"{size_text(storage['filesystem_bytes'])} on the filesystem under its data volume")


def scenario_facts(scenario):
    """One scenario of slo-summary.json as the drill's record keeps it: names, verdicts and numbers only."""
    measured = scenario.get("measured") if isinstance(scenario.get("measured"), dict) else {}
    latency = measured.get("latency_ms") if isinstance(measured.get("latency_ms"), dict) else {}
    slo = scenario.get("slo") if isinstance(scenario.get("slo"), dict) else None
    name = scenario.get("name")
    return {"name": name if isinstance(name, str) and SCENARIO_NAME.fullmatch(name) else "unnamed",
            "verdict": scenario.get("verdict") if scenario.get("verdict") in ("passed", "failed", "observed")
            else "unjudged",
            "p95_ms": number(latency.get("p95")), "p99_ms": number(latency.get("p99")),
            "error_rate": number(measured.get("error_rate")),
            "requests_per_second": number(measured.get("requests_per_second")),
            "completed": number(measured.get("completed")),
            "targets": {key: number(value) for key, value in slo.items()} if slo else None,
            "failures": [text if isinstance(text, str) and SAFE_TEXT.fullmatch(text) else "not shown"
                         for text in scenario.get("failures") or []]}


def scenario_line(facts):
    """`steady-c25 passed: p95 41.0 ms, p99 88.0 ms, error rate 0.000000, 812.4 rps (reference targets ...)`"""
    def shown_number(value, form, unit=""):
        return "unmeasured" if value is None else f"{value:{form}}{unit}"
    figures = [f"p95 {shown_number(facts['p95_ms'], '.1f', ' ms')}",
               f"p99 {shown_number(facts['p99_ms'], '.1f', ' ms')}",
               f"error rate {shown_number(facts['error_rate'], '.6f')}",
               f"{shown_number(facts['requests_per_second'], '.1f')} rps"]
    targets = facts["targets"]
    if targets:
        words = [f"{key[:3]} {whole(float(targets[key]))} ms" for key in ("p50_ms", "p95_ms", "p99_ms")
                 if targets.get(key) is not None]
        if targets.get("max_error_rate") is not None:
            words.append(f"error rate {targets['max_error_rate']:g}")
        if targets.get("min_requests_per_second") is not None:
            words.append(f"at least {targets['min_requests_per_second']:g} rps")
        tail = "(reference targets " + ", ".join(words) + ")"
    else:
        tail = "(observe only, no target)"
    return f"{facts['name']} {facts['verdict']}: {', '.join(figures)} {tail}"


def replica_line(entry):
    """`replica-1 during the load: in-flight max 31, ..., restarts +0 (104 samples, 0 failed reads)`"""
    words = [f"{LOAD_SIGNAL_WORDS[key]} max " + ("unread" if entry[f"{key}_max"] is None
                                                  else str(whole(entry[f"{key}_max"]))) for key in LOAD_GAUGES]
    words += [f"{LOAD_SIGNAL_WORDS[key]} " + ("unknown" if entry[f"{key}_increase"] is None
                                              else f"+{whole(entry[f'{key}_increase'])}") for key in LOAD_COUNTERS]
    if entry["replaced"]:
        words.append("replaced during the load")
    else:
        words.append("restarts " + ("unknown" if entry["restarts"] is None else f"+{entry['restarts']}"))
    return (f"{entry['replica']} during the load: {', '.join(words)} ({entry['samples']} samples, "
            f"{entry['failed_reads']} failed reads)")


# -- Part 3: alert and audit-outage ------------------------------------------------------------------------


def safe_name(value):
    """A name read from Prometheus, as it may appear in a job log line."""
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_:.-]{1,200}", value) else "<unexpected name>"


def shipped_rules(text):
    """The rule groups and the alert rules of docs/deployment/alerts/greengateway.rules.yml, in order."""
    return (re.findall(r"^  - name: (\S+)[ \t]*$", text, re.M), re.findall(r"^      - alert: (\S+)[ \t]*$", text, re.M))


def prometheus_problems(state):
    """Why Prometheus's state does not yet carry the routing proof; the scraped replicas never count here."""
    if "unreadable" in state:
        return [f"Prometheus's API could not be read: {state['unreadable']}"]
    problems = []
    if state["groups_missing"]:
        problems.append("Prometheus did not load the shipped rule groups " + ", ".join(state["groups_missing"]))
    if state["rules_missing"]:
        problems.append(f"{len(state['rules_missing'])} shipped alert rules are not loaded, among them "
                        + ", ".join(state["rules_missing"][:3]))
    if state["rules_in_error"]:
        problems.append("shipped rules in error: " + ", ".join(state["rules_in_error"]))
    if state["rules_not_evaluated"]:
        problems.append(f"{len(state['rules_not_evaluated'])} shipped rules were not evaluated yet")
    if state["alertmanagers"] < 1:
        problems.append("Prometheus discovered no Alertmanager")
    return problems


def metric_counts(text):
    """One replica's audit counters from its /metrics: durability refusals and dropped audit events by
    reason, and the audit queue depth."""
    refusals, dropped, depth = {}, {}, None
    for line in text.splitlines():
        match = METRIC_LINE.fullmatch(line.strip())
        if not match or line.lstrip().startswith("#"):
            continue
        name, labels, value = match.groups()
        try:
            amount = float(value)
        except ValueError:
            continue
        if not math.isfinite(amount):
            continue
        if name in (REFUSALS_METRIC, DROPPED_METRIC):
            reason = re.search(r'reason="([a-z_]{1,32})"', labels or "")
            if reason:
                counted = refusals if name == REFUSALS_METRIC else dropped
                counted[reason.group(1)] = counted.get(reason.group(1), 0) + amount
        elif name == QUEUE_METRIC:
            depth = (depth or 0) + amount
    if depth is None or not refusals or not dropped:
        raise StepFailed(f"a replica's /metrics did not export {REFUSALS_METRIC}, {DROPPED_METRIC} and {QUEUE_METRIC}")
    return {"refusals": {key: whole(value) for key, value in refusals.items()},
            "dropped": {key: whole(value) for key, value in dropped.items()}, "queue_depth": whole(depth)}


def gateway_pod(pod):
    """What the audit-outage drill reads of one gateway pod: its name, readiness, restarts, the
    AUDIT_DURABILITY its spec sets (None: unset) and the digest its runtime reports."""
    metadata, spec, status = (pod.get(key) or {} for key in ("metadata", "spec", "status"))
    conditions = {c.get("type"): c.get("status") for c in status.get("conditions") or [] if isinstance(c, dict)}
    container = next((c for c in spec.get("containers") or [] if isinstance(c, dict) and c.get("name") == CONTAINER),
                     {})
    durability = next((entry.get("value") for entry in container.get("env") or []
                       if isinstance(entry, dict) and entry.get("name") == "AUDIT_DURABILITY"), None)
    state = next((s for s in status.get("containerStatuses") or [] if isinstance(s, dict)
                  and s.get("name") == CONTAINER), {})
    restarts = state.get("restartCount")
    return {"pod": str(metadata.get("name") or ""), "ready": conditions.get("Ready") == "True",
            "restarts": restarts if type(restarts) is int else None, "durability": durability,
            "digest": q.runtime_digest(state.get("imageID"))}


def ordered(counts, known):
    return [reason for reason in known if reason in counts] + sorted(set(counts) - set(known))


def replica_deltas(before, after):
    """Each replica's increase over one observation, its reads before and after paired by pod name, never by
    position, and numbered replica-1, replica-2 in the order of the read before. A pod of the read before that the
    read after lacks was replaced, and one that restarted started its counters again: neither has counts. A pod only
    the read after holds is new, numbered after them, and has no counts either. `uncounted` says which, and each is
    named in the problems."""
    rows, problems, later = [], [], {row["pod"]: row for row in after}
    for first in before:
        last = later.pop(first["pod"], None)
        if last is None:
            rows.append({"replica": first["replica"], "pod": first["pod"], "uncounted": "replaced", "restarts": None,
                         "queue_depth_after": None, "refusals": None, "dropped": None})
            problems.append(f"{first['replica']} was replaced during the observation, so its counters are gone and it "
                            "has no counts")
            continue
        row = {"replica": first["replica"], "pod": last["pod"], "uncounted": None, "restarts": last["restarts"],
               "queue_depth_after": last["queue_depth"]}
        if first["restarts"] != last["restarts"]:
            row.update(uncounted="restarted", refusals=None, dropped=None)
            problems.append(f"{first['replica']} restarted during the observation, so its counters started again and "
                            "it has no counts")
        else:
            for key, known in (("refusals", REFUSAL_REASONS), ("dropped", DROP_REASONS)):
                row[key] = {reason: whole(last[key].get(reason, 0) - first[key].get(reason, 0))
                            for reason in ordered({**first[key], **last[key]}, known)}
        rows.append(row)
    # What is left of the read after is new: pods are read in name order, so these are too.
    for index, last in enumerate(later.values(), len(before) + 1):
        rows.append({"replica": f"replica-{index}", "pod": last["pod"], "uncounted": "new",
                     "restarts": last["restarts"], "queue_depth_after": last["queue_depth"], "refusals": None,
                     "dropped": None})
        problems.append(f"replica-{index} is a new pod that started during the observation, so it has no counts")
    return rows, problems


# Why a replica of an audit-outage observation has no counts, for the job log and the evidence notes.
UNCOUNTED_WORDS = {"replaced": "its pod was replaced during the observation",
                   "restarted": "its pod restarted during the observation",
                   "new": "a new pod, started during the observation"}


def outage_replica_line(words, seconds, row):
    """One replica's counts over one audit-outage observation, without its pod name, for the job log. They are the
    increase from a read before the observation's baseline to one after its audit queue drained, which the line says:
    they span the whole observation, not the fault alone."""
    head = f"  {words} of {seconds} s, {row['replica']}, counts over the whole observation: "
    if row["uncounted"] == "replaced":
        return head + f"none ({UNCOUNTED_WORDS['replaced']})"
    tail = f"restarts {row['restarts']}; queue {row['queue_depth_after']}"
    if row["uncounted"]:
        return head + f"none ({UNCOUNTED_WORDS[row['uncounted']]}); " + tail
    return (head + "refusals " + " ".join(f"{reason} {count}" for reason, count in row["refusals"].items())
            + "; dropped " + " ".join(f"{reason} {count}" for reason, count in row["dropped"].items()) + "; " + tail)


def outage_figures(observation, recorded):
    """The probe markers of one audit-outage observation sent while its fault command ran, [fault_at,
    fault_at + fault_command_seconds]: sent, served, not served by status or error class, and served without
    an audit row (served, yet absent from the primary's audit events). The kit's own during_outage window
    ends at recovery, which comes at once when nothing was disrupted, so it cannot show the last."""
    held = {int(line.rsplit("-", 1)[1]) for line in recorded}
    fault_at, seconds = observation.get("fault_at"), number(observation.get("fault_command_seconds"))
    window = []
    if fault_at and seconds is not None:
        start = q.parse_iso(fault_at, "fault_at")
        end = start + q.timedelta(seconds=seconds)
        window = [marker for marker in observation.get("markers") or [] if isinstance(marker, dict)
                  and start <= q.parse_iso(marker.get("sent_at"), "a marker") <= end]
    served = [marker for marker in window if marker.get("ok") is True]
    refused = {}
    for marker in window:
        if marker.get("ok") is not True:
            key = str(marker["status"]) if marker.get("status") is not None else f"error:{marker.get('error')}"
            refused[key] = refused.get(key, 0) + 1
    return {"start": fault_at, "seconds": seconds, "sent": len(window), "served": len(served),
            "not_served": dict(sorted(refused.items())),
            "served_without_audit_row": sum(marker.get("seq") not in held for marker in served)}


class MonitoringDrills:
    """Part 3's alert and audit-outage drills (#389 boxes 3 and 5), part of Run: they use its kubectl, call,
    step, say, kit, observation, mint_token, current_primary, psql, read_markers, warm_up and say_baseline."""

    # -- shared ----------------------------------------------------------------------------------------

    def forward_command(self, target, namespace, port):
        return self.kubectl(["port-forward", target, f":{port}", "--address", "127.0.0.1"], namespace)

    @contextmanager
    def forwarded(self, target, namespace, port):
        """The local port of a port-forward to `target`, closed again on leaving."""
        forward = self.runner.forward(self.forward_command(target, namespace, port))
        try:
            yield forward.port
        finally:
            forward.close()

    def api_data(self, port, path):
        """The data of one Prometheus HTTP API answer."""
        shown_path = path.split("?")[0]
        try:
            document = json.loads(local_get(port, path))
        except json.JSONDecodeError:
            raise StepFailed(f"GET {shown_path} did not return JSON") from None
        if not isinstance(document, dict) or document.get("status") != "success" \
                or not isinstance(document.get("data"), dict):
            raise StepFailed(f"GET {shown_path} did not answer success")
        return document["data"]

    # -- alert -------------------------------------------------------------------------------------------

    def rules_document(self):
        """The ConfigMap Prometheus loads its rules from, holding the shipped rule file as it is."""
        labels = {q.MANAGED_BY[0]: q.MANAGED_BY[1], q.RUN_LABEL: self.run_id}
        return {"apiVersion": "v1", "kind": "List", "items": [
            {"apiVersion": "v1", "kind": "ConfigMap",
             "metadata": {"name": RULES_CONFIGMAP, "namespace": MONITORING, "labels": labels},
             "data": {RULES.name: RULES.read_text(encoding="utf-8")}}]}

    def alert_command(self, port):
        return self.kit("alert", "--synthetic", "--severity", "critical", "--owner", "gateway-operations",
                        "--expect-receiver", RECEIVER, "--alertmanager-url", f"http://127.0.0.1:{port}",
                        "--hold-minutes", str(ALERT_HOLD_MINUTES), "--timeout-seconds", str(ALERT_TIMEOUT_SECONDS),
                        "--poll", str(ALERT_POLL_SECONDS), "--run-id", self.run_id,
                        "--output-dir", self.records / "alert")

    def alert_plan_lines(self):
        prometheus = display(self.forward_command("deployment/gg-ref-prometheus", MONITORING, PROMETHEUS_PORT))
        lines = [display(self.kubectl(["create", "-f", "-"])) + f"   # on stdin: ConfigMap {MONITORING}/"
                 f"{RULES_CONFIGMAP}, holding {RULES.relative_to(ROOT).as_posix()} as it is",
                 display(self.kubectl(["apply", "-f", OVERLAY / MONITORING_FILE]))]
        lines += [display(self.wait_command(MONITORING, "rollout", f"deployment/{name}"))
                  for name in MONITORING_DEPLOYMENTS]
        return lines + [
            prometheus + f"   # every {MONITORING_POLL_SECONDS:g} s, at most {PROMETHEUS_SECONDS} s: every "
            "shipped rule group loaded and evaluated ok, and an Alertmanager found; the scraped replicas are a fact, "
            "not judged",
            display(self.forward_command("service/gg-ref-alertmanager", MONITORING, ALERTMANAGER_PORT)),
            display(self.alert_command("<port>")),
            display(self.kubectl(["logs", "deployment/gg-ref-alert-receiver", "--since=10m"], MONITORING))
            + f"   # every {MONITORING_POLL_SECONDS:g} s, at most {WEBHOOK_SECONDS} s, never printed: POST /alerts "
            "204 at or after the alert was sent",
            prometheus + "   # GET /api/v1/alerts: the shipped rules' own alerts, routed to discard (facts only)"]

    def drill_alert(self):
        """The reference monitoring stack and one synthetic alert. Prometheus loads the shipped rules and finds
        the Alertmanager, which routes GreenGatewayQualificationDrill to the receiver qualification-reference,
        whose webhook stub logs that it was notified. Only the synthetic alert is routed: the rules' own
        alerts match only the discard receiver. alert_delivery is recorded waived on the owner's Part 3
        approval of a synthetic-alert-only drill (D13 default (a)); the routing result is recorded and
        printed. The stack is left running on the throwaway cluster."""
        self.facts["receiver"] = RECEIVER
        try:
            with self.step("rules"):
                document = self.rules_document()
                groups, alerts = shipped_rules(document["items"][0]["data"][RULES.name])
                if not groups or not alerts:
                    raise InputError(f"{RULES.relative_to(ROOT).as_posix()} names no rule group or alert rule")
                digest = hashlib.sha256(RULES.read_bytes()).hexdigest()
                self.call(self.kubectl(["create", "-f", "-"]), stdin=json.dumps(document), show=False)
                self.facts.update(rules_sha256=digest, rule_groups=groups, alert_rules=len(alerts))
                self.say(f"created the ConfigMap {MONITORING}/{RULES_CONFIGMAP} from "
                         f"{RULES.relative_to(ROOT).as_posix()} (sha256 {digest}): {len(groups)} rule groups, "
                         f"{len(alerts)} alert rules")
            with self.step("monitoring"):
                self.call(self.kubectl(["apply", "-f", OVERLAY / MONITORING_FILE]))
                for name in MONITORING_DEPLOYMENTS:
                    waited = self.call(self.wait_command(MONITORING, "rollout", f"deployment/{name}"), check=False)
                    if waited.returncode:
                        raise StepFailed(f"deployment/{name} in {MONITORING} was not ready within {WAIT_SECONDS} s")
                self.say(f"applied {MONITORING_FILE}: Prometheus, Alertmanager and the {RECEIVER} webhook stub are "
                         "ready")
            with self.step("prometheus"):
                state = self.facts["prometheus"] = self.prometheus_ready(groups, alerts)
                scraped = f"scrapes {state['targets_up']} of {REPLICAS} gateway replicas"
                if state["targets_up"] < REPLICAS:
                    scraped += " (recorded, not judged: the synthetic alert's routing does not depend on it)"
                self.say(f"Prometheus {state['version']} loaded the {len(groups)} shipped rule groups "
                         f"({state['alert_rules']} alert rules, all evaluated ok), sends to {state['alertmanagers']} "
                         f"Alertmanager{'s' if state['alertmanagers'] != 1 else ''}, and {scraped}")
            with self.step("synthetic-alert"):
                record = self.route_synthetic_alert()
                self.facts.update(alert_sent_at=record.get("sent_at"),
                                  alert_receivers=(record.get("alert") or {}).get("receivers"))
                self.say(f"Alertmanager routed the synthetic {q.DRILL_ALERT} alert to "
                         + ", ".join(safe_name(name) for name in self.facts["alert_receivers"] or [])
                         + "; the kit's alert record says routed")
            with self.step("webhook"):
                try:
                    sent = q.parse_iso(record.get("sent_at"), "sent_at")
                except InputError:
                    raise StepFailed("the kit's alert record holds no readable sent_at") from None
                seconds, count = self.webhook_delivery(sent)
                self.facts.update(webhook_notifications=count, webhook_after_seconds=seconds)
                self.say(f"the {RECEIVER} webhook stub logged {count} notification{'s' if count != 1 else ''}, the "
                         f"first {seconds} s after the alert was sent (a stub, not a page)")
                self.summary = (f"{q.DRILL_ALERT} routed to {RECEIVER}, its webhook stub notified {seconds} s after "
                                "the alert was sent; alert_delivery is recorded waived (synthetic alert only)")
            with self.step("real-rules"):
                active = self.facts["shipped_rules_active"] = self.active_rules()
                if active is None:
                    self.say("the shipped rules' own alerts could not be read; a fact only, never judged")
                else:
                    self.say("shipped rules active in the reference cluster (routed to discard, never delivered): "
                             + (", ".join(f"{entry['alert']} ({entry['state']})" for entry in active) or "none"))
        finally:
            self.notes = self.alert_notes()

    def prometheus_ready(self, groups, alerts):
        """Prometheus's own view, read every MONITORING_POLL_SECONDS until every shipped rule is loaded and
        evaluated ok, an Alertmanager is found and both replicas are scraped, or PROMETHEUS_SECONDS pass by the
        runner's clock. The scraped replicas are recorded, never judged."""
        deadline = self.clock() + PROMETHEUS_SECONDS
        while True:
            try:
                with self.forwarded("deployment/gg-ref-prometheus", MONITORING, PROMETHEUS_PORT) as port:
                    state = self.prometheus_state(port, groups, alerts)
            except StepFailed as error:
                state = {"unreadable": str(error)}
            if (not prometheus_problems(state) and state["targets_up"] >= REPLICAS) or self.clock() >= deadline:
                break
            self.runner.sleep(MONITORING_POLL_SECONDS)
        problems = prometheus_problems(state)
        if problems:
            raise StepFailed("; ".join(problems) + f" (read for {PROMETHEUS_SECONDS} s)")
        return state

    def prometheus_state(self, port, groups, alerts):
        build = self.api_data(port, "/api/v1/status/buildinfo")
        loaded = {}
        for group in self.api_data(port, "/api/v1/rules?type=alert").get("groups") or []:
            if isinstance(group, dict):
                rules = loaded.setdefault(group.get("name"), {})
                for rule in group.get("rules") or []:
                    if isinstance(rule, dict) and rule.get("type") == "alerting":
                        rules[rule.get("name")] = rule.get("health")
        health = {name: value for rules in loaded.values() for name, value in rules.items()}
        targets = [target for target in self.api_data(port, "/api/v1/targets?state=active").get("activeTargets") or []
                   if isinstance(target, dict) and (target.get("labels") or {}).get("job") == "greengateway"]
        managers = self.api_data(port, "/api/v1/alertmanagers").get("activeAlertmanagers") or []
        version = build.get("version")
        return {"version": version if isinstance(version, str) and re.fullmatch(r"[0-9A-Za-z.+-]{1,40}", version)
                else None,
                "groups_missing": [group for group in groups if group not in loaded],
                "rules_missing": [alert for alert in alerts if alert not in health],
                "rules_in_error": sorted(safe_name(name) for name, value in health.items() if value == "err"),
                "rules_not_evaluated": sorted(safe_name(name) for name, value in health.items()
                                              if value not in ("ok", "err")),
                "alert_rules": sum(value == "ok" for value in health.values()),
                "targets_up": sum(target.get("health") == "up" for target in targets), "targets": len(targets),
                "alertmanagers": len(managers) if isinstance(managers, list) else 0}

    def route_synthetic_alert(self):
        """The kit's synthetic alert through a port-forward to the Alertmanager Service; its record."""
        env = {key: value for key, value in os.environ.items()
               if key not in ("ALERTMANAGER_BEARER_TOKEN", "ALERTMANAGER_URL", "GREENGATEWAY_BEARER_TOKEN")}
        try:
            with self.forwarded("service/gg-ref-alertmanager", MONITORING, ALERTMANAGER_PORT) as port:
                # The kit posts at once: first see Alertmanager answer through the new forward.
                for attempt in range(1, FORWARD_ATTEMPTS + 1):
                    try:
                        local_get(port, "/-/ready")
                        break
                    except StepFailed:
                        if attempt == FORWARD_ATTEMPTS:
                            raise
                        self.runner.sleep(FORWARD_RETRY_SECONDS)
                result = self.call(self.alert_command(port), env=env, timeout=ALERT_TIMEOUT_SECONDS + 120, check=False)
        finally:
            if (self.records / "alert/alert.json").is_file():
                self.sub_records.append("alert/alert.json")
        record = self.read_record("alert/alert.json")
        if result.returncode or record.get("verdict") != "routed":
            # Exit 2 here is Alertmanager not answering through the forward: this drill's failure, so the
            # audit-outage drill still runs.
            why = "; ".join(str(reason) for reason in record.get("reasons") or []) or (
                f"it stopped without a verdict (exit {result.returncode})")
            raise StepFailed(f"qualification.py alert did not show the synthetic alert routed to {RECEIVER}: {why}")
        return record

    def webhook_delivery(self, sent):
        """Seconds from the alert to the stub's first `POST /alerts 204` at or after it (its log has whole
        seconds), and how many it logged, read every MONITORING_POLL_SECONDS for at most WEBHOOK_SECONDS by the
        runner's clock. The log is read, never printed."""
        floor = sent.replace(microsecond=0)
        deadline = self.clock() + WEBHOOK_SECONDS
        while True:
            output = self.call(self.kubectl(["logs", "deployment/gg-ref-alert-receiver", "--since=10m"], MONITORING),
                               show=False, check=False).stdout
            seen = []
            for line in output.splitlines():
                match = WEBHOOK_LINE.fullmatch(line.strip())
                if match:
                    try:
                        at = q.parse_iso(match.group(1), "a webhook log line")
                    except InputError:
                        continue
                    if at >= floor:
                        seen.append(at)
            if seen:
                return round(max(0.0, (min(seen) - sent).total_seconds()), 1), len(seen)
            if self.clock() >= deadline:
                raise StepFailed(f"the {RECEIVER} webhook stub logged no notification within {WEBHOOK_SECONDS} s of "
                                 "the alert")
            self.runner.sleep(MONITORING_POLL_SECONDS)

    def active_rules(self):
        """The shipped rules' alerts Prometheus holds pending or firing, or None when they cannot be read."""
        try:
            with self.forwarded("deployment/gg-ref-prometheus", MONITORING, PROMETHEUS_PORT) as port:
                alerts = self.api_data(port, "/api/v1/alerts").get("alerts") or []
        except StepFailed:
            return None
        found = set()
        for alert in alerts if isinstance(alerts, list) else []:
            if isinstance(alert, dict):
                name, state = (alert.get("labels") or {}).get("alertname"), alert.get("state")
                if isinstance(name, str) and q.ALERT_NAME.fullmatch(name) and state in ("pending", "firing"):
                    found.add((name, state))
        return [{"alert": name, "state": state} for name, state in sorted(found)]

    def alert_notes(self):
        """What this run's alert records show, and nothing they do not."""
        mine = {step["step"]: step["status"] for step in self.steps}
        notes = ["Synthetic alert only: the repository owner's Part 3 approval of 2026-12-09 accepted a "
                 "synthetic-alert-only drill (the #389 specification's D13 default (a)), so alert_delivery is "
                 "waived on that approval when the synthetic alert is routed; a real-rule drill and delivery to a "
                 "person are not part of a reference run."]
        state = self.facts.get("prometheus") or {}
        if mine.get("prometheus") == "passed":
            notes.append(f"Prometheus {state.get('version')} loaded the shipped rules "
                         f"({RULES.relative_to(ROOT).as_posix()}, sha256 {self.facts.get('rules_sha256')}), every "
                         f"alert rule evaluated ok, and it sent to {state.get('alertmanagers')} Alertmanager; it "
                         f"scraped {state.get('targets_up')} of {REPLICAS} gateway replicas.")
        if mine.get("synthetic-alert") == "passed":
            notes.append(f"Alertmanager routed the synthetic {q.DRILL_ALERT} alert to the receiver {RECEIVER} "
                         "(alert/alert.json).")
        elif mine.get("synthetic-alert") == "failed":
            notes.append(f"The synthetic {q.DRILL_ALERT} alert was not shown routed to {RECEIVER}.")
        if mine.get("webhook") == "passed":
            notes.append(f"The {RECEIVER} webhook stub, an nginx that logs only the time, method, path and status of "
                         "each request, logged the "
                         f"notification {self.facts.get('webhook_after_seconds')} s after the alert was sent: a stub, "
                         "not a page.")
        active = self.facts.get("shipped_rules_active")
        if active is not None:
            notes.append("Shipped rules active, routed to the discard receiver and never delivered: "
                         + (", ".join(f"{entry['alert']} ({entry['state']})" for entry in active) or "none") + ".")
        notes.append("D13: a Deployment's pods get new names and addresses on every start, which gives Prometheus no "
                     "stable target inventory, so GreenGatewayMetricsTargetDown is not drilled and the target's "
                     "instance label is the pod address.")
        return notes

    # -- audit-outage ------------------------------------------------------------------------------------

    def outage_fault_command(self, fault, target):
        """The fault command of one audit-outage observation: this script's internal fault sub-command."""
        a = self.args
        command = [sys.executable, SCRIPTS / "qualification_reference.py", "fault", "--context", a.context,
                   "--kubectl", a.kubectl, FAULT_COMMANDS[fault]]
        if fault == "primary":
            return command + ["--statefulset", target, "--seconds", str(OUTAGE_SECONDS)]
        return command + ["--pod", target, "--seconds", str(AUDIT_FAULT_SECONDS)]

    def outage_observe_command(self, mode, fault, target):
        drill = f"audit-outage-{mode}-{fault}"
        options = ["--baseline-seconds", str(OUTAGE_BASELINE_SECONDS), "--stable-seconds", str(STABLE_SECONDS),
                   "--timeout-seconds", str(OUTAGE_RECOVERY_SECONDS[fault])]
        # A primary outage disrupts either mode. An audit-only fault disrupts only required, which refuses
        # what it cannot record; best_effort keeps serving, and the flag would fail it.
        if fault == "primary" or mode == "required":
            options.insert(0, "--expect-disruption")
        return self.observation(drill, self.run_id + MARKER_SUFFIXES[drill],
                                self.records / "audit-outage" / f"{mode}-{fault}", options,
                                self.outage_fault_command(fault, target))

    def outage_reconcile_command(self, mode, fault):
        drill, folder = f"audit-outage-{mode}-{fault}", self.records / "audit-outage" / f"{mode}-{fault}"
        return self.kit("reconcile", "--observation", folder / f"observe-{drill}.json", "--recorded",
                        folder / "recorded.txt", "--output-dir", folder)

    def durability_command(self, value):
        return self.kubectl(["set", "env", f"deployment/{DEPLOYMENT}", f"--containers={CONTAINER}",
                             f"AUDIT_DURABILITY={value}" if value else "AUDIT_DURABILITY-"], NAMESPACE)

    def outage_ready_url(self):
        """What each audit-outage warm-up asks: /readyz at the origin of the probe URL the observer probes, on the
        reference cluster NodePort 30080 on loopback."""
        return url_origin(self.args.probe_url) + READY_PATH

    def outage_plan_lines(self):
        lines = [display(self.kubectl(["get", "deployment", DEPLOYMENT, "-o", "json"], NAMESPACE))
                 + "   # and its envFrom ConfigMaps: AUDIT_DURABILITY must be unset (the default, required)"]
        for mode, value in DURABILITY_MODES:
            if value:
                lines += [display(self.durability_command(value)),
                          display(self.wait_command(NAMESPACE, "rollout", f"deployment/{DEPLOYMENT}"))
                          + f"   # then {REPLICAS} live pods, Ready, with AUDIT_DURABILITY={value} and the release "
                          "digest"]
            for fault in OUTAGE_FAULTS:
                target = "<primary-statefulset>" if fault == "primary" else "<primary-pod>"
                fault_plan = Fault(argparse.Namespace(kubectl=self.args.kubectl, context=self.args.context), None)
                lines += [f"{mode} {fault}:",
                          "  " + display(self.kubectl(["get", "service", PRIMARY_SERVICE, "-o", "json"], DEPS))
                          + "   # and statefulsets: the primary through the Service's selector; psql "
                          f"{IN_RECOVERY_SQL} must print f",
                          "  " + warm_up_plan_line(self.outage_ready_url()),
                          "  " + display(self.forward_command("pod/<gateway-pod>", NAMESPACE, METRICS_PORT))
                          + "   # each replica, before and after: GET /metrics, its audit refusals, drops and queue",
                          "  GREENGATEWAY_BEARER_TOKEN=<minted for this observation> "
                          + display(self.outage_observe_command(mode, fault, target)),
                          "  which, after the observer's baseline, runs:"]
                lines += [f"    fault: {line}" for line in fault_plan.plan_lines(FAULT_COMMANDS[fault], target)]
                lines += ["  " + display(self.kubectl(["get", "statefulsets", "-o", "json"], DEPS))
                          + f"   # and psql {PRIVILEGE_SQL}: undone, else repaired and the drill fails",
                          "  " + display(self.kubectl(psql_arguments("<primary-pod>"), DEPS))
                          + f"   # on stdin: SET ROLE {MIGRATION_ROLE} and the observer's audit-markers.sql, until two "
                          "reads agree, into recorded.txt",
                          "  " + display(self.outage_reconcile_command(mode, fault)) + "   # measured, no target"]
        lines.append(display(self.durability_command(None))
                     + "   # in a finally, also after a failure: the committed manifest's default, required")
        return lines

    def drill_audit_outage(self):
        """The counts for the owner's box-5 decision. Once per durability mode, required (the committed
        default) then best_effort, a primary outage and an audit-only fault, each the fault command of the
        kit's observer, which starts only once the observer's address answered the warm-up, with each replica's
        audit refusals and drops read through a port-forward to its pod before and after, the probe markers the
        primary holds, and the kit's reconcile. A warm-up that fails stops the drill. AUDIT_DURABILITY is
        removed again in a finally; when that fails, its problem joins the drill's reasons, also when an error
        stopped the drill early, as do the problems of the faults before it. It decides nothing:
        audit_outage_decision stays not_run (D9)."""
        self.outage = []
        self.facts["observations"] = self.outage
        problems, switched, stopped, restore_problem = [], False, None, None
        try:
            with self.step("durability-default"):
                setting = self.durability_setting()
                if setting != ("unset", None):
                    raise StepFailed("the gateway container already sets AUDIT_DURABILITY" + (
                        "" if setting[0] == "set" else f", or may ({setting[1]})") + ", so removing it afterwards "
                        "would not restore the default; nothing was changed")
                self.say("the gateway container sets no AUDIT_DURABILITY, in its env or its envFrom ConfigMaps, so "
                         "it runs the default, required")
            for mode, value in DURABILITY_MODES:
                if value:
                    switched = True
                    with self.step(f"set-{mode}"):
                        self.set_durability(value)
                        self.say(f"set AUDIT_DURABILITY={value}; {REPLICAS} replicas ready on the release digest")
                for fault in OUTAGE_FAULTS:
                    problems += self.outage_observation(mode, value, fault)
        except (StepFailed, InputError) as error:
            # Stopped early: a fault not shown undone, a mode switch that failed, input the kit refused.
            stopped = error
        except (OSError, subprocess.SubprocessError) as error:
            # Worded as run_drill words it, the class name and errno text only, so the restore's problem can join it.
            stopped = StepFailed("a local file or process operation failed: "
                                 + (getattr(error, "strerror", None) or type(error).__name__))
        finally:
            if switched:
                restore_problem = self.restore_default_durability()
            counted = sum("fault_window" in entry for entry in self.outage)
            if counted:
                self.summary = (f"counts of {counted} of {len(DURABILITY_MODES) * len(OUTAGE_FAULTS)} observations "
                                "recorded for the owner's box-5 decision; nothing decided")
            self.notes = self.outage_notes()
        reasons = problems + ([str(stopped)] if stopped is not None else []) + (
            [restore_problem] if restore_problem else [])
        if stopped is not None:
            # The error that stopped the drill keeps its class, which decides the verdict (InputError: inconclusive).
            raise type(stopped)("; ".join(reasons)) from None
        if reasons:
            raise StepFailed("; ".join(reasons))

    def restore_default_durability(self):
        """Remove AUDIT_DURABILITY again, which restores the committed default, required. None once the live pods
        are back on it, else the problem, worded by the step that failed: the removal itself, or the pods after it."""
        removed = False
        try:
            with self.step("restore-default"):
                self.call(self.durability_command(None), show=False)
                removed = True
                self.durability_settled(None)
                self.say(f"removed AUDIT_DURABILITY (the default, required); {REPLICAS} replicas ready on the release "
                         "digest")
        except (StepFailed, InputError) as error:
            self.facts.update(durability_restored=False, durability_removed=removed)
            problem = (f"AUDIT_DURABILITY was removed from the gateway Deployment, but its pods were not shown back on "
                       f"the default, required: {error}" if removed else
                       f"removing AUDIT_DURABILITY from the gateway Deployment failed, so it may still hold "
                       f"AUDIT_DURABILITY=best_effort: {error}")
            print(f"reference audit-outage: {problem}", file=sys.stderr, flush=True)
            return problem
        self.facts.update(durability_restored=True, durability_removed=True)
        return None

    def outage_observation(self, mode, value, fault):
        """One fault under the kit's observer and what is read around it. Returns the problems that fail the
        drill but leave the next fault to run; raises Unrestored when the fault could not be undone."""
        drill = f"audit-outage-{mode}-{fault}"
        observed_as = self.run_id + MARKER_SUFFIXES[drill]
        folder = self.records / "audit-outage" / f"{mode}-{fault}"
        label, words = f"{mode} {fault}", f"{value or 'required'} {FAULT_WORDS[fault]}"
        seconds = OUTAGE_SECONDS if fault == "primary" else AUDIT_FAULT_SECONDS
        entry = {"mode": value or "required", "fault": fault, "fault_command": FAULT_COMMANDS[fault],
                 "seconds": seconds, "observation": drill, "observation_run_id": observed_as}
        self.outage.append(entry)
        problems = []
        with self.step(f"{label}: primary"):
            statefulset, pod = self.outage_primary()
            entry.update(primary_statefulset=statefulset, primary_pod=pod)
            self.say(f"the primary Service {PRIMARY_SERVICE} selects {statefulset} (pod {pod}), at 1 ready replica "
                     "and not in recovery")
        # The observation can start right after a rollout (bootstrap's, or a mode switch's) or a primary scale-back
        # (the previous fault's, or the drill's repair of it), and its baseline aborts on any failed sample: in
        # reference run 48851428510 the best_effort primary outage's did, right after the switch to best_effort. So
        # the observer's own address must answer first. None until it has; before the counts, so that they still start
        # just before the baseline. Past its bound the drill stops: nothing was changed for this fault, and the
        # default is restored.
        entry["warm_up"] = None
        try:
            with self.step(f"{label}: warm-up"):
                entry["warm_up"] = self.warm_up(
                    self.outage_ready_url(), unstarted="no fault was injected",
                    then="the audit counters are read next, and then the observation starts")
        except StepFailed as error:
            raise StepFailed(f"{words}: {error}") from None
        with self.step(f"{label}: counts-before"):
            before = self.replica_counters()
            self.say(f"read the audit counters of {len(before)} replicas, each through a port-forward to its pod")
        observation = {}
        try:
            with self.step(f"{label}: observe"):
                observation = self.observe_outage(mode, fault, statefulset if fault == "primary" else pod, entry)
        except StepFailed as error:
            problems.append(f"{words}: {error}")
            observation = self.read_record(f"audit-outage/{folder.name}/observe-{drill}.json")
        try:
            with self.step(f"{label}: restored"):
                entry["repaired"] = repaired = self.verify_restored(statefulset, pod)
                if repaired:
                    self.say("repaired after the fault command: " + "; ".join(repaired))
                    raise StepFailed("the fault command left its fault in place, and the driver repaired it: "
                                     + "; ".join(repaired))
                self.say(f"{statefulset} is the primary again at 1 ready replica, not in recovery, and the runtime "
                         f"role {RUNTIME_ROLE} holds INSERT on {AUDIT_TABLE}")
        except Unrestored as error:
            # No further fault runs: this fault's problems so far go with the error, so the drill's reasons keep them.
            raise Unrestored("; ".join(problems + [f"{words}: {error}"])) from None
        except StepFailed as error:
            problems.append(f"{words}: {error}")
        try:
            with self.step(f"{label}: counts-after"):
                after = self.drained_counters()
                entry["replicas"], voided = replica_deltas(before, after)
                # Named as the rows name them, from the read before, even when a pod was replaced.
                waiting = [row["replica"] for row in entry["replicas"] if row["queue_depth_after"]]
                self.say("read the audit counters again, " + (
                    f"with events still queued on {', '.join(waiting)} after {QUEUE_DRAIN_SECONDS} s" if waiting
                    else "once every replica's audit queue was empty"))
                for row in entry["replicas"]:
                    print(outage_replica_line(words, seconds, row), flush=True)
                if voided:
                    raise StepFailed("; ".join(voided))
        except StepFailed as error:
            problems.append(f"{words}: {error}")
        if not observation.get("fault_at"):
            return problems
        try:
            with self.step(f"{label}: markers"):
                lines = self.read_markers(pod, observed_as)
                (folder / "recorded.txt").write_text("".join(line + "\n" for line in lines), encoding="utf-8")
                self.say(f"{pod} holds audit events for {len(lines)} of the {len(observation.get('markers') or [])} "
                         f"probe markers (read until two reads {MARKER_READ_SECONDS} s apart agreed)")
            with self.step(f"{label}: reconcile"):
                reconciled = self.reconcile_outage(mode, fault)
                window = entry["fault_window"] = outage_figures(observation, lines)
                kit = entry["kit_reconcile"] = {key: reconciled.get(key) for key in
                                                ("during_outage", "after_recovery", "missing_acknowledged")}
                during = kit["during_outage"] or {}
                classes = ", ".join(f"{key} {count}" for key, count in window["not_served"].items())
                self.say(f"markers sent while the fault command ran {window['sent']}, served {window['served']}, not "
                         f"served {window['sent'] - window['served']}" + (f" ({classes})" if classes else "")
                         + f", served without an audit row {window['served_without_audit_row']}; the kit's "
                         f"during_outage: {during.get('missing')} of {during.get('sent')} missing")
        except StepFailed as error:
            problems.append(f"{words}: {error}")
        return problems

    def outage_primary(self):
        """The primary through the Service's selector (after db-failover, the promoted standby): at one ready
        replica and out of recovery."""
        statefulset, _, statefulsets = self.current_primary()
        pod = f"{statefulset}-0"
        if statefulsets[statefulset]["ready"] != 1:
            raise StepFailed(f"{statefulset}, the primary, is not ready")
        if self.psql(pod, sql=IN_RECOVERY_SQL).stdout.strip() != "f":
            raise StepFailed(f"{pod} is in recovery, so it is no primary")
        return statefulset, pod

    def observe_outage(self, mode, fault, target, entry):
        """The kit's observer with the fault command after --, in its own process group, with a drill token
        of its own in its environment."""
        drill = f"audit-outage-{mode}-{fault}"
        record = f"audit-outage/{mode}-{fault}/observe-{drill}.json"
        seconds = OUTAGE_SECONDS if fault == "primary" else AUDIT_FAULT_SECONDS
        limit = (OUTAGE_BASELINE_SECONDS + seconds + FENCE_SECONDS + WAIT_SECONDS + OUTAGE_RECOVERY_SECONDS[fault]
                 + STABLE_SECONDS + 120)
        env = {key: value for key, value in os.environ.items() if key != "GREENGATEWAY_PROBE_URL"}
        env["GREENGATEWAY_BEARER_TOKEN"] = self.mint_token()
        try:
            result = self.call(self.outage_observe_command(mode, fault, target), env=env, timeout=limit,
                               check=False, session=True)
        finally:
            if (self.records / record).is_file():
                self.sub_records.append(record)
            observation = self.read_record(record)
            entry.update({key: observation.get(key) for key in ("verdict", "fault_command_exit",
                                                                "fault_command_seconds", "detection_seconds",
                                                                "rto_seconds", "longest_traffic_outage_seconds")})
        if result.returncode == 2 and not observation:
            raise InputError("qualification.py observe refused its input (exit 2)")
        if observation.get("verdict") == "aborted":
            # No fault command ran, so there is no fault to speak of: the line says what the baseline got instead.
            self.say_baseline(observation)
        else:
            detection = observation.get("detection_seconds")
            self.say("the observer " + (f"saw the first unhealthy sample {detection} s after the fault and recovery "
                                        f"{observation.get('rto_seconds')} s after it" if detection is not None
                                        else "saw no unhealthy sample after the fault")
                     + f"; the fault command took {observation.get('fault_command_seconds')} s (exit "
                     f"{observation.get('fault_command_exit')}); the observation had a drill token of its own, valid "
                     f"for at most {TOKEN_SECONDS} s")
        if result.returncode or observation.get("verdict") != "passed":
            raise StepFailed(f"the observation {observation.get('verdict') or 'wrote no record'}" + (
                ": " + "; ".join(str(reason) for reason in observation.get("reasons") or [])
                if observation.get("reasons") else ""))
        return observation

    def verify_restored(self, statefulset, pod):
        """After a fault command, whatever it printed: the primary's StatefulSet at 1 ready replica, the
        Service selecting it, out of recovery, and the runtime role holding INSERT on the audit table. What is
        not so is repaired (scale to 1, GRANT) and listed; Unrestored when that cannot be established."""
        repaired = []
        try:
            facts = postgres_statefulsets(self.get_json(["get", "statefulsets"], DEPS)).get(statefulset) or {}
            if facts.get("replicas") != 1:
                self.call(self.kubectl(["scale", f"statefulset/{statefulset}", "--replicas=1"], DEPS), show=False)
                repaired.append(f"scaled statefulset/{statefulset} back to 1 replica")
            if self.call(self.wait_command(DEPS, "rollout", f"statefulset/{statefulset}"), show=False,
                         check=False).returncode:
                raise StepFailed(f"statefulset/{statefulset} was not ready within {WAIT_SECONDS} s")
            primary = self.current_primary()[0]
            if primary != statefulset:
                raise StepFailed(f"the Service {PRIMARY_SERVICE} selects {primary}, not {statefulset}")
            if self.psql(pod, sql=IN_RECOVERY_SQL).stdout.strip() != "f":
                raise StepFailed(f"{pod} is in recovery")
            if self.psql(pod, sql=PRIVILEGE_SQL).stdout.strip() != "t":
                self.psql(pod, sql=GRANT_SQL)
                if self.psql(pod, sql=PRIVILEGE_SQL).stdout.strip() != "t":
                    raise StepFailed(f"the runtime role {RUNTIME_ROLE} could not be granted INSERT on {AUDIT_TABLE} "
                                     "again")
                repaired.append(f"granted INSERT on {AUDIT_TABLE} back to the runtime role {RUNTIME_ROLE}")
        except StepFailed as error:
            raise Unrestored(f"the fault could not be shown undone, so no further fault runs: {error}") from None
        return repaired

    def live_gateway_pods(self):
        pods = [gateway_pod(item) for item in items_of(self.get_json(["get", "pods", "-l", SELECTOR], NAMESPACE))
                if not (item.get("metadata") or {}).get("deletionTimestamp")]
        return sorted(pods, key=lambda pod: pod["pod"])

    def replica_counters(self):
        """Each live replica's audit counters, replica-1 and replica-2 in pod name order."""
        pods = self.live_gateway_pods()
        if len(pods) != REPLICAS:
            raise StepFailed(f"{len(pods)} live gateway pods, expected {REPLICAS}")
        return [dict(pod, replica=f"replica-{index}", **self.pod_counters(pod["pod"]))
                for index, pod in enumerate(pods, 1)]

    def pod_counters(self, name):
        """One pod's /metrics through a port-forward to it, which its readiness does not gate; one retry."""
        for attempt in (1, 2):
            try:
                with self.forwarded(f"pod/{name}", NAMESPACE, METRICS_PORT) as port:
                    return metric_counts(local_get(port, "/metrics"))
            except StepFailed as error:
                if attempt == 2:
                    raise StepFailed(f"a gateway replica's audit counters could not be read: {error}") from None

    def drained_counters(self):
        """Each replica's counters once its audit queue is empty, read for at most QUEUE_DRAIN_SECONDS by the
        runner's clock."""
        deadline = self.clock() + QUEUE_DRAIN_SECONDS
        while True:
            counters = self.replica_counters()
            if all(row["queue_depth"] == 0 for row in counters) or self.clock() >= deadline:
                return counters
            self.runner.sleep(MONITORING_POLL_SECONDS)

    def reconcile_outage(self, mode, fault):
        """The kit's reconcile with no recovery-point target: a measurement, verdict measured."""
        drill = f"audit-outage-{mode}-{fault}"
        record = f"audit-outage/{mode}-{fault}/reconcile-{drill}.json"
        result = self.call(self.outage_reconcile_command(mode, fault), check=False)
        if (self.records / record).is_file():
            self.sub_records.append(record)
        if result.returncode == 2:
            raise InputError("qualification.py reconcile refused its input (exit 2)")
        reconciled = self.read_record(record)
        if result.returncode or reconciled.get("verdict") != "measured":
            raise StepFailed("qualification.py reconcile wrote no measurement")
        return reconciled

    def durability_setting(self):
        """AUDIT_DURABILITY as the gateway container gets it, from its env and envFrom ConfigMaps:
        ('unset', None) is the default, required."""
        deployment = self.get_json(["get", "deployment", DEPLOYMENT], NAMESPACE)
        pod = ((deployment.get("spec") or {}).get("template") or {}).get("spec") or {}
        containers = [c for c in pod.get("containers") or [] if isinstance(c, dict) and c.get("name") == CONTAINER]
        if len(containers) != 1:
            raise StepFailed(f"the Deployment {DEPLOYMENT} has no single container named {CONTAINER}")
        configmaps = {name: self.get_json(["get", "configmap", name], NAMESPACE)
                      for name in q.referenced_configmaps(containers[0])}
        return q.environment_value(containers[0], "AUDIT_DURABILITY", configmaps)

    def set_durability(self, value):
        """Set AUDIT_DURABILITY on the gateway container, then wait until the pods have settled on it."""
        self.call(self.durability_command(value), show=False)
        self.durability_settled(value)

    def durability_settled(self, value):
        """Wait until the gateway's rollout is done and each live pod is Ready with AUDIT_DURABILITY=value (None:
        unset) on the release digest. AUDIT_DURABILITY is outside the static configuration fingerprint, so the
        rolling update completes."""
        if self.call(self.wait_command(NAMESPACE, "rollout", f"deployment/{DEPLOYMENT}"), check=False).returncode:
            raise StepFailed(f"the gateway's rollout did not complete within {WAIT_SECONDS} s")
        if self.durability_setting() != (("set", value) if value else ("unset", None)):
            raise StepFailed("the gateway Deployment does not hold the AUDIT_DURABILITY setting just made")

        def settled():
            pods = self.live_gateway_pods()
            return len(pods) == REPLICAS and all(pod["ready"] and pod["durability"] == value
                                                 and pod["digest"] == self.args.release_digest for pod in pods)
        if not self.poll(SETTLE_SECONDS, settled):
            raise StepFailed(f"the live gateway pods are not {REPLICAS} Ready pods with AUDIT_DURABILITY"
                             + (f"={value}" if value else " unset") + " on the release digest")

    def outage_notes(self):
        """The counts this run's records hold, for the owner's box-5 decision; nothing is decided here."""
        notes = ["Not decided here (D9): audit_outage_decision stays not_run. These are counts for the owner's "
                 "box-5 decision; nothing is decided here."]
        for entry in self.outage:
            words = f"AUDIT_DURABILITY={entry['mode']}, {FAULT_WORDS[entry['fault']]} of {entry['seconds']} s"
            window, kit = entry.get("fault_window"), entry.get("kit_reconcile") or {}
            if window is None:
                # A warm-up that began and did not pass left its None (see outage_observation).
                notes.append(f"{words}: no marker counts (" + (
                    f"before the observation {self.outage_ready_url()}, the observer's address, did not answer 200 "
                    f"{WARM_UP_PASSES} times in a row within {WARM_UP_SECONDS} s, so the observation was not started "
                    "and no fault was injected" if "warm_up" in entry and entry["warm_up"] is None
                    else f"observation {entry.get('verdict') or 'not reached'}") + ").")
                continue
            classes = ", ".join(f"{key} {count}" for key, count in window["not_served"].items())
            counted = [row for row in entry.get("replicas") or [] if row["refusals"] is not None]
            totals = {}
            for key in ("refusals", "dropped"):
                summed = {}
                for row in counted:
                    for reason, count in row[key].items():
                        summed[reason] = summed.get(reason, 0) + count
                totals[key] = ", ".join(f"{reason} {count}" for reason, count in summed.items()) or "none read"
            per_replica = "; ".join(f"{row['replica']}: refusals {sum(row['refusals'].values())}, dropped "
                                    f"{sum(row['dropped'].values())}" if row["refusals"] is not None
                                    else f"{row['replica']}: no counts, {UNCOUNTED_WORDS[row['uncounted']]}"
                                    for row in entry.get("replicas") or [])
            during = kit.get("during_outage") or {}
            notes.append(f"{words} (observation {entry.get('verdict')}): of {window['sent']} probe markers sent while "
                         f"the fault command ran, {window['served']} were served and "
                         f"{window['sent'] - window['served']} were not" + (f" ({classes})" if classes else "")
                         + f"; {window['served_without_audit_row']} were served without an audit row; the kit's "
                         f"during_outage window: {during.get('missing')} of {during.get('sent')} missing. Durability "
                         f"refusals ({totals['refusals']}) and dropped audit events ({totals['dropped']}) over the "
                         f"replicas ({per_replica}).")
        warmed = [entry for entry in self.outage if entry.get("warm_up")]
        if warmed:
            # Five answers through a NodePort with externalTrafficPolicy Local can all come from one replica: the note
            # says only that the observer's address answered.
            notes.append(f"The warm-up before an observation's counts and baseline: {self.outage_ready_url()}, the "
                         f"observer's address, answered 200 {WARM_UP_PASSES} times in a row "
                         f"{WARM_UP_INTERVAL_SECONDS:g} s apart, without the token, after "
                         + ", ".join(f"{entry['warm_up']['seconds']} s (AUDIT_DURABILITY={entry['mode']}, "
                                     f"{FAULT_WORDS[entry['fault']]})" for entry in warmed) + ".")
        notes.append("Counts of one reference run on one shared hosted VM, not a production result. Each replica's "
                     "counts are the increase between a read just before its observation's 60 s baseline and a read "
                     "after the recovery, 60 s of stability and the wait for its audit queue to drain: they span the "
                     "whole observation, not the fault alone. Dropped events include the "
                     "observation events of kubelet probes, of the driver's own /metrics reads and, when the alert "
                     "drill ran first, of Prometheus's scrapes (AUDIT_SUCCESSFUL_PROBES_METRICS_ONLY is false).")
        if self.facts.get("durability_restored") is False:
            notes.append("AUDIT_DURABILITY was removed from the gateway Deployment, but its pods were not shown back "
                         "on the default, required." if self.facts.get("durability_removed") else
                         "Removing AUDIT_DURABILITY from the gateway Deployment failed, so it may still hold "
                         "AUDIT_DURABILITY=best_effort.")
        return notes

    # -- evidence ----------------------------------------------------------------------------------------

    def monitoring_evidence(self, document):
        """alert_delivery and audit_outage_decision. alert_delivery is waived when the synthetic alert was
        routed (owner decision O4) and failed when it was not; audit_outage_decision stays not_run whatever
        happened (D9), listing the records that hold the counts. A drill that was not selected is not_run and
        says so."""
        kit = kit_revision()
        for name, drill in (("alert_delivery", "alert"), ("audit_outage_decision", "audit-outage")):
            # A drill that was not selected says so, as write_evidence says it of load_slo.
            result = self.results.get(drill, {"status": "not selected"})
            entry, status = document["drills"][name], result["status"]
            notes = [f"Reference run (Part 3), not a production qualification: {drill} {status}"
                     + (f" ({result['why']})" if result.get("why") else "") + "."]
            if kit:
                notes.append(kit)
            notes += result.get("notes") or []
            ran = status in ("passed", "failed")
            if name == "alert_delivery":
                entry["status"] = {"passed": "waived", "failed": "failed"}.get(status, "not_run")
                if ran:
                    entry["measured"].update(alert=q.DRILL_ALERT)
                    entry["completed_at"] = result["completed_at"]
            else:
                entry["status"] = "not_run"
            if ran:
                entry["records"] = list(result["records"])
            entry["notes"] = " ".join(notes)


class Kube:
    """kubectl against one context, shared by the drills and the fault command. `env` is the environment
    every call gets unless one is named (None: this process's own)."""

    env = None

    def kubectl(self, arguments, namespace=None):
        command = [self.args.kubectl, "--context", self.args.context]
        if namespace:
            command += ["--namespace", namespace]
        return command + list(arguments)

    def call(self, command, *, stdin=None, env=None, timeout=WAIT_SECONDS + 60, show=True, private=False,
             check=True, session=False, cwd=None):
        # A working directory is named only for the load suite, which starts its generator by a relative path.
        where = {} if cwd is None else {"cwd": cwd}
        try:
            result = self.runner.run(command, stdin=stdin, env=self.env if env is None else env, timeout=timeout,
                                     session=session, **where)
        except StepFailed as error:
            if show and not private and error.output:
                sys.stdout.write(error.output if error.output.endswith("\n") else error.output + "\n")
            raise
        if show and not private:
            for stream, text in ((sys.stdout, result.stdout), (sys.stderr, result.stderr)):
                if text:
                    stream.write(text if text.endswith("\n") else text + "\n")
        elif result.returncode and not private and result.stderr:
            sys.stderr.write(result.stderr[-2000:])
        if check and result.returncode:
            raise StepFailed(f"{described(command)} exited {result.returncode}")
        return result

    def get_json(self, arguments, namespace=None):
        result = self.call(self.kubectl(list(arguments) + ["-o", "json"], namespace), show=False)
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError:
            document = None
        if not isinstance(document, dict):
            raise StepFailed(f"kubectl {' '.join(arguments[:2])} did not return a JSON object")
        return document

    def psql(self, pod, *, sql=None, stdin=None, timeout=WAIT_SECONDS + 60, namespace=DEPS, check=True,
             private=False):
        return self.call(self.kubectl(psql_arguments(pod, sql), namespace), stdin=stdin, timeout=timeout, show=False,
                         check=check, private=private)

    def started_at(self, pod, namespace):
        """The server's postmaster start time, read with psql over the pod's socket, or None while it cannot be read.
        Private: while a server starts a refused connection only means not yet, and its lines would fill the log."""
        result = self.psql(pod, sql=STARTED_SQL, namespace=namespace, check=False, private=True)
        answer = result.stdout.strip()
        return answer if result.returncode == 0 and STARTED.fullmatch(answer) else None

    def tls_ping(self, pod, namespace, host):
        """The exit status of pg_isready over TCP with TLS verified for `host`, inside `pod` (tls_ping_arguments)."""
        return self.call(self.kubectl(tls_ping_arguments(pod, host), namespace), show=False, check=False,
                         private=True).returncode

    def wait_postgres_ready(self, pod, namespace, host):
        """Seconds until the PostgreSQL in `pod`, whose pod is Ready, is the image's real server and stable: it accepts
        a TLS connection over TCP verified for `host`, and its postmaster start time is the same in two reads
        STABLE_POSTGRES_SECONDS apart, the second after that connection. The image's temporary first-start server
        never passes, and a restart between the reads shows as another start time. Polled by the runner's clock; at
        POSTGRES_READY_SECONDS the step fails, naming the condition last unmet."""
        began = self.clock()
        while True:
            first = self.started_at(pod, namespace)
            code = None if first is None else self.tls_ping(pod, namespace, host)
            if first is None:
                unmet = "psql could not read its postmaster start time over the pod's socket"
            elif code:
                unmet = (f"it accepted no verified TLS connection over TCP for {host} (kubectl exec pg_isready "
                         f"exited {code})")
            else:
                self.runner.sleep(STABLE_POSTGRES_SECONDS)
                second = self.started_at(pod, namespace)
                if second == first:
                    return round(self.clock() - began, 1)
                unmet = (f"its postmaster start time changed within {STABLE_POSTGRES_SECONDS:g} s, so it restarted"
                         if second else f"psql could not read its postmaster start time again "
                         f"{STABLE_POSTGRES_SECONDS:g} s later")
            if self.clock() - began >= POSTGRES_READY_SECONDS:
                raise StepFailed(f"{pod} was not the image's real, stable server within {POSTGRES_READY_SECONDS} s: "
                                 f"{unmet}")
            self.runner.sleep(POLL_SECONDS)

    def postgres_state(self):
        """The primary Service's selector and the reference PostgreSQL StatefulSets."""
        selector = (self.get_json(["get", "service", PRIMARY_SERVICE], DEPS).get("spec") or {}).get("selector")
        return (selector if isinstance(selector, dict) else {},
                postgres_statefulsets(self.get_json(["get", "statefulsets"], DEPS)))

    def current_primary(self):
        """The StatefulSet the primary Service selects, found through its selector and never by a fixed name:
        after db-failover it is the promoted standby. It refuses while no StatefulSet at one replica, or more
        than one, matches, as when the primary is at 0 replicas. A Part 3 drill never scales up a
        StatefulSet the Service does not select."""
        selector, statefulsets = self.postgres_state()
        chosen = serving(selector, statefulsets)
        if len(chosen) != 1:
            raise StepFailed(f"the Service {PRIMARY_SERVICE} selects {len(chosen)} PostgreSQL StatefulSets at "
                             "1 replica, not one")
        return chosen[0], selector, statefulsets

    def clock(self):
        """Seconds by the runner's clock, which every wait polls by."""
        return self.runner.monotonic()

    def poll(self, seconds, probe):
        """probe() every POLL_SECONDS until it returns a true value, which is returned, or `seconds` pass by the
        runner's clock."""
        deadline = self.clock() + seconds
        while True:
            value = probe()
            if value or self.clock() >= deadline:
                return value
            self.runner.sleep(POLL_SECONDS)

    def wait_gone(self, match_labels, seconds):
        """Seconds until no pod matches, or None. kubectl wait --for=delete errors when nothing matches."""
        if not match_labels:
            raise StepFailed("an empty pod selector would match every pod")
        started = self.clock()
        gone = self.poll(seconds, lambda: not items_of(self.get_json(["get", "pods", "-l",
                                                                      label_selector(match_labels)], DEPS)))
        return round(self.clock() - started, 1) if gone else None

    def ready_endpoints(self, service=PRIMARY_SERVICE, namespace=DEPS):
        """The pods a Service's EndpointSlices list as ready."""
        names = []
        for item in items_of(self.get_json(["get", "endpointslices", "-l", f"kubernetes.io/service-name={service}"],
                                           namespace)):
            for endpoint in item.get("endpoints") or []:
                # An unset ready condition means ready, as the EndpointSlice API defines it.
                if isinstance(endpoint, dict) and (endpoint.get("conditions") or {}).get("ready") is not False:
                    names.append((endpoint.get("targetRef") or {}).get("name"))
        return sorted(str(name) for name in names)

    def check_job_state(self, namespace=NAMESPACE):
        return self.job_state(CHECK_JOB, namespace)

    def job_state(self, name, namespace):
        """Complete or Failed once the Job has finished, else None."""
        conditions = (self.get_json(["get", "job", name], namespace).get("status") or {}).get("conditions")
        for condition in conditions or []:
            if isinstance(condition, dict) and condition.get("status") == "True" \
                    and condition.get("type") in ("Complete", "Failed"):
                return condition["type"]
        return None

    def wait_job(self, name, namespace, seconds, images=None):
        """The Job's end, Complete or Failed, polled for at most `seconds` (None at the bound). Its pods carry
        app=<name>. A container of them that cannot pull its image for PULL_SECONDS fails the wait at once, naming
        the image (`images`: what each container runs, as the failure says it)."""
        since = []

        def probe():
            state = self.job_state(name, namespace)
            if state:
                return state
            failing = pull_failures(items_of(self.get_json(["get", "pods", "-l", f"app={name}"], namespace)))
            if not failing:
                since.clear()
                return None
            since[:] = since or [self.clock()]
            if self.clock() - since[0] >= PULL_SECONDS:
                container, reason = failing[0]
                raise StepFailed(f"{(images or {}).get(container, f'the image of the container {container}')} could "
                                 f"not be pulled: the container {container} of the Job {name} was {reason} for "
                                 f"{PULL_SECONDS} s")
            return None
        return self.poll(seconds, probe)

    def show_job(self, name, namespace, containers):
        """Why a Job failed: one line per container of its pods (state, reason, exit code, restarts), and the last
        lines of the named gateway containers, the gateway binary, which redacts DSNs."""
        try:
            pods = items_of(self.get_json(["get", "pods", "-l", f"app={name}"], namespace))
        except (StepFailed, InputError):
            pods = []
        for pod in pods:
            for line in container_lines(pod):
                print(f"  {name}/{line}", file=sys.stderr)
        for container in containers:
            self.call(self.kubectl(["logs", f"job/{name}", "-c", container, "--tail", "20"], namespace), check=False)

    def show_check_job(self, namespace=NAMESPACE):
        """Why the check Job failed: its containers' states, and the last lines of the gateway binary (which
        redacts DSNs); never its init container's."""
        try:
            pods = items_of(self.get_json(["get", "pods", "-l", f"app={CHECK_JOB}"], namespace))
        except (StepFailed, InputError):
            pods = []
        for pod in pods:
            status = pod.get("status") or {}
            for container in (status.get("initContainerStatuses") or []) + (status.get("containerStatuses") or []):
                state = (container or {}).get("state") or {}
                kind = next(iter(state), "unknown")
                detail = state.get(kind) if isinstance(state.get(kind), dict) else {}
                reason = detail.get("reason") if re.fullmatch(r"[A-Za-z]{1,64}", str(detail.get("reason"))) else None
                code = detail.get("exitCode") if type(detail.get("exitCode")) is int else None
                print(f"  {container.get('name')}: {kind}" + (f", {reason}" if reason else "")
                      + (f", exit code {code}" if code is not None else ""), file=sys.stderr)
        self.call(self.kubectl(["logs", f"job/{CHECK_JOB}", "-c", CHECK_CONTAINER, "--tail", "20"], namespace),
                  check=False)


class LoadSampler:
    """Each gateway replica's saturation signals while the load suite runs: its /metrics, read through the API
    server's pod proxy before the load, every LOAD_SAMPLE_SECONDS during it, and after it. No port-forward and
    no local port: nothing here is on the data path. A read that fails is counted, never fatal."""

    def __init__(self, run, pods):
        self.run, self.pods = run, list(pods)
        self.readings = {pod: [] for pod in self.pods}
        self.failed = {pod: 0 for pod in self.pods}
        self.stopping = threading.Event()
        self.thread = None

    def command(self, pod):
        return self.run.kubectl(["get", "--raw", metrics_path(pod)])

    def sample(self):
        for pod in self.pods:
            try:
                result = self.run.call(self.command(pod), timeout=LOAD_READ_SECONDS, show=False, private=True,
                                       check=False)
            except (StepFailed, InputError):
                result = None
            totals = metric_totals(result.stdout) if result is not None and result.returncode == 0 else None
            if totals is None:
                self.failed[pod] += 1
            else:
                self.readings[pod].append(totals)

    def loop(self):
        while not self.stopping.wait(LOAD_SAMPLE_SECONDS):
            self.sample()

    def start(self):
        self.sample()
        self.thread = threading.Thread(target=self.loop, name="load-sampler", daemon=True)
        self.thread.start()

    def stop(self):
        if self.thread is None:
            return
        self.stopping.set()
        self.thread.join()
        self.thread = None
        self.sample()


class LoadDrill:
    """Part 3's load drill, one part of Run: the reference load profile through the NodePort the probes use."""

    def load_origin(self):
        """The probe URL's origin: on the reference cluster the NodePort on loopback, never a port-forward."""
        return url_origin(self.args.probe_url)

    def load_suite_command(self, validate=False):
        command = ["node", LOAD_SUITE, "--profile", PROFILE]
        if validate:
            return command + ["--validate-only"]
        return command + ["--output-dir", self.records / "load"] + (
            ["--allow-plain-http"] if self.args.allow_plain_http else [])

    def load_plan_lines(self):
        primary = "<current primary>-0"
        return [display(self.load_suite_command(validate=True)) + "   # from the repository root: refuses an "
                "invalid profile (exit 2) and sends nothing",
                display(self.kubectl(["get", "service", PRIMARY_SERVICE, "-o", "json"], DEPS))
                + "   # and statefulsets: its selector names the current primary",
                display(self.kubectl(psql_arguments(primary, STORAGE_SQL), DEPS))
                + "   # the database, pg_wal and WAL archive sizes, before and after the load",
                display(self.kubectl(["exec", primary, "-c", "postgres", "--", "df", "-Pk", POSTGRES_DATA], DEPS))
                + "   # the free space under the database volume, before and after the load",
                display(self.kubectl(["get", "pods", "-l", SELECTOR, "-o", "json"], NAMESPACE))
                + f"   # the {REPLICAS} running replicas and their restarts, before and after the load",
                display(self.kubectl(["get", "--raw", metrics_path("<pod>")]))
                + f"   # each replica's saturation signals: before, every {LOAD_SAMPLE_SECONDS} s during, after",
                f"GREENGATEWAY_BASE_URL={self.load_origin()} GREENGATEWAY_BEARER_TOKEN=<minted for the {LOAD_ROLE} "
                "role> " + display(self.load_suite_command()) + "   # from the repository root, no port-forward",
                f"  then {display([self.records / 'load' / 'slo-summary.json'])} is copied beside evidence.json"]

    def drill_load(self):
        """The reference load profile through the NodePort, never a port-forward, with a token of the
        reference-only qualification-load role. On the reference cluster that role's rate-limit rule on
        /reference/load and the global read lane are set high enough never to bind on one VM, so the drill
        measures the gateway's request path with the caller's limits lifted and proves nothing about rate
        limiting under load. The suite's slo-summary.json is copied beside evidence.json. Each replica's
        saturation signals are read while the suite runs, and the database's storage before and after it;
        those reads never fail the drill. Exit 2 of the suite after its traffic began fails this drill only,
        so the drills after it still run."""
        self.keep_measured = True
        self.measured = {"profile_sha256": None, "slo_scenarios_passed": None, "slo_scenarios_total": None}
        self.facts.update(profile=shown(PROFILE), load_role=LOAD_ROLE)
        sampler, sent = None, False
        try:
            with self.step("profile"):
                profile = self.load_profile()
            with self.step("storage-before"):
                self.facts["storage_before"] = self.load_storage("before")
            with self.step("load-token"):
                token = self.mint_token(LOAD_ROLE, LOAD_SUBJECT)
                self.say(f"minted a token for the reference-only {LOAD_ROLE} role, valid for at most "
                         f"{TOKEN_SECONDS} s; only the load suite gets it, in its environment")
            with self.step("replicas"):
                self.load_pods = self.gateway_pods()
                if len(self.load_pods) != REPLICAS:
                    raise StepFailed(f"{len(self.load_pods)} running gateway pods before the load, expected "
                                     f"{REPLICAS}")
                sampler = LoadSampler(self, sorted(self.load_pods))
                sampler.start()
                self.say(f"{REPLICAS} running gateway replicas; each one's /metrics is read through the API "
                         f"server's pod proxy before the load, every {LOAD_SAMPLE_SECONDS} s during it and after it")
            with self.step("suite"):
                sent = True
                self.run_load_suite(token, profile)
            with self.step("summary"):
                self.read_load_summary()
        finally:
            if sampler is not None:
                sampler.stop()
                with self.step("saturation"):
                    self.report_saturation(sampler)
            if sent:
                with self.step("storage-after"):
                    self.facts["storage_after"] = self.load_storage("after", self.facts.get("storage_before"))
            if self.measured["slo_scenarios_total"] is not None:
                self.summary = (f"{self.measured['slo_scenarios_passed']} of {self.measured['slo_scenarios_total']} "
                                "scenarios met their reference targets (reference targets, not SLOs)")
            self.notes = self.load_notes(sent)

    def load_profile(self):
        """The reference profile, validated by run-load-suite.mjs itself before anything is sent (it refuses an
        invalid one, exit 2), its sha256, and the seconds of traffic it plans, which bound the suite."""
        try:
            data = PROFILE.read_bytes()
            raw = json.loads(data.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise InputError("the reference load profile cannot be read as JSON") from error
        if not isinstance(raw, dict):
            raise InputError("the reference load profile is not a JSON object")
        steps = ([raw["warmup"]] if raw.get("warmup") is not None else []) + list(raw.get("scenarios") or [])
        seconds = [number(step.get("duration_seconds")) if isinstance(step, dict) else None for step in steps]
        if not steps or any(value is None or value <= 0 for value in seconds):
            raise InputError("every step of the reference load profile must be timed by duration_seconds, so that "
                             "the driver can bound the load suite")
        result = self.call(self.load_suite_command(validate=True), timeout=LOAD_VALIDATE_SECONDS, show=False,
                           check=False, cwd=ROOT)
        if result.returncode or "profile valid; no traffic sent" not in result.stdout:
            raise InputError(f"run-load-suite.mjs refused the reference load profile (exit {result.returncode})")
        digest = hashlib.sha256(data).hexdigest()
        self.measured["profile_sha256"] = digest
        self.facts.update(profile_sha256=digest, planned_seconds=sum(seconds),
                          target=self.load_origin() + str(raw.get("path")))
        self.say(f"{shown(PROFILE)} is valid (run-load-suite.mjs --validate-only), sha256 {digest}, "
                 f"{whole(float(sum(seconds)))} s of traffic in {len(steps)} steps; its targets are reference "
                 "targets from the baseline run 48406570871, not SLOs")
        return {"seconds": sum(seconds), "url": self.facts["target"]}

    def load_storage(self, when, before=None):
        """The current primary's database, pg_wal and WAL archive sizes and the free space under its data
        volume, through psql and df inside its pod (no password); a read that fails is said, never fatal."""
        try:
            pod = f"{self.current_primary()[0]}-0"
            rows = psql_rows(self.psql(pod, sql=STORAGE_SQL).stdout)
            if len(rows) != 1 or len(rows[0]) != 3:
                raise StepFailed("the storage query printed an unexpected line")
            database, wal, archive = (plain_count(value, "the storage query") for value in rows[0])
            lines = self.call(self.kubectl(["exec", pod, "-c", "postgres", "--", "df", "-Pk", POSTGRES_DATA], DEPS),
                              show=False).stdout.strip().splitlines()
            fields = lines[-1].split() if len(lines) >= 2 else []
            if len(fields) < 6:
                raise StepFailed("df printed an unexpected line")
            size, available = (plain_count(fields[index], "df") * 1024 for index in (1, 3))
        except (StepFailed, InputError) as error:
            self.say(f"the storage could not be read {when} the load: {error}")
            return None
        storage = {"pod": pod, "database_bytes": database, "wal_bytes": wal, "archive_bytes": archive,
                   "filesystem_bytes": size, "available_bytes": available}
        self.say(storage_line(storage, before if before and before.get("pod") == pod else None))
        return storage

    def gateway_pods(self):
        """The running, not terminating gateway pods by name, each with its gateway container's restarts."""
        pods = {}
        for item in items_of(self.get_json(["get", "pods", "-l", SELECTOR], NAMESPACE)):
            metadata, status = item.get("metadata") or {}, item.get("status") or {}
            name = metadata.get("name")
            if not isinstance(name, str) or not POD_NAME.fullmatch(name) or status.get("phase") != "Running" \
                    or metadata.get("deletionTimestamp"):
                continue
            pods[name] = sum(entry["restartCount"] for entry in status.get("containerStatuses") or []
                             if isinstance(entry, dict) and entry.get("name") == CONTAINER
                             and type(entry.get("restartCount")) is int)
        return pods

    def run_load_suite(self, token, profile):
        """run-load-suite.mjs from the repository root (it starts scripts/proxy-load.mjs by a relative path), in
        its own process group so that a timeout stops its generators too. The token and the target reach it only
        in its environment."""
        env = {key: value for key, value in os.environ.items() if not key.startswith("GREENGATEWAY_")}
        env.update(GREENGATEWAY_BASE_URL=self.load_origin(), GREENGATEWAY_BEARER_TOKEN=token)
        result = self.call(self.load_suite_command(), env=env, timeout=profile["seconds"] + LOAD_SUITE_MARGIN_SECONDS,
                           check=False, session=True, cwd=ROOT)
        self.facts["suite_exit"] = result.returncode
        if result.returncode == 2:
            raise StepFailed("run-load-suite.mjs stopped before it wrote its summary (exit 2); its lines above say why")
        if result.returncode not in (0, 1):
            raise StepFailed(f"run-load-suite.mjs exited {result.returncode}")
        self.say(f"run-load-suite.mjs sent the reference profile to {profile['url']}, where the probes go (no "
                 f"port-forward), and exited {result.returncode}")

    def read_load_summary(self):
        """slo-summary.json of this profile, copied beside evidence.json; one line per scenario."""
        try:
            data = (self.records / "load" / "slo-summary.json").read_bytes()
            summary = json.loads(data.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            raise StepFailed("run-load-suite.mjs wrote no readable slo-summary.json") from None
        if not isinstance(summary, dict) or summary.get("kind") != LOAD_SUMMARY_KIND:
            raise StepFailed("slo-summary.json is not the load suite's summary")
        if summary.get("profile_sha256") != self.facts.get("profile_sha256"):
            raise StepFailed("slo-summary.json names another profile than the one this drill validated")
        if q.secret_findings(summary):
            raise StepFailed("slo-summary.json holds secret-shaped content, so it was not copied")
        passed, total = summary.get("slo_scenarios_passed"), summary.get("slo_scenarios_total")
        if not (type(passed) is int and type(total) is int and 0 <= passed <= total):
            raise StepFailed("slo-summary.json does not count its scenarios")
        (self.records / "slo-summary.json").write_bytes(data)
        self.sub_records.append("slo-summary.json")
        self.measured.update(slo_scenarios_passed=passed, slo_scenarios_total=total)
        scenarios = [scenario_facts(entry) for entry in summary.get("scenarios") or [] if isinstance(entry, dict)]
        self.facts.update(scenarios=scenarios, summary_sha256=hashlib.sha256(data).hexdigest())
        for scenario in scenarios:
            print("  " + scenario_line(scenario), flush=True)
        self.say(f"{passed} of {total} scenarios with reference targets met them (reference targets, not SLOs); "
                 f"slo-summary.json is beside evidence.json, sha256 {self.facts['summary_sha256']}")
        missed = [f"{scenario['name']} ({'; '.join(scenario['failures']) or 'failed'})" for scenario in scenarios
                  if scenario["verdict"] == "failed"]
        if self.facts.get("suite_exit") != 0 or summary.get("verdict") != "passed" or missed or passed != total:
            raise StepFailed("the load suite missed a reference target: " + ("; ".join(missed) or
                                                                              f"{passed} of {total} met them"))

    def report_saturation(self, sampler):
        """One line per replica: its signals' maxima and increases during the load, and its restarts."""
        try:
            after = self.gateway_pods()
        except (StepFailed, InputError):
            after = None
        replicas = []
        for index, pod in enumerate(sampler.pods, 1):
            readings, before = sampler.readings[pod], self.load_pods.get(pod)
            restarts = after[pod] - before if after is not None and pod in after and before is not None else None
            entry = {"replica": f"replica-{index}", "pod": pod, "samples": len(readings),
                     "failed_reads": sampler.failed[pod], "restarts": restarts,
                     "replaced": after is not None and pod not in after}
            for key in LOAD_GAUGES:
                values = [reading[key] for reading in readings if key in reading]
                entry[f"{key}_max"] = max(values) if values else None
            for key in LOAD_COUNTERS:
                # A restart resets a counter, so its increase is known only when the replica never restarted.
                increase = readings[-1][key] - readings[0][key] if len(readings) >= 2 and restarts == 0 else None
                entry[f"{key}_increase"] = increase if increase is None or increase >= 0 else None
            replicas.append(entry)
            print("  " + replica_line(entry), flush=True)
        self.facts["replicas"] = replicas
        self.say(f"read {sum(entry['samples'] for entry in replicas)} samples of {len(replicas)} replicas through "
                 f"the API server's pod proxy, {sum(entry['failed_reads'] for entry in replicas)} reads failed; "
                 "these reads never fail the drill")

    def load_notes(self, sent):
        """What this run's records show about the load, and the limits of what it can show."""
        lane = LOAD_READ_LANE
        notes = [f"Reference load profile {shown(PROFILE)}"
                 + (f" (sha256 {self.facts['profile_sha256']})" if self.facts.get("profile_sha256") else "")
                 + ": reference targets set by the baseline rule from run 48406570871, which are reference "
                 "targets, not SLOs (docs/deployment/qualification.md#load-reference-targets).",
                 "The drill measures the gateway's request path with the caller's limits lifted: on the reference "
                 f"cluster only, the reference-only {LOAD_ROLE} role has its own rate-limit rule on /reference/load "
                 f"and the global read lane is RATE_LIMIT_READ_RPS {lane['RATE_LIMIT_READ_RPS']} with "
                 f"RATE_LIMIT_READ_BURST {lane['RATE_LIMIT_READ_BURST']}, high enough never to bind on one VM, so it "
                 "proves nothing about rate limiting under load. The drill role keeps 50 requests a second, and the "
                 "shipped defaults are unchanged.",
                 "One shared hosted VM runs the cluster, PostgreSQL and the load generator, and one client address "
                 f"sends through {self.load_origin()}, never a port-forward: not a capacity result."]
        if not sent:
            notes.append("The load suite was not started.")
        elif self.facts.get("suite_exit") == 2:
            notes.append("The load suite stopped before it wrote its summary (exit 2).")
        notes += [scenario_line(scenario) + "." for scenario in self.facts.get("scenarios") or []]
        notes += [replica_line(entry) + "." for entry in self.facts.get("replicas") or []]
        before, after = self.facts.get("storage_before"), self.facts.get("storage_after")
        if before and after and before["pod"] == after["pod"]:
            notes.append("Storage after the load: " + storage_line(after, before) + ".")
        return notes


class Run(LoadDrill, MonitoringDrills, Kube):
    def __init__(self, args, runner, records, work):
        self.args, self.runner, self.records, self.work = args, runner, records, work
        self.run_id = args.run_id
        self.image = f"ghcr.io/{args.repository.lower()}@{args.release_digest}" if args.repository else \
            f"ghcr.io/<repository>@{args.release_digest}"
        # The upgrade drill's predecessor, by digest from the same repository.
        self.predecessor = self.image.split("@")[0] + "@" + (getattr(args, "upgrade_from_digest", None)
                                                             or "<predecessor-digest>")
        self.cidr = self.signing_key = self.kid = None
        self.results = {}
        self.inconclusive = False

    # -- commands, shared by plan and run --------------------------------------------------------

    def wait_command(self, namespace, how, target):
        if how == "job":
            return self.kubectl(["wait", "--for=condition=complete", f"--timeout={WAIT_SECONDS}s", target], namespace)
        return self.kubectl(["rollout", "status", target, f"--timeout={WAIT_SECONDS}s"], namespace)

    def release_command(self):
        a = self.args
        command = [sys.executable, SCRIPTS / "image_evidence.py", "verify", "--repository", a.repository,
                   "--digest", a.release_digest, "--sha", a.source_sha, "--ref", a.source_ref,
                   "--evidence", a.evidence_dir, "--output", self.work / "image-verification"]
        if a.gh:
            command += ["--gh", a.gh]
        if a.trusted_root:
            command += ["--trusted-root", a.trusted_root]
        return command

    def kit(self, *arguments):
        return [sys.executable, SCRIPTS / "qualification.py", *arguments]

    def deploy_command(self, live, manifests=()):
        a = self.args
        command = self.kit("deploy", "--deployment", DEPLOYMENT, "--container", CONTAINER, "--service", DEPLOYMENT,
                           "--expected-digest", a.release_digest, "--repository", self.image.split("@")[0],
                           "--admin-exposure", "cluster", "--min-replicas", str(REPLICAS), "--run-id", self.run_id,
                           "--output-dir", self.records / ("deploy-live" if live else "deploy-static"))
        if live:
            return command + ["--context", a.context, "--kubectl", a.kubectl, "--namespace", NAMESPACE]
        return command + [part for path in manifests for part in ("--manifest", path)]

    def netpol_command(self):
        a = self.args
        return self.kit("netpol", "--context", a.context, "--kubectl", a.kubectl, "--cases", CASES,
                        "--run-id", self.run_id, "--output-dir", self.records / "netpol")

    def observation(self, drill, run_id, output_dir, options, fault=None, *, namespace=NAMESPACE, url=None,
                    replicas=REPLICAS, anonymous=False):
        """The kit's observer, by default on the gateway's audited probe route, with a fault command after --
        when one is given: one shape for every drill, so --allow-plain-http reaches each of them."""
        a = self.args
        command = self.kit("observe", "--drill", drill, "--context", a.context, "--kubectl", a.kubectl,
                           "--namespace", namespace, "--selector", SELECTOR, "--container", CONTAINER,
                           "--url", url or a.probe_url, "--replicas", str(replicas), "--expect-digest",
                           a.release_digest, *(["--anonymous"] if anonymous else []), *options, "--run-id", run_id,
                           "--output-dir", output_dir)
        if a.allow_plain_http:
            command.append("--allow-plain-http")
        return command + (["--"] + list(fault) if fault else [])

    def observe_command(self, pod):
        return self.observation("replica-loss", self.run_id, self.records / "replica-loss",
                                ["--timeout-seconds", str(OBSERVE_TIMEOUT_SECONDS)],
                                self.kubectl(["delete", "pod", pod, "--wait=false"], NAMESPACE))

    def failover_command(self, fence, promote):
        """The db-failover fault command: this script's internal failover sub-command."""
        a = self.args
        return [sys.executable, SCRIPTS / "qualification_reference.py", "failover", "--context", a.context,
                "--kubectl", a.kubectl, "--fence", fence, "--promote", promote,
                "--counts", self.work / "failover" / "counts.json", "--records-dir", self.records / "db-failover"]

    def failover_observe_command(self, fence, promote):
        """The failover under the kit's observer, which requires the disruption. Its probe interval and request timeout
        are the kit's defaults, given explicitly because the failover command's hold is derived from them."""
        return self.observation("db-failover", self.run_id + MARKER_SUFFIXES["db-failover"],
                                self.records / "db-failover",
                                ["--expect-disruption", "--interval", str(FAILOVER_PROBE_INTERVAL_SECONDS),
                                 "--request-timeout", str(FAILOVER_REQUEST_TIMEOUT_SECONDS),
                                 "--stable-seconds", str(STABLE_SECONDS),
                                 "--timeout-seconds", str(OBSERVE_TIMEOUT_SECONDS)],
                                self.failover_command(fence, promote))

    def reconcile_command(self, drill, rpo_target, cutoff=None):
        folder = self.records / drill
        return self.kit("reconcile", "--observation", folder / f"observe-{drill}.json", "--recorded",
                        folder / "recorded.txt", *(["--cutoff", cutoff] if cutoff else []), "--rpo-target-seconds",
                        str(rpo_target), "--output-dir", folder)

    def markers_observe_command(self):
        """pitr's marker window on the reference gateway's audited probe route: a baseline, then markers only."""
        return self.observation("pitr-markers", self.run_id + MARKER_SUFFIXES["pitr-markers"],
                                self.records / "pitr-markers",
                                ["--baseline-seconds", str(MARKER_BASELINE_SECONDS),
                                 "--duration-seconds", str(MARKER_WINDOW_SECONDS)])

    def restore_command(self, target):
        """The pitr fault command: this script's internal restore sub-command."""
        a = self.args
        return [sys.executable, SCRIPTS / "qualification_reference.py", "restore", "--context", a.context,
                "--kubectl", a.kubectl, "--run-id", self.run_id, "--backup", self.work / "pitr",
                "--manifests", self.work / "drills" / "pitr", "--tls", self.work / "pitr-tls", "--target", target,
                "--counts", self.work / "pitr" / "counts.json", "--records-dir", self.records / "pitr-restore"]

    def restore_observe_command(self, target):
        """The restore under the kit's observer, timed until one scratch replica answers /readyz, anonymously:
        the scratch serves no audited route and gets no drill token."""
        return self.observation("pitr-restore", self.run_id + MARKER_SUFFIXES["pitr-restore"],
                                self.records / "pitr-restore",
                                ["--baseline-seconds", "0", "--stable-seconds", str(RESTORE_STABLE_SECONDS),
                                 "--timeout-seconds", str(RESTORE_OBSERVE_TIMEOUT_SECONDS)],
                                self.restore_command(target), namespace=SCRATCH, url=RESTORE_URL, replicas=1,
                                anonymous=True)

    def basebackup_arguments(self, pod, backup):
        """pg_basebackup inside the primary's pod, over its socket as postgres (the hba's local replication
        line), into a directory on its data volume beside the data directory."""
        return ["exec", pod, "-c", "postgres", "--", "pg_basebackup", f"--pgdata={backup}", "--wal-method=stream",
                "--checkpoint=fast", f"--label=gg-ref-pitr-{self.run_id}", "--no-password", "--username=postgres"]

    def check_job_commands(self, manifest="<rendered>/db-failover/40-migrate-check.yaml"):
        return {"apply": self.kubectl(["apply", "-f", manifest], NAMESPACE),
                "state": self.kubectl(["get", "job", CHECK_JOB, "-o", "json"], NAMESPACE),
                "delete": self.kubectl(["delete", "job", CHECK_JOB, "--ignore-not-found", "--cascade=foreground",
                                        "--wait=true", f"--timeout={WAIT_SECONDS}s"], NAMESPACE)}

    def predecessor_command(self):
        """The upgrade drill's predecessor, verified by the release's own path: image_evidence.py verify with the
        predecessor's digest, commit, ref and image evidence."""
        a = self.args
        command = [sys.executable, SCRIPTS / "image_evidence.py", "verify", "--repository", a.repository,
                   "--digest", a.upgrade_from_digest or "<predecessor-digest>",
                   "--sha", a.upgrade_from_sha or "<predecessor-sha>",
                   "--ref", a.upgrade_from_ref or "<predecessor-ref>",
                   "--evidence", a.upgrade_from_evidence_dir or "<predecessor-evidence-dir>",
                   "--output", self.work / "predecessor-verification"]
        if a.gh:
            command += ["--gh", a.gh]
        if a.trusted_root:
            command += ["--trusted-root", a.trusted_root]
        return command

    def upgrade_procedure_command(self):
        """The upgrade drill's fault command: this script's internal upgrade-procedure sub-command."""
        a = self.args
        return [sys.executable, SCRIPTS / "qualification_reference.py", "upgrade-procedure", "--context", a.context,
                "--kubectl", a.kubectl, "--from-image", self.predecessor, "--to-image", self.image,
                "--manifests", self.work / "drills" / "upgrade", "--records-dir", self.records / "upgrade"]

    def upgrade_observe_command(self):
        """The coordinated upgrade under the kit's observer, on the scratch gateway's audited probe route: the
        disruption is expected, and recovery needs both replicas on the release's digest."""
        return self.observation("upgrade", self.run_id + MARKER_SUFFIXES["upgrade"], self.records / "upgrade",
                                ["--baseline-seconds", str(UPGRADE_BASELINE_SECONDS), "--expect-disruption",
                                 "--stable-seconds", str(STABLE_SECONDS),
                                 "--timeout-seconds", str(OBSERVE_TIMEOUT_SECONDS)],
                                self.upgrade_procedure_command(), namespace=UPGRADE, url=UPGRADE_URL)

    def upgrade_deploy_command(self):
        """Runbook section 7: the deploy verification against the new digest, after the upgrade."""
        a = self.args
        return self.kit("deploy", "--deployment", DEPLOYMENT, "--container", CONTAINER, "--service", DEPLOYMENT,
                        "--expected-digest", a.release_digest, "--repository", self.image.split("@")[0],
                        "--admin-exposure", "loopback", "--min-replicas", str(REPLICAS), "--run-id", self.run_id,
                        "--output-dir", self.records / "upgrade", "--context", a.context, "--kubectl", a.kubectl,
                        "--namespace", UPGRADE)

    def delete_job_command(self, name, namespace):
        return self.kubectl(["delete", "job", name, "--ignore-not-found", "--cascade=foreground", "--wait=true",
                             f"--timeout={WAIT_SECONDS}s"], namespace)

    def evidence_command(self):
        return self.kit("evidence", self.records / "evidence.json", "--records-dir", self.records)

    def plan_lines(self, drill):
        if drill == "release":
            return [display(self.release_command())]
        if drill == "bootstrap":
            lines = [display(self.kubectl(["get", "namespace", NAMESPACE, DEPS, MONITORING, "--ignore-not-found",
                                           "-o", "name"])) + "   # refuses namespaces that already exist",
                     "docker network inspect kind --format '{{json .IPAM.Config}}'   # unless --runner-cidr",
                     "openssl: a run CA, the PostgreSQL server certificate for " + " and ".join(DATABASE_HOSTS)
                     + ", and the drill token's RS256 signing key (private temporary directory)"]
            for step, files, waits in BOOTSTRAP:
                if step == "generated-objects":
                    lines.append(display(self.kubectl(["create", "-f", "-"])) + "   # on stdin: "
                                 + ", ".join(f"{kind} {namespace}/{name}" for namespace, kind, name in GENERATED))
                lines += [display(self.kubectl(["apply", "-f", f"<rendered>/{name}"])) for name in files]
                lines += [display(self.wait_command(*wait)) for wait in waits]
                if step == "primary":
                    lines += self.ready_plan_lines(f"{FIRST_PRIMARY}-0", DEPS, DATABASE_HOSTS[0])
            return lines
        if drill == "deploy-static":
            return [display(self.deploy_command(False, ["<rendered>/*.yaml"]))]
        if drill == "deploy-live":
            return [display(self.deploy_command(True))]
        if drill == "netpol":
            return [display(self.netpol_command())]
        if drill == "db-failover":
            return self.failover_plan_lines()
        if drill == "pitr":
            return self.pitr_plan_lines()
        if drill == "upgrade":
            return self.upgrade_plan_lines()
        if drill == "load":
            return self.load_plan_lines()
        if drill == "alert":
            return self.alert_plan_lines()
        if drill == "audit-outage":
            return self.outage_plan_lines()
        return [display(self.kubectl(["get", "pods", "-l", SELECTOR, "-o", "json"], NAMESPACE))
                + "   # chooses one running gateway pod",
                "GREENGATEWAY_BEARER_TOKEN=<minted for this run> " + display(self.observe_command("<pod>"))]

    def ready_plan_lines(self, pod, namespace, host):
        """The wait for the real, stable server of a PostgreSQL the image initialises (wait_postgres_ready)."""
        return [display(self.kubectl(psql_arguments(pod, STARTED_SQL), namespace))
                + "   # the postmaster start time, over the pod's socket",
                display(self.kubectl(tls_ping_arguments(pod, host), namespace))
                + "   # must exit 0: the image's temporary first-start server listens on the socket only",
                f"  then the start time again {STABLE_POSTGRES_SECONDS:g} s later, which must be the same; all three "
                f"every {POLL_SECONDS:g} s until they pass, at most {POSTGRES_READY_SECONDS} s"]

    def failover_plan_lines(self):
        primary, standby = "<current primary>", "<standby>"
        fault = Failover(argparse.Namespace(kubectl=self.args.kubectl, context=self.args.context), None)
        check = self.check_job_commands()
        lines = [display(self.kubectl(["get", "service", PRIMARY_SERVICE, "-o", "json"], DEPS))
                 + "   # its selector names the current primary",
                 display(self.kubectl(["get", "statefulsets", "-o", "json"], DEPS))
                 + "   # the StatefulSet it selects, and the one other at 1 replica: the standby",
                 display(self.kubectl(psql_arguments(f"{standby}-0", STANDBY_SQL), DEPS))
                 + "   # must print: true streaming",
                 display(self.kubectl(psql_arguments(f"{primary}-0"), DEPS))
                 + "   # on stdin: the five counts of restore check 5, before the drill",
                 "GREENGATEWAY_BEARER_TOKEN=<minted for this run> "
                 + display(self.failover_observe_command(primary, standby)),
                 "  which, after the observer's baseline, runs:"]
        lines += [f"  failover: {line}" for line in fault.plan_lines(primary, standby)]
        lines += [display(self.kubectl(["get", "service", PRIMARY_SERVICE, "-o", "json"], DEPS))
                  + "   # and statefulsets and pods: the old primary at 0 replicas with no pod, the Service on "
                  "the promoted standby",
                  display(self.kubectl(psql_arguments(f"{standby}-0"), DEPS)) + f"   # on stdin: SET ROLE "
                  f"{MIGRATION_ROLE} and the observer's audit-markers.sql (request IDs LIKE "
                  f"'{self.run_id}{MARKER_SUFFIXES['db-failover']}-%'), until two reads {MARKER_READ_SECONDS} s "
                  "apart agree, into recorded.txt",
                  display(self.reconcile_command("db-failover", REFERENCE_TARGETS["failover_rpo_seconds"])),
                  display(check["apply"]) + "   # restore check 1: gateway migrate check as the migration role",
                  display(check["state"]) + f"   # until Complete or Failed, at most {WAIT_SECONDS} s",
                  display(check["delete"]) + "   # pass or fail",
                  f"  then rto_seconds, the {FAILOVER_HOLD_SECONDS:g} s hold included, is judged against the reference "
                  f"target {REFERENCE_TARGETS['failover_rto_seconds']} s"]
        return lines

    def pitr_plan_lines(self):
        pod, backup, local = "<current primary>-0", f"{DATA_DIRECTORY}/pitr-{self.run_id}", self.work / "pitr"
        markers_as = f"{self.run_id}{MARKER_SUFFIXES['pitr-markers']}"
        fault = Restore(argparse.Namespace(kubectl=self.args.kubectl, context=self.args.context,
                                           manifests="<rendered>/pitr", backup=local), None)
        lines = [display(self.kubectl(["get", "service", PRIMARY_SERVICE, "-o", "json"], DEPS))
                 + "   # and statefulsets: its selector names the current primary, with or without db-failover",
                 display(self.kubectl(["get", "namespace", SCRATCH, "--ignore-not-found", "-o", "name"]))
                 + "   # refuses a scratch namespace that exists",
                 display(self.kubectl(self.basebackup_arguments(pod, backup), DEPS)),
                 display(self.kubectl(["exec", pod, "-c", "postgres", "--", "rm", "-f",
                                       f"{backup}/postgresql.auto.conf"], DEPS))
                 + "   # after a failover it holds the clone's primary_conninfo",
                 display(self.kubectl(["cp", f"{pod}:{backup}", local / "base", "-c", "postgres"], DEPS))
                 + "   # through the runner; backup_label names the start segment and timeline",
                 "GREENGATEWAY_BEARER_TOKEN=<minted for this run> " + display(self.markers_observe_command()),
                 "  the recovery target: midway between the acknowledgement of one served marker and the sending of "
                 "the next, the middle such pair",
                 display(self.kubectl(psql_arguments(pod, SWITCH_SQL), DEPS)) + "   # after the marker window",
                 display(self.kubectl(psql_arguments(pod, ARCHIVER_SQL), DEPS))
                 + f"   # until it names that segment or a later one, at most {ARCHIVE_SECONDS} s",
                 display(self.kubectl(psql_arguments(pod), DEPS))
                 + "   # on stdin: the five counts of restore check 5, the source after the target",
                 display(self.kubectl(["exec", pod, "-c", "postgres", "--", "ls", "-1", WAL_ARCHIVE], DEPS)),
                 display(self.kubectl(["cp", f"{pod}:{WAL_ARCHIVE}/<file>", local / "wal" / "<file>", "-c",
                                       "postgres"], DEPS))
                 + "   # each segment of the backup's timeline from its start to that segment, each checked to be "
                 "the server's whole wal_segment_size, and every timeline history file; never a later segment",
                 f"openssl: a scratch CA and a server certificate for {SCRATCH_HOST} (private temporary directory)",
                 display(self.restore_observe_command("<recovery target>")),
                 "  which runs:"]
        lines += [f"  restore: {line}" for line in fault.plan_lines()]
        lines += [display(self.kubectl(psql_arguments(SCRATCH_POD), SCRATCH)) + f"   # on stdin: SET ROLE "
                  f"{MIGRATION_ROLE} and the observer's audit-markers.sql (request IDs LIKE '{markers_as}-%'), "
                  "into recorded.txt",
                  display(self.reconcile_command("pitr-markers", REFERENCE_TARGETS["restore_rpo_seconds"],
                                                 "<recovery target>")),
                  f"  then restore_duration_seconds is judged against the reference target "
                  f"{REFERENCE_TARGETS['restore_rto_seconds']} s",
                  display(self.kubectl(["delete", "namespace", SCRATCH, "--ignore-not-found", "--wait=true",
                                        f"--timeout={WAIT_SECONDS}s"])) + "   # pass or fail",
                  display(self.kubectl(["exec", pod, "-c", "postgres", "--", "rm", "-rf", backup], DEPS))
                  + "   # pass or fail"]
        return lines

    def upgrade_plan_lines(self):
        rendered = Path("<rendered>/upgrade")
        fault = UpgradeProcedure(argparse.Namespace(kubectl=self.args.kubectl, context=self.args.context,
                                                    manifests=rendered, to_image=self.image), None)
        observed_as = f"{self.run_id}{MARKER_SUFFIXES['upgrade']}"
        lines = [display(self.predecessor_command()) + "   # the predecessor, by the release's own verification path, "
                 "before anything deploys it",
                 display(self.kubectl(["get", "namespace", UPGRADE, "--ignore-not-found", "-o", "name"]))
                 + "   # refuses a scratch namespace that exists",
                 f"openssl: a scratch CA and a server certificate for {UPGRADE_HOST} (private temporary directory)",
                 display(self.kubectl(["apply", "-f", rendered / "00-namespace.yaml"]))
                 + "   # Pod Security restricted, default-deny NetworkPolicies",
                 display(self.kubectl(["create", "-f", "-"])) + "   # on stdin: "
                 + ", ".join(f"{kind} {UPGRADE}/{name}" for kind, name in UPGRADE_GENERATED)
                 + "; the new passwords exist in memory only",
                 display(self.kubectl(["apply", "-f", rendered / "10-postgres.yaml"])),
                 display(self.kubectl(["rollout", "status", f"statefulset/{UPGRADE_POSTGRES}",
                                       f"--timeout={WAIT_SECONDS}s"], UPGRADE)),
                 *self.ready_plan_lines(UPGRADE_POD, UPGRADE, UPGRADE_HOST),
                 display(self.kubectl(psql_arguments(UPGRADE_POD), UPGRADE)) + "   # on stdin: CREATE ROLE greengateway "
                 "and greengateway_migrator with SCRAM verifiers computed here, and 11-bootstrap-roles.yaml's grants; "
                 f"a connection failure (psql exit {PSQL_CONNECTION_FAILED}) is tried again, at most {ROLES_ATTEMPTS} "
                 f"attempts {POLL_SECONDS:g} s apart, an SQL error never",
                 display(self.kubectl(["apply", "-f", rendered / "20-gateway-config.yaml"])),
                 display(self.kubectl(["apply", "-f", rendered / "21-migrate.yaml"])) + "   # the predecessor's own "
                 "migrate up",
                 display(self.kubectl(["get", "job", MIGRATE_JOB, "-o", "json"], UPGRADE))
                 + f"   # until Complete or Failed, at most {WAIT_SECONDS} s; a predecessor image that cannot be pulled "
                 f"for {PULL_SECONDS} s fails it",
                 display(self.kubectl(psql_arguments(UPGRADE_POD), UPGRADE)) + "   # on stdin: 22-grants.yaml's grants",
                 display(self.kubectl(psql_arguments(UPGRADE_POD, GRANTS_CHECK_SQL), UPGRADE))
                 + "   # no table without the runtime role's privileges",
                 display(self.kubectl(["apply", "-f", rendered / "23-import.yaml"]))
                 + "   # the predecessor imports the reference policy",
                 display(self.kubectl(["get", "job", IMPORT_JOB, "-o", "json"], UPGRADE))
                 + f"   # until Complete or Failed, at most {WAIT_SECONDS} s",
                 display(self.kubectl(["apply", "-f", rendered / "31-gateway.yaml"])) + "   # two predecessor replicas",
                 display(self.kubectl(["rollout", "status", f"deployment/{DEPLOYMENT}", f"--timeout={WAIT_SECONDS}s"],
                                      UPGRADE)),
                 display(self.kubectl(psql_arguments(UPGRADE_POD), UPGRADE)) + "   # on stdin: the ledger, the "
                 "binding, the active policy and the audit stream; the matrix's step from the ledger's schema to this "
                 "build's must be coordinated, or nothing is drained",
                 display(self.kubectl(["exec", UPGRADE_POD, "-c", "postgres", "--", "pg_dump", "--format=custom",
                                       f"--file={PRE_UPGRADE_DUMP}", "--no-password", "--username=postgres",
                                       DATABASE], UPGRADE)) + "   # runbook step 1, the backup",
                 display(self.kubectl(["exec", UPGRADE_POD, "-c", "postgres", "--", "pg_restore", "--list",
                                       PRE_UPGRADE_DUMP], UPGRADE)),
                 warm_up_plan_line(UPGRADE_READY_URL),
                 "GREENGATEWAY_BEARER_TOKEN=<minted for this run> " + display(self.upgrade_observe_command()),
                 "  which, after the observer's baseline, runs:"]
        lines += [f"  upgrade-procedure: {line}" for line in fault.plan_lines()]
        lines += [display(self.kubectl(psql_arguments(UPGRADE_POD), UPGRADE)) + f"   # on stdin: SET ROLE "
                  f"{MIGRATION_ROLE} and the observer's audit-markers.sql (request IDs LIKE '{observed_as}-%'), until "
                  f"two reads {MARKER_READ_SECONDS} s apart agree, into recorded.txt",
                  display(self.reconcile_command("upgrade", 0)) + "   # no marker acknowledged before the drain may be "
                  "missing",
                  display(self.kubectl(psql_arguments(UPGRADE_POD), UPGRADE)) + "   # on stdin: the state again, who "
                  "applied the release's migration, and the audit stream positions from before the upgrade",
                  display(self.kubectl(psql_arguments(UPGRADE_POD, GRANTS_CHECK_SQL), UPGRADE)),
                  display(self.delete_job_command(CHECK_JOB, UPGRADE)) + "   # then the release's migrate check "
                  "again, with the new replicas serving:",
                  display(self.kubectl(["apply", "-f", rendered / "41-migrate-check.yaml"]))
                  + f"   # until Complete or Failed, at most {WAIT_SECONDS} s",
                  display(self.upgrade_deploy_command()) + "   # runbook section 7, against the release's digest",
                  display(self.kubectl(["delete", "namespace", UPGRADE, "--ignore-not-found", "--wait=true",
                                        f"--timeout={WAIT_SECONDS}s"])) + "   # pass or fail"]
        return lines

    # -- running ----------------------------------------------------------------------------------

    def say(self, text):
        """One line saying what the running step did, safe for a public job log."""
        print(f"reference {self.drill}: {self.steps[-1]['step']}: {text}", flush=True)

    @contextmanager
    def step(self, name):
        started = time.monotonic()
        entry = {"step": name, "status": "running"}
        self.steps.append(entry)
        print(f"reference {self.drill}: {name}", flush=True)
        try:
            yield
        except BaseException:
            entry["status"] = "failed"
            raise
        else:
            entry["status"] = "passed"
        finally:
            entry["seconds"] = round(time.monotonic() - started, 3)

    def sub_tool(self, command, record, *, env=None, timeout=WAIT_SECONDS + 60):
        result = self.call(command, env=env, timeout=timeout, check=False)
        if (self.records / record).is_file():
            self.sub_records.append(record)
        if result.returncode == 2:
            raise InputError(f"qualification.py {command[2]} refused its input (exit 2)")
        if result.returncode:
            raise StepFailed(f"qualification.py {command[2]} recorded a failure (exit {result.returncode})")

    def read_record(self, record):
        try:
            document = json.loads((self.records / record).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {}
        return document if isinstance(document, dict) else {}

    def drill_release(self):
        env = {k: v for k, v in os.environ.items() if k not in IDENTITY_DEFAULTS}
        with self.step("verify-provenance"):
            result = self.call(self.release_command(), env=env, timeout=900, check=False)
        try:
            verdict = json.loads((self.work / "image-verification/verification.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            verdict = {}
        if not isinstance(verdict, dict):
            verdict = {}
        self.facts.update({key: verdict.get(key) for key in ("candidate_digest", "source_sha", "source_ref",
                                                             "repository", "signer_workflow", "sbom_sha256",
                                                             "verifier")})
        a = self.args
        if result.returncode or verdict.get("status") != "passed" or (
                verdict.get("candidate_digest"), verdict.get("source_sha"), verdict.get("source_ref")) != (
                a.release_digest, a.source_sha, a.source_ref):
            raise StepFailed("the release's provenance, SBOM predicate and SBOM bytes were not verified for "
                             "this digest, source revision and ref")

    def detect_runner_cidr(self):
        if self.args.runner_cidr:
            return self.args.runner_cidr, "--runner-cidr"
        result = self.call(["docker", "network", "inspect", "kind", "--format", "{{json .IPAM.Config}}"], show=False)
        try:
            subnets = [entry.get("Subnet") for entry in json.loads(result.stdout) if isinstance(entry, dict)]
        except (json.JSONDecodeError, TypeError, AttributeError):
            subnets = []
        networks = []
        for subnet in subnets:
            try:
                if ipaddress.ip_network(str(subnet), strict=True).version == 4:
                    networks.append(str(subnet))
            except ValueError:
                continue
        if len(networks) != 1:
            raise InputError("the kind Docker network does not have exactly one IPv4 subnet; pass --runner-cidr")
        try:
            return runner_cidr(networks[0]), "docker network inspect kind"
        except argparse.ArgumentTypeError as error:
            raise InputError(f"the kind Docker network's subnet is unusable: {error}") from error

    def make_tls(self, tls=None, hosts=DATABASE_HOSTS, name="GreenGateway reference run CA"):
        """A CA of its own and a server certificate for `hosts`, in a new private directory: the reference
        PostgreSQL's by default, the pitr scratch database's with its own CA."""
        tls = self.work / "tls" if tls is None else tls
        tls.mkdir(mode=0o700)
        self.call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                   "-subj", f"/CN={name}", "-keyout", tls / "ca.key", "-out", tls / "ca.pem"],
                  show=False)
        self.call(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={hosts[0]}",
                   "-keyout", tls / "server.key", "-out", tls / "server.csr"], show=False)
        (tls / "extensions").write_text("subjectAltName=" + ",".join(f"DNS:{host}" for host in hosts)
                                        + "\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
        self.call(["openssl", "x509", "-req", "-in", tls / "server.csr", "-CA", tls / "ca.pem", "-CAkey",
                   tls / "ca.key", "-CAcreateserial", "-days", "2", "-extfile", tls / "extensions",
                   "-out", tls / "server.crt"], show=False)

    def make_signing_key(self):
        self.signing_key = self.work / "tls" / "drill-signing.key"
        self.call(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                   "-pkeyopt", "rsa_keygen_pubexp:65537", "-out", self.signing_key], show=False)
        output = self.call(["openssl", "rsa", "-in", self.signing_key, "-noout", "-modulus"], private=True).stdout
        match = re.fullmatch(r"\s*Modulus=([0-9A-Fa-f]+)\s*", output)
        if not match:
            raise StepFailed("openssl did not report the signing key's modulus")
        self.kid = f"reference-{self.run_id}"
        return {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
                          "n": b64url(bytes.fromhex(match.group(1))), "e": "AQAB"}]}

    def create_generated_objects(self, jwks):
        tls = self.work / "tls"
        labels = {q.MANAGED_BY[0]: q.MANAGED_BY[1], q.RUN_LABEL: self.run_id}

        def item(namespace, kind, name, data):
            return generated_item(namespace, kind, name, data, labels)
        passwords = {name: secrets.token_hex(24) for name in ("superuser", "runtime", "migration", "replication")}
        ca = (tls / "ca.pem").read_bytes()

        def dsn(role, password):
            return f"postgresql://{role}:{password}@{DATABASE_HOSTS[0]}:5432/{DATABASE}\n"
        data = {
            "gg-ref-postgres-tls": {"server.crt": (tls / "server.crt").read_bytes(),
                                    "server.key": (tls / "server.key").read_bytes(), "ca.pem": ca},
            "gg-ref-postgres-superuser": {"password": passwords["superuser"]},
            "gg-ref-role-passwords": {name: passwords[name] for name in ("runtime", "migration", "replication")},
            "gg-ref-jwks": {"jwks.json": json.dumps(jwks)},
            "gg-ref-database-url-runtime": {"database-url": dsn("greengateway", passwords["runtime"])},
            "gg-ref-database-url-migration": {"database-url": dsn("greengateway_migrator", passwords["migration"])},
            "gg-ref-rate-limit-key": {"rate-limit.primary": secrets.token_bytes(32)},
            "gg-ref-database-ca": {"ca.pem": ca},
            "gg-ref-reference-policy": {"policy.json": POLICY.read_text(encoding="utf-8")},
        }
        document = {"apiVersion": "v1", "kind": "List",
                    "items": [item(namespace, kind, name, data[name]) for namespace, kind, name in GENERATED]}
        # create, not apply: apply would keep a copy of every value in an annotation.
        self.call(self.kubectl(["create", "-f", "-"]), stdin=json.dumps(document), private=True)

    def drill_bootstrap(self):
        self.facts["image"] = self.image
        with self.step("absent-namespaces"):
            found = self.call(self.kubectl(["get", "namespace", NAMESPACE, DEPS, MONITORING, "--ignore-not-found",
                                            "-o", "name"]), show=False).stdout.strip()
            if found:
                raise InputError("the reference namespaces already exist on this context; bootstrap never reuses "
                                 f"them (delete gg-ref, gg-ref-deps and {MONITORING} first, or run without bootstrap)")
        with self.step("runner-cidr"):
            self.cidr, source = self.detect_runner_cidr()
            self.facts.update(runner_cidr=self.cidr, runner_cidr_source=source)
        with self.step("render"):
            rendered = {path.name: path for path in render_overlay(self.work / "overlay", self.image, self.cidr)}
            covered = [name for _, files, _ in BOOTSTRAP for name in files]
            # The alert drill applies the monitoring stack itself.
            if covered != sorted(name for name in rendered if name != MONITORING_FILE):
                raise InputError("the overlay's files differ from the ones bootstrap applies")
        with self.step("tls"):
            self.make_tls()
        with self.step("signing-key"):
            jwks = self.make_signing_key()
        for name, files, waits in BOOTSTRAP:
            with self.step(name):
                if name == "generated-objects":
                    self.create_generated_objects(jwks)
                for file in files:
                    self.call(self.kubectl(["apply", "-f", rendered[file]]))
                for namespace, how, target in waits:
                    result = self.call(self.wait_command(namespace, how, target), check=False)
                    if result.returncode:
                        raise StepFailed(f"{target} in {namespace} was not ready within {WAIT_SECONDS} s")
                if name == "primary":
                    pod = f"{FIRST_PRIMARY}-0"
                    seconds = self.wait_postgres_ready(pod, DEPS, DATABASE_HOSTS[0])
                    self.say(f"{pod} runs the image's real server, not its temporary first-start one: it accepted a "
                             f"TLS connection over TCP verified for {DATABASE_HOSTS[0]} against the run's CA, and its "
                             f"postmaster start time was the same in two reads {STABLE_POSTGRES_SECONDS:g} s apart, "
                             f"after {seconds} s")

    def drill_deploy_static(self):
        with self.step("render"):
            manifests = render_overlay(self.work / "static", self.image, self.cidr)
        with self.step("deploy-checks"):
            self.sub_tool(self.deploy_command(False, manifests), "deploy-static/deploy.json")

    def drill_deploy_live(self):
        with self.step("deploy-checks"):
            self.sub_tool(self.deploy_command(True), "deploy-live/deploy.json")

    def drill_netpol(self):
        self.facts["cases_sha256"] = hashlib.sha256(CASES.read_bytes()).hexdigest()
        try:
            with self.step("probes"):
                self.sub_tool(self.netpol_command(), "netpol/netpol.json")
        finally:
            results = self.read_record("netpol/netpol.json").get("results") or []
            failing = [r for r in results if isinstance(r, dict) and r.get("verdict") != "pass"]
            self.facts["cases_not_passed"] = [r.get("case") for r in failing]
            for r in failing:
                why = "the denial was not enforced" if r.get("expect") == "deny" and r.get("observed") == "connected" \
                    else f"verdict {r.get('verdict')}"
                print(f"  case {r.get('case')}: expected {r.get('expect')}, observed {r.get('observed')}; {why}")
            if any(r.get("expect") == "deny" and r.get("observed") == "connected" for r in failing):
                print("  a denial was not enforced: this CNI does not enforce the reference NetworkPolicies")

    def mint_token(self, role=DRILL_ROLE, subject="qualification-reference-drill"):
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT", "kid": self.kid}
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": subject, "iat": now,
                  "exp": now + TOKEN_SECONDS, "jti": f"{self.run_id}-{secrets.token_hex(8)}", "roles": [role]}
        signing_input = b64url(json.dumps(header, separators=(",", ":")).encode()) + "." + \
            b64url(json.dumps(claims, separators=(",", ":")).encode())
        signature = self.work / "tls" / "drill-token.sig"
        self.call(["openssl", "dgst", "-sha256", "-sign", self.signing_key, "-out", signature], stdin=signing_input,
                  private=True)
        try:
            return signing_input + "." + b64url(signature.read_bytes())
        finally:
            signature.unlink(missing_ok=True)

    def drill_replica_loss(self):
        with self.step("drill-token"):
            token = self.mint_token()
        with self.step("choose-pod"):
            output = self.call(self.kubectl(["get", "pods", "-l", SELECTOR, "-o", "json"], NAMESPACE), show=False)
            try:
                items = json.loads(output.stdout).get("items") or []
            except (json.JSONDecodeError, AttributeError):
                raise StepFailed("kubectl get pods did not return JSON") from None
            running = sorted(((p.get("metadata") or {}).get("name") or "") for p in items
                             if (p.get("status") or {}).get("phase") == "Running"
                             and not (p.get("metadata") or {}).get("deletionTimestamp"))
            if len(running) < REPLICAS:
                raise StepFailed(f"{len(running)} running gateway pods before the fault, expected {REPLICAS}")
            self.facts["deleted_pod"] = running[0]
        env = {k: v for k, v in os.environ.items() if k != "GREENGATEWAY_PROBE_URL"}
        env["GREENGATEWAY_BEARER_TOKEN"] = token
        with self.step("observe"):
            self.sub_tool(self.observe_command(running[0]), "replica-loss/observe-replica-loss.json", env=env,
                          timeout=OBSERVE_TIMEOUT_SECONDS + 600)
        rto = self.read_record("replica-loss/observe-replica-loss.json").get("rto_seconds")
        if not isinstance(rto, (int, float)) or isinstance(rto, bool):
            raise StepFailed("the observation passed without a recovery time")
        self.measured = {"rto_seconds": rto}

    def drill_db_failover(self):
        """A scripted promotion on one node, not automatic HA: fence the primary the Service selects (0
        replicas, pod gone), hold that fenced state for FAILOVER_HOLD_SECONDS, pg_promote() the streaming
        standby, check it, repoint the Service, all as the fault command of the kit's observer, whose
        rto_seconds therefore includes the hold; then reconcile the audit markers on the promoted primary and
        run restore check 1. A failure never scales the old primary up again: after pg_promote() reports
        nothing, the promotion may still complete, and a restarted old primary would be a second writable
        one. The check Job is deleted pass or fail."""
        rto_target = REFERENCE_TARGETS["failover_rto_seconds"]
        rpo_target = REFERENCE_TARGETS["failover_rpo_seconds"]
        self.keep_measured = True
        self.measured = {"rto_seconds": None, "rto_target_seconds": rto_target, "rpo_seconds": None,
                         "rpo_target_seconds": rpo_target, "audit_markers_missing_during_outage": None}
        folder = self.records / "db-failover"
        observed_as = self.run_id + MARKER_SUFFIXES["db-failover"]
        self.facts["observation_run_id"] = observed_as
        cleanup_problem = None
        try:
            with self.step("drill-token"):
                token = self.mint_token()
                self.say(f"minted the drill token, valid for at most {TOKEN_SECONDS} s; only the observer gets "
                         "it, in its environment")
            with self.step("current-primary"):
                old, _, statefulsets = self.current_primary()
                others = sorted(name for name, facts in statefulsets.items()
                                if name != old and facts["replicas"] == 1)
                if len(others) != 1:
                    raise StepFailed(f"{len(others)} other PostgreSQL StatefulSets are at 1 replica, so there is "
                                     "no one standby to promote; nothing was fenced")
                new = others[0]
                self.facts.update(fenced_statefulset=old, promoted_statefulset=new)
                self.say(f"the Service {PRIMARY_SERVICE} selects {old}; {new} is the standby to promote")
            with self.step("standby-streaming"):
                state = self.psql(f"{new}-0", sql=STANDBY_SQL).stdout.strip()
                if state != "true streaming":
                    shown_state = state if re.fullmatch(r"(true|false) [a-z]+", state) else "an unexpected answer"
                    raise StepFailed(f"{new}-0 is not a streaming standby ({shown_state}); nothing was fenced")
                self.say(f"{new}-0 is in recovery and streaming from the primary")
            with self.step("counts"):
                counts = parse_counts(psql_rows(self.psql(f"{old}-0", stdin=COUNTS_SQL).stdout))
                snapshot = self.work / "failover" / "counts.json"
                snapshot.parent.mkdir(mode=0o700, exist_ok=True)
                snapshot.write_text(json.dumps({"counts": counts}), encoding="utf-8")
                self.facts["counts_before"] = counts
                self.say(f"on {old}-0 before the drill, as the migration role: {counts_text(counts)}")
            env = {k: v for k, v in os.environ.items() if k != "GREENGATEWAY_PROBE_URL"}
            env["GREENGATEWAY_BEARER_TOKEN"] = token
            with self.step("observe"):
                self.observe_failover(env, old, new)
            with self.step("fenced"):
                primary, _, statefulsets = self.current_primary()
                fenced = statefulsets.get(old) or {}
                if fenced.get("replicas") != 0 or fenced.get("ready") or not fenced.get("match"):
                    raise StepFailed(f"{old} is not at 0 replicas after the drill")
                if items_of(self.get_json(["get", "pods", "-l", label_selector(fenced["match"])], DEPS)):
                    raise StepFailed(f"a pod of {old} exists after the drill")
                if primary != new:
                    raise StepFailed(f"the Service {PRIMARY_SERVICE} selects {primary}, not the promoted {new}")
                self.facts["current_primary"] = primary
                self.say(f"{old} is at 0 replicas with no pod, and the Service {PRIMARY_SERVICE} selects {primary}, "
                         "the current primary")
            with self.step("markers"):
                lines = self.read_markers(f"{primary}-0", observed_as)
                (folder / "recorded.txt").write_text("".join(line + "\n" for line in lines), encoding="utf-8")
                sent = len(self.read_record("db-failover/observe-db-failover.json").get("markers") or [])
                self.facts.update(markers_sent=sent, markers_recorded=len(lines))
                self.say(f"{primary}-0 holds audit events for {len(lines)} of the {sent} probe markers (read "
                         f"until two reads {MARKER_READ_SECONDS} s apart agreed)")
            with self.step("reconcile"):
                reconciled = self.reconcile("db-failover", rpo_target)
                rpo = self.measured["rpo_seconds"] = number(reconciled.get("rpo_seconds"))
                missing = (reconciled.get("during_outage") or {}).get("missing")
                self.measured["audit_markers_missing_during_outage"] = number(missing)
                self.say(f"rpo_seconds {rpo} against the reference target {rpo_target} s "
                         f"({reconciled.get('verdict')}); {missing} of the markers sent during the outage are "
                         "missing (measured, not judged)")
            with self.step("migrate-check"):
                self.run_check_job()
            with self.step("targets"):
                rto = self.measured["rto_seconds"]
                problems = []
                if rto is None or rto > rto_target:
                    problems.append(f"rto_seconds {rto} exceeds the reference target {rto_target} s")
                if reconciled.get("verdict") != "passed":
                    problems.append(f"rpo_seconds {rpo} exceeds the reference target {rpo_target} s")
                if problems:
                    raise StepFailed("; ".join(problems))
                self.say(f"rto_seconds {rto} and rpo_seconds {rpo} are within the reference targets "
                         f"({rto_target} s and {rpo_target} s)")
        finally:
            if self.check_applied:
                try:
                    with self.step("cleanup"):
                        self.call(self.check_job_commands()["delete"], show=False)
                        self.say(f"deleted the check Job {CHECK_JOB}")
                except (StepFailed, InputError) as error:
                    cleanup_problem = str(error)
            if any(value is not None for key, value in self.measured.items() if not key.endswith("_target_seconds")):
                self.summary = (f"rto_seconds={self.measured['rto_seconds']} (reference target {rto_target}), "
                                f"rpo_seconds={self.measured['rpo_seconds']} (reference target {rpo_target}), "
                                "audit markers missing during the outage "
                                f"{self.measured['audit_markers_missing_during_outage']}")
            self.notes = self.failover_notes()
        if cleanup_problem:
            raise StepFailed(f"the check Job {CHECK_JOB} could not be deleted: {cleanup_problem}")

    def observe_failover(self, env, old, new):
        """The kit's observer with the failover command after --; one process group, stopped whole on a
        timeout, so the fault command never outlives it."""
        try:
            result = self.call(self.failover_observe_command(old, new), env=env, timeout=FAILOVER_OBSERVE_SECONDS,
                               check=False, session=True)
        finally:
            for record in ("db-failover/observe-db-failover.json", "db-failover/failover.json"):
                if (self.records / record).is_file():
                    self.sub_records.append(record)
        observation = self.read_record("db-failover/observe-db-failover.json")
        fault = self.read_record("db-failover/failover.json")
        self.measured["rto_seconds"] = number(observation.get("rto_seconds"))
        if result.returncode == 2 and not observation:
            raise InputError("qualification.py observe refused its input (exit 2)")
        self.say_baseline(observation)
        if result.returncode or observation.get("verdict") != "passed":
            why = [f"the observation {observation.get('verdict') or 'wrote no record'}"
                   + (": " + "; ".join(str(r) for r in observation.get("reasons") or []) if observation.get("reasons")
                      else "")]
            if fault and fault.get("verdict") != "passed":
                failed = next((s.get("step") for s in fault.get("steps") or []
                               if isinstance(s, dict) and s.get("status") == "failed"), None)
                why.append(f"the failover command {fault.get('verdict')}" + (f" at step {failed}" if failed else "")
                           + ": " + "; ".join(str(reason) for reason in fault.get("reasons") or []))
            elif not fault:
                why.append("the failover command wrote no record")
            raise StepFailed("; ".join(why))
        if fault.get("verdict") != "passed":
            raise StepFailed("the observation passed, but the failover command did not record a promotion")
        if self.measured["rto_seconds"] is None:
            raise StepFailed("the observation passed without a recovery time")
        self.say(f"the observer saw the outage {observation.get('detection_seconds')} s after the fault and "
                 f"recovery {observation.get('rto_seconds')} s after it (rto_seconds, which includes the failover "
                 f"command's {FAILOVER_HOLD_SECONDS:g} s hold); the failover command took "
                 f"{observation.get('fault_command_seconds')} s")

    def read_markers(self, pod, observed_as, namespace=DEPS):
        """A database's audit markers of this observation, as the migration role, read again every
        MARKER_READ_SECONDS until two reads agree: the post-decision records drain from the replicas'
        queues after the observer stops."""
        stdin = f"SET ROLE {MIGRATION_ROLE};\n" + q.audit_marker_sql(observed_as)
        previous = None
        for attempt in range(MARKER_READS):
            if attempt:
                self.runner.sleep(MARKER_READ_SECONDS)
            lines = marker_lines(self.psql(pod, stdin=stdin, namespace=namespace).stdout, observed_as)
            if lines == previous:
                return lines
            previous = lines
        raise StepFailed(f"the audit markers did not settle: no two of {MARKER_READS} reads "
                         f"{MARKER_READ_SECONDS} s apart agreed")

    def reconcile(self, drill, rpo_target, cutoff=None):
        result = self.call(self.reconcile_command(drill, rpo_target, cutoff), check=False)
        record = f"{drill}/reconcile-{drill}.json"
        if (self.records / record).is_file():
            self.sub_records.append(record)
        if result.returncode == 2:
            raise InputError("qualification.py reconcile refused its input (exit 2)")
        reconciled = self.read_record(record)
        if result.returncode not in (0, 1) or reconciled.get("verdict") not in ("passed", "failed"):
            raise StepFailed("qualification.py reconcile wrote no verdict")
        return reconciled

    def run_check_job(self):
        """Restore check 1: `gateway migrate check` as the migration role, a Job of the release image. Its DSN
        names the Service, so it runs once the Service selects the promoted primary."""
        rendered = render_drill_files("db-failover", self.work / "drills" / "db-failover", self.image)
        commands = self.check_job_commands(rendered["40-migrate-check.yaml"])
        self.check_applied = True
        self.call(commands["apply"], show=False)
        state = self.poll(WAIT_SECONDS, self.check_job_state)
        if state != "Complete":
            self.show_check_job()
            raise StepFailed(f"restore check 1 failed: the Job {CHECK_JOB} "
                             + ("failed" if state == "Failed" else f"did not finish within {WAIT_SECONDS} s"))
        self.say("check 1 passed: gateway migrate check, as the migration role, found the promoted primary's "
                 "schema current for this release")

    def failover_notes(self):
        """What this run's records show about the failover, and nothing they do not."""
        fault = self.read_record("db-failover/failover.json")
        observation = self.read_record("db-failover/observe-db-failover.json")
        theirs = {s.get("step"): s.get("status") for s in fault.get("steps") or [] if isinstance(s, dict)}
        mine = {s["step"]: s["status"] for s in self.steps}
        old, new = self.facts.get("fenced_statefulset"), self.facts.get("promoted_statefulset")
        notes = ["A scripted promotion on one node, not automatic high availability."]
        if not old:
            notes.append("No PostgreSQL StatefulSet was chosen to fence or promote.")
        elif theirs.get("fenced") == "passed":
            notes.append(f"{old} was scaled to 0 replicas and its pod was gone before the promotion.")
        elif theirs.get("fence") == "passed":
            notes.append(f"{old} was scaled down, but its pod was not seen gone, so nothing was promoted.")
        else:
            notes.append(f"{old} was not fenced.")
        if theirs.get("hold") == "passed":
            notes.append(f"The failover command then held that fenced state for {FAILOVER_HOLD_SECONDS:g} s before "
                         f"pg_promote(), with no pod of {old} at the hold's end either, so no PostgreSQL served the "
                         f"Service {PRIMARY_SERVICE}: the observer's {FAILOVER_REQUEST_TIMEOUT_SECONDS:g} s request "
                         f"timeout plus two {FAILOVER_PROBE_INTERVAL_SECONDS:g} s probe intervals. The gateway answers "
                         "a probe once the database is back if that is within its own wait for a database connection "
                         "(DATABASE_CONNECT_TIMEOUT_MS and DATABASE_ACQUIRE_TIMEOUT_MS, 5 s in the reference "
                         "configuration), so a shorter outage can pass without a failed probe; the hold makes a probe "
                         "sent into the outage end inside it.")
        elif theirs.get("hold") == "failed":
            notes.append(f"A pod of {old} was there again after the hold, so nothing was promoted.")
        if theirs.get("promote") == "passed":
            notes.append(f"pg_promote() promoted {new}-0.")
        if theirs.get("checks") == "passed" and theirs.get("endpoint") == "passed":
            notes.append(f"Restore checks 2 to 5 passed on the promoted primary before the Service {PRIMARY_SERVICE} "
                         f"was repointed; it then served {new}-0 alone.")
        elif theirs.get("checks") == "passed":
            notes.append(f"Restore checks 2 to 5 passed on the promoted primary, but the Service {PRIMARY_SERVICE} "
                         "was not seen serving it.")
        elif theirs.get("checks") == "failed":
            notes.append("Restore checks 2 to 5 failed on the promoted primary, so the Service was not repointed.")
        if observation.get("verdict") == "passed" and number(observation.get("detection_seconds")) is not None:
            notes.append(f"The observer required a disruption and saw it {observation['detection_seconds']} s after "
                         f"the fault; recovery after {observation.get('rto_seconds')} s (rto_seconds), and the "
                         f"failover command took {observation.get('fault_command_seconds')} s. rto_seconds runs from "
                         "the start of the failover command until the probes and the gateway pods were first healthy "
                         "again after their last unhealthy sample, so it includes the command's preconditions, the "
                         f"fence and the wait for the pod to go, the {FAILOVER_HOLD_SECONDS:g} s hold, the promotion, "
                         "restore checks 2 to 5, the repoint and the gateways' reconnection: it times this scripted "
                         "procedure with its deliberate hold, not how fast a promotion can be. The kit dates each "
                         "probe by its sending, so a probe sent during the outage that the gateway answered once the "
                         "database was back counts from when it was sent: rto_seconds can be shorter than the "
                         "failover command.")
        elif observation:
            notes.append(f"The observation {observation.get('verdict')}"
                         + (": " + "; ".join(str(r) for r in observation.get("reasons") or []) + "."
                            if observation.get("reasons") else "."))
        else:
            notes.append("The observation was not reached.")
        if mine.get("fenced") == "passed":
            notes.append(f"After the drill {old} was at 0 replicas with no pod and the Service selected {new}.")
        if mine.get("markers") == "passed":
            notes.append(f"Audit markers were read from the promoted primary as the migration role once two reads "
                         f"{MARKER_READ_SECONDS} s apart agreed, not once the queue-depth metric was zero.")
        if mine.get("migrate-check") == "passed":
            notes.append("Restore check 1 (gateway migrate check, migration role) passed after the gateways "
                         "reconnected: its DSN names the Service, so it cannot run before the repoint.")
        notes.append("Reference targets, set from the baseline runs and not SLOs "
                     "(docs/deployment/qualification.md#reference-run): "
                     f"RTO {REFERENCE_TARGETS['failover_rto_seconds']} s, "
                     f"RPO {REFERENCE_TARGETS['failover_rpo_seconds']} s.")
        return notes

    def drill_pitr(self):
        """A point-in-time restore of the reference PostgreSQL into the scratch namespace gg-ref-pitr.

        A base backup of the primary the Service gg-ref-postgres selects (with or without db-failover before
        it), a window of probe markers, pg_switch_wal() and the wait until the archiver has the segment that
        closes the window, then the backup and the WAL from its start to that segment copied through the
        runner. Under the kit's observer, the internal restore sub-command recovers the scratch server to a
        target between two markers, rotates every login role's password, runs the five restore checks and
        starts one scratch gateway replica. The restored markers are reconciled against the target. The
        scratch namespace and the backup on the source's volume are deleted pass or fail."""
        rto_target = REFERENCE_TARGETS["restore_rto_seconds"]
        rpo_target = REFERENCE_TARGETS["restore_rpo_seconds"]
        self.keep_measured = True
        self.measured = {"restore_duration_seconds": None, "rto_target_seconds": rto_target,
                         "recovery_point_gap_seconds": None, "rpo_target_seconds": rpo_target,
                         "restore_checks_passed": None}
        markers_as = self.run_id + MARKER_SUFFIXES["pitr-markers"]
        self.facts.update(observation_run_id=markers_as,
                          restore_observation_run_id=self.run_id + MARKER_SUFFIXES["pitr-restore"])
        backup, local = f"{DATA_DIRECTORY}/pitr-{self.run_id}", self.work / "pitr"
        self.pitr = {"source": None, "owned": False, "backed_up": False, "restoring": False, "cleanup": None}
        finished = False
        try:
            with self.step("drill-token"):
                token = self.mint_token()
                self.say(f"minted the drill token, valid for at most {TOKEN_SECONDS} s; only the marker observer "
                         "gets it, in its environment")
            with self.step("current-primary"):
                source = self.current_primary()[0]
                pod = f"{source}-0"
                after = self.results.get("db-failover", {}).get("status") == "passed"
                self.pitr["source"] = source
                self.facts.update(source_statefulset=source, after_db_failover=after)
                self.say(f"the Service {PRIMARY_SERVICE} selects {source}"
                         + (", which db-failover promoted earlier in this run" if after else "")
                         + f"; the base backup is taken from {pod}")
            with self.step("scratch-absent"):
                found = self.call(self.kubectl(["get", "namespace", SCRATCH, "--ignore-not-found", "-o", "name"]),
                                  show=False).stdout.strip()
                if found:
                    raise InputError(f"the scratch namespace {SCRATCH} already exists on this context; the pitr "
                                     "drill never reuses it (delete it first)")
                self.pitr["owned"] = True
                self.say(f"the scratch namespace {SCRATCH} does not exist yet")
            with self.step("base-backup"):
                self.pitr["backed_up"] = True
                self.call(self.kubectl(self.basebackup_arguments(pod, backup), DEPS), show=False,
                          timeout=COPY_SECONDS)
                self.call(self.kubectl(["exec", pod, "-c", "postgres", "--", "rm", "-f",
                                        f"{backup}/postgresql.auto.conf"], DEPS), show=False)
                self.say(f"pg_basebackup wrote a base backup of {pod} beside its data directory, with the WAL it "
                         "needs streamed in, and its postgresql.auto.conf was removed from the backup")
            with self.step("copy-base"):
                local.mkdir(mode=0o700)
                self.call(self.kubectl(["cp", f"{pod}:{backup}", local / "base", "-c", "postgres"], DEPS),
                          show=False, timeout=COPY_SECONDS)
                if (local / "base" / "postgresql.auto.conf").exists():
                    raise StepFailed("the copied base backup still holds postgresql.auto.conf")
                start, timeline = backup_start((local / "base" / "backup_label").read_text(encoding="utf-8"))
                files = [path for path in (local / "base").rglob("*") if path.is_file()]
                size = sum(path.stat().st_size for path in files) / 1048576
                self.facts.update(backup_start_segment=start, backup_timeline=timeline)
                self.say(f"copied the base backup to the runner's private work directory ({len(files)} files, "
                         f"{size:.1f} MiB); it starts at WAL segment {start} on timeline {timeline}")
            env = {key: value for key, value in os.environ.items() if key != "GREENGATEWAY_PROBE_URL"}
            env["GREENGATEWAY_BEARER_TOKEN"] = token
            with self.step("markers"):
                markers = self.observe_markers(env)
            with self.step("target"):
                target, first, second = recovery_target(markers)
                cutoff = q.iso(target)
                self.facts["recovery_target"] = cutoff
                self.say(f"recovery target {cutoff}, midway between the acknowledgement of marker {first['seq']} "
                         f"and the sending of marker {second['seq']}")
            with self.step("switch-wal"):
                last, size = self.switch_wal(pod)
            with self.step("counts"):
                counts = parse_counts(psql_rows(self.psql(pod, stdin=COUNTS_SQL).stdout))
                (local / "counts.json").write_text(json.dumps({"counts": counts}), encoding="utf-8")
                self.facts["counts_source"] = counts
                self.say(f"on {pod} after the target, as the migration role: {counts_text(counts)}")
            with self.step("copy-wal"):
                self.copy_wal(pod, local / "wal", start, last, size)
            with self.step("render"):
                render_drill_files("pitr", self.work / "drills" / "pitr", self.image, self.cidr)
                self.make_tls(self.work / "pitr-tls", (SCRATCH_HOST,), "GreenGateway reference run scratch CA")
                self.say(f"rendered the scratch manifests with the release and the runner CIDR {self.cidr}, and "
                         f"generated a scratch CA of its own and a server certificate for {SCRATCH_HOST}")
            with self.step("restore"):
                self.pitr["restoring"] = True
                self.observe_restore(cutoff)
            with self.step("markers-restored"):
                stdin = f"SET ROLE {MIGRATION_ROLE};\n" + q.audit_marker_sql(markers_as)
                lines = marker_lines(self.psql(SCRATCH_POD, stdin=stdin, namespace=SCRATCH).stdout, markers_as)
                (self.records / "pitr-markers" / "recorded.txt").write_text("".join(line + "\n" for line in lines),
                                                                            encoding="utf-8")
                self.facts["markers_restored"] = len(lines)
                self.say(f"the restored database holds audit events for {len(lines)} of the {len(markers)} probe "
                         "markers, read as the migration role")
            with self.step("reconcile"):
                reconciled = self.reconcile("pitr-markers", rpo_target, cutoff)
                gap = self.measured["recovery_point_gap_seconds"] = number(
                    reconciled.get("recovery_point_gap_seconds"))
                self.say(f"recovery_point_gap_seconds {gap} against the reference target {rpo_target} s; "
                         f"{reconciled.get('recorded_of_those')} of the {reconciled.get('acknowledged_before_cutoff')} "
                         f"markers acknowledged before the target restored, {reconciled.get('restored_past_target')} "
                         f"sent after it ({reconciled.get('verdict')})")
            with self.step("targets"):
                self.judge_pitr(reconciled, rto_target, rpo_target)
            finished = True
        finally:
            self.pitr_cleanup(backup, finished)
            if any(value is not None for key, value in self.measured.items() if not key.endswith("_target_seconds")):
                self.summary = (f"restore_duration_seconds={self.measured['restore_duration_seconds']} (reference "
                                f"target {rto_target}), recovery_point_gap_seconds="
                                f"{self.measured['recovery_point_gap_seconds']} (reference target {rpo_target}), "
                                f"restore checks passed {self.measured['restore_checks_passed']} of 5")
            self.notes = self.pitr_notes()
        if self.pitr["cleanup"]:
            raise StepFailed(f"cleanup failed: {self.pitr['cleanup']}")

    def observe_markers(self, env):
        """The marker window: the kit's observer without a fault, the drill token in its environment."""
        record = "pitr-markers/observe-pitr-markers.json"
        try:
            result = self.call(self.markers_observe_command(), env=env,
                               timeout=MARKER_BASELINE_SECONDS + MARKER_WINDOW_SECONDS + 600, check=False)
        finally:
            if (self.records / record).is_file():
                self.sub_records.append(record)
        observation = self.read_record(record)
        if result.returncode == 2 and not observation:
            raise InputError("qualification.py observe refused its input (exit 2)")
        self.say_baseline(observation)
        if result.returncode or observation.get("verdict") != "observed":
            raise StepFailed(f"the marker observation {observation.get('verdict') or 'wrote no record'}"
                             + (": " + "; ".join(str(r) for r in observation.get("reasons") or [])
                                if observation.get("reasons") else ""))
        markers = [marker for marker in observation.get("markers") or [] if isinstance(marker, dict)]
        served = sum(1 for marker in markers if marker.get("ok"))
        self.facts.update(markers_sent=len(markers), markers_served=served)
        self.say(f"the observer sent {len(markers)} probe markers over "
                 f"{MARKER_BASELINE_SECONDS + MARKER_WINDOW_SECONDS} s, {served} of them served, the deployment "
                 "healthy throughout")
        return markers

    def switch_wal(self, pod):
        """pg_switch_wal() after the marker window, then the wait until the archiver reports that segment, or a
        later one of its timeline, archived: pg_stat_archiver moves only once archive_command succeeded, where a
        test for the file could see a copy still being written."""
        rows = psql_rows(self.psql(pod, sql=SWITCH_SQL).stdout)
        if len(rows) != 1 or len(rows[0]) != 2 or not WAL_SEGMENT.fullmatch(rows[0][0]) \
                or not re.fullmatch(r"[1-9][0-9]{0,9}", rows[0][1]):
            raise StepFailed("pg_switch_wal() did not name a WAL segment and the segment size")
        last, size = rows[0][0], int(rows[0][1])
        if size & (size - 1) or not (1 << 20) <= size <= (1 << 30):
            raise StepFailed("the server reported a wal_segment_size PostgreSQL cannot have")
        seen = {"last": "", "failed": ""}

        def archived():
            row = (psql_rows(self.psql(pod, sql=ARCHIVER_SQL).stdout) or [[""]])[0]
            seen.update(last=row[0], failed=row[1] if len(row) > 1 else "")
            return bool(WAL_SEGMENT.fullmatch(row[0])) and row[0][:8] == last[:8] and row[0][8:] >= last[8:]
        began = self.clock()
        if not self.poll(ARCHIVE_SECONDS, archived):
            shown = seen["last"] if ARCHIVE_NAME.fullmatch(seen["last"]) else "none"
            failed = seen["failed"] if re.fullmatch(r"[0-9]{1,10}", seen["failed"]) else "unknown"
            raise StepFailed(f"the archiver did not archive {last} within {ARCHIVE_SECONDS} s (last archived "
                             f"{shown}, {failed} failed attempts)")
        self.facts.update(closed_segment=last, wal_segment_bytes=size)
        self.say(f"pg_switch_wal() closed segment {last}; the archiver reported it archived after "
                 f"{round(self.clock() - began, 1)} s")
        return last, size

    def copy_wal(self, pod, directory, start, last, size):
        """The archive's segments from the backup's start to the closed one, and its timeline history files,
        through the runner, each segment checked to be the server's full wal_segment_size."""
        listing = self.call(self.kubectl(["exec", pod, "-c", "postgres", "--", "ls", "-1", WAL_ARCHIVE], DEPS),
                            show=False).stdout
        segments, histories = wal_to_copy([line.strip() for line in listing.splitlines() if line.strip()],
                                          start, last, size)
        directory.mkdir(mode=0o700)
        for name in histories + segments:
            copied = directory / name
            self.call(self.kubectl(["cp", f"{pod}:{WAL_ARCHIVE}/{name}", copied, "-c", "postgres"], DEPS),
                      show=False, timeout=COPY_SECONDS)
            bytes_ = copied.stat().st_size if copied.is_file() else 0
            if not bytes_ or (WAL_SEGMENT.fullmatch(name) and bytes_ != size):
                raise StepFailed(f"{name} arrived on the runner with {bytes_} bytes"
                                 + (f", not the server's wal_segment_size of {size}" if WAL_SEGMENT.fullmatch(name)
                                    else ""))
        self.facts.update(wal_segments=len(segments), timeline_histories=histories)
        self.say(f"copied {len(segments)} WAL segments of timeline {int(start[:8], 16)} ({start} to {last}, "
                 f"{size // 1048576} MiB each) and {len(histories)} timeline history file"
                 f"{'s' if len(histories) != 1 else ''}{' ' + ', '.join(histories) if histories else ''} from "
                 f"{pod}'s archive to the runner")

    def observe_restore(self, cutoff):
        """The restore sub-command under the kit's observer, in one process group stopped whole on a timeout.
        Neither gets the drill token: the scratch gateway's /readyz is probed anonymously."""
        env = {key: value for key, value in os.environ.items()
               if key not in ("GREENGATEWAY_BEARER_TOKEN", "GREENGATEWAY_PROBE_URL")}
        try:
            result = self.call(self.restore_observe_command(cutoff), env=env, timeout=RESTORE_OBSERVE_SECONDS,
                               check=False, session=True)
        finally:
            for record in ("pitr-restore/observe-pitr-restore.json", "pitr-restore/restore.json"):
                if (self.records / record).is_file():
                    self.sub_records.append(record)
        observation = self.read_record("pitr-restore/observe-pitr-restore.json")
        restore = self.read_record("pitr-restore/restore.json")
        self.measured["restore_duration_seconds"] = number(observation.get("rto_seconds"))
        checks = [check for check in restore.get("checks") or [] if isinstance(check, dict)]
        if checks:
            self.measured["restore_checks_passed"] = sum(1 for check in checks if check.get("status") == "passed")
        if result.returncode == 2 and not observation:
            raise InputError("qualification.py observe refused its input (exit 2)")
        if result.returncode or observation.get("verdict") != "passed":
            why = [f"the restore observation {observation.get('verdict') or 'wrote no record'}"
                   + (": " + "; ".join(str(r) for r in observation.get("reasons") or []) if observation.get("reasons")
                      else "")]
            if restore and restore.get("verdict") != "passed":
                failed = next((s.get("step") for s in restore.get("steps") or []
                               if isinstance(s, dict) and s.get("status") == "failed"), None)
                why.append(f"the restore command {restore.get('verdict')}" + (f" at step {failed}" if failed else "")
                           + ": " + "; ".join(str(reason) for reason in restore.get("reasons") or []))
            elif not restore:
                why.append("the restore command wrote no record")
            raise StepFailed("; ".join(why))
        if restore.get("verdict") != "passed":
            raise StepFailed("the observation passed, but the restore command did not record a restore")
        if self.measured["restore_duration_seconds"] is None:
            raise StepFailed("the observation passed without a restore duration")
        self.say(f"one scratch replica served /readyz {observation.get('rto_seconds')} s after the restore began "
                 f"(rto_seconds); the restore command took {observation.get('fault_command_seconds')} s; restore "
                 f"checks passed {self.measured['restore_checks_passed']} of 5")

    def judge_pitr(self, reconciled, rto_target, rpo_target):
        """The restore's duration against its reference target; the recovery point, as reconcile judged it."""
        problems = []
        duration, gap = self.measured["restore_duration_seconds"], self.measured["recovery_point_gap_seconds"]
        if duration is None or duration > rto_target:
            problems.append(f"restore_duration_seconds {duration} exceeds the reference target {rto_target} s")
        if reconciled.get("verdict") != "passed":
            why = []
            if gap is None or gap > rpo_target:
                why.append(f"recovery_point_gap_seconds {gap} exceeds the reference target {rpo_target} s")
            lost = number(reconciled.get("rpo_seconds"))
            if lost is not None and lost > rpo_target:
                why.append(f"{reconciled.get('missing_acknowledged')} markers acknowledged before the target are "
                           f"missing, over {lost} s")
            if reconciled.get("restored_past_target"):
                why.append(f"{reconciled.get('restored_past_target')} markers sent after the target were restored")
            problems += why or ["qualification.py reconcile did not pass the restored markers"]
        if self.measured["restore_checks_passed"] != 5:
            problems.append(f"{self.measured['restore_checks_passed']} of the 5 restore checks passed")
        if problems:
            raise StepFailed("; ".join(problems))
        self.say(f"restore_duration_seconds {duration} and recovery_point_gap_seconds {gap} are within the reference "
                 f"targets ({rto_target} s and {rpo_target} s), and the five restore checks passed")

    def pitr_cleanup(self, backup, finished):
        """Pass or fail: what the scratch shows before it goes (on failure), the scratch namespace, the base backup
        on the source's volume and the runner's copies. A deletion that fails fails the drill."""
        problems, done = [], []
        try:
            with self.step("cleanup"):
                if not finished and self.pitr["restoring"]:
                    self.scratch_diagnostics()
                if self.pitr["owned"]:
                    result = self.call(self.kubectl(["delete", "namespace", SCRATCH, "--ignore-not-found",
                                                     "--wait=true", f"--timeout={WAIT_SECONDS}s"]),
                                       show=False, check=False)
                    if result.returncode:
                        problems.append(f"the scratch namespace {SCRATCH} was not deleted")
                    else:
                        done.append(f"deleted the scratch namespace {SCRATCH}")
                if self.pitr["backed_up"]:
                    pod = f"{self.pitr['source']}-0"
                    result = self.call(self.kubectl(["exec", pod, "-c", "postgres", "--", "rm", "-rf", backup], DEPS),
                                       show=False, check=False)
                    if result.returncode:
                        problems.append(f"the base backup beside {pod}'s data directory was not removed")
                    else:
                        done.append(f"removed the base backup beside {pod}'s data directory")
                for path in (self.work / "pitr", self.work / "pitr-tls"):
                    shutil.rmtree(path, ignore_errors=True)
                done.append("removed the runner's copies")
                if problems:
                    raise StepFailed("; ".join(problems))
                self.say(", ".join(done))
        except (StepFailed, InputError) as error:
            self.pitr["cleanup"] = str(error)

    def scratch_diagnostics(self):
        """Why the restore failed, before the scratch namespace is deleted: pod status and events, one line per
        container (state, reason, exit code, restarts), which fixed phrases the scratch PostgreSQL's and its
        restore container's logs hold, and the last lines of the gateway binary, which redacts DSNs. The lines of
        PostgreSQL and psql themselves are never printed."""
        print(f"reference pitr: diagnostics of {SCRATCH} before it is deleted", file=sys.stderr, flush=True)
        self.call(self.kubectl(["get", "pods", "-o", "wide"], SCRATCH), check=False)
        self.call(self.kubectl(["get", "events", "--sort-by", ".lastTimestamp"], SCRATCH), check=False)
        try:
            pods = items_of(self.get_json(["get", "pods"], SCRATCH))
        except (StepFailed, InputError):
            pods = []
        for pod in pods:
            name = (pod.get("metadata") or {}).get("name")
            name = name if q.DNS_LABEL.fullmatch(str(name)) else "a pod"
            for line in container_lines(pod):
                print(f"  {name}/{line}", file=sys.stderr)
        for container in ("restore", "postgres"):
            for previous in (False, True):
                result = self.call(self.kubectl(["logs", SCRATCH_POD, "-c", container, "--tail", "500"]
                                                + (["--previous"] if previous else []), SCRATCH),
                                   show=False, check=False, private=True)
                said = log_phrases(result.stdout) if result.returncode == 0 else []
                if said:
                    print(f"  {SCRATCH_POD}/{container}{' (previous run)' if previous else ''} log, fixed phrases "
                          f"only: {'; '.join(said)}", file=sys.stderr)
        for label, container, tail in (("app=greengateway", "gateway", "50"), (f"app={CHECK_JOB}", CHECK_CONTAINER,
                                                                                 "20")):
            self.call(self.kubectl(["logs", "-l", label, "-c", container, "--tail", tail, "--prefix"], SCRATCH),
                      check=False)

    def pitr_notes(self):
        """What this run's records show about the restore, and nothing they do not."""
        restore = self.read_record("pitr-restore/restore.json")
        observation = self.read_record("pitr-restore/observe-pitr-restore.json")
        reconciled = self.read_record("pitr-markers/reconcile-pitr-markers.json")
        theirs = {s.get("step"): s.get("status") for s in restore.get("steps") or [] if isinstance(s, dict)}
        mine = {s["step"]: s["status"] for s in self.steps}
        facts, source = self.facts, self.pitr["source"]
        notes = ["A point-in-time restore of the reference cluster's own PostgreSQL into a scratch namespace, not a "
                 "managed database's restore."]
        if mine.get("base-backup") == "passed":
            notes.append(f"pg_basebackup took a base backup of {source}-0, the primary the Service {PRIMARY_SERVICE} "
                         "selected" + (", which db-failover had promoted earlier in this run"
                                       if facts.get("after_db_failover") else "") + ".")
        else:
            notes.append("No base backup was taken.")
        if mine.get("copy-wal") == "passed":
            histories = facts.get("timeline_histories") or []
            notes.append(f"The archiver had archived the segment pg_switch_wal() closed after the marker window; the "
                         f"backup and its WAL, {facts.get('wal_segments')} segments of timeline "
                         f"{facts.get('backup_timeline')} from the backup's start to that segment"
                         + (f" and the timeline history file{'s' if len(histories) != 1 else ''} "
                            f"{', '.join(histories)}" if histories else "")
                         + f", were copied through the runner into the scratch namespace {SCRATCH}.")
        if theirs.get("recovery") == "passed":
            notes.append(f"Recovery target {restore.get('target')}, between two probe markers: the scratch server "
                         "replayed to it with recovery_target_time, recovery_target_action = 'promote' and "
                         "recovery.signal and promoted, its last replayed commit at or before the target.")
        elif theirs.get("recovery") == "failed":
            notes.append("The scratch server did not reach the recovery target and promote.")
        if theirs.get("rotate") == "passed":
            notes.append("Before any gateway image ran in the scratch namespace, every login role's password was "
                         "rotated: new SCRAM verifiers, computed by the driver so that no password reached "
                         "PostgreSQL, for greengateway and greengateway_migrator, and none for the other login roles.")
        checks = [check for check in restore.get("checks") or [] if isinstance(check, dict)]
        if checks:
            failed = [str(check.get("check")) for check in checks if check.get("status") != "passed"]
            notes.append(f"Restore checks passed: {len(checks) - len(failed)} of 5"
                         + (f" (failed: {', '.join(failed)})" if failed else "")
                         + "; checks 2 to 5 ran inside the restored server before anything could reach it, check 1 "
                         "(gateway migrate check, migration role) as a Job before the gateway started.")
        if observation.get("verdict") == "passed":
            notes.append(f"One scratch gateway replica, under the backup's DEPLOYMENT_ID {DEPLOYMENT_ID}, answered "
                         f"/readyz without a token at {RESTORE_URL} {observation.get('rto_seconds')} s after the "
                         "restore began: restore_duration_seconds is the observer's rto_seconds.")
        elif observation:
            notes.append(f"The restore observation {observation.get('verdict')}"
                         + (": " + "; ".join(str(r) for r in observation.get("reasons") or []) + "."
                            if observation.get("reasons") else "."))
        elif mine.get("restore"):
            notes.append("The restore observation wrote no record.")
        if reconciled:
            notes.append(f"The restored database held {reconciled.get('recorded_of_those')} of the "
                         f"{reconciled.get('acknowledged_before_cutoff')} markers acknowledged before the target and "
                         f"{reconciled.get('restored_past_target')} sent after it; recovery_point_gap_seconds "
                         f"{reconciled.get('recovery_point_gap_seconds')}.")
        if theirs.get("namespace") == "passed":
            notes.append("The scratch namespace had default-deny NetworkPolicies admitting only its own database and "
                         "the JWKS issuer (applied, not probed in this drill), and credentials of its own.")
        if mine.get("cleanup") == "passed" and self.pitr["owned"]:
            notes.append(f"The scratch namespace {SCRATCH} was deleted"
                         + (", and the base backup removed from the source's volume and the runner"
                            if self.pitr["backed_up"] else "") + ".")
        elif self.pitr["cleanup"]:
            notes.append(f"Cleanup failed: {self.pitr['cleanup']}.")
        notes.append("Reference targets, set from the baseline runs and not SLOs "
                     "(docs/deployment/qualification.md#reference-run): "
                     f"RTO {REFERENCE_TARGETS['restore_rto_seconds']} s, "
                     f"RPO {REFERENCE_TARGETS['restore_rpo_seconds']} s.")
        return notes

    def drill_upgrade(self):
        """A coordinated upgrade of one promoted pair (docs/deployment/postgres.md, "Coordinated upgrade on
        Kubernetes"), in the scratch namespace gg-ref-upgrade, which leaves the reference deployment untouched.

        The predecessor is verified by the release's own provenance path before anything deploys it. It gets a
        PostgreSQL of its own, the roles and grants of the reference bootstrap, its own migrate and the import of
        the reference policy, and two replicas. The schema its migrate built must have a step to this build's, which
        the release must reach, that docs/deployment/upgrade-support-matrix.json lists as coordinated, or nothing is
        drained. After the backup, and once the scratch gateway answered through the observer's own address (the
        warm-up), the internal upgrade-procedure sub-command drains every old replica, runs the release's migrate up and
        migrate check, and only then starts the release's replicas, one and then two, under the kit's observer,
        which expects the disruption: its rto_seconds is the unavailable window. Then the audit markers are
        reconciled, the schema, the active policy, the audit stream and the grants are checked, migrate check runs
        again, and the deploy verification runs against the release's digest. The scratch namespace is deleted
        pass or fail."""
        a = self.args
        self.keep_measured = True
        self.measured = {"from_image_digest": a.upgrade_from_digest, "to_image_digest": a.release_digest,
                         "schema_change": None, "procedure": None, "unavailable_seconds": None}
        observed_as = self.run_id + MARKER_SUFFIXES["upgrade"]
        self.facts.update(observation_run_id=observed_as, namespace=UPGRADE, predecessor_image=self.predecessor,
                          predecessor_source_sha=a.upgrade_from_sha, predecessor_source_ref=a.upgrade_from_ref)
        self.upgrade = {"owned": False, "deployed": False, "cleanup": None, "step": None, "checks": []}
        self.upgrade_passwords = {}
        finished = False
        try:
            with self.step("predecessor-provenance"):
                self.verify_predecessor()
            with self.step("scratch-absent"):
                found = self.call(self.kubectl(["get", "namespace", UPGRADE, "--ignore-not-found", "-o", "name"]),
                                  show=False).stdout.strip()
                if found:
                    raise InputError(f"the scratch namespace {UPGRADE} already exists on this context; the upgrade "
                                     "drill never reuses it (delete it first)")
                self.upgrade["owned"] = True
                self.say(f"the scratch namespace {UPGRADE} does not exist yet")
            with self.step("render"):
                rendered = render_drill_files("upgrade", self.work / "drills" / "upgrade", self.image, self.cidr,
                                              self.predecessor)
                self.make_tls(self.work / "upgrade-tls", (UPGRADE_HOST,), "GreenGateway reference run upgrade CA")
                self.say(f"rendered the scratch manifests with the predecessor in {', '.join(PREDECESSOR_FILES)}, the "
                         "release under test in 40-upgrade.yaml and 41-migrate-check.yaml and the runner CIDR "
                         f"{self.cidr}, and generated a scratch CA of its own and a server certificate for "
                         f"{UPGRADE_HOST}")
            self.deploy_predecessor(rendered)
            with self.step("from-schema"):
                before = parse_upgrade_state(self.psql(UPGRADE_POD, stdin=upgrade_state_sql(),
                                                       namespace=UPGRADE).stdout)
                matrix = read_matrix()
                self.facts.update(from_schema=before["ledger"], to_schema=matrix[0], state_before=recorded_state(before))
                step = self.upgrade["step"] = upgrade_step(matrix, before["ledger"])
                self.measured.update(schema_change=f"{step['from']} to {step['to']}", procedure=step["procedure"])
                self.facts["schema_step_migration"] = step["migration"]
                if before["policy_rows"] != 1 or before["binding_rows"] != 1 or not before["binding_named"]:
                    raise StepFailed("the predecessor's deployment holds no single active policy and deployment "
                                     "binding before the upgrade")
                self.say(f"the predecessor's own migrate built schema {step['from']}; "
                         "docs/deployment/upgrade-support-matrix.json lists the step from it to schema "
                         f"{step['to']}" + (f" ({step['migration']})" if step["migration"] else "")
                         + f", this build's, which the release must reach, as {step['procedure']}; active policy "
                         f"version {before['policy_version']}, audit stream head {before['audit_head']}")
            with self.step("backup"):
                self.backup_predecessor()
            env = {key: value for key, value in os.environ.items() if key != "GREENGATEWAY_PROBE_URL"}
            with self.step("drill-token"):
                env["GREENGATEWAY_BEARER_TOKEN"] = self.mint_token()
                self.say(f"minted the drill token, valid for at most {TOKEN_SECONDS} s; only the observer gets it, "
                         "in its environment")
            with self.step("warm-up"):
                self.facts["warm_up"] = self.warm_up(UPGRADE_READY_URL)
            with self.step("observe"):
                self.observe_upgrade(env)
            with self.step("markers"):
                lines = self.read_markers(UPGRADE_POD, observed_as, namespace=UPGRADE)
                (self.records / "upgrade" / "recorded.txt").write_text("".join(line + "\n" for line in lines),
                                                                       encoding="utf-8")
                sent = len(self.read_record("upgrade/observe-upgrade.json").get("markers") or [])
                self.facts.update(markers_sent=sent, markers_recorded=len(lines))
                self.say(f"{UPGRADE_POD} holds audit events for {len(lines)} of the {sent} probe markers (read until "
                         f"two reads {MARKER_READ_SECONDS} s apart agreed)")
            with self.step("reconcile"):
                reconciled = self.reconcile("upgrade", 0)
                recovered = reconciled.get("after_recovery") or {}
                self.say(f"{reconciled.get('recorded_of_those')} of the {reconciled.get('acknowledged_before_cutoff')} "
                         "markers acknowledged before the upgrade began and "
                         f"{number(recovered.get('recorded'))} of the {number(recovered.get('sent'))} sent after "
                         f"recovery are in the database ({reconciled.get('verdict')} against a recovery point of 0 s)")
            with self.step("checks"):
                self.upgrade_checks(rendered, before, step, reconciled)
            with self.step("deploy-check"):
                self.sub_tool(self.upgrade_deploy_command(), "upgrade/deploy.json")
                self.say("the deploy verification passed against the release's digest after the upgrade")
            finished = True
        finally:
            self.upgrade_passwords = {}
            self.upgrade_cleanup(finished)
            measured = self.measured
            if measured["schema_change"] is not None or measured["unavailable_seconds"] is not None:
                self.summary = (f"from_image_digest={measured['from_image_digest']}, to_image_digest="
                                f"{measured['to_image_digest']}, schema_change={measured['schema_change']}, "
                                f"procedure={measured['procedure']}, unavailable_seconds="
                                f"{measured['unavailable_seconds']}")
            self.notes = self.upgrade_notes()
        if self.upgrade["cleanup"]:
            raise StepFailed(f"cleanup failed: {self.upgrade['cleanup']}")

    def verify_predecessor(self):
        """The predecessor's provenance, SBOM predicate and SBOM bytes, by the release's own path
        (scripts/image_evidence.py verify) with its explicit identity: nothing deploys it otherwise."""
        a = self.args
        env = {key: value for key, value in os.environ.items() if key not in IDENTITY_DEFAULTS}
        result = self.call(self.predecessor_command(), env=env, timeout=900, check=False)
        try:
            verdict = json.loads((self.work / "predecessor-verification/verification.json").read_text(
                encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            verdict = {}
        if not isinstance(verdict, dict):
            verdict = {}
        self.facts.update({f"predecessor_{key}": verdict.get(key)
                           for key in ("candidate_digest", "signer_workflow", "sbom_sha256", "verifier")})
        if result.returncode or verdict.get("status") != "passed" or (
                verdict.get("candidate_digest"), verdict.get("source_sha"), verdict.get("source_ref")) != (
                a.upgrade_from_digest, a.upgrade_from_sha, a.upgrade_from_ref):
            raise StepFailed(f"the predecessor {a.upgrade_from_digest} could not be verified: its provenance, SBOM "
                             "predicate and SBOM bytes were not verified for its digest, source revision and ref "
                             f"(scripts/image_evidence.py verify exited {result.returncode}; its lines above say why, "
                             "and a predecessor the registry no longer serves fails here), so nothing deployed it")
        self.say(f"verified the predecessor {a.upgrade_from_digest}, built and promoted from {a.upgrade_from_sha} "
                 f"({a.upgrade_from_ref}), by the release's own path: provenance, SBOM predicate and SBOM bytes")

    def create_upgrade_credentials(self):
        """The scratch's Secrets and its copy of the reference policy, created from stdin. Three new passwords, in
        memory only: the superuser's serves the image's initialisation alone, and the two application roles get
        theirs as SCRAM verifiers at the roles step."""
        tls = self.work / "upgrade-tls"
        labels = {q.MANAGED_BY[0]: q.MANAGED_BY[1], q.RUN_LABEL: self.run_id}
        self.upgrade_passwords = {kind: secrets.token_hex(24) for kind in ("superuser", "runtime", "migration")}
        roles = {kind: role for role, kind in APP_ROLES.items()}
        ca = (tls / "ca.pem").read_bytes()

        def dsn(kind):
            return f"postgresql://{roles[kind]}:{self.upgrade_passwords[kind]}@{UPGRADE_HOST}:5432/{DATABASE}\n"
        data = {
            "gg-ref-upgrade-postgres-tls": {"server.crt": (tls / "server.crt").read_bytes(),
                                            "server.key": (tls / "server.key").read_bytes(), "ca.pem": ca},
            "gg-ref-upgrade-postgres-superuser": {"password": self.upgrade_passwords["superuser"]},
            "gg-ref-upgrade-database-url-runtime": {"database-url": dsn("runtime")},
            "gg-ref-upgrade-database-url-migration": {"database-url": dsn("migration")},
            "gg-ref-upgrade-rate-limit-key": {"rate-limit.primary": secrets.token_bytes(32)},
            "gg-ref-upgrade-database-ca": {"ca.pem": ca},
            "gg-ref-upgrade-reference-policy": {"policy.json": POLICY.read_text(encoding="utf-8")},
        }
        document = {"apiVersion": "v1", "kind": "List",
                    "items": [generated_item(UPGRADE, kind, name, data[name], labels)
                              for kind, name in UPGRADE_GENERATED]}
        # create, not apply: apply would keep a copy of every value in an annotation.
        self.call(self.kubectl(["create", "-f", "-"]), stdin=json.dumps(document), private=True)

    def upgrade_roles_sql(self):
        """The two application roles with SCRAM verifiers of their new passwords, so that no password reaches
        PostgreSQL, a log or psql's error text, and the grants of 11-bootstrap-roles.yaml; then which exist."""
        creates = "".join(f"CREATE ROLE \"{role}\" LOGIN PASSWORD '{scram_verifier(self.upgrade_passwords[kind])}';\n"
                          for role, kind in APP_ROLES.items())
        grants = "".join(line + "\n" for line in bootstrap_grants())
        return f"BEGIN;\n{creates}{grants}COMMIT;\n{APP_ROLES_SQL}"

    def create_upgrade_roles(self):
        """The roles transaction (upgrade_roles_sql) with psql over the scratch pod's socket, its output private. A
        connection that failed or broke (psql exit 2) is retried, at most ROLES_ATTEMPTS times in all, POLL_SECONDS
        apart, with a line each time; any other failure, an SQL error among them, never is. A retry after a connection
        that broke only once the transaction had committed meets the roles already there, an SQL error, and fails."""
        stdin = self.upgrade_roles_sql()
        for attempt in range(1, ROLES_ATTEMPTS + 1):
            result = self.psql(UPGRADE_POD, stdin=stdin, namespace=UPGRADE, check=False, private=True)
            self.facts["roles_attempts"] = attempt
            if result.returncode != PSQL_CONNECTION_FAILED or attempt == ROLES_ATTEMPTS:
                break
            self.say(f"psql's connection to {UPGRADE_POD} failed (exit {PSQL_CONNECTION_FAILED}, a connection failure, "
                     f"not an SQL error); attempt {attempt + 1} of {ROLES_ATTEMPTS} in {POLL_SECONDS:g} s")
            self.runner.sleep(POLL_SECONDS)
        if result.returncode == PSQL_CONNECTION_FAILED:
            raise StepFailed(f"psql's connection to {UPGRADE_POD} failed in each of {ROLES_ATTEMPTS} attempts "
                             f"{POLL_SECONDS:g} s apart (kubectl exec {UPGRADE_POD} exited {PSQL_CONNECTION_FAILED})")
        if result.returncode:
            raise StepFailed(f"kubectl exec {UPGRADE_POD} exited {result.returncode}: the roles transaction failed, "
                             f"and only a connection failure (exit {PSQL_CONNECTION_FAILED}) is retried")
        return result

    def ungranted_tables(self):
        rows = psql_rows(self.psql(UPGRADE_POD, sql=GRANTS_CHECK_SQL, namespace=UPGRADE).stdout)
        if len(rows) != 1 or len(rows[0]) != 3 or rows[0][0] != "grants":
            raise StepFailed("the grants query printed an unexpected answer")
        return plain_count(rows[0][1], "the grants query"), plain_count(rows[0][2], "the grants query")

    def apply_upgrade_file(self, path):
        self.call(self.kubectl(["apply", "-f", path]), show=False)

    def rollout_upgrade(self, target, what, image=None):
        """kubectl rollout status in the scratch namespace. When it fails, a gateway pod that cannot pull `image`
        is named as the reason."""
        result = self.call(self.kubectl(["rollout", "status", target, f"--timeout={WAIT_SECONDS}s"], UPGRADE),
                           show=False, check=False)
        if not result.returncode:
            return
        failing = pull_failures(items_of(self.get_json(["get", "pods", "-l", SELECTOR], UPGRADE))) if image else []
        if failing:
            raise StepFailed(f"{image} could not be pulled: the container {failing[0][0]} was {failing[0][1]}")
        raise StepFailed(f"{what} did not become ready within {WAIT_SECONDS} s")

    def run_upgrade_job(self, path, name, images, containers, what, seconds=WAIT_SECONDS):
        self.apply_upgrade_file(path)
        state = self.wait_job(name, UPGRADE, seconds, images)
        if state != "Complete":
            self.show_job(name, UPGRADE, containers)
            raise StepFailed(f"{what}: the Job {name} " + ("failed" if state == "Failed"
                                                           else f"did not finish within {seconds} s"))

    def deploy_predecessor(self, rendered):
        """The predecessor's environment, as the reference bootstrap builds the reference deployment's: the
        namespace, the generated objects, PostgreSQL, the roles, the configuration, its own migrate, the grants,
        the import of the reference policy and two replicas."""
        predecessor = f"the predecessor image {self.predecessor}"
        with self.step("namespace"):
            self.upgrade["deployed"] = True
            self.apply_upgrade_file(rendered["00-namespace.yaml"])
            self.say(f"created {UPGRADE} (Pod Security restricted) with its default-deny NetworkPolicies")
        with self.step("credentials"):
            self.create_upgrade_credentials()
            self.say("created the scratch's TLS, superuser, DSN, rate-limit key and CA Secrets and its copy of the "
                     "reference policy from stdin; the new passwords exist in memory only")
        with self.step("postgres"):
            self.apply_upgrade_file(rendered["10-postgres.yaml"])
            self.rollout_upgrade(f"statefulset/{UPGRADE_POSTGRES}", "the scratch PostgreSQL")
            seconds = self.facts["postgres_ready_seconds"] = self.wait_postgres_ready(UPGRADE_POD, UPGRADE,
                                                                                      UPGRADE_HOST)
            self.say(f"{UPGRADE_POD} serves a new, empty database: its pod is Ready, it accepted a TLS connection over "
                     f"TCP verified for {UPGRADE_HOST} against the scratch CA, and its postmaster start time was the "
                     f"same in two reads {STABLE_POSTGRES_SECONDS:g} s apart, after {seconds} s, so it is the image's "
                     "real server, not its temporary first-start one")
        with self.step("roles"):
            rows = psql_rows(self.create_upgrade_roles().stdout)
            if rows != [[role] for role in APP_ROLES]:
                raise StepFailed("the scratch database does not hold the two application roles after their creation")
            attempts = self.facts["roles_attempts"]
            self.say(f"created {', '.join(APP_ROLES)} with SCRAM verifiers computed here, so no password reached "
                     "PostgreSQL, and granted them what 11-bootstrap-roles.yaml grants"
                     + (f", on attempt {attempts} of {ROLES_ATTEMPTS}" if attempts > 1 else ""))
        with self.step("config"):
            self.apply_upgrade_file(rendered["20-gateway-config.yaml"])
            self.say(f"applied the scratch gateway configuration, DEPLOYMENT_ID {UPGRADE_DEPLOYMENT_ID}")
        with self.step("migrate"):
            self.run_upgrade_job(rendered["21-migrate.yaml"], MIGRATE_JOB, {"migrate": predecessor}, ("migrate",),
                                 "the predecessor's migrate up failed")
            self.say("the predecessor's own migrate up, as the migration role, completed")
        with self.step("grants"):
            self.psql(UPGRADE_POD, stdin=overlay_value("22-grants.yaml", "gg-ref-grants-sql", "grants.sql"),
                      namespace=UPGRADE)
            tables, ungranted = self.ungranted_tables()
            if not tables or ungranted:
                raise StepFailed(f"{ungranted} of the {tables} tables of the predecessor's schema lack the runtime "
                                 "role's privileges after 22-grants.yaml's grants")
            self.facts["predecessor_tables"] = tables
            self.say(f"applied 22-grants.yaml's grants: the runtime role has {', '.join(RUNTIME_PRIVILEGES)} on all "
                     f"{tables} tables of the predecessor's schema, and default privileges cover the migration "
                     "role's later tables")
        with self.step("import"):
            self.run_upgrade_job(rendered["23-import.yaml"], IMPORT_JOB, {"import": predecessor}, ("import",),
                                 "the predecessor did not accept the reference policy")
            self.say("the predecessor imported the reference policy as the scratch deployment's first policy document")
        with self.step("gateway"):
            self.apply_upgrade_file(rendered["31-gateway.yaml"])
            self.rollout_upgrade(f"deployment/{DEPLOYMENT}", "the predecessor's two replicas", predecessor)
            self.say(f"two predecessor replicas are ready in {UPGRADE} (kubectl rollout status); the warm-up before the "
                     "observation shows whether the observer's address through NodePort 30082 answers")

    def backup_predecessor(self):
        """Runbook step 1: a pg_dump of the predecessor's database beside its data directory, read back with
        pg_restore --list. Insurance, not a way back: there is no schema downgrade."""
        dump = ["exec", UPGRADE_POD, "-c", "postgres", "--", "pg_dump", "--format=custom", f"--file={PRE_UPGRADE_DUMP}",
                "--no-password", "--username=postgres", DATABASE]
        self.call(self.kubectl(dump, UPGRADE), show=False, timeout=COPY_SECONDS)
        listing = self.call(self.kubectl(["exec", UPGRADE_POD, "-c", "postgres", "--", "pg_restore", "--list",
                                          PRE_UPGRADE_DUMP], UPGRADE), show=False).stdout
        tables = sum(1 for line in listing.splitlines() if re.match(r"\d+; \d+ \d+ TABLE greengateway \S", line))
        expected = self.facts.get("predecessor_tables")
        if not tables or tables != expected:
            raise StepFailed(f"the pre-upgrade dump holds {tables} tables of schema greengateway, not the {expected} "
                             "the database holds")
        self.facts["backup_tables"] = tables
        self.say(f"runbook step 1: pg_dump wrote a custom-format dump of the predecessor's database beside its data "
                 f"directory, and pg_restore --list reads all {tables} tables of schema greengateway in it")

    def warm_up(self, url, *, unstarted="nothing was drained", then="the observation starts now"):
        """Before an observation that can start right after a rollout or a primary scale-back (the upgrade's, and each
        of audit-outage's): GET `url`, through the observer's own address and without the token, until it answers 200
        WARM_UP_PASSES times in a row, WARM_UP_INTERVAL_SECONDS apart, for at most WARM_UP_SECONDS by the runner's
        clock. The observer aborts on any failed sample of its baseline, and a rollout's readiness does not show that
        the NodePort reaches the new pods yet. Says in one line how long that took, ending with `then`, and returns
        what it saw: the URL, the seconds, the requests and their answers. At the bound it fails the step, saying that
        the observation was not started and `unstarted` (the upgrade: nothing was drained)."""
        began, answers, streak = self.clock(), {}, 0
        while True:
            answer = shown_answer(self.runner.http_status(url, WARM_UP_REQUEST_SECONDS))
            answers[answer] = answers.get(answer, 0) + 1
            streak = streak + 1 if answer == "200" else 0
            waited = round(self.clock() - began, 1)
            if streak >= WARM_UP_PASSES:
                break
            if waited >= WARM_UP_SECONDS:
                raise StepFailed(f"{url} did not answer 200 {WARM_UP_PASSES} times in a row within {WARM_UP_SECONDS} s "
                                 f"({sum(answers.values())} requests: {answers_text(answers)}), so the observation was "
                                 f"not started and {unstarted}")
            self.runner.sleep(WARM_UP_INTERVAL_SECONDS)
        self.say(f"{url}, the observer's address, answered 200 {WARM_UP_PASSES} times in a row "
                 f"{WARM_UP_INTERVAL_SECONDS:g} s apart, without the token, after {waited} s and "
                 f"{sum(answers.values())} requests ({answers_text(answers)}); {then}")
        return {"url": url, "seconds": waited, "requests": sum(answers.values()),
                "answers": dict(sorted(answers.items()))}

    def say_baseline(self, observation):
        """One safe line on an observation that aborted on its unhealthy baseline (see baseline_summary)."""
        if observation.get("verdict") == "aborted":
            self.say("the observer's baseline: " + baseline_summary(observation))

    def observe_upgrade(self, env):
        """The upgrade-procedure sub-command under the kit's observer, in one process group stopped whole on a
        timeout. Only the observer gets the drill token."""
        try:
            result = self.call(self.upgrade_observe_command(), env=env, timeout=UPGRADE_OBSERVE_SECONDS, check=False,
                               session=True)
        finally:
            for record in ("upgrade/observe-upgrade.json", "upgrade/upgrade-procedure.json"):
                if (self.records / record).is_file():
                    self.sub_records.append(record)
        observation = self.read_record("upgrade/observe-upgrade.json")
        procedure = self.read_record("upgrade/upgrade-procedure.json")
        self.measured["unavailable_seconds"] = number(observation.get("rto_seconds"))
        if result.returncode == 2 and not observation:
            raise InputError("qualification.py observe refused its input (exit 2)")
        self.say_baseline(observation)
        if result.returncode or observation.get("verdict") != "passed":
            why = [f"the observation {observation.get('verdict') or 'wrote no record'}"
                   + (": " + "; ".join(str(r) for r in observation.get("reasons") or []) if observation.get("reasons")
                      else "")]
            if procedure and procedure.get("verdict") != "passed":
                failed = next((s.get("step") for s in procedure.get("steps") or []
                               if isinstance(s, dict) and s.get("status") == "failed"), None)
                why.append(f"the upgrade procedure {procedure.get('verdict')}" + (f" at step {failed}" if failed else "")
                           + ": " + "; ".join(str(reason) for reason in procedure.get("reasons") or []))
            elif not procedure:
                why.append("the upgrade procedure wrote no record")
            raise StepFailed("; ".join(why))
        if procedure.get("verdict") != "passed":
            raise StepFailed("the observation passed, but the upgrade procedure did not record an upgrade")
        if self.measured["unavailable_seconds"] is None or number(observation.get("detection_seconds")) is None:
            raise StepFailed("the observation passed without a disruption and a recovery time")
        self.say(f"the observer saw the deployment unavailable {observation.get('detection_seconds')} s after the "
                 f"procedure began and serving again on the release's digest after {observation.get('rto_seconds')} s "
                 f"(unavailable_seconds); the procedure took {observation.get('fault_command_seconds')} s")

    def upgrade_checks(self, rendered, before, step, reconciled):
        """After the upgrade: the schema (the ledger, who applied the release's migration, and the release's migrate
        check again with the new replicas serving), the binding, the active policy, the audit stream and its markers,
        and the runtime role's grants. Every check runs; the step fails afterwards if any failed."""
        after = parse_upgrade_state(self.psql(UPGRADE_POD, stdin=upgrade_state_sql(step["to"], before["audit_head"]),
                                              namespace=UPGRADE).stdout)
        tables, ungranted = self.ungranted_tables()
        self.call(self.delete_job_command(CHECK_JOB, UPGRADE), show=False)
        self.apply_upgrade_file(rendered["41-migrate-check.yaml"])
        state = self.wait_job(CHECK_JOB, UPGRADE, WAIT_SECONDS)
        if state != "Complete":
            self.show_job(CHECK_JOB, UPGRADE, (CHECK_CONTAINER,))
        self.facts["state_after"] = recorded_state(after)
        recovered = reconciled.get("after_recovery") or {}
        sent, missing = number(recovered.get("sent")), number(recovered.get("missing"))
        held = sent - missing if sent is not None and missing is not None else None

        def check(name, ok, detail):
            return {"check": name, "status": "passed" if ok else "failed", "detail": detail}
        checks = [
            check("schema", after["ledger"] == step["to"] and after.get("applied_by") == MIGRATION_ROLE
                  and state == "Complete",
                  f"the ledger is at {after['ledger']}, migration {step['to']} applied by {after.get('applied_by')}; "
                  "gateway migrate check, as the migration role, "
                  + ("exited 0" if state == "Complete" else "failed" if state == "Failed"
                     else f"did not finish within {WAIT_SECONDS} s") + " with the new replicas serving"),
            check("deployment binding", after["binding_rows"] == 1 and after["binding_named"],
                  f"{after['binding_rows']} row{'s' if after['binding_rows'] != 1 else ''}, "
                  + (f"naming {UPGRADE_DEPLOYMENT_ID}" if after["binding_named"] else "not naming this deployment")),
            check("active policy", after["policy_rows"] == 1 and after["policy_version"] == before["policy_version"]
                  and after["policy_etag"] == before["policy_etag"],
                  f"{after['policy_rows']} row{'s' if after['policy_rows'] != 1 else ''}, active version "
                  f"{after['policy_version']} (before {before['policy_version']}), "
                  + ("the document the predecessor imported" if after["policy_etag"] == before["policy_etag"]
                     else "another document than the predecessor's")),
            check("audit stream", after["audit_rows"] == after["audit_span"]
                  and after["audit_head"] > before["audit_head"] and after.get("kept") == before["audit_rows"],
                  f"{after['audit_rows']} rows, span {after['audit_span']}, head {before['audit_head']} before and "
                  f"{after['audit_head']} after; {after.get('kept')} of the {before['audit_rows']} positions from "
                  "before the upgrade kept"),
            check("audit markers", reconciled.get("verdict") == "passed" and bool(sent) and missing == 0,
                  f"{reconciled.get('recorded_of_those')} of the {reconciled.get('acknowledged_before_cutoff')} "
                  f"markers acknowledged before the upgrade began, and {held} of the {sent} sent after recovery, are "
                  "in the database"),
            check("grants", bool(tables) and ungranted == 0,
                  f"{ungranted} of the {tables} tables lack the runtime role's {', '.join(RUNTIME_PRIVILEGES)}"),
        ]
        self.upgrade["checks"] = self.facts["checks"] = checks
        for entry in checks:
            self.say(f"{entry['check']}: {entry['status']}; {entry['detail']}")
        failed = [entry["check"] for entry in checks if entry["status"] != "passed"]
        if failed:
            raise StepFailed(f"after the upgrade the check{'s' if len(failed) != 1 else ''} {', '.join(failed)} "
                             "failed")

    def upgrade_cleanup(self, finished):
        """Pass or fail: what the scratch shows before it goes (on failure), the scratch namespace and the runner's
        copies of its certificates. A deletion that fails fails the drill."""
        try:
            with self.step("cleanup"):
                if not finished and self.upgrade["deployed"]:
                    self.upgrade_diagnostics()
                done = []
                if self.upgrade["owned"]:
                    result = self.call(self.kubectl(["delete", "namespace", UPGRADE, "--ignore-not-found",
                                                     "--wait=true", f"--timeout={WAIT_SECONDS}s"]),
                                       show=False, check=False)
                    if result.returncode:
                        raise StepFailed(f"the scratch namespace {UPGRADE} was not deleted")
                    done.append(f"deleted the scratch namespace {UPGRADE}")
                if (self.work / "upgrade-tls").exists():
                    shutil.rmtree(self.work / "upgrade-tls", ignore_errors=True)
                    done.append("removed the runner's copies of its certificates")
                self.say(", ".join(done) if done else "nothing was created, so nothing was deleted")
        except (StepFailed, InputError) as error:
            self.upgrade["cleanup"] = str(error)

    def upgrade_diagnostics(self):
        """Why the upgrade failed, before the scratch namespace is deleted: pod status and events, one line per
        container, and the last lines of the gateway binary, which redacts DSNs, in the gateway and in each Job.
        Never a line of PostgreSQL's or psql's log."""
        print(f"reference upgrade: diagnostics of {UPGRADE} before it is deleted", file=sys.stderr, flush=True)
        self.call(self.kubectl(["get", "pods", "-o", "wide"], UPGRADE), check=False)
        self.call(self.kubectl(["get", "events", "--sort-by", ".lastTimestamp"], UPGRADE), check=False)
        try:
            pods = items_of(self.get_json(["get", "pods"], UPGRADE))
        except (StepFailed, InputError):
            pods = []
        for pod in pods:
            name = (pod.get("metadata") or {}).get("name")
            name = name if q.DNS_LABEL.fullmatch(str(name)) else "a pod"
            for line in container_lines(pod):
                print(f"  {name}/{line}", file=sys.stderr)
        for label, container, tail in ((SELECTOR, CONTAINER, "50"), (f"app={MIGRATE_JOB}", "migrate", "20"),
                                       (f"app={IMPORT_JOB}", "import", "20"), (f"app={UPGRADE_JOB}", "migrate", "20"),
                                       (f"app={CHECK_JOB}", CHECK_CONTAINER, "20")):
            self.call(self.kubectl(["logs", "-l", label, "-c", container, "--tail", tail, "--prefix"], UPGRADE),
                      check=False)

    def upgrade_notes(self):
        """What this run's records show about the upgrade, and nothing they do not."""
        a = self.args
        procedure = self.read_record("upgrade/upgrade-procedure.json")
        observation = self.read_record("upgrade/observe-upgrade.json")
        theirs = {s.get("step"): s.get("status") for s in procedure.get("steps") or [] if isinstance(s, dict)}
        mine = {s["step"]: s["status"] for s in self.steps}
        step, facts = self.upgrade["step"], self.facts
        notes = [f"The upgrade drill rehearses one coordinated upgrade of one promoted pair on one node, in the scratch "
                 f"namespace {UPGRADE}, which leaves the reference deployment untouched; other pairs, rolling, "
                 "mixed-version and zero-downtime operation are not inferred."]
        if mine.get("predecessor-provenance") == "passed":
            notes.append(f"The predecessor {a.upgrade_from_digest}, built and promoted by main's CI from "
                         f"{a.upgrade_from_sha} ({a.upgrade_from_ref}), passed the release's own verification of "
                         "provenance, SBOM predicate and SBOM bytes before anything deployed it.")
        else:
            notes.append("The predecessor was not verified, so nothing deployed it.")
        if mine.get("gateway") == "passed":
            notes.append("It got a PostgreSQL of its own with verified TLS, the reference bootstrap's roles and grants, "
                         "its own migrate up and the import of the reference policy, and two predecessor replicas, "
                         "which became ready.")
        elif self.upgrade["deployed"]:
            failed = next((s["step"] for s in self.steps if s["status"] == "failed"), None)
            notes.append(f"Its environment was not completed: step {failed} failed.")
        if mine.get("postgres") == "passed":
            notes.append(f"Its PostgreSQL was used only once it accepted a TLS connection over TCP, verified for "
                         f"{UPGRADE_HOST}, and showed one postmaster start time in two reads "
                         f"{STABLE_POSTGRES_SECONDS:g} s apart, {facts.get('postgres_ready_seconds')} s after its "
                         "rollout reported the pod Ready: the image's temporary first-start server, which listens on "
                         "the pod's socket only, had given way to the real one.")
        attempts = facts.get("roles_attempts")
        if mine.get("roles") == "passed" and type(attempts) is int and attempts > 1:
            notes.append(f"The roles transaction ran on attempt {attempts} of {ROLES_ATTEMPTS}, after "
                         f"{attempts - 1} connection failure{'s' if attempts > 2 else ''} (psql exit "
                         f"{PSQL_CONNECTION_FAILED}); an SQL error is never retried.")
        if step:
            notes.append(f"docs/deployment/upgrade-support-matrix.json lists the step from schema {step['from']}, which "
                         f"the predecessor's own migrate built, to schema {step['to']}, this build's, which the release "
                         f"must reach, as {step['procedure']}.")
        elif mine.get("from-schema") == "failed" and facts.get("from_schema") is not None:
            notes.append(f"The predecessor's own migrate built schema {facts['from_schema']}; "
                         "docs/deployment/upgrade-support-matrix.json lists no coordinated step from it to schema "
                         f"{facts.get('to_schema')}, this build's, so nothing was drained.")
        if mine.get("backup") == "passed":
            notes.append(f"Runbook step 1: a pg_dump of the predecessor's database held all {facts.get('backup_tables')} "
                         "tables of its schema.")
        if mine.get("warm-up") == "passed":
            notes.append(f"Before the observation {UPGRADE_READY_URL}, the observer's address through NodePort 30082, "
                         f"answered 200 {WARM_UP_PASSES} times in a row "
                         f"{WARM_UP_INTERVAL_SECONDS:g} s apart, without the token, after "
                         f"{(facts.get('warm_up') or {}).get('seconds')} s.")
        elif mine.get("warm-up") == "failed":
            notes.append(f"Before the observation {UPGRADE_READY_URL}, the observer's address, did not answer 200 "
                         f"{WARM_UP_PASSES} times in a row within {WARM_UP_SECONDS} s, so the observation was not "
                         "started and nothing was drained.")
        if theirs.get("drained") == "passed":
            notes.append("Runbook step 2: every predecessor replica was gone before anything migrated.")
        elif theirs.get("drained") == "failed":
            notes.append("Runbook step 2 did not finish: a predecessor replica was still there, so nothing migrated.")
        if theirs.get("migrate-check") == "passed":
            notes.append("Runbook step 3: the release's migrate up and then its migrate check, as the migration role, "
                         "completed before any new replica started.")
        elif theirs.get("migrate") == "failed" or theirs.get("migrate-check") == "failed":
            notes.append("Runbook step 3 failed, so no new replica started.")
        if theirs.get("scale-out") == "passed":
            notes.append("Runbook step 4: one release replica started and became ready, then two.")
        if observation.get("verdict") == "passed" and number(observation.get("detection_seconds")) is not None:
            notes.append(f"The observer required a disruption and saw it {observation['detection_seconds']} s after the "
                         f"procedure began, on the audited probe route {UPGRADE_URL}; the deployment served again on "
                         f"the release's digest {observation.get('rto_seconds')} s after it began "
                         "(unavailable_seconds, measured and not judged against a reference target).")
        elif observation:
            notes.append(f"The observation {observation.get('verdict')}"
                         + (": " + "; ".join(str(r) for r in observation.get("reasons") or []) + "."
                            if observation.get("reasons") else "."))
        elif mine.get("observe"):
            notes.append("The observation wrote no record.")
        checks = self.upgrade["checks"]
        if checks:
            failed = [entry["check"] for entry in checks if entry["status"] != "passed"]
            notes.append(f"After the upgrade {len(checks) - len(failed)} of {len(checks)} checks passed"
                         + (f", and {', '.join(failed)} failed" if failed else "") + ": "
                         + "; ".join(f"{entry['check']} {entry['status']}, {entry['detail']}" for entry in checks)
                         + ".")
        if mine.get("deploy-check") == "passed":
            notes.append("The deploy verification passed against the release's digest after the upgrade.")
        if mine.get("cleanup") == "passed" and self.upgrade["owned"]:
            notes.append(f"The scratch namespace {UPGRADE} was deleted.")
        elif self.upgrade["cleanup"]:
            notes.append(f"Cleanup failed: {self.upgrade['cleanup']}.")
        return notes

    def run_drill(self, drill):
        self.drill, self.steps, self.facts, self.sub_records, self.measured = drill, [], {}, [], {}
        self.notes, self.summary, self.keep_measured, self.check_applied = [], "", False, False
        started, reasons, verdict = q.utc_now(), [], "passed"
        try:
            getattr(self, "drill_" + drill.replace("-", "_"))()
        except StepFailed as error:
            verdict, reasons = "failed", [str(error)]
        except InputError as error:
            verdict, reasons = "inconclusive", [str(error)]
            self.inconclusive = True
        except (OSError, subprocess.SubprocessError) as error:
            # The fixed class name and errno text only: the message itself may name private files.
            detail = getattr(error, "strerror", None) or type(error).__name__
            verdict, reasons = "failed", [f"a local file or process operation failed: {detail}"]
        completed = q.utc_now()
        record = {"schema_version": q.SCHEMA_VERSION, "kind": "greengateway-qualification-reference-drill",
                  "run_id": self.run_id, "drill": drill, "started_at": q.iso(started),
                  "completed_at": q.iso(completed), "verdict": verdict, "steps": self.steps, "reasons": reasons,
                  "records": self.sub_records, **self.facts}
        q.write_record(self.records, f"{drill}.json", record)
        if verdict == "passed":
            print(f"reference {drill}: passed" + (f"; {self.summary}" if self.summary else ""))
        else:
            failed = next((s["step"] for s in self.steps if s["status"] == "failed"), drill)
            print(f"reference {drill}: {verdict} at step {failed}: {'; '.join(reasons)}", file=sys.stderr)
            if self.summary:
                print(f"reference {drill}: measured {self.summary}", file=sys.stderr)
        return {"status": "passed" if verdict == "passed" else "failed", "completed_at": q.iso(completed),
                "records": [f"{drill}.json"] + self.sub_records, "measured": self.measured,
                "keep_measured": self.keep_measured, "notes": self.notes}

    def run(self, selected):
        for drill in selected:
            blocked = [need for need in NEEDS.get(drill, ()) if need in self.results
                       and self.results[need]["status"] != "passed"]
            if blocked or self.inconclusive:
                why = f"{', '.join(blocked)} did not pass" if blocked else "an earlier drill was inconclusive"
                print(f"reference {drill}: skipped, {why}", file=sys.stderr)
                self.results[drill] = {"status": "skipped", "why": why}
                continue
            self.results[drill] = self.run_drill(drill)
        evidence_passed = self.write_evidence()
        if self.inconclusive:
            return 2
        return 0 if evidence_passed and all(r["status"] == "passed" for r in self.results.values()) else 1

    # -- evidence ---------------------------------------------------------------------------------

    def read_cluster(self, arguments, namespace=None):
        try:
            result = self.runner.run(self.kubectl(arguments, namespace), timeout=90)
            document = json.loads(result.stdout) if result.returncode == 0 else {}
        except (InputError, StepFailed, json.JSONDecodeError):
            return {}
        return document if isinstance(document, dict) else {}

    def cluster_facts(self):
        version = self.read_cluster(["get", "--raw", "/version"]).get("gitVersion") or ""
        nodes = self.read_cluster(["get", "nodes", "-o", "json"]).get("items") or []
        providers = sorted({(n.get("spec") or {}).get("providerID", "").partition("://")[0] or "unknown"
                            for n in nodes})
        platform = f"{'/'.join(providers)}, {len(nodes)} node{'s' if len(nodes) != 1 else ''}" if nodes else ""

        def image_of(workload, container=None):
            containers = (((workload.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers")
            for entry in containers or []:
                if container is None or entry.get("name") == container:
                    return str(entry.get("image") or "").split("@")[0]
            return ""
        daemonsets = self.read_cluster(["get", "daemonsets", "-o", "json"], "kube-system").get("items") or []
        cni = ""
        for daemonset in daemonsets:
            name = (daemonset.get("metadata") or {}).get("name") or ""
            if name.startswith(CNI_DAEMONSETS):
                image = image_of(daemonset)
                image = image.split("/", 1)[1] if image.count("/") >= 2 else image
                cni = f"{name} ({image})"
                break
        else:
            cni = "unknown (no recognised CNI DaemonSet in kube-system)" if daemonsets else ""
        return {"platform": platform, "kubernetes_version": version, "cni": cni,
                "database_platform": self.database_platform()}

    def database_platform(self):
        """The PostgreSQL the evidence describes, as the cluster holds it now: after db-failover the promoted
        standby serves alone, which the Service's selector says, never a fixed name."""
        statefulsets = postgres_statefulsets(self.read_cluster(["get", "statefulsets", "-o", "json"], DEPS))
        image = (statefulsets.get(FIRST_PRIMARY) or {}).get("image") or next(
            (facts["image"] for facts in statefulsets.values() if facts["image"]), "")
        if not image:
            return ""
        selector = (self.read_cluster(["get", "service", PRIMARY_SERVICE, "-o", "json"], DEPS).get("spec")
                    or {}).get("selector")
        chosen = serving(selector, statefulsets)
        if chosen == [FIRST_PRIMARY]:
            state = ""
        elif len(chosen) == 1:
            others = ", ".join(f"{name} at {facts['replicas']} replicas" for name, facts in sorted(statefulsets.items())
                               if name != chosen[0])
            state = f"; after the db-failover drill the promoted standby {chosen[0]} serves alone, {others}"
        else:
            state = f"; the Service {PRIMARY_SERVICE} selected no single PostgreSQL StatefulSet at 1 replica"
        return f"{image.split('@')[0]} primary and streaming standby, scripted promotion{state} (reference)"

    def write_evidence(self):
        document = json.loads(TEMPLATE.read_text(encoding="utf-8"))
        kit = kit_revision()
        document["environment"].update(label="reference", deployment_mode="cluster", replicas=REPLICAS,
                                       **self.cluster_facts())
        release = self.results.get("release", {}).get("status") == "passed"
        document["release"].update(source_revision=self.args.source_sha, image_index_digest=self.args.release_digest,
                                   provenance_record="release.json" if release else "")
        for name, parts in EVIDENCE_PARTS.items():
            drill = document["drills"][name]
            ran = [self.results[p] for p in parts if self.results.get(p, {}).get("status") in ("passed", "failed")]
            part = 3 if parts[0] in PART3 else 2 if parts[0] in PART2 else 1
            states = ", ".join(f"{p} {self.results.get(p, {}).get('status', 'not selected')}"
                               + (f" ({self.results[p]['why']})" if part > 1 and self.results.get(p, {}).get("why")
                                  else "") for p in parts)
            notes = [f"Reference run (Part {part}), not a production qualification: {states}."]
            if kit:
                notes.append(kit)
            if name == "network_policy" and self.cidr:
                notes.append(f"Runner ipBlock {self.cidr}, which also covers the cluster nodes' own addresses; "
                             "the runner path is proved only when replica-loss passed in this run.")
            if name == "replica_loss" or (name in ("database_failover", "backup_pitr") and ran):
                notes.append(f"Probe {self.args.probe_url}" + (", plain HTTP to a non-loopback host allowed by "
                             "--allow-plain-http" if self.args.allow_plain_http else "") + ".")
            for result in ran:
                notes += result.get("notes") or []
            if any(r["status"] == "failed" for r in ran):
                status = "failed"
            elif len(ran) == len(parts):
                status = "passed"
            else:
                status = "not_run"
            if name == "upgrade" and status == "not_run" and self.args.upgrade_from_digest is None:
                notes.append("Not run: no promoted predecessor release was given (--upgrade-from-digest, "
                             "--upgrade-from-sha, --upgrade-from-ref and --upgrade-from-evidence-dir; the workflow's "
                             "upgrade-from-* inputs), and the drill upgrades from one; "
                             "docs/deployment/qualification.md#reference-run names the pair the reference run uses.")
            drill.update(status=status, notes=" ".join(notes))
            if status != "not_run":
                drill.update(completed_at=max(r["completed_at"] for r in ran),
                             records=[record for r in ran for record in r["records"]])
                # A Part 2 drill keeps its measurements, and its targets, when it failed too.
                if "measured" in drill and (status == "passed" or ran[-1].get("keep_measured")):
                    drill["measured"].update(ran[-1]["measured"])
        for name, drill in document["drills"].items():
            if name in LATER_EVIDENCE:
                drill["notes"] = (f"Not run: Part 3's {LATER_EVIDENCE[name]} drill of the reference run is being "
                                  "built, and the driver refuses it.")
        if any(self.results.get(drill, {}).get("status") in ("passed", "failed") for drill in ("db-failover", "pitr")):
            document["slo_source"] = ("Reference targets of docs/deployment/qualification.md#reference-run, set "
                                      "from its baseline runs; reference targets, not SLOs.")
        if self.results.get("load", {}).get("status") in ("passed", "failed"):
            document["slo_source"] = " ".join(part for part in (document["slo_source"], LOAD_SLO_SOURCE) if part)
        self.monitoring_evidence(document)
        q.write_record(self.records, "evidence.json", document)
        result = self.call(self.evidence_command(), check=False)
        if result.returncode:
            print("reference evidence: evidence.json failed its check", file=sys.stderr)
        return result.returncode == 0


class Failover(Kube):
    """The fault command of the db-failover drill (`failover`), run only as the command after
    `qualification.py observe ... --`.

    It fences the StatefulSet the Service gg-ref-postgres selects (0 replicas, and its pod gone), holds that
    fenced state for FAILOVER_HOLD_SECONDS so that the observer sees the outage, promotes the other with
    pg_promote(), runs restore checks 2 to 5 on it before anything can reach it, and only then repoints the
    Service, which it watches serve the promoted pod alone. It never scales a StatefulSet up. One line per
    step on stdout, its record in --records-dir/failover.json. Exit 0 promoted and repointed, 1 failed after
    the fence (the deployment stays down, the old primary at 0 replicas), 2 refused before changing anything.
    """

    def __init__(self, args, runner):
        self.args, self.runner = args, runner
        # observe hands its own environment, the drill token included, to its fault command: nothing this
        # command starts gets the token, because every call is given this environment explicitly.
        self.env = {key: value for key, value in os.environ.items() if key != "GREENGATEWAY_BEARER_TOKEN"}
        self.steps, self.checks, self.counts_before, self.counts_after = [], [], [], []
        self.changed = False

    def scale_command(self, fence):
        return self.kubectl(["scale", f"statefulset/{fence}", "--replicas=0"], DEPS)

    def patch_command(self, label, fenced_value, promoted_value):
        path = f"/spec/selector/{json_pointer(label)}"
        patch = [{"op": "test", "path": path, "value": fenced_value},
                 {"op": "replace", "path": path, "value": promoted_value}]
        return self.kubectl(["patch", "service", PRIMARY_SERVICE, "--type=json", "-p",
                             json.dumps(patch, separators=(",", ":"))], DEPS)

    def endpoints_command(self):
        return self.kubectl(["get", "endpointslices", "-l", f"kubernetes.io/service-name={PRIMARY_SERVICE}",
                             "-o", "json"], DEPS)

    def plan_lines(self, fence, promote):
        return [display(self.kubectl(["get", "service", PRIMARY_SERVICE, "-o", "json"], DEPS))
                + f"   # and statefulsets; refuses (exit 2, nothing changed) unless it selects {fence} alone",
                display(self.kubectl(psql_arguments(f"{promote}-0", IN_RECOVERY_SQL), DEPS)) + "   # must print t",
                display(self.scale_command(fence)),
                display(self.kubectl(["get", "pods", "-l", "<pod selector of the fenced StatefulSet>", "-o", "json"],
                                     DEPS))
                + f"   # until no pod is left, at most {FENCE_SECONDS} s; never scaled up again",
                f"sleep {FAILOVER_HOLD_SECONDS:g}   # the hold: the fenced state, no PostgreSQL behind "
                f"{PRIMARY_SERVICE}, for the observer's {FAILOVER_REQUEST_TIMEOUT_SECONDS:g} s request timeout plus two "
                f"{FAILOVER_PROBE_INTERVAL_SECONDS:g} s probe intervals, so that a probe sent into the outage ends "
                "inside it",
                display(self.kubectl(["get", "pods", "-l", "<pod selector of the fenced StatefulSet>", "-o", "json"],
                                     DEPS)) + "   # still no pod, or nothing is promoted",
                display(self.kubectl(psql_arguments(f"{promote}-0", PROMOTE_SQL), DEPS)) + "   # must print t",
                display(self.kubectl(psql_arguments(f"{promote}-0"), DEPS))
                + "   # on stdin: restore checks 2 to 5, before anything can reach the promoted primary",
                display(self.patch_command("<label>", "<fenced value>", "<promoted value>"))
                + "   # test, then replace: the one selector label that tells the two apart",
                display(self.endpoints_command()) + f"   # until {promote}-0 alone is ready, at most "
                f"{ENDPOINT_SECONDS} s"]

    @contextmanager
    def step(self, name):
        started = time.monotonic()
        entry = {"step": name, "status": "running"}
        self.steps.append(entry)
        try:
            yield
        except BaseException:
            entry["status"] = "failed"
            raise
        else:
            entry["status"] = "passed"
        finally:
            entry["seconds"] = round(time.monotonic() - started, 3)

    def say(self, text):
        print(f"reference failover: {self.steps[-1]['step']}: {text}", flush=True)

    def preconditions(self):
        a = self.args
        selector, statefulsets = self.postgres_state()
        fence, promote = statefulsets.get(a.fence), statefulsets.get(a.promote)
        if fence is None or promote is None or a.fence == a.promote:
            raise InputError(f"--fence and --promote must name two PostgreSQL StatefulSets of {DEPS}")
        if serving(selector, statefulsets) != [a.fence]:
            raise InputError(f"the Service {PRIMARY_SERVICE} does not select {a.fence} alone, so it is not the "
                             "primary to fence")
        labels = [key for key in sorted(selector) if fence["labels"].get(key) != promote["labels"].get(key)]
        if len(labels) != 1 or promote["labels"].get(labels[0]) is None:
            raise InputError(f"no one label of the Service's selector tells {a.fence} and {a.promote} apart")
        if promote["replicas"] != 1 or promote["ready"] != 1:
            raise InputError(f"{a.promote} is not at 1 ready replica")
        if not fence["match"]:
            raise InputError(f"{a.fence} has no pod selector to wait on")
        if self.psql(f"{a.promote}-0", sql=IN_RECOVERY_SQL).stdout.strip() != "t":
            raise InputError(f"{a.promote}-0 is not in recovery, so it is no standby to promote")
        self.counts_before = read_counts(a.counts)
        return fence, promote, labels[0]

    def run(self):
        a = self.args
        started, verdict, reasons = q.utc_now(), "passed", []
        try:
            with self.step("preconditions"):
                fence, promote, label = self.preconditions()
                self.say(f"the Service {PRIMARY_SERVICE} selects {a.fence} alone, and {a.promote}-0 is a standby in "
                         "recovery")
            self.changed = True
            with self.step("fence"):
                self.call(self.scale_command(a.fence), show=False)
                self.say(f"scaled statefulset/{a.fence} to 0 replicas")
            with self.step("fenced"):
                seconds = self.wait_gone(fence["match"], FENCE_SECONDS)
                if seconds is None:
                    raise StepFailed(f"a pod of {a.fence} was still there after {FENCE_SECONDS} s, so nothing was "
                                     "promoted")
                self.say(f"no pod of {a.fence} is left after {seconds} s; nothing here scales it up again")
            with self.step("hold"):
                self.runner.sleep(FAILOVER_HOLD_SECONDS)
                if self.wait_gone(fence["match"], 0) is None:
                    raise StepFailed(f"a pod of {a.fence} was there again after the {FAILOVER_HOLD_SECONDS:g} s hold, "
                                     "so nothing was promoted")
                self.say(f"held the fenced state for {FAILOVER_HOLD_SECONDS:g} s, no pod of {a.fence} at its end "
                         f"either, before pg_promote(): the observer's {FAILOVER_REQUEST_TIMEOUT_SECONDS:g} s request "
                         f"timeout plus two {FAILOVER_PROBE_INTERVAL_SECONDS:g} s probe intervals, so that a probe "
                         "sent into the outage ends inside it")
            with self.step("promote"):
                answer = self.psql(f"{a.promote}-0", sql=PROMOTE_SQL, timeout=PROMOTE_SECONDS + 60).stdout.strip()
                if answer != "t":
                    raise StepFailed(f"pg_promote() did not report a promotion within {PROMOTE_SECONDS} s; {a.fence} "
                                     "stays at 0 replicas and the Service was not repointed")
                if self.psql(f"{a.promote}-0", sql=IN_RECOVERY_SQL).stdout.strip() != "f":
                    raise StepFailed(f"{a.promote}-0 was still in recovery after pg_promote()")
                self.say(f"pg_promote() promoted {a.promote}-0, which is out of recovery")
            with self.step("checks"):
                self.checks, self.counts_after = restore_checks(self.psql(f"{a.promote}-0", stdin=CHECKS_SQL).stdout,
                                                                self.counts_before)
                for check in self.checks:
                    self.say(f"restore check {check['check']}, {check['name']}: {check['status']}; {check['detail']}")
                failed = [str(check["check"]) for check in self.checks if check["status"] != "passed"]
                if failed:
                    raise StepFailed(f"restore check {', '.join(failed)} failed on the promoted primary, so the "
                                     "Service was not repointed")
            with self.step("repoint"):
                self.call(self.patch_command(label, fence["labels"][label], promote["labels"][label]), show=False)
                self.say(f"the Service {PRIMARY_SERVICE} now selects {label}={promote['labels'][label]}, the pods of "
                         f"{a.promote}")
            with self.step("endpoint"):
                began = self.clock()
                if not self.poll(ENDPOINT_SECONDS, lambda: self.ready_endpoints() == [f"{a.promote}-0"]):
                    raise StepFailed(f"the Service {PRIMARY_SERVICE} did not serve {a.promote}-0 alone within "
                                     f"{ENDPOINT_SECONDS} s")
                self.say(f"{PRIMARY_SERVICE} serves {a.promote}-0 alone after {round(self.clock() - began, 1)} s")
        except (StepFailed, InputError) as error:
            verdict, reasons = "failed" if self.changed else "refused", [str(error)]
        except (OSError, subprocess.SubprocessError) as error:
            detail = getattr(error, "strerror", None) or type(error).__name__
            verdict = "failed" if self.changed else "refused"
            reasons = [f"a local file or process operation failed: {detail}"]
        record = {"schema_version": q.SCHEMA_VERSION, "kind": "greengateway-qualification-reference-failover",
                  "started_at": q.iso(started), "completed_at": q.iso(q.utc_now()), "verdict": verdict,
                  "service": PRIMARY_SERVICE, "fenced_statefulset": a.fence, "promoted_statefulset": a.promote,
                  "hold_seconds": FAILOVER_HOLD_SECONDS,
                  "steps": self.steps, "checks": self.checks, "counts_before": self.counts_before,
                  "counts_after": self.counts_after, "reasons": reasons}
        try:
            q.write_record(Path(a.records_dir), "failover.json", record)
        except (InputError, OSError):
            print("reference failover: its record could not be written", file=sys.stderr)
            verdict = "failed" if self.changed else "refused"
        if verdict == "passed":
            print(f"reference failover: passed; {a.fence} fenced at 0 replicas, {a.promote}-0 promoted, "
                  f"{PRIMARY_SERVICE} repointed", flush=True)
            return 0
        failed = next((s["step"] for s in self.steps if s["status"] == "failed"), "record")
        print(f"reference failover: {verdict} at step {failed}: {'; '.join(reasons)}", file=sys.stderr, flush=True)
        return 1 if verdict == "failed" else 2


def replay_sql(target):
    """Whether the last transaction recovery replayed committed at or before `target` (a recovery_target_time),
    and when, in UTC."""
    return ("SELECT coalesce((pg_last_xact_replay_timestamp() <= timestamptz '" + target
            + "')::text, 'none'), coalesce(to_char(pg_last_xact_replay_timestamp() AT TIME ZONE 'UTC', "
            "'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'), '')")


class Restore(Kube):
    """The fault command of the pitr drill (`restore`), run only as the command after
    `qualification.py observe --drill pitr-restore ... --`.

    It creates the scratch namespace gg-ref-pitr with its default-deny NetworkPolicies and credentials of its
    own, starts the scratch PostgreSQL, copies the base backup and the WAL into its restore init container
    through the runner, and waits until the server has recovered to the target and promoted. Then, before any
    gateway image runs there, it rotates every login role's password (new SCRAM verifiers, computed here, for
    the two application roles; none for the others), runs restore checks 2 to 5 inside the server, checks that
    the Service the scratch DSNs name serves it alone, runs check 1 as a Job, and only then starts one gateway
    replica. One line per step on stdout, its record in --records-dir/restore.json. Exit 0 restored and
    serving, 1 failed after creating the namespace (the drill deletes it), 2 refused before changing anything.
    """

    def __init__(self, args, runner):
        self.args, self.runner = args, runner
        # observe hands its own environment to its fault command: nothing this command starts gets a drill
        # token, because every call is given this environment explicitly.
        self.env = {key: value for key, value in os.environ.items() if key != "GREENGATEWAY_BEARER_TOKEN"}
        self.steps, self.checks, self.counts_source, self.counts_restored, self.rotated = [], [], [], [], []
        self.passwords, self.facts, self.changed, self.not_ready = {}, {}, False, 0

    step = Failover.step

    def say(self, text):
        print(f"reference restore: {self.steps[-1]['step']}: {text}", flush=True)

    def manifest(self, name):
        return Path(self.args.manifests) / name

    def plan_lines(self):
        backup = Path(self.args.backup)
        return [display(self.kubectl(["get", "namespace", SCRATCH, "--ignore-not-found", "-o", "name"]))
                + "   # refuses (exit 2, nothing changed) unless it is absent",
                display(self.kubectl(["apply", "-f", self.manifest("50-namespace.yaml")]))
                + "   # Pod Security restricted, default-deny NetworkPolicies",
                display(self.kubectl(["create", "-f", "-"])) + "   # on stdin: "
                + ", ".join(f"{kind} {SCRATCH}/{name}" for kind, name in SCRATCH_GENERATED)
                + "; the two new passwords exist in memory only",
                display(self.kubectl(["apply", "-f", self.manifest("51-postgres.yaml")])),
                display(self.kubectl(["get", "pods", "-l", SCRATCH_PODS, "-o", "json"], SCRATCH))
                + f"   # until its restore init container runs, at most {STAGE_SECONDS} s",
                display(self.kubectl(["cp", backup / "base", f"{SCRATCH_POD}:{RESTORE_DIRECTORY}/base", "-c",
                                      "restore"], SCRATCH)) + "   # and the same for wal",
                display(self.kubectl(["exec", SCRATCH_POD, "-c", "restore", "--", "touch",
                                      f"{RESTORE_DIRECTORY}/copied"], SCRATCH))
                + "   # the init container runs pg_verifybackup, moves the backup into place and writes "
                "restore_command, recovery_target_time, recovery_target_action = 'promote' and recovery.signal",
                display(self.kubectl(psql_arguments(SCRATCH_POD, IN_RECOVERY_SQL), SCRATCH))
                + f"   # until it prints f, at most {RECOVERY_SECONDS} s; a stopped server fails at once",
                display(self.kubectl(psql_arguments(SCRATCH_POD, replay_sql("<recovery target>")), SCRATCH))
                + "   # must print true: the last replayed commit is not after the target",
                display(self.kubectl(psql_arguments(SCRATCH_POD, LOGIN_ROLES_SQL), SCRATCH)),
                display(self.kubectl(psql_arguments(SCRATCH_POD), SCRATCH)) + "   # on stdin: ALTER ROLE ... PASSWORD "
                "with a SCRAM verifier computed here for greengateway and greengateway_migrator, PASSWORD NULL for "
                "every other login role, then which of them changed",
                display(self.kubectl(psql_arguments(SCRATCH_POD), SCRATCH))
                + "   # on stdin: restore checks 2 to 5, no count above the source's",
                display(self.kubectl(["get", "endpointslices", "-l", f"kubernetes.io/service-name={SCRATCH_POSTGRES}",
                                      "-o", "json"], SCRATCH)) + f"   # until {SCRATCH_POD} alone is ready",
                display(self.kubectl(["apply", "-f", self.manifest("52-checks.yaml")]))
                + "   # restore check 1: gateway migrate check as the migration role",
                display(self.kubectl(["get", "job", CHECK_JOB, "-o", "json"], SCRATCH))
                + f"   # until Complete or Failed, at most {WAIT_SECONDS} s",
                display(self.kubectl(["apply", "-f", self.manifest("53-gateway.yaml")])) + "   # one replica",
                display(self.kubectl(["rollout", "status", f"deployment/{DEPLOYMENT}", f"--timeout={WAIT_SECONDS}s"],
                                     SCRATCH))]

    def preconditions(self):
        a = self.args
        base, wal = Path(a.backup) / "base", Path(a.backup) / "wal"
        if not (base / "backup_label").is_file() or not (base / "backup_manifest").is_file():
            raise InputError("--backup holds no base backup with its backup_label and backup_manifest")
        if (base / "postgresql.auto.conf").exists():
            raise InputError("the base backup still holds postgresql.auto.conf")
        names = sorted(path.name for path in wal.iterdir()) if wal.is_dir() else []
        if not any(WAL_SEGMENT.fullmatch(name) for name in names) \
                or not all(WAL_SEGMENT.fullmatch(name) or HISTORY_FILE.fullmatch(name) for name in names):
            raise InputError("--backup holds no WAL segments, or files that are neither segments nor timeline "
                             "history files")
        manifests = sorted(Path(a.manifests).glob("*.yaml"))
        if [path.name for path in manifests] != sorted(DRILL_FILES["pitr"]):
            raise InputError("--manifests does not hold the rendered pitr files")
        if any(PLACEHOLDER_IMAGE.search(path.read_text(encoding="utf-8")) for path in manifests):
            raise InputError("a pitr file still names the gateway image placeholder; the drill renders it first")
        if not all((Path(a.tls) / name).is_file() for name in ("ca.pem", "server.crt", "server.key")):
            raise InputError("--tls does not hold the scratch CA and server certificate")
        self.counts_source = read_counts(a.counts)
        if self.call(self.kubectl(["get", "namespace", SCRATCH, "--ignore-not-found", "-o", "name"]),
                     show=False).stdout.strip():
            raise InputError(f"the scratch namespace {SCRATCH} already exists")
        self.facts.update(wal_files=sum(1 for name in names if WAL_SEGMENT.fullmatch(name)),
                          timeline_histories=[name for name in names if HISTORY_FILE.fullmatch(name)])

    def create_credentials(self):
        """The scratch's Secrets and the target ConfigMap, created from stdin. Two new passwords, in memory
        only, go into the DSNs; the server gets only their SCRAM verifiers, at the rotation."""
        tls = Path(self.args.tls)
        labels = {q.MANAGED_BY[0]: q.MANAGED_BY[1], q.RUN_LABEL: self.args.run_id}
        self.passwords = {kind: secrets.token_hex(24) for kind in APP_ROLES.values()}
        roles = {kind: role for role, kind in APP_ROLES.items()}
        ca = (tls / "ca.pem").read_bytes()

        def dsn(kind):
            return f"postgresql://{roles[kind]}:{self.passwords[kind]}@{SCRATCH_HOST}:5432/{DATABASE}\n"
        data = {
            "gg-ref-pitr-postgres-tls": {"server.crt": (tls / "server.crt").read_bytes(),
                                         "server.key": (tls / "server.key").read_bytes(), "ca.pem": ca},
            "gg-ref-pitr-database-url-runtime": {"database-url": dsn("runtime")},
            "gg-ref-pitr-database-url-migration": {"database-url": dsn("migration")},
            "gg-ref-pitr-rate-limit-key": {"rate-limit.primary": secrets.token_bytes(32)},
            "gg-ref-pitr-database-ca": {"ca.pem": ca},
            "gg-ref-pitr-target": {"recovery-target-time": postgres_time(self.args.target)},
        }
        document = {"apiVersion": "v1", "kind": "List",
                    "items": [generated_item(SCRATCH, kind, name, data[name], labels)
                              for kind, name in SCRATCH_GENERATED]}
        # create, not apply: apply would keep a copy of every value in an annotation.
        self.call(self.kubectl(["create", "-f", "-"]), stdin=json.dumps(document), private=True)

    def scratch_pod(self):
        pods = items_of(self.get_json(["get", "pods", "-l", SCRATCH_PODS], SCRATCH))
        return pods[0] if len(pods) == 1 else None

    def restore_running(self):
        pod = self.scratch_pod()
        if pod is None:
            return False
        problem = restore_problem(pod)
        if problem:
            raise StepFailed(problem)
        return "running" in ((container_status(pod, "restore", init=True).get("state")) or {})

    def recovered(self):
        """True once the server answers that it is out of recovery. Until it is consistent every connection is
        refused, so a failing psql only means not yet; a stopped server or init container fails at once. It starts
        from the restored data directory, so the image's temporary first-start server, and the restart after it
        (POSTGRES_READY_SECONDS), never run here, and the promotion ends recovery without a restart."""
        pod = self.scratch_pod()
        problem = restore_problem(pod) if pod is not None else None
        if problem:
            raise StepFailed(problem)
        result = self.psql(SCRATCH_POD, sql=IN_RECOVERY_SQL, namespace=SCRATCH, check=False, private=True)
        if result.returncode == 0 and result.stdout.strip() == "f":
            return True
        self.not_ready += 1
        return False

    def last_replayed(self):
        rows = psql_rows(self.psql(SCRATCH_POD, sql=replay_sql(postgres_time(self.args.target)),
                                   namespace=SCRATCH).stdout)
        if len(rows) != 1 or len(rows[0]) != 2 or rows[0][0] not in ("true", "false", "none"):
            raise StepFailed("pg_last_xact_replay_timestamp() gave no answer the drill can read")
        if rows[0][0] == "none":
            raise StepFailed("the scratch server replayed no transaction before it promoted")
        if rows[0][0] != "true":
            raise StepFailed("the scratch server replayed a commit after the recovery target")
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", rows[0][1]):
            raise StepFailed("pg_last_xact_replay_timestamp() printed a time the drill cannot read")
        return rows[0][1]

    def rotate(self):
        """Every login role's password, before any gateway image starts here: the two application roles get
        SCRAM verifiers of the new passwords, computed here, so no password reaches PostgreSQL or a log; every
        other login role is left without one. Then each must read back as changed."""
        names = [row[0] for row in psql_rows(self.psql(SCRATCH_POD, sql=LOGIN_ROLES_SQL, namespace=SCRATCH).stdout)]
        if not names or len(set(names)) != len(names) or not all(ROLE_NAME.fullmatch(name) for name in names):
            raise StepFailed("the restored database's login roles are not plain identifiers")
        missing = [role for role in APP_ROLES if role not in names]
        if missing:
            raise StepFailed(f"the restored database has no login role {', '.join(missing)}")
        verifiers = {role: scram_verifier(self.passwords[kind]) for role, kind in APP_ROLES.items()}
        statements = "".join(f"ALTER ROLE \"{name}\" PASSWORD '{verifiers[name]}';\n" if name in verifiers
                             else f"ALTER ROLE \"{name}\" PASSWORD NULL;\n" for name in names)
        cases = " ".join(f"WHEN rolname = '{role}' AND rolpassword = '{verifier}' THEN 'new'"
                         for role, verifier in verifiers.items())
        stdin = (f"BEGIN;\n{statements}COMMIT;\nSELECT rolname, CASE {cases} WHEN rolpassword IS NULL THEN 'none' "
                 "ELSE 'old' END FROM pg_authid WHERE rolcanlogin ORDER BY 1;\n")
        rows = psql_rows(self.psql(SCRATCH_POD, stdin=stdin, namespace=SCRATCH, private=True).stdout)
        expected = [[name, "new" if name in verifiers else "none"] for name in names]
        if rows != expected:
            raise StepFailed("the rotation did not leave new verifiers for the application roles and no password "
                             "for the other login roles")
        self.rotated = [{"role": name, "action": "replaced" if name in verifiers else "removed"} for name in names]

    def migrate_check(self):
        """Restore check 1: `gateway migrate check` as the migration role, with its new password."""
        self.call(self.kubectl(["apply", "-f", self.manifest("52-checks.yaml")]), show=False)
        state = self.poll(WAIT_SECONDS, lambda: self.check_job_state(SCRATCH))
        passed = state == "Complete"
        self.checks.insert(0, {"check": 1, "name": "schema", "status": "passed" if passed else "failed",
                               "detail": "gateway migrate check as the migration role "
                               + ("exited 0" if passed else "failed" if state == "Failed"
                                  else f"did not finish within {WAIT_SECONDS} s")})
        if not passed:
            self.show_check_job(SCRATCH)
            raise StepFailed(f"restore check 1 failed: the Job {CHECK_JOB} "
                             + ("failed" if state == "Failed" else f"did not finish within {WAIT_SECONDS} s"))
        self.say("check 1 passed: gateway migrate check, as the migration role with its new password, found the "
                 "restored schema current for this release")

    def run(self):
        a = self.args
        started, verdict, reasons = q.utc_now(), "passed", []
        try:
            with self.step("preconditions"):
                self.preconditions()
                self.say(f"the base backup, {self.facts['wal_files']} WAL segments, "
                         f"{len(self.facts['timeline_histories'])} timeline history files, the rendered scratch "
                         f"manifests and the count snapshot are in place, and {SCRATCH} does not exist")
            self.changed = True
            with self.step("namespace"):
                self.call(self.kubectl(["apply", "-f", self.manifest("50-namespace.yaml")]), show=False)
                self.say(f"created {SCRATCH} (Pod Security restricted) with its default-deny NetworkPolicies")
            with self.step("credentials"):
                self.create_credentials()
                self.say("created the scratch's TLS, DSN, rate-limit key and CA Secrets and the recovery target "
                         "ConfigMap from stdin; the two new passwords exist in memory only")
            with self.step("postgres"):
                self.call(self.kubectl(["apply", "-f", self.manifest("51-postgres.yaml")]), show=False)
                began = self.clock()
                if not self.poll(STAGE_SECONDS, self.restore_running):
                    raise StepFailed(f"the restore init container of {SCRATCH_POD} was not running within "
                                     f"{STAGE_SECONDS} s")
                self.call(self.kubectl(["exec", SCRATCH_POD, "-c", "restore", "--", "mkdir", "-p",
                                        RESTORE_DIRECTORY], SCRATCH), show=False)
                self.say(f"the restore init container of {SCRATCH_POD} was waiting for the copy after "
                         f"{round(self.clock() - began, 1)} s")
            with self.step("copy"):
                for part in ("base", "wal"):
                    self.call(self.kubectl(["cp", Path(a.backup) / part, f"{SCRATCH_POD}:{RESTORE_DIRECTORY}/{part}",
                                            "-c", "restore"], SCRATCH), show=False, timeout=COPY_SECONDS)
                self.call(self.kubectl(["exec", SCRATCH_POD, "-c", "restore", "--", "touch",
                                        f"{RESTORE_DIRECTORY}/copied"], SCRATCH), show=False)
                self.say(f"copied the base backup and the WAL into {SCRATCH_POD} through the runner")
            with self.step("recovery"):
                began = self.clock()
                if not self.poll(RECOVERY_SECONDS, self.recovered):
                    raise StepFailed(f"{SCRATCH_POD} did not recover to the target and promote within "
                                     f"{RECOVERY_SECONDS} s")
                self.facts["last_replayed_commit"] = self.last_replayed()
                self.say(f"{SCRATCH_POD} recovered to the target {q.iso(a.target)} and promoted after "
                         f"{round(self.clock() - began, 1)} s; its last replayed commit, at "
                         f"{self.facts['last_replayed_commit']}, is not after the target")
            with self.step("rotate"):
                self.rotate()
                replaced = [entry["role"] for entry in self.rotated if entry["action"] == "replaced"]
                removed = [entry["role"] for entry in self.rotated if entry["action"] == "removed"]
                self.say(f"rotated {len(self.rotated)} login roles before any gateway image runs here: "
                         f"{', '.join(replaced)} have new SCRAM verifiers, "
                         f"{', '.join(removed) or 'no other role'} no password")
            with self.step("checks"):
                self.checks, self.counts_restored = restore_checks(
                    self.psql(SCRATCH_POD, stdin=CHECKS_SQL, namespace=SCRATCH).stdout, self.counts_source,
                    mode="restore")
                for check in self.checks:
                    self.say(f"restore check {check['check']}, {check['name']}: {check['status']}; {check['detail']}")
                failed = [str(check["check"]) for check in self.checks if check["status"] != "passed"]
                if failed:
                    raise StepFailed(f"restore check {', '.join(failed)} failed on the restored database, so no "
                                     "gateway started")
            with self.step("endpoint"):
                began = self.clock()
                if not self.poll(ENDPOINT_SECONDS,
                                 lambda: self.ready_endpoints(SCRATCH_POSTGRES, SCRATCH) == [SCRATCH_POD]):
                    raise StepFailed(f"the Service {SCRATCH_POSTGRES}, which the scratch DSNs name, did not serve "
                                     f"{SCRATCH_POD} alone within {ENDPOINT_SECONDS} s")
                self.facts["endpoint"] = SCRATCH_POD
                self.say(f"the Service {SCRATCH_POSTGRES}, which the scratch DSNs name, serves {SCRATCH_POD} alone "
                         f"after {round(self.clock() - began, 1)} s")
            with self.step("migrate-check"):
                self.migrate_check()
            with self.step("gateway"):
                self.call(self.kubectl(["apply", "-f", self.manifest("53-gateway.yaml")]), show=False)
                result = self.call(self.kubectl(["rollout", "status", f"deployment/{DEPLOYMENT}",
                                                 f"--timeout={WAIT_SECONDS}s"], SCRATCH), show=False, check=False)
                if result.returncode:
                    raise StepFailed(f"the scratch gateway did not roll out within {WAIT_SECONDS} s")
                self.say("one scratch gateway replica rolled out against the restored database")
        except (StepFailed, InputError) as error:
            verdict, reasons = "failed" if self.changed else "refused", [str(error)]
        except (OSError, subprocess.SubprocessError) as error:
            detail = getattr(error, "strerror", None) or type(error).__name__
            verdict = "failed" if self.changed else "refused"
            reasons = [f"a local file or process operation failed: {detail}"]
        record = {"schema_version": q.SCHEMA_VERSION, "kind": "greengateway-qualification-reference-restore",
                  "started_at": q.iso(started), "completed_at": q.iso(q.utc_now()), "verdict": verdict,
                  "namespace": SCRATCH, "target": q.iso(a.target),
                  "wal_files": self.facts.get("wal_files"), "timeline_histories": self.facts.get("timeline_histories"),
                  "last_replayed_commit": self.facts.get("last_replayed_commit"),
                  "rotated_login_roles": self.rotated, "endpoint": self.facts.get("endpoint"),
                  "steps": self.steps, "checks": sorted(self.checks, key=lambda check: check["check"]),
                  "counts_source": self.counts_source, "counts_restored": self.counts_restored,
                  "reasons": reasons}
        try:
            q.write_record(Path(a.records_dir), "restore.json", record)
        except (InputError, OSError):
            print("reference restore: its record could not be written", file=sys.stderr)
            verdict = "failed" if self.changed else "refused"
        if verdict == "passed":
            print(f"reference restore: passed; {SCRATCH_POD} recovered to {q.iso(a.target)} and promoted, "
                  f"{len(self.rotated)} login roles rotated, restore checks 1 to 5 passed, one scratch gateway "
                  "replica rolled out", flush=True)
            return 0
        failed = next((s["step"] for s in self.steps if s["status"] == "failed"), "record")
        print(f"reference restore: {verdict} at step {failed}: {'; '.join(reasons)}", file=sys.stderr, flush=True)
        return 1 if verdict == "failed" else 2


class UpgradeProcedure(Kube):
    """The fault command of the upgrade drill (`upgrade-procedure`), run only as the command after
    `qualification.py observe --drill upgrade ... --`.

    Steps 2 to 4 of the coordinated upgrade of docs/deployment/postgres.md ("Coordinated upgrade on Kubernetes"),
    in the scratch namespace gg-ref-upgrade; the drill took step 1, the backup, before the observation. It scales the
    predecessor's Deployment to 0 and waits until no pod of it is left, runs the release's migrate up as a Job and
    then its migrate check, and only once both are complete sets the release's image, starts one replica, waits for
    it to be ready and scales to two. A failure after the drain leaves the scratch deployment down, since there is
    no way back to the predecessor against a migrated database; the drill deletes the namespace. One line per step
    on stdout, its record in --records-dir/upgrade-procedure.json. Exit 0 upgraded, 1 failed after the drain, 2
    refused before changing anything.
    """

    def __init__(self, args, runner):
        self.args, self.runner = args, runner
        # observe hands its own environment, the drill token included, to its fault command: nothing this
        # command starts gets the token, because every call is given this environment explicitly.
        self.env = {key: value for key, value in os.environ.items() if key != "GREENGATEWAY_BEARER_TOKEN"}
        self.steps, self.facts, self.changed = [], {}, False

    step = Failover.step

    def say(self, text):
        print(f"reference upgrade-procedure: {self.steps[-1]['step']}: {text}", flush=True)

    def manifest(self, name):
        return Path(self.args.manifests) / name

    def scale_command(self, replicas):
        return self.kubectl(["scale", f"deployment/{DEPLOYMENT}", f"--replicas={replicas}"], UPGRADE)

    def rollout_command(self):
        return self.kubectl(["rollout", "status", f"deployment/{DEPLOYMENT}", f"--timeout={WAIT_SECONDS}s"], UPGRADE)

    def set_image_command(self):
        return self.kubectl(["set", "image", f"deployment/{DEPLOYMENT}", f"{CONTAINER}={self.args.to_image}"], UPGRADE)

    def plan_lines(self):
        return [display(self.kubectl(["get", "deployment", DEPLOYMENT, "-o", "json"], UPGRADE))
                + f"   # refuses (exit 2, nothing changed) unless {REPLICAS} ready replicas run the predecessor and "
                "neither Job of the upgrade exists",
                display(self.scale_command(0)) + "   # runbook step 2: drain the old fleet",
                display(self.kubectl(["get", "pods", "-l", SELECTOR, "-o", "json"], UPGRADE))
                + f"   # until no old replica is left, at most {DRAIN_SECONDS} s",
                display(self.kubectl(["apply", "-f", self.manifest("40-upgrade.yaml")]))
                + "   # runbook step 3: the release's migrate up, as the migration role",
                display(self.kubectl(["get", "job", UPGRADE_JOB, "-o", "json"], UPGRADE))
                + f"   # until Complete, at most {UPGRADE_JOB_SECONDS} s",
                display(self.kubectl(["apply", "-f", self.manifest("41-migrate-check.yaml")]))
                + "   # then its migrate check, which must exit 0",
                display(self.kubectl(["get", "job", CHECK_JOB, "-o", "json"], UPGRADE))
                + f"   # until Complete, at most {WAIT_SECONDS} s",
                display(self.set_image_command()) + "   # runbook step 4, only now: the new fleet",
                display(self.scale_command(1)),
                display(self.rollout_command()) + "   # one replica ready first",
                display(self.scale_command(REPLICAS)),
                display(self.rollout_command())]

    def preconditions(self):
        a = self.args
        for name in ("40-upgrade.yaml", "41-migrate-check.yaml"):
            path = self.manifest(name)
            text = path.read_text(encoding="utf-8") if path.is_file() else ""
            if PLACEHOLDER_IMAGE.search(text) or text.count(a.to_image) != 1:
                raise InputError(f"--manifests does not hold {name} rendered with the release under test")
        if a.from_image == a.to_image or a.from_image.split("@")[0] != a.to_image.split("@")[0]:
            raise InputError("--from-image and --to-image must name two releases of one repository")
        deployment = self.get_json(["get", "deployment", DEPLOYMENT], UPGRADE)
        spec, status = deployment.get("spec") or {}, deployment.get("status") or {}
        containers = ((spec.get("template") or {}).get("spec") or {}).get("containers") or []
        images = [container.get("image") for container in containers
                  if isinstance(container, dict) and container.get("name") == CONTAINER]
        if images != [a.from_image] or spec.get("replicas") != REPLICAS or status.get("readyReplicas") != REPLICAS:
            raise InputError(f"the Deployment {DEPLOYMENT} of {UPGRADE} does not run {REPLICAS} ready replicas of the "
                             "predecessor")
        for job in (UPGRADE_JOB, CHECK_JOB):
            if self.call(self.kubectl(["get", "job", job, "--ignore-not-found", "-o", "name"], UPGRADE),
                         show=False).stdout.strip():
                raise InputError(f"the Job {job} already exists in {UPGRADE}")

    def run_job(self, file, name, containers, seconds, what):
        self.call(self.kubectl(["apply", "-f", self.manifest(file)]), show=False)
        state = self.wait_job(name, UPGRADE, seconds,
                              {container: f"the release image {self.args.to_image}" for container in containers})
        if state != "Complete":
            self.show_job(name, UPGRADE, containers)
            raise StepFailed(f"{what}: the Job {name} " + ("failed" if state == "Failed"
                                                           else f"did not finish within {seconds} s")
                             + ", so no new replica started")

    def rollout(self, what):
        result = self.call(self.rollout_command(), show=False, check=False)
        if result.returncode:
            failing = pull_failures(items_of(self.get_json(["get", "pods", "-l", SELECTOR], UPGRADE)))
            if failing:
                raise StepFailed(f"the release image {self.args.to_image} could not be pulled: the container "
                                 f"{failing[0][0]} was {failing[0][1]}")
            raise StepFailed(f"{what} did not become ready within {WAIT_SECONDS} s")

    def run(self):
        a = self.args
        started, verdict, reasons = q.utc_now(), "passed", []
        try:
            with self.step("preconditions"):
                self.preconditions()
                self.say(f"the Deployment {DEPLOYMENT} of {UPGRADE} runs {REPLICAS} ready replicas of the predecessor, "
                         "and the release's migrate and check Jobs are rendered and not there yet")
            self.changed = True
            with self.step("drain"):
                self.call(self.scale_command(0), show=False)
                self.say(f"runbook step 2: scaled deployment/{DEPLOYMENT} to 0 replicas")
            with self.step("drained"):
                began = self.clock()
                if not self.poll(DRAIN_SECONDS,
                                 lambda: not items_of(self.get_json(["get", "pods", "-l", SELECTOR], UPGRADE))):
                    raise StepFailed(f"a predecessor replica was still there after {DRAIN_SECONDS} s, so nothing was "
                                     "migrated")
                self.facts["drain_seconds"] = round(self.clock() - began, 1)
                self.say(f"no predecessor replica is left after {self.facts['drain_seconds']} s; nothing has migrated "
                         "yet")
            with self.step("migrate"):
                self.run_job("40-upgrade.yaml", UPGRADE_JOB, ("migrate",), UPGRADE_JOB_SECONDS,
                             "the release's migrate up failed")
                self.say("runbook step 3: the release's migrate up, as the migration role, completed")
            with self.step("migrate-check"):
                self.run_job("41-migrate-check.yaml", CHECK_JOB, (CHECK_CONTAINER,), WAIT_SECONDS,
                             "the release's migrate check failed")
                self.say("the release's migrate check, as the migration role, exited 0: the schema is the release's")
            with self.step("new-replica"):
                self.call(self.set_image_command(), show=False)
                self.call(self.scale_command(1), show=False)
                self.rollout("one release replica")
                self.say("runbook step 4: set the release's image and started one replica, which became ready")
            with self.step("scale-out"):
                self.call(self.scale_command(REPLICAS), show=False)
                self.rollout(f"{REPLICAS} release replicas")
                self.say(f"scaled out to {REPLICAS} release replicas, all ready")
        except (StepFailed, InputError) as error:
            verdict, reasons = "failed" if self.changed else "refused", [str(error)]
        except (OSError, subprocess.SubprocessError) as error:
            detail = getattr(error, "strerror", None) or type(error).__name__
            verdict = "failed" if self.changed else "refused"
            reasons = [f"a local file or process operation failed: {detail}"]
        record = {"schema_version": q.SCHEMA_VERSION, "kind": "greengateway-qualification-reference-upgrade-procedure",
                  "started_at": q.iso(started), "completed_at": q.iso(q.utc_now()), "verdict": verdict,
                  "namespace": UPGRADE, "procedure": UPGRADE_PROCEDURE, "from_image": a.from_image,
                  "to_image": a.to_image, "steps": self.steps, **self.facts, "reasons": reasons}
        try:
            q.write_record(Path(a.records_dir), "upgrade-procedure.json", record)
        except (InputError, OSError):
            print("reference upgrade-procedure: its record could not be written", file=sys.stderr)
            verdict = "failed" if self.changed else "refused"
        if verdict == "passed":
            print(f"reference upgrade-procedure: passed; every predecessor replica stopped, the release's migrate up "
                  f"and migrate check completed, {REPLICAS} release replicas ready", flush=True)
            return 0
        failed = next((s["step"] for s in self.steps if s["status"] == "failed"), "record")
        print(f"reference upgrade-procedure: {verdict} at step {failed}: {'; '.join(reasons)}", file=sys.stderr,
              flush=True)
        return 1 if verdict == "failed" else 2


class Interrupted(BaseException):
    """SIGTERM reached a fault command; raised so that its restore still runs."""


class Fault(Kube):
    """The fault commands of the audit-outage drill (`fault`), run only as the command after
    `qualification.py observe ... --`, never by hand.

      primary-outage  scales the StatefulSet the Service gg-ref-postgres selects to 0, waits until its pod
                      is gone, holds the outage for --seconds, then scales it back to 1 and waits until it
                      is ready
      audit-only      revokes INSERT on greengateway.audit_events from the runtime role greengateway on the
                      primary, holds for --seconds, then grants it back

    The restore runs in a finally, also when the command fails or is interrupted (SIGINT, SIGTERM). The
    drill re-checks afterwards and repairs what is still faulted. One line per step on stdout. Exit 0
    faulted and restored, 1 failed, 2 refused before changing anything.
    """

    def __init__(self, args, runner):
        self.args, self.runner = args, runner
        # observe hands its own environment, the drill token included, to its fault command: nothing this
        # command starts gets the token, because every call is given this environment explicitly.
        self.env = {key: value for key, value in os.environ.items() if key != "GREENGATEWAY_BEARER_TOKEN"}
        self.steps, self.problems, self.changed = [], [], False

    def scale_command(self, statefulset, replicas):
        return self.kubectl(["scale", f"statefulset/{statefulset}", f"--replicas={replicas}"], DEPS)

    def plan_lines(self, kind, target):
        lines = [display(self.kubectl(["get", "service", PRIMARY_SERVICE, "-o", "json"], DEPS))
                 + "   # and statefulsets; refuses (exit 2, nothing changed) unless it selects "
                 + (target if kind == "primary-outage" else f"the StatefulSet of {target}")]
        if kind == "primary-outage":
            return lines + [
                display(self.scale_command(target, 0)),
                display(self.kubectl(["get", "pods", "-l", "<pod selector of the StatefulSet>", "-o", "json"], DEPS))
                + f"   # until no pod is left, at most {FENCE_SECONDS} s; then the outage is held {OUTAGE_SECONDS} s",
                display(self.scale_command(target, 1)) + "   # in a finally, also when interrupted",
                display(self.kubectl(["rollout", "status", f"statefulset/{target}", f"--timeout={WAIT_SECONDS}s"],
                                     DEPS))]
        return lines + [
            display(self.kubectl(psql_arguments(target, PRIVILEGE_SQL), DEPS)) + "   # must print t",
            display(self.kubectl(psql_arguments(target, REVOKE_SQL), DEPS)) + "   # then has_table_privilege must "
            f"print f; held {AUDIT_FAULT_SECONDS} s",
            display(self.kubectl(psql_arguments(target, GRANT_SQL), DEPS)) + "   # in a finally, also when "
            "interrupted; then has_table_privilege must print t"]

    @contextmanager
    def step(self, name):
        started = time.monotonic()
        entry = {"step": name, "status": "running"}
        self.steps.append(entry)
        try:
            yield
        except BaseException:
            entry["status"] = "failed"
            raise
        else:
            entry["status"] = "passed"
        finally:
            entry["seconds"] = round(time.monotonic() - started, 3)

    def say(self, text):
        print(f"reference fault: {self.steps[-1]['step']}: {text}", flush=True)

    def hold(self, seconds):
        """The fault's planned duration, by the runner's clock."""
        self.runner.sleep(seconds)

    def restoring(self, name, action):
        """Undo the fault; a failure is kept, never raised, so the fault command still reports it."""
        try:
            with self.step(name):
                action()
        except (StepFailed, InputError, OSError, subprocess.SubprocessError) as error:
            detail = str(error) if isinstance(error, (StepFailed, InputError)) else (
                getattr(error, "strerror", None) or type(error).__name__)
            self.problems.append(f"{name}: {detail}")
            print(f"reference fault: {name}: failed: {detail}", file=sys.stderr, flush=True)

    def privilege(self, pod):
        return self.psql(pod, sql=PRIVILEGE_SQL).stdout.strip()

    def primary(self):
        """The StatefulSet the Service selects, and its pod selector; anything else refuses."""
        try:
            statefulset, _, statefulsets = self.current_primary()
        except StepFailed as error:
            raise InputError(f"{error}; nothing was changed") from None
        if not statefulsets[statefulset]["match"]:
            raise InputError(f"{statefulset} has no pod selector to wait on; nothing was changed")
        return statefulset, statefulsets[statefulset]["match"]

    def primary_outage(self):
        a = self.args
        with self.step("preconditions"):
            statefulset, match = self.primary()
            if statefulset != a.statefulset:
                raise InputError(f"the Service {PRIMARY_SERVICE} selects {statefulset}, not {a.statefulset}; nothing "
                                 "was changed")
            self.say(f"the Service {PRIMARY_SERVICE} selects {a.statefulset}, at 1 replica")
        self.changed = True
        try:
            with self.step("scale-down"):
                self.call(self.scale_command(a.statefulset, 0), show=False)
                self.say(f"scaled statefulset/{a.statefulset} to 0 replicas")
            with self.step("gone"):
                seconds = self.wait_gone(match, FENCE_SECONDS)
                if seconds is None:
                    raise StepFailed(f"a pod of {a.statefulset} was still there after {FENCE_SECONDS} s")
                self.say(f"no pod of {a.statefulset} is left after {seconds} s; the primary is down")
            with self.step("hold"):
                self.hold(a.seconds)
                self.say(f"held the outage for {a.seconds} s")
        finally:
            self.restoring("scale-up", lambda: self.scale_back(a.statefulset))

    def scale_back(self, statefulset):
        """Scale the StatefulSet back to 1 and wait for its rollout. The pod restarts from the data directory its
        volume kept, so the image's temporary first-start server, and the restart after it (POSTGRES_READY_SECONDS),
        never run here: once Ready, it is the real server."""
        started = time.monotonic()
        self.call(self.scale_command(statefulset, 1), show=False)
        if self.call(self.kubectl(["rollout", "status", f"statefulset/{statefulset}", f"--timeout={WAIT_SECONDS}s"],
                                  DEPS), show=False, check=False).returncode:
            raise StepFailed(f"statefulset/{statefulset} was not ready within {WAIT_SECONDS} s of scaling it back")
        self.say(f"scaled statefulset/{statefulset} back to 1 replica; ready after "
                 f"{round(time.monotonic() - started, 1)} s")

    def audit_only(self):
        a = self.args
        with self.step("preconditions"):
            statefulset, _ = self.primary()
            if f"{statefulset}-0" != a.pod:
                raise InputError(f"{a.pod} is not the pod of {statefulset}, which the Service {PRIMARY_SERVICE} "
                                 "selects; nothing was changed")
            if self.psql(a.pod, sql=IN_RECOVERY_SQL).stdout.strip() != "f":
                raise InputError(f"{a.pod} is in recovery, so it is no primary; nothing was changed")
            if self.privilege(a.pod) != "t":
                raise InputError(f"the runtime role {RUNTIME_ROLE} holds no INSERT on {AUDIT_TABLE} to revoke; "
                                 "nothing was changed")
            self.say(f"{a.pod} is the primary, and the runtime role {RUNTIME_ROLE} holds INSERT on {AUDIT_TABLE}")
        self.changed = True
        try:
            with self.step("revoke"):
                self.psql(a.pod, sql=REVOKE_SQL)
                if self.privilege(a.pod) != "f":
                    raise StepFailed(f"the runtime role still held INSERT on {AUDIT_TABLE} after REVOKE")
                self.say(f"revoked INSERT on {AUDIT_TABLE} from the runtime role {RUNTIME_ROLE}")
            with self.step("hold"):
                self.hold(a.seconds)
                self.say(f"the runtime role could not insert audit events for {a.seconds} s")
        finally:
            self.restoring("grant", lambda: self.grant_back(a.pod))

    def grant_back(self, pod):
        self.psql(pod, sql=GRANT_SQL)
        if self.privilege(pod) != "t":
            raise StepFailed(f"the runtime role did not hold INSERT on {AUDIT_TABLE} after GRANT")
        self.say(f"granted INSERT on {AUDIT_TABLE} back to the runtime role {RUNTIME_ROLE}")

    def interrupted(self, signum, frame):
        raise Interrupted()

    def run(self):
        a = self.args
        try:
            previous = signal.signal(signal.SIGTERM, self.interrupted)
        except (ValueError, OSError):
            previous = None
        reasons = []
        try:
            getattr(self, a.fault.replace("-", "_"))()
        except (StepFailed, InputError) as error:
            reasons.append(str(error))
        except (Interrupted, KeyboardInterrupt):
            reasons.append("interrupted")
        except (OSError, subprocess.SubprocessError) as error:
            detail = getattr(error, "strerror", None) or type(error).__name__
            reasons.append(f"a local file or process operation failed: {detail}")
        finally:
            if previous is not None:
                signal.signal(signal.SIGTERM, previous)
        reasons += self.problems
        if not reasons:
            print(f"reference fault: passed; {a.fault} held {a.seconds} s and undone", flush=True)
            return 0
        verdict = "failed" if self.changed else "refused"
        failed = next((step["step"] for step in self.steps if step["status"] == "failed"), a.fault)
        print(f"reference fault: {verdict} at step {failed}: {'; '.join(reasons)}", file=sys.stderr, flush=True)
        return 1 if self.changed else 2


def default_drills(args):
    """Every Part 1 and Part 2 drill; upgrade only with a predecessor."""
    given = getattr(args, "upgrade_from_digest", None) is not None
    return [drill for drill in PART1 + PART2 if drill != "upgrade" or given]


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     epilog="See docs/deployment/qualification.md.")
    # The failover, restore and upgrade-procedure sub-commands are internal (the db-failover, pitr and upgrade
    # fault commands) and stay out of the usage line.
    commands = parser.add_subparsers(dest="command", required=True, metavar="{plan,run}")
    failover = commands.add_parser("failover")
    failover.add_argument("--context", required=True, type=pattern_argument(CONTEXT, "expected a kubectl context"))
    failover.add_argument("--kubectl", default="kubectl")
    for option in ("--fence", "--promote"):
        failover.add_argument(option, required=True, type=pattern_argument(q.DNS_LABEL, "expected a StatefulSet name"))
    failover.add_argument("--counts", required=True, help="the count snapshot taken before the drill")
    failover.add_argument("--records-dir", required=True)
    restore = commands.add_parser("restore")
    restore.add_argument("--context", required=True, type=pattern_argument(CONTEXT, "expected a kubectl context"))
    restore.add_argument("--kubectl", default="kubectl")
    restore.add_argument("--run-id", required=True, type=q.run_id_argument)
    restore.add_argument("--backup", required=True, help="the base backup (base/) and its WAL (wal/)")
    restore.add_argument("--manifests", required=True, help="the rendered pitr files")
    restore.add_argument("--tls", required=True, help="the scratch CA and server certificate")
    restore.add_argument("--target", required=True, type=target_argument, help="the recovery target time")
    restore.add_argument("--counts", required=True, help="the source's count snapshot, after the target")
    restore.add_argument("--records-dir", required=True)
    upgrade = commands.add_parser("upgrade-procedure")
    upgrade.add_argument("--context", required=True, type=pattern_argument(CONTEXT, "expected a kubectl context"))
    upgrade.add_argument("--kubectl", default="kubectl")
    for option in ("--from-image", "--to-image"):
        upgrade.add_argument(option, required=True, type=pattern_argument(GATEWAY_IMAGE, "expected ghcr.io/<owner>/"
                                                                          "<repository>@sha256:<64 hex>"))
    upgrade.add_argument("--manifests", required=True, help="the rendered upgrade files")
    upgrade.add_argument("--records-dir", required=True)
    # The fault sub-command is internal too: the audit-outage drill's fault commands.
    fault = commands.add_parser("fault")
    fault.add_argument("--context", required=True, type=pattern_argument(CONTEXT, "expected a kubectl context"))
    fault.add_argument("--kubectl", default="kubectl")
    kinds = fault.add_subparsers(dest="fault", required=True, metavar="{primary-outage,audit-only}")
    for kind, option, what in (("primary-outage", "--statefulset", "the primary's StatefulSet"),
                               ("audit-only", "--pod", "the primary's pod")):
        parser_of_kind = kinds.add_parser(kind)
        parser_of_kind.add_argument(option, required=True, type=pattern_argument(q.DNS_LABEL, f"expected {what}"))
        parser_of_kind.add_argument("--seconds", required=True, type=fault_seconds)
    for name, required in (("plan", False), ("run", True)):
        command = commands.add_parser(name, help="print the ordered drills and commands" if name == "plan"
                                      else "run the selected drills and write the evidence")
        command.add_argument("--context", required=required, type=pattern_argument(CONTEXT, "expected a kubectl "
                             "context name"), help="kubectl context of the reference cluster (never the default)")
        command.add_argument("--kubectl", default="kubectl", help="kubectl executable (default: kubectl)")
        command.add_argument("--release-digest", required=required, type=q.digest_argument,
                             help="the promoted release's OCI index digest")
        command.add_argument("--repository", required=required,
                             type=pattern_argument(REPOSITORY, "expected owner/repo"),
                             help="the repository that published the release, owner/repo")
        command.add_argument("--source-sha", required=required,
                             type=pattern_argument(SOURCE_SHA, "expected 40 lowercase hex characters"))
        command.add_argument("--source-ref", required=required,
                             type=pattern_argument(SOURCE_REF, "expected refs/heads/main or refs/tags/vX.Y.Z[-rc.N]"))
        command.add_argument("--evidence-dir", required=required,
                             help="the promote run's image evidence (sbom.spdx.json, image-index.oci.json)")
        command.add_argument("--trusted-root", help="verify offline with this Sigstore trusted root (needs --gh)")
        command.add_argument("--gh", help="an installed gh of the pinned version for the verification")
        command.add_argument("--runner-cidr", type=runner_cidr,
                             help="the runner's source network (default: read from docker network inspect kind)")
        command.add_argument("--probe-url", default=PROBE_URL, help=f"the audited probe route (default {PROBE_URL})")
        command.add_argument("--allow-plain-http", action="store_true",
                             help="send the drill token over http to a non-loopback probe URL (recorded)")
        command.add_argument("--drills", nargs="+", type=drill_name, metavar="DRILL",
                             help="drills to run, in the plan's order (default: every Part 1 and Part 2 drill; "
                             "upgrade only with a predecessor; Part 3's run only when named)")
        command.add_argument("--run-id", type=q.run_id_argument, help="reuse a run ID (default: generated)")
        command.add_argument("--output-dir", help="record directory (default: artifacts/qualification/<run-id>)")
        command.add_argument("--upgrade-from-digest", type=q.digest_argument,
                             help="the upgrade drill's predecessor: a promoted release's OCI index digest")
        command.add_argument("--upgrade-from-sha", type=pattern_argument(SOURCE_SHA, "expected 40 lowercase hex "
                             "characters"), help="the commit main's CI built and promoted the predecessor from")
        command.add_argument("--upgrade-from-ref", type=pattern_argument(SOURCE_REF, "expected refs/heads/main or "
                             "refs/tags/vX.Y.Z[-rc.N]"), help="the source ref of the predecessor's build")
        command.add_argument("--upgrade-from-evidence-dir",
                             help="the predecessor's promote run's image evidence (sbom.spdx.json, "
                             "image-index.oci.json)")
    return parser


def checked(args):
    """Refusals that need more than one argument; nothing has been contacted yet."""
    later = [drill for drill in args.drills if drill in LATER]
    if later:
        raise InputError("; ".join(f"{d} belongs to Part {LATER[d]} of the reference run, which is not built in "
                                   f"full: {d} is being built, so run refuses it" for d in later) + "; nothing was run")
    selected = [drill for drill in DRILLS if drill in args.drills]
    for drill, (needed, why) in SAME_RUN.items():
        if drill in selected and needed not in selected:
            raise InputError(f"{drill} needs {needed} in the same run: {why}")
    if any(drill in PART2 for drill in selected) and len(args.run_id) > PART2_RUN_ID_MAX:
        raise InputError(f"a Part 2 drill observes under its run ID plus a suffix such as "
                         f"{MARKER_SUFFIXES['db-failover']}, so --run-id may have at most {PART2_RUN_ID_MAX} "
                         "characters")
    if "audit-outage" in selected and len(args.run_id) > OUTAGE_RUN_ID_MAX:
        raise InputError(f"the audit-outage drill observes under its run ID plus a suffix such as "
                         f"{MARKER_SUFFIXES['audit-outage-required-primary']}, so --run-id may have at most "
                         f"{OUTAGE_RUN_ID_MAX} characters")
    predecessor = (args.upgrade_from_digest, args.upgrade_from_sha, args.upgrade_from_ref,
                   args.upgrade_from_evidence_dir)
    if any(value is not None for value in predecessor):
        if any(value is None for value in predecessor):
            raise InputError("--upgrade-from-digest, --upgrade-from-sha, --upgrade-from-ref and "
                             "--upgrade-from-evidence-dir name the upgrade drill's predecessor together: give all "
                             "four or none")
        if args.upgrade_from_digest == args.release_digest:
            raise InputError("the predecessor's digest is the release's own; an upgrade needs two releases")
        if not Path(args.upgrade_from_evidence_dir).is_dir():
            raise InputError("--upgrade-from-evidence-dir must be the predecessor's image evidence directory")
    if "upgrade" in selected:
        if args.upgrade_from_digest is None:
            raise InputError("upgrade upgrades from a promoted predecessor release: give --upgrade-from-digest, "
                             "--upgrade-from-sha, --upgrade-from-ref and --upgrade-from-evidence-dir (the workflow's "
                             "upgrade-from-* inputs); nothing was run")
        read_matrix()
    if args.trusted_root and not args.gh:
        raise InputError("offline verification with --trusted-root needs an installed verifier via --gh")
    if not Path(args.evidence_dir).is_dir():
        raise InputError("--evidence-dir must be the promote run's image evidence directory")
    parsed = q.checked_url(args.probe_url, "--probe-url")
    if not q.plain_http_allowed(parsed, args.allow_plain_http):
        raise InputError("the drill token is never sent over plain HTTP to a non-loopback host; use https, a "
                         "loopback probe URL, or --allow-plain-http on a reviewed private network")
    return selected


def main(argv=None, runner=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exit_:
        return exit_.code if isinstance(exit_.code, int) else 2
    if args.command == "failover":
        return Failover(args, runner or Runner()).run()
    if args.command == "restore":
        return Restore(args, runner or Runner()).run()
    if args.command == "upgrade-procedure":
        return UpgradeProcedure(args, runner or Runner()).run()
    if args.command == "fault":
        return Fault(args, runner or Runner()).run()
    if args.drills is None:
        args.drills = default_drills(args)
    if args.command == "plan":
        args.run_id = args.run_id or "<run-id>"
        defaults = {"context": "<context>", "release_digest": "<release-digest>", "repository": "<owner/repo>",
                    "source_sha": "<source-sha>", "source_ref": "<source-ref>", "evidence_dir": "<evidence-dir>"}
        for key, placeholder in defaults.items():
            if getattr(args, key) is None:
                setattr(args, key, placeholder)
        records = Path(args.output_dir) if args.output_dir else Path("artifacts/qualification/<run-id>")
        plan = Run(args, None, records, Path("<private-work-directory>"))
        print("Reference run of the qualification kit (#389). REFERENCE ONLY - NOT HA, NOT FOR PRODUCTION:")
        print("it qualifies no production platform. plan contacts nothing; run runs the drills in this order.")
        for index, drill in enumerate(DRILLS, 1):
            if drill in LATER:
                print(f"{index:2}. {drill}: Part {LATER[drill]}, being built; run refuses it (exit 2)")
                continue
            selected = "" if drill in args.drills else (
                " (not selected: it runs only with a promoted predecessor, --upgrade-from-*)"
                if drill == "upgrade" and args.upgrade_from_digest is None else " (not selected)")
            print(f"{index:2}. {drill}{selected}")
            for line in plan.plan_lines(drill):
                print(f"      {line}")
        print(f"then  {display(plan.evidence_command())}")
        return 0
    args.run_id = args.run_id or q.new_run_id("reference")
    try:
        selected = checked(args)
        records = Path(args.output_dir) if args.output_dir else ROOT / "artifacts" / "qualification" / args.run_id
        if records.exists() and any(records.iterdir()):
            raise InputError(f"the record directory {records} is not empty; records of two runs never mix")
    except InputError as error:
        print(f"qualification_reference run: {error}", file=sys.stderr)
        return 2
    work = Path(tempfile.mkdtemp(prefix="gg-reference-"))
    try:
        work.chmod(0o700)
        return Run(args, runner or Runner(), records, work).run(selected)
    except InputError as error:
        print(f"qualification_reference run: {error}", file=sys.stderr)
        return 2
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
