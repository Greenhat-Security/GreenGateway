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
fences the PostgreSQL primary, promotes the streaming standby and repoints the
primary Service, under the kit's observer, and reconciles the audit markers
against the promoted primary. Part 2's pitr and upgrade are being built, and
run refuses them. Part 3's load runs the reference load profile through the
NodePort with a token of the reference-only qualification-load role, whose
limits the reference cluster lifts: it measures the gateway's request path and
proves nothing about rate limiting under load. A Part 2 or Part 3 drill needs
bootstrap in the same run, and a selected drill that did not pass skips the
drills that build on it.

Part 3's alert drill deploys Prometheus with the shipped rules and an
Alertmanager (deploy/qualification-reference/40-monitoring.yaml) and routes
one synthetic alert to the receiver qualification-reference, whose webhook is
a stub. Its audit-outage drill runs, once per audit durability mode (required,
then best_effort, then back to required), a primary outage and an audit-only
fault under the kit's observer, and records per-replica counts for the owner's
box-5 decision; it decides nothing. Both need bootstrap in the same run.

Two more sub-commands are internal: `failover` is the fault command of the
db-failover drill, and `fault` holds the audit-outage drill's two fault
commands. They run only as the command after `qualification.py observe ...
--`, never by hand, and are left out of --help.

Each observation whose markers are reconciled runs under its own run ID,
<run-id><suffix> (MARKER_SUFFIXES: -failover now; -pitr-markers,
-pitr-restore and -upgrade when those drills are built; -rq-pri, -rq-aud,
-be-pri and -be-aud for the audit-outage drill's four observations), because
the kit's marker query selects the request IDs LIKE '<its run ID>-%'.
replica-loss observes under the bare run ID, so its query would match every
later observation's markers: it is never reconciled. The load suite's request
IDs start with proxy-load-, so no marker query matches them.

The driver never creates a cluster. Certificates, passwords, DSNs, the
rate-limit key and the drill token's signing key are generated in a private
temporary directory or in memory, reach the cluster only on kubectl's stdin,
and are deleted when the run ends. The drill token reaches `qualification.py
observe` only in GREENGATEWAY_BEARER_TOKEN, and the fault command passes it to
nothing it starts. PostgreSQL is queried with psql inside its own pod, over
the pod's socket as the image's postgres user, so no database password is
used. Records hold identifiers only.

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
import hashlib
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
WAIT_SECONDS = 300
OBSERVE_TIMEOUT_SECONDS = 600
PLACEHOLDER_IMAGE = re.compile(r"ghcr\.io/greenhat-security/greengateway:[0-9a-f]{40}@sha256:[0-9a-f]{64}")
IMAGE_FILES = ("21-migrate.yaml", "23-import.yaml", "31-gateway.yaml")
PLACEHOLDER_CIDR, CIDR_FILE = "cidr: 172.18.0.0/16", "30-network-policies.yaml"

PART1 = ("release", "bootstrap", "deploy-static", "deploy-live", "netpol", "replica-loss")
PART2 = ("db-failover", "pitr", "upgrade")
PART3 = ("load", "alert", "audit-outage")
# Part 2 drills run refuses until they are built.
BEING_BUILT = ("pitr", "upgrade")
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
                  "database_failover": ("db-failover",), "load_slo": ("load",)}
# Evidence entries of the Part 2 drills that are being built.
BEING_BUILT_EVIDENCE = {"backup_pitr": "pitr", "upgrade": "upgrade"}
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
AUDIT_TABLE, RUNTIME_ROLE = "greengateway.audit_events", "greengateway"
PRIVILEGE_SQL = f"SELECT has_table_privilege('{RUNTIME_ROLE}', '{AUDIT_TABLE}', 'INSERT')"
REVOKE_SQL = f"REVOKE INSERT ON TABLE {AUDIT_TABLE} FROM {RUNTIME_ROLE}"
GRANT_SQL = f"GRANT INSERT ON TABLE {AUDIT_TABLE} TO {RUNTIME_ROLE}"
FAULT_SECONDS_MAX = 1800
REFUSALS_METRIC, DROPPED_METRIC = "greengateway_audit_durability_refusals_total", "audit_events_dropped_total"
QUEUE_METRIC = "greengateway_audit_queue_depth"
# Every reason the gateway exports, each at 0 from startup (gateway/src/audit/durable.rs, audit/mod.rs).
REFUSAL_REASONS = ("admission", "store", "timeout")
DROP_REASONS = ("closed", "full", "control_full", "disconnected", "sink_error", "sqlite", "postgres")
DRAIN_SECONDS = 120
# After a mode switch's rollout, until the live pods are the new ones; old pods may still be terminating.
SETTLE_SECONDS = 60
# One sample of a /metrics answer: its name, its labels if any, its value, and an optional timestamp. The load
# drill's metric_totals() and the audit-outage drill's metric_counts() both read it.
METRIC_LINE = re.compile(r"([A-Za-z_:][A-Za-z0-9_:]*)(\{[^}]*\})?\s+(\S+)(?:\s+\S+)?")

# Reference targets of docs/deployment/qualification.md#reference-run. Provisional until the first passing
# live run sets them from its measurements (reference_target); reference targets, not SLOs.
REFERENCE_TARGETS = {"failover_rto_seconds": 300, "failover_rpo_seconds": 5,
                     "restore_rto_seconds": 900, "restore_rpo_seconds": 5}

# The reference PostgreSQL: the Service every client names selects the primary's pods by label.
PRIMARY_SERVICE, POSTGRES_LABEL = "gg-ref-postgres", ("app.kubernetes.io/name", "gg-ref-postgres")
FIRST_PRIMARY = "gg-ref-postgres-primary"
DEPLOYMENT_ID = "qualification-reference"
MIGRATION_ROLE = "greengateway_migrator"
COUNTED_TABLES = ("audit_events", "connection_records", "discovery_signals", "policy_documents", "service_tokens")
# After a failover these equal the snapshot taken before it; the others grow with the drill's own traffic.
FAILOVER_EQUAL_TABLES = ("connection_records", "policy_documents", "service_tokens")
# Overlay files a drill applies from its own subdirectory, each with its count of gateway image placeholders.
DRILL_FILES = {"db-failover": {"40-migrate-check.yaml": 1}}
CHECK_JOB, CHECK_CONTAINER = "greengateway-migrate-check", "migrate-check"

POLL_SECONDS = 2.0
FENCE_SECONDS = 120
PROMOTE_SECONDS = 60
ENDPOINT_SECONDS = 30
MARKER_READ_SECONDS, MARKER_READS = 10, 6
STABLE_SECONDS = 60
# The whole db-failover observation, the fault command included: baseline, fault, recovery window.
FAILOVER_OBSERVE_SECONDS = 1800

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
POSTGRES_DATA, WAL_ARCHIVE = "/var/lib/postgresql/data", "/var/lib/postgresql/wal-archive"
STORAGE_SQL = (f"SELECT pg_database_size('{DATABASE}'), (SELECT coalesce(sum(size), 0) FROM pg_ls_waldir()), "
               f"(SELECT coalesce(sum((pg_stat_file('{WAL_ARCHIVE}/' || name)).size), 0) "
               f"FROM pg_ls_dir('{WAL_ARCHIVE}') AS name)")
# Load reference targets of docs/deployment/qualification.md#load-reference-targets, as the profile holds them:
# provisional, the #389 specification's suggested numbers, until the first passing live run sets them with
# load_reference_targets(); reference targets, not SLOs.
LOAD_TARGETS = {"steady-c25": {"p95_ms": 250, "p99_ms": 500, "max_error_rate": 0.001},
                "peak-c100": {"p99_ms": 1000, "max_error_rate": 0.005, "min_requests_per_second": 200}}
# The specification's suggested error rates, which the baseline rule keeps.
LOAD_ERROR_RATES = {"steady-c25": 0.001, "peak-c100": 0.005}
LOAD_SLO_SOURCE = ("Load: the reference profile docs/deployment/qualification/reference/load-profile.json, "
                   "provisional reference targets of docs/deployment/qualification.md#load-reference-targets; "
                   "reference targets, not SLOs.")
POD_NAME = re.compile(r"[a-z0-9](?:[-a-z0-9.]{0,251}[a-z0-9])?")
SCENARIO_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
SAFE_TEXT = re.compile(r"[A-Za-z0-9 ._:/+-]{1,200}")

CONTEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,252}")
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
SOURCE_SHA = re.compile(r"[0-9a-f]{40}")
SOURCE_REF = re.compile(r"refs/heads/main|refs/tags/v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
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
    """Runs one external command. Its stdin and environment never reach the terminal or a record."""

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


def hold(seconds):
    """A fault's planned duration."""
    time.sleep(seconds)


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


def restore_checks(output, before):
    """Restore checks 2 to 5 of docs/deployment/backup-and-recovery.md from CHECKS_SQL's output, after a
    failover: the control-plane counts must equal the snapshot taken before it. Returns the checks and
    the counts; details hold counts and fixed words only."""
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
    checks = [
        check(2, "deployment binding", bound == 1 and named,
              f"{bound} row{'s' if bound != 1 else ''}, " + (f"naming {DEPLOYMENT_ID}" if named
                                                             else "not naming this deployment")),
        check(3, "active policy", active == 1, f"{active} row{'s' if active != 1 else ''}"),
        check(4, "audit stream and projector checkpoint", rows == span and checkpoint <= head,
              f"{rows} rows, span {span}, head {head}; checkpoint {checkpoint}"),
        check(5, "counts", not changed,
              ", ".join(f"{table} {new[table]} (before {old[table]})" for table in FAILOVER_EQUAL_TABLES)
              + "; " + ", ".join(f"{table} {new[table]} (before {old[table]}, not judged: the drill's own "
                                 "traffic adds to it)" for table in COUNTED_TABLES
                                 if table not in FAILOVER_EQUAL_TABLES)),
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


def render_drill_files(drill, directory, image):
    """A drill's own overlay files (deploy/qualification-reference/<drill>/) with the release under test."""
    expected = DRILL_FILES[drill]
    sources = sorted((OVERLAY / drill).glob("*.yaml"))
    if [source.name for source in sources] != sorted(expected):
        raise InputError(f"the overlay's {drill} files differ from the ones the drill applies")
    directory.mkdir(parents=True, exist_ok=True)
    rendered = {}
    for source in sources:
        text = source.read_text(encoding="utf-8")
        if len(PLACEHOLDER_IMAGE.findall(text)) != expected[source.name]:
            raise InputError(f"{drill}/{source.name} does not hold the gateway image placeholder exactly as expected")
        rendered[source.name] = directory / source.name
        rendered[source.name].write_text(PLACEHOLDER_IMAGE.sub(image, text), encoding="utf-8")
    return rendered


def number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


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
    """Each replica's increase over one observation, paired by pod name order. A replica whose pod was
    replaced or restarted started its counters again, so it has no deltas, and it is named in the problems."""
    rows, problems = [], []
    for first, last in zip(before, after):
        row = {"replica": first["replica"], "pod": last["pod"], "restarts": last["restarts"],
               "queue_depth_after": last["queue_depth"]}
        if first["pod"] != last["pod"] or first["restarts"] != last["restarts"]:
            row.update(refusals=None, dropped=None)
            problems.append(f"{first['replica']} " + ("was replaced" if first["pod"] != last["pod"] else "restarted")
                            + " during the observation, so its counters started again and it has no counts")
        else:
            for key, known in (("refusals", REFUSAL_REASONS), ("dropped", DROP_REASONS)):
                row[key] = {reason: whole(last[key].get(reason, 0) - first[key].get(reason, 0))
                            for reason in ordered({**first[key], **last[key]}, known)}
        rows.append(row)
    return rows, problems


def outage_replica_line(words, seconds, row):
    """One replica's counts over one audit-outage observation, without its pod name, for the job log."""
    head = f"  {words} {seconds} s {row['replica']}: "
    tail = f"restarts {row['restarts']}; queue {row['queue_depth_after']}"
    if row["refusals"] is None:
        return head + "no counts (its pod was replaced or restarted); " + tail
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
    step, say, kit, observation, mint_token, current_primary, psql and read_markers."""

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
        evaluated ok, an Alertmanager is found and both replicas are scraped, or PROMETHEUS_SECONDS pass. The
        scraped replicas are recorded, never judged."""
        deadline = time.monotonic() + PROMETHEUS_SECONDS
        while True:
            try:
                with self.forwarded("deployment/gg-ref-prometheus", MONITORING, PROMETHEUS_PORT) as port:
                    state = self.prometheus_state(port, groups, alerts)
            except StepFailed as error:
                state = {"unreadable": str(error)}
            if (not prometheus_problems(state) and state["targets_up"] >= REPLICAS) or time.monotonic() >= deadline:
                break
            time.sleep(MONITORING_POLL_SECONDS)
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
                        time.sleep(FORWARD_RETRY_SECONDS)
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
        seconds), and how many it logged, read every MONITORING_POLL_SECONDS for at most WEBHOOK_SECONDS.
        The log is read, never printed."""
        floor = sent.replace(microsecond=0)
        deadline = time.monotonic() + WEBHOOK_SECONDS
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
            if time.monotonic() >= deadline:
                raise StepFailed(f"the {RECEIVER} webhook stub logged no notification within {WEBHOOK_SECONDS} s of "
                                 "the alert")
            time.sleep(MONITORING_POLL_SECONDS)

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
            notes.append(f"The {RECEIVER} webhook stub, an nginx that logs only method, path and status, logged the "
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
        kit's observer, with each replica's audit refusals and drops read through a port-forward to its pod
        before and after, the probe markers the primary holds, and the kit's reconcile. AUDIT_DURABILITY is
        removed again in a finally. It decides nothing: audit_outage_decision stays not_run (D9)."""
        self.outage = []
        self.facts["observations"] = self.outage
        problems, switched, restore_problem = [], False, None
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
        finally:
            if switched:
                try:
                    with self.step("restore-default"):
                        self.set_durability(None)
                        self.say(f"removed AUDIT_DURABILITY (the default, required); {REPLICAS} replicas ready on "
                                 "the release digest")
                    self.facts["durability_restored"] = True
                except (StepFailed, InputError) as error:
                    self.facts["durability_restored"] = False
                    restore_problem = f"the gateway Deployment was left with AUDIT_DURABILITY=best_effort: {error}"
                    print(f"reference audit-outage: {restore_problem}", file=sys.stderr, flush=True)
            counted = sum("fault_window" in entry for entry in self.outage)
            if counted:
                self.summary = (f"counts of {counted} of {len(DURABILITY_MODES) * len(OUTAGE_FAULTS)} observations "
                                "recorded for the owner's box-5 decision; nothing decided")
            self.notes = self.outage_notes()
        if restore_problem:
            problems.append(restore_problem)
        if problems:
            raise StepFailed("; ".join(problems))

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
        except Unrestored:
            raise
        except StepFailed as error:
            problems.append(f"{words}: {error}")
        try:
            with self.step(f"{label}: counts-after"):
                after = self.drained_counters()
                entry["replicas"], voided = replica_deltas(before, after)
                waiting = [row["replica"] for row in after if row["queue_depth"]]
                self.say("read the audit counters again, " + (
                    f"with events still queued on {', '.join(waiting)} after {DRAIN_SECONDS} s" if waiting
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
        detection = observation.get("detection_seconds")
        self.say("the observer " + (f"saw the first unhealthy sample {detection} s after the fault and recovery "
                                    f"{observation.get('rto_seconds')} s after it" if detection is not None
                                    else "saw no unhealthy sample after the fault")
                 + f"; the fault command took {observation.get('fault_command_seconds')} s (exit "
                 f"{observation.get('fault_command_exit')}); the observation had a drill token of its own, valid for "
                 f"at most {TOKEN_SECONDS} s")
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
        """Each replica's counters once its audit queue is empty, read for at most DRAIN_SECONDS."""
        deadline = time.monotonic() + DRAIN_SECONDS
        while True:
            counters = self.replica_counters()
            if all(row["queue_depth"] == 0 for row in counters) or time.monotonic() >= deadline:
                return counters
            time.sleep(MONITORING_POLL_SECONDS)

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
        """Set AUDIT_DURABILITY on the gateway container (None removes it), and wait until the rollout is done
        and each live pod is Ready with that setting on the release digest. AUDIT_DURABILITY is outside the
        static configuration fingerprint, so the rolling update completes."""
        self.call(self.durability_command(value), show=False)
        if self.call(self.wait_command(NAMESPACE, "rollout", f"deployment/{DEPLOYMENT}"), check=False).returncode:
            raise StepFailed(f"the gateway's rollout did not complete within {WAIT_SECONDS} s")
        if self.durability_setting() != (("set", value) if value else ("unset", None)):
            raise StepFailed("the gateway Deployment does not hold the AUDIT_DURABILITY setting just made")

        def settled():
            pods = self.live_gateway_pods()
            return len(pods) == REPLICAS and all(pod["ready"] and pod["durability"] == value
                                                 and pod["digest"] == self.args.release_digest for pod in pods)
        if not self.poll(SETTLE_SECONDS, settled):
            raise StepFailed(f"the live gateway pods are not {REPLICAS} Ready pods with AUDIT_DURABILITY "
                             + (f"={value}" if value else "unset") + " on the release digest")

    def outage_notes(self):
        """The counts this run's records hold, for the owner's box-5 decision; nothing is decided here."""
        notes = ["Not decided here (D9): audit_outage_decision stays not_run. These are counts for the owner's "
                 "box-5 decision; nothing is decided here."]
        for entry in self.outage:
            words = f"AUDIT_DURABILITY={entry['mode']}, {FAULT_WORDS[entry['fault']]} of {entry['seconds']} s"
            window, kit = entry.get("fault_window"), entry.get("kit_reconcile") or {}
            if window is None:
                notes.append(f"{words}: no marker counts (observation {entry.get('verdict') or 'not reached'}).")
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
                                    else f"{row['replica']}: no counts, replaced or restarted"
                                    for row in entry.get("replicas") or [])
            during = kit.get("during_outage") or {}
            notes.append(f"{words} (observation {entry.get('verdict')}): of {window['sent']} probe markers sent while "
                         f"the fault command ran, {window['served']} were served and "
                         f"{window['sent'] - window['served']} were not" + (f" ({classes})" if classes else "")
                         + f"; {window['served_without_audit_row']} were served without an audit row; the kit's "
                         f"during_outage window: {during.get('missing')} of {during.get('sent')} missing. Durability "
                         f"refusals ({totals['refusals']}) and dropped audit events ({totals['dropped']}) over the "
                         f"replicas ({per_replica}).")
        notes.append("Counts of one reference run on one shared hosted VM, not a production result. Each replica's "
                     "counts are the increase between reads before and after its observation, which spans the 60 s "
                     "baseline, the fault, the recovery and 60 s of stability. Dropped events include the "
                     "observation events of kubelet probes, of the driver's own /metrics reads and, when the alert "
                     "drill ran first, of Prometheus's scrapes (AUDIT_SUCCESSFUL_PROBES_METRICS_ONLY is false).")
        if self.facts.get("durability_restored") is False:
            notes.append("The gateway Deployment was left with AUDIT_DURABILITY=best_effort: removing it failed.")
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

    def psql(self, pod, *, sql=None, stdin=None, timeout=WAIT_SECONDS + 60, namespace=DEPS):
        return self.call(self.kubectl(psql_arguments(pod, sql), namespace), stdin=stdin, timeout=timeout, show=False)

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

    @staticmethod
    def poll(seconds, probe):
        """probe() every POLL_SECONDS until it returns a true value, which is returned, or `seconds` pass."""
        deadline = time.monotonic() + seconds
        while True:
            value = probe()
            if value or time.monotonic() >= deadline:
                return value
            time.sleep(POLL_SECONDS)

    def wait_gone(self, match_labels, seconds):
        """Seconds until no pod matches, or None. kubectl wait --for=delete errors when nothing matches."""
        if not match_labels:
            raise StepFailed("an empty pod selector would match every pod")
        started = time.monotonic()
        gone = self.poll(seconds, lambda: not items_of(self.get_json(["get", "pods", "-l",
                                                                      label_selector(match_labels)], DEPS)))
        return round(time.monotonic() - started, 1) if gone else None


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
        parsed = urllib.parse.urlsplit(self.args.probe_url)
        return f"{parsed.scheme}://{parsed.netloc}"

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
                 f"{whole(float(sum(seconds)))} s of traffic in {len(steps)} steps; its targets are provisional "
                 "reference targets, not SLOs")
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
                 + ": provisional reference targets, the #389 specification's suggested numbers, which are reference "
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

    def observation(self, drill, run_id, output_dir, options, fault):
        """The kit's observer on the gateway's audited probe route, with a fault command after --: one shape
        for every drill, so --allow-plain-http reaches each of them."""
        a = self.args
        command = self.kit("observe", "--drill", drill, "--context", a.context, "--kubectl", a.kubectl,
                           "--namespace", NAMESPACE, "--selector", SELECTOR, "--container", CONTAINER,
                           "--url", a.probe_url, "--replicas", str(REPLICAS), "--expect-digest", a.release_digest,
                           *options, "--run-id", run_id, "--output-dir", output_dir)
        if a.allow_plain_http:
            command.append("--allow-plain-http")
        return command + ["--"] + list(fault)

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
        return self.observation("db-failover", self.run_id + MARKER_SUFFIXES["db-failover"],
                                self.records / "db-failover",
                                ["--expect-disruption", "--stable-seconds", str(STABLE_SECONDS),
                                 "--timeout-seconds", str(OBSERVE_TIMEOUT_SECONDS)],
                                self.failover_command(fence, promote))

    def reconcile_command(self, drill, rpo_target):
        folder = self.records / drill
        return self.kit("reconcile", "--observation", folder / f"observe-{drill}.json", "--recorded",
                        folder / "recorded.txt", "--rpo-target-seconds", str(rpo_target), "--output-dir", folder)

    def check_job_commands(self, manifest="<rendered>/db-failover/40-migrate-check.yaml"):
        return {"apply": self.kubectl(["apply", "-f", manifest], NAMESPACE),
                "state": self.kubectl(["get", "job", CHECK_JOB, "-o", "json"], NAMESPACE),
                "delete": self.kubectl(["delete", "job", CHECK_JOB, "--ignore-not-found", "--cascade=foreground",
                                        "--wait=true", f"--timeout={WAIT_SECONDS}s"], NAMESPACE)}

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
            return lines
        if drill == "deploy-static":
            return [display(self.deploy_command(False, ["<rendered>/*.yaml"]))]
        if drill == "deploy-live":
            return [display(self.deploy_command(True))]
        if drill == "netpol":
            return [display(self.netpol_command())]
        if drill == "db-failover":
            return self.failover_plan_lines()
        if drill == "load":
            return self.load_plan_lines()
        if drill == "alert":
            return self.alert_plan_lines()
        if drill == "audit-outage":
            return self.outage_plan_lines()
        return [display(self.kubectl(["get", "pods", "-l", SELECTOR, "-o", "json"], NAMESPACE))
                + "   # chooses one running gateway pod",
                "GREENGATEWAY_BEARER_TOKEN=<minted for this run> " + display(self.observe_command("<pod>"))]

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
                  f"  then rto_seconds is judged against the reference target "
                  f"{REFERENCE_TARGETS['failover_rto_seconds']} s"]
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

    def make_tls(self):
        tls = self.work / "tls"
        tls.mkdir(mode=0o700)
        self.call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                   "-subj", "/CN=GreenGateway reference run CA", "-keyout", tls / "ca.key", "-out", tls / "ca.pem"],
                  show=False)
        self.call(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={DATABASE_HOSTS[0]}",
                   "-keyout", tls / "server.key", "-out", tls / "server.csr"], show=False)
        (tls / "extensions").write_text("subjectAltName=" + ",".join(f"DNS:{host}" for host in DATABASE_HOSTS)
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
            body = {"apiVersion": "v1", "kind": kind,
                    "metadata": {"name": name, "namespace": namespace, "labels": labels}}
            if kind == "Secret":
                body.update(type="Opaque", data={key: b64(value) for key, value in data.items()})
            else:
                body["data"] = data
            return body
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
        replicas, pod gone), pg_promote() the streaming standby, check it, repoint the Service, all as the
        fault command of the kit's observer; then reconcile the audit markers on the promoted primary and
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
                 f"recovery {observation.get('rto_seconds')} s after it (rto_seconds); the failover command took "
                 f"{observation.get('fault_command_seconds')} s")

    def read_markers(self, pod, observed_as):
        """The promoted primary's audit markers of this observation, as the migration role, read again every
        MARKER_READ_SECONDS until two reads agree: the post-decision records drain from the replicas'
        queues after the observer stops."""
        stdin = f"SET ROLE {MIGRATION_ROLE};\n" + q.audit_marker_sql(observed_as)
        previous = None
        for attempt in range(MARKER_READS):
            if attempt:
                time.sleep(MARKER_READ_SECONDS)
            lines = marker_lines(self.psql(pod, stdin=stdin).stdout, observed_as)
            if lines == previous:
                return lines
            previous = lines
        raise StepFailed(f"the audit markers did not settle: no two of {MARKER_READS} reads "
                         f"{MARKER_READ_SECONDS} s apart agreed")

    def reconcile(self, drill, rpo_target):
        result = self.call(self.reconcile_command(drill, rpo_target), check=False)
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

    def check_job_state(self):
        conditions = (self.get_json(["get", "job", CHECK_JOB], NAMESPACE).get("status") or {}).get("conditions")
        for condition in conditions or []:
            if isinstance(condition, dict) and condition.get("status") == "True" \
                    and condition.get("type") in ("Complete", "Failed"):
                return condition["type"]
        return None

    def show_check_job(self):
        """Why the check Job failed: its containers' states, and the last lines of the gateway binary (which
        redacts DSNs); never its init container's."""
        try:
            pods = items_of(self.get_json(["get", "pods", "-l", f"app={CHECK_JOB}"], NAMESPACE))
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
        self.call(self.kubectl(["logs", f"job/{CHECK_JOB}", "-c", CHECK_CONTAINER, "--tail", "20"], NAMESPACE),
                  check=False)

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
                         f"the fault; recovery after {observation.get('rto_seconds')} s.")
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
        notes.append("Reference targets, provisional and not SLOs (docs/deployment/qualification.md#reference-run): "
                     f"RTO {REFERENCE_TARGETS['failover_rto_seconds']} s, "
                     f"RPO {REFERENCE_TARGETS['failover_rpo_seconds']} s.")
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
            if name == "replica_loss" or (name == "database_failover" and ran):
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
            drill.update(status=status, notes=" ".join(notes))
            if status != "not_run":
                drill.update(completed_at=max(r["completed_at"] for r in ran),
                             records=[record for r in ran for record in r["records"]])
                # A Part 2 drill keeps its measurements, and its targets, when it failed too.
                if "measured" in drill and (status == "passed" or ran[-1].get("keep_measured")):
                    drill["measured"].update(ran[-1]["measured"])
        for name, drill in document["drills"].items():
            if name in BEING_BUILT_EVIDENCE:
                drill["notes"] = (f"Not run: Part 2's {BEING_BUILT_EVIDENCE[name]} drill of the reference run is "
                                  "being built, and the driver refuses it.")
            elif name in LATER_EVIDENCE:
                drill["notes"] = (f"Not run: Part 3's {LATER_EVIDENCE[name]} drill of the reference run is being "
                                  "built, and the driver refuses it.")
        if self.results.get("db-failover", {}).get("status") in ("passed", "failed"):
            document["slo_source"] = ("Reference targets of docs/deployment/qualification.md#reference-run, "
                                      "provisional; reference targets, not SLOs.")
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

    It fences the StatefulSet the Service gg-ref-postgres selects (0 replicas, and its pod gone), promotes
    the other with pg_promote(), runs restore checks 2 to 5 on it before anything can reach it, and only
    then repoints the Service, which it watches serve the promoted pod alone. It never scales a StatefulSet
    up. One line per step on stdout, its record in --records-dir/failover.json. Exit 0 promoted and
    repointed, 1 failed after the fence (the deployment stays down, the old primary at 0 replicas), 2
    refused before changing anything.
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
                began = time.monotonic()
                if not self.poll(ENDPOINT_SECONDS, lambda: self.ready_endpoints() == [f"{a.promote}-0"]):
                    raise StepFailed(f"the Service {PRIMARY_SERVICE} did not serve {a.promote}-0 alone within "
                                     f"{ENDPOINT_SECONDS} s")
                self.say(f"{PRIMARY_SERVICE} serves {a.promote}-0 alone after {round(time.monotonic() - began, 1)} s")
        except (StepFailed, InputError) as error:
            verdict, reasons = "failed" if self.changed else "refused", [str(error)]
        except (OSError, subprocess.SubprocessError) as error:
            detail = getattr(error, "strerror", None) or type(error).__name__
            verdict = "failed" if self.changed else "refused"
            reasons = [f"a local file or process operation failed: {detail}"]
        record = {"schema_version": q.SCHEMA_VERSION, "kind": "greengateway-qualification-reference-failover",
                  "started_at": q.iso(started), "completed_at": q.iso(q.utc_now()), "verdict": verdict,
                  "service": PRIMARY_SERVICE, "fenced_statefulset": a.fence, "promoted_statefulset": a.promote,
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

    def ready_endpoints(self):
        names = []
        for item in items_of(self.get_json(["get", "endpointslices", "-l",
                                            f"kubernetes.io/service-name={PRIMARY_SERVICE}"], DEPS)):
            for endpoint in item.get("endpoints") or []:
                # An unset ready condition means ready, as the EndpointSlice API defines it.
                if isinstance(endpoint, dict) and (endpoint.get("conditions") or {}).get("ready") is not False:
                    names.append((endpoint.get("targetRef") or {}).get("name"))
        return sorted(str(name) for name in names)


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
                hold(a.seconds)
                self.say(f"held the outage for {a.seconds} s")
        finally:
            self.restoring("scale-up", lambda: self.scale_back(a.statefulset))

    def scale_back(self, statefulset):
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
                hold(a.seconds)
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
    """Every Part 1 and Part 2 drill that is built; upgrade only with a predecessor."""
    given = getattr(args, "upgrade_from_digest", None) is not None
    return [drill for drill in PART1 + PART2 if drill not in BEING_BUILT and (drill != "upgrade" or given)]


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     epilog="See docs/deployment/qualification.md.")
    # The failover sub-command is internal (the db-failover fault command) and stays out of the usage line.
    commands = parser.add_subparsers(dest="command", required=True, metavar="{plan,run}")
    failover = commands.add_parser("failover")
    failover.add_argument("--context", required=True, type=pattern_argument(CONTEXT, "expected a kubectl context"))
    failover.add_argument("--kubectl", default="kubectl")
    for option in ("--fence", "--promote"):
        failover.add_argument(option, required=True, type=pattern_argument(q.DNS_LABEL, "expected a StatefulSet name"))
    failover.add_argument("--counts", required=True, help="the count snapshot taken before the drill")
    failover.add_argument("--records-dir", required=True)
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
                             type=pattern_argument(SOURCE_REF, "expected refs/heads/main or refs/tags/vX.Y.Z"))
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
                             help="drills to run, in the plan's order (default: every Part 1 and Part 2 drill "
                             "that is built, upgrade only with a predecessor; Part 3's run only when named)")
        command.add_argument("--run-id", type=q.run_id_argument, help="reuse a run ID (default: generated)")
        command.add_argument("--output-dir", help="record directory (default: artifacts/qualification/<run-id>)")
        command.add_argument("--upgrade-from-digest", type=q.digest_argument,
                             help="the upgrade drill's predecessor: a promoted release's OCI index digest")
        command.add_argument("--upgrade-from-sha", type=pattern_argument(SOURCE_SHA, "expected 40 lowercase hex "
                             "characters"), help="the commit main's CI built and promoted the predecessor from")
        command.add_argument("--upgrade-from-ref", type=pattern_argument(SOURCE_REF, "expected refs/heads/main or "
                             "refs/tags/vX.Y.Z"), help="the source ref of the predecessor's build")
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
    building = [drill for drill in args.drills if drill in BEING_BUILT]
    if building:
        raise InputError("; ".join(f"{d} belongs to Part 2 of the reference run and is being built, so run "
                                   "refuses it" for d in building) + "; nothing was run")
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
            if drill in BEING_BUILT:
                print(f"{index:2}. {drill}: Part 2, being built; run refuses it (exit 2)")
                continue
            print(f"{index:2}. {drill}" + ("" if drill in args.drills else " (not selected)"))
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
