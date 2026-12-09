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
proves nothing about rate limiting under load. Part 3's alert and audit-outage
are being built, and run refuses them. A Part 2 or Part 3 drill needs
bootstrap in the same run, and a selected drill that did not pass skips the
drills that build on it.

One more sub-command is internal: `failover` is the fault command of the
db-failover drill. It runs only as the command after `qualification.py
observe ... --`, never by hand, and is left out of --help.

Each observation whose markers are reconciled runs under its own run ID,
<run-id><suffix> (MARKER_SUFFIXES: -failover now; -pitr-markers,
-pitr-restore and -upgrade when those drills are built; a Part 3 observation
takes one of its own, such as -outage-required), because the kit's marker
query selects the request IDs LIKE '<its run ID>-%'. replica-loss observes
under the bare run ID, so its query would match every later observation's
markers: it is never reconciled. The load suite's request IDs start with
proxy-load-, so no marker query matches them.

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
import urllib.parse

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
# Part 3 drills run refuses until they are built.
LATER = {"alert": 3, "audit-outage": 3}
DRILLS = PART1 + PART2 + PART3
# A drill is skipped when a selected drill it builds on did not pass. pitr finds the primary through the
# Service, but a db-failover that failed may have left none. A Part 3 drill that scales the primary needs
# db-failover here too when that drill is selected; load needs it because a failover that failed leaves the
# deployment down.
NEEDS = {"bootstrap": ("release",), "deploy-live": ("release", "bootstrap"), "netpol": ("bootstrap",),
         "replica-loss": ("release", "bootstrap", "deploy-live"),
         "db-failover": ("release", "bootstrap", "deploy-live"),
         "pitr": ("release", "bootstrap", "deploy-live", "db-failover"), "upgrade": ("release", "bootstrap"),
         "load": ("release", "bootstrap", "deploy-live", "db-failover")}
# A drill that cannot run without another one in the same run.
SAME_RUN = {"bootstrap": ("release", "bootstrap deploys only a release this run verified"),
            "replica-loss": ("bootstrap", "the drill token is signed with the key this run's bootstrap published"),
            **{drill: ("bootstrap", "the drill token is signed with the key this run's bootstrap published")
               for drill in PART2},
            "load": ("bootstrap", "the load token is signed with the key this run's bootstrap published")}
EVIDENCE_PARTS = {"deploy_verification": ("release", "bootstrap", "deploy-static", "deploy-live"),
                  "network_policy": ("netpol",), "replica_loss": ("replica-loss",),
                  "database_failover": ("db-failover",), "load_slo": ("load",)}
# Evidence entries of the Part 2 drills that are being built.
BEING_BUILT_EVIDENCE = {"backup_pitr": "pitr", "upgrade": "upgrade"}
# Evidence entries of the Part 3 drills that are being built.
LATER_EVIDENCE = {"alert_delivery": "alert", "audit_outage_decision": "audit-outage"}
CNI_DAEMONSETS = ("kindnet", "calico-node", "cilium", "kube-flannel-ds", "antrea-agent", "weave-net")

# Each observation whose markers are reconciled runs under <run-id><suffix>; the kit allows 48 characters.
MARKER_SUFFIXES = {"db-failover": "-failover", "pitr-markers": "-pitr-markers", "pitr-restore": "-pitr-restore",
                   "upgrade": "-upgrade"}
KIT_RUN_ID_MAX = 48
PART2_RUN_ID_MAX = KIT_RUN_ID_MAX - max(len(suffix) for suffix in MARKER_SUFFIXES.values())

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
# Each replica's /metrics, read through the API server's pod proxy: no port-forward, nothing on the data path.
METRICS_PORT, LOAD_SAMPLE_SECONDS, LOAD_READ_SECONDS = 8080, 15, 20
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
METRIC_LINE = re.compile(r"([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^}]*\})?\s+(\S+)(?:\s+\S+)?")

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
            value = float(match.group(2))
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


class Run(LoadDrill, Kube):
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
            lines = [display(self.kubectl(["get", "namespace", NAMESPACE, DEPS, "--ignore-not-found", "-o", "name"]))
                     + "   # refuses namespaces that already exist",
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
            found = self.call(self.kubectl(["get", "namespace", NAMESPACE, DEPS, "--ignore-not-found", "-o", "name"]),
                              show=False).stdout.strip()
            if found:
                raise InputError("the reference namespaces already exist on this context; bootstrap never reuses "
                                 "them (delete gg-ref and gg-ref-deps first, or run without bootstrap)")
        with self.step("runner-cidr"):
            self.cidr, source = self.detect_runner_cidr()
            self.facts.update(runner_cidr=self.cidr, runner_cidr_source=source)
        with self.step("render"):
            rendered = {path.name: path for path in render_overlay(self.work / "overlay", self.image, self.cidr)}
            covered = [name for _, files, _ in BOOTSTRAP for name in files]
            if covered != sorted(rendered):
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
