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
  run   run the selected Part 1 drills against one kubectl context, write their
        records under artifacts/qualification/<run-id>/, then evidence.json, and
        check it with `qualification.py evidence --records-dir`

The Part 1 drills are release (provenance of the promoted image), bootstrap
(the overlay in deploy/qualification-reference/ with generated credentials),
deploy-static, deploy-live, netpol and replica-loss. The Part 2 and Part 3
drills are names only: run refuses them.

The driver never creates a cluster. Certificates, passwords, DSNs, the
rate-limit key and the drill token's signing key are generated in a private
temporary directory or in memory, reach the cluster only on kubectl's stdin,
and are deleted when the run ends. The drill token reaches `qualification.py
observe` only in GREENGATEWAY_BEARER_TOKEN. Records hold identifiers only.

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
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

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
LATER = {"db-failover": 2, "pitr": 2, "upgrade": 2, "load": 3, "alert": 3, "audit-outage": 3}
DRILLS = PART1 + tuple(LATER)
# A drill is skipped when a selected drill it builds on did not pass.
NEEDS = {"bootstrap": ("release",), "deploy-live": ("release", "bootstrap"), "netpol": ("bootstrap",),
         "replica-loss": ("release", "bootstrap", "deploy-live")}
# A drill that cannot run without another one in the same run.
SAME_RUN = {"bootstrap": ("release", "bootstrap deploys only a release this run verified"),
            "replica-loss": ("bootstrap", "the drill token is signed with the key this run's bootstrap published")}
EVIDENCE_PARTS = {"deploy_verification": ("release", "bootstrap", "deploy-static", "deploy-live"),
                  "network_policy": ("netpol",), "replica_loss": ("replica-loss",)}
CNI_DAEMONSETS = ("kindnet", "calico-node", "cilium", "kube-flannel-ds", "antrea-agent", "weave-net")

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

CONTEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,252}")
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
SOURCE_SHA = re.compile(r"[0-9a-f]{40}")
SOURCE_REF = re.compile(r"refs/heads/main|refs/tags/v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
KIT_REF = re.compile(r"refs/(?:heads|tags)/[A-Za-z0-9._/-]{1,200}")
IDENTITY_DEFAULTS = ("GITHUB_SHA", "GITHUB_REF", "CANDIDATE_DIGEST", "GITHUB_REPOSITORY")


class StepFailed(Exception):
    """A step ran and failed; the message is safe for a public job log."""


class Runner:
    """Runs one external command. Its stdin and environment never reach the terminal or a record."""

    def run(self, command, *, stdin=None, env=None, timeout=WAIT_SECONDS + 60):
        command = [str(part) for part in command]
        try:
            return subprocess.run(command, input=stdin, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", env=env, timeout=timeout)
        except FileNotFoundError as error:
            raise InputError(f"{Path(command[0]).name} was not found") from error
        except OSError as error:
            raise InputError(f"{Path(command[0]).name} could not be started: "
                             f"{error.strerror or type(error).__name__}") from error
        except subprocess.TimeoutExpired as error:
            raise StepFailed(f"{Path(command[0]).name} did not finish within {timeout} s") from error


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


PROBE_WAIT = re.compile(r"sleep ([1-9][0-9]{0,2}); exec \S.*")


def probe_wait_note(path=None):
    """What a blocked denial shows when the cases file replaces the kit's probe commands.

    Kubernetes requires a conformant network plugin to filter a new pod from its first instant once the
    policy is handled, and the kit's own commands make their one attempt the instant the probe pod starts.
    On the reference cluster's kindnet the egress rules were not enforced for a probe at that instant, so
    the reference cases wait first, and a blocked denial then shows less. Any command other than the
    kit's default gets a note, and the wait is named only when it can be read; otherwise the note says
    the attempt may have waited."""
    try:
        commands = json.loads(Path(path or CASES).read_text(encoding="utf-8")).get("commands") or {}
        if not isinstance(commands, dict):
            raise ValueError("commands is not an object")
    except (OSError, ValueError, AttributeError):
        return ("The probe commands in the cases file could not be read when the evidence was written, so a "
                "probe may have waited after its pod started before its one connection attempt, and a denial "
                "may not show the policy enforced from a pod's first instant.")
    waits, unread = {}, []
    for kind in sorted(q.DEFAULT_COMMANDS):
        command = commands.get(kind, q.DEFAULT_COMMANDS[kind])
        if command == q.DEFAULT_COMMANDS[kind]:
            waits[kind] = 0
            continue
        match = (isinstance(command, list) and len(command) == 3 and command[:2] == ["sh", "-c"]
                 and isinstance(command[2], str) and PROBE_WAIT.fullmatch(command[2]))
        if match:
            waits[kind] = int(match.group(1))
        else:
            unread.append(kind)
    if not unread and not any(waits.values()):
        return ""
    if not unread and len(set(waits.values())) == 1:
        said = [f"Each probe waits {waits[min(waits)]} s after its pod starts before its one connection attempt"]
    else:
        said = [f"each {kind} probe waits {wait} s after its pod starts before its one connection attempt"
                if wait else f"each {kind} probe makes its one connection attempt the instant its pod starts"
                for kind, wait in waits.items()]
        said += [f"the {kind} probe command is not the kit's and may wait before its one connection attempt"
                 for kind in unread]
        said[0] = said[0][0].upper() + said[0][1:]
    return ("; ".join(said) + ". So a blocked denial shows that the policy is enforced for a pod after that wait, "
            "not from a pod's first instant as Kubernetes requires of a conformant network plugin.")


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
        return " ".join([name] + rest[:2])
    return " ".join([name] + [shown(part) for part in rest[:2]])


class Run:
    def __init__(self, args, runner, records, work):
        self.args, self.runner, self.records, self.work = args, runner, records, work
        self.run_id = args.run_id
        self.image = f"ghcr.io/{args.repository.lower()}@{args.release_digest}" if args.repository else \
            f"ghcr.io/<repository>@{args.release_digest}"
        self.cidr = self.signing_key = self.kid = None
        self.results = {}
        self.inconclusive = False

    # -- commands, shared by plan and run --------------------------------------------------------

    def kubectl(self, arguments, namespace=None):
        command = [self.args.kubectl, "--context", self.args.context]
        if namespace:
            command += ["--namespace", namespace]
        return command + list(arguments)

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

    def observe_command(self, pod):
        a = self.args
        command = self.kit("observe", "--drill", "replica-loss", "--context", a.context, "--kubectl", a.kubectl,
                           "--namespace", NAMESPACE, "--selector", SELECTOR, "--container", CONTAINER,
                           "--url", a.probe_url, "--replicas", str(REPLICAS), "--expect-digest", a.release_digest,
                           "--timeout-seconds", str(OBSERVE_TIMEOUT_SECONDS), "--run-id", self.run_id,
                           "--output-dir", self.records / "replica-loss")
        if a.allow_plain_http:
            command.append("--allow-plain-http")
        return command + ["--"] + self.kubectl(["delete", "pod", pod, "--wait=false"], NAMESPACE)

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
        return [display(self.kubectl(["get", "pods", "-l", SELECTOR, "-o", "json"], NAMESPACE))
                + "   # chooses one running gateway pod",
                "GREENGATEWAY_BEARER_TOKEN=<minted for this run> " + display(self.observe_command("<pod>"))]

    # -- running ----------------------------------------------------------------------------------

    def call(self, command, *, stdin=None, env=None, timeout=WAIT_SECONDS + 60, show=True, private=False,
             check=True):
        result = self.runner.run(command, stdin=stdin, env=env, timeout=timeout)
        if show and not private:
            for stream, text in ((sys.stdout, result.stdout), (sys.stderr, result.stderr)):
                if text:
                    stream.write(text if text.endswith("\n") else text + "\n")
        elif result.returncode and not private and result.stderr:
            sys.stderr.write(result.stderr[-2000:])
        if check and result.returncode:
            raise StepFailed(f"{described(command)} exited {result.returncode}")
        return result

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
            return json.loads((self.records / record).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}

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
                print("  a denial was not enforced: this CNI did not enforce the reference NetworkPolicies for the "
                      "probe pod by the time of its attempt (see the probe wait in the runbook)")

    def mint_token(self):
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT", "kid": self.kid}
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": "qualification-reference-drill", "iat": now,
                  "exp": now + TOKEN_SECONDS, "jti": f"{self.run_id}-{secrets.token_hex(8)}", "roles": [DRILL_ROLE]}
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

    def run_drill(self, drill):
        self.drill, self.steps, self.facts, self.sub_records, self.measured = drill, [], {}, [], {}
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
            print(f"reference {drill}: passed")
        else:
            failed = next((s["step"] for s in self.steps if s["status"] == "failed"), drill)
            print(f"reference {drill}: {verdict} at step {failed}: {'; '.join(reasons)}", file=sys.stderr)
        return {"status": "passed" if verdict == "passed" else "failed", "completed_at": q.iso(completed),
                "records": [f"{drill}.json"] + self.sub_records, "measured": self.measured}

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
            return json.loads(result.stdout) if result.returncode == 0 else {}
        except (InputError, StepFailed, json.JSONDecodeError):
            return {}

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
        primary = self.read_cluster(["get", "statefulset", "gg-ref-postgres-primary", "-o", "json"], DEPS)
        database = image_of(primary, "postgres")
        database = f"{database} primary and streaming standby, scripted promotion (reference)" if database else ""
        return {"platform": platform, "kubernetes_version": version, "cni": cni, "database_platform": database}

    def write_evidence(self):
        document = json.loads(TEMPLATE.read_text(encoding="utf-8"))
        kit = kit_revision()
        wait = probe_wait_note()
        document["environment"].update(label="reference", deployment_mode="cluster", replicas=REPLICAS,
                                       **self.cluster_facts())
        release = self.results.get("release", {}).get("status") == "passed"
        document["release"].update(source_revision=self.args.source_sha, image_index_digest=self.args.release_digest,
                                   provenance_record="release.json" if release else "")
        for name, parts in EVIDENCE_PARTS.items():
            drill = document["drills"][name]
            ran = [self.results[p] for p in parts if self.results.get(p, {}).get("status") in ("passed", "failed")]
            states = ", ".join(f"{p} {self.results.get(p, {}).get('status', 'not selected')}" for p in parts)
            notes = [f"Reference run (Part 1), not a production qualification: {states}."]
            if kit:
                notes.append(kit)
            if name == "network_policy" and self.cidr:
                notes.append(f"Runner ipBlock {self.cidr}, which also covers the cluster nodes' own addresses; "
                             "the runner path is proved only when replica-loss passed in this run.")
            if name == "network_policy" and ran and wait:
                notes.append(wait)
            if name == "replica_loss":
                notes.append(f"Probe {self.args.probe_url}" + (", plain HTTP to a non-loopback host allowed by "
                             "--allow-plain-http" if self.args.allow_plain_http else "") + ".")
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
                if "measured" in drill and status == "passed":
                    drill["measured"].update(ran[-1]["measured"])
        for name, drill in document["drills"].items():
            if name not in EVIDENCE_PARTS:
                drill["notes"] = "Not part of Part 1 of the reference run."
        q.write_record(self.records, "evidence.json", document)
        result = self.call(self.evidence_command(), check=False)
        if result.returncode:
            print("reference evidence: evidence.json failed its check", file=sys.stderr)
        return result.returncode == 0


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     epilog="See docs/deployment/qualification.md.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, required in (("plan", False), ("run", True)):
        command = commands.add_parser(name, help="print the ordered drills and commands" if name == "plan"
                                      else "run the selected Part 1 drills and write the evidence")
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
        command.add_argument("--drills", nargs="+", type=drill_name, default=list(PART1), metavar="DRILL",
                             help="drills to run (default: every Part 1 drill), run in the plan's order")
        command.add_argument("--run-id", type=q.run_id_argument, help="reuse a run ID (default: generated)")
        command.add_argument("--output-dir", help="record directory (default: artifacts/qualification/<run-id>)")
    return parser


def checked(args):
    """Refusals that need more than one argument; nothing has been contacted yet."""
    later = [drill for drill in args.drills if drill in LATER]
    if later:
        raise InputError("; ".join(f"{d} belongs to Part {LATER[d]} of the reference run, which is not built, "
                                   "so run refuses it" for d in later) + "; nothing was run")
    selected = [drill for drill in DRILLS if drill in args.drills]
    for drill, (needed, why) in SAME_RUN.items():
        if drill in selected and needed not in selected:
            raise InputError(f"{drill} needs {needed} in the same run: {why}")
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
                print(f"{index:2}. {drill}: Part {LATER[drill]}, not built; run refuses it (exit 2)")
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
