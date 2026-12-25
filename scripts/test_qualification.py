"""Offline regressions for the production qualification kit (scripts/qualification.py).

Nothing here needs a cluster: Kubernetes reads are faked, HTTP targets are
loopback servers in this process, and the shipped examples are checked as
files. The load-profile tests need Node; they skip without it locally and fail
without it in CI.
"""
import base64
import contextlib
import copy
import hashlib
import hmac
import importlib
import ipaddress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import urllib.parse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualification as q  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "docs/deployment/qualification"
BASE = [ROOT / "deploy/kubernetes/greengateway.example.yaml", ROOT / "deploy/kubernetes/network-policy.example.yaml"]
MANAGEMENT = ROOT / "deploy/kubernetes-management"
PINNED = re.search(r"greengateway:[0-9a-f]{40}@(sha256:[0-9a-f]{64})", BASE[0].read_text(encoding="utf-8")).group(1)
OTHER = "sha256:" + "1" * 64
TOKEN = "qualification-test-caller"
NO_PROXY = {"NO_PROXY": "*", "no_proxy": "*", "HTTP_PROXY": "", "HTTPS_PROXY": "", "http_proxy": "",
            "https_proxy": "", "ALL_PROXY": "", "all_proxy": ""}


def quietly(function, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*args, **kwargs)


def statuses(results):
    return {result["check"]: result["status"] for result in results}


def failed(results):
    return sorted(name for name, status in statuses(results).items() if status == "fail")


def objects(paths):
    found = q.manifest_objects([str(path) for path in paths])
    named = {}
    for item in found:
        named.setdefault(item["kind"], {})[item["metadata"]["name"]] = item
    return named


def check_objects(named, *, digest=PINNED, exposure="loopback"):
    return q.workload_checks(named["Deployment"]["greengateway"], named.get("Service", {}),
                             list(named.get("NetworkPolicy", {}).values()), named.get("ConfigMap", {}),
                             container_name="gateway", expected_digest=digest,
                             repository="ghcr.io/greenhat-security/greengateway", data_service="greengateway",
                             admin_exposure=exposure)


def management_objects():
    """The management overlay, merged the way its strategic merge patch merges."""
    named = objects(BASE + [MANAGEMENT / "access.yaml"])
    patch = q.manifest_objects([str(MANAGEMENT / "patch.yaml")])[0]
    patched = patch["spec"]["template"]["spec"]["containers"][0]
    container = named["Deployment"]["greengateway"]["spec"]["template"]["spec"]["containers"][0]
    for entry in patched["env"]:
        container["env"] = [e for e in container["env"] if e["name"] != entry["name"]] + [entry]
    container["ports"] += patched["ports"]
    return named


def fake_secret(kind):
    """Secret-shaped values built at test time; none appears literally in source."""
    random = secrets.token_urlsafe(24)
    if kind == "pem":
        return "-----BEGIN " + "EC PRIVATE KEY" + "-----\n" + random
    if kind == "jwt":
        part = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "x"}).encode()).decode().rstrip("=")
        return part + "." + part + "." + random
    if kind == "userinfo":
        return "https://" + "operator" + ":" + random + "@" + "gateway.example.test/path"
    if kind == "dsn":
        return "postgres" + "ql://" + "gateway.example.test/greengateway"
    if kind == "assignment":
        return "pass" + "word=" + random
    if kind == "bearer":
        return "Bear" + "er " + random
    if kind == "aws":
        return "AK" + "IA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))
    if kind == "entropy":
        while True:
            candidate = secrets.token_urlsafe(32).replace("-", "a").replace("_", "b")
            if any(c.isupper() for c in candidate) and any(c.islower() for c in candidate) and any(
                    c.isdigit() for c in candidate) and q.shannon_entropy(candidate) >= 4.2:
                return candidate
    raise ValueError(kind)


class SecretScanTests(unittest.TestCase):
    def test_every_secret_shape_is_found_without_echoing_it(self):
        for kind in ("pem", "jwt", "userinfo", "dsn", "assignment", "bearer", "aws", "entropy"):
            with self.subTest(kind=kind):
                value = fake_secret(kind)
                findings = q.secret_findings({"notes": [{"detail": value}]})
                self.assertTrue(findings)
                self.assertEqual(findings[0][0], "$.notes[0].detail")
                self.assertNotIn(value, json.dumps(findings))

    def test_secret_naming_keys_are_refused(self):
        for key in ("api_key", "accessToken", "database_dsn", "client-secret", "Authorization", "private_key"):
            with self.subTest(key=key):
                self.assertTrue(q.secret_findings({key: ""}))
        for key in ("keyring_label", "monkey", "bucket_label", "image_index_digest", "run_id"):
            with self.subTest(key=key):
                self.assertFalse(q.secret_findings({key: "value"}))

    def test_identifiers_records_carry_are_not_mistaken_for_secrets(self):
        record = {
            "digest": PINNED, "image": f"ghcr.io/greenhat-security/greengateway:{'a' * 40}@{PINNED}",
            "uuid": "1b4e28ba-2fa1-11d2-883f-0016d3cca427", "run": q.new_run_id("ggq-db-failover"),
            "at": q.iso(q.utc_now()), "path": "artifacts/qualification/ggq-upgrade-20261021t101500z-ab12cd/x.json",
            "alert": "GreenGatewayMonitoringConfigurationInvalid", "target": "greengateway.svc.cluster.local:8080",
            "notice": json.loads((KIT / "evidence-template.json").read_text(encoding="utf-8"))["notice"],
        }
        self.assertEqual(q.secret_findings(record), [])

    def test_a_record_with_a_secret_is_not_written(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(q.InputError):
                q.write_record(Path(directory), "x.json", {"detail": fake_secret("bearer")})
            self.assertEqual(list(Path(directory).iterdir()), [])


class DeployTests(unittest.TestCase):
    def test_the_shipped_base_example_passes_with_its_pinned_digest(self):
        results = check_objects(objects(BASE))
        self.assertEqual(failed(results), [])
        self.assertEqual(statuses(results)["seccomp_profile_set"], "pass")

    def test_a_missing_seccomp_profile_is_advisory(self):
        named = objects(BASE)
        container = named["Deployment"]["greengateway"]["spec"]["template"]["spec"]["containers"][0]
        del container["securityContext"]["seccompProfile"]
        results = check_objects(named)
        self.assertEqual(failed(results), [])
        self.assertEqual(statuses(results)["seccomp_profile_set"], "advisory")

    def test_the_management_overlay_passes_only_as_cluster_exposure(self):
        self.assertEqual(failed(check_objects(management_objects(), exposure="cluster")), [])
        self.assertEqual(statuses(check_objects(management_objects(), exposure="cluster"))[
            "management_ingress_restricted"], "pass")
        self.assertEqual(failed(check_objects(management_objects())), ["admin_listener_exposure_expected"])

    def test_identity_failures(self):
        self.assertEqual(failed(check_objects(objects(BASE), digest=OTHER)), ["image_digest_expected"])
        named = objects(BASE)
        container = named["Deployment"]["greengateway"]["spec"]["template"]["spec"]["containers"][0]
        container["image"] = container["image"].split("@")[0]
        self.assertEqual(failed(check_objects(named)), ["image_digest_expected", "image_pinned_by_digest"])

    def test_each_hardening_regression_fails_its_check(self):
        def container(named):
            return named["Deployment"]["greengateway"]["spec"]["template"]["spec"]["containers"][0]

        def pod(named):
            return named["Deployment"]["greengateway"]["spec"]["template"]["spec"]

        mutations = {
            "privilege_escalation_disabled": lambda n: container(n)["securityContext"].pop("allowPrivilegeEscalation"),
            "read_only_root_filesystem": lambda n: container(n)["securityContext"].update(
                readOnlyRootFilesystem=False),
            "runs_as_non_root": lambda n: container(n)["securityContext"].update(runAsUser=0),
            "capabilities_dropped": lambda n: container(n)["securityContext"]["capabilities"].update(add=["NET_RAW"]),
            "not_privileged": lambda n: container(n)["securityContext"].update(privileged=True),
            "service_account_token_not_mounted": lambda n: pod(n).pop("automountServiceAccountToken"),
            "host_namespaces_unused": lambda n: pod(n).update(hostNetwork=True),
            "no_host_path_volumes": lambda n: pod(n).update(volumes=[{"name": "h", "hostPath": {"path": "/"}}]),
            "readiness_probe": lambda n: container(n)["readinessProbe"]["httpGet"].update(path="/livez"),
        }
        for name, mutate in mutations.items():
            with self.subTest(check=name):
                named = objects(BASE)
                mutate(named)
                self.assertIn(name, failed(check_objects(named)))

    def test_the_admin_listener_must_be_provably_separate(self):
        named = objects(BASE)
        container = named["Deployment"]["greengateway"]["spec"]["template"]["spec"]["containers"][0]
        container["env"] = [e for e in container["env"] if e["name"] != "ADMIN_LISTEN_ADDR"]
        configmaps = named["ConfigMap"]
        # The envFrom Secret, which is never read, could set it: unknown, so refused.
        self.assertEqual(q.environment_value(container, "ADMIN_LISTEN_ADDR", configmaps)[0], "unknown")
        self.assertIn("admin_listener_separated", failed(check_objects(named)))
        # A ConfigMap value still loses to the Secret listed after it.
        configmaps["greengateway"]["data"]["ADMIN_LISTEN_ADDR"] = "127.0.0.1:9090"
        self.assertIn("admin_listener_separated", failed(check_objects(named)))
        container["envFrom"] = list(reversed(container["envFrom"]))
        self.assertEqual(q.environment_value(container, "ADMIN_LISTEN_ADDR", configmaps),
                         ("set", "127.0.0.1:9090"))
        self.assertEqual(failed(check_objects(named)), [])
        container["envFrom"] = [{"configMapRef": {"name": "greengateway"}}]
        configmaps["greengateway"]["data"].pop("ADMIN_LISTEN_ADDR")
        self.assertEqual(q.environment_value(container, "ADMIN_LISTEN_ADDR", configmaps), ("unset", None))
        container["env"].append({"name": "ADMIN_LISTEN_ADDR", "value": "127.0.0.1:9090"})
        self.assertEqual(q.environment_value(container, "ADMIN_LISTEN_ADDR", named["ConfigMap"]),
                         ("set", "127.0.0.1:9090"))
        self.assertEqual(q.listener_state("[::1]:9090"), ("loopback", 9090))
        self.assertEqual(q.listener_state("0.0.0.0:9090"), ("exposed", 9090))
        self.assertEqual(q.listener_state("localhost:9090")[0], "invalid")

    def test_service_and_policy_regressions(self):
        named = objects(BASE)
        named["Service"]["greengateway"]["spec"]["ports"].append({"name": "admin", "port": 9090,
                                                                  "targetPort": 9090})
        self.assertIn("data_service_excludes_admin_port", failed(check_objects(named)))
        named = objects(BASE)
        named["NetworkPolicy"]["allow-all"] = {"metadata": {"name": "allow-all"},
                                               "spec": {"podSelector": {}, "ingress": [{}]}}
        self.assertIn("network_policy_no_allow_all_rule", failed(check_objects(named)))
        named = objects(BASE)
        policy = named["NetworkPolicy"]["greengateway-boundary"]
        policy["spec"]["egress"].append({"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
                                         "ports": [{"protocol": "TCP", "port": 443}]})
        self.assertIn("network_policy_egress_destinations_named", failed(check_objects(named)))
        policy["spec"]["egress"][-1]["ports"] = [{"protocol": "UDP", "port": 53}]
        self.assertEqual(failed(check_objects(named)), [])
        named = objects(BASE)
        del named["NetworkPolicy"]
        self.assertEqual(failed(check_objects(named)), ["network_policy_egress", "network_policy_ingress"])

    def test_selectors(self):
        selector = {"matchLabels": {"tier": "edge"},
                    "matchExpressions": [{"key": "app", "operator": "In", "values": ["a", "b"]},
                                         {"key": "canary", "operator": "DoesNotExist"}]}
        self.assertTrue(q.selector_matches(selector, {"tier": "edge", "app": "b"}))
        self.assertFalse(q.selector_matches(selector, {"tier": "edge", "app": "b", "canary": "1"}))
        self.assertFalse(q.selector_matches(selector, {"tier": "edge", "app": "c"}))
        self.assertTrue(q.selector_matches({}, {"any": "thing"}))
        self.assertEqual(q.selector_argument(selector), "tier=edge,app in (a,b),!canary")
        with self.assertRaises(q.InputError):
            q.selector_argument({})

    def pods(self, count=2, digest=PINNED, image_id_prefix="ghcr.io/greenhat-security/greengateway@"):
        image = f"ghcr.io/greenhat-security/greengateway@{PINNED}"
        return [{"metadata": {"name": f"gw-{i}"}, "spec": {"containers": [{"name": "gateway", "image": image}]},
                 "status": {"conditions": [{"type": "Ready", "status": "True"}],
                            "containerStatuses": [{"name": "gateway", "imageID": image_id_prefix + digest,
                                                   "restartCount": 0}]}} for i in range(count)]

    def deployment(self, replicas=2):
        return {"metadata": {"generation": 3}, "spec": {"replicas": replicas},
                "status": {"observedGeneration": 3, "updatedReplicas": replicas, "readyReplicas": replicas,
                           "availableReplicas": replicas}}

    def rollout(self, pods, accepted=frozenset({PINNED}), deployment=None):
        return q.rollout_checks(deployment or self.deployment(), pods, container_name="gateway",
                                expected_digest=PINNED, accepted=set(accepted), min_replicas=2)

    def test_rollout_checks(self):
        self.assertEqual(failed(self.rollout(self.pods())), [])
        self.assertEqual(failed(self.rollout(self.pods(image_id_prefix="docker-pullable://ghcr.io/x@"))), [])
        mixed = self.pods()
        mixed[1]["status"]["containerStatuses"][0]["imageID"] = "sha256:" + "2" * 64
        self.assertEqual(failed(self.rollout(mixed)), ["pods_run_verified_digest"])
        self.assertEqual(failed(self.rollout(mixed, accepted={PINNED, "sha256:" + "2" * 64})), [])
        rewritten = self.pods()
        rewritten[0]["spec"]["containers"][0]["image"] = "mirror.example.test/greengateway:latest"
        self.assertEqual(failed(self.rollout(rewritten)), ["pod_specs_keep_digest"])
        stalled = self.deployment()
        stalled["status"]["readyReplicas"] = 1
        self.assertEqual(failed(self.rollout(self.pods(), deployment=stalled)), ["rollout_complete"])
        self.assertIn("replica_count", failed(self.rollout(self.pods(1), deployment=self.deployment(1))))

    def test_the_command_writes_a_record_offline(self):
        with tempfile.TemporaryDirectory() as directory:
            code = quietly(q.main, ["deploy", "--expected-digest", PINNED, "--output-dir", directory,
                                    *[arg for path in BASE for arg in ("--manifest", str(path))]])
            self.assertEqual(code, 0)
            record = json.loads((Path(directory) / "deploy.json").read_text(encoding="utf-8"))
            self.assertEqual((record["mode"], record["verdict"]), ("manifest", "passed"))
            code = quietly(q.main, ["deploy", "--expected-digest", PINNED, "--deployment", "absent",
                                    "--output-dir", directory, "--manifest", str(BASE[0])])
            self.assertEqual(code, 2)
            self.assertEqual(quietly(q.main, ["deploy", "--expected-digest", PINNED]), 2)


class FakeKubectl:
    def __init__(self, pods_sequence, apply_code=0):
        self.pods_sequence, self.apply_code, self.calls = list(pods_sequence), apply_code, []

    def run(self, args, namespace=None, stdin=None, check=True, quiet=False):
        self.calls.append((args[0], namespace))
        return types.SimpleNamespace(returncode=self.apply_code if args[0] == "apply" else 0, stdout="", stderr="")

    def json(self, args, namespace=None, quiet=False):
        if len(self.pods_sequence) > 1:
            return {"items": self.pods_sequence.pop(0)}
        return {"items": self.pods_sequence[0]}


def terminated(code, reason="Error"):
    return [{"status": {"containerStatuses": [{"state": {"terminated": {"exitCode": code, "reason": reason}}}]}}]


class NetpolTests(unittest.TestCase):
    def setUp(self):
        self.raw = json.loads((KIT / "netpol-cases.example.json").read_text(encoding="utf-8"))

    def test_the_example_plan_renders_safe_never_ready_probe_jobs(self):
        plan = q.load_cases(self.raw)
        jobs = [q.probe_job(plan, case, "ggq-test-run") for case in plan["cases"]]
        self.assertEqual(len({job["metadata"]["name"] for job in jobs}), len(jobs))
        for case, job in zip(plan["cases"], jobs):
            with self.subTest(case=case["name"]):
                self.assertRegex(job["metadata"]["name"], r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
                spec = job["spec"]["template"]["spec"]
                container = spec["containers"][0]
                self.assertEqual(container["readinessProbe"]["exec"]["command"], ["false"])
                self.assertIs(spec["automountServiceAccountToken"], False)
                self.assertIs(spec["securityContext"]["runAsNonRoot"], True)
                self.assertIs(container["securityContext"]["allowPrivilegeEscalation"], False)
                self.assertEqual(container["securityContext"]["capabilities"]["drop"], ["ALL"])
                self.assertEqual(spec["restartPolicy"], "Never")
                self.assertEqual(job["spec"]["backoffLimit"], 0)
                self.assertIsNotNone(q.image_digest(container["image"])[1])
                labels = job["spec"]["template"]["metadata"]["labels"]
                self.assertLessEqual(case["labels"].items(), labels.items())
                self.assertEqual(labels[q.RUN_LABEL], "ggq-test-run")
                self.assertIn(case["host"], container["command"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = q.main(["netpol", "--cases", str(KIT / "netpol-cases.example.json"), "--plan"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(output.getvalue())["items"]), len(plan["cases"]))

    def test_invalid_cases_are_refused(self):
        def mutated(change):
            raw = copy.deepcopy(self.raw)
            change(raw)
            return raw
        invalid = {
            "tag-only image": lambda r: r.update(probe_image="busybox:1.37.0"),
            "deny without attribution": lambda r: r["cases"][1].pop("control"),
            "deny with both": lambda r: r["cases"][1].update(unattributed_reason="x"),
            "control to another target": lambda r: r["cases"][6].update(control="ingress-from-controller"),
            "control that is a deny": lambda r: r["cases"][2].update(control="ingress-from-same-namespace"),
            "allow with control": lambda r: r["cases"][0].update(control="dns-from-gateway"),
            "no allow case": lambda r: r.update(cases=[c for c in r["cases"] if c["name"] == "egress-to-metadata"]),
            "unknown key": lambda r: r["cases"][0].update(expected="allow"),
            "reserved label": lambda r: r["cases"][0]["labels"].update({q.RUN_LABEL: "x"}),
            "host with scheme": lambda r: r["cases"][0].update(host="https://greengateway"),
            "bad port": lambda r: r["cases"][0].update(port=70000),
            "dns with port": lambda r: r["cases"][3].update(port=53),
            "duplicate name": lambda r: r["cases"].append(dict(r["cases"][0])),
            "command placeholder": lambda r: r.update(commands={"tcp": ["nc", "{target}"]}),
        }
        for name, change in invalid.items():
            with self.subTest(case=name):
                with self.assertRaises(q.InputError):
                    q.load_cases(mutated(change))

    def test_probe_outcomes(self):
        self.assertEqual(q.probe_outcome(terminated(0, "Completed"))[0], "connected")
        self.assertEqual(q.probe_outcome(terminated(1))[0], "blocked")
        for code, reason in ((127, "Error"), (137, "Error"), (1, "OOMKilled"), (2, "DeadlineExceeded")):
            with self.subTest(code=code, reason=reason):
                self.assertEqual(q.probe_outcome(terminated(code, reason))[0], "inconclusive")
        waiting = [{"status": {"containerStatuses": [{"state": {"waiting": {"reason": "ImagePullBackOff"}}}]}}]
        self.assertEqual(q.probe_outcome(waiting)[0], "inconclusive")
        running = [{"status": {"containerStatuses": [{"state": {"running": {}}}]}}]
        self.assertIsNone(q.probe_outcome(running)[0])

    def test_a_denial_counts_only_when_its_control_connected(self):
        plan = q.load_cases(self.raw)
        expected = {case["name"]: ("connected" if case["expect"] == "allow" else "blocked", "")
                    for case in plan["cases"]}
        results, unattributed, verdict = q.case_verdicts(plan, expected)
        self.assertEqual(verdict, "passed")
        self.assertEqual(unattributed, ["egress-to-metadata"])
        broken = dict(expected, **{"ingress-from-controller": ("blocked", "")})
        results, _, verdict = q.case_verdicts(plan, broken)
        by_name = {r["case"]: r["verdict"] for r in results}
        self.assertEqual(by_name["ingress-from-controller"], "fail")
        self.assertEqual(by_name["ingress-from-same-namespace"], "inconclusive")
        self.assertEqual(verdict, "failed")
        leaked = dict(expected, **{"egress-to-api-server": ("connected", "")})
        self.assertEqual(q.case_verdicts(plan, leaked)[2], "failed")
        unknown = dict(expected, **{"dns-from-gateway": ("inconclusive", "")})
        self.assertEqual(q.case_verdicts(plan, unknown)[2], "inconclusive")

    def test_run_probe_reads_the_pod_and_always_deletes_its_job(self):
        plan = q.load_cases(self.raw)
        case = plan["cases"][1]
        kubectl = FakeKubectl([[], [{"status": {"containerStatuses": [{"state": {"running": {}}}]}}],
                               terminated(1)])
        self.assertEqual(q.run_probe(kubectl, plan, case, "ggq-test", poll_seconds=0)[0], "blocked")
        self.assertEqual([call[0] for call in kubectl.calls], ["apply", "delete"])
        refused = FakeKubectl([[]], apply_code=1)
        self.assertEqual(quietly(q.run_probe, refused, plan, case, "ggq-test", poll_seconds=0)[0], "inconclusive")


class Target:
    """A loopback HTTP target: healthy until /__fault makes it answer 503 for a moment.

    As a fake Alertmanager it lists `alerts`, and raises the `armed` ones on the first listing for which
    `fire_when()` holds, as a rule would once its fault exists.
    """

    def __init__(self, healthy=True, down_seconds=1.0):
        self.healthy, self.down_seconds, self.down_until = healthy, down_seconds, 0.0
        self.faults, self.headers, self.alerts = 0, [], []
        self.armed, self.fire_when, self.listings = [], None, []
        target = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, status, body=b""):
                self.send_response(status)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/__fault":
                    target.faults += 1
                    target.down_until = time.monotonic() + target.down_seconds
                    return self.reply(200)
                target.record(parsed.path, self.headers)
                if parsed.path == "/api/v2/alerts":
                    query = urllib.parse.parse_qsl(parsed.query)
                    target.listings.append(dict(query))
                    if target.armed and target.fire_when and target.fire_when():
                        target.alerts += [dict({"startsAt": q.iso(q.utc_now())}, **alert) for alert in target.armed]
                        target.armed = []
                    matchers = [re.fullmatch(r'([^=]+)="(.*)"', value).groups() for key, value in query
                                if key == "filter"]
                    muted = [field for field, flag in (("silencedBy", "silenced"), ("inhibitedBy", "inhibited"))
                             if dict(query).get(flag) == "false"]
                    found = [a for a in target.alerts if all(a["labels"].get(k) == v for k, v in matchers)
                             and not any(a["status"].get(field) for field in muted)]
                    return self.reply(200, json.dumps(found).encode())
                ok = target.healthy and time.monotonic() >= target.down_until
                self.reply(200 if ok else 503, b"ok")

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["content-length"])))
                target.record(urllib.parse.urlsplit(self.path).path, self.headers)
                for alert in body:
                    target.alerts.append(dict(alert, status={"state": "active"},
                                              receivers=[{"name": "platform-critical"}]))
                self.reply(200)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def record(self, path, headers):
        self.headers.append(dict({key.lower(): value for key, value in headers.items()}, path=path))

    def requests(self, path):
        return [headers for headers in self.headers if headers["path"] == path]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def ready_pods(_self, args, namespace=None, quiet=False):
    return {"items": [{"metadata": {"name": f"gw-{i}"},
                       "status": {"conditions": [{"type": "Ready", "status": "True"}],
                                  "containerStatuses": [{"name": "gateway", "imageID": f"x@{PINNED}",
                                                         "restartCount": 0}]}} for i in range(2)]}


def observation(fault=10.0, bad=(11.0, 14.0), end=40.0, step=1.0):
    traffic, cluster, t = [], [], 0.0
    while t <= end:
        ok = not (bad[0] <= t <= bad[1])
        traffic.append({"t": t, "ok": ok, "status": 200 if ok else 503})
        cluster.append({"t": t + 0.5, "pods": 2, "ready": 2 if ok else 1, "restarts": 0, "digests": [PINNED],
                        "error": None})
        t += step
    return traffic, cluster


class ObserveTests(unittest.TestCase):
    def test_recovery_needs_a_stable_window_after_the_last_bad_sample(self):
        traffic, cluster = observation()
        args = dict(fault_t=10.0, ready_t=10.0, replicas=2, accepted={PINNED}, stable=10.0, expect_disruption=True)
        self.assertIsNone(q.recovery(traffic, cluster, now_t=20.0, **args))
        result = q.recovery(traffic, cluster, now_t=30.0, **args)
        self.assertEqual(result, {"first_unhealthy_t": 11.0, "recovered_t": 15.5})
        healthy_traffic, healthy_cluster = observation(bad=(-2, -1))
        self.assertIsNone(q.recovery(healthy_traffic, healthy_cluster, now_t=40.0, **args))
        args["expect_disruption"] = False
        self.assertEqual(q.recovery(healthy_traffic, healthy_cluster, now_t=40.0, **args)["recovered_t"], 10.0)
        # An upgrade is not recovered until every pod runs the new digest.
        args["accepted"] = {OTHER}
        self.assertIsNone(q.recovery(healthy_traffic, healthy_cluster, now_t=40.0, **args))

    def test_denials_after_a_fault_fail_the_drill(self):
        traffic, cluster = observation()
        traffic[12]["status"] = 401
        reasons = []
        facts = q.fault_facts(traffic, cluster, 10.0, {"first_unhealthy_t": 11.0, "recovered_t": 15.5},
                              q.utc_now(), 2, {PINNED}, reasons)
        self.assertEqual(facts["denials_after_fault"], 1)
        self.assertEqual(len(reasons), 1)
        self.assertEqual(facts["longest_traffic_outage_seconds"], 4.0)

    def run_observe(self, target, directory, *extra, fault=True):
        command = ["observe", "--drill", "replica-loss", "--namespace", "greengateway", "--url",
                   target.url + "/api/probe", "--interval", "0.1", "--cluster-interval", "0.1",
                   "--baseline-seconds", "1", "--stable-seconds", "1", "--timeout-seconds", "20",
                   "--request-timeout", "2", "--output-dir", directory, *extra]
        if fault:
            command += ["--", sys.executable, "-c",
                        f"import urllib.request; urllib.request.urlopen('{target.url}/__fault').read()"]
        with mock.patch.dict(os.environ, dict(NO_PROXY, GREENGATEWAY_BEARER_TOKEN=TOKEN)), \
                mock.patch.object(q.Kubectl, "json", ready_pods):
            return quietly(q.main, command)

    def test_an_observed_fault_measures_detection_and_recovery(self):
        target = Target()
        try:
            with tempfile.TemporaryDirectory() as directory:
                self.assertEqual(self.run_observe(target, directory, "--expect-disruption"), 0)
                text = (Path(directory) / "observe-replica-loss.json").read_text(encoding="utf-8")
                record = json.loads(text)
                self.assertNotIn(TOKEN, text)
                self.assertEqual(record["verdict"], "passed")
                self.assertEqual(record["fault_command_exit"], 0)
                self.assertGreaterEqual(record["rto_seconds"], 0.5)
                self.assertLess(record["rto_seconds"], 10)
                self.assertLess(record["detection_seconds"], 3)
                self.assertIn("503", record["phases"]["disruption"]["traffic"])
                self.assertEqual(set(record["phases"]["recovered"]["traffic"]), {"200"})
                sql = (Path(directory) / "audit-markers.sql").read_text(encoding="utf-8")
                self.assertIn(f"LIKE '{record['run_id']}-%'", sql)
                self.assertIn("payload_json->>'client_request_id'", sql)
                probes = target.requests("/api/probe")
                ids = [h["x-request-id"] for h in probes]
                self.assertTrue(all(re.fullmatch(re.escape(record["run_id"]) + r"-\d{6}", i) for i in ids))
                self.assertEqual({h["authorization"] for h in probes}, {f"Bearer {TOKEN}"})
                self.assertEqual(len(record["markers"]), len(ids))
        finally:
            target.close()

    def test_an_unhealthy_baseline_aborts_before_the_fault(self):
        target = Target(healthy=False)
        try:
            with tempfile.TemporaryDirectory() as directory:
                self.assertEqual(self.run_observe(target, directory), 1)
                record = json.loads((Path(directory) / "observe-replica-loss.json").read_text(encoding="utf-8"))
                self.assertEqual(record["verdict"], "aborted")
                self.assertIsNone(record["fault_at"])
                self.assertEqual(target.faults, 0)
        finally:
            target.close()

    def test_unsafe_targets_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            base = ["observe", "--drill", "x", "--namespace", "n", "--output-dir", directory, "--duration-seconds", "1"]
            cases = [
                (["--url", "http://gateway.internal/api"], {"GREENGATEWAY_BEARER_TOKEN": TOKEN}),
                (["--url", "https://" + "user" + "@gateway.example.test/api"], {"GREENGATEWAY_BEARER_TOKEN": TOKEN}),
                (["--url", "https://gateway.example.test/api", "--anonymous"], {"GREENGATEWAY_BEARER_TOKEN": TOKEN}),
                (["--url", "https://gateway.example.test/api"], {}),
                (["--url", "https://gateway.example.test/api", "--manual-fault"], {"GREENGATEWAY_BEARER_TOKEN": TOKEN}),
            ]
            for extra, environment in cases:
                with self.subTest(extra=extra):
                    with mock.patch.dict(os.environ, environment, clear=False):
                        if not environment:
                            os.environ.pop("GREENGATEWAY_BEARER_TOKEN", None)
                        self.assertEqual(quietly(q.main, base + extra), 2)


def marker(run_id, seq, at, ok=True):
    stamp = q.iso(at)
    return {"seq": seq, "sent_at": stamp, "acknowledged_at": stamp, "status": 200 if ok else 503,
            "error": None, "ok": ok}


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.start = q.parse_iso("2026-10-21T10:00:00.000Z", "start")
        self.run_id = "ggq-db-failover-20261021t100000z-abc123"
        markers = [marker(self.run_id, i, self.start + q.timedelta(seconds=i), ok=not 30 <= i < 40)
                   for i in range(1, 61)]
        self.observation = {"kind": "greengateway-qualification-observation", "run_id": self.run_id,
                            "drill": "db-failover", "fault_at": q.iso(self.start + q.timedelta(seconds=30)),
                            "recovered_at": q.iso(self.start + q.timedelta(seconds=40)), "resolution_seconds": 2,
                            "markers": markers}

    def lines(self, seqs):
        return [f"{self.run_id}-{seq:06d}" for seq in seqs]

    def test_lost_acknowledged_markers_set_the_recovery_point(self):
        result = q.reconcile(self.observation, self.lines(list(range(1, 27)) + list(range(40, 61))),
                             rpo_target=2)
        self.assertEqual(result["acknowledged_before_cutoff"], 29)
        self.assertEqual(result["missing_acknowledged"], 3)
        self.assertEqual(result["rpo_seconds"], 3.0)
        self.assertEqual(result["during_outage"], {"sent": 10, "recorded": 0, "missing": 10})
        self.assertEqual(result["after_recovery"]["missing"], 0)
        self.assertEqual(result["verdict"], "failed")
        clean = q.reconcile(self.observation, self.lines(range(1, 61)), rpo_target=0)
        self.assertEqual((clean["rpo_seconds"], clean["verdict"]), (0.0, "passed"))
        self.assertEqual(q.reconcile(self.observation, self.lines(range(1, 61)))["verdict"], "measured")

    def test_a_restore_past_its_target_is_reported(self):
        cutoff = self.start + q.timedelta(seconds=20, milliseconds=500)
        exact = q.reconcile(self.observation, self.lines(range(1, 21)), cutoff=cutoff, rpo_target=1)
        self.assertEqual((exact["restored_past_target"], exact["recovery_point_gap_seconds"]), (0, 0.5))
        self.assertEqual(exact["verdict"], "passed")
        past = q.reconcile(self.observation, self.lines(range(1, 25)), cutoff=cutoff, rpo_target=1)
        self.assertEqual((past["restored_past_target"], past["verdict"]), (4, "failed"))

    def test_pitr_judges_the_surviving_marker_gap_against_the_target(self):
        cutoff = self.start + q.timedelta(seconds=20, milliseconds=500)
        observation = dict(self.observation, drill="pitr-markers", fault_at=None)
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            observed, recorded = folder / "observation.json", folder / "recorded.txt"
            observed.write_text(json.dumps(observation), encoding="utf-8")
            recorded.write_text("\n".join(self.lines(range(1, 21))), encoding="utf-8")
            command = ["reconcile", "--observation", str(observed), "--recorded", str(recorded),
                       "--cutoff", q.iso(cutoff), "--rpo-target-seconds"]
            self.assertEqual(quietly(q.main, command + ["0.4"]), 1)
            result = json.loads((folder / "reconcile-pitr-markers.json").read_text(encoding="utf-8"))
            self.assertEqual((result["rpo_seconds"], result["recovery_point_gap_seconds"]), (0.0, 0.5))
            self.assertEqual(result["verdict"], "failed")
            self.assertEqual(quietly(q.main, command + ["0.5"]), 0)
        none_survived = q.reconcile(observation, [], cutoff=cutoff, rpo_target=60)
        self.assertIsNone(none_survived["recovery_point_gap_seconds"])
        self.assertEqual(none_survived["verdict"], "failed")

    def test_pitr_requires_successful_source_probes_on_both_sides_of_the_cutoff(self):
        cutoff = self.start + q.timedelta(seconds=20)
        for first, last, target_second in [(20, 22, 20), (18, 20, 20), (29, 39, 30)]:
            markers = self.observation["markers"][first - 1:last]
            target = self.start + q.timedelta(seconds=target_second)
            with self.subTest(first=first, last=last), self.assertRaisesRegex(q.InputError, "PITR --cutoff"):
                q.reconcile(dict(self.observation, markers=markers), [], cutoff=target, rpo_target=5)

    def test_pitr_treats_the_targets_millisecond_as_uncertain(self):
        for target_microseconds in (0, 125):
            cutoff = self.start + q.timedelta(seconds=20, microseconds=target_microseconds)
            with self.subTest(cutoff=cutoff):
                exact = q.reconcile(self.observation, self.lines(range(1, 20)), cutoff=cutoff, rpo_target=2)
                self.assertEqual(q.parse_iso(exact["cutoff"], "cutoff"), cutoff)
                self.assertEqual(exact["recovery_point_gap_seconds"], 1 + target_microseconds / 1_000_000)
                self.assertEqual(exact["verdict"], "passed")
                ambiguous = q.reconcile(self.observation, self.lines(range(1, 21)), cutoff=cutoff, rpo_target=2)
                self.assertEqual((ambiguous["restored_past_target"], ambiguous["verdict"]), (1, "failed"))

    def test_foreign_or_unsent_markers_are_refused(self):
        for lines in (["ggq-other-run-000001"], [f"{self.run_id}-000999"], ["DROP TABLE"]):
            with self.subTest(lines=lines):
                with self.assertRaises(q.InputError):
                    q.reconcile(self.observation, lines)
        without_fault = dict(self.observation, fault_at=None)
        with self.assertRaises(q.InputError):
            q.reconcile(without_fault, self.lines([1]))


class AlertTests(unittest.TestCase):
    def run_alert(self, target, directory, *extra):
        with mock.patch.dict(os.environ, dict(NO_PROXY, ALERTMANAGER_BEARER_TOKEN=TOKEN)):
            return quietly(q.main, ["alert", "--alertmanager-url", target.url, "--output-dir", directory,
                                    "--poll", "0.1", "--timeout-seconds", "5", *extra])

    def test_a_synthetic_alert_must_route_to_the_expected_receiver(self):
        target = Target()
        try:
            with tempfile.TemporaryDirectory() as directory:
                self.assertEqual(self.run_alert(target, directory, "--synthetic", "--expect-receiver",
                                                "platform-critical"), 0)
                text = (Path(directory) / "alert.json").read_text(encoding="utf-8")
                record = json.loads(text)
                self.assertNotIn(TOKEN, text)
                self.assertEqual(record["verdict"], "routed")
                self.assertEqual(record["alert"]["labels"]["alertname"], q.DRILL_ALERT)
                self.assertEqual(record["alert"]["receivers"], ["platform-critical"])
                self.assertIsNone(record["notified_at"])
                self.assertEqual({h["authorization"] for h in target.requests("/api/v2/alerts")},
                                 {f"Bearer {TOKEN}"})
                self.assertEqual(self.run_alert(target, directory, "--synthetic", "--expect-receiver",
                                                "security-page"), 1)
        finally:
            target.close()

    RULE = ("--expect", "GreenGatewayMetricsTargetDown", "--match-label", "instance=gateway-2")

    @staticmethod
    def rule_alert(**fields):
        return dict({"labels": {"alertname": "GreenGatewayMetricsTargetDown", "instance": "gateway-2"},
                     "status": {"state": "active"}, "receivers": [{"name": "platform-critical"}]}, **fields)

    @staticmethod
    def fault(marker):
        """A fault command whose only effect is the marker the fake Alertmanager fires its armed alert on."""
        return ("--", sys.executable, "-c", "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text('fault')",
                str(marker))

    def test_a_rule_alert_is_awaited_after_the_fault(self):
        target = Target()
        try:
            with tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "fault"
                self.assertEqual(self.run_alert(target, directory, *self.RULE, "--timeout-seconds", "0.5"), 1)
                # The rule fires only once the fault command has run.
                target.armed, target.fire_when = [self.rule_alert()], marker.exists
                self.assertEqual(self.run_alert(target, directory, *self.RULE, *self.fault(marker)), 0)
                record = json.loads((Path(directory) / "alert.json").read_text(encoding="utf-8"))
                self.assertEqual((record["mode"], record["fault_command_exit"], record["verdict"]),
                                 ("rule", 0, "routed"))
                self.assertGreaterEqual(record["rule_fired_after_seconds"], 0)
                self.assertLessEqual(record["inactive_checked_at"], record["fault_at"])
                # The pre-fault check counted silenced and inhibited alerts; the wait did not.
                rule_listings = target.listings[-2:]
                self.assertEqual([(listing["silenced"], listing["inhibited"]) for listing in rule_listings],
                                 [("true", "true"), ("false", "false")])
        finally:
            target.close()

    def test_an_alert_already_active_is_refused_before_the_fault(self):
        # Still active from an earlier incident or drill, possibly silenced while it was handled: this run's
        # fault cannot raise a new alert for that label set, so the old one would be reported as proof.
        for status in ({"state": "active"}, {"state": "suppressed", "silencedBy": ["handled"], "inhibitedBy": []}):
            for fault in (True, False):
                with self.subTest(status=status["state"], fault_command=fault):
                    target = Target()
                    try:
                        with tempfile.TemporaryDirectory() as directory:
                            marker = Path(directory) / "fault"
                            target.alerts.append(self.rule_alert(
                                startsAt=q.iso(q.utc_now() - q.timedelta(minutes=4)), status=status))
                            extra = self.fault(marker) if fault else ()
                            self.assertEqual(self.run_alert(target, directory, *self.RULE, *extra), 2)
                            self.assertFalse(marker.exists(), "the fault command must not run")
                            self.assertFalse((Path(directory) / "alert.json").exists())
                            self.assertEqual(len(target.listings), 1)
                    finally:
                        target.close()

    def test_a_rule_alert_that_started_before_the_drill_fails_it(self):
        # It surfaces only after the check, as an old alert does when its silence expires mid-drill, but its
        # own startsAt precedes the drill's reference time.
        stale = q.iso(q.utc_now() - q.timedelta(minutes=4))
        cases = (("with a fault command", stale, True,
                  "the alert was already active before the fault (startsAt precedes fault_at)"),
                 ("operator-made fault", stale, False,
                  "the alert was already active before the drill started (startsAt precedes inactive_checked_at)"),
                 ("no startsAt", None, True, "Alertmanager reported no readable startsAt"))
        for name, starts_at, fault, reason in cases:
            with self.subTest(name):
                target = Target()
                try:
                    with tempfile.TemporaryDirectory() as directory:
                        marker = Path(directory) / "fault"
                        target.armed = [self.rule_alert(startsAt=starts_at)]
                        target.fire_when = marker.exists if fault else (lambda: len(target.listings) > 1)
                        extra = self.fault(marker) if fault else ()
                        self.assertEqual(self.run_alert(target, directory, *self.RULE, *extra), 1)
                        record = json.loads((Path(directory) / "alert.json").read_text(encoding="utf-8"))
                        self.assertEqual((record["verdict"], record["reasons"]), ("failed", [reason]))
                        if fault and starts_at:
                            self.assertLess(record["rule_fired_after_seconds"], 0)
                finally:
                    target.close()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.template = json.loads((KIT / "evidence-template.json").read_text(encoding="utf-8"))

    def test_the_template_is_complete_and_claims_nothing(self):
        self.assertEqual(q.evidence_problems(self.template), [])
        self.assertEqual(set(self.template["drills"]), set(q.EVIDENCE_DRILLS))
        self.assertIs(self.template["sign_off"]["approved"], False)
        self.assertTrue(all(d["status"] == "not_run" for d in self.template["drills"].values()))
        self.assertEqual(quietly(q.main, ["evidence", str(KIT / "evidence-template.json")]), 0)

    def test_unsupported_claims_are_refused(self):
        document = copy.deepcopy(self.template)
        drill = document["drills"]["database_failover"]
        drill.update(status="passed", completed_at="2026-10-21T10:00:00Z", records=["observe-db-failover.json"])
        self.assertTrue(any("passed without" in p for p in q.evidence_problems(document)))
        drill["measured"] = {key: 1 for key in drill["measured"]}
        self.assertEqual(q.evidence_problems(document), [])
        drill["records"] = ["/etc/observe.json"]
        self.assertTrue(q.evidence_problems(document))
        drill["records"] = ["../observe.json"]
        self.assertTrue(q.evidence_problems(document))
        drill["records"] = ["observe-db-failover.json"]
        document["sign_off"]["approved"] = True
        problems = q.evidence_problems(document)
        self.assertTrue(any("not passed or waived" in p for p in problems))
        self.assertTrue(any("image_index_digest" in p for p in problems))
        document["drills"]["upgrade"]["status"] = "waived"
        self.assertTrue(any("waiver needs notes" in p for p in q.evidence_problems(document)))

    def test_listed_records_are_scanned_too(self):
        document = copy.deepcopy(self.template)
        drill = document["drills"]["network_policy"]
        drill.update(status="failed", completed_at="2026-10-21T10:00:00Z", records=["netpol.json"])
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence.json"
            evidence.write_text(json.dumps(document), encoding="utf-8")
            self.assertEqual(quietly(q.main, ["evidence", str(evidence), "--records-dir", directory]), 1)
            (Path(directory) / "netpol.json").write_text(json.dumps({"verdict": "failed"}), encoding="utf-8")
            self.assertEqual(quietly(q.main, ["evidence", str(evidence), "--records-dir", directory]), 0)
            (Path(directory) / "netpol.json").write_text(json.dumps({"note": fake_secret("dsn")}), encoding="utf-8")
            self.assertEqual(quietly(q.main, ["evidence", str(evidence), "--records-dir", directory]), 1)


NODE = shutil.which("node")


@unittest.skipIf(NODE is None and not os.environ.get("CI"), "Node is not installed")
class LoadProfileTests(unittest.TestCase):
    def node(self, *args, environment=None):
        if NODE is None:
            self.fail("Node is required in CI")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GREENGATEWAY_")}
        env.update(NO_PROXY, **(environment or {}))
        return subprocess.run([NODE, *args], cwd=ROOT, capture_output=True, text=True, timeout=120, env=env)

    def test_the_scripts_parse_and_the_example_profile_is_valid(self):
        for script in ("run-load-suite.mjs", "proxy-load.mjs"):
            self.assertEqual(self.node("--check", f"scripts/{script}").returncode, 0)
        result = self.node("scripts/run-load-suite.mjs", "--profile",
                           "docs/deployment/qualification/load-profile.example.json", "--validate-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no traffic sent", result.stdout)

    def test_invalid_profiles_and_targets_are_refused(self):
        example = json.loads((KIT / "load-profile.example.json").read_text(encoding="utf-8"))
        invalid = {
            "no slo anywhere": lambda p: p.update(scenarios=[
                {k: v for k, v in s.items() if k not in ("slo", "observe_only")} | {"observe_only": True}
                for s in p["scenarios"]]),
            "unknown key": lambda p: p.update(base_url="https://gateway.example.test"),
            "slo on observe_only": lambda p: p["scenarios"][2].update(slo={"p99_ms": 1, "max_error_rate": 0}),
            "fragment": lambda p: p.update(path="/a#b"),
            "no tail target": lambda p: p["scenarios"][0].update(slo={"max_error_rate": 0}),
            "both sizes": lambda p: p["scenarios"][0].update(requests=10),
        }
        with tempfile.TemporaryDirectory() as directory:
            for name, change in invalid.items():
                with self.subTest(profile=name):
                    profile = copy.deepcopy(example)
                    change(profile)
                    path = Path(directory) / "profile.json"
                    path.write_text(json.dumps(profile), encoding="utf-8")
                    self.assertEqual(self.node("scripts/run-load-suite.mjs", "--profile", str(path),
                                               "--validate-only").returncode, 2)
            profile = str(KIT / "load-profile.example.json")
            refused = [
                {},
                {"GREENGATEWAY_BASE_URL": "https://gateway.example.test"},
                {"GREENGATEWAY_BASE_URL": "http://gateway.internal:8080", "GREENGATEWAY_BEARER_TOKEN": TOKEN},
                {"GREENGATEWAY_BASE_URL": "https://" + "u" + ":" + "p" + "@gateway.example.test", "GREENGATEWAY_BEARER_TOKEN": TOKEN},
            ]
            for environment in refused:
                with self.subTest(environment=sorted(environment)):
                    self.assertEqual(self.node("scripts/run-load-suite.mjs", "--profile", profile,
                                               environment=environment).returncode, 2)
        self.assertNotEqual(self.node("scripts/proxy-load.mjs", "--exact-path", "--scenario", "mixed").returncode, 0)

    def test_a_profile_run_judges_each_scenario_against_its_slo(self):
        target = Target()
        profile = {"schema_version": 1, "label": "loopback-check", "path": "/api/read?page=1",
                   "warmup": {"concurrency": 2, "requests": 5},
                   "scenarios": [
                       {"name": "met", "concurrency": 2, "requests": 40, "slo": {"p99_ms": 5000, "max_error_rate": 0}},
                       {"name": "missed", "concurrency": 2, "requests": 10,
                        "slo": {"p95_ms": 0.0001, "max_error_rate": 0}},
                       {"name": "ramp", "concurrency": 4, "requests": 20, "observe_only": True}]}
        try:
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "profile.json"
                path.write_text(json.dumps(profile), encoding="utf-8")
                result = self.node("scripts/run-load-suite.mjs", "--profile", str(path), "--output-dir",
                                   str(Path(directory) / "out"),
                                   environment={"GREENGATEWAY_BASE_URL": target.url,
                                                "GREENGATEWAY_BEARER_TOKEN": TOKEN})
                self.assertEqual(result.returncode, 1, result.stderr)
                text = (Path(directory) / "out/slo-summary.json").read_text(encoding="utf-8")
                summary = json.loads(text)
                self.assertNotIn(TOKEN, text)
                self.assertNotIn("127.0.0.1", text)
                self.assertEqual({s["name"]: s["verdict"] for s in summary["scenarios"]},
                                 {"met": "passed", "missed": "failed", "ramp": "observed"})
                self.assertEqual((summary["slo_scenarios_passed"], summary["slo_scenarios_total"]), (1, 2))
                self.assertEqual(summary["request"], {"path": "/api/read", "has_query": True, "method": "GET",
                                                      "body_bytes": 0, "expected_statuses": ["200"],
                                                      "timeout_ms": 5000})
                self.assertEqual(q.secret_findings(summary), [])
                self.assertEqual({h["authorization"] for h in target.requests("/api/read")},
                                 {f"Bearer {TOKEN}"})
        finally:
            target.close()


REFERENCE = ROOT / "deploy/qualification-reference"
REFERENCE_KIT = KIT / "reference"
REFERENCE_KIND_CONFIG = REFERENCE_KIT / "kind-config.yaml"
REFERENCE_BANNER = "# REFERENCE ONLY - NOT HA, NOT FOR PRODUCTION"
REFERENCE_NAMESPACES = {"gg-ref": "restricted", "gg-ref-deps": "baseline", "gg-ref-monitoring": "restricted"}
GATEWAY_REPOSITORY = "ghcr.io/greenhat-security/greengateway"
API_SERVER = "kubernetes.default.svc.cluster.local"
POD_TEMPLATE_KINDS = ("Deployment", "StatefulSet", "Job")
# The Pod Security Standards' baseline capability list and restricted volume types.
BASELINE_CAPABILITIES = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
                         "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
RESTRICTED_VOLUMES = {"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim",
                      "projected", "secret"}


def reference_files():
    return sorted(REFERENCE.glob("*.yaml"))


def reference_documents(typed=True):
    """Every object of the overlay; `typed` reads scalars the way Kubernetes does, else as written."""
    if typed:
        return q.manifest_objects([str(path) for path in reference_files()])
    return [document for path in reference_files() for document in q.load_documents(str(path), str(path))]


def failover_check_job():
    """The Job of the db-failover drill's check Job file, which holds the Job's egress NetworkPolicy first."""
    return next(item for item in q.manifest_objects([str(REFERENCE / "db-failover/40-migrate-check.yaml")])
                if item["kind"] == "Job")


def pod_templates(documents):
    """(object, pod spec) for every workload of the overlay."""
    return [(item, item["spec"]["template"]["spec"]) for item in documents if item["kind"] in POD_TEMPLATE_KINDS]


def all_containers(pod):
    return list(pod.get("initContainers") or []) + list(pod.get("containers") or [])


def pod_security_problems(pod, level):
    """What the Pod Security Standards at `level` (baseline or restricted) refuse in one typed pod spec."""
    problems = []
    context = pod.get("securityContext") or {}
    if any(pod.get(key) for key in ("hostNetwork", "hostPID", "hostIPC")):
        problems.append("a host namespace")
    if context.get("sysctls"):
        problems.append("sysctls")
    if context.get("runAsUser") == 0 and level == "restricted":
        problems.append("pod runAsUser 0")
    for volume in pod.get("volumes") or []:
        kinds = set(volume) - {"name"}
        if "hostPath" in kinds or (level == "restricted" and not kinds <= RESTRICTED_VOLUMES):
            problems.append(f"volume {volume['name']} of type {', '.join(sorted(kinds))}")
    for container in all_containers(pod):
        name = container.get("name")
        own = container.get("securityContext") or {}
        capabilities = own.get("capabilities") or {}
        added = set(capabilities.get("add") or [])
        seccomp = (own.get("seccompProfile") or context.get("seccompProfile") or {}).get("type")
        if own.get("privileged"):
            problems.append(f"{name}: privileged")
        if any(port.get("hostPort") for port in container.get("ports") or []):
            problems.append(f"{name}: hostPort")
        if added - BASELINE_CAPABILITIES:
            problems.append(f"{name}: adds {', '.join(sorted(added - BASELINE_CAPABILITIES))}")
        if own.get("procMount", "Default") != "Default" or seccomp == "Unconfined":
            problems.append(f"{name}: procMount or seccomp unconfined")
        if (own.get("windowsOptions") or {}).get("hostProcess") or own.get("seLinuxOptions"):
            problems.append(f"{name}: host process or SELinux options")
        if level != "restricted":
            continue
        if own.get("allowPrivilegeEscalation") is not False:
            problems.append(f"{name}: allowPrivilegeEscalation is not false")
        if "ALL" not in (capabilities.get("drop") or []) or added - {"NET_BIND_SERVICE"}:
            problems.append(f"{name}: capabilities are not dropped")
        if seccomp not in ("RuntimeDefault", "Localhost"):
            problems.append(f"{name}: no RuntimeDefault seccomp profile")
        if own.get("runAsNonRoot", context.get("runAsNonRoot")) is not True:
            problems.append(f"{name}: runAsNonRoot is not true")
        if own.get("runAsUser") == 0:
            problems.append(f"{name}: runAsUser 0")
    return problems


def carries_secret(volume):
    return "secret" in volume or any("secret" in source for source in (volume.get("projected") or {}).get(
        "sources") or [])


def service_host(service):
    return f"{service['metadata']['name']}.{service['metadata']['namespace']}.svc.cluster.local"


class ReferencePolicyModel:
    """A static reading of the overlay's NetworkPolicies, to check the reference cases against.

    It answers whether a pod with given labels in a given namespace may open a
    connection to a host and port, the way a NetworkPolicy implementation
    would: a pod no policy selects for a direction is unrestricted in it, and
    a selected pod admits only what some rule's peers and ports allow. Only the
    peers the overlay uses are modelled; an ipBlock never matches a pod, and
    the API server is no pod, so only an ipBlock could admit it.
    """

    def __init__(self, documents):
        self.namespaces = {item["metadata"]["name"]: {**(item["metadata"].get("labels") or {}),
                                                      "kubernetes.io/metadata.name": item["metadata"]["name"]}
                           for item in documents if item["kind"] == "Namespace"}
        self.namespaces["kube-system"] = {"kubernetes.io/metadata.name": "kube-system"}
        self.policies = [item for item in documents if item["kind"] == "NetworkPolicy"]
        self.services = {service_host(item): item for item in documents if item["kind"] == "Service"}
        self.pods = [(item["metadata"]["namespace"], item["spec"]["template"]["metadata"]["labels"], spec)
                     for item, spec in pod_templates(documents)]

    def target(self, case):
        """(namespace, labels, container port) of the pod a case reaches, or None for no pod."""
        if case["kind"] == "dns":
            return "kube-system", {"k8s-app": "kube-dns"}, "53"
        service = self.services.get(case["host"])
        if service is None:
            return None
        namespace = service["metadata"]["namespace"]
        ports = [port for port in service["spec"]["ports"] if port["port"] == str(case["port"])]
        pods = [(labels, spec) for scope, labels, spec in self.pods
                if scope == namespace and q.selector_matches({"matchLabels": service["spec"]["selector"]}, labels)]
        if len(ports) != 1 or len(pods) != 1:
            raise AssertionError(f"{case['name']}: {case['host']}:{case['port']} is not one port of one workload")
        target_port = ports[0].get("targetPort", ports[0]["port"])
        names = {port.get("name"): port["containerPort"]
                 for container in pods[0][1]["containers"] for port in container.get("ports", [])}
        return namespace, pods[0][0], names.get(target_port, target_port)

    def peer_matches(self, peer, policy_namespace, namespace, labels):
        if "ipBlock" in peer:
            return False
        namespaces = ({name for name, found in self.namespaces.items()
                       if q.selector_matches(peer["namespaceSelector"], found)}
                      if "namespaceSelector" in peer else {policy_namespace})
        return namespace in namespaces and q.selector_matches(peer.get("podSelector", {}), labels)

    def admitted(self, direction, namespace, labels, peer, port):
        """Whether the pod (namespace, labels) admits `peer` (namespace, labels or None) on `port`."""
        selecting = [policy for policy in self.policies if policy["metadata"]["namespace"] == namespace
                     and q.selector_matches(policy["spec"]["podSelector"], labels)
                     and direction in policy["spec"]["policyTypes"]]
        if not selecting:
            return True
        rules = [(policy, rule) for policy in selecting
                 for rule in policy["spec"].get("ingress" if direction == "Ingress" else "egress") or []]
        for policy, rule in rules:
            ports = [entry["port"] for entry in rule.get("ports") or []]
            if ports and port not in ports:
                continue
            peers = rule.get("from" if direction == "Ingress" else "to") or []
            if peer is not None and any(self.peer_matches(entry, policy["metadata"]["namespace"], *peer)
                                        for entry in peers):
                return True
        return False

    def connects(self, case):
        source = (case["namespace"], case["labels"])
        target = self.target(case)
        if target is None:
            if case["host"] != API_SERVER:
                raise AssertionError(f"{case['name']}: {case['host']} is not a Service of the overlay")
            return self.admitted("Egress", *source, None, str(case["port"]))
        namespace, labels, port = target
        return (self.admitted("Egress", *source, (namespace, labels), port)
                and self.admitted("Ingress", namespace, labels, source, port))


class ReferenceOverlayTests(unittest.TestCase):
    """The reference overlay under deploy/qualification-reference, checked as files (#389 Parts 1 and 2)."""

    def setUp(self):
        self.named = objects(reference_files())
        self.gateway = self.named["Deployment"]["greengateway"]
        self.container = self.gateway["spec"]["template"]["spec"]["containers"][0]
        self.digest = q.image_digest(self.container["image"])[1]

    def test_the_reference_overlay_passes_the_static_deploy_checks(self):
        results = q.workload_checks(self.gateway, self.named["Service"], list(self.named["NetworkPolicy"].values()),
                                    self.named["ConfigMap"], container_name="gateway", expected_digest=self.digest,
                                    repository=GATEWAY_REPOSITORY, data_service="greengateway",
                                    admin_exposure="cluster")
        self.assertEqual(failed(results), [])
        # The data path is a NodePort the kind configuration maps to loopback,
        # which the checks note but do not fail.
        self.assertEqual(sorted(name for name, status in statuses(results).items() if status == "advisory"),
                         ["data_service_cluster_internal"])
        self.assertGreaterEqual(self.gateway["spec"]["replicas"], 2)
        configmaps = self.named["ConfigMap"]
        expected = {"STATE_BACKEND": "postgres", "DEPLOYMENT_ID": "qualification-reference",
                    "DATABASE_TLS_MODE": "verify", "ADMIN_LISTEN_ADDR": "0.0.0.0:9090"}
        for name, value in expected.items():
            with self.subTest(name=name):
                self.assertEqual(q.environment_value(self.container, name, configmaps), ("set", value))
        # D11(a): the private-address guard stays on; the policy admits the Service range instead.
        self.assertIn(q.environment_value(self.container, "EGRESS_DENY_PRIVATE_IPS", configmaps),
                      [("set", True), ("set", "true")])

    def test_every_reference_image_is_pinned_by_digest(self):
        supply_chain = importlib.import_module("check-supply-chain")
        self.assertEqual([problem for problem in supply_chain.check(ROOT) if "qualification-reference" in problem],
                         [])
        reviewed = {
            "postgres": "postgres:16@sha256:f1c3376c26f2609ab9f29f71f824103fe2fcd8ee0346485cb6122a4f93df6f94",
            "nginx": "nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10",
            "busybox": json.loads((KIT / "netpol-cases.example.json").read_text(encoding="utf-8"))["probe_image"],
            # Part 3's monitoring stack (40-monitoring.yaml), recorded in dependency-controls.md.
            **MONITORING_IMAGES,
        }
        gateway_images = set()
        for item, pod in pod_templates(reference_documents()):
            for container in all_containers(pod):
                with self.subTest(workload=item["metadata"]["name"], container=container["name"]):
                    repository, digest = q.image_digest(container["image"])
                    self.assertIsNotNone(digest)
                    if repository == GATEWAY_REPOSITORY:
                        gateway_images.add(container["image"])
                    else:
                        self.assertIn(container["image"], reviewed.values())
        # Every gateway container, serving or one-shot, runs the one release the driver substitutes.
        self.assertEqual(gateway_images, {self.container["image"]})

    def test_every_overlay_file_carries_the_reference_only_banner(self):
        files = sorted(path for path in REFERENCE.rglob("*") if path.is_file()) + [REFERENCE_KIND_CONFIG]
        self.assertGreater(len(files), 5)
        for path in files:
            with self.subTest(path=path.name):
                self.assertEqual(path.read_text(encoding="utf-8").splitlines()[0], REFERENCE_BANNER)
        self.assertEqual({path.suffix for path in REFERENCE.rglob("*") if path.is_file()}, {".yaml"})

    def test_every_pod_meets_its_namespace_pod_security_profile(self):
        documents = reference_documents()
        namespaces = {item["metadata"]["name"]: item["metadata"]["labels"] for item in documents
                      if item["kind"] == "Namespace"}
        self.assertEqual({name: labels.get("pod-security.kubernetes.io/enforce") for name, labels in namespaces.items()},
                         REFERENCE_NAMESPACES)
        for item in documents:
            if item["kind"] != "Namespace":
                with self.subTest(object=f"{item['kind']}/{item['metadata']['name']}"):
                    self.assertIn(item["metadata"].get("namespace"), REFERENCE_NAMESPACES)
        workloads = pod_templates(documents)
        self.assertTrue(workloads)
        for item, pod in workloads:
            with self.subTest(workload=f"{item['kind']}/{item['metadata']['name']}"):
                self.assertEqual(pod_security_problems(pod, REFERENCE_NAMESPACES[item["metadata"]["namespace"]]), [])
                self.assertIs(pod.get("automountServiceAccountToken"), False)
                for container in all_containers(pod):
                    self.assertIn("limits", container.get("resources") or {})
        # The checker itself refuses what restricted forbids.
        root = copy.deepcopy(self.gateway["spec"]["template"]["spec"])
        root["containers"][0]["securityContext"]["runAsNonRoot"] = False
        root["volumes"].append({"name": "host", "hostPath": {"path": "/"}})
        self.assertEqual(len(pod_security_problems(root, "restricted")), 2)
        self.assertEqual(len(pod_security_problems(root, "baseline")), 1)

    def test_the_overlay_has_verified_tls_keyring_and_0400_secrets(self):
        configmaps = self.named["ConfigMap"]
        documents = reference_documents()
        gateways = [(item, pod) for item, pod in pod_templates(documents)
                    if any(q.image_digest(c["image"])[0] == GATEWAY_REPOSITORY for c in pod["containers"])]
        self.assertEqual(sorted(f"{item['kind']}/{item['metadata']['name']}" for item, _ in gateways),
                         ["Deployment/greengateway", "Job/greengateway-import", "Job/greengateway-migrate"])
        for item, pod in gateways:
            container = pod["containers"][0]
            env = {name: q.environment_value(container, name, configmaps)[1]
                   for name in ("DATABASE_TLS_MODE", "DATABASE_TLS_CA_FILE", "DATABASE_URL_FILE",
                                "CONNECTION_SECRETS_ROOT", "RATE_LIMIT_KEYRING", "STATE_BACKEND")}
            with self.subTest(workload=item["metadata"]["name"]):
                self.assertEqual((env["DATABASE_TLS_MODE"], env["STATE_BACKEND"]), ("verify", "postgres"))
                keyring = json.loads(env["RATE_LIMIT_KEYRING"])
                self.assertEqual([entry["role"] for entry in keyring], ["primary"])
                self.assertEqual((pod["securityContext"]["runAsUser"], pod["securityContext"]["fsGroup"]),
                                 (10001, 10001))
                # The gateway refuses group-readable and symlinked credential files, and
                # a Secret volume is both once fsGroup applies; an init container stages
                # private copies in memory, and the gateway reads only those.
                mounts = {mount["mountPath"]: mount["name"] for mount in container["volumeMounts"]}
                volumes = {volume["name"]: volume for volume in pod["volumes"]}
                staged = [path for path, name in mounts.items() if volumes[name].get("emptyDir", {}).get("medium")
                          == "Memory"]
                self.assertEqual(len(staged), 1)
                for name in ("DATABASE_TLS_CA_FILE", "DATABASE_URL_FILE", "CONNECTION_SECRETS_ROOT"):
                    self.assertTrue(env[name].startswith(staged[0] + "/"), name)
                self.assertFalse([name for name in mounts.values() if carries_secret(volumes[name])])
                stage = pod["initContainers"][0]["command"][-1]
                self.assertIn("chmod 0400", stage)
                self.assertIn("chmod 0700", stage)
        for document in reference_documents(typed=False):
            if document["kind"] not in POD_TEMPLATE_KINDS:
                continue
            for volume in document["spec"]["template"]["spec"].get("volumes") or []:
                if carries_secret(volume):
                    with self.subTest(workload=document["metadata"]["name"], volume=volume["name"]):
                        self.assertEqual((volume.get("secret") or volume.get("projected"))["defaultMode"], "0400")
        # PostgreSQL serves TLS only, and every client verifies it.
        hba = self.named["ConfigMap"]["gg-ref-postgres-hba"]["data"]["pg_hba.conf"]
        entries = [line.split()[0] for line in hba.splitlines() if line.strip() and not line.startswith("#")]
        self.assertEqual(set(entries), {"local", "hostssl"})
        for name in ("gg-ref-postgres-primary", "gg-ref-postgres-standby"):
            pod = self.named["StatefulSet"][name]["spec"]["template"]["spec"]
            command = pod["containers"][0]["args"]
            for setting in ("ssl=on", "max_connections=100", "wal_level=replica", "archive_mode=on",
                            "archive_timeout=30s", "hba_file=/etc/postgresql/hba/pg_hba.conf"):
                with self.subTest(server=name, setting=setting):
                    self.assertIn(setting, command)
        for item, pod in pod_templates(documents):
            for container in all_containers(pod):
                if container["image"].startswith("postgres:") and (container.get("args") or [""])[0] != "postgres":
                    with self.subTest(client=f"{item['metadata']['name']}/{container['name']}"):
                        env = {entry["name"]: entry.get("value") for entry in container.get("env") or []}
                        self.assertEqual(env.get("PGSSLMODE"), "verify-full")

    def test_the_runner_ingress_rule_is_an_ipblock_not_any_source(self):
        blocks = []
        for policy in self.named["NetworkPolicy"].values():
            for rule in policy["spec"].get("ingress") or []:
                self.assertTrue(rule.get("from"), policy["metadata"]["name"])
                for peer in rule["from"]:
                    if "ipBlock" in peer:
                        blocks.append((policy["metadata"]["name"], peer, rule))
        self.assertEqual(len(blocks), 1)
        name, peer, rule = blocks[0]
        self.assertEqual(name, "greengateway-runner-ingress")
        self.assertEqual(len(rule["from"]), 1)
        network = ipaddress.ip_network(peer["ipBlock"]["cidr"])
        self.assertTrue(network.is_private)
        self.assertGreaterEqual(network.prefixlen, 8)
        self.assertEqual([entry["port"] for entry in rule["ports"]], [8080])
        service = self.named["Service"]["greengateway"]["spec"]
        self.assertEqual((service["type"], service["externalTrafficPolicy"]), ("NodePort", "Local"))
        self.assertEqual([(port["port"], port["targetPort"]) for port in service["ports"]], [(8080, "http")])
        # Changed on purpose for Part 2: the pitr drill's scratch gateway has the second loopback mapping, and
        # the upgrade drill's the third.
        scratch = objects([REFERENCE / "pitr/53-gateway.yaml"])["Service"]["greengateway"]["spec"]
        upgrade = objects([REFERENCE / "upgrade/31-gateway.yaml"])["Service"]["greengateway"]["spec"]
        for drill in (scratch, upgrade):
            self.assertEqual((drill["type"], drill["externalTrafficPolicy"]), ("NodePort", "Local"))
        kind = q.load_documents(str(REFERENCE_KIND_CONFIG), "kind config")[0]
        mappings = [mapping for node in kind["nodes"] for mapping in node.get("extraPortMappings") or []]
        self.assertEqual([(m["containerPort"], m["hostPort"], m["listenAddress"]) for m in mappings],
                         [(str(port), str(port), "127.0.0.1") for port in (service["ports"][0]["nodePort"],
                                                                         scratch["ports"][0]["nodePort"],
                                                                         upgrade["ports"][0]["nodePort"])])
        qr = importlib.import_module("qualification_reference")
        self.assertEqual(urllib.parse.urlsplit(qr.RESTORE_URL).port, scratch["ports"][0]["nodePort"])
        self.assertEqual(urllib.parse.urlsplit(qr.UPGRADE_URL).port, upgrade["ports"][0]["nodePort"])

    def test_the_reference_policy_defines_probe_and_load_routes_and_the_drill_role(self):
        policy = json.loads((REFERENCE_KIT / "policy.json").read_text(encoding="utf-8"))
        schema = json.loads((ROOT / "docs/schemas/policy.v0.schema.json").read_text(encoding="utf-8"))
        self.assertLessEqual(set(policy), set(schema["properties"]))
        self.assertEqual((policy["schema_version"], policy["default_action"]), ("0.1.0", "deny"))
        self.assertEqual(q.secret_findings(policy), [])
        routes = {route["path_prefix"]: route for route in policy["routes"]}
        for route in policy["routes"]:
            self.assertLessEqual(set(route), set(schema["$defs"]["route_rule"]["properties"]))
        self.assertEqual(set(routes), {"/reference/probe", "/reference/load"})
        # Changed on purpose for Part 3 (the owner's decision of 9 December 2026): a reference-only role,
        # qualification-load, may call the load route alone.
        self.assertEqual(policy["roles"], {
            "qualification-drill": {"permissions": sorted(route["permission"] for route in policy["routes"])},
            "qualification-load": {"permissions": [routes["/reference/load"]["permission"]]}})
        # D11(a): only the kind Service range, on the reference ports, passes the private-address guard.
        kind = q.load_documents(str(REFERENCE_KIND_CONFIG), "kind config")[0]
        self.assertEqual(policy["egress"], {"cidrs": [kind["networking"]["serviceSubnet"]], "ports": [8080]})
        # Changed on purpose for Part 3: the drill role keeps its 50 a second; the load role has its own rule on
        # /reference/load, and the reference configuration lifts the global read lane, both high enough never to
        # bind on one VM, so that the load drill measures the request path with the caller's limits lifted. The
        # write lane stays at its default, and no shipped default changes
        # (test_the_raised_read_limits_exist_only_in_the_reference_overlay).
        for rule in policy["rate_limits"]:
            self.assertLessEqual(set(rule), set(schema["$defs"]["rate_limit_rule"]["properties"]))
        self.assertEqual(policy["rate_limits"], [
            {"principal": {"roles": ["qualification-drill"]}, "path": "/reference/**", "requests_per_second": 50,
             "burst": 100},
            {"principal": {"roles": ["qualification-load"]}, "methods": ["GET"], "path": "/reference/load",
             "requests_per_second": 10000, "burst": 20000}])
        self.assertEqual({name: str(value) for name, value in self.named["ConfigMap"]["greengateway"]["data"].items()
                          if name.startswith("RATE_LIMIT_") and name != "RATE_LIMIT_KEYRING"},
                         {"RATE_LIMIT_READ_RPS": "10000", "RATE_LIMIT_READ_BURST": "20000"})
        upstreams = json.loads(self.named["ConfigMap"]["greengateway"]["data"]["UPSTREAM_ROUTES"])
        services = {f"http://{service_host(item)}:{item['spec']['ports'][0]['port']}"
                    for item in self.named["Service"].values()}
        self.assertEqual([route["path_prefix"] for route in upstreams], ["/reference/"])
        self.assertIn(upstreams[0]["upstream_url"], services)
        self.assertTrue(all(prefix.startswith(upstreams[0]["path_prefix"]) for prefix in routes))
        jwks = q.environment_value(self.container, "JWT_JWKS_URL", self.named["ConfigMap"])[1]
        self.assertTrue(any(jwks.startswith(service + "/") for service in services), jwks)

    def test_the_reference_cases_render_and_every_denial_has_a_control(self):
        plan = q.load_cases(json.loads((REFERENCE_KIT / "netpol-cases.json").read_text(encoding="utf-8")))
        self.assertEqual(plan["probe_image"],
                         json.loads((KIT / "netpol-cases.example.json").read_text(encoding="utf-8"))["probe_image"])
        cases = plan["cases"]
        self.assertTrue(all("control" in case for case in cases if case["expect"] == "deny"))
        self.assertTrue(all(case["namespace"] in REFERENCE_NAMESPACES for case in cases))
        for case in cases:
            job = q.probe_job(plan, case, "reference-render")
            self.assertEqual(pod_security_problems(job["spec"]["template"]["spec"], "restricted"), [])
        targets = {(case["host"], case["port"], case["expect"]) for case in cases}
        management = "greengateway-management.gg-ref.svc.cluster.local"
        for host, port in [("greengateway.gg-ref.svc.cluster.local", 8080), (management, 9090),
                           (API_SERVER, 443), ("gg-ref-deny-target.gg-ref-deps.svc.cluster.local", 8080)]:
            for expect in ("allow", "deny"):
                with self.subTest(host=host, expect=expect):
                    self.assertIn((host, port, expect), targets)
        for host, port in [("gg-ref-jwks.gg-ref-deps.svc.cluster.local", 8080),
                           ("gg-ref-upstream.gg-ref-deps.svc.cluster.local", 8080),
                           ("gg-ref-postgres.gg-ref-deps.svc.cluster.local", 5432)]:
            self.assertIn((host, port, "allow"), targets)
        self.assertIn("dns", {case["kind"] for case in cases})

    def test_the_import_job_can_write_its_private_snapshot(self):
        # import-standalone copies its source into a private snapshot under the
        # temporary directory; with a read-only root filesystem it needs a
        # writable one, or it stops with source_snapshot_failed.
        job = next(item for item in reference_documents()
                   if item["kind"] == "Job" and item["metadata"]["name"] == "greengateway-import")
        spec = job["spec"]["template"]["spec"]
        container = next(entry for entry in spec["containers"] if entry["name"] == "import")
        self.assertIs(container["securityContext"]["readOnlyRootFilesystem"], True)
        mount = next(entry for entry in container["volumeMounts"] if entry["mountPath"] == "/tmp")
        self.assertFalse(mount.get("readOnly", False))
        volume = next(entry for entry in spec["volumes"] if entry["name"] == mount["name"])
        self.assertIn("emptyDir", volume)

    def test_the_reference_cases_agree_with_the_overlay_policies(self):
        model = ReferencePolicyModel(reference_documents(typed=False))
        cases = json.loads((REFERENCE_KIT / "netpol-cases.json").read_text(encoding="utf-8"))["cases"]
        for case in cases:
            with self.subTest(case=case["name"]):
                self.assertEqual("allow" if model.connects(case) else "deny", case.get("expect"))
        # The model is not vacuous: without the policies every case would connect.
        model.policies = []
        self.assertTrue(all(model.connects(case) for case in cases))

    def test_the_failover_check_job_is_the_migrate_job_running_migrate_check(self):
        qr = importlib.import_module("qualification_reference")
        # A drill's own files live in a subdirectory, which bootstrap never applies.
        self.assertEqual(sorted(path.relative_to(REFERENCE).as_posix() for path in REFERENCE.glob("*/*.yaml")),
                         sorted(f"{drill}/{name}" for drill, files in qr.DRILL_FILES.items() for name in files))
        self.assertEqual([path for path in REFERENCE.rglob("*") if path.is_file() and len(path.relative_to(
            REFERENCE).parts) > 2], [])
        path = REFERENCE / "db-failover/40-migrate-check.yaml"
        check = q.manifest_objects([str(path)])
        # Changed on purpose: the Job's own egress NetworkPolicy comes first, so it exists before the Job's pod.
        self.assertEqual([(item["kind"], item["metadata"]["name"], item["metadata"]["namespace"]) for item in check],
                         [("NetworkPolicy", "greengateway-migrate-check", "gg-ref"),
                          ("Job", "greengateway-migrate-check", "gg-ref")])
        self.assertEqual(failover_check_job(), check[1])
        migrate = next(item for item in reference_documents()
                       if item["kind"] == "Job" and item["metadata"]["name"] == "greengateway-migrate")
        job, pod, base = check[1], check[1]["spec"]["template"]["spec"], migrate["spec"]["template"]["spec"]
        self.assertEqual({key: value for key, value in job["spec"].items() if key != "template"},
                         {"backoffLimit": 0, "activeDeadlineSeconds": 300})
        self.assertEqual(job["spec"]["template"]["metadata"]["labels"], {"app": "greengateway-migrate-check"})
        container = pod["containers"][0]
        self.assertEqual((len(pod["containers"]), container["name"], container["args"]),
                         (1, "migrate-check", ["migrate", "check"]))
        # Everything else is the migrate Job's: the image placeholder, the staged Secrets, the hardening. Only
        # the migration statement timeout, which `migrate check` does not use, is left out.
        expected = {key: value for key, value in base["containers"][0].items() if key != "env"}
        self.assertEqual(container, dict(expected, name="migrate-check", args=["migrate", "check"]))
        self.assertEqual([entry["name"] for entry in base["containers"][0]["env"]],
                         ["DATABASE_MIGRATION_STATEMENT_TIMEOUT_MS"])
        self.assertEqual({key: value for key, value in pod.items() if key != "containers"},
                         {key: value for key, value in base.items() if key != "containers"})
        self.assertEqual(pod_security_problems(pod, REFERENCE_NAMESPACES["gg-ref"]), [])
        raw = q.load_documents(str(path), str(path))[1]["spec"]["template"]["spec"]
        self.assertEqual([volume["projected"]["defaultMode"] for volume in raw["volumes"] if "projected" in volume],
                         ["0400"])
        self.assertEqual(q.environment_value(container, "DATABASE_TLS_MODE", self.named["ConfigMap"]),
                         ("set", "verify"))
        # The pod holds the migration DSN. No NetworkPolicy of the overlay's own files selects it, as none selects
        # the migrate Job's; its own policy, which selects it alone, lets it reach DNS and the reference PostgreSQL
        # on 5432, the primary's and, after the promotion, the standby's, and nothing else. Changed on purpose for the
        # review of Part 3: only a policy of the Job's own namespace can select it, and the monitoring namespace's
        # two namespace-wide policies select every pod of that namespace and none of another.
        self.assertFalse([name for name, policy in self.named["NetworkPolicy"].items()
                          if policy["metadata"]["namespace"] == "gg-ref"
                          and q.selector_matches(policy["spec"]["podSelector"], {"app": "greengateway-migrate-check"})])
        policy = check[0]["spec"]
        self.assertEqual((policy["podSelector"], policy["policyTypes"], "ingress" in policy),
                         ({"matchLabels": {"app": "greengateway-migrate-check"}}, ["Egress"], False))
        for labels in ({"app": "greengateway"}, {"app": "greengateway-migrate"}, {"app": "greengateway-import"}):
            self.assertFalse(q.selector_matches(policy["podSelector"], labels))
        model = ReferencePolicyModel(reference_documents(typed=False) + q.load_documents(str(path), str(path)))
        for target, port, allowed in (("dns", 53, True), ("gg-ref-postgres.gg-ref-deps.svc.cluster.local", 5432, True),
                                      ("gg-ref-postgres-standby.gg-ref-deps.svc.cluster.local", 5432, True),
                                      ("gg-ref-jwks.gg-ref-deps.svc.cluster.local", 8080, False),
                                      ("gg-ref-upstream.gg-ref-deps.svc.cluster.local", 8080, False),
                                      ("gg-ref-deny-target.gg-ref-deps.svc.cluster.local", 8080, False),
                                      ("greengateway.gg-ref.svc.cluster.local", 8080, False), (API_SERVER, 443, False)):
            case = {"name": f"check-{target}", "namespace": "gg-ref", "labels": {"app": "greengateway-migrate-check"},
                    "kind": "dns" if target == "dns" else "tcp",
                    "host": API_SERVER if target == "dns" else target, "port": port}
            with self.subTest(target=target):
                self.assertEqual(model.connects(case), allowed)
        # The driver writes the release over exactly the one placeholder.
        image = f"{GATEWAY_REPOSITORY}@{RELEASE}"
        with tempfile.TemporaryDirectory() as directory:
            text = qr.render_drill_files("db-failover", Path(directory), image)["40-migrate-check.yaml"].read_text(
                encoding="utf-8")
        self.assertEqual(text.count(image), 1)
        self.assertIsNone(qr.PLACEHOLDER_IMAGE.search(text))

    def test_the_standby_header_says_what_a_promotion_leaves(self):
        header = (REFERENCE / "12-postgres-standby.yaml").read_text(encoding="utf-8").split("\napiVersion:")[0]
        self.assertNotIn("exactly as the primary did", header)
        for said in ("pg_promote()", "repointed the Service gg-ref-postgres", "its own wal-archive volume"):
            self.assertIn(said, " ".join(header.replace("#", " ").split()))


RELEASE = "sha256:" + "ab" * 32
SOURCE_SHA = "0123456789abcdef" * 2 + "01234567"
SOURCE_REF = "refs/heads/main"
RELEASE_REPOSITORY = "Greenhat-Security/GreenGateway"
KIND_CIDR = "172.19.0.0/16"
PART1_DRILLS = ("release", "bootstrap", "deploy-static", "deploy-live", "netpol", "replica-loss")
PART2_DRILLS = ("db-failover", "pitr", "upgrade")
PART3_DRILLS = ("load", "alert", "audit-outage")
# Changed on purpose for Part 3: every Part 3 drill is built, load and the monitoring half's alert and
# audit-outage.
PART3_BUILT = ("load", "alert", "audit-outage")
LATER_DRILLS = PART2_DRILLS + PART3_DRILLS
# The drills run refuses: every Part 2 drill is built, and so is every Part 3 drill, so none.
REFUSED_DRILLS = tuple(drill for drill in PART3_DRILLS if drill not in PART3_BUILT)
# The coordinator's first live selection for the failover drill.
FAILOVER_SELECTION = ("release", "bootstrap", "deploy-static", "deploy-live", "db-failover")
# The failover command's steps, in order.
FAILOVER_STEPS = ("preconditions", "fence", "fenced", "hold", "promote", "checks", "repoint", "endpoint")
# pitr on its own, from the first primary, and after db-failover, from the promoted standby.
PITR_SELECTION = ("release", "bootstrap", "deploy-static", "deploy-live", "pitr")
FAILOVER_PITR_SELECTION = FAILOVER_SELECTION + ("pitr",)
# The upgrade drill on its own: it needs only the verified release and bootstrap's drill token key.
UPGRADE_SELECTION = ("release", "bootstrap", "upgrade")
PREDECESSOR_SHA = "b" * 40


def captured(function, *args, **kwargs):
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
        code = function(*args, **kwargs)
    return code, stream.getvalue()


def option(command, name):
    return command[command.index(name) + 1]


def decode_segment(segment):
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


POSTGRES_IMAGE_PINNED = "postgres:16@sha256:" + "e" * 64
POSTGRES_PODS = "app.kubernetes.io/name=gg-ref-postgres,postgres-instance="


class FakePostgres:
    """The reference PostgreSQL as kubectl shows it: the primary Service's selector, the primary and standby
    StatefulSets and their pods, what psql answers inside each pod, and the endpoints of the Service.

    The knobs choose a fault: `streaming` (the standby's answer), `promote` (pg_promote()'s answer),
    `lingering` (polls a fenced pod stays listed), `counts_after` (the promoted primary's counts), `lost`
    (acknowledged markers the promoted primary does not hold), `rto` (the observation's recovery time),
    `observe` (its verdict, or None to follow the fault command; "aborted" never runs it), `check_job` (the check
    Job's end) and `after` (what changes once the fault command has passed, before the drill checks the fence:
    "scaled-up", the old primary back at 1 replica before its pod exists; "stray-pod", a pod of it still listed;
    "third-primary", the Service on a third StatefulSet), `reappear` (a pod of the fenced StatefulSet is listed again
    once it was seen gone, as during the failover command's hold) and `startup` (the primary's first start, as
    bootstrap's wait for its real server meets it: the phase each of those reads meets in turn, "temp" for the image's
    temporary server, on the pod's socket only, "down" for its restart, then the real server).
    """

    # pg_postmaster_start_time() of the primary's temporary first-start server and of its real one.
    STARTED = {"temp": "2026-12-10 15:00:00.512037+00", "real": "2026-12-10 15:00:02.250915+00"}

    def __init__(self, *, streaming="true streaming", promote="t", lingering=1, counts_after=None, lost=(),
                 rto=5.5, observe=None, check_job="Complete", binding="qualification-reference", endpoint_lag=1,
                 serving="primary", repoint=True, archived=True, short_segment=None, unarchived=None,
                 markers="observed", after=None, reappear=False, startup=()):
        # serving="standby": an earlier promotion left the standby serving and the primary following it.
        self.selector = {"app.kubernetes.io/name": "gg-ref-postgres", "postgres-instance": serving}
        self.replicas = {"gg-ref-postgres-primary": 1, "gg-ref-postgres-standby": 1}
        self.in_recovery = {f"gg-ref-postgres-{name}": name != serving for name in ("primary", "standby")}
        self.lingering, self.promoted = {}, set()
        self.streaming, self.promote, self.lingering_polls = streaming, promote, lingering
        self.counts = {"audit_events": 120, "connection_records": 0, "discovery_signals": 10, "policy_documents": 1,
                       "service_tokens": 2}
        self.counts_after = dict(self.counts, audit_events=180, discovery_signals=14, **(counts_after or {}))
        self.lost, self.rto, self.observe, self.check_job, self.binding = set(lost), rto, observe, check_job, binding
        self.endpoint_lag, self.check_polls, self.repoint = endpoint_lag, 1, repoint
        self.markers, self.marker_run_id, self.deleted_jobs = [], None, []
        # The pitr drill's source: each server's timeline (a promotion opens the next), its WAL archive, the base
        # backups taken and removed, and the marker window. `archived` False: the archiver never reports the closed
        # segment; `short_segment`: a segment that arrives cut short; `unarchived`: a segment missing from the archive.
        self.timelines = {name: 1 for name in self.replicas}
        if serving == "standby":
            self.timelines["gg-ref-postgres-standby"] = 2
        self.archived, self.short_segment, self.unarchived = archived, short_segment, unarchived
        self.archiver_polls, self.basebackups, self.removed, self.auto_conf_removed = 0, [], [], set()
        self.pitr_markers, self.pitr_run_id, self.markers_verdict = [], None, markers
        self.after, self.unscheduled = after, set()
        self.reappear, self.seen_gone, self.startup, self.pings = reappear, set(), list(startup), []

    def started_phase(self):
        """The phase of the primary's first start that the next of bootstrap's readiness reads meets."""
        return self.startup.pop(0) if self.startup else "real"

    def after_fault(self):
        """The `after` knob, applied when the fault command has passed: the old primary is the fenced one."""
        old = next(name for name, replicas in sorted(self.replicas.items()) if replicas == 0)
        if self.after == "scaled-up":
            self.replicas[old] = 1
            self.unscheduled.add(old)
        elif self.after == "stray-pod":
            self.lingering[old] = 10 ** 6
        elif self.after == "third-primary":
            self.replicas["gg-ref-postgres-other"] = 1
            self.in_recovery["gg-ref-postgres-other"], self.timelines["gg-ref-postgres-other"] = False, 1
            self.selector["postgres-instance"] = "other"

    @staticmethod
    def labels(name):
        return {"app.kubernetes.io/name": "gg-ref-postgres", "postgres-instance": name.rsplit("-", 1)[1]}

    def selected(self):
        return [name for name, replicas in self.replicas.items()
                if replicas == 1 and all(self.labels(name).get(k) == v for k, v in self.selector.items())]

    def statefulsets(self):
        return {"items": [
            {"metadata": {"name": name},
             "spec": {"replicas": replicas, "selector": {"matchLabels": self.labels(name)},
                      "template": {"metadata": {"labels": self.labels(name)},
                                   "spec": {"containers": [{"name": "postgres", "image": POSTGRES_IMAGE_PINNED}]}}},
             "status": {"readyReplicas": replicas} if replicas else {}}
            for name, replicas in sorted(self.replicas.items())]}

    def pods(self, selector):
        instance = selector[len(POSTGRES_PODS):]
        name = f"gg-ref-postgres-{instance}"
        if self.replicas.get(name) == 1 and name not in self.unscheduled:
            return {"items": [{"metadata": {"name": f"{name}-0"}, "status": {"phase": "Running"}}]}
        if self.lingering.get(name, 0) > 0:
            self.lingering[name] -= 1
            return {"items": [{"metadata": {"name": f"{name}-0", "deletionTimestamp": "2026-12-09T10:00:00Z"}}]}
        if self.reappear and name in self.seen_gone:
            return {"items": [{"metadata": {"name": f"{name}-0"}, "status": {"phase": "Pending"}}]}
        self.seen_gone.add(name)
        return {"items": []}

    def scale(self, name, replicas):
        if replicas == 0 and self.replicas.get(name) == 1:
            self.lingering[name] = self.lingering_polls
        self.replicas[name] = replicas

    def patch(self, document):
        operations = json.loads(document)
        test, replace = operations
        key = test["path"].rsplit("/", 1)[1]
        if (test["op"], replace["op"], test["path"]) != ("test", "replace", replace["path"]) \
                or self.selector.get(key) != test["value"] or not self.repoint:
            return 1
        self.selector[key] = replace["value"]
        return 0

    def endpoints(self):
        if self.endpoint_lag > 0:
            self.endpoint_lag -= 1
            return {"items": []}
        return {"items": [{"endpoints": [{"conditions": {"ready": True}, "targetRef": {"name": f"{name}-0"}}
                                         for name in self.selected()]}]}

    def job(self):
        if self.check_polls > 0:
            self.check_polls -= 1
            return {"status": {}}
        return {"status": {"conditions": [{"type": "SuccessCriteriaMet", "status": "True"},
                                          {"type": self.check_job, "status": "True"}]}}

    def held(self):
        """The request IDs the database holds: every marker that was acknowledged, but the lost ones."""
        return [f"{self.marker_run_id}-{marker['seq']:06d}" for marker in self.markers
                if marker["ok"] and marker["seq"] not in self.lost]

    # The archive of each server, in 1 MiB segments: a backup starts at segment 4 + its timeline, and
    # pg_switch_wal() closes the segment two after that; the archive holds segments before the start and after
    # the closed one too, the backup history file, and after a promotion the history file and the old
    # timeline's .partial.
    SEGMENT_BYTES = 1 << 20

    def timeline(self, pod):
        return self.timelines[pod.rsplit("-", 1)[0]]

    @staticmethod
    def segment(timeline, number):
        return f"{timeline:08X}{0:08X}{number:08X}"

    def backup_start(self, pod):
        return self.segment(self.timeline(pod), 4 + self.timeline(pod))

    def closed(self, pod):
        return self.segment(self.timeline(pod), 6 + self.timeline(pod))

    def archive(self, pod):
        timeline = self.timeline(pod)
        names = [self.segment(timeline, number) for number in range(2 + timeline, 9 + timeline)]
        names.append(f"{self.backup_start(pod)}.00000028.backup")
        if timeline > 1:
            names += [f"{timeline:08X}.history", f"{self.segment(timeline - 1, 2 + timeline)}.partial"]
        return sorted(name for name in names if name != self.unarchived)

    def backup_label(self, pod):
        start = self.backup_start(pod)
        return (f"START WAL LOCATION: 0/{int(start[16:], 16) * self.SEGMENT_BYTES + 0x28:X} (file {start})\n"
                "CHECKPOINT LOCATION: 0/5000060\nBACKUP METHOD: streamed\nBACKUP FROM: primary\n"
                f"START TIME: 2026-12-09 19:00:00 UTC\nLABEL: gg-ref-pitr\nSTART TIMELINE: {self.timeline(pod)}\n")

    def command(self, pod, program):
        """Anything but psql inside `pod`: (exit code, output)."""
        if self.replicas.get(pod.rsplit("-", 1)[0]) != 1:
            return 1, ""
        if program[0] == "pg_isready":
            # Over TCP: only the real server listens there; the temporary one and the restart give no answer (2).
            self.pings.append((pod, program))
            return (0 if self.started_phase() == "real" else 2), ""
        if program[0] == "pg_basebackup":
            self.basebackups.append(pod)
            return 0, ""
        if program[:2] == ["rm", "-f"] and program[2].endswith("/postgresql.auto.conf"):
            self.auto_conf_removed.add(program[2].rsplit("/", 1)[0])
            return 0, ""
        if program[:2] == ["rm", "-rf"]:
            self.removed.append(program[2])
            return 0, ""
        if program == ["ls", "-1", "/var/lib/postgresql/wal-archive"]:
            return 0, "".join(name + "\n" for name in self.archive(pod))
        raise AssertionError(f"unexpected command {program[:2]}")

    def copy_out(self, pod, path, destination):
        """kubectl cp from `pod`: the base backup's directory, or one file of the WAL archive. Returns the exit."""
        if self.replicas.get(pod.rsplit("-", 1)[0]) != 1:
            return 1
        destination = Path(destination)
        if path.startswith("/var/lib/postgresql/wal-archive/"):
            name = path.rsplit("/", 1)[1]
            if name not in self.archive(pod):
                return 1
            destination.parent.mkdir(parents=True, exist_ok=True)
            if name.endswith(".history"):
                destination.write_text("1\t0/3000028\tno recovery target specified\n", encoding="utf-8")
            else:
                destination.write_bytes(bytes(self.SEGMENT_BYTES // (2 if name == self.short_segment else 1)))
            return 0
        if path.startswith("/var/lib/postgresql/data/pitr-"):
            (destination / "global").mkdir(parents=True)
            (destination / "backup_label").write_text(self.backup_label(pod), encoding="utf-8")
            (destination / "backup_manifest").write_text("{}\n", encoding="utf-8")
            (destination / "PG_VERSION").write_text("16\n", encoding="utf-8")
            (destination / "global" / "pg_control").write_bytes(b"\1" * 64)
            if path not in self.auto_conf_removed:
                (destination / "postgresql.auto.conf").write_text("# replication settings\n", encoding="utf-8")
            return 0
        return 1

    def psql(self, pod, sql, stdin, qr):
        """psql inside `pod`: (exit code, output)."""
        name = pod.rsplit("-", 1)[0]
        if self.replicas.get(name) != 1:
            return 1, ""
        if sql == qr.STARTED_SQL:
            phase = self.started_phase()
            return (2, "") if phase == "down" else (0, self.STARTED[phase] + "\n")
        if sql == qr.STANDBY_SQL:
            return 0, (self.streaming if self.in_recovery[name] else "false none") + "\n"
        if sql == qr.IN_RECOVERY_SQL:
            return 0, ("t" if self.in_recovery[name] else "f") + "\n"
        if sql == qr.PROMOTE_SQL:
            if self.promote == "t":
                self.in_recovery[name] = False
                self.promoted.add(name)
                self.timelines[name] += 1
            return 0, self.promote + "\n"
        if sql == qr.SWITCH_SQL:
            return 0, f"{self.closed(pod)}|{self.SEGMENT_BYTES}\n"
        if sql == qr.ARCHIVER_SQL:
            # The backup history file first, then the segment before the closed one, then the closed one.
            self.archiver_polls += 1
            answers = [f"{self.backup_start(pod)}.00000028.backup",
                       self.segment(self.timeline(pod), 5 + self.timeline(pod))]
            answers += [self.closed(pod)] if self.archived else []
            return 0, answers[min(self.archiver_polls, len(answers)) - 1] + "|0\n"
        counts = self.counts_after if name in self.promoted else self.counts
        count_lines = "".join(f"count|{table}|{counts[table]}\n" for table in qr.COUNTED_TABLES)
        if stdin == qr.COUNTS_SQL:
            return 0, count_lines
        if stdin == qr.CHECKS_SQL:
            events = str(counts["audit_events"])
            return 0, (f"binding|1|{self.binding}\npolicy_active|1\naudit_stream|{events}|{events}|{events}\n"
                       f"projector|1|{counts['audit_events'] - 5}\n" + count_lines)
        if stdin is not None and stdin.startswith("SET ROLE greengateway_migrator;\n-- GreenGateway qualification "
                                                  "markers"):
            return 0, "".join(line + "\n" for line in self.held())
        raise AssertionError(f"unexpected SQL {(sql or stdin)[:60]!r}")


SCRATCH_ROLES = ("greengateway", "greengateway_migrator", "postgres", "replicator")
# What a failed statement could leave in the scratch PostgreSQL's log; the drill must never print it.
NEVER_PRINTED = "SCRAM-SHA-256$4096:never-printed"


class FakeScratch:
    """The pitr drill's scratch namespace as kubectl shows it: the namespace, the scratch PostgreSQL pod through
    its restore init container, recovery and promotion, what psql answers inside it, the check Job, the gateway's
    rollout and the namespace's deletion. It restores the source's markers acknowledged before the target the
    drill wrote into the ConfigMap gg-ref-pitr-target, and none after it.

    The knobs choose a fault: `recovery` (the pg_is_in_recovery() answers after the copy, "error" for a refused
    connection), `stopped` (the server stops during recovery), `replay` (pg_last_xact_replay_timestamp() against
    the target), `rotation` (whether the roles read back as rotated), `higher` (a table restored above the
    source's count), `check_job`, `rollout` (its exit code), `rto` and `observe` (the restore observation's recovery
    time and verdict) and `exists` (a scratch namespace that is there before the drill).
    """

    def __init__(self, *, recovery=("error", "t", "f"), stopped=False, replay="true", rotation=True, higher=None,
                 check_job="Complete", rollout=0, rto=45.5, observe=None, exists=False):
        self.recovery, self.stopped, self.replay, self.rotation = list(recovery), stopped, replay, rotation
        self.higher, self.check_job, self.rollout, self.rto, self.observe = higher, check_job, rollout, rto, observe
        self.exists, self.applied, self.copied, self.touched, self.promoted = exists, [], [], False, False
        self.created, self.rotation_stdin, self.deleted, self.source, self.recovery_polls = None, None, 0, None, 0

    def item(self, name):
        return next(item for item in self.created["items"] if item["metadata"]["name"] == name)

    def target(self):
        value = self.item("gg-ref-pitr-target")["data"]["recovery-target-time"]
        return q.parse_iso(value.replace(" ", "T").replace("+00", "+00:00"), "the target")

    def secret(self, name, key):
        return base64.b64decode(self.item(name)["data"][key]).decode()

    def apply(self, name):
        self.applied.append(name)
        if name == "50-namespace.yaml":
            self.exists = True

    def pods(self):
        if not self.exists or "51-postgres.yaml" not in self.applied:
            return {"items": []}
        if self.touched:
            init = {"name": "restore", "restartCount": 0,
                    "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}}
            server = {"name": "postgres", "restartCount": 1 if self.stopped else 0, "state": {"running": {}}}
            if self.stopped:
                server["lastState"] = {"terminated": {"exitCode": 1, "reason": "Error"}}
        else:
            init = {"name": "restore", "restartCount": 0, "state": {"running": {"startedAt": "2026-12-09T19:05:00Z"}}}
            server = {"name": "postgres", "restartCount": 0, "state": {"waiting": {"reason": "PodInitializing"}}}
        return {"items": [{"metadata": {"name": "gg-ref-pitr-postgres-0"},
                           "status": {"phase": "Running", "initContainerStatuses": [init],
                                      "containerStatuses": [server]}}]}

    def job(self):
        if "52-checks.yaml" not in self.applied:
            return {"status": {}}
        return {"status": {"conditions": [{"type": self.check_job, "status": "True"}]}}

    def endpoints(self):
        if not self.promoted:
            return {"items": []}
        return {"items": [{"endpoints": [{"conditions": {"ready": True},
                                          "targetRef": {"name": "gg-ref-pitr-postgres-0"}}]}]}

    @staticmethod
    def logs(container):
        if container == "restore":
            return ("backup successfully verified\n"
                    "restore: the base backup was verified and set to recover to its target\n")
        return ("2026-12-09 19:05:01.000 UTC [1] LOG:  starting point-in-time recovery to 2026-12-09 19:03:12.345+00\n"
                '2026-12-09 19:05:01.100 UTC [1] LOG:  restored log file "000000010000000000000005" from archive\n'
                "2026-12-09 19:05:02.000 UTC [1] FATAL:  recovery ended before configured recovery target was reached\n"
                f"2026-12-09 19:05:02.001 UTC [1] STATEMENT:  ALTER ROLE \"greengateway\" PASSWORD '{NEVER_PRINTED}'\n")

    def counts(self, qr):
        """The source's counts as the drill read them after the target, and the restored ones below them."""
        name = self.source.basebackups[-1].rsplit("-", 1)[0]
        source = self.source.counts_after if name in self.source.promoted else self.source.counts
        restored = dict(source, audit_events=source["audit_events"] - 30)
        if self.higher:
            restored[self.higher] = source[self.higher] + 1
        return restored

    def exec(self, container, program, stdin, qr):
        """A command in the scratch pod: (exit code, output)."""
        if not self.exists or "51-postgres.yaml" not in self.applied:
            return 1, ""
        if container == "restore":
            if self.touched:
                return 1, ""
            if program == ["mkdir", "-p", qr.RESTORE_DIRECTORY]:
                return 0, ""
            if program == ["touch", f"{qr.RESTORE_DIRECTORY}/copied"]:
                if sorted(self.copied) != ["base", "wal"]:
                    raise AssertionError("the copy was marked done before the base backup and the WAL were in")
                self.touched = True
                return 0, ""
            raise AssertionError(f"unexpected command in the restore container {program[:2]}")
        if program[0] != "psql" or not self.touched:
            return 1, ""
        sql = program[program.index("-c") + 1] if "-c" in program else None
        if sql == qr.IN_RECOVERY_SQL:
            self.recovery_polls += 1
            answer = self.recovery.pop(0) if self.recovery else "f"
            if answer == "error":
                return 2, ""
            self.promoted = self.promoted or answer == "f"
            return 0, answer + "\n"
        if not self.promoted:
            raise AssertionError("the scratch database was used before it promoted")
        if sql is not None and sql.startswith("SELECT coalesce((pg_last_xact_replay_timestamp()"):
            if self.replay == "none":
                return 0, "none|\n"
            return 0, f"{self.replay}|{q.iso(self.target() - q.timedelta(milliseconds=400))}\n"
        if sql == qr.LOGIN_ROLES_SQL:
            return 0, "".join(role + "\n" for role in SCRATCH_ROLES)
        if stdin is not None and stdin.startswith("BEGIN;\nALTER ROLE"):
            self.rotation_stdin = stdin
            return 0, "".join(f"{role}|{('new' if role in qr.APP_ROLES else 'none') if self.rotation else 'old'}\n"
                              for role in SCRATCH_ROLES)
        if stdin == qr.CHECKS_SQL:
            counts = self.counts(qr)
            events = counts["audit_events"]
            return 0, (f"binding|1|qualification-reference\npolicy_active|1\naudit_stream|{events}|{events}|{events}\n"
                       f"projector|1|{events - 5}\n"
                       + "".join(f"count|{table}|{counts[table]}\n" for table in qr.COUNTED_TABLES))
        if stdin is not None and stdin.startswith("SET ROLE greengateway_migrator;\n-- GreenGateway qualification "
                                                  "markers"):
            target = self.target()
            return 0, "".join(f"{self.source.pitr_run_id}-{marker['seq']:06d}\n" for marker in self.source.pitr_markers
                              if marker["ok"] and q.parse_iso(marker["acknowledged_at"], "a marker") < target)
        raise AssertionError(f"unexpected SQL in the scratch {(sql or stdin or '')[:60]!r}")


UPGRADE_TABLES = 60
UPGRADE_ETAG = '"sha256:' + "ab" * 32 + '"'
# The upgrade drill's Jobs, by the file that runs each.
UPGRADE_JOBS = {"21-migrate.yaml": "greengateway-migrate", "23-import.yaml": "greengateway-import",
                "40-upgrade.yaml": "greengateway-upgrade", "41-migrate-check.yaml": "greengateway-migrate-check"}
PREDECESSOR = "sha256:" + "1" * 64


class FakeUpgrade:
    """The upgrade drill's scratch namespace gg-ref-upgrade as kubectl shows it: the namespace, its PostgreSQL and
    what psql answers inside it before and after the release's migrate, the predecessor's and the release's Jobs,
    the Deployment the upgrade procedure drains, re-images and scales, and the namespace's deletion. `events` keeps
    what happened, in order.

    It holds the coordinated procedure to its order itself: the release's migrate Job applied while a predecessor
    replica is still listed, a new image or a replica started before the release's migrate up and migrate check
    completed, or a Job applied again while it still exists (kubectl apply would leave it as it is), fail the test.

    The knobs choose a fault: `pull` (the container that cannot pull its image: "predecessor" for the predecessor's
    migrate Job, "release" for the release's), `jobs` (a Job's end by name, Complete by default, None for never),
    `ledger` (the schema the predecessor's own migrate built), `release_schema` (what the release's migrate builds),
    `lost` (markers the database does not hold), `policy_changed` (another active policy after the upgrade),
    `ungranted` (tables the runtime role lacks privileges on after the upgrade), `check_again` (the second migrate
    check's end), `rollout` (the release's rollout's exit code), `exists` (a scratch namespace that is there before
    the drill), `deletable` (whether its deletion succeeds), `observe` and `rto` (the observation's verdict, None to
    follow the procedure, "aborted" to abort on the baseline, and its recovery time), `baseline` (the answers of an
    aborted baseline's traffic samples), `warm_up` (what GET /readyz through NodePort 30082 answers once the
    predecessor's replicas are up, in order, and 200 after them; `serving` False: never anything), `ready` (the
    predecessor Deployment's ready replicas, when not its replicas), `kept` (the audit stream positions from before
    the upgrade still there after it), `gap` (rows missing from the stream's span after it), `settled` (markers
    the observer sent after recovery), `drain_polls` (how many pod listings show an old replica after the
    drain), `startup` and `server` (the scratch PostgreSQL's first start: the phase each command run in its pod meets
    in turn, then `server` for good; "temp", the image's temporary server, which answers on the pod's socket only;
    "down", a restart, when every connection fails with psql's exit 2; "real", the real server; "again", the real
    server started a second time) and `roles_exits` (psql's exit codes for the first tries of the roles transaction,
    once the server answers, 0 when used up). The roles transaction on the temporary server fails the test: the
    drill must wait for the real one."""

    # pg_postmaster_start_time() of each server the scratch PostgreSQL's first start runs.
    STARTED = {"temp": "2026-12-10 15:11:58.120513+00", "real": "2026-12-10 15:12:00.402771+00",
               "again": "2026-12-10 15:12:09.861207+00"}

    def __init__(self, *, pull=None, jobs=None, ledger=38, release_schema=39, lost=(), policy_changed=False,
                 ungranted=0, check_again="Complete", rollout=0, exists=False, deletable=True, observe=None, rto=50.5,
                 warm_up=("error:connection", 503), serving=True, ready=None, kept=40, gap=0, settled=40,
                 baseline=None, drain_polls=1, startup=(), server="real", roles_exits=()):
        self.pull, self.jobs, self.ledger, self.release_schema = pull, dict(jobs or {}), ledger, release_schema
        self.warm_up, self.serving, self.ready, self.kept, self.gap = list(warm_up), serving, ready, kept, gap
        self.settled, self.baseline, self.readyz, self.drain_polls = settled, baseline, [], drain_polls
        self.lost, self.policy_changed, self.ungranted, self.check_again = set(lost), policy_changed, ungranted, check_again
        self.rollout_code, self.exists, self.deletable, self.observe, self.rto = rollout, exists, deletable, observe, rto
        self.applied, self.texts, self.created, self.events, self.deleted = [], {}, None, [], 0
        self.replicas, self.image, self.predecessor_image, self.lingering, self.migrated = 0, None, None, 0, False
        self.present, self.runs, self.ended, self.roles_stdin = set(), {}, {}, None
        self.markers, self.marker_run_id = [], None
        self.startup, self.server, self.roles_exits = list(startup), server, list(roles_exits)
        self.pings, self.roles_tries = [], []

    def exec(self, program, stdin, qr):
        """(exit code, output) of one command in the scratch PostgreSQL's pod, in the phase of its first start that
        the command meets."""
        phase = self.startup.pop(0) if self.startup else self.server
        if program[0] == "pg_isready":
            # Over TCP with verified TLS: only a real server listens there.
            self.pings.append(program)
            return (0 if phase in ("real", "again") else 2), ""
        sql = program[program.index("-c") + 1] if program[0] == "psql" and "-c" in program else None
        if stdin is not None and stdin.startswith("BEGIN;\nCREATE ROLE"):
            self.roles_tries.append((phase, stdin))
            if phase == "temp":
                raise AssertionError("the roles transaction ran on the image's temporary first-start server")
        if phase == "down":
            return 2, ""
        if sql == qr.STARTED_SQL:
            return 0, self.STARTED[phase] + "\n"
        if stdin is not None and stdin.startswith("BEGIN;\nCREATE ROLE") and self.roles_exits:
            code = self.roles_exits.pop(0)
            if code:
                return code, ""
        if program[0] != "psql":
            return 0, self.command(program)
        return 0, self.psql(sql, stdin if sql is None else None, qr)

    def apply(self, name, text):
        self.applied.append(name)
        self.texts[name] = text
        self.events.append(f"apply {name}")
        if name == "00-namespace.yaml":
            self.exists = True
        if name == "31-gateway.yaml":
            self.replicas = 2
            self.image = self.predecessor_image = re.search(r"image: (ghcr\.io/\S+)", text).group(1)
        if name == "40-upgrade.yaml" and (self.replicas or self.lingering):
            raise AssertionError("the release's migrate up was applied while a predecessor replica was still there")
        job = UPGRADE_JOBS.get(name)
        if job:
            if job in self.present:
                raise AssertionError(f"{job} was applied while it exists: kubectl apply would not run it again")
            self.present.add(job)
            self.runs[job] = self.runs.get(job, 0) + 1
            self.ended.pop(job, None)

    def end(self, name):
        """The end the Job reaches, or None while it runs."""
        if (name, self.pull) in (("greengateway-migrate", "predecessor"), ("greengateway-upgrade", "release")):
            return None
        if name == "greengateway-migrate-check" and self.runs.get(name, 0) > 1:
            return self.check_again
        return self.jobs.get(name, "Complete")

    def job(self, name):
        state = self.end(name)
        if state is None:
            return {"status": {"active": 1}}
        if name not in self.ended:
            self.ended[name] = state
            self.events.append(f"job {name} {state}")
            if name == "greengateway-upgrade" and state == "Complete":
                self.migrated = True
        return {"status": {"conditions": [{"type": state, "status": "True"}]}}

    def job_pods(self, name):
        container = {"greengateway-import": "import", "greengateway-migrate-check": "migrate-check"}.get(name, "migrate")
        if self.end(name) is None:
            state = {"waiting": {"reason": "ImagePullBackOff" if self.pull == "predecessor" else "ErrImagePull"}}
        else:
            code = 1 if self.end(name) == "Failed" else 0
            state = {"terminated": {"exitCode": code, "reason": "Error" if code else "Completed"}}
        return [{"metadata": {"name": f"{name}-x1"}, "status": {
            "initContainerStatuses": [{"name": "stage-credentials", "restartCount": 0,
                                       "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}}],
            "containerStatuses": [{"name": container, "restartCount": 0, "state": state}]}}]

    def pods(self, selector):
        if selector.startswith("app=greengateway-"):
            name = selector.split("=", 1)[1]
            return {"items": self.job_pods(name) if name in self.present else []}
        if selector == "app=greengateway":
            if self.replicas:
                return {"items": [{"metadata": {"name": f"greengateway-7f9c-{i}"}, "spec": {"containers": [
                    {"name": "gateway", "image": self.image}]}, "status": {"phase": "Running"}}
                                  for i in range(self.replicas)]}
            if self.lingering > 0:
                self.lingering -= 1
                return {"items": [{"metadata": {"name": "greengateway-7f9c-0",
                                                "deletionTimestamp": "2026-12-09T20:00:00Z"}}]}
            if "pods gone" not in self.events and self.predecessor_image:
                self.events.append("pods gone")
            return {"items": []}
        if selector == "":
            postgres = {"metadata": {"name": "gg-ref-upgrade-postgres-0"}, "status": {"containerStatuses": [
                {"name": "postgres", "restartCount": 0, "state": {"running": {}}}]}}
            return {"items": [postgres] + self.pods("app=greengateway")["items"]
                    + [pod for name in sorted(self.present) for pod in self.job_pods(name)]}
        raise AssertionError(f"unexpected pod selector {selector}")

    def upgraded(self):
        return (self.ended.get("greengateway-upgrade") == "Complete"
                and self.ended.get("greengateway-migrate-check") == "Complete")

    def scale(self, replicas):
        self.events.append(f"scale {replicas}")
        if replicas and not (self.upgraded() and self.image != self.predecessor_image):
            raise AssertionError("a replica was started before the release's migrate up and migrate check completed")
        if replicas == 0 and self.replicas:
            self.lingering = self.drain_polls
        self.replicas = replicas

    def set_image(self, image):
        self.events.append("set image")
        if self.replicas or self.lingering or not self.upgraded():
            raise AssertionError("the release's image was set before the old fleet was gone and the schema migrated")
        self.image = image

    def rollout(self, target):
        self.events.append(f"rollout {target}")
        if target == "deployment/greengateway" and self.image != self.predecessor_image:
            return self.rollout_code
        return 0

    def deployment(self):
        ready = self.replicas if self.ready is None else self.ready
        return {"spec": {"replicas": self.replicas, "template": {"spec": {"containers": [
            {"name": "gateway", "image": self.image}]}}}, "status": {"readyReplicas": ready}}

    # More warm-up requests than any test needs (the 120 s bound, one request a second, allows 121): a warm-up that
    # lost its bound fails here at once instead of asking forever.
    WARM_UP_REQUEST_CAP = 200

    def answer(self):
        """What one GET of /readyz through NodePort 30082 gets: no connection while no replica runs, then the
        `warm_up` answers in order, then 200. Raises after WARM_UP_REQUEST_CAP requests."""
        if len(self.readyz) >= self.WARM_UP_REQUEST_CAP:
            raise AssertionError(f"the warm-up sent more than {self.WARM_UP_REQUEST_CAP} requests: it lost its bound")
        if not self.replicas or not self.serving:
            answer = "error:connection"
        else:
            answer = self.warm_up.pop(0) if self.warm_up else 200
        self.readyz.append(answer)
        return answer

    def delete_job(self, name):
        self.events.append(f"delete job {name}")
        self.present.discard(name)

    def held(self):
        return [f"{self.marker_run_id}-{marker['seq']:06d}" for marker in self.markers
                if marker["ok"] and marker["seq"] not in self.lost]

    def tables(self):
        return UPGRADE_TABLES + (1 if self.migrated else 0)

    def psql(self, sql, stdin, qr):
        if stdin is not None and stdin.startswith("BEGIN;\nCREATE ROLE"):
            self.roles_stdin = stdin
            self.events.append("roles")
            return "greengateway\ngreengateway_migrator\n"
        if stdin == qr.overlay_value("22-grants.yaml", "gg-ref-grants-sql", "grants.sql"):
            if "greengateway-migrate" not in self.ended:
                raise AssertionError("the grants ran before the predecessor's migrate built the tables")
            self.events.append("grants")
            return ""
        if sql == qr.GRANTS_CHECK_SQL:
            return f"grants|{self.tables()}|{self.ungranted if self.migrated else 0}\n"
        if stdin is not None and stdin.startswith("SET ROLE greengateway_migrator;\nSELECT 'ledger'"):
            after = self.migrated
            rows = 120 if after else 40
            etag = '"sha256:' + "ef" * 32 + '"' if after and self.policy_changed else UPGRADE_ETAG
            answer = (f"ledger|{self.release_schema if after else self.ledger}\n"
                      f"binding|1|qualification-reference-upgrade\npolicy_active|1|1|{etag}\n"
                      f"audit_stream|{rows - (self.gap if after else 0)}|{rows}|{rows}\n")
            if "'applied_by'" in stdin:
                answer += f"applied_by|greengateway_migrator\nkept|{self.kept}\n"
            return answer
        if stdin is not None and stdin.startswith("SET ROLE greengateway_migrator;\n-- GreenGateway qualification "
                                                  "markers"):
            return "".join(line + "\n" for line in self.held())
        raise AssertionError(f"unexpected SQL in the upgrade scratch {(sql or stdin or '')[:60]!r}")

    def command(self, program):
        if program[0] == "pg_dump":
            self.events.append("pg_dump")
            return ""
        if program[:2] == ["pg_restore", "--list"]:
            lines = ["; Archive created at 2026-12-09 20:00:00 UTC", "8; 2615 16385 SCHEMA - greengateway postgres"]
            lines += [f"{200 + i}; 1259 {16400 + i} TABLE greengateway table_{i} greengateway_migrator"
                      for i in range(self.tables())]
            lines += [f"{400 + i}; 0 {16400 + i} TABLE DATA greengateway table_{i} greengateway_migrator"
                      for i in range(self.tables())]
            return "".join(line + "\n" for line in lines)
        raise AssertionError(f"unexpected command in the upgrade scratch {program[:2]}")


class FakeTools:
    """kubectl, openssl, docker and the kit's own scripts for the reference driver; nothing leaves the process.

    Every call is kept with its stdin and environment. The static deploy check, reconcile and the evidence
    check run for real (in process); the drills that need a cluster write the record the real command would
    write, with a chosen verdict. The db-failover observation runs the driver's own fault command in process,
    with the drill token in the environment as observe would hand it over, against FakePostgres.

    It is also the driver's clock, which moves only when the driver sleeps: every wait polls at once, and a wait
    that never ends reaches its bound at once, so a broken guard fails a test in seconds, never by a hang. The
    upgrade drill's warm-up GETs are kept as calls too (["GET", url]). `predecessor_identity` overrides what the
    predecessor's verification record names.
    """

    def __init__(self, *, existing="", wait_failures=(), release="passed", netpol="passed", observe="passed",
                 cni=("kindnet", "docker.io/kindest/kindnetd:v20250512-df8de77b@sha256:" + "d" * 64), postgres=None,
                 scratch=None, upgrade=None, predecessor="passed", predecessor_identity=None):
        self.cni, self.now, self.predecessor_identity = cni, 0.0, dict(predecessor_identity or {})
        self.existing, self.wait_failures = existing, set(wait_failures)
        self.release, self.netpol, self.observe, self.predecessor = release, netpol, observe, predecessor
        self.calls, self.applied, self.created, self.paths = [], [], [], []
        self.postgres = postgres or FakePostgres()
        self.scratch = scratch or FakeScratch()
        self.scratch.source = self.postgres
        self.upgrade = upgrade or FakeUpgrade()
        self.in_fault, self.tokens, self.fault_output, self.restore_output = False, {}, "", ""
        self.upgrade_output = ""
        # Every sleep, as (how many calls were made before it, seconds): where a wait or hold fell among the calls.
        self.sleeps = []

    def run(self, command, *, stdin=None, env=None, timeout=None, session=False):
        command = [str(part) for part in command]
        self.calls.append(types.SimpleNamespace(command=command, stdin=stdin, env=env, session=session,
                                                fault=self.in_fault))
        tool = Path(command[0]).name
        if command[0] == sys.executable:
            return self.script(Path(command[1]).name, command[2:], env)
        if tool == "openssl":
            return self.openssl(command)
        if tool == "docker":
            return self.done(json.dumps([{"Subnet": KIND_CIDR, "Gateway": "172.19.0.1"},
                                         {"Subnet": "fc00:f853:ccd:e793::/64"}]))
        if tool == "kubectl":
            return self.kubectl(command, stdin)
        raise AssertionError(f"unexpected command {command[:3]}")

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append((len(self.calls), seconds))
        self.now += seconds

    def http_status(self, url, timeout):
        """The upgrade drill's warm-up: one anonymous GET of the scratch gateway's /readyz through NodePort 30082."""
        self.calls.append(types.SimpleNamespace(command=["GET", url], stdin=None, env=None, session=False,
                                                fault=self.in_fault))
        if (url, timeout) != ("http://127.0.0.1:30082/readyz", 5.0):
            raise AssertionError(f"unexpected GET {url} with a {timeout} s timeout")
        return self.upgrade.answer()

    @staticmethod
    def done(stdout="", code=0, stderr=""):
        return types.SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)

    def openssl(self, command):
        for flag in ("-out", "-keyout"):
            if flag in command:
                path = Path(option(command, flag))
                path.write_bytes(b"generated by the fake openssl\n")
                self.paths.append(path)
        if "-modulus" in command:
            return self.done("Modulus=" + "C3" * 256 + "\n")
        return self.done()

    def kubectl(self, command, stdin=None):
        self.assert_context(command)
        arguments = command[command.index("--context") + 2:]
        namespace = None
        if "--namespace" in arguments:
            index = arguments.index("--namespace")
            namespace = arguments[index + 1]
            arguments = arguments[:index] + arguments[index + 2:]
        postgres, scratch, upgrade = self.postgres, self.scratch, self.upgrade
        if arguments[:3] == ["get", "namespace", "gg-ref-pitr"]:
            return self.done("namespace/gg-ref-pitr\n" if scratch.exists else "")
        if arguments[:3] == ["get", "namespace", "gg-ref-upgrade"]:
            return self.done("namespace/gg-ref-upgrade\n" if upgrade.exists else "")
        if arguments[:2] == ["get", "namespace"]:
            return self.done(self.existing)
        if arguments[0] == "apply":
            path = Path(option(arguments, "-f"))
            self.applied.append((path.name, path.read_text(encoding="utf-8")))
            if path.parent.name == "pitr":
                scratch.apply(path.name)
            if path.parent.name == "upgrade":
                upgrade.apply(path.name, self.applied[-1][1])
            return self.done(f"applied {path.name}\n")
        if arguments[:2] == ["create", "-f"]:
            self.created.append(json.loads(self.calls[-1].stdin))
            if any(item["metadata"]["namespace"] == "gg-ref-pitr" for item in self.created[-1]["items"]):
                scratch.created = self.created[-1]
            if any(item["metadata"]["namespace"] == "gg-ref-upgrade" for item in self.created[-1]["items"]):
                upgrade.created = self.created[-1]
            return self.done()
        if namespace == "gg-ref-pitr" or arguments[:3] == ["delete", "namespace", "gg-ref-pitr"]:
            return self.scratch_kubectl(arguments, stdin)
        if namespace == "gg-ref-upgrade" or arguments[:3] == ["delete", "namespace", "gg-ref-upgrade"]:
            return self.upgrade_kubectl(arguments, stdin)
        if arguments[0] == "cp":
            source, destination = arguments[1], arguments[2]
            pod, path = source.split(":", 1)
            return self.done(code=postgres.copy_out(pod, path, destination))
        if arguments[0] in ("wait", "rollout"):
            target = [part for part in arguments if "/" in part and not part.startswith("-")][-1]
            return self.done(code=1 if target in self.wait_failures else 0)
        selector = option(arguments, "-l") if "-l" in arguments else ""
        if arguments[:2] == ["get", "pods"] and selector.startswith(POSTGRES_PODS):
            return self.done(json.dumps(postgres.pods(selector)))
        if arguments[:2] == ["get", "pods"] and selector == "app=greengateway-migrate-check":
            return self.done(json.dumps({"items": [{"status": {
                "initContainerStatuses": [{"name": "stage-credentials",
                                           "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}}],
                "containerStatuses": [{"name": "migrate-check",
                                       "state": {"terminated": {"exitCode": 1, "reason": "Error"}}}]}}]}))
        if arguments[:2] == ["get", "pods"]:
            return self.done(json.dumps({"items": [
                {"metadata": {"name": f"greengateway-5c9d7-{suffix}"}, "status": {"phase": "Running"}}
                for suffix in ("qw4rt", "ab3cd")]}))
        if arguments[:3] == ["get", "--raw", "/version"]:
            return self.done(json.dumps({"gitVersion": "v1.33.1"}))
        if arguments[:2] == ["get", "nodes"]:
            return self.done(json.dumps({"items": [{"spec": {"providerID": "kind://docker/gg-ref/gg-ref-control-plane"},
                                                    "status": {"nodeInfo": {"kubeletVersion": "v1.33.1"}}}]}))
        if arguments[:2] == ["get", "daemonsets"]:
            return self.done(json.dumps({"items": [
                {"metadata": {"name": "kube-proxy"}, "spec": {"template": {"spec": {"containers": [
                    {"image": "registry.k8s.io/kube-proxy:v1.33.1"}]}}}},
                {"metadata": {"name": self.cni[0]}, "spec": {"template": {"spec": {"containers": [
                    {"image": self.cni[1]}]}}}}]}))
        if arguments[:3] == ["get", "service", "gg-ref-postgres"]:
            return self.done(json.dumps({"spec": {"selector": dict(postgres.selector)}}))
        if arguments[:2] == ["get", "statefulsets"]:
            return self.done(json.dumps(postgres.statefulsets()))
        if arguments[:2] == ["get", "endpointslices"]:
            return self.done(json.dumps(postgres.endpoints()))
        if arguments[:3] == ["get", "job", "greengateway-migrate-check"]:
            return self.done(json.dumps(postgres.job()))
        if arguments[0] == "scale":
            postgres.scale(arguments[1].split("/", 1)[1], int(arguments[2].split("=", 1)[1]))
            return self.done()
        if arguments[:3] == ["patch", "service", "gg-ref-postgres"]:
            return self.done(code=postgres.patch(option(arguments, "-p")))
        if arguments[:2] == ["delete", "job"]:
            postgres.deleted_jobs.append(arguments[2])
            return self.done()
        if arguments[0] == "logs":
            return self.done("migrate check: schema not current\n")
        if arguments[0] == "exec":
            rest = arguments[1:]
            if rest[0] == "-i":
                rest = rest[1:]
            pod, program = rest[0], rest[rest.index("--") + 1:]
            if program[0] != "psql":
                code, output = postgres.command(pod, program)
                return self.done(output, code, "" if code == 0 else f'pod "{pod}" is not running\n')
            sql = program[program.index("-c") + 1] if "-c" in program else None
            code, output = postgres.psql(pod, sql, stdin if sql is None else None,
                                         importlib.import_module("qualification_reference"))
            return self.done(output, code, "" if code == 0 else f'pod "{pod}" is not running\n')
        raise AssertionError(f"unexpected kubectl call {arguments[:3]}")

    def scratch_kubectl(self, arguments, stdin):
        """kubectl in the scratch namespace gg-ref-pitr, and its deletion."""
        scratch, qr = self.scratch, importlib.import_module("qualification_reference")
        if arguments[:3] == ["delete", "namespace", "gg-ref-pitr"]:
            scratch.deleted += 1
            scratch.exists = False
            return self.done()
        selector = option(arguments, "-l") if "-l" in arguments else ""
        if arguments[:2] == ["get", "pods"] and "wide" in arguments:
            return self.done("NAME                     READY   STATUS    RESTARTS\n"
                             "gg-ref-pitr-postgres-0   0/1     Running   1\n")
        if arguments[:2] == ["get", "pods"] and selector in ("", qr.SCRATCH_PODS):
            return self.done(json.dumps(scratch.pods()))
        if arguments[:2] == ["get", "events"]:
            return self.done("LAST SEEN   TYPE      REASON    OBJECT\n"
                             "10s         Warning   BackOff   pod/gg-ref-pitr-postgres-0\n")
        if arguments[:3] == ["get", "job", "greengateway-migrate-check"]:
            return self.done(json.dumps(scratch.job()))
        if arguments[:2] == ["get", "pods"] and selector == "app=greengateway-migrate-check":
            return self.done(json.dumps({"items": []}))
        if arguments[:2] == ["get", "endpointslices"]:
            if selector != "kubernetes.io/service-name=gg-ref-pitr-postgres":
                raise AssertionError(f"unexpected endpoint selector {selector}")
            return self.done(json.dumps(scratch.endpoints()))
        if arguments[:2] == ["rollout", "status"]:
            return self.done(code=scratch.rollout)
        if arguments[0] == "logs":
            if arguments[1] == "gg-ref-pitr-postgres-0":
                return self.done(scratch.logs(option(arguments, "-c")))
            return self.done("2026-12-09T19:05:30Z gateway: cluster mode: database ready\n")
        if arguments[0] == "cp":
            source, destination = arguments[1], arguments[2]
            pod, path = destination.split(":", 1)
            if pod != "gg-ref-pitr-postgres-0" or option(arguments, "-c") != "restore" or not Path(source).is_dir() \
                    or not scratch.exists or scratch.touched:
                return self.done(code=1)
            scratch.copied.append(path.rsplit("/", 1)[1])
            return self.done()
        if arguments[0] == "exec":
            rest = arguments[1:]
            if rest[0] == "-i":
                rest = rest[1:]
            pod, program = rest[0], rest[rest.index("--") + 1:]
            code, output = scratch.exec(option(rest, "-c"), program, stdin, qr)
            return self.done(output, code, "" if code == 0 else f'pod "{pod}" is not ready\n')
        raise AssertionError(f"unexpected kubectl call in gg-ref-pitr {arguments[:3]}")

    def upgrade_kubectl(self, arguments, stdin):
        """kubectl in the upgrade drill's scratch namespace gg-ref-upgrade, and its deletion."""
        upgrade, qr = self.upgrade, importlib.import_module("qualification_reference")
        if arguments[:3] == ["delete", "namespace", "gg-ref-upgrade"]:
            upgrade.deleted += 1
            upgrade.events.append("delete namespace")
            if not upgrade.deletable:
                return self.done(code=1, stderr="error: timed out waiting for the condition\n")
            upgrade.exists = False
            return self.done()
        if not upgrade.exists:
            raise AssertionError(f"kubectl {arguments[:2]} in gg-ref-upgrade before it exists")
        selector = option(arguments, "-l") if "-l" in arguments else ""
        if arguments[:2] == ["get", "pods"] and "wide" in arguments:
            return self.done("NAME                        READY   STATUS             RESTARTS\n"
                             "gg-ref-upgrade-postgres-0   1/1     Running            0\n")
        if arguments[:2] == ["get", "pods"]:
            return self.done(json.dumps(upgrade.pods(selector)))
        if arguments[:2] == ["get", "events"]:
            return self.done("LAST SEEN   TYPE      REASON    OBJECT\n"
                             "10s         Warning   Failed    pod/greengateway-upgrade-x1\n")
        if arguments[:2] == ["get", "job"]:
            name = arguments[2]
            if "--ignore-not-found" in arguments:
                return self.done(f"job.batch/{name}\n" if name in upgrade.present else "")
            if name not in upgrade.present:
                return self.done(code=1, stderr=f'Error from server (NotFound): jobs.batch "{name}" not found\n')
            return self.done(json.dumps(upgrade.job(name)))
        if arguments[:3] == ["get", "deployment", "greengateway"]:
            return self.done(json.dumps(upgrade.deployment()))
        if arguments[:2] == ["rollout", "status"]:
            return self.done(code=upgrade.rollout(arguments[2]))
        if arguments[:2] == ["scale", "deployment/greengateway"]:
            upgrade.scale(int(arguments[2].split("=", 1)[1]))
            return self.done()
        if arguments[:3] == ["set", "image", "deployment/greengateway"]:
            container, image = arguments[3].split("=", 1)
            if container != "gateway":
                raise AssertionError(f"set image names the container {container}")
            upgrade.set_image(image)
            return self.done()
        if arguments[:2] == ["delete", "job"]:
            upgrade.delete_job(arguments[2])
            return self.done()
        if arguments[0] == "logs":
            return self.done("2026-12-09T20:05:30Z gateway: migrate: schema is not current\n")
        if arguments[0] == "exec":
            rest = arguments[1:]
            if rest[0] == "-i":
                rest = rest[1:]
            pod, program = rest[0], rest[rest.index("--") + 1:]
            if (pod, option(rest, "-c")) != ("gg-ref-upgrade-postgres-0", "postgres"):
                raise AssertionError(f"exec in {pod} of gg-ref-upgrade")
            code, output = upgrade.exec(program, stdin, qr)
            return self.done(output, code, f"command terminated with exit code {code}\n" if code else "")
        raise AssertionError(f"unexpected kubectl call in gg-ref-upgrade {arguments[:3]}")

    @staticmethod
    def assert_context(command):
        if command[1:3] != ["--context", "kind-gg-ref"]:
            raise AssertionError("every kubectl call names the context first")

    def script(self, name, arguments, env):
        if name == "image_evidence.py":
            output = Path(option(arguments, "--output"))
            output.mkdir(parents=True, exist_ok=True)
            # The upgrade drill verifies its predecessor by the same path, into a directory of its own.
            status = self.predecessor if output.name == "predecessor-verification" else self.release
            if status == "not-an-object":
                (output / "verification.json").write_text("[]", encoding="utf-8")
                return self.done()
            verdict = {"status": status, "candidate_digest": option(arguments, "--digest"),
                       "source_sha": option(arguments, "--sha"), "source_ref": option(arguments, "--ref"),
                       "repository": option(arguments, "--repository"),
                       "signer_workflow": option(arguments, "--repository") + "/.github/workflows/publish-image.yml",
                       "sbom_sha256": "sha256:" + "c" * 64, "verifier": "gh version 2.0.0 (2026-01-01)"}
            if output.name == "predecessor-verification":
                verdict.update(self.predecessor_identity)
            (output / "verification.json").write_text(json.dumps(verdict), encoding="utf-8")
            return self.done(code=0 if status == "passed" else 1)
        self.require_script(name)
        command = arguments[0]
        if command in ("evidence", "reconcile") or (command == "deploy" and "--manifest" in arguments):
            code, output = captured(q.main, list(arguments))
            return types.SimpleNamespace(returncode=code, stdout=output, stderr="")
        directory = Path(option(arguments, "--output-dir"))
        directory.mkdir(parents=True, exist_ok=True)
        run_id = option(arguments, "--run-id")
        if command == "deploy":
            record = {"kind": "greengateway-qualification-deploy", "run_id": run_id, "mode": "cluster",
                      "verdict": "passed"}
            (directory / "deploy.json").write_text(json.dumps(record), encoding="utf-8")
            return self.done()
        if command == "netpol":
            results = [{"case": "egress-to-allowed-upstream", "expect": "allow", "observed": "connected",
                        "verdict": "pass"},
                       {"case": "egress-to-deny-target", "expect": "deny",
                        "observed": "connected" if self.netpol == "failed" else "refused",
                        "verdict": "fail" if self.netpol == "failed" else "pass"}]
            record = {"kind": "greengateway-qualification-netpol", "run_id": run_id, "results": results,
                      "verdict": self.netpol}
            (directory / "netpol.json").write_text(json.dumps(record), encoding="utf-8")
            return self.done(code=0 if self.netpol == "passed" else 1)
        if command == "observe" and option(arguments, "--drill") == "db-failover":
            return self.observe_failover(arguments, env, directory, run_id)
        if command == "observe" and option(arguments, "--drill") == "pitr-markers":
            return self.observe_markers(env, directory, run_id)
        if command == "observe" and option(arguments, "--drill") == "pitr-restore":
            return self.observe_restore(arguments, env, directory, run_id)
        if command == "observe" and option(arguments, "--drill") == "upgrade":
            return self.observe_upgrade(arguments, env, directory, run_id)
        if command == "observe":
            self.token = env.get("GREENGATEWAY_BEARER_TOKEN")
            self.tokens["replica-loss"] = self.token
            record = {"kind": "greengateway-qualification-observe", "run_id": run_id, "drill": "replica-loss",
                      "verdict": self.observe, "rto_seconds": 4.0 if self.observe == "passed" else None}
            (directory / "observe-replica-loss.json").write_text(json.dumps(record), encoding="utf-8")
            return self.done(code=0 if self.observe == "passed" else 1)
        raise AssertionError(f"unexpected qualification.py {command}")

    def observe_failover(self, arguments, env, directory, run_id):
        """The kit's observer around the db-failover fault command: a baseline of 20 acknowledged probes, the
        fault command run in process with the drill token in its environment (observe hands its own
        environment over), 5 refused probes, then recovery. Probes are one second apart."""
        self.tokens["db-failover"] = env.get("GREENGATEWAY_BEARER_TOKEN")
        fault = arguments[arguments.index("--") + 1:]
        if fault[:2] != [sys.executable, str(ROOT / "scripts" / "qualification_reference.py")]:
            raise AssertionError("the fault command is the driver's own failover sub-command")
        if self.postgres.observe == "aborted":
            return self.aborted(directory, run_id, "db-failover", "command", 2, None)
        self.in_fault = True
        try:
            with mock.patch.dict(os.environ, {"GREENGATEWAY_BEARER_TOKEN": self.tokens["db-failover"]}):
                self.token_in_fault_environment = os.environ.get("GREENGATEWAY_BEARER_TOKEN") == \
                    self.tokens["db-failover"]
                code, self.fault_output = captured(importlib.import_module("qualification_reference").main,
                                                   fault[2:], runner=self)
        finally:
            self.in_fault = False
        if code == 0 and self.postgres.after:
            self.postgres.after_fault()
        passed = (self.postgres.observe or ("passed" if code == 0 else "failed")) == "passed"
        start = q.utc_now() - q.timedelta(seconds=90)
        markers = []
        for seq in range(1, 41):
            sent = start + q.timedelta(seconds=seq)
            ok = not 21 <= seq <= 25 if passed else seq <= 20
            markers.append({"seq": seq, "sent_at": q.iso(sent), "acknowledged_at": q.iso(sent + q.timedelta(
                milliseconds=40)), "status": 200 if ok else 503, "error": None, "ok": ok})
        self.postgres.markers, self.postgres.marker_run_id = markers, run_id
        record = {"schema_version": 1, "kind": "greengateway-qualification-observation", "run_id": run_id,
                  "drill": "db-failover", "mode": "command", "fault_at": q.iso(start + q.timedelta(seconds=20.5)),
                  "fault_command_exit": code, "fault_command_seconds": 9.2,
                  "recovered_at": q.iso(start + q.timedelta(seconds=26)) if passed else None,
                  "detection_seconds": 1.5 if passed else None, "rto_seconds": self.postgres.rto if passed else None,
                  "markers": markers, "verdict": "passed" if passed else "failed",
                  "reasons": [] if passed else ["the fault command did not exit 0",
                                                "no disruption and recovery within --timeout-seconds"]}
        (directory / "observe-db-failover.json").write_text(json.dumps(record), encoding="utf-8")
        (directory / "audit-markers.sql").write_text(q.audit_marker_sql(run_id), encoding="utf-8")
        summary = f"observation {record['verdict']}: rto_seconds={record['rto_seconds']}\n"
        return self.done(self.fault_output + summary, code=0 if passed else 1)

    def observe_markers(self, env, directory, run_id):
        """The kit's observer over pitr's marker window, without a fault: 120 served probes one second apart,
        each acknowledged 40 ms after it was sent, which the source database keeps."""
        self.tokens["pitr"] = env.get("GREENGATEWAY_BEARER_TOKEN")
        if self.postgres.markers_verdict == "aborted":
            return self.aborted(directory, run_id, "pitr-markers", "duration", 2, None)
        start = q.utc_now() - q.timedelta(seconds=200)
        markers = []
        for seq in range(1, 121):
            sent = start + q.timedelta(seconds=seq)
            markers.append({"seq": seq, "sent_at": q.iso(sent), "acknowledged_at": q.iso(sent + q.timedelta(
                milliseconds=40)), "status": 200, "error": None, "ok": True})
        self.postgres.pitr_markers, self.postgres.pitr_run_id = markers, run_id
        verdict = self.postgres.markers_verdict
        record = {"schema_version": 1, "kind": "greengateway-qualification-observation", "run_id": run_id,
                  "drill": "pitr-markers", "mode": "duration", "fault_at": None, "markers": markers,
                  "verdict": verdict, "reasons": [] if verdict == "observed" else ["an unhealthy sample was observed"]}
        (directory / "observe-pitr-markers.json").write_text(json.dumps(record), encoding="utf-8")
        (directory / "audit-markers.sql").write_text(q.audit_marker_sql(run_id), encoding="utf-8")
        return self.done(f"observation {verdict}: \n", code=0 if verdict == "observed" else 1)

    def observe_restore(self, arguments, env, directory, run_id):
        """The kit's observer around the pitr restore command: anonymous probes of the scratch gateway's /readyz,
        the restore command run in process (with a sentinel drill token in its environment, which it must pass to
        nothing), refused probes while it runs, then a serving replica."""
        self.tokens["pitr-restore"] = env.get("GREENGATEWAY_BEARER_TOKEN")
        fault = arguments[arguments.index("--") + 1:]
        if fault[:3] != [sys.executable, str(ROOT / "scripts" / "qualification_reference.py"), "restore"]:
            raise AssertionError("the fault command is the driver's own restore sub-command")
        self.in_fault = True
        try:
            with mock.patch.dict(os.environ, {"GREENGATEWAY_BEARER_TOKEN": "sentinel-never-passed-on"}):
                code, self.restore_output = captured(importlib.import_module("qualification_reference").main,
                                                     fault[2:], runner=self)
        finally:
            self.in_fault = False
        passed = (self.scratch.observe or ("passed" if code == 0 else "failed")) == "passed"
        start = q.utc_now() - q.timedelta(seconds=150)
        markers = [{"seq": seq, "sent_at": q.iso(start + q.timedelta(seconds=seq)),
                    "acknowledged_at": q.iso(start + q.timedelta(seconds=seq, milliseconds=2)),
                    "status": 200 if passed and seq > 96 else None, "error": None if passed and seq > 96 else "refused",
                    "ok": passed and seq > 96} for seq in range(1, 131)]
        record = {"schema_version": 1, "kind": "greengateway-qualification-observation", "run_id": run_id,
                  "drill": "pitr-restore", "mode": "command", "fault_at": q.iso(start), "fault_command_exit": code,
                  "fault_command_seconds": 92.1, "detection_seconds": 0.0,
                  "recovered_at": q.iso(start + q.timedelta(seconds=97)) if passed else None,
                  "rto_seconds": self.scratch.rto if passed else None, "markers": markers,
                  "verdict": "passed" if passed else "failed",
                  "reasons": [] if passed else ["the fault command did not exit 0",
                                                "no recovery within --timeout-seconds"]}
        (directory / "observe-pitr-restore.json").write_text(json.dumps(record), encoding="utf-8")
        (directory / "audit-markers.sql").write_text(q.audit_marker_sql(run_id), encoding="utf-8")
        summary = f"observation {record['verdict']}: rto_seconds={record['rto_seconds']}\n"
        return self.done(self.restore_output + summary, code=0 if passed else 1)

    def observe_upgrade(self, arguments, env, directory, run_id):
        """The kit's observer around the upgrade procedure: a baseline of 30 acknowledged probes of the
        predecessor, the procedure run in process with the drill token in its environment (observe hands its own
        environment over), refused probes while no replica serves, then the release's replicas. Probes are one
        second apart."""
        self.tokens["upgrade"] = env.get("GREENGATEWAY_BEARER_TOKEN")
        fault = arguments[arguments.index("--") + 1:]
        if fault[:3] != [sys.executable, str(ROOT / "scripts" / "qualification_reference.py"), "upgrade-procedure"]:
            raise AssertionError("the fault command is the driver's own upgrade-procedure sub-command")
        if self.upgrade.observe == "aborted":
            return self.aborted(directory, run_id, "upgrade", "command", int(option(arguments, "--replicas")),
                                self.upgrade.baseline)
        self.in_fault = True
        try:
            with mock.patch.dict(os.environ, {"GREENGATEWAY_BEARER_TOKEN": self.tokens["upgrade"]}):
                code, self.upgrade_output = captured(importlib.import_module("qualification_reference").main,
                                                     fault[2:], runner=self)
        finally:
            self.in_fault = False
        passed = (self.upgrade.observe or ("passed" if code == 0 else "failed")) == "passed"
        start = q.utc_now() - q.timedelta(seconds=200)
        markers = []
        for seq in range(1, 81 + self.upgrade.settled):
            sent = start + q.timedelta(seconds=seq)
            ok = seq <= 30 or (passed and seq > 80)
            markers.append({"seq": seq, "sent_at": q.iso(sent), "acknowledged_at": q.iso(sent + q.timedelta(
                milliseconds=40)), "status": 200 if ok else None, "error": None if ok else "refused", "ok": ok})
        self.upgrade.markers, self.upgrade.marker_run_id = markers, run_id
        record = {"schema_version": 1, "kind": "greengateway-qualification-observation", "run_id": run_id,
                  "drill": "upgrade", "mode": "command", "fault_at": q.iso(start + q.timedelta(seconds=30.5)),
                  "fault_command_exit": code, "fault_command_seconds": 41.0,
                  "recovered_at": q.iso(start + q.timedelta(seconds=81)) if passed else None,
                  "detection_seconds": 1.5 if passed else None, "rto_seconds": self.upgrade.rto if passed else None,
                  "markers": markers, "verdict": "passed" if passed else "failed",
                  "reasons": [] if passed else ["the fault command did not exit 0",
                                                "no disruption and recovery within --timeout-seconds"]}
        (directory / "observe-upgrade.json").write_text(json.dumps(record), encoding="utf-8")
        (directory / "audit-markers.sql").write_text(q.audit_marker_sql(run_id), encoding="utf-8")
        summary = f"observation {record['verdict']}: rto_seconds={record['rto_seconds']}\n"
        return self.done(self.upgrade_output + summary, code=0 if passed else 1)

    def aborted(self, directory, run_id, drill, mode, replicas, answers):
        """An observation that aborted on its baseline, as the kit writes it: no fault injected and no fault command
        run, every traffic sample of the baseline among its markers, and no cluster sample. `answers`: (status, error)
        per sample; by default two timeouts and a 503 first, then 200s."""
        if answers is None:
            answers = [(None, "timeout"), (None, "timeout"), (503, None)] + [(200, None)] * 28
        start = q.utc_now() - q.timedelta(seconds=60)
        markers = [{"seq": seq, "sent_at": q.iso(start + q.timedelta(seconds=seq)),
                    "acknowledged_at": q.iso(start + q.timedelta(seconds=seq, milliseconds=40)), "status": status,
                    "error": error, "ok": status == 200} for seq, (status, error) in enumerate(answers, 1)]
        record = {"schema_version": 1, "kind": "greengateway-qualification-observation", "run_id": run_id,
                  "drill": drill, "mode": mode, "fault_at": None, "fault_command_exit": None,
                  "fault_command_seconds": None, "parameters": {"expected_replicas": replicas},
                  "phases": {"observed": {"traffic": q.histogram(markers)}}, "markers": markers,
                  "verdict": "aborted", "reasons": ["the baseline was not healthy, so no fault was injected"]}
        (directory / f"observe-{drill}.json").write_text(json.dumps(record), encoding="utf-8")
        (directory / "audit-markers.sql").write_text(q.audit_marker_sql(run_id), encoding="utf-8")
        return self.done("observation aborted: \n  the baseline was not healthy, so no fault was injected\n", code=1)

    @staticmethod
    def require_script(name):
        if name != "qualification.py":
            raise AssertionError(f"unexpected script {name}")

    def index(self, predicate):
        return next(i for i, call in enumerate(self.calls) if predicate(call.command))

    def kubectl_calls(self):
        return [call for call in self.calls if Path(call.command[0]).name == "kubectl"]


class DriverHarness(unittest.TestCase):
    """Runs scripts/qualification_reference.py against FakeTools. It holds no tests of its own."""

    @classmethod
    def setUpClass(cls):
        cls.qr = importlib.import_module("qualification_reference")

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="gg-reference-test-"))
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.evidence_dir = self.directory / "image-evidence"
        self.evidence_dir.mkdir()
        self.records = self.directory / "records"
        # FakeTools is the driver's clock, which moves only when the driver sleeps: the waits poll at once, and their
        # bounds stay as the driver has them, so a wait that never ends reaches its bound at once.
        self.enterContext(mock.patch.multiple(self.qr, MARKER_READ_SECONDS=0))

    def arguments(self, *drills, records=None, extra=()):
        argv = ["run", "--context", "kind-gg-ref", "--release-digest", RELEASE, "--repository", RELEASE_REPOSITORY,
                "--source-sha", SOURCE_SHA, "--source-ref", SOURCE_REF, "--evidence-dir", str(self.evidence_dir),
                "--output-dir", str(records or self.records), *extra]
        return argv + (["--drills", *drills] if drills else [])

    def run_driver(self, tools, *drills, extra=(), records=None):
        with mock.patch.dict(os.environ, {"GITHUB_SHA": "f" * 40, "GITHUB_REF": "refs/heads/other"}):
            return captured(self.qr.main, self.arguments(*drills, extra=extra, records=records), runner=tools)

    def predecessor(self):
        """The upgrade drill's four predecessor arguments, with an evidence directory that exists."""
        evidence = self.directory / "predecessor-evidence"
        evidence.mkdir(exist_ok=True)
        return ("--upgrade-from-digest", PREDECESSOR, "--upgrade-from-sha", PREDECESSOR_SHA, "--upgrade-from-ref",
                "refs/heads/main", "--upgrade-from-evidence-dir", str(evidence))

    def evidence(self, records=None):
        return json.loads(((records or self.records) / "evidence.json").read_text(encoding="utf-8"))

    def record(self, name, records=None):
        return json.loads(((records or self.records) / name).read_text(encoding="utf-8"))


class ReferenceDriverTests(DriverHarness):
    """scripts/qualification_reference.py, the driver of the reference run, with every tool faked."""

    def test_plan_lists_the_drills_in_order_without_contacting_anything(self):
        # Changed on purpose for Part 2: every Part 2 drill is built, so only Part 3's drills say that run refuses
        # them, and upgrade, which runs only with a promoted predecessor, says so when none is given. Changed on
        # purpose for Part 3: load, alert and audit-outage are built, so no drill is refused, and they run only when
        # named, so the plan of the default selection lists them as not selected.
        self.assertEqual(self.qr.DRILLS, PART1_DRILLS + LATER_DRILLS)
        self.assertEqual((self.qr.PART2, self.qr.PART3, tuple(self.qr.LATER)),
                         (PART2_DRILLS, PART3_DRILLS, tuple(d for d in PART3_DRILLS if d not in PART3_BUILT)))
        self.assertFalse(hasattr(self.qr, "BEING_BUILT"))
        tools = FakeTools()
        code, output = captured(self.qr.main, ["plan"], runner=tools)
        self.assertEqual(code, 0)
        self.assertEqual(tools.calls, [])
        positions = [output.index(f". {drill}") for drill in self.qr.DRILLS]
        self.assertEqual(positions, sorted(positions))
        for drill in REFUSED_DRILLS:
            line = next(line for line in output.splitlines() if f". {drill}" in line)
            self.assertIn("run refuses it", line)
            self.assertIn("Part 3, being built", line)
        self.assertEqual(next(line for line in output.splitlines() if ". db-failover" in line), " 7. db-failover")
        self.assertEqual(next(line for line in output.splitlines() if ". pitr" in line), " 8. pitr")
        self.assertEqual(next(line for line in output.splitlines() if ". upgrade" in line),
                         " 9. upgrade (not selected: it runs only with a promoted predecessor, --upgrade-from-*)")
        self.assertNotIn("being built", output)
        self.assertIn("REFERENCE ONLY", output)
        for expected in ("image_evidence.py verify", "qualification.py deploy", "qualification.py netpol",
                         "qualification.py observe --drill replica-loss", "qualification.py evidence",
                         "21-migrate.yaml", "job/greengateway-import", "delete pod",
                         "qualification.py observe --drill db-failover", "--expect-disruption",
                         "--run-id '<run-id>-failover'", "qualification_reference.py failover",
                         "scale 'statefulset/<current primary>' --replicas=0", "pg_promote(true, 60)",
                         # The failover's hold and the observer's values it is derived from; the wait for the real
                         # server of a PostgreSQL the image initialises; the roles step's retry.
                         "--interval 1.0 --request-timeout 5.0", "sleep 7   # the hold",
                         "exec gg-ref-postgres-primary-0 -c postgres -- pg_isready --quiet --timeout=5",
                         "exec gg-ref-upgrade-postgres-0 -c postgres -- pg_isready --quiet --timeout=5",
                         "-c 'SELECT pg_postmaster_start_time()'",
                         "a connection failure (psql exit 2) is tried again, at most 5 attempts 2 s apart, an SQL "
                         "error never",
                         "patch service gg-ref-postgres --type=json", "get endpointslices",
                         "qualification.py reconcile", "--rpo-target-seconds 5",
                         "db-failover/40-migrate-check.yaml", "delete job greengateway-migrate-check",
                         # pitr: the backup, the marker window, the switched segment, the copies, the restore.
                         "pg_basebackup '--pgdata=/var/lib/postgresql/data/pitr-<run-id>' --wal-method=stream",
                         "rm -f '/var/lib/postgresql/data/pitr-<run-id>/postgresql.auto.conf'",
                         "qualification.py observe --drill pitr-markers", "--duration-seconds 90",
                         "--run-id '<run-id>-pitr-markers'", "pg_switch_wal()", "pg_stat_archiver",
                         "ls -1 /var/lib/postgresql/wal-archive", "qualification.py observe --drill pitr-restore",
                         "--anonymous", "--url http://127.0.0.1:30081/readyz", "--run-id '<run-id>-pitr-restore'",
                         "qualification_reference.py restore", "pitr/50-namespace.yaml", "pitr/53-gateway.yaml",
                         "--cutoff '<recovery target>'", "delete namespace gg-ref-pitr --ignore-not-found --wait=true",
                         "rm -rf '/var/lib/postgresql/data/pitr-<run-id>'",
                         # upgrade: the predecessor's verification and environment, the procedure, the checks.
                         "--digest '<predecessor-digest>' --sha '<predecessor-sha>' --ref '<predecessor-ref>'",
                         "get namespace gg-ref-upgrade --ignore-not-found", "upgrade/00-namespace.yaml",
                         "upgrade/21-migrate.yaml", "upgrade/23-import.yaml", "upgrade/31-gateway.yaml",
                         "pg_dump --format=custom", "pg_restore --list",
                         "GET http://127.0.0.1:30082/readyz   # the warm-up, without the token: until it answers 200 5 "
                         "times in a row 1 s apart, at most 120 s", "qualification.py observe --drill upgrade",
                         "--url http://127.0.0.1:30082/reference/probe", "--run-id '<run-id>-upgrade'",
                         "qualification_reference.py upgrade-procedure", "--rpo-target-seconds 0",
                         "upgrade/41-migrate-check.yaml", "delete namespace gg-ref-upgrade --ignore-not-found --wait=true"):
            self.assertIn(expected, output)
        deploy = next(line for line in output.splitlines() if "qualification.py deploy" in line and "loopback" in line)
        self.assertIn("--kubectl kubectl --namespace gg-ref-upgrade   # runbook section 7", deploy)
        # Changed on purpose for Part 3: the audit-outage drill's primary outage scales its StatefulSet back up, so
        # these read the sections before Part 3's alone. db-failover never scales a StatefulSet up; only the upgrade
        # procedure scales its Deployment up.
        before_part3 = output.split("\n10. load", 1)[0]
        self.assertEqual([line.split("upgrade-procedure: ", 1)[0].strip() for line in before_part3.splitlines()
                          if "--replicas=1" in line or "--replicas=2" in line], ["", ""])
        self.assertFalse([line for line in before_part3.splitlines()
                          if "statefulset" in line and "--replicas=1" in line])
        self.assertNotIn("--replicas=1", output.split(" 7. db-failover", 1)[1].split(" 8. ", 1)[0])
        # Part 3's drills run only when named: the default selection leaves them out.
        for index, drill in enumerate(PART3_DRILLS, 10):
            self.assertEqual(next(line for line in output.splitlines() if f". {drill}" in line),
                             f"{index}. {drill} (not selected)")
        # The restore's own steps are listed under it, in order: nothing starts a gateway before the rotation.
        restore = [line for line in output.splitlines() if line.lstrip().startswith("restore: ")]
        positions = [next(i for i, line in enumerate(restore) if said in line)
                     for said in ("50-namespace.yaml", "create -f -", "51-postgres.yaml", "pg_is_in_recovery()",
                                  "PASSWORD NULL", "52-checks.yaml", "53-gateway.yaml")]
        self.assertEqual(positions, sorted(positions))
        # The upgrade procedure's own steps, in order: no new replica before the old ones are gone and the release's
        # migrate up and migrate check completed.
        procedure = [line for line in output.splitlines() if line.lstrip().startswith("upgrade-procedure: ")]
        positions = [next(i for i, line in enumerate(procedure) if said in line)
                     for said in ("get deployment greengateway", "--replicas=0", "get pods -l app=greengateway",
                                  "40-upgrade.yaml", "get job greengateway-upgrade", "41-migrate-check.yaml",
                                  "get job greengateway-migrate-check", "set image", "--replicas=1", "rollout status",
                                  "--replicas=2")]
        self.assertEqual(positions, sorted(positions))
        code, output = captured(self.qr.main, ["plan", "--context", "kind-gg-ref", "--release-digest", RELEASE],
                                runner=tools)
        self.assertEqual((code, tools.calls), (0, []))
        self.assertIn("--context kind-gg-ref", output)
        self.assertIn(RELEASE, output)
        # With a predecessor, upgrade is selected by default, and the plan names it.
        code, output = captured(self.qr.main, ["plan", *self.predecessor()], runner=tools)
        self.assertEqual((code, tools.calls), (0, []))
        self.assertEqual(next(line for line in output.splitlines() if ". upgrade" in line), " 9. upgrade")
        self.assertIn(f"--digest {PREDECESSOR} --sha {PREDECESSOR_SHA} --ref refs/heads/main", output)
        self.assertIn(f"--from-image 'ghcr.io/<owner/repo>@{PREDECESSOR}'", output)

    def test_plan_from_a_subdirectory_leaves_values_unchanged(self):
        # Only absolute paths under the repository are shown relative to it; every other value is shown
        # as given, wherever the driver runs from.
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(ROOT / "scripts")
        code, output = captured(self.qr.main, ["plan", "--source-ref", "refs/heads/main",
                                               "--repository", RELEASE_REPOSITORY], runner=FakeTools())
        self.assertEqual(code, 0, output)
        self.assertIn("scripts/image_evidence.py verify --repository " + RELEASE_REPOSITORY, output)
        self.assertIn("--ref refs/heads/main", output)
        self.assertIn("artifacts/qualification/<run-id>", output)
        self.assertNotIn("scripts/--", output)
        self.assertNotIn("scripts/refs/", output)
        self.assertNotIn("scripts/artifacts/", output)

    def test_bootstrap_runs_tls_roles_migrate_grants_import_in_order(self):
        tools = FakeTools()
        code, output = self.run_driver(tools, "release", "bootstrap")
        self.assertEqual(code, 0, output)
        commands = [" ".join(call.command) for call in tools.calls]

        def first(*parts):
            return next(i for i, command in enumerate(commands) if all(part in command for part in parts))
        # " create -f -" whole: the openssl command holds -CAcreateserial, and a temporary path can hold "-f".
        order = [first("openssl", "req", "-x509"), first("openssl", "x509", "-req"), first("apply", "00-namespaces"),
                 first(" create -f -"), first("apply", "10-postgres-primary"),
                 first("rollout", "statefulset/gg-ref-postgres-primary"), first("apply", "11-bootstrap-roles"),
                 first("wait", "job/gg-ref-bootstrap-roles"), first("apply", "12-postgres-standby"),
                 first("apply", "20-gateway-config"), first("apply", "21-migrate"),
                 first("wait", "job/greengateway-migrate"), first("apply", "22-grants"),
                 first("wait", "job/gg-ref-grants"), first("apply", "23-import"),
                 first("wait", "job/greengateway-import"), first("apply", "30-network-policies"),
                 first("apply", "31-gateway"), first("rollout", "deployment/greengateway")]
        self.assertEqual(order, sorted(order))
        self.assertLess(first("image_evidence.py", "verify"), order[0])
        # Every overlay file is applied once, in name order, with the release and the runner CIDR written in.
        # Changed on purpose for Part 3: the alert drill, not bootstrap, applies the monitoring stack.
        self.assertEqual([name for name, _ in tools.applied],
                         sorted(path.name for path in reference_files() if path.name != "40-monitoring.yaml"))
        image = f"{GATEWAY_REPOSITORY}@{RELEASE}"
        for name, text in tools.applied:
            with self.subTest(name=name):
                self.assertTrue(text.startswith(REFERENCE_BANNER))
                self.assertNotIn("878e6c904da65683ca72d312a529ad79984a6978", text)
                self.assertEqual(text.count(image), 1 if name in ("21-migrate.yaml", "23-import.yaml",
                                                                  "31-gateway.yaml") else 0)
        policies = dict(tools.applied)["30-network-policies.yaml"]
        self.assertIn(f"cidr: {KIND_CIDR}", policies)
        self.assertNotIn("172.18.0.0/16", policies)
        # The generated objects: created (never applied, so no copy lands in an annotation), from stdin only.
        self.assertEqual(len(tools.created), 1)
        created = {(item["metadata"]["namespace"], item["kind"], item["metadata"]["name"]): item
                   for item in tools.created[0]["items"]}
        expected = {
            ("gg-ref-deps", "Secret", "gg-ref-postgres-tls"): {"server.crt", "server.key", "ca.pem"},
            ("gg-ref-deps", "Secret", "gg-ref-postgres-superuser"): {"password"},
            ("gg-ref-deps", "Secret", "gg-ref-role-passwords"): {"runtime", "migration", "replication"},
            ("gg-ref-deps", "ConfigMap", "gg-ref-jwks"): {"jwks.json"},
            ("gg-ref", "Secret", "gg-ref-database-url-runtime"): {"database-url"},
            ("gg-ref", "Secret", "gg-ref-database-url-migration"): {"database-url"},
            ("gg-ref", "Secret", "gg-ref-rate-limit-key"): {"rate-limit.primary"},
            ("gg-ref", "Secret", "gg-ref-database-ca"): {"ca.pem"},
            ("gg-ref", "ConfigMap", "gg-ref-reference-policy"): {"policy.json"},
        }
        self.assertEqual({key: set(item["data"]) for key, item in created.items()}, expected)

        def secret(namespace, name, key):
            return base64.b64decode(created[(namespace, "Secret", name)]["data"][key])
        self.assertEqual(len(secret("gg-ref", "gg-ref-rate-limit-key", "rate-limit.primary")), 32)
        passwords = {key: secret("gg-ref-deps", "gg-ref-role-passwords", key).decode()
                     for key in ("runtime", "migration", "replication")}
        self.assertEqual(len(set(passwords.values()) | {secret("gg-ref-deps", "gg-ref-postgres-superuser",
                                                               "password").decode()}), 4)
        for role, key in (("greengateway", "runtime"), ("greengateway_migrator", "migration")):
            dsn = secret("gg-ref", f"gg-ref-database-url-{key}", "database-url").decode()
            self.assertEqual(dsn, f"postgresql://{role}:{passwords[key]}@gg-ref-postgres.gg-ref-deps.svc.cluster.local"
                                  ":5432/greengateway\n")
        jwks = json.loads(created[("gg-ref-deps", "ConfigMap", "gg-ref-jwks")]["data"]["jwks.json"])
        self.assertEqual([(k["kty"], k["alg"], k["use"], k["e"]) for k in jwks["keys"]],
                         [("RSA", "RS256", "sig", "AQAB")])
        self.assertNotIn("d", jwks["keys"][0])
        policy = created[("gg-ref", "ConfigMap", "gg-ref-reference-policy")]["data"]["policy.json"]
        self.assertEqual(json.loads(policy), json.loads((REFERENCE_KIT / "policy.json").read_text(encoding="utf-8")))
        certificate = next(path for path in tools.paths if path.name == "server.crt")
        self.assertFalse(certificate.parent.exists(), "the private work directory is removed after the run")
        # Nothing generated reaches an argument, the terminal or a record.
        values = list(passwords.values()) + [jwks["keys"][0]["n"]]
        for value in values:
            self.assertFalse(any(value in part for call in tools.calls for part in call.command))
            self.assertNotIn(value, output)
            for path in self.records.rglob("*"):
                if path.is_file():
                    self.assertNotIn(value, path.read_text(encoding="utf-8"))
        record = json.loads((self.records / "bootstrap.json").read_text(encoding="utf-8"))
        self.assertEqual((record["verdict"], record["image"], record["runner_cidr"]), ("passed", image, KIND_CIDR))
        self.assertEqual([step["step"] for step in record["steps"]][-6:],
                         ["gateway-config", "migrate", "grants", "import", "network-policies", "gateway"])
        # An operator-supplied CIDR replaces the docker lookup; a public or catch-all one is refused.
        tools = FakeTools()
        code, _ = captured(self.qr.main, self.arguments("release", "bootstrap", records=self.directory / "second",
                                                        extra=("--runner-cidr", "10.200.0.0/16")), runner=tools)
        self.assertEqual(code, 0)
        self.assertFalse(any(Path(call.command[0]).name == "docker" for call in tools.calls))
        self.assertIn("cidr: 10.200.0.0/16", dict(tools.applied)["30-network-policies.yaml"])
        for cidr in ("0.0.0.0/0", "8.8.8.0/24", "10.0.0.1/8"):
            tools = FakeTools()
            code, _ = captured(self.qr.main, self.arguments(extra=("--runner-cidr", cidr)), runner=tools)
            self.assertEqual((code, tools.calls), (2, []))
        # A range that overlaps the reference cluster's pod or Service range would admit those too.
        config = REFERENCE_KIND_CONFIG.read_text(encoding="utf-8")
        self.assertIn('podSubnet: "10.244.0.0/16"', config)
        self.assertIn('serviceSubnet: "10.96.0.0/16"', config)
        for cidr in ("10.0.0.0/8", "10.244.3.0/24", "10.96.0.0/12"):
            tools = FakeTools()
            code, output = captured(self.qr.main, self.arguments(extra=("--runner-cidr", cidr)), runner=tools)
            self.assertEqual((code, tools.calls), (2, []), cidr)
            self.assertIn("overlaps the reference cluster's", output)

    def test_bootstrap_uses_the_primary_only_once_its_real_server_is_up(self):
        # The image initialises the reference primary too: its first start runs a temporary server on the pod's socket
        # only, then restarts into the real one, so the pod can be Ready before the real server is up (reference run
        # 48577060297 met that restart in the upgrade drill's scratch PostgreSQL). After the rollout, bootstrap waits
        # until the primary accepts a TLS connection over TCP, verified for the Service name the clients dial, and
        # shows one postmaster start time in two reads 3 s apart; only then does the roles Job connect.
        tools = FakeTools(postgres=FakePostgres(startup=("temp", "temp", "down", "down")))
        code, output = self.run_driver(tools, "release", "bootstrap")
        self.assertEqual(code, 0, output)
        commands = [" ".join(call.command) for call in tools.calls]
        rollout = next(i for i, command in enumerate(commands) if "rollout status statefulset/gg-ref-postgres-primary"
                       in command)
        roles = next(i for i, command in enumerate(commands) if "11-bootstrap-roles" in command)
        checks = [i for i, command in enumerate(commands) if "gg-ref-postgres-primary-0" in command]
        self.assertEqual([("pg_isready" in commands[i], "pg_postmaster_start_time()" in commands[i]) for i in checks],
                         [(False, True), (True, False), (False, True), (False, True), (False, True), (True, False),
                          (False, True)])
        self.assertTrue(rollout < checks[0] and checks[-1] < roles)
        self.assertEqual(tools.postgres.startup, [])
        for pod, ping in tools.postgres.pings:
            self.assertEqual((pod, ping[:3]), ("gg-ref-postgres-primary-0", ["pg_isready", "--quiet", "--timeout=5"]))
            self.assertEqual(ping[3], "--dbname=host=gg-ref-postgres.gg-ref-deps.svc.cluster.local hostaddr=127.0.0.1 "
                                      "port=5432 dbname=greengateway user=postgres sslmode=verify-full "
                                      "sslrootcert=/etc/postgresql/tls/ca.pem gssencmode=disable")
        self.assertIn("reference bootstrap: primary: gg-ref-postgres-primary-0 runs the image's real server, not its "
                      "temporary first-start one: it accepted a TLS connection over TCP verified for "
                      "gg-ref-postgres.gg-ref-deps.svc.cluster.local against the run's CA, and its postmaster start "
                      "time was the same in two reads 3 s apart, after 9.0 s", output)
        # A primary that never answers fails bootstrap at that step, at its 120 s bound, and no roles Job runs.
        tools = FakeTools(postgres=FakePostgres(startup=("down",) * 100))
        records = self.directory / "never"
        code, output = self.run_driver(tools, "release", "bootstrap", records=records)
        self.assertEqual(code, 1, output)
        bootstrap = self.record("bootstrap.json", records)
        self.assertEqual(([s["step"] for s in bootstrap["steps"] if s["status"] == "failed"], bootstrap["reasons"]),
                         (["primary"], ["gg-ref-postgres-primary-0 was not the image's real, stable server within "
                                        "120 s: psql could not read its postmaster start time over the pod's socket"]))
        self.assertFalse(any("11-bootstrap-roles" in " ".join(call.command) for call in tools.calls))
        self.assertEqual(tools.now, 120.0)

    def test_bootstrap_never_reuses_existing_namespaces(self):
        tools = FakeTools(existing="namespace/gg-ref\n")
        code, output = self.run_driver(tools, "release", "bootstrap")
        self.assertEqual(code, 2, output)
        self.assertEqual(tools.applied, [])
        self.assertEqual(tools.created, [])
        self.assertIn("already exist", output)

    def test_run_passes_source_sha_ref_and_evidence_dir_to_image_evidence(self):
        trusted_root = self.directory / "trusted_root.jsonl"
        trusted_root.write_text("{}\n", encoding="utf-8")
        tools = FakeTools()
        code, output = self.run_driver(tools, "release", extra=("--trusted-root", str(trusted_root),
                                                                "--gh", "/opt/gh/bin/gh"))
        self.assertEqual(code, 0, output)
        verify = [call for call in tools.calls if call.command[0] == sys.executable]
        self.assertEqual(Path(verify[0].command[1]).name, "image_evidence.py")
        command = verify[0].command
        self.assertEqual(command[2], "verify")
        self.assertEqual((option(command, "--repository"), option(command, "--digest"), option(command, "--sha"),
                          option(command, "--ref"), Path(option(command, "--evidence")),
                          option(command, "--trusted-root"), option(command, "--gh")),
                         (RELEASE_REPOSITORY, RELEASE, SOURCE_SHA, SOURCE_REF, self.evidence_dir,
                          str(trusted_root), "/opt/gh/bin/gh"))
        # Explicit identity only: the job's own GITHUB_SHA and GITHUB_REF never reach the verifier.
        for name in ("GITHUB_SHA", "GITHUB_REF", "CANDIDATE_DIGEST", "GITHUB_REPOSITORY"):
            self.assertNotIn(name, verify[0].env)
        record = json.loads((self.records / "release.json").read_text(encoding="utf-8"))
        self.assertEqual((record["verdict"], record["source_sha"], record["source_ref"], record["candidate_digest"]),
                         ("passed", SOURCE_SHA, SOURCE_REF, RELEASE))
        # A verification that fails, or that verified another identity, stops every drill that would deploy it.
        tools = FakeTools(release="error")
        code, output = captured(self.qr.main, self.arguments(*PART1_DRILLS, records=self.directory / "failed"),
                                runner=tools)
        self.assertEqual(code, 1, output)
        self.assertEqual(tools.applied, [])
        self.assertFalse(any(Path(call.command[0]).name == "kubectl" and "get" not in call.command
                             for call in tools.calls))

    def test_a_missing_or_malformed_digest_or_source_exits_2(self):
        valid = self.arguments()
        replacements = [("--release-digest", "sha256:" + "A" * 64), ("--release-digest", "latest"),
                        ("--source-sha", "abc123"), ("--source-sha", "G" * 40),
                        ("--source-ref", "refs/heads/feature"), ("--source-ref", "main"),
                        ("--repository", "not a repository"), ("--context", "--kubeconfig=/tmp/x"),
                        ("--evidence-dir", str(self.directory / "absent"))]
        for name, value in replacements:
            with self.subTest(name=name, value=value):
                argv = list(valid)
                argv[argv.index(name) + 1] = value
                tools = FakeTools()
                code, _ = captured(self.qr.main, argv, runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
        for name in ("--release-digest", "--source-sha", "--source-ref", "--repository", "--evidence-dir",
                     "--context"):
            with self.subTest(missing=name):
                argv = list(valid)
                index = argv.index(name)
                del argv[index:index + 2]
                tools = FakeTools()
                code, _ = captured(self.qr.main, argv, runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
        # Changed on purpose for Part 2: every Part 2 drill is built, and refused here only for want of bootstrap.
        for drill in LATER_DRILLS:
            with self.subTest(drill=drill):
                tools = FakeTools()
                code, output = captured(self.qr.main, self.arguments("netpol", drill), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
                self.assertIn(f"{drill} belongs to Part" if drill in REFUSED_DRILLS
                              else f"{drill} needs bootstrap in the same run", output)
        # A deploy only of a release this run verified; the drill token only from this run's key.
        for drills in (("bootstrap",), ("replica-loss",), ("release", "replica-loss")):
            with self.subTest(drills=drills):
                tools = FakeTools()
                code, _ = captured(self.qr.main, self.arguments(*drills), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
        tools = FakeTools()
        code, _ = captured(self.qr.main, self.arguments(extra=("--trusted-root", str(self.evidence_dir))),
                           runner=tools)
        self.assertEqual((code, tools.calls), (2, []))
        plain = ("--probe-url", "http://192.0.2.10:30080/reference/probe")
        code, _ = captured(self.qr.main, self.arguments(extra=plain), runner=tools)
        self.assertEqual((code, tools.calls), (2, []))

    def test_a_failed_drill_exits_1_and_keeps_its_record(self):
        tools = FakeTools(netpol="failed")
        code, output = self.run_driver(tools, *PART1_DRILLS)
        self.assertEqual(code, 1, output)
        self.assertIn("egress-to-deny-target", output)
        self.assertIn("not enforced", output)
        self.assertTrue((self.records / "netpol" / "netpol.json").is_file())
        record = json.loads((self.records / "netpol.json").read_text(encoding="utf-8"))
        self.assertEqual((record["drill"], record["verdict"]), ("netpol", "failed"))
        evidence = json.loads((self.records / "evidence.json").read_text(encoding="utf-8"))
        network = evidence["drills"]["network_policy"]
        self.assertEqual(network["status"], "failed")
        self.assertEqual(network["records"], ["netpol.json", "netpol/netpol.json"])
        self.assertEqual(q.evidence_problems(evidence), [])
        # A failed network policy drill does not hide the replica-loss result.
        self.assertEqual(evidence["drills"]["replica_loss"]["status"], "passed")
        # A failed bootstrap step is named, and nothing that needs the deployment runs after it.
        tools = FakeTools(wait_failures={"job/greengateway-migrate"})
        records = self.directory / "bootstrap-failed"
        code, output = captured(self.qr.main, self.arguments(*PART1_DRILLS, records=records), runner=tools)
        self.assertEqual(code, 1, output)
        self.assertIn("migrate", output)
        record = json.loads((records / "bootstrap.json").read_text(encoding="utf-8"))
        self.assertEqual((record["verdict"], record["steps"][-1]["step"], record["steps"][-1]["status"]),
                         ("failed", "migrate", "failed"))
        self.assertNotIn("22-grants.yaml", [name for name, _ in tools.applied])
        self.assertFalse(any(call.command[0] == sys.executable and call.command[2] in ("netpol", "observe")
                             for call in tools.calls))
        evidence = json.loads((records / "evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["drills"]["deploy_verification"]["status"], "failed")
        self.assertEqual(evidence["drills"]["network_policy"]["status"], "not_run")
        self.assertEqual(q.evidence_problems(evidence), [])

    def test_an_unexpected_local_error_is_recorded_and_the_evidence_is_still_written(self):
        # An OSError inside a drill is a failed drill with a fixed message, never a traceback without evidence.
        tools = FakeTools()
        private = "/private/gg-reference-x/tls/ca.key"
        with mock.patch.object(self.qr.Run, "make_tls", side_effect=PermissionError(13, "Permission denied", private)):
            code, output = self.run_driver(tools, "release", "bootstrap")
        self.assertEqual(code, 1, output)
        self.assertNotIn(private, output)
        record = json.loads((self.records / "bootstrap.json").read_text(encoding="utf-8"))
        self.assertEqual((record["verdict"], record["reasons"]),
                         ("failed", ["a local file or process operation failed: Permission denied"]))
        self.assertNotIn(private, json.dumps(record))
        evidence = json.loads((self.records / "evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["drills"]["deploy_verification"]["status"], "failed")
        self.assertEqual(q.evidence_problems(evidence), [])
        # A verification record that is not an object fails the release drill instead of crashing.
        records = self.directory / "not-an-object"
        code, output = captured(self.qr.main, self.arguments("release", records=records),
                                runner=FakeTools(release="not-an-object"))
        self.assertEqual(code, 1, output)
        self.assertEqual(json.loads((records / "release.json").read_text(encoding="utf-8"))["verdict"], "failed")
        self.assertTrue((records / "evidence.json").is_file())
        # A tool that exists but cannot be started is environment, like a missing one: exit 2 territory.
        with mock.patch.object(self.qr.subprocess, "run", side_effect=PermissionError(13, "Permission denied")):
            with self.assertRaisesRegex(q.InputError, r"^kubectl could not be started: Permission denied$"):
                self.qr.Runner().run(["/opt/bin/kubectl", "version"])

    def test_a_kit_command_that_refuses_its_input_is_inconclusive_and_exits_2(self):
        tools = FakeTools()
        original = tools.script

        def refusing(name, arguments, env):
            if name == "qualification.py" and arguments[0] == "netpol":
                return tools.done(code=2)
            return original(name, arguments, env)
        tools.script = refusing
        code, output = self.run_driver(tools, *PART1_DRILLS)
        self.assertEqual(code, 2, output)
        self.assertIn("qualification.py netpol refused its input (exit 2)", output)
        self.assertNotIn("could not decide", output)
        self.assertEqual(json.loads((self.records / "netpol.json").read_text(encoding="utf-8"))["verdict"],
                         "inconclusive")
        self.assertIn("reference replica-loss: skipped, an earlier drill was inconclusive", output)
        self.assertTrue((self.records / "evidence.json").is_file())

    def test_the_written_evidence_passes_the_evidence_check_and_is_not_signed(self):
        # Changed on purpose for Part 2: the run takes the default selection, every Part 1 drill, db-failover
        # and pitr, and database_failover and backup_pitr are passed with all five measurements each.
        tools = FakeTools()
        code, output = self.run_driver(tools)
        self.assertEqual(code, 0, output)
        self.assertEqual([json.loads((self.records / f"{drill}.json").read_text(encoding="utf-8"))["drill"]
                          for drill in PART1_DRILLS + ("db-failover", "pitr")],
                         list(PART1_DRILLS + ("db-failover", "pitr")))
        evidence = json.loads((self.records / "evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(q.evidence_problems(evidence), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"),
                                          "--records-dir", str(self.records)]), 0)
        self.assertTrue(any(call.command[0] == sys.executable and call.command[2] == "evidence"
                            for call in tools.calls))
        self.assertIs(evidence["sign_off"]["approved"], False)
        self.assertEqual(evidence["kind"], q.EVIDENCE_KIND)
        self.assertEqual(evidence["environment"], {
            "label": "reference", "platform": "kind, 1 node", "kubernetes_version": "v1.33.1",
            "cni": "kindnet (kindest/kindnetd:v20250512-df8de77b)",
            "database_platform": "postgres:16 primary and streaming standby, scripted promotion; after the "
                                 "db-failover drill the promoted standby gg-ref-postgres-standby serves alone, "
                                 "gg-ref-postgres-primary at 0 replicas (reference)",
            "deployment_mode": "cluster", "replicas": 2})
        self.assertEqual(evidence["release"], {"source_revision": SOURCE_SHA, "image_index_digest": RELEASE,
                                               "provenance_record": "release.json"})
        self.assertIn("reference targets, not SLOs", evidence["slo_source"])
        drills = evidence["drills"]
        self.assertEqual({name: drill["status"] for name, drill in drills.items()},
                         {name: "passed" if name in ("deploy_verification", "network_policy", "replica_loss",
                                                     "database_failover", "backup_pitr")
                          else "not_run" for name in q.EVIDENCE_DRILLS})
        self.assertEqual(drills["deploy_verification"]["records"],
                         ["release.json", "bootstrap.json", "deploy-static.json", "deploy-static/deploy.json",
                          "deploy-live.json", "deploy-live/deploy.json"])
        self.assertEqual(drills["replica_loss"]["measured"], {"rto_seconds": 4.0})
        self.assertEqual(drills["database_failover"]["measured"], {
            "rto_seconds": 5.5, "rto_target_seconds": 30, "rpo_seconds": 0.0, "rpo_target_seconds": 5,
            "audit_markers_missing_during_outage": 5})
        self.assertEqual(drills["backup_pitr"]["measured"], {
            "restore_duration_seconds": 45.5, "rto_target_seconds": 60, "recovery_point_gap_seconds": 0.48,
            "rpo_target_seconds": 5, "restore_checks_passed": 5})
        # No predecessor was given, so upgrade was not selected, and its entry says why.
        self.assertIn("upgrade not selected", drills["upgrade"]["notes"])
        self.assertIn("Not run: no promoted predecessor release was given", drills["upgrade"]["notes"])
        self.assertEqual(set(drills["upgrade"]["measured"].values()), {None})
        # Changed on purpose for Part 3: every Part 3 drill is built but runs only when named, and the evidence
        # of each one that was not selected says so.
        self.assertTrue(drills["load_slo"]["notes"].startswith(
            "Reference run (Part 3), not a production qualification: load not selected."))
        self.assertEqual(set(drills["load_slo"]["measured"].values()), {None})
        for name, drill in (("alert_delivery", "alert"), ("audit_outage_decision", "audit-outage")):
            self.assertEqual(drills[name]["notes"], f"Reference run (Part 3), not a production qualification: {drill} "
                                                    f"not selected. Kit revision {'f' * 40} (refs/heads/other).")
            self.assertEqual(set(drills[name]["measured"].values()), {None})
        self.assertIn(KIND_CIDR, drills["network_policy"]["notes"])
        self.assertIn("also covers the cluster nodes' own addresses", drills["network_policy"]["notes"])
        self.assertIn("proved only when replica-loss passed in this run", drills["network_policy"]["notes"])
        # The kit that ran is named from the job's own GITHUB_SHA and GITHUB_REF, never as the release.
        for name in ("deploy_verification", "network_policy", "replica_loss", "database_failover", "backup_pitr"):
            self.assertIn(f"Kit revision {'f' * 40} (refs/heads/other).", drills[name]["notes"])
        self.assertNotIn("f" * 40, json.dumps(evidence["release"]))
        for path in (drills["deploy_verification"]["records"] + drills["replica_loss"]["records"]
                     + drills["database_failover"]["records"] + drills["backup_pitr"]["records"]):
            self.assertTrue((self.records / path).is_file(), path)
        # The static check ran for real against the rendered overlay and the release digest.
        static = json.loads((self.records / "deploy-static" / "deploy.json").read_text(encoding="utf-8"))
        self.assertEqual((static["mode"], static["verdict"], static["expected"]["image_digest"]),
                         ("manifest", "passed", RELEASE))
        # The drill token: minted with this run's key, handed over only in the environment, recorded nowhere.
        token = tools.token
        header, claims = (decode_segment(part) for part in token.split(".")[:2])
        self.assertEqual((header["alg"], claims["iss"], claims["aud"], claims["roles"]),
                         ("RS256", "greengateway-qualification-reference", "greengateway-qualification-reference",
                          ["qualification-drill"]))
        self.assertLessEqual(claims["exp"] - claims["iat"], 3600)
        observations = [call for call in tools.calls
                        if call.command[0] == sys.executable and call.command[2] == "observe"]
        self.assertEqual([option(call.command, "--drill") for call in observations],
                         ["replica-loss", "db-failover", "pitr-markers", "pitr-restore"])
        observe = observations[0]
        self.assertEqual(option(observe.command, "--url"), "http://127.0.0.1:30080/reference/probe")
        fault = observe.command[observe.command.index("--") + 1:]
        self.assertEqual(fault[1:5], ["--context", "kind-gg-ref", "--namespace", "gg-ref"])
        self.assertEqual(fault[5:8], ["delete", "pod", "greengateway-5c9d7-ab3cd"])
        # Each observation of the audited probe route got its own token, and only those got one: the restore's
        # observation probes the scratch gateway's /readyz anonymously.
        audited = observations[:3]
        self.assertEqual([call.env["GREENGATEWAY_BEARER_TOKEN"] for call in audited],
                         [tools.tokens["replica-loss"], tools.tokens["db-failover"], tools.tokens["pitr"]])
        self.assertEqual(len(set(tools.tokens[name] for name in ("replica-loss", "db-failover", "pitr"))), 3)
        self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", observations[3].env)
        self.assertIsNone(tools.tokens["pitr-restore"])
        minted = [tools.tokens[name] for name in ("replica-loss", "db-failover", "pitr")]
        for call in tools.calls:
            for token in minted:
                self.assertFalse(any(token in part for part in call.command))
            if not any(call is observation for observation in audited) and call.env is not None:
                self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", call.env)
        for token in minted:
            self.assertNotIn(token, output)
            for path in self.records.rglob("*"):
                if path.is_file():
                    self.assertNotIn(token.split(".")[2], path.read_text(encoding="utf-8"))

    def test_the_evidence_names_calico_and_its_version_on_the_reference_cluster(self):
        # The workflow installs Calico from its manifest, which puts calico-node in kube-system,
        # with every image pinned as name:tag@digest; the evidence keeps the name and tag.
        pinned = "quay.io/calico/node:v3.33.1@sha256:" + "c" * 64
        tools = FakeTools(cni=("calico-node", pinned))
        code, output = self.run_driver(tools, *PART1_DRILLS)
        self.assertEqual(code, 0, output)
        evidence = json.loads((self.records / "evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["environment"]["cni"], "calico-node (calico/node:v3.33.1)")
        self.assertEqual(q.evidence_problems(evidence), [])


def joined(call):
    return " ".join(call.command)


class ReferenceFailoverTests(DriverHarness):
    """The db-failover drill of the reference run (#389 Part 2) and its fault command, against FakePostgres."""

    def run_failover(self, postgres, fence="gg-ref-postgres-primary", promote="gg-ref-postgres-standby"):
        """The fault command on its own, as observe would run it, with the count snapshot the drill takes."""
        tools = FakeTools(postgres=postgres)
        snapshot = self.directory / "counts.json"
        snapshot.write_text(json.dumps({"counts": [{"table": table, "rows": postgres.counts[table]}
                                                   for table in self.qr.COUNTED_TABLES]}), encoding="utf-8")
        folder = self.directory / "failover-records"
        code, output = captured(self.qr.main, ["failover", "--context", "kind-gg-ref", "--kubectl", "kubectl",
                                               "--fence", fence, "--promote", promote, "--counts", str(snapshot),
                                               "--records-dir", str(folder)], runner=tools)
        return code, output, tools, json.loads((folder / "failover.json").read_text(encoding="utf-8"))

    @staticmethod
    def first(tools, predicate):
        return next(i for i, call in enumerate(tools.calls) if predicate(call))

    @staticmethod
    def last(tools, predicate):
        return max(i for i, call in enumerate(tools.calls) if predicate(call))

    def test_the_failover_command_scales_the_old_primary_to_zero(self):
        postgres = FakePostgres()
        code, output, tools, record = self.run_failover(postgres)
        self.assertEqual(code, 0, output)
        primary_pods = "get pods -l app.kubernetes.io/name=gg-ref-postgres,postgres-instance=primary"
        order = [self.first(tools, lambda c: self.qr.IN_RECOVERY_SQL in c.command),
                 self.first(tools, lambda c: "scale statefulset/gg-ref-postgres-primary --replicas=0" in joined(c)),
                 self.last(tools, lambda c: primary_pods in joined(c)),
                 self.first(tools, lambda c: self.qr.PROMOTE_SQL in c.command),
                 self.first(tools, lambda c: c.stdin == self.qr.CHECKS_SQL),
                 self.first(tools, lambda c: "patch service gg-ref-postgres" in joined(c)),
                 self.last(tools, lambda c: "get endpointslices" in joined(c))]
        self.assertEqual(order, sorted(order))
        self.assertEqual(self.qr.PROMOTE_SQL, "SELECT pg_promote(true, 60)")
        # The fenced pod was listed while it terminated and was gone before the promotion, and again at the end of
        # the hold (ReferenceFailoverTests.test_the_failover_command_holds_the_fenced_state_before_the_promotion).
        self.assertEqual(sum(primary_pods in joined(call) for call in tools.calls), 3)
        self.assertEqual(postgres.pods("app.kubernetes.io/name=gg-ref-postgres,postgres-instance=primary"),
                         {"items": []})
        patch = next(call for call in tools.calls if "patch" in call.command)
        self.assertEqual(json.loads(option(patch.command, "-p")), [
            {"op": "test", "path": "/spec/selector/postgres-instance", "value": "primary"},
            {"op": "replace", "path": "/spec/selector/postgres-instance", "value": "standby"}])
        self.assertEqual((postgres.selector["postgres-instance"], postgres.replicas),
                         ("standby", {"gg-ref-postgres-primary": 0, "gg-ref-postgres-standby": 1}))
        self.assertFalse(any("--replicas=1" in joined(call) for call in tools.calls))
        self.assertEqual(record["verdict"], "passed")
        self.assertEqual([(step["step"], step["status"]) for step in record["steps"]],
                         [(step, "passed") for step in FAILOVER_STEPS])
        self.assertEqual([(check["check"], check["status"]) for check in record["checks"]],
                         [(2, "passed"), (3, "passed"), (4, "passed"), (5, "passed")])
        self.assertEqual([entry["table"] for entry in record["counts_after"]], list(self.qr.COUNTED_TABLES))
        self.assertEqual(q.secret_findings(record), [])
        for step in FAILOVER_STEPS:
            self.assertIn(f"reference failover: {step}: ", output)
        self.assertIn("reference failover: passed", output)
        # With the Service on the standby (an earlier promotion), the roles swap: nothing is named by role.
        postgres = FakePostgres(serving="standby")
        code, output, tools, record = self.run_failover(postgres, fence="gg-ref-postgres-standby",
                                                        promote="gg-ref-postgres-primary")
        self.assertEqual(code, 0, output)
        patch = next(call for call in tools.calls if "patch" in call.command)
        self.assertEqual([op["value"] for op in json.loads(option(patch.command, "-p"))], ["standby", "primary"])
        self.assertEqual(postgres.replicas, {"gg-ref-postgres-primary": 1, "gg-ref-postgres-standby": 0})
        # Refusals change nothing and exit 2; failures after the fence exit 1 and leave the old primary at 0.
        not_standby = FakePostgres()
        not_standby.in_recovery["gg-ref-postgres-standby"] = False
        # The Service must select --fence alone. In these two cases every other precondition holds (--promote is a
        # ready standby in recovery, and one selector label tells the two apart), so only that check refuses them:
        # without it the first would fence the primary no Service sends traffic to, and the second the primary
        # while the Service sends traffic to the standby.
        selects_neither, selects_the_standby = FakePostgres(), FakePostgres()
        selects_neither.selector["postgres-instance"] = "replica"
        selects_the_standby.selector["postgres-instance"] = "standby"
        cases = {
            "the Service does not select --fence": (FakePostgres(), ("gg-ref-postgres-standby",
                                                                    "gg-ref-postgres-primary"), 2, "preconditions"),
            "the Service selects neither StatefulSet": (selects_neither, (), 2, "preconditions"),
            "the Service selects --promote, not --fence": (selects_the_standby, (), 2, "preconditions"),
            "the standby is out of recovery": (not_standby, (), 2, "preconditions"),
            "pg_promote() reports nothing": (FakePostgres(promote="f"), (), 1, "promote"),
            "a restore check fails": (FakePostgres(counts_after={"service_tokens": 1}), (), 1, "checks"),
            "the binding names another deployment": (FakePostgres(binding="another-deployment"), (), 1, "checks"),
        }
        for case, (postgres, names, expected, failed_step) in cases.items():
            with self.subTest(case=case):
                code, output, tools, record = self.run_failover(postgres, *names)
                self.assertEqual(code, expected, output)
                self.assertEqual(record["verdict"], "refused" if expected == 2 else "failed")
                self.assertEqual([step["step"] for step in record["steps"] if step["status"] == "failed"],
                                 [failed_step])
                self.assertIn(f"at step {failed_step}", output)
                self.assertFalse(any("patch" in call.command for call in tools.calls))
                self.assertFalse(any("--replicas=1" in joined(call) for call in tools.calls))
                self.assertEqual(any("scale" in call.command for call in tools.calls), expected == 1)
                self.assertEqual(any(self.qr.PROMOTE_SQL in call.command for call in tools.calls),
                                 failed_step not in ("preconditions", "fenced"))
                self.assertNotIn("another-deployment", output + json.dumps(record))
        for postgres in (selects_neither, selects_the_standby):
            self.assertEqual(postgres.replicas, {"gg-ref-postgres-primary": 1, "gg-ref-postgres-standby": 1})
            self.assertEqual(postgres.in_recovery["gg-ref-postgres-standby"], True)
        self.assertIn("the Service gg-ref-postgres does not select gg-ref-postgres-primary alone, so it is not the "
                      "primary to fence", self.run_failover(selects_the_standby)[1])
        self.assertIn("restore check 5 failed", self.run_failover(FakePostgres(counts_after={"service_tokens": 1}))[1])
        # A fenced pod that does not go away stops the drill at the fence's own bound, 120 s by the driver's clock,
        # before anything is promoted.
        code, output, tools, record = self.run_failover(FakePostgres(lingering=10 ** 6))
        self.assertEqual((code, [s["step"] for s in record["steps"] if s["status"] == "failed"]), (1, ["fenced"]))
        self.assertEqual(record["reasons"], ["a pod of gg-ref-postgres-primary was still there after 120 s, so nothing "
                                             "was promoted"])
        self.assertFalse(any(self.qr.PROMOTE_SQL in call.command for call in tools.calls))
        self.assertEqual(tools.now, 120.0)

    def test_the_failover_command_holds_the_fenced_state_before_the_promotion(self):
        # Reference run 48577060297: the outage was shorter than the gateway's own wait for a database connection, so
        # every probe sent into it waited and was answered once the database was back, and the observer, which
        # requires a disruption, saw none. The failover command now holds the fenced state, once the old primary's
        # pod is gone and before pg_promote(), for the observer's request timeout plus two probe intervals.
        qr = self.qr
        interval, timeout, hold = (qr.FAILOVER_PROBE_INTERVAL_SECONDS, qr.FAILOVER_REQUEST_TIMEOUT_SECONDS,
                                   qr.FAILOVER_HOLD_SECONDS)
        self.assertEqual((interval, timeout, hold), (1.0, 5.0, 7.0))
        # Long enough: a probe sent within an interval of the hold's start ends, at the latest at its request timeout,
        # inside the hold, with an interval to spare; and the hold outlasts the gateway's own database waits, which
        # the request timeout covers, plus two intervals.
        self.assertGreaterEqual(hold, timeout + 2 * interval)
        gateway = next(item["data"] for item in reference_documents() if item.get("kind") == "ConfigMap"
                       and (item["metadata"].get("name"), item["metadata"].get("namespace")) == ("greengateway",
                                                                                                 "gg-ref"))
        for setting in ("DATABASE_CONNECT_TIMEOUT_MS", "DATABASE_ACQUIRE_TIMEOUT_MS"):
            wait = int(gateway[setting]) / 1000
            self.assertLessEqual(wait, timeout, setting)
            self.assertGreaterEqual(hold, wait + 2 * interval, setting)
        # Bounded: at most half the failover's reference recovery time, which includes it, and shorter than the
        # gateways' membership lease less one heartbeat, which a longer outage would let lapse on top of it.
        self.assertLessEqual(hold, qr.REFERENCE_TARGETS["failover_rto_seconds"] / 2)
        self.assertLess(hold, (int(gateway["CLUSTER_MEMBER_STALE_MS"]) - int(gateway["CLUSTER_HEARTBEAT_MS"])) / 1000)
        # Applied once: right after the listing that found the fenced pod gone, then one more listing, which finds
        # none, and then pg_promote(); nothing else waits in between.
        code, output, tools, record = self.run_failover(FakePostgres())
        self.assertEqual(code, 0, output)
        primary_pods = "get pods -l app.kubernetes.io/name=gg-ref-postgres,postgres-instance=primary"
        listings = [i for i, call in enumerate(tools.calls) if primary_pods in joined(call)]
        promote = self.first(tools, lambda c: qr.PROMOTE_SQL in c.command)
        self.assertEqual(len(listings), 3)
        self.assertEqual((listings[2], promote), (listings[1] + 1, listings[1] + 2))
        self.assertEqual([(at, seconds) for at, seconds in tools.sleeps if listings[1] < at <= promote],
                         [(listings[1] + 1, hold)])
        self.assertEqual([seconds for _, seconds in tools.sleeps].count(hold), 1)
        self.assertEqual([(step["step"], step["status"]) for step in record["steps"]][2:5],
                         [("fenced", "passed"), ("hold", "passed"), ("promote", "passed")])
        self.assertEqual(record["hold_seconds"], 7.0)
        self.assertIn("reference failover: hold: held the fenced state for 7 s, no pod of gg-ref-postgres-primary at "
                      "its end either, before pg_promote(): the observer's 5 s request timeout plus two 1 s probe "
                      "intervals, so that a probe sent into the outage ends inside it", output)
        # A pod of the old primary listed again after the hold: nothing is promoted or repointed, exit 1.
        code, output, tools, record = self.run_failover(FakePostgres(reappear=True))
        self.assertEqual((code, [s["step"] for s in record["steps"] if s["status"] == "failed"]), (1, ["hold"]))
        self.assertEqual(record["reasons"], ["a pod of gg-ref-postgres-primary was there again after the 7 s hold, so "
                                             "nothing was promoted"])
        self.assertFalse(any(qr.PROMOTE_SQL in call.command or "patch" in call.command for call in tools.calls))
        # The drill passes the observer the interval and the request timeout the hold is derived from, and the plan
        # shows the hold between the fence and the promotion.
        code, plan = captured(qr.main, ["plan"], runner=FakeTools())
        self.assertEqual(code, 0)
        self.assertIn("--expect-disruption --interval 1.0 --request-timeout 5.0", plan)
        failover = [line for line in plan.splitlines() if line.lstrip().startswith("failover: ")]
        positions = [next(i for i, line in enumerate(failover) if said in line)
                     for said in ("scale 'statefulset/<current primary>' --replicas=0", "until no pod is left",
                                  "sleep 7   # the hold", "still no pod", "pg_promote(true, 60)")]
        self.assertEqual(positions, sorted(positions))
        # Through the driver, the evidence notes say the hold happened when it did, and what rto_seconds includes.
        tools = FakeTools(postgres=FakePostgres(reappear=True))
        records = self.directory / "reappeared"
        code, output = self.run_driver(tools, *FAILOVER_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        notes = self.evidence(records)["drills"]["database_failover"]["notes"]
        self.assertIn("A pod of gg-ref-postgres-primary was there again after the hold, so nothing was promoted.",
                      notes)
        for unclaimed in ("held that fenced state", "pg_promote() promoted", "rto_seconds runs from"):
            self.assertNotIn(unclaimed, notes)

    def test_db_failover_observes_reconciles_and_records_the_promotion(self):
        tools = FakeTools()
        code, output = self.run_driver(tools, *FAILOVER_SELECTION)
        self.assertEqual(code, 0, output)
        drill = self.record("db-failover.json")
        observed_as = drill["run_id"] + "-failover"
        observe = next(call for call in tools.calls
                       if call.command[0] == sys.executable and call.command[2] == "observe")
        command = observe.command[:observe.command.index("--")]
        for flag, value in (("--drill", "db-failover"), ("--run-id", observed_as), ("--namespace", "gg-ref"),
                            ("--selector", "app=greengateway"), ("--url", "http://127.0.0.1:30080/reference/probe"),
                            ("--replicas", "2"), ("--expect-digest", RELEASE), ("--stable-seconds", "60"),
                            ("--timeout-seconds", "600"), ("--output-dir", str(self.records / "db-failover")),
                            # The probe interval and request timeout the failover command's hold is derived from.
                            ("--interval", "1.0"), ("--request-timeout", "5.0")):
            self.assertEqual(option(command, flag), value, flag)
        self.assertIn("--expect-disruption", command)
        self.assertIs(observe.session, True)
        fault = observe.command[observe.command.index("--") + 1:]
        self.assertEqual(fault[:3], [sys.executable, str(ROOT / "scripts" / "qualification_reference.py"), "failover"])
        self.assertEqual((option(fault, "--context"), option(fault, "--fence"), option(fault, "--promote"),
                          Path(option(fault, "--records-dir"))),
                         ("kind-gg-ref", "gg-ref-postgres-primary", "gg-ref-postgres-standby",
                          self.records / "db-failover"))
        # The markers are read from the promoted primary, found through the Service, as the migration role,
        # until two reads agree.
        reads = [call for call in tools.calls if (call.stdin or "").startswith("SET ROLE greengateway_migrator;\n--")]
        self.assertEqual(len(reads), 2)
        for read in reads:
            self.assertEqual(read.stdin, "SET ROLE greengateway_migrator;\n" + q.audit_marker_sql(observed_as))
            self.assertIn("gg-ref-postgres-standby-0", read.command)
        recorded = (self.records / "db-failover" / "recorded.txt").read_text(encoding="utf-8").split()
        self.assertEqual(recorded, sorted(tools.postgres.held()))
        reconcile = next(call for call in tools.calls if call.command[0] == sys.executable
                         and call.command[2] == "reconcile")
        self.assertEqual((option(reconcile.command, "--rpo-target-seconds"), Path(option(reconcile.command,
                                                                                          "--observation"))),
                         ("5", self.records / "db-failover" / "observe-db-failover.json"))
        # Restore check 1 runs after the observation, from the release image, and its Job is deleted.
        applied = dict(tools.applied)
        self.assertEqual(applied["40-migrate-check.yaml"].count(f"{GATEWAY_REPOSITORY}@{RELEASE}"), 1)
        self.assertIsNone(self.qr.PLACEHOLDER_IMAGE.search(applied["40-migrate-check.yaml"]))
        apply = self.first(tools, lambda c: "apply" in c.command and "40-migrate-check.yaml" in joined(c))
        self.assertLess(tools.calls.index(observe), apply)
        self.assertLess(apply, self.first(tools, lambda c: "delete" in c.command and "job" in c.command))
        self.assertEqual(tools.postgres.deleted_jobs, ["greengateway-migrate-check"])
        # The record and the evidence.
        self.assertEqual((drill["verdict"], drill["fenced_statefulset"], drill["promoted_statefulset"],
                          drill["current_primary"], drill["markers_sent"], drill["markers_recorded"]),
                         ("passed", "gg-ref-postgres-primary", "gg-ref-postgres-standby", "gg-ref-postgres-standby",
                          40, 35))
        self.assertEqual([step["step"] for step in drill["steps"]],
                         ["drill-token", "current-primary", "standby-streaming", "counts", "observe", "fenced",
                          "markers", "reconcile", "migrate-check", "targets", "cleanup"])
        failover = self.evidence()["drills"]["database_failover"]
        self.assertEqual(failover["status"], "passed")
        self.assertEqual(failover["measured"], {"rto_seconds": 5.5, "rto_target_seconds": 30, "rpo_seconds": 0.0,
                                                "rpo_target_seconds": 5, "audit_markers_missing_during_outage": 5})
        self.assertEqual(failover["records"], ["db-failover.json", "db-failover/observe-db-failover.json",
                                               "db-failover/failover.json", "db-failover/reconcile-db-failover.json"])
        for said in ("Reference run (Part 2), not a production qualification: db-failover passed.",
                     "A scripted promotion on one node, not automatic high availability.",
                     "gg-ref-postgres-primary was scaled to 0 replicas and its pod was gone before the promotion.",
                     "pg_promote() promoted gg-ref-postgres-standby-0.", "Restore checks 2 to 5 passed",
                     # Changed on purpose: the hold, and what rto_seconds includes.
                     "The failover command then held that fenced state for 7 s before pg_promote(), with no pod of "
                     "gg-ref-postgres-primary at the hold's end either, so no PostgreSQL served the Service "
                     "gg-ref-postgres: the observer's 5 s request timeout plus two 1 s probe intervals.",
                     "so a shorter outage can pass without a failed probe; the hold makes a probe sent into the "
                     "outage end inside it.",
                     "The observer required a disruption and saw it",
                     "recovery after 5.5 s (rto_seconds), and the failover command took 9.2 s. rto_seconds runs from "
                     "the start of the failover command until the probes and the gateway pods were first healthy "
                     "again after their last unhealthy sample, so it includes the command's preconditions, the fence "
                     "and the wait for the pod to go, the 7 s hold, the promotion, restore checks 2 to 5, the repoint "
                     "and the gateways' reconnection: it times this scripted procedure with its deliberate hold, not "
                     "how fast a promotion can be.",
                     # rto_seconds 5.5 against a 9.2 s failover command: the kit dates probes by their sending.
                     "The kit dates each probe by its sending, so a probe sent during the outage that the gateway "
                     "answered once the database was back counts from when it was sent: rto_seconds can be shorter "
                     "than the failover command.", "not once the queue-depth metric was zero",
                     "Restore check 1 (gateway migrate check, migration role) passed after the gateways reconnected",
                     "Reference targets, set from the baseline runs and not SLOs", "RTO 30 s, RPO 5 s."):
            self.assertIn(said, failover["notes"])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIn("reference db-failover: passed; rto_seconds=5.5 (reference target 30), rpo_seconds=0.0 "
                      "(reference target 5), audit markers missing during the outage 5", output)
        for step in drill["steps"]:
            self.assertIn(f"reference db-failover: {step['step']}: ", output)
        # A failure before the fence: the notes claim no fence and no disruption, and the targets stay.
        tools = FakeTools(postgres=FakePostgres(streaming="true none"))
        records = self.directory / "not-streaming"
        code, output = self.run_driver(tools, *FAILOVER_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        self.assertIn("at step standby-streaming: gg-ref-postgres-standby-0 is not a streaming standby "
                      "(true none); nothing was fenced", output)
        self.assertFalse(any("scale" in call.command for call in tools.calls))
        failover = self.evidence(records)["drills"]["database_failover"]
        self.assertEqual(failover["status"], "failed")
        self.assertEqual(failover["measured"], {"rto_seconds": None, "rto_target_seconds": 30, "rpo_seconds": None,
                                                "rpo_target_seconds": 5, "audit_markers_missing_during_outage": None})
        for unclaimed in ("0 replicas", "disruption", "promoted", "repointed"):
            self.assertNotIn(unclaimed, failover["notes"])
        self.assertIn("gg-ref-postgres-primary was not fenced.", failover["notes"])
        self.assertIn("The observation was not reached.", failover["notes"])
        self.assertEqual(q.evidence_problems(self.evidence(records)), [])

    def test_a_failover_over_its_reference_target_fails_and_keeps_its_measurements(self):
        tools = FakeTools(postgres=FakePostgres(rto=400))
        code, output = self.run_driver(tools, *FAILOVER_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("db-failover.json")
        self.assertEqual((drill["verdict"], [s["step"] for s in drill["steps"] if s["status"] == "failed"],
                          drill["reasons"]),
                         ("failed", ["targets"], ["rto_seconds 400 exceeds the reference target 30 s"]))
        failover = self.evidence()["drills"]["database_failover"]
        self.assertEqual(failover["status"], "failed")
        self.assertEqual(failover["measured"], {"rto_seconds": 400, "rto_target_seconds": 30, "rpo_seconds": 0.0,
                                                "rpo_target_seconds": 5, "audit_markers_missing_during_outage": 5})
        self.assertEqual(q.evidence_problems(self.evidence()), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIn("reference db-failover: measured rto_seconds=400 (reference target 30)", output)
        self.assertEqual(tools.postgres.deleted_jobs, ["greengateway-migrate-check"])
        # Acknowledged markers lost more than 5 s before the fault miss the recovery-point target.
        tools = FakeTools(postgres=FakePostgres(lost=range(10, 21)))
        records = self.directory / "lost"
        code, output = self.run_driver(tools, *FAILOVER_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        reasons = self.record("db-failover.json", records)["reasons"]
        self.assertEqual(len(reasons), 1)
        self.assertRegex(reasons[0], r"^rpo_seconds 10\.\d+ exceeds the reference target 5 s$")
        measured = self.evidence(records)["drills"]["database_failover"]["measured"]
        self.assertGreater(measured["rpo_seconds"], 10)
        self.assertEqual(self.record("db-failover/reconcile-db-failover.json", records)["verdict"], "failed")

    def test_a_failed_promotion_never_restarts_the_old_primary(self):
        tools = FakeTools(postgres=FakePostgres(promote="f"))
        code, output = self.run_driver(tools, *FAILOVER_SELECTION)
        self.assertEqual(code, 1, output)
        self.assertFalse(any("--replicas=1" in joined(call) for call in tools.calls))
        self.assertEqual(tools.postgres.replicas["gg-ref-postgres-primary"], 0)
        drill = self.record("db-failover.json")
        self.assertEqual([s["step"] for s in drill["steps"] if s["status"] == "failed"], ["observe"])
        self.assertIn("the failover command failed at step promote: pg_promote() did not report a promotion within "
                      "60 s", drill["reasons"][0])
        self.assertNotIn("40-migrate-check.yaml", dict(tools.applied))
        failover = self.evidence()["drills"]["database_failover"]
        self.assertEqual(failover["status"], "failed")
        self.assertIn("was scaled to 0 replicas and its pod was gone before the promotion", failover["notes"])
        self.assertNotIn("pg_promote() promoted", failover["notes"])
        self.assertIn("The observation failed: the fault command did not exit 0", failover["notes"])
        # pitr builds on db-failover: a failover that failed may have left no primary.
        self.assertIn("db-failover", self.qr.NEEDS["pitr"])
        # A refused repoint after passing checks: the notes say the checks passed, and no repoint.
        tools = FakeTools(postgres=FakePostgres(repoint=False))
        records = self.directory / "repoint-refused"
        code, output = self.run_driver(tools, *FAILOVER_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        self.assertIn("the failover command failed at step repoint", output)
        notes = self.evidence(records)["drills"]["database_failover"]["notes"]
        self.assertIn("Restore checks 2 to 5 passed on the promoted primary, but the Service gg-ref-postgres was not "
                      "seen serving it.", notes)
        self.assertNotIn("served gg-ref-postgres-standby-0 alone", notes)
        self.assertEqual(tools.postgres.replicas["gg-ref-postgres-primary"], 0)

    def test_the_drill_checks_the_fence_itself_after_the_failover_command_passed(self):
        # The failover command passed, and then, before the drill's own check, the old primary was scaled up again
        # (its pod not created yet), a pod of it is still listed, or the Service selects a third StatefulSet. Each of
        # the three conditions of step fenced is the only one that sees its case: the drill fails there, reads no
        # markers, runs no check Job, and its notes never say the old primary was at 0 replicas after the drill.
        cases = {"scaled-up": "gg-ref-postgres-primary is not at 0 replicas after the drill",
                 "stray-pod": "a pod of gg-ref-postgres-primary exists after the drill",
                 "third-primary": "the Service gg-ref-postgres selects gg-ref-postgres-other, not the promoted "
                                  "gg-ref-postgres-standby"}
        for after, said in cases.items():
            with self.subTest(after=after):
                tools = FakeTools(postgres=FakePostgres(after=after))
                records = self.directory / after
                code, output = self.run_driver(tools, *FAILOVER_SELECTION, records=records)
                self.assertEqual(code, 1, output)
                drill = self.record("db-failover.json", records)
                self.assertEqual(([s["step"] for s in drill["steps"] if s["status"] == "failed"], drill["reasons"]),
                                 (["fenced"], [said]))
                self.assertEqual(self.record("db-failover/failover.json", records)["verdict"], "passed")
                self.assertFalse([call for call in tools.calls
                                  if (call.stdin or "").startswith("SET ROLE greengateway_migrator;\n--")])
                self.assertNotIn("40-migrate-check.yaml", dict(tools.applied))
                self.assertNotIn("current_primary", drill)
                failover = self.evidence(records)["drills"]["database_failover"]
                self.assertEqual(failover["status"], "failed")
                self.assertIn("gg-ref-postgres-primary was scaled to 0 replicas and its pod was gone before the "
                              "promotion.", failover["notes"])
                self.assertNotIn("After the drill", failover["notes"])
                self.assertIn(f"reference db-failover: failed at step fenced: {said}", output)
        # Without any of them the drill passes the step and says so.
        tools = FakeTools()
        code, output = self.run_driver(tools, *FAILOVER_SELECTION)
        self.assertEqual(code, 0, output)
        self.assertIn("After the drill gg-ref-postgres-primary was at 0 replicas with no pod and the Service selected "
                      "gg-ref-postgres-standby.", self.evidence()["drills"]["database_failover"]["notes"])

    def test_later_drills_find_the_current_primary_through_the_service_selector(self):
        postgres = FakePostgres()
        run = self.qr.Run(self.qr.build_parser().parse_args(self.arguments()), FakeTools(postgres=postgres),
                          self.records, self.directory)
        self.assertEqual(run.current_primary()[0], "gg-ref-postgres-primary")
        postgres.scale("gg-ref-postgres-primary", 0)
        postgres.selector["postgres-instance"] = "standby"
        self.assertEqual(run.current_primary()[0], "gg-ref-postgres-standby")
        # The primary at 0 replicas and nothing else selected, or two selected: refused, naming the count.
        postgres.selector["postgres-instance"] = "primary"
        with self.assertRaisesRegex(self.qr.StepFailed, "selects 0 PostgreSQL StatefulSets at 1 replica"):
            run.current_primary()
        postgres.scale("gg-ref-postgres-primary", 1)
        del postgres.selector["postgres-instance"]
        with self.assertRaisesRegex(self.qr.StepFailed, "selects 2 PostgreSQL StatefulSets at 1 replica"):
            run.current_primary()
        # pitr backs up whichever primary the Service selects (after db-failover, the promoted standby: see
        # ReferencePitrTests), and fails, naming the count, while it selects none, taking no backup. Changed on
        # purpose: bootstrap now reads the primary's real server, so the primary goes to 0 replicas after it, at the
        # live deploy check, as a db-failover that failed could leave it.
        postgres = FakePostgres()
        tools = FakeTools(postgres=postgres)
        script = tools.script

        def fenced_after_bootstrap(name, arguments, env):
            if arguments[:1] == ["deploy"] and "--manifest" not in arguments:
                postgres.scale("gg-ref-postgres-primary", 0)
            return script(name, arguments, env)
        tools.script = fenced_after_bootstrap
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("pitr.json")
        self.assertEqual([s["step"] for s in drill["steps"] if s["status"] == "failed"], ["current-primary"])
        self.assertIn("selects 0 PostgreSQL StatefulSets at 1 replica", drill["reasons"][0])
        self.assertEqual(postgres.basebackups, [])
        self.assertEqual(tools.scratch.deleted, 0)

    def test_part2_drills_refuse_without_what_they_depend_on(self):
        # Changed on purpose for Part 2: upgrade is built too, and needs bootstrap like the others.
        for drill in PART2_DRILLS:
            for drills in ((drill,), ("release", drill), ("deploy-live", drill)):
                with self.subTest(drills=drills):
                    tools = FakeTools()
                    code, output = captured(self.qr.main, self.arguments(*drills, extra=self.predecessor()),
                                            runner=tools)
                    self.assertEqual((code, tools.calls), (2, []))
                    self.assertIn(f"{drill} needs bootstrap in the same run", output)
        for drill in REFUSED_DRILLS:
            with self.subTest(drill=drill):
                tools = FakeTools()
                code, output = captured(self.qr.main, self.arguments("release", "bootstrap", drill), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
                self.assertIn(f"{drill} belongs to Part 3 of the reference run, which is not built", output)
        # A Part 2 run ID leaves room for the longest observation suffix; a Part 1 run does not need it.
        long_id = "reference-" + "a" * 26
        self.assertEqual(len(long_id), 36)
        for selection, extra in ((FAILOVER_SELECTION, ()), (PITR_SELECTION, ()), (UPGRADE_SELECTION,
                                                                                  self.predecessor())):
            tools = FakeTools()
            code, output = captured(self.qr.main, self.arguments(*selection, extra=("--run-id", long_id, *extra)),
                                    runner=tools)
            self.assertEqual((code, tools.calls), (2, []))
            self.assertIn("at most 35 characters", output)
        code, output = self.run_driver(FakeTools(), "release", extra=("--run-id", long_id),
                                       records=self.directory / "long-id")
        self.assertEqual(code, 0, output)
        # A selected drill that failed skips db-failover, and the evidence says why.
        tools = FakeTools(wait_failures={"job/greengateway-migrate"})
        code, output = self.run_driver(tools, *FAILOVER_SELECTION)
        self.assertEqual(code, 1, output)
        self.assertIn("reference db-failover: skipped, bootstrap, deploy-live did not pass", output)
        self.assertFalse(any(call.command[0] == sys.executable and call.command[2] == "observe"
                             for call in tools.calls))
        failover = self.evidence()["drills"]["database_failover"]
        self.assertEqual(failover["status"], "not_run")
        self.assertIn("db-failover skipped (bootstrap, deploy-live did not pass)", failover["notes"])
        self.assertEqual(set(failover["measured"].values()), {None})
        # A db-failover that failed may have left no primary: pitr is skipped, and says why.
        tools = FakeTools(postgres=FakePostgres(promote="f"))
        records = self.directory / "failover-failed"
        code, output = self.run_driver(tools, *FAILOVER_PITR_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        self.assertIn("reference pitr: skipped, db-failover did not pass", output)
        self.assertFalse(any("pg_basebackup" in call.command for call in tools.calls))
        pitr = self.evidence(records)["drills"]["backup_pitr"]
        self.assertEqual(pitr["status"], "not_run")
        self.assertIn("pitr skipped (db-failover did not pass)", pitr["notes"])
        # Without --drills: every Part 1 and Part 2 drill, and upgrade only with a predecessor.
        self.assertEqual(self.qr.default_drills(self.qr.build_parser().parse_args(self.arguments())),
                         list(PART1_DRILLS) + ["db-failover", "pitr"])
        self.assertEqual(self.qr.default_drills(self.qr.build_parser().parse_args(
            self.arguments(extra=self.predecessor()))), list(PART1_DRILLS + PART2_DRILLS))

    def test_each_observation_has_its_own_marker_run_id(self):
        run_id = q.new_run_id("reference")
        self.assertLessEqual(len(run_id), self.qr.PART2_RUN_ID_MAX)
        observed = {name: run_id + suffix for name, suffix in self.qr.MARKER_SUFFIXES.items()}
        self.assertEqual(len(set(observed.values())), len(observed))
        self.assertEqual(self.qr.PART2_RUN_ID_MAX, 35)
        for suffix in self.qr.MARKER_SUFFIXES.values():
            self.assertTrue(q.RUN_ID.fullmatch("a" * self.qr.PART2_RUN_ID_MAX + suffix))
        self.assertFalse(q.RUN_ID.fullmatch("a" * (self.qr.KIT_RUN_ID_MAX + 1)))

        def prefix(observed_as):
            return re.search(r"LIKE '([a-z0-9-]+)%'", q.audit_marker_sql(observed_as)).group(1)
        markers = {name: f"{observed_as}-000001" for name, observed_as in observed.items()}
        markers["replica-loss"] = f"{run_id}-000001"
        for name, observed_as in observed.items():
            with self.subTest(observation=name):
                self.assertEqual([other for other, marker in markers.items() if marker.startswith(prefix(observed_as))],
                                 [name])
        # replica-loss keeps the bare run ID, so its query matches every later marker: it is never reconciled.
        self.assertEqual(sorted(other for other, marker in markers.items() if marker.startswith(prefix(run_id))),
                         sorted(markers))
        self.assertIn("it is never reconciled", self.qr.__doc__)

    def test_fault_commands_never_carry_the_drill_token(self):
        tools = FakeTools()
        code, output = self.run_driver(tools, *FAILOVER_SELECTION)
        self.assertEqual(code, 0, output)
        observe = next(call for call in tools.calls
                       if call.command[0] == sys.executable and call.command[2] == "observe")
        self.assertEqual(observe.env["GREENGATEWAY_BEARER_TOKEN"], tools.tokens["db-failover"])
        self.assertNotIn("GREENGATEWAY_PROBE_URL", observe.env)
        # The fault command ran with the token in its environment, as observe hands its own environment over,
        # and gave every call it made an environment of its own without it.
        self.assertIs(tools.token_in_fault_environment, True)
        made = [call for call in tools.calls if call.fault]
        self.assertGreater(len(made), 8)
        for call in made:
            self.assertIsInstance(call.env, dict)
            self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", call.env)
            self.assertNotIn(tools.tokens["db-failover"], json.dumps(call.env))
        with mock.patch.dict(os.environ, {"GREENGATEWAY_BEARER_TOKEN": "held-by-observe"}):
            fault = self.qr.Failover(types.SimpleNamespace(kubectl="kubectl", context="kind-gg-ref"), None)
            self.assertEqual(os.environ["GREENGATEWAY_BEARER_TOKEN"], "held-by-observe")
        self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", fault.env)
        self.assertNotIn(tools.tokens["db-failover"], output + tools.fault_output)

    def test_the_server_certificate_names_the_service_the_gateway_dials_after_a_failover(self):
        work = self.directory / "work"
        work.mkdir()
        run = self.qr.Run(self.qr.build_parser().parse_args(self.arguments()), FakeTools(), self.records, work)
        run.make_tls()
        extensions = (work / "tls" / "extensions").read_text(encoding="utf-8")
        self.assertEqual(self.qr.DATABASE_HOSTS[0], f"{self.qr.PRIMARY_SERVICE}.gg-ref-deps.svc.cluster.local")
        for host in self.qr.DATABASE_HOSTS:
            self.assertIn(f"DNS:{host}", extensions)
        named = objects(reference_files())
        selector = named["Service"][self.qr.PRIMARY_SERVICE]["spec"]["selector"]
        labels = {}
        for name in (self.qr.FIRST_PRIMARY, "gg-ref-postgres-standby"):
            template = named["StatefulSet"][name]["spec"]["template"]
            labels[name] = template["metadata"]["labels"]
            volumes = {volume["name"]: volume for volume in template["spec"]["volumes"]}
            self.assertEqual(volumes["tls"]["secret"]["secretName"], "gg-ref-postgres-tls")
            self.assertIn("ssl_cert_file=/etc/postgresql/tls/server.crt", template["spec"]["containers"][0]["args"])
        # One selector label tells the two apart, so repointing the Service is one replace of that label.
        self.assertEqual([key for key in selector if labels[self.qr.FIRST_PRIMARY].get(key)
                          != labels["gg-ref-postgres-standby"].get(key)], ["postgres-instance"])
        self.assertTrue(q.selector_matches({"matchLabels": selector}, labels[self.qr.FIRST_PRIMARY]))
        # The gateway's egress policy admits every reference PostgreSQL pod, the promoted standby included.
        rule = next(rule for rule in named["NetworkPolicy"]["greengateway-boundary"]["spec"]["egress"]
                    if any(port["port"] == 5432 for port in rule["ports"]))
        for name in labels:
            self.assertTrue(q.selector_matches(rule["to"][0]["podSelector"], labels[name]))
        hba = named["ConfigMap"]["gg-ref-postgres-hba"]["data"]["pg_hba.conf"]
        self.assertIn("local   all          postgres                peer", hba)

    def test_the_reference_targets_match_the_runbook(self):
        # Changed on purpose: the targets are no longer provisional. Each is the rule applied to the larger value
        # of the two passing baseline runs the runbook names for it, and the code, the runbook and the rule agree.
        runbook = (ROOT / "docs/deployment/qualification.md").read_text(encoding="utf-8")
        rows = {name: (int(value), runs) for name, value, runs in re.findall(
            r"^\| (failover RTO|failover RPO|restore RTO|restore RPO) \| (\d+) s \| [^|]+ \| ([^|]+) \|$", runbook, re.M)}
        keys = {"failover RTO": "failover_rto_seconds", "failover RPO": "failover_rpo_seconds",
                "restore RTO": "restore_rto_seconds", "restore RPO": "restore_rpo_seconds"}
        targets = {name: value for name, (value, _) in rows.items()}
        self.assertEqual(targets, {name: self.qr.REFERENCE_TARGETS[key] for name, key in keys.items()})
        self.assertEqual(targets, {"failover RTO": 30, "failover RPO": 5, "restore RTO": 60, "restore RPO": 5})
        measured = {name: dict(re.findall(r"(\d{11}): (\d+(?:\.\d+)?) s", runs)) for name, (_, runs) in rows.items()}
        self.assertEqual(measured, {
            "failover RTO": {"48380567866": "2.0", "48392506221": "1.999"},
            "failover RPO": {"48380567866": "0.0", "48392506221": "0.0"},
            "restore RTO": {"48392538238": "17.998", "48392506221": "18.0"},
            "restore RPO": {"48392538238": "0.485", "48392506221": "0.491"}})
        for name, values in measured.items():
            with self.subTest(target=name):
                self.assertEqual(self.qr.reference_target(max(float(value) for value in values.values()),
                                                          name.split()[1].lower()), targets[name])
        for (kind, value), target in {("rto", 37): 90, ("rto", 45): 90, ("rto", 45.5): 120, ("rto", 0): 30,
                                      ("rto", 2.0): 30, ("rto", 18.0): 60, ("rpo", 0): 5, ("rpo", 0.4): 5,
                                      ("rpo", 0.491): 5, ("rpo", 2.5): 5, ("rpo", 2.6): 10, ("rpo", 7): 15}.items():
            with self.subTest(kind=kind, measured=value):
                self.assertEqual(self.qr.reference_target(value, kind), target)
        # Changed on purpose for Part 3: the load drill's subsections, with their own reference targets, follow this
        # one, so the section ends at the next heading.
        section = " ".join(re.split(r"\n#{2,4} ", runbook.split("### Reference targets", 1)[1], maxsplit=1)[0].split())
        for said in ("twice the larger value its two baseline runs measured, rounded up to the next 30 s for a "
                     "recovery time and to the next 5 s for a recovery point",
                     "reference targets, not SLOs and not production targets",
                     "The `upgrade` drill has no reference target"):
            self.assertIn(said, section)
        self.assertNotIn("provisional", section)

    def test_count_records_name_tables_as_values(self):
        # A count keyed by table name would put `service_tokens` in a key, which every record scan refuses.
        self.assertTrue(q.secret_findings({"service_tokens": 2}))
        output = "".join(f"count|{table}|{rows}\n" for rows, table in enumerate(self.qr.COUNTED_TABLES))
        counts = self.qr.parse_counts(self.qr.psql_rows("SET\n" + output))
        self.assertEqual(counts, [{"table": table, "rows": rows} for rows, table in enumerate(self.qr.COUNTED_TABLES)])
        self.assertEqual(q.secret_findings({"counts_before": counts, "counts_after": counts}), [])
        with tempfile.TemporaryDirectory() as directory:
            quietly(q.write_record, Path(directory), "failover.json", {"counts_before": counts})
            snapshot = Path(directory) / "counts.json"
            snapshot.write_text(json.dumps({"counts": counts}), encoding="utf-8")
            self.assertEqual(self.qr.read_counts(snapshot), counts)
            snapshot.write_text(json.dumps({"counts": {"service_tokens": 2}}), encoding="utf-8")
            with self.assertRaises(q.InputError):
                self.qr.read_counts(snapshot)
        for broken in (output + "count|audit_events|1\n", output.replace("service_tokens", "secrets"),
                       output.replace("|0\n", "|-1\n"), "\n".join(output.splitlines()[:-1]), output + "other|1\n"):
            with self.subTest(broken=broken[-30:]), self.assertRaises(self.qr.StepFailed):
                self.qr.parse_counts(self.qr.psql_rows(broken))

    def test_a_timed_out_observation_stops_everything_it_started(self):
        class Process:
            pid, returncode, made = 4242, -9, []

            def __init__(self, command, **options):
                self.options, self.killed, self.calls = options, False, 0
                Process.made.append(self)

            def communicate(self, stdin=None, timeout=None):
                self.calls += 1
                if self.calls == 1:
                    raise subprocess.TimeoutExpired("observe", timeout)
                return "reference failover: fence: scaled statefulset/gg-ref-postgres-primary to 0 replicas\n", ""

            def kill(self):
                self.killed = True
        stopped = []
        with mock.patch.object(self.qr.subprocess, "Popen", Process), \
                mock.patch.object(self.qr.os, "killpg", lambda pid, sig: stopped.append(pid), create=True):
            with self.assertRaises(self.qr.StepFailed) as raised:
                self.qr.Runner().run([sys.executable, "observe"], timeout=1, session=True)
        self.assertEqual(stopped, [4242])
        self.assertIs(Process.made[-1].options["start_new_session"], True)
        self.assertIn("did not finish within 1 s; it was stopped with everything it had started", str(raised.exception))
        self.assertIn("reference failover: fence", raised.exception.output)
        # Without process groups the observer itself is stopped.
        with mock.patch.object(self.qr.subprocess, "Popen", Process), \
                mock.patch.object(self.qr.os, "killpg", None, create=True):
            with self.assertRaises(self.qr.StepFailed):
                self.qr.Runner().run([sys.executable, "observe"], timeout=1, session=True)
        self.assertIs(Process.made[-1].killed, True)
        # The driver shows what the stopped commands had printed, then fails the step.

        class Stopped:
            @staticmethod
            def run(command, **options):
                raise self.qr.StepFailed("python did not finish within 1 s", output="reference failover: fence\n")
        run = self.qr.Run(self.qr.build_parser().parse_args(self.arguments()), Stopped(), self.records, self.directory)
        code, output = captured(lambda: self.assertRaises(self.qr.StepFailed, run.call, ["python"], session=True))
        self.assertIn("reference failover: fence", output)

    def test_a_failed_check_job_is_shown_and_deleted(self):
        tools = FakeTools(postgres=FakePostgres(check_job="Failed"))
        code, output = self.run_driver(tools, *FAILOVER_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("db-failover.json")
        self.assertEqual([s["step"] for s in drill["steps"] if s["status"] == "failed"], ["migrate-check"])
        self.assertEqual(drill["reasons"], ["restore check 1 failed: the Job greengateway-migrate-check failed"])
        self.assertIn("  migrate-check: terminated, Error, exit code 1", output)
        self.assertIn("migrate check: schema not current", output)
        logs = [call for call in tools.calls if "logs" in call.command]
        self.assertEqual([option(call.command, "-c") for call in logs], ["migrate-check"])
        self.assertLess(tools.calls.index(logs[0]), self.first(tools, lambda c: "delete" in c.command))
        self.assertEqual(tools.postgres.deleted_jobs, ["greengateway-migrate-check"])
        self.assertEqual(drill["steps"][-1], dict(drill["steps"][-1], step="cleanup", status="passed"))
        failover = self.evidence()["drills"]["database_failover"]
        self.assertEqual((failover["status"], failover["measured"]["rto_seconds"]), ("failed", 5.5))
        self.assertNotIn("Restore check 1", failover["notes"])

    def test_predecessor_arguments_are_all_or_none_and_upgrade_needs_them(self):
        # Changed on purpose for Part 2: upgrade is built, so it is refused only without a predecessor.
        full = self.predecessor()
        refused = {"a partial set": (full[:4], "give all four or none"),
                   "the release itself": (("--upgrade-from-digest", RELEASE) + full[2:], "the release's own"),
                   "no evidence directory": (full[:6] + ("--upgrade-from-evidence-dir", str(self.directory / "absent")),
                                             "the predecessor's image evidence directory"),
                   "a malformed digest": (("--upgrade-from-digest", "sha256:abc") + full[2:], ""),
                   "a malformed commit": (full[:2] + ("--upgrade-from-sha", "abc123") + full[4:], ""),
                   "a ref that is no release": (full[:4] + ("--upgrade-from-ref", "refs/heads/feature") + full[6:], "")}
        for case, (extra, message) in refused.items():
            with self.subTest(case=case):
                tools = FakeTools()
                code, output = captured(self.qr.main, self.arguments("release", extra=extra), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
                self.assertIn(message, output)
        # upgrade named without a predecessor is refused before anything is contacted.
        tools = FakeTools()
        code, output = captured(self.qr.main, self.arguments(*UPGRADE_SELECTION), runner=tools)
        self.assertEqual((code, tools.calls), (2, []))
        self.assertIn("upgrade upgrades from a promoted predecessor release: give --upgrade-from-digest", output)
        # So is upgrade when the kit's own support matrix cannot be read.
        with mock.patch.object(self.qr, "MATRIX", self.directory / "absent.json"):
            tools = FakeTools()
            code, output = captured(self.qr.main, self.arguments(*UPGRADE_SELECTION, extra=full), runner=tools)
        self.assertEqual((code, tools.calls), (2, []))
        self.assertIn("docs/deployment/upgrade-support-matrix.json cannot be read", output)
        # A full set without upgrade selected is accepted; upgrade is not_run and says it was not selected.
        code, output = self.run_driver(FakeTools(), "release", extra=full)
        self.assertEqual(code, 0, output)
        upgrade = self.evidence()["drills"]["upgrade"]
        self.assertEqual(upgrade["status"], "not_run")
        self.assertIn("upgrade not selected", upgrade["notes"])
        self.assertNotIn("no promoted predecessor", upgrade["notes"])


PITR = REFERENCE / "pitr"
# The ERE the restore init container checks the recovery target against, as Python reads it too.
TARGET_FORMAT = r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}\+00"


class ReferencePitrTests(DriverHarness):
    """The pitr drill of the reference run (#389 Part 2) and its restore command, against FakePostgres and
    FakeScratch."""

    @staticmethod
    def first(tools, predicate):
        return next(i for i, call in enumerate(tools.calls) if predicate(call))

    @staticmethod
    def last(tools, predicate):
        return max(i for i, call in enumerate(tools.calls) if predicate(call))

    @staticmethod
    def kit(call, command, drill=None):
        return call.command[0] == sys.executable and len(call.command) > 2 and call.command[2] == command \
            and (drill is None or (call.command + [""])[call.command.index("--drill") + 1] == drill)

    @staticmethod
    def wal_copies(tools):
        """The WAL archive files the drill copied to the runner, in order."""
        copies = []
        for call in tools.calls:
            if Path(call.command[0]).name == "kubectl" and "cp" in call.command:
                source = call.command[call.command.index("cp") + 1]
                if "/var/lib/postgresql/wal-archive/" in source:
                    copies.append(source.rsplit("/", 1)[1])
        return copies

    def failed_steps(self, record):
        return [step["step"] for step in record["steps"] if step["status"] == "failed"]

    def test_pitr_switches_wal_after_the_markers_and_targets_between_two_probes(self):
        tools = FakeTools()
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 0, output)
        run_id = self.record("pitr.json")["run_id"]
        backup = f"/var/lib/postgresql/data/pitr-{run_id}"
        order = [self.first(tools, lambda c: "pg_basebackup" in c.command),
                 self.first(tools, lambda c: f"{backup}/postgresql.auto.conf" in c.command),
                 self.first(tools, lambda c: f"gg-ref-postgres-primary-0:{backup}" in c.command),
                 self.first(tools, lambda c: self.kit(c, "observe", "pitr-markers")),
                 self.first(tools, lambda c: self.qr.SWITCH_SQL in c.command),
                 self.last(tools, lambda c: self.qr.ARCHIVER_SQL in c.command),
                 self.first(tools, lambda c: "ls" in c.command),
                 self.first(tools, lambda c: "cp" in c.command and any("wal-archive/" in p for p in c.command)),
                 self.first(tools, lambda c: self.kit(c, "observe", "pitr-restore")),
                 self.first(tools, lambda c: self.kit(c, "reconcile"))]
        self.assertEqual(order, sorted(order))
        # The archiver was asked until it reported the closed segment archived: the backup history file came first,
        # then the segment before the closed one.
        self.assertEqual(tools.postgres.archiver_polls, 3)
        basebackup = tools.calls[order[0]].command
        self.assertEqual(basebackup[basebackup.index("--") + 1:],
                         ["pg_basebackup", f"--pgdata={backup}", "--wal-method=stream", "--checkpoint=fast",
                          f"--label=gg-ref-pitr-{run_id}", "--no-password", "--username=postgres"])
        self.assertEqual(basebackup[basebackup.index("exec") + 1], "gg-ref-postgres-primary-0")
        # The marker window: the kit's observer with no fault, under its own run ID, with the drill token.
        markers = tools.calls[order[3]]
        self.assertNotIn("--", markers.command)
        for flag, value in (("--namespace", "gg-ref"), ("--baseline-seconds", "30"), ("--duration-seconds", "90"),
                            ("--run-id", f"{run_id}-pitr-markers"), ("--replicas", "2"),
                            ("--url", "http://127.0.0.1:30080/reference/probe"),
                            ("--output-dir", str(self.records / "pitr-markers"))):
            self.assertEqual(option(markers.command, flag), value, flag)
        self.assertEqual(markers.env["GREENGATEWAY_BEARER_TOKEN"], tools.tokens["pitr"])
        # The target lies strictly between one served marker's acknowledgement and the next one's sending, to the
        # millisecond, and the restore command, its ConfigMap, the record and reconcile all name that instant.
        reconcile, restore = tools.calls[order[9]], tools.calls[order[8]]
        cutoff = q.parse_iso(option(reconcile.command, "--cutoff"), "--cutoff")
        self.assertEqual(cutoff.microsecond % 1000, 0)
        observed = {m["seq"]: m for m in self.record("pitr-markers/observe-pitr-markers.json")["markers"]}
        before = max(seq for seq, m in observed.items() if q.parse_iso(m["acknowledged_at"], "a marker") < cutoff)
        self.assertLess(cutoff, q.parse_iso(observed[before + 1]["sent_at"], "a marker"))
        self.assertTrue(observed[before]["ok"] and observed[before + 1]["ok"])
        fault = restore.command[restore.command.index("--") + 1:]
        self.assertEqual(option(fault, "--target"), option(reconcile.command, "--cutoff"))
        self.assertEqual(self.record("pitr.json")["recovery_target"], option(reconcile.command, "--cutoff"))
        self.assertEqual(tools.scratch.target(), cutoff)
        for flag, value in (("--rpo-target-seconds", "5"),
                            ("--observation", str(self.records / "pitr-markers" / "observe-pitr-markers.json")),
                            ("--recorded", str(self.records / "pitr-markers" / "recorded.txt"))):
            self.assertEqual(option(reconcile.command, flag), value, flag)
        reconciled = self.record("pitr-markers/reconcile-pitr-markers.json")
        self.assertEqual((reconciled["verdict"], reconciled["cutoff_source"], reconciled["restored_past_target"],
                          reconciled["missing_acknowledged"], reconciled["recorded_of_those"]),
                         ("passed", "explicit recovery target", 0, 0, before))
        self.assertEqual((self.records / "pitr-markers" / "recorded.txt").read_text(encoding="utf-8").split(),
                         [f"{run_id}-pitr-markers-{seq:06d}" for seq in range(1, before + 1)])
        # The restore, under the observer: the scratch gateway's /readyz, anonymously, one replica, no baseline,
        # in one process group.
        observe = restore.command[:restore.command.index("--")]
        for flag, value in (("--namespace", "gg-ref-pitr"), ("--url", "http://127.0.0.1:30081/readyz"),
                            ("--replicas", "1"), ("--baseline-seconds", "0"), ("--stable-seconds", "30"),
                            ("--timeout-seconds", "120"), ("--run-id", f"{run_id}-pitr-restore"),
                            ("--expect-digest", RELEASE), ("--output-dir", str(self.records / "pitr-restore"))):
            self.assertEqual(option(observe, flag), value, flag)
        self.assertIn("--anonymous", observe)
        self.assertIs(restore.session, True)
        self.assertEqual(fault[:3], [sys.executable, str(ROOT / "scripts" / "qualification_reference.py"), "restore"])
        for flag, value in (("--context", "kind-gg-ref"), ("--run-id", run_id),
                            ("--records-dir", str(self.records / "pitr-restore"))):
            self.assertEqual(option(fault, flag), value, flag)
        # The scratch's own certificate authority and a server certificate for the name its DSNs dial.
        subjects = [option(call.command, "-subj") for call in tools.calls if call.command[0] == "openssl"
                    and "-subj" in call.command]
        self.assertIn("/CN=GreenGateway reference run scratch CA", subjects)
        self.assertIn("/CN=gg-ref-pitr-postgres.gg-ref-pitr.svc.cluster.local", subjects)

    def test_pitr_copies_the_wal_from_the_backup_start_and_the_history_files(self):
        # Without db-failover: timeline 1, from the base backup's start segment to the one pg_switch_wal() closed.
        tools = FakeTools()
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.wal_copies(tools), ["000000010000000000000005", "000000010000000000000006",
                                                  "000000010000000000000007"])
        self.assertEqual(self.record("pitr.json")["timeline_histories"], [])
        # After db-failover: timeline 2 from the promoted standby, and the history file a restore needs to follow
        # it; never the old timeline's .partial, a backup history file, or a segment before the backup or after
        # the closed one.
        tools = FakeTools()
        records = self.directory / "after-failover"
        code, output = self.run_driver(tools, *FAILOVER_PITR_SELECTION, records=records)
        self.assertEqual(code, 0, output)
        listing = tools.postgres.archive("gg-ref-postgres-standby-0")
        for skipped in ("000000010000000000000004.partial", "000000020000000000000006.00000028.backup",
                        "000000020000000000000005", "000000020000000000000009", "00000002000000000000000A"):
            self.assertIn(skipped, listing)
        self.assertEqual(self.wal_copies(tools), ["00000002.history", "000000020000000000000006",
                                                  "000000020000000000000007", "000000020000000000000008"])
        self.assertEqual(tools.postgres.basebackups, ["gg-ref-postgres-standby-0"])
        drill = self.record("pitr.json", records)
        self.assertEqual((drill["source_statefulset"], drill["backup_timeline"], drill["backup_start_segment"],
                          drill["closed_segment"], drill["timeline_histories"], drill["after_db_failover"]),
                         ("gg-ref-postgres-standby", 2, "000000020000000000000006", "000000020000000000000008",
                          ["00000002.history"], True))
        restore = self.record("pitr-restore/restore.json", records)
        self.assertEqual((restore["wal_files"], restore["timeline_histories"]), (3, ["00000002.history"]))
        self.assertIn("reference pitr: copy-wal: copied 3 WAL segments of timeline 2 (000000020000000000000006 to "
                      "000000020000000000000008, 1 MiB each) and 1 timeline history file 00000002.history", output)
        # postgresql.auto.conf (after a failover, the clone's primary_conninfo) was gone before the copy.
        backup = f"/var/lib/postgresql/data/pitr-{drill['run_id']}"
        self.assertLess(self.first(tools, lambda c: f"{backup}/postgresql.auto.conf" in c.command),
                        self.first(tools, lambda c: f"gg-ref-postgres-standby-0:{backup}" in c.command))
        # The selection itself, on a listing that holds both timelines and both history files.
        self.assertEqual(self.qr.wal_to_copy(listing + ["000000010000000000000006", "00000001.history"],
                                             "000000020000000000000006", "000000020000000000000008", 1 << 20),
                         (["000000020000000000000006", "000000020000000000000007", "000000020000000000000008"],
                          ["00000001.history", "00000002.history"]))
        # Segments are numbered across the log boundary of their size: 256 per log for 16 MiB.
        self.assertEqual(self.qr.wal_to_copy(["0000000100000000000000FF", "000000010000000100000000"],
                                             "0000000100000000000000FF", "000000010000000100000000", 16 << 20)[0],
                         ["0000000100000000000000FF", "000000010000000100000000"])
        # A segment cut short, or one the archive lacks, fails the drill before anything is restored.
        for name, postgres, said in (
                ("short", FakePostgres(short_segment="000000010000000000000006"),
                 "000000010000000000000006 arrived on the runner with 524288 bytes, not the server's "
                 "wal_segment_size of 1048576"),
                ("unarchived", FakePostgres(unarchived="000000010000000000000006"),
                 "the archive lacks 1 of the 3 segments from 000000010000000000000005 to 000000010000000000000007, "
                 "the first 000000010000000000000006")):
            with self.subTest(case=name):
                tools = FakeTools(postgres=postgres)
                records = self.directory / name
                code, output = self.run_driver(tools, *PITR_SELECTION, records=records)
                self.assertEqual(code, 1, output)
                drill = self.record("pitr.json", records)
                self.assertEqual((self.failed_steps(drill), drill["reasons"]), (["copy-wal"], [said]))
                self.assertFalse(any(self.kit(call, "observe", "pitr-restore") for call in tools.calls))
                self.assertEqual(tools.scratch.applied, [])
                self.assertEqual(postgres.removed, [f"/var/lib/postgresql/data/pitr-{drill['run_id']}"])

    def test_the_restore_script_sets_target_promotes_and_rotates_passwords(self):
        # The scratch server's restore init container runs under sh -eu: it verifies the copied base backup, moves
        # it into place and writes the recovery settings and recovery.signal, in that order.
        pod = objects([PITR / "51-postgres.yaml"])["StatefulSet"]["gg-ref-pitr-postgres"]["spec"]["template"]["spec"]
        init, server = pod["initContainers"][0], pod["containers"][0]
        self.assertEqual((init["name"], init["command"][:3]), ("restore", ["/bin/sh", "-eu", "-c"]))
        pgdata = [{"name": "PGDATA", "value": "/var/lib/postgresql/data/pgdata"}]
        self.assertEqual((init["env"], server["env"]), (pgdata, pgdata))
        script = init["command"][3]
        steps = ['until [ -f "$r/copied" ]', "cat /etc/pitr/recovery-target-time", f"grep -Eqx '{TARGET_FORMAT}'",
                 'test ! -e "$PGDATA"', 'pg_verifybackup --ignore=postgresql.auto.conf "$r/base"',
                 'mv "$r/base" "$PGDATA"', 'chmod 0700 "$PGDATA"', "printf \"restore_command = ",
                 '> "$PGDATA/postgresql.auto.conf"', 'touch "$PGDATA/recovery.signal"']
        positions = [script.index(step) for step in steps]
        self.assertEqual(positions, sorted(positions))
        printf = next(line for line in script.splitlines() if line.startswith('printf "restore_command'))
        template = re.fullmatch(r'printf "(.*)" "\$r" "\$t" > "\$PGDATA/postgresql\.auto\.conf"', printf).group(1)
        self.assertEqual(re.search(r'^\s*r=(\S+)$', script, re.M).group(1), self.qr.RESTORE_DIRECTORY)
        # A run: the ConfigMap holds the target in the form the script accepts, which that printf turns into the
        # settings PostgreSQL recovers by.
        tools = FakeTools()
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 0, output)
        scratch = tools.scratch
        value = scratch.item("gg-ref-pitr-target")["data"]["recovery-target-time"]
        self.assertRegex(value, f"^{TARGET_FORMAT}$")
        # Recovery follows the timeline the base backup was taken on ('current'), with or without db-failover
        # before it, and never a later one the copied history files might name.
        self.assertEqual(template.replace("\\n", "\n") % (self.qr.RESTORE_DIRECTORY, value),
                         f"restore_command = 'cp {self.qr.RESTORE_DIRECTORY}/wal/%f %p'\n"
                         f"recovery_target_time = '{value}'\nrecovery_target_timeline = 'current'\n"
                         "recovery_target_action = 'promote'\n")
        self.assertEqual(scratch.applied, ["50-namespace.yaml", "51-postgres.yaml", "52-checks.yaml",
                                           "53-gateway.yaml"])
        self.assertEqual(sorted(scratch.copied), ["base", "wal"])
        # The rotation: after the server promoted and before either gateway image was applied, SCRAM verifiers of
        # the passwords in the scratch DSNs for the two application roles, no password for the other login roles.
        stdin = scratch.rotation_stdin
        self.assertTrue(stdin.startswith("BEGIN;\n"))
        passwords = []
        for role, kind in (("greengateway", "runtime"), ("greengateway_migrator", "migration")):
            dsn = scratch.secret(f"gg-ref-pitr-database-url-{kind}", "database-url")
            match = re.fullmatch(rf"postgresql://{role}:([0-9a-f]{{48}})@gg-ref-pitr-postgres\.gg-ref-pitr\.svc\."
                                 r"cluster\.local:5432/greengateway\n", dsn)
            self.assertIsNotNone(match, role)
            verifier = re.search(rf"^ALTER ROLE \"{role}\" PASSWORD '([^']+)';$", stdin, re.M).group(1)
            salt = base64.b64decode(verifier.split("$")[1].split(":")[1])
            self.assertEqual(verifier, self.qr.scram_verifier(match.group(1), salt))
            self.assertNotIn(match.group(1), stdin)
            passwords.append(match.group(1))
        for role in ("postgres", "replicator"):
            self.assertIn(f'ALTER ROLE "{role}" PASSWORD NULL;\n', stdin)
        self.assertIn("COMMIT;\n", stdin)
        self.assertEqual(len(set(passwords)), 2)
        promoted = self.last(tools, lambda c: self.qr.IN_RECOVERY_SQL in c.command and "gg-ref-pitr" in c.command)
        rotation = self.first(tools, lambda c: c.stdin == stdin)
        applies = [self.first(tools, lambda c, n=name: "apply" in c.command and c.command[-1].endswith(n))
                   for name in ("52-checks.yaml", "53-gateway.yaml")]
        self.assertLess(promoted, rotation)
        self.assertLess(rotation, min(applies))
        # The new passwords appear nowhere else: in no argument, line of output or record.
        for password in passwords:
            self.assertFalse(any(password in part for call in tools.calls for part in call.command))
            self.assertNotIn(password, output)
            for path in self.records.rglob("*"):
                if path.is_file():
                    self.assertNotIn(password, path.read_text(encoding="utf-8"))
        restore = self.record("pitr-restore/restore.json")
        self.assertEqual(restore["rotated_login_roles"],
                         [{"role": "greengateway", "action": "replaced"},
                          {"role": "greengateway_migrator", "action": "replaced"},
                          {"role": "postgres", "action": "removed"}, {"role": "replicator", "action": "removed"}])
        self.assertEqual([(check["check"], check["status"]) for check in restore["checks"]],
                         [(index, "passed") for index in range(1, 6)])
        self.assertEqual((restore["verdict"], restore["target"], restore["endpoint"]),
                         ("passed", self.record("pitr.json")["recovery_target"], "gg-ref-pitr-postgres-0"))
        self.assertEqual(q.secret_findings(restore), [])
        self.assertIn("reference restore: rotate: rotated 4 login roles before any gateway image runs here: "
                      "greengateway, greengateway_migrator have new SCRAM verifiers, postgres, replicator no "
                      "password", output)
        # A rotation that does not read back as done starts no gateway.
        tools = FakeTools(scratch=FakeScratch(rotation=False))
        records = self.directory / "not-rotated"
        code, output = self.run_driver(tools, *PITR_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        restore = self.record("pitr-restore/restore.json", records)
        self.assertEqual(self.failed_steps(restore), ["rotate"])
        self.assertEqual(tools.scratch.applied, ["50-namespace.yaml", "51-postgres.yaml"])

    def test_the_scratch_namespace_is_deleted_when_the_restore_fails(self):
        # The scratch server stops during recovery: the restore fails at once, and before the scratch namespace is
        # deleted the drill shows its pods, events, container states and which fixed recovery phrases the server's
        # log holds, never a line of that log.
        tools = FakeTools(scratch=FakeScratch(stopped=True))
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("pitr.json")
        self.assertEqual(self.failed_steps(drill), ["restore"])
        self.assertIn("the restore command failed at step recovery: the scratch PostgreSQL stopped during recovery "
                      "(exit code 1, restarts 1)", drill["reasons"][0])
        self.assertEqual(drill["steps"][-1], dict(drill["steps"][-1], step="cleanup", status="passed"))
        for said in ("reference pitr: diagnostics of gg-ref-pitr before it is deleted", "gg-ref-pitr-postgres-0   0/1",
                     "Warning   BackOff", "gg-ref-pitr-postgres-0/restore: terminated, Completed, exit code 0",
                     "gg-ref-pitr-postgres-0/postgres: running, restarts 1",
                     "gg-ref-pitr-postgres-0/postgres log, fixed phrases only: starting point-in-time recovery; WAL "
                     "restored from the copied archive; recovery ended before the target was reached; 1 FATAL or "
                     "PANIC line", "gg-ref-pitr-postgres-0/restore log, fixed phrases only: pg_verifybackup verified "
                     "the base backup; the init container wrote the recovery settings"):
            self.assertIn(said, output)
        self.assertNotIn(NEVER_PRINTED, output)
        self.assertNotIn("STATEMENT", output)
        reads = [call for call in tools.calls if "logs" in call.command and "gg-ref-pitr-postgres-0" in call.command]
        self.assertEqual(sorted((option(call.command, "-c"), "--previous" in call.command) for call in reads),
                         [("postgres", False), ("postgres", True), ("restore", False), ("restore", True)])
        self.assertFalse(any("describe" in call.command or "secret" in call.command or "yaml" in call.command
                             for call in tools.calls))
        deletion = self.first(tools, lambda c: c.command[3:6] == ["delete", "namespace", "gg-ref-pitr"])
        self.assertEqual(tools.calls[deletion].command[3:],
                         ["delete", "namespace", "gg-ref-pitr", "--ignore-not-found", "--wait=true", "--timeout=300s"])
        self.assertLess(self.last(tools, lambda c: "logs" in c.command), deletion)
        self.assertEqual((tools.scratch.deleted, tools.scratch.exists), (1, False))
        self.assertEqual(tools.postgres.removed, [f"/var/lib/postgresql/data/pitr-{drill['run_id']}"])
        self.assertEqual(tools.scratch.applied, ["50-namespace.yaml", "51-postgres.yaml"])
        pitr = self.evidence()["drills"]["backup_pitr"]
        self.assertEqual(pitr["status"], "failed")
        self.assertEqual(pitr["measured"], {"restore_duration_seconds": None, "rto_target_seconds": 60,
                                            "recovery_point_gap_seconds": None, "rpo_target_seconds": 5,
                                            "restore_checks_passed": None})
        self.assertIn("The scratch server did not reach the recovery target and promote.", pitr["notes"])
        self.assertIn("The scratch namespace gg-ref-pitr was deleted", pitr["notes"])
        for unclaimed in ("promoted,", "was rotated", "Restore checks passed", "answered /readyz"):
            self.assertNotIn(unclaimed, pitr["notes"])
        self.assertEqual(q.evidence_problems(self.evidence()), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        # A namespace that cannot be deleted fails a drill that otherwise passed, and says so.
        tools = FakeTools()
        original = tools.scratch_kubectl

        def undeletable(arguments, stdin):
            if arguments[:2] == ["delete", "namespace"]:
                return tools.done(code=1, stderr="timed out waiting for the condition\n")
            return original(arguments, stdin)
        tools.scratch_kubectl = undeletable
        records = self.directory / "undeletable"
        code, output = self.run_driver(tools, *PITR_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("pitr.json", records)
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["cleanup"], ["cleanup failed: the scratch namespace gg-ref-pitr was not deleted"]))
        self.assertIn("Cleanup failed: the scratch namespace gg-ref-pitr was not deleted.",
                      self.evidence(records)["drills"]["backup_pitr"]["notes"])

    def test_the_restore_waits_while_the_server_refuses_connections(self):
        # Until recovery is consistent every connection is refused: not yet, not a failure. Then in recovery,
        # then promoted.
        tools = FakeTools(scratch=FakeScratch(recovery=("error", "error", "t", "t", "f")))
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 0, output)
        self.assertEqual(tools.scratch.recovery_polls, 5)
        self.assertNotIn('pod "gg-ref-pitr-postgres-0" is not ready', output)
        # A server still recovering when the bound passes fails the restore; so does a last replayed commit after
        # the target, or none.
        for name, scratch, patch, said in (
                ("slow", FakeScratch(recovery=("t",) * 20), {"RECOVERY_SECONDS": 0},
                 "gg-ref-pitr-postgres-0 did not recover to the target and promote within 0 s"),
                ("past", FakeScratch(replay="false"), {},
                 "the scratch server replayed a commit after the recovery target"),
                ("none", FakeScratch(replay="none"), {},
                 "the scratch server replayed no transaction before it promoted")):
            with self.subTest(case=name), mock.patch.multiple(self.qr, **patch) if patch else contextlib.nullcontext():
                tools = FakeTools(scratch=scratch)
                records = self.directory / name
                code, output = self.run_driver(tools, *PITR_SELECTION, records=records)
                self.assertEqual(code, 1, output)
                restore = self.record("pitr-restore/restore.json", records)
                self.assertEqual((self.failed_steps(restore), restore["reasons"]), (["recovery"], [said]))
                self.assertEqual(tools.scratch.rotation_stdin, None)
                self.assertEqual(tools.scratch.deleted, 1)

    def test_pitr_runs_with_and_without_db_failover_before_it(self):
        for name, selection, source, timeline in (
                ("alone", PITR_SELECTION, "gg-ref-postgres-primary", 1),
                ("after-failover", FAILOVER_PITR_SELECTION, "gg-ref-postgres-standby", 2)):
            with self.subTest(case=name):
                tools = FakeTools()
                records = self.directory / name
                code, output = self.run_driver(tools, *selection, records=records)
                self.assertEqual(code, 0, output)
                drill = self.record("pitr.json", records)
                self.assertEqual((drill["verdict"], drill["source_statefulset"], drill["backup_timeline"],
                                  drill["after_db_failover"], drill["markers_restored"]),
                                 ("passed", source, timeline, timeline == 2, 60))
                self.assertEqual([step["step"] for step in drill["steps"]],
                                 ["drill-token", "current-primary", "scratch-absent", "base-backup", "copy-base",
                                  "markers", "target", "switch-wal", "counts", "copy-wal", "render", "restore",
                                  "markers-restored", "reconcile", "targets", "cleanup"])
                for step in drill["steps"]:
                    self.assertIn(f"reference pitr: {step['step']}: ", output)
                self.assertIn("reference pitr: passed; restore_duration_seconds=45.5 (reference target 60), "
                              "recovery_point_gap_seconds=0.48 (reference target 5), restore checks passed 5 of 5",
                              output)
                restore = self.record("pitr-restore/restore.json", records)
                for step in restore["steps"]:
                    self.assertIn(f"reference restore: {step['step']}: ", output)
                pitr = self.evidence(records)["drills"]["backup_pitr"]
                self.assertEqual(pitr["status"], "passed")
                self.assertEqual(pitr["measured"], {"restore_duration_seconds": 45.5, "rto_target_seconds": 60,
                                                    "recovery_point_gap_seconds": 0.48, "rpo_target_seconds": 5,
                                                    "restore_checks_passed": 5})
                self.assertEqual(pitr["records"], ["pitr.json", "pitr-markers/observe-pitr-markers.json",
                                                   "pitr-restore/observe-pitr-restore.json",
                                                   "pitr-restore/restore.json",
                                                   "pitr-markers/reconcile-pitr-markers.json"])
                for said in ("Reference run (Part 2), not a production qualification: pitr passed.",
                             f"pg_basebackup took a base backup of {source}-0, the primary the Service "
                             "gg-ref-postgres selected", f"3 segments of timeline {timeline}",
                             "copied through the runner into the scratch namespace gg-ref-pitr",
                             "recovery_target_action = 'promote' and recovery.signal",
                             "every login role's password was rotated", "Restore checks passed: 5 of 5",
                             "under the backup's DEPLOYMENT_ID qualification-reference",
                             "default-deny NetworkPolicies admitting only its own database and the JWKS issuer "
                             "(applied, not probed in this drill)", "The scratch namespace gg-ref-pitr was deleted",
                             "Reference targets, set from the baseline runs and not SLOs", "RTO 60 s, RPO 5 s."):
                    self.assertIn(said, pitr["notes"])
                self.assertEqual(("which db-failover had promoted earlier in this run" in pitr["notes"],
                                  "00000002.history" in pitr["notes"]), (timeline == 2, timeline == 2))
                self.assertIn("reference targets, not SLOs", self.evidence(records)["slo_source"])
                self.assertEqual(quietly(q.main, ["evidence", str(records / "evidence.json"), "--records-dir",
                                                  str(records)]), 0)
                self.assertEqual((tools.scratch.deleted, len(tools.postgres.removed)), (1, 1))

    def test_a_restore_over_its_reference_target_fails_and_keeps_its_measurements(self):
        tools = FakeTools(scratch=FakeScratch(rto=1000))
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("pitr.json")
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["targets"], ["restore_duration_seconds 1000 exceeds the reference target 60 s"]))
        pitr = self.evidence()["drills"]["backup_pitr"]
        self.assertEqual((pitr["status"], pitr["measured"]),
                         ("failed", {"restore_duration_seconds": 1000, "rto_target_seconds": 60,
                                     "recovery_point_gap_seconds": 0.48, "rpo_target_seconds": 5,
                                     "restore_checks_passed": 5}))
        self.assertIn("reference pitr: measured restore_duration_seconds=1000 (reference target 60)", output)
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertEqual(tools.scratch.deleted, 1)

    def test_restore_check_5_fails_a_count_above_the_source_and_starts_no_gateway(self):
        tools = FakeTools(scratch=FakeScratch(higher="service_tokens"))
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 1, output)
        restore = self.record("pitr-restore/restore.json")
        self.assertEqual(self.failed_steps(restore), ["checks"])
        self.assertEqual([(check["check"], check["status"]) for check in restore["checks"]],
                         [(2, "passed"), (3, "passed"), (4, "passed"), (5, "failed")])
        self.assertIn("service_tokens 3 (source 2 after the target)", restore["checks"][-1]["detail"])
        self.assertEqual(tools.scratch.applied, ["50-namespace.yaml", "51-postgres.yaml"])
        self.assertEqual(self.evidence()["drills"]["backup_pitr"]["measured"]["restore_checks_passed"], 3)
        # The same counts judged after a failover: only the control-plane tables must be equal.
        checks, _ = self.qr.restore_checks(
            "binding|1|qualification-reference\npolicy_active|1\naudit_stream|9|9|9\nprojector|1|4\n"
            + "".join(f"count|{table}|1\n" for table in self.qr.COUNTED_TABLES),
            [{"table": table, "rows": 2} for table in self.qr.COUNTED_TABLES], mode="restore")
        self.assertEqual(checks[-1]["status"], "passed")

    def restore_inputs(self, work):
        """What the drill hands its restore command: a copied backup, its WAL, the count snapshot, the rendered
        scratch manifests and the scratch TLS files."""
        (work / "pitr" / "base").mkdir(parents=True)
        (work / "pitr" / "wal").mkdir()
        for name in ("backup_label", "backup_manifest"):
            (work / "pitr" / "base" / name).write_text("{}\n", encoding="utf-8")
        (work / "pitr" / "wal" / "000000010000000000000005").write_bytes(bytes(16))
        (work / "pitr" / "counts.json").write_text(json.dumps({"counts": [
            {"table": table, "rows": 1} for table in self.qr.COUNTED_TABLES]}), encoding="utf-8")
        self.qr.render_drill_files("pitr", work / "drills" / "pitr", f"{GATEWAY_REPOSITORY}@{RELEASE}", KIND_CIDR)
        (work / "pitr-tls").mkdir()
        for name in ("ca.pem", "server.crt", "server.key"):
            (work / "pitr-tls" / name).write_text("generated\n", encoding="utf-8")
        return ["restore", "--context", "kind-gg-ref", "--run-id", "reference-test", "--backup", str(work / "pitr"),
                "--manifests", str(work / "drills" / "pitr"), "--tls", str(work / "pitr-tls"),
                "--target", "2026-12-09T19:03:12.345Z", "--counts", str(work / "pitr" / "counts.json"),
                "--records-dir", str(work / "restore-records")]

    def test_the_restore_command_refuses_before_changing_anything(self):
        cases = {"the scratch namespace exists": (True, lambda work: None, "already exists"),
                 "the backup still holds postgresql.auto.conf": (
                     False, lambda work: (work / "pitr" / "base" / "postgresql.auto.conf").write_text(
                         "x", encoding="utf-8"), "still holds postgresql.auto.conf"),
                 "a manifest still holds the image placeholder": (
                     False, lambda work: shutil.copy(PITR / "53-gateway.yaml", work / "drills" / "pitr"),
                     "still names the gateway image placeholder"),
                 "the WAL holds a stray file": (
                     False, lambda work: (work / "pitr" / "wal" / "notes.txt").write_text("x", encoding="utf-8"),
                     "neither segments nor timeline history files")}
        for index, (case, (exists, spoil, said)) in enumerate(cases.items()):
            with self.subTest(case=case):
                work = self.directory / f"refused-{index}"
                argv = self.restore_inputs(work)
                spoil(work)
                tools = FakeTools(scratch=FakeScratch(exists=exists))
                code, output = captured(self.qr.main, argv, runner=tools)
                self.assertEqual(code, 2, output)
                self.assertIn("reference restore: refused at step preconditions: ", output)
                self.assertIn(said, output)
                self.assertFalse(any(part in ("apply", "create", "cp", "delete", "exec") for call in tools.calls
                                     for part in call.command))
                record = json.loads((work / "restore-records" / "restore.json").read_text(encoding="utf-8"))
                self.assertEqual((record["verdict"], record["rotated_login_roles"]), ("refused", []))
        # A malformed target is refused by the parser, before anything.
        argv = self.restore_inputs(self.directory / "malformed")
        argv[argv.index("--target") + 1] = "2026-12-09 19:03:12+00"
        tools = FakeTools()
        code, _ = captured(self.qr.main, argv, runner=tools)
        self.assertEqual((code, tools.calls), (2, []))

    def test_pitr_cleans_up_when_a_source_step_fails(self):
        # The archiver never reports the closed segment: the drill stops before any copy of the WAL or any scratch
        # object, removes the base backup and the runner's copy, and shows no scratch diagnostics.
        with mock.patch.object(self.qr, "ARCHIVE_SECONDS", 0):
            tools = FakeTools(postgres=FakePostgres(archived=False))
            code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("pitr.json")
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["switch-wal"], ["the archiver did not archive 000000010000000000000007 within 0 s (last "
                                           "archived 000000010000000000000005.00000028.backup, 0 failed attempts)"]))
        self.assertEqual(self.wal_copies(tools), [])
        self.assertEqual(tools.scratch.applied, [])
        self.assertNotIn("diagnostics of gg-ref-pitr", output)
        self.assertEqual(tools.postgres.removed, [f"/var/lib/postgresql/data/pitr-{drill['run_id']}"])
        self.assertIn("reference pitr: cleanup: deleted the scratch namespace gg-ref-pitr, removed the base backup "
                      "beside gg-ref-postgres-primary-0's data directory, removed the runner's copies", output)
        pitr = self.evidence()["drills"]["backup_pitr"]
        self.assertEqual(pitr["status"], "failed")
        self.assertNotIn("copied through the runner", pitr["notes"])
        # A marker window that saw an unhealthy sample fails the drill the same way, before the switch.
        tools = FakeTools(postgres=FakePostgres(markers="failed"))
        records = self.directory / "markers-failed"
        code, output = self.run_driver(tools, *PITR_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("pitr.json", records)
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["markers"], ["the marker observation failed: an unhealthy sample was observed"]))
        self.assertFalse(any(self.qr.SWITCH_SQL in call.command for call in tools.calls))
        self.assertEqual(len(tools.postgres.removed), 1)

    def test_an_existing_scratch_namespace_is_never_reused_or_deleted(self):
        tools = FakeTools(scratch=FakeScratch(exists=True))
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 2, output)
        drill = self.record("pitr.json")
        self.assertEqual((drill["verdict"], self.failed_steps(drill)), ("inconclusive", ["scratch-absent"]))
        self.assertIn("the scratch namespace gg-ref-pitr already exists on this context", output)
        self.assertEqual((tools.scratch.deleted, tools.postgres.basebackups, tools.postgres.removed), (0, [], []))
        self.assertTrue(tools.scratch.exists)

    def test_the_restore_command_passes_no_drill_token_on(self):
        tools = FakeTools()
        code, output = self.run_driver(tools, *PITR_SELECTION)
        self.assertEqual(code, 0, output)
        markers, restore = [call for call in tools.calls if self.kit(call, "observe")]
        self.assertEqual(markers.env["GREENGATEWAY_BEARER_TOKEN"], tools.tokens["pitr"])
        self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", restore.env)
        self.assertNotIn("GREENGATEWAY_PROBE_URL", restore.env)
        self.assertIsNone(tools.tokens["pitr-restore"])
        # The restore command ran with a token in its environment and gave every call it made an environment of
        # its own without it.
        made = [call for call in tools.calls if call.fault]
        self.assertGreater(len(made), 15)
        for call in made:
            self.assertIsInstance(call.env, dict)
            self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", call.env)
            self.assertNotIn("sentinel-never-passed-on", json.dumps(call.env))
        self.assertNotIn(tools.tokens["pitr"], output + tools.restore_output)

    def test_the_pitr_helpers_read_backups_markers_and_targets_exactly(self):
        label = ("START WAL LOCATION: 0/6000028 (file 000000020000000000000006)\nCHECKPOINT LOCATION: 0/6000060\n"
                 "START TIMELINE: 2\n")
        self.assertEqual(self.qr.backup_start(label), ("000000020000000000000006", 2))
        for broken in (label.replace("START TIMELINE: 2", "START TIMELINE: 1"), label.replace("(file", "(name"),
                       "START TIMELINE: 2\n"):
            with self.assertRaises(self.qr.StepFailed):
                self.qr.backup_start(broken)
        start = q.utc_now()

        def marker(seq, sent, latency=0.04, ok=True):
            moment = start + q.timedelta(seconds=sent)
            return {"seq": seq, "sent_at": q.iso(moment), "ok": ok,
                    "acknowledged_at": q.iso(moment + q.timedelta(seconds=latency))}
        # The middle pair of served neighbours with room between them; a failed marker breaks two pairs.
        markers = [marker(1, 1), marker(2, 2), marker(3, 3, ok=False), marker(4, 4), marker(5, 5), marker(6, 6)]
        target, first, second = self.qr.recovery_target(markers)
        self.assertEqual((first["seq"], second["seq"]), (4, 5))
        self.assertLess(q.parse_iso(first["acknowledged_at"], "a"), target)
        self.assertLess(target, q.parse_iso(second["sent_at"], "b"))
        self.assertEqual(self.qr.postgres_time(target), target.strftime("%Y-%m-%d %H:%M:%S.")
                         + f"{target.microsecond // 1000:03d}+00")
        self.assertRegex(self.qr.postgres_time(target), f"^{TARGET_FORMAT}$")
        # A probe slower than the interval leaves no room for a target.
        with self.assertRaisesRegex(self.qr.StepFailed, "no two consecutive markers"):
            self.qr.recovery_target([marker(1, 1, latency=1.0), marker(2, 2, latency=1.0)])
        # The SCRAM verifier a client with the password authenticates against (RFC 7677's exchange).
        verifier = self.qr.scram_verifier("pencil", base64.b64decode("W22ZaJ0SNY7soEsUEjb6gQ=="))
        self.assertEqual(verifier, "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtb"
                                   "sT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=")
        stored, server = (base64.b64decode(key) for key in verifier.split("$")[2].split(":"))
        exchange = ("n=user,r=rOprNGfwEbeRWgbNEkqO,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,"
                    "s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0")
        signature = hmac.new(server, exchange.encode(), hashlib.sha256).digest()
        self.assertEqual(base64.b64encode(signature).decode(), "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
        proof = base64.b64decode("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
        client_key = bytes(a ^ b for a, b in zip(proof, hmac.new(stored, exchange.encode(), hashlib.sha256).digest()))
        self.assertEqual(hashlib.sha256(client_key).digest(), stored)
        self.assertNotEqual(self.qr.scram_verifier("pencil"), self.qr.scram_verifier("pencil"))
        # The restore's target argument is a UTC instant to the millisecond, nothing looser.
        parser = self.qr.build_parser()
        for value in ("2026-12-09 19:03:12.345Z", "2026-12-09T19:03:12Z", "2026-12-09T19:03:12.345+01:00"):
            with self.subTest(value=value), self.assertRaises(SystemExit), \
                    contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(["restore", "--context", "c", "--run-id", "r", "--backup", "b", "--manifests", "m",
                                   "--tls", "t", "--target", value, "--counts", "c", "--records-dir", "d"])


def pitr_documents(typed=True):
    paths = sorted(PITR.glob("*.yaml"))
    if typed:
        return q.manifest_objects([str(path) for path in paths])
    return [document for path in paths for document in q.load_documents(str(path), str(path))]


class ReferencePitrOverlayTests(unittest.TestCase):
    """The pitr drill's scratch namespace, deploy/qualification-reference/pitr/, checked as files (#389 Part 2)."""

    @classmethod
    def setUpClass(cls):
        cls.qr = importlib.import_module("qualification_reference")

    def setUp(self):
        self.documents = pitr_documents()
        self.named = objects(sorted(PITR.glob("*.yaml")))
        self.reference = objects(reference_files())

    def test_every_scratch_file_carries_the_banner_and_pins_by_digest(self):
        files = sorted(PITR.glob("*.yaml"))
        self.assertEqual([path.name for path in files], sorted(self.qr.DRILL_FILES["pitr"]))
        for path in files:
            with self.subTest(path=path.name):
                self.assertEqual(path.read_text(encoding="utf-8").splitlines()[0], REFERENCE_BANNER)
                self.assertEqual(len(self.qr.PLACEHOLDER_IMAGE.findall(path.read_text(encoding="utf-8"))),
                                 self.qr.DRILL_FILES["pitr"][path.name])
        supply_chain = importlib.import_module("check-supply-chain")
        self.assertEqual([problem for problem in supply_chain.check(ROOT) if "qualification-reference" in problem], [])
        # Only images the reference overlay already pins: the postgres and busybox digests, and the gateway
        # placeholder the run replaces with the release under test.
        pinned = {container["image"] for item, pod in pod_templates(reference_documents())
                  for container in all_containers(pod)}
        gateway = self.reference["Deployment"]["greengateway"]["spec"]["template"]["spec"]["containers"][0]["image"]
        images = {container["image"] for item, pod in pod_templates(self.documents) for container in all_containers(pod)}
        self.assertLessEqual(images, pinned)
        self.assertIn(gateway, images)
        for image in images:
            self.assertIsNotNone(q.image_digest(image)[1], image)

    def test_every_scratch_pod_meets_restricted(self):
        namespaces = [item for item in self.documents if item["kind"] == "Namespace"]
        self.assertEqual([item["metadata"]["name"] for item in namespaces], ["gg-ref-pitr"])
        labels = namespaces[0]["metadata"]["labels"]
        for mode in ("enforce", "warn", "audit"):
            self.assertEqual(labels[f"pod-security.kubernetes.io/{mode}"], "restricted")
        for item in self.documents:
            if item["kind"] != "Namespace":
                with self.subTest(object=f"{item['kind']}/{item['metadata']['name']}"):
                    self.assertEqual(item["metadata"]["namespace"], "gg-ref-pitr")
        workloads = pod_templates(self.documents)
        self.assertEqual(sorted(f"{item['kind']}/{item['metadata']['name']}" for item, _ in workloads),
                         ["Deployment/greengateway", "Job/greengateway-migrate-check",
                          "StatefulSet/gg-ref-pitr-postgres"])
        for item, pod in workloads:
            with self.subTest(workload=item["metadata"]["name"]):
                self.assertEqual(pod_security_problems(pod, "restricted"), [])
                self.assertIs(pod.get("automountServiceAccountToken"), False)
                for container in all_containers(pod):
                    self.assertIn("limits", container.get("resources") or {})
                    self.assertIs(container["securityContext"]["readOnlyRootFilesystem"], True)

    def test_scratch_secrets_are_0400_and_staged(self):
        for document in pitr_documents(typed=False):
            if document["kind"] in POD_TEMPLATE_KINDS:
                for volume in document["spec"]["template"]["spec"].get("volumes") or []:
                    if carries_secret(volume):
                        with self.subTest(workload=document["metadata"]["name"], volume=volume["name"]):
                            self.assertEqual((volume.get("secret") or volume.get("projected"))["defaultMode"], "0400")
        # The scratch runs the reference configuration value for value, under the backup's DEPLOYMENT_ID. Changed on
        # purpose for Part 3: but for the load drill's raised read lane, which only the reference deployment carries.
        configmaps = self.named["ConfigMap"]
        for name in ("greengateway-cluster", "greengateway"):
            expected = {key: value for key, value in self.reference["ConfigMap"][name]["data"].items()
                        if key not in self.qr.LOAD_READ_LANE}
            self.assertEqual(configmaps[name]["data"], expected, name)
        self.assertEqual(configmaps["greengateway-cluster"]["data"]["DEPLOYMENT_ID"], self.qr.DEPLOYMENT_ID)

        def secrets_of(pod):
            return sorted(source["secret"]["name"] for volume in pod["volumes"] if "projected" in volume
                          for source in volume["projected"]["sources"])

        def renamed(pod, names):
            pod = copy.deepcopy(pod)
            for volume in pod["volumes"]:
                for source in (volume.get("projected") or {}).get("sources") or []:
                    source["secret"]["name"] = names[source["secret"]["name"]]
            return pod
        names = {f"gg-ref-{suffix}": f"gg-ref-pitr-{suffix}" for suffix in (
            "database-url-runtime", "database-url-migration", "rate-limit-key", "database-ca")}
        # The check Job is db-failover's check Job with the scratch's own Secrets.
        check = failover_check_job()
        job = self.named["Job"]["greengateway-migrate-check"]
        self.assertEqual(job["spec"]["template"]["spec"], renamed(check["spec"]["template"]["spec"], names))
        self.assertEqual({key: value for key, value in job["spec"].items() if key != "template"},
                         {key: value for key, value in check["spec"].items() if key != "template"})
        self.assertEqual(secrets_of(job["spec"]["template"]["spec"]), ["gg-ref-pitr-database-ca",
                                                                       "gg-ref-pitr-database-url-migration",
                                                                       "gg-ref-pitr-rate-limit-key"])
        # The scratch gateway is 31-gateway.yaml's pod with the scratch's own Secrets and the admin surface on
        # loopback: no admin port, one replica.
        deployment = self.named["Deployment"]["greengateway"]
        base = renamed(self.reference["Deployment"]["greengateway"]["spec"]["template"]["spec"], names)
        container = base["containers"][0]
        container["env"] = [{"name": "ADMIN_LISTEN_ADDR", "value": "127.0.0.1:9090"}]
        container["ports"] = [port for port in container["ports"] if port["name"] == "http"]
        self.assertEqual(deployment["spec"]["template"]["spec"], base)
        self.assertEqual((deployment["spec"]["replicas"], deployment["spec"]["selector"]),
                         (1, {"matchLabels": {"app": "greengateway"}}))
        for workload in (job, deployment):
            pod = workload["spec"]["template"]["spec"]
            self.assertEqual(q.environment_value(pod["containers"][0], "DATABASE_TLS_MODE", configmaps),
                             ("set", "verify"))
            self.assertIn("chmod 0400", pod["initContainers"][0]["command"][-1])
        service = self.named["Service"]["greengateway"]["spec"]
        self.assertEqual((service["type"], service["externalTrafficPolicy"], service["selector"],
                          [(port["port"], port["targetPort"], port["nodePort"]) for port in service["ports"]]),
                         ("NodePort", "Local", {"app": "greengateway"}, [(8080, "http", 30081)]))
        # The scratch's PostgreSQL serves its own certificate, for the host its DSNs dial.
        self.assertEqual(service_host(self.named["Service"]["gg-ref-pitr-postgres"]), self.qr.SCRATCH_HOST)
        volumes = {volume["name"]: volume for volume in
                   self.named["StatefulSet"]["gg-ref-pitr-postgres"]["spec"]["template"]["spec"]["volumes"]}
        self.assertEqual(volumes["tls"]["secret"]["secretName"], "gg-ref-pitr-postgres-tls")
        self.assertEqual(volumes["target"]["configMap"]["name"], "gg-ref-pitr-target")
        self.assertEqual({kind for kind, _ in self.qr.SCRATCH_GENERATED}, {"Secret", "ConfigMap"})
        self.assertEqual({name for _, name in self.qr.SCRATCH_GENERATED},
                         set(names.values()) | {"gg-ref-pitr-postgres-tls", "gg-ref-pitr-target"})

    def test_the_scratch_namespace_denies_by_default_and_reaches_only_its_own_database(self):
        model = ReferencePolicyModel(reference_documents(typed=False) + pitr_documents(typed=False))
        gateway, check, server = {"app": "greengateway"}, {"app": "greengateway-migrate-check"}, \
            {"app.kubernetes.io/name": "gg-ref-pitr-postgres"}
        hosts = {"scratch": ("gg-ref-pitr-postgres.gg-ref-pitr.svc.cluster.local", 5432),
                 "reference database": ("gg-ref-postgres.gg-ref-deps.svc.cluster.local", 5432),
                 "standby": ("gg-ref-postgres-standby.gg-ref-deps.svc.cluster.local", 5432),
                 "upstream": ("gg-ref-upstream.gg-ref-deps.svc.cluster.local", 8080),
                 "jwks": ("gg-ref-jwks.gg-ref-deps.svc.cluster.local", 8080),
                 "reference gateway": ("greengateway.gg-ref.svc.cluster.local", 8080)}
        expected = {("gateway", "scratch"): True, ("gateway", "jwks"): True, ("gateway", "dns"): True,
                    ("gateway", "reference database"): False, ("gateway", "standby"): False,
                    ("gateway", "upstream"): False, ("gateway", "reference gateway"): False,
                    ("check", "scratch"): True, ("check", "dns"): True, ("check", "jwks"): False,
                    ("check", "reference database"): False,
                    ("server", "jwks"): False, ("server", "dns"): False, ("server", "reference database"): False,
                    ("unlabelled", "scratch"): False}
        sources = {"gateway": ("gg-ref-pitr", gateway), "check": ("gg-ref-pitr", check),
                   "server": ("gg-ref-pitr", server), "unlabelled": ("gg-ref-pitr", {"run": "probe"}),
                   "reference gateway": ("gg-ref", {"app": "greengateway"})}
        expected[("reference gateway", "scratch")] = False
        for (source, target), allowed in expected.items():
            namespace, labels = sources[source]
            if target == "dns":
                case = {"name": f"{source}-dns", "namespace": namespace, "labels": labels, "kind": "dns",
                        "host": "kubernetes.default.svc.cluster.local", "port": 53}
            else:
                host, port = hosts[target]
                case = {"name": f"{source}-{target}", "namespace": namespace, "labels": labels, "kind": "tcp",
                        "host": host, "port": port}
            with self.subTest(source=source, target=target):
                self.assertEqual(model.connects(case), allowed)
        # The one ipBlock admits the runner to the scratch gateway's data port only, from the placeholder a run
        # replaces with the kind Docker network.
        policies = self.named["NetworkPolicy"]
        blocks = [(name, rule) for name, policy in policies.items() for rule in policy["spec"].get("ingress") or []
                  if any("ipBlock" in peer for peer in rule["from"])]
        self.assertEqual([(name, [peer["ipBlock"]["cidr"] for peer in rule["from"]],
                           [port["port"] for port in rule["ports"]]) for name, rule in blocks],
                         [("greengateway", ["172.18.0.0/16"], [8080])])
        deny = policies["default-deny"]["spec"]
        self.assertEqual((deny["podSelector"], deny["policyTypes"]), ({}, ["Ingress", "Egress"]))
        self.assertNotIn("egress", policies["default-deny"]["spec"])
        self.assertNotIn("ingress", policies["default-deny"]["spec"])
        rendered = PITR / "50-namespace.yaml"
        self.assertEqual(rendered.read_text(encoding="utf-8").count(self.qr.PLACEHOLDER_CIDR), 1)
        with tempfile.TemporaryDirectory() as directory:
            text = self.qr.render_drill_files("pitr", Path(directory), f"{GATEWAY_REPOSITORY}@{RELEASE}",
                                              KIND_CIDR)["50-namespace.yaml"].read_text(encoding="utf-8")
            self.assertIn(f"cidr: {KIND_CIDR}", text)
            self.assertNotIn(self.qr.PLACEHOLDER_CIDR, text)
            with self.assertRaisesRegex(q.InputError, "needs the runner CIDR"):
                self.qr.render_drill_files("pitr", Path(directory) / "again", f"{GATEWAY_REPOSITORY}@{RELEASE}")

    def test_the_restore_server_cannot_replicate_and_keeps_the_source_limits(self):
        hba = self.named["ConfigMap"]["gg-ref-pitr-postgres-hba"]["data"]["pg_hba.conf"]
        entries = [line.split() for line in hba.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(entries, [["local", "all", "postgres", "peer"],
                                   ["hostssl", "greengateway", "greengateway,greengateway_migrator", "0.0.0.0/0",
                                    "scram-sha-256"]])
        statefulset = self.named["StatefulSet"]["gg-ref-pitr-postgres"]
        self.assertNotIn("volumeClaimTemplates", statefulset["spec"])
        self.assertEqual(statefulset["spec"]["replicas"], 1)
        pod = statefulset["spec"]["template"]["spec"]
        server = pod["containers"][0]
        source = self.reference["StatefulSet"]["gg-ref-postgres-primary"]["spec"]["template"]["spec"]["containers"][0]

        def settings(container):
            return dict(value.split("=", 1) for value in container["args"][1:] if value != "-c")
        mine, theirs = settings(server), settings(source)
        self.assertEqual(mine["max_connections"], theirs["max_connections"])
        self.assertEqual((mine["archive_mode"], mine["ssl"], mine["hba_file"]),
                         ("off", "on", "/etc/postgresql/hba/pg_hba.conf"))
        self.assertNotIn("archive_command", mine)
        self.assertEqual((server["image"], pod["initContainers"][0]["image"]), (source["image"], source["image"]))
        # No superuser password: the image never initialises a data directory the restore filled.
        template = json.dumps(pod)
        for absent in ("POSTGRES_PASSWORD", "secretKeyRef", "gg-ref-postgres-superuser", "gg-ref-role-passwords"):
            self.assertNotIn(absent, template)
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(set(volumes["data"]), {"name", "emptyDir"})
        self.assertEqual(self.named["Service"]["gg-ref-pitr-postgres"]["spec"]["selector"],
                         statefulset["spec"]["template"]["metadata"]["labels"])
        # The pool budget names this server's limits.
        sizing = importlib.import_module("pool_sizing")
        for name in ("52-checks.yaml", "53-gateway.yaml"):
            self.assertEqual(sizing.EXAMPLE_BUDGETS[f"deploy/qualification-reference/pitr/{name}"]["server"],
                             {"max_connections": int(mine["max_connections"]), "superuser_reserved_connections": 3,
                              "reserved_connections": 0})

    def test_the_primary_allows_local_replication_for_the_base_backup(self):
        hba = self.reference["ConfigMap"]["gg-ref-postgres-hba"]["data"]["pg_hba.conf"]
        entries = [line.split() for line in hba.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        self.assertIn(["local", "replication", "postgres", "peer"], entries)
        self.assertEqual(entries[0], ["local", "all", "postgres", "peer"])
        self.assertEqual({entry[0] for entry in entries}, {"local", "hostssl"})
        # The standby mounts the same file, so a promoted standby allows the same backup.
        for name in ("gg-ref-postgres-primary", "gg-ref-postgres-standby"):
            volumes = {volume["name"]: volume for volume in
                       self.reference["StatefulSet"][name]["spec"]["template"]["spec"]["volumes"]}
            self.assertEqual(volumes["hba"]["configMap"]["name"], "gg-ref-postgres-hba")


UPGRADE_FILES = REFERENCE / "upgrade"
UPGRADE_STEPS = ("predecessor-provenance", "scratch-absent", "render", "namespace", "credentials", "postgres", "roles",
                 "config", "migrate", "grants", "import", "gateway", "from-schema", "backup", "drill-token", "warm-up",
                 "observe", "markers", "reconcile", "checks", "deploy-check", "cleanup")
PROCEDURE_STEPS = ("preconditions", "drain", "drained", "migrate", "migrate-check", "new-replica", "scale-out")


def deployed_upgrade(**knobs):
    """A FakeUpgrade whose predecessor already serves: what the upgrade procedure finds when the drill starts it."""
    upgrade = FakeUpgrade(exists=True, **knobs)
    upgrade.replicas = 2
    upgrade.image = upgrade.predecessor_image = f"{GATEWAY_REPOSITORY}@{PREDECESSOR}"
    return upgrade


class ReferenceUpgradeTests(DriverHarness):
    """The upgrade drill of the reference run (#389 Part 2) and its upgrade procedure, against FakeUpgrade."""

    @staticmethod
    def first(tools, predicate):
        return next(i for i, call in enumerate(tools.calls) if predicate(call))

    @staticmethod
    def last(tools, predicate):
        return max(i for i, call in enumerate(tools.calls) if predicate(call))

    @staticmethod
    def kit(call, command, drill=None):
        return call.command[0] == sys.executable and len(call.command) > 2 and call.command[2] == command \
            and (drill is None or (call.command + [""])[call.command.index("--drill") + 1] == drill)

    @staticmethod
    def touches_scratch(call):
        """A kubectl call that reads or changes gg-ref-upgrade: in it, applying its files or creating its objects."""
        if Path(call.command[0]).name != "kubectl":
            return False
        if "gg-ref-upgrade" in call.command:
            return True
        if "apply" in call.command:
            return Path(option(call.command, "-f")).parent.name == "upgrade"
        return "create" in call.command and '"gg-ref-upgrade"' in (call.stdin or "")

    @staticmethod
    def failed_steps(record):
        return [step["step"] for step in record["steps"] if step["status"] == "failed"]

    def run_upgrade(self, tools, *drills, records=None):
        return self.run_driver(tools, *(drills or UPGRADE_SELECTION), extra=self.predecessor(), records=records)

    def run_procedure(self, upgrade, *, manifests=None, from_image=None, to_image=None):
        """The upgrade procedure on its own, as observe would run it, against a predecessor that already serves."""
        release, predecessor = f"{GATEWAY_REPOSITORY}@{RELEASE}", f"{GATEWAY_REPOSITORY}@{PREDECESSOR}"
        if manifests is None:
            manifests = self.directory / "rendered" / "upgrade"
            if not manifests.is_dir():
                self.qr.render_drill_files("upgrade", manifests, release, KIND_CIDR, predecessor)
        tools = FakeTools(upgrade=upgrade)
        folder = self.directory / f"procedure-{len(list(self.directory.glob('procedure-*')))}"
        code, output = captured(self.qr.main, ["upgrade-procedure", "--context", "kind-gg-ref", "--kubectl", "kubectl",
                                               "--from-image", from_image or predecessor, "--to-image",
                                               to_image or release, "--manifests", str(manifests),
                                               "--records-dir", str(folder)], runner=tools)
        record = folder / "upgrade-procedure.json"
        return code, output, tools, json.loads(record.read_text(encoding="utf-8")) if record.is_file() else None

    def test_the_upgrade_follows_the_coordinated_procedure(self):
        tools = FakeTools()
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 0, output)
        upgrade = tools.upgrade
        # FakeUpgrade fails the run itself when the release's migrate is applied while an old replica is listed, or
        # an image or a replica starts before the release's migrate up and migrate check completed. The order:
        self.assertEqual(upgrade.events, [
            "apply 00-namespace.yaml", "apply 10-postgres.yaml", "rollout statefulset/gg-ref-upgrade-postgres", "roles",
            "apply 20-gateway-config.yaml", "apply 21-migrate.yaml", "job greengateway-migrate Complete", "grants",
            "apply 23-import.yaml", "job greengateway-import Complete", "apply 31-gateway.yaml",
            "rollout deployment/greengateway", "pg_dump",
            # Runbook steps 2 to 4, the upgrade procedure under the observer.
            "scale 0", "pods gone", "apply 40-upgrade.yaml", "job greengateway-upgrade Complete",
            "apply 41-migrate-check.yaml", "job greengateway-migrate-check Complete", "set image", "scale 1",
            "rollout deployment/greengateway", "scale 2", "rollout deployment/greengateway",
            # After it: migrate check again with the new replicas serving, then the namespace goes.
            "delete job greengateway-migrate-check", "apply 41-migrate-check.yaml",
            "job greengateway-migrate-check Complete", "delete namespace"])
        # The procedure's own calls: the drain is confirmed by a pod listing that came back empty before the
        # release's migrate was applied, and the new image is the release's, by digest.
        made = [call for call in tools.calls if call.fault]
        self.assertTrue(made)

        def at(said, last=False):
            found = [i for i, call in enumerate(made) if said in joined(call)]
            return found[-1] if last else found[0]
        order = [at("get deployment greengateway"), at("scale deployment/greengateway --replicas=0"),
                 at("get pods -l app=greengateway -o json", last=True), at("40-upgrade.yaml"),
                 at("get job greengateway-upgrade -o json", last=True), at("41-migrate-check.yaml"),
                 at("get job greengateway-migrate-check -o json", last=True), at("set image"),
                 at("scale deployment/greengateway --replicas=1"), at("rollout status deployment/greengateway"),
                 at("scale deployment/greengateway --replicas=2"), at("rollout status deployment/greengateway", True)]
        self.assertEqual(order, sorted(order))
        release, predecessor = f"{GATEWAY_REPOSITORY}@{RELEASE}", f"{GATEWAY_REPOSITORY}@{PREDECESSOR}"
        self.assertEqual(made[order[7]].command[-1], f"gateway={release}")
        # Every call the procedure made got an environment of its own, without the drill token observe held.
        for call in made:
            self.assertIsInstance(call.env, dict)
            self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", call.env)
        self.assertNotIn(tools.tokens["upgrade"], output + tools.upgrade_output)
        # The predecessor runs the bootstrap's Jobs and the old fleet, the release under test the upgrade's Jobs.
        self.assertEqual(upgrade.applied, ["00-namespace.yaml", "10-postgres.yaml", "20-gateway-config.yaml",
                                           "21-migrate.yaml", "23-import.yaml", "31-gateway.yaml", "40-upgrade.yaml",
                                           "41-migrate-check.yaml", "41-migrate-check.yaml"])
        for name, text in upgrade.texts.items():
            with self.subTest(file=name):
                self.assertIsNone(self.qr.PLACEHOLDER_IMAGE.search(text))
                self.assertEqual(text.count(predecessor), 1 if name in self.qr.PREDECESSOR_FILES else 0)
                self.assertEqual(text.count(release), 1 if name in ("40-upgrade.yaml", "41-migrate-check.yaml") else 0)
        self.assertIn(f"cidr: {KIND_CIDR}", upgrade.texts["00-namespace.yaml"])
        # The procedure's record and its one line per step.
        record = self.record("upgrade/upgrade-procedure.json")
        self.assertEqual([(step["step"], step["status"]) for step in record["steps"]],
                         [(step, "passed") for step in PROCEDURE_STEPS])
        self.assertEqual((record["verdict"], record["procedure"], record["from_image"], record["to_image"],
                          record["namespace"]), ("passed", "coordinated", predecessor, release, "gg-ref-upgrade"))
        self.assertEqual(q.secret_findings(record), [])
        for step in PROCEDURE_STEPS:
            self.assertIn(f"reference upgrade-procedure: {step}: ", output)
        self.assertIn("reference upgrade-procedure: passed; every predecessor replica stopped, the release's migrate "
                      "up and migrate check completed, 2 release replicas ready", output)
        # The reference deployment is never touched: after the predecessor's verification, every kubectl call
        # outside gg-ref-upgrade only reads.
        verified = self.first(tools, lambda c: "predecessor-verification" in " ".join(c.command))
        for call in tools.calls[verified:]:
            if Path(call.command[0]).name == "kubectl" and not self.touches_scratch(call):
                arguments = [part for part in call.command[3:]]
                if arguments[:1] == ["--namespace"]:
                    arguments = arguments[2:]
                self.assertEqual(arguments[0], "get", joined(call))

    def test_upgrade_records_the_pair_and_the_unavailable_window(self):
        tools = FakeTools()
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 0, output)
        drill = self.record("upgrade.json")
        observed_as = drill["run_id"] + "-upgrade"
        # The observer: the scratch gateway's audited probe route, a disruption expected, recovery on the release.
        observe = next(call for call in tools.calls if self.kit(call, "observe", "upgrade"))
        command = observe.command[:observe.command.index("--")]
        for flag, value in (("--namespace", "gg-ref-upgrade"), ("--selector", "app=greengateway"),
                            ("--container", "gateway"), ("--url", "http://127.0.0.1:30082/reference/probe"),
                            ("--replicas", "2"), ("--expect-digest", RELEASE), ("--baseline-seconds", "30"),
                            ("--stable-seconds", "60"), ("--timeout-seconds", "600"), ("--run-id", observed_as),
                            ("--output-dir", str(self.records / "upgrade"))):
            self.assertEqual(option(command, flag), value, flag)
        self.assertIn("--expect-disruption", command)
        self.assertNotIn("--anonymous", command)
        self.assertIs(observe.session, True)
        self.assertEqual(observe.env["GREENGATEWAY_BEARER_TOKEN"], tools.tokens["upgrade"])
        self.assertNotIn("GREENGATEWAY_PROBE_URL", observe.env)
        fault = observe.command[observe.command.index("--") + 1:]
        self.assertEqual(fault[:3], [sys.executable, str(ROOT / "scripts" / "qualification_reference.py"),
                                     "upgrade-procedure"])
        for flag, value in (("--context", "kind-gg-ref"), ("--from-image", f"{GATEWAY_REPOSITORY}@{PREDECESSOR}"),
                            ("--to-image", f"{GATEWAY_REPOSITORY}@{RELEASE}"),
                            ("--records-dir", str(self.records / "upgrade"))):
            self.assertEqual(option(fault, flag), value, flag)
        # The backup comes first, before anything is drained.
        self.assertLess(self.first(tools, lambda c: "pg_dump" in c.command), tools.calls.index(observe))
        self.assertLess(self.first(tools, lambda c: "pg_restore" in c.command), tools.calls.index(observe))
        # The markers: read in the scratch database as the migration role until two reads agree, and reconciled
        # against a recovery point of 0 s: no marker acknowledged before the procedure began may be missing.
        reads = [call for call in tools.calls if (call.stdin or "").startswith("SET ROLE greengateway_migrator;\n--")]
        self.assertEqual(len(reads), 2)
        for read in reads:
            self.assertEqual(read.stdin, "SET ROLE greengateway_migrator;\n" + q.audit_marker_sql(observed_as))
            self.assertEqual(read.command[3:5], ["--namespace", "gg-ref-upgrade"])
            self.assertIn("gg-ref-upgrade-postgres-0", read.command)
        reconcile = next(call for call in tools.calls if self.kit(call, "reconcile"))
        self.assertEqual((option(reconcile.command, "--rpo-target-seconds"),
                          Path(option(reconcile.command, "--observation"))),
                         ("0", self.records / "upgrade" / "observe-upgrade.json"))
        self.assertNotIn("--cutoff", reconcile.command)
        reconciled = self.record("upgrade/reconcile-upgrade.json")
        self.assertEqual((reconciled["verdict"], reconciled["missing_acknowledged"], reconciled["recorded_of_those"],
                          reconciled["after_recovery"]), ("passed", 0, 30, {"sent": 40, "recorded": 40, "missing": 0}))
        # The checks, and the deploy verification against the release's digest after the upgrade.
        self.assertEqual([(check["check"], check["status"]) for check in drill["checks"]],
                         [(name, "passed") for name in ("schema", "deployment binding", "active policy", "audit stream",
                                                        "audit markers", "grants")])
        self.assertEqual(tools.upgrade.runs["greengateway-migrate-check"], 2)
        deploy = next(call for call in tools.calls if self.kit(call, "deploy"))
        for flag, value in (("--namespace", "gg-ref-upgrade"), ("--deployment", "greengateway"),
                            ("--expected-digest", RELEASE), ("--repository", GATEWAY_REPOSITORY),
                            ("--admin-exposure", "loopback"), ("--min-replicas", "2"),
                            ("--output-dir", str(self.records / "upgrade"))):
            self.assertEqual(option(deploy.command, flag), value, flag)
        # The record: what ran, the schemas, the states before and after, never the active policy's ETag.
        self.assertEqual([step["step"] for step in drill["steps"]], list(UPGRADE_STEPS))
        self.assertEqual((drill["verdict"], drill["namespace"], drill["observation_run_id"], drill["from_schema"],
                          drill["to_schema"], drill["schema_step_migration"], drill["backup_tables"],
                          drill["predecessor_tables"], drill["markers_sent"], drill["markers_recorded"]),
                         ("passed", "gg-ref-upgrade", observed_as, 38, 39, "policy_approvals_and_token_names", 60, 60, 120, 70))
        self.assertEqual((drill["state_before"]["ledger"], drill["state_after"]["ledger"],
                          drill["state_after"]["applied_by"], drill["state_after"]["kept"]),
                         (38, 39, "greengateway_migrator", 40))
        self.assertNotIn("policy_etag", json.dumps(drill))
        self.assertNotIn("ab" * 32, json.dumps(drill))
        self.assertEqual(q.secret_findings(drill), [])
        for step in drill["steps"]:
            self.assertIn(f"reference upgrade: {step['step']}: ", output)
        # The evidence: the pair, the schema step, the procedure and the unavailable window, measured.
        evidence = self.evidence()
        upgrade = evidence["drills"]["upgrade"]
        self.assertEqual(upgrade["status"], "passed")
        self.assertEqual(upgrade["measured"], {"from_image_digest": PREDECESSOR, "to_image_digest": RELEASE,
                                               "schema_change": "38 to 39", "procedure": "coordinated",
                                               "unavailable_seconds": 50.5})
        self.assertEqual(upgrade["records"], ["upgrade.json", "upgrade/observe-upgrade.json",
                                              "upgrade/upgrade-procedure.json", "upgrade/reconcile-upgrade.json",
                                              "upgrade/deploy.json"])
        for said in ("Reference run (Part 2), not a production qualification: upgrade passed.",
                     "rehearses one coordinated upgrade of one promoted pair on one node, in the scratch namespace "
                     "gg-ref-upgrade, which leaves the reference deployment untouched; other pairs, rolling, "
                     "mixed-version and zero-downtime operation are not inferred.",
                     f"The predecessor {PREDECESSOR}, built and promoted by main's CI from {PREDECESSOR_SHA} "
                     "(refs/heads/main), passed the release's own verification",
                     "lists the step from schema 38, which the predecessor's own migrate built, to schema 39, this "
                     "build's, which the release must reach, as coordinated.",
                     "Runbook step 1: a pg_dump of the predecessor's database held all 60",
                     "Runbook step 2: every predecessor replica was gone before anything migrated.",
                     "Runbook step 3: the release's migrate up and then its migrate check",
                     "Runbook step 4: one release replica started and became ready, then two.",
                     "The observer required a disruption and saw it 1.5 s after the procedure began",
                     "50.5 s after it began (unavailable_seconds, measured and not judged against a reference target)",
                     "After the upgrade 6 of 6 checks passed: schema passed, the ledger is at 39",
                     "The deploy verification passed against the release's digest after the upgrade.",
                     "The scratch namespace gg-ref-upgrade was deleted."):
            self.assertIn(said, upgrade["notes"])
        self.assertEqual(q.evidence_problems(evidence), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIn(f"reference upgrade: passed; from_image_digest={PREDECESSOR}, to_image_digest={RELEASE}, "
                      "schema_change=38 to 39, procedure=coordinated, unavailable_seconds=50.5", output)
        # The scratch namespace was deleted once, at the end, and nothing needed a diagnostic.
        self.assertEqual((tools.upgrade.deleted, tools.upgrade.exists), (1, False))
        self.assertNotIn("diagnostics of gg-ref-upgrade", output)

    def test_the_predecessor_environment_gets_its_own_ca_and_scram_verifiers(self):
        tools = FakeTools()
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 0, output)
        created = {item["metadata"]["name"]: item for item in tools.upgrade.created["items"]}
        self.assertEqual(sorted((item["kind"], name) for name, item in created.items()),
                         sorted(self.qr.UPGRADE_GENERATED))
        self.assertEqual({item["metadata"]["namespace"] for item in created.values()}, {"gg-ref-upgrade"})
        policy = created["gg-ref-upgrade-reference-policy"]["data"]["policy.json"]
        self.assertEqual(json.loads(policy), json.loads((REFERENCE_KIT / "policy.json").read_text(encoding="utf-8")))

        def secret(name, key):
            return base64.b64decode(created[name]["data"][key])
        self.assertEqual(len(secret("gg-ref-upgrade-rate-limit-key", "rate-limit.primary")), 32)
        # The two application roles get SCRAM verifiers of the passwords in the scratch DSNs, created over the pod's
        # socket with the reference bootstrap's grants; the passwords themselves reach nothing.
        stdin = tools.upgrade.roles_stdin
        self.assertTrue(stdin.startswith("BEGIN;\n"))
        for grant in self.qr.bootstrap_grants():
            self.assertIn(grant + "\n", stdin)
        self.assertEqual(stdin.count("GRANT "), 3)
        self.assertIn("COMMIT;\n", stdin)
        passwords = [secret("gg-ref-upgrade-postgres-superuser", "password").decode()]
        for role, kind in (("greengateway", "runtime"), ("greengateway_migrator", "migration")):
            dsn = secret(f"gg-ref-upgrade-database-url-{kind}", "database-url").decode()
            match = re.fullmatch(rf"postgresql://{role}:([0-9a-f]{{48}})@gg-ref-upgrade-postgres\.gg-ref-upgrade\."
                                 r"svc\.cluster\.local:5432/greengateway\n", dsn)
            self.assertIsNotNone(match, role)
            verifier = re.search(rf"^CREATE ROLE \"{role}\" LOGIN PASSWORD '([^']+)';$", stdin, re.M).group(1)
            salt = base64.b64decode(verifier.split("$")[1].split(":")[1])
            self.assertEqual(verifier, self.qr.scram_verifier(match.group(1), salt))
            passwords.append(match.group(1))
        self.assertEqual(len(set(passwords)), 3)
        for password in passwords:
            self.assertNotIn(password, stdin)
            self.assertFalse(any(password in part for call in tools.calls for part in call.command))
            self.assertNotIn(password, output)
            for path in self.records.rglob("*"):
                if path.is_file():
                    self.assertNotIn(password, path.read_text(encoding="utf-8"))
        roles = next(call for call in tools.calls if call.stdin == stdin)
        self.assertEqual(roles.command[3:5], ["--namespace", "gg-ref-upgrade"])
        # A scratch CA of its own, never the reference run's, and a server certificate for the name its DSNs dial.
        subjects = [option(call.command, "-subj") for call in tools.calls if call.command[0] == "openssl"
                    and "-subj" in call.command]
        self.assertIn("/CN=GreenGateway reference run upgrade CA", subjects)
        self.assertIn("/CN=gg-ref-upgrade-postgres.gg-ref-upgrade.svc.cluster.local", subjects)
        # The grants of 22-grants.yaml run after the predecessor's own migrate built the tables (FakeUpgrade refuses
        # them earlier), and the runtime role then has its privileges on every table.
        self.assertLess(tools.upgrade.events.index("job greengateway-migrate Complete"),
                        tools.upgrade.events.index("grants"))
        self.assertIn("reference upgrade: grants: applied 22-grants.yaml's grants: the runtime role has SELECT, INSERT, "
                      "UPDATE, DELETE on all 60 tables of the predecessor's schema", output)

    def test_the_scratch_postgresql_is_used_only_once_its_real_server_is_up(self):
        # Reference run 48577060297: the scratch PostgreSQL's pod was Ready while the image's temporary first-start
        # server, which answers on the pod's socket only, ran, and the roles step's psql then met the restart into the
        # real server (exit 2). After the rollout the drill now waits until the server accepts a TLS connection over
        # TCP, verified for the name the scratch DSNs dial, and shows one postmaster start time in two reads 3 s
        # apart. In each case the roles transaction then runs once, on the server that stays.
        cases = {
            # The temporary server answers on the socket but not over TCP; then the restart; then the real server.
            "temporary server, restart, real server": (("temp", "temp", "down", "down"), "real", 9.0),
            # A real server that restarts after its TLS connection: the second read fails; the one that came back is
            # read twice.
            "a restart after the TLS connection": (("real", "real", "down", "again"), "again", 8.0),
            # A restart between the two reads, which then differ.
            "another start time in the second read": (("real", "real", "again"), "again", 8.0),
        }
        for case, (startup, server, seconds) in cases.items():
            with self.subTest(case=case):
                tools = FakeTools(upgrade=FakeUpgrade(startup=startup, server=server))
                records = self.directory / f"first-start-{len(startup)}-{server}"
                code, output = self.run_upgrade(tools, records=records)
                self.assertEqual(code, 0, output)
                upgrade = tools.upgrade
                self.assertEqual(([phase for phase, _ in upgrade.roles_tries], upgrade.startup), ([server], []))
                self.assertEqual(self.record("upgrade.json", records)["postgres_ready_seconds"], seconds)
                self.assertNotIn("attempt 2 of", output)
                self.assertIn(f"reference upgrade: postgres: gg-ref-upgrade-postgres-0 serves a new, empty database: "
                              "its pod is Ready, it accepted a TLS connection over TCP verified for "
                              "gg-ref-upgrade-postgres.gg-ref-upgrade.svc.cluster.local against the scratch CA, and "
                              f"its postmaster start time was the same in two reads 3 s apart, after {seconds} s, so it "
                              "is the image's real server, not its temporary first-start one", output)
                # Every check runs after the rollout and before the roles, in the scratch PostgreSQL's own pod.
                rollout = self.first(tools, lambda c: "rollout status statefulset/gg-ref-upgrade-postgres" in joined(c))
                roles = self.first(tools, lambda c: (c.stdin or "").startswith("BEGIN;\nCREATE ROLE"))
                checks = [i for i, call in enumerate(tools.calls) if "gg-ref-upgrade-postgres-0" in call.command
                          and ("pg_isready" in call.command or self.qr.STARTED_SQL in call.command)]
                self.assertTrue(rollout < checks[0] and checks[-1] < roles)
                for ping in upgrade.pings:
                    self.assertEqual(ping, ["pg_isready", "--quiet", "--timeout=5",
                                            "--dbname=host=gg-ref-upgrade-postgres.gg-ref-upgrade.svc.cluster.local "
                                            "hostaddr=127.0.0.1 port=5432 dbname=greengateway user=postgres "
                                            "sslmode=verify-full sslrootcert=/etc/postgresql/tls/ca.pem "
                                            "gssencmode=disable"])
                notes = self.evidence(records)["drills"]["upgrade"]["notes"]
                self.assertIn("Its PostgreSQL was used only once it accepted a TLS connection over TCP, verified for "
                              "gg-ref-upgrade-postgres.gg-ref-upgrade.svc.cluster.local, and showed one postmaster "
                              f"start time in two reads 3 s apart, {seconds} s after its rollout reported the pod "
                              "Ready", notes)
                self.assertNotIn("Its environment was not completed", notes)
                self.assertNotIn("The roles transaction ran on attempt", notes)
        # A server that never accepts a TLS connection over TCP fails the step at its 120 s bound: no role is created,
        # and the namespace is deleted after its diagnostics.
        tools = FakeTools(upgrade=FakeUpgrade(server="temp"))
        records = self.directory / "never-real"
        code, output = self.run_upgrade(tools, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("upgrade.json", records)
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["postgres"], ["gg-ref-upgrade-postgres-0 was not the image's real, stable server within "
                                         "120 s: it accepted no verified TLS connection over TCP for "
                                         "gg-ref-upgrade-postgres.gg-ref-upgrade.svc.cluster.local (kubectl exec "
                                         "pg_isready exited 2)"]))
        self.assertEqual((tools.upgrade.roles_tries, tools.upgrade.deleted, tools.upgrade.exists), ([], 1, False))
        self.assertIn("diagnostics of gg-ref-upgrade", output)
        notes = self.evidence(records)["drills"]["upgrade"]["notes"]
        self.assertIn("Its environment was not completed: step postgres failed.", notes)
        self.assertNotIn("Its PostgreSQL was used only once", notes)

    def test_the_roles_step_retries_a_connection_failure_and_never_an_sql_error(self):
        # psql's exit 2, a connection that failed or broke, is tried again, at most 5 attempts 2 s apart, with a line
        # each time; an SQL error (exit 3 under ON_ERROR_STOP) or kubectl's own failure (1) never is.
        tools = FakeTools(upgrade=FakeUpgrade(roles_exits=(2,)))
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 0, output)
        tries = tools.upgrade.roles_tries
        self.assertEqual(([phase for phase, _ in tries], tries[0][1] == tries[1][1]), (["real", "real"], True))
        self.assertIn("reference upgrade: roles: psql's connection to gg-ref-upgrade-postgres-0 failed (exit 2, a "
                      "connection failure, not an SQL error); attempt 2 of 5 in 2 s", output)
        self.assertIn("granted them what 11-bootstrap-roles.yaml grants, on attempt 2 of 5", output)
        calls = [i for i, call in enumerate(tools.calls) if (call.stdin or "").startswith("BEGIN;\nCREATE ROLE")]
        self.assertEqual([(at, seconds) for at, seconds in tools.sleeps if calls[0] < at <= calls[1]],
                         [(calls[0] + 1, 2.0)])
        self.assertEqual(self.record("upgrade.json")["roles_attempts"], 2)
        self.assertIn("The roles transaction ran on attempt 2 of 5, after 1 connection failure (psql exit 2); an SQL "
                      "error is never retried.", self.evidence()["drills"]["upgrade"]["notes"])
        for verifier in re.findall(r"SCRAM-SHA-256\$[^']+", tries[0][1]):
            self.assertNotIn(verifier, output)
        # Five connection failures, an SQL error, kubectl's own failure: the step fails, nothing after it runs, and
        # the namespace is deleted.
        cases = {(2, 2, 2, 2, 2): (5, "psql's connection to gg-ref-upgrade-postgres-0 failed in each of 5 attempts 2 s "
                                      "apart (kubectl exec gg-ref-upgrade-postgres-0 exited 2)"),
                 (3,): (1, "kubectl exec gg-ref-upgrade-postgres-0 exited 3: the roles transaction failed, and only a "
                           "connection failure (exit 2) is retried"),
                 (1,): (1, "kubectl exec gg-ref-upgrade-postgres-0 exited 1: the roles transaction failed, and only a "
                           "connection failure (exit 2) is retried")}
        for exits, (attempts, reason) in cases.items():
            with self.subTest(exits=exits):
                tools = FakeTools(upgrade=FakeUpgrade(roles_exits=exits))
                records = self.directory / f"roles-{'-'.join(map(str, exits))}"
                code, output = self.run_upgrade(tools, records=records)
                self.assertEqual(code, 1, output)
                drill = self.record("upgrade.json", records)
                self.assertEqual((self.failed_steps(drill), drill["reasons"]), (["roles"], [reason]))
                self.assertEqual((len(tools.upgrade.roles_tries), drill["roles_attempts"]), (attempts, attempts))
                self.assertEqual(output.count("a connection failure, not an SQL error"), attempts - 1)
                self.assertNotIn("apply 20-gateway-config.yaml", tools.upgrade.events)
                self.assertEqual((tools.upgrade.deleted, tools.upgrade.exists), (1, False))
                notes = self.evidence(records)["drills"]["upgrade"]["notes"]
                self.assertIn("Its environment was not completed: step roles failed.", notes)
                self.assertNotIn("The roles transaction ran on attempt", notes)

    def test_the_predecessor_is_verified_before_anything_deploys_it(self):
        tools = FakeTools()
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 0, output)
        verifications = [call for call in tools.calls if call.command[0] == sys.executable
                         and Path(call.command[1]).name == "image_evidence.py"]
        self.assertEqual(len(verifications), 2)
        command = verifications[1].command
        self.assertEqual((command[2], option(command, "--repository"), option(command, "--digest"),
                          option(command, "--sha"), option(command, "--ref"), Path(option(command, "--evidence")),
                          Path(option(command, "--output")).name),
                         ("verify", RELEASE_REPOSITORY, PREDECESSOR, PREDECESSOR_SHA, "refs/heads/main",
                          self.directory / "predecessor-evidence", "predecessor-verification"))
        # Explicit identity only, as for the release: the job's own GITHUB_SHA and GITHUB_REF never reach it.
        for name in self.qr.IDENTITY_DEFAULTS:
            self.assertNotIn(name, verifications[1].env)
        self.assertLess(tools.calls.index(verifications[1]), self.first(tools, self.touches_scratch))
        drill = self.record("upgrade.json")
        self.assertEqual((drill["predecessor_candidate_digest"], drill["predecessor_image"],
                          drill["predecessor_source_sha"], drill["predecessor_source_ref"]),
                         (PREDECESSOR, f"{GATEWAY_REPOSITORY}@{PREDECESSOR}", PREDECESSOR_SHA, "refs/heads/main"))
        self.assertIn(f"reference upgrade: predecessor-provenance: verified the predecessor {PREDECESSOR}, built and "
                      f"promoted from {PREDECESSOR_SHA} (refs/heads/main), by the release's own path", output)
        # A predecessor that does not verify, as one the registry no longer serves would not: nothing deploys it,
        # nothing in gg-ref-upgrade is touched or deleted, and the line says so.
        for status in ("error", "not-an-object"):
            with self.subTest(status=status):
                tools = FakeTools(predecessor=status)
                records = self.directory / f"unverified-{status}"
                code, output = self.run_upgrade(tools, records=records)
                self.assertEqual(code, 1, output)
                drill = self.record("upgrade.json", records)
                self.assertEqual(self.failed_steps(drill), ["predecessor-provenance"])
                self.assertIn(f"reference upgrade: failed at step predecessor-provenance: the predecessor {PREDECESSOR} "
                              "could not be verified: its provenance, SBOM predicate and SBOM bytes were not verified",
                              output)
                self.assertIn("a predecessor the registry no longer serves fails here), so nothing deployed it",
                              output)
                self.assertFalse(any(self.touches_scratch(call) for call in tools.calls))
                self.assertEqual((tools.upgrade.applied, tools.upgrade.deleted), ([], 0))
                upgrade = self.evidence(records)["drills"]["upgrade"]
                self.assertEqual(upgrade["status"], "failed")
                self.assertEqual(upgrade["measured"], {"from_image_digest": PREDECESSOR, "to_image_digest": RELEASE,
                                                       "schema_change": None, "procedure": None,
                                                       "unavailable_seconds": None})
                self.assertIn("The predecessor was not verified, so nothing deployed it.", upgrade["notes"])
                for unclaimed in ("passed the release's own verification", "two predecessor replicas", "Runbook step",
                                  "disruption", "was deleted"):
                    self.assertNotIn(unclaimed, upgrade["notes"])
                self.assertEqual(q.evidence_problems(self.evidence(records)), [])
        # A verification that passed, but whose record names another digest, commit or ref than the drill gave it,
        # deploys nothing either: the drill holds the record to its own arguments.
        for field, value in (("candidate_digest", "sha256:" + "cd" * 32), ("source_sha", "c" * 40),
                             ("source_ref", "refs/tags/v1.0.0")):
            with self.subTest(identity=field):
                tools = FakeTools(predecessor_identity={field: value})
                records = self.directory / f"identity-{field}"
                code, output = self.run_upgrade(tools, records=records)
                self.assertEqual(code, 1, output)
                drill = self.record("upgrade.json", records)
                self.assertEqual(self.failed_steps(drill), ["predecessor-provenance"])
                self.assertIn(f"the predecessor {PREDECESSOR} could not be verified", drill["reasons"][0])
                self.assertIn("(scripts/image_evidence.py verify exited 0;", drill["reasons"][0])
                self.assertFalse(any(self.touches_scratch(call) for call in tools.calls))
                self.assertEqual((tools.upgrade.applied, tools.upgrade.deleted), ([], 0))
        # A predecessor the cluster cannot pull: its own migrate Job's container waits on the image, the line names
        # the image, and the scratch namespace is shown, then deleted.
        with mock.patch.object(self.qr, "PULL_SECONDS", 0):
            tools = FakeTools(upgrade=FakeUpgrade(pull="predecessor"))
            records = self.directory / "unpulled"
            code, output = self.run_upgrade(tools, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("upgrade.json", records)
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["migrate"], [f"the predecessor image {GATEWAY_REPOSITORY}@{PREDECESSOR} could not be "
                                        "pulled: the container migrate of the Job greengateway-migrate was "
                                        "ImagePullBackOff for 0 s"]))
        self.assertIn("reference upgrade: diagnostics of gg-ref-upgrade before it is deleted", output)
        self.assertIn("  greengateway-migrate-x1/migrate: waiting, ImagePullBackOff, restarts 0", output)
        self.assertEqual((tools.upgrade.deleted, tools.upgrade.exists), (1, False))
        self.assertNotIn("23-import.yaml", tools.upgrade.applied)
        self.assertIn("Its environment was not completed: step migrate failed.",
                      self.evidence(records)["drills"]["upgrade"]["notes"])

    def test_upgrade_is_not_run_with_a_reason_when_no_predecessor_is_given(self):
        tools = FakeTools()
        code, output = self.run_driver(tools)
        self.assertEqual(code, 0, output)
        self.assertFalse((self.records / "upgrade.json").exists())
        self.assertFalse(any("predecessor-verification" in " ".join(call.command) for call in tools.calls))
        self.assertFalse(any(self.touches_scratch(call) for call in tools.calls))
        upgrade = self.evidence()["drills"]["upgrade"]
        self.assertEqual((upgrade["status"], set(upgrade["measured"].values())), ("not_run", {None}))
        self.assertIn("Reference run (Part 2), not a production qualification: upgrade not selected.", upgrade["notes"])
        self.assertIn("Not run: no promoted predecessor release was given (--upgrade-from-digest, --upgrade-from-sha, "
                      "--upgrade-from-ref and --upgrade-from-evidence-dir; the workflow's upgrade-from-* inputs), and "
                      "the drill upgrades from one; docs/deployment/qualification.md#reference-run names the pair the "
                      "reference run uses.", upgrade["notes"])
        self.assertEqual(q.evidence_problems(self.evidence()), [])
        # Named without a predecessor, it is refused before anything is contacted (exit 2).
        tools = FakeTools()
        code, output = captured(self.qr.main, self.arguments(*UPGRADE_SELECTION), runner=tools)
        self.assertEqual((code, tools.calls), (2, []))
        # The runbook names the pair the evidence points to.
        runbook = (ROOT / "docs/deployment/qualification.md").read_text(encoding="utf-8")
        section = " ".join(runbook.split("### Upgrade (`upgrade`)", 1)[1].split("\n### ", 1)[0].split())
        for said in ("f505d474ca775fe1f55c542ac97d5c8ca892a02e", "51515987609",
                     "sha256:cd6239f5307386d123beb98a6fc1ee8765b087133e2bb97d6ff1027b9a27ba7f", "schema 38",
                     "coordinated", "zero-downtime", "mixed-version", "rolling"):
            self.assertIn(said, section)

    def test_upgrade_needs_the_matrix_step_from_the_measured_schema(self):
        matrix = self.qr.read_matrix()
        self.assertEqual(matrix[0], 39)
        self.assertEqual(self.qr.upgrade_step(matrix, 38), {"from": 38, "to": 39, "procedure": "coordinated",
                                                             "migration": "policy_approvals_and_token_names"})
        document = json.loads(self.qr.MATRIX.read_text(encoding="utf-8"))
        rolling = copy.deepcopy(document)
        for step in rolling["schema_steps"]:
            if (step["from"], step["to"]) == (38, 39):
                step["procedure"] = "rolling"
        # Refused (exit 2) before anything is drained: no listed step from the schema the predecessor's own migrate
        # built, the release's own schema, and a listed step that another procedure takes.
        cases = {"no-step": (37, document, "docs/deployment/upgrade-support-matrix.json lists no step from schema 37, "
                                           "which the predecessor's own migrate built, to schema 39, this build's"),
                 "same-schema": (39, document, "the predecessor already runs schema 39, this build's"),
                 "rolling-step": (38, rolling, "the matrix's step from schema 38 to 39 is rolling, and the reference "
                                               "drill implements the coordinated procedure only")}
        for case, (ledger, content, said) in cases.items():
            with self.subTest(case=case):
                path = self.directory / f"{case}.json"
                path.write_text(json.dumps(content), encoding="utf-8")
                records = self.directory / case
                tools = FakeTools(upgrade=FakeUpgrade(ledger=ledger))
                with mock.patch.object(self.qr, "MATRIX", path):
                    code, output = self.run_upgrade(tools, records=records)
                self.assertEqual(code, 2, output)
                drill = self.record("upgrade.json", records)
                self.assertEqual((drill["verdict"], self.failed_steps(drill)), ("inconclusive", ["from-schema"]))
                self.assertIn(said, drill["reasons"][0])
                self.assertTrue(drill["reasons"][0].endswith("nothing was drained"))
                self.assertEqual((drill["from_schema"], drill["to_schema"]), (ledger, 39))
                self.assertFalse([event for event in tools.upgrade.events if event.startswith(("scale", "set image"))])
                self.assertNotIn("40-upgrade.yaml", tools.upgrade.applied)
                self.assertFalse(any(self.kit(call, "observe", "upgrade") for call in tools.calls))
                self.assertEqual((tools.upgrade.deleted, tools.upgrade.exists), (1, False))
                upgrade = self.evidence(records)["drills"]["upgrade"]
                self.assertEqual((upgrade["status"], upgrade["measured"]["schema_change"],
                                  upgrade["measured"]["procedure"]), ("failed", None, None))
                self.assertEqual(q.evidence_problems(self.evidence(records)), [])
        self.assertIn("The predecessor's own migrate built schema 37; docs/deployment/upgrade-support-matrix.json lists "
                      "no coordinated step from it to schema 39, this build's, so nothing was drained.",
                      self.evidence(self.directory / "no-step")["drills"]["upgrade"]["notes"])
        # A matrix without this build's schema or its steps is no matrix.
        for broken in ({}, {"this_build": {"manifest_versions": "39"}, "schema_steps": []},
                       {"this_build": {"manifest_versions": 39}}):
            with self.subTest(broken=broken):
                path = self.directory / "broken.json"
                path.write_text(json.dumps(broken), encoding="utf-8")
                with self.assertRaisesRegex(q.InputError, "names no schema of this build or no schema steps"):
                    self.qr.read_matrix(path)
        # A step the matrix lists twice is ambiguous, and refused too.
        twice = copy.deepcopy(document)
        twice["schema_steps"].append({"from": 38, "to": 39, "procedure": "coordinated"})
        path = self.directory / "twice.json"
        path.write_text(json.dumps(twice), encoding="utf-8")
        with self.assertRaisesRegex(q.InputError, "lists no step from schema 38"):
            self.qr.upgrade_step(self.qr.read_matrix(path), 38)

    def test_a_failed_upgrade_keeps_its_measurements_and_deletes_the_scratch_namespace(self):
        # The release's migrate up fails: no new replica starts, the scratch deployment stays down, and the drill
        # fails at its observation, keeping the pair, the step and the procedure.
        tools = FakeTools(upgrade=FakeUpgrade(jobs={"greengateway-upgrade": "Failed"}))
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 1, output)
        drill = self.record("upgrade.json")
        self.assertEqual(self.failed_steps(drill), ["observe"])
        self.assertIn("the upgrade procedure failed at step migrate: the release's migrate up failed: the Job "
                      "greengateway-upgrade failed, so no new replica started", drill["reasons"][0])
        self.assertFalse([event for event in tools.upgrade.events if event in ("set image", "scale 1", "scale 2")])
        self.assertEqual(tools.upgrade.applied.count("41-migrate-check.yaml"), 0)
        procedure = self.record("upgrade/upgrade-procedure.json")
        self.assertEqual((procedure["verdict"], [s["step"] for s in procedure["steps"] if s["status"] == "failed"]),
                         ("failed", ["migrate"]))
        # Before the scratch namespace goes: its pods and events, one line per container, and the gateway binary's
        # last lines, never a line of PostgreSQL's or psql's log, never a Secret.
        for said in ("reference upgrade: diagnostics of gg-ref-upgrade before it is deleted",
                     "gg-ref-upgrade-postgres-0   1/1", "Warning   Failed",
                     "  greengateway-upgrade/migrate: terminated, Error, exit code 1, restarts 0",
                     "  greengateway-upgrade-x1/migrate: terminated, Error, exit code 1, restarts 0",
                     "  gg-ref-upgrade-postgres-0/postgres: running, restarts 0"):
            self.assertIn(said, output)
        logs = [call for call in tools.calls if "logs" in call.command]
        self.assertTrue(logs)
        for call in logs:
            self.assertNotIn("gg-ref-upgrade-postgres-0", call.command)
            self.assertNotEqual(option(call.command, "-c"), "postgres")
        self.assertFalse(any("describe" in call.command or "secret" in call.command or "yaml" in call.command
                             for call in tools.calls))
        deletion = self.first(tools, lambda c: c.command[3:6] == ["delete", "namespace", "gg-ref-upgrade"])
        self.assertEqual(tools.calls[deletion].command[3:], ["delete", "namespace", "gg-ref-upgrade",
                                                             "--ignore-not-found", "--wait=true", "--timeout=300s"])
        self.assertLess(self.last(tools, lambda c: "logs" in c.command), deletion)
        self.assertEqual((tools.upgrade.deleted, tools.upgrade.exists), (1, False))
        self.assertEqual(drill["steps"][-1], dict(drill["steps"][-1], step="cleanup", status="passed"))
        upgrade = self.evidence()["drills"]["upgrade"]
        self.assertEqual(upgrade["status"], "failed")
        self.assertEqual(upgrade["measured"], {"from_image_digest": PREDECESSOR, "to_image_digest": RELEASE,
                                               "schema_change": "38 to 39", "procedure": "coordinated",
                                               "unavailable_seconds": None})
        for said in ("Runbook step 2: every predecessor replica was gone before anything migrated.",
                     "Runbook step 3 failed, so no new replica started.", "The observation failed",
                     "The scratch namespace gg-ref-upgrade was deleted."):
            self.assertIn(said, upgrade["notes"])
        for unclaimed in ("Runbook step 4", "The observer required a disruption", "checks passed",
                          "deploy verification passed"):
            self.assertNotIn(unclaimed, upgrade["notes"])
        self.assertEqual(q.evidence_problems(self.evidence()), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIn(f"reference upgrade: measured from_image_digest={PREDECESSOR}, to_image_digest={RELEASE}, "
                      "schema_change=38 to 39, procedure=coordinated, unavailable_seconds=None", output)
        # A check after the upgrade that fails keeps the measured window: here another policy is active afterwards.
        tools = FakeTools(upgrade=FakeUpgrade(policy_changed=True))
        records = self.directory / "policy-changed"
        code, output = self.run_upgrade(tools, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("upgrade.json", records)
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["checks"], ["after the upgrade the check active policy failed"]))
        upgrade = self.evidence(records)["drills"]["upgrade"]
        self.assertEqual(upgrade["measured"]["unavailable_seconds"], 50.5)
        self.assertIn("After the upgrade 5 of 6 checks passed, and active policy failed", upgrade["notes"])
        self.assertIn("active policy failed, 1 row, active version 1 (before 1), another document than the "
                      "predecessor's", upgrade["notes"])
        self.assertNotIn("ef" * 32, json.dumps(drill) + upgrade["notes"])
        self.assertEqual(tools.upgrade.deleted, 1)
        # The second migrate check, a table without the runtime role's grants and lost markers each fail their check.
        for name, upgrade, check in (("check-again", FakeUpgrade(check_again="Failed"), "schema"),
                                     ("ungranted", FakeUpgrade(ungranted=1), "grants"),
                                     ("lost", FakeUpgrade(lost={12}), "audit markers")):
            with self.subTest(case=name):
                tools = FakeTools(upgrade=upgrade)
                records = self.directory / name
                code, output = self.run_upgrade(tools, records=records)
                self.assertEqual(code, 1, output)
                drill = self.record("upgrade.json", records)
                self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                                 (["checks"], [f"after the upgrade the check {check} failed"]))
                self.assertEqual([c["check"] for c in drill["checks"] if c["status"] == "failed"], [check])
        # A namespace that cannot be deleted fails a drill that otherwise passed, and says so.
        tools = FakeTools(upgrade=FakeUpgrade(deletable=False))
        records = self.directory / "not-deleted"
        code, output = self.run_upgrade(tools, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("upgrade.json", records)
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["cleanup"], ["cleanup failed: the scratch namespace gg-ref-upgrade was not deleted"]))
        self.assertIn("Cleanup failed: the scratch namespace gg-ref-upgrade was not deleted.",
                      self.evidence(records)["drills"]["upgrade"]["notes"])

    def test_the_upgrade_procedure_refuses_before_changing_anything(self):
        # On its own, as observe would run it, against two ready predecessor replicas: it upgrades and exits 0.
        code, output, tools, record = self.run_procedure(deployed_upgrade())
        self.assertEqual((code, record["verdict"]), (0, "passed"), output)
        self.assertEqual(tools.upgrade.replicas, 2)
        # Unless the predecessor serves, the release's files are rendered and neither Job of the upgrade exists, it
        # refuses (exit 2) and changes nothing.
        unrendered = self.directory / "unrendered" / "upgrade"
        unrendered.mkdir(parents=True)
        for path in UPGRADE_FILES.glob("*.yaml"):
            shutil.copy(path, unrendered / path.name)
        leftover = deployed_upgrade()
        leftover.present.add("greengateway-migrate-check")
        cases = {"no predecessor replicas": (FakeUpgrade(exists=True), {},
                                             "does not run 2 ready replicas of the predecessor"),
                 # The Deployment runs the predecessor at 2 replicas, but only one is ready: readiness alone refuses.
                 "one predecessor replica not ready": (deployed_upgrade(ready=1), {},
                                                       "does not run 2 ready replicas of the predecessor"),
                 "a leftover check Job": (leftover, {}, "the Job greengateway-migrate-check already exists"),
                 "unrendered files": (deployed_upgrade(), {"manifests": unrendered},
                                      "--manifests does not hold 40-upgrade.yaml rendered with the release under test"),
                 "the predecessor as the release": (deployed_upgrade(),
                                                    {"to_image": f"{GATEWAY_REPOSITORY}@{PREDECESSOR}"},
                                                    "--manifests does not hold 40-upgrade.yaml"),
                 "another repository": (deployed_upgrade(), {"from_image": f"ghcr.io/other/greengateway@{PREDECESSOR}"},
                                        "must name two releases of one repository")}
        for case, (upgrade, options, said) in cases.items():
            with self.subTest(case=case):
                code, output, tools, record = self.run_procedure(upgrade, **options)
                self.assertEqual((code, record["verdict"]), (2, "refused"), output)
                self.assertEqual([s["step"] for s in record["steps"] if s["status"] == "failed"], ["preconditions"])
                self.assertIn(said, record["reasons"][0])
                self.assertIn("reference upgrade-procedure: refused at step preconditions", output)
                self.assertEqual(upgrade.events, [])
                self.assertFalse(any("scale" in call.command or "apply" in call.command for call in tools.calls))
        # An image that is not a ghcr.io repository by digest never reaches the procedure.
        code, output, tools, record = self.run_procedure(deployed_upgrade(), to_image=f"{GATEWAY_REPOSITORY}:latest")
        self.assertEqual((code, record, tools.calls), (2, None, []))
        # After the drain a failure exits 1 and starts nothing more: the deployment stays down, as the runbook says.
        with mock.patch.object(self.qr, "PULL_SECONDS", 0):
            failures = {
                "the check Job fails": (deployed_upgrade(jobs={"greengateway-migrate-check": "Failed"}), "migrate-check",
                                        "the release's migrate check failed: the Job greengateway-migrate-check failed, "
                                        "so no new replica started"),
                "the release cannot be pulled": (deployed_upgrade(pull="release"), "migrate",
                                                 f"the release image {GATEWAY_REPOSITORY}@{RELEASE} could not be pulled: "
                                                 "the container migrate of the Job greengateway-upgrade was ErrImagePull "
                                                 "for 0 s"),
                "the new replica is not ready": (deployed_upgrade(rollout=1), "new-replica",
                                                 "one release replica did not become ready within 300 s")}
            for case, (upgrade, step, said) in failures.items():
                with self.subTest(case=case):
                    code, output, tools, record = self.run_procedure(upgrade)
                    self.assertEqual((code, record["verdict"]), (1, "failed"), output)
                    self.assertEqual([s["step"] for s in record["steps"] if s["status"] == "failed"], [step])
                    self.assertEqual(record["reasons"], [said])
                    self.assertIn(f"reference upgrade-procedure: failed at step {step}: {said}", output)
                    self.assertEqual(upgrade.events[:2], ["scale 0", "pods gone"])
                    self.assertNotIn("scale 2", upgrade.events)
                    if step != "new-replica":
                        self.assertEqual((upgrade.replicas, upgrade.image), (0, upgrade.predecessor_image))
        # An old replica that never goes stops the procedure at the drain's own bound, 120 s by the driver's clock,
        # before anything migrates.
        upgrade = deployed_upgrade(drain_polls=10 ** 6)
        code, output, tools, record = self.run_procedure(upgrade)
        self.assertEqual((code, [s["step"] for s in record["steps"] if s["status"] == "failed"], record["reasons"]),
                         (1, ["drained"], ["a predecessor replica was still there after 120 s, so nothing was "
                                           "migrated"]))
        self.assertEqual((upgrade.events, tools.now), (["scale 0"], 120.0))
        output = self.run_procedure(deployed_upgrade(jobs={"greengateway-migrate-check": "Failed"}))[1]
        self.assertIn("  greengateway-migrate-check/migrate-check: terminated, Error, exit code 1, restarts 0", output)

    def test_an_existing_upgrade_namespace_is_never_reused_or_deleted(self):
        tools = FakeTools(upgrade=FakeUpgrade(exists=True))
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 2, output)
        drill = self.record("upgrade.json")
        self.assertEqual((drill["verdict"], self.failed_steps(drill)), ("inconclusive", ["scratch-absent"]))
        self.assertIn("the scratch namespace gg-ref-upgrade already exists on this context; the upgrade drill never "
                      "reuses it", drill["reasons"][0])
        self.assertEqual((tools.upgrade.applied, tools.upgrade.deleted), ([], 0))
        self.assertFalse(any("delete" in call.command and "gg-ref-upgrade" in call.command for call in tools.calls))
        self.assertIn("reference upgrade: cleanup: nothing was created, so nothing was deleted", output)

    def test_the_observation_starts_only_after_the_scratch_gateway_answers_through_its_nodeport(self):
        # In run 48414445366 the observer's baseline began 0.5 s after the predecessor's rollout reported ready, before
        # NodePort 30082 (externalTrafficPolicy Local, brand-new pods) reached them, and aborted. The drill now asks
        # the observer's own address, without the token, for /readyz until it answers 200 five times in a row, one
        # second apart, and only then starts the observer.
        tools = FakeTools()
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 0, output)
        gets = [i for i, call in enumerate(tools.calls) if call.command[0] == "GET"]
        rollout = self.last(tools, lambda c: c.command[-2:] == ["deployment/greengateway", "--timeout=300s"]
                            and not c.fault)
        observe = self.first(tools, lambda c: self.kit(c, "observe", "upgrade"))
        self.assertEqual(len(gets), 7)
        self.assertLess(rollout, gets[0])
        self.assertLess(gets[-1], observe)
        self.assertLess(self.first(tools, lambda c: "pg_restore" in c.command), gets[0])
        self.assertEqual({tuple(tools.calls[i].command) for i in gets}, {("GET", "http://127.0.0.1:30082/readyz")})
        self.assertEqual(tools.upgrade.readyz, ["error:connection", 503, 200, 200, 200, 200, 200])
        drill = self.record("upgrade.json")
        self.assertEqual([step["step"] for step in drill["steps"]].index("warm-up") + 1,
                         [step["step"] for step in drill["steps"]].index("observe"))
        self.assertEqual(drill["warm_up"], {"url": "http://127.0.0.1:30082/readyz", "seconds": 6.0, "requests": 7,
                                            "answers": {"200": 5, "503": 1, "error:connection": 1}})
        self.assertIn("reference upgrade: warm-up: http://127.0.0.1:30082/readyz, the observer's address, answered 200 "
                      "5 times in a row 1 s apart, without the token, after 6.0 s and 7 requests (200 (5), 503 (1), "
                      "error:connection (1)); the observation starts now", output)
        self.assertIn("reference upgrade: gateway: two predecessor replicas are ready in gg-ref-upgrade (kubectl rollout "
                      "status); the warm-up before the observation shows whether the observer's address through NodePort 30082 "
                      "answers",
                      output)
        notes = self.evidence()["drills"]["upgrade"]["notes"]
        self.assertIn("two predecessor replicas, which became ready.", notes)
        self.assertIn("Before the observation http://127.0.0.1:30082/readyz, the observer's address through NodePort "
                      "30082, answered 200 5 times in a row 1 s apart, without the token, after 6.0 s.", notes)
        # Five 200s through an externalTrafficPolicy Local NodePort can all come from one replica: the notes claim
        # only that the observer's address answered, never that the replicas served.
        for unclaimed in ("replicas served", "served through NodePort"):
            self.assertNotIn(unclaimed, notes)
        # A 200 counts only in an unbroken run of five: a failure in between starts the count again.
        tools = FakeTools(upgrade=FakeUpgrade(warm_up=(200, 200, 200, 200, "error:timeout")))
        code, output = self.run_upgrade(tools, records=self.directory / "broken-run")
        self.assertEqual(code, 0, output)
        self.assertEqual(tools.upgrade.readyz, [200, 200, 200, 200, "error:timeout", 200, 200, 200, 200, 200])
        self.assertEqual(self.record("upgrade.json", self.directory / "broken-run")["warm_up"]["seconds"], 9.0)
        # A scratch gateway that never answers fails the drill at the warm-up's own bound, 120 s by the driver's clock:
        # the observer never starts, nothing is drained, and the scratch namespace is shown, then deleted.
        tools = FakeTools(upgrade=FakeUpgrade(serving=False))
        records = self.directory / "never-served"
        code, output = self.run_upgrade(tools, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("upgrade.json", records)
        self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                         (["warm-up"], ["http://127.0.0.1:30082/readyz did not answer 200 5 times in a row within 120 s "
                                        "(121 requests: error:connection (121)), so the observation was not started "
                                        "and nothing was drained"]))
        self.assertEqual(len(tools.upgrade.readyz), 121)
        self.assertFalse(any(self.kit(call, "observe") for call in tools.calls))
        self.assertFalse([event for event in tools.upgrade.events if event.startswith(("scale", "set image"))])
        self.assertIn("reference upgrade: diagnostics of gg-ref-upgrade before it is deleted", output)
        self.assertEqual((tools.upgrade.deleted, tools.upgrade.exists), (1, False))
        upgrade = self.evidence(records)["drills"]["upgrade"]
        self.assertEqual((upgrade["status"], upgrade["measured"]["unavailable_seconds"]), ("failed", None))
        self.assertIn("Before the observation http://127.0.0.1:30082/readyz, the observer's address, did not answer 200 "
                      "5 times in a row within 120 s, so the observation was not started and nothing was drained.",
                      upgrade["notes"])
        for unclaimed in ("served through NodePort", "Runbook step 2", "disruption"):
            self.assertNotIn(unclaimed, upgrade["notes"])
        self.assertEqual(q.evidence_problems(self.evidence(records)), [])

    def test_the_warm_up_request_is_one_anonymous_get_that_follows_no_redirect(self):
        # The real runner's request, against a loopback server: no token, the kit's user agent, the status code of a
        # 200 or a 503 as it is, a redirect answered as its own status and never followed, and a fixed class for a
        # connection that fails, never its text.
        target = Target()
        self.addCleanup(target.close)

        class Redirect(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("location", target.url + "/readyz")
                self.send_header("content-length", "0")
                self.end_headers()
        redirect = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=redirect.serve_forever, daemon=True).start()
        self.addCleanup(redirect.server_close)
        self.addCleanup(redirect.shutdown)
        with mock.patch.dict(os.environ, dict(NO_PROXY, GREENGATEWAY_BEARER_TOKEN=TOKEN)):
            self.assertEqual(self.qr.Runner.http_status(f"http://127.0.0.1:{redirect.server_address[1]}/readyz", 5.0),
                             302)
            self.assertEqual(target.requests("/readyz"), [])
            self.assertEqual(self.qr.Runner.http_status(target.url + "/readyz", 5.0), 200)
            target.healthy = False
            self.assertEqual(self.qr.Runner.http_status(target.url + "/readyz", 5.0), 503)
            closed = ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
            port = closed.server_address[1]
            closed.server_close()
            self.assertEqual(self.qr.Runner.http_status(f"http://127.0.0.1:{port}/readyz", 5.0), "error:connection")
        sent = target.requests("/readyz")
        self.assertEqual(len(sent), 2)
        for headers in sent:
            self.assertNotIn("authorization", headers)
            self.assertEqual(headers["user-agent"], "greengateway-qualification/1")
            self.assertNotIn(TOKEN, json.dumps(headers))
        self.assertEqual((self.qr.shown_answer(200), self.qr.shown_answer("error:timeout"),
                          self.qr.shown_answer("error: <html>"), self.qr.shown_answer(None, "refused"),
                          self.qr.shown_answer(None, "Connection refused"), self.qr.shown_answer(99)),
                         ("200", "error:timeout", "no answer", "error:refused", "no answer", "no answer"))

    def test_an_aborted_baseline_is_named_in_one_safe_line(self):
        # The upgrade's baseline: which traffic samples failed, with what, and where, read from the kit's record.
        tools = FakeTools(upgrade=FakeUpgrade(observe="aborted"))
        code, output = self.run_upgrade(tools)
        self.assertEqual(code, 1, output)
        drill = self.record("upgrade.json")
        self.assertEqual(self.failed_steps(drill), ["observe"])
        self.assertEqual(drill["reasons"], ["the observation aborted: the baseline was not healthy, so no fault was "
                                            "injected; the upgrade procedure wrote no record"])
        self.assertIn("reference upgrade: observe: the observer's baseline: 3 of its 31 traffic samples failed: 503 (1), "
                      "error:timeout (2); the first failing one was sample 1 and the last sample 3\n", output)
        self.assertEqual(tools.upgrade.events.count("scale 0"), 0)
        self.assertEqual((tools.upgrade.deleted, tools.upgrade.exists), (1, False))
        # Every traffic sample served: then a cluster sample was the unhealthy one, which the record does not keep.
        tools = FakeTools(upgrade=FakeUpgrade(observe="aborted", baseline=[(200, None)] * 30))
        code, output = self.run_upgrade(tools, records=self.directory / "cluster")
        self.assertEqual(code, 1, output)
        self.assertIn("reference upgrade: observe: the observer's baseline: all 30 traffic samples succeeded, so a "
                      "cluster sample was the unhealthy one: it did not show exactly 2 pods, all ready, or its kubectl "
                      "call failed (the kit's record keeps no cluster samples)\n", output)
        # The same line for the other observations with a baseline: db-failover's and pitr's marker window.
        for drill, tools, selection in (("db-failover", FakeTools(postgres=FakePostgres(observe="aborted")),
                                         FAILOVER_SELECTION),
                                        ("pitr", FakeTools(postgres=FakePostgres(markers="aborted")),
                                         ("release", "bootstrap", "deploy-static", "deploy-live", "pitr"))):
            with self.subTest(drill=drill):
                code, output = self.run_driver(tools, *selection, records=self.directory / drill)
                self.assertEqual(code, 1, output)
                step = "observe" if drill == "db-failover" else "markers"
                self.assertIn(f"reference {drill}: {step}: the observer's baseline: 3 of its 31 traffic samples "
                              "failed: 503 (1), error:timeout (2); the first failing one was sample 1 and the last "
                              "sample 3\n", output)
                steps = self.record(f"{drill}.json", self.directory / drill)["steps"]
                self.assertEqual([entry["step"] for entry in steps if entry["status"] == "failed"], [step])
                # No fault was injected: nothing was fenced, and no WAL segment was closed.
                self.assertFalse(any("scale" in call.command or self.qr.SWITCH_SQL in call.command
                                     for call in tools.calls))
        # The summary holds codes, fixed error classes and sample numbers only, whatever the record holds.
        record = {"markers": [{"seq": 1, "status": "500 <script>", "error": None, "ok": False},
                              {"seq": "x", "status": None, "error": "Connection refused by 10.0.0.1", "ok": False},
                              {"seq": 3, "status": 200, "error": None, "ok": True}, "not a sample"],
                  "parameters": {"expected_replicas": "two"}}
        self.assertEqual(self.qr.baseline_summary(record), "2 of its 3 traffic samples failed: no answer (2); the first "
                                                           "failing one was sample 1 and the last sample 1")
        self.assertEqual(self.qr.baseline_summary({"markers": [{"seq": 1, "status": 200, "ok": True}]}),
                         "all 1 traffic samples succeeded, so a cluster sample was the unhealthy one: it did not show "
                         "the expected pods, all ready, or its kubectl call failed (the kit's record keeps no cluster "
                         "samples)")
        self.assertEqual(self.qr.baseline_summary({}), "its record holds no traffic sample")

    def test_each_check_after_the_upgrade_fails_on_its_own_invariant(self):
        # Each case breaks one invariant that only its own condition of the check sees: a release whose migrate
        # builds another schema than the matrix's step names (the ledger), a position from before the upgrade gone
        # from the audit stream, a gap in it, a marker sent after recovery that the database does not hold (the
        # reconcile verdict, which judges the markers acknowledged before the drain, still passes), and no marker
        # sent after recovery at all.
        cases = {"release-schema": (FakeUpgrade(release_schema=40), "schema", "the ledger is at 40, migration 39"),
                 "position-lost": (FakeUpgrade(kept=39), "audit stream", "39 of the 40 positions from before the "
                                                                         "upgrade kept"),
                 "gap": (FakeUpgrade(gap=1), "audit stream", "119 rows, span 120"),
                 "marker-lost-after-recovery": (FakeUpgrade(lost={100}), "audit markers",
                                                "and 39 of the 40 sent after recovery, are in the database"),
                 "no-marker-after-recovery": (FakeUpgrade(settled=0), "audit markers",
                                              "and 0 of the 0 sent after recovery, are in the database")}
        for name, (upgrade, check, detail) in cases.items():
            with self.subTest(case=name):
                tools = FakeTools(upgrade=upgrade)
                records = self.directory / name
                code, output = self.run_upgrade(tools, records=records)
                self.assertEqual(code, 1, output)
                drill = self.record("upgrade.json", records)
                self.assertEqual((self.failed_steps(drill), drill["reasons"]),
                                 (["checks"], [f"after the upgrade the check {check} failed"]))
                self.assertEqual([entry["check"] for entry in drill["checks"] if entry["status"] != "passed"], [check])
                self.assertIn(detail, next(entry["detail"] for entry in drill["checks"] if entry["check"] == check))
                if check == "audit markers":
                    self.assertEqual(self.record("upgrade/reconcile-upgrade.json", records)["verdict"], "passed")
                self.assertEqual((tools.upgrade.deleted, tools.upgrade.exists), (1, False))
                upgrade = self.evidence(records)["drills"]["upgrade"]
                self.assertEqual(upgrade["status"], "failed")
                self.assertIn(f"After the upgrade 5 of 6 checks passed, and {check} failed", upgrade["notes"])
                self.assertNotIn("deploy verification passed", upgrade["notes"])
                self.assertEqual(q.evidence_problems(self.evidence(records)), [])

    def test_the_upgrade_helpers_read_states_matrices_and_pull_failures_exactly(self):
        answer = ("SET\nledger|38\nbinding|1|qualification-reference-upgrade\npolicy_active|1|3|" + UPGRADE_ETAG + "\n"
                  "audit_stream|40|40|52\n")
        state = self.qr.parse_upgrade_state(answer)
        self.assertEqual(state, {"ledger": 38, "binding_rows": 1, "binding_named": True, "policy_rows": 1,
                                 "policy_version": 3, "policy_etag": UPGRADE_ETAG, "audit_rows": 40, "audit_span": 40,
                                 "audit_head": 52})
        self.assertNotIn("policy_etag", self.qr.recorded_state(state))
        after = self.qr.parse_upgrade_state(answer + "applied_by|greengateway_migrator\nkept|40\n")
        self.assertEqual((after["applied_by"], after["kept"]), ("greengateway_migrator", 40))
        self.assertEqual(self.qr.parse_upgrade_state(answer + "applied_by|Robert'); DROP\nkept|40\n")["applied_by"],
                         "unknown")
        for broken in (answer + "ledger|39\n", answer.replace("ledger|38", "ledger|-1"), "SET\nledger|38\n",
                       answer + "other|1\n", answer.replace("binding|1|", "binding|1|x|")):
            with self.subTest(broken=broken[-25:]), self.assertRaises(self.qr.StepFailed):
                self.qr.parse_upgrade_state(broken)
        sql = self.qr.upgrade_state_sql(39, 52)
        self.assertTrue(sql.startswith("SET ROLE greengateway_migrator;\n"))
        self.assertIn("WHERE version = 39;", sql)
        self.assertIn("WHERE position <= 52;", sql)
        self.assertNotIn("applied_by", self.qr.upgrade_state_sql())
        # Pull failures: only the reasons that mean an image cannot be pulled, in init and app containers.
        pods = [{"status": {"initContainerStatuses": [{"name": "stage-credentials",
                                                       "state": {"waiting": {"reason": "ErrImagePull"}}}],
                            "containerStatuses": [
                                {"name": "migrate", "state": {"waiting": {"reason": "ImagePullBackOff"}}},
                                {"name": "x" * 70, "state": {"waiting": {"reason": "InvalidImageName"}}},
                                {"name": "gateway", "state": {"waiting": {"reason": "PodInitializing"}}},
                                {"name": "other", "state": {"waiting": {"reason": "Image Pull"}}}]}}]
        self.assertEqual(self.qr.pull_failures(pods), [("a container", "InvalidImageName"),
                                                       ("migrate", "ImagePullBackOff"),
                                                       ("stage-credentials", "ErrImagePull")])
        self.assertEqual(self.qr.pull_failures([{"status": {}}]), [])
        # The grants of 11-bootstrap-roles.yaml the scratch roles get, and its two application roles.
        self.assertEqual(self.qr.bootstrap_grants(), ["GRANT CONNECT ON DATABASE greengateway TO greengateway;",
                                                      "GRANT CONNECT, CREATE ON DATABASE greengateway TO "
                                                      "greengateway_migrator;",
                                                      "GRANT greengateway TO greengateway_migrator;"])
        self.assertEqual(tuple(self.qr.APP_ROLES), (self.qr.RUNTIME_ROLE, self.qr.MIGRATION_ROLE))
        with self.assertRaisesRegex(q.InputError, "holds no ConfigMap"):
            self.qr.overlay_value("22-grants.yaml", "gg-ref-grants-sql", "absent.sql")
        # The procedure's images must be ghcr.io repositories by digest.
        parser = self.qr.build_parser()
        for value in (f"{GATEWAY_REPOSITORY}:latest", f"docker.io/x/y@{RELEASE}", f"{GATEWAY_REPOSITORY}@sha256:abc"):
            with self.subTest(image=value), self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(["upgrade-procedure", "--context", "c", "--from-image", value, "--to-image",
                                   f"{GATEWAY_REPOSITORY}@{RELEASE}", "--manifests", "m", "--records-dir", "d"])


def upgrade_documents(typed=True):
    paths = sorted(UPGRADE_FILES.glob("*.yaml"))
    if typed:
        return q.manifest_objects([str(path) for path in paths])
    return [document for path in paths for document in q.load_documents(str(path), str(path))]


class ReferenceUpgradeOverlayTests(unittest.TestCase):
    """The upgrade drill's scratch namespace, deploy/qualification-reference/upgrade/, checked as files (#389 Part 2)."""

    @classmethod
    def setUpClass(cls):
        cls.qr = importlib.import_module("qualification_reference")

    def setUp(self):
        self.documents = upgrade_documents()
        self.named = objects(sorted(UPGRADE_FILES.glob("*.yaml")))
        self.reference = objects(reference_files())

    def test_every_upgrade_file_carries_the_banner_and_pins_by_digest(self):
        files = sorted(UPGRADE_FILES.glob("*.yaml"))
        self.assertEqual([path.name for path in files], sorted(self.qr.DRILL_FILES["upgrade"]))
        self.assertEqual(self.qr.DRILL_CIDR_FILES["upgrade"], "00-namespace.yaml")
        for path in files:
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(text.splitlines()[0], REFERENCE_BANNER)
                self.assertEqual(len(self.qr.PLACEHOLDER_IMAGE.findall(text)), self.qr.DRILL_FILES["upgrade"][path.name])
        supply_chain = importlib.import_module("check-supply-chain")
        self.assertEqual([problem for problem in supply_chain.check(ROOT) if "qualification-reference" in problem], [])
        # Only images the reference overlay already pins: no new image or pin.
        pinned = {container["image"] for item, pod in pod_templates(reference_documents())
                  for container in all_containers(pod)}
        images = {container["image"] for item, pod in pod_templates(self.documents) for container in all_containers(pod)}
        self.assertLessEqual(images, pinned)
        for image in images:
            self.assertIsNotNone(q.image_digest(image)[1], image)
        # The predecessor runs the bootstrap's Jobs and the old fleet, the release under test the upgrade's Jobs.
        predecessor, release = f"{GATEWAY_REPOSITORY}@{PREDECESSOR}", f"{GATEWAY_REPOSITORY}@{RELEASE}"
        self.assertEqual(self.qr.PREDECESSOR_FILES, ("21-migrate.yaml", "23-import.yaml", "31-gateway.yaml"))
        with tempfile.TemporaryDirectory() as directory:
            rendered = self.qr.render_drill_files("upgrade", Path(directory), release, KIND_CIDR, predecessor)
            for name, path in rendered.items():
                text = path.read_text(encoding="utf-8")
                with self.subTest(rendered=name):
                    self.assertIsNone(self.qr.PLACEHOLDER_IMAGE.search(text))
                    self.assertEqual(text.count(predecessor), 1 if name in self.qr.PREDECESSOR_FILES else 0)
                    self.assertEqual(text.count(release), 1 if name in ("40-upgrade.yaml", "41-migrate-check.yaml")
                                     else 0)
            self.assertIn(f"cidr: {KIND_CIDR}", rendered["00-namespace.yaml"].read_text(encoding="utf-8"))
            with self.assertRaisesRegex(q.InputError, "need the predecessor's image"):
                self.qr.render_drill_files("upgrade", Path(directory) / "again", release, KIND_CIDR)
            with self.assertRaisesRegex(q.InputError, "needs the runner CIDR"):
                self.qr.render_drill_files("upgrade", Path(directory) / "third", release, None, predecessor)

    def test_every_upgrade_pod_meets_restricted(self):
        namespaces = [item for item in self.documents if item["kind"] == "Namespace"]
        self.assertEqual([item["metadata"]["name"] for item in namespaces], ["gg-ref-upgrade"])
        labels = namespaces[0]["metadata"]["labels"]
        for mode in ("enforce", "warn", "audit"):
            self.assertEqual(labels[f"pod-security.kubernetes.io/{mode}"], "restricted")
        for item in self.documents:
            if item["kind"] != "Namespace":
                with self.subTest(object=f"{item['kind']}/{item['metadata']['name']}"):
                    self.assertEqual(item["metadata"]["namespace"], "gg-ref-upgrade")
        workloads = pod_templates(self.documents)
        self.assertEqual(sorted(f"{item['kind']}/{item['metadata']['name']}" for item, _ in workloads),
                         ["Deployment/greengateway", "Job/greengateway-import", "Job/greengateway-migrate",
                          "Job/greengateway-migrate-check", "Job/greengateway-upgrade",
                          "StatefulSet/gg-ref-upgrade-postgres"])
        for item, pod in workloads:
            with self.subTest(workload=item["metadata"]["name"]):
                self.assertEqual(pod_security_problems(pod, "restricted"), [])
                self.assertIs(pod.get("automountServiceAccountToken"), False)
                for container in all_containers(pod):
                    self.assertIn("limits", container.get("resources") or {})
                    self.assertIs(container["securityContext"]["readOnlyRootFilesystem"], True)
        # Each Job's pods carry app=<its name>, which the drill's waits and diagnostics select them by.
        for item, pod in workloads:
            if item["kind"] == "Job":
                self.assertEqual(item["spec"]["template"]["metadata"]["labels"], {"app": item["metadata"]["name"]})

    def test_upgrade_secrets_are_0400_and_staged_and_its_workloads_are_the_reference_ones(self):
        for document in upgrade_documents(typed=False):
            if document["kind"] in POD_TEMPLATE_KINDS:
                for volume in document["spec"]["template"]["spec"].get("volumes") or []:
                    if carries_secret(volume):
                        with self.subTest(workload=document["metadata"]["name"], volume=volume["name"]):
                            self.assertEqual((volume.get("secret") or volume.get("projected"))["defaultMode"], "0400")
        # The scratch runs the reference configuration value for value, as a logical deployment of its own. Changed
        # on purpose for Part 3: but for the load drill's raised read lane, which only the reference deployment
        # carries.
        configmaps = self.named["ConfigMap"]
        for name in ("greengateway-cluster", "greengateway", "greengateway-standalone"):
            expected = {key: value for key, value in self.reference["ConfigMap"][name]["data"].items()
                        if key not in self.qr.LOAD_READ_LANE}
            if name == "greengateway-cluster":
                expected["DEPLOYMENT_ID"] = self.qr.UPGRADE_DEPLOYMENT_ID
            self.assertEqual(configmaps[name]["data"], expected, name)
        self.assertEqual(self.qr.UPGRADE_DEPLOYMENT_ID, "qualification-reference-upgrade")
        names = {f"gg-ref-{suffix}": f"gg-ref-upgrade-{suffix}" for suffix in (
            "database-url-runtime", "database-url-migration", "rate-limit-key", "database-ca", "reference-policy")}

        def renamed(pod):
            pod = copy.deepcopy(pod)
            for volume in pod["volumes"]:
                for source in (volume.get("projected") or {}).get("sources") or []:
                    for kind in ("secret", "configMap"):
                        if kind in source and source[kind]["name"] in names:
                            source[kind]["name"] = names[source[kind]["name"]]
            return pod
        # The predecessor's migrate and import Jobs are the reference bootstrap's, with the scratch's own Secrets.
        for name in ("greengateway-migrate", "greengateway-import"):
            with self.subTest(job=name):
                mine, theirs = self.named["Job"][name], self.reference["Job"][name]
                self.assertEqual(mine["spec"]["template"]["spec"], renamed(theirs["spec"]["template"]["spec"]))
                self.assertEqual({key: value for key, value in mine["spec"].items() if key != "template"},
                                 {key: value for key, value in theirs["spec"].items() if key != "template"})
        # The release's migrate Job is that migrate Job under its own name, and its check Job db-failover's.
        upgrade, migrate = self.named["Job"]["greengateway-upgrade"], self.named["Job"]["greengateway-migrate"]
        self.assertEqual(upgrade["spec"]["template"]["spec"], migrate["spec"]["template"]["spec"])
        self.assertEqual(upgrade["spec"]["template"]["metadata"], {"labels": {"app": "greengateway-upgrade"}})
        self.assertEqual(upgrade["spec"]["template"]["spec"]["containers"][0]["args"], ["migrate", "up"])
        check = failover_check_job()
        mine = self.named["Job"]["greengateway-migrate-check"]
        self.assertEqual(mine["spec"]["template"]["spec"], renamed(check["spec"]["template"]["spec"]))
        self.assertEqual(mine["spec"]["template"]["spec"]["containers"][0]["args"], ["migrate", "check"])
        # The two replicas are 31-gateway.yaml's pod with the scratch's own Secrets and the admin surface on
        # loopback, without an admin port or Service.
        deployment = self.named["Deployment"]["greengateway"]
        base = renamed(self.reference["Deployment"]["greengateway"]["spec"]["template"]["spec"])
        container = base["containers"][0]
        container["env"] = [{"name": "ADMIN_LISTEN_ADDR", "value": "127.0.0.1:9090"}]
        container["ports"] = [port for port in container["ports"] if port["name"] == "http"]
        self.assertEqual(deployment["spec"]["template"]["spec"], base)
        self.assertEqual((deployment["spec"]["replicas"], deployment["spec"]["selector"]),
                         (2, {"matchLabels": {"app": "greengateway"}}))
        self.assertEqual(sorted(self.named["Service"]), ["gg-ref-upgrade-postgres", "greengateway"])
        for workload in [deployment] + list(self.named["Job"].values()):
            pod = workload["spec"]["template"]["spec"]
            self.assertEqual(q.environment_value(pod["containers"][0], "DATABASE_TLS_MODE", configmaps),
                             ("set", "verify"))
            self.assertIn("chmod 0400", pod["initContainers"][0]["command"][-1])
        service = self.named["Service"]["greengateway"]["spec"]
        self.assertEqual((service["type"], service["externalTrafficPolicy"], service["selector"],
                          [(port["port"], port["targetPort"], port["nodePort"]) for port in service["ports"]]),
                         ("NodePort", "Local", {"app": "greengateway"}, [(8080, "http", 30082)]))
        # The kit's own static checks pass for the scratch gateway, with the admin listener on loopback, which the
        # drill's deploy verification after the upgrade relies on.
        results = q.workload_checks(deployment, self.named["Service"], list(self.named["NetworkPolicy"].values()),
                                    configmaps, container_name="gateway",
                                    expected_digest=q.image_digest(container["image"])[1],
                                    repository=GATEWAY_REPOSITORY, data_service="greengateway",
                                    admin_exposure="loopback")
        self.assertEqual(failed(results), [])
        # The scratch's PostgreSQL serves its own certificate, for the host its DSNs dial.
        self.assertEqual(service_host(self.named["Service"]["gg-ref-upgrade-postgres"]), self.qr.UPGRADE_HOST)
        volumes = {volume["name"]: volume for volume in
                   self.named["StatefulSet"]["gg-ref-upgrade-postgres"]["spec"]["template"]["spec"]["volumes"]}
        self.assertEqual(volumes["tls"]["secret"]["secretName"], "gg-ref-upgrade-postgres-tls")
        self.assertEqual({kind for kind, _ in self.qr.UPGRADE_GENERATED}, {"Secret", "ConfigMap"})
        self.assertEqual({name for _, name in self.qr.UPGRADE_GENERATED},
                         set(names.values()) | {"gg-ref-upgrade-postgres-tls", "gg-ref-upgrade-postgres-superuser"})

    def test_the_upgrade_namespace_denies_by_default_and_reaches_only_its_own_database(self):
        model = ReferencePolicyModel(reference_documents(typed=False) + upgrade_documents(typed=False))
        hosts = {"scratch": ("gg-ref-upgrade-postgres.gg-ref-upgrade.svc.cluster.local", 5432),
                 "reference database": ("gg-ref-postgres.gg-ref-deps.svc.cluster.local", 5432),
                 "standby": ("gg-ref-postgres-standby.gg-ref-deps.svc.cluster.local", 5432),
                 "upstream": ("gg-ref-upstream.gg-ref-deps.svc.cluster.local", 8080),
                 "jwks": ("gg-ref-jwks.gg-ref-deps.svc.cluster.local", 8080),
                 "deny target": ("gg-ref-deny-target.gg-ref-deps.svc.cluster.local", 8080),
                 "reference gateway": ("greengateway.gg-ref.svc.cluster.local", 8080),
                 "scratch gateway": ("greengateway.gg-ref-upgrade.svc.cluster.local", 8080)}
        jobs = ("greengateway-migrate", "greengateway-import", "greengateway-upgrade", "greengateway-migrate-check")
        sources = {"gateway": ("gg-ref-upgrade", {"app": "greengateway"}),
                   "server": ("gg-ref-upgrade", {"app.kubernetes.io/name": "gg-ref-upgrade-postgres"}),
                   "unlabelled": ("gg-ref-upgrade", {"run": "probe"}),
                   "reference gateway": ("gg-ref", {"app": "greengateway"}),
                   **{job: ("gg-ref-upgrade", {"app": job}) for job in jobs}}
        expected = {("gateway", "scratch"): True, ("gateway", "jwks"): True, ("gateway", "upstream"): True,
                    ("gateway", "dns"): True, ("gateway", "reference database"): False, ("gateway", "standby"): False,
                    ("gateway", "deny target"): False, ("gateway", "reference gateway"): False,
                    ("server", "jwks"): False, ("server", "dns"): False, ("server", "reference database"): False,
                    ("unlabelled", "scratch"): False, ("unlabelled", "scratch gateway"): False,
                    ("reference gateway", "scratch"): False, ("reference gateway", "scratch gateway"): False}
        for job in jobs:
            expected.update({(job, "scratch"): True, (job, "dns"): True, (job, "jwks"): False,
                             (job, "upstream"): False, (job, "reference database"): False})
        for (source, target), allowed in expected.items():
            namespace, labels = sources[source]
            if target == "dns":
                case = {"name": f"{source}-dns", "namespace": namespace, "labels": labels, "kind": "dns",
                        "host": "kubernetes.default.svc.cluster.local", "port": 53}
            else:
                host, port = hosts[target]
                case = {"name": f"{source}-{target}", "namespace": namespace, "labels": labels, "kind": "tcp",
                        "host": host, "port": port}
            with self.subTest(source=source, target=target):
                self.assertEqual(model.connects(case), allowed)
        # The one ipBlock admits the runner to the scratch gateway's data port only, from the placeholder a run
        # replaces with the kind Docker network.
        policies = self.named["NetworkPolicy"]
        blocks = [(name, rule) for name, policy in policies.items() for rule in policy["spec"].get("ingress") or []
                  if any("ipBlock" in peer for peer in rule["from"])]
        self.assertEqual([(name, [peer["ipBlock"]["cidr"] for peer in rule["from"]],
                           [port["port"] for port in rule["ports"]]) for name, rule in blocks],
                         [("greengateway", ["172.18.0.0/16"], [8080])])
        deny = policies["default-deny"]["spec"]
        self.assertEqual((deny["podSelector"], deny["policyTypes"]), ({}, ["Ingress", "Egress"]))
        self.assertNotIn("egress", deny)
        self.assertNotIn("ingress", deny)
        self.assertEqual((UPGRADE_FILES / "00-namespace.yaml").read_text(encoding="utf-8").count(
            self.qr.PLACEHOLDER_CIDR), 1)

    def test_the_upgrade_database_is_tls_only_and_keeps_the_reference_limits(self):
        hba = self.named["ConfigMap"]["gg-ref-upgrade-postgres-hba"]["data"]["pg_hba.conf"]
        entries = [line.split() for line in hba.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        self.assertEqual(entries, [["local", "all", "postgres", "peer"],
                                   ["hostssl", "greengateway", "greengateway,greengateway_migrator", "0.0.0.0/0",
                                    "scram-sha-256"]])
        statefulset = self.named["StatefulSet"]["gg-ref-upgrade-postgres"]
        self.assertNotIn("volumeClaimTemplates", statefulset["spec"])
        self.assertEqual(statefulset["spec"]["replicas"], 1)
        pod = statefulset["spec"]["template"]["spec"]
        server = pod["containers"][0]
        source = self.reference["StatefulSet"]["gg-ref-postgres-primary"]["spec"]["template"]["spec"]["containers"][0]

        def settings(container):
            return dict(value.split("=", 1) for value in container["args"][1:] if value != "-c")
        mine, theirs = settings(server), settings(source)
        self.assertEqual(mine, {"ssl": "on", "ssl_cert_file": "/etc/postgresql/tls/server.crt",
                                "ssl_key_file": "/etc/postgresql/tls/server.key",
                                "hba_file": "/etc/postgresql/hba/pg_hba.conf",
                                "max_connections": theirs["max_connections"]})
        self.assertEqual(server["image"], source["image"])
        env = {entry["name"]: entry for entry in server["env"]}
        self.assertEqual(env["POSTGRES_PASSWORD"]["valueFrom"]["secretKeyRef"],
                         {"name": "gg-ref-upgrade-postgres-superuser", "key": "password"})
        self.assertEqual((env["POSTGRES_DB"]["value"], env["PGDATA"]["value"]),
                         ("greengateway", "/var/lib/postgresql/data/pgdata"))
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        self.assertEqual(set(volumes["data"]), {"name", "emptyDir"})
        self.assertEqual(self.named["Service"]["gg-ref-upgrade-postgres"]["spec"]["selector"],
                         statefulset["spec"]["template"]["metadata"]["labels"])
        self.assertEqual(self.qr.PRE_UPGRADE_DUMP.rsplit("/", 1)[0], "/var/lib/postgresql/data")
        # The pool budgets name this server's limits, for each file that runs gateway pools or Jobs.
        sizing = importlib.import_module("pool_sizing")
        budgeted = sorted(name.rsplit("/", 1)[1] for name in sizing.EXAMPLE_BUDGETS
                          if name.startswith("deploy/qualification-reference/upgrade/"))
        self.assertEqual(budgeted, ["21-migrate.yaml", "23-import.yaml", "31-gateway.yaml", "40-upgrade.yaml",
                                    "41-migrate-check.yaml"])
        for name in budgeted:
            self.assertEqual(sizing.EXAMPLE_BUDGETS[f"deploy/qualification-reference/upgrade/{name}"]["server"],
                             {"max_connections": int(mine["max_connections"]), "superuser_reserved_connections": 3,
                              "reserved_connections": 0})


LOAD_SELECTION = ("release", "bootstrap", "deploy-static", "deploy-live", "load")
LOAD_STEPS = ["profile", "storage-before", "load-token", "replicas", "suite", "summary", "saturation", "storage-after"]
GATEWAY_PODS = ("greengateway-5c9d7-ab3cd", "greengateway-5c9d7-qw4rt")
# Each replica's in-flight requests, pool waiters, audit queue depth, pool timeouts, dropped audit events and
# durability refusals, before the load suite ran and after it.
METRICS_BEFORE = {GATEWAY_PODS[0]: (2, 0, 1, 0, 0, 0), GATEWAY_PODS[1]: (1, 0, 0, 2, 0, 0)}
METRICS_AFTER = {GATEWAY_PODS[0]: (5, 3, 7, 1, 4, 0), GATEWAY_PODS[1]: (0, 1, 2, 2, 0, 0)}
# The current primary's database, pg_wal and WAL archive bytes, then df's 1024-blocks and available blocks.
STORAGE_BEFORE = (100 * 2 ** 20, 48 * 2 ** 20, 32 * 2 ** 20, 80 * 2 ** 20, 50 * 2 ** 20)
STORAGE_AFTER = (1200 * 2 ** 20, 1024 * 2 ** 20, 2100 * 2 ** 20, 80 * 2 ** 20, 46 * 2 ** 20)
READ_LANE = re.compile(r"\b(RATE_LIMIT_READ_(?:RPS|BURST))\b[\"']?\s*[:=]\s*[\"']?([0-9][0-9.]*)")


def gateway_metrics(values):
    """A gateway's /metrics answer: the families the load drill reads, with label sets, and one it ignores."""
    inflight, waiting, queue, timeouts, dropped, refusals = values
    return "\n".join(["# HELP greengateway_inflight_requests Requests in flight.",
                      "# TYPE greengateway_inflight_requests gauge",
                      f"greengateway_inflight_requests {inflight}",
                      f"greengateway_database_pool_waiting {waiting}",
                      f'greengateway_audit_queue_depth{{sink="writer"}} {queue}',
                      f"greengateway_database_pool_timeouts_total {timeouts}",
                      f'audit_events_dropped_total{{reason="postgres"}} {dropped}',
                      'audit_events_dropped_total{reason="full"} 0',
                      f'greengateway_audit_durability_refusals_total{{reason="store"}} {refusals}',
                      'greengateway_audit_durability_refusals_total{reason="timeout"} 0',
                      "gateway_http_requests_total 123456", ""])


def load_summary(mode="passed"):
    """The slo-summary.json run-load-suite.mjs writes for the reference profile: `missed` misses peak-c100's p99
    target, `other-profile` names another profile, `secret` carries a secret-shaped value."""
    def scenario(name, concurrency, rps, p95, p99, error_rate, slo, verdict, failures=()):
        completed = int(rps * 600)
        return {"name": name, "configuration": {"concurrency": concurrency, "requests": None, "duration_seconds": 600},
                "measured": {"completed": completed, "duration_ms": 600000.0, "requests_per_second": rps,
                             "latency_ms": {"p50": round(p95 / 2, 3), "p95": p95, "p99": p99, "max": p99 * 2},
                             "error_rate": error_rate, "status_counts": {"200": completed}, "error_counts": {}},
                "gateway_metric_delta": {"upstream_attempts": None, "retries": None, "cache_requests": None,
                                         "retry_amplification": None},
                "slo": slo, "verdict": verdict, "failures": list(failures)}
    missed = mode == "missed"
    scenarios = [scenario("steady-c25", 25, 812.4, 41.0, 88.0, 0.0,
                          {"p95_ms": 250, "p99_ms": 500, "max_error_rate": 0.001}, "passed"),
                 scenario("peak-c100", 100, 1234.5, 120.0, 1203.5 if missed else 230.2, 0.0004,
                          {"p99_ms": 1000, "max_error_rate": 0.005, "min_requests_per_second": 200},
                          "failed" if missed else "passed", ["p99 1203.5 ms exceeds 1000 ms"] if missed else []),
                 scenario("saturation-c400", 400, 1301.2, 610.0, 1500.0, 0.0, None, "observed")]
    summary = {"schema_version": 1, "kind": "greengateway-qualification-load",
               "recorded_at": "2026-12-09T20:30:00.000Z", "started_at": "2026-12-09T20:04:00.000Z",
               "profile_label": "reference-load",
               "profile_sha256": "0" * 64 if mode == "other-profile" else
               hashlib.sha256((REFERENCE_KIT / "load-profile.json").read_bytes()).hexdigest(),
               "target": {"transport": "http"},
               "request": {"path": "/reference/load", "has_query": False, "method": "GET", "body_bytes": 0,
                           "expected_statuses": ["200"], "timeout_ms": 5000},
               "warmup": True, "scenarios": scenarios, "slo_scenarios_passed": 1 if missed else 2,
               "slo_scenarios_total": 2, "verdict": "failed" if missed else "passed"}
    if mode == "secret":
        summary["scenarios"][0]["note"] = fake_secret("bearer")
    return summary


class FakeLoadTools(FakeTools):
    """FakeTools and what the load drill runs besides: node for run-load-suite.mjs (the validation, and the
    profile run, which writes the summary the real suite writes), each replica's /metrics through the API
    server's pod proxy, the gateway pods with their restarts, and psql's storage query and df inside the current
    primary's pod. A reading taken after the suite ran differs from one taken before it.

    The knobs: `validate` and `suite` (exit codes), `summary` (its mode, or None for none written), `node`
    (False: not installed), `restarts` (each replica's restarts during the load), `failed_reads` (replicas whose
    metric reads fail) and `storage` (False: df fails)."""

    def __init__(self, *, validate=0, suite=0, summary="passed", node=True, restarts=(0, 0), failed_reads=(),
                 storage=True, **options):
        super().__init__(**options)
        self.validate, self.suite, self.summary, self.node = validate, suite, summary, node
        self.restarts, self.failed_reads = dict(zip(GATEWAY_PODS, restarts)), set(failed_reads)
        self.storage, self.loaded = storage, False

    def run(self, command, *, stdin=None, env=None, timeout=None, session=False, cwd=None):
        command = [str(part) for part in command]
        if Path(command[0]).name == "node":
            self.calls.append(types.SimpleNamespace(command=command, stdin=stdin, env=env, session=session,
                                                    fault=False, cwd=cwd))
            if not self.node:
                raise q.InputError("node was not found")
            return self.load_suite(command)
        if Path(command[0]).name == "kubectl":
            self.assert_context(command)
            arguments = command[3:]
            if arguments[:1] == ["--namespace"]:
                arguments = arguments[2:]
            answer = self.load_kubectl(arguments)
            if answer is not None:
                self.calls.append(types.SimpleNamespace(command=command, stdin=stdin, env=env, session=session,
                                                        fault=self.in_fault, cwd=cwd))
                return answer
        return super().run(command, stdin=stdin, env=env, timeout=timeout, session=session)

    def load_suite(self, command):
        if "--validate-only" in command:
            if self.validate:
                return self.done(code=self.validate, stderr="run-load-suite: scenarios[0].slo needs a tail-latency "
                                                            "target: p95_ms or p99_ms\n")
            return self.done('{\n  "label": "reference-load"\n}\nprofile valid; no traffic sent\n')
        self.loaded = True
        output = Path(option(command, "--output-dir"))
        output.mkdir(parents=True, exist_ok=True)
        if self.summary is not None:
            (output / "slo-summary.json").write_text(json.dumps(load_summary(self.summary), indent=2) + "\n",
                                                     encoding="utf-8")
        verdict = "failed" if self.suite else "passed"
        kit_line = f"SLO profile {verdict}: 2/2 scenarios met their targets\n"  # the kit's; the reference line follows
        return self.done("\n=== warmup ===\n\n=== steady-c25 ===\n\n=== peak-c100 ===\n\n=== saturation-c400 ===\n\n"
                         + kit_line, code=self.suite)

    def load_kubectl(self, arguments):
        proxied = re.fullmatch(r"/api/v1/namespaces/gg-ref/pods/([a-z0-9-]+):8080/proxy/metrics", arguments[2]) \
            if arguments[:2] == ["get", "--raw"] else None
        if proxied:
            pod = proxied.group(1)
            if pod in self.failed_reads:
                return self.done(code=1, stderr="Error from server (ServiceUnavailable)\n")
            return self.done(gateway_metrics((METRICS_AFTER if self.loaded else METRICS_BEFORE)[pod]))
        if arguments[:4] == ["get", "pods", "-l", "app=greengateway"]:
            return self.done(json.dumps({"items": [
                {"metadata": {"name": pod}, "status": {"phase": "Running", "containerStatuses": [
                    {"name": "gateway", "restartCount": self.restarts[pod] if self.loaded else 0}]}}
                for pod in GATEWAY_PODS]}))
        if arguments[:1] == ["exec"] and "df" in arguments:
            if not self.storage:
                return self.done(code=1, stderr="error: unable to upgrade connection\n")
            *_, blocks, available = STORAGE_AFTER if self.loaded else STORAGE_BEFORE
            return self.done("Filesystem     1024-blocks      Used Available Capacity Mounted on\n"
                             f"overlay        {blocks} {blocks - available} {available} 40% /var/lib/postgresql/data\n")
        if arguments[:1] == ["exec"] and importlib.import_module("qualification_reference").STORAGE_SQL in arguments:
            database, wal, archive, *_ = STORAGE_AFTER if self.loaded else STORAGE_BEFORE
            return self.done(f"{database}|{wal}|{archive}\n")
        return None


class ReferenceLoadOverlayTests(unittest.TestCase):
    """Part 3's load drill (#389) as files: the reference profile, its reference targets, the raised limits."""

    @classmethod
    def setUpClass(cls):
        cls.qr = importlib.import_module("qualification_reference")

    @unittest.skipIf(NODE is None and not os.environ.get("CI"), "Node is not installed")
    def test_the_reference_profile_validates(self):
        if NODE is None:
            self.fail("Node is required in CI")
        env = {k: v for k, v in os.environ.items() if not k.startswith("GREENGATEWAY_")}
        result = subprocess.run([NODE, "scripts/run-load-suite.mjs", "--profile", str(self.qr.PROFILE),
                                 "--validate-only"], cwd=ROOT, capture_output=True, text=True, timeout=120, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("profile valid; no traffic sent", result.stdout)
        profile = json.loads(self.qr.PROFILE.read_text(encoding="utf-8"))
        self.assertEqual(self.qr.PROFILE, REFERENCE_KIT / "load-profile.json")
        # The load route of the reference policy, which the reference-only load role may call alone.
        policy = json.loads((REFERENCE_KIT / "policy.json").read_text(encoding="utf-8"))
        route = next(route for route in policy["routes"] if route["path_prefix"] == profile["path"])
        self.assertEqual((profile["path"], profile["method"]), ("/reference/load", "GET"))
        self.assertIn(profile["method"], route["methods"])
        self.assertEqual(policy["roles"][self.qr.LOAD_ROLE], {"permissions": [route["permission"]]})
        # Through the NodePort the replicas' metric deltas would mix, so the suite reads none.
        self.assertIs(profile["gateway_metrics"], False)
        self.assertEqual((profile["label"], profile["timeout_ms"], profile["expected_statuses"]),
                         ("reference-load", 5000, ["200"]))
        # The example profile's shape: a warm-up, two scenarios with reference targets, the same observe-only ramp.
        example = json.loads((KIT / "load-profile.example.json").read_text(encoding="utf-8"))

        def shape(document):
            return [(document["warmup"]["concurrency"], document["warmup"]["duration_seconds"])] + [
                (entry["name"], entry["concurrency"], entry["duration_seconds"], "slo" in entry)
                for entry in document["scenarios"]]
        self.assertEqual(shape(profile), shape(example))
        self.assertEqual(profile["scenarios"][-1], example["scenarios"][-1])
        self.assertEqual({entry["name"]: entry["slo"] for entry in profile["scenarios"] if "slo" in entry},
                         self.qr.LOAD_TARGETS)
        # 26 minutes of traffic, bounded by the driver well inside the load token's hour.
        planned = profile["warmup"]["duration_seconds"] + sum(entry["duration_seconds"]
                                                               for entry in profile["scenarios"])
        self.assertEqual(planned, 1560)
        self.assertLess(planned + self.qr.LOAD_SUITE_MARGIN_SECONDS, self.qr.TOKEN_SECONDS)

    def test_the_load_targets_follow_the_baseline_rule_and_match_the_runbook(self):
        # Changed on purpose: the rule applied to the baseline run 48406570871 (9 December 2026), whose measured
        # values the runbook names; reference targets, not SLOs.
        measured = {"steady-c25": {"p95_ms": 398.0, "p99_ms": 611.7, "error_rate": 0.0, "requests_per_second": 137.0},
                    "peak-c100": {"p95_ms": 1122.3, "p99_ms": 1589.3, "error_rate": 0.0,
                                  "requests_per_second": 156.1}}
        self.assertEqual(self.qr.LOAD_TARGETS, {
            "steady-c25": {"p95_ms": 800, "p99_ms": 1250, "max_error_rate": 0.001},
            "peak-c100": {"p99_ms": 3200, "max_error_rate": 0.005, "min_requests_per_second": 70}})
        self.assertEqual(self.qr.load_reference_targets(measured), self.qr.LOAD_TARGETS)
        runbook = (ROOT / "docs/deployment/qualification.md").read_text(encoding="utf-8").replace("\r\n", "\n")
        keys = {"p95": "p95_ms", "p99": "p99_ms", "error rate": "max_error_rate",
                "throughput": "min_requests_per_second"}
        table = {}
        for scenario, target, value in re.findall(r"^\| (steady-c25|peak-c100) \| (p95|p99|error rate|throughput) \| "
                                                  r"([0-9.]+)(?: ms| requests a second at least)? \|$", runbook, re.M):
            table.setdefault(scenario, {})[keys[target]] = float(value)
        self.assertEqual(table, {scenario: {key: float(value) for key, value in slo.items()}
                                 for scenario, slo in self.qr.LOAD_TARGETS.items()})
        self.assertIn("| saturation-c400 | none, observe only | none |", runbook)
        prose = " ".join(runbook.split())
        for said in ("each latency target becomes twice the baseline's measured value, rounded up to the next 50 ms",
                     "the throughput floor becomes half the baseline's measured rate, rounded down to the next 10 "
                     "requests a second", "exceeds half its suggested target (0.0005 steady, 0.0025 peak)",
                     "reference targets for that one hosted runner only, not SLOs and not production targets",
                     "workflow run 48406570871 (9 December 2026)",
                     "One hosted 4-vCPU VM runs the gateway, PostgreSQL, Calico and the load generator together, so "
                     "these numbers say nothing about the gateway's capacity",
                     "| steady-c25 | 398.0 ms | 611.7 ms | 0.000000 | 137.0 requests a second |",
                     "| peak-c100 | 1122.3 ms | 1589.3 ms | 0.000000 | 156.1 requests a second |",
                     "| saturation-c400 (observe only) | 3947.5 ms | 4776.6 ms | 0.006325 | 152.5 requests a second |"):
            self.assertIn(said, prose)
        # The rule a baseline run applies.
        baseline = {"steady-c25": {"p95_ms": 41.0, "p99_ms": 88.0, "error_rate": 0.0, "requests_per_second": 812.4},
                    "peak-c100": {"p95_ms": 120.0, "p99_ms": 230.2, "error_rate": 0.0024,
                                  "requests_per_second": 1234.5}}
        self.assertEqual(self.qr.load_reference_targets(baseline), {
            "steady-c25": {"p95_ms": 100, "p99_ms": 200, "max_error_rate": 0.001},
            "peak-c100": {"p99_ms": 500, "max_error_rate": 0.005, "min_requests_per_second": 610}})
        edges = copy.deepcopy(baseline)
        edges["steady-c25"].update(p95_ms=125, p99_ms=0, error_rate=0.0005)
        edges["peak-c100"].update(requests_per_second=20)
        self.assertEqual(self.qr.load_reference_targets(edges), {
            "steady-c25": {"p95_ms": 250, "p99_ms": 50, "max_error_rate": 0.001},
            "peak-c100": {"p99_ms": 500, "max_error_rate": 0.005, "min_requests_per_second": 10}})
        for scenario, change, message in (("steady-c25", {"error_rate": 0.0006}, "exceeds half of the suggested 0.001"),
                                          ("peak-c100", {"error_rate": 0.0026}, "exceeds half of the suggested 0.005"),
                                          ("peak-c100", {"requests_per_second": 19.9}, "below 10 requests a second")):
            broken = copy.deepcopy(baseline)
            broken[scenario].update(change)
            with self.subTest(scenario=scenario, change=change), \
                    self.assertRaisesRegex(ValueError, "^" + re.escape(scenario) + ": .*" + re.escape(message)):
                self.qr.load_reference_targets(broken)

    def test_the_raised_read_limits_exist_only_in_the_reference_overlay(self):
        # Part 3 (#389, the owner's decision of 9 December 2026): the load caller's limits are lifted on the
        # throwaway reference cluster only. In the overlay the raised read lane is in the serving replicas'
        # ConfigMap alone, which no Job reads.
        self.assertEqual(self.qr.LOAD_READ_LANE, {"RATE_LIMIT_READ_RPS": "10000", "RATE_LIMIT_READ_BURST": "20000"})
        found = {path.relative_to(REFERENCE).as_posix(): READ_LANE.findall(path.read_text(encoding="utf-8"))
                 for path in sorted(REFERENCE.rglob("*")) if path.is_file()}
        self.assertEqual({name: hits for name, hits in found.items() if hits},
                         {"20-gateway-config.yaml": list(self.qr.LOAD_READ_LANE.items())})
        named = objects(reference_files())
        self.assertEqual({key: str(value) for key, value in named["ConfigMap"]["greengateway"]["data"].items()
                          if key in self.qr.LOAD_READ_LANE}, self.qr.LOAD_READ_LANE)
        readers = {f"{item['kind']}/{item['metadata']['name']}" for item, pod in pod_templates(reference_documents())
                   for container in all_containers(pod) for source in container.get("envFrom") or []
                   if (source.get("configMapRef") or {}).get("name") == "greengateway"}
        self.assertEqual(readers, {"Deployment/greengateway"})
        # No shipped Kubernetes example names the read lane at all.
        shipped = sorted(path for path in (ROOT / "deploy").rglob("*")
                         if path.is_file() and REFERENCE not in path.parents)
        self.assertTrue(any(path.parent.name == "kubernetes" for path in shipped))
        for path in shipped:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertEqual(READ_LANE.findall(path.read_text(encoding="utf-8")), [])
        # No Compose file carries the reference values. Only the development proxy benchmark's own overlay,
        # docker-compose.load.yml, names the read lane at all, as it did before Part 3.
        compose = sorted(ROOT.glob("docker-compose*.y*ml")) + sorted(
            (ROOT / "docs/deployment").glob("docker-compose*.y*ml"))
        self.assertGreaterEqual(len(compose), 4)
        for path in compose:
            values = READ_LANE.findall(path.read_text(encoding="utf-8"))
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                self.assertFalse(set(values) & set(self.qr.LOAD_READ_LANE.items()))
                if path.name != "docker-compose.load.yml":
                    self.assertEqual(values, [])
        # The example environment and the gateway's own defaults stay at 50 a second with a burst of 100.
        self.assertEqual(dict(READ_LANE.findall((ROOT / ".env.example").read_text(encoding="utf-8"))),
                         {"RATE_LIMIT_READ_RPS": "50.0", "RATE_LIMIT_READ_BURST": "100"})
        compiler = (ROOT / "gateway-config/src/compiler.rs").read_text(encoding="utf-8")
        self.assertIn("pub const DEFAULT_RATE_LIMIT_READ_RPS: f64 = 50.0;", compiler)
        self.assertIn("pub const DEFAULT_RATE_LIMIT_READ_BURST: u32 = 100;", compiler)
        catalog = json.loads((ROOT / "docs/configuration-catalog.json").read_text(encoding="utf-8"))
        self.assertEqual({field["environment"]: field["default"]["value"] for field in catalog["fields"]
                          if field["environment"] in self.qr.LOAD_READ_LANE},
                         {"RATE_LIMIT_READ_RPS": "50.0", "RATE_LIMIT_READ_BURST": "100"})


class ReferenceLoadDriverTests(DriverHarness):
    """Part 3's load drill (#389) against FakeLoadTools: nothing contacts a cluster or sends traffic."""

    @staticmethod
    def node_calls(tools):
        return [call for call in tools.calls if Path(call.command[0]).name == "node"]

    def test_the_load_drill_uses_the_loopback_nodeport_and_keeps_the_token_in_the_environment(self):
        tools = FakeLoadTools()
        with mock.patch.dict(os.environ, {"GREENGATEWAY_PROBE_URL": "http://192.0.2.10/reference/probe"}):
            code, output = self.run_driver(tools, *LOAD_SELECTION)
        self.assertEqual(code, 0, output)
        validate, suite = self.node_calls(tools)
        profile, script = str(REFERENCE_KIT / "load-profile.json"), str(ROOT / "scripts" / "run-load-suite.mjs")
        self.assertEqual(validate.command, ["node", script, "--profile", profile, "--validate-only"])
        self.assertEqual(suite.command, ["node", script, "--profile", profile, "--output-dir",
                                         str(self.records / "load")])
        # From the repository root, since the suite starts scripts/proxy-load.mjs by a relative path, and the suite
        # in its own process group, so that a timeout stops its generators too.
        self.assertEqual((validate.cwd, suite.cwd, validate.session, suite.session), (ROOT, ROOT, False, True))
        self.assertIsNone(validate.env)
        # The NodePort the probes use, on loopback: never a port-forward.
        self.assertEqual(sorted(key for key in suite.env if key.startswith("GREENGATEWAY_")),
                         ["GREENGATEWAY_BASE_URL", "GREENGATEWAY_BEARER_TOKEN"])
        self.assertEqual(suite.env["GREENGATEWAY_BASE_URL"], "http://127.0.0.1:30080")
        self.assertFalse(any("port-forward" in call.command for call in tools.calls))
        # A token of the reference-only load role, signed with this run's key, only in the suite's environment.
        token = suite.env["GREENGATEWAY_BEARER_TOKEN"]
        header, claims = (decode_segment(part) for part in token.split(".")[:2])
        self.assertEqual((header["alg"], header["kid"], claims["iss"], claims["aud"], claims["sub"], claims["roles"]),
                         ("RS256", f"reference-{self.record('load.json')['run_id']}",
                          "greengateway-qualification-reference", "greengateway-qualification-reference",
                          "qualification-reference-load", ["qualification-load"]))
        self.assertLessEqual(claims["exp"] - claims["iat"], 3600)
        for call in tools.calls:
            self.assertFalse(any(token in part for part in call.command))
            if call is not suite and call.env is not None:
                self.assertNotIn(token, json.dumps(call.env))
        self.assertNotIn(token, output)
        for path in self.records.rglob("*"):
            if path.is_file():
                self.assertNotIn(token.split(".")[2], path.read_text(encoding="utf-8"))
        # The summary, copied byte for byte beside evidence.json and listed with the drill's records.
        record = self.record("load.json")
        self.assertEqual((record["verdict"], [step["step"] for step in record["steps"]]), ("passed", LOAD_STEPS))
        self.assertEqual({step["status"] for step in record["steps"]}, {"passed"})
        self.assertEqual(record["records"], ["slo-summary.json"])
        copied = (self.records / "slo-summary.json").read_bytes()
        self.assertEqual(copied, (self.records / "load" / "slo-summary.json").read_bytes())
        self.assertEqual((record["profile_sha256"], record["summary_sha256"], record["planned_seconds"]),
                         (hashlib.sha256((REFERENCE_KIT / "load-profile.json").read_bytes()).hexdigest(),
                          hashlib.sha256(copied).hexdigest(), 1560))
        self.assertEqual((record["target"], record["load_role"], record["suite_exit"]),
                         ("http://127.0.0.1:30080/reference/load", "qualification-load", 0))
        self.assertEqual(q.secret_findings(record), [])
        # One line per step, one per scenario, and the kit's own SLO wording followed by the reference one.
        for step in LOAD_STEPS:
            self.assertIn(f"reference load: {step}: ", output)
        for line in ("  steady-c25 passed: p95 41.0 ms, p99 88.0 ms, error rate 0.000000, 812.4 rps (reference targets "
                     "p95 250 ms, p99 500 ms, error rate 0.001)",
                     "  peak-c100 passed: p95 120.0 ms, p99 230.2 ms, error rate 0.000400, 1234.5 rps (reference "
                     "targets p99 1000 ms, error rate 0.005, at least 200 rps)",
                     "  saturation-c400 observed: p95 610.0 ms, p99 1500.0 ms, error rate 0.000000, 1301.2 rps "
                     "(observe only, no target)"):
            self.assertIn(line + "\n", output)
        kit_line = output.index("SLO profile passed")  # the kit's own line; the driver's reference line follows
        self.assertLess(kit_line, output.index(
            "reference load: summary: 2 of 2 scenarios with reference targets met them (reference targets, not SLOs)"))
        self.assertIn("reference load: load-token: minted a token for the reference-only qualification-load role, "
                      "valid for at most 3600 s; only the load suite gets it, in its environment", output)
        self.assertIn("reference load: suite: run-load-suite.mjs sent the reference profile to "
                      "http://127.0.0.1:30080/reference/load, where the probes go (no port-forward), and exited 0",
                      output)
        self.assertIn("reference load: passed; 2 of 2 scenarios met their reference targets "
                      "(reference targets, not SLOs)", output)

    def test_load_suite_exit_codes_map_to_passed_failed_and_inconclusive(self):
        # A profile the suite refuses, or no node: nothing is sent, the drill is inconclusive and the run exits 2.
        for case, tools, reason in (
                ("refused", FakeLoadTools(validate=2),
                 "run-load-suite.mjs refused the reference load profile (exit 2)"),
                ("no node", FakeLoadTools(node=False), "node was not found")):
            records = self.directory / case.replace(" ", "-")
            code, output = self.run_driver(tools, *LOAD_SELECTION, records=records)
            with self.subTest(case=case):
                self.assertEqual(code, 2, output)
                record = self.record("load.json", records)
                self.assertEqual((record["verdict"], record["reasons"]), ("inconclusive", [reason]))
                self.assertEqual([step["step"] for step in record["steps"]], ["profile"])
                self.assertFalse(tools.loaded)
                self.assertEqual(len(self.node_calls(tools)), 1)
                self.assertFalse((records / "slo-summary.json").exists())
        # A missed reference target: the drill fails, and the summary and the measurements stay.
        tools = FakeLoadTools(suite=1, summary="missed")
        records = self.directory / "missed"
        code, output = self.run_driver(tools, *LOAD_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        record = self.record("load.json", records)
        self.assertEqual((record["verdict"], [s["step"] for s in record["steps"] if s["status"] == "failed"],
                          record["reasons"]),
                         ("failed", ["summary"],
                          ["the load suite missed a reference target: peak-c100 (p99 1203.5 ms exceeds 1000 ms)"]))
        self.assertTrue((records / "slo-summary.json").is_file())
        load = self.evidence(records)["drills"]["load_slo"]
        self.assertEqual((load["status"], load["records"], load["measured"]["slo_scenarios_passed"],
                          load["measured"]["slo_scenarios_total"]), ("failed", ["load.json", "slo-summary.json"], 1, 2))
        self.assertEqual(quietly(q.main, ["evidence", str(records / "evidence.json"), "--records-dir",
                                          str(records)]), 0)
        self.assertIn("reference load: measured 1 of 2 scenarios met their reference targets "
                      "(reference targets, not SLOs)", output)
        self.assertIn("  peak-c100 failed: p95 120.0 ms, p99 1203.5 ms", output)
        # The suite stopped after its traffic began (exit 2): load fails alone, the run is not inconclusive, and
        # the readings after the load are still taken.
        tools = FakeLoadTools(suite=2, summary=None)
        records = self.directory / "stopped"
        code, output = self.run_driver(tools, *LOAD_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        record = self.record("load.json", records)
        self.assertEqual((record["verdict"], [s["step"] for s in record["steps"] if s["status"] == "failed"],
                          record["reasons"]),
                         ("failed", ["suite"], ["run-load-suite.mjs stopped before it wrote its summary (exit 2); its "
                                                "lines above say why"]))
        self.assertEqual([step["step"] for step in record["steps"]][-2:], ["saturation", "storage-after"])
        self.assertFalse((records / "slo-summary.json").exists())
        load = self.evidence(records)["drills"]["load_slo"]
        self.assertEqual((load["status"], load["measured"]["slo_scenarios_total"]), ("failed", None))
        self.assertIn("The load suite stopped before it wrote its summary (exit 2).", load["notes"])
        self.assertNotIn("inconclusive", output)
        # So a drill after it still runs: the driver's own loop, with netpol placed after load.
        work = self.directory / "work-after-load"
        work.mkdir()
        tools = FakeLoadTools(suite=2, summary=None)
        arguments = self.qr.build_parser().parse_args(self.arguments(extra=("--run-id", "reference-after-load")))
        run = self.qr.Run(arguments, tools, self.directory / "after-load", work)
        code, output = captured(run.run, list(LOAD_SELECTION) + ["netpol"])
        self.assertEqual((code, run.inconclusive, run.results["load"]["status"], run.results["netpol"]["status"]),
                         (1, False, "failed", "passed"), output)
        # Exit 0 without a summary, with another profile's, or with a secret-shaped one: the drill fails and copies
        # nothing beside evidence.json.
        for summary, reason in ((None, "run-load-suite.mjs wrote no readable slo-summary.json"),
                                ("other-profile", "slo-summary.json names another profile than the one this drill "
                                                  "validated"),
                                ("secret", "slo-summary.json holds secret-shaped content, so it was not copied")):
            records = self.directory / f"summary-{summary}"
            code, output = self.run_driver(FakeLoadTools(summary=summary), *LOAD_SELECTION, records=records)
            with self.subTest(summary=summary):
                self.assertEqual(code, 1, output)
                self.assertEqual(self.record("load.json", records)["reasons"], [reason])
                self.assertFalse((records / "slo-summary.json").exists())
                self.assertEqual(self.evidence(records)["drills"]["load_slo"]["records"], ["load.json"])

    def test_saturation_is_read_through_the_api_servers_pod_proxy_and_never_fails_the_drill(self):
        tools = FakeLoadTools()
        code, output = self.run_driver(tools, *LOAD_SELECTION)
        self.assertEqual(code, 0, output)
        reads = [index for index, call in enumerate(tools.calls)
                 if call.command[3:5] == ["get", "--raw"] and call.command[5].endswith("/proxy/metrics")]
        self.assertEqual([tools.calls[index].command for index in reads],
                         [["kubectl", "--context", "kind-gg-ref", "get", "--raw",
                           f"/api/v1/namespaces/gg-ref/pods/{pod}:8080/proxy/metrics"] for pod in GATEWAY_PODS] * 2)
        suite = tools.calls.index(self.node_calls(tools)[1])
        self.assertEqual([index < suite for index in reads], [True, True, False, False])
        self.assertIn("  replica-1 during the load: in-flight max 5, pool waiting max 3, audit queue max 7, pool "
                      "timeouts +1, audit dropped +4, durability refusals +0, restarts +0 (2 samples, 0 failed "
                      "reads)\n", output)
        self.assertIn("  replica-2 during the load: in-flight max 1, pool waiting max 1, audit queue max 2, pool "
                      "timeouts +0, audit dropped +0, durability refusals +0, restarts +0 (2 samples, 0 failed "
                      "reads)\n", output)
        replicas = self.record("load.json")["replicas"]
        self.assertEqual([(entry["replica"], entry["pod"]) for entry in replicas],
                         [("replica-1", GATEWAY_PODS[0]), ("replica-2", GATEWAY_PODS[1])])
        self.assertEqual({key: replicas[0][key] for key in ("inflight_max", "audit_dropped_increase", "restarts")},
                         {"inflight_max": 5.0, "audit_dropped_increase": 4.0, "restarts": 0})
        # Pod names stay in the record, out of the lines.
        self.assertFalse([line for line in output.splitlines()
                          if "during the load" in line and "greengateway-" in line])
        # A replica whose reads fail, and one that restarted, whose counters reset: said, never fatal.
        tools = FakeLoadTools(restarts=(0, 1), failed_reads={GATEWAY_PODS[0]})
        code, output = self.run_driver(tools, *LOAD_SELECTION, records=self.directory / "degraded")
        self.assertEqual(code, 0, output)
        self.assertIn("  replica-1 during the load: in-flight max unread, pool waiting max unread, audit queue max "
                      "unread, pool timeouts unknown, audit dropped unknown, durability refusals unknown, restarts +0 "
                      "(0 samples, 2 failed reads)\n", output)
        self.assertIn("  replica-2 during the load: in-flight max 1, pool waiting max 1, audit queue max 2, pool "
                      "timeouts unknown, audit dropped unknown, durability refusals unknown, restarts +1 (2 samples, 0 "
                      "failed reads)\n", output)
        self.assertIn("reference load: saturation: read 2 samples of 2 replicas through the API server's pod proxy, 2 "
                      "reads failed; these reads never fail the drill", output)
        # A replica fewer than the deployment's before the load stops the drill before anything is sent.
        tools = FakeLoadTools()
        tools.load_kubectl = lambda arguments, original=tools.load_kubectl: (
            tools.done(json.dumps({"items": [{"metadata": {"name": GATEWAY_PODS[0]}, "status": {"phase": "Running"}}]}))
            if arguments[:4] == ["get", "pods", "-l", "app=greengateway"] else original(arguments))
        code, output = self.run_driver(tools, *LOAD_SELECTION, records=self.directory / "one-replica")
        self.assertEqual(code, 1, output)
        self.assertIn("reference load: failed at step replicas: 1 running gateway pods before the load, expected 2",
                      output)
        self.assertFalse(tools.loaded)
        # The sampler reads every LOAD_SAMPLE_SECONDS until it is stopped, and parses only what it reads.
        answers = [gateway_metrics((3, 1, 2, 0, 0, 0)), "", "not metrics at all\n"]

        class Stub:
            @staticmethod
            def kubectl(arguments):
                return ["kubectl", "--context", "kind-gg-ref"] + list(arguments)

            @staticmethod
            def call(command, **options):
                return types.SimpleNamespace(returncode=0, stdout=answers.pop(0), stderr="")
        sampler = self.qr.LoadSampler(Stub(), ["greengateway-a"])
        waits = []
        sampler.stopping.wait = lambda seconds: waits.append(seconds) or len(waits) > 3
        sampler.loop()
        self.assertEqual((waits, len(sampler.readings["greengateway-a"]), sampler.failed["greengateway-a"]),
                         ([15, 15, 15, 15], 1, 2))
        answer = gateway_metrics((3, 1, 2, 0, 5, 1)) + "greengateway_inflight_requests NaN\n"
        self.assertEqual(self.qr.metric_totals(answer),
                         {"inflight": 3.0, "pool_waiting": 1.0, "audit_queue": 2.0, "pool_timeouts": 0.0,
                          "audit_dropped": 5.0, "durability_refusals": 1.0})
        self.assertEqual(self.qr.metric_totals("greengateway_inflight_requests 4\n"),
                         {"inflight": 4.0, "pool_timeouts": 0.0, "audit_dropped": 0.0, "durability_refusals": 0.0})

    def test_storage_is_read_on_the_current_primary_before_and_after_and_never_fails_the_drill(self):
        tools = FakeLoadTools()
        code, output = self.run_driver(tools, *LOAD_SELECTION)
        self.assertEqual(code, 0, output)
        reads = [call.command for call in tools.calls if self.qr.STORAGE_SQL in call.command]
        self.assertEqual(reads, [["kubectl", "--context", "kind-gg-ref", "--namespace", "gg-ref-deps", "exec",
                                  "gg-ref-postgres-primary-0", "-c", "postgres", "--", "psql", "--no-psqlrc", "-qAt",
                                  "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "greengateway", "-c",
                                  self.qr.STORAGE_SQL]] * 2)
        for said in ("pg_database_size('greengateway')", "pg_ls_waldir()",
                     "pg_ls_dir('/var/lib/postgresql/wal-archive')"):
            self.assertIn(said, self.qr.STORAGE_SQL)
        disk = [call.command for call in tools.calls if "df" in call.command]
        self.assertEqual(disk, [["kubectl", "--context", "kind-gg-ref", "--namespace", "gg-ref-deps", "exec",
                                 "gg-ref-postgres-primary-0", "-c", "postgres", "--", "df", "-Pk",
                                 "/var/lib/postgresql/data"]] * 2)
        self.assertIn("reference load: storage-before: database greengateway 100.0 MiB, pg_wal 48.0 MiB, WAL archive "
                      "32.0 MiB on gg-ref-postgres-primary-0, the current primary; 50.00 GiB free of 80.00 GiB on the "
                      "filesystem under its data volume\n", output)
        self.assertIn("reference load: storage-after: database greengateway 1.17 GiB (+1.07 GiB), pg_wal 1.00 GiB "
                      "(+976.0 MiB), WAL archive 2.05 GiB (+2.02 GiB) on gg-ref-postgres-primary-0, the current "
                      "primary; 46.00 GiB (-4.00 GiB) free of 80.00 GiB on the filesystem under its data volume\n",
                      output)
        record = self.record("load.json")
        self.assertEqual(record["storage_before"], {"pod": "gg-ref-postgres-primary-0", "database_bytes": 100 * 2 ** 20,
                                                    "wal_bytes": 48 * 2 ** 20, "archive_bytes": 32 * 2 ** 20,
                                                    "filesystem_bytes": 80 * 2 ** 30, "available_bytes": 50 * 2 ** 30})
        # After a failover the current primary is the promoted standby, found through the Service's selector.
        tools = FakeLoadTools(postgres=FakePostgres(serving="standby"))
        code, output = self.run_driver(tools, *LOAD_SELECTION, records=self.directory / "standby")
        self.assertEqual(code, 0, output)
        self.assertEqual({call.command[6] for call in tools.calls if self.qr.STORAGE_SQL in call.command},
                         {"gg-ref-postgres-standby-0"})
        # A read that fails is said, and the drill still passes.
        tools = FakeLoadTools(storage=False)
        records = self.directory / "no-df"
        code, output = self.run_driver(tools, *LOAD_SELECTION, records=records)
        self.assertEqual(code, 0, output)
        for when in ("before", "after"):
            self.assertIn(f"reference load: storage-{when}: the storage could not be read {when} the load: kubectl "
                          "exec gg-ref-postgres-primary-0 exited 1", output)
        self.assertEqual((self.record("load.json", records)["storage_before"],
                          self.record("load.json", records)["storage_after"]), (None, None))

    def test_the_written_evidence_of_the_load_drill_passes_the_evidence_check_unsigned(self):
        tools = FakeLoadTools()
        code, output = self.run_driver(tools, *LOAD_SELECTION)
        self.assertEqual(code, 0, output)
        evidence = self.evidence()
        self.assertEqual(q.evidence_problems(evidence), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIs(evidence["sign_off"]["approved"], False)
        load = evidence["drills"]["load_slo"]
        self.assertEqual((load["status"], load["records"]), ("passed", ["load.json", "slo-summary.json"]))
        self.assertEqual(load["measured"], {
            "profile_sha256": hashlib.sha256((REFERENCE_KIT / "load-profile.json").read_bytes()).hexdigest(),
            "slo_scenarios_passed": 2, "slo_scenarios_total": 2})
        for said in ("Reference run (Part 3), not a production qualification: load passed.",
                     "Reference load profile docs/deployment/qualification/reference/load-profile.json (sha256 ",
                     "reference targets set by the baseline rule from run 48406570871, which are "
                     "reference targets, not SLOs",
                     "The drill measures the gateway's request path with the caller's limits lifted",
                     "the reference-only qualification-load role has its own rate-limit rule on /reference/load",
                     "RATE_LIMIT_READ_RPS 10000 with RATE_LIMIT_READ_BURST 20000",
                     "so it proves nothing about rate limiting under load", "The drill role keeps 50 requests a second",
                     "sends through http://127.0.0.1:30080, never a port-forward: not a capacity result.",
                     "steady-c25 passed: p95 41.0 ms, p99 88.0 ms", "saturation-c400 observed",
                     "replica-1 during the load: in-flight max 5",
                     "Storage after the load: database greengateway 1.17 GiB (+1.07 GiB)"):
            self.assertIn(said, load["notes"])
        self.assertEqual(evidence["slo_source"], self.qr.LOAD_SLO_SOURCE)
        self.assertIn("reference targets, not SLOs", evidence["slo_source"])
        # Changed on purpose at the merge of Part 3's halves: alert and audit-outage are built, not selected here.
        for name, drill in (("alert_delivery", "alert"), ("audit_outage_decision", "audit-outage")):
            self.assertEqual((evidence["drills"][name]["status"], evidence["drills"][name]["notes"]),
                             ("not_run", f"Reference run (Part 3), not a production qualification: {drill} not "
                                         f"selected. Kit revision {'f' * 40} (refs/heads/other)."))
        # The copy beside evidence.json is one of the records the check scans.
        summary = json.loads((self.records / "slo-summary.json").read_text(encoding="utf-8"))
        summary["scenarios"][0]["note"] = fake_secret("jwt")
        (self.records / "slo-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 1)
        # With db-failover in the same run, load follows it on the promoted primary and both sources are named.
        tools = FakeLoadTools()
        records = self.directory / "with-failover"
        code, output = self.run_driver(tools, *FAILOVER_SELECTION, "load", records=records)
        self.assertEqual(code, 0, output)
        self.assertEqual({call.command[6] for call in tools.calls if self.qr.STORAGE_SQL in call.command},
                         {"gg-ref-postgres-standby-0"})
        evidence = self.evidence(records)
        # Changed on purpose for Part 2: its reference targets are set from its baseline runs.
        self.assertEqual(evidence["slo_source"], "Reference targets of docs/deployment/qualification.md#reference-run, "
                                                 "set from its baseline runs; reference targets, not SLOs. "
                                                 + self.qr.LOAD_SLO_SOURCE)
        self.assertEqual([evidence["drills"][name]["status"] for name in ("database_failover", "load_slo")],
                         ["passed", "passed"])
        self.assertEqual(quietly(q.main, ["evidence", str(records / "evidence.json"), "--records-dir",
                                          str(records)]), 0)

    def test_the_load_drill_needs_bootstrap_and_waits_for_the_drills_it_builds_on(self):
        tools = FakeLoadTools()
        code, output = captured(self.qr.main, self.arguments("load"), runner=tools)
        self.assertEqual((code, tools.calls), (2, []))
        self.assertIn("load needs bootstrap in the same run: the load token is signed with the key this run's "
                      "bootstrap published", output)
        self.assertEqual(self.qr.NEEDS["load"], ("release", "bootstrap", "deploy-live", "db-failover"))
        # A failover that failed may have left the deployment down: load is skipped, and the evidence says why.
        tools = FakeLoadTools(postgres=FakePostgres(promote="f"))
        code, output = self.run_driver(tools, *FAILOVER_SELECTION, "load")
        self.assertEqual(code, 1, output)
        self.assertIn("reference load: skipped, db-failover did not pass", output)
        self.assertEqual(self.node_calls(tools), [])
        load = self.evidence()["drills"]["load_slo"]
        self.assertEqual((load["status"], set(load["measured"].values())), ("not_run", {None}))
        self.assertIn("Reference run (Part 3), not a production qualification: load skipped (db-failover did not "
                      "pass).", load["notes"])
        # Load runs only when named: the default selection is every built Part 1 and Part 2 drill.
        self.assertNotIn("load", self.qr.default_drills(self.qr.build_parser().parse_args(self.arguments())))

    def test_plan_lists_the_load_commands_without_contacting_anything(self):
        tools = FakeLoadTools()
        code, output = captured(self.qr.main, ["plan", "--drills", "load"], runner=tools)
        self.assertEqual((code, tools.calls), (0, []))
        self.assertIn("\n10. load\n", output)
        plan = output[output.index("\n10. load\n"):output.index("\n11. alert")]
        for expected in ("node scripts/run-load-suite.mjs --profile docs/deployment/qualification/reference/"
                         "load-profile.json --validate-only", "get service gg-ref-postgres -o json",
                         "exec '<current primary>-0' -c postgres -- psql", "pg_database_size",
                         "exec '<current primary>-0' -c postgres -- df -Pk /var/lib/postgresql/data",
                         "get pods -l app=greengateway -o json",
                         "get --raw '/api/v1/namespaces/gg-ref/pods/<pod>:8080/proxy/metrics'",
                         "GREENGATEWAY_BASE_URL=http://127.0.0.1:30080 GREENGATEWAY_BEARER_TOKEN=<minted for the "
                         "qualification-load role> node scripts/run-load-suite.mjs --profile docs/deployment/"
                         "qualification/reference/load-profile.json --output-dir "
                         "'artifacts/qualification/<run-id>/load'",
                         "is copied beside evidence.json"):
            self.assertIn(expected, plan)
        self.assertNotRegex(plan, r"kubectl[^#\n]* port-forward")
        # Changed on purpose at the merge of Part 3's halves: alert is built, so the plan lists it, not selected.
        self.assertIn("\n11. alert (not selected)\n", output)


# -- Part 3, its monitoring half: the alert and audit-outage drills (#389 boxes 3 and 5) -------------------

MONITORING_FILE = REFERENCE / "40-monitoring.yaml"
# Part 3's monitoring images, exactly as docs/deployment/dependency-controls.md records them.
MONITORING_IMAGES = {
    "prometheus": "quay.io/prometheus/prometheus:v3.14.0@sha256:"
                  "5ce7540c3c00ef4ab0c9d2c995c6a5b9c421f44b4a115d97a2c7af3b1c21cbb0",
    "alertmanager": "quay.io/prometheus/alertmanager:v0.35.1@sha256:"
                    "03d4e362b9948eee910802ddac55f9175b320862a2de1fdef5206c3213875a09",
}
SHIPPED_RULES = ROOT / "docs/deployment/alerts/greengateway.rules.yml"
OUTAGE_OBSERVATIONS = ("audit-outage-required-primary", "audit-outage-required-audit-only",
                       "audit-outage-best-effort-primary", "audit-outage-best-effort-audit-only")
MONITORING_SELECTION = ("release", "bootstrap", "alert", "audit-outage")
OUTAGE_SELECTION = ("release", "bootstrap", "audit-outage")


def shipped_rule_groups():
    """{group: [alert, ...]} of the shipped rule file, as its layout writes them."""
    groups, current = {}, None
    for line in SHIPPED_RULES.read_text(encoding="utf-8").splitlines():
        group, alert = re.fullmatch(r"  - name: (\S+)\s*", line), re.fullmatch(r"      - alert: (\S+)\s*", line)
        if group:
            current = groups.setdefault(group.group(1), [])
        elif alert:
            current.append(alert.group(1))
    return groups


def monitoring_objects():
    return {(item["kind"], item["metadata"]["name"]): item for item in q.manifest_objects([str(MONITORING_FILE)])}


def embedded_config(name, key):
    """The YAML file one ConfigMap of 40-monitoring.yaml holds, read with the overlay's own YAML reader."""
    text = monitoring_objects()[("ConfigMap", name)]["data"][key]
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / key
        path.write_text(text, encoding="utf-8")
        return q.load_documents(str(path), key)[0]


class ReferenceMonitoringOverlayTests(unittest.TestCase):
    """The monitoring half of Part 3 in the reference overlay: 40-monitoring.yaml, the monitoring namespace,
    the scrape policy and its cases, read as files."""

    def setUp(self):
        self.objects = monitoring_objects()

    def test_the_monitoring_images_are_pinned_by_digest_and_recorded(self):
        images = {container["name"]: container["image"] for item, pod in pod_templates(self.objects.values())
                  for container in all_containers(pod)}
        self.assertEqual(images, {"prometheus": MONITORING_IMAGES["prometheus"],
                                  "alertmanager": MONITORING_IMAGES["alertmanager"],
                                  "nginx": "nginx:1.27-alpine@sha256:"
                                           "65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"})
        controls = (ROOT / "docs/deployment/dependency-controls.md").read_text(encoding="utf-8")
        section = controls.split("## Reference run tools", 1)[1].split("\n## ", 1)[0]
        for image in MONITORING_IMAGES.values():
            with self.subTest(image=image):
                repository, digest = q.image_digest(image)
                self.assertTrue(repository.startswith("quay.io/prometheus/"))
                self.assertIsNotNone(digest)
                self.assertIn(f"`{image}`", section)
        # Prometheus matches the promtool the alert rules are checked with; the licences and the BusyBox base
        # are written down.
        promtool = json.loads((ROOT / "build-tools.json").read_text(encoding="utf-8"))["promtool"]
        self.assertIn(f":v{promtool}@", MONITORING_IMAGES["prometheus"])
        for said in ("Apache-2.0", "BusyBox", "GPL-2.0", "3.14", "no patch release"):
            self.assertIn(said, section)

    def test_the_monitoring_file_meets_restricted_and_carries_the_banner(self):
        self.assertEqual(MONITORING_FILE.read_text(encoding="utf-8").splitlines()[0], REFERENCE_BANNER)
        self.assertEqual({item["metadata"]["namespace"] for item in self.objects.values()},
                         {"gg-ref-monitoring", "gg-ref"})
        namespace = next(item for item in reference_documents()
                         if item["kind"] == "Namespace" and item["metadata"]["name"] == "gg-ref-monitoring")
        self.assertEqual({key: value for key, value in namespace["metadata"]["labels"].items()},
                         {f"pod-security.kubernetes.io/{mode}": "restricted" for mode in ("enforce", "warn", "audit")})
        workloads = pod_templates(self.objects.values())
        self.assertEqual(sorted(item["metadata"]["name"] for item, _ in workloads),
                         ["gg-ref-alert-receiver", "gg-ref-alertmanager", "gg-ref-prometheus"])
        for item, pod in workloads:
            with self.subTest(workload=item["metadata"]["name"]):
                self.assertEqual(item["metadata"]["namespace"], "gg-ref-monitoring")
                self.assertEqual(item["spec"]["replicas"], 1)
                self.assertEqual(pod_security_problems(pod, "restricted"), [])
                self.assertIs(pod["automountServiceAccountToken"], False)
                self.assertIs(pod["enableServiceLinks"], False)
                for container in all_containers(pod):
                    self.assertIs(container["securityContext"]["readOnlyRootFilesystem"], True)
                    self.assertEqual(set(container["resources"]), {"requests", "limits"})
                # Nothing secret is mounted, and nothing outside ConfigMaps and emptyDirs.
                self.assertEqual({kind for volume in pod["volumes"] for kind in volume if kind != "name"},
                                 {"configMap", "emptyDir"})
        # Neither API is opened for changes: no lifecycle or admin API, gossip off.
        prometheus = self.objects[("Deployment", "gg-ref-prometheus")]["spec"]["template"]["spec"]["containers"][0]
        self.assertFalse([arg for arg in prometheus["args"] if "enable-lifecycle" in arg or "admin-api" in arg])
        alertmanager = self.objects[("Deployment", "gg-ref-alertmanager")]["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("--cluster.listen-address=", alertmanager["args"])

    def test_prometheus_loads_the_shipped_rules_and_scrapes_through_the_headless_service(self):
        config = embedded_config("gg-ref-prometheus", "prometheus.yml")
        pod = self.objects[("Deployment", "gg-ref-prometheus")]["spec"]["template"]["spec"]
        mounts = {mount["name"]: mount["mountPath"] for mount in pod["containers"][0]["volumeMounts"]}
        volumes = {volume["name"]: volume for volume in pod["volumes"]}
        # The rules are the ConfigMap the drill creates from the shipped file, under the file's own name.
        qr = importlib.import_module("qualification_reference")
        self.assertEqual(volumes["rules"]["configMap"]["name"], qr.RULES_CONFIGMAP)
        self.assertEqual(qr.RULES, SHIPPED_RULES)
        self.assertEqual(config["rule_files"], [f"{mounts['rules']}/{SHIPPED_RULES.name}"])
        self.assertIn(f"--config.file={mounts['config']}/prometheus.yml", pod["containers"][0]["args"])
        self.assertEqual(config["alerting"]["alertmanagers"][0]["static_configs"][0]["targets"],
                         [f"{service_host(self.objects[('Service', 'gg-ref-alertmanager')])}:9093"])
        job = config["scrape_configs"]
        self.assertEqual([entry["job_name"] for entry in job], ["greengateway"])
        self.assertEqual(job[0]["metrics_path"], "/metrics")
        headless = self.objects[("Service", "greengateway-metrics")]
        spec = headless["spec"]
        self.assertEqual((headless["metadata"]["namespace"], spec["clusterIP"], spec["selector"]),
                         ("gg-ref", "None", {"app": "greengateway"}))
        self.assertEqual([(port["port"], port["targetPort"]) for port in headless["spec"]["ports"]], [(8080, "http")])
        self.assertEqual(job[0]["dns_sd_configs"], [{"names": [service_host(headless)], "type": "A", "port": "8080",
                                                      "refresh_interval": "15s"}])
        # Only operator-owned labels, as the shipped example: the mode is set, instance stays the address (D13).
        self.assertEqual(job[0]["relabel_configs"], [
            {"target_label": "deployment_mode", "replacement": "cluster"},
            {"action": "labelkeep", "regex": "__.*|job|instance|deployment_mode"}])
        example = (ROOT / "docs/deployment/alerts/prometheus.example.yml").read_text(encoding="utf-8")
        self.assertIn("regex: '__.*|job|instance|deployment_mode'", example)
        self.assertNotIn("targets.example.rules.yml", MONITORING_FILE.read_text(encoding="utf-8").split(
            "apiVersion:", 1)[1])

    def test_alertmanager_routes_only_the_synthetic_alert_to_qualification_reference(self):
        config = embedded_config("gg-ref-alertmanager", "alertmanager.yml")
        route = config["route"]
        self.assertEqual(route["receiver"], "discard")
        self.assertEqual(route["routes"], [{"matchers": [f'alertname="{q.DRILL_ALERT}"'],
                                            "receiver": "qualification-reference"}])
        receivers = {receiver["name"]: receiver for receiver in config["receivers"]}
        self.assertEqual(set(receivers), {"discard", "qualification-reference"})
        self.assertEqual(receivers["discard"], {"name": "discard"})
        hooks = receivers["qualification-reference"]["webhook_configs"]
        stub = self.objects[("Service", "gg-ref-alert-receiver")]
        self.assertEqual(hooks, [{"url": f"http://{service_host(stub)}:8080/alerts", "send_resolved": "false"}])
        self.assertEqual(importlib.import_module("qualification_reference").RECEIVER, "qualification-reference")
        # The stub answers 204 on /alerts and logs time, method, path and status, never a body.
        nginx = self.objects[("ConfigMap", "gg-ref-alert-receiver")]["data"]["receiver.conf"]
        self.assertIn("log_format stub '$time_iso8601 $request_method $uri $status';", nginx)
        self.assertIn("location = /alerts {\n      return 204;", nginx)
        self.assertNotIn("$request_body", nginx)
        self.assertTrue(importlib.import_module("qualification_reference").WEBHOOK_LINE.fullmatch(
            "2026-12-09T10:00:05+00:00 POST /alerts 204"))

    def test_the_scrape_rule_admits_only_prometheus_on_the_metrics_port(self):
        named = objects(reference_files())
        policy = named["NetworkPolicy"]["greengateway-metrics-scrape"]
        spec = policy["spec"]
        self.assertEqual((policy["metadata"]["namespace"], spec["podSelector"], spec["policyTypes"]),
                         ("gg-ref", {"matchLabels": {"app": "greengateway"}}, ["Ingress"]))
        self.assertEqual(policy["spec"]["ingress"], [{
            "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "gg-ref-monitoring"}},
                      "podSelector": {"matchLabels": {"app.kubernetes.io/name": "gg-ref-prometheus"}}}],
            "ports": [{"protocol": "TCP", "port": 8080}]}])
        prometheus = self.objects[("Deployment", "gg-ref-prometheus")]["spec"]["template"]["metadata"]["labels"]
        self.assertEqual(prometheus, {"app.kubernetes.io/name": "gg-ref-prometheus"})
        # The admin port stays closed to it: the rule names 8080 only, and the deploy checks see no change.
        results = q.workload_checks(named["Deployment"]["greengateway"], named["Service"],
                                    list(named["NetworkPolicy"].values()), named["ConfigMap"], container_name="gateway",
                                    expected_digest=q.image_digest(named["Deployment"]["greengateway"]["spec"][
                                        "template"]["spec"]["containers"][0]["image"])[1],
                                    repository=GATEWAY_REPOSITORY, data_service="greengateway",
                                    admin_exposure="cluster")
        self.assertEqual(statuses(results)["management_ingress_restricted"], "pass")
        # One allow and two denials, each with that allow as its control.
        cases = {case["name"]: case for case in json.loads(
            (REFERENCE_KIT / "netpol-cases.json").read_text(encoding="utf-8"))["cases"]}
        scrape = {name: case for name, case in cases.items() if name.startswith("metrics-")}
        self.assertEqual({name: (case["namespace"], case["labels"], case["expect"], case.get("control"))
                          for name, case in scrape.items()}, {
            "metrics-from-prometheus": ("gg-ref-monitoring", {"app.kubernetes.io/name": "gg-ref-prometheus"},
                                        "allow", None),
            "metrics-from-unlabelled-pod": ("gg-ref-monitoring", {}, "deny", "metrics-from-prometheus"),
            "metrics-label-wrong-namespace": ("gg-ref-deps", {"app.kubernetes.io/name": "gg-ref-prometheus"}, "deny",
                                              "metrics-from-prometheus")})
        self.assertEqual({(case["host"], case["port"]) for case in scrape.values()},
                         {("greengateway.gg-ref.svc.cluster.local", 8080)})
        # Without the new rule the allow would be refused: the case proves this policy, not another.
        model = ReferencePolicyModel(reference_documents(typed=False))
        self.assertTrue(model.connects(cases["metrics-from-prometheus"]))
        model.policies = [item for item in model.policies if item["metadata"]["name"] != "greengateway-metrics-scrape"]
        self.assertFalse(model.connects(cases["metrics-from-prometheus"]))

    def test_the_monitoring_namespace_denies_by_default_and_admits_only_the_alert_paths(self):
        # Added for the review of Part 3: gg-ref-monitoring denies every connection by default, as the scratch
        # namespaces do, and admits only the alert drill's paths. Bootstrap applies these policies, so they hold
        # before the NetworkPolicy drill places its probes there; the alert drill's own file holds none.
        named = objects([REFERENCE / "30-network-policies.yaml"])
        policies = {name: policy for name, policy in named["NetworkPolicy"].items()
                    if policy["metadata"]["namespace"] == "gg-ref-monitoring"}
        self.assertEqual(set(policies), {"default-deny", "cluster-dns", "gg-ref-prometheus", "gg-ref-alertmanager",
                                         "gg-ref-alert-receiver"})
        self.assertEqual(policies["default-deny"]["spec"], {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]})
        self.assertEqual([item for item in self.objects.values() if item["kind"] == "NetworkPolicy"], [])
        qr = importlib.import_module("qualification_reference")
        self.assertIn("30-network-policies.yaml", [name for _, files, _ in qr.BOOTSTRAP for name in files])
        self.assertFalse([rule for policy in policies.values() for rule in policy["spec"].get("ingress") or []
                          if any("ipBlock" in peer or "namespaceSelector" in peer for peer in rule["from"])])
        model = ReferencePolicyModel(reference_documents(typed=False))
        prometheus, alertmanager = ({"app.kubernetes.io/name": "gg-ref-prometheus"},
                                    {"app.kubernetes.io/name": "gg-ref-alertmanager"})
        stub, gateway = {"app.kubernetes.io/name": "gg-ref-alert-receiver"}, {"app": "greengateway"}
        data, postgres = "greengateway.gg-ref.svc.cluster.local", "gg-ref-postgres.gg-ref-deps.svc.cluster.local"
        manager = "gg-ref-alertmanager.gg-ref-monitoring.svc.cluster.local"
        receiver = "gg-ref-alert-receiver.gg-ref-monitoring.svc.cluster.local"

        def connects(namespace, labels, host, port):
            return model.connects({"name": f"{namespace}-{host}", "namespace": namespace, "labels": labels,
                                   "kind": "dns" if port is None else "tcp", "host": host, "port": port})
        for namespace, labels, host, port, allowed in (
                # The alert drill's paths, and the cluster DNS for every pod of the namespace.
                ("gg-ref-monitoring", prometheus, data, 8080, True),
                ("gg-ref-monitoring", prometheus, manager, 9093, True),
                ("gg-ref-monitoring", alertmanager, receiver, 8080, True),
                ("gg-ref-monitoring", {}, API_SERVER, None, True),
                ("gg-ref-monitoring", stub, API_SERVER, None, True),
                # Nothing else leaves the namespace or moves inside it.
                ("gg-ref-monitoring", prometheus, postgres, 5432, False),
                ("gg-ref-monitoring", prometheus, receiver, 8080, False),
                ("gg-ref-monitoring", prometheus, API_SERVER, 443, False),
                ("gg-ref-monitoring", alertmanager, data, 8080, False),
                ("gg-ref-monitoring", alertmanager, manager, 9093, False),
                ("gg-ref-monitoring", stub, manager, 9093, False),
                ("gg-ref-monitoring", stub, data, 8080, False),
                ("gg-ref-monitoring", {}, manager, 9093, False),
                ("gg-ref-monitoring", {}, receiver, 8080, False),
                # And nothing from outside reaches it, whatever its labels.
                ("gg-ref-deps", {}, manager, 9093, False),
                ("gg-ref-deps", prometheus, manager, 9093, False),
                ("gg-ref-deps", alertmanager, receiver, 8080, False),
                ("gg-ref", gateway, manager, 9093, False)):
            with self.subTest(source=(namespace, labels), target=(host, port)):
                self.assertEqual(connects(namespace, labels, host, port), allowed)
        # Prometheus has no Service: its port 9090 admits no pod either, only the runner's port-forward, which no
        # NetworkPolicy governs.
        for peer in (("gg-ref-deps", {}), ("gg-ref", gateway), ("gg-ref-monitoring", alertmanager)):
            self.assertFalse(model.admitted("Ingress", "gg-ref-monitoring", prometheus, peer, "9090"))
        # The NetworkPolicy drill proves the default deny with a Prometheus-labelled probe that cannot reach
        # PostgreSQL, which no policy guards: its control is the gateway's own allowed connection there.
        cases = {case["name"]: case for case in json.loads(
            (REFERENCE_KIT / "netpol-cases.json").read_text(encoding="utf-8"))["cases"]}
        case = cases["prometheus-to-postgres"]
        self.assertEqual((case["namespace"], case["labels"], case["host"], case["port"], case["expect"],
                          case["control"]), ("gg-ref-monitoring", prometheus, postgres, 5432, "deny",
                                             "egress-to-postgres"))
        self.assertFalse([policy for policy in model.policies if policy["metadata"]["namespace"] == "gg-ref-deps"])
        mine = [policy for policy in model.policies if policy["metadata"]["namespace"] == "gg-ref-monitoring"]
        model.policies = [policy for policy in model.policies if policy not in mine]
        self.assertTrue(model.connects(case))
        # And the scrape allow now proves the monitoring namespace's egress rule too: without it, it is refused.
        model.policies += [policy for policy in mine if policy["metadata"]["name"] != "gg-ref-prometheus"]
        self.assertFalse(model.connects(cases["metrics-from-prometheus"]))

    def test_the_monitoring_file_opens_no_gateway_pool(self):
        sizing = importlib.import_module("pool_sizing")
        results = {result["source"]: result for result in sizing.examples(ROOT)}
        source = "deploy/qualification-reference/40-monitoring.yaml"
        self.assertEqual(results[source], {"source": source, "status": "standalone", "uncounted": [
            "Deployment/gg-ref-prometheus", "Deployment/gg-ref-alertmanager", "Deployment/gg-ref-alert-receiver"]})
        self.assertNotIn(source, sizing.EXAMPLE_BUDGETS)
        # Bootstrap leaves it to the alert drill.
        qr = importlib.import_module("qualification_reference")
        self.assertNotIn(qr.MONITORING_FILE, [name for _, files, _ in qr.BOOTSTRAP for name in files])
        self.assertEqual(qr.MONITORING_DEPLOYMENTS, ("gg-ref-prometheus", "gg-ref-alertmanager",
                                                     "gg-ref-alert-receiver"))
        pool_doc = (ROOT / "docs/deployment/pool-sizing.md").read_text(encoding="utf-8")
        self.assertIn("40-monitoring.yaml", pool_doc)


class FakeEndpoint:
    """A loopback HTTP server: the far end of one fake port-forward. `handle(method, path, query, body)`
    answers (status, body bytes)."""

    def __init__(self, handle):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def answer(self, method):
                parsed = urllib.parse.urlsplit(self.path)
                length = int(self.headers.get("content-length") or 0)
                status, body = handle(method, parsed.path, urllib.parse.parse_qsl(parsed.query),
                                      self.rfile.read(length) if length else b"")
                self.send_response(status)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.answer("GET")

            def do_POST(self):
                self.answer("POST")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        # A short poll interval, so that shutting the server down takes no half second.
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FakeGateway:
    """The gateway Deployment as the audit-outage drill sees it: the AUDIT_DURABILITY its container or a
    ConfigMap sets, its two live pods, and each pod's audit counters, which the fake observer moves.
    `rolled_digests` maps a `kubectl set env` assignment to another digest that the first pod of its rollout runs.
    `readyz` maps such an assignment to what GET /readyz through NodePort 30080, the warm-up's request, answers after
    its rollout: those answers in order and then 200, or, for None, no connection ever again. Every answer given is
    kept in `readyz_answers`."""

    # More warm-up requests after one rollout than any test needs (one warm-up's 120 s bound, one request a second,
    # allows 121, and two observations follow a rollout): a warm-up that lost its bound fails here at once instead of
    # asking forever.
    WARM_UP_REQUEST_CAP = 300

    def __init__(self, env_durability=None, configmap_durability=None, rolled_digests=None, readyz=None):
        self.durability, self.configmap_durability = env_durability, configmap_durability
        self.generation, self.pods, self.settings = 0, {}, []
        self.rolled_digests = dict(rolled_digests or {})
        self.readyz_after, self.readyz_answers, self.pending, self.serving = dict(readyz or {}), [], [], True
        self.roll()

    @staticmethod
    def new_pod():
        """A pod's state when it starts: every counter at 0."""
        return {"restarts": 0, "refusals": dict.fromkeys(("admission", "store", "timeout"), 0),
                "dropped": dict.fromkeys(("closed", "full", "control_full", "disconnected", "sink_error", "sqlite",
                                          "postgres"), 0), "queue": []}

    def roll(self):
        """A rollout: two new pods, whose counters start at 0."""
        self.generation += 1
        self.pods = {f"greengateway-{self.generation}c9d7-{suffix}": self.new_pod() for suffix in ("ab3cd", "qw4rt")}
        self.asked = 0

    def replace_first(self):
        """The first pod in name order is replaced by a new one, whose name sorts after the other's."""
        gone = sorted(self.pods)[0]
        del self.pods[gone]
        self.pods[gone.rsplit("-", 1)[0] + "-zz9xy"] = self.new_pod()

    def set(self, assignment):
        self.settings.append(assignment)
        self.durability = None if assignment == "AUDIT_DURABILITY-" else assignment.split("=", 1)[1]
        self.roll()
        if assignment in self.rolled_digests:
            self.pods[sorted(self.pods)[0]]["digest"] = self.rolled_digests[assignment]
        after = self.readyz_after.get(assignment, ())
        self.serving, self.pending = after is not None, list(after or ())

    def answer(self):
        """What one GET of /readyz through NodePort 30080 gets: no connection while the gateway does not serve, else
        the answers pending after the last rollout or fault, in order, then 200. Raises after WARM_UP_REQUEST_CAP
        requests since the last rollout."""
        if self.asked >= self.WARM_UP_REQUEST_CAP:
            raise AssertionError(f"the warm-up sent more than {self.WARM_UP_REQUEST_CAP} requests: it lost its bound")
        self.asked += 1
        answer = "error:connection" if not self.serving else self.pending.pop(0) if self.pending else 200
        self.readyz_answers.append(answer)
        return answer

    def env(self):
        return [{"name": "ADMIN_LISTEN_ADDR", "value": "0.0.0.0:9090"}] + (
            [{"name": "AUDIT_DURABILITY", "value": self.durability}] if self.durability else [])

    def deployment(self):
        return {"metadata": {"name": "greengateway"}, "spec": {"template": {"spec": {"containers": [
            {"name": "gateway", "env": self.env(), "envFrom": [{"configMapRef": {"name": "greengateway-cluster"}},
                                                               {"configMapRef": {"name": "greengateway"}}]}]}}}}

    def configmap(self, name):
        data = {"STATE_BACKEND": "postgres"} if name == "greengateway-cluster" else {"LISTEN_ADDR": "0.0.0.0:8080"}
        if name == "greengateway" and self.configmap_durability:
            data["AUDIT_DURABILITY"] = self.configmap_durability
        return {"metadata": {"name": name}, "data": data}

    def pod_list(self):
        return {"items": [{"metadata": {"name": name}, "spec": {"containers": [{"name": "gateway", "env": self.env()}]},
                           "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
                                      "containerStatuses": [{"name": "gateway", "restartCount": pod["restarts"],
                                                             "imageID": f"{GATEWAY_REPOSITORY}@"
                                                                        f"{pod.get('digest', RELEASE)}"}]}}
                          for name, pod in sorted(self.pods.items())]}

    def metrics(self, name):
        pod = self.pods.get(name)
        if pod is None:
            return None
        depth = pod["queue"].pop(0) if pod["queue"] else 0
        lines = ["# HELP greengateway_audit_durability_refusals_total Requests refused.",
                 "# TYPE greengateway_audit_durability_refusals_total counter"]
        lines += [f'greengateway_audit_durability_refusals_total{{reason="{reason}"}} {count}'
                  for reason, count in pod["refusals"].items()]
        lines += ["# TYPE audit_events_dropped_total counter"]
        lines += [f'audit_events_dropped_total{{reason="{reason}"}} {count}'
                  for reason, count in pod["dropped"].items()]
        lines += ["# TYPE greengateway_audit_queue_depth gauge", f"greengateway_audit_queue_depth {depth}",
                  "greengateway_audit_queue_capacity 8192", 'greengateway_http_requests_total{status="200"} 412']
        return "\n".join(lines) + "\n"


class MonitoringFakePostgres(FakePostgres):
    """FakePostgres with the runtime role's INSERT privilege on the audit table, which the audit-only fault
    revokes and grants; `revoke_failures` REVOKEs and `grant_failures` GRANTs take no effect."""

    def __init__(self, grant_failures=0, revoke_failures=0, **knobs):
        super().__init__(**knobs)
        self.insert_granted, self.grant_failures, self.privilege_calls = True, grant_failures, []
        self.revoke_failures = revoke_failures

    def psql(self, pod, sql, stdin, qr):
        if sql not in (qr.PRIVILEGE_SQL, qr.REVOKE_SQL, qr.GRANT_SQL):
            return super().psql(pod, sql, stdin, qr)
        if self.replicas.get(pod.rsplit("-", 1)[0]) != 1:
            return 1, ""
        self.privilege_calls.append((pod, sql))
        if sql == qr.REVOKE_SQL:
            if self.revoke_failures:
                self.revoke_failures -= 1
            else:
                self.insert_granted = False
        elif sql == qr.GRANT_SQL:
            if self.grant_failures:
                self.grant_failures -= 1
            else:
                self.insert_granted = True
        return 0, (("t" if self.insert_granted else "f") + "\n") if sql == qr.PRIVILEGE_SQL else ""


PROMETHEUS_STATE = {"health": {}, "missing_groups": (), "targets_up": 2, "alertmanagers": 1}


class MonitoringFakeTools(FakeTools):
    """FakeTools with Part 3's cluster: the gateway's durability setting and audit counters; Prometheus's and
    Alertmanager's HTTP APIs and every gateway pod's /metrics behind port-forwards (loopback servers); the
    webhook stub's log; the reference gateway's /readyz through NodePort 30080, which the audit-outage drill's
    warm-ups ask (kept as calls, ["GET", url]); and the audit-outage observer, which runs the driver's own fault
    command in process, with the drill token in its environment as observe would hand it over.

    Knobs: `prometheus` (rule health, missing groups, scraped targets, Alertmanagers), `route` (the receiver
    Alertmanager gives the synthetic alert), `alertmanager_unready` (its first /-/ready answers that are
    503), `webhook` (whether the stub logs it), `stale_webhook` (the stub's log also holds a notification from
    two minutes before), `outage` ({observation: {"restart": True, "replace": True, "verdict": "failed",
    "queue": [n, ...], "readyz": [answer, ...]}}: "verdict" "aborted" aborts on the baseline, running no fault
    command; "readyz" is what /readyz answers first after that observation's fault, as after a primary scale-back)
    and `scale_up_failures` (scale --replicas=1 calls that fail).
    """

    def __init__(self, *, gateway=None, postgres=None, prometheus=None, route="qualification-reference", webhook=True,
                 stale_webhook=False, outage=None, scale_up_failures=0, alertmanager_unready=0, **knobs):
        super().__init__(postgres=postgres or MonitoringFakePostgres(), **knobs)
        self.gateway = gateway or FakeGateway()
        self.prometheus = dict(PROMETHEUS_STATE, **(prometheus or {}))
        self.route, self.webhook, self.outage = route, webhook, outage or {}
        self.stale_webhook = stale_webhook
        self.scale_up_failures = scale_up_failures
        # How many of Alertmanager's first /-/ready answers are 503.
        self.alertmanager_unready, self.alertmanager_ready_reads = alertmanager_unready, 0
        self.alerts, self.forwards, self.endpoints, self.fault_outputs = [], [], {}, {}

    def close(self):
        for endpoint in self.endpoints.values():
            endpoint.close()

    def http_status(self, url, timeout):
        """The audit-outage drill's warm-up: one anonymous GET of the reference gateway's /readyz through NodePort
        30080. Any other GET is FakeTools' (the upgrade drill's)."""
        if url != "http://127.0.0.1:30080/readyz":
            return super().http_status(url, timeout)
        self.calls.append(types.SimpleNamespace(command=["GET", url], stdin=None, env=None, session=False,
                                                fault=self.in_fault))
        if timeout != 5.0:
            raise AssertionError(f"unexpected GET {url} with a {timeout} s timeout")
        return self.gateway.answer()

    # -- port-forwards ---------------------------------------------------------------------------------

    def forward(self, command):
        command = [str(part) for part in command]
        self.assert_context(command)
        self.calls.append(types.SimpleNamespace(command=command, stdin=None, env=None, session=False,
                                                fault=self.in_fault))
        target = command[command.index("port-forward") + 1]
        if target not in self.endpoints:
            self.endpoints[target] = FakeEndpoint(lambda *request: self.serve(target, *request))
        forward = types.SimpleNamespace(port=self.endpoints[target].port, target=target, closed=False,
                                        namespace=option(command, "--namespace"),
                                        spec=command[command.index("port-forward") + 2:])
        forward.close = lambda: setattr(forward, "closed", True)
        self.forwards.append(forward)
        return forward

    def serve(self, target, method, path, query, body):
        if target.startswith("pod/"):
            text = self.gateway.metrics(target[4:]) if path == "/metrics" else None
            return (200, text.encode()) if text is not None else (404, b"")
        if target == "deployment/gg-ref-prometheus":
            return self.prometheus_api(path)
        if target == "service/gg-ref-alertmanager":
            return self.alertmanager_api(method, path, query, body)
        return 404, b""

    def prometheus_api(self, path):
        state, groups = self.prometheus, shipped_rule_groups()
        if path == "/api/v1/status/buildinfo":
            data = {"version": "3.14.0", "revision": "x"}
        elif path == "/api/v1/rules":
            data = {"groups": [{"name": name, "file": "/etc/prometheus/rules/greengateway.rules.yml", "rules": [
                {"name": alert, "type": "alerting", "health": state["health"].get(alert, "ok")} for alert in alerts]}
                for name, alerts in groups.items() if name not in state["missing_groups"]]}
        elif path == "/api/v1/targets":
            data = {"activeTargets": [{"labels": {"job": "greengateway", "instance": f"10.244.0.{index}:8080",
                                                  "deployment_mode": "cluster"},
                                       "health": "up" if index < state["targets_up"] else "down"}
                                      for index in range(2)], "droppedTargets": []}
        elif path == "/api/v1/alertmanagers":
            data = {"activeAlertmanagers": [{"url": "http://10.96.0.20:9093/api/v2/alerts"}] * state["alertmanagers"]}
        elif path == "/api/v1/alerts":
            data = {"alerts": [{"labels": {"alertname": "GreenGatewayExpectedTargetsMissing"}, "state": "firing"},
                               {"labels": {"alertname": "GreenGatewayMonitoringConfigurationInvalid",
                                           "instance": "10.244.0.7:8080"}, "state": "pending"},
                               {"labels": {"alertname": "GreenGatewayMonitoringConfigurationInvalid",
                                           "instance": "10.244.0.8:8080"}, "state": "pending"}]}
        else:
            return 404, b""
        return 200, json.dumps({"status": "success", "data": data}).encode()

    def alertmanager_api(self, method, path, query, body):
        if path == "/-/ready":
            self.alertmanager_ready_reads += 1
            return (200, b"OK") if self.alertmanager_ready_reads > self.alertmanager_unready else (503, b"")
        if path != "/api/v2/alerts":
            return 404, b""
        if method == "POST":
            for alert in json.loads(body):
                receiver = self.route if alert["labels"].get("alertname") == q.DRILL_ALERT else "discard"
                self.alerts.append(dict(alert, status={"state": "active", "silencedBy": [], "inhibitedBy": []},
                                        receivers=[{"name": receiver}], posted=q.utc_now()))
            return 200, b""
        matchers = [re.fullmatch(r'([^=]+)="(.*)"', value).groups() for key, value in query if key == "filter"]
        found = [{key: value for key, value in alert.items() if key != "posted"} for alert in self.alerts
                 if all(alert["labels"].get(key) == value for key, value in matchers)]
        return 200, json.dumps(found).encode()

    def webhook_log(self):
        lines = ["2026-12-09T09:00:00+00:00 GET /ready 200"]
        if self.stale_webhook:
            # A notification logged before the alert was sent: an earlier one, never this alert's.
            lines.append(f"{(q.utc_now() - q.timedelta(seconds=120)).replace(microsecond=0).isoformat()} "
                         "POST /alerts 204")
        if self.webhook:
            for alert in self.alerts:
                if alert["receivers"] == [{"name": "qualification-reference"}]:
                    at = (alert["posted"] + q.timedelta(seconds=1)).replace(microsecond=0)
                    lines.append(f"{at.isoformat()} POST /alerts 204")
        return "".join(line + "\n" for line in lines)

    # -- kubectl and the kit -----------------------------------------------------------------------------

    def kubectl(self, command, stdin=None):
        self.assert_context(command)
        arguments = command[command.index("--context") + 2:]
        if "--namespace" in arguments:
            index = arguments.index("--namespace")
            arguments = arguments[:index] + arguments[index + 2:]
        if arguments[:3] == ["get", "deployment", "greengateway"]:
            return self.done(json.dumps(self.gateway.deployment()))
        if arguments[:2] == ["get", "configmap"]:
            return self.done(json.dumps(self.gateway.configmap(arguments[2])))
        if arguments[:3] == ["set", "env", "deployment/greengateway"]:
            self.gateway.set(arguments[-1])
            return self.done()
        if arguments[:2] == ["get", "pods"] and option(arguments, "-l") == "app=greengateway":
            return self.done(json.dumps(self.gateway.pod_list()))
        if arguments[:2] == ["logs", "deployment/gg-ref-alert-receiver"]:
            return self.done(self.webhook_log())
        if arguments[0] == "scale" and arguments[2] == "--replicas=1" and self.scale_up_failures:
            self.scale_up_failures -= 1
            return self.done(code=1, stderr="error: the scale was refused\n")
        return super().kubectl(command, stdin)

    def script(self, name, arguments, env):
        if name == "qualification.py" and arguments[0] == "alert":
            # The kit's alert command, for real, in the environment the driver gave it.
            with mock.patch.dict(os.environ, dict(env, **NO_PROXY), clear=True):
                code, output = captured(q.main, list(arguments))
            return types.SimpleNamespace(returncode=code, stdout=output, stderr="")
        if name == "qualification.py" and arguments[0] == "observe" and \
                option(arguments, "--drill").startswith("audit-outage-"):
            return self.observe_outage(arguments, env)
        return super().script(name, arguments, env)

    def observe_outage(self, arguments, env):
        """The kit's observer around one audit-outage fault: 40 probes one second apart, the fault command run
        in process between the 20th and the 21st, and what each fault does in each mode. A primary outage
        times out probes 21 to 30 in either mode and drops post-decision events; under required an
        audit-only fault refuses probes 21 to 30 with 503 (reason store); under best_effort it serves them,
        and their audit rows are lost."""
        drill, run_id = option(arguments, "--drill"), option(arguments, "--run-id")
        directory = Path(option(arguments, "--output-dir"))
        directory.mkdir(parents=True, exist_ok=True)
        knobs = self.outage.get(drill, {})
        self.tokens[drill] = env.get("GREENGATEWAY_BEARER_TOKEN")
        fault = arguments[arguments.index("--") + 1:]
        if fault[:3] != [sys.executable, str(ROOT / "scripts" / "qualification_reference.py"), "fault"]:
            raise AssertionError("the fault command is the driver's own fault sub-command")
        if knobs.get("verdict") == "aborted":
            return self.aborted(directory, run_id, drill, "command", int(option(arguments, "--replicas")), None)
        self.in_fault = True
        try:
            with mock.patch.dict(os.environ, {"GREENGATEWAY_BEARER_TOKEN": self.tokens[drill]}):
                code, self.fault_outputs[drill] = captured(importlib.import_module("qualification_reference").main,
                                                           fault[2:], runner=self)
        finally:
            self.in_fault = False
        primary, required = drill.endswith("-primary"), self.gateway.durability is None
        start = q.utc_now() - q.timedelta(seconds=90)
        fault_at = start + q.timedelta(seconds=20.5)
        markers, lost = [], set()
        for seq in range(1, 41):
            sent, during = start + q.timedelta(seconds=seq), 21 <= seq <= 30
            status, error = (None, "timeout") if during and primary else (503, None) if during and required \
                else (200, None)
            if during and not primary and not required:
                lost.add(seq)
            markers.append({"seq": seq, "sent_at": q.iso(sent), "acknowledged_at": q.iso(sent + q.timedelta(
                milliseconds=40)), "status": status, "error": error, "ok": status == 200})
        for pod in self.gateway.pods.values():
            if primary:
                pod["dropped"]["postgres"] += 7
            elif required:
                pod["refusals"]["store"] += 5
                pod["dropped"]["postgres"] += 6
            else:
                pod["dropped"]["postgres"] += 5
            pod["queue"] = list(knobs.get("queue", []))
        if knobs.get("restart"):
            first = self.gateway.pods[sorted(self.gateway.pods)[0]]
            first.update(restarts=1, refusals=dict.fromkeys(first["refusals"], 0),
                         dropped=dict.fromkeys(first["dropped"], 0))
        if knobs.get("replace"):
            self.gateway.replace_first()
        # What /readyz answers first once the fault is undone, as while the replicas reconnect after a primary
        # scale-back; the observer, which saw the recovery, has ended by then.
        self.gateway.pending = list(knobs.get("readyz", ()))
        disrupted = primary or required
        passed = code == 0 and knobs.get("verdict", "passed") == "passed"
        record = {"schema_version": 1, "kind": "greengateway-qualification-observation", "run_id": run_id,
                  "drill": drill, "mode": "command", "fault_at": q.iso(fault_at), "fault_command_exit": code,
                  "fault_command_seconds": 10.0,
                  "recovered_at": q.iso(start + q.timedelta(seconds=31) if disrupted else fault_at),
                  "detection_seconds": 0.5 if disrupted else None, "rto_seconds": 10.5 if disrupted else 0.0,
                  "longest_traffic_outage_seconds": 10.0 if disrupted else 0.0, "markers": markers,
                  "verdict": "passed" if passed else "failed",
                  "reasons": [] if passed else ["the fault command did not exit 0"] if code else ["chosen"]}
        (directory / f"observe-{drill}.json").write_text(json.dumps(record), encoding="utf-8")
        (directory / "audit-markers.sql").write_text(q.audit_marker_sql(run_id), encoding="utf-8")
        self.postgres.markers, self.postgres.marker_run_id, self.postgres.lost = markers, run_id, lost
        return self.done(self.fault_outputs[drill] + f"observation {record['verdict']}\n", code=0 if passed else 1)


class MonitoringHarness(DriverHarness):
    """DriverHarness for the Part 3 drills. Their polls and each fault's planned duration run on FakeTools' clock,
    which moves only when the driver sleeps, so they take no time and a wait that never ends reaches its bound at
    once; `held` keeps each fault's planned duration. It holds no tests of its own."""

    def setUp(self):
        super().setUp()
        self.held = []
        hold = self.qr.Fault.hold

        def held(fault, seconds):
            self.held.append(seconds)
            hold(fault, seconds)
        self.enterContext(mock.patch.object(self.qr.Fault, "hold", held))

    def tools(self, **knobs):
        tools = MonitoringFakeTools(**knobs)
        self.addCleanup(tools.close)
        return tools

    @staticmethod
    def kit_calls(tools, command):
        return [call for call in tools.calls if call.command[0] == sys.executable and len(call.command) > 2
                and Path(call.command[1]).name == "qualification.py" and call.command[2] == command]


class ReferenceAlertDrillTests(MonitoringHarness):
    """The alert drill of the reference run (#389 Part 3, box 3) against MonitoringFakeTools."""

    def test_the_alert_drill_posts_one_synthetic_alert_and_reads_the_webhook_stub(self):
        tools = self.tools()
        code, output = self.run_driver(tools, "release", "bootstrap", "alert")
        self.assertEqual(code, 0, output)
        drill = self.record("alert.json")
        self.assertEqual([step["step"] for step in drill["steps"]],
                         ["rules", "monitoring", "prometheus", "synthetic-alert", "webhook", "real-rules"])
        for step in drill["steps"]:
            self.assertIn(f"reference alert: {step['step']}: ", output)
        # The rules are the shipped file, as it is, in the ConfigMap Prometheus mounts.
        created = [document for document in tools.created
                   if document["items"][0]["metadata"]["name"] == self.qr.RULES_CONFIGMAP]
        self.assertEqual(len(created), 1)
        rules = created[0]["items"][0]
        self.assertEqual((rules["kind"], rules["metadata"]["namespace"]), ("ConfigMap", "gg-ref-monitoring"))
        self.assertEqual(rules["data"], {"greengateway.rules.yml": SHIPPED_RULES.read_text(encoding="utf-8")})
        self.assertEqual(drill["rules_sha256"], hashlib.sha256(SHIPPED_RULES.read_bytes()).hexdigest())
        # Bootstrap did not apply the monitoring file; the drill did, then waited for its three Deployments.
        applied = [name for name, _ in tools.applied]
        self.assertEqual(applied.count("40-monitoring.yaml"), 1)
        self.assertEqual(applied[-1], "40-monitoring.yaml")
        rollouts = [joined(call) for call in tools.calls if "rollout" in call.command
                    and "gg-ref-monitoring" in call.command]
        self.assertEqual(len(rollouts), 3)
        # One synthetic alert, posted by the kit through a port-forward to the Alertmanager Service.
        alerts = self.kit_calls(tools, "alert")
        self.assertEqual(len(alerts), 1)
        command, env = alerts[0].command, alerts[0].env
        for flag, value in (("--severity", "critical"), ("--owner", "gateway-operations"),
                            ("--expect-receiver", "qualification-reference"), ("--hold-minutes", "10"),
                            ("--timeout-seconds", "120"), ("--run-id", drill["run_id"]),
                            ("--output-dir", str(self.records / "alert"))):
            self.assertEqual(option(command, flag), value, flag)
        self.assertIn("--synthetic", command)
        manager = next(forward for forward in tools.forwards if forward.target == "service/gg-ref-alertmanager")
        self.assertEqual(option(command, "--alertmanager-url"), f"http://127.0.0.1:{manager.port}")
        self.assertEqual((manager.namespace, manager.spec), ("gg-ref-monitoring", [":9093", "--address", "127.0.0.1"]))
        for name in ("ALERTMANAGER_BEARER_TOKEN", "ALERTMANAGER_URL", "GREENGATEWAY_BEARER_TOKEN"):
            self.assertNotIn(name, env)
        self.assertEqual([alert["labels"]["alertname"] for alert in tools.alerts], [q.DRILL_ALERT])
        self.assertTrue(all(forward.closed for forward in tools.forwards))
        self.assertTrue(all(forward.target in ("deployment/gg-ref-prometheus", "service/gg-ref-alertmanager")
                            for forward in tools.forwards))
        # The kit's record says routed, to qualification-reference; the stub logged the notification.
        kit = self.record("alert/alert.json")
        self.assertEqual((kit["verdict"], kit["alert"]["receivers"]), ("routed", ["qualification-reference"]))
        self.assertEqual((drill["verdict"], drill["alert_receivers"], drill["webhook_notifications"]),
                         ("passed", ["qualification-reference"], 1))
        self.assertLessEqual(drill["webhook_after_seconds"], 2)
        self.assertEqual(drill["prometheus"], {"version": "3.14.0", "groups_missing": [], "rules_missing": [],
                                               "rules_in_error": [], "rules_not_evaluated": [],
                                               "alert_rules": sum(map(len, shipped_rule_groups().values())),
                                               "targets_up": 2, "targets": 2, "alertmanagers": 1})
        self.assertEqual(drill["shipped_rules_active"], [
            {"alert": "GreenGatewayExpectedTargetsMissing", "state": "firing"},
            {"alert": "GreenGatewayMonitoringConfigurationInvalid", "state": "pending"}])
        for said in (f"Prometheus 3.14.0 loaded the 2 shipped rule groups ({drill['prometheus']['alert_rules']} alert "
                     "rules, all evaluated ok), sends to 1 Alertmanager, and scrapes 2 of 2 gateway replicas",
                     "Alertmanager routed the synthetic GreenGatewayQualificationDrill alert to "
                     "qualification-reference",
                     "the qualification-reference webhook stub logged 1 notification",
                     "(routed to discard, never delivered): GreenGatewayExpectedTargetsMissing (firing), "
                     "GreenGatewayMonitoringConfigurationInvalid (pending)",
                     "reference alert: passed; GreenGatewayQualificationDrill routed to qualification-reference"):
            self.assertIn(said, output)
        self.assertNotIn("10.244.0.", output)

    def test_the_alert_drill_fails_on_rules_routing_or_webhook_but_only_records_the_scrape(self):
        def run(name, **knobs):
            # FakeTools' clock reaches the driver's own bounds at once. Prometheus's alone is cut to one read here:
            # each read is four requests to a loopback server.
            records = self.directory / name
            with mock.patch.multiple(self.qr, PROMETHEUS_SECONDS=0):
                code, output = self.run_driver(self.tools(**knobs), "release", "bootstrap", "alert", records=records)
            return code, output, self.record("alert.json", records), self.evidence(records)["drills"]["alert_delivery"]
        # Scraping one replica is a fact, not a failure: routing does not depend on it.
        code, output, drill, evidence = run("one-target", prometheus={"targets_up": 1})
        self.assertEqual((code, drill["verdict"]), (0, "passed"), output)
        self.assertIn("scrapes 1 of 2 gateway replicas (recorded, not judged", output)
        self.assertEqual(evidence["status"], "waived")
        # An Alertmanager that needs a moment behind its new port-forward is asked again before the kit posts.
        code, output, drill, evidence = run("slow-forward", alertmanager_unready=2)
        self.assertEqual((code, drill["verdict"], evidence["status"]), (0, "passed", "waived"), output)
        failing = {
            "rule-in-error": ({"prometheus": {"health": {"GreenGatewayAuditLoss": "err"}}}, "prometheus",
                              "shipped rules in error: GreenGatewayAuditLoss"),
            "group-missing": ({"prometheus": {"missing_groups": ("greengateway-authority-events-v1",)}}, "prometheus",
                              "did not load the shipped rule groups greengateway-authority-events-v1"),
            "no-alertmanager": ({"prometheus": {"alertmanagers": 0}}, "prometheus",
                                "Prometheus discovered no Alertmanager"),
            "wrong-route": ({"route": "discard"}, "synthetic-alert",
                            "the alert did not route to qualification-reference"),
            "no-webhook": ({"webhook": False}, "webhook", "the qualification-reference webhook stub logged no "
                                                          "notification"),
            "alertmanager-unready": ({"alertmanager_unready": 10}, "synthetic-alert",
                                     "GET /-/ready answered HTTP 503"),
        }
        for name, (knobs, step, reason) in failing.items():
            with self.subTest(case=name):
                code, output, drill, evidence = run(name, **knobs)
                self.assertEqual(code, 1, output)
                self.assertEqual([s["step"] for s in drill["steps"] if s["status"] == "failed"], [step])
                self.assertIn(reason, drill["reasons"][0])
                self.assertIn(f"reference alert: failed at step {step}: ", output)
                if step == "webhook":
                    # A wait that never ends fails at the driver's own bound, by the runner's clock.
                    self.assertIn(f"within {self.qr.WEBHOOK_SECONDS} s of the alert", drill["reasons"][0])
                # A failed routing proof is failed, never waived; the notes claim only what passed.
                self.assertEqual(evidence["status"], "failed")
                self.assertEqual(evidence["measured"]["alert"], q.DRILL_ALERT)
                self.assertNotIn("logged the notification", evidence["notes"])
                if step != "webhook":
                    self.assertNotIn("routed the synthetic", evidence["notes"])

    def test_a_webhook_notification_logged_before_the_alert_does_not_count(self):
        # Added for the review of Part 3: only a notification the stub logged at or after the alert was sent counts.
        tools = self.tools(stale_webhook=True, webhook=False)
        code, output = self.run_driver(tools, "release", "bootstrap", "alert")
        self.assertEqual(code, 1, output)
        drill = self.record("alert.json")
        self.assertEqual([s["step"] for s in drill["steps"] if s["status"] == "failed"], ["webhook"])
        self.assertIn(f"logged no notification within {self.qr.WEBHOOK_SECONDS} s of the alert", drill["reasons"][0])
        self.assertEqual(self.evidence()["drills"]["alert_delivery"]["status"], "failed")
        # Beside this alert's own notification, the earlier one is not counted.
        records = self.directory / "both"
        code, output = self.run_driver(self.tools(stale_webhook=True), "release", "bootstrap", "alert", records=records)
        self.assertEqual(code, 0, output)
        self.assertEqual(self.record("alert.json", records)["webhook_notifications"], 1)

    def test_the_port_forward_helper_reads_the_port_and_drains_kubectl_output(self):
        lines = (["Forwarding from 127.0.0.1:41234 -> 9090\n", "Forwarding from [::1]:41234 -> 9090\n"]
                 + ["Handling connection for 41234\n"] * 5000)
        read = []

        class Process:
            made = []

            def __init__(self, command, **options):
                self.command, self.options, self.terminated = command, options, False
                self.stdout = (read.append(line) or line for line in self.output)
                Process.made.append(self)

            def poll(self):
                return None if not self.terminated else 0

            def terminate(self):
                self.terminated = True

            def wait(self, timeout=None):
                return 0
        Process.output = lines
        command = ["kubectl", "--context", "kind-gg-ref", "--namespace", "gg-ref-monitoring", "port-forward",
                   "deployment/gg-ref-prometheus", ":9090", "--address", "127.0.0.1"]
        with mock.patch.object(self.qr.subprocess, "Popen", Process):
            forward = self.qr.Runner().forward(command)
            self.assertEqual(forward.port, 41234)
            deadline = time.monotonic() + 5
            while len(read) < len(lines) and time.monotonic() < deadline:
                time.sleep(0.01)
            # kubectl's output is read to its end while the forward lives, so its pipe never fills.
            self.assertEqual(len(read), len(lines))
            forward.close()
        made = Process.made[-1]
        self.assertTrue(made.terminated)
        self.assertEqual(made.command, command)
        self.assertEqual(made.options["stdin"], subprocess.DEVNULL)
        # A forward that never reports its port is stopped, and the step fails naming only the target.
        Process.output = ["error: unable to forward port\n"]
        with mock.patch.object(self.qr.subprocess, "Popen", Process):
            with self.assertRaisesRegex(self.qr.StepFailed, "^kubectl port-forward to deployment/gg-ref-prometheus "
                                                            "reported no local port within 0.2 s$"):
                self.qr.Forward(command, seconds=0.2)
        self.assertTrue(Process.made[-1].terminated)
        # The driver reads through the forward with no proxy, whatever the environment says.
        endpoint = FakeEndpoint(lambda method, path, query, body: (200, b"ok") if path == "/metrics" else (404, b""))
        self.addCleanup(endpoint.close)
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://192.0.2.1:9", "http_proxy": "http://192.0.2.1:9",
                                          "NO_PROXY": "", "no_proxy": ""}):
            self.assertEqual(self.qr.local_get(endpoint.port, "/metrics"), "ok")
            with self.assertRaisesRegex(self.qr.StepFailed, "^GET /other answered HTTP 404$"):
                self.qr.local_get(endpoint.port, "/other?x=1")


class ReferenceAuditOutageTests(MonitoringHarness):
    """The audit-outage drill of the reference run (#389 Part 3, box 5) and its fault command."""

    def run_fault(self, tools, *arguments):
        return captured(self.qr.main, ["fault", "--context", "kind-gg-ref", "--kubectl", "kubectl", *arguments],
                        runner=tools)

    def observations(self, tools):
        return [call for call in self.kit_calls(tools, "observe")]

    def test_the_outage_drill_runs_once_per_durability_mode_with_a_fault_command(self):
        tools = self.tools()
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 0, output)
        drill = self.record("audit-outage.json")
        observes = self.observations(tools)
        self.assertEqual([option(call.command, "--drill") for call in observes], list(OUTAGE_OBSERVATIONS))
        run_ids = [option(call.command, "--run-id") for call in observes]
        self.assertEqual(run_ids, [drill["run_id"] + suffix for suffix in ("-rq-pri", "-rq-aud", "-be-pri", "-be-aud")])
        self.assertEqual(len(set(run_ids)), 4)
        for call in observes:
            name = option(call.command, "--drill")
            command, fault = call.command[:call.command.index("--")], call.command[call.command.index("--") + 1:]
            with self.subTest(observation=name):
                self.assertIs(call.session, True)
                self.assertEqual("--expect-disruption" in command, name != "audit-outage-best-effort-audit-only")
                for flag, value in (("--url", "http://127.0.0.1:30080/reference/probe"), ("--replicas", "2"),
                                    ("--expect-digest", RELEASE), ("--baseline-seconds", "60"),
                                    ("--stable-seconds", "60"), ("--namespace", "gg-ref"),
                                    ("--timeout-seconds", "600" if name.endswith("-primary") else "300"),
                                    ("--output-dir", str(self.records / "audit-outage" /
                                                         name.replace("audit-outage-", "")))):
                    self.assertEqual(option(command, flag), value, flag)
                self.assertEqual(fault[:3], [sys.executable, str(ROOT / "scripts" / "qualification_reference.py"),
                                             "fault"])
                self.assertEqual((option(fault, "--context"), option(fault, "--seconds")), ("kind-gg-ref", "300"))
                if name.endswith("-primary"):
                    self.assertEqual(fault[7:9], ["primary-outage", "--statefulset"])
                    self.assertEqual(option(fault, "--statefulset"), "gg-ref-postgres-primary")
                else:
                    self.assertEqual(fault[7:9], ["audit-only", "--pod"])
                    self.assertEqual(option(fault, "--pod"), "gg-ref-postgres-primary-0")
                # Each observation has its own token, only in the observer's environment.
                self.assertEqual(call.env["GREENGATEWAY_BEARER_TOKEN"], tools.tokens[name])
        self.assertEqual(len(set(tools.tokens[name] for name in OUTAGE_OBSERVATIONS)), 4)
        for call in tools.calls:
            if call.fault:
                self.assertIsInstance(call.env, dict)
                self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", call.env)
        # required first, then best_effort, then the committed default again: the mode is set between the
        # second and third observation, and removed after the fourth.
        self.assertEqual(tools.gateway.settings, ["AUDIT_DURABILITY=best_effort", "AUDIT_DURABILITY-"])
        sets = [i for i, call in enumerate(tools.calls) if call.command[-1].startswith("AUDIT_DURABILITY")]
        observe_at = [tools.calls.index(call) for call in observes]
        self.assertTrue(observe_at[1] < sets[0] < observe_at[2] and observe_at[3] < sets[1])
        self.assertEqual(tools.gateway.durability, None)
        # Each fault ran and was undone: the primary scaled to 0 and back, INSERT revoked and granted back.
        self.assertEqual(tools.postgres.replicas, {"gg-ref-postgres-primary": 1, "gg-ref-postgres-standby": 1})
        self.assertIs(tools.postgres.insert_granted, True)
        self.assertEqual(sum("--replicas=0" in call.command for call in tools.calls), 2)
        self.assertEqual([sql for _, sql in tools.postgres.privilege_calls].count(self.qr.REVOKE_SQL), 2)
        self.assertEqual(self.held, [300] * 4)
        for name in OUTAGE_OBSERVATIONS:
            fault_output = tools.fault_outputs[name]
            self.assertIn("reference fault: passed", fault_output)
            self.assertIn("reference fault: scale-up: scaled statefulset/gg-ref-postgres-primary back to 1 replica"
                          if name.endswith("-primary") else "reference fault: grant: granted INSERT on "
                          "greengateway.audit_events back to the runtime role greengateway", fault_output)
        # The record and the job log.
        self.assertEqual(drill["verdict"], "passed")
        self.assertEqual([(entry["mode"], entry["fault"]) for entry in drill["observations"]],
                         [("required", "primary"), ("required", "audit-only"), ("best_effort", "primary"),
                          ("best_effort", "audit-only")])
        self.assertIs(drill["durability_restored"], True)
        for step in ("durability-default", "set-best-effort", "restore-default", "required primary: observe",
                     "best-effort audit-only: reconcile"):
            self.assertIn(f"reference audit-outage: {step}: ", output)
        self.assertIn("reference audit-outage: passed; counts of 4 of 4 observations recorded for the owner's box-5 "
                      "decision; nothing decided", output)
        self.assertEqual(q.secret_findings(drill), [])

    def test_the_current_primary_is_found_through_the_primary_service_selector(self):
        run = self.qr.Run(self.qr.build_parser().parse_args(self.arguments()), self.tools(), self.records,
                          self.directory)
        self.assertEqual(quietly(run.outage_primary), ("gg-ref-postgres-primary", "gg-ref-postgres-primary-0"))
        # After db-failover the Service selects the promoted standby, whatever the StatefulSets are named.
        promoted = MonitoringFakePostgres(serving="standby")
        promoted.scale("gg-ref-postgres-primary", 0)
        tools = self.tools(postgres=promoted)
        run = self.qr.Run(self.qr.build_parser().parse_args(self.arguments()), tools, self.records, self.directory)
        self.assertEqual(quietly(run.outage_primary), ("gg-ref-postgres-standby", "gg-ref-postgres-standby-0"))
        code, output = self.run_fault(tools, "primary-outage", "--statefulset", "gg-ref-postgres-standby",
                                      "--seconds", "300")
        self.assertEqual(code, 0, output)
        self.assertEqual(promoted.replicas, {"gg-ref-postgres-primary": 0, "gg-ref-postgres-standby": 1})
        # None selected, two selected, or a primary in recovery: refused.
        for change, message in ((lambda p: p.scale("gg-ref-postgres-primary", 0), "selects 0 PostgreSQL"),
                                (lambda p: p.selector.pop("postgres-instance"), "selects 2 PostgreSQL"),
                                (lambda p: p.in_recovery.update({"gg-ref-postgres-primary": True}), "is in recovery")):
            with self.subTest(message=message):
                postgres = MonitoringFakePostgres()
                change(postgres)
                run = self.qr.Run(self.qr.build_parser().parse_args(self.arguments()), self.tools(postgres=postgres),
                                  self.records, self.directory)
                with self.assertRaisesRegex(self.qr.StepFailed, message):
                    quietly(run.outage_primary)
        # The fault command refuses a StatefulSet or a pod the Service does not select, changing nothing.
        for arguments in (("primary-outage", "--statefulset", "gg-ref-postgres-standby", "--seconds", "300"),
                          ("audit-only", "--pod", "gg-ref-postgres-standby-0", "--seconds", "300")):
            with self.subTest(arguments=arguments):
                tools = self.tools()
                code, output = self.run_fault(tools, *arguments)
                self.assertEqual(code, 2, output)
                self.assertIn("reference fault: refused at step preconditions", output)
                self.assertIn("nothing was changed", output)
                self.assertFalse(any("scale" in call.command for call in tools.calls))
                self.assertEqual(tools.postgres.privilege_calls, [])
        for seconds in ("0", "1801", "5m", "-1"):
            self.assertEqual(self.run_fault(self.tools(), "audit-only", "--pod", "gg-ref-postgres-primary-0",
                                            "--seconds", seconds)[0], 2)

    def test_the_fault_command_restores_the_primary_and_the_privilege_even_when_interrupted(self):
        for interruption in (KeyboardInterrupt, self.qr.Interrupted):
            def interrupted(fault, seconds, kind=interruption):
                raise kind()
            with self.subTest(interruption=interruption.__name__), \
                    mock.patch.object(self.qr.Fault, "hold", interrupted):
                tools = self.tools()
                code, output = self.run_fault(tools, "primary-outage", "--statefulset", "gg-ref-postgres-primary",
                                              "--seconds", "300")
                self.assertEqual(code, 1, output)
                self.assertIn("reference fault: failed at step hold: interrupted", output)
                scales = [joined(call) for call in tools.calls if "scale" in call.command]
                self.assertEqual([scale.rsplit(" ", 1)[1] for scale in scales], ["--replicas=0", "--replicas=1"])
                self.assertEqual(tools.postgres.replicas["gg-ref-postgres-primary"], 1)
                self.assertIn("reference fault: scale-up: scaled statefulset/gg-ref-postgres-primary back to 1 "
                              "replica", output)
                tools = self.tools()
                code, output = self.run_fault(tools, "audit-only", "--pod", "gg-ref-postgres-primary-0", "--seconds",
                                              "300")
                self.assertEqual(code, 1, output)
                self.assertEqual([sql for _, sql in tools.postgres.privilege_calls if sql != self.qr.PRIVILEGE_SQL],
                                 [self.qr.REVOKE_SQL, self.qr.GRANT_SQL])
                self.assertIs(tools.postgres.insert_granted, True)
        # SIGTERM reaches the fault command as Interrupted, so its finally still restores.
        fault = self.qr.Fault(types.SimpleNamespace(kubectl="kubectl", context="kind-gg-ref"), None)
        with self.assertRaises(self.qr.Interrupted):
            fault.interrupted(15, None)
        # A restore that fails is reported, and the command exits 1.
        tools = self.tools(scale_up_failures=1)
        code, output = self.run_fault(tools, "primary-outage", "--statefulset", "gg-ref-postgres-primary",
                                      "--seconds", "300")
        self.assertEqual(code, 1, output)
        self.assertIn("reference fault: failed at step scale-up: scale-up: kubectl scale statefulset/gg-ref-postgres-"
                      "primary exited 1", output)
        tools = self.tools(postgres=MonitoringFakePostgres(grant_failures=1))
        code, output = self.run_fault(tools, "audit-only", "--pod", "gg-ref-postgres-primary-0", "--seconds", "300")
        self.assertEqual(code, 1, output)
        self.assertIn("did not hold INSERT on greengateway.audit_events after GRANT", output)
        # The fault passes nothing it starts the drill token.
        with mock.patch.dict(os.environ, {"GREENGATEWAY_BEARER_TOKEN": "held-by-observe"}):
            fault = self.qr.Fault(types.SimpleNamespace(kubectl="kubectl", context="kind-gg-ref"), None)
        self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", fault.env)

    def test_per_replica_counts_are_read_through_a_port_forward_to_each_pod(self):
        tools = self.tools(outage={"audit-outage-required-primary": {"queue": [4, 1]}})
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 0, output)
        drill = self.record("audit-outage.json")
        forwards = [forward for forward in tools.forwards if forward.target.startswith("pod/")]
        self.assertTrue(all((forward.namespace, forward.spec, forward.closed) ==
                            ("gg-ref", [":8080", "--address", "127.0.0.1"], True) for forward in forwards))
        # Before and after each observation, each replica; after the first, the drain reads both replicas twice
        # more, until both queues are empty.
        self.assertEqual(len(forwards), 4 * 2 * 2 + 2 * 2)
        first, third = drill["observations"][0], drill["observations"][2]
        self.assertEqual([row["replica"] for row in first["replicas"]], ["replica-1", "replica-2"])
        self.assertEqual(first["replicas"][0], {
            "replica": "replica-1", "pod": "greengateway-1c9d7-ab3cd", "uncounted": None, "restarts": 0,
            "queue_depth_after": 0, "refusals": {"admission": 0, "store": 0, "timeout": 0},
            "dropped": {"closed": 0, "full": 0, "control_full": 0, "disconnected": 0, "sink_error": 0, "sqlite": 0,
                        "postgres": 7}})
        self.assertEqual(drill["observations"][1]["replicas"][1]["refusals"], {"admission": 0, "store": 5,
                                                                               "timeout": 0})
        # The best_effort observations read the new pods the mode switch rolled out.
        self.assertEqual(third["replicas"][0]["pod"], "greengateway-2c9d7-ab3cd")
        # Changed on purpose for the review of Part 3: each line says that its counts span the whole observation.
        lines = [line for line in output.splitlines() if re.match(r"  (required|best_effort) ", line)]
        self.assertEqual(len(lines), 8)
        self.assertIn("  required primary outage of 300 s, replica-1, counts over the whole observation: refusals "
                      "admission 0 store 0 timeout 0; dropped closed 0 full 0 control_full 0 disconnected 0 sink_error "
                      "0 sqlite 0 postgres 7; restarts 0; queue 0", lines)
        self.assertIn("  best_effort audit-only fault of 300 s, replica-2, counts over the whole observation: refusals "
                      "admission 0 store 0 timeout 0; dropped closed 0 full 0 control_full 0 disconnected 0 sink_error "
                      "0 sqlite 0 postgres 5; restarts 0; queue 0", lines)
        self.assertFalse([line for line in lines if "greengateway-" in line])
        self.assertIn("they span the whole observation, not the fault alone",
                      self.evidence()["drills"]["audit_outage_decision"]["notes"])
        # A replica that restarted during an observation has no counts, and the drill fails, after it ran all.
        tools = self.tools(outage={"audit-outage-required-audit-only": {"restart": True}})
        records = self.directory / "restarted"
        code, output = self.run_driver(tools, *OUTAGE_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json", records)
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"],
                         ["required audit-only: counts-after"])
        self.assertIn("required audit-only fault: replica-1 restarted during the observation", drill["reasons"][0])
        self.assertEqual((drill["observations"][1]["replicas"][0]["refusals"], len(drill["observations"])), (None, 4))
        self.assertEqual(drill["observations"][1]["replicas"][0]["uncounted"], "restarted")
        self.assertIn("  required audit-only fault of 300 s, replica-1, counts over the whole observation: none (its "
                      "pod restarted during the observation); restarts 1; queue 0", output)
        self.assertIsNone(tools.gateway.durability)
        # The counters come from the text exposition, whatever its spelling of a number.
        counts = self.qr.metric_counts('# HELP x\naudit_events_dropped_total{reason="postgres"} 1.4e+01 1700000000\n'
                                       'greengateway_audit_durability_refusals_total{reason="store"} 3\n'
                                       'greengateway_audit_queue_depth 0\n')
        self.assertEqual(counts, {"refusals": {"store": 3}, "dropped": {"postgres": 14}, "queue_depth": 0})
        with self.assertRaisesRegex(self.qr.StepFailed, "did not export"):
            self.qr.metric_counts("greengateway_audit_queue_depth 0\n")

    def test_replica_counts_are_paired_by_pod_name_when_a_pod_is_replaced(self):
        # Added for the review of Part 3: the reads before and after an observation are paired by pod name, never by
        # position. A pod replaced by one whose name sorts after the survivor's leaves the survivor its own counts.
        def read(replica, pod, store, postgres, queue=0):
            return {"replica": replica, "pod": pod, "restarts": 0, "queue_depth": queue, "refusals": {"store": store},
                    "dropped": {"postgres": postgres}}
        before = [read("replica-1", "gw-a", 10, 4), read("replica-2", "gw-b", 20, 5)]
        after = [read("replica-1", "gw-b", 320, 9), read("replica-2", "gw-c", 7, 1, queue=2)]
        rows, problems = self.qr.replica_deltas(before, after)
        self.assertEqual(rows, [
            {"replica": "replica-1", "pod": "gw-a", "uncounted": "replaced", "restarts": None,
             "queue_depth_after": None, "refusals": None, "dropped": None},
            {"replica": "replica-2", "pod": "gw-b", "uncounted": None, "restarts": 0, "queue_depth_after": 0,
             "refusals": {"store": 300}, "dropped": {"postgres": 4}},
            {"replica": "replica-3", "pod": "gw-c", "uncounted": "new", "restarts": 0, "queue_depth_after": 2,
             "refusals": None, "dropped": None}])
        self.assertEqual(problems, [
            "replica-1 was replaced during the observation, so its counters are gone and it has no counts",
            "replica-3 is a new pod that started during the observation, so it has no counts"])
        # The order of the read after does not matter, and with nothing replaced every replica is counted.
        self.assertEqual(self.qr.replica_deltas(before, after[::-1]), (rows, problems))
        rows, problems = self.qr.replica_deltas(before, [read("replica-1", "gw-a", 11, 4), read("replica-2", "gw-b",
                                                                                                20, 8)][::-1])
        self.assertEqual(([row["refusals"] for row in rows], [row["dropped"] for row in rows], problems),
                         ([{"store": 1}, {"store": 0}], [{"postgres": 0}, {"postgres": 3}], []))
        # In the drill: the first pod is replaced during the required audit-only fault, by one whose name sorts last.
        tools = self.tools(outage={"audit-outage-required-audit-only": {"replace": True}})
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json")
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"],
                         ["required audit-only: counts-after"])
        rows = drill["observations"][1]["replicas"]
        self.assertEqual([(row["replica"], row["pod"], row["uncounted"]) for row in rows], [
            ("replica-1", "greengateway-1c9d7-ab3cd", "replaced"), ("replica-2", "greengateway-1c9d7-qw4rt", None),
            ("replica-3", "greengateway-1c9d7-zz9xy", "new")])
        # The survivor keeps its own counts: the fault's 5 store refusals and 6 dropped events on each replica.
        self.assertEqual((rows[1]["refusals"], rows[1]["dropped"]["postgres"]),
                         ({"admission": 0, "store": 5, "timeout": 0}, 6))
        for said in ("required audit-only fault: replica-1 was replaced during the observation",
                     "replica-3 is a new pod that started during the observation"):
            self.assertIn(said, drill["reasons"][0])
        head = "  required audit-only fault of 300 s, replica-{}, counts over the whole observation: "
        for line in (head.format(1) + "none (its pod was replaced during the observation)",
                     head.format(2) + "refusals admission 0 store 5 timeout 0; dropped closed 0 full 0 control_full 0 "
                     "disconnected 0 sink_error 0 sqlite 0 postgres 6; restarts 0; queue 0",
                     head.format(3) + "none (a new pod, started during the observation); restarts 0; queue 0"):
            self.assertIn(line + "\n", output)
        self.assertIn("(replica-1: no counts, its pod was replaced during the observation; replica-2: refusals 5, "
                      "dropped 6; replica-3: no counts, a new pod, started during the observation)",
                      self.evidence()["drills"]["audit_outage_decision"]["notes"])
        # The drill still ran every observation, each numbering its replicas from its own read before.
        self.assertEqual([[row["replica"] for row in entry["replicas"]] for entry in drill["observations"]],
                         [["replica-1", "replica-2"], ["replica-1", "replica-2", "replica-3"],
                          ["replica-1", "replica-2"], ["replica-1", "replica-2"]])
        self.assertIs(drill["durability_restored"], True)

    def test_a_fault_that_does_not_take_hold_fails_the_fault_command(self):
        # Added for the review of Part 3. A REVOKE that leaves the runtime role its INSERT fails at step revoke and
        # is never held, and the GRANT still runs.
        tools = self.tools(postgres=MonitoringFakePostgres(revoke_failures=1))
        code, output = self.run_fault(tools, "audit-only", "--pod", "gg-ref-postgres-primary-0", "--seconds", "300")
        self.assertEqual(code, 1, output)
        self.assertIn("reference fault: failed at step revoke: the runtime role still held INSERT on "
                      "greengateway.audit_events after REVOKE", output)
        self.assertEqual(self.held, [])
        self.assertEqual([sql for _, sql in tools.postgres.privilege_calls if sql != self.qr.PRIVILEGE_SQL],
                         [self.qr.REVOKE_SQL, self.qr.GRANT_SQL])
        self.assertIs(tools.postgres.insert_granted, True)
        # A primary whose pod never goes away fails at step gone, is never held down, and is scaled back.
        tools = self.tools(postgres=MonitoringFakePostgres(lingering=10 ** 6))
        code, output = self.run_fault(tools, "primary-outage", "--statefulset", "gg-ref-postgres-primary",
                                      "--seconds", "300")
        self.assertEqual(code, 1, output)
        self.assertIn(f"reference fault: failed at step gone: a pod of gg-ref-postgres-primary was still there after "
                      f"{self.qr.FENCE_SECONDS} s", output)
        self.assertEqual(self.held, [])
        scales = [joined(call) for call in tools.calls if "scale" in call.command]
        self.assertEqual([scale.rsplit(" ", 1)[1] for scale in scales], ["--replicas=0", "--replicas=1"])
        self.assertEqual(tools.postgres.replicas["gg-ref-postgres-primary"], 1)

    def test_a_primary_still_in_recovery_after_its_fault_stops_the_drill(self):
        # Added for the review of Part 3: after each fault the primary must be out of recovery, whatever the fault
        # command said; when it is not, no further fault runs.
        tools = self.tools()
        original = tools.observe_outage

        def left_in_recovery(arguments, env):
            result = original(arguments, env)
            if option(arguments, "--drill") == "audit-outage-required-primary":
                tools.postgres.in_recovery["gg-ref-postgres-primary"] = True
            return result
        tools.observe_outage = left_in_recovery
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json")
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"],
                         ["required primary: restored"])
        self.assertEqual(drill["reasons"], ["required primary outage: the fault could not be shown undone, so no "
                                            "further fault runs: gg-ref-postgres-primary-0 is in recovery"])
        self.assertEqual([option(call.command, "--drill") for call in self.kit_calls(tools, "observe")],
                         [OUTAGE_OBSERVATIONS[0]])
        # Nothing had been switched, so nothing was restored.
        self.assertEqual(tools.gateway.settings, [])

    def test_the_mode_switch_waits_for_every_pod_on_the_release_digest(self):
        # Added for the review of Part 3: a pod that is Ready with the new setting but runs another digest has not
        # settled, so the switch fails and the default is restored.
        tools = self.tools(gateway=FakeGateway(rolled_digests={"AUDIT_DURABILITY=best_effort": "sha256:" + "1" * 64}))
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json")
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"], ["set-best-effort"])
        self.assertEqual(drill["reasons"], ["the live gateway pods are not 2 Ready pods with "
                                            "AUDIT_DURABILITY=best_effort on the release digest"])
        self.assertEqual([option(call.command, "--drill") for call in self.kit_calls(tools, "observe")],
                         list(OUTAGE_OBSERVATIONS[:2]))
        self.assertEqual(tools.gateway.settings, ["AUDIT_DURABILITY=best_effort", "AUDIT_DURABILITY-"])
        self.assertIs(drill["durability_restored"], True)

    def test_each_observation_starts_only_after_the_observers_address_answers_its_warm_up(self):
        # In reference run 48851428510 the best_effort primary outage's observation began as soon as the switch to
        # best_effort had rolled out, before NodePort 30080 (externalTrafficPolicy Local) reached the new pods, and its
        # baseline, which aborts on any failed sample, was not healthy. Each observation now waits until the observer's
        # own address answers /readyz, asked without the token, 200 five times in a row one second apart. Here the
        # new pods are not reached at first after the switch, and the replicas answer 503 twice after the required
        # primary outage, which scales the primary back.
        gateway = FakeGateway(readyz={"AUDIT_DURABILITY=best_effort": ("error:connection", 503)})
        tools = self.tools(gateway=gateway, outage={"audit-outage-required-primary": {"readyz": [503, 503]}})
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 0, output)
        calls = tools.calls
        gets = [i for i, call in enumerate(calls) if call.command[0] == "GET"]
        self.assertEqual({tuple(calls[i].command) for i in gets}, {("GET", "http://127.0.0.1:30080/readyz")})
        observes = [calls.index(call) for call in self.observations(tools)]
        # Each observation's warm-up: the GETs after the observation before it.
        warm_ups = [[i for i in gets if start < i < end] for start, end in zip([-1] + observes[:-1], observes)]
        self.assertEqual([len(warm_up) for warm_up in warm_ups], [5, 7, 7, 5])
        self.assertEqual(gateway.readyz_answers, [200] * 5 + [503, 503] + [200] * 5 + ["error:connection", 503]
                         + [200] * 10)
        # After the switch: its rollout, then the warm-up, then the counts before the observation, then the observer.
        switch = next(i for i, call in enumerate(calls) if call.command[-1] == "AUDIT_DURABILITY=best_effort")
        rollout = max(i for i, call in enumerate(calls[:observes[2]])
                      if call.command[-2:] == ["deployment/greengateway", "--timeout=300s"])
        self.assertLess(observes[1], switch)
        self.assertLess(switch, rollout)
        self.assertLess(rollout, warm_ups[2][0])
        self.assertEqual(len([i for i, call in enumerate(calls) if warm_ups[2][-1] < i < observes[2]
                              and "port-forward" in call.command]), 2)
        self.assertFalse([i for i, call in enumerate(calls) if rollout < i < warm_ups[2][0]
                          and "port-forward" in call.command])
        drill = self.record("audit-outage.json")
        url = "http://127.0.0.1:30080/readyz"
        self.assertEqual([entry["warm_up"] for entry in drill["observations"]], [
            {"url": url, "seconds": 4.0, "requests": 5, "answers": {"200": 5}},
            {"url": url, "seconds": 6.0, "requests": 7, "answers": {"200": 5, "503": 2}},
            {"url": url, "seconds": 6.0, "requests": 7, "answers": {"200": 5, "503": 1, "error:connection": 1}},
            {"url": url, "seconds": 4.0, "requests": 5, "answers": {"200": 5}}])
        steps = [step["step"] for step in drill["steps"]]
        for label in ("required primary", "required audit-only", "best-effort primary", "best-effort audit-only"):
            at = steps.index(f"{label}: warm-up")
            self.assertEqual(steps[at - 1:at + 3], [f"{label}: {step}" for step in ("primary", "warm-up",
                                                                                    "counts-before", "observe")])
        self.assertLess(steps.index("set-best-effort"), steps.index("best-effort primary: warm-up"))
        self.assertIn("reference audit-outage: best-effort primary: warm-up: http://127.0.0.1:30080/readyz, the "
                      "observer's address, answered 200 5 times in a row 1 s apart, without the token, after 6.0 s and "
                      "7 requests (200 (5), 503 (1), error:connection (1)); the audit counters are read next, and then "
                      "the observation starts\n", output)
        notes = self.evidence()["drills"]["audit_outage_decision"]["notes"]
        self.assertIn("The warm-up before an observation's counts and baseline: http://127.0.0.1:30080/readyz, the "
                      "observer's address, answered 200 5 times in a row 1 s apart, without the token, after 4.0 s "
                      "(AUDIT_DURABILITY=required, primary outage), 6.0 s (AUDIT_DURABILITY=required, audit-only fault), "
                      "6.0 s (AUDIT_DURABILITY=best_effort, primary outage), 4.0 s (AUDIT_DURABILITY=best_effort, "
                      "audit-only fault).", notes)
        # Five answers through an externalTrafficPolicy Local NodePort can all come from one replica: the notes claim
        # only that the observer's address answered.
        for unclaimed in ("replicas served", "both replicas", "served through"):
            self.assertNotIn(unclaimed, notes)
        # The plan lists the warm-up before each observation's counts, after the switch for the best_effort ones.
        code, plan = captured(self.qr.main, ["plan", "--drills", "audit-outage"], runner=self.tools())
        self.assertEqual(code, 0, plan)
        lines = plan.splitlines()
        planned = [i for i, line in enumerate(lines) if line.strip() == "GET http://127.0.0.1:30080/readyz   # the "
                   "warm-up, without the token: until it answers 200 5 times in a row 1 s apart, at most 120 s, through "
                   "the observer's own address"]
        self.assertEqual(len(planned), 4)
        for i in planned:
            self.assertIn("get service gg-ref-postgres", lines[i - 1])
            self.assertIn("port-forward 'pod/<gateway-pod>'", lines[i + 1])
        switched = next(i for i, line in enumerate(lines) if line.endswith("AUDIT_DURABILITY=best_effort"))
        self.assertLess(planned[1], switched)
        self.assertLess(switched, planned[2])

    def test_a_gateway_that_never_answers_the_warm_up_stops_the_drill_at_120_s_with_the_default_restored(self):
        # After the switch to best_effort the observer's address never answers: the warm-up gives up at its bound, 120 s
        # by the driver's clock, the observation is never started and no fault is injected, the drill stops, and the
        # committed default is restored.
        gateway = FakeGateway(readyz={"AUDIT_DURABILITY=best_effort": None})
        tools = self.tools(gateway=gateway)
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json")
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"],
                         ["best-effort primary: warm-up"])
        reason = ("best_effort primary outage: http://127.0.0.1:30080/readyz did not answer 200 5 times in a row "
                  "within 120 s (121 requests: error:connection (121)), so the observation was not started and no fault "
                  "was injected")
        self.assertEqual(drill["reasons"], [reason])
        self.assertIn(f"reference audit-outage: failed at step best-effort primary: warm-up: {reason}\n", output)
        calls = tools.calls
        switch = next(i for i, call in enumerate(calls) if call.command[-1] == "AUDIT_DURABILITY=best_effort")
        removal = next(i for i, call in enumerate(calls) if call.command[-1] == "AUDIT_DURABILITY-")
        gets = [i for i, call in enumerate(calls) if call.command[0] == "GET" and switch < i]
        self.assertEqual(len(gets), 121)
        self.assertEqual(gateway.readyz_answers[-121:], ["error:connection"] * 121)
        self.assertEqual([seconds for at, seconds in tools.sleeps if gets[0] < at <= gets[-1]], [1.0] * 120)
        # Nothing ran between the warm-up and the removal: no counts, no observer, no fault.
        self.assertLess(gets[-1], removal)
        self.assertEqual([option(call.command, "--drill") for call in self.kit_calls(tools, "observe")],
                         list(OUTAGE_OBSERVATIONS[:2]))
        self.assertFalse([call for call in calls[gets[-1]:removal] if "port-forward" in call.command
                          or call.command[0] == sys.executable])
        self.assertEqual(sum("--replicas=0" in call.command for call in calls), 1)
        self.assertEqual([sql for _, sql in tools.postgres.privilege_calls].count(self.qr.REVOKE_SQL), 1)
        # The default is restored: removed after the failed warm-up, and the pods back on it.
        self.assertEqual(gateway.settings, ["AUDIT_DURABILITY=best_effort", "AUDIT_DURABILITY-"])
        self.assertIsNone(gateway.durability)
        self.assertEqual((drill["durability_restored"], drill["durability_removed"]), (True, True))
        self.assertEqual((drill["steps"][-1]["step"], drill["steps"][-1]["status"]), ("restore-default", "passed"))
        # The record and the evidence say why the third observation has no counts, and the first two keep theirs.
        observations = drill["observations"]
        self.assertEqual(len(observations), 3)
        self.assertIsNone(observations[2]["warm_up"])
        self.assertNotIn("replicas", observations[2])
        self.assertIn("reference audit-outage: measured counts of 2 of 4 observations recorded for the owner's box-5 "
                      "decision; nothing decided", output)
        evidence = self.evidence()
        notes = evidence["drills"]["audit_outage_decision"]["notes"]
        self.assertIn("AUDIT_DURABILITY=best_effort, primary outage of 300 s: no marker counts (before the observation "
                      "http://127.0.0.1:30080/readyz, the observer's address, did not answer 200 5 times in a row "
                      "within 120 s, so the observation was not started and no fault was injected).", notes)
        self.assertIn("after 4.0 s (AUDIT_DURABILITY=required, primary outage), 4.0 s (AUDIT_DURABILITY=required, "
                      "audit-only fault).", notes)
        self.assertEqual(q.evidence_problems(evidence), [])

    def test_an_aborted_outage_baseline_is_named_in_one_safe_line(self):
        # As Part 2's observations do: when the observer aborts on its baseline, the observe step says what the
        # baseline's traffic samples got, from the kit's record, and no line speaks of a fault command that never ran.
        tools = self.tools(outage={"audit-outage-best-effort-primary": {"verdict": "aborted"}})
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json")
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"],
                         ["best-effort primary: observe"])
        self.assertEqual(drill["reasons"], ["best_effort primary outage: the observation aborted: the baseline was not "
                                            "healthy, so no fault was injected"])
        self.assertIn("reference audit-outage: best-effort primary: observe: the observer's baseline: 3 of its 31 "
                      "traffic samples failed: 503 (1), error:timeout (2); the first failing one was sample 1 and the "
                      "last sample 3\n", output)
        self.assertNotIn("reference audit-outage: best-effort primary: observe: the observer saw", output)
        self.assertNotIn("the fault command took None s", output)
        # No fault ran for it; the drill went on to the next fault and restored the default.
        self.assertNotIn("audit-outage-best-effort-primary", tools.fault_outputs)
        self.assertEqual(sum("--replicas=0" in call.command for call in tools.calls), 1)
        self.assertEqual(len(self.observations(tools)), 4)
        self.assertIs(drill["durability_restored"], True)
        self.assertIn("AUDIT_DURABILITY=best_effort, primary outage of 300 s: no marker counts (observation aborted).",
                      self.evidence()["drills"]["audit_outage_decision"]["notes"])

    def test_served_without_an_audit_row_uses_the_fault_window(self):
        start = q.parse_iso("2026-12-09T10:00:00.000Z", "start")
        run_id = "reference-x-be-aud"

        def marker(seq, ok=True, status=200, error=None):
            sent = start + q.timedelta(seconds=seq)
            return {"seq": seq, "sent_at": q.iso(sent), "acknowledged_at": q.iso(sent), "status": status,
                    "error": error, "ok": ok}
        markers = [marker(seq) for seq in range(1, 41)]
        markers[24] = marker(25, ok=False, status=503)
        markers[25] = marker(26, ok=False, status=None, error="timeout")
        observation = {"kind": "greengateway-qualification-observation", "run_id": run_id, "drill": "x",
                       "fault_at": q.iso(start + q.timedelta(seconds=20.5)), "fault_command_seconds": 10.0,
                       "recovered_at": q.iso(start + q.timedelta(seconds=20.5)), "markers": markers}
        # The database holds every marker but 5 before the window, 22 to 24 inside it, and 35 after it.
        recorded = [f"{run_id}-{seq:06d}" for seq in range(1, 41) if seq not in (5, 22, 23, 24, 35)]
        window = self.qr.outage_figures(observation, recorded)
        self.assertEqual(window, {"start": observation["fault_at"], "seconds": 10.0, "sent": 10, "served": 8,
                                  "not_served": {"503": 1, "error:timeout": 1}, "served_without_audit_row": 3})
        # The kit's own during_outage window ends at recovery, which is the fault itself when nothing was
        # disrupted, so it sees none of them.
        self.assertEqual(q.reconcile(observation, recorded)["during_outage"], {"sent": 0, "recorded": 0, "missing": 0})
        self.assertEqual(self.qr.outage_figures(dict(observation, fault_at=None), recorded)["sent"], 0)
        # In the drill: best_effort serves through an audit-only fault, and those markers have no audit row.
        tools = self.tools()
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 0, output)
        figures = {entry["observation"]: entry["fault_window"] for entry in self.record("audit-outage.json")[
            "observations"]}
        self.assertEqual({name: (window["sent"], window["served"], window["served_without_audit_row"])
                          for name, window in figures.items()},
                         {"audit-outage-required-primary": (10, 0, 0), "audit-outage-required-audit-only": (10, 0, 0),
                          "audit-outage-best-effort-primary": (10, 0, 0),
                          "audit-outage-best-effort-audit-only": (10, 10, 10)})
        self.assertIn("reference audit-outage: best-effort audit-only: reconcile: markers sent while the fault "
                      "command ran 10, served 10, not served 0, served without an audit row 10; the kit's "
                      "during_outage: 0 of 0 missing", output)
        self.assertIn("markers sent while the fault command ran 10, served 0, not served 10 (error:timeout 10)",
                      output)
        for name in OUTAGE_OBSERVATIONS:
            folder = name.replace("audit-outage-", "")
            self.assertEqual(self.record(f"audit-outage/{folder}/reconcile-{name}.json")["verdict"], "measured")

    def test_the_mode_switch_refuses_a_durability_set_anywhere_and_restores_the_default_after_a_failure(self):
        for name, gateway in (("in the env", FakeGateway(env_durability="required")),
                              ("in an envFrom ConfigMap", FakeGateway(configmap_durability="best_effort"))):
            with self.subTest(where=name):
                tools = self.tools(gateway=gateway)
                records = self.directory / name.replace(" ", "-")
                code, output = self.run_driver(tools, *OUTAGE_SELECTION, records=records)
                self.assertEqual(code, 1, output)
                self.assertIn("reference audit-outage: failed at step durability-default: the gateway container "
                              "already sets AUDIT_DURABILITY", output)
                self.assertEqual((gateway.settings, self.kit_calls(tools, "observe")), ([], []))
        # A fault that cannot be undone after the switch stops the drill, and the mode is still restored: in the
        # best_effort primary outage both the fault command's scale-up and the drill's repair are refused.
        tools = self.tools()
        original = tools.observe_outage

        def unrestorable(arguments, env):
            if option(arguments, "--drill") == "audit-outage-best-effort-primary":
                tools.scale_up_failures = 2
            return original(arguments, env)
        tools.observe_outage = unrestorable
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json")
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"],
                         ["best-effort primary: observe", "best-effort primary: restored"])
        self.assertIn("the fault could not be shown undone, so no further fault runs", drill["reasons"][0])
        # Changed on purpose for the review of Part 3: the observation's own failure before it stays in the reasons.
        self.assertIn("best_effort primary outage: the observation failed", drill["reasons"][0])
        self.assertEqual([option(call.command, "--drill") for call in self.kit_calls(tools, "observe")],
                         list(OUTAGE_OBSERVATIONS[:3]))
        self.assertEqual(tools.gateway.settings, ["AUDIT_DURABILITY=best_effort", "AUDIT_DURABILITY-"])
        self.assertEqual(drill["steps"][-1]["step"], "restore-default")
        self.assertIs(drill["durability_restored"], True)

        def refusing_removal(tools):
            original_kubectl = tools.kubectl

            def refusing(command, stdin=None):
                if command[-1] == "AUDIT_DURABILITY-":
                    return tools.done(code=1, stderr="error: refused\n")
                return original_kubectl(command, stdin)
            tools.kubectl = refusing
            return tools
        # A removal that fails may leave best_effort, and the evidence says so. Changed on purpose for the review of
        # Part 3: worded by the step that failed.
        tools = refusing_removal(self.tools())
        records = self.directory / "left"
        code, output = self.run_driver(tools, *OUTAGE_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        self.assertEqual(tools.gateway.durability, "best_effort")
        removal_failed = ("removing AUDIT_DURABILITY from the gateway Deployment failed, so it may still hold "
                          "AUDIT_DURABILITY=best_effort: kubectl set env exited 1")
        self.assertIn(f"reference audit-outage: {removal_failed}", output)
        drill = self.record("audit-outage.json", records)
        self.assertEqual((drill["durability_restored"], drill["durability_removed"]), (False, False))
        self.assertEqual(drill["reasons"], [removal_failed])
        self.assertIn("Removing AUDIT_DURABILITY from the gateway Deployment failed, so it may still hold "
                      "AUDIT_DURABILITY=best_effort.",
                      self.evidence(records)["drills"]["audit_outage_decision"]["notes"])
        # Added for the review of Part 3: when an error stops the drill, a restore that fails too still reaches the
        # drill's reasons, after the error.
        tools = refusing_removal(self.tools())
        original = tools.observe_outage

        def unrestorable_too(arguments, env):
            if option(arguments, "--drill") == "audit-outage-best-effort-primary":
                tools.scale_up_failures = 2
            return original(arguments, env)
        tools.observe_outage = unrestorable_too
        records = self.directory / "stopped-and-left"
        code, output = self.run_driver(tools, *OUTAGE_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json", records)
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"],
                         ["best-effort primary: observe", "best-effort primary: restored", "restore-default"])
        reasons = drill["reasons"][0]
        self.assertLess(reasons.index("best_effort primary outage: the observation failed"),
                        reasons.index("the fault could not be shown undone, so no further fault runs"))
        self.assertLess(reasons.index("the fault could not be shown undone, so no further fault runs"),
                        reasons.index(removal_failed))
        self.assertIs(drill["durability_restored"], False)
        # Removed, but the pods did not settle back: worded so, never as a removal that failed.
        tools = self.tools(gateway=FakeGateway(rolled_digests={"AUDIT_DURABILITY-": "sha256:" + "1" * 64}))
        records = self.directory / "unsettled"
        code, output = self.run_driver(tools, *OUTAGE_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        self.assertIsNone(tools.gateway.durability)
        drill = self.record("audit-outage.json", records)
        self.assertEqual((drill["durability_restored"], drill["durability_removed"]), (False, True))
        self.assertEqual(drill["reasons"], [
            "AUDIT_DURABILITY was removed from the gateway Deployment, but its pods were not shown back on the "
            "default, required: the live gateway pods are not 2 Ready pods with AUDIT_DURABILITY unset on the release "
            "digest"])
        notes = self.evidence(records)["drills"]["audit_outage_decision"]["notes"]
        self.assertIn("AUDIT_DURABILITY was removed from the gateway Deployment, but its pods were not shown back on "
                      "the default, required.", notes)
        self.assertNotIn("may still hold", output + notes)

    def test_a_fault_left_in_place_is_repaired_and_fails_the_drill(self):
        # The fault command's GRANT takes no effect; the drill finds INSERT still revoked, grants it, says so,
        # and runs the remaining faults.
        tools = self.tools(postgres=MonitoringFakePostgres(grant_failures=1))
        code, output = self.run_driver(tools, *OUTAGE_SELECTION)
        self.assertEqual(code, 1, output)
        drill = self.record("audit-outage.json")
        self.assertEqual([step["step"] for step in drill["steps"] if step["status"] == "failed"],
                         ["required audit-only: observe", "required audit-only: restored"])
        self.assertEqual(drill["observations"][1]["repaired"],
                         ["granted INSERT on greengateway.audit_events back to the runtime role greengateway"])
        self.assertIn("reference audit-outage: required audit-only: restored: repaired after the fault command: "
                      "granted INSERT", output)
        self.assertEqual(len(self.kit_calls(tools, "observe")), 4)
        self.assertIs(tools.postgres.insert_granted, True)
        # The primary left at 0 replicas is scaled back the same way.
        tools = self.tools(scale_up_failures=1)
        records = self.directory / "scaled"
        code, output = self.run_driver(tools, *OUTAGE_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        self.assertEqual(self.record("audit-outage.json", records)["observations"][0]["repaired"],
                         ["scaled statefulset/gg-ref-postgres-primary back to 1 replica"])
        self.assertEqual(tools.postgres.replicas["gg-ref-postgres-primary"], 1)
        self.assertEqual(len(self.kit_calls(tools, "observe")), 4)

    def test_the_written_evidence_of_the_alert_and_outage_drills_passes_the_evidence_check_unsigned(self):
        tools = self.tools()
        code, output = self.run_driver(tools, *MONITORING_SELECTION)
        self.assertEqual(code, 0, output)
        evidence = self.evidence()
        self.assertEqual(q.evidence_problems(evidence), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIs(evidence["sign_off"]["approved"], False)
        alert = evidence["drills"]["alert_delivery"]
        # Waived, saying why and who accepted it; the routing result is still recorded.
        self.assertEqual((alert["status"], alert["records"]), ("waived", ["alert.json", "alert/alert.json"]))
        self.assertEqual(alert["measured"], {"alert": q.DRILL_ALERT, "detection_seconds": None,
                                             "notification_seconds": None, "acknowledgement_seconds": None})
        for said in ("Reference run (Part 3), not a production qualification: alert passed.",
                     "the repository owner's Part 3 approval of 2026-12-09 accepted a synthetic-alert-only drill",
                     "D13 default (a)", "Alertmanager routed the synthetic GreenGatewayQualificationDrill alert to the "
                     "receiver qualification-reference", "a stub, not a page",
                     "GreenGatewayMetricsTargetDown is not drilled", f"Kit revision {'f' * 40}"):
            self.assertIn(said, alert["notes"])
        decision = evidence["drills"]["audit_outage_decision"]
        # Never decided here: not_run, with the records that hold the counts.
        self.assertEqual((decision["status"], decision["completed_at"], decision["measured"]),
                         ("not_run", None, {"decision": None, "decided_by_role": None}))
        folders = [name.replace("audit-outage-", "") for name in OUTAGE_OBSERVATIONS]
        self.assertEqual(decision["records"], ["audit-outage.json"] + [
            record for folder, name in zip(folders, OUTAGE_OBSERVATIONS)
            for record in (f"audit-outage/{folder}/observe-{name}.json", f"audit-outage/{folder}/reconcile-{name}.json")])
        for said in ("Not decided here (D9)", "nothing is decided here",
                     "AUDIT_DURABILITY=required, primary outage of 300 s (observation passed): of 10 probe markers",
                     "AUDIT_DURABILITY=best_effort, audit-only fault of 300 s (observation passed): of 10 probe markers "
                     "sent while the fault command ran, 10 were served and 0 were not; 10 were served without an audit "
                     "row", "Durability refusals (admission 0, store 10, timeout 0)",
                     "Counts of one reference run on one shared hosted VM, not a production result",
                     "AUDIT_SUCCESSFUL_PROBES_METRICS_ONLY is false"):
            self.assertIn(said, decision["notes"])
        for path in decision["records"] + alert["records"]:
            self.assertTrue((self.records / path).is_file(), path)
        # The drill tokens reached no record, no argument and no line of output.
        for minted in (tools.tokens[name] for name in OUTAGE_OBSERVATIONS):
            self.assertNotIn(minted, output)
            self.assertFalse(any(minted in part for call in tools.calls for part in call.command))
            for path in self.records.rglob("*"):
                if path.is_file():
                    self.assertNotIn(minted.split(".")[2], path.read_text(encoding="utf-8"))

    def test_part3_drills_need_bootstrap_and_audit_outage_a_short_run_id(self):
        for drills, message in ((("alert",), "alert needs bootstrap in the same run"),
                                (("release", "audit-outage"), "audit-outage needs bootstrap in the same run")):
            with self.subTest(drills=drills):
                tools = self.tools()
                code, output = captured(self.qr.main, self.arguments(*drills), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
                self.assertIn(message, output)
        self.assertEqual(self.qr.OUTAGE_RUN_ID_MAX, 41)
        for suffix in ("-rq-pri", "-rq-aud", "-be-pri", "-be-aud"):
            self.assertTrue(q.RUN_ID.fullmatch("a" * self.qr.OUTAGE_RUN_ID_MAX + suffix))
        tools = self.tools()
        code, output = captured(self.qr.main, self.arguments(*OUTAGE_SELECTION, extra=("--run-id", "r" * 42)),
                                runner=tools)
        self.assertEqual((code, tools.calls), (2, []))
        self.assertIn("so --run-id may have at most 41 characters", output)
        self.assertEqual(self.qr.checked(self.qr.build_parser().parse_args(
            self.arguments(*OUTAGE_SELECTION, extra=("--run-id", "r" * 41)))), list(OUTAGE_SELECTION))
        # The default selection stays every built Part 1 and Part 2 drill: the Part 3 drills run when named.
        self.assertNotIn("alert", self.qr.default_drills(self.qr.build_parser().parse_args(self.arguments())))
        # A db-failover that failed skips audit-outage; a bootstrap that failed skips both.
        tools = self.tools(postgres=MonitoringFakePostgres(streaming="true none"))
        code, output = self.run_driver(tools, "release", "bootstrap", "deploy-live", "db-failover", "audit-outage")
        self.assertEqual(code, 1, output)
        self.assertIn("reference audit-outage: skipped, db-failover did not pass", output)
        self.assertIn("audit-outage skipped (db-failover did not pass)",
                      self.evidence()["drills"]["audit_outage_decision"]["notes"])
        tools = self.tools(wait_failures={"job/greengateway-migrate"})
        records = self.directory / "no-bootstrap"
        code, output = self.run_driver(tools, *MONITORING_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        for drill in ("alert", "audit-outage"):
            self.assertIn(f"reference {drill}: skipped, bootstrap did not pass", output)
        self.assertEqual(self.evidence(records)["drills"]["alert_delivery"]["status"], "not_run")
        self.assertEqual(tools.forwards, [])


# -- Part 3 whole: both halves' drills in one run, after every built Part 1 and Part 2 drill -------------------

# Changed on purpose for the merge of Part 2: every drill, pitr and upgrade (given a predecessor) among them.
EVERY_BUILT_DRILL = PART1_DRILLS + PART2_DRILLS + PART3_DRILLS


class EveryDrillFakeTools(FakeLoadTools, MonitoringFakeTools):
    """FakeLoadTools' node, pod-proxy and storage answers over MonitoringFakeTools' cluster: the gateway pods,
    with their readiness and digests, are FakeGateway's, and each one's /metrics through the pod proxy is the
    load half's reading of the replica in the same place. The pitr and upgrade drills' scratch namespaces, whose
    gateways share the reference one's names, stay FakeTools' own (FakeScratch and FakeUpgrade)."""

    def kubectl(self, command, stdin=None):
        if "--namespace" in command and option(command, "--namespace") in ("gg-ref-pitr", "gg-ref-upgrade"):
            return FakeTools.kubectl(self, command, stdin)
        return super().kubectl(command, stdin)

    def load_kubectl(self, arguments):
        if arguments[:4] == ["get", "pods", "-l", "app=greengateway"]:
            return None
        proxied = re.fullmatch(r"/api/v1/namespaces/gg-ref/pods/([a-z0-9-]+):8080/proxy/metrics", arguments[2]) \
            if arguments[:2] == ["get", "--raw"] else None
        if proxied:
            replica = GATEWAY_PODS[sorted(self.gateway.pods).index(proxied.group(1))]
            return self.done(gateway_metrics((METRICS_AFTER if self.loaded else METRICS_BEFORE)[replica]))
        return super().load_kubectl(arguments)


class ReferenceEveryDrillTests(MonitoringHarness):
    """Every drill of the reference run in one run (#389): Part 1's, Part 2's three, upgrade with a predecessor,
    then Part 3's three after them."""

    def test_every_built_drill_runs_in_one_run_and_its_evidence_passes_the_check_unsigned(self):
        tools = EveryDrillFakeTools()
        self.addCleanup(tools.close)
        code, output = self.run_driver(tools, *EVERY_BUILT_DRILL, extra=self.predecessor())
        self.assertEqual(code, 0, output)
        self.assertEqual([self.record(f"{drill}.json")["verdict"] for drill in EVERY_BUILT_DRILL],
                         ["passed"] * len(EVERY_BUILT_DRILL))
        passed = [output.index(f"reference {drill}: passed") for drill in EVERY_BUILT_DRILL]
        self.assertEqual(passed, sorted(passed))
        evidence = self.evidence()
        self.assertEqual(q.evidence_problems(evidence), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIs(evidence["sign_off"]["approved"], False)
        drills = evidence["drills"]
        self.assertEqual({name: drill["status"] for name, drill in drills.items()},
                         {"deploy_verification": "passed", "network_policy": "passed", "load_slo": "passed",
                          "replica_loss": "passed", "database_failover": "passed", "backup_pitr": "passed",
                          "upgrade": "passed", "alert_delivery": "waived", "audit_outage_decision": "not_run"})
        # pitr restored from the promoted standby, and the scratch namespaces are gone again.
        self.assertIs(self.record("pitr.json")["after_db_failover"], True)
        self.assertFalse(tools.scratch.exists)
        self.assertFalse(tools.upgrade.exists)
        self.assertEqual(drills["load_slo"]["records"], ["load.json", "slo-summary.json"])
        self.assertEqual(drills["alert_delivery"]["records"], ["alert.json", "alert/alert.json"])
        self.assertEqual(len(drills["audit_outage_decision"]["records"]), 9)
        # Changed on purpose for Part 2: its reference targets are set from its baseline runs.
        self.assertEqual(evidence["slo_source"], "Reference targets of docs/deployment/qualification.md#reference-run, "
                                                 "set from its baseline runs; reference targets, not SLOs. "
                                                 + self.qr.LOAD_SLO_SOURCE)
        # Load and the audit outage both follow db-failover onto the promoted primary, and the outage drill
        # puts the default durability back.
        self.assertEqual({call.command[6] for call in tools.calls if self.qr.STORAGE_SQL in call.command},
                         {"gg-ref-postgres-standby-0"})
        self.assertIn("the primary Service gg-ref-postgres selects gg-ref-postgres-standby (pod "
                      "gg-ref-postgres-standby-0)", output)
        self.assertEqual(tools.gateway.settings, ["AUDIT_DURABILITY=best_effort", "AUDIT_DURABILITY-"])


REFERENCE_WORKFLOW = ROOT / ".github/workflows/qualification-reference.yml"
# The workloads of the monitoring namespace that the workflow's failure logs may show (Part 3's alert drill).
MONITORING_WORKLOADS = {"gg-ref-prometheus", "gg-ref-alertmanager", "gg-ref-alert-receiver"}


def workflow_steps(text):
    """The steps of the reference workflow's one job, each as its own block of text."""
    body = text.split("\n    steps:\n", 1)[1]
    return [block for block in re.split(r"\n(?=      - )", body) if block.startswith("      - ")]


def calico_image_pins(text):
    """The CALICO_IMAGES pin list of the reference workflow, one name:tag@digest per line."""
    block = re.search(r"^      CALICO_IMAGES: >-\n((?:        \S+\n)+)", text, re.M)
    if block is None:
        raise AssertionError("the workflow has no CALICO_IMAGES pin list")
    return block.group(1).split()


def step_named(steps, name):
    matches = [step for step in steps if re.search(rf"^      - name: {re.escape(name)}$", step, re.M)]
    if len(matches) != 1:
        raise AssertionError(f"expected one step named {name!r}, found {len(matches)}")
    return matches[0]


class ReferenceWorkflowTests(unittest.TestCase):
    """The manual workflow of the reference run (#389 Parts 1 and 2), read as text: nothing here runs it."""

    def setUp(self):
        self.text = REFERENCE_WORKFLOW.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.steps = workflow_steps(self.text)

    def test_the_workflow_is_manual_only_and_never_runs_on_a_pull_request_or_push(self):
        self.assertTrue(self.text.startswith("# REFERENCE ONLY - NOT HA, NOT FOR PRODUCTION\n"))
        triggers = re.search(r'^"on":\n((?:  .*\n|\n)*)', self.text, re.M)
        self.assertIsNotNone(triggers)
        events = re.findall(r"^  ([a-z_]+):", triggers.group(1), re.M)
        self.assertEqual(events, ["workflow_dispatch"])
        jobs = re.findall(r"^  ([a-z][a-z0-9-]*):\n", self.text.split("\njobs:\n", 1)[1], re.M)
        self.assertEqual(jobs, ["reference-run"])
        self.assertIn("\n    runs-on: ubuntu-latest\n", self.text)
        self.assertIn("\n    timeout-minutes: 150\n", self.text)
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("qualification-reference", ci)

    def test_the_job_token_holds_read_permissions_only_and_no_secret(self):
        block = re.search(r"^permissions:\n((?:  .*\n)+)", self.text, re.M)
        self.assertIsNotNone(block)
        granted = dict(re.findall(r"^  ([a-z-]+): ([a-z]+)$", block.group(1), re.M))
        self.assertEqual(granted.get("contents"), "read")
        self.assertEqual(set(granted.values()), {"read"})
        self.assertLessEqual(set(granted), {"contents", "actions", "attestations", "packages"})
        self.assertEqual(self.text.count("\npermissions:"), 1)
        self.assertNotIn("secrets.", self.text)
        self.assertNotRegex(self.text, r"\n\s+environment:")
        self.assertNotIn("write", block.group(1))

    def test_inputs_reach_scripts_only_through_validated_environment_variables(self):
        # Changed on purpose for Part 2: Part 2 drill names pass, Part 3's are still refused, and the upgrade
        # drill's predecessor arrives in three more inputs, validated like the release's. Changed on purpose for
        # Part 3: every reference drill name passes (test_the_drills_input_accepts_every_reference_drill_and_
        # nothing_else), and every drill is built, so the driver refuses none of them as unbuilt.
        inputs = re.findall(r"^      ([a-z-]+):\n        description:", self.text, re.M)
        self.assertEqual(inputs, ["release-digest", "source-sha", "source-ref", "drills", "upgrade-from-digest",
                                  "upgrade-from-sha", "upgrade-from-ref"])
        for line in self.text.splitlines():
            if "inputs." in line:
                with self.subTest(line=line):
                    self.assertRegex(line, r"^          [A-Z_]+: \$\{\{ inputs\.[a-z-]+ \}\}$")
        self.assertNotIn("github.event.inputs", self.text)
        self.assertNotRegex(self.text, r"\n\s+if:[^\n]*inputs\.")
        names = [re.search(r"^      - name: (.*)$", step, re.M).group(1) for step in self.steps]
        validate = step_named(self.steps, "Validate the inputs")
        for pattern in ("^sha256:[0-9a-f]{64}$", "^[0-9a-f]{40}$", "^(refs/heads/main|refs/tags/v"):
            self.assertIn(pattern, validate)
        for drill in PART1_DRILLS + PART2_DRILLS + PART3_DRILLS:
            self.assertIn(drill, validate)
        self.assertIn("release|bootstrap|deploy-static|deploy-live|netpol|replica-loss|db-failover|pitr|load|alert|"
                      "audit-outage) ;;", validate)
        self.assertIn("upgrade) upgrade_named=true ;;", validate)
        for check in ('[[ "$UPGRADE_FROM_REF" =~ ^(refs/heads/main|refs/tags/v',
                      'if [[ -n "$UPGRADE_FROM_DIGEST$UPGRADE_FROM_SHA" ]]; then',
                      '[[ "$UPGRADE_FROM_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]',
                      '[[ "$UPGRADE_FROM_SHA" =~ ^[0-9a-f]{40}$ ]]',
                      '[[ "$UPGRADE_FROM_DIGEST" != "$RELEASE_DIGEST" ]]', 'elif [[ "$upgrade_named" == true ]]; then'):
            self.assertIn(check, validate)
        self.assertNotRegex(validate, r"echo[^\n]*\$(RELEASE_DIGEST|SOURCE_SHA|SOURCE_REF|DRILLS|UPGRADE_FROM_[A-Z]+)")
        # The workflow and the kit accept the same refs: main, a release or a release candidate.
        shell = re.findall(r'"\$(?:SOURCE_REF|UPGRADE_FROM_REF)" =~ (\^\S+\$) \]\]', validate)
        self.assertEqual(len(shell), 2)
        source_ref = importlib.import_module("qualification_reference").SOURCE_REF
        for ref, accepted in (("refs/heads/main", True), ("refs/tags/v2.0.0", True), ("refs/tags/v2.0.0-rc.1", True),
                              ("refs/tags/v2.0.0-rc.0", False), ("refs/tags/v2.0.0-rc1", False),
                              ("refs/tags/v2.0.0-beta.1", False), ("refs/heads/other", False)):
            with self.subTest(ref=ref):
                self.assertEqual(bool(source_ref.fullmatch(ref)), accepted)
                for pattern in shell:
                    self.assertEqual(bool(re.search(pattern, ref)), accepted)
        self.assertLess(names.index("Validate the inputs"), names.index("Find and download the release's image evidence"))
        self.assertEqual(names.index("Validate the inputs"), 2)

    def test_the_job_and_its_drills_step_belong_to_no_one_part(self):
        # Changed on purpose for Part 2: the job and the step lose "Part 1"; the header names Parts 1 and 2.
        # Changed on purpose for Part 3: the header names Parts 1 to 3 and the load drill.
        self.assertIn("\n  reference-run:\n    name: reference-run\n", self.text)
        names = [re.search(r"^      - name: (.*)$", step, re.M).group(1) for step in self.steps]
        self.assertIn("Run the drills", names)
        self.assertEqual([name for name in names if "Part" in name], [])
        header = self.text.split("\nname: qualification-reference\n", 1)[0]
        self.assertIn("Parts 1 to 3", header)
        self.assertIn("db-failover", header)
        # Every Part 2 drill is built: nothing in the workflow says otherwise, and the header names upgrade's inputs.
        self.assertNotIn("being built", self.text)
        self.assertIn("when the upgrade-from inputs\n# name a promoted predecessor release, upgrade", header)
        self.assertIn("Part 3's load", header)
        self.assertIn("proves nothing about rate limiting under load", " ".join(header.replace("#", " ").split()))

    def test_the_predecessor_evidence_comes_only_from_a_promoting_ci_push_run(self):
        names = [re.search(r"^      - name: (.*)$", step, re.M).group(1) for step in self.steps]
        self.assertEqual(names.index("Find and download the predecessor's image evidence"),
                         names.index("Find and download the release's image evidence") + 1)
        step = step_named(self.steps, "Find and download the predecessor's image evidence")
        self.assertIn('if [[ -z "$UPGRADE_FROM_SHA" ]]; then', step)
        self.assertIn('echo "No predecessor release was given; the upgrade drill will not run."', step)
        self.assertLess(step.index("exit 0"), step.index("gh api"))
        self.assertIn("actions/workflows/ci.yml/runs?head_sha=${UPGRADE_FROM_SHA}&event=push&status=success", step)
        self.assertIn("select(.head_branch == env.REFERENCE_BRANCH)", step)
        self.assertIn('REFERENCE_BRANCH="${UPGRADE_FROM_REF#refs/heads/}"', step)
        self.assertIn('select(.name == "Promote checked image") | .conclusion', step)
        self.assertIn('[[ "$promoted" == "success" ]]', step)
        self.assertIn('--name "image-evidence-${UPGRADE_FROM_SHA}" --dir "$RUNNER_TEMP/upgrade-from-evidence"', step)
        for file in ("sbom.spdx.json", "image-index.oci.json"):
            self.assertIn(file, step)
        self.assertNotRegex(step, r"echo[^\n]*\$UPGRADE_FROM")
        # The driver gets the predecessor only when one was given, and its evidence from that step's directory.
        run = step_named(self.steps, "Run the drills")
        block = run[run.index("upgrade=()"):run.index("python scripts/qualification_reference.py run")]
        self.assertIn('if [[ -n "$UPGRADE_FROM_DIGEST" ]]; then', block)
        for argument in ('--upgrade-from-digest "$UPGRADE_FROM_DIGEST"', '--upgrade-from-sha "$UPGRADE_FROM_SHA"',
                         '--upgrade-from-ref "$UPGRADE_FROM_REF"',
                         '--upgrade-from-evidence-dir "$RUNNER_TEMP/upgrade-from-evidence"'):
            self.assertIn(argument, block)
        self.assertIn('--output-dir "$RUNNER_TEMP/reference-records" "${upgrade[@]}" "${selected[@]}"', run)

    def test_kind_kubectl_and_the_node_image_are_pinned_verified_and_recorded(self):
        pins = dict(re.findall(r"^      (KIND_VERSION|KIND_SHA256|KUBECTL_VERSION|KUBECTL_SHA256|KIND_NODE_IMAGE): (\S+)$",
                               self.text, re.M))
        self.assertEqual(len(pins), 5)
        self.assertRegex(pins["KIND_VERSION"], r"^v\d+\.\d+\.\d+$")
        self.assertRegex(pins["KUBECTL_VERSION"], r"^v\d+\.\d+\.\d+$")
        self.assertRegex(pins["KIND_SHA256"], r"^[0-9a-f]{64}$")
        self.assertRegex(pins["KUBECTL_SHA256"], r"^[0-9a-f]{64}$")
        node = re.fullmatch(r"kindest/node:(v\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}", pins["KIND_NODE_IMAGE"])
        self.assertIsNotNone(node)
        self.assertEqual(node.group(1), pins["KUBECTL_VERSION"])
        install = step_named(self.steps, "Install the pinned kind and kubectl")
        self.assertEqual(install.count("sha256sum --check --strict"), 2)
        for binary in ("kind", "kubectl"):
            download = install.index(f'--output "$bin/{binary}"')
            self.assertLess(download, install.index(f'  $bin/{binary}" | sha256sum --check --strict'))
        cluster = step_named(self.steps, "Create the throwaway kind cluster")
        self.assertIn('--image "$KIND_NODE_IMAGE"', cluster)
        self.assertIn("--config docs/deployment/qualification/reference/kind-config.yaml", cluster)
        controls = (ROOT / "docs/deployment/dependency-controls.md").read_text(encoding="utf-8")
        for value in pins.values():
            self.assertIn(value, controls)
        # Calico: one release, its manifest's sha256, and every image the manifest names by digest.
        calico = dict(re.findall(r"^      (CALICO_VERSION|CALICO_MANIFEST_SHA256): (\S+)$", self.text, re.M))
        self.assertEqual(len(calico), 2)
        self.assertRegex(calico["CALICO_VERSION"], r"^v\d+\.\d+\.\d+$")
        self.assertRegex(calico["CALICO_MANIFEST_SHA256"], r"^[0-9a-f]{64}$")
        images = calico_image_pins(self.text)
        self.assertEqual(len(images), len(set(images)))
        self.assertGreaterEqual(len(images), 3)
        for image in images:
            with self.subTest(image=image):
                pinned = re.fullmatch(r"quay\.io/calico/[a-z0-9-]+:(v\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}", image)
                self.assertIsNotNone(pinned, "every image comes from the open-source project, by digest")
                self.assertEqual(pinned.group(1), calico["CALICO_VERSION"])
        install = step_named(self.steps, "Install Calico and wait for the cluster")
        download = install.index('--output "$calico/calico.yaml"')
        self.assertIn("https://raw.githubusercontent.com/projectcalico/calico/${CALICO_VERSION}/manifests/calico.yaml",
                      install)
        check = install.index('echo "${CALICO_MANIFEST_SHA256}  $calico/calico.yaml" | sha256sum --check --strict')
        pin = install.index('python scripts/calico_manifest.py --manifest "$calico/calico.yaml" '
                            '--output "$calico/calico-pinned.yaml"')
        self.assertLess(download, check)
        self.assertLess(check, pin)
        self.assertEqual(install.count("calico.yaml"), 4, "nothing but the checksum and the pin script reads it")
        for value in [*calico.values(), *images]:
            self.assertIn(value, controls)
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for action in re.findall(r"uses: ([^\s.][^\s]*)", self.text):
            self.assertIn(f"uses: {action}", ci)

    def test_the_driver_gets_the_release_identity_explicitly(self):
        # Changed on purpose for Part 2: the step is "Run the drills".
        run = step_named(self.steps, "Run the drills")
        for argument in ('--context "kind-$CLUSTER"', '--kubectl "$bin/kubectl"', '--release-digest "$RELEASE_DIGEST"',
                         '--repository "$GITHUB_REPOSITORY"', '--source-sha "$SOURCE_SHA"',
                         '--source-ref "$SOURCE_REF"', '--evidence-dir "$RUNNER_TEMP/image-evidence"',
                         '--output-dir "$RUNNER_TEMP/reference-records"'):
            self.assertIn(argument, run)
        self.assertIn("python scripts/qualification_reference.py run", run)
        self.assertIn("GH_TOKEN: ${{ github.token }}", run)

    # Changed on purpose for Part 3: test_only_the_checked_evidence_is_uploaded_for_seven_days became
    # ReferenceLoadWorkflowTests.test_the_uploaded_artifact_holds_only_evidence_and_slo_summary.

    def test_the_release_evidence_comes_only_from_a_promoting_ci_push_run(self):
        checkout = step_named(self.steps, "Checkout")
        self.assertIn("persist-credentials: false", checkout)
        download = step_named(self.steps, "Find and download the release's image evidence")
        self.assertIn("actions/workflows/ci.yml/runs?head_sha=${SOURCE_SHA}&event=push&status=success", download)
        self.assertIn("select(.head_branch == env.REFERENCE_BRANCH)", download)
        self.assertIn('select(.name == "Promote checked image") | .conclusion', download)
        self.assertIn('[[ "$promoted" == "success" ]]', download)
        self.assertIn('--name "image-evidence-${SOURCE_SHA}"', download)
        for file in ("sbom.spdx.json", "image-index.oci.json"):
            self.assertIn(file, download)

    def test_the_failure_logs_come_only_from_an_allowlist_that_excludes_every_credential_workload(self):
        # Changed on purpose for Part 3: the allowlist also names the monitoring namespace's three workloads,
        # Prometheus, Alertmanager and the alert receiver stub, which handle no credential.
        diagnostics = step_named(self.steps, "Show the reference workloads on failure")
        self.assertIn("if: ${{ failure() && steps.cluster.outcome == 'success' }}", diagnostics)
        # Logs are chosen by label, never by walking every pod in a namespace.
        self.assertNotIn("--output name", diagnostics)
        self.assertEqual(diagnostics.count("cluster logs "), 1)
        self.assertIn('cluster logs --namespace "$1" --selector "$2" --all-containers', diagnostics)
        self.assertNotRegex(diagnostics, r"(?i)\bsecrets?\b|-o yaml|-o json|describe|configmap")
        shown = re.findall(r"^          show (\S+) '([a-z0-9./-]+) in \(([^)]*)\)'$", diagnostics, re.M)
        self.assertEqual([namespace for namespace, _, _ in shown], ["gg-ref", "gg-ref-deps", "gg-ref-monitoring"])
        selectors = {namespace: (key, {value.strip() for value in values.split(",")})
                     for namespace, key, values in shown}
        self.assertEqual(selectors["gg-ref-monitoring"], ("app.kubernetes.io/name", MONITORING_WORKLOADS))
        credentials = ("gg-ref-postgres-superuser", "gg-ref-role-passwords")

        def selected(item):
            namespace = item["metadata"].get("namespace")
            labels = item["spec"]["template"]["metadata"].get("labels") or {}
            key, values = selectors.get(namespace, (None, set()))
            return labels.get(key) in values
        named = objects(reference_files())
        printed = set()
        for kind in ("Deployment", "StatefulSet", "Job", "DaemonSet"):
            for name, item in named.get(kind, {}).items():
                template = json.dumps(item["spec"]["template"])
                sensitive = (any(secret in template for secret in credentials)
                             or "postgres:" in template or name.startswith("gg-ref-postgres"))
                if selected(item):
                    printed.add(name)
                    with self.subTest(workload=name):
                        self.assertFalse(sensitive, f"{kind} {name} handles PostgreSQL credentials")
        # The monitoring workloads are added to the overlay by Part 3's alert drill.
        self.assertEqual(printed - MONITORING_WORKLOADS, {"greengateway", "greengateway-migrate",
                                                          "greengateway-import", "gg-ref-jwks", "gg-ref-upstream",
                                                          "gg-ref-deny-target"})
        # The procedure names exactly what the job log can show.
        procedure = (ROOT / "docs/deployment/qualification.md").read_text(encoding="utf-8")
        for name in ("`greengateway-migrate`", "`greengateway-import`", "JWKS issuer", "deny target",
                     "`gg-ref-monitoring` Prometheus, Alertmanager and the alert receiver stub"):
            self.assertIn(name, " ".join(procedure.split()))


class ReferenceLoadWorkflowTests(unittest.TestCase):
    """The reference workflow's Part 3 changes for the load drill (#389), read as text: the drills check, the
    pinned Node.js and the upload of slo-summary.json beside evidence.json."""

    def setUp(self):
        self.text = REFERENCE_WORKFLOW.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.steps = workflow_steps(self.text)
        self.names = [re.search(r"^      - name: (.*)$", step, re.M).group(1) for step in self.steps]

    def test_the_uploaded_artifact_holds_only_evidence_and_slo_summary(self):
        uploads = [step for step in self.steps if "actions/upload-artifact@" in step]
        self.assertEqual(len(uploads), 1)
        upload = uploads[0]
        self.assertEqual(self.names[-2:], ["Check the evidence", "Upload the checked evidence"])
        self.assertIn("if: ${{ always() && steps.evidence.outcome == 'success' }}", upload)
        self.assertIn("name: qualification-reference-evidence-${{ github.run_id }}", upload)
        paths = re.search(r"\n          path: \|\n((?:            \S.*\n)+)", upload + "\n")
        self.assertIsNotNone(paths)
        # Exactly the two files, at the artifact's root: never the raw records, whose per-scenario load reports
        # name the target URL.
        self.assertEqual([line.strip() for line in paths.group(1).splitlines()],
                         ["${{ runner.temp }}/reference-records/evidence.json",
                          "${{ runner.temp }}/reference-records/slo-summary.json"])
        self.assertEqual(re.findall(r"^          (retention-days|if-no-files-found): (\S+)$", upload, re.M),
                         [("if-no-files-found", "error"), ("retention-days", "7")])
        self.assertNotIn("reference-records/load", self.text)
        # Only after the evidence check has accepted evidence.json and scanned the summary as one of load_slo's
        # records: the driver lists it there whenever it writes it, and the check step refuses a copy it did not.
        check = step_named(self.steps, "Check the evidence")
        self.assertIn("id: evidence", check)
        evidence = 'python scripts/qualification.py evidence "$records/evidence.json" --records-dir "$records"'
        self.assertIn(evidence, check)
        guard = re.search(r"python -c '([^']+)' \"\$records/evidence\.json\" \\\n +\|\| \{ echo \"::error::slo-summary"
                          r"\.json is not among the records the evidence check scanned\"; exit 1; \}", check)
        self.assertIsNotNone(guard)
        self.assertLess(check.index(evidence), check.index('if [[ -e "$records/slo-summary.json" ]]; then'))
        self.assertLess(check.index('if [[ -e "$records/slo-summary.json" ]]; then'), guard.start())
        template = json.loads((KIT / "evidence-template.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            for records, expected in ((["load.json", "slo-summary.json"], 0), (["load.json"], 1), ([], 1)):
                with self.subTest(records=records):
                    template["drills"]["load_slo"]["records"] = records
                    path.write_text(json.dumps(template), encoding="utf-8")
                    result = subprocess.run([sys.executable, "-c", guard.group(1), str(path)], capture_output=True,
                                            text=True, timeout=60)
                    self.assertEqual(result.returncode, expected, result.stderr)
        # The header says what leaves the runner.
        header = " ".join(self.text.split("\nname: qualification-reference\n", 1)[0].replace("#", " ").split())
        self.assertIn("Only evidence.json, and the load drill's slo-summary.json when that drill ran, are uploaded, "
                      "and only after `qualification.py evidence` has accepted them", header)

    def test_the_drills_input_accepts_every_reference_drill_and_nothing_else(self):
        qr = importlib.import_module("qualification_reference")
        validate = step_named(self.steps, "Validate the inputs")
        cases = re.findall(r"^              ([a-z|-]+)\) (.*)$", validate, re.M)
        self.assertEqual([action for _, action in cases], [";;", "upgrade_named=true ;;"])
        accepted = cases[0][0].split("|") + [cases[1][0]]
        self.assertEqual(sorted(accepted), sorted(qr.DRILLS))
        self.assertEqual(len(accepted), len(set(accepted)))
        self.assertIn('*) echo "::error::drills holds a name that is not a reference drill"; exit 2 ;;', validate)
        self.assertIn("names='^[a-z -]*$'", validate)
        self.assertIn('|| { echo "::error::drills holds only reference drill names separated by spaces"; exit 2; }',
                      validate)
        self.assertNotIn("Part 1 or Part 2", validate)
        description = re.search(r"^      drills:\n        description: (.*)$", self.text, re.M).group(1)
        # Changed on purpose for Part 2: every Part 2 drill is built, and upgrade runs only with a predecessor.
        self.assertEqual(description, "Drills to run, separated by spaces (empty runs every Part 1 and Part 2 drill, "
                                      "upgrade only with the upgrade-from inputs; Part 3's run only when named)")
        # Which drills an empty value runs is the driver's choice, and Part 3's are not among them.
        args = qr.build_parser().parse_args(["run", "--context", "kind-gg-ref", "--release-digest", RELEASE,
                                             "--repository", RELEASE_REPOSITORY, "--source-sha", SOURCE_SHA,
                                             "--source-ref", SOURCE_REF, "--evidence-dir", "."])
        self.assertFalse(set(qr.default_drills(args)) & set(qr.PART3))

    def test_node_is_set_up_by_the_shared_action_for_the_load_suite(self):
        setup = step_named(self.steps, "Set up pinned build tools")
        self.assertIn("uses: ./.github/actions/build-tools", setup)
        self.assertEqual(re.findall(r"^          (rust|node): (.*)$", setup, re.M),
                         [("rust", "none"), ("node", "'true'")])
        self.assertLess(self.names.index("Set up pinned build tools"), self.names.index("Run the drills"))
        # The shared contract's Node.js of .node-version and no other.
        self.assertNotIn("actions/setup-node", self.text)
        self.assertNotRegex(self.text, r"node-version(-file)?:")
        install = step_named(self.steps, "Install Calico and wait for the cluster")
        self.assertNotIn("which this job does not set up", install)
        self.assertIn("this job sets Node.js up for the load drill, and this step runs none",
                      " ".join(install.replace("#", " ").split()))


# The shape of Calico's calico.yaml where the pin script touches it: the CNI configuration in the
# calico-config ConfigMap and the image lines of calico-node and calico-kube-controllers.
CALICO_MANIFEST = """\
---
# Source: calico/templates/calico-config.yaml
kind: ConfigMap
apiVersion: v1
metadata:
  name: calico-config
  namespace: kube-system
data:
  veth_mtu: "0"
  cni_network_config: |-
    {
      "name": "k8s-pod-network",
      "cniVersion": "1.0.0",
      "plugins": [
        {
          "type": "calico",
          "log_level": "info",
          "mtu": __CNI_MTU__,
          "ipam": {
              "type": "calico-ipam"
          },
          "policy": {
              "type": "k8s"
          }
        },
        {
          "type": "portmap",
          "snat": true,
          "capabilities": {"portMappings": true}
        }
      ]
    }
---
kind: DaemonSet
apiVersion: apps/v1
metadata:
  name: calico-node
  namespace: kube-system
spec:
  template:
    spec:
      initContainers:
        - name: install-cni
          image: quay.io/calico/calico:v3.33.1
          imagePullPolicy: IfNotPresent
        - name: cni-plugins
          image: quay.io/calico/third-party-cni-plugins:v3.33.1
      containers:
        - name: calico-node
          image: quay.io/calico/node:v3.33.1
          env:
            # - name: CALICO_IPV4POOL_CIDR
            #   value: "192.168.0.0/16"
            - name: FELIX_HEALTHENABLED
              value: "true"
---
kind: Deployment
apiVersion: apps/v1
metadata:
  name: calico-kube-controllers
  namespace: kube-system
spec:
  template:
    spec:
      containers:
        - name: calico-kube-controllers
          image: quay.io/calico/calico:v3.33.1
"""
CALICO_PINS = {"quay.io/calico/calico:v3.33.1": "sha256:" + "a" * 64,
               "quay.io/calico/node:v3.33.1": "sha256:" + "b" * 64,
               "quay.io/calico/third-party-cni-plugins:v3.33.1": "sha256:" + "c" * 64}


def calico_pin_list(pins=CALICO_PINS):
    return " ".join(f"{image}@{digest}" for image, digest in pins.items())


class ReferenceCalicoTests(unittest.TestCase):
    """The reference cluster's network plugin: the kind configuration, the Calico install in the
    reference workflow (read as text) and scripts/calico_manifest.py, run offline on a small manifest."""

    @classmethod
    def setUpClass(cls):
        cls.cm = importlib.import_module("calico_manifest")

    def setUp(self):
        self.text = REFERENCE_WORKFLOW.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.steps = workflow_steps(self.text)
        self.directory = Path(tempfile.mkdtemp(prefix="gg-calico-test-"))
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)

    def pin(self, manifest=CALICO_MANIFEST, pins=None):
        return self.cm.pin_images(manifest, self.cm.parse_pins(calico_pin_list() if pins is None else pins))

    def test_the_kind_configuration_disables_kindnet_and_keeps_both_ranges(self):
        kind = q.load_documents(str(REFERENCE_KIND_CONFIG), "kind config")[0]
        self.assertIn(kind["networking"]["disableDefaultCNI"], (True, "true"))
        self.assertRegex(REFERENCE_KIND_CONFIG.read_text(encoding="utf-8"), r"\n  disableDefaultCNI: true\n")
        self.assertEqual((kind["networking"]["podSubnet"], kind["networking"]["serviceSubnet"]),
                         ("10.244.0.0/16", "10.96.0.0/16"))
        ranges = importlib.import_module("qualification_reference").cluster_ranges()
        self.assertEqual({name: str(network) for name, network in ranges.items()},
                         {"podSubnet": "10.244.0.0/16", "serviceSubnet": "10.96.0.0/16"})
        self.assertIn("Calico", REFERENCE_KIND_CONFIG.read_text(encoding="utf-8"))

    def test_the_workflow_installs_calico_between_the_cluster_and_the_drills(self):
        names = [re.search(r"^      - name: (.*)$", step, re.M).group(1) for step in self.steps]
        cluster = names.index("Create the throwaway kind cluster")
        self.assertEqual(names[cluster + 1], "Install Calico and wait for the cluster")
        # Changed on purpose for Part 2: the drill step is "Run the drills".
        self.assertEqual(names[cluster + 2], "Run the drills")
        # Without a network plugin the node never becomes Ready, so kind must not wait for it.
        self.assertNotIn("--wait", step_named(self.steps, "Create the throwaway kind cluster"))
        install = step_named(self.steps, "Install Calico and wait for the cluster")
        self.assertRegex(install, r"\n        timeout-minutes: \d+\n")
        self.assertNotRegex(install, r"\n        if:")
        # Only the pinned manifest is applied; the CRD bundle is too large for a client-side apply.
        self.assertIn('cluster create --filename "$calico/calico-pinned.yaml"', install)
        self.assertNotRegex(install, r"cluster (apply|replace)")
        self.assertEqual(install.count("--filename"), 2)
        # The authoritative check: kubectl's own parse of the pinned manifest, rendered by a client
        # dry run to a file (never to the log) and checked, both before the create that applies it.
        render = re.findall(r"^.*--dry-run.*$", install, re.M)
        self.assertEqual(render, ['          if ! cluster create --dry-run=client --output json '
                                  '--filename "$calico/calico-pinned.yaml" > "$rendered"; then'])
        self.assertIn('\n          rendered="$RUNNER_TEMP/calico-rendered.json"\n', install)
        pin = install.index('python scripts/calico_manifest.py --manifest "$calico/calico.yaml"')
        dry_run = install.index(render[0].strip())
        check = install.index('if ! python scripts/calico_manifest.py --check-rendered "$rendered"; then')
        applying = install.index('cluster create --filename "$calico/calico-pinned.yaml"')
        self.assertLess(install.index('rendered="$RUNNER_TEMP'), dry_run)
        self.assertLess(pin, dry_run)
        self.assertLess(dry_run, check)
        self.assertLess(check, applying)
        for failed in ("kubectl could not render the pinned Calico manifest",
                       "kubectl's parse of the pinned Calico manifest was refused; "
                       "the calico_manifest lines above in this step's log say why"):
            self.assertRegex(install[:applying],
                             r'echo "::error::' + re.escape(failed) + r'"\n +show_calico\n +exit 1\n')
        # The rendered file is read by the check and by nothing else.
        self.assertEqual(install.count('"$rendered"'), 2)
        self.assertNotRegex(install[install.index("        run: |"):], r"\bnode\b")
        waits = re.findall(r"^          wait_for \"[^\"]+\" (.*)$", install, re.M)
        self.assertEqual(waits, [
            'rollout status "daemonset/$CALICO_DAEMONSET" --namespace kube-system --timeout 300s',
            "wait --for condition=Ready nodes --all --timeout 300s",
            "rollout status deployment/calico-kube-controllers --namespace kube-system --timeout 300s",
            "rollout status deployment/coredns --namespace kube-system --timeout 300s"])
        self.assertLess(install.index("cluster create --filename"), install.index("wait_for \""))
        # The pin list and the policy setting reach the script only through the job's environment.
        self.assertRegex(self.text, r"\n      CALICO_POLICY_SETUP_TIMEOUT_SECONDS: \"\d+\"\n")
        self.assertNotRegex(install, r"CALICO_(IMAGES|POLICY_SETUP_TIMEOUT_SECONDS)")

    def test_calico_uses_the_kind_pod_range_and_failures_show_status_and_events_only(self):
        install = step_named(self.steps, "Install Calico and wait for the cluster")
        self.assertIn('from qualification_reference import cluster_ranges; print(cluster_ranges()["podSubnet"])',
                      install)
        self.assertIn("cluster get ippools.crd.projectcalico.org --output 'jsonpath={.items[*].spec.cidr}'", install)
        self.assertIn('[[ "$pools" == "$pod_range" ]]', install)
        self.assertLess(install.index("deployment/coredns"), install.index("ippools.crd.projectcalico.org"))
        show = re.search(r"\n          show_calico\(\) \{\n(.*?)\n          \}\n", install, re.S)
        self.assertIsNotNone(show)
        self.assertEqual(re.findall(r"cluster get (\S+)", show.group(1)), ["nodes", "pods", "events"])
        # The one JSON output is the dry-run render, which goes to a file and never to the log.
        rendered = ' --dry-run=client --output json --filename "$calico/calico-pinned.yaml" > "$rendered"; then'
        self.assertEqual(install.count(rendered), 1)
        self.assertNotRegex(install.replace(rendered, ""), r"(?i)\bsecrets?\b|-o yaml|-o json|--output (yaml|json)|"
                                                           r"describe|configmap|cluster logs")
        self.assertEqual(install.count("show_calico\n"), install.count("::error::"))

    def test_every_image_is_pinned_by_digest_and_nothing_else_changes(self):
        pinned = self.pin()
        before, after = CALICO_MANIFEST.splitlines(keepends=True), pinned.splitlines(keepends=True)
        self.assertEqual(len(before), len(after))
        changed = [(old, new) for old, new in zip(before, after) if old != new]
        self.assertEqual(len(changed), 4)
        for old, new in changed:
            image = old.split("image: ", 1)[1].strip()
            self.assertEqual(new, old.replace(image, f"{image}@{CALICO_PINS[image]}"))
        self.assertEqual(len(re.findall(r"image: \S+@sha256:[0-9a-f]{64}\n", pinned)), 4)
        # Line endings and every byte outside the image values are kept as they were.
        crlf = CALICO_MANIFEST.replace("\n", "\r\n")
        self.assertEqual(self.pin(crlf), pinned.replace("\n", "\r\n"))

    def test_an_unpinned_image_an_unused_pin_and_a_tag_are_refused(self):
        refused = {
            "unpinned": (CALICO_MANIFEST.replace("calico/node:", "calico/flannel:"), None, "has no pin"),
            "unused pin": (CALICO_MANIFEST, calico_pin_list() + " quay.io/calico/whisker:v3.33.1@sha256:" + "d" * 64,
                           "is not used"),
            "pin by tag": (CALICO_MANIFEST, calico_pin_list().replace("@sha256:" + "b" * 64, ""), "name:tag@sha256"),
            "pin without a tag": (CALICO_MANIFEST, calico_pin_list().replace("node:v3.33.1@", "node@"),
                                  "name:tag@sha256"),
            "duplicate pin": (CALICO_MANIFEST, calico_pin_list() + " quay.io/calico/node:v3.33.1@sha256:" + "e" * 64,
                              "twice"),
            "image without a tag": (CALICO_MANIFEST.replace("calico/node:v3.33.1", "calico/node"), None,
                                    "not name:tag"),
            "image already by digest": (CALICO_MANIFEST.replace("calico/node:v3.33.1",
                                                                "calico/node:v3.33.1@sha256:" + "b" * 64), None,
                                        "not name:tag"),
            "quoted image": (CALICO_MANIFEST.replace("image: quay.io/calico/node:v3.33.1",
                                                     'image: "quay.io/calico/node:v3.33.1"'), None, "not name:tag"),
            "flow-style image": (CALICO_MANIFEST.replace("        - name: cni-plugins\n",
                                                         "        - {name: x, image: quay.io/calico/node:v3.33.1}\n"
                                                         "        - name: cni-plugins\n"), None, "image"),
            # Other YAML spellings of the image key, which Kubernetes reads as `image` too.
            **{f"extra container with {form}": (
                CALICO_MANIFEST.replace("        - name: cni-plugins\n",
                                        f"        - name: extra\n{lines}        - name: cni-plugins\n"),
                None, message)
               for form, lines, message in (
                   ("a space before the colon", "          image : evil.example/x:latest\n", "not name:tag"),
                   ("a double-quoted key", '          "image": evil.example/x:latest\n', "not name:tag"),
                   ("a single-quoted key", "          'image': evil.example/x:latest\n", "not name:tag"),
                   ("a capitalised key", "          Image: evil.example/x:latest\n", "not name:tag"),
                   ("an explicit key", "          ? image\n          : evil.example/x:latest\n", "not name:tag"),
                   ("a JSON flow mapping", '          {"image":"evil.example/x:latest"}\n', "not name:tag"),
                   ("a hex escape in the key", '          "im' + "\\x61" + 'ge": evil.example/x:latest\n',
                    "escape"),
                   ("a unicode escape in the key", '          "' + "\\u0069" + 'mage": evil.example/x:latest\n',
                    "escape"),
                   ("a key joined across lines", '          ? "ima' + "\\" + '\n            ge"\n'
                                                 "          : evil.example/x:latest\n", "escape"))},
            "no images": ("kind: ConfigMap\n", None, "names no image"),
            "empty pin list": (CALICO_MANIFEST, "", "no pins"),
        }
        for case, (manifest, pins, message) in refused.items():
            with self.subTest(case=case):
                with self.assertRaises(self.cm.ManifestError) as raised:
                    self.pin(manifest, pins)
                self.assertIn(message, str(raised.exception))

    def test_the_policy_setup_timeout_is_set_in_the_calico_cni_plugin_only(self):
        pinned = self.pin()
        configured = self.cm.set_policy_setup_timeout(pinned, 10)
        before, after = pinned.splitlines(keepends=True), configured.splitlines(keepends=True)
        self.assertEqual(len(after), len(before) + 1)
        added = [line for line in after if line not in before]
        self.assertEqual(added, ['          "policy_setup_timeout_seconds": 10,\n'])
        self.assertEqual([line for line in after if line not in added], before)
        block = re.search(r"  cni_network_config: \|-\n((?:    .*\n)+)", configured).group(1)
        plugins = json.loads(block.replace("__CNI_MTU__", "0"))["plugins"]
        self.assertEqual(plugins[0]["type"], "calico")
        self.assertEqual(plugins[0]["policy_setup_timeout_seconds"], 10)
        self.assertNotIn("policy_setup_timeout_seconds", plugins[1])
        for case, manifest in {"set already": configured,
                               "no calico plugin": pinned.replace('"type": "calico",', '"type": "other",'),
                               "two calico plugins": pinned.replace('"type": "portmap",', '"type": "calico",')}.items():
            with self.subTest(case=case), self.assertRaises(self.cm.ManifestError):
                self.cm.set_policy_setup_timeout(manifest, 10)
        for seconds in ("0", "-1", "61", "ten", "1.5", ""):
            with self.subTest(seconds=seconds), self.assertRaises(self.cm.ManifestError):
                self.cm.parse_timeout(seconds)
        self.assertEqual(self.cm.parse_timeout("10"), 10)

    def test_the_command_reads_its_values_from_the_environment_and_writes_the_pinned_manifest(self):
        source, output = self.directory / "calico.yaml", self.directory / "calico-pinned.yaml"
        source.write_bytes(CALICO_MANIFEST.encode("utf-8"))
        environment = {"CALICO_IMAGES": calico_pin_list(), "CALICO_POLICY_SETUP_TIMEOUT_SECONDS": "10"}
        argv = ["--manifest", str(source), "--output", str(output)]
        with mock.patch.dict(os.environ, environment):
            code, printed = captured(self.cm.main, argv)
        self.assertEqual(code, 0, printed)
        expected = self.cm.set_policy_setup_timeout(self.pin(), 10)
        self.assertEqual(output.read_bytes(), expected.encode("utf-8"))
        for image, digest in CALICO_PINS.items():
            self.assertIn(f"{image}@{digest}", printed)
        self.assertIn("policy_setup_timeout_seconds 10", printed)
        # A refusal exits 1, names the problem, and leaves no pinned manifest behind.
        output.unlink()
        for missing in ("CALICO_IMAGES", "CALICO_POLICY_SETUP_TIMEOUT_SECONDS"):
            with self.subTest(missing=missing), mock.patch.dict(os.environ, environment):
                del os.environ[missing]
                code, printed = captured(self.cm.main, argv)
                self.assertEqual(code, 1)
                self.assertIn(missing, printed)
                self.assertFalse(output.exists())
        with mock.patch.dict(os.environ, {**environment, "CALICO_IMAGES": calico_pin_list()[:-1] + "x"}):
            code, printed = captured(self.cm.main, argv)
        self.assertEqual((code, output.exists()), (1, False))
        # It never fetches anything: only the standard library's file and text handling.
        script = (ROOT / "scripts/calico_manifest.py").read_text(encoding="utf-8")
        imported = set(re.findall(r"^(?:import|from) ([a-z_.]+)", script, re.M))
        self.assertLessEqual(imported, {"argparse", "json", "os", "pathlib", "re", "sys"})

    # kubectl's own parse of the pinned manifest, as `create --dry-run=client --output json` prints it.

    @classmethod
    def rendered_workloads(cls, images=None):
        """The manifest's two workloads, a DaemonSet and a Deployment; between them they use every pin."""
        return cls.every_workload_kind(images)[:2]

    @staticmethod
    def plain_objects():
        """One object of each kind the manifest holds besides its two workloads; none names an image."""
        return [
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "calico-node"}},
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "calico-config"},
             "data": {"veth_mtu": "0"}},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
             "metadata": {"name": "calico-node"}, "rules": []},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
             "metadata": {"name": "calico-node"}, "subjects": []},
            {"apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
             "metadata": {"name": "calico-kube-controllers"}, "spec": {"maxUnavailable": 1}},
        ]

    @staticmethod
    def every_workload_kind(images=None):
        """One object of each workload kind, with pinned images in containers and initContainers: the
        manifest's DaemonSet and Deployment first, then a Job, a CronJob and a Pod, which it does not hold."""
        pinned = [f"{image}@{digest}" for image, digest in CALICO_PINS.items()]
        a, b, c = images or pinned

        def pod_spec(main, init):
            return {"initContainers": [{"name": "init", "image": init}], "containers": [{"name": "main", "image": main}]}

        def template(main, init):
            return {"metadata": {"labels": {"app": "x"}}, "spec": pod_spec(main, init)}

        return [
            {"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": {"name": "calico-node"},
             "spec": {"template": template(b, a)}},
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "calico-kube-controllers"},
             "spec": {"template": template(a, c)}},
            {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"name": "job"},
             "spec": {"template": template(c, a)}},
            {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "cron"},
             "spec": {"jobTemplate": {"spec": {"template": template(a, b)}}}},
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pod"}, "spec": pod_spec(c, b)},
        ]

    @staticmethod
    def pod_spec_of(item):
        spec = item["spec"]
        spec = spec.get("jobTemplate", {}).get("spec", spec)
        return spec["template"]["spec"] if "template" in spec else spec

    @staticmethod
    def schema_crd():
        return {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
                "metadata": {"name": "felixconfigurations.crd.projectcalico.org"},
                "spec": {"versions": [{"schema": {"openAPIV3Schema": {"properties": {
                    "image": {"type": "string", "description": "a property name, not an image"}}}}}]}}

    def check(self, objects, shape="stream", pins=None):
        if shape == "stream":
            text = "\n".join(json.dumps(item, indent=4) for item in objects) + "\n"
        else:
            text = json.dumps({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": objects}, indent=4)
        return self.cm.check_rendered(text, self.cm.parse_pins(calico_pin_list() if pins is None else pins))

    def test_the_rendered_check_accepts_every_kind_the_manifest_holds_in_both_shapes(self):
        objects = [self.schema_crd(), *self.plain_objects(), *self.rendered_workloads()]
        self.assertEqual({(item["apiVersion"], item["kind"]) for item in objects}, self.cm.KNOWN_KINDS)
        for shape in ("stream", "list"):
            with self.subTest(shape=shape):
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(self.check(objects, shape), (8, 4))
                self.assertEqual(stderr.getvalue(), "")
        # Compact output with no separator between documents is a stream too.
        compact = "".join(json.dumps(item, separators=(",", ":")) for item in objects)
        self.assertEqual(self.cm.check_rendered(compact, self.cm.parse_pins(calico_pin_list())), (8, 4))

    def test_the_known_kinds_are_the_eight_of_the_pinned_manifest_and_are_recorded(self):
        self.assertEqual(self.cm.KNOWN_KINDS, frozenset({
            ("apiextensions.k8s.io/v1", "CustomResourceDefinition"), ("apps/v1", "DaemonSet"),
            ("apps/v1", "Deployment"), ("policy/v1", "PodDisruptionBudget"),
            ("rbac.authorization.k8s.io/v1", "ClusterRole"), ("rbac.authorization.k8s.io/v1", "ClusterRoleBinding"),
            ("v1", "ConfigMap"), ("v1", "ServiceAccount")}))
        controls = (ROOT / "docs/deployment/dependency-controls.md").read_text(encoding="utf-8")
        section = controls[controls.index("\n## Reference run tools\n"):]
        section = section[:section.index("\n## ", 1)]
        recorded = set(re.findall(r"`([A-Za-z]+)`\s+\(`([a-z0-9./]+)`\)", section))
        self.assertEqual({(version, kind) for kind, version in recorded}, self.cm.KNOWN_KINDS)

    def test_the_rendered_check_refuses_a_kind_the_manifest_is_not_known_to_hold(self):
        """Pinned images, or no image at all, do not excuse an object of another kind."""
        job, cron, pod = self.every_workload_kind()[2:]
        node = f"quay.io/calico/node:v3.33.1@{CALICO_PINS['quay.io/calico/node:v3.33.1']}"
        template = {"spec": {"containers": [{"name": "main", "image": node}]}}

        def other(version, kind, **fields):
            return {"apiVersion": version, "kind": kind, "metadata": {"name": "extra"}, **fields}

        admission = "admissionregistration.k8s.io"
        refused = {
            "a Job with pinned images": (job, "batch/v1 Job/job"),
            "a CronJob with pinned images": (cron, "batch/v1 CronJob/cron"),
            "a Pod with pinned images": (pod, "v1 Pod/pod"),
            "a StatefulSet": (other("apps/v1", "StatefulSet", spec={"template": template}),
                              "apps/v1 StatefulSet/extra"),
            "a ReplicaSet": (other("apps/v1", "ReplicaSet", spec={"template": template}), "apps/v1 ReplicaSet/extra"),
            "a mutating webhook": (other(f"{admission}/v1", "MutatingWebhookConfiguration", webhooks=[
                {"name": "pods.example.com", "clientConfig": {"url": "https://hook.example/mutate"}}]),
                f"{admission}/v1 MutatingWebhookConfiguration/extra"),
            "a validating webhook": (other(f"{admission}/v1", "ValidatingWebhookConfiguration", webhooks=[]),
                                     f"{admission}/v1 ValidatingWebhookConfiguration/extra"),
            "a mutating admission policy": (other(f"{admission}/v1", "MutatingAdmissionPolicy", spec={
                "mutations": [{"patchType": "JSONPatch"}]}), f"{admission}/v1 MutatingAdmissionPolicy/extra"),
            "a mutating admission policy, beta": (other(f"{admission}/v1beta1", "MutatingAdmissionPolicy"),
                                                  f"{admission}/v1beta1 MutatingAdmissionPolicy/extra"),
            "its binding": (other(f"{admission}/v1", "MutatingAdmissionPolicyBinding", spec={"policyName": "extra"}),
                            f"{admission}/v1 MutatingAdmissionPolicyBinding/extra"),
            "a validating admission policy": (other(f"{admission}/v1", "ValidatingAdmissionPolicy"),
                                              f"{admission}/v1 ValidatingAdmissionPolicy/extra"),
            "an aggregated API": (other("apiregistration.k8s.io/v1", "APIService"),
                                  "apiregistration.k8s.io/v1 APIService/extra"),
            "a Calico resource": (other("crd.projectcalico.org/v1", "FelixConfiguration",
                                        spec={"endpointStatusPathPrefix": "/elsewhere"}),
                                  "crd.projectcalico.org/v1 FelixConfiguration/extra"),
            "a Secret": (other("v1", "Secret", data={"token": "SECRET-MARKER"}), "v1 Secret/extra"),
            "a Service": (other("v1", "Service"), "v1 Service/extra"),
            "a Namespace": (other("v1", "Namespace"), "v1 Namespace/extra"),
            "a namespaced Role": (other("rbac.authorization.k8s.io/v1", "Role"),
                                  "rbac.authorization.k8s.io/v1 Role/extra"),
            "a known kind in another API version": (other("extensions/v1beta1", "DaemonSet",
                                                          spec={"template": template}),
                                                    "extensions/v1beta1 DaemonSet/extra"),
            "a beta CustomResourceDefinition": (other("apiextensions.k8s.io/v1beta1", "CustomResourceDefinition"),
                                                "apiextensions.k8s.io/v1beta1 CustomResourceDefinition/extra"),
            "a known kind in another group": (other("example.com/v1", "ConfigMap"), "example.com/v1 ConfigMap/extra"),
            "a kind in another case": (other("apps/v1", "daemonset"), "apps/v1 daemonset/extra"),
            "a kind with a trailing space": (other("apps/v1", "DaemonSet "), "apps/v1 DaemonSet?/extra"),
            "no kind": ({"apiVersion": "v1", "metadata": {"name": "extra"}}, "v1 ?/extra"),
            "no apiVersion": ({"kind": "ConfigMap", "metadata": {"name": "extra"}}, "? ConfigMap/extra"),
            "a kind that is not a string": (other("v1", ["ConfigMap"]), "v1 ?/extra"),
            "an apiVersion that is not a string": (other({"group": "v1"}, "ConfigMap"), "? ConfigMap/extra"),
            "a List whose items are not a list": ({"apiVersion": "v1", "kind": "List", "items": {"a": 1}},
                                                  "v1 List/?"),
        }
        for case, (extra, named) in refused.items():
            for shape in ("stream", "list"):
                with self.subTest(case=case, shape=shape):
                    stream = io.StringIO()
                    with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError) as raised:
                        self.check([self.schema_crd(), *self.plain_objects(), *self.rendered_workloads(), extra],
                                   shape)
                    self.assertEqual(str(raised.exception), "1 rendered object(s) are of a kind the pinned "
                                                            "Calico manifest is not known to hold")
                    self.assertEqual(stream.getvalue(), "calico_manifest: a kind the pinned manifest is not "
                                                        f"known to hold: {named}\n")
        # Each one is named, and an unpinned image in one of them is reported as well, and first.
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError) as raised:
            self.check([*self.rendered_workloads(), job, cron])
        self.assertIn("2 rendered object(s) are of a kind", str(raised.exception))
        self.assertEqual(stream.getvalue().count("not known to hold: batch/v1 "), 2)
        job["spec"]["template"]["spec"]["containers"][0]["image"] = "evil.example/x:latest"
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError) as raised:
            self.check([*self.rendered_workloads(), job])
        self.assertEqual(str(raised.exception), "1 rendered object(s) name an image that is not exactly a pin; "
                         "1 rendered object(s) are of a kind the pinned Calico manifest is not known to hold")
        self.assertEqual(stream.getvalue().splitlines(), [
            "calico_manifest: an image that is not a pin, in Job/job",
            "calico_manifest: a kind the pinned manifest is not known to hold: batch/v1 Job/job"])

    def test_the_rendered_check_refuses_a_known_kind_that_carries_items(self):
        """Kubernetes' decoder reads any object with an `items` field as a list of further objects."""
        hook = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
                "metadata": {"name": "hidden"}, "webhooks": [{"name": "pods.example.com"}]}
        for case, items in {"a webhook inside": [hook], "an empty list": [], "null": None, "a string": "x"}.items():
            for shape in ("stream", "list"):
                with self.subTest(case=case, shape=shape):
                    carrier = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "carrier"},
                               "items": items}
                    stream = io.StringIO()
                    with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError) as raised:
                        self.check([self.schema_crd(), *self.rendered_workloads(), carrier], shape)
                    self.assertEqual(str(raised.exception), "1 rendered object(s) are not a List and carry items")
                    self.assertEqual(stream.getvalue(), "calico_manifest: an object that is not a List carries "
                                                        "items: v1 ConfigMap/carrier\n")
        # A workload and a CustomResourceDefinition that carry items are refused in the same way.
        for index, named in ((0, "apiextensions.k8s.io/v1 CustomResourceDefinition/"
                                 "felixconfigurations.crd.projectcalico.org"), (1, "apps/v1 DaemonSet/calico-node")):
            with self.subTest(named=named):
                objects = [self.schema_crd(), *self.rendered_workloads()]
                objects[index]["items"] = [hook]
                stream = io.StringIO()
                with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError) as raised:
                    self.check(objects)
                self.assertEqual(str(raised.exception), "1 rendered object(s) are not a List and carry items")
                self.assertEqual(stream.getvalue(),
                                 f"calico_manifest: an object that is not a List carries items: {named}\n")
        # Only a top-level `items` makes a list: the key list of a ConfigMap volume is an ordinary field.
        objects = self.rendered_workloads()
        objects[0]["spec"]["template"]["spec"]["volumes"] = [
            {"name": "config", "configMap": {"name": "calico-config", "items": [{"key": "k", "path": "p"}]}}]
        self.assertEqual(self.check(objects), (2, 4))

    def test_the_refusal_names_every_reason_that_applies_in_one_line(self):
        hook = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
                "metadata": {"name": "hook"}}
        objects = [
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "tagged"},
             "data": {"image": "evil.example/x:latest"}},
            hook,
            {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "carrier"}, "items": [hook]},
        ]
        calico = f"quay.io/calico/calico:v3.33.1@{CALICO_PINS['quay.io/calico/calico:v3.33.1']}"
        for shape in ("stream", "list"):
            with self.subTest(shape=shape):
                stream = io.StringIO()
                with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError) as raised:
                    self.check(objects, shape)
                self.assertEqual(str(raised.exception), "; ".join((
                    "1 rendered object(s) name an image that is not exactly a pin",
                    "1 rendered object(s) are of a kind the pinned Calico manifest is not known to hold",
                    "1 rendered object(s) are not a List and carry items",
                    "the rendered output has no object with containers",
                    f"3 pin(s) are not used by the rendered objects, such as {calico}")))
                self.assertEqual(stream.getvalue().splitlines(), [
                    "calico_manifest: an image that is not a pin, in ConfigMap/tagged",
                    "calico_manifest: a kind the pinned manifest is not known to hold: "
                    "admissionregistration.k8s.io/v1 MutatingWebhookConfiguration/hook",
                    "calico_manifest: an object that is not a List carries items: v1 ServiceAccount/carrier"])
        # An unpinned image leaves its pin unused, and both are named.
        workloads = self.rendered_workloads()
        workloads[0]["spec"]["template"]["spec"]["containers"][0]["image"] = "evil.example/x:latest"
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(self.cm.ManifestError) as raised:
            self.check(workloads)
        self.assertEqual(str(raised.exception),
                         "1 rendered object(s) name an image that is not exactly a pin; 1 pin(s) are not used by "
                         f"the rendered objects, such as quay.io/calico/node:v3.33.1@"
                         f"{CALICO_PINS['quay.io/calico/node:v3.33.1']}")
        # An object of an unknown kind beside no workload at all: both are named.
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(self.cm.ManifestError) as raised:
            self.check([self.schema_crd(), hook])
        self.assertEqual(str(raised.exception), "; ".join((
            "1 rendered object(s) are of a kind the pinned Calico manifest is not known to hold",
            "the rendered output has no object with containers",
            f"3 pin(s) are not used by the rendered objects, such as {calico}")))

    def test_a_refusal_prints_each_field_without_unusual_characters_and_cut_to_80(self):
        hostile = {"apiVersion": "v1\x1b[31m\n" + "a" * 100, "kind": "Pod\x1b]0;x\x07\n‮",
                   "metadata": {"name": "n\r\nname " + "x" * 100},
                   "spec": {"containers": [{"name": "main", "image": "evil.example/x:latest\nforged line"}]}}
        version, kind, name = "v1??31m?" + "a" * 72, "Pod??0?x???", "n??name?" + "x" * 72
        self.assertEqual((len(version), len(name)), (80, 80))
        for shape in ("stream", "list"):
            with self.subTest(shape=shape):
                stream = io.StringIO()
                with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError) as raised:
                    self.check([*self.rendered_workloads(), hostile], shape)
                self.assertEqual(stream.getvalue(), "".join(line + "\n" for line in (
                    f"calico_manifest: an image that is not a pin, in {kind}/{name}",
                    f"calico_manifest: a kind the pinned manifest is not known to hold: {version} {kind}/{name}")))
                self.assertEqual(str(raised.exception),
                                 "1 rendered object(s) name an image that is not exactly a pin; 1 rendered object(s) "
                                 "are of a kind the pinned Calico manifest is not known to hold")
        # Fields that are not strings, or are missing, print as a question mark.
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError):
            self.check([*self.rendered_workloads(), {"apiVersion": 1, "kind": None, "metadata": "none"}])
        self.assertEqual(stream.getvalue(),
                         "calico_manifest: a kind the pinned manifest is not known to hold: ? ?/?\n")

    def test_the_rendered_check_reads_image_volumes_and_ephemeral_containers(self):
        node = f"quay.io/calico/node:v3.33.1@{CALICO_PINS['quay.io/calico/node:v3.33.1']}"
        refused = {
            "an image volume by tag": {"volumes": [{"name": "v", "image": {"reference": "evil.example/x:latest",
                                                                         "pullPolicy": "IfNotPresent"}}]},
            # The check reads an image as one pinned string; it does not read into a volume's source.
            "an image volume naming a pin": {"volumes": [{"name": "v", "image": {"reference": node}}]},
            "an ephemeral container by tag": {"ephemeralContainers": [{"name": "debug",
                                                                       "image": "evil.example/x:latest"}]},
        }
        for case, fields in refused.items():
            for index in range(2):
                with self.subTest(case=case, index=index), contextlib.redirect_stderr(io.StringIO()) as stderr:
                    objects = self.rendered_workloads()
                    objects[index]["spec"]["template"]["spec"].update(fields)
                    with self.assertRaises(self.cm.ManifestError) as raised:
                        self.check(objects)
                    self.assertIn("1 rendered object(s) name an image that is not exactly a pin",
                                  str(raised.exception))
                    self.assertNotIn("evil.example", stderr.getvalue())
        objects = self.rendered_workloads()
        objects[0]["spec"]["template"]["spec"]["ephemeralContainers"] = [{"name": "debug", "image": node}]
        self.assertEqual(self.check(objects), (2, 5))

    def test_the_rendered_check_refuses_any_image_that_is_not_exactly_a_pin_anywhere(self):
        node = f"quay.io/calico/node:v3.33.1@{CALICO_PINS['quay.io/calico/node:v3.33.1']}"
        bad_images = {
            "by tag": "quay.io/calico/node:v3.33.1",
            "unpinned": "evil.example/x:latest@sha256:" + "f" * 64,
            "pinned name, other digest": "quay.io/calico/node:v3.33.1@sha256:" + "f" * 64,
            "digest without the tag": "quay.io/calico/node@" + CALICO_PINS["quay.io/calico/node:v3.33.1"],
            "padded": f" {node}",
        }
        # An image is read in every workload kind, whether or not the manifest holds that kind.
        for case, bad in bad_images.items():
            for index, where in [(index, where) for index in range(5) for where in ("containers", "initContainers")]:
                objects = self.every_workload_kind()
                self.pod_spec_of(objects[index])[where][0]["image"] = bad
                for shape in ("stream", "list"):
                    with self.subTest(case=case, kind=objects[index]["kind"], where=where, shape=shape):
                        stream = io.StringIO()
                        with contextlib.redirect_stderr(stream), self.assertRaises(self.cm.ManifestError) as raised:
                            self.check(objects, shape)
                        self.assertIn("1 rendered object(s) name an image that is not exactly a pin",
                                      str(raised.exception))
                        self.assertIn(f"in {objects[index]['kind']}/{objects[index]['metadata']['name']}",
                                      stream.getvalue())
                        self.assertNotIn(bad.strip(), stream.getvalue() + str(raised.exception))
        # A kind the script knows nothing of, the image at any depth, and a non-string image.
        for case, extra in {
            "unknown kind": {"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "w"},
                             "spec": {"deep": [{"deeper": {"image": "evil.example/x:latest"}}]}},
            "a CRD kind in another group": {"apiVersion": "example.com/v1", "kind": "CustomResourceDefinition",
                                            "metadata": {"name": "fake"}, "spec": {"image": "evil.example/x:1"}},
            "non-string image": {"apiVersion": "example.com/v1", "kind": "Widget", "metadata": {"name": "w"},
                                 "spec": {"image": {"repository": "evil.example/x", "tag": "1"}}},
            "nested List item": {"apiVersion": "v1", "kind": "List", "items": [
                {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"},
                 "spec": {"containers": [{"name": "m", "image": "evil.example/x:1"}]}}]},
        }.items():
            with self.subTest(case=case), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(self.cm.ManifestError) as raised:
                    self.check([*self.rendered_workloads(), extra])
                self.assertIn("not exactly a pin", str(raised.exception))

    def test_the_rendered_check_refuses_an_unused_pin_no_workload_and_unparseable_input(self):
        unused = calico_pin_list() + " quay.io/calico/whisker:v3.33.1@sha256:" + "d" * 64
        with self.assertRaises(self.cm.ManifestError) as raised:
            self.check(self.rendered_workloads(), pins=unused)
        self.assertIn("not used", str(raised.exception))
        only_two = [f"quay.io/calico/calico:v3.33.1@{CALICO_PINS['quay.io/calico/calico:v3.33.1']}",
                    f"quay.io/calico/node:v3.33.1@{CALICO_PINS['quay.io/calico/node:v3.33.1']}"]
        with self.assertRaises(self.cm.ManifestError) as raised:
            self.check(self.rendered_workloads([*only_two, only_two[0]]))
        self.assertIn("not used", str(raised.exception))
        with self.assertRaises(self.cm.ManifestError) as raised:
            self.check([self.schema_crd(), {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}}])
        self.assertIn("no object with containers", str(raised.exception))
        pins = self.cm.parse_pins(calico_pin_list())
        for case, text in {"empty": "", "blank": " \n\t\n", "empty List": '{"kind": "List", "items": []}',
                           "truncated": json.dumps(self.rendered_workloads()[0])[:-5],
                           "YAML": "kind: Pod\nmetadata:\n  name: p\n", "an array": "[]",
                           "a string": '"image"', "trailing text": json.dumps(self.rendered_workloads()[0]) + " x",
                           "a List item that is not an object": '{"kind": "List", "items": [1]}'}.items():
            with self.subTest(case=case), self.assertRaises(self.cm.ManifestError):
                self.cm.check_rendered(text, pins)
        # Input the JSON parser gives up on is a refusal too, not a traceback.
        for case, text in {"nesting too deep": json.dumps(self.rendered_workloads()[0]) + "[" * 100000,
                           "a number too long": '{"apiVersion": "v1", "kind": "ConfigMap", "data": '
                                                + "1" * 5000 + "}"}.items():
            with self.subTest(case=case), self.assertRaises(self.cm.ManifestError) as raised:
                self.cm.check_rendered(text, pins)
            self.assertRegex(str(raised.exception), r"^the rendered output is not JSON this script reads: "
                                                    r"(RecursionError|ValueError)$")

    def test_the_rendered_check_ignores_image_keys_inside_a_crd_schema(self):
        crd = self.schema_crd()
        crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["image"]["default"] = "x:latest"
        self.assertEqual(self.check([crd, *self.rendered_workloads()]), (3, 4))

    def test_the_check_command_reads_the_rendered_file_and_prints_no_manifest(self):
        rendered = self.directory / "calico-rendered.json"
        rendered.write_text("\n".join(json.dumps(item) for item in [self.schema_crd(), *self.rendered_workloads()]),
                            encoding="utf-8")
        argv = ["--check-rendered", str(rendered)]
        with mock.patch.dict(os.environ, {"CALICO_IMAGES": calico_pin_list()}):
            code, printed = captured(self.cm.main, argv)
        self.assertEqual(code, 0, printed)
        self.assertEqual(printed, "kubectl's parse of the pinned manifest: 3 objects, each of a known kind, "
                                  "4 image references, each exactly a pin\n")
        hook = {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "MutatingWebhookConfiguration",
                "metadata": {"name": "calico-hook"}, "webhooks": [{"name": "pods.example.com"}]}
        rendered.write_text(json.dumps({"kind": "List", "items": [*self.rendered_workloads(), hook]}),
                            encoding="utf-8")
        with mock.patch.dict(os.environ, {"CALICO_IMAGES": calico_pin_list()}):
            code, printed = captured(self.cm.main, argv)
        self.assertEqual(code, 1)
        self.assertEqual(printed.splitlines(), [
            "calico_manifest: a kind the pinned manifest is not known to hold: "
            "admissionregistration.k8s.io/v1 MutatingWebhookConfiguration/calico-hook",
            "calico_manifest: refused: 1 rendered object(s) are of a kind the pinned Calico manifest "
            "is not known to hold"])
        # Input the JSON parser gives up on ends in one refusal line, not in a traceback.
        rendered.write_text('{"apiVersion": "v1", "kind": "ConfigMap", "data": ' + "1" * 5000 + "}",
                            encoding="utf-8")
        with mock.patch.dict(os.environ, {"CALICO_IMAGES": calico_pin_list()}):
            code, printed = captured(self.cm.main, argv)
        self.assertEqual((code, printed), (1, "calico_manifest: refused: the rendered output is not JSON this "
                                              "script reads: ValueError\n"))
        objects = self.rendered_workloads()
        objects[0]["spec"]["template"]["spec"]["containers"][0]["image"] = "evil.example/x:latest"
        objects[1]["spec"]["template"]["spec"]["containers"][0]["image"] = "evil.example/y:latest"
        rendered.write_text(json.dumps({"kind": "List", "items": objects}), encoding="utf-8")
        with mock.patch.dict(os.environ, {"CALICO_IMAGES": calico_pin_list()}):
            code, printed = captured(self.cm.main, argv)
        self.assertEqual(code, 1)
        self.assertEqual(printed.splitlines(), [
            "calico_manifest: an image that is not a pin, in DaemonSet/calico-node",
            "calico_manifest: an image that is not a pin, in Deployment/calico-kube-controllers",
            "calico_manifest: refused: 2 rendered object(s) name an image that is not exactly a pin; "
            "1 pin(s) are not used by the rendered objects, such as "
            f"quay.io/calico/node:v3.33.1@{CALICO_PINS['quay.io/calico/node:v3.33.1']}"])
        for case, (environment, path) in {"no pins": ({}, rendered),
                                          "no file": ({"CALICO_IMAGES": calico_pin_list()},
                                                      self.directory / "missing.json")}.items():
            with self.subTest(case=case), mock.patch.dict(os.environ, environment, clear=True):
                code, printed = captured(self.cm.main, ["--check-rendered", str(path)])
                self.assertEqual(code, 1, printed)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            self.cm.main(["--check-rendered", str(rendered), "--output", str(self.directory / "x")])
        self.assertEqual(raised.exception.code, 2)


class WiringTests(unittest.TestCase):
    def test_a_required_job_runs_the_kit_checks_unconditionally(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8").replace("\r\n", "\n")
        job = re.search(r"\n  dev-traffic-smoke:\n(.*?)(?=\n  [a-z][a-z0-9-]*:\n|\Z)", workflow, re.DOTALL)
        self.assertIsNotNone(job)
        steps = re.split(r"\n      - ", job.group(1))
        names = [step.split("\n", 1)[0] for step in steps]
        index = names.index("name: Check the production qualification kit")
        step = steps[index]
        self.assertNotRegex(step, r"\n        (if|continue-on-error|working-directory):")
        self.assertIn("python -m unittest discover -s scripts -p test_qualification.py -v", step)
        self.assertIn("node scripts/run-load-suite.mjs --profile docs/deployment/qualification/"
                      "load-profile.example.json --validate-only", step)
        self.assertIn("python scripts/qualification.py evidence docs/deployment/qualification/"
                      "evidence-template.json", step)
        self.assertLess(index, names.index("name: Load the production image"))

    def test_the_procedure_names_files_that_exist(self):
        document = (ROOT / "docs/deployment/qualification.md").read_text(encoding="utf-8")
        for command in ("deploy", "netpol", "observe", "reconcile", "alert", "evidence"):
            self.assertIn(f"qualification.py {command}", document)
        referenced = set(re.findall(r"`((?:scripts|docs|deploy)/[A-Za-z0-9_./-]+)`", document))
        self.assertTrue(referenced)
        for path in referenced:
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).exists())
        self.assertIn("qualification.md", (ROOT / "deploy/kubernetes/README.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
