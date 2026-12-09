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
        kind = q.load_documents(str(REFERENCE_KIND_CONFIG), "kind config")[0]
        mappings = [mapping for node in kind["nodes"] for mapping in node.get("extraPortMappings") or []]
        self.assertEqual([(m["containerPort"], m["listenAddress"]) for m in mappings],
                         [(str(service["ports"][0]["nodePort"]), "127.0.0.1")])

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
        self.assertEqual([(item["kind"], item["metadata"]["name"], item["metadata"]["namespace"]) for item in check],
                         [("Job", "greengateway-migrate-check", "gg-ref")])
        migrate = next(item for item in reference_documents()
                       if item["kind"] == "Job" and item["metadata"]["name"] == "greengateway-migrate")
        job, pod, base = check[0], check[0]["spec"]["template"]["spec"], migrate["spec"]["template"]["spec"]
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
        raw = q.load_documents(str(path), str(path))[0]["spec"]["template"]["spec"]
        self.assertEqual([volume["projected"]["defaultMode"] for volume in raw["volumes"] if "projected" in volume],
                         ["0400"])
        self.assertEqual(q.environment_value(container, "DATABASE_TLS_MODE", self.named["ConfigMap"]),
                         ("set", "verify"))
        # No NetworkPolicy of the overlay selects the Job's pod, as none selects the migrate Job's.
        self.assertFalse([name for name, policy in self.named["NetworkPolicy"].items()
                          if q.selector_matches(policy["spec"]["podSelector"], {"app": "greengateway-migrate-check"})])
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
BEING_BUILT_DRILLS = ("pitr", "upgrade")
PART3_DRILLS = ("load", "alert", "audit-outage")
# Changed on purpose for Part 3: every Part 3 drill is built, load and the monitoring half's alert and
# audit-outage.
PART3_BUILT = ("load", "alert", "audit-outage")
LATER_DRILLS = PART2_DRILLS + PART3_DRILLS
# The drills run refuses: Part 2's that are being built, and Part 3's that are not built (none).
REFUSED_DRILLS = BEING_BUILT_DRILLS + tuple(drill for drill in PART3_DRILLS if drill not in PART3_BUILT)
# The coordinator's first live selection for the failover drill.
FAILOVER_SELECTION = ("release", "bootstrap", "deploy-static", "deploy-live", "db-failover")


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
    `observe` (its verdict, or None to follow the fault command) and `check_job` (the check Job's end).
    """

    def __init__(self, *, streaming="true streaming", promote="t", lingering=1, counts_after=None, lost=(),
                 rto=5.5, observe=None, check_job="Complete", binding="qualification-reference", endpoint_lag=1,
                 serving="primary", repoint=True):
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
        if self.replicas.get(name) == 1:
            return {"items": [{"metadata": {"name": f"{name}-0"}, "status": {"phase": "Running"}}]}
        if self.lingering.get(name, 0) > 0:
            self.lingering[name] -= 1
            return {"items": [{"metadata": {"name": f"{name}-0", "deletionTimestamp": "2026-12-09T10:00:00Z"}}]}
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

    def psql(self, pod, sql, stdin, qr):
        """psql inside `pod`: (exit code, output)."""
        name = pod.rsplit("-", 1)[0]
        if self.replicas.get(name) != 1:
            return 1, ""
        if sql == qr.STANDBY_SQL:
            return 0, (self.streaming if self.in_recovery[name] else "false none") + "\n"
        if sql == qr.IN_RECOVERY_SQL:
            return 0, ("t" if self.in_recovery[name] else "f") + "\n"
        if sql == qr.PROMOTE_SQL:
            if self.promote == "t":
                self.in_recovery[name] = False
                self.promoted.add(name)
            return 0, self.promote + "\n"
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


class FakeTools:
    """kubectl, openssl, docker and the kit's own scripts for the reference driver; nothing leaves the process.

    Every call is kept with its stdin and environment. The static deploy check, reconcile and the evidence
    check run for real (in process); the drills that need a cluster write the record the real command would
    write, with a chosen verdict. The db-failover observation runs the driver's own fault command in process,
    with the drill token in the environment as observe would hand it over, against FakePostgres.
    """

    def __init__(self, *, existing="", wait_failures=(), release="passed", netpol="passed", observe="passed",
                 cni=("kindnet", "docker.io/kindest/kindnetd:v20250512-df8de77b@sha256:" + "d" * 64), postgres=None):
        self.cni = cni
        self.existing, self.wait_failures = existing, set(wait_failures)
        self.release, self.netpol, self.observe = release, netpol, observe
        self.calls, self.applied, self.created, self.paths = [], [], [], []
        self.postgres = postgres or FakePostgres()
        self.in_fault, self.tokens, self.fault_output = False, {}, ""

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
        if "--namespace" in arguments:
            index = arguments.index("--namespace")
            arguments = arguments[:index] + arguments[index + 2:]
        postgres = self.postgres
        if arguments[:2] == ["get", "namespace"]:
            return self.done(self.existing)
        if arguments[0] == "apply":
            path = Path(option(arguments, "-f"))
            self.applied.append((path.name, path.read_text(encoding="utf-8")))
            return self.done(f"applied {path.name}\n")
        if arguments[:2] == ["create", "-f"]:
            self.created.append(json.loads(self.calls[-1].stdin))
            return self.done()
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
            pod, psql = rest[0], rest[rest.index("--") + 1:]
            sql = psql[psql.index("-c") + 1] if "-c" in psql else None
            code, output = postgres.psql(pod, sql, stdin if sql is None else None,
                                         importlib.import_module("qualification_reference"))
            return self.done(output, code, "" if code == 0 else f'pod "{pod}" is not running\n')
        raise AssertionError(f"unexpected kubectl call {arguments[:3]}")

    @staticmethod
    def assert_context(command):
        if command[1:3] != ["--context", "kind-gg-ref"]:
            raise AssertionError("every kubectl call names the context first")

    def script(self, name, arguments, env):
        if name == "image_evidence.py":
            output = Path(option(arguments, "--output"))
            output.mkdir(parents=True, exist_ok=True)
            if self.release == "not-an-object":
                (output / "verification.json").write_text("[]", encoding="utf-8")
                return self.done()
            verdict = {"status": self.release, "candidate_digest": option(arguments, "--digest"),
                       "source_sha": option(arguments, "--sha"), "source_ref": option(arguments, "--ref"),
                       "repository": option(arguments, "--repository"),
                       "signer_workflow": option(arguments, "--repository") + "/.github/workflows/publish-image.yml",
                       "sbom_sha256": "sha256:" + "c" * 64, "verifier": "gh version 2.0.0 (2026-01-01)"}
            (output / "verification.json").write_text(json.dumps(verdict), encoding="utf-8")
            return self.done(code=0 if self.release == "passed" else 1)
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
        self.in_fault = True
        try:
            with mock.patch.dict(os.environ, {"GREENGATEWAY_BEARER_TOKEN": self.tokens["db-failover"]}):
                self.token_in_fault_environment = os.environ.get("GREENGATEWAY_BEARER_TOKEN") == \
                    self.tokens["db-failover"]
                code, self.fault_output = captured(importlib.import_module("qualification_reference").main,
                                                   fault[2:], runner=self)
        finally:
            self.in_fault = False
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
        # The waits poll at once; their bounds stay as the driver has them.
        self.enterContext(mock.patch.multiple(self.qr, POLL_SECONDS=0, MARKER_READ_SECONDS=0))

    def arguments(self, *drills, records=None, extra=()):
        argv = ["run", "--context", "kind-gg-ref", "--release-digest", RELEASE, "--repository", RELEASE_REPOSITORY,
                "--source-sha", SOURCE_SHA, "--source-ref", SOURCE_REF, "--evidence-dir", str(self.evidence_dir),
                "--output-dir", str(records or self.records), *extra]
        return argv + (["--drills", *drills] if drills else [])

    def run_driver(self, tools, *drills, extra=(), records=None):
        with mock.patch.dict(os.environ, {"GITHUB_SHA": "f" * 40, "GITHUB_REF": "refs/heads/other"}):
            return captured(self.qr.main, self.arguments(*drills, extra=extra, records=records), runner=tools)

    def evidence(self, records=None):
        return json.loads(((records or self.records) / "evidence.json").read_text(encoding="utf-8"))

    def record(self, name, records=None):
        return json.loads(((records or self.records) / name).read_text(encoding="utf-8"))


class ReferenceDriverTests(DriverHarness):
    """scripts/qualification_reference.py, the driver of the reference run, with every tool faked."""

    def test_plan_lists_the_drills_in_order_without_contacting_anything(self):
        # Changed on purpose for Part 2: db-failover is built, so only the drills being built and Part 3's
        # say that run refuses them. Changed on purpose for Part 3: load, alert and audit-outage are built, so
        # no Part 3 drill is refused.
        self.assertEqual(self.qr.DRILLS, PART1_DRILLS + LATER_DRILLS)
        self.assertEqual((self.qr.PART2, self.qr.BEING_BUILT, self.qr.PART3, tuple(self.qr.LATER)),
                         (PART2_DRILLS, BEING_BUILT_DRILLS, PART3_DRILLS,
                          tuple(d for d in PART3_DRILLS if d not in PART3_BUILT)))
        tools = FakeTools()
        code, output = captured(self.qr.main, ["plan"], runner=tools)
        self.assertEqual(code, 0)
        self.assertEqual(tools.calls, [])
        positions = [output.index(f". {drill}") for drill in self.qr.DRILLS]
        self.assertEqual(positions, sorted(positions))
        for drill in REFUSED_DRILLS:
            line = next(line for line in output.splitlines() if f". {drill}" in line)
            self.assertIn("run refuses it", line)
            self.assertIn("Part 2, being built" if drill in BEING_BUILT_DRILLS else "Part 3, being built", line)
        self.assertEqual(next(line for line in output.splitlines() if ". db-failover" in line), " 7. db-failover")
        self.assertIn("REFERENCE ONLY", output)
        for expected in ("image_evidence.py verify", "qualification.py deploy", "qualification.py netpol",
                         "qualification.py observe --drill replica-loss", "qualification.py evidence",
                         "21-migrate.yaml", "job/greengateway-import", "delete pod",
                         "qualification.py observe --drill db-failover", "--expect-disruption",
                         "--run-id '<run-id>-failover'", "qualification_reference.py failover",
                         "scale 'statefulset/<current primary>' --replicas=0", "pg_promote(true, 60)",
                         "patch service gg-ref-postgres --type=json", "get endpointslices",
                         "qualification.py reconcile", "--rpo-target-seconds 5",
                         "db-failover/40-migrate-check.yaml", "delete job greengateway-migrate-check"):
            self.assertIn(expected, output)
        # Changed on purpose for Part 3: the audit-outage drill's primary outage scales its StatefulSet back up,
        # so the db-failover section alone must hold no scale-up.
        self.assertNotIn("--replicas=1", output.split(" 7. db-failover", 1)[1].split(" 8. ", 1)[0])
        code, output = captured(self.qr.main, ["plan", "--context", "kind-gg-ref", "--release-digest", RELEASE],
                                runner=tools)
        self.assertEqual((code, tools.calls), (0, []))
        self.assertIn("--context kind-gg-ref", output)
        self.assertIn(RELEASE, output)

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
        order = [first("openssl", "req", "-x509"), first("openssl", "x509", "-req"), first("apply", "00-namespaces"),
                 first("create", "-f", "-"), first("apply", "10-postgres-primary"),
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
        # Changed on purpose for Part 2: db-failover is built, and refused here only for want of bootstrap.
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
        # Changed on purpose for Part 2: the run takes the default selection, every Part 1 drill and
        # db-failover, and database_failover is passed with all five measurements.
        tools = FakeTools()
        code, output = self.run_driver(tools)
        self.assertEqual(code, 0, output)
        self.assertEqual([json.loads((self.records / f"{drill}.json").read_text(encoding="utf-8"))["drill"]
                          for drill in PART1_DRILLS + ("db-failover",)], list(PART1_DRILLS + ("db-failover",)))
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
                                                     "database_failover")
                          else "not_run" for name in q.EVIDENCE_DRILLS})
        self.assertEqual(drills["deploy_verification"]["records"],
                         ["release.json", "bootstrap.json", "deploy-static.json", "deploy-static/deploy.json",
                          "deploy-live.json", "deploy-live/deploy.json"])
        self.assertEqual(drills["replica_loss"]["measured"], {"rto_seconds": 4.0})
        self.assertEqual(drills["database_failover"]["measured"], {
            "rto_seconds": 5.5, "rto_target_seconds": 300, "rpo_seconds": 0.0, "rpo_target_seconds": 5,
            "audit_markers_missing_during_outage": 5})
        for name in ("backup_pitr", "upgrade"):
            self.assertIn("is being built", drills[name]["notes"])
            self.assertEqual(set(drills[name]["measured"].values()), {None})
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
        for name in ("deploy_verification", "network_policy", "replica_loss", "database_failover"):
            self.assertIn(f"Kit revision {'f' * 40} (refs/heads/other).", drills[name]["notes"])
        self.assertNotIn("f" * 40, json.dumps(evidence["release"]))
        for path in (drills["deploy_verification"]["records"] + drills["replica_loss"]["records"]
                     + drills["database_failover"]["records"]):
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
        self.assertEqual([option(call.command, "--drill") for call in observations], ["replica-loss", "db-failover"])
        observe = observations[0]
        self.assertEqual(option(observe.command, "--url"), "http://127.0.0.1:30080/reference/probe")
        fault = observe.command[observe.command.index("--") + 1:]
        self.assertEqual(fault[1:5], ["--context", "kind-gg-ref", "--namespace", "gg-ref"])
        self.assertEqual(fault[5:8], ["delete", "pod", "greengateway-5c9d7-ab3cd"])
        # Each observation got its own token, and only the observations got one.
        self.assertEqual([call.env["GREENGATEWAY_BEARER_TOKEN"] for call in observations],
                         [tools.tokens["replica-loss"], tools.tokens["db-failover"]])
        self.assertNotEqual(tools.tokens["replica-loss"], tools.tokens["db-failover"])
        for call in tools.calls:
            for minted in tools.tokens.values():
                self.assertFalse(any(minted in part for part in call.command))
            if not any(call is observation for observation in observations) and call.env is not None:
                self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", call.env)
        for minted in tools.tokens.values():
            self.assertNotIn(minted, output)
            for path in self.records.rglob("*"):
                if path.is_file():
                    self.assertNotIn(minted.split(".")[2], path.read_text(encoding="utf-8"))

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
        # The fenced pod was listed while it terminated and was gone before the promotion.
        self.assertEqual(sum(primary_pods in joined(call) for call in tools.calls), 2)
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
                         [(step, "passed") for step in ("preconditions", "fence", "fenced", "promote", "checks",
                                                        "repoint", "endpoint")])
        self.assertEqual([(check["check"], check["status"]) for check in record["checks"]],
                         [(2, "passed"), (3, "passed"), (4, "passed"), (5, "passed")])
        self.assertEqual([entry["table"] for entry in record["counts_after"]], list(self.qr.COUNTED_TABLES))
        self.assertEqual(q.secret_findings(record), [])
        for step in ("preconditions", "fence", "fenced", "promote", "checks", "repoint", "endpoint"):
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
        cases = {
            "the Service does not select --fence": (FakePostgres(), ("gg-ref-postgres-standby",
                                                                    "gg-ref-postgres-primary"), 2, "preconditions"),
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
                self.assertNotIn("another-deployment", output + json.dumps(record))
        self.assertIn("restore check 5 failed", self.run_failover(FakePostgres(counts_after={"service_tokens": 1}))[1])
        # A fenced pod that does not go away stops the drill before anything is promoted.
        with mock.patch.object(self.qr, "FENCE_SECONDS", 0):
            code, output, tools, record = self.run_failover(FakePostgres(lingering=10))
        self.assertEqual((code, [s["step"] for s in record["steps"] if s["status"] == "failed"]), (1, ["fenced"]))
        self.assertFalse(any(self.qr.PROMOTE_SQL in call.command for call in tools.calls))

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
                            ("--timeout-seconds", "600"), ("--output-dir", str(self.records / "db-failover"))):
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
        self.assertEqual(failover["measured"], {"rto_seconds": 5.5, "rto_target_seconds": 300, "rpo_seconds": 0.0,
                                                "rpo_target_seconds": 5, "audit_markers_missing_during_outage": 5})
        self.assertEqual(failover["records"], ["db-failover.json", "db-failover/observe-db-failover.json",
                                               "db-failover/failover.json", "db-failover/reconcile-db-failover.json"])
        for said in ("Reference run (Part 2), not a production qualification: db-failover passed.",
                     "A scripted promotion on one node, not automatic high availability.",
                     "gg-ref-postgres-primary was scaled to 0 replicas and its pod was gone before the promotion.",
                     "pg_promote() promoted gg-ref-postgres-standby-0.", "Restore checks 2 to 5 passed",
                     "The observer required a disruption and saw it", "not once the queue-depth metric was zero",
                     "Restore check 1 (gateway migrate check, migration role) passed after the gateways reconnected",
                     "Reference targets, provisional and not SLOs", "RTO 300 s, RPO 5 s."):
            self.assertIn(said, failover["notes"])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIn("reference db-failover: passed; rto_seconds=5.5 (reference target 300), rpo_seconds=0.0 "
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
        self.assertEqual(failover["measured"], {"rto_seconds": None, "rto_target_seconds": 300, "rpo_seconds": None,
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
                         ("failed", ["targets"], ["rto_seconds 400 exceeds the reference target 300 s"]))
        failover = self.evidence()["drills"]["database_failover"]
        self.assertEqual(failover["status"], "failed")
        self.assertEqual(failover["measured"], {"rto_seconds": 400, "rto_target_seconds": 300, "rpo_seconds": 0.0,
                                                "rpo_target_seconds": 5, "audit_markers_missing_during_outage": 5})
        self.assertEqual(q.evidence_problems(self.evidence()), [])
        self.assertEqual(quietly(q.main, ["evidence", str(self.records / "evidence.json"), "--records-dir",
                                          str(self.records)]), 0)
        self.assertIn("reference db-failover: measured rto_seconds=400 (reference target 300)", output)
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

    def test_part2_drills_refuse_without_what_they_depend_on(self):
        for drills in (("db-failover",), ("release", "db-failover"), ("deploy-live", "db-failover")):
            with self.subTest(drills=drills):
                tools = FakeTools()
                code, output = captured(self.qr.main, self.arguments(*drills), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
                self.assertIn("db-failover needs bootstrap in the same run", output)
        for drill in REFUSED_DRILLS:
            with self.subTest(drill=drill):
                tools = FakeTools()
                code, output = captured(self.qr.main, self.arguments("release", "bootstrap", drill), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
                self.assertIn(f"{drill} belongs to Part {2 if drill in BEING_BUILT_DRILLS else 3} of the reference "
                              "run", output)
                self.assertIn("is being built" if drill in BEING_BUILT_DRILLS else "which is not built", output)
        # A Part 2 run ID leaves room for the longest observation suffix; a Part 1 run does not need it.
        long_id = "reference-" + "a" * 26
        self.assertEqual(len(long_id), 36)
        tools = FakeTools()
        code, output = captured(self.qr.main, self.arguments(*FAILOVER_SELECTION, extra=("--run-id", long_id)),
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
        # Without --drills: every built Part 1 and Part 2 drill.
        self.assertEqual(self.qr.default_drills(self.qr.build_parser().parse_args(self.arguments())),
                         list(PART1_DRILLS) + ["db-failover"])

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
        runbook = (ROOT / "docs/deployment/qualification.md").read_text(encoding="utf-8")
        rows = {name: int(value) for name, value in re.findall(
            r"^\| (failover RTO|failover RPO|restore RTO|restore RPO) \| (\d+) s \|", runbook, re.M)}
        self.assertEqual(rows, {"failover RTO": self.qr.REFERENCE_TARGETS["failover_rto_seconds"],
                                "failover RPO": self.qr.REFERENCE_TARGETS["failover_rpo_seconds"],
                                "restore RTO": self.qr.REFERENCE_TARGETS["restore_rto_seconds"],
                                "restore RPO": self.qr.REFERENCE_TARGETS["restore_rpo_seconds"]})
        self.assertEqual(rows, {"failover RTO": 300, "failover RPO": 5, "restore RTO": 900, "restore RPO": 5})
        for (kind, measured), target in {("rto", 37): 90, ("rto", 45): 90, ("rto", 45.5): 120, ("rto", 0): 30,
                                         ("rpo", 0): 5, ("rpo", 0.4): 5, ("rpo", 2.5): 5, ("rpo", 2.6): 10,
                                         ("rpo", 7): 15}.items():
            with self.subTest(kind=kind, measured=measured):
                self.assertEqual(self.qr.reference_target(measured, kind), target)
        self.assertIn("twice the measured value", runbook)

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

    def test_predecessor_arguments_are_all_or_none_and_upgrade_waits_for_its_build(self):
        predecessor = self.directory / "predecessor-evidence"
        predecessor.mkdir()
        full = ("--upgrade-from-digest", OTHER, "--upgrade-from-sha", "a" * 40, "--upgrade-from-ref",
                "refs/heads/main", "--upgrade-from-evidence-dir", str(predecessor))
        refused = {"a partial set": (full[:4], "give all four or none"),
                   "the release itself": (("--upgrade-from-digest", RELEASE) + full[2:], "the release's own"),
                   "no evidence directory": (full[:6] + ("--upgrade-from-evidence-dir", str(self.directory / "absent")),
                                             "the predecessor's image evidence directory"),
                   "a malformed digest": (("--upgrade-from-digest", "sha256:abc") + full[2:], "")}
        for case, (extra, message) in refused.items():
            with self.subTest(case=case):
                tools = FakeTools()
                code, output = captured(self.qr.main, self.arguments("release", extra=extra), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
                self.assertIn(message, output)
        for extra in ((), full):
            tools = FakeTools()
            code, output = captured(self.qr.main, self.arguments("release", "bootstrap", "upgrade", extra=extra),
                                    runner=tools)
            self.assertEqual((code, tools.calls), (2, []))
            self.assertIn("upgrade belongs to Part 2 of the reference run and is being built", output)
        # A full set is accepted; upgrade stays not_run, saying why.
        self.assertEqual(self.qr.default_drills(self.qr.build_parser().parse_args(self.arguments(extra=full))),
                         list(PART1_DRILLS) + ["db-failover"])
        code, output = self.run_driver(FakeTools(), "release", extra=full)
        self.assertEqual(code, 0, output)
        upgrade = self.evidence()["drills"]["upgrade"]
        self.assertEqual(upgrade["status"], "not_run")
        self.assertIn("upgrade drill of the reference run is being built", upgrade["notes"])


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
        self.assertEqual(evidence["slo_source"], "Reference targets of docs/deployment/qualification.md#reference-run, "
                                                 "provisional; reference targets, not SLOs. " + self.qr.LOAD_SLO_SOURCE)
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
    ConfigMap sets, its two live pods, and each pod's audit counters, which the fake observer moves."""

    def __init__(self, env_durability=None, configmap_durability=None):
        self.durability, self.configmap_durability = env_durability, configmap_durability
        self.generation, self.pods, self.settings = 0, {}, []
        self.roll()

    def roll(self):
        """A rollout: two new pods, whose counters start at 0."""
        self.generation += 1
        self.pods = {f"greengateway-{self.generation}c9d7-{suffix}": {
            "restarts": 0, "refusals": dict.fromkeys(("admission", "store", "timeout"), 0),
            "dropped": dict.fromkeys(("closed", "full", "control_full", "disconnected", "sink_error", "sqlite",
                                      "postgres"), 0), "queue": []} for suffix in ("ab3cd", "qw4rt")}

    def set(self, assignment):
        self.settings.append(assignment)
        self.durability = None if assignment == "AUDIT_DURABILITY-" else assignment.split("=", 1)[1]
        self.roll()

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
                                                             "imageID": f"{GATEWAY_REPOSITORY}@{RELEASE}"}]}}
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
    revokes and grants; `grant_failures` GRANTs take no effect."""

    def __init__(self, grant_failures=0, **knobs):
        super().__init__(**knobs)
        self.insert_granted, self.grant_failures, self.privilege_calls = True, grant_failures, []

    def psql(self, pod, sql, stdin, qr):
        if sql not in (qr.PRIVILEGE_SQL, qr.REVOKE_SQL, qr.GRANT_SQL):
            return super().psql(pod, sql, stdin, qr)
        if self.replicas.get(pod.rsplit("-", 1)[0]) != 1:
            return 1, ""
        self.privilege_calls.append((pod, sql))
        if sql == qr.REVOKE_SQL:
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
    webhook stub's log; and the audit-outage observer, which runs the driver's own fault command in process,
    with the drill token in its environment as observe would hand it over.

    Knobs: `prometheus` (rule health, missing groups, scraped targets, Alertmanagers), `route` (the receiver
    Alertmanager gives the synthetic alert), `alertmanager_unready` (its first /-/ready answers that are
    503), `webhook` (whether the stub logs it), `outage` ({observation:
    {"restart": True, "verdict": "failed", "queue": [n, ...]}}) and `scale_up_failures` (scale --replicas=1
    calls that fail).
    """

    def __init__(self, *, gateway=None, postgres=None, prometheus=None, route="qualification-reference", webhook=True,
                 outage=None, scale_up_failures=0, alertmanager_unready=0, **knobs):
        super().__init__(postgres=postgres or MonitoringFakePostgres(), **knobs)
        self.gateway = gateway or FakeGateway()
        self.prometheus = dict(PROMETHEUS_STATE, **(prometheus or {}))
        self.route, self.webhook, self.outage = route, webhook, outage or {}
        self.scale_up_failures = scale_up_failures
        # How many of Alertmanager's first /-/ready answers are 503.
        self.alertmanager_unready, self.alertmanager_ready_reads = alertmanager_unready, 0
        self.alerts, self.forwards, self.endpoints, self.fault_outputs = [], [], {}, {}

    def close(self):
        for endpoint in self.endpoints.values():
            endpoint.close()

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
    """DriverHarness for the Part 3 drills: their polls run at once and a fault's planned duration is not
    waited for; it holds no tests of its own."""

    def setUp(self):
        super().setUp()
        self.held = []
        self.enterContext(mock.patch.multiple(self.qr, MONITORING_POLL_SECONDS=0,
                                              hold=lambda seconds: self.held.append(seconds)))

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
            records = self.directory / name
            with mock.patch.multiple(self.qr, PROMETHEUS_SECONDS=0, WEBHOOK_SECONDS=0, FORWARD_RETRY_SECONDS=0):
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
                # A failed routing proof is failed, never waived; the notes claim only what passed.
                self.assertEqual(evidence["status"], "failed")
                self.assertEqual(evidence["measured"]["alert"], q.DRILL_ALERT)
                self.assertNotIn("logged the notification", evidence["notes"])
                if step != "webhook":
                    self.assertNotIn("routed the synthetic", evidence["notes"])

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
            def interrupted(seconds, kind=interruption):
                raise kind()
            with self.subTest(interruption=interruption.__name__), mock.patch.object(self.qr, "hold", interrupted):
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
            "replica": "replica-1", "pod": "greengateway-1c9d7-ab3cd", "restarts": 0, "queue_depth_after": 0,
            "refusals": {"admission": 0, "store": 0, "timeout": 0},
            "dropped": {"closed": 0, "full": 0, "control_full": 0, "disconnected": 0, "sink_error": 0, "sqlite": 0,
                        "postgres": 7}})
        self.assertEqual(drill["observations"][1]["replicas"][1]["refusals"], {"admission": 0, "store": 5,
                                                                               "timeout": 0})
        # The best_effort observations read the new pods the mode switch rolled out.
        self.assertEqual(third["replicas"][0]["pod"], "greengateway-2c9d7-ab3cd")
        lines = [line for line in output.splitlines() if re.match(r"  (required|best_effort) ", line)]
        self.assertEqual(len(lines), 8)
        self.assertIn("  required primary outage 300 s replica-1: refusals admission 0 store 0 timeout 0; dropped "
                      "closed 0 full 0 control_full 0 disconnected 0 sink_error 0 sqlite 0 postgres 7; restarts 0; "
                      "queue 0", lines)
        self.assertIn("  best_effort audit-only fault 300 s replica-2: refusals admission 0 store 0 timeout 0; "
                      "dropped closed 0 full 0 control_full 0 disconnected 0 sink_error 0 sqlite 0 postgres 5; "
                      "restarts 0; queue 0", lines)
        self.assertFalse([line for line in lines if "greengateway-" in line])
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
        self.assertIn("  required audit-only fault 300 s replica-1: no counts (its pod was replaced or restarted); "
                      "restarts 1; queue 0", output)
        self.assertIsNone(tools.gateway.durability)
        # The counters come from the text exposition, whatever its spelling of a number.
        counts = self.qr.metric_counts('# HELP x\naudit_events_dropped_total{reason="postgres"} 1.4e+01 1700000000\n'
                                       'greengateway_audit_durability_refusals_total{reason="store"} 3\n'
                                       'greengateway_audit_queue_depth 0\n')
        self.assertEqual(counts, {"refusals": {"store": 3}, "dropped": {"postgres": 14}, "queue_depth": 0})
        with self.assertRaisesRegex(self.qr.StepFailed, "did not export"):
            self.qr.metric_counts("greengateway_audit_queue_depth 0\n")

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
        self.assertEqual([option(call.command, "--drill") for call in self.kit_calls(tools, "observe")],
                         list(OUTAGE_OBSERVATIONS[:3]))
        self.assertEqual(tools.gateway.settings, ["AUDIT_DURABILITY=best_effort", "AUDIT_DURABILITY-"])
        self.assertEqual(drill["steps"][-1]["step"], "restore-default")
        self.assertIs(drill["durability_restored"], True)
        # A restore that fails leaves best_effort, and the evidence says so.
        tools = self.tools()
        original_kubectl = tools.kubectl

        def refusing(command, stdin=None):
            if command[-1] == "AUDIT_DURABILITY-":
                return tools.done(code=1, stderr="error: refused\n")
            return original_kubectl(command, stdin)
        tools.kubectl = refusing
        records = self.directory / "left"
        code, output = self.run_driver(tools, *OUTAGE_SELECTION, records=records)
        self.assertEqual(code, 1, output)
        self.assertEqual(tools.gateway.durability, "best_effort")
        self.assertIn("reference audit-outage: the gateway Deployment was left with AUDIT_DURABILITY=best_effort",
                      output)
        self.assertIs(self.record("audit-outage.json", records)["durability_restored"], False)
        self.assertIn("left with AUDIT_DURABILITY=best_effort: removing it failed",
                      self.evidence(records)["drills"]["audit_outage_decision"]["notes"])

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

EVERY_BUILT_DRILL = PART1_DRILLS + ("db-failover",) + PART3_DRILLS


class EveryDrillFakeTools(FakeLoadTools, MonitoringFakeTools):
    """FakeLoadTools' node, pod-proxy and storage answers over MonitoringFakeTools' cluster: the gateway pods,
    with their readiness and digests, are FakeGateway's, and each one's /metrics through the pod proxy is the
    load half's reading of the replica in the same place."""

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
    """Every built drill of the reference run in one run, Part 3's three after db-failover (#389)."""

    def test_every_built_drill_runs_in_one_run_and_its_evidence_passes_the_check_unsigned(self):
        tools = EveryDrillFakeTools()
        self.addCleanup(tools.close)
        code, output = self.run_driver(tools, *EVERY_BUILT_DRILL)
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
                          "replica_loss": "passed", "database_failover": "passed", "backup_pitr": "not_run",
                          "upgrade": "not_run", "alert_delivery": "waived", "audit_outage_decision": "not_run"})
        self.assertEqual(drills["load_slo"]["records"], ["load.json", "slo-summary.json"])
        self.assertEqual(drills["alert_delivery"]["records"], ["alert.json", "alert/alert.json"])
        self.assertEqual(len(drills["audit_outage_decision"]["records"]), 9)
        self.assertEqual(evidence["slo_source"], "Reference targets of docs/deployment/qualification.md#reference-run, "
                                                 "provisional; reference targets, not SLOs. " + self.qr.LOAD_SLO_SOURCE)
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
        # nothing_else); the driver itself refuses the drills that are being built.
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
        self.assertEqual(description, "Drills to run, separated by spaces (empty runs every built Part 1 and Part 2 "
                                      "drill; Part 3's run only when named)")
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
