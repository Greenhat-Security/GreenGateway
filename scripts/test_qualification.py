"""Offline regressions for the production qualification kit (scripts/qualification.py).

Nothing here needs a cluster: Kubernetes reads are faked, HTTP targets are
loopback servers in this process, and the shipped examples are checked as
files. The load-profile tests need Node; they skip without it locally and fail
without it in CI.
"""
import base64
import contextlib
import copy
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
REFERENCE_NAMESPACES = {"gg-ref": "restricted", "gg-ref-deps": "baseline"}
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
    """The reference overlay under deploy/qualification-reference, checked as files (#389 part 1)."""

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
        self.assertEqual(policy["roles"], {"qualification-drill": {
            "permissions": sorted(route["permission"] for route in policy["routes"])}})
        # D11(a): only the kind Service range, on the reference ports, passes the private-address guard.
        kind = q.load_documents(str(REFERENCE_KIND_CONFIG), "kind config")[0]
        self.assertEqual(policy["egress"], {"cidrs": [kind["networking"]["serviceSubnet"]], "ports": [8080]})
        # A rate-limit rule only narrows; the global lanes stay at their defaults.
        for rule in policy["rate_limits"]:
            self.assertLessEqual(set(rule), set(schema["$defs"]["rate_limit_rule"]["properties"]))
            self.assertEqual(rule["principal"], {"roles": ["qualification-drill"]})
        self.assertFalse([name for name in self.named["ConfigMap"]["greengateway"]["data"]
                          if name.startswith("RATE_LIMIT_") and name != "RATE_LIMIT_KEYRING"])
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


RELEASE = "sha256:" + "ab" * 32
SOURCE_SHA = "0123456789abcdef" * 2 + "01234567"
SOURCE_REF = "refs/heads/main"
RELEASE_REPOSITORY = "Greenhat-Security/GreenGateway"
KIND_CIDR = "172.19.0.0/16"
PART1_DRILLS = ("release", "bootstrap", "deploy-static", "deploy-live", "netpol", "replica-loss")
LATER_DRILLS = ("db-failover", "pitr", "upgrade", "load", "alert", "audit-outage")


def captured(function, *args, **kwargs):
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
        code = function(*args, **kwargs)
    return code, stream.getvalue()


def option(command, name):
    return command[command.index(name) + 1]


def decode_segment(segment):
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


class FakeTools:
    """kubectl, openssl, docker and the kit's own scripts for the reference driver; nothing leaves the process.

    Every call is kept with its stdin and environment. The static deploy check
    and the evidence check run for real (in process); the drills that need a
    cluster write the record the real command would write, with a chosen verdict.
    """

    def __init__(self, *, existing="", wait_failures=(), release="passed", netpol="passed", observe="passed",
                 cni=("kindnet", "docker.io/kindest/kindnetd:v20250512-df8de77b@sha256:" + "d" * 64)):
        self.cni = cni
        self.existing, self.wait_failures = existing, set(wait_failures)
        self.release, self.netpol, self.observe = release, netpol, observe
        self.calls, self.applied, self.created, self.paths = [], [], [], []

    def run(self, command, *, stdin=None, env=None, timeout=None):
        command = [str(part) for part in command]
        self.calls.append(types.SimpleNamespace(command=command, stdin=stdin, env=env))
        tool = Path(command[0]).name
        if command[0] == sys.executable:
            return self.script(Path(command[1]).name, command[2:], env)
        if tool == "openssl":
            return self.openssl(command)
        if tool == "docker":
            return self.done(json.dumps([{"Subnet": KIND_CIDR, "Gateway": "172.19.0.1"},
                                         {"Subnet": "fc00:f853:ccd:e793::/64"}]))
        if tool == "kubectl":
            return self.kubectl(command)
        raise AssertionError(f"unexpected command {command[:3]}")

    @staticmethod
    def done(stdout="", code=0):
        return types.SimpleNamespace(returncode=code, stdout=stdout, stderr="")

    def openssl(self, command):
        for flag in ("-out", "-keyout"):
            if flag in command:
                path = Path(option(command, flag))
                path.write_bytes(b"generated by the fake openssl\n")
                self.paths.append(path)
        if "-modulus" in command:
            return self.done("Modulus=" + "C3" * 256 + "\n")
        return self.done()

    def kubectl(self, command):
        self.assert_context(command)
        arguments = command[command.index("--context") + 2:]
        if "--namespace" in arguments:
            index = arguments.index("--namespace")
            arguments = arguments[:index] + arguments[index + 2:]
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
        if arguments[:2] == ["get", "statefulset"]:
            return self.done(json.dumps({"spec": {"template": {"spec": {"containers": [
                {"name": "postgres", "image": "postgres:16@sha256:" + "e" * 64}]}}}}))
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
        if command == "evidence" or (command == "deploy" and "--manifest" in arguments):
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
        if command == "observe":
            self.token = env.get("GREENGATEWAY_BEARER_TOKEN")
            record = {"kind": "greengateway-qualification-observe", "run_id": run_id, "drill": "replica-loss",
                      "verdict": self.observe, "rto_seconds": 4.0 if self.observe == "passed" else None}
            (directory / "observe-replica-loss.json").write_text(json.dumps(record), encoding="utf-8")
            return self.done(code=0 if self.observe == "passed" else 1)
        raise AssertionError(f"unexpected qualification.py {command}")

    @staticmethod
    def require_script(name):
        if name != "qualification.py":
            raise AssertionError(f"unexpected script {name}")

    def index(self, predicate):
        return next(i for i, call in enumerate(self.calls) if predicate(call.command))

    def kubectl_calls(self):
        return [call for call in self.calls if Path(call.command[0]).name == "kubectl"]


class ReferenceDriverTests(unittest.TestCase):
    """scripts/qualification_reference.py, the driver of the reference run, with every tool faked."""

    @classmethod
    def setUpClass(cls):
        cls.qr = importlib.import_module("qualification_reference")

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="gg-reference-test-"))
        self.addCleanup(shutil.rmtree, self.directory, ignore_errors=True)
        self.evidence_dir = self.directory / "image-evidence"
        self.evidence_dir.mkdir()
        self.records = self.directory / "records"

    def arguments(self, *drills, records=None, extra=()):
        argv = ["run", "--context", "kind-gg-ref", "--release-digest", RELEASE, "--repository", RELEASE_REPOSITORY,
                "--source-sha", SOURCE_SHA, "--source-ref", SOURCE_REF, "--evidence-dir", str(self.evidence_dir),
                "--output-dir", str(records or self.records), *extra]
        return argv + (["--drills", *drills] if drills else [])

    def run_driver(self, tools, *drills, extra=()):
        with mock.patch.dict(os.environ, {"GITHUB_SHA": "f" * 40, "GITHUB_REF": "refs/heads/other"}):
            return captured(self.qr.main, self.arguments(*drills, extra=extra), runner=tools)

    def test_plan_lists_the_drills_in_order_without_contacting_anything(self):
        self.assertEqual(self.qr.DRILLS, PART1_DRILLS + LATER_DRILLS)
        tools = FakeTools()
        code, output = captured(self.qr.main, ["plan"], runner=tools)
        self.assertEqual(code, 0)
        self.assertEqual(tools.calls, [])
        positions = [output.index(f". {drill}") for drill in self.qr.DRILLS]
        self.assertEqual(positions, sorted(positions))
        for drill in LATER_DRILLS:
            line = next(line for line in output.splitlines() if f". {drill}" in line)
            self.assertIn("run refuses it", line)
        self.assertIn("REFERENCE ONLY", output)
        for expected in ("image_evidence.py verify", "qualification.py deploy", "qualification.py netpol",
                         "qualification.py observe --drill replica-loss", "qualification.py evidence",
                         "21-migrate.yaml", "job/greengateway-import", "delete pod"):
            self.assertIn(expected, output)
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
        self.assertEqual([name for name, _ in tools.applied], sorted(path.name for path in reference_files()))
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
        for drill in LATER_DRILLS:
            with self.subTest(drill=drill):
                tools = FakeTools()
                code, output = captured(self.qr.main, self.arguments("netpol", drill), runner=tools)
                self.assertEqual((code, tools.calls), (2, []))
                self.assertIn(f"{drill} belongs to Part", output)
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
        tools = FakeTools()
        code, output = self.run_driver(tools, *PART1_DRILLS)
        self.assertEqual(code, 0, output)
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
            "database_platform": "postgres:16 primary and streaming standby, scripted promotion (reference)",
            "deployment_mode": "cluster", "replicas": 2})
        self.assertEqual(evidence["release"], {"source_revision": SOURCE_SHA, "image_index_digest": RELEASE,
                                               "provenance_record": "release.json"})
        drills = evidence["drills"]
        self.assertEqual({name: drill["status"] for name, drill in drills.items()},
                         {name: "passed" if name in ("deploy_verification", "network_policy", "replica_loss")
                          else "not_run" for name in q.EVIDENCE_DRILLS})
        self.assertEqual(drills["deploy_verification"]["records"],
                         ["release.json", "bootstrap.json", "deploy-static.json", "deploy-static/deploy.json",
                          "deploy-live.json", "deploy-live/deploy.json"])
        self.assertEqual(drills["replica_loss"]["measured"], {"rto_seconds": 4.0})
        self.assertIn(KIND_CIDR, drills["network_policy"]["notes"])
        self.assertIn("also covers the cluster nodes' own addresses", drills["network_policy"]["notes"])
        self.assertIn("proved only when replica-loss passed in this run", drills["network_policy"]["notes"])
        # The kit that ran is named from the job's own GITHUB_SHA and GITHUB_REF, never as the release.
        for name in ("deploy_verification", "network_policy", "replica_loss"):
            self.assertIn(f"Kit revision {'f' * 40} (refs/heads/other).", drills[name]["notes"])
        self.assertNotIn("f" * 40, json.dumps(evidence["release"]))
        for path in drills["deploy_verification"]["records"] + drills["replica_loss"]["records"]:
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
        observe = next(call for call in tools.calls
                       if call.command[0] == sys.executable and call.command[2] == "observe")
        self.assertEqual(option(observe.command, "--url"), "http://127.0.0.1:30080/reference/probe")
        fault = observe.command[observe.command.index("--") + 1:]
        self.assertEqual(fault[1:5], ["--context", "kind-gg-ref", "--namespace", "gg-ref"])
        self.assertEqual(fault[5:8], ["delete", "pod", "greengateway-5c9d7-ab3cd"])
        for call in tools.calls:
            self.assertFalse(any(token in part for part in call.command))
            if call is not observe and call.env is not None:
                self.assertNotIn("GREENGATEWAY_BEARER_TOKEN", call.env)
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


REFERENCE_WORKFLOW = ROOT / ".github/workflows/qualification-reference.yml"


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
    """The manual workflow of the reference run (#389 Part 1), read as text: nothing here runs it."""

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
        inputs = re.findall(r"^      ([a-z-]+):\n        description:", self.text, re.M)
        self.assertEqual(inputs, ["release-digest", "source-sha", "source-ref", "drills"])
        for line in self.text.splitlines():
            if "inputs." in line:
                with self.subTest(line=line):
                    self.assertRegex(line, r"^          [A-Z_]+: \$\{\{ inputs\.[a-z-]+ \}\}$")
        self.assertNotIn("github.event.inputs", self.text)
        names = [re.search(r"^      - name: (.*)$", step, re.M).group(1) for step in self.steps]
        validate = step_named(self.steps, "Validate the inputs")
        for pattern in ("^sha256:[0-9a-f]{64}$", "^[0-9a-f]{40}$", "^(refs/heads/main|refs/tags/v"):
            self.assertIn(pattern, validate)
        for drill in PART1_DRILLS:
            self.assertIn(drill, validate)
        for drill in LATER_DRILLS:
            self.assertNotIn(drill, validate)
        self.assertNotRegex(validate, r"echo[^\n]*\$(RELEASE_DIGEST|SOURCE_SHA|SOURCE_REF|DRILLS)")
        self.assertLess(names.index("Validate the inputs"), names.index("Find and download the release's image evidence"))
        self.assertEqual(names.index("Validate the inputs"), 2)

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
        run = step_named(self.steps, "Run the Part 1 drills")
        for argument in ('--context "kind-$CLUSTER"', '--kubectl "$bin/kubectl"', '--release-digest "$RELEASE_DIGEST"',
                         '--repository "$GITHUB_REPOSITORY"', '--source-sha "$SOURCE_SHA"',
                         '--source-ref "$SOURCE_REF"', '--evidence-dir "$RUNNER_TEMP/image-evidence"',
                         '--output-dir "$RUNNER_TEMP/reference-records"'):
            self.assertIn(argument, run)
        self.assertIn("python scripts/qualification_reference.py run", run)
        self.assertIn("GH_TOKEN: ${{ github.token }}", run)

    def test_only_the_checked_evidence_is_uploaded_for_seven_days(self):
        uploads = [step for step in self.steps if "actions/upload-artifact@" in step]
        self.assertEqual(len(uploads), 1)
        upload = uploads[0]
        self.assertIn("path: ${{ runner.temp }}/reference-records/evidence.json\n", upload + "\n")
        self.assertIn("if: ${{ always() && steps.evidence.outcome == 'success' }}", upload)
        self.assertIn("retention-days: 7", upload)
        self.assertIn("if-no-files-found: error", upload)
        check = step_named(self.steps, "Check the evidence")
        self.assertIn("id: evidence", check)
        self.assertIn('python scripts/qualification.py evidence "$records/evidence.json" --records-dir "$records"', check)
        self.assertNotIn("slo-summary", self.text)
        diagnostics = step_named(self.steps, "Show the reference workloads on failure")
        self.assertNotRegex(diagnostics, r"(?i)\bsecrets?\b|-o yaml|-o json|describe|configmap")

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
        diagnostics = step_named(self.steps, "Show the reference workloads on failure")
        self.assertIn("if: ${{ failure() && steps.cluster.outcome == 'success' }}", diagnostics)
        # Logs are chosen by label, never by walking every pod in a namespace.
        self.assertNotIn("--output name", diagnostics)
        self.assertEqual(diagnostics.count("cluster logs "), 1)
        self.assertIn('cluster logs --namespace "$1" --selector "$2" --all-containers', diagnostics)
        shown = re.findall(r"^          show (\S+) '([a-z0-9./-]+) in \(([^)]*)\)'$", diagnostics, re.M)
        self.assertEqual([namespace for namespace, _, _ in shown], ["gg-ref", "gg-ref-deps"])
        selectors = {namespace: (key, {value.strip() for value in values.split(",")})
                     for namespace, key, values in shown}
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
        self.assertEqual(printed, {"greengateway", "greengateway-migrate", "greengateway-import", "gg-ref-jwks",
                                   "gg-ref-upstream", "gg-ref-deny-target"})
        # The procedure names exactly what the job log can show.
        procedure = (ROOT / "docs/deployment/qualification.md").read_text(encoding="utf-8")
        for name in ("`greengateway-migrate`", "`greengateway-import`", "JWKS issuer", "deny target"):
            self.assertIn(name, procedure)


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
        self.assertEqual(names[cluster + 2], "Run the Part 1 drills")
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
