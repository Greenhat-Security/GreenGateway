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

    def test_the_reference_cases_agree_with_the_overlay_policies(self):
        model = ReferencePolicyModel(reference_documents(typed=False))
        cases = json.loads((REFERENCE_KIT / "netpol-cases.json").read_text(encoding="utf-8"))["cases"]
        for case in cases:
            with self.subTest(case=case["name"]):
                self.assertEqual("allow" if model.connects(case) else "deny", case.get("expect"))
        # The model is not vacuous: without the policies every case would connect.
        model.policies = []
        self.assertTrue(all(model.connects(case) for case in cases))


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
