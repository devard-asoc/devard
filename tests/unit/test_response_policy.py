"""Offline checks on synthetic response headers. No engine or service is started."""

import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from services.dast import response_policy as policy
from services.dast import runtime
from services.dast.zap_wrapper import Boundary, proxy_handler

ADAPTERS = Path("scanners/adapters")
HEADERS = ADAPTERS / "nuclei/headers.json"


def lease(scanner="zap", mode="baseline", **profile):
    return {
        "scanner": scanner,
        "origin": "http://appsec-target:8080",
        "profile": {"mode": mode, **profile},
        "openapi": {"paths": {"/ready": {"get": {}}, "/other": {"get": {}}}},
    }


def test_passive_results_contain_only_fixed_evidence_and_approved_path():
    headers = [
        ("Cache-Control", "Public, MAX-AGE=20"),
        ("cache-control", "private, max-age=1"),
        ("X-Frame-Options", "DENY"),
        ("X-Frame-Options", "sameorigin"),
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Credentials", "true"),
        ("Set-Cookie", "opaqueName1=hidden; SameSite=None"),
        ("set-cookie", "opaqueName2=hidden; SameSite=None; Expires=Wed, 23 Dec 2026 12:00:00 GMT"),
        ("Set-Cookie", "opaqueName3=hidden; Partitioned"),
        ("Set-Cookie", "__Host-opaqueName4=hidden; Secure; Domain=hidden.example; Path=/"),
        ("X-Other", "private-string"),
    ]
    receipts = policy.inspect_get(["/ready"], "/ready", 200, headers)
    assert receipts == {"/ready": sorted(policy.RULES)}
    rows = runtime.normalize(lease(), [], receipts)
    assert len(rows) == 7
    assert all(
        row["template_id"].startswith("devard-http-")
        and row["method"] == "GET"
        and row["matcher"] == policy.VERSION
        and row["endpoint"] == lease()["origin"] + "/ready"
        and row["severity"] == "low"
        for row in rows
    )
    for marker in ("hidden", "opaqueName", "private-string", "2026", "MAX-AGE=20"):
        assert marker not in json.dumps([receipts, rows])


def test_valid_headers_and_unrelated_values_do_not_trigger():
    headers = [
        ("Cache-Control", 'public, private="X-Other, public"'),
        ("Cache-Control", "public, max-age=30, s-maxage=10, max-age=030"),
        ("Cache-Control", 'extension="other, private, max-age=20", max-age="30"'),
        ("X-Frame-Options", "sameorigin, SAMEORIGIN"),
        ("Access-Control-Allow-Origin", "https://example.invalid"),
        ("Access-Control-Allow-Credentials", "true"),
        ("Set-Cookie", "__Host-a=hidden; Secure; Path=/; SameSite=None"),
        ("Set-Cookie", "__Secure-b=hidden; partitioned; SECURE; HttpOnly"),
        ("Set-Cookie", "c=hidden; SameSite=Lax"),
        ("Set-Cookie", "d=hidden; Secure; Path=/child"),
        ("Set-Cookie", "SameSite=None"),
        ("Set-Cookie", "missing-pair; SameSite=None"),
        ("X-Unrelated", "Cache-Control: private"),
    ]
    assert policy.inspect_get(["/"], "/", 200, headers) == {}


@pytest.mark.parametrize(
    "key,value,expected",
    [
        ("cache-control", "s-maxage=1, s-maxage=2", "cache-lifetime"),
        ("cache-control", "public, PRIVATE", "cache-visibility"),
        ("Cache-Control", 'public, custom="a,b", private', "cache-visibility"),
        ("Cache-Control", 'max-age="042", max-age=20', "cache-lifetime"),
        ("set-cookie", "a=b; samesite = NONE", "cookie-samesite"),
        ("set-cookie", "a=b; partitioned", "cookie-partitioned"),
        ("set-cookie", "__Secure-test=b", "cookie-prefix"),
        ("set-cookie", "__Host-test=b; Secure; Path=/child", "cookie-prefix"),
        ("x-frame-options", "SAMEORIGIN, DENY", "frame-options"),
    ],
)
def test_independent_header_checks(key, value, expected):
    headers = [(key, value)]
    assert policy.inspect_get(["/"], "/", 200, headers) == {"/": [expected]}
    assert policy.inspect_get(["/"], "/", 302, headers) == {}
    assert policy.inspect_get(["/"], "/other", 200, headers) == {}


@pytest.mark.parametrize(
    "job,expected",
    [
        (lease(), ["/", "/other", "/ready"]),
        (lease("zap", "active"), ["/"]),
        (lease("nikto", "active"), ["/"]),
        (lease("nuclei", "active"), ["/"]),
        (lease("nuclei", controlled_baseline=True), ["/"]),
        (lease("nuclei"), []),
        (lease("zap", "healthcheck"), []),
        (lease("nuclei", "healthcheck", controlled_baseline=True), []),
        (lease("zap", "workflow"), []),
        (lease("zap", "scenario"), []),
    ],
)
def test_policy_never_enlarges_the_approved_get_set(job, expected):
    paths = runtime.paths(job)[0]
    assert policy.approved_paths(job, paths) == expected
    assert policy.approved_paths({**job, "auth": {"type": "cookie"}}, paths) == []
    job["openapi"]["x-asoc-excluded-paths"] = ["/"]
    assert "/" not in policy.approved_paths(job, paths)
    job["openapi"]["x-devard-target-scope"] = {
        "methods": ["GET"],
        "allow_paths": ["/*"],
        "deny_paths": ["/other"],
    }
    assert policy.approved_paths(job, paths) == (["/ready"] if "/ready" in expected else [])
    job["openapi"]["x-devard-target-scope"]["methods"] = ["HEAD"]
    assert policy.approved_paths(job, paths) == []


@pytest.mark.parametrize(
    "observations",
    [
        {"https://other.invalid/": ["cache-visibility"]},
        {"/ready?key=hidden": ["cache-visibility"]},
        {"/other": ["cache-visibility"]},
        {"/": ["cache-visibility", "cache-visibility"]},
        {"/": ["unknown"]},
        {"/": [{"cookie": "hidden"}]},
        {"/": "cookie-prefix"},
        [],
    ],
)
def test_runner_rejects_out_of_scope_and_malformed_receipts(observations):
    job = lease()
    job["openapi"]["x-asoc-excluded-paths"] = ["/other"]
    with pytest.raises(runtime.BoundaryError, match="report_invalid"):
        runtime.normalize(job, [], observations)


def test_zap_collects_only_the_original_approved_get():
    job = lease()
    paths, _ = runtime.paths(job)
    boundary = Boundary(
        {
            "origin": job["origin"],
            "paths": paths,
            "response_paths": policy.approved_paths(job, paths),
            "max_rps": 5,
        }
    )
    calls = []

    def fetch(path, method, headers):
        calls.append((path, method))
        return 200, [("Set-Cookie", "private-name=hidden; SameSite=None")], b"ok", 1

    boundary.fetch = fetch
    handler = object.__new__(proxy_handler(boundary))
    handler.path = job["origin"] + "/ready"
    handler.command = "GET"
    handler.headers = {}
    handler.wfile = io.BytesIO()
    handler.send_response_only = lambda *args: None
    handler.send_header = lambda *args: None
    handler.end_headers = lambda: None
    handler.send_error = lambda *args: pytest.fail("unexpected rejection")
    handler.forward()
    assert calls == [("/ready", "GET")]
    assert boundary.response_observations == {"/ready": ["cookie-samesite"]}


@pytest.mark.parametrize(
    "name",
    [
        "zap/active.json",
        "zap/baseline.json",
        "nikto/active.json",
        "nuclei/active.json",
        "nuclei/headers.json",
    ],
)
def test_response_policy_is_pinned_by_the_existing_profile_digest(tmp_path, name):
    rules = ADAPTERS / name
    profile = {"rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest()}
    runtime.stage_response_policy(tmp_path, rules, profile)
    assert (tmp_path / "response_policy.py").read_bytes() == Path(policy.__file__).read_bytes()
    stale = tmp_path / "stale.json"
    stale.write_text(rules.read_text().replace(policy.VERSION, "older"))
    for digest in (profile["rules_sha256"], hashlib.sha256(stale.read_bytes()).hexdigest()):
        with pytest.raises(runtime.BoundaryError, match="scanner_rules_changed"):
            runtime.stage_response_policy(tmp_path, stale, {"rules_sha256": digest})


def test_preflight_checks_the_wrapper_module_before_advertising_readiness(monkeypatch):
    from tests.unit.test_dast_runtime import bind, responses
    from tests.unit.test_dast_runtime import lease as runtime_lease

    bind(monkeypatch, responses())
    job = runtime_lease()
    job["scanner"] = "zap"
    rules = ADAPTERS / "zap/baseline.json"
    job["profile"]["rules_sha256"] = hashlib.sha256(rules.read_bytes()).hexdigest()
    assert runtime.preflight(job).name == "baseline.json"
    monkeypatch.setattr(policy, "VERSION", "changed")
    with pytest.raises(runtime.BoundaryError, match="scanner_rules_changed"):
        runtime.preflight(job)


def test_nuclei_keeps_four_get_only_checks_and_matches_actual_header_names():
    templates = json.loads(HEADERS.read_bytes())
    assert len(templates) == 4
    checks = {}
    for template in templates:
        (request,) = template["http"]
        assert request["method"] == "GET" and request["path"] == ["{{BaseURL}}"]
        assert request["redirects"] is False and request["matchers-condition"] == "and"
        status, content_type, check = request["matchers"]
        assert status == {"type": "status", "status": [200]}
        assert content_type["part"] == check["part"] == "header" and check["negative"]
        html = re.compile(content_type["regex"][0])
        assert html.search("Other: x\r\nContent-Type: Text/HTML; charset=UTF-8\r\n")
        assert not html.search("X-Note: text/html\r\nContent-Type: application/json\r\n")
        assert not html.search("Content-Type: text/html-extra")
        assert not html.search("Content-Type:\r\ntext/html")
        checks[template["id"]] = re.compile(check["regex"][0])
    csp = checks["appsec-content-security-policy-missing"]
    assert csp.search("Content-Security-Policy: default-src 'self'")
    assert not csp.search("X-Content-Security-Policy: frame-ancestors 'self'")
    assert not csp.search("Content-Security-Policy:\r\nX-Note: other")
    frame = checks["appsec-frame-policy"]
    assert frame.search("Content-Security-Policy: default-src 'self'; frame-ancestors 'none'")
    assert not frame.search("Content-Security-Policy: x-frame-ancestors 'self'")
    assert not checks["appsec-content-type-options"].search("X-Content-Type-Options:\r\nnosniff")
    assert not checks["appsec-referrer-policy"].search("Referrer-Policy:\r\nX-Test: other")


def test_baseline_runner_stages_passive_checks_and_filters_receipts(monkeypatch):
    from services.dast import script_runtime

    rules = ADAPTERS / "zap/baseline.json"
    job = lease(max_rps=5, rules_sha256=hashlib.sha256(rules.read_bytes()).hexdigest())
    job["run_id"] = "offline"
    job["openapi"]["x-asoc-excluded-paths"] = ["/other"]
    monkeypatch.setattr(runtime, "preflight", lambda lease: rules)
    monkeypatch.setattr(script_runtime, "stage", lambda _: False)
    configs = []

    def synthetic_report(lease, workspace, name, check):
        config = json.loads((workspace / "config.json").read_bytes())
        configs.append(config["response_paths"])
        assert config["paths"] == ["/", "/other", "/ready"]
        assert (workspace / "response_policy.py").is_file()
        receipts = policy.inspect_get(
            config["response_paths"], "/ready", 200, [("Cache-Control", "public, private")]
        )
        (workspace / "report.json").write_text(
            json.dumps(
                {"alerts": [], "health": {"status_code": 200}, "response_observations": receipts}
            )
        )

    monkeypatch.setattr(runtime, "run_container", synthetic_report)
    result = runtime.scan(job)
    assert configs == [["/", "/ready"]]
    assert result["status"] == "completed"
    assert [row["template_id"] for row in result["results"]] == ["devard-http-cache-visibility"]
    job["auth"] = {"type": "bearer", "value": "synthetic"}
    authenticated = runtime.scan(job)
    assert configs[-1] == [] and authenticated["results"] == []


def test_standalone_probes_do_not_require_the_scanner_policy(tmp_path):
    # Reproduce the standalone imports of the deployment and environment
    # probes with no package, installed dependencies, scanner or network.
    for module in (
        "deployment_probe",
        "environment_probe",
        "zap_wrapper",
        "auth_workflow",
        "workflow",
        "network_gateway",
        "operations",
        "request_bodies",
        "postman_scripts",
    ):
        shutil.copyfile(Path("services/dast") / f"{module}.py", tmp_path / f"{module}.py")
    check = """
import sys
sys.path.insert(0, ".")
import deployment_probe, environment_probe
from zap_wrapper import Boundary
config = {"origin": "http://appsec-target:8080", "max_rps": 1, "paths": ["/"], "mode": "healthcheck"}
boundary = Boundary(config)
boundary.inspect_passive_get("/", 200, [("Cache-Control", "public, private")])
assert not boundary.response_observations and "response_policy" not in sys.modules
"""
    subprocess.run(
        [sys.executable, "-I", "-B", "-S", "-c", check], cwd=tmp_path, timeout=10, check=True
    )


@pytest.mark.parametrize(
    "root", [{"post": {}}, {"get": {"parameters": [{}]}}, {"get": {"requestBody": {}}}]
)
def test_health_probe_does_not_override_an_explicit_operation_restriction(root):
    job = lease()
    job["openapi"]["paths"]["/"] = root
    paths, _ = runtime.paths(job)
    assert "/" in paths
    assert policy.approved_paths(job, paths) == ["/other", "/ready"]
    job["profile"]["mode"] = "active"
    assert policy.approved_paths(job, paths) == []
