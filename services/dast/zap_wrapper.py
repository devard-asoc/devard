"""Trusted in-container HTTP and HTTPS passive collector and scope/RPS proxy.

Only explicit approved GET paths are fetched; no spider/forms/active scan. The
upstream proxy checks every request's exact origin/method/path and injects secrets
only there. ZAP APIs listen exclusively on scanner-container loopback.
"""

import base64
import html
import http.client
import json
import os
import re
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from auth_workflow import AuthWorkflowFailure, compile_auth_recipe, validate_runtime_profile
    from workflow import execute
except ImportError:
    from services.dast.auth_workflow import (
        AuthWorkflowFailure,
        compile_auth_recipe,
        validate_runtime_profile,
    )
    from services.dast.workflow import execute


class Boundary:
    def __init__(self, config):
        self.target_scope = config.get("target_scope")
        self.origin = config["origin"]
        self.parsed = urllib.parse.urlsplit(self.origin)
        self.connection_policy = config.get("connection")
        self.tls = None
        if self.connection_policy:
            try:
                from network_gateway import origin_parts
            except ImportError:
                from services.dast.network_gateway import origin_parts
            origin_parts(self.origin)
            if self.connection_policy.get("mode") not in {"local_docker", "existing"}:
                raise ValueError("Invalid environment connection")
            if self.connection_policy["mode"] == "existing":
                if (
                    self.connection_policy.get("gateway_host") != "appsec-target"
                    or self.connection_policy.get("gateway_port") != 8080
                ):
                    raise ValueError("Invalid environment gateway")
            elif self.parsed.hostname != "appsec-target":
                raise ValueError("Invalid local environment origin")
        if self.parsed.scheme == "https":
            if not self.connection_policy and (
                self.origin != "https://appsec-target:8443"
                or config.get("mode")
                not in {
                    "healthcheck",
                    "baseline",
                    "scenario",
                }
            ):
                raise ValueError("HTTPS requires the approved TLS origin and mode")
            if self.connection_policy:
                self.tls = ssl.create_default_context()
                if config.get("tls_ca_pem"):
                    self.tls.load_verify_locations(cadata=config["tls_ca_pem"])
            else:
                self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                self.tls.load_verify_locations(cadata=config["tls_ca_pem"])
            self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        elif self.parsed.scheme != "http":
            raise ValueError("Unsupported target transport")
        self.allowed_headers = {"accept", "content-type", "user-agent"}
        for operation in config.get("operations", []):
            self.allowed_headers.update(name.lower() for name in operation.get("headers", {}))
        self.paths = set(config["paths"])
        self.response_paths = set(config.get("response_paths", ())) & self.paths
        self.response_observations = {}
        self.auth = config.get("auth")
        self.auth_profile = self.auth if self.auth and self.auth.get("type") == "workflow" else None
        self.auth_evidence = None
        self.auth_refreshes = 0
        self.auth_failure_code = None
        self.auth_failure_status = None
        self._sensitive_values = set()
        if self.auth_profile:
            self.remember_secrets(self.auth_profile.get("secret_variables", {}))
        elif self.auth:
            self.remember_secrets(self.auth.get("value"))
        self._auth_logging_in = False
        self._login_lock = threading.RLock()
        if self.auth_profile:
            if not self.tls:
                raise ValueError("API login requires verified HTTPS")
            validate_runtime_profile(self.auth_profile)
            self.auth = None
            for op in compile_auth_recipe(self.auth_profile["recipe"]):
                self.allowed_headers.update(name.lower() for name in op["headers"])
            self.auth_evidence = {"steps": [], "refreshes": 0, "verified": False}
        self.delay = 1 / config["max_rps"]
        self.lock = threading.Lock()
        self.last = 0.0
        self.last_auth = 0.0
        self.failed = False
        self.health = None
        self.exchanges = {}
        self.forwarded = 0

    def fetch(self, path, method="GET", headers=None, body=None):
        with self._login_lock:
            if self.auth_profile and not self._auth_logging_in and (not self.auth or self.failed):
                self.fail_auth("auth_identity_mismatch")
            return self._fetch(path, method, headers, body)

    def _fetch(self, path, method="GET", headers=None, body=None):
        if getattr(self, "target_scope", None):
            try:
                from target_scope import permits
            except ImportError:
                from services.dast.target_scope import permits
            if not permits(self.target_scope, method, path):
                raise ValueError("request_scope")
        with self.lock:
            time.sleep(max(0, self.last + self.delay - time.monotonic()))
            self.last = time.monotonic()
            if self.auth and self.auth.get("expires_at", float("inf")) <= time.time():
                raise ValueError("OIDC session expired")
            clean = {k: v for k, v in (headers or {}).items() if k.lower() in self.allowed_headers}
            if self.auth and self.auth["type"] != "form":
                name = "Authorization" if self.auth["type"] == "bearer" else "Cookie"
                clean[name] = ("Bearer " if self.auth["type"] == "bearer" else "") + self.auth[
                    "value"
                ]
            host, port = self.parsed.hostname, self.parsed.port or (443 if self.tls else 80)
            gateway = self.connection_policy and self.connection_policy.get("mode") == "existing"
            connect_host = "appsec-target" if gateway else host
            connect_port = 8080 if gateway else port
            if self.tls:
                connection = http.client.HTTPSConnection(
                    connect_host, connect_port, context=self.tls, timeout=5
                )
            else:
                connection = http.client.HTTPConnection(connect_host, connect_port, timeout=5)
            if gateway:
                connection.set_tunnel(host, port)
            try:
                started = time.monotonic()
                connection.request(method, path, headers=clean, body=body)
                response = connection.getresponse()
                body = response.read(2 * 1024 * 1024 + 1)
                if len(body) > 2 * 1024 * 1024:
                    raise ValueError("Response limit")
                safe_headers = {
                    "content-type",
                    "content-security-policy",
                    "x-frame-options",
                    "x-content-type-options",
                    "strict-transport-security",
                    "referrer-policy",
                }
                response_text = f"Status: {response.status}\n" + "\n".join(
                    f"{key}: {value[:500]}"
                    for key, value in response.getheaders()
                    if key.lower() in safe_headers
                )
                if len(self.exchanges) < 100:
                    clean_path = urllib.parse.urlsplit(path).path or "/"
                    self.exchanges[(method, clean_path)] = {
                        "http_request": f"{method} {clean_path}\nHost: {self.parsed.netloc}",
                        "http_response": response_text[:3500],
                    }
                return (
                    response.status,
                    response.getheaders(),
                    body,
                    round((time.monotonic() - started) * 1000, 2),
                )
            finally:
                connection.close()

    def inspect_passive_get(self, path, status, headers):
        # Deployment and environment probes also import Boundary, but have
        # no passive paths and intentionally do not stage this policy.
        if path not in self.response_paths:
            return
        if __package__:
            from .response_policy import inspect_get
        else:
            from response_policy import inspect_get

        observations = inspect_get(self.response_paths, path, status, headers)
        with self.lock:
            self.response_observations.update(observations)

    def fail_auth(self, code, status=None):
        code = self.auth_failure_code or code
        self.auth_failure_code = code
        if self.auth_failure_status is None:
            self.auth_failure_status = status
        status = self.auth_failure_status
        self.failed = True
        self.auth = None
        evidence = self.auth_evidence or {
            "steps": [],
            "refreshes": self.auth_refreshes,
            "verified": False,
        }
        evidence["verified"] = False
        evidence["refreshes"] = self.auth_refreshes
        health = {"auth_verified": False, "auth_workflow": evidence}
        if type(status) is int and 100 <= status <= 599:
            health["status_code"] = status
        raise AuthWorkflowFailure(code, health)

    def auth_health(self):
        if not self.auth_profile:
            return {}
        return {"auth_workflow": {**self.auth_evidence, "refreshes": self.auth_refreshes}}

    def remember_secrets(self, value):
        """Private values survive token rotation only until this runner process exits."""
        if isinstance(value, dict):
            for item in value.values():
                self.remember_secrets(item)
        elif isinstance(value, list):
            for item in value:
                self.remember_secrets(item)
        elif isinstance(value, str) and value:
            self._sensitive_values.update(
                {
                    value,
                    urllib.parse.quote(value, safe=""),
                    urllib.parse.quote_plus(value),
                    json.dumps(value, ensure_ascii=True)[1:-1],
                    html.escape(value),
                }
            )

    def redact_alerts(self, value):
        """Scrub reflected credentials from scanner data, retaining strict health receipts."""
        if isinstance(value, list):
            return [self.redact_alerts(item) for item in value]
        if isinstance(value, dict):
            if "url" in value and "pluginId" in value:
                path = urllib.parse.urlsplit(value["url"]).path or "/"
                value = {
                    **value,
                    **self.exchanges.get((value.get("method", "GET").upper(), path), {}),
                }
            return {key: self.redact_alerts(item) for key, item in value.items()}
        if isinstance(value, str):
            for secret in sorted(self._sensitive_values, key=len, reverse=True):
                value = value.replace(secret, "[REDACTED]")
        return value

    def login_workflow(self, refresh=False):
        with self._login_lock:
            recipe = self.auth_profile["recipe"]
            if refresh:
                if self.auth_refreshes >= recipe.get("max_refreshes", 3):
                    self.fail_auth("auth_refresh_exhausted")
                self.auth_refreshes += 1
            self.auth = None
            self._auth_logging_in = True
            self.auth_evidence = {"steps": [], "refreshes": self.auth_refreshes, "verified": False}
            captured = {}
            try:
                operations = compile_auth_recipe(recipe)
                receipts = execute(
                    operations,
                    recipe.get("variables", {}) | self.auth_profile["secret_variables"],
                    self,
                    timeout=120,
                    variables_out=captured,
                )
                self.auth_evidence["steps"] = receipts
                if not all(step["outcome"] == "passed" for step in receipts):
                    code = "auth_workflow_failed"
                    for op, receipt in zip(operations, receipts):
                        if receipt["diagnostic"] == "extraction_failed" and recipe["result"][
                            "variable"
                        ] in op["workflow"].get("extract", {}):
                            code = "auth_token_missing"
                    self.fail_auth(code)
                self.remember_secrets(captured)
                result = recipe["result"]
                token = captured.get(result["variable"])
                if (
                    not isinstance(token, str)
                    or not 1 <= len(token) <= 4096
                    or any(c in token for c in "\r\n\x00")
                ):
                    self.fail_auth("auth_token_missing")
                if result["type"] == "bearer":
                    if not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
                        self.fail_auth("auth_token_missing")
                    value = token
                else:
                    jar = SimpleCookie()
                    jar[result["cookie_name"]] = token
                    value = result["cookie_name"] + "=" + jar[result["cookie_name"]].coded_value
                verify = recipe["verify"]
                self.auth = {
                    "type": result["type"],
                    "value": value,
                    "verify_path": verify["path"],
                    "identity_field": verify["identity_field"],
                    "expected": verify["expected"],
                    "expires_at": time.time() + recipe.get("session_ttl_seconds", 300),
                }
            except AuthWorkflowFailure:
                raise
            except Exception:
                self.fail_auth("auth_workflow_failed")
            finally:
                captured.clear()
                self._auth_logging_in = False
            self.identity(True)

    def login(self):
        if self.auth_profile:
            self.login_workflow()
            return
        if not self.auth or self.auth["type"] != "form":
            return
        if not self.tls:
            raise ValueError("Form requires TLS")
        data = urllib.parse.urlencode(
            {"username": self.auth["username"], "password": self.auth["value"]}
        )
        status, headers, _, _ = self.fetch(
            self.auth["login_path"],
            "POST",
            {"Content-Type": "application/x-www-form-urlencoded"},
            data,
        )
        if status not in {200, 204, 302, 303}:
            raise ValueError("Login failed")
        name = self.auth["cookie_name"]
        values = []
        for key, header in headers:
            if key.lower() == "set-cookie":
                jar = SimpleCookie()
                jar.load(header)
                if (
                    name in jar
                    and jar[name]["secure"]
                    and jar[name]["path"] == "/"
                    and not jar[name]["domain"]
                ):
                    values.append(jar[name].coded_value)
        if len(values) != 1 or not values[0]:
            raise ValueError("Missing secure host session")
        self.auth = {**self.auth, "type": "cookie", "value": name + "=" + values[0]}

    def identity(self, force=False):
        with self._login_lock:
            if self._auth_logging_in:
                return
            if self.auth_profile:
                if self.failed or not self.auth:
                    self.fail_auth("auth_identity_mismatch")
                ttl = self.auth_profile["recipe"].get("session_ttl_seconds", 300)
                if self.auth["expires_at"] - time.time() <= min(5, ttl / 5):
                    self.login_workflow(refresh=True)
                    return
            if not self.auth:
                return
            if not force and time.monotonic() - self.last_auth < 5:
                return
            status = None
            try:
                status, _, body, _ = self.fetch(self.auth["verify_path"])
                if (
                    status != 200
                    or json.loads(body).get(self.auth["identity_field"]) != self.auth["expected"]
                ):
                    raise ValueError("Auth expired")
            except Exception:
                self.failed = True
                if self.auth_profile:
                    self.fail_auth("auth_identity_mismatch", status)
                raise ValueError("Auth expired") from None
            self.last_auth = time.monotonic()
            if self.auth_evidence is not None:
                self.auth_evidence["verified"] = True


def proxy_handler(boundary):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_CONNECT(self):
            self.send_error(403)

        def do_GET(self):
            self.forward()

        def do_HEAD(self):
            self.forward()

        def do_OPTIONS(self):
            self.forward()

        def forward(self):
            try:
                if self.command != "GET":
                    raise ValueError("Only approved GET requests are allowed")
                parsed = urllib.parse.urlsplit(self.path)
                if (
                    (parsed.scheme, parsed.netloc)
                    != (boundary.parsed.scheme, boundary.parsed.netloc)
                    or parsed.username
                    or parsed.password
                    or parsed.query
                    or parsed.fragment
                    or parsed.path not in boundary.paths
                ):
                    raise ValueError("Out of scope")
                boundary.identity()
                boundary.forwarded += 1
                code, headers, body, _ = boundary.fetch(
                    parsed.path, self.command, dict(self.headers)
                )
                boundary.inspect_passive_get(parsed.path, code, headers)
                self.send_response_only(code)
                for k, v in headers:
                    if k.lower() not in {
                        "connection",
                        "transfer-encoding",
                        "content-length",
                        "content-encoding",
                    }:
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            except Exception:
                boundary.failed = True
                self.send_error(403)

    return Handler


def import_tls_exchange(boundary, path, api):
    # Capture the real verified TLS response. ZAP imports the exchange locally.
    # CONNECT and replay stay disabled, including for redirect responses.
    status, headers, body, latency = boundary.fetch(path)
    boundary.inspect_passive_get(path, status, headers)
    content_type = next((v for k, v in headers if k.lower() == "content-type"), "")
    entry = {
        "startedDateTime": datetime.now(timezone.utc).isoformat(),
        "time": latency,
        "request": {
            "method": "GET",
            "url": boundary.origin + path,
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": "Host", "value": boundary.parsed.netloc}],
            "queryString": [],
            "cookies": [],
            "headersSize": -1,
            "bodySize": 0,
        },
        "response": {
            "status": status,
            "statusText": http.client.responses.get(status, ""),
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "redirectURL": "",
            "headers": [{"name": k, "value": v} for k, v in headers],
            "content": {
                "size": len(body),
                "mimeType": content_type,
                "text": base64.b64encode(body).decode("ascii"),
                "encoding": "base64",
            },
            "headersSize": -1,
            "bodySize": len(body),
        },
        "cache": {},
        "timings": {"send": 0, "wait": latency, "receive": 0},
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".har", dir="/tmp") as file:
        json.dump(
            {
                "log": {
                    "version": "1.2",
                    "creator": {"name": "ASOC", "version": "1"},
                    "entries": [entry],
                }
            },
            file,
        )
        file.flush()
        reply = api("exim/action/importHar", {"filePath": file.name, "sendRequests": "false"})
        if reply.get("Result") != "OK":
            raise ValueError("Passive TLS import failed")
    boundary.forwarded += 1


def main():
    from zap_startup import wait_ready

    config = json.loads(Path("/work/config.json").read_text())
    if config.get("mode") in {"active", "workflow"} or config.get("controlled_baseline"):
        from active import run

        run(config)
        return
    boundary = Boundary(config)
    boundary.login()
    boundary.identity(True)
    status, _, _, latency = boundary.fetch("/")
    boundary.health = {
        "status_code": status,
        "auth_verified": bool(boundary.auth),
        "latency_ms": latency,
        **boundary.auth_health(),
    }
    if config.get("mode") == "scenario":
        steps = []
        for path in config["paths"]:
            boundary.identity()
            code, _, _, _ = boundary.fetch(path)
            steps.append({"path": path, "status": code})
        boundary.health["scenario"] = steps
    if config.get("mode") in {"healthcheck", "scenario"}:
        boundary.identity(True)
        Path("/work/report.json").write_text(
            json.dumps({"alerts": [], "health": {**boundary.health, **boundary.auth_health()}})
        )
        return

    proxy = ThreadingHTTPServer(("127.0.0.1", 18081), proxy_handler(boundary))
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    argv = [
        "/zap/zap.sh",
        "-daemon",
        "-host",
        "127.0.0.1",
        "-port",
        "8090",
        "-dir",
        "/tmp/zap",
        "-config",
        "api.disablekey=true",
        "-config",
        "connection.proxyChain.enabled=true",
        "-config",
        "connection.proxyChain.hostName=127.0.0.1",
        "-config",
        "connection.proxyChain.port=18081",
        "-config",
        "connection.proxyChain.skipName=",
        "-config",
        "autoupdate.checkOnStart=false",
    ]
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={**os.environ, "JAVA_OPTS": "-Xmx1024m -Duser.home=/tmp"},
    )
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def api(path, args=None, timeout=10):
        request = urllib.request.Request(
            "http://127.0.0.1:8090/JSON/" + path + "/?" + urllib.parse.urlencode(args or {})
        )
        with direct.open(request, timeout=timeout) as response:
            return json.loads(response.read(8 * 1024 * 1024 + 1))

    try:
        wait_ready(
            proc,
            lambda timeout: api("core/view/version", timeout=timeout),
            config.get("timeout_seconds", 270),
        )
        api("pscan/action/enableAllScanners")
        for rule in api("pscan/view/scanners")["scanners"]:
            api(
                "pscan/action/setScannerAlertThreshold", {"id": rule["id"], "alertThreshold": "LOW"}
            )
        api("context/action/newContext", {"contextName": "AppSec"})
        api(
            "context/action/includeInContext",
            {"contextName": "AppSec", "regex": re.escape(boundary.origin) + "/.*"},
        )
        zap = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": "http://127.0.0.1:8090"}), NoRedirect()
        )
        # urllib bypasses proxy for localhost, but approved host is a container DNS
        # alias; no_proxy is removed from this trusted process environment.
        for path in config["paths"]:
            boundary.identity()
            if boundary.tls:
                import_tls_exchange(boundary, path, api)
                continue
            try:
                with zap.open(boundary.origin + path, timeout=15) as response:
                    response.read(2 * 1024 * 1024 + 1)
            except urllib.error.HTTPError as exc:
                if exc.code == 403 and boundary.failed:
                    raise ValueError("Scope/auth denied") from None
        time.sleep(1)
        for _ in range(160):
            boundary.identity()
            if int(api("pscan/view/recordsToScan")["recordsToScan"]) == 0:
                break
            time.sleep(0.5)
        else:
            raise ValueError("Passive scan timeout")
        boundary.identity(True)
        if boundary.failed or boundary.forwarded < len(config["paths"]):
            raise ValueError("Boundary or proxy failed")
        alerts = api("core/view/alerts", {"baseurl": boundary.origin, "start": 0, "count": 1001})[
            "alerts"
        ]
        if len(alerts) > 1000:
            raise ValueError("Passive alert limit exceeded")
        Path("/work/report.json").write_text(
            json.dumps(
                {
                    "alerts": boundary.redact_alerts(alerts),
                    "response_observations": boundary.response_observations,
                    "health": {**boundary.health, **boundary.auth_health()},
                }
            )
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proxy.shutdown()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


if __name__ == "__main__":
    try:
        main()
    except AuthWorkflowFailure as exc:
        Path("/work/report.json").write_text(
            json.dumps(
                {
                    "alerts": [],
                    "health": exc.health,
                    "diagnostic_code": exc.code,
                    "status": "failed",
                }
            )
        )
    except Exception as exc:
        # Only a fixed API route/code or exception type is exposed; never HTTP bodies or secrets.
        code = str(exc)
        from zap_startup import CODES

        if code in CODES:
            Path("/work/report.json").write_text(
                json.dumps(
                    {
                        "alerts": [],
                        "health": {},
                        "status": "failed",
                        "diagnostic_code": code,
                    }
                )
            )
            raise SystemExit(0) from None
        if not (
            code.startswith("zap_api_") and __import__("re").fullmatch(r"[a-zA-Z0-9_]{1,120}", code)
        ):
            code = type(exc).__name__
        raise SystemExit("DAST boundary or engine failed: " + code) from None
