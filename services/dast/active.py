"""Trusted reverse gateway for active tools. Credentials and RPS stay at the approved origin."""

import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from operations import excluded_path

LOCAL = "http://127.0.0.1:18082"


def gateway_handler(boundary, config):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def deny(self, reason):
            # Fixed codes only: request paths, credentials and exception messages never enter reports.
            lock = config.setdefault("diagnostic_lock", threading.Lock())
            with lock:
                config["blocked_requests"] = config.get("blocked_requests", 0) + 1
                counts = config.setdefault("blocked_reasons", {})
                counts[reason] = counts.get(reason, 0) + 1
            try:
                self.send_error(403)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def forward(self):
            try:
                parsed = urllib.parse.urlsplit(self.path)
                if (
                    (
                        parsed.scheme
                        and (parsed.scheme, parsed.netloc) != ("http", "127.0.0.1:18082")
                    )
                    or parsed.fragment
                    or (not parsed.scheme and not self.path.startswith("/"))
                    or self.path.startswith("//")
                    or len(self.path) > 16384
                ):
                    raise ValueError("request_scope")
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0 or length > 65536 or self.headers.get("Transfer-Encoding"):
                    raise ValueError("request_body_limit")
                if excluded_path(config.get("excluded_paths", []), parsed.path):
                    raise ValueError("excluded_path")
                if config.get("controlled_baseline") and (
                    self.command != "GET" or self.path not in config["paths"] or length
                ):
                    raise ValueError("baseline_scope")
                boundary.identity()
                status, headers, body, _ = boundary.fetch(
                    (parsed.path or "/") + ("?" + parsed.query if parsed.query else ""),
                    self.command,
                    dict(self.headers),
                    self.rfile.read(length) if length else None,
                )
                boundary.forwarded += 1
                if config.get("controlled_baseline"):
                    config.setdefault("baseline_observed_paths", set()).add(self.path)
                self.send_response_only(status)
                for key, value in headers:
                    if key.lower() not in {
                        "connection",
                        "transfer-encoding",
                        "content-length",
                        "content-encoding",
                        "set-cookie",
                    }:
                        if key.lower() == "location":
                            destination = urllib.parse.urlsplit(
                                urllib.parse.urljoin(boundary.origin, value)
                            )
                            if (destination.scheme, destination.netloc) != (
                                boundary.parsed.scheme,
                                boundary.parsed.netloc,
                            ):
                                continue
                            value = (
                                LOCAL
                                + destination.path
                                + ("?" + destination.query if destination.query else "")
                            )
                        self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                self.deny("connection_closed")
            except (TimeoutError, OSError):
                self.deny("upstream_unavailable")
            except ValueError as error:
                code = str(error)
                self.deny(
                    code
                    if code
                    in {
                        "request_scope",
                        "request_body_limit",
                        "excluded_path",
                        "baseline_scope",
                    }
                    else "invalid_request"
                )
            except Exception:
                self.deny("gateway_failure")

        do_GET = forward
        do_POST = forward
        do_PUT = forward
        do_PATCH = forward
        do_DELETE = forward
        do_HEAD = forward
        do_OPTIONS = forward
        do_TRACE = forward
        do_PROPFIND = forward
        do_PROPPATCH = forward
        do_MKCOL = forward
        do_COPY = forward
        do_MOVE = forward
        do_LOCK = forward
        do_UNLOCK = forward
        do_SEARCH = forward
        do_REPORT = forward
        do_DEBUG = forward

        def do_CONNECT(self):
            self.deny("connect_forbidden")

    return Handler


def active_zap(config, boundary):
    from zap_startup import wait_ready

    deadline = time.monotonic() + config.get("timeout_seconds", 1800)
    proc = subprocess.Popen(
        [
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
            "autoupdate.checkOnStart=false",
            "-config",
            "connection.timeoutInSecs=5",
            "-config",
            "ascan.threadPerHost=1",
            "-config",
            "connection.proxyChain.enabled=true",
            "-config",
            "connection.proxyChain.hostName=127.0.0.1",
            "-config",
            "connection.proxyChain.port=18081",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={**os.environ, "JAVA_OPTS": "-Xmx1024m -Duser.home=/tmp"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def api(path, args=None, timeout=15):
        try:
            with opener.open(
                "http://127.0.0.1:8090/JSON/" + path + "/?" + urllib.parse.urlencode(args or {}),
                timeout=timeout,
            ) as response:
                value = json.loads(response.read(8 * 1024 * 1024 + 1))
                if isinstance(value, dict) and value.get("code"):
                    raise ValueError("zap_api_" + path.replace("/", "_") + "_" + str(value["code"]))
                return value
        except urllib.error.HTTPError as exc:
            try:
                code = json.loads(exc.read(4096)).get("code", "http_" + str(exc.code))
            except (ValueError, AttributeError):
                code = "http_" + str(exc.code)
            if not isinstance(code, str) or not re.fullmatch("[a-zA-Z0-9_]{1,40}", code):
                code = "http_" + str(exc.code)
            raise ValueError("zap_api_" + path.replace("/", "_") + "_" + code) from None

    try:
        wait_ready(
            proc,
            lambda timeout: api("core/view/version", timeout=timeout),
            deadline - time.monotonic(),
        )
        api("context/action/newContext", {"contextName": "AppSecActive"})
        api(
            "context/action/includeInContext",
            {"contextName": "AppSecActive", "regex": re.escape(LOCAL) + "/.*"},
        )
        api(
            "context/action/setContextInScope",
            {"contextName": "AppSecActive", "booleanInScope": "true"},
        )
        api("ascan/action/enableAllScanners")
        rules = api("ascan/view/scanners")["scanners"]
        for rule in rules:
            api(
                "ascan/action/setScannerAttackStrength",
                {"id": rule["id"], "attackStrength": config.get("intensity", "insane").upper()},
            )
            api(
                "ascan/action/setScannerAlertThreshold", {"id": rule["id"], "alertThreshold": "LOW"}
            )
        operations = config.get("operations") or [
            {"method": "GET", "target": "/", "headers": {}, "body": None}
        ]
        for operation in operations:
            target = operation["target"]
            body = operation.get("body") or ""
            headers = {
                **operation.get("headers", {}),
                "Host": "127.0.0.1:18082",
                "Content-Length": str(len(body.encode())),
            }
            request = (
                operation["method"]
                + " "
                + LOCAL
                + target
                + " HTTP/1.1\r\n"
                + "\r\n".join(k + ": " + v for k, v in headers.items())
                + "\r\n\r\n"
                + body
            )
            api("core/action/sendRequest", {"request": request, "followRedirects": "false"})
        spider = api(
            "spider/action/scan",
            {
                "url": LOCAL + "/",
                "contextName": "AppSecActive",
                "recurse": "true",
                "subtreeOnly": "true",
            },
        )["scan"]
        crawl_deadline = min(deadline, time.monotonic() + config.get("timeout_seconds", 1800) / 3)
        crawled = False
        while time.monotonic() < crawl_deadline:
            boundary.identity()
            if int(api("spider/view/status", {"scanId": spider})["status"]) == 100:
                crawled = True
                break
            time.sleep(1)
        if not crawled:
            api("spider/action/stop", {"scanId": spider})
        scan = api("ascan/action/scan", {"url": LOCAL, "recurse": "true", "inScopeOnly": "true"})[
            "scan"
        ]
        complete = False
        while time.monotonic() < deadline:
            boundary.identity()
            if int(api("ascan/view/status", {"scanId": scan})["status"]) == 100:
                complete = True
                break
            time.sleep(1)
        if not complete:
            api("ascan/action/stop", {"scanId": scan})
        boundary.health["active"] = {
            "rules": len(rules),
            "forwarded": boundary.forwarded,
            "blocked": config.get("blocked_requests", 0),
            "blocked_reasons": dict(config.get("blocked_reasons", {})),
            "completed": complete and crawled,
        }
        alerts = api("core/view/alerts", {"baseurl": LOCAL, "start": 0, "count": 1001})["alerts"]
        if len(alerts) > 1000:
            raise ValueError("alert_limit")
        for alert in alerts:
            url = urllib.parse.urlsplit(alert.get("url", ""))
            if (url.scheme, url.netloc) != ("http", "127.0.0.1:18082"):
                raise ValueError("result_scope")
            alert["url"] = boundary.origin + (url.path or "/")
        return alerts
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def nikto(config, boundary):
    output = "/work/nikto.json"
    timeout = config.get("timeout_seconds", 1800)
    start = time.monotonic()
    result = subprocess.run(
        [
            "perl",
            "-I/engine/perl",
            "/engine/nikto.pl",
            "-host",
            LOCAL,
            "-nossl",
            "-Format",
            "json",
            "-output",
            output,
            "-maxtime",
            str(timeout) + "s",
            " -nointeractive".strip(),
            "-timeout",
            "5",
            "-Pause",
            str(1 / config["max_rps"]),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=timeout + 20,
    )
    path = Path(output)
    if (
        result.returncode not in {0, 1}
        or not path.exists()
        or path.stat().st_size > 8 * 1024 * 1024
    ):
        raise ValueError("nikto_failed")
    document = json.loads(path.read_bytes())
    documents = document if isinstance(document, list) else [document]
    alerts = []
    for host in documents:
        for finding in host.get("vulnerabilities", []):
            value = urllib.parse.urlsplit(finding.get("url", "/"))
            alerts.append(
                {
                    "pluginId": str(finding.get("id", "nikto")),
                    "name": str(finding.get("msg", "Nikto web server finding"))[:200],
                    "risk": "unknown",
                    "url": boundary.origin + (value.path or "/"),
                    "method": finding.get("method") or "UNKNOWN",
                    "cweid": "",
                    "description": str(finding.get("msg", ""))[:3000],
                    "solution": "Проверьте конфигурацию веб-сервера и рекомендацию правила Nikto.",
                }
            )
    boundary.health["active"] = {
        "rules": config.get("rule_count", 0),
        "forwarded": boundary.forwarded,
        "blocked": config.get("blocked_requests", 0),
        "blocked_reasons": dict(config.get("blocked_reasons", {})),
        "completed": time.monotonic() - start < timeout - 2,
    }
    return alerts


def nuclei(config, boundary):
    groups = config.get("template_groups", [])
    args = [
        "/engine/nuclei",
        "-u",
        LOCAL,
        "-config",
        "/work/nuclei.yaml",
        "-jsonl",
        "-o",
        "/work/nuclei-active.jsonl",
        "-silent",
        "-no-color",
        "-disable-update-check",
        "-disable-unsigned-templates",
        "-no-interactsh",
        "-omit-raw",
        "-omit-template",
        "-retries",
        "0",
        "-timeout",
        "5",
        "-rl",
        str(config["max_rps"]),
        "-c",
        "1",
        "-bulk-size",
        "1",
        "-no-stdin",
        "-proxy",
        "http://127.0.0.1:18081",
    ]
    for group in groups:
        if not re.fullmatch("[a-z0-9-]+", group):
            raise ValueError("template_group")
        args += ["-t", "/engine/templates/http/" + group]
    try:
        result = subprocess.run(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=config.get("timeout_seconds", 1800),
        )
        completed = result.returncode == 0
    except subprocess.TimeoutExpired:
        completed = False
    path = Path("/work/nuclei-active.jsonl")
    if not path.exists() or path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("nuclei_report_missing")
    alerts = []
    for line in path.read_text().splitlines():
        item = json.loads(line)
        info = item.get("info", {})
        url = urllib.parse.urlsplit(item.get("matched-at", ""))
        if (url.scheme, url.netloc) != ("http", "127.0.0.1:18082"):
            raise ValueError("nuclei_result_scope")
        cwe = info.get("classification", {}).get("cwe-id", [])
        alerts.append(
            {
                "pluginId": item.get("template-id", "nuclei"),
                "name": info.get("name", "Nuclei finding"),
                "risk": info.get("severity", "info"),
                "url": boundary.origin + (url.path or "/"),
                "method": item.get("method") or "UNKNOWN",
                "cweid": str(cwe[0]).removeprefix("CWE-").removeprefix("cwe-") if cwe else "",
                "description": info.get("description", "")[:3000],
                "solution": info.get(
                    "remediation", "Проверьте описание правила и обновите затронутый компонент."
                )[:3000],
            }
        )
    boundary.health["active"] = {
        "rules": config.get("rule_count", 0),
        "forwarded": boundary.forwarded,
        "blocked": config.get("blocked_requests", 0),
        "blocked_reasons": dict(config.get("blocked_reasons", {})),
        "completed": completed,
    }
    return alerts


def run(config):
    from response_policy import inspect_get
    from zap_wrapper import Boundary

    boundary = Boundary({**config, "mode": "baseline"})
    boundary.login()
    boundary.identity(True)
    status, initial_headers, _, latency = boundary.fetch("/")
    # Only this pre-existing GET precedes engine activity. Never inspect
    # traffic forwarded by the active gateway or authentication exchanges.
    observations = inspect_get(config.get("response_paths", ()), "/", status, initial_headers)
    del initial_headers
    boundary.health = {
        "status_code": status,
        "auth_verified": bool(boundary.auth),
        "latency_ms": latency,
        **boundary.auth_health(),
    }
    if config.get("controlled_baseline") and config["mode"] == "healthcheck":
        alerts = []
    elif config["mode"] == "workflow":
        from workflow import execute

        boundary.health["workflow"] = execute(
            config["operations"],
            config.get("variables", {}),
            boundary,
            config.get("excluded_paths", []),
            config.get("timeout_seconds", 1800),
        )
        alerts = []
    else:
        server = ThreadingHTTPServer(("127.0.0.1", 18082), gateway_handler(boundary, config))
        proxy = ThreadingHTTPServer(("127.0.0.1", 18081), gateway_handler(boundary, config))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        try:
            engine = (
                nuclei_baseline
                if config.get("controlled_baseline")
                else {"zap": active_zap, "nikto": nikto, "nuclei": nuclei}[config["scanner"]]
            )
            alerts = engine(config, boundary)
        finally:
            server.shutdown()
            proxy.shutdown()
    boundary.identity(True)
    if len(alerts) > 1000:
        raise ValueError("alert_limit")
    Path("/work/report.json").write_text(
        json.dumps(
            {
                "alerts": boundary.redact_alerts(alerts),
                "response_observations": observations,
                "health": {**boundary.health, **boundary.auth_health()},
            }
        )
    )


def nuclei_baseline(config, boundary):
    """Execute pinned GET-only header templates through the TLS/auth boundary."""
    urls = Path("/work/baseline-urls.txt")
    urls.write_text("\n".join(LOCAL + path for path in config["paths"]))
    output = Path("/work/baseline-nuclei.jsonl")
    result = subprocess.run(
        [
            "/engine/nuclei",
            "-l",
            str(urls),
            "-t",
            "/work/checks",
            "-jsonl",
            "-o",
            str(output),
            "-silent",
            "-no-color",
            "-disable-update-check",
            "-no-interactsh",
            "-omit-raw",
            "-omit-template",
            "-retries",
            "0",
            "-timeout",
            "5",
            "-rl",
            str(config["max_rps"]),
            "-c",
            "1",
            "-bulk-size",
            "1",
            "-no-stdin",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=config.get("timeout_seconds", 270),
    )
    if (
        result.returncode
        or config.get("blocked_requests")
        or config.get("baseline_observed_paths", set()) != set(config["paths"])
        or not output.exists()
        or output.stat().st_size > 8 * 1024 * 1024
    ):
        raise ValueError("nuclei_baseline_incomplete")
    alerts = []
    for line in output.read_text().splitlines():
        row = json.loads(line)
        url = urllib.parse.urlsplit(row.get("matched-at", ""))
        path = (url.path or "/") + ("?" + url.query if url.query else "")
        if (url.scheme, url.netloc) != ("http", "127.0.0.1:18082") or path not in config["paths"]:
            raise ValueError("nuclei_result_scope")
        info = row.get("info", {})
        cwes = info.get("classification", {}).get("cwe-id", [])
        if isinstance(cwes, str):
            cwes = [cwes]
        alerts.append(
            {
                "pluginId": row["template-id"],
                "name": info["name"],
                "risk": info["severity"],
                "url": boundary.origin + path,
                "method": "GET",
                "cweid": str(cwes[0]).lower().removeprefix("cwe-") if cwes else "",
                "description": info.get("description", ""),
                "solution": info.get("remediation", ""),
            }
        )
    return alerts
