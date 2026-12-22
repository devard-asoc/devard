"""Rootless Podman DAST runtime; approved single-target internal networks only."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[2]
MAX_REPORT = 8 * 1024 * 1024


class BoundaryError(RuntimeError):
    pass


class QuiescentWindow:
    """Drain a full one-second rate window when switching Nuclei processes.

    -rl is enforced inside each engine. A fresh process gets a fresh token bucket,
    so wait a complete window rather than merely 1/RPS before starting/resuming it.
    One active scan per approved network binding is enforced by the control plane.
    """

    def __init__(self):
        self.last_end = None

    def finished(self):
        self.last_end = time.monotonic()

    def wait(self, check=lambda: None):
        if self.last_end is None:
            return
        deadline = self.last_end + 1.0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            check()
            time.sleep(min(0.1, remaining))


def engine_args(args):
    from services.containers.process import argv

    try:
        return argv(["podman", *args])
    except (ValueError, RuntimeError, OSError):
        raise BoundaryError("runtime_unavailable") from None


def command(args, timeout=15):
    try:
        result = subprocess.run(engine_args(args), capture_output=True, timeout=timeout, check=True)
        if len(result.stdout) > MAX_REPORT:
            raise BoundaryError("runtime_output_limit")
        output = result.stdout
        if os.environ.get("ASOC_CONTAINER_ENGINE") == "docker":
            if args[:2] == ["network", "inspect"]:
                data = json.loads(output)
                for item in data:
                    item["internal"] = item.get("Internal")
                output = json.dumps(data).encode()
            elif args[0] == "ps" and "json" in args:
                output = json.dumps(
                    [json.loads(line) for line in output.splitlines() if line]
                ).encode()
        return output
    except (subprocess.SubprocessError, OSError):
        raise BoundaryError("runtime_unavailable") from None


def controlled_baseline(lease):
    return (
        lease.get("scanner") == "nuclei"
        and lease.get("profile", {}).get("controlled_baseline") is True
        and lease["profile"].get("mode", "baseline") in {"baseline", "healthcheck"}
    )


def uses_response_wrapper(lease):
    return (
        lease["scanner"] == "zap"
        or lease["profile"].get("mode") in {"active", "workflow"}
        or controlled_baseline(lease)
    )


def preflight(lease, allowed_names=()):
    if lease.get("scanner") not in {"nuclei", "zap", "nikto"} or not re.fullmatch(
        r"appsec-dast-[a-zA-Z0-9_-]{1,80}", lease.get("network", "")
    ):
        raise BoundaryError("network_not_approved")
    connection = lease.get("connection")
    parsed = urlsplit(lease.get("origin", ""))
    if connection:
        from services.dast.network_gateway import origin_parts

        try:
            origin_parts(lease["origin"])
            if connection.get("mode") not in {"local_docker", "existing"}:
                raise ValueError()
            if connection["mode"] == "existing":
                if (
                    connection.get("gateway_host") != "appsec-target"
                    or connection.get("gateway_port") != 8080
                    or not re.fullmatch(
                        r"appsec-env-egress-[a-f0-9]{32}", lease.get("gateway_egress_network", "")
                    )
                ):
                    raise ValueError()
                if (
                    lease["scanner"] != "zap"
                    and lease["profile"].get("mode") != "active"
                    and not controlled_baseline(lease)
                ):
                    raise ValueError()
            elif parsed.hostname != "appsec-target":
                raise ValueError()
            if (
                parsed.scheme == "https"
                and lease["scanner"] != "zap"
                and lease["profile"].get("mode") != "active"
                and not controlled_baseline(lease)
            ):
                raise ValueError()
        except (ValueError, KeyError, TypeError):
            raise BoundaryError("unsupported_origin") from None
    else:
        if (
            not (
                (parsed.scheme, parsed.port) == ("http", 8080)
                or (
                    (parsed.scheme, parsed.port) == ("https", 8443)
                    and (lease["scanner"] == "zap" or lease["profile"].get("mode") == "active")
                    and lease["profile"].get("mode")
                    in {"baseline", "healthcheck", "scenario", "active", "workflow"}
                    and isinstance(lease.get("tls_ca_pem"), str)
                    and 1 <= len(lease["tls_ca_pem"]) <= 16384
                )
            )
            or parsed.hostname != "appsec-target"
            or parsed.path not in {"", "/"}
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise BoundaryError("unsupported_origin")
    network = json.loads(command(["network", "inspect", lease["network"]]))[0]
    if network.get("internal") is not True:
        raise BoundaryError("network_not_internal")
    target = json.loads(command(["inspect", lease["target_container"]]))[0]
    if target.get("State", {}).get("Running") is not True or target.get("HostConfig", {}).get(
        "PortBindings"
    ):
        raise BoundaryError("target_boundary_changed")
    expected_networks = {lease["network"]}
    if connection and connection.get("mode") == "existing":
        expected_networks.add(lease["gateway_egress_network"])
        egress = json.loads(command(["network", "inspect", lease["gateway_egress_network"]]))[0]
        if egress.get("internal") is not False:
            raise BoundaryError("target_boundary_changed")
    if set(target.get("NetworkSettings", {}).get("Networks", {})) != expected_networks:
        raise BoundaryError("target_boundary_changed")
    if connection:
        target_id = lease["network"].removeprefix("appsec-dast-env-")
        labels = target.get("Config", {}).get("Labels") or {}
        expected_image = (
            lease.get("runtime_image")
            if connection["mode"] == "existing"
            else lease.get("application_image")
        )
        if (
            not re.fullmatch(r"[a-f0-9]{32}", target_id)
            or labels.get("appsec.environment", "").replace("-", "") != target_id
            or labels.get("appsec.revision") != str(lease.get("environment_revision"))
            or not isinstance(expected_image, str)
        ):
            raise BoundaryError("target_boundary_changed")
        deployed = json.loads(command(["image", "inspect", expected_image]))[0]
        if target.get("Image", "").removeprefix("sha256:") != deployed.get("Id", "").removeprefix(
            "sha256:"
        ):
            raise BoundaryError("target_boundary_changed")
        expected_policy = hashlib.sha256(
            json.dumps(
                {"origin": lease["origin"], "allowed_cidrs": connection.get("allowed_cidrs", [])},
                sort_keys=True,
            ).encode()
        ).hexdigest()
        if labels.get("appsec.policy") != expected_policy:
            raise BoundaryError("target_boundary_changed")
    peers = json.loads(
        command(["ps", "--filter", "network=" + lease["network"], "--format", "json"])
    )
    expected = {lease["target_container"], *allowed_names}
    for peer in peers:
        names = peer.get("Names", [])
        if isinstance(names, str):
            names = [names]
        if not names or not set(names) <= expected:
            raise BoundaryError("unexpected_network_peer")
    profile = lease["profile"]
    image = profile.get("image", "")
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}", image)
        or profile.get("platform") not in {"linux/arm64", "linux/amd64"}
        or profile.get("license_reviewed") is not True
    ):
        raise BoundaryError("scanner_profile_invalid")
    actual = json.loads(command(["image", "inspect", image]))[0]
    if (
        actual.get("Os") != "linux"
        or actual.get("Architecture") != profile["platform"].split("/")[1]
        or image.split("@")[1]
        not in {actual.get("Digest"), *(v.split("@")[-1] for v in actual.get("RepoDigests", []))}
    ):
        raise BoundaryError("scanner_image_changed")
    rules = (
        ROOT
        / "scanners/adapters"
        / lease["scanner"]
        / (
            "active.json"
            if lease["profile"].get("mode") == "active"
            else "headers.json"
            if lease["scanner"] == "nuclei"
            else "baseline.json"
        )
    )
    if uses_response_wrapper(lease):
        verified_response_policy(rules, profile)
    elif hashlib.sha256(rules.read_bytes()).hexdigest() != profile.get("rules_sha256"):
        raise BoundaryError("scanner_rules_changed")
    if (
        profile.get("mode") == "active" and lease["scanner"] in {"nikto", "nuclei"}
    ) or controlled_baseline(lease):
        engine = Path(profile.get("engine_path", ""))
        try:
            manifest = json.loads((engine / "manifest.json").read_bytes())
            if len(manifest["files"]) > 25000:
                raise ValueError()
            observed = {}
            for filename, digest in manifest["files"].items():
                path = Path(filename)
                if path.is_absolute() or ".." in path.parts:
                    raise ValueError()
                file = engine / "engine" / path
                if file.is_symlink():
                    raise ValueError()
                with file.open("rb") as stream:
                    actual = hashlib.file_digest(stream, "sha256").hexdigest()
                if actual != digest:
                    raise ValueError()
                observed[filename] = actual
            if hashlib.sha256(
                json.dumps(observed, sort_keys=True).encode()
            ).hexdigest() != profile.get("engine_sha256"):
                raise ValueError()
        except (ValueError, KeyError, OSError, TypeError):
            raise BoundaryError("scanner_engine_changed") from None
    if not 1 <= profile.get("max_rps", 0) <= 25:
        raise BoundaryError("invalid_rate_limit")
    auth = lease.get("auth")
    if isinstance(auth, dict) and auth.get("type") == "workflow":
        from services.dast.auth_workflow import validate_runtime_profile

        if parsed.scheme != "https" or (
            lease["scanner"] != "zap"
            and profile.get("mode") != "active"
            and not controlled_baseline(lease)
        ):
            raise BoundaryError("auth_profile_invalid")
        try:
            validate_runtime_profile(auth)
        except (ValueError, TypeError, KeyError):
            raise BoundaryError("auth_profile_invalid") from None
    elif auth:
        if (
            not isinstance(auth, dict)
            or auth.get("type") not in {"bearer", "cookie", "form"}
            or not isinstance(auth.get("value"), str)
            or not 1 <= len(auth["value"]) <= 4096
            or any(c in auth["value"] for c in "\r\n\x00")
            or not re.fullmatch(r"/[A-Za-z0-9/_-]{1,150}", auth.get("verify_path", ""))
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,39}", auth.get("identity_field", ""))
            or not isinstance(auth.get("expected"), str)
            or not 1 <= len(auth["expected"]) <= 100
        ):
            raise BoundaryError("auth_profile_invalid")
    if (
        auth
        and auth["type"] == "form"
        and (
            parsed.scheme != "https"
            or lease["scanner"] != "zap"
            or not re.fullmatch(r"/[a-zA-Z0-9/_-]{1,150}", auth.get("login_path", ""))
            or not isinstance(auth.get("username"), str)
            or not 1 <= len(auth["username"]) <= 254
            or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", auth.get("cookie_name", ""))
        )
    ):
        raise BoundaryError("auth_profile_invalid")
    return rules


def observe_deployment(lease):
    expected = lease["profile"].get("deployment")
    if expected is None:
        return None
    target = json.loads(command(["inspect", lease["target_container"]]))[0]
    image_id = "sha256:" + target.get("Image", "").removeprefix("sha256:")
    state = target.get("State", {})
    if (
        image_id != expected["image_id"]
        or not state.get("Running")
        or not state.get("StartedAt")
        or not re.fullmatch(r"[a-f0-9]{64}", target.get("Id", ""))
    ):
        raise BoundaryError("deployment_changed")
    image = json.loads(command(["image", "inspect", image_id]))[0]
    labels = image.get("Labels") or image.get("Config", {}).get("Labels") or {}
    if (
        labels.get("org.opencontainers.image.revision") != expected["commit_sha"]
        or labels.get("org.opencontainers.image.source") != expected["repository"]
    ):
        raise BoundaryError("deployment_changed")
    return {**expected, "container_id": target["Id"]}, state["StartedAt"]


def paths(lease):
    from services.dast.openapi_scope import classify

    scope = classify(lease.get("openapi", {}))
    if "path_limit" in scope.skipped:
        raise BoundaryError("url_limit")
    return scope.paths, bool(scope.skipped)


def argv(lease, workspace, name):
    scanner = lease["scanner"]
    result = [
        "run",
        "--name",
        name,
        "--pull=never",
        "--http-proxy=false",
        "--network",
        lease["network"],
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory="
        + ("2048m" if scanner == "zap" or lease["profile"].get("mode") == "active" else "512m"),
        "--cpus=1",
        "--timeout=" + str(int(lease["profile"].get("timeout_seconds", 270)) + 30),
        "--tmpfs",
        "/tmp:rw,nosuid,noexec,size=384m",
        "--userns=keep-id",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--env",
        "HOME=/tmp",
        "--workdir",
        "/work",
        "--volume",
        str(workspace) + ":/work:rw,Z",
    ]
    if (
        lease["profile"].get("mode") == "active" and scanner in {"nikto", "nuclei"}
    ) or controlled_baseline(lease):
        result += ["--volume", lease["profile"]["engine_path"] + "/engine:/engine:ro,Z"]
    if uses_response_wrapper(lease):
        return result + [
            "--entrypoint",
            "python3",
            lease["profile"]["image"],
            "/work/zap_wrapper.py",
        ]
    return result + [lease["profile"]["image"], *nuclei_args(lease)]


def nuclei_args(lease, template="/work/checks", output="/work/report.jsonl", urls="/work/urls.txt"):
    return [
        "-l",
        urls,
        "-t",
        template,
        "-config",
        "/work/nuclei.yaml",
        "-jsonl",
        "-o",
        output,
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
        str(lease["profile"]["max_rps"]),
        "-c",
        "1",
        "-bulk-size",
        "1",
        "-no-stdin",
    ]


def read_jsonl(path):
    if not path.exists():
        return []
    if path.stat().st_size > MAX_REPORT:
        raise BoundaryError("report_size_limit")
    try:
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    except (UnicodeError, ValueError):
        raise BoundaryError("report_invalid") from None


def probe_template(lease):
    request = {
        "method": "GET",
        "path": ["{{BaseURL}}/"],
        "redirects": False,
        "matchers": [{"type": "dsl", "dsl": ["status_code >= 100"]}],
        "extractors": [{"type": "dsl", "dsl": ["status_code"]}],
    }
    templates = [
        {
            "id": "appsec-health-status",
            "info": {"name": "AppSec health status", "author": "appsec", "severity": "info"},
            "http": [request],
        }
    ]
    auth = lease.get("auth")
    if auth:
        templates.append(
            {
                "id": "appsec-auth-identity",
                "info": {
                    "name": "AppSec identity verification",
                    "author": "appsec",
                    "severity": "info",
                },
                "http": [
                    {
                        "method": "GET",
                        "path": ["{{BaseURL}}" + auth["verify_path"]],
                        "redirects": False,
                        "matchers": [{"type": "status", "status": [200]}],
                        "extractors": [{"type": "json", "json": ["." + auth["identity_field"]]}],
                    }
                ],
            }
        )
    return templates


def run_container(lease, workspace, name, check, probe=False, window=None):
    window = window or QuiescentWindow()
    if lease["scanner"] == "nuclei":
        window.wait(check)
    out = workspace / ("probe-output" if probe else "engine-output")
    with out.open("wb") as output:
        process = subprocess.Popen(
            engine_args(argv(lease, workspace, name)), stdout=output, stderr=subprocess.STDOUT
        )
        deadline = time.monotonic() + int(lease["profile"].get("timeout_seconds", 270)) + 20
        last_auth = time.monotonic()
        try:
            while process.poll() is None:
                check()
                if time.monotonic() > deadline:
                    raise BoundaryError("scanner_timeout")
                if out.stat().st_size > MAX_REPORT:
                    raise BoundaryError("runtime_output_limit")
                if (
                    not probe
                    and lease["scanner"] == "nuclei"
                    and lease["profile"].get("mode") != "active"
                    and lease.get("auth")
                    and time.monotonic() - last_auth > 10
                ):
                    # Identity probes run in the same isolated scanner namespace;
                    # no extra network peers or tokens in process arguments.
                    command(["kill", "--signal", "STOP", name])
                    window.finished()
                    window.wait(check)
                    command(
                        [
                            "exec",
                            name,
                            "nuclei",
                            *nuclei_args(
                                lease,
                                "/work/auth.yaml",
                                "/work/auth-monitor.jsonl",
                                "/work/probe-urls.txt",
                            ),
                        ],
                        timeout=15,
                    )
                    auth_rows = read_jsonl(workspace / "auth-monitor.jsonl")
                    if not any(
                        r.get("template-id") == "appsec-auth-identity"
                        and r.get("extracted-results") == [lease["auth"]["expected"]]
                        for r in auth_rows
                    ):
                        raise BoundaryError("auth_identity_lost")
                    (workspace / "auth-monitor.jsonl").unlink(missing_ok=True)
                    window.finished()
                    window.wait(check)
                    command(["kill", "--signal", "CONT", name])
                    last_auth = time.monotonic()
                time.sleep(0.25)
            if process.returncode != 0:
                raise BoundaryError("scanner_failed")
            return process.returncode
        finally:
            subprocess.run(
                engine_args(["rm", "--force", name]),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            subprocess.run(
                engine_args(["rm", "--force", name]),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            if lease["scanner"] == "nuclei":
                window.finished()


def nuclei_probe(lease, workspace, name, check, window=None):
    window = window or QuiescentWindow()
    window.wait(check)
    probes = workspace / "probes"
    probes.mkdir(exist_ok=True)
    for i, t in enumerate(probe_template(lease)):
        (probes / f"{i}.yaml").write_text(json.dumps(t))
    # A probe uses the same pinned image, only reviewed status/identity templates.
    if lease.get("auth"):
        (workspace / "auth.yaml").write_text(json.dumps(probe_template(lease)[1]))
    probe_lease = {**lease}
    original_argv = argv
    # Directory selection is fixed by trusted runtime, not a scanner-supplied path.
    base = original_argv(probe_lease, workspace, name)
    base[base.index("/work/checks")] = "/work/probes"
    base[base.index("/work/urls.txt")] = "/work/probe-urls.txt"
    out = workspace / "probe-stdout"
    with out.open("wb") as output:
        process = subprocess.Popen(engine_args(base), stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while process.poll() is None:
                check()
                if time.monotonic() > deadline:
                    raise BoundaryError("healthcheck_timeout")
                time.sleep(0.2)
            if process.returncode != 0:
                raise BoundaryError("healthcheck_failed")
        finally:
            subprocess.run(
                engine_args(["rm", "--force", name]),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            subprocess.run(
                engine_args(["rm", "--force", name]),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
    window.finished()
    rows = read_jsonl(workspace / "report.jsonl")
    (workspace / "report.jsonl").unlink(missing_ok=True)
    status = next(
        (
            r.get("extracted-results", [None])[0]
            for r in rows
            if r.get("template-id") == "appsec-health-status"
        ),
        None,
    )
    if not isinstance(status, str) or not status.isdigit():
        raise BoundaryError("healthcheck_no_response")
    if lease.get("auth") and not any(
        r.get("template-id") == "appsec-auth-identity"
        and r.get("extracted-results") == [lease["auth"]["expected"]]
        for r in rows
    ):
        raise BoundaryError("auth_identity_lost")
    return {"status_code": int(status), "auth_verified": bool(lease.get("auth"))}


def verified_response_policy(rules, profile):
    """Bind the exact wrapper module to the existing immutable profile digest."""
    from services.dast.response_policy import VERSION

    data = rules.read_bytes()
    source = (ROOT / "services/dast/response_policy.py").read_bytes()
    pin = VERSION + "@sha256:" + hashlib.sha256(source).hexdigest()
    if hashlib.sha256(data).hexdigest() != profile.get("rules_sha256"):
        raise BoundaryError("scanner_rules_changed")
    descriptor = json.loads(data)
    pins = (
        [
            template["info"].get("metadata", {}).get("devard-response-policy")
            for template in descriptor
        ]
        if isinstance(descriptor, list)
        else [descriptor.get("response_policy")]
    )
    if not pins or any(value != pin for value in pins):
        raise BoundaryError("scanner_rules_changed")
    return source


def stage_response_policy(workspace, rules, profile):
    # Recheck after preflight and write only the bytes that passed verification.
    (workspace / "response_policy.py").write_bytes(verified_response_policy(rules, profile))


def normalize(lease, raw, response_observations=None):
    parsed = urlsplit(lease["origin"])
    result = []
    for row in raw:
        if (
            lease["scanner"] == "nuclei"
            and lease["profile"].get("mode") != "active"
            and not controlled_baseline(lease)
        ):
            info = row.get("info", {})
            url = row.get("matched-at", "")
            cwe = info.get("classification", {}).get("cwe-id", [])
            if isinstance(cwe, list):
                cwe = cwe[0] if cwe else ""
            item = {
                "template_id": row.get("template-id", ""),
                "title": info.get("name", ""),
                "severity": info.get("severity", "info"),
                "endpoint": url,
                "method": "GET",
                "cwe": str(cwe).upper(),
                "description": info.get("description", ""),
                "remediation": info.get("remediation", ""),
                "matcher": row.get("matcher-name", "http-header-check"),
            }
        else:
            item = {
                "template_id": str(row.get("pluginId", ""))
                if controlled_baseline(lease)
                else lease["scanner"] + "-" + str(row.get("pluginId", "")),
                "title": row.get("name", ""),
                "severity": {"informational": "info"}.get(
                    str(row.get("risk", "info")).lower(), str(row.get("risk", "info")).lower()
                ),
                "endpoint": row.get("url", ""),
                "method": str(
                    row.get("method")
                    or ("UNKNOWN" if lease["profile"].get("mode") == "active" else "GET")
                )
                .strip()
                .upper(),
                "cwe": "CWE-" + str(row.get("cweid", "")),
                "description": row.get("description", ""),
                "remediation": row.get("solution", ""),
                "matcher": "http-header-check"
                if controlled_baseline(lease)
                else "active-alert"
                if lease["profile"].get("mode") == "active"
                else "passive-alert",
            }
        endpoint = urlsplit(item["endpoint"])
        for field in ("http_request", "http_response"):
            if field in row:
                item[field] = str(row[field])[:3500]
        if (
            (endpoint.scheme, endpoint.netloc) != (parsed.scheme, parsed.netloc)
            or endpoint.username
            or endpoint.password
        ):
            raise BoundaryError("out_of_scope_report")
        item["endpoint"] = urlunsplit(
            (endpoint.scheme, endpoint.netloc, endpoint.path or "/", "", "")
        )
        for field in ["template_id", "title", "description", "remediation", "matcher"]:
            value = str(item[field])[:1000]
            secret = (lease.get("auth") or {}).get("value")
            item[field] = value.replace(secret, "[REDACTED]") if secret else value
        if item["severity"] not in (
            {"info", "low", "medium", "high", "critical", "unknown"}
            if lease["profile"].get("mode") == "active"
            else {"info", "low", "medium", "high", "critical"}
        ):
            raise BoundaryError("unknown_severity")
        result.append(item)
    if response_observations is not None:
        from services.dast.response_policy import approved_paths, findings

        allowed = approved_paths(lease, paths(lease)[0])
        try:
            result.extend(findings(lease["origin"], allowed, response_observations))
        except ValueError:
            raise BoundaryError("report_invalid") from None
    if len(result) > 1000:
        raise BoundaryError("finding_limit")
    unique = {}
    for item in result:
        unique.setdefault((item["template_id"], item["method"], item["endpoint"]), item)
    return list(unique.values())


def scan(lease, check=lambda: None):
    if (
        lease.get("openapi", {}).get("x-devard-target-scope")
        and lease["scanner"] == "nuclei"
        and lease["profile"].get("mode") not in {"active", "workflow"}
        and not controlled_baseline(lease)
    ):
        raise BoundaryError("target_scope_requires_controlled_profile")
    if "pool_provision" in lease:
        from .environments import provision

        check()
        # A pool worker may be a different host from the connection-check worker.
        # Recreate the same approved single-origin gateway locally before preflight.
        provision(lease["pool_provision"], check)
    rules = preflight(lease)
    deployment = observe_deployment(lease)
    external = None
    if lease.get("deployment_attestation"):
        from .deployment_probe import failure, observe, verify_observation

        try:
            external = verify_observation(observe(lease, check), lease["deployment_attestation"])
        except (ValueError, KeyError, OSError, BoundaryError) as error:
            return failure(lease["deployment_attestation"], error)
    window = QuiescentWindow()
    response_observations = None
    urls, partial = paths(lease)
    if lease["profile"].get("mode") == "scenario":
        from services.dast.openapi_scope import scenario_paths

        urls = scenario_paths(lease.get("openapi", {}))
        if (
            not urls
            or len(urls) > 100
            or lease["scanner"] != "zap"
            or not lease["origin"].startswith("https://")
        ):
            raise BoundaryError("invalid_scenario")
    operations = []
    if lease["profile"].get("mode") in {"active", "workflow"}:
        from services.dast.operations import compile_operations

        operation_spec = lease.get("openapi", {})
        if lease["profile"].get("mode") == "active":
            operation_spec = {k: v for k, v in operation_spec.items() if k != "x-asoc-workflow"}
        operations, omitted = compile_operations(operation_spec)
        partial = bool(omitted)
        if lease["profile"].get("mode") == "workflow" and not operations:
            raise BoundaryError("empty_workflow")
    name = "appsec-dast-scan-" + str(lease["run_id"]).replace("-", "")
    with tempfile.TemporaryDirectory(prefix="appsec-dast-") as directory:
        workspace = Path(directory)
        workspace.chmod(0o700)
        (workspace / "urls.txt").write_text(
            "\n".join(lease["origin"].rstrip("/") + p for p in urls) + "\n"
        )
        (workspace / "probe-urls.txt").write_text(lease["origin"].rstrip("/") + "\n")
        auth = lease.get("auth")
        headers = []
        if (
            auth
            and lease["scanner"] == "nuclei"
            and lease["profile"].get("mode") != "active"
            and not controlled_baseline(lease)
        ):
            headers = [
                ("Authorization: Bearer " if auth["type"] == "bearer" else "Cookie: ")
                + auth["value"]
            ]
        (workspace / "nuclei.yaml").write_text(json.dumps({"header": headers}))
        (workspace / "nuclei.yaml").chmod(0o600)
        if uses_response_wrapper(lease):
            from services.dast.response_policy import approved_paths

            response_paths = approved_paths(lease, urls)
            stage_response_policy(workspace, rules, lease["profile"])
            shutil.copyfile(ROOT / "services/dast/target_scope.py", workspace / "target_scope.py")
            shutil.copyfile(ROOT / "services/dast/zap_wrapper.py", workspace / "zap_wrapper.py")
            shutil.copyfile(ROOT / "services/dast/zap_startup.py", workspace / "zap_startup.py")
            shutil.copyfile(ROOT / "services/dast/active.py", workspace / "active.py")
            shutil.copyfile(ROOT / "services/dast/operations.py", workspace / "operations.py")
            shutil.copyfile(ROOT / "services/dast/workflow.py", workspace / "workflow.py")
            shutil.copyfile(
                ROOT / "services/dast/postman_scripts.py", workspace / "postman_scripts.py"
            )
            from services.dast.script_runtime import stage

            stage(workspace)
            shutil.copyfile(
                ROOT / "services/dast/request_bodies.py", workspace / "request_bodies.py"
            )
            shutil.copyfile(ROOT / "services/dast/auth_workflow.py", workspace / "auth_workflow.py")
            shutil.copyfile(
                ROOT / "services/dast/network_gateway.py", workspace / "network_gateway.py"
            )
            (workspace / "config.json").write_text(
                json.dumps(
                    {
                        "intensity": lease["profile"].get("intensity", "insane"),
                        "target_scope": lease.get("openapi", {}).get("x-devard-target-scope"),
                        "controlled_baseline": controlled_baseline(lease),
                        "origin": lease["origin"],
                        "connection": lease.get("connection"),
                        "paths": urls,
                        "response_paths": response_paths,
                        "tls_ca_pem": lease.get("tls_ca_pem"),
                        "max_rps": lease["profile"]["max_rps"],
                        "auth": auth,
                        "mode": lease["profile"].get("mode", "baseline"),
                        "scanner": lease["scanner"],
                        "operations": operations,
                        "variables": lease.get("openapi", {})
                        .get("x-asoc-workflow", {})
                        .get("variables", {}),
                        "timeout_seconds": lease["profile"].get("timeout_seconds", 1800),
                        "excluded_paths": lease.get("openapi", {}).get("x-asoc-excluded-paths", []),
                        "template_groups": lease["profile"].get("template_groups", []),
                        "rule_count": lease["profile"].get("rule_count", 0),
                    }
                )
            )
            (workspace / "config.json").chmod(0o600)
            if controlled_baseline(lease):
                checks = workspace / "checks"
                checks.mkdir()
                for index, template in enumerate(json.loads(rules.read_bytes())):
                    (checks / f"{index}.yaml").write_text(json.dumps(template))
            run_container(lease, workspace, name, check)
            report = workspace / "report.json"
            if not report.exists() or report.stat().st_size > MAX_REPORT:
                raise BoundaryError("report_missing")
            payload = json.loads(report.read_text())
            health = payload["health"]
            if payload.get("status") == "failed":
                if payload.get("diagnostic_code") not in {
                    "zap_start_timeout",
                    "zap_start_failed",
                    "auth_workflow_failed",
                    "auth_identity_mismatch",
                    "auth_token_missing",
                    "auth_refresh_exhausted",
                }:
                    raise BoundaryError("report_invalid")
                check()
                return {
                    "status": "failed",
                    "diagnostic_code": payload["diagnostic_code"],
                    "results": [],
                    "health": health,
                }
            raw = payload["alerts"]
            response_observations = payload.get("response_observations")
            if response_paths and response_observations is None:
                raise BoundaryError("report_invalid")
            if "active" in health:
                partial |= not health["active"]["completed"] or health["active"]["blocked"] > 0
            if "workflow" in health:
                partial |= any(step.get("outcome") != "passed" for step in health["workflow"])
            if "scenario" in health:
                partial |= any(not 200 <= step["status"] < 300 for step in health["scenario"])
        else:
            health = nuclei_probe(lease, workspace, name + "-before", check, window=window)
            if lease["profile"].get("mode") == "healthcheck":
                raw = []
            else:
                checks = workspace / "checks"
                checks.mkdir()
                for index, template in enumerate(json.loads(rules.read_bytes())):
                    (checks / f"{index}.yaml").write_text(json.dumps(template))
                run_container(lease, workspace, name, check, window=window)
                raw = read_jsonl(workspace / "report.jsonl")
                nuclei_probe(lease, workspace, name + "-after", check, window=window)
        check()
        if deployment is not None:
            if observe_deployment(lease) != deployment:
                raise BoundaryError("deployment_changed")
            health["deployment"] = deployment[0]
        if external is not None:
            try:
                verify_observation(observe(lease, check), lease["deployment_attestation"])
            except (ValueError, KeyError, OSError, BoundaryError) as error:
                return failure(lease["deployment_attestation"], error, before_verified=True)
            health["deployment_attestation"] = {
                **external,
                "before_verified": True,
                "after_verified": True,
            }
        results = normalize(lease, raw, response_observations)
        healthcheck = lease["profile"].get("mode") == "healthcheck"
        return {
            "status": "partial" if partial and not healthcheck else "completed",
            "diagnostic_code": "healthcheck_ok"
            if healthcheck
            else "scenario_partial"
            if partial and lease["profile"].get("mode") == "scenario"
            else "active_partial"
            if partial and lease["profile"].get("mode") == "active"
            else "workflow_partial"
            if partial and lease["profile"].get("mode") == "workflow"
            else "baseline_get_only"
            if partial
            else "",
            "results": results,
            "report_sha256": hashlib.sha256(
                json.dumps(results, sort_keys=True).encode()
            ).hexdigest(),
            "health": health,
        }
