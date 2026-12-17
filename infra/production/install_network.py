"""Network plumbing for full Docker provisioning. Doctor also runs from stdin on slim Python."""

import os
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy")
CA_PATH = Path("/run/devard-ca.pem")
ENDPOINTS = (
    "deb.debian.org/debian/dists/bookworm/InRelease",
    "pypi.org/simple/pip/",
    "files.pythonhosted.org/",
    "registry.npmjs.org/pnpm",
    "ghcr.io/v2/",
    "grype.anchore.io/databases/v6/latest.json",
    "osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
    "github.com/github/codeql-action",
    "codeload.github.com/",
    "release-assets.githubusercontent.com/",
    "static.rust-lang.org/dist/channel-rust-stable.toml",
    "nodejs.org/dist/index.json",
    "go.dev/dl/",
    "dotnetcli.blob.core.windows.net/dotnet/release-metadata/8.0/releases.json",
)


def probe(endpoint, context):
    request = urllib.request.Request(
        "https://" + endpoint,
        headers={"User-Agent": "Devard-Installer/1.0"},
        method="HEAD" if endpoint.endswith(".zip") else "GET",
    )
    try:
        with urllib.request.urlopen(request, context=context, timeout=12):
            return True, "OK"
    except urllib.error.HTTPError as exc:
        exc.close()
        if (exc.code == 401 and endpoint == "ghcr.io/v2/") or (
            exc.code in (400, 404, 405)
            and endpoint in {"files.pythonhosted.org/", "release-assets.githubusercontent.com/"}
        ):
            return True, f"reachable (HTTP {exc.code})"
        return False, f"HTTP {exc.code}"
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLCertVerificationError):
            return False, "untrusted TLS chain (check DEVARD_PROXY_CA)"
        if "407" in str(reason):
            return False, "proxy authentication required (407)"
        return False, f"{type(reason).__name__} (check proxy, DNS, routing and firewall)"


def doctor():
    context = ssl.create_default_context()
    if os.environ.get("DEVARD_PROXY_CA"):
        try:
            context.load_verify_locations(cafile=str(CA_PATH))
        except OSError:
            raise SystemExit("Cannot load DEVARD_PROXY_CA as PEM certificates") from None
    print("Checking HTTPS from a disposable Docker container (not a full installation).")
    with ThreadPoolExecutor(max_workers=5) as pool:
        probes = [pool.submit(probe, url, context) for url in ENDPOINTS]
        failed = False
        for url, future in zip(ENDPOINTS, probes):
            ok, message = future.result()
            print(url.split("/")[0], message, flush=True)
            failed |= not ok
    if failed:
        raise SystemExit("Some probes failed. Check outbound policy and proxy configuration.")


def download_environment():
    """Trust the extra CA only in the temporary Python downloader."""
    if os.environ.get("DEVARD_PROXY_CA"):
        bundle = Path("/tmp/devard-download-ca.pem")
        bundle.write_bytes(
            Path("/etc/ssl/certs/ca-certificates.crt").read_bytes() + b"\n" + CA_PATH.read_bytes()
        )
        os.environ.update(SSL_CERT_FILE=str(bundle), REQUESTS_CA_BUNDLE=str(bundle))


def download_args(*, grype=False):
    args = [arg for key in PROXY_KEYS if os.environ.get(key) for arg in ("--env", key)]
    source = os.environ.get("DEVARD_PROXY_CA")
    if source:
        args += ["--mount", f"type=bind,src={source},dst={CA_PATH},readonly"]
        if grype:
            args += ["--env", f"SSL_CERT_FILE={CA_PATH}"]
        else:
            args += ["--env", "DEVARD_PROXY_CA"]
    return args


def retry(command, stage, timeout):
    for attempt in range(3):
        try:
            subprocess.run(command, check=True, timeout=timeout)
            return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt == 2:
                raise SystemExit(
                    f"{stage} failed. Run ./devard docker doctor and check Docker Engine proxy and CA settings."
                ) from None
            print(f"{stage} failed. Retrying ({attempt + 2}/3).", flush=True)
            time.sleep(2 ** (attempt + 1))


def prepare_images(document):
    """Resolve pinned images and build both services before interrupting installed workers."""
    from infra.production import starter_codeql, starter_dast, starter_profiles, starter_sonar

    services = document["services"].values()
    images = [item["image"] for item in services]
    for item in services:
        images.extend(item.get("build", {}).get("args", {}).values())
    images.extend(starter_profiles.IMAGES.values())
    images.extend(starter_dast.IMAGES.values())
    images.extend([starter_codeql.IMAGE, starter_sonar.SERVER, starter_sonar.SCANNER])
    print("Checking pinned infrastructure and scanner images", flush=True)
    for image in dict.fromkeys(images):
        if "@sha256:" not in image:
            continue
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
            retry(["docker", "pull", image], "Registry pull of " + image.split("@")[0], 1800)

    for item in services:
        if "build" not in item:
            continue
        spec = item["build"]
        command = [
            "docker",
            "build",
            "-t",
            item["image"],
            "-f",
            str(Path(spec["context"]) / spec["dockerfile"]),
        ]
        for key, value in spec["args"].items():
            command.extend(["--build-arg", f"{key}={value}"])
        for key in PROXY_KEYS:
            if os.environ.get(key):
                command.extend(["--build-arg", key])
        if os.environ.get("DEVARD_PROXY_CA"):
            command.extend(["--secret", f"id=devard_ca,src={CA_PATH}"])
        retry([*command, spec["context"]], "Building " + item["image"], 3600)


if __name__ == "__main__":
    doctor()
