"""Provision only the dedicated, internal single-target local DAST fixture.

Images must already be present in rootless Linux Podman. Never scans arbitrary
hosts, publishes ports or enables active attacks. Secrets stay in private files.
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIMA = ROOT / ".local/vm-tools/bin/limactl"
ENV = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
IMAGES = {
    "nuclei": "docker.io/projectdiscovery/nuclei@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb",
    "zap": "docker.io/zaproxy/zap-stable@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af",
    "fixture": "docker.io/library/python@sha256:218ad6ba54faeb7f1089f391c597a80c9d69ca88e561f71ebd77fb452d39249b",
}


def guest(*args, input=None, check=True):
    return subprocess.run(
        [str(LIMA), "shell", "--workdir=/workspace", "appsec", "--", *args],
        env=ENV,
        input=input,
        capture_output=True,
        check=check,
    )


def podman(*args, check=True):
    return guest("podman", *args, check=check)


def private_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_suffix(".tmp")
    fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump(value, out, indent=2)
    temporary.replace(path)
    path.chmod(0o600)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project")
    parser.add_argument("--require-zap", action="store_true")
    parser.add_argument(
        "--https", action="store_true", help="Prepare a separate TLS fixture and form login"
    )
    args = parser.parse_args()
    state = json.loads((ROOT / ".local/gitlab-selfhosted/state.json").read_text())
    project = args.project or state["project_id"]
    if not re.fullmatch(r"[a-f0-9-]{36}", project):
        raise SystemExit("Project UUID required")
    config_path = ROOT / ".local/dast.json"
    config = json.loads(config_path.read_text()) if config_path.exists() else {"networks": {}}
    ref = "local-dast-" + project.replace("-", "")[:8]
    network = "appsec-dast-" + project.replace("-", "")[:12]
    target = "appsec-dast-target-" + project.replace("-", "")[:8]
    if args.https:
        ref += "-tls"
        network += "-tls"
        target += "-tls"
    profiles = {}
    for scanner in ["zap"] if args.https else ["nuclei", "zap"]:
        found = podman("image", "inspect", IMAGES[scanner], check=False)
        if found.returncode:
            if scanner == "nuclei" or args.require_zap or args.https:
                raise SystemExit("Required pinned scanner image is not installed: " + scanner)
            continue
        image = json.loads(found.stdout)[0]
        if (
            image["Os"] != "linux"
            or image["Architecture"] != "arm64"
            or IMAGES[scanner].split("@")[1]
            not in {image.get("Digest"), *(x.split("@")[-1] for x in image.get("RepoDigests", []))}
        ):
            raise SystemExit("Image platform/digest mismatch")
        labels = image.get("Labels") or {}
        license_ = labels.get("org.opencontainers.image.licenses", "")
        version = labels.get("org.opencontainers.image.version", "")
        if scanner == "nuclei" and (license_ != "MIT" or not version):
            raise SystemExit("Nuclei version/license metadata missing")
        if scanner == "zap":
            license_ = "Apache-2.0"
            inspected = podman(
                "run",
                "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--entrypoint",
                "/zap/zap.sh",
                IMAGES[scanner],
                "-version",
            )
            match = re.search(r"\b(2\.\d+\.\d+)\b", inspected.stdout.decode())
            if not match:
                raise SystemExit("ZAP version unavailable")
            version = match[1]
            # Verify license text from the actual pinned distribution, not a UI checkbox.
            license_probe = podman(
                "run",
                "--rm",
                "--network=none",
                "--entrypoint",
                "python3",
                IMAGES[scanner],
                "-c",
                "from pathlib import Path;import zipfile;z=zipfile.ZipFile(next(Path('/zap').glob('zap-*.jar')));print(b'Apache License' in z.read('org/zaproxy/zap/resources/ApacheLicense-2.0.txt'))",
            )
            if license_probe.stdout.strip() != b"True":
                raise SystemExit("ZAP Apache license text was not verified")
        rules = (
            ROOT
            / "scanners/adapters"
            / scanner
            / ("headers.json" if scanner == "nuclei" else "baseline.json")
        )
        profiles[scanner] = {
            "image": IMAGES[scanner],
            "platform": "linux/arm64",
            "scanner_version": version,
            "license": license_,
            "license_reviewed": True,
            "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
        }
    old = config["networks"].get(ref, {})
    token = old.get("auth", {}).get("acceptance-bearer", {}).get("value") or secrets.token_urlsafe(
        32
    )
    private = ROOT / ".local" / ("dast-fixture-token-" + ref)
    private.touch(mode=0o600, exist_ok=True)
    private.write_text(token)
    private.chmod(0o600)
    home = guest("sh", "-c", 'printf %s "$HOME"').stdout.decode()
    identity = guest("id", "-u").stdout.decode().strip()
    gid = guest("id", "-g").stdout.decode().strip()
    secrets_dir = home + "/.config/appsec-dast" + ("/" + ref if args.https else "")
    guest("mkdir", "-p", secrets_dir)
    guest("chmod", "700", secrets_dir)
    subprocess.run(
        [str(LIMA), "copy", str(private), "appsec:" + secrets_dir + "/token"],
        env=ENV,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    guest("chmod", "600", secrets_dir + "/token")
    tls_mount = []
    if args.https:
        key, cert = secrets_dir + "/tls.key", secrets_dir + "/tls.crt"
        if guest("test", "-f", cert, check=False).returncode:
            guest(
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "rsa:2048",
                "-days",
                "30",
                "-subj",
                "/CN=appsec-target",
                "-addext",
                "subjectAltName=DNS:appsec-target",
                "-keyout",
                key,
                "-out",
                cert,
            )
        guest("chmod", "600", key)
        tls_mount = ["-v", key + ":/fixture/tls.key:ro,Z", "-v", cert + ":/fixture/tls.crt:ro,Z"]
    existing = podman("network", "inspect", network, check=False)
    if existing.returncode:
        podman("network", "create", "--internal", network)
    elif json.loads(existing.stdout)[0].get("internal") is not True:
        raise SystemExit("Refusing to reuse a non-internal network")
    exists = podman("inspect", target, check=False)
    if exists.returncode == 0:
        oldtarget = json.loads(exists.stdout)[0]
        if (
            oldtarget.get("Config", {}).get("Labels", {}).get("io.appsec.fixture")
            != "local-dast-v1"
        ):
            raise SystemExit("Refusing to replace an unmanaged target container")
        podman("rm", "--force", target)
    podman(
        "run",
        "-d",
        "--name",
        target,
        "--label",
        "io.appsec.fixture=local-dast-v1",
        "--pull=never",
        "--http-proxy=false",
        "--network",
        network,
        "--network-alias",
        "appsec-target",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--userns=keep-id",
        "--user",
        identity + ":" + gid,
        "--pids-limit=64",
        "--memory=128m",
        "--cpus=0.25",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=32m",
        "--volume",
        "/workspace/services/dast/fixture.py:/fixture/server.py:ro,Z",
        "--volume",
        secrets_dir + "/token:/fixture/token:ro,Z",
        *tls_mount,
        "--entrypoint",
        "python3",
        IMAGES["fixture"],
        "/fixture/server.py",
    )
    config["networks"][ref] = {
        "project_id": project,
        "origin": "http://appsec-target:8080",
        "network": network,
        "target_container": target,
        "isolation": "internal-single-target",
        "scanners": profiles,
        "auth": {
            "acceptance-bearer": {
                "type": "bearer",
                "value": token,
                "verify_path": "/api/me",
                "identity_field": "user",
                "expected": "dast-user",
            },
            "acceptance-cookie": {
                "type": "cookie",
                "value": "session=" + token,
                "verify_path": "/api/me",
                "identity_field": "user",
                "expected": "dast-user",
            },
        },
    }
    if args.https:
        binding = config["networks"][ref]
        binding["origin"] = "https://appsec-target:8443"
        binding["tls_ca_pem"] = guest("cat", cert).stdout.decode()
        binding["auth"]["acceptance-form"] = {
            **binding["auth"]["acceptance-bearer"],
            "type": "form",
            "username": "dast-user",
            "login_path": "/login",
            "cookie_name": "session",
        }
    private_json(config_path, config)
    private_json(
        ROOT / ".local" / ("dast-tls-state.json" if args.https else "dast-state.json"),
        {
            "project_id": project,
            "network_ref": ref,
            "network": network,
            "target_container": target,
            "scanners": list(profiles),
        },
    )
    print(
        "Approved internal local DAST fixture configured; verified engines: " + ", ".join(profiles)
    )


if __name__ == "__main__":
    main()
