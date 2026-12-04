"""Provision an isolated, persistent SonarQube service for the starter project."""

import base64
import json
import secrets
import ssl
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from services.containers import process as subprocess

SERVER = "docker.io/library/sonarqube@sha256:65541accbdb92e27fe770fc6ba99988a3dd5a0c71ffafd67f88abfad366996fa"
SCANNER = "docker.io/sonarsource/sonar-scanner-cli@sha256:6e6eca4d552695a98fb7dab84f0c1bd0885ebbfe272654d1552e24bd7f452d51"
ROOT = Path(__file__).resolve().parents[2]
NETWORK = "devard-sonar-internal"
NAME = "devard-sonar"


def podman(*args, **kwargs):
    return (
        subprocess.check_output(["podman", *args], timeout=kwargs.pop("timeout", 60), **kwargs)
        .decode()
        .strip()
    )


def private(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")
    path.chmod(0o600)


def sonar(path, auth=None, form=None):
    config = [
        "silent",
        "show-error",
        "fail",
        "max-time = 20",
        "url = " + json.dumps("http://127.0.0.1:9000" + path),
    ]
    if auth:
        config += ["header = " + json.dumps("Authorization: " + auth)]
    if form:
        config += ['request = "POST"', "data = " + json.dumps(urlencode(form))]
    raw = podman(
        "exec",
        "-i",
        NAME,
        "curl",
        "--config",
        "-",
        input=("\n".join(config)).encode(),
        stderr=subprocess.DEVNULL,
    )
    return json.loads(raw) if raw else {}


def basic(user, password):
    return "Basic " + base64.b64encode((user + ":" + password).encode()).decode()


def prepare(directory, identity, api, listen):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    identity = json.loads(Path(identity).read_text())
    pg = json.loads((ROOT / "infra/production/images.lock.json").read_text())["postgres"]["image"]
    pg = "docker.io/" + pg.removeprefix("docker.io/")
    from services.runner.runtime import pull

    print("Downloading Sonar dependencies", flush=True)
    pull((SERVER, SCANNER, pg))
    podman(
        "run",
        "--rm",
        "--platform=linux/amd64",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=512m",
        "--pids-limit=128",
        "--tmpfs=/tmp:rw,size=128m",
        "--entrypoint=java",
        SCANNER,
        "-version",
        timeout=60,
    )
    credentials = directory / "admin.json"
    if not credentials.exists():
        private(
            credentials,
            {
                "password": secrets.token_urlsafe(40) + "!aA9",
                "database_password": secrets.token_urlsafe(40),
            },
        )
    admin = json.loads(credentials.read_text())
    if subprocess.run(["podman", "network", "exists", NETWORK]).returncode:
        podman("network", "create", "--internal", NETWORK)
    for volume in (
        "devard-sonar-db",
        "devard-sonar-data",
        "devard-sonar-extensions",
        "devard-sonar-logs",
    ):
        if subprocess.run(["podman", "volume", "exists", volume]).returncode:
            podman("volume", "create", volume)
    database_env = directory / "database.env"
    database_env.write_text(
        "POSTGRES_USER=sonar\nPOSTGRES_DB=sonar\nPOSTGRES_PASSWORD="
        + admin["database_password"]
        + "\n"
    )
    database_env.chmod(0o600)
    if subprocess.run(["podman", "container", "exists", NAME + "-db"]).returncode:
        podman(
            "run",
            "-d",
            "--name",
            NAME + "-db",
            "--network",
            NETWORK,
            "--restart=unless-stopped",
            "--security-opt=no-new-privileges",
            "--memory=1g",
            "--pids-limit=256",
            "--env-file",
            str(database_env),
            "--volume=devard-sonar-db:/var/lib/postgresql/data",
            pg,
        )
    else:
        podman("start", NAME + "-db")
    for attempt in range(60):
        try:
            podman("exec", NAME + "-db", "pg_isready", "-U", "sonar", stderr=subprocess.DEVNULL)
            break
        except subprocess.CalledProcessError:
            time.sleep(2)
    else:
        raise RuntimeError("Sonar database did not become ready")
    server_env = directory / "server.env"
    server_env.write_text(
        "SONAR_JDBC_URL=jdbc:postgresql://"
        + NAME
        + "-db:5432/sonar\nSONAR_JDBC_USERNAME=sonar\nSONAR_JDBC_PASSWORD="
        + admin["database_password"]
        + "\n"
    )
    server_env.chmod(0o600)
    if subprocess.run(["podman", "container", "exists", NAME]).returncode:
        podman(
            "run",
            "-d",
            "--name",
            NAME,
            "--network",
            NETWORK,
            "--restart=unless-stopped",
            "--security-opt=no-new-privileges",
            "--memory=4g",
            "--pids-limit=4096",
            "--ulimit=nofile=131072:131072",
            "--ulimit=nproc=8192:8192",
            "--env-file",
            str(server_env),
            "--volume=devard-sonar-data:/opt/sonarqube/data",
            "--volume=devard-sonar-extensions:/opt/sonarqube/extensions",
            "--volume=devard-sonar-logs:/opt/sonarqube/logs",
            SERVER,
        )
    else:
        podman("start", NAME)
    for attempt in range(150):
        try:
            if sonar("/api/system/status").get("status") == "UP":
                break
        except (subprocess.SubprocessError, ValueError):
            pass
        time.sleep(2)
    else:
        raise RuntimeError("SonarQube did not become ready")
    auth = basic("admin", admin["password"])
    if not sonar("/api/authentication/validate", auth).get("valid"):
        sonar(
            "/api/users/change_password",
            basic("admin", "admin"),
            {"login": "admin", "previousPassword": "admin", "password": admin["password"]},
        )
    key = "devard-" + identity["project"]
    provision = directory / "tokens.json"
    tokens = json.loads(provision.read_text()) if provision.exists() else {}
    if not sonar("/api/projects/search?projects=" + key, auth).get("components"):
        sonar(
            "/api/projects/create",
            auth,
            {
                "project": key,
                "name": "Devard starter project",
                "visibility": "private",
                "mainBranch": "main",
            },
        )
    if "analysis" not in tokens:
        # Recover only our deterministic token if a previous install stopped
        # between remote creation and local persistence.
        sonar("/api/user_tokens/revoke", auth, {"name": key + "-analysis"})
        tokens["analysis"] = sonar(
            "/api/user_tokens/generate",
            auth,
            {"name": key + "-analysis", "projectKey": key, "type": "PROJECT_ANALYSIS_TOKEN"},
        )["token"]
        private(provision, tokens)
    if "reader" not in tokens:
        reader = "devard-reader-" + identity["project"][:8]
        password = secrets.token_urlsafe(40) + "!aA9"
        users = sonar("/api/users/search?q=" + reader, auth).get("users", [])
        if any(user.get("login") == reader for user in users):
            sonar("/api/users/change_password", auth, {"login": reader, "password": password})
        else:
            sonar(
                "/api/users/create",
                auth,
                {"login": reader, "name": "Devard result reader", "password": password},
            )
        sonar(
            "/api/permissions/add_user",
            auth,
            {"login": reader, "projectKey": key, "permission": "user"},
        )
        reader_auth = basic(reader, password)
        sonar("/api/user_tokens/revoke", reader_auth, {"name": key + "-read"})
        tokens["reader"] = sonar("/api/user_tokens/generate", reader_auth, {"name": key + "-read"})[
            "token"
        ]
        private(provision, tokens)
    tokens = json.loads(provision.read_text())
    if not (directory / "ca.pem").exists():
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Devard managed Sonar")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("sonar.internal")]), critical=False
            )
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(private_key, hashes.SHA256())
        )
        (directory / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (directory / "tls-key.pem").write_bytes(
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (directory / "tls-key.pem").chmod(0o600)
    origin = "https://sonar.internal:19090"
    worker = {
        "api": api,
        "ca_file": "/etc/ssl/certs/ca-certificates.crt",
        "project_id": identity["project"],
        "project_key": key,
        "server_ref": "starter-sonar",
        "image": SCANNER.removeprefix("docker.io/"),
        "server_container_id": podman("inspect", "--format", "{{.Id}}", NAME),
        "database_container_id": podman("inspect", "--format", "{{.Id}}", NAME + "-db"),
        "network_id": podman("network", "inspect", "--format", "{{.ID}}", NETWORK),
        "analysis_token": tokens["analysis"],
        "runner_token": identity["token"],
        "report_origin": origin,
    }
    private(directory / "worker.json", worker)
    private(directory / "gateway.json", {"listen": listen, "reader": tokens["reader"]})
    private(
        directory / "binding.json",
        {
            "projects": {
                identity["project"]: {
                    "organization_id": identity["organization"],
                    "project_key": key,
                    "managed_starter": True,
                    "gitlab_project_id": 0,
                    "gitlab_ref": "main",
                    "gitlab_instance_url": "",
                    "origin": origin,
                    "token": tokens["reader"],
                    "ca_file": "/integrations/sonar-ca.pem",
                    "submission": {"image": worker["image"], "server_ref": "starter-sonar"},
                }
            }
        },
    )


def serve(directory):
    directory = Path(directory)
    config = json.loads((directory / "gateway.json").read_text())

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            authorization = self.headers.get("Authorization", "")
            if not secrets.compare_digest(authorization, "Bearer " + config["reader"]):
                self.send_error(403)
                return
            if len(self.path) > 8192 or urlsplit(self.path).path not in {
                "/api/ce/task",
                "/api/project_analyses/search",
                "/api/qualitygates/project_status",
            }:
                self.send_error(404)
                return
            try:
                content = json.dumps(sonar(self.path, authorization)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            except (ValueError, OSError, subprocess.SubprocessError):
                self.send_error(502)

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer((config["listen"], 19090), Handler) as gateway:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(directory / "ca.pem", directory / "tls-key.pem")
        gateway.socket = tls.wrap_socket(gateway.socket, server_side=True)
        gateway.serve_forever()


if __name__ == "__main__":
    import sys

    if sys.argv[1] == "prepare":
        prepare(*sys.argv[2:])
    else:
        serve(sys.argv[2])
