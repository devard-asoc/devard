"""Render a fresh, single-host deployment; never import developer credentials."""

import json
import os
import re
import secrets
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]


def private(path, value, uid=10001):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n" if isinstance(value, dict) else value)
    path.chmod(0o600)
    if os.geteuid() == 0:
        os.chown(path, uid, uid)


def validate(config):
    local = config.get("local_installation", False)
    if not isinstance(local, bool):
        raise ValueError("local_installation must be a boolean")
    if local and config.get("domain") != "devard.localhost":
        raise ValueError("Local installation requires devard.localhost")
    mode = config.get("auth_mode", "local")
    if mode not in {"local", "oidc"}:
        raise ValueError("auth_mode must be local or oidc")
    fields = ["domain", "admin_username"]
    sso = mode == "oidc" or bool(config.get("oidc_issuer"))
    if sso:
        fields += ["oidc_issuer", "oidc_client_id", "oidc_client_secret"]
    elif any(config.get(k) for k in ("oidc_client_id", "oidc_client_secret", "admin_subject")):
        raise ValueError("Set an OIDC issuer before configuring SSO")
    if mode == "oidc":
        fields += ["admin_subject"]
    for field in fields:
        if (
            not isinstance(config.get(field), str)
            or not config[field].strip()
            or any(c in config[field] for c in "\n\r\x00")
        ):
            raise ValueError("Set " + field)
    if (
        not re.fullmatch(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", config["domain"])
        or "." not in config["domain"]
        or "example" in config["domain"]
    ):
        raise ValueError("Set a real DNS domain without scheme, port or path")
    from infra.ops.preflight import stable_https

    if not local:
        stable_https("https://" + config["domain"], origin=True)
    if sso:
        issuer = urlsplit(config["oidc_issuer"])
        if (
            issuer.scheme != "https"
            or not issuer.hostname
            or issuer.username
            or issuer.password
            or issuer.query
            or issuer.fragment
        ):
            raise ValueError("OIDC issuer must be a stable HTTPS URL")
        if config["oidc_client_secret"].startswith("CHANGE_"):
            raise ValueError("Replace example OIDC configuration")
    subject = config.get("admin_subject", "")
    if not isinstance(subject, str) or subject.startswith("CHANGE_") or len(subject) > 255:
        raise ValueError("Invalid administrator OIDC subject")
    if len(config["admin_username"]) > 150:
        raise ValueError("Administrator identifier too long")
    password = config.get("admin_password")
    if password is not None and (
        not isinstance(password, str)
        or len(password) < 16
        or len(password) > 256
        or len(set(password)) < 6
        or password.startswith("CHANGE_")
        or password.isdecimal()
        or any(c in password for c in "\n\r\x00")
    ):
        raise ValueError(
            "Administrator password must contain 16–256 characters and not be a placeholder"
        )
    if mode == "oidc" and password is not None:
        raise ValueError("Password bootstrap is unavailable in SSO-only mode")
    return config


def bootstrap_admin(config):
    """Generate a Django-compatible hash without requiring Django on the host."""
    import base64
    import hashlib

    admin = {"username": config["admin_username"], "subject": config.get("admin_subject", "")}
    if config.get("auth_mode", "local") == "oidc":
        return admin, None
    password = config.get("admin_password") or secrets.token_urlsafe(24)
    salt = secrets.token_urlsafe(16)
    rounds = 1_000_000
    value = base64.b64encode(
        hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), rounds)
    ).decode()
    admin["password_hash"] = f"pbkdf2_sha256${rounds}${salt}${value}"
    return admin, password


def configure(state, config):
    validate(config)
    state = state.resolve()
    if (state / "runtime/runtime.json").exists():
        raise ValueError(
            "Runtime already exists; do not regenerate keys. Use deploy/status or an explicit configuration change."
        )
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name, uid in [
        ("runtime", 10001),
        ("integrations", 10001),
        ("postgres", 999),
        ("temporal", 1000),
        ("objects", 10001),
    ]:
        directory = state / name
        directory.mkdir(mode=0o700, exist_ok=True)
        if os.geteuid() == 0:
            os.chown(directory, uid, uid)
    ca = state / "ca"
    ca.mkdir(mode=0o700, exist_ok=True)

    def openssl(*args):
        subprocess.run(
            ["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

    openssl(
        "req",
        "-x509",
        "-newkey",
        "rsa:3072",
        "-nodes",
        "-keyout",
        str(ca / "ca.key"),
        "-out",
        str(ca / "ca.crt"),
        "-days",
        "3650",
        "-subj",
        "/CN=Devard private services CA",
    )
    (ca / "ca.key").chmod(0o600)
    for name, target, uid in [
        ("postgres", state / "postgres", 999),
        ("objects", state / "objects", 10001),
    ] + ([("devard.localhost", state / "web-tls", 0)] if config.get("local_installation") else []):
        target.mkdir(exist_ok=True, mode=0o700)
        ext = ca / (name + ".ext")
        ext.write_text(
            "subjectAltName=DNS:"
            + name
            + (",DNS:objects.internal" if name == "objects" else "")
            + "\nextendedKeyUsage=serverAuth\n"
        )
        openssl(
            "req",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-keyout",
            str(target / "tls.key"),
            "-out",
            str(ca / (name + ".csr")),
            "-subj",
            "/CN=" + name,
        )
        openssl(
            "x509",
            "-req",
            "-in",
            str(ca / (name + ".csr")),
            "-CA",
            str(ca / "ca.crt"),
            "-CAkey",
            str(ca / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(target / "tls.crt"),
            "-days",
            "365",
            "-extfile",
            str(ext),
        )
        for f in ("tls.key", "tls.crt"):
            (target / f).chmod(0o600)
            if os.geteuid() == 0:
                os.chown(target / f, uid, uid)
    for folder, uid in [("runtime", 10001), ("temporal", 1000)]:
        private(state / folder / "ca.crt", (ca / "ca.crt").read_text(), uid)
    pg_admin, pg_app, pg_temporal = [secrets.token_hex(32) for _ in range(3)]
    access, secret = secrets.token_hex(16), secrets.token_hex(32)
    private(state / "postgres/password", pg_admin, 999)
    private(
        state / "postgres/init.sql",
        f"CREATE USER devard PASSWORD '{pg_app}';\nCREATE DATABASE devard OWNER devard;\nCREATE USER temporal PASSWORD '{pg_temporal}';\nCREATE DATABASE temporal OWNER temporal;\nCREATE DATABASE temporal_visibility OWNER temporal;\n",
        999,
    )
    private(
        state / "postgres/pg_hba.conf",
        "local all all trust\nhostssl devard devard all scram-sha-256\nhostssl temporal,temporal_visibility temporal all scram-sha-256\nhost all all all reject\n",
        999,
    )
    env = {
        "APPSEC_SECRET_KEY": secrets.token_urlsafe(64),
        "APPSEC_SECRETS_HMAC_KEY": secrets.token_urlsafe(64),
        "APPSEC_AUTH_MODE": config.get("auth_mode", "local"),
        "DEVARD_LOCAL_INSTALLATION": "1" if config.get("local_installation") else "0",
        "APPSEC_OIDC_ISSUER": config.get("oidc_issuer", "").rstrip("/"),
        "APPSEC_OIDC_CLIENT_ID": config.get("oidc_client_id", ""),
        "APPSEC_OIDC_CLIENT_SECRET": config.get("oidc_client_secret", ""),
        "APPSEC_OIDC_CALLBACK_URL": "https://" + config["domain"] + "/api/v1/auth/oidc/callback",
        "APPSEC_ENVIRONMENT_OIDC_CALLBACK_URL": "https://"
        + config["domain"]
        + "/api/v1/environments/oidc/callback",
        "APPSEC_FRONTEND_URL": "https://" + config["domain"],
        "APPSEC_ALLOWED_HOSTS": config["domain"],
        "APPSEC_CSRF_TRUSTED_ORIGINS": "https://" + config["domain"],
        "APPSEC_SECURE_COOKIES": "1",
        "APPSEC_TRUST_PROXY": "1",
        "APPSEC_OIDC_JIT": "0",
        "APPSEC_RUNNER_ALLOW_LEGACY_BOOTSTRAP": "0",
        "POSTGRES_HOST": "postgres",
        "POSTGRES_PORT": "5432",
        "POSTGRES_DB": "devard",
        "POSTGRES_USER": "devard",
        "POSTGRES_PASSWORD": pg_app,
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": "/runtime/ca.crt",
        "APPSEC_STORAGE_BACKEND": "s3",
        "APPSEC_S3_ENDPOINT": "https://objects.internal:8333",
        "APPSEC_S3_BUCKET": "devard-artifacts",
        "APPSEC_S3_ACCESS_KEY": access,
        "APPSEC_S3_SECRET_KEY": secret,
        "AWS_CA_BUNDLE": "/runtime/ca.crt",
        "APPSEC_ORCHESTRATION": "temporal",
        "APPSEC_TEMPORAL_ADDRESS": "temporal:7233",
        "APPSEC_TEMPORAL_NAMESPACE": "devard-production",
        "APPSEC_GITLAB_CONFIG": "/integrations/gitlab.json",
        "APPSEC_GITLAB_MERGE_CONFIG": "/integrations/gitlab-merge.json",
        "APPSEC_DAST_CONFIG": "/integrations/dast.json",
        "APPSEC_CODEQL_CI_PROJECTS": "all-private",
    }
    admin, initial_password = bootstrap_admin(config)
    private(state / "runtime/admin.json", admin)
    if initial_password:
        private(
            state / "initial-access.txt",
            "URL: https://"
            + config["domain"]
            + "\nLogin: "
            + admin["username"]
            + "\nPassword: "
            + initial_password
            + "\nStore securely; do not include in release archives.\n",
            0,
        )
    for name, value in [
        ("gitlab.json", {"instances": {}, "credentials": {}}),
        ("gitlab-merge.json", {}),
        ("dast.json", {"networks": {}}),
    ]:
        private(state / "integrations" / name, value)
    private(
        state / "objects/s3.json",
        {
            "identities": [
                {
                    "name": "devard",
                    "credentials": [{"accessKey": access, "secretKey": secret}],
                    "actions": ["Admin", "Read", "Write", "List", "Tagging"],
                }
            ]
        },
    )
    private(state / "objects/filer.toml", '[leveldb2]\nenabled = true\ndir = "/data/filer"\n')
    private(
        state / "objects/Caddyfile",
        ":8333 {\n tls /config/tls.crt /config/tls.key\n reverse_proxy seaweed:8333\n}\n",
    )
    stores = {}
    for name, db in [("default", "temporal"), ("visibility", "temporal_visibility")]:
        stores[name] = {
            "sql": {
                "pluginName": "postgres12",
                "databaseName": db,
                "connectAddr": "postgres:5432",
                "connectProtocol": "tcp",
                "user": "temporal",
                "password": pg_temporal,
                "maxConns": 20,
                "maxIdleConns": 10,
                "maxConnLifetime": "1h",
                "tls": {
                    "enabled": True,
                    "caFile": "/etc/temporal/config/ca.crt",
                    "enableHostVerification": True,
                    "serverName": "postgres",
                },
            }
        }
    temporal = {
        "log": {"stdout": True, "level": "info"},
        "persistence": {
            "defaultStore": "default",
            "visibilityStore": "visibility",
            "numHistoryShards": 128,
            "datastores": stores,
        },
        "global": {"membership": {"maxJoinDuration": "30s", "broadcastAddress": "127.0.0.1"}},
        "services": {
            name: {"rpc": {"grpcPort": port, "membershipPort": member, "bindOnIP": "0.0.0.0"}}
            for name, port, member in [
                ("frontend", 7233, 6933),
                ("history", 7234, 6934),
                ("matching", 7235, 6935),
                ("worker", 7239, 6939),
            ]
        },
        "clusterMetadata": {
            "enableGlobalNamespace": False,
            "failoverVersionIncrement": 10,
            "masterClusterName": "active",
            "currentClusterName": "active",
            "clusterInformation": {
                "active": {
                    "enabled": True,
                    "initialFailoverVersion": 1,
                    "rpcAddress": "temporal:7233",
                }
            },
        },
        "dcRedirectionPolicy": {"policy": "noop"},
        "publicClient": {"hostPort": "temporal:7233"},
    }
    private(state / "temporal/production.yaml", temporal, 1000)
    script = f"""#!/bin/sh
set -eu
export SQL_PASSWORD='{pg_temporal}'
for db in temporal temporal_visibility; do
  case "$db" in temporal) kind=temporal;; *) kind=visibility;; esac
  temporal-sql-tool --plugin postgres12 --ep postgres -p 5432 -u temporal --db "$db" --tls --tls-ca-file /etc/temporal/config/ca.crt --tls-server-name postgres setup-schema -v 0.0
  temporal-sql-tool --plugin postgres12 --ep postgres -p 5432 -u temporal --db "$db" --tls --tls-ca-file /etc/temporal/config/ca.crt --tls-server-name postgres update-schema -d /etc/temporal/schema/postgresql/v12/$kind/versioned
 done
"""
    private(state / "temporal/schema.sh", script, 1000)
    caddy = """DOMAIN {
  encode zstd gzip
  header {
    Strict-Transport-Security "max-age=31536000"
    X-Content-Type-Options nosniff
    X-Frame-Options DENY
    Referrer-Policy same-origin
    Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    -Server
  }
  handle /api/* {
    reverse_proxy api:8000 {
      header_up X-Forwarded-Proto https
    }
  }
  handle /health/* {
    reverse_proxy api:8000 {
      header_up X-Forwarded-Proto https
    }
  }
  handle {
    root * /srv/devard
    try_files {path} /index.html
    file_server
  }
}
""".replace("DOMAIN", config["domain"])
    if config.get("local_installation"):
        caddy = caddy.replace(
            "devard.localhost {",
            "devard.localhost {\n  tls /web-tls/tls.crt /web-tls/tls.key",
        )
    private(state / "Caddyfile", caddy, 0)
    private(
        state / "public.json",
        {
            "domain": config["domain"],
            "local_installation": config.get("local_installation", False),
        },
        0,
    )
    private(state / "runtime/runtime.json", env)
    print(
        "Fresh deployment configuration generated. Keep this state directory and CA key out of the release archive."
    )
