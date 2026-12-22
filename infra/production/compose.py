"""Generate Compose from pinned images, separating public ingress and private stores."""

import ipaddress
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def gitlab_hosts(state):
    """Optional private DNS overrides for the two GitLab clients only."""
    path = state / "gitlab-hosts.json"
    if not path.exists():
        return []
    entries = json.loads(path.read_text())
    if not isinstance(entries, dict):
        raise ValueError("Expected a GitLab hostname to IP mapping")
    result = []
    for host, address in entries.items():
        if (
            len(host) > 253
            or "." not in host
            or host == "sonar.internal"
            or host.endswith(".localhost")
            or not host.split(".")[-1].isalpha()
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in host.split(".")
            )
            or not isinstance(address, str)
            or not any(
                ipaddress.IPv4Address(address) in ipaddress.ip_network(cidr)
                for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
            )
        ):
            raise ValueError("Expected a GitLab FQDN and RFC 1918 address")
        result.append(f"{host}:{address}")
    return result


def manifest(state, release="candidate"):
    state = Path(state).resolve()
    public_file = state / "public.json"
    local = (
        public_file.is_file()
        and json.loads(public_file.read_text()).get("local_installation") is True
    )
    images = {
        key: value["image"]
        for key, value in json.loads(
            (ROOT / "infra/production/images.lock.json").read_text()
        ).items()
    }

    def bind(name, target, mode="ro"):
        return f"{state / name}:{target}:{mode}"

    log = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}}
    secure = {
        "restart": "unless-stopped",
        "init": True,
        "read_only": True,
        "security_opt": ["no-new-privileges:true"],
        "cap_drop": ["ALL"],
        "tmpfs": ["/tmp:rw,noexec,nosuid,size=256m"],
        "pids_limit": 256,
        "logging": log,
    }
    build = {
        "context": str(ROOT),
        "dockerfile": "infra/production/Dockerfile",
        "args": {"PYTHON_IMAGE": images["python"], "POSTGRES_IMAGE": images["postgres"]},
    }
    gateway_file = state / "starter-host-address"
    sonar_host = (
        str(ipaddress.IPv4Address(gateway_file.read_text().strip()))
        if gateway_file.exists()
        else "host-gateway"
    )
    app = {
        **secure,
        "image": "devard-control:" + release,
        "user": "10001:10001",
        "mem_limit": "2g",
        "cpus": 2,
        "networks": ["backend", "outbound"],
        "volumes": [bind("runtime", "/runtime"), bind("integrations", "/integrations", "rw")],
        "stop_grace_period": "45s",
        "extra_hosts": ["sonar.internal:" + sonar_host],
    }
    services = {
        "volume-init": {
            "image": images["python"],
            "user": "0:0",
            "entrypoint": [
                "python",
                "-c",
                "import os; [(os.makedirs(p,exist_ok=True),os.chown(p,u,u)) for p,u in [('/postgres',999),('/seaweed',10001),('/metrics',10001)]]",
            ],
            "volumes": ["postgres:/postgres", "seaweed:/seaweed", "metrics:/metrics"],
            "network_mode": "none",
            "restart": "no",
            "logging": log,
        },
        "postgres": {
            "image": images["postgres"],
            "user": "999:999",
            "restart": "unless-stopped",
            "security_opt": ["no-new-privileges:true"],
            "networks": ["backend"],
            "mem_limit": "2g",
            "pids_limit": 256,
            "logging": log,
            "environment": {
                "POSTGRES_USER": "postgres",
                "POSTGRES_DB": "postgres",
                "POSTGRES_PASSWORD_FILE": "/config/password",
                "PGDATA": "/var/lib/postgresql/data/pgdata",
                "POSTGRES_INITDB_ARGS": "--auth-host=scram-sha-256",
            },
            "command": [
                "postgres",
                "-c",
                "ssl=on",
                "-c",
                "ssl_cert_file=/config/tls.crt",
                "-c",
                "ssl_key_file=/config/tls.key",
                "-c",
                "hba_file=/config/pg_hba.conf",
            ],
            "volumes": [
                "postgres:/var/lib/postgresql/data",
                bind("postgres", "/config"),
                bind("postgres/init.sql", "/docker-entrypoint-initdb.d/01-devard.sql"),
            ],
            "depends_on": {"volume-init": {"condition": "service_completed_successfully"}},
            "healthcheck": {
                "test": ["CMD-SHELL", "pg_isready -U postgres -d postgres"],
                "interval": "5s",
                "timeout": "3s",
                "retries": 30,
            },
        },
        "seaweed": {
            **secure,
            "image": images["objects"],
            "user": "10001:10001",
            "mem_limit": "2g",
            "networks": ["storage"],
            "volumes": [
                "seaweed:/data",
                bind("objects/s3.json", "/config/s3.json"),
                bind("objects/filer.toml", "/etc/seaweedfs/filer.toml"),
            ],
            "command": [
                "server",
                "-ip=seaweed",
                "-dir=/data",
                "-master.volumeSizeLimitMB=1024",
                "-volume.max=0",
                "-s3",
                "-s3.config=/config/s3.json",
            ],
            "depends_on": {"volume-init": {"condition": "service_completed_successfully"}},
        },
        "objects": {
            **secure,
            "image": images["caddy"],
            "user": "10001:10001",
            "mem_limit": "256m",
            "networks": {"backend": {"aliases": ["objects.internal"]}, "storage": {}},
            "volumes": [bind("objects", "/config")],
            "environment": {
                "XDG_DATA_HOME": "/tmp/caddy-data",
                "XDG_CONFIG_HOME": "/tmp/caddy-config",
            },
            "command": ["caddy", "run", "--config", "/config/Caddyfile", "--adapter", "caddyfile"],
            "depends_on": ["seaweed"],
        },
        "temporal-schema": {
            "image": images["temporal_tools"],
            "user": "1000:1000",
            "entrypoint": ["sh", "/etc/temporal/config/schema.sh"],
            "volumes": [bind("temporal", "/etc/temporal/config")],
            "networks": ["backend"],
            "restart": "no",
            "logging": log,
            "depends_on": {"postgres": {"condition": "service_healthy"}},
        },
        "temporal": {
            **secure,
            "image": images["temporal"],
            "user": "1000:1000",
            "entrypoint": ["temporal-server"],
            "command": [
                "--root",
                "/",
                "--config",
                "etc/temporal/config",
                "--env",
                "production",
                "start",
            ],
            "mem_limit": "2g",
            "networks": ["backend"],
            "volumes": [bind("temporal", "/etc/temporal/config")],
            "depends_on": {"temporal-schema": {"condition": "service_completed_successfully"}},
            "healthcheck": {
                "test": ["CMD", "nc", "-z", "127.0.0.1", "7233"],
                "interval": "10s",
                "timeout": "5s",
                "retries": 30,
            },
        },
        "migrate": {
            **app,
            "command": ["migrate"],
            "restart": "no",
            "depends_on": {"postgres": {"condition": "service_healthy"}},
        },
        "initialize": {
            **app,
            "command": ["initialize"],
            "restart": "no",
            "depends_on": {
                "migrate": {"condition": "service_completed_successfully"},
                "temporal": {"condition": "service_healthy"},
                "objects": {"condition": "service_started"},
            },
        },
        "api": {
            **app,
            # Multipart spool and validation copy can coexist for a 250 MiB upload.
            "tmpfs": ["/tmp:rw,noexec,nosuid,size=640m"],
            # Build the shared image exactly once. Parallel exporters targeting
            # the same tag race on Docker's containerd image store.
            "build": build,
            "command": ["api"],
            "depends_on": {"initialize": {"condition": "service_completed_successfully"}},
            "healthcheck": {
                "test": [
                    "CMD",
                    "python",
                    "-c",
                    "import json,urllib.request; d=json.load(open('/runtime/runtime.json')); r=urllib.request.Request('http://127.0.0.1:8000/health/ready',headers={'Host':d['APPSEC_ALLOWED_HOSTS'],'X-Forwarded-Proto':'https'}); urllib.request.urlopen(r,timeout=8).read()",
                ],
                "interval": "15s",
                "timeout": "10s",
                "retries": 10,
                "start_period": "30s",
            },
        },
        "orchestrator": {
            **app,
            "command": ["orchestrator"],
            "depends_on": {"api": {"condition": "service_healthy"}},
        },
        "fetcher": {
            **app,
            # One import per worker. Allow Git (512 MiB), a 250 MiB archive and
            # temporary blob / quarantine copies within the existing 2 GiB cgroup.
            "tmpfs": ["/tmp:rw,noexec,nosuid,size=1280m"],
            "command": ["fetcher"],
            "depends_on": {"api": {"condition": "service_healthy"}},
        },
        "web": {
            **secure,
            "image": "devard-web:" + release,
            "build": {
                "context": str(ROOT),
                "dockerfile": "infra/production/Dockerfile.web",
                "args": {"NODE_IMAGE": images["node"], "CADDY_IMAGE": images["caddy"]},
            },
            "cap_add": ["NET_BIND_SERVICE"],
            "mem_limit": "256m",
            "ports": (
                ["127.0.0.1:80:80", "127.0.0.1:443:443"]
                if local
                else ["80:80", "443:443", "443:443/udp"]
            ),
            "networks": (
                {"backend": {}, "outbound": {"aliases": ["devard.localhost"]}}
                if local
                else ["backend", "outbound"]
            ),
            "volumes": [
                bind("Caddyfile", "/etc/caddy/Caddyfile"),
                "caddy-data:/data",
                "caddy-config:/config",
            ]
            + ([bind("web-tls", "/web-tls")] if local else []),
            "depends_on": {"api": {"condition": "service_healthy"}},
        },
        "metrics": {
            **app,
            "entrypoint": ["sh", "-c"],
            "command": ["while true; do python -m infra.production.entry metrics; sleep 60; done"],
            "volumes": [*app["volumes"], "metrics:/metrics"],
            "depends_on": {"api": {"condition": "service_healthy"}},
        },
    }
    overrides = gitlab_hosts(state)
    for client in ("api", "fetcher"):
        services[client]["extra_hosts"] = [*app["extra_hosts"], *overrides]
    return {
        "name": "devard",
        "services": services,
        "networks": {"backend": {"internal": True}, "storage": {"internal": True}, "outbound": {}},
        "volumes": {
            k: {} for k in ["postgres", "seaweed", "metrics", "caddy-data", "caddy-config"]
        },
    }
