"""Render a private, password-only VPN entry for a loopback Docker installation."""

import argparse
import ipaddress
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def render(address, bind, clients):
    address = ipaddress.IPv4Address(address)
    bind = ipaddress.IPv4Address(bind)
    clients = ipaddress.IPv4Network(clients)
    if not all(any(ip in net for net in PRIVATE) for ip in (address, bind)):
        raise ValueError("Both VPN and bind addresses must be RFC 1918 IPv4 addresses")
    if not any(clients.subnet_of(net) for net in PRIVATE):
        raise ValueError("Specify the private VPN client subnet")
    # Browsers omit TLS SNI for an IP literal. Validate the actual Host separately.
    # Only translate an already validated, exact same-origin header. Leave absent
    # headers absent, so Django still checks CSRF tokens and HTTPS referers.
    return f"""{{
    admin off
    auto_https off
    default_sni {address}
    servers {{
        protocols h1 h2
    }}
}}

:8443 {{
    tls /etc/edge/server.crt /etc/edge/server.key
    @denied not remote_ip {clients}
    @wronghost not host {address}
    @crossOrigin {{
        header Origin *
        not header Origin https://{address}
    }}
    @sameOrigin header Origin https://{address}
    route {{
        respond @denied 403
        respond @wronghost 421
        respond @crossOrigin 403
        request_header @sameOrigin Origin https://devard.localhost
        reverse_proxy https://devard.localhost:443 {{
            header_up Host devard.localhost
            transport http {{
                tls_server_name devard.localhost
                tls_trust_pool file /etc/edge/upstream.crt
            }}
        }}
    }}
}}
"""


def manifest(directory, bind):
    image = json.loads((ROOT / "infra/production/images.lock.json").read_text())["caddy"]["image"]
    return {
        "services": {
            "vpn-edge": {
                "image": image,
                "restart": "unless-stopped",
                "user": "10001:10001",
                "read_only": True,
                "security_opt": ["no-new-privileges:true"],
                "cap_drop": ["ALL"],
                "mem_limit": "256m",
                "pids_limit": 128,
                "tmpfs": [
                    "/config:uid=10001,gid=10001,mode=0700",
                    "/data:uid=10001,gid=10001,mode=0700",
                ],
                "volumes": [f"{directory}/config:/etc/edge:ro"],
                "command": [
                    "caddy",
                    "run",
                    "--config",
                    "/etc/edge/Caddyfile",
                    "--adapter",
                    "caddyfile",
                ],
                "ports": [f"{ipaddress.IPv4Address(bind)}:443:8443/tcp"],
                "networks": ["outbound"],
                "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
            }
        },
        "networks": {"outbound": {"external": True, "name": "devard_outbound"}},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, default=Path("/var/lib/devard"))
    parser.add_argument("--address", required=True)
    parser.add_argument("--bind", required=True)
    parser.add_argument("--clients", required=True)
    args = parser.parse_args()
    caddy = render(args.address, args.bind, args.clients)
    state = args.state.resolve()
    runtime = json.loads((state / "runtime/runtime.json").read_text())
    if (
        runtime.get("DEVARD_LOCAL_INSTALLATION") != "1"
        or runtime.get("APPSEC_FRONTEND_URL") != "https://devard.localhost"
        or runtime.get("APPSEC_AUTH_MODE") != "local"
        or runtime.get("APPSEC_OIDC_ISSUER")
    ):
        parser.error("VPN entry requires local HTTPS and password authentication without OIDC")
    os.umask(0o077)
    directory = state / "vpn-edge"
    config = directory / "config"
    config.mkdir(parents=True, exist_ok=True)
    for name, content in [
        ("Caddyfile", caddy),
        ("upstream.crt", (state / "ca/ca.crt").read_text()),
    ]:
        path = config / name
        path.write_text(content)
        path.chmod(0o640)
        os.chown(path, 0, 10001)
    config.chmod(0o750)
    os.chown(config, 0, 10001)
    (directory / "compose.json").write_text(json.dumps(manifest(directory, args.bind), indent=2))


if __name__ == "__main__":
    main()
