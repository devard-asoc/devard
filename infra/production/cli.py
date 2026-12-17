"""Explicit deployment lifecycle. No data-deleting command or implicit key rotation."""

import argparse
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import urlopen

from infra.production.compose import ROOT, manifest
from infra.production.configure import configure


def check_identity(config):
    if not config.get("oidc_issuer"):
        return
    issuer = config["oidc_issuer"].rstrip("/")
    with urlopen(issuer + "/.well-known/openid-configuration", timeout=15) as response:
        discovery = json.load(response)
    if discovery.get("issuer") != issuer:
        raise ValueError("OIDC discovery issuer does not match configuration")


def deployment_config(args):
    """Resolve first-install input without writing credentials into the source tree."""
    if getattr(args, "local", False):
        if args.domain or args.config.exists():
            raise ValueError("Use --local without --domain or config.json/--config")
        config = {
            "domain": "devard.localhost",
            "local_installation": True,
            "admin_username": args.admin_username or "devard-admin",
            "auth_mode": "local",
        }
    elif args.domain:
        if args.config.exists():
            raise ValueError("Use either --domain or config.json/--config, not both")
        config = {
            "domain": args.domain,
            "admin_username": args.admin_username or "devard-admin",
            "auth_mode": "local",
        }
    else:
        if args.admin_username:
            raise ValueError("--admin-username requires --domain")
        if not args.config.is_file():
            raise ValueError(
                "First installation: ./devard up --domain YOUR_REAL_DOMAIN "
                "[--admin-username devard-admin]. Alternatively provide a private config.json."
            )
        if args.config.stat().st_mode & 0o077:
            raise ValueError("chmod 600 config.json before configuring")
        config = json.loads(args.config.read_text())
    from infra.production.configure import validate

    validate(config)
    return config


def ensure_deployment_state(args):
    runtime = args.state / "runtime/runtime.json"
    if runtime.is_file():
        if getattr(args, "local", False):
            stored = json.loads(runtime.read_text())
            if stored.get("DEVARD_LOCAL_INSTALLATION") != "1":
                raise ValueError(
                    "Existing server deployment cannot be changed to --local implicitly"
                )
        if args.domain:
            stored = json.loads(runtime.read_text())
            if stored.get("APPSEC_FRONTEND_URL") != "https://" + args.domain:
                raise ValueError(
                    "Domain differs from existing installation; migrate configuration explicitly"
                )
        if args.admin_username:
            admin = json.loads((args.state / "runtime/admin.json").read_text())
            if admin["username"] != args.admin_username:
                raise ValueError("Administrator already exists; manage users in the UI")
        return
    if args.action != "deploy":
        raise ValueError("First install with ./devard up --domain YOUR_REAL_DOMAIN")
    if os.geteuid() != 0:
        raise ValueError("Run as root to provision container file ownership")
    if (args.state / "ca").exists():
        raise ValueError(
            "Incomplete existing configuration; inspect state before recovery, keys were not replaced"
        )
    config = deployment_config(args)
    check_identity(config)
    configure(args.state, config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=[
            "configure",
            "deploy",
            "status",
            "logs",
            "stop",
            "backup",
            "check",
            "starter-check",
        ],
    )
    parser.add_argument("--state", type=Path, default=Path("/var/lib/devard"))
    parser.add_argument("--config", type=Path, default=Path("config.json"))
    parser.add_argument(
        "--domain", help="Public HTTPS hostname for a fresh password-login installation"
    )
    parser.add_argument("--admin-username", help="Initial administrator (default: devard-admin)")
    parser.add_argument("--starter-profile", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--prebuilt", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.prebuilt and not (
        args.action == "deploy"
        and args.starter_profile
        and os.environ.get("ASOC_CONTAINER_ENGINE") == "docker"
    ):
        parser.error("Prebuilt images are only used by the full Docker installer")
    if args.action == "configure":
        if args.domain or args.admin_username:
            parser.error("Use --domain with deploy / ./devard up")
        if args.config.stat().st_mode & 0o077:
            raise SystemExit("chmod 600 config.json before configuring")
        if os.geteuid() != 0:
            raise SystemExit("Run configure as root to provision container file ownership")
        config = json.loads(args.config.read_text())
        from infra.production.configure import validate

        validate(config)
        check_identity(config)
        configure(args.state, config)
        return
    tool = ["docker", "compose"]
    if subprocess.run([*tool, "version"], capture_output=True).returncode:
        if not shutil.which("docker-compose"):
            raise SystemExit("Install Docker Engine and Compose v2 or newer")
        tool = ["docker-compose"]
    if args.action == "deploy":
        subprocess.run(["docker", "info"], check=True, stdout=subprocess.DEVNULL)
    try:
        ensure_deployment_state(args)
        if args.starter_profile:
            if args.action != "deploy":
                raise ValueError("Starter profile is only accepted on deployment")
            from infra.production.starter_profiles import install

            install(args.state, args.starter_profile)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    release = (
        json.loads((ROOT / "RELEASE.json").read_text())["id"]
        if (ROOT / "RELEASE.json").exists()
        else "candidate"
    )
    compose_path = args.state / "compose.json"
    if (args.state / "docker-executors").exists() and args.action != "deploy":
        from infra.production.containers import executor_manifest

        document = executor_manifest(args.state, release)
    else:
        document = manifest(args.state, release)
    compose_path.write_text(json.dumps(document, indent=2))
    compose_path.chmod(0o600)
    command = [*tool, "--project-name", "devard", "-f", str(compose_path)]

    def run(*argv):
        subprocess.run([*command, *argv], check=True, cwd=ROOT)

    if args.action == "deploy":
        if os.geteuid() != 0:
            raise SystemExit("Run deploy as root (runtime file ownership is restricted)")
        run("config", "--quiet")
        if not args.prebuilt:
            run("build", "--pull")
        run(
            "up",
            "-d",
            "--wait",
            "--wait-timeout",
            "300",
            *(["--no-build"] if args.prebuilt else []),
        )
        if args.starter_profile:
            run(
                "run",
                "--rm",
                "--no-deps",
                "-v",
                str(args.state / "starter") + ":/starter",
                "api",
                "manage",
                "bootstrap_starter",
            )
        print(
            f"Control plane healthy. Initial credentials (password mode): {args.state / 'initial-access.txt'}, readable only by root. Configure project integrations and enroll isolated scanner runners before scanning."
        )
    elif args.action == "starter-check":
        run(
            "run",
            "--rm",
            "--no-deps",
            "-v",
            str(args.state / "starter") + ":/starter:ro",
            "api",
            "manage",
            "bootstrap_starter",
            "--check",
        )
    elif args.action == "status":
        run("ps", "--all")
    elif args.action == "logs":
        run("logs", "--tail", "100")
    elif args.action == "stop":
        if (args.state / "docker-executors").exists():
            from infra.production.containers import stop_executors

            stop_executors(command, args.state)
        else:
            run("stop")
    elif args.action == "check":
        run("config", "--quiet")
    elif args.action == "backup":
        # Backup requires an explicit mounted destination; never include it in the release source.
        destination = args.state / "backups"
        destination.mkdir(mode=0o700, exist_ok=True)
        os.chown(destination, 10001, 10001)
        name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        run(
            "run",
            "--rm",
            "--no-deps",
            "-v",
            str(destination) + ":/backup",
            "api",
            "backup",
            "create",
            "--backup",
            "/backup/" + name,
        )
        print(
            "Verified backup created; copy encrypted off-host with matching secrets and Temporal recovery data."
        )


if __name__ == "__main__":
    main()
