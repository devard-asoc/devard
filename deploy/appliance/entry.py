"""Unprivileged QEMU appliance with private management and durable guest storage."""

import argparse
import fcntl
import functools
import hashlib
import json
import os
import platform
import shlex
import signal
import subprocess
import sys
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STATE = Path("/state")


def command(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def ssh(*args, capture=False, timeout=15):
    return subprocess.run(
        [
            "ssh",
            "-i",
            str(STATE / "management-key"),
            "-p",
            "2222",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=3",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            "UserKnownHostsFile=" + str(STATE / "known-hosts"),
            "devard-operator@127.0.0.1",
            shlex.join(args),
        ],
        timeout=timeout,
        capture_output=capture,
        check=True,
    )


def configuration():
    path = STATE / "configuration.json"
    existing = json.loads(path.read_text()) if path.exists() else None
    domain = os.environ.get("DEVARD_DOMAIN") or (existing or {}).get("domain")
    admin = os.environ.get("DEVARD_ADMIN_USERNAME") or (existing or {}).get(
        "admin_username", "devard-admin"
    )
    sys.path.insert(0, str(ROOT))
    from infra.production.configure import validate

    config = {"domain": domain, "admin_username": admin}
    validate(config)
    if existing and config != existing:
        raise ValueError("Domain/administrator differs from saved appliance; migrate explicitly")
    if not existing:
        path.write_text(json.dumps(config))
        path.chmod(0o600)
    return config


def guest_script(config, build):
    digest = build["source_sha256"]
    domain = shlex.quote(config["domain"])
    admin = shlex.quote(config["admin_username"])
    return f"""#!/bin/sh
set -eu
exec 9>/var/lock/devard-appliance.lock
flock -n 9 || {{ echo 'An installation is already running'; exit 2; }}
mkdir -p /var/lib/devard-appliance /opt/devard-releases
# A VM reboot must not turn readiness into success before services recover.
printf 'installing\\n' > /var/lib/devard-appliance/status
trap 'printf "failed\\n" > /var/lib/devard-appliance/status' EXIT
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends docker.io python3 curl ca-certificates
systemctl enable --now docker
curl -fsS --retry 3 http://10.0.2.2:8088/source.tar.gz -o /var/lib/devard-appliance/source.tar.gz
printf '{digest}  /var/lib/devard-appliance/source.tar.gz\\n' | sha256sum -c -
release=/opt/devard-releases/{digest}
mkdir -p "$release"
tar -xzf /var/lib/devard-appliance/source.tar.gz -C "$release"
# Rootless workers in the guest reach the same HTTPS endpoint as users.
python3 - <<'HOSTS'
from pathlib import Path
p=Path('/etc/hosts')
s=p.read_text()
line='127.0.0.1 {config["domain"]} # devard-appliance'
s='\\n'.join(x for x in s.splitlines() if not x.endswith('# devard-appliance'))
p.write_text(s+'\\n'+line+'\\n')
HOSTS
cd "$release"
sh deploy/single-host/start --domain {domain} --admin-username {admin}
printf '{digest}\\n' > /var/lib/devard-appliance/installed
printf 'ready\\n' > /var/lib/devard-appliance/status
trap - EXIT
"""


def seed(config, public_key):
    return {
        "hostname": "devard",
        "ssh_pwauth": False,
        "disable_root": True,
        "users": [
            {
                "name": "devard-operator",
                "shell": "/bin/bash",
                "lock_passwd": True,
                "sudo": "ALL=(ALL) NOPASSWD:ALL",
                "ssh_authorized_keys": [public_key],
            }
        ],
        "growpart": {"mode": "auto", "devices": ["/"]},
        "resize_rootfs": True,
        "write_files": [
            {
                "path": "/etc/ssh/sshd_config.d/10-devard.conf",
                "permissions": "0644",
                "content": "PasswordAuthentication no\nPermitRootLogin no\n",
            }
        ],
    }


def qemu_args(arch, memory, cpus, accel):
    if arch not in {"x86_64", "aarch64"}:
        raise ValueError("Only amd64 and arm64 are supported")
    if accel not in {"tcg", "kvm"}:
        raise ValueError("DEVARD_ACCEL must be tcg or kvm")
    machine = "q35" if arch == "x86_64" else "virt,gic-version=3"
    args = [
        "qemu-system-" + arch,
        "-machine",
        machine,
        "-accel",
        accel,
        "-cpu",
        "host" if accel == "kvm" else "max",
        "-smp",
        str(cpus),
        "-m",
        str(memory),
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "file:/state/console.log",
        "-drive",
        "file=/state/system.qcow2,if=virtio,format=qcow2,cache=none",
        "-drive",
        "file=/state/seed.img,if=virtio,format=raw,readonly=on",
        "-netdev",
        "user,id=net0,hostfwd=tcp:127.0.0.1:18080-:80,hostfwd=tcp:127.0.0.1:18443-:443,hostfwd=tcp:127.0.0.1:2222-:22",
        "-device",
        "virtio-net-pci,netdev=net0",
        "-device",
        "virtio-rng-pci",
    ]
    if arch == "aarch64":
        args += ["-bios", "/usr/share/AAVMF/AAVMF_CODE.fd"]
    return args


def initialize(config):
    STATE.mkdir(mode=0o700, exist_ok=True)
    if not (STATE / "management-key").exists():
        command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(STATE / "management-key"))
    if not (STATE / "system.qcow2").exists():
        command(
            "qemu-img",
            "convert",
            "-O",
            "qcow2",
            str(ROOT / "guest-base.qcow2"),
            str(STATE / "system.tmp"),
        )
        command("qemu-img", "resize", str(STATE / "system.tmp"), "160G")
        (STATE / "system.tmp").replace(STATE / "system.qcow2")
    arch_file = STATE / "architecture"
    arch = platform.machine()
    if arch_file.exists() and arch_file.read_text() != arch:
        raise ValueError("Persistent guest disk belongs to a different architecture")
    arch_file.write_text(arch)
    if not (STATE / "seed.img").exists():
        data = seed(config, (STATE / "management-key.pub").read_text().strip())
        user_data = STATE / "user-data"
        user_data.write_text("#cloud-config\n" + json.dumps(data))
        metadata = STATE / "meta-data"
        metadata.write_text(
            json.dumps(
                {
                    "instance-id": "devard-"
                    + hashlib.sha256((STATE / "management-key.pub").read_bytes()).hexdigest()[:16]
                }
            )
        )
        command("cloud-localds", str(STATE / "seed.img"), str(user_data), str(metadata))


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def serve():
    # One VM per disk, including across two containers mounting the same volume.
    lock = (STATE / "disk.lock").open("w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    config = configuration()
    initialize(config)
    build = json.loads((ROOT / "appliance-build.json").read_text())
    public = Path("/tmp/appliance-public")
    public.mkdir()
    (public / "source.tar.gz").symlink_to(ROOT / "source.tar.gz")
    (public / "install").write_text(guest_script(config, build))
    server = ThreadingHTTPServer(
        ("127.0.0.1", 8088), functools.partial(Handler, directory=str(public))
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    memory, cpus = (
        int(os.environ.get("DEVARD_VM_MEMORY", "16384")),
        int(os.environ.get("DEVARD_VM_CPUS", "4")),
    )
    if not 2048 <= memory <= 1048576 or not 1 <= cpus <= 256:
        raise ValueError("Invalid VM resources (memory in MiB, CPUs 1..256)")
    accel = os.environ.get("DEVARD_ACCEL", "tcg")
    print(
        f"Starting guest: {cpus} CPUs, {memory} MiB, {accel}. Software emulation is slower than KVM.",
        flush=True,
    )
    child = subprocess.Popen(qemu_args(platform.machine(), memory, cpus, accel))
    # slirp passes non-loopback client addresses into the guest, where they can collide
    # with the guest's Docker subnets; relaying via loopback makes every client 10.0.2.2.
    relays = [
        subprocess.Popen(["socat", f"TCP-LISTEN:{port},fork,reuseaddr", f"TCP:127.0.0.1:1{port}"])
        for port in (8080, 8443)
    ]
    stopping = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopping.set())
    signal.signal(signal.SIGINT, lambda *_: stopping.set())
    try:
        while child.poll() is None and not stopping.wait(1):
            pass
        if stopping.is_set() and child.poll() is None:
            print("Requesting clean guest shutdown", flush=True)
            try:
                ssh("sudo", "poweroff", timeout=10, capture=True)
            except (OSError, subprocess.SubprocessError):
                pass
            try:
                child.wait(timeout=100)
            except subprocess.TimeoutExpired:
                print("Guest shutdown timed out; terminating emulator", flush=True)
                child.terminate()
                child.wait(timeout=5)
        return child.returncode if not stopping.is_set() else 0
    finally:
        for relay in relays:
            relay.terminate()
        server.shutdown()
        if child.poll() is None:
            child.kill()
            child.wait()
        lock.close()


def install():
    # Invoked by the launcher after VM boot, on first install and on explicit retry/update.
    deadline = time.monotonic() + int(os.environ.get("DEVARD_BOOT_TIMEOUT", "1800"))
    while time.monotonic() < deadline:
        try:
            ssh("sudo", "cloud-init", "status", "--wait", capture=True, timeout=30)
            break
        except (OSError, subprocess.SubprocessError):
            time.sleep(5)
    else:
        raise RuntimeError("Guest boot timed out; inspect /state/console.log")
    state = ssh(
        "sudo",
        "systemctl",
        "show",
        "devard-install",
        "-p",
        "ActiveState",
        "-p",
        "SubState",
        capture=True,
    ).stdout.decode()
    if "ActiveState=activating" not in state and "SubState=running" not in state:
        # Completed/failed units may be retried; do not interrupt an active install.
        if "SubState=exited" in state:
            ssh("sudo", "systemctl", "stop", "devard-install", capture=True)
        try:
            ssh("sudo", "systemctl", "reset-failed", "devard-install.service", capture=True)
        except subprocess.CalledProcessError:
            pass  # The unit does not exist on first installation.
        # cloud-init guarantees Python; minimal guest images need not have curl yet.
        ssh(
            "sudo",
            "python3",
            "-c",
            "import urllib.request; urllib.request.urlretrieve('http://10.0.2.2:8088/install', '/var/lib/devard-install.sh')",
        )
        ssh(
            "sudo",
            "systemd-run",
            # A oneshot unit would otherwise hold this SSH call for the whole install.
            "--no-block",
            "--unit=devard-install",
            "--property=Type=oneshot",
            "--property=RemainAfterExit=yes",
            "--property=TimeoutStartSec=infinity",
            "/bin/sh",
            "-c",
            "exec sh /var/lib/devard-install.sh > /var/log/devard-install.log 2>&1",
        )
    deadline = time.monotonic() + int(os.environ.get("DEVARD_INSTALL_TIMEOUT", "21600"))
    # Wait for the service itself, not an old sentinel from a previous successful install.
    while time.monotonic() < deadline:
        time.sleep(10)
        result = ssh(
            "sudo",
            "systemctl",
            "show",
            "devard-install",
            "-p",
            "ActiveState",
            "-p",
            "Result",
            capture=True,
        )
        lines = result.stdout.decode()
        if "ActiveState=failed" in lines or ("Result=" in lines and "Result=success" not in lines):
            raise RuntimeError("Guest installation failed; run ./devard appliance logs")
        if "ActiveState=active" in lines:
            status()
            print(
                "Devard and starter workers are ready. Read credentials with ./devard appliance credentials.",
                flush=True,
            )
            return
        print(
            "Preparing Devard and scanner runtimes; ./devard appliance logs shows guest progress",
            flush=True,
        )
    raise RuntimeError(
        "Install wait timed out; the guest service continues. Inspect ./devard appliance logs"
    )


def status():
    config = configuration()
    expected = json.loads((ROOT / "appliance-build.json").read_text())["source_sha256"]
    result = ssh("sudo", "cat", "/var/lib/devard-appliance/installed", capture=True)
    if result.stdout.decode().strip() != expected:
        raise RuntimeError("Current source version has not completed installation")
    result = ssh("sudo", "cat", "/var/lib/devard-appliance/status", capture=True)
    if result.stdout.strip() != b"ready":
        raise RuntimeError("Installation is not ready")
    ssh(
        "curl",
        "-fsS",
        "--max-time",
        "5",
        "https://" + config["domain"] + "/health/ready",
        capture=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=["serve", "install", "status", "logs", "credentials", "diagnose"]
    )
    args = parser.parse_args()
    try:
        if args.action == "serve":
            return serve()
        if args.action == "install":
            install()
        elif args.action == "status":
            status()
        elif args.action == "logs":
            ssh("sudo", "tail", "-n", "100", "/var/log/devard-install.log")
        elif args.action == "credentials":
            ssh("sudo", "cat", "/var/lib/devard/initial-access.txt")
        elif args.action == "diagnose":
            ssh("sudo", "cloud-init", "status", "--wait", timeout=300)
            ssh("uname", "-a")
            ssh("systemctl", "is-system-running", "--wait", timeout=60)
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"Appliance: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
