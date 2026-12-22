"""One-shot maintenance of an existing full Docker installation. No scan requests."""

import copy
import json
import os
import stat
import subprocess
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from infra.production.starter_databases import prepare_osv, prepare_trivy
from infra.production.starter_profiles import IMAGES, prepare_database
from services.runner.databases import FIELDS, same_tool

TOOLS = ("grype", "trivy", "osv")
WORKER_CHECK = """
import sys
from pathlib import Path
from services.runner.databases import verify_snapshots
if len(sys.argv) > 1:
    verify_snapshots(Path(sys.argv[1]), sys.argv[2:])
"""
API_CHECK = """
import sys
from infra.production.entry import setup
setup()
from django.db import connection,transaction
from core.models import SourceImport,ScanRun
from core.profile import inventory_profile
with transaction.atomic():
    with connection.cursor() as c:
        c.execute("SET TRANSACTION READ ONLY")
        c.execute("SET LOCAL statement_timeout = '10s'")
    if sys.argv[1] == 'idle':
        if (ScanRun.objects.exclude(status__in=['completed','failed','cancelled','timed_out','partial']).exists()
                or SourceImport.objects.exclude(status__in=['completed','failed','cancelled']).exists()):
            raise SystemExit(22)
    else:
        for name, digest in zip(('grype','trivy','osv'), sys.argv[2:], strict=True):
            if inventory_profile(name)['database_sha256'] != digest:
                raise SystemExit(23)
"""


def read_config(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 1024**2:
            raise ValueError("Invalid private profile")
        data = stream.read(1024**2 + 1)
        if len(data) > 1024**2:
            raise ValueError("Oversized profile")
        return data, info.st_uid, info.st_gid


def replace_config(path, data, uid, gid):
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".feed-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchown(fd, uid, gid)
            os.fsync(fd)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def load_installation(state):
    home = state / "executor"
    runtime = state / "runtime"
    if any(p.is_symlink() for p in (home, runtime)) or state.resolve() != state:
        raise ValueError("Expected a managed state directory")
    worker = home / "profile.json"
    previous = {worker: read_config(worker)}
    bundle = json.loads(previous[worker][0])
    config = json.loads(read_config(runtime / "runtime.json")[0])
    for name in TOOLS:
        profile = bundle["additional_scanners"][name]
        path = runtime / f"starter-{name}.json"
        previous[path] = read_config(path)
        if (
            config.get(f"APPSEC_{name.upper()}_PROFILE") != "/runtime/" + path.name
            or profile["image"] != IMAGES[name]
            or json.loads(previous[path][0]) != profile
        ):
            raise ValueError("Operator-managed or inconsistent database profile")
    return previous, bundle


def timestamp(name, profile):
    if name == "osv":
        return min(
            datetime.fromisoformat(r["verified_at"])
            for r in profile["database_verification"].values()
        )
    return datetime.fromisoformat(profile["database_built_at"].replace("Z", "+00:00"))


def stage(state, bundle):
    """Use the same TLS, digest, format and freshness checks as initial installation."""
    updated = copy.deepcopy(bundle)
    folder = state / "executor" / ("feeds-" + uuid.uuid4().hex)
    with tempfile.TemporaryDirectory(dir=state, prefix=".feed-stage-") as directory:
        root = Path(directory)
        for name, prepare in zip(
            TOOLS, (prepare_database, prepare_trivy, prepare_osv), strict=True
        ):
            print("Checking public database:", name, flush=True)
            old = bundle["additional_scanners"][name]
            new = {k: v for k, v in old.items() if k not in FIELDS}
            prepare(new, root)
            path = Path(new["database_path"])
            if (
                not same_tool(old, new)
                or path.parent != root
                or not path.is_dir()
                or path.is_symlink()
                or timestamp(name, new) < timestamp(name, old)
            ):
                raise ValueError("Database rollback or invalid snapshot")
            new["database_path"] = str(folder / path.name)
            updated["additional_scanners"][name] = new
        for name in TOOLS:
            age = datetime.now(timezone.utc) - timestamp(name, updated["additional_scanners"][name])
            if not timedelta(0) <= age < timedelta(days=1):
                raise ValueError("Database outside installation freshness window")
        for p in root.rglob("*"):
            if p.is_symlink() or not (p.is_file() or p.is_dir()):
                raise ValueError("Unexpected database entry")
            p.chmod(0o755 if p.is_dir() else 0o444)
        root.chmod(0o755)
        root.rename(folder)
    return updated


def publish(state, previous, updated, verify):
    worker = state / "executor/profile.json"
    documents = {worker: updated}
    for name in TOOLS:
        documents[state / f"runtime/starter-{name}.json"] = updated["additional_scanners"][name]
    if any(read_config(p) != previous[p] for p in documents):
        raise ValueError("Configuration changed during download")
    # Switch the executor first. All immutable old inputs remain available for rollback.
    written = []
    try:
        for path, document in documents.items():
            data = (json.dumps(document, indent=2) + "\n").encode()
            replace_config(path, data, *previous[path][1:])
            written.append(path)
        verify()
    except BaseException:
        failed = []
        for path in reversed(written):
            try:
                replace_config(path, *previous[path])
            except OSError:
                failed.append(path)
        if failed:
            raise SystemExit("Profile rollback incomplete. Check the private backup.") from None
        raise


def refresh(state, compose):
    from infra.production.containers import check_engine_ownership, scope
    from infra.production.install_network import download_environment

    check_engine_ownership(state)
    previous, bundle = load_installation(state)

    def check(service, script, *args):
        proc = subprocess.run(
            [*compose, "exec", "-T", service, "python", "-B", "-c", script, *args],
            capture_output=True,
            timeout=180 if script == WORKER_CHECK else 45,
        )
        if proc.returncode == 22:
            raise SystemExit("Static work is active. Retry when imports and runs are idle.")
        if proc.returncode:
            raise RuntimeError("Service check failed")

    def verify_profiles(profiles):
        digests = [profiles[k]["database_sha256"] for k in TOOLS]
        check("static-runner", WORKER_CHECK, str(state / "executor/profile.json"), *digests)
        check("api", API_CHECK, "verify", *digests)

    check("static-runner", WORKER_CHECK)
    check("api", API_CHECK, "idle")
    profiles = bundle["additional_scanners"]
    now = datetime.now(timezone.utc)
    if all(timedelta(0) <= now - timestamp(k, profiles[k]) < timedelta(days=1) for k in TOOLS):
        verify_profiles(profiles)
        print("Database profiles were verified within the last day. No changes.")
        return
    os.environ.update(
        DEVARD_EXECUTOR_SCOPE=scope(state),
        DEVARD_WATCHDOG_HEARTBEAT=str(state / "executor/watchdog/heartbeat"),
    )
    download_environment()
    updated = stage(state, bundle)
    profiles = updated["additional_scanners"]
    check("api", API_CHECK, "idle")
    backup = state / ("profile-backup-" + uuid.uuid4().hex)
    backup.mkdir(mode=0o700)
    for path, (data, _, _) in previous.items():
        replace_config(backup / path.name, data, os.getuid(), os.getgid())
    print("Private profile backup:", backup, flush=True)

    def verify():
        if load_installation(state)[1] != updated:
            raise RuntimeError("Profile publication incomplete")
        verify_profiles(profiles)

    publish(state, previous, updated, verify)
    for k in TOOLS:
        print(
            k, "profile valid until", (timestamp(k, profiles[k]) + timedelta(hours=72)).isoformat()
        )
