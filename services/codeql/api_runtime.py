"""CodeQL executor using attempt-scoped API credentials, never database credentials."""

import hashlib
import json
import os
import stat
import tarfile
import time
from datetime import datetime
from pathlib import Path

from . import policies
from .distribution import BUNDLES, tools_for
from .languages import languages_for
from .runtime import ANALYZE, BUILD


def progress(work, languages):
    """Observe fixed directory markers only. Never read container output for telemetry."""
    def marked(name):
        try:
            return stat.S_ISDIR((work / (".devard-" + name)).lstat().st_mode)
        except OSError:
            return False

    if marked("merge"):
        return {"stage": "codeql_merge"}
    for language in reversed(languages):
        for phase in ("queries", "database"):
            if marked(phase + "-" + language):
                return {"stage": "codeql_" + phase, "language": language}
    return {"stage": "codeql_setup"}


def execute(job, api, workspace, owner, command, delivery):
    from services.runner.runtime import prepare

    from .build_options import validate

    profile = job["profile"]
    architecture = profile["platform"].split("/")[-1]
    bundle = Path(job["bundle_path"])
    if profile["rules_sha256"] != BUNDLES[architecture][1]:
        raise ValueError("Unrecognized CodeQL bundle")
    with bundle.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != profile["rules_sha256"]:
            raise ValueError("CodeQL bundle checksum mismatch")
    archive = workspace / "source.zip"
    api.download("input", archive, 250 * 1024 * 1024)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != job["archive_sha256"]:
        raise ValueError("CodeQL source checksum mismatch")
    manifest = prepare(archive, workspace, "codeql")
    languages = [lang for lang in languages_for(manifest) if lang != "swift"]
    if not languages:
        return {"outcome": "failed", "exit_code": None}
    build = profile.get("build", {})
    validate({"codeql": build})
    policy_dir = workspace / "devard-policies"
    expected = policies.stage(policy_dir, languages, profile)
    work = workspace / "work"
    work.mkdir()
    work.chmod(0o777)
    with tarfile.open(work / "source.tar", "w") as tar:
        for row in manifest:
            tar.add(workspace / "input" / row["path"], arcname=row["path"], recursive=False)
    (work / "build.py").write_text(BUILD)
    (work / "build.json").write_text(json.dumps(build))
    (work / "bundle.tar.gz").symlink_to("/tools/" + bundle.name)
    tools = tools_for(architecture)
    needed = languages + (
        ["kotlin"] if any(row["path"].endswith((".kt", ".kts")) for row in manifest) else []
    )
    for lang in needed:
        if lang not in tools:
            continue
        filename, algorithm, digest = tools[lang]
        with (bundle.parent / filename).open("rb") as source:
            if hashlib.file_digest(source, algorithm).hexdigest() != digest:
                raise ValueError("CodeQL toolchain checksum mismatch")
        (work / (lang + ".tool")).symlink_to("/tools/" + filename)
    for file in work.iterdir():
        if not file.is_symlink():
            file.chmod(0o444)
    script = ANALYZE
    if architecture == "amd64":
        script = (
            script.replace("linux-arm64", "linux64")
            .replace("node-v22.23.3-linux64", "node-v22.23.3-linux-x64")
            .replace("aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu")
        )
    suite = (
        "security-extended"
        if profile["id"].endswith("security-extended")
        else "security-and-quality"
    )
    deadline = datetime.fromisoformat(job["hard_deadline"]).timestamp()
    remaining = int(deadline - time.time())
    if remaining < 1:
        raise ValueError("Expired CodeQL attempt")
    name = "appsec-" + job["attempt_id"]
    command(
        [
            "run",
            "--detach",
            "--pull=never",
            "--name",
            name,
            "--label",
            "appsec.owner=" + owner,
            "--label",
            "appsec.deadline=" + job["hard_deadline"],
            "--timeout",
            str(remaining),
            "--network=none",
            "--http-proxy=false",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=1000:1000",
            "--memory=4g",
            "--memory-swap=4g",
            "--cpus=2",
            "--pids-limit=512",
            "--log-driver=none",
            "--volume",
            str(work.resolve()) + ":/tmp:rw,Z",
            "--volume",
            str(bundle.parent.resolve()) + ":/tools:ro,Z",
            *(
                ["--volume", str(policy_dir.resolve()) + ":/tmp/devard-policies:ro,Z"]
                if expected
                else []
            ),
            "--workdir=/tmp",
            "--env=HOME=/tmp",
            "--env=CODEQL_SUITE=" + suite,
            "--env=" + policies.environment(expected),
            "--entrypoint=sh",
            build.get("image", profile["image"]),
            "-c",
            script,
            "scan",
            *languages,
        ]
    )
    while True:
        state = json.loads(command(["inspect", name]))[0]["State"]
        # Read markers after inspecting the state so short final phases are visible.
        api.call("heartbeat", progress(work, languages))
        if not state["Running"]:
            if state["ExitCode"] != 0:
                return {"outcome": "failed", "exit_code": state["ExitCode"]}
            delivery.exited(0)
            result = work / "result.sarif"
            with os.fdopen(
                os.open(result, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
            ) as report:
                info = os.fstat(report.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > 20 * 1024 * 1024:
                    raise ValueError("CodeQL report limit")
                content = report.read(20 * 1024 * 1024 + 1)
                if len(content) > 20 * 1024 * 1024:
                    raise ValueError("CodeQL report limit")
            delivery.upload(content)
            return {"outcome": "completed", "exit_code": 0}
        if time.time() >= deadline:
            command(["kill", name])
            return {"outcome": "timed_out", "exit_code": None}
        time.sleep(2)
