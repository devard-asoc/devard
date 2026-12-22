"""Execute two opt-in scanners against read-only, type-filtered source files."""

import hashlib
import json
import re
from pathlib import Path

from .source_checks import pins, report, rows_from_engine, selected_paths


def stage_inputs(scanner, workspace, manifest, expanded=False):
    selected = workspace / "selected"
    selected.mkdir(mode=0o755)
    selected.chmod(0o755)
    staged = False
    for path in selected_paths(scanner, manifest, expanded=expanded):
        source = workspace / "input" / path
        content = source.read_bytes()
        if scanner == "osv" and Path(path).name == "requirements.txt":
            allowed = pins(content)
            content = "".join(f"{name}=={version}\n" for name, version in sorted(allowed)).encode()
        if not content:
            continue
        target = selected / path
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        for parent in target.parents:
            if parent == selected:
                break
            parent.chmod(0o755)
        target.write_bytes(content)
        target.chmod(0o444)
        staged = True
    return staged


def archive_digest(path):
    with path.open("rb") as source:
        digest = hashlib.sha256()
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def database(job):
    from .source_full import LOCKFILES, bundle_digest

    root = Path(job["database_path"]) / "osv-scanner"
    if job["profile"]["database_schema"] == "osv-ecosystems-zip-v2":
        digest = bundle_digest({eco: archive_digest(root / eco / "all.zip") for eco in LOCKFILES})
    else:
        digest = archive_digest(root / "PyPI/all.zip")
    if digest != job["profile"]["database_sha256"]:
        raise ValueError("osv_database_mismatch")


def argv(base, job, workspace):
    scanner = job["scanner"]
    base[base.index(str(workspace / "input") + ":/input:ro,Z")] = (
        str(workspace / "selected") + ":/input:ro,Z"
    )
    if scanner == "osv":
        base += [
            "--volume",
            str(job["database_path"]) + ":/db:ro,Z",
            "--env=OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db",
        ]
        args = [
            "/osv-scanner",
            "scan",
            "source",
            "--offline",
            "--format=json",
            "--lockfile=/input/requirements.txt",
        ]
        if job["profile"].get("id") == "osv-offline-lockfiles-v2":
            files = sorted(
                p.relative_to(workspace / "selected")
                for p in (workspace / "selected").rglob("*")
                if p.is_file()
            )
            args[-1:] = [
                "--all-packages",
                "--all-vulns",
                # This profile verifies the complete resolved dependency inventory,
                # including uncalled vulnerabilities. Call-graph proof is a separate analysis.
                *(["--no-call-analysis=go"] if job["profile"].get("go_resolution") else []),
                *["--lockfile=/input/" + str(p) for p in files],
            ]
    else:
        from .checkov.policies import stage_policies
        from .source_full import PROFILE_IDS

        if job["profile"].get("id") == PROFILE_IDS["checkov"]:
            base += ["--volume", stage_policies(workspace)]
        args = [
            "checkov",
            "--config-file",
            "/rules.yaml",
            "--directory",
            "/input",
            "-o",
            "json",
        ]
    diagnostics = (
        "/output/engine.log"
        if job["profile"].get("id") == "osv-offline-lockfiles-v2"
        else "/dev/null"
    )
    wrapper = (
        f' "$@" > /output/report.json 2>{diagnostics}; code=$?; '
        'printf \'{"exit_code":%s}\' "$code" > /output/exit-code.tmp; '
        "mv /output/exit-code.tmp /output/exit-code.json; sleep 1000"
    )
    return base + [
        "--entrypoint=/bin/sh",
        job["profile"]["image"],
        "-c",
        wrapper,
        "collector",
        *args,
    ]


OSV_PROGRESS = re.compile(
    rb"(?:Starting filesystem walk for root: /|Scanned /input/.+ file and found [0-9]+ packages?|"
    rb"End status: [0-9]+ dirs visited, .+ wall time|Loaded [A-Za-z0-9.]+ local db from /db/osv-scanner/[^/]+/all.zip)"
)


def collect(job, raw, exit_code, diagnostics=b"", *, selected=None, go_resolution=None):
    if len(raw) > 20 * 1024 * 1024:
        raise ValueError("report_too_large")
    scanner, profile = job["scanner"], job["profile"]
    from .source_full import PROFILE_IDS, engine_path
    from .source_full import collect as collect_full

    empty_paths, nonempty_paths = set(), set()
    no_packages = b"No package sources found, --help for usage information."
    if scanner == "osv" and profile.get("id") == PROFILE_IDS[scanner]:
        for line in diagnostics.splitlines():
            match = re.fullmatch(rb"Scanned (/input/.+) file and found ([0-9]+) packages?", line)
            if match:
                paths = empty_paths if match[2] == b"0" else nonempty_paths
                paths.add(engine_path(match[1].decode("utf-8"), scanner))
    if exit_code == 128:
        if (
            not empty_paths
            or nonempty_paths
            or raw.strip()
            or no_packages not in diagnostics.splitlines()
            or any(
                line and line != no_packages and not OSV_PROGRESS.fullmatch(line)
                for line in diagnostics.splitlines()
            )
        ):
            raise ValueError("unverified_empty_inventory")
        # Preserve the real exit code in the attempt. An explicit zero-package
        # result for each input is evidence; an absent report alone is not.
        output, normalized_exit = {}, 0
    else:
        output, normalized_exit = json.loads(raw), exit_code

    if profile.get("id") == PROFILE_IDS[scanner]:
        rows, checked = collect_full(scanner, output, profile["scanner_version"], normalized_exit)
        if scanner == "osv":
            from .osv.coverage import verified_paths

            checked = verified_paths(output, checked, empty_paths, selected, go_resolution or {})
            if empty_paths & nonempty_paths:
                checked = []
        if scanner == "osv" and any(
            line and not OSV_PROGRESS.fullmatch(line) and not (exit_code == 128 and line == no_packages)
            for line in diagnostics.splitlines()
        ):
            # The native scanner can exit successfully after skipping invalid database records.
            checked = []
        from .source_full import advisory_details

        advisories = advisory_details(output) if scanner == "osv" else None
        return report(scanner, profile, rows, checked_files=checked, advisories=advisories)
    rows = rows_from_engine(scanner, output, profile["scanner_version"], exit_code)
    checked = None
    if scanner == "checkov" and profile.get("parser_version") == "checkov-ci-v1":
        paths = set()
        documents = output if isinstance(output, list) else [output]
        for document in documents:
            results = document["results"]
            summary = document["summary"]
            if summary["skipped"] or results["skipped_checks"]:
                break
            if summary["passed"] != len(results["passed_checks"]):
                raise ValueError("checkov_scan_incomplete")
            for check in results["passed_checks"] + results["failed_checks"]:
                path = check["file_abs_path"]
                if not path.startswith("/input/"):
                    raise ValueError("unknown_check_file")
                paths.add(path[7:])
        else:
            checked = sorted(paths)
        if checked is None:
            checked = []
    return report(scanner, profile, rows, checked_files=checked)
