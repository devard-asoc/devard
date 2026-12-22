"""CodeQL participates in the same fenced jobs, evidence and gate as other static engines."""

import json
import os
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor, wait
from types import SimpleNamespace

from django.conf import settings
from django.db import transaction
from rest_framework.exceptions import AuthenticationFailed

from services.codeql import policies
from services.codeql.languages import languages_for, uncovered_languages
from services.codeql.runtime import IMAGE, scan

from . import execution, runner_identities, runner_pools
from .codeql_findings import rows
from .models import ScannerJob, ScanRun
from .services import Conflict


def all_private():
    return settings.CODEQL_CI_PROJECTS == {"all-private"}


def enabled(project_id, origin=None):
    if all_private():
        return bool(
            origin and origin.get("kind") == "gitlab" and origin.get("visibility") == "private"
        )
    return "*" in settings.CODEQL_CI_PROJECTS or str(project_id) in settings.CODEQL_CI_PROJECTS


def profile_for(manifest, build=None):
    from services.codeql.distribution import BUNDLES, tools_for
    architecture = os.environ.get("APPSEC_CODEQL_ARCHITECTURE", "arm64")
    tools_available = tools_for(architecture)
    languages = languages_for(manifest)
    tools = languages + (["kotlin"] if any(row["path"].endswith((".kt", ".kts")) for row in manifest) else [])
    return {
        "id": "codeql-multilang-security-and-quality",
        "languages": languages,
        "uncovered_languages": uncovered_languages(manifest),
        "scanner_version": "2.27.5",
        "rules_sha256": BUNDLES[architecture][1],
        "toolchains": {lang: tools_available[lang][2] for lang in tools if lang in tools_available},
        "image": IMAGE,
        "platform": "linux/" + architecture,
        "parser_version": policies.PARSER_VERSION,
        "devard_queries": policies.manifest(languages),
        **({"build": build} if build else {}),
    }


def enqueue(run, temporal):
    from .build_profiles import for_project
    if not enabled(run.project_id, run.snapshot.origin):
        raise ValueError("CodeQL CI is not configured for this project")
    return ScannerJob.objects.create(
        run=run,
        scanner="codeql",
        required=True,
        max_attempts=2,
        status="blocked" if temporal else "queued",
        profile=profile_for(run.snapshot.manifest, for_project(run.project_id, "codeql")),
    )


def parse_report(content, snapshot, profile=None):
    manifest = snapshot.manifest
    try:
        report = json.loads(content)
        runs = report["runs"]
        if not runs or report["version"] != "2.1.0":
            raise ValueError("CodeQL SARIF verification failed")
        if profile and profile.get("parser_version") in {"codeql-sarif-v2", policies.PARSER_VERSION}:
            expected = languages_for(manifest)
            actual = sorted(run["automationDetails"]["id"] for run in runs)
            if expected != profile["languages"] or actual != [lang + "/" for lang in expected]:
                raise ValueError("Incomplete CodeQL language coverage")
        elif len(runs) != 1 or "python" not in languages_for(manifest):
            raise ValueError("Invalid legacy CodeQL coverage")
        for run in runs:
            driver = run["tool"]["driver"]
            if (
                driver["name"] != "CodeQL"
                or driver["semanticVersion"] != "2.27.5"
                or not run["invocations"]
                or any(i["executionSuccessful"] is not True for i in run["invocations"])
                or not isinstance(run["results"], list)
            ):
                raise ValueError("CodeQL SARIF verification failed")
        if profile and profile.get("parser_version") == policies.PARSER_VERSION:
            policies.verify(runs, profile["devard_queries"])
        parsed = list(rows(report, manifest))
        paths = {r["path"] for r in parsed if r["path"] and r["start_line"]}
        if paths:
            sources = execution.sources_for(snapshot, paths.__contains__)
            lines = {
                path: data.decode("utf-8", "replace").splitlines() for path, data in sources.items()
            }
            for row in parsed:
                line = row["start_line"]
                source = lines.get(row["path"], [])
                if line and line <= len(source):
                    row["snippet"] = source[line - 1][:16000]
        return parsed
    except (AttributeError, TypeError, KeyError, IndexError) as error:
        raise ValueError("Invalid CodeQL SARIF") from error


def process_next(bundle, context, runner_token=None):
    if not settings.CODEQL_CI_PROJECTS:
        return False
    scope = (
        {"snapshot__origin__kind": "gitlab", "snapshot__origin__visibility": "private"}
        if all_private()
        else {"project_id__in": settings.CODEQL_CI_PROJECTS}
    )
    runner = None
    if runner_token:
        with transaction.atomic():
            runner = runner_identities.authenticate(runner_token, lock=True)
            if "codeql" not in runner.scanners:
                raise AuthenticationFailed("CodeQL capability required")
            runner_pools.touch(runner)
            if not runner_pools.available(runner):
                return False
            ids = runner_pools.worker_projects(runner)
            if "project_id__in" in scope:
                ids = [i for i in ids if str(i) in {str(p) for p in scope["project_id__in"]}]
            lease = execution.lease("registered:" + str(runner.id), ["codeql"], run_scope={**scope, "project_id__in": ids}, runner_identity=runner)
    else:
        # A pool-assigned project must not fall back to the old global worker.
        from .runner_models import RunnerPool
        excluded = set()
        for pool in RunnerPool.objects.filter(scanners__contains=["codeql"]):
            excluded.update(runner_pools.project_ids(pool))
        lease = execution.lease("codeql-ci", ["codeql"], run_scope=scope, exclude_project_ids=excluded)
    if not lease:
        return False
    run = ScanRun.objects.select_related("snapshot").get(id=lease["run_id"])
    attempt = lease["attempt_id"]
    outcome = {"outcome": "failed", "exit_code": None}

    def check_identity():
        if runner is not None:
            current = runner_identities.authenticate(runner_token, lock=True)
            if current.revision != runner.revision or not runner_pools.worker_permits(current, run.project_id):
                raise Conflict("Runner authorization changed")

    def heartbeat():
        with transaction.atomic():
            check_identity()
            execution.heartbeat(attempt, {"stage": "analyzing"})

    try:
        heartbeat()
        # Storage and subprocess work can block. Keep database mutations in this thread.
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                scan,
                SimpleNamespace(
                    snapshot=run.snapshot, id=uuid.UUID(attempt), profile=lease["profile"]
                ),
                bundle,
                context,
            )
            while not future.done():
                if not wait([future], timeout=15).done:
                    heartbeat()
            report = future.result()
        with transaction.atomic():
            check_identity()
            execution.store_report(attempt, json.dumps(report, separators=(",", ":")).encode())
        outcome = {"outcome": "completed", "exit_code": 0}
    except (Conflict, AuthenticationFailed):
        return True  # Cancellation or lease loss already fenced this result.
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        pass
    try:
        with transaction.atomic():
            check_identity()
            execution.finalize(attempt, outcome)
    except (Conflict, AuthenticationFailed):
        pass
    return True
