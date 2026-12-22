"""Allowlisted offline inputs and evidence contracts for built-in IaC and OSV policies."""

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path, PurePosixPath

from .source_checks import ADVISORY, LEVELS, PIN, pins

LOCKFILES = {
    "PyPI": {
        "requirements.txt",
        "Pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
        "pylock.toml",
    },
    "npm": {"pnpm-lock.yaml", "package-lock.json", "yarn.lock", "bun.lock"},
    "crates.io": {"Cargo.lock"},
    "RubyGems": {"Gemfile.lock", "gems.locked"},
    "Go": {"go.mod"},
    "Maven": {"pom.xml", "gradle.lockfile", "buildscript-gradle.lockfile"},
    "Packagist": {"composer.lock"},
    "NuGet": {"packages.config", "packages.lock.json"},
    "Hex": {"mix.lock"},
}
FRAMEWORKS = {
    "ansible",
    "argo_workflows",
    "arm",
    "azure_pipelines",
    "bicep",
    "bitbucket_pipelines",
    "circleci_pipelines",
    "cloudformation",
    "dockerfile",
    "github_actions",
    "gitlab_ci",
    "kubernetes",
    "openapi",
    "serverless",
    "terraform",
    "terraform_json",
    "terraform_plan",
}
PROFILE_IDS = {"osv": "osv-offline-lockfiles-v2", "checkov": "checkov-builtin-iac-v2"}


@lru_cache(maxsize=1)
def builtin_checks():
    """Approved Checkov IDs and titles for the bundled profile, including Devard rules."""
    from .checkov.policies import catalog

    checks = json.loads((Path(__file__).parent / "checkov/builtin-policies.json").read_text())
    _, local = catalog()
    if checks.keys() & local.keys():
        raise ValueError("duplicate_checkov_policy")
    return checks | {rule: metadata["name"] for rule, metadata in local.items()}


def bundle_digest(digests):
    return hashlib.sha256(
        json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def ecosystem(path):
    filename = PurePosixPath(path).name
    if filename.endswith(".deps.json"):
        return "NuGet"
    if path.endswith("gradle/verification-metadata.xml"):
        return "Maven"
    return next((name for name, files in LOCKFILES.items() if filename in files), None)


def eligible(scanner, path):
    filename = PurePosixPath(path)
    if filename.is_absolute() or ".." in filename.parts or not path:
        return False
    if scanner == "osv":
        return bool(ecosystem(path))
    if filename.name.startswith((".checkov", "osv-scanner.")) or ecosystem(path):
        return False
    return (
        filename.name == "Dockerfile"
        or filename.name.startswith("Dockerfile.")
        or filename.suffix.lower()
        in {".dockerfile", ".tf", ".bicep", ".json", ".yaml", ".yml", ".template"}
    )


def named_iac(path):
    file = PurePosixPath(path.lower())
    return (
        file.suffix in {".bicep", ".tf", ".dockerfile", ".template"}
        or file.name.startswith("dockerfile")
        or file.name.endswith((".tf.json", ".template.json"))
        or any(
            part
            in {
                "terraform",
                "k8s",
                "kubernetes",
                "manifests",
                "cloudformation",
                "ansible",
                "playbooks",
            }
            for part in file.parts
        )
        or path.startswith((".github/workflows/", ".circleci/"))
        or file.stem
        in {
            "openapi",
            "swagger",
            "serverless",
            ".gitlab-ci",
            "azure-pipelines",
            "bitbucket-pipelines",
            "azuredeploy",
        }
    )


IAC_MARKERS = re.compile(
    rb'(?:^|[,{\s])["\']?(?:apiVersion|AWSTemplateFormatVersion|Resources|openapi|swagger|'
    rb'terraform_version|planned_values|resource_changes|hosts|tasks|jobs|services|stages)["\']?\s*:'
    rb"|schema\.management\.azure\.com",
    re.M,
)


def structured_iac(path, prefix):
    return eligible("checkov", path) and bool(IAC_MARKERS.search(prefix))


def engine_path(absolute, scanner):
    if not absolute.startswith("/input/") or not eligible(scanner, absolute[7:]):
        raise ValueError("unexpected_scanner_path")
    return absolute[7:]


def collect(scanner, output, version, exit_code):
    if exit_code not in (0, 1):
        raise ValueError("engine_failed")
    rows, checked = [], set()
    if scanner == "osv":
        advisories = {}
        unresolved = set()
        for result in output.get("results") or []:
            path = engine_path(result["source"]["path"], scanner)
            for entry in result["packages"]:
                pkg = entry["package"]
                if pkg.get("ecosystem") != ecosystem(path):
                    raise ValueError("unexpected_ecosystem")
                if not pkg.get("version"):
                    unresolved.add(path)
                    continue
                checked.add(path)
                for advisory in entry.get("vulnerabilities") or []:
                    aliases = sorted(
                        a
                        for a in advisory.get("aliases", [])
                        if re.fullmatch(r"CVE-\d{4}-\d{4,}", a)
                    )
                    key = (
                        path,
                        aliases[0] if aliases else advisory["id"],
                        pkg["name"],
                        pkg["version"],
                    )
                    from .severity import osv_label

                    severity = osv_label(advisory)
                    advisories[key] = max(
                        advisories.get(key, "unknown"),
                        severity if severity in LEVELS else "unknown",
                        key=LEVELS.index,
                    )
        checked -= unresolved
        rows = [[*key, value] for key, value in sorted(advisories.items())]
    else:
        skipped = set()
        for doc in output if isinstance(output, list) else [output]:
            summary, results = doc["summary"], doc["results"]
            if (
                doc["check_type"] not in FRAMEWORKS
                or summary["checkov_version"] != version
                or summary["parsing_errors"]
            ):
                raise ValueError("checkov_scan_incomplete")
            for category in ("passed", "skipped", "failed"):
                checks = results[category + "_checks"]
                if summary[category] != len(checks):
                    raise ValueError("incomplete_check_list")
                for check in checks:
                    path = engine_path(check["file_abs_path"], scanner)
                    if category == "skipped":
                        skipped.add(path)
                    else:
                        checked.add(path)
                    if category == "failed":
                        severity = str(check.get("severity")).lower()
                        # Resource addresses can contain user-controlled names or values.
                        address = hashlib.sha256(
                            str(check.get("resource", "")).encode()
                        ).hexdigest()
                        positions = check.get("file_line_range")
                        if not positions or positions == [0, 0]:
                            positions = [None, None]
                        rows.append(
                            [
                                path,
                                check["check_id"],
                                builtin_checks()[check["check_id"]],
                                address,
                                *positions,
                                severity if severity in LEVELS else "unknown",
                            ]
                        )
        checked -= skipped
    if bool(rows) != bool(exit_code):
        raise ValueError("engine_exit_report_mismatch")
    return rows, sorted(checked)


def npm_versions(content, *, dependencies_only=False):
    lock = json.loads(content)
    versions = set()
    for path, item in lock.get("packages", {}).items():
        # The npm v2/v3 root and linked local workspaces are not registry dependencies.
        if dependencies_only and ("node_modules/" not in path or item.get("link") is True):
            continue
        name = item.get("name") or path.rsplit("node_modules/", 1)[-1]
        if name and (item.get("version") or dependencies_only):
            versions.add((name, item.get("version")))
    if dependencies_only and lock.get("packages"):
        return versions  # v2 also contains a legacy view, sometimes using alias versions.
    pending = [lock.get("dependencies", {})]
    while pending:
        for name, item in pending.pop().items():
            if item.get("version") or dependencies_only:
                versions.add((name, item.get("version")))
            if item.get("dependencies"):
                pending.append(item["dependencies"])
    return versions


def parse(data, scanner, sources, profile):
    if (
        set(data)
        != {"rows", "scanner", "version", "database", "checked_files"}
        | ({"advisories"} if scanner == "osv" and "advisories" in data else set())
        | ({"go_resolution", "go_resolution_failures"} if scanner == "osv" and "go_resolution" in data else set())
        or data["scanner"] != scanner
        or data["version"] != profile["scanner_version"]
        or data["database"] != profile.get("database_sha256")
        or not isinstance(data["rows"], list)
        or len(data["rows"]) > 10000
        or not isinstance(data["checked_files"], list)
        or not set(data["checked_files"]) <= set(sources)
    ):
        raise ValueError("invalid_report")
    extra_advisories = validated_advisories(data) if scanner == "osv" else {}
    from .go_resolution import validate as validate_go

    go_packages = validate_go(data.get("go_resolution", {}), sources, profile)
    failures = data.get("go_resolution_failures", {})
    if not isinstance(failures, dict) or any(path not in sources or not isinstance(code, str)
                                          or len(code) > 200 for path, code in failures.items()):
        raise ValueError("invalid_go_resolution_failures")
    if go_packages.keys() & failures.keys():
        raise ValueError("conflicting_go_resolution")
    observed = []
    contents = {
        path: content.decode(
            "utf-16" if content.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        )
        for path, content in sources.items()
    }
    package_locks = {
        path: npm_versions(content)
        for path, content in contents.items()
        if scanner == "osv" and PurePosixPath(path).name == "package-lock.json"
    }
    for row in data["rows"]:
        path, rule = row[:2]
        if path not in sources or not eligible(scanner, path):
            raise ValueError("invalid_path")
        start = end = None
        if scanner == "osv":
            _, _, name, version, severity = row
            if (
                not ADVISORY.fullmatch(rule)
                or not re.fullmatch(r"[@\w][\w.@/:+~-]{0,255}", name, re.ASCII)
                or not re.fullmatch(r"[\w][\w.:+~!-]{0,199}", version, re.ASCII)
            ):
                raise ValueError("invalid_package")
            if path in package_locks and (name, version) not in package_locks[path]:
                raise ValueError("package_missing_from_snapshot")
            if path in go_packages and (name, version.removeprefix("v")) not in go_packages[path]:
                raise ValueError("package_missing_from_go_resolution")
            eco = ecosystem(path)
            identity = [eco, name, version]
            if PurePosixPath(path).name == "requirements.txt":
                key = (re.sub("[-_.]+", "-", name).lower(), version)
                start = end = pins(sources[path])[key][0]
                identity = list(key)
            title = f"{rule} in {name} {version}"
            metadata = {
                "ecosystem": eco,
                "package_name": name,
                "package_version": version,
                "vulnerability_id": rule,
                "advisory": "https://osv.dev/vulnerability/" + rule,
                **extra_advisories.get((path, rule, name, version), {}),
            }
        else:
            _, _, title, address, start, end, severity = row
            if (
                not re.fullmatch(r"CKV2?_[A-Z0-9_]+_\d+", rule)
                or not re.fullmatch(r"[a-f0-9]{64}", address)
                or rule not in builtin_checks()
                or title != builtin_checks()[rule]
            ):
                raise ValueError("invalid_check")
            identity = [address]
            if start is not None or end is not None:
                lines = contents[path].splitlines()
                if (
                    type(start) is not int
                    or type(end) is not int
                    or not 1 <= start <= end <= len(lines)
                ):
                    raise ValueError("invalid_lines")
                identity.append(lines[start - 1])
                if (
                    rule in {"CKV_DOCKER_2", "CKV_DOCKER_3", "CKV_DOCKER_7"}
                    and PurePosixPath(path).name == "Dockerfile"
                ):
                    identity = [lines[start - 1]]  # Retain fingerprints from the original profile.
                if rule in {"CKV_AWS_16", "CKV_AWS_17"}:
                    block = re.match(
                        r'\s*resource\s+"aws_db_instance"\s+"([\w-]+)"', lines[start - 1]
                    )
                    if block:
                        resource = "aws_db_instance." + block[1]
                        if hashlib.sha256(resource.encode()).hexdigest() == address:
                            identity = [resource, lines[start - 1]]
            metadata = {"resource_sha256": address}
            if rule.startswith("CKV2_DEVARD_"):
                from .checkov.policies import catalog

                digest, local = catalog()
                if (
                    profile.get("rules_sha256") != digest
                    or severity != local[rule]["severity"].lower()
                ):
                    raise ValueError("invalid_checkov_policy_evidence")
                metadata["severity_source"] = "Devard Checkov policy"
        if severity not in LEVELS:
            raise ValueError("invalid_severity")
        if path in go_packages:
            resolution = data["go_resolution"][path]
            metadata["analysis_scope"] = "resolved-dependency-inventory"
            metadata["dependency_resolution"] = {
                **{k: resolution[k] for k in ("source_sha256", "image", "go_version")},
                "module_count": len(resolution["modules"]),
            }
        if path in failures:
            metadata["coverage_reason"] = failures[path]
        original_severity = severity
        if scanner == "osv":
            from .severity import cvss_rating

            computed = []
            for score in metadata.get("cvss", []):
                rating = cvss_rating(score["version"], score["vector"])
                if rating:
                    score["base_score"] = rating[0]
                    computed.append(rating[1])
            if computed:
                severity = max([severity, *computed], key=LEVELS.index)
                metadata["severity_source"] = "OSV CVSS vector"
        elif severity == "unknown" and rule in profile.get("severity_policy", {}).get("rules", {}):
            severity = profile["severity_policy"]["rules"][rule]
            if severity not in LEVELS or severity == "unknown":
                raise ValueError("invalid_severity_policy")
            metadata["severity_source"] = "ASOC policy " + profile["severity_policy"]["version"]
            metadata["severity_original"] = original_severity
        observed.append(
            {
                "result_index": len(observed),
                "rule_id": rule,
                "path": path,
                "start_line": start,
                "end_line": end,
                "title": title[:200],
                "context_sha256": hashlib.sha256(json.dumps(identity).encode()).hexdigest(),
                "severity": severity,
                "original_severity": original_severity,
                "snippet": "",
                "metadata": {**metadata, "verification": "scanner-claimed"},
            }
        )
    if not sources:
        return observed, "unsupported"
    complete = set(data["checked_files"]) == set(sources)
    for path, content in contents.items():
        if scanner == "osv" and PurePosixPath(path).name == "requirements.txt":
            lines = [line.partition("#")[0].strip() for line in content.splitlines()]
            complete &= all(PIN.fullmatch(line) for line in lines if line)
        if scanner == "osv" and PurePosixPath(path).name in {"go.mod", "pom.xml"} and path not in go_packages:
            complete = False  # Offline resolution cannot guarantee the full transitive graph.
    # Coverage describes inspected inputs. Delivery authority is evaluated separately
    # from the run's preliminary/full scope by the Security Gate.
    return observed, "complete" if complete else "partial"


def advisory_details(output):
    """Preserve public advisory fields while excluding native source and request data."""
    details = []
    for result in output.get("results") or []:
        path = engine_path(result["source"]["path"], "osv")
        for entry in result["packages"]:
            package = entry["package"]
            if not package.get("version"):
                continue
            for advisory in entry.get("vulnerabilities") or []:
                aliases = sorted(
                    a
                    for a in advisory.get("aliases", [])
                    if isinstance(a, str) and ADVISORY.fullmatch(a)
                )
                canonical = next((a for a in aliases if a.startswith("CVE-")), advisory["id"])
                fixed = set()
                for affected in advisory.get("affected", []):
                    affected_package = affected.get("package", {})
                    if affected_package.get("name") != package.get("name") or affected_package.get(
                        "ecosystem"
                    ) != package.get("ecosystem"):
                        continue
                    for affected_range in affected.get("ranges", []):
                        for event in affected_range.get("events", []):
                            if isinstance(event.get("fixed"), str):
                                fixed.add(event["fixed"][:200])
                details.append(
                    {
                        "path": path,
                        "rule": canonical,
                        "package_name": package.get("name"),
                        "package_version": package.get("version"),
                        "aliases": aliases[:100],
                        "fixed_versions": sorted(fixed)[:100],
                        "summary": str(advisory.get("summary", ""))[:2000],
                        "description": str(advisory.get("details", ""))[:8000],
                        "cvss": [
                            {
                                "version": str(s.get("type", ""))[:40],
                                "vector": str(s.get("score", ""))[:2000],
                                "base_score": None,
                                "source": "OSV",
                            }
                            for s in advisory.get("severity", [])[:10]
                        ],
                    }
                )
    return details[:10000]


def validated_advisories(data):
    rows = data.get("advisories", [])
    if not isinstance(rows, list) or len(rows) > 10000:
        raise ValueError("invalid_advisories")
    valid_keys = {(row[0], row[1], row[2], row[3]) for row in data["rows"]}
    result = {}
    fields = {
        "path",
        "rule",
        "package_name",
        "package_version",
        "aliases",
        "fixed_versions",
        "summary",
        "description",
        "cvss",
    }
    for item in rows:
        if not isinstance(item, dict) or set(item) != fields:
            raise ValueError("invalid_advisory")
        key = tuple(item[k] for k in ["path", "rule", "package_name", "package_version"])
        if (
            key not in valid_keys
            or not isinstance(item["summary"], str)
            or len(item["summary"]) > 2000
            or not isinstance(item["description"], str)
            or len(item["description"]) > 8000
        ):
            raise ValueError("unbound_advisory")
        for field in ["aliases", "fixed_versions"]:
            if (
                not isinstance(item[field], list)
                or len(item[field]) > 100
                or any(not isinstance(v, str) or len(v) > 200 for v in item[field])
            ):
                raise ValueError("invalid_advisory_versions")
        if not isinstance(item["cvss"], list) or len(item["cvss"]) > 10:
            raise ValueError("invalid_advisory_cvss")
        for score in item["cvss"]:
            if (
                set(score) != {"version", "vector", "base_score", "source"}
                or score["base_score"] is not None
                or any(
                    not isinstance(score[k], str) or len(score[k]) > 2000
                    for k in ["version", "vector", "source"]
                )
            ):
                raise ValueError("invalid_advisory_cvss")
        result[key] = {
            k: item[k] for k in ["aliases", "fixed_versions", "summary", "description", "cvss"]
        }
    return result
