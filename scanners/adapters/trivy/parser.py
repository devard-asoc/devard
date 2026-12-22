"""Strict Trivy SBOM envelope normalization against accepted CycloneDX identity."""

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

PARSER_VERSION = "trivy-sbom-json-v2"
MAX_REPORT = 20 * 1024 * 1024
SEVERITIES = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "unknown",
}


def _maven_name(component, reported):
    # Syft records artifactId. Trivy can render groupId:artifactId for the
    # very same BOMRef and PURL. Derive both parts from the accepted SBOM.
    match = re.fullmatch(
        r"pkg:maven/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:@[^/?#]+)?(?:[?#].*)?",
        component["purl"] or "",
    )
    return bool(match and component["name"] == match[2] and reported == f"{match[1]}:{match[2]}")


def _unversioned(component):
    # The inventory can contain a literal UNKNOWN placeholder. Only a package
    # row may omit this version. It can never substantiate complete coverage.
    return component["version"] == "UNKNOWN" and bool(
        re.fullmatch(r"pkg:(?:maven|npm)/[^@?#]+(?:[?#].*)?", component["purl"] or "")
    )


def parse(report, components, profile, input_sha256):
    try:
        if len(report) > MAX_REPORT or not re.fullmatch(r"[a-f0-9]{64}", input_sha256):
            raise ValueError()
        envelope = json.loads(report)
        database = envelope["database"]
        built = datetime.fromisoformat(database["built_at"].replace("Z", "+00:00"))
        if (
            envelope["schema"] != "appsec-trivy-sbom-v1"
            or envelope["scanner"] != {"name": "trivy", "version": profile["scanner_version"]}
            or envelope["input_sbom_sha256"] != input_sha256
            or database
            != {
                "sha256": profile["database_sha256"],
                "built_at": profile["database_built_at"],
                "schema": profile["database_schema"],
                "source": profile["database_source"],
            }
            or not re.fullmatch(r"[a-f0-9]{64}", database["sha256"])
            or database["schema"] != "2"
            or built.tzinfo is None
            or not timedelta(minutes=-5)
            <= datetime.now(timezone.utc) - built
            <= timedelta(hours=72)
        ):
            raise ValueError()
        doc = envelope["report"]
        if (
            type(doc["SchemaVersion"]) is not int
            or doc["SchemaVersion"] != 2
            or doc["ArtifactType"] != "cyclonedx"
        ):
            raise ValueError()
        results = doc.get("Results", [])
        if (
            not isinstance(results, list)
            or len(results) > 10000
            or not isinstance(components, list)
            or len(components) > 100000
        ):
            raise ValueError()
        by_ref = {c["ref"]: c for c in components}
        if len(by_ref) != len(components):
            raise ValueError()
        seen = set()
        parsed = []

        normalize = profile.get("parser_version", PARSER_VERSION) == PARSER_VERSION
        missing = object()
        unresolved = set()

        def bound(identifier, name, version):
            component = by_ref.get(identifier.get("BOMRef"))
            if not component or identifier.get("PURL") != component["purl"]:
                raise ValueError()
            if name != component["name"] and not (normalize and _maven_name(component, name)):
                raise ValueError()
            if (
                normalize
                and (version is missing or version == "UNKNOWN")
                and _unversioned(component)
            ):
                unresolved.add(component["ref"])
            elif version != component["version"]:
                raise ValueError()
            return component

        for section in results:
            packages = section.get("Packages", [])
            vulns = section.get("Vulnerabilities", [])
            if (
                not isinstance(packages, list)
                or not isinstance(vulns, list)
                or len(packages) > 100000
                or len(vulns) > 100000
            ):
                raise ValueError()
            for package in packages:
                component = bound(
                    package["Identifier"], package["Name"], package.get("Version", missing)
                )
                seen.add(component["ref"])
            for vuln in vulns:
                component = bound(vuln["PkgIdentifier"], vuln["PkgName"], vuln["InstalledVersion"])
                if (
                    component["ref"] not in seen
                    or component["ref"] in unresolved
                    or vuln["Severity"] not in SEVERITIES
                ):
                    raise ValueError()
                vendor_ids = vuln.get("VendorIDs") or []
                if not isinstance(vendor_ids, list):
                    raise ValueError()
                aliases = {vuln["VulnerabilityID"], *vendor_ids}
                if any(not isinstance(a, str) or not 1 <= len(a) <= 200 for a in aliases):
                    raise ValueError()
                cves = sorted(a for a in aliases if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", a))
                canonical = cves[0] if cves else vuln["VulnerabilityID"]
                fixed = vuln.get("FixedVersion", "")
                if not isinstance(fixed, str) or len(fixed) > 2000:
                    raise ValueError()
                fixed_versions = sorted({v.strip() for v in fixed.split(",") if v.strip()})
                cwes = vuln.get("CweIDs") or []
                if not isinstance(cwes, list) or any(
                    not isinstance(v, str) or not re.fullmatch(r"CWE-[0-9]{1,7}", v) for v in cwes
                ):
                    raise ValueError()
                advisory = vuln.get("PrimaryURL", "")
                url = urlsplit(advisory)
                if (
                    not isinstance(advisory, str)
                    or len(advisory) > 4096
                    or (
                        advisory
                        and (
                            url.scheme != "https"
                            or not url.hostname
                            or url.username
                            or url.password
                        )
                    )
                ):
                    raise ValueError()
                cvss = []
                for source, metrics in (vuln.get("CVSS") or {}).items():
                    if (
                        not isinstance(source, str)
                        or len(source) > 100
                        or not isinstance(metrics, dict)
                    ):
                        raise ValueError()
                    for prefix, version in [("V2", "2"), ("V3", "3"), ("V40", "4")]:
                        score = metrics.get(prefix + "Score")
                        vector = metrics.get(prefix + "Vector")
                        if score is None and vector is None:
                            continue
                        if score is not None and (
                            type(score) not in (int, float) or not 0 <= score <= 10
                        ):
                            raise ValueError()
                        if vector is not None and (
                            not isinstance(vector, str) or len(vector) > 2048
                        ):
                            raise ValueError()
                        cvss.append(
                            {
                                "version": version,
                                "vector": vector,
                                "base_score": score,
                                "source": source,
                            }
                        )
                context = hashlib.sha256(
                    json.dumps(
                        [component["ref"], component["purl"], component["version"]],
                        separators=(",", ":"),
                    ).encode()
                ).hexdigest()
                parsed.append(
                    {
                        "result_index": len(parsed),
                        "rule_id": canonical,
                        "path": component["purl"] or "component:" + component["ref"],
                        "start_line": None,
                        "end_line": None,
                        "context_sha256": context,
                        "snippet": "",
                        "title": f"{canonical} in {component['name']} {component['version']}"[:200],
                        "severity": SEVERITIES[vuln["Severity"]],
                        "original_severity": vuln["Severity"],
                        "metadata": {
                            "component_ref": component["ref"],
                            "package_name": component["name"],
                            "package_version": component["version"],
                            "purl": component["purl"],
                            "vulnerability_id": vuln["VulnerabilityID"],
                            "aliases": sorted(aliases),
                            "fixed_versions": fixed_versions,
                            "advisory": advisory,
                            "dependency_type": "unknown",
                            "verification": "scanner-claimed",
                            "cwes": sorted(set(cwes)),
                            "affected_ranges": [],
                            "cvss": cvss,
                        },
                    }
                )
                if len(parsed) > 100000:
                    raise ValueError()
        coverage = "complete" if not unresolved and set(by_ref) == seen else "partial"
        if not by_ref:
            coverage = "unsupported"
        return parsed, coverage
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        raise ValueError("invalid_trivy_report_or_database") from None
