"""Grype report normalization, bound to the exact input SBOM and prepared database."""

import hashlib
import json
from datetime import datetime, timedelta, timezone

from ..inventory_checks import canonical_advisory, component_index, coverage

PARSER_VERSION = "grype-cyclonedx-v1"
SEVERITIES = {
    "Critical": "critical",
    "High": "high",
    "Medium": "medium",
    "Low": "low",
    "Negligible": "info",
    "Unknown": "unknown",
}


def parse(report, components, profile):
    try:
        if len(report) > 20 * 1024 * 1024:
            raise ValueError()
        doc = json.loads(report)
        descriptor = doc["descriptor"]
        db = descriptor["db"]["status"]
        if (
            descriptor["name"] != "grype"
            or descriptor["version"] != profile["scanner_version"]
            or db["valid"] is not True
            or db["schemaVersion"] != profile["database_schema"]
            or db["built"] != profile["database_built_at"]
            or db["from"] != profile["database_source"]
            or not timedelta(minutes=-5)
            <= datetime.now(timezone.utc)
            - datetime.fromisoformat(db["built"].replace("Z", "+00:00"))
            <= timedelta(hours=72)
            or not isinstance(doc["matches"], list)
            or len(doc["matches"]) > 100000
        ):
            raise ValueError()
        ignored = doc.get("ignoredMatches")
        if ignored is not None and not isinstance(ignored, list):
            raise ValueError()
        by_ref = component_index(components)
        parsed = []
        for index, match in enumerate(doc["matches"]):
            artifact, vuln = match["artifact"], match["vulnerability"]
            component = by_ref.get(artifact["id"])
            if (
                component is None
                or artifact["name"] != component["name"]
                or artifact["version"] != component["version"]
                or artifact["purl"] != component["purl"]
                or vuln["severity"] not in SEVERITIES
            ):
                raise ValueError()
            canonical, aliases = canonical_advisory(
                vuln["id"], (v["id"] for v in match.get("relatedVulnerabilities", []))
            )
            fixed = vuln.get("fix", {}).get("versions", [])
            if not isinstance(fixed, list) or any(
                not isinstance(v, str) or len(v) > 512 for v in fixed
            ):
                raise ValueError()
            context = hashlib.sha256(
                json.dumps(
                    [component["ref"], component["purl"], component["version"]],
                    separators=(",", ":"),
                ).encode()
            ).hexdigest()
            if (
                not isinstance(vuln.get("dataSource", ""), str)
                or len(vuln.get("dataSource", "")) > 4096
            ):
                raise ValueError()
            metadata = {
                "component_ref": component["ref"],
                "package_name": component["name"],
                "package_version": component["version"],
                "purl": component["purl"],
                "vulnerability_id": vuln["id"],
                "aliases": aliases,
                "fixed_versions": fixed,
                "advisory": vuln.get("dataSource", ""),
                "dependency_type": "unknown",
                "verification": "scanner-claimed",
                "cwes": sorted(
                    {
                        entry["cwe"]
                        for entry in vuln.get("cwes", [])
                        if isinstance(entry.get("cwe"), str)
                    }
                ),
                "affected_ranges": sorted(
                    {
                        entry["found"]["versionConstraint"]
                        for entry in match.get("matchDetails", [])
                        if isinstance(entry.get("found", {}).get("versionConstraint"), str)
                    }
                ),
            }
            cvss = []
            for entry in vuln.get("cvss", []):
                score = entry.get("metrics", {}).get("baseScore")
                if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
                    raise ValueError()
                if any(
                    entry.get(k) is not None
                    and (not isinstance(entry[k], str) or len(entry[k]) > 2048)
                    for k in ("version", "vector", "source")
                ):
                    raise ValueError()
                cvss.append(
                    {
                        "version": entry.get("version"),
                        "vector": entry.get("vector"),
                        "base_score": score,
                        "source": entry.get("source"),
                    }
                )
            metadata["cvss"] = cvss
            parsed.append(
                {
                    "result_index": index,
                    "rule_id": canonical,
                    "path": component["purl"] or "component:" + component["ref"],
                    "start_line": None,
                    "end_line": None,
                    "context_sha256": context,
                    "snippet": "",
                    "title": f"{canonical} in {component['name']} {component['version']}"[:200],
                    "severity": SEVERITIES[vuln["severity"]],
                    "original_severity": vuln["severity"],
                    "metadata": metadata,
                }
            )
        # Suppressed matches are not presented as verified findings. They also
        # cannot be used to establish a fully checked, clean inventory.
        return parsed, coverage(by_ref, incomplete=bool(ignored))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        raise ValueError("invalid_grype_report_or_database") from None
