import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from scanners.adapters.trivy import parser, runtime


def fixture():
    built = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    profile = {
        "scanner_version": "0.76.2",
        "database_sha256": "a" * 64,
        "database_built_at": built,
        "database_schema": "2",
        "database_source": "ghcr.io/aquasecurity/trivy-db@sha256:" + "b" * 64,
    }
    component = {
        "ref": "pkg:npm/lodash@4.17.20?package-id=one",
        "purl": "pkg:npm/lodash@4.17.20",
        "name": "lodash",
        "version": "4.17.20",
    }
    identifier = {"BOMRef": component["ref"], "PURL": component["purl"]}
    doc = {
        "SchemaVersion": 2,
        "ArtifactType": "cyclonedx",
        "Results": [
            {
                "Packages": [{"Identifier": identifier, "Name": "lodash", "Version": "4.17.20"}],
                "Vulnerabilities": [
                    {
                        "PkgIdentifier": identifier,
                        "PkgName": "lodash",
                        "InstalledVersion": "4.17.20",
                        "VulnerabilityID": "GHSA-test",
                        "VendorIDs": ["CVE-2021-23337"],
                        "Severity": "HIGH",
                        "FixedVersion": "4.17.21",
                        "PrimaryURL": "https://advisory.example/CVE-2021-23337",
                        "CweIDs": ["CWE-78"],
                        "CVSS": {"nvd": {"V3Score": 7.2, "V3Vector": "CVSS:3.1/AV:N"}},
                    }
                ],
            }
        ],
    }
    sbom = b"accepted-sbom-bytes"
    sha = hashlib.sha256(sbom).hexdigest()
    return profile, [component], doc, sbom, sha


def test_actual_style_bomref_mapping_and_aliases_do_not_invent_source_lines():
    profile, components, doc, sbom, sha = fixture()
    rows, coverage = parser.parse(
        runtime.envelope(json.dumps(doc).encode(), sbom, profile), components, profile, sha
    )
    assert coverage == "complete" and rows[0]["rule_id"] == "CVE-2021-23337"
    assert rows[0]["metadata"]["component_ref"] == components[0]["ref"]
    assert rows[0]["metadata"]["fixed_versions"] == ["4.17.21"]
    assert rows[0]["metadata"]["cvss"][0]["base_score"] == 7.2
    assert rows[0]["start_line"] is None and rows[0]["snippet"] == ""


@pytest.mark.parametrize(
    "case",
    [
        "old_db",
        "changed_db",
        "wrong_sbom",
        "wrong_ref",
        "wrong_purl",
        "wrong_version",
        "wrong_severity",
        "bad_advisory",
        "unknown_schema",
    ],
)
def test_untrusted_report_or_stale_db_never_becomes_clean(case):
    profile, components, doc, sbom, sha = fixture()
    envelope = json.loads(runtime.envelope(json.dumps(doc).encode(), sbom, profile))
    if case == "old_db":
        profile["database_built_at"] = envelope["database"]["built_at"] = (
            datetime.now(timezone.utc) - timedelta(days=4)
        ).isoformat()
    elif case == "changed_db":
        envelope["database"]["sha256"] = "c" * 64
    elif case == "wrong_sbom":
        envelope["input_sbom_sha256"] = "c" * 64
    elif case == "wrong_ref":
        envelope["report"]["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"]["BOMRef"] = (
            "foreign"
        )
    elif case == "wrong_purl":
        envelope["report"]["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"]["PURL"] = (
            "pkg:npm/other@1"
        )
    elif case == "wrong_version":
        envelope["report"]["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "1"
    elif case == "wrong_severity":
        envelope["report"]["Results"][0]["Vulnerabilities"][0]["Severity"] = "invented"
    elif case == "bad_advisory":
        envelope["report"]["Results"][0]["Vulnerabilities"][0]["PrimaryURL"] = "javascript:alert(1)"
    elif case == "unknown_schema":
        envelope["report"]["SchemaVersion"] = 99
    with pytest.raises(ValueError, match="invalid_trivy"):
        parser.parse(json.dumps(envelope).encode(), components, profile, sha)


def test_missing_input_component_is_partial_not_complete():
    profile, components, doc, sbom, sha = fixture()
    components.append(
        {"ref": "second", "purl": "pkg:npm/second@1", "name": "second", "version": "1"}
    )
    assert (
        parser.parse(
            runtime.envelope(json.dumps(doc).encode(), sbom, profile), components, profile, sha
        )[1]
        == "partial"
    )


def maven_fixture():
    profile, components, doc, sbom, sha = fixture()
    component = components[0]
    component.update(
        name="example", ref="bom-one", purl="pkg:maven/org.example/example@1.0", version="1.0"
    )
    section = doc["Results"][0]
    identifier = {"BOMRef": "bom-one", "PURL": component["purl"]}
    section["Packages"][0].update(Identifier=identifier, Name="org.example:example", Version="1.0")
    section["Vulnerabilities"][0].update(
        PkgIdentifier=identifier, PkgName="org.example:example", InstalledVersion="1.0"
    )
    return profile, components, doc, sbom, sha


@pytest.mark.parametrize("kind", ["maven/org.example", "npm"])
def test_maven_names_and_missing_placeholder_keep_partial_coverage(kind):
    profile, components, doc, sbom, sha = maven_fixture()
    rows, coverage = parser.parse(
        runtime.envelope(json.dumps(doc).encode(), sbom, profile), components, profile, sha
    )
    assert coverage == "complete" and rows[0]["metadata"]["package_name"] == "example"
    second = {"name": "other", "ref": "bom-two", "version": "UNKNOWN", "purl": f"pkg:{kind}/other"}
    components.append(second)
    doc["Results"][0]["Packages"].append(
        {
            "Identifier": {"BOMRef": "bom-two", "PURL": second["purl"]},
            "Name": "other" if kind == "npm" else "org.example:other",
        }
    )
    parsed, coverage = parser.parse(
        runtime.envelope(json.dumps(doc).encode(), sbom, profile), components, profile, sha
    )
    assert coverage == "partial" and parsed == rows


@pytest.mark.parametrize(
    "case",
    ["group", "artifact", "name", "ref", "purl", "null", "known", "versioned", "vuln", "legacy"],
)
def test_maven_aliases_do_not_erase_identity_or_version_checks(case):
    profile, components, doc, sbom, sha = maven_fixture()
    section = doc["Results"][0]
    package = section["Packages"][0]
    if case == "group":
        package["Name"] = "org.different:example"
    elif case == "artifact":
        components[0]["name"] = "different"
    elif case == "name":
        section["Vulnerabilities"][0]["PkgName"] = "org.example:different"
    elif case == "ref":
        package["Identifier"]["BOMRef"] = "different"
    elif case == "purl":
        package["Identifier"]["PURL"] = "pkg:maven/org.different/example@1.0"
    elif case == "null":
        package["Version"] = None
    elif case == "legacy":
        profile["parser_version"] = "trivy-sbom-json-v1"
    else:
        del package["Version"]
        if case != "known":
            components[0]["version"] = "UNKNOWN"
        if case == "vuln":
            components[0]["purl"] = package["Identifier"]["PURL"] = "pkg:maven/org.example/example"
            section["Vulnerabilities"][0]["InstalledVersion"] = "UNKNOWN"
        else:
            section["Vulnerabilities"] = []
    with pytest.raises(ValueError, match="invalid_trivy"):
        parser.parse(
            runtime.envelope(json.dumps(doc).encode(), sbom, profile), components, profile, sha
        )


def test_runtime_uses_only_sbom_and_pinned_readonly_database():
    from services.runner.runtime import build_argv

    profile, _, _, _, _ = fixture()
    profile["image"] = "docker.io/aquasec/trivy@sha256:" + "d" * 64
    job = {
        "scanner": "trivy",
        "attempt_id": "test",
        "hard_deadline": (datetime.now(timezone.utc) + timedelta(seconds=100)).isoformat(),
        "profile": profile,
        "database_path": "/private/db",
        "archive_sha256": "e" * 64,
    }
    args = build_argv(job, Path("/private/work"), "owner")
    for arg in [
        "--network=none",
        "--pull=never",
        "--read-only",
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
        "--disable-telemetry",
        "--skip-version-check",
        "--skip-vex-repo-update",
        "--scanners=vuln",
        "--ignorefile=",
        "/input/sbom.json",
        "/private/db:/db:ro,Z",
    ]:
        assert arg in args
    assert "--privileged" not in args and "repo" not in args and "fs" not in args
