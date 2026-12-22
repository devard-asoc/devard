"""Synthetic checks for binding scanner observations to dependency inputs."""

import json

import pytest

from scanners.adapters.grype import parser as grype
from scanners.adapters.source_checks import parse_report
from scanners.adapters.source_full import PROFILE_IDS
from scanners.adapters.source_runtime import collect
from scanners.adapters.syft import parser as syft
from scanners.adapters.trivy import parser as trivy
from scanners.adapters.trivy.runtime import envelope
from tests.unit.test_grype import fixture as grype_fixture
from tests.unit.test_syft import component, report
from tests.unit.test_trivy import fixture as trivy_fixture


@pytest.mark.parametrize(
    "version,purl,issue",
    [
        ("1.2.3", "pkg:npm/%40scope/demo@1.2.3?arch=arm64#subdir", None),
        ("1:2.3~rc1+1", "pkg:deb/debian/demo@1%3A2.3~rc1+1?arch=amd64", None),
        ("v1.2.3", "pkg:golang/example.org/demo@1.2.3", None),
        ("v1.2.3", "pkg:npm/demo@1.2.3", "inconsistent_package_version"),
        ("[1.0]", "pkg:maven/org.example/demo@1.0", None),
        ("[1.0]", "pkg:nuget/demo@1.0", None),
        ("[1.0]", "pkg:nuget/demo@2.0", "inconsistent_package_version"),
        ("1.2.3", "pkg:npm/demo@1.2.4", "inconsistent_package_version"),
        ("1.2.3", "pkg:npm/demo?version=1.2.3", "inconsistent_package_version"),
        ("1.x", "pkg:npm/demo@1.x", "unresolved_components"),
        ("~1.0", "pkg:npm/demo@~1.0", "unresolved_components"),
    ],
)
def test_syft_requires_consistent_versions_without_rewriting_evidence(version, purl, issue):
    package = component(name="demo", version=version, purl=purl)
    inventory = syft.parse(report([package]), [], "1.57.2")
    assert inventory["warnings"] == ([issue] if issue else [])
    assert inventory["coverage"] == ("partial" if issue else "complete")
    assert inventory["components"][0]["purl"] == purl
    assert inventory["components"][0]["version"] == version


def test_syft_workspace_lock_does_not_cover_a_sibling_package():
    manifest = [{"path": "apps/shop/package.json"}, {"path": "apps/other/package-lock.json"}]
    raw = report([component()])
    assert syft.parse(raw, manifest, "1.57.2")["warnings"] == ["npm_lockfile_missing"]
    manifest.append({"path": "pnpm-lock.yaml"})
    assert syft.parse(raw, manifest, "1.57.2")["coverage"] == "complete"


def test_grype_distinguishes_clean_unresolved_and_empty_inventories():
    profile, components, doc = grype_fixture()
    doc["matches"] = []
    raw = json.dumps(doc).encode()
    assert grype.parse(raw, [], profile) == ([], "unsupported")
    assert grype.parse(raw, components, profile) == ([], "complete")
    components[0]["version"] = "latest"
    assert grype.parse(raw, components, profile) == ([], "partial")
    with pytest.raises(ValueError, match="invalid_grype"):
        grype.parse(raw, components * 2, profile)


def test_grype_ignored_matches_and_invalid_cve_alias_do_not_mask_reported_id():
    profile, components, doc = grype_fixture()
    match = doc["matches"][0]
    match["relatedVulnerabilities"] = [{"id": "CVE-invalid"}]
    doc["ignoredMatches"] = [{"reason": "operator filter"}]
    rows, coverage = grype.parse(json.dumps(doc).encode(), components, profile)
    assert coverage == "partial"
    assert rows[0]["rule_id"] == match["vulnerability"]["id"]
    match["vulnerability"]["id"] = " "
    with pytest.raises(ValueError, match="invalid_grype"):
        grype.parse(json.dumps(doc).encode(), components, profile)


def test_trivy_cannot_borrow_package_evidence_from_another_result():
    profile, components, doc, sbom, sha = trivy_fixture()
    findings = doc["Results"][0].pop("Vulnerabilities")
    doc["Results"].append({"Vulnerabilities": findings})
    with pytest.raises(ValueError, match="invalid_trivy"):
        trivy.parse(envelope(json.dumps(doc).encode(), sbom, profile), components, profile, sha)


def test_trivy_modified_findings_preserve_observations_and_reduce_coverage():
    profile, components, doc, sbom, sha = trivy_fixture()
    doc["Results"][0]["ModifiedFindings"] = [{"Status": "ignored"}]
    rows, coverage = trivy.parse(
        envelope(json.dumps(doc).encode(), sbom, profile), components, profile, sha
    )
    assert len(rows) == 1 and coverage == "partial"


OSV = {"scanner": "osv", "profile": {"id": PROFILE_IDS["osv"], "scanner_version": "2.3.3"}}


def osv_result(path, ecosystem, *packages):
    return {
        "source": {"path": "/input/" + path, "type": "lockfile"},
        "packages": [
            {"package": {"ecosystem": ecosystem, "name": name, "version": version}}
            for name, version in packages
        ],
    }


def test_osv_requires_all_staged_pins_per_file_and_keeps_reported_findings(tmp_path):
    path = "requirements.txt"
    source = b"lib-a==1.0\nlib-b==2.0\n"
    (tmp_path / path).write_bytes(source)
    result = osv_result(path, "PyPI", ("Lib_A", "1.0"))
    result["packages"][0]["vulnerabilities"] = [{"id": "PYSEC-2026-1"}]

    def check():
        native = json.dumps({"results": [result]}).encode()
        normalized = collect(OSV, native, 1, selected=tmp_path)
        return parse_report(normalized, "osv", {path: source}, OSV["profile"])

    rows, coverage = check()
    assert rows[0]["start_line"] == 1 and coverage == "partial"
    result["packages"].append(osv_result(path, "PyPI", ("lib.b", "2.0"))["packages"][0])
    assert check()[1] == "complete"
    result["packages"][1]["package"]["version"] = "2.1"
    assert check()[1] == "partial"


@pytest.mark.parametrize(
    "lock",
    [
        {
            "packages": {
                "": {"name": "app", "version": "1"},
                "node_modules/lib": {"version": "1"},
                "node_modules/lib/node_modules/sub": {"version": "2"},
                "node_modules/workspace": {"link": True},
            }
        },
        {"dependencies": {"lib": {"version": "1", "dependencies": {"sub": {"version": "2"}}}}},
    ],
)
def test_osv_npm_requires_nested_dependencies_and_skips_workspace_links(tmp_path, lock):
    path = "package-lock.json"
    source = json.dumps(lock).encode()
    (tmp_path / path).write_bytes(source)
    for packages, expected in [
        ([("lib", "1")], "partial"),
        ([("lib", "1"), ("sub", "2")], "complete"),
    ]:
        native = json.dumps({"results": [osv_result(path, "npm", *packages)]}).encode()
        normalized = collect(OSV, native, 0, selected=tmp_path)
        assert parse_report(normalized, "osv", {path: source}, OSV["profile"]) == ([], expected)


def test_osv_zero_package_evidence_must_match_the_input_and_logs(tmp_path):
    path = "package-lock.json"
    empty = b'{"packages":{"":{"name":"app","version":"1"}}}'
    log = (
        b"Scanned /input/package-lock.json file and found 0 packages\n"
        b"No package sources found, --help for usage information.\n"
    )
    (tmp_path / path).write_bytes(empty)
    normalized = collect(OSV, b"", 128, log, selected=tmp_path)
    assert parse_report(normalized, "osv", {path: empty}, OSV["profile"]) == ([], "complete")
    with pytest.raises(ValueError, match="unverified_empty_inventory"):
        collect(
            OSV,
            b"",
            128,
            log + b"Scanned /input/package-lock.json file and found 1 package\n",
            selected=tmp_path,
        )
    (tmp_path / path).write_bytes(b'{"packages":{"node_modules/lib":{"version":"1"}}}')
    assert json.loads(collect(OSV, b"", 128, log, selected=tmp_path))["checked_files"] == []


def test_osv_resolved_go_requires_both_stdlib_and_all_modules(tmp_path):
    (tmp_path / "go.mod").write_text("module example.org/demo\n")
    resolution = {
        "go.mod": {
            "go_version": "1.27.4",
            "modules": [{"name": "example.org/lib", "version": "v1.2.3"}],
        }
    }
    for packages, expected in [
        ([("stdlib", "1.27.4")], []),
        ([("example.org/lib", "v1.2.3"), ("stdlib", "1.27.4")], ["go.mod"]),
    ]:
        native = json.dumps({"results": [osv_result("go.mod", "Go", *packages)]}).encode()
        result = collect(OSV, native, 0, selected=tmp_path, go_resolution=resolution)
        assert json.loads(result)["checked_files"] == expected


@pytest.mark.parametrize("version", [None, "", "UNKNOWN", "1.x", "^2.1"])
def test_osv_one_unresolved_package_invalidates_the_file_even_without_findings(tmp_path, version):
    path = "Cargo.lock"
    (tmp_path / path).write_text("version = 3")
    native = json.dumps(
        {"results": [osv_result(path, "crates.io", ("first", "1.0"), ("second", version))]}
    ).encode()
    normalized = collect(OSV, native, 0, selected=tmp_path)
    assert json.loads(normalized)["checked_files"] == []


def test_osv_cannot_credit_paths_outside_the_staged_input(tmp_path):
    native = json.dumps(
        {"results": [osv_result("unrelated/Cargo.lock", "crates.io", ("first", "1.0"))]}
    ).encode()
    with pytest.raises(ValueError, match="unexpected_osv_input"):
        collect(OSV, native, 0, selected=tmp_path)
