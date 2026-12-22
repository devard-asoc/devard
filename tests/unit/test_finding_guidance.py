"""Public knowledge is selected by exact typed IDs, never by paths or title guesses."""

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from core import finding_guidance as guides
from core.knowledge_labels import IMPACT, STRATEGY
from jsonschema import Draft202012Validator


def validate(data):
    schema = json.loads(Path("packages/contracts/openapi.json").read_bytes())["components"][
        "schemas"
    ]
    Draft202012Validator(schema["FindingEnrichment"]["properties"]["knowledge"]).validate(data)


def test_no_generated_patch_or_guessed_mapping():
    data = guides.knowledge(
        "misc.sql.debug.eval", ["SQL", "CWE-999999", "CWE-89/path"], {"semgrep"}, []
    )
    assert data == {"entries": [], "references": []}
    assert guides.guidance(data)["after"] is None
    validate(data)


def test_missing_translation_or_damaged_optional_catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(guides, "__file__", str(tmp_path / "fixture.py"))
    path = tmp_path / "cwe_catalog.json"
    original = Path("apps/api/core/cwe_catalog.json").read_bytes()
    try:
        for content in (None, b"{", b'{"version":"1","entries":{"CWE-89":{"name":5}}}'):
            if content:
                path.write_bytes(content)
            guides.catalog.cache_clear()
            assert not guides.knowledge("test", ["CWE-89"], {"semgrep"}, [])["entries"]
            assert guides.knowledge("test", [], {"gitleaks"}, [])["entries"]
        path.write_bytes(original)
        guides.catalog.cache_clear()
        [item] = guides.knowledge("test", ["CWE-89"], {"semgrep"}, [])["entries"]
        assert item["language"] == "en"
    finally:
        guides.catalog.cache_clear()


def test_mitre_and_owasp_are_linked_to_the_exact_class():
    data = guides.knowledge("debug", ["CWE-89", "CWE-89"], {"semgrep"}, [])
    validate(data)
    ru, en = data["entries"]
    assert ru["identifier"] == en["identifier"] == "CWE-89"
    assert ru["version"] == en["version"] and ru["language"] == "ru" and en["language"] == "en"
    assert ru["url"] == "https://cwe.mitre.org/data/definitions/89.html"
    assert not ru["conditions"] and "Параметризация" in ru["mitigations"]
    assert (
        data["references"][0]["url"]
        == "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"
    )
    assert guides.guidance(data)["before"] is None
    assert not guides.knowledge("CKV_DOCKER_2", [], {"semgrep"}, [])["entries"]


def test_catalog_labels_and_translation_fallback(monkeypatch):
    _, original = guides.catalog("cwe_catalog.json")
    for row in original.values():
        assert set(row["impacts"]) <= IMPACT.keys()
        assert all(label in STRATEGY or label.endswith(".") for label in row["mitigations"])
    monkeypatch.setattr(
        guides,
        "catalog",
        lambda name: ("orig" if name == "cwe_catalog.json" else "other", original),
    )
    assert [e["language"] for e in guides.weakness("CWE-95")] == ["en"]


def test_lookups_have_no_untrusted_fields_or_arbitrary_urls(monkeypatch):
    key = "CVE-2025-12345"
    seen = []

    def lookup(ids):
        seen.extend(ids)
        return {
            key: {
                "description": "Official summary.",
                "modified": "2025-12-22T13:00:00Z",
                "cwes": ["CWE-79"],
                "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:H/A:N",
            }
        }

    monkeypatch.setattr(guides.nvd, "lookup", lookup)
    raw = {
        "vulnerability_id": "GHSA-2345-6789-cfgh",
        "package_name": "PRIVATE-PKG",
        "advisory": "https://example.invalid/PRIVATE",
        "description": "PRIVATE",
        "aliases": [
            key,
            "PYSEC-2023-42",
            "CVE-2025-12345?PRIVATE",
            "CWE-89",
            "//PRIVATE",
            None,
            {},
            "GO-2024-45/evil",
        ],
    }
    data = guides.knowledge(key, [], {"osv"}, [raw])
    validate(data)
    assert seen == [key]
    assert "PRIVATE" not in str(data)
    assert "CWE-89" not in str(data)
    advisory, ru, _ = data["entries"]
    assert advisory["scope"] == "advisory" and advisory["description"] == "Official summary."
    assert ru["identifier"] == "CWE-79" and not ru["conditions"]
    assert "Нужны базовые права пользователя." in advisory["conditions"]
    assert "Необходимо действие другого пользователя." in advisory["conditions"]
    assert "Целостность — высокое влияние" in advisory["impacts"]
    assert {urlsplit(row["url"]).hostname for row in data["references"]} == {
        "nvd.nist.gov",
        "www.cve.org",
        "github.com",
        "osv.dev",
        "www.first.org",
        "cheatsheetseries.owasp.org",
    }
    assert not guides.knowledge(key, [], {"codeql"}, [])["references"]


def test_no_official_record_leaves_only_links(monkeypatch):
    monkeypatch.setattr(guides.nvd, "lookup", lambda ids: {})
    data = guides.knowledge(
        "CVE-2026-10000", [], {"trivy"}, [{"description": "not verified", "aliases": "CWE-78"}]
    )
    assert not data["entries"]
    assert len(data["references"]) == 2
    assert "not verified" not in str(data)


@pytest.mark.parametrize(
    ("scanner", "rule"),
    [("gitleaks", "fake-rule"), ("checkov", "CKV_DOCKER_7"), ("checkov", "CKV_AWS_16")],
)
def test_general_practices_are_scanner_bound(scanner, rule):
    data = guides.knowledge(rule, [], {scanner}, [])
    [row] = data["entries"]
    assert row["scope"] == "practice" and row["mitigations"] and not row["conditions"]
    assert row["url"].startswith("https://")
    validate(data)
