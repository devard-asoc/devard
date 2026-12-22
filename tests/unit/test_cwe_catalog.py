"""Offline checks for the reviewed, bundled MITRE CWE projection."""

import hashlib
import io
import json
import re
import zipfile

import pytest

from infra.ops import build_cwe_catalog as cwe


def test_bundled_catalog_has_source_license_and_only_weaknesses():
    catalog = json.loads(cwe.CATALOG.read_bytes())
    assert catalog["version"] == cwe.VERSION
    assert catalog["source_url"] == cwe.SOURCE_URL
    assert catalog["sha256"] == cwe.SHA256
    assert catalog["license"] == cwe.LICENSE.read_text(encoding="utf-8").strip()
    assert "The MITRE Corporation" in catalog["license"]

    entries = catalog["entries"]
    assert len(entries) == 985
    assert sum(w["name"].startswith("DEPRECATED") for w in entries.values()) == 28
    assert entries["CWE-377"]["name"].startswith("DEPRECATED")
    assert "CWE-1000" not in entries  # Research Concepts is a view.
    assert "Parameterization" in entries["CWE-89"]["mitigations"]
    assert "Read Application Data" in entries["CWE-89"]["impacts"]
    for key, item in entries.items():
        assert re.fullmatch(r"CWE-[1-9][0-9]*", key)
        assert set(item) == {"name", "description", "impacts", "mitigations", "conditions"}
        assert 0 < len(item["name"]) <= 150
        assert 0 < len(item["description"]) <= 512
        assert item["conditions"] == []
        assert len(item["mitigations"]) <= 5
        assert len(item["impacts"]) <= 15
        for labels in (item["impacts"], item["mitigations"]):
            assert len(labels) == len(set(labels))
            assert all(0 < len(label) <= 256 for label in labels)
    text = json.dumps(entries, ensure_ascii=False)
    assert not re.search(r"[<>]|\.\./|\\\\|://|\[REF-|\(\)", text)


def test_translations_match_release_and_bundled_rule_identifiers():
    catalog = json.loads(cwe.CATALOG.read_bytes())
    translated = json.loads(cwe.CATALOG.with_name("cwe_ru.json").read_bytes())
    assert translated["version"] == catalog["version"]
    rules = (cwe.ROOT / "scanners/adapters/semgrep/rules.yaml").read_text(encoding="utf-8")
    identifiers = set(re.findall(r"\bCWE-\d+\b", rules))
    assert identifiers
    assert identifiers | {"CWE-200", "CWE-215", "CWE-798"} <= translated["entries"].keys()
    for code, entry in translated["entries"].items():
        assert code in catalog["entries"]
        fields = {"name", "description"}
        if int(code[4:]) in cwe.REVIEWED_MITIGATIONS:
            assert catalog["entries"][code]["mitigations"][0].endswith(".")
            fields.add("mitigation")
        assert set(entry) == fields
        assert all(re.search("[А-Яа-я]", value) for value in entry.values())


def test_builder_rejects_unverified_input_before_opening_zip():
    with pytest.raises(ValueError, match="SHA-256"):
        cwe.build_catalog(b"unverified data")


def test_builder_projects_only_selected_fields(monkeypatch):
    xml = f"""
    <Weakness_Catalog Name="CWE" Version="{cwe.VERSION}" xmlns="{cwe.NAMESPACE[""]}">
      <Weaknesses>
        <Weakness ID="89" Name="Test">
          <Description>Short   description.</Description>
          <Extended_Description>Excluded text.</Extended_Description>
          <Common_Consequences><Consequence>
            <Impact>Read Application Data</Impact><Impact>Read Application Data</Impact>
            <Note>Excluded text.</Note>
          </Consequence></Common_Consequences>
          <Potential_Mitigations>
            <Mitigation><Description>Excluded text.</Description></Mitigation>
            <Mitigation>
              <Strategy>Parameterization</Strategy>
              <Description><p>Reviewed sentence. Excluded text.</p></Description>
            </Mitigation>
          </Potential_Mitigations>
          <Demonstrative_Examples><Example>Excluded text.</Example></Demonstrative_Examples>
        </Weakness>
      </Weaknesses>
      <Categories><Category ID="1" Name="Excluded category"/></Categories>
    </Weakness_Catalog>"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"cwec_v{cwe.VERSION}.xml", xml)
    data = buffer.getvalue()
    monkeypatch.setattr(cwe, "SHA256", hashlib.sha256(data).hexdigest())
    assert cwe.build_catalog(data)["entries"] == {
        "CWE-89": {
            "name": "Test",
            "description": "Short description.",
            "conditions": [],
            "impacts": ["Read Application Data"],
            "mitigations": ["Reviewed sentence.", "Parameterization"],
        }
    }
