import json

import pytest

from scanners.adapters.syft.parser import parse


def report(components):
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.7",
            "metadata": {
                "properties": [{"name": "appsec:runtime:diagnostics-present", "value": "false"}],
                "tools": {
                    "components": [{"type": "application", "name": "syft", "version": "1.57.2"}]
                },
            },
            "components": components,
        }
    ).encode()


def component(**changes):
    return {
        "bom-ref": "a",
        "type": "library",
        "name": "lodash",
        "version": "4.17.20",
        "purl": "pkg:npm/lodash@4.17.20",
        "licenses": [{"license": {"id": "MIT"}}],
        **changes,
    }


def test_exact_inventory_and_unresolved_versions_are_distinct():
    inventory = parse(report([component()]), [{"path": "package-lock.json"}], "1.57.2")
    assert inventory["coverage"] == "complete"
    assert inventory["components"][0]["licenses"] == ["MIT"]
    missing_lock = parse(report([component()]), [{"path": "package.json"}], "1.57.2")
    assert missing_lock["coverage"] == "partial"
    assert "npm_lockfile_missing" in missing_lock["warnings"]
    ranged = parse(report([component(version="^4.17.0")]), [], "1.57.2")
    assert ranged["coverage"] == "partial"
    assert ranged["components"][0]["version"] == "^4.17.0"


def test_empty_and_duplicate_sboms_are_not_clean_inventory():
    assert parse(report([]), [], "1.57.2")["coverage"] == "unsupported"
    with pytest.raises(ValueError):
        parse(report([component(), component()]), [], "1.57.2")
    with pytest.raises(ValueError):
        parse(report([component()]), [], "0.0.0")
    with pytest.raises(ValueError):
        parse(b"{}", [], "1.57.2")


def test_cataloger_diagnostics_prevent_complete_inventory():
    document = json.loads(report([component()]))
    document["metadata"]["properties"][0]["value"] = "true"
    result = parse(json.dumps(document).encode(), [{"path": "package-lock.json"}], "1.57.2")
    assert result["coverage"] == "partial"
    assert "scanner_diagnostics" in result["warnings"]


def test_dotnet_source_without_inventory_inputs_is_not_clean():
    manifest = [{"path": "src/App/App.csproj"}, {"path": "src/App/Program.cs"}]
    inventory = parse(report([]), manifest, "1.57.2")
    assert inventory["coverage"] == "unsupported"
    assert set(inventory["warnings"]) == {"no_components", "dotnet_inventory_evidence_missing"}
    # An unrelated ecosystem cannot conceal missing .NET inventory inputs.
    inventory = parse(report([component()]), manifest, "1.57.2")
    assert inventory["coverage"] == "partial"
    assert "dotnet_inventory_evidence_missing" in inventory["warnings"]


@pytest.mark.parametrize("evidence", ["packages.lock.json", "App.deps.json", "App.DLL"])
def test_dotnet_inventory_inputs_remove_missing_input_warning_only(evidence):
    manifest = [{"path": "src/App/App.vbproj"}, {"path": "src/App/" + evidence}]
    package = component(
        name="Newtonsoft.Json", version="13.0.3", purl="pkg:nuget/Newtonsoft.Json@13.0.3"
    )
    inventory = parse(report([package]), manifest, "1.57.2")
    assert inventory["coverage"] == "complete"
    assert "dotnet_inventory_evidence_missing" not in inventory["warnings"]
    empty = parse(report([]), manifest, "1.57.2")
    assert empty["coverage"] == "unsupported"
    assert empty["warnings"] == ["no_components"]


@pytest.mark.parametrize(
    "version, status",
    [
        (None, "missing"),
        (" ", "missing"),
        ("UNKNOWN", "placeholder"),
        ("Latest", "placeholder"),
        ("NOASSERTION", "placeholder"),
        ("${project.version}", "variable"),
        ("(,1.2]", "range"),
        ("[1.0,2.0)", "range"),
        ("^2.0.0", "range"),
        ("[1.0]", "reported"),
        ("1.6.7-rc2", "reported"),
        ("2:1.1.3-2+deb12u2", "reported"),
    ],
)
def test_version_status_keeps_the_original_evidence(version, status):
    from scanners.adapters.syft.versions import version_status

    assert version_status(version) == status
    if version is not None:
        inventory = parse(report([component(version=version)]), [], "1.57.2")
        assert ("unresolved_components" in inventory["warnings"]) == (status != "reported")
        assert inventory["components"][0]["version"] == version
