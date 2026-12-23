"""Offline contract checks. Validates the schema subset used here, not full OpenAPI."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "packages/contracts"


def load(path):
    return json.loads(path.read_text())


def validate(schema, value):
    from jsonschema import Draft202012Validator, FormatChecker

    Draft202012Validator(schema, format_checker=FormatChecker()).validate(value)


def main():
    from jsonschema import Draft202012Validator, ValidationError
    from openapi_spec_validator import validate_spec

    schemas = {p.stem: load(p) for p in CONTRACTS.glob("*.schema.json")}
    assert set(schemas) == {
        "job.schema",
        "artifact.schema",
        "observation.schema",
        "finalize.schema",
        "gitleaks-report.schema",
    }
    # A rolling upgrade may pair a runner with a server using the older lease.
    optional = {
        "job.schema": {"report_diagnostics", "report_diagnostics_v2"},
        "finalize.schema": {"report_issue"},
    }
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        assert schema["additionalProperties"] is False
        assert set(schema["required"]) == set(schema["properties"]) - optional.get(name, set())
        assert optional.get(name, set()) <= set(schema["properties"])
        for prop in schema["properties"].values():
            if "pattern" in prop:
                re.compile(prop["pattern"])

    # Representative valid values derived from type, then independently mutated.
    def sample(prop):
        if "const" in prop:
            return prop["const"]
        if "enum" in prop:
            return prop["enum"][0]
        if prop.get("type") == "object":
            return {key: sample(value) for key, value in prop["properties"].items()}
        if "pattern" in prop and "@sha256" in prop["pattern"]:
            return "local/semgrep@sha256:" + "a" * 64
        if prop.get("type") == "array":
            return ["semgrep"] if prop.get("minItems") else []
        if prop.get("type") == "boolean":
            return True
        if prop.get("format") == "uuid":
            return "00000000-0000-4000-8000-000000000001"
        if prop.get("format") == "date-time":
            return "2026-11-16T00:00:00Z"
        if prop.get("pattern") == "^[a-f0-9]{64}$":
            return "a" * 64
        if prop.get("type") in ("integer", "number"):
            return max(1, prop.get("minimum", 1))
        return "value"

    for name, schema in schemas.items():
        value = {k: sample(p) for k, p in schema["properties"].items()}
        if name == "job.schema":
            value["profile"]["image"] = "local/semgrep@sha256:" + "a" * 64
        if name == "observation.schema":
            value["image_digest"] = "sha256:" + "a" * 64
            value["path"] = "src/demo.py"
        if name == "finalize.schema":
            value["exit_code"] = 0
            value["outcome"] = "failed"
        validate(schema, value)
        if name in optional:
            validate(schema, {k: v for k, v in value.items() if k not in optional[name]})
        for key in schema["required"]:
            bad = {k: v for k, v in value.items() if k != key}
            try:
                validate(schema, bad)
            except ValidationError:
                pass
            else:
                raise AssertionError("Missing required field accepted: " + key)
    for bad in ("../etc/passwd", "/etc/passwd", "a/../../b", "C:/host", "a\\b"):
        try:
            validate(schemas["observation.schema"]["properties"]["path"], bad)
        except ValidationError:
            pass
        else:
            raise AssertionError("Unsafe report path: " + bad)
    states = load(CONTRACTS / "states.json")
    for name, graph in states.items():
        assert all(target in graph for targets in graph.values() for target in targets)
        terminal = (
            ("completed", "failed", "cancelled")
            if name == "source_import"
            else ("failed", "cancelled", "timed_out")
        )
        assert all(not graph[state] for state in terminal)
    api = load(CONTRACTS / "openapi.json")
    validate_spec(api, base_uri=(CONTRACTS / "openapi.json").as_uri())
    ids = set()
    for path, methods in api["paths"].items():
        for operation in methods.values():
            assert operation["operationId"] not in ids
            ids.add(operation["operationId"])
            assert operation["security"] or operation["operationId"] in {
                "login",
                "oidcBegin",
                "oidcCallback",
            }
            assert {p["name"] for p in operation["parameters"] if p["in"] == "path"} == set(
                re.findall(r"\{(.*?)\}", path)
            )
    trace = load(ROOT / "docs/design/traceability.json")
    assert [row["section"] for row in trace] == list(range(25))
    assert all(
        row["module"] and row["surface"] and row["test"] and row["stage"] in range(6)
        for row in trace
    )
    entities = load(CONTRACTS / "entities.json")
    assert all(parent in entities for parents in entities.values() for parent in parents)
    for path in (ROOT / "docs").rglob("*.md"):
        for target in re.findall(r"\.\./[^\s`]+\.json", path.read_text()):
            assert (path.parent / target).resolve().is_file(), target
    print("design checks PASS (JSON Schema + OpenAPI validation; real runtime not verified)")


if __name__ == "__main__":
    main()
