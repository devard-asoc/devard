import zipfile

import pytest
from core.archive import inspect_zip
from core.repository_languages import snapshot_percentages


def test_archive_language_estimate_counts_source_bytes_and_retains_rare_languages(tmp_path):
    archive = tmp_path / "example.zip"
    with zipfile.ZipFile(archive, "w") as z:
        for path, size in [
            ("src/server.py", 7000),
            ("src/lib.PY", 760),
            ("ui/main.ts", 1800),
            ("ui/App.tsx", 190),
            ("ui/theme.css", 160),
            ("tools/init.sh", 80),
            ("Dockerfile", 9),
            ("index.html", 1),
            ("README.md", 8000),
        ]:
            z.writestr(path, b"x" * size)
    manifest = inspect_zip(archive)
    archive.unlink()  # No fetch or archive lookup is required.
    assert list(snapshot_percentages(manifest).items()) == [
        ("Python", 77.6),
        ("TypeScript", 19.9),
        ("CSS", 1.6),
        ("Shell", 0.8),
        ("Dockerfile", 0.1),
        ("HTML", 0.0),
    ]


def test_rounding_is_deterministic_for_ties_and_sums_to_a_hundred():
    rows = [{"path": f, "bytes": 1} for f in ("x.kt", "x.php", "x.java")]
    expected = [("Java", 33.4), ("Kotlin", 33.3), ("PHP", 33.3)]
    assert list(snapshot_percentages(rows).items()) == expected
    assert list(snapshot_percentages(rows[::-1]).items()) == expected


def test_ignores_generated_files_dependencies_documentation_and_assets():
    paths = [
        "docs/example.java",
        "client/node_modules/foo/app.js",
        "lib/vendors/vendor/example.go",
        "ios/Pods/foo/App.swift",
        "x/.venv/lib/deps.py",
        "target/generated-sources/Gen.java",
        "dist/app.js",
        "a/b/build/style.css",
        "app.min.js",
        "lib/x.g.dart",
        "models.pb.go",
        "README.md",
        "logo.png",
        "Dockerfile.md",
        "yarn.lock",
        "package-lock.json",
        "imported-sbom.json",
        "classes.jar",
    ]
    rows = [{"path": path, "bytes": 500} for path in paths]
    assert snapshot_percentages(rows) == {}
    assert snapshot_percentages(rows + [{"path": "lib/app.dart", "bytes": 10}]) == {"Dart": 100.0}


@pytest.mark.parametrize("manifest", [None, "bad", {}, 12, [], {"path": "x.js", "bytes": 1}])
def test_missing_or_invalid_manifest(manifest):
    assert snapshot_percentages(manifest) == {}


def test_invalid_rows_do_not_distort_other_entries():
    rows = [
        None,
        {},
        ["x.js"],
        {"path": "x.js"},
        {"path": [], "bytes": 123},
        *({"path": "x.js", "bytes": size} for size in (0, -1, "45", True, None, 0.5)),
        *({"path": name, "bytes": 100} for name in ("/x.js", "../x.js", "bad\\x.js", "x\x00.js")),
        {"path": "ui/app.vue", "bytes": 9},
        {"path": "deploy/Dockerfile.dev", "bytes": 1},
    ]
    assert snapshot_percentages(rows) == {"Vue": 90.0, "Dockerfile": 10.0}
