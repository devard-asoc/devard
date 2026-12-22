import subprocess

from services.codeql.api_runtime import progress
from services.codeql.runtime import ANALYZE


def test_codeql_marker_order_and_language(tmp_path):
    subprocess.run(["sh", "-n"], input=ANALYZE, text=True, check=True)
    languages = ["actions", "java", "python"]
    assert progress(tmp_path, languages) == {"stage": "codeql_setup"}
    for lang in languages:
        for stage in ("database", "queries"):
            (tmp_path / f".devard-{stage}-{lang}").mkdir()
            assert progress(tmp_path, languages) == {"stage": "codeql_" + stage, "language": lang}
    (tmp_path / ".devard-merge").mkdir()
    assert progress(tmp_path, languages) == {"stage": "codeql_merge"}


def test_codeql_uses_one_bounded_budget_for_creation_and_analysis():
    commands = [line for line in ANALYZE.splitlines() if "bundle/codeql/codeql database " in line]
    assert len(commands) == 3
    assert "cli_ram=3072" in ANALYZE
    assert all('--ram="$cli_ram"' in cmd for cmd in commands)
    assert "set -eu" in ANALYZE


def test_progress_never_follows_links_or_emits_file_contents(tmp_path):
    (tmp_path / ".devard-queries-java").symlink_to(tmp_path, target_is_directory=True)
    (tmp_path / ".devard-merge").write_text("PRIVATE")
    (tmp_path / ".devard-database-unknown").mkdir()
    assert progress(tmp_path, ["java"]) == {"stage": "codeql_setup"}
