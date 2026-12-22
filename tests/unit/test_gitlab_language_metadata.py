import pytest
from core import gitlab


def test_project_preserves_reported_percentages_and_zeroes(monkeypatch):
    ratios = {"Python": 77.6, "TypeScript": 19.9, "CSS": 1.6, "Shell": 0.8, "HTML": 0}
    responses = {
        "": {"id": 7, "path_with_namespace": "team/example", "default_branch": "main"},
        "/languages": ratios,
    }
    monkeypatch.setattr(gitlab, "get", lambda binding, path: responses[path])
    metadata = gitlab.project({"url": "https://gitlab.example", "project_id": 7})
    assert metadata["languages"] == sorted(ratios)
    assert metadata["language_percentages"] == ratios


@pytest.mark.parametrize("ratios", [{}, {"Go": 0}, {"Go": 10}, {"Go": 90, "Lua": 90}])
def test_empty_or_inconsistent_distribution_does_not_invent_shares(monkeypatch, ratios):
    monkeypatch.setattr(gitlab, "get", lambda binding, path: ratios)
    assert gitlab.language_metadata({}) == {
        "languages": sorted(ratios),
        "language_percentages": {},
    }


@pytest.mark.parametrize(
    "invalid",
    [
        [],
        {"Python": "100"},
        {"Python": False},
        {"Python": None},
        {"Python": -1},
        {"Python": 101},
        {"Python": float("inf")},
        {"Python": float("nan")},
        {" ": 100},
        {"Python\u0000": 100},
        {"a" * 101: 100},
        {str(i): 1 for i in range(51)},
    ],
)
def test_invalid_language_response_fails_with_safe_diagnostic(monkeypatch, invalid):
    monkeypatch.setattr(gitlab, "get", lambda binding, path: invalid)
    with pytest.raises(gitlab.FetchError, match="^remote_metadata_invalid$"):
        gitlab.language_metadata({})
