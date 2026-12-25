"""Branch metadata pagination against stubbed GitLab responses only."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from core import gitlab

BINDING = {
    "url": "https://gitlab.example.invalid",
    "project_id": 7,
    "token": "test-only",
    "allowed_refs": ["main", "release/*"],
}


def stub_pages(monkeypatch, pages):
    calls = []

    def request(session, method, url, **kwargs):
        parts = urlsplit(url)
        assert method == "GET" and not kwargs["allow_redirects"] and not session.trust_env
        assert url.startswith(BINDING["url"] + "/api/v4/projects/7/repository/branches?")
        assert kwargs["headers"] == {"PRIVATE-TOKEN": BINDING["token"]}
        params = parse_qs(parts.query)
        page = int(params["page"][0])
        assert params == {"per_page": ["100"], "page": [str(page)]}
        calls.append(page)
        headers, rows = pages[page - 1]
        response = requests.Response()
        response.status_code = 200
        response.headers.update(headers)
        response._content = json.dumps(rows).encode()
        response._content_consumed = True
        return response

    monkeypatch.setattr(requests.Session, "request", request)
    return calls


@pytest.mark.parametrize(
    "headers",
    [
        {"x-next-page": "2"},
        {"X-Total-Pages": "2"},
        {"X-Per-Page": "2"},
        {"Link": '<https://other.invalid/untrusted?page=2&per_page=2>; rel="next"'},
        {"X-Next-Page": "", "X-Total-Pages": "2"},
        {"X-Next-Page": "", "Link": '<https://other.invalid/?page=2>; rel="next"'},
    ],
)
def test_short_pages_use_gitlab_pagination_and_preserve_saved_scope(monkeypatch, headers):
    calls = stub_pages(
        monkeypatch,
        [
            (headers, [{"name": "hidden", "default": True}, {"name": "release/one"}]),
            (
                {"X-Next-Page": ""},
                [{"name": "release/one"}, {"name": "main", "commit": {"title": "private"}}],
            ),
        ],
    )
    assert gitlab.branch_choices(BINDING) == {
        "branches": ["release/one", "main"],
        "default_branch": None,
        "empty": False,
        "next_page": None,
    }
    assert calls == [1, 2]


def test_batch_cursor_resumes_after_five_fully_filtered_short_pages(monkeypatch):
    pages = [({"X-Next-Page": str(i + 1)}, [{"name": f"private/{i}"}]) for i in range(1, 6)]
    pages.append(({"X-Next-Page": ""}, [{"name": "main", "default": True}]))
    calls = stub_pages(monkeypatch, pages)
    first = gitlab.branch_choices(BINDING)
    assert first == {"branches": [], "default_branch": None, "next_page": 6, "empty": False}
    assert calls == [1, 2, 3, 4, 5]
    second = gitlab.branch_choices(BINDING, first["next_page"])
    assert second["branches"] == ["main"] and second["default_branch"] == "main"
    assert second["next_page"] is None and calls[-1] == 6


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Next-Page": "1"},
        {"X-Next-Page": "9"},
        {"X-Next-Page": "2&foo"},
        {"X-Page": "2"},
        {"Link": '<https://other.invalid/?page=1>; rel="next"'},
        {"Link": '<https://other.invalid/?page=2&page=3>; rel="next"'},
        {"X-Next-Page": "", "Link": '<https://other.invalid/?page=4>; rel="next"'},
    ],
)
def test_unusable_pagination_is_not_treated_as_a_complete_result(monkeypatch, headers):
    calls = stub_pages(monkeypatch, [(headers, [{"name": "main"}])])
    with pytest.raises(gitlab.FetchError, match="remote_metadata_invalid"):
        gitlab.branch_choices(BINDING)
    assert calls == [1]


def test_preview_uses_last_page_header_even_for_exactly_one_hundred_branches(monkeypatch):
    rows = [{"name": f"branch/{i}"} for i in range(100)]
    calls = stub_pages(monkeypatch, [({"X-Next-Page": ""}, rows)])
    draft = {k: v for k, v in BINDING.items() if k != "allowed_refs"}
    result = gitlab.branch_choices(draft)
    assert result["branches"] == [r["name"] for r in rows]
    assert result["next_page"] is None and calls == [1]
