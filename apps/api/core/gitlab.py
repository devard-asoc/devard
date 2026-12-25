"""Approved GitLab instances and project-bound credential references. Never log secrets."""

import fnmatch
import json
import os
import re
import stat
import time
from urllib.parse import parse_qs, quote, urlencode, urlsplit

import requests
from django.conf import settings
from rest_framework.exceptions import APIException

SHA = re.compile(r"^[a-f0-9]{40}$")


class SourceUnavailable(APIException):
    status_code = 503
    default_detail = "Источник GitLab недоступен. Проверьте подключение и доступ к репозиторию."


class FetchError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def config():
    path = settings.GITLAB_CONFIG_PATH
    if not path.exists():
        return {"instances": {}, "credentials": {}}
    try:
        info = path.stat()
        if (
            info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_size > 1024 * 1024
        ):
            raise ValueError()
        data = json.loads(path.read_text())
        if not isinstance(data.get("instances"), dict) or not isinstance(
            data.get("credentials"), dict
        ):
            raise ValueError()
        return data
    except (OSError, ValueError, TypeError):
        raise FetchError("configuration_invalid") from None


def binding(project_id, secret_ref):
    try:
        data = config()
        secret = data["credentials"][secret_ref]
        instance = data["instances"][secret["instance_id"]]
        url = instance["url"].rstrip("/")
        parsed = urlsplit(url)
        local = (
            settings.GITLAB_LOCAL_HTTP
            and parsed.scheme == "http"
            and parsed.hostname in {"127.0.0.1", "::1"}
        )
        if (
            (parsed.scheme != "https" and not local)
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path
        ):
            raise ValueError()
        refs = secret["allowed_refs"]
        if (
            str(secret["platform_project_id"]) != str(project_id)
            or type(secret["project_id"]) is not int
            or secret["project_id"] < 1
            or not isinstance(secret["token"], str)
            or not 8 <= len(secret["token"]) <= 4096
            or any(c in secret["token"] for c in "\r\n\x00")
            or not isinstance(refs, list)
            or not 1 <= len(refs) <= 20
            or any(not isinstance(r, str) or not 1 <= len(r) <= 200 for r in refs)
        ):
            raise ValueError()
        return {**secret, "url": url, "secret_ref": secret_ref}
    except (KeyError, ValueError, TypeError, AttributeError):
        raise FetchError("binding_unavailable") from None


def public_bindings(project_id):
    result = []
    for reference in config()["credentials"]:
        try:
            b = binding(project_id, reference)
        except FetchError:
            continue
        result.append(
            {
                "secret_ref": reference,
                "instance_id": b["instance_id"],
                "instance_url": b["url"],
                "remote_project_id": b["project_id"],
                "allowed_refs": b["allowed_refs"],
            }
        )
    return result


def allowed_ref(value, patterns):
    return (
        isinstance(value, str)
        and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", value))
        and not any(x in value for x in ["..", "//"])
        and not value.endswith(("/", ".", ".lock"))
        and any(fnmatch.fnmatchcase(value, p) for p in patterns)
    )


def get(b, path, *, not_found_code="remote_access_denied", page_headers=None):
    try:
        with requests.Session() as session:
            session.trust_env = False
            session.verify = os.environ.get("REQUESTS_CA_BUNDLE") or True
            with session.get(
                b["url"] + "/api/v4/projects/" + str(b["project_id"]) + path,
                headers={"PRIVATE-TOKEN": b["token"]},
                allow_redirects=False,
                stream=True,
                timeout=(3, 10),
            ) as response:
                if response.status_code != 200:
                    if response.status_code == 404:
                        raise FetchError(not_found_code)
                    raise FetchError(
                        "remote_access_denied"
                        if response.status_code in {401, 403, 404}
                        else "remote_unavailable"
                    )
                deadline = time.monotonic() + 15
                chunks = []
                size = 0
                for chunk in response.iter_content(65536):
                    if time.monotonic() > deadline:
                        raise FetchError("remote_unavailable")
                    size += len(chunk)
                    if size > 2 * 1024 * 1024:
                        raise FetchError("remote_response_limit")
                    chunks.append(chunk)
                if page_headers is not None:
                    for key in ("X-Page", "X-Next-Page", "X-Total-Pages", "X-Per-Page", "Link"):
                        if key in response.headers:
                            page_headers[key] = response.headers[key]
                return json.loads(b"".join(chunks))
    except (requests.RequestException, ValueError):
        raise FetchError("remote_unavailable") from None


def language_metadata(b):
    """GitLab's project-wide percentages, independent of the selected branch or SHA."""
    languages = get(b, "/languages")
    if (
        not isinstance(languages, dict)
        or len(languages) > 50
        or any(
            not isinstance(name, str)
            or not 1 <= len(name) <= 100
            or not name.isprintable()
            or name != name.strip()
            or type(percent) not in (int, float)
            or not 0 <= percent <= 100
            for name, percent in languages.items()
        )
    ):
        raise FetchError("remote_metadata_invalid")
    # Allow rounding drift. Never invent a distribution from names or partial percentages.
    return {
        "languages": sorted(languages),
        "language_percentages": languages if 99.5 <= sum(languages.values()) <= 100.5 else {},
    }


def project(b, *, verify_visibility=False):
    data = get(b, "")
    try:
        if verify_visibility and data.get("visibility") not in ("private", "internal", "public"):
            raise FetchError("gitlab_visibility_unverified")
        path = data["path_with_namespace"]
        branch = data["default_branch"]
        if (
            data["id"] != b["project_id"]
            or not isinstance(path, str)
            or len(path) > 500
            or len(path.split("/")) < 2
            or any(
                not re.fullmatch(r"[A-Za-z0-9_.-]+", part) or part in {".", ".."}
                for part in path.split("/")
            )
            or not isinstance(branch, str)
            or not 1 <= len(branch) <= 200
        ):
            raise ValueError()
        return {
            **({"visibility": data["visibility"]} if verify_visibility else {}),
            "repository_path": path,
            "web_url": b["url"] + "/" + path,
            "default_branch": branch,
            "repository_empty": data["empty_repo"]
            if type(data.get("empty_repo")) is bool
            else None,
            **language_metadata(b),
        }
    except (KeyError, TypeError, ValueError):
        raise FetchError("remote_metadata_invalid") from None


def repository_state(b):
    """A configured default branch is not evidence that a commit exists."""
    info = get(b, "")
    if (
        not isinstance(info, dict)
        or type(info.get("id")) is not int
        or info["id"] != b["project_id"]
        or (info.get("empty_repo") is not None and type(info["empty_repo"]) is not bool)
    ):
        raise FetchError("remote_metadata_invalid")
    if info.get("repository_access_level") == "disabled":
        raise FetchError("remote_access_denied")
    return info.get("empty_repo"), info.get("default_branch")


def _next_branch_page(page, size, headers):
    """GitLab or its proxy may cap page size below the requested 100."""
    if headers.get("X-Page", str(page)) != str(page):
        raise FetchError("remote_metadata_invalid")
    following = headers.get("X-Next-Page")
    # A proxy can leave X-Next-Page blank even when GitLab reports more pages.
    # Check explicit pagination metadata before treating a blank as the end.
    if not following and headers.get("Link"):
        # Never send a credential to a URL supplied by a Link header. Extract
        # only a sequential page number and rebuild the request from the binding.
        for link in requests.utils.parse_header_links(headers["Link"]):
            if link.get("rel") != "next":
                continue
            try:
                query = urlsplit(link["url"]).query
                (following,) = parse_qs(query, max_num_fields=32)["page"]
            except (KeyError, ValueError):
                raise FetchError("remote_metadata_invalid") from None
            break
    if following:
        if following != str(page + 1):
            raise FetchError("remote_metadata_invalid")
        return page + 1
    total = headers.get("X-Total-Pages")
    if total and re.fullmatch(r"[0-9]{1,10}", total):
        return page + 1 if page < int(total) else None
    if following == "":
        return None
    per_page = headers.get("X-Per-Page", "100")
    limit = int(per_page) if re.fullmatch(r"[1-9][0-9]?|100", per_page) else 100
    return page + 1 if size >= limit else None


def branch_choices(b, page=1):
    """Read a bounded batch. Never expose GitLab commit or author metadata to the UI."""
    names = {}
    default = None
    start = time.monotonic()
    for _ in range(5):
        headers = {}
        rows = get(b, f"/repository/branches?per_page=100&page={page}", page_headers=headers)
        if not isinstance(rows, list) or len(rows) > 100:
            raise FetchError("remote_metadata_invalid")
        following = _next_branch_page(page, len(rows), headers)
        if not rows and page == 1 and following is None:
            # Only preview can reserve the future default. Never offer it for import.
            empty_repo, future = repository_state(b)
            if "allowed_refs" not in b and empty_repo is True and allowed_ref(future, ["*"]):
                default = future
            return {
                "branches": [],
                "default_branch": default,
                "next_page": None,
                "empty": True,
                "empty_repo": empty_repo,
            }
        for row in rows:
            if (
                not isinstance(row, dict)
                or not isinstance(row.get("name"), str)
                or not row["name"]
                or type(row.get("default", False)) is not bool
            ):
                raise FetchError("remote_metadata_invalid")
            name = row["name"]
            if allowed_ref(name, b.get("allowed_refs", ["*"])):
                names[name] = None
                if row.get("default"):
                    default = name
        page = following
        if page is None or time.monotonic() - start >= 8:
            break
    return {"branches": list(names), "default_branch": default, "next_page": page, "empty": False}


def resolve(b, ref):
    if not allowed_ref(ref, b["allowed_refs"]):
        raise FetchError("ref_not_allowed")
    data = get(b, "/repository/branches/" + quote(ref, safe=""), not_found_code="ref_not_found")
    try:
        sha = data["commit"]["id"]
        if data["name"] != ref or not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise ValueError()
        return sha
    except (KeyError, TypeError, ValueError):
        raise FetchError("remote_metadata_invalid") from None


def commit_choices(b, ref, page=1, head_sha=None):
    """Anchor pagination to the resolved allowed branch, never to a user-supplied SHA."""
    head = resolve(b, ref)
    if head_sha is not None and head_sha != head:
        raise FetchError("ref_moved")
    query = urlencode({"ref_name": head, "per_page": 30, "page": page})
    rows = get(b, "/repository/commits?" + query)
    if not isinstance(rows, list) or len(rows) > 30:
        raise FetchError("remote_metadata_invalid")
    commits = []
    for row in rows:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("id"), str)
            or not SHA.fullmatch(row["id"])
            or not isinstance(row.get("title"), str)
            or not isinstance(row.get("committed_date", ""), str)
        ):
            raise FetchError("remote_metadata_invalid")
        commits.append(
            {
                "sha": row["id"],
                "title": " ".join(row["title"][:200].split()),
                "committed_at": row.get("committed_date", "")[:40],
            }
        )
    return {
        "commits": commits,
        "head_sha": head,
        "next_page": page + 1 if len(rows) == 30 else None,
    }


def historical_commit(b, ref, sha):
    if not SHA.fullmatch(str(sha)) or not allowed_ref(ref, b["allowed_refs"]):
        raise FetchError("ref_not_allowed")
    head = resolve(b, ref)
    base = get(b, "/repository/merge_base?" + urlencode({"refs[]": [sha, head]}, doseq=True))
    if not isinstance(base, dict) or base.get("id") != sha:
        raise FetchError("historical_commit_not_reachable")
    return sha


def current_gate_job(b, pipeline_id, sha, runner_ids):
    """Select the authoritative, non-retried job; a historical success cannot authorize."""
    if type(pipeline_id) is not int or pipeline_id < 1:
        raise FetchError("pipeline_invalid")
    match = None
    for page in range(1, 11):
        jobs = get(
            b,
            f"/pipelines/{pipeline_id}/jobs?include_retried=false&per_page=100&page={page}",
        )
        if not isinstance(jobs, list) or len(jobs) > 100:
            raise FetchError("remote_metadata_invalid")
        for job in jobs:
            if not isinstance(job, dict) or not isinstance(job.get("name"), str):
                raise FetchError("remote_metadata_invalid")
            if job["name"] == "appsec_gate":
                if match is not None:
                    raise FetchError("job_ambiguous")
                match = job
        if len(jobs) < 100:
            break
    else:
        raise FetchError("remote_response_limit")
    if (
        not match
        or type(match.get("id")) is not int
        or match["id"] < 1
        or match.get("status") != "success"
        or match.get("allow_failure") is not False
        or not isinstance(match.get("pipeline"), dict)
        or match["pipeline"].get("id") != pipeline_id
        or not isinstance(match.get("commit"), dict)
        or match["commit"].get("id") != sha
        or not isinstance(match.get("runner"), dict)
        or type(match["runner"].get("id")) is not int
        or match["runner"]["id"] not in runner_ids
    ):
        raise FetchError("job_not_success")
    return match


def verify_pipeline(b, context):
    """Server-confirmed protected branch push; branch HEAD may already have advanced."""
    if (
        context.get("instance_url") != b["url"]
        or context.get("remote_project_id") != b["project_id"]
        or context.get("source") != "push"
        or type(context.get("pipeline_id")) is not int
        or context["pipeline_id"] < 1
        or not isinstance(context.get("commit_sha"), str)
        or not SHA.fullmatch(context["commit_sha"])
        or not allowed_ref(context.get("ref"), b["allowed_refs"])
    ):
        raise FetchError("ci_context_mismatch")
    pipeline = get(b, "/pipelines/" + str(context["pipeline_id"]))
    branch = get(b, "/repository/branches/" + quote(context["ref"], safe=""))
    if (
        not isinstance(pipeline, dict)
        or not isinstance(branch, dict)
        or any(
            pipeline.get(key) != value
            for key, value in {
                "id": context["pipeline_id"],
                "project_id": b["project_id"],
                "sha": context["commit_sha"],
                "ref": context["ref"],
                "source": "push",
            }.items()
        )
        or pipeline.get("tag") is not False
        or branch.get("name") != context["ref"]
        or branch.get("protected") is not True
    ):
        raise FetchError("ci_context_mismatch")
    return context["commit_sha"]


def verify_protected_tag(b, context):
    """An immutable protected-tag CI check, never a branch result reused for release."""
    if (
        context.get("instance_url") != b["url"]
        or context.get("remote_project_id") != b["project_id"]
        or context.get("source") != "push"
        or context.get("ref_type") != "tag"
        or type(context.get("pipeline_id")) is not int
        or context["pipeline_id"] < 1
        or not isinstance(context.get("commit_sha"), str)
        or not SHA.fullmatch(context["commit_sha"])
        or not allowed_ref(context.get("ref"), b["allowed_refs"])
    ):
        raise FetchError("ci_tag_context_mismatch")
    pipeline = get(b, "/pipelines/" + str(context["pipeline_id"]))
    tag = get(b, "/repository/tags/" + quote(context["ref"], safe=""))
    if (
        not isinstance(pipeline, dict)
        or not isinstance(tag, dict)
        or any(
            pipeline.get(k) != v
            for k, v in {
                "id": context["pipeline_id"],
                "project_id": b["project_id"],
                "sha": context["commit_sha"],
                "ref": context["ref"],
                "source": "push",
                "tag": True,
            }.items()
        )
        or tag.get("name") != context["ref"]
        or tag.get("protected") is not True
        or tag.get("commit", {}).get("id") != context["commit_sha"]
    ):
        raise FetchError("ci_tag_context_mismatch")
    return context["commit_sha"]
