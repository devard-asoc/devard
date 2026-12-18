"""Import visible GitLab repositories into a single Devard organization."""

import argparse
import fcntl
import getpass
import os
import sys
import warnings
from collections import Counter
from pathlib import Path

import requests


class DiscoveryError(Exception):
    pass


def discover(url, token):
    """Use a fixed origin even if a reverse proxy returns external pagination links."""
    with requests.Session() as client:
        client.trust_env = False
        client.verify = os.environ.get("REQUESTS_CA_BUNDLE") or True
        client.headers["PRIVATE-TOKEN"] = token

        def read(path, **params):
            with client.get(
                url + "/api/v4/" + path, params=params, allow_redirects=False, timeout=(4, 30)
            ) as response:
                if response.status_code != 200:
                    raise DiscoveryError(f"GitLab {path} returned HTTP {response.status_code}")
                return response.json()

        user = read("user")
        if not isinstance(user, dict) or type(user.get("id")) is not int:
            raise DiscoveryError("Invalid GitLab user")
        cursor = 0
        while True:
            rows = read(
                "projects", order_by="id", sort="asc", per_page=100, simple="true", id_after=cursor
            )
            if not isinstance(rows, list):
                raise DiscoveryError("Invalid GitLab project list")
            if not rows:
                return
            for row in rows:
                if (
                    not isinstance(row, dict)
                    or type(row.get("id")) is not int
                    or row["id"] <= cursor
                ):
                    raise DiscoveryError("Invalid GitLab project order")
                cursor = row["id"]
                yield row


def connect(actor, org, url, token, row, apply):
    from core import gitlab
    from core.gitlab_credentials import provision_import
    from core.models import RepositoryConnection
    from rest_framework.exceptions import ValidationError

    remote_id = row["id"]
    if RepositoryConnection.objects.filter(
        project__organization=org, remote_project_id=remote_id, web_url__startswith=url + "/"
    ).exists():
        return "existing"
    candidate = dict(url=url, token=token, project_id=remote_id)
    name = row.get("path_with_namespace")
    if "default_branch" not in row:
        try:
            row = gitlab.get(candidate, "")
        except gitlab.FetchError as error:
            return error.code
        if (
            not isinstance(row, dict)
            or row.get("id") != remote_id
            or row.get("path_with_namespace") != name
        ):
            return "remote_metadata_invalid"
    branch = row.get("default_branch")
    if not branch:
        return "no_default_branch"
    if not gitlab.allowed_ref(branch, [branch]) or any(ch in branch for ch in "*?["):
        return "unsupported_branch"
    candidate["allowed_refs"] = [branch]
    empty = False
    try:
        try:
            gitlab.resolve(candidate, branch)
        except gitlab.FetchError as error:
            if error.code != "ref_not_found":
                raise
            # A 404 alone can also mean a hidden or stale branch. Require positive
            # confirmation from GitLab and permission to list repository refs.
            details = gitlab.get(candidate, "")
            if (
                not isinstance(details, dict)
                or details.get("id") != remote_id
                or details.get("empty_repo") is not True
                or details.get("default_branch") != branch
                or details.get("path_with_namespace") != name
                or gitlab.get(candidate, "/repository/branches?per_page=1") != []
            ):
                raise
            empty = True
        provision_import(actor, org, candidate, name, branch, apply=apply)
    except gitlab.FetchError as error:
        return error.code
    except ValidationError as error:
        if "лимит хранилища" in str(error):
            raise DiscoveryError("Devard credential storage limit reached") from None
        return "connection_failed"
    if empty:
        return "added_empty" if apply else "available_empty"
    return "added" if apply else "available"


def run(actor, org, url, token, apply):
    from core.authorization import is_system_admin
    from core.gitlab_credentials import origin

    if not is_system_admin(actor) or not url.startswith("https://") or origin(url) != url:
        raise DiscoveryError("Active Devard administrator and canonical HTTPS origin required")
    if (
        not 8 <= len(token) <= 4096
        or not token.isascii()
        or not token.isprintable()
        or " " in token
    ):
        raise DiscoveryError("Invalid token format")
    totals = Counter()
    for row in discover(url, token):
        outcome = connect(actor, org, url, token, row, apply)
        totals[outcome] += 1
        print(f"GitLab #{row['id']}  {outcome}", flush=True)
    print("Projects", totals.total(), dict(totals), flush=True)
    return int(
        bool(totals.keys() - {"added", "available", "added_empty", "available_empty", "existing"})
    )


def main():
    from infra.production.entry import setup

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--organization", required=True)
    parser.add_argument("--actor", required=True)
    parser.add_argument("--url", required=True)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    setup()
    from core.models import Organization
    from django.conf import settings
    from django.contrib.auth import get_user_model

    actor = get_user_model().objects.get(username=args.actor)
    org = Organization.objects.get(id=args.organization)
    if not sys.stdin.isatty():
        raise DiscoveryError("An interactive terminal is required")
    warnings.simplefilter("error", getpass.GetPassWarning)
    lock = Path(settings.GITLAB_CONFIG_PATH).with_suffix(".import.lock")
    with lock.open("a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print("Import" if args.apply else "Preview", args.url, "organization", org.id)
        if args.apply:
            print("Devard will store the read token for connected projects.")
        return run(
            actor, org, args.url, getpass.getpass("GitLab read token (hidden): "), args.apply
        )


if __name__ == "__main__":
    try:
        sys.exit(main())
    except DiscoveryError as exc:
        sys.exit(str(exc))
    except Exception as exc:
        # Third-party exceptions may contain request data. Never print their bodies.
        sys.exit("Import stopped (" + type(exc).__name__ + ")")
