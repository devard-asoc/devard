"""Read SonarQube quality for a specific recorded revision of a bound GitLab project."""

import re
from datetime import datetime

from django.http import Http404
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize
from .integration_http import RemoteMissing, Unavailable, read_json
from .models import ScanRun


def summary(config, source, *, analysis_id=None):
    sha = source.get("commit_sha")
    if not config:
        return {"state": "unconfigured"}
    if config.get("managed_starter") is True:
        config = {**config, "gitlab_project_id": source.get("remote_project_id"),
            "gitlab_instance_url": source.get("instance_url")}
    try:
        project_key = config["project_key"]
        if (
            not re.fullmatch(r"[A-Za-z0-9_.:-]{1,400}", project_key)
            or not isinstance(config["gitlab_instance_url"], str)
            or type(config["gitlab_project_id"]) is not int
            or not isinstance(config["gitlab_ref"], str)
        ):
            raise ValueError
        if (
            source.get("kind") != "gitlab"
            or not isinstance(sha, str)
            or not re.fullmatch(r"[0-9a-f]{40}", sha)
            or type(source.get("remote_project_id")) is not int
            or source.get("remote_project_id") != config["gitlab_project_id"]
            or source.get("instance_url") != config["gitlab_instance_url"]
            or source.get("ref") != config["gitlab_ref"]
        ):
            return {"state": "outside_binding"}
        analyses = read_json(
            config,
            "/api/project_analyses/search",
            {"project": project_key, "ps": 100, "p": 1},
            limit=2 * 1024 * 1024,
        )
        records = analyses["analyses"]
        if not isinstance(records, list) or len(records) > 100:
            raise ValueError
        match = next(
            (
                row
                for row in records
                if row.get("revision") == sha
                and (analysis_id is None or row.get("key") == analysis_id)
            ),
            None,
        )
        if match is None:
            return {"state": "not_found", "commit_sha": sha}
        analysis = match["key"]
        if not isinstance(analysis, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", analysis):
            raise ValueError
        reported_at = datetime.fromisoformat(match["date"])
        if reported_at.utcoffset() is None:
            raise ValueError
        result = read_json(config, "/api/qualitygates/project_status", {"analysisId": analysis})
        status = result["projectStatus"]["status"]
        if status not in {"OK", "WARN", "ERROR", "NONE"}:
            raise ValueError
        return {
            "state": "found",
            "project_key": project_key,
            "analysis_id": analysis,
            "commit_sha": sha,
            "analyzed_at": reported_at.isoformat(),
            "status": status,
        }
    except (TypeError, ValueError, KeyError, AttributeError, RemoteMissing):
        raise Unavailable() from None


class SonarSummary(APIView):
    def get(self, request, id):
        run = (
            ScanRun.objects.filter(id=id, project__in=accessible_projects(request.user))
            .select_related("project", "snapshot")
            .first()
        )
        if run is None:
            raise Http404
        authorize(request.user, run.project_id, "run:read")
        from .sonar_ci import capture

        evidence = capture(run)
        if evidence is None:
            from .sonar_execution import summary_binding

            evidence = summary(summary_binding(run), run.snapshot.origin or {})
        response = Response(evidence)
        response["Cache-Control"] = "private, no-store"
        return response
