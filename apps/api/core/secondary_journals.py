"""Read-only journals for jobs and imports that can exist without a static run."""

from django.shortcuts import get_object_or_404
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize, has_permission
from .dast_models import DastRun
from .models import PersonalCodeQLJob, RegistryImport, ScanRun, SourceImport
from .personal_codeql import permitted
from .scan_journal import secondary_journal
from .tracker_models import SonarSubmission


def _journal_project(user, project_id, permission="run:read"):
    project = authorize(user, project_id, permission)
    if not has_permission(user, project, "logs:read"):
        raise PermissionDenied()
    return project


def _journal(obj, stream, *, scanner=None):
    return Response(
        secondary_journal(obj, stream, scanner=scanner),
        headers={"Cache-Control": "private, no-store"},
    )


class DastJournal(APIView):
    def get(self, request, id, run_id):
        project = _journal_project(request.user, id)
        run = get_object_or_404(
            DastRun.objects.defer("profile", "health"), pk=run_id, target__project=project
        )
        return _journal(run, "dast", scanner=run.scanner)


class PersonalJournal(APIView):
    def get(self, request, id, job_id):
        project = _journal_project(request.user, id, "source:read")
        if not permitted(request.user, project):
            raise PermissionDenied()
        job = get_object_or_404(
            PersonalCodeQLJob.objects.defer("profile", "report"),
            pk=job_id,
            owner=request.user,
            snapshot__project=project,
        )
        return _journal(job, "personal", scanner="codeql")


class SonarJournal(APIView):
    def get(self, request, id, job_id):
        run = get_object_or_404(
            ScanRun.objects.only("project_id"), pk=id, project__in=accessible_projects(request.user)
        )
        _journal_project(request.user, run.project_id)
        job = get_object_or_404(SonarSubmission.objects.defer("ci_evidence"), pk=job_id, run=run)
        return _journal(job, "sonar", scanner="sonar")


class ImportJournal(APIView):
    def get(self, request, id, import_id):
        project = _journal_project(request.user, id)
        row = get_object_or_404(
            SourceImport.objects.defer("review_context"), pk=import_id, project=project
        )
        return _journal(row, "import")


class RegistryJournal(APIView):
    def get(self, request, id, import_id):
        project = _journal_project(request.user, id)
        row = get_object_or_404(RegistryImport, pk=import_id, project=project)
        return _journal(row, "registry")
