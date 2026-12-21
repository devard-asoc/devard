import secrets

from django.conf import settings
from django.core import signing
from django.db import transaction
from django.http import FileResponse, Http404
from django.utils import timezone
from rest_framework.exceptions import AuthenticationFailed, ValidationError
from rest_framework.parsers import BaseParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from . import execution, runner_identities, runner_pools
from .models import JobAttempt, Project
from .profile import RULES_PATH
from .runner_models import RunnerAttemptBinding, RunnerIdentity
from .storage import MAX_SOURCE, store


class RunnerView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def dispatch(self, request, *args, **kwargs):
        # Project -> identity -> run/attempt is shared with rotate/revoke. The lock
        # admits one complete callback before revocation, or rejects it afterward.
        with transaction.atomic():
            return super().dispatch(request, *args, **kwargs)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            raise AuthenticationFailed()
        token = header.removeprefix("Bearer ")
        self.runner = None
        if "id" not in kwargs:
            if token.startswith("asoc_runner_"):
                self.runner = runner_identities.authenticate(token, lock=True)
                return
            if (
                not getattr(settings, "RUNNER_ALLOW_LEGACY_BOOTSTRAP", False)
                or not settings.RUNNER_TOKEN
                or not secrets.compare_digest(token.encode(), settings.RUNNER_TOKEN.encode())
            ):
                raise AuthenticationFailed("Runner enrollment required")
            return
        try:
            claims = signing.loads(token, salt="runner-job", max_age=360)
            attempt = JobAttempt.objects.select_related("job__run").get(id=kwargs["id"])
            Project.objects.select_for_update(no_key=True).get(id=attempt.job.run.project_id)
            expected = {
                "attempt": str(attempt.id),
                "runner": attempt.runner_id,
                "fence": attempt.fencing_token,
            }
            binding = RunnerAttemptBinding.objects.filter(attempt=attempt).first()
            if binding:
                runner = (
                    RunnerIdentity.objects.select_for_update(of=("self",))
                    .select_related("project", "created_by")
                    .get(id=binding.runner_id)
                )
                if (
                    not runner_identities.usable(runner)
                    or binding.credential_revision != runner.revision
                    or not runner_pools.worker_permits(runner, attempt.job.run.project_id)
                    or attempt.job.scanner not in runner.scanners
                ):
                    raise ValueError()
                expected.update(runner_identity=str(runner.id), runner_revision=runner.revision)
                self.runner = runner
            elif (
                not getattr(settings, "RUNNER_ALLOW_LEGACY_BOOTSTRAP", False)
                or RunnerIdentity.objects.filter(project_id=attempt.job.run.project_id).exists()
            ):
                raise ValueError()
            if claims != expected:
                raise ValueError()
            self.attempt = attempt
        except (signing.BadSignature, JobAttempt.DoesNotExist, ValueError):
            raise AuthenticationFailed("Attempt identity expired or revoked") from None


class Lease(RunnerView):
    def post(self, request):
        if not isinstance(request.data, dict):
            raise ValidationError("Expected object")
        if set(request.data) - {"runner_id", "scanners"}:
            raise ValidationError("Unexpected lease fields")
        runner_id = request.data.get("runner_id")
        if not isinstance(runner_id, str) or not 1 <= len(runner_id) <= 200:
            raise ValidationError("runner_id required")
        scanners = request.data.get("scanners", ["semgrep"])
        if (
            not isinstance(scanners, list)
            or not scanners
            or any(
                not isinstance(s, str) or s not in {"semgrep", "gitleaks", "syft", "grype", "trivy", "osv", "checkov", "codeql"}
                for s in scanners
            )
        ):
            raise ValidationError("Unknown scanner capability")
        if self.runner:
            if set(scanners) - set(self.runner.scanners):
                raise ValidationError("Scanner capability not enrolled")
            runner_pools.touch(self.runner)
            if not runner_pools.available(self.runner):
                return Response(status=204)
            job = execution.lease(
                "registered:" + str(self.runner.id),
                scanners,
                run_scope={"project_id__in": runner_pools.worker_projects(self.runner)},
                runner_identity=self.runner,
            )
            self.runner.last_seen_at = timezone.now()
            self.runner.save(update_fields=["last_seen_at"])
        else:
            job = execution.lease(
                runner_id,
                scanners,
                exclude_project_ids=list(
                    RunnerIdentity.objects.values_list("project_id", flat=True)
                ),
            )
        return Response(job) if job is not None else Response(status=204)


class Heartbeat(RunnerView):
    def post(self, request, id):
        if not isinstance(request.data, dict):
            raise ValidationError("Expected heartbeat object")
        return Response(execution.heartbeat(id, request.data) if request.data else execution.heartbeat(id))


class Input(RunnerView):
    def get(self, request, id):
        execution.check_live(self.attempt, self.attempt.job.run)
        snapshot = self.attempt.job.run.snapshot
        artifact = self.attempt.job.input_artifact
        try:
            source = store().open(
                artifact.object_key if artifact else snapshot.object_key, MAX_SOURCE
            )
        except FileNotFoundError:
            raise Http404 from None
        return FileResponse(source, as_attachment=True, filename="source.zip")


class Rules(RunnerView):
    def get(self, request, id):
        execution.check_live(self.attempt, self.attempt.job.run)
        path = RULES_PATH
        if self.attempt.job.scanner == "gitleaks":
            from scanners.adapters.gitleaks.parser import RULES_PATH as path
        if self.attempt.job.scanner in {"syft", "grype", "trivy", "osv", "checkov"}:
            path = settings.BASE_DIR / f"scanners/adapters/{self.attempt.job.scanner}/config.yaml"
        return FileResponse(path.open("rb"))


class ReportParser(BaseParser):
    media_type = "application/octet-stream"

    def parse(self, stream, media_type=None, parser_context=None):
        from scanners.adapters.semgrep.parser import MAX_REPORT

        content = stream.read(MAX_REPORT + 1)
        if len(content) > MAX_REPORT:
            raise ValidationError("Report too large")
        return content


class Report(RunnerView):
    parser_classes = [ReportParser]

    def put(self, request, id):
        artifact = execution.store_report(id, request.data)
        return Response({"id": str(artifact.id), "sha256": artifact.sha256})


class Finalize(RunnerView):
    def post(self, request, id):
        return Response(execution.finalize(id, request.data))


class RedactionKey(RunnerView):
    def post(self, request, id):
        execution.check_live(self.attempt, self.attempt.job.run)
        if self.attempt.job.scanner != "gitleaks":
            raise ValidationError("Gitleaks attempt required")
        from .secret_keys import project_key

        response = Response(project_key(self.attempt.job.run.project_id))
        response["Cache-Control"] = "no-store"
        return response
