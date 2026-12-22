import uuid

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models


class Entity(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        abstract = True


class Organization(Entity):
    name = models.CharField(max_length=200)


class Group(Entity):
    organization = models.ForeignKey(Organization, on_delete=models.PROTECT)
    parent = models.ForeignKey("self", null=True, blank=True, on_delete=models.PROTECT)
    name = models.CharField(max_length=200)

    def clean(self):
        seen = {self.id}
        parent = self.parent
        while parent is not None:
            if parent.id in seen or len(seen) > 32:
                raise ValidationError("Group cycle or depth limit")
            if parent.organization_id != self.organization_id:
                raise ValidationError("Cross-organization parent forbidden")
            seen.add(parent.id)
            parent = parent.parent

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)


class Project(Entity):
    security_revision = models.PositiveIntegerField(default=0)
    technology_stack = models.CharField(max_length=200, blank=True)
    team_name = models.CharField(max_length=200, blank=True)
    organization = models.ForeignKey(Organization, on_delete=models.PROTECT)
    group = models.ForeignKey(Group, null=True, blank=True, on_delete=models.PROTECT)
    name = models.CharField(max_length=200)

    def clean(self):
        if self.group_id and self.group.organization_id != self.organization_id:
            raise ValidationError("Project group belongs to another organization")

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)


class ProjectFolder(Entity):
    """A shared portfolio path. It never participates in authorization or runner scope."""

    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)
    path = models.CharField(max_length=500)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["organization", "path"], name="portfolio_path_unique")
        ]


class ProjectPlacement(models.Model):
    # No row follows the connected GitLab namespace. A null folder pins a project to the root.
    project = models.OneToOneField(Project, primary_key=True, on_delete=models.CASCADE)
    folder = models.ForeignKey(ProjectFolder, null=True, on_delete=models.PROTECT)


class Membership(models.Model):
    class Role(models.TextChoices):
        VIEWER = "viewer"
        DEVELOPER = "developer"
        SECURITY_ANALYST = "security_analyst"
        MAINTAINER = "maintainer"
        OWNER = "owner"
        SECURITY_APPROVER = "security_approver"

    project = models.ForeignKey(Project, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=20, choices=Role.choices)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["project", "user", "role"], name="membership_role_unique"
            )
        ]


class OrganizationMembership(models.Model):
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(max_length=20, choices=[("owner", "Owner"), ("member", "Member")])

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["organization", "user"], name="org_membership_unique")
        ]


class GroupMembership(models.Model):
    group = models.ForeignKey(Group, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    role = models.CharField(
        max_length=32, choices=[*Membership.Role.choices, ("group_owner", "Group Owner")]
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["group", "user", "role"], name="group_membership_role_unique"
            )
        ]


class GroupAccessEvent(Entity):
    group = models.ForeignKey(Group, on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    subject = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="group_access_events"
    )
    role = models.CharField(max_length=32)
    action = models.CharField(max_length=32)


class SourceSnapshot(Entity):
    origin = models.JSONField(default=dict)
    language_percentages = models.JSONField(default=dict, db_default={}, blank=True)
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    archive_sha256 = models.CharField(max_length=64)
    object_key = models.CharField(max_length=200)
    manifest = models.JSONField()
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)


class ProjectBuildProfile(Entity):
    project = models.OneToOneField(Project, on_delete=models.PROTECT)
    data = models.JSONField(default=dict)
    revision = models.PositiveIntegerField(default=0)
    history = models.JSONField(default=list)


class RegistryImport(Entity):
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    reference = models.CharField(max_length=600)
    platform = models.CharField(max_length=40, default="linux/arm64")
    idempotency_key = models.CharField(max_length=128)
    status = models.CharField(max_length=20, default="queued")
    deadline = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    diagnostic_code = models.CharField(max_length=100, blank=True)
    run = models.ForeignKey("ScanRun", null=True, on_delete=models.PROTECT)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["project", "idempotency_key"], name="registry_import_idempotency")]


class ScanRun(Entity):
    orchestration = models.CharField(max_length=20, default="legacy")
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    snapshot = models.ForeignKey(SourceSnapshot, on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    idempotency_key = models.CharField(max_length=128)
    request_sha256 = models.CharField(max_length=64)
    profile = models.JSONField()
    status = models.CharField(max_length=20, default="pending")
    coverage = models.CharField(max_length=20, default="unknown")
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["project", "idempotency_key"], name="run_idempotency")
        ]
        indexes = [models.Index(fields=["project", "status"])]


class DependencyResolution(Entity):
    run = models.OneToOneField(ScanRun, on_delete=models.PROTECT)
    documents = models.JSONField(default=dict)
    diagnostics = models.JSONField(default=list)
    producer = models.CharField(max_length=100)
    sha256 = models.CharField(max_length=64)


class ScannerJob(Entity):
    depends_on = models.ForeignKey("self", null=True, blank=True, on_delete=models.PROTECT)
    input_artifact = models.ForeignKey("Artifact", null=True, blank=True, on_delete=models.PROTECT)
    diagnostic_code = models.CharField(max_length=100, blank=True)
    run = models.ForeignKey(ScanRun, on_delete=models.PROTECT, related_name="jobs")
    profile = models.JSONField(default=dict)
    coverage = models.CharField(max_length=20, default="unknown")
    required = models.BooleanField(default=True)
    max_attempts = models.PositiveSmallIntegerField(default=1)
    scanner = models.CharField(max_length=40, default="semgrep")
    status = models.CharField(max_length=20, default="queued")
    fencing_token = models.PositiveBigIntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["run", "scanner"], name="run_scanner_unique"),
            models.CheckConstraint(
                condition=models.Q(max_attempts__gte=1, max_attempts__lte=2),
                name="job_attempt_budget",
            ),
        ]


class JobAttempt(Entity):
    job = models.ForeignKey(ScannerJob, on_delete=models.PROTECT, related_name="attempts")
    attempt_number = models.PositiveSmallIntegerField(default=1)
    runner_id = models.CharField(max_length=200)
    fencing_token = models.PositiveBigIntegerField()
    lease_expires_at = models.DateTimeField()
    hard_deadline = models.DateTimeField()
    status = models.CharField(max_length=20, default="leased")
    finalize_sha256 = models.CharField(max_length=64, blank=True)
    exit_code = models.IntegerField(null=True)
    diagnostic_code = models.CharField(max_length=100, blank=True)
    finished_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["job", "attempt_number"], name="job_attempt_number"),
            models.UniqueConstraint(
                fields=["job"],
                condition=models.Q(status__in=["leased", "running", "collecting"]),
                name="job_one_active_attempt",
            ),
        ]


class OutboxEvent(Entity):
    run = models.ForeignKey(ScanRun, on_delete=models.PROTECT)
    kind = models.CharField(max_length=100)
    payload = models.JSONField(default=dict)
    delivered_at = models.DateTimeField(null=True)


class AuditEvent(Entity):
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    action = models.CharField(max_length=100)
    resource_id = models.UUIDField()


class Artifact(Entity):
    attempt = models.ForeignKey(JobAttempt, on_delete=models.PROTECT)
    object_key = models.CharField(max_length=200)
    sha256 = models.CharField(max_length=64)
    size = models.PositiveBigIntegerField()
    source_sensitive = models.BooleanField(default=True)


class Finding(Entity):
    class Status(models.TextChoices):
        OPEN = "open"
        CONFIRMED = "confirmed"
        IN_PROGRESS = "in_progress"
        RESOLVED = "resolved"
        REOPENED = "reopened"

    status = models.CharField(max_length=20, choices=Status.choices, default=Status.OPEN)
    disposition = models.CharField(
        max_length=20,
        choices=[("active", "Active"), ("false_positive", "False positive")],
        default="active",
    )
    triage_revision = models.PositiveIntegerField(default=0)
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    title = models.CharField(max_length=200)
    rule_id = models.CharField(max_length=200)
    path = models.TextField()
    severity = models.CharField(max_length=20)
    fingerprint = models.CharField(max_length=64, db_index=True)
    fingerprint_version = models.CharField(max_length=20, default="sast-v1")
    ambiguous = models.BooleanField(default=False)
    last_seen = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [models.Index(fields=["project", "severity"])]


class Observation(Entity):
    severity = models.CharField(max_length=20, default="unknown")
    attempt = models.ForeignKey(JobAttempt, on_delete=models.PROTECT)
    artifact = models.ForeignKey(Artifact, on_delete=models.PROTECT)
    result_index = models.PositiveIntegerField()
    provenance = models.JSONField()
    location = models.JSONField()
    original_severity = models.CharField(max_length=20)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["attempt", "result_index"], name="observation_result")
        ]


class Occurrence(Entity):
    finding = models.ForeignKey(Finding, on_delete=models.PROTECT)
    observation = models.OneToOneField(Observation, on_delete=models.PROTECT)
    snapshot = models.ForeignKey(SourceSnapshot, on_delete=models.PROTECT)


class Evidence(Entity):
    observation = models.OneToOneField(Observation, on_delete=models.PROTECT)
    snippet = models.TextField()


class ExternalIdentity(Entity):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    issuer = models.URLField(max_length=500)
    subject = models.CharField(max_length=255)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["issuer", "subject"], name="oidc_identity_unique")
        ]


class SBOM(Entity):
    job = models.OneToOneField(ScannerJob, on_delete=models.PROTECT)
    artifact = models.OneToOneField(Artifact, on_delete=models.PROTECT)
    spec_version = models.CharField(max_length=20)
    component_count = models.PositiveIntegerField()
    coverage = models.CharField(max_length=20)
    warnings = models.JSONField(default=list)
    provenance = models.JSONField(default=dict)


class SBOMComponent(Entity):
    sbom = models.ForeignKey(SBOM, on_delete=models.PROTECT, related_name="components")
    ref = models.CharField(max_length=512)
    name = models.CharField(max_length=512)
    version = models.CharField(max_length=512, null=True)
    purl = models.TextField(null=True)
    licenses = models.JSONField(default=list)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["sbom", "ref"], name="sbom_component_ref")]


class TriageDecision(Entity):
    finding = models.ForeignKey(Finding, on_delete=models.PROTECT, related_name="triage_decisions")
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    revision = models.PositiveIntegerField()
    previous_status = models.CharField(max_length=20)
    status = models.CharField(max_length=20)
    previous_disposition = models.CharField(max_length=20)
    disposition = models.CharField(max_length=20)
    reason = models.TextField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["finding", "revision"], name="finding_triage_revision")
        ]


class PolicyVersion(Entity):
    version = models.CharField(max_length=80, unique=True)
    sha256 = models.CharField(max_length=64)
    document = models.JSONField()


class GateEvaluation(Entity):
    run = models.ForeignKey(ScanRun, on_delete=models.PROTECT, related_name="gate_evaluations")
    policy = models.ForeignKey(PolicyVersion, on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    evaluated_at = models.DateTimeField()
    expires_at = models.DateTimeField(null=True)
    status = models.CharField(max_length=20)
    inputs = models.JSONField()
    input_sha256 = models.CharField(max_length=64)
    reasons = models.JSONField()


class RepositoryConnection(Entity):
    project = models.OneToOneField(Project, on_delete=models.PROTECT)
    secret_ref = models.CharField(max_length=100)
    instance_id = models.CharField(max_length=100)
    remote_project_id = models.PositiveBigIntegerField()
    repository_path = models.CharField(max_length=500)
    web_url = models.URLField(max_length=1000)
    default_branch = models.CharField(max_length=200)
    languages = models.JSONField(default=list)
    repository_empty = models.BooleanField(null=True)
    language_percentages = models.JSONField(default=dict, db_default={}, blank=True)
    allowed_refs = models.JSONField()
    verified_at = models.DateTimeField()
    revision = models.PositiveIntegerField(default=1)


class OrganizationScanBatch(Entity):
    organization = models.ForeignKey(Organization, on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    idempotency_key = models.CharField(max_length=128)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "created_by", "idempotency_key"], name="org_scan_request"
            )
        ]
        indexes = [models.Index(fields=["organization", "created_by", "-created_at"])]


class OrganizationScanProject(Entity):
    """Durable discovery cursor. A worker leases just one GitLab listing at a time."""

    batch = models.ForeignKey(OrganizationScanBatch, related_name="projects", on_delete=models.PROTECT)
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    connection = models.ForeignKey(RepositoryConnection, null=True, on_delete=models.PROTECT)
    connection_revision = models.PositiveIntegerField(null=True)
    page = models.PositiveIntegerField(default=1)
    lease_until = models.DateTimeField(null=True)
    status = models.CharField(max_length=16, default="pending")
    diagnostic_code = models.CharField(max_length=100, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["batch", "project"], name="org_scan_project")
        ]
        indexes = [models.Index(fields=["status", "page", "created_at"])]


class SourceImport(Entity):
    batch_project = models.ForeignKey(
        OrganizationScanProject, null=True, related_name="imports", on_delete=models.PROTECT
    )
    all_static = models.BooleanField(default=False, db_default=False)
    historical = models.BooleanField(default=False)
    review_context = models.JSONField(default=dict)
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    connection = models.ForeignKey(RepositoryConnection, on_delete=models.PROTECT)
    connection_revision = models.PositiveIntegerField()
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    ref = models.CharField(max_length=200)
    expected_sha = models.CharField(max_length=40, blank=True)
    commit_sha = models.CharField(max_length=40, blank=True)
    idempotency_key = models.CharField(max_length=128)
    request_sha256 = models.CharField(max_length=64)
    status = models.CharField(max_length=20, default="queued")
    diagnostic_code = models.CharField(max_length=100, blank=True)
    started_at = models.DateTimeField(null=True)
    deadline = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    run = models.OneToOneField(ScanRun, null=True, on_delete=models.PROTECT)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["project", "idempotency_key"], name="import_idempotency"
            ),
            models.UniqueConstraint(
                fields=["batch_project", "ref"], name="org_scan_branch"
            )
        ]


class CIToken(Entity):
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    connection = models.ForeignKey(RepositoryConnection, on_delete=models.PROTECT)
    connection_revision = models.PositiveIntegerField()
    issued_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    name = models.CharField(max_length=100)
    token_sha256 = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True)


class CICheck(Entity):
    token = models.ForeignKey(CIToken, null=True, on_delete=models.PROTECT)
    trust = models.ForeignKey("CITrust", null=True, on_delete=models.PROTECT)
    trust_revision = models.PositiveIntegerField(null=True)
    job_id = models.PositiveBigIntegerField(null=True)
    identity = models.JSONField(default=dict)
    source_import = models.OneToOneField(SourceImport, on_delete=models.PROTECT)
    pipeline_id = models.PositiveBigIntegerField()
    context = models.JSONField()
    policy = models.ForeignKey(PolicyVersion, on_delete=models.PROTECT)
    gate = models.OneToOneField(GateEvaluation, null=True, on_delete=models.PROTECT)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["token", "pipeline_id"], name="ci_pipeline_identity"),
            models.UniqueConstraint(fields=["trust", "job_id"], name="ci_oidc_job_identity"),
            models.CheckConstraint(
                condition=(
                    models.Q(token__isnull=False, trust__isnull=True, job_id__isnull=True)
                    | models.Q(token__isnull=True, trust__isnull=False, job_id__isnull=False)
                ),
                name="ci_identity_exclusive",
            ),
        ]


class CITrust(Entity):
    connection = models.OneToOneField(RepositoryConnection, on_delete=models.PROTECT)
    connection_revision = models.PositiveIntegerField()
    issued_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    config_path = models.CharField(max_length=1000)
    runner_ids = models.JSONField()
    enabled = models.BooleanField(default=True)
    revision = models.PositiveIntegerField(default=1)
    activated_at = models.DateTimeField()


class SecurityHold(Entity):
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="created_security_holds"
    )
    reason = models.TextField()
    expires_at = models.DateTimeField()
    mr_iid = models.PositiveBigIntegerField(null=True)
    released_at = models.DateTimeField(null=True)
    released_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        on_delete=models.PROTECT,
        related_name="released_security_holds",
    )
    release_reason = models.TextField(blank=True)


class MergeBroker(Entity):
    connection = models.OneToOneField(RepositoryConnection, on_delete=models.PROTECT)
    connection_revision = models.PositiveIntegerField()
    issued_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    secret_ref = models.CharField(max_length=100)
    target_ref = models.CharField(max_length=200)
    revision = models.PositiveIntegerField(default=1)
    enabled = models.BooleanField(default=True)


class MergeAttempt(Entity):
    project = models.ForeignKey(Project, on_delete=models.PROTECT)
    broker = models.ForeignKey(MergeBroker, on_delete=models.PROTECT)
    broker_revision = models.PositiveIntegerField()
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    mr_iid = models.PositiveBigIntegerField()
    expected_sha = models.CharField(max_length=40)
    idempotency_key = models.CharField(max_length=128)
    request_sha256 = models.CharField(max_length=64)
    status = models.CharField(max_length=20, default="pending")
    code = models.CharField(max_length=100, blank=True)
    gate = models.ForeignKey(GateEvaluation, null=True, on_delete=models.PROTECT)
    authorization = models.JSONField(default=dict)
    nonce_sha256 = models.CharField(max_length=64)
    deadline = models.DateTimeField(null=True)
    permit_new_sha = models.CharField(max_length=40, blank=True)
    permit_used_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["project", "idempotency_key"], name="merge_request_idempotency"
            )
        ]


from .dast_gate_models import DastGateEvaluation  # noqa: E402,F401
from .dast_models import DastOccurrence, DastRun, DastTarget  # noqa: E402,F401
from .finding_lifecycle_models import (  # noqa: E402,F401
    CorrelationEvent,
    CorrelationLink,
    FindingContextState,
    FindingLifecycleEvent,
    FindingReconciliation,
)
from .release_models import ReleasePublication  # noqa: E402,F401
from .runner_models import RunnerAttemptBinding, RunnerEnrollment, RunnerIdentity  # noqa: E402,F401
from .tracker_models import FindingIssue, IssueAttempt, IssueTracker, JiraIssueLink, SonarSubmission  # noqa: E402,F401
from .waiver_models import RiskWaiver  # noqa: E402,F401


class PersonalCodeQLJob(Entity):
    profile = models.JSONField(default=dict)
    snapshot = models.ForeignKey(SourceSnapshot, on_delete=models.PROTECT)
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    status = models.CharField(max_length=16, default="queued")
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    diagnostic = models.CharField(max_length=120, blank=True)
    findings = models.PositiveIntegerField(null=True)
    report = models.JSONField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["snapshot", "owner"],
                condition=models.Q(status__in=["queued","running"]),name="one_active_personal_codeql")
        ]


class CodeQLLocation(Entity):
    job = models.ForeignKey(PersonalCodeQLJob, on_delete=models.PROTECT)
    finding = models.ForeignKey(Finding, on_delete=models.PROTECT, related_name="codeql_locations")
    start_line = models.PositiveIntegerField(null=True)
    cwes = models.JSONField(default=list)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["job","finding"],name="codeql_finding_per_job")]


class FindingAssessment(Entity):
    fix_merge_request = models.URLField(max_length=1000, blank=True, default="")
    finding = models.OneToOneField(Finding, on_delete=models.PROTECT)
    assignee = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.PROTECT)
    team = models.CharField(max_length=200, blank=True)
    due_at = models.DateTimeField(null=True, blank=True)
    environment = models.CharField(max_length=20, default="unknown")
    exposure = models.CharField(max_length=20, default="unknown")
    business_impact = models.CharField(max_length=20, default="unknown")
    reachability = models.CharField(max_length=20, default="unknown")
    confidence = models.CharField(max_length=20, default="unknown")
    revision = models.PositiveIntegerField(default=0)


class FindingAssessmentChange(Entity):
    assessment = models.ForeignKey(FindingAssessment, on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    revision = models.PositiveIntegerField()
    reason = models.TextField()
    previous = models.JSONField()
    current = models.JSONField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["assessment", "revision"], name="finding_assessment_revision")]


class FindingTriagePolicy(Entity):
    organization = models.ForeignKey(Organization, on_delete=models.PROTECT)
    project = models.OneToOneField(Project, null=True, blank=True, on_delete=models.PROTECT)
    revision = models.PositiveIntegerField(default=1)
    data = models.JSONField()
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    reason = models.TextField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=['organization'], condition=models.Q(project__isnull=True), name='organization_triage_policy')]


class FindingTriagePolicyChange(Entity):
    policy = models.ForeignKey(FindingTriagePolicy, on_delete=models.PROTECT)
    revision = models.PositiveIntegerField()
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    data = models.JSONField()
    reason = models.TextField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=['policy', 'revision'], name='triage_policy_revision')]


class FindingNotification(Entity):
    recipient = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    assessment = models.ForeignKey(FindingAssessment, on_delete=models.PROTECT)
    assessment_revision = models.PositiveIntegerField()
    escalation_days = models.PositiveIntegerField(default=0)
    due_at = models.DateTimeField()
    read_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=['recipient', 'assessment', 'due_at', 'escalation_days'], name='finding_notification_delivery')]

from .environment_models import (  # noqa: E402,F401
    Environment,
    EnvironmentDeploymentAttestation,  # noqa: E402,F401
    EnvironmentOIDCChallenge,  # noqa: E402,F401
    EnvironmentOperation,
    EnvironmentSettings,
    EnvironmentTemplate,
)


class UserProfile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, primary_key=True, on_delete=models.CASCADE)
    display_name = models.CharField(max_length=100, blank=True)
    avatar = models.BinaryField(default=bytes, blank=True)
    avatar_revision = models.UUIDField(default=uuid.uuid4)


class SystemAuditEvent(Entity):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="system_actions")
    action = models.CharField(max_length=100)
    resource = models.CharField(max_length=200)
    reason = models.TextField()
    changes = models.JSONField(default=dict)
from .environment_models import EnvironmentRequest  # noqa: E402,F401


class FindingComment(Entity):
    finding = models.ForeignKey(Finding, on_delete=models.PROTECT, related_name="comments")
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    body = models.TextField()


class PasswordLoginWindow(models.Model):
    key = models.CharField(primary_key=True, max_length=64)
    started_at = models.DateTimeField(db_index=True)
    failures = models.PositiveIntegerField(default=0)

from .runner_models import RunnerPool  # noqa: E402,F401
from .scan_log_models import ScanLogEvent  # noqa: E402,F401
