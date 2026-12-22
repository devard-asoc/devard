"""External inventory admission into the same fenced Grype/Trivy pipeline."""

import hashlib
import json
import tempfile
import uuid
import zipfile
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from scanners.adapters.inventory_checks import component_warning

from .authorization import authorize
from .models import (
    SBOM,
    Artifact,
    AuditEvent,
    JobAttempt,
    OutboxEvent,
    Project,
    SBOMComponent,
    ScannerJob,
    ScanRun,
    SourceSnapshot,
)
from .profile import inventory_profile
from .services import Conflict
from .storage import MAX_REPORT, store


def normalize(raw):
    """Keep package IDs, relationships and licensing; never claim the import was run by Syft."""
    if len(raw) > MAX_REPORT:
        raise ValueError("SBOM exceeds 20 MiB")
    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            raise ValueError()
        if doc.get("bomFormat") == "CycloneDX" and doc.get("specVersion") in {"1.4", "1.5", "1.6", "1.7"}:
            source_format = "CycloneDX " + doc["specVersion"]
            components = doc.get("components", [])
            dependencies = doc.get("dependencies", [])
        elif doc.get("spdxVersion") in {"SPDX-2.2", "SPDX-2.3"}:
            source_format = doc["spdxVersion"]
            components = []
            for item in doc.get("packages", []):
                purls = [ref["referenceLocator"] for ref in item.get("externalRefs", []) if ref.get("referenceType") == "purl"]
                if len(set(purls)) > 1:
                    raise ValueError()
                component = {"type": "library", "bom-ref": item["SPDXID"], "name": item["name"]}
                if item.get("versionInfo"):
                    component["version"] = item["versionInfo"]
                if purls:
                    component["purl"] = purls[0]
                license_value = item.get("licenseConcluded", item.get("licenseDeclared"))
                if license_value and license_value not in {"NOASSERTION", "NONE"}:
                    component["licenses"] = [{"expression": license_value}]
                components.append(component)
            edges = {}
            for rel in doc.get("relationships", []):
                if rel["relationshipType"] == "DEPENDS_ON":
                    edges.setdefault(rel["spdxElementId"], []).append(rel["relatedSpdxElement"])
                elif rel["relationshipType"] == "DEPENDENCY_OF":
                    edges.setdefault(rel["relatedSpdxElement"], []).append(rel["spdxElementId"])
            dependencies = [{"ref": key, "dependsOn": sorted(set(values))} for key, values in edges.items()]
        else:
            raise ValueError()
        if not isinstance(components, list) or not 1 <= len(components) <= 50000:
            raise ValueError()
        rows, canonical, refs, warnings = [], [], set(), set()
        for item in components:
            ref = item.get("bom-ref")
            name, version, purl = item["name"], item.get("version"), item.get("purl")
            if not isinstance(ref, str) or not ref.strip() or len(ref) > 512 or ref in refs:
                raise ValueError()
            if not isinstance(name, str) or not name.strip() or len(name) > 512:
                raise ValueError()
            if version is not None and (not isinstance(version, str) or len(version) > 512):
                raise ValueError()
            if purl is not None and (not isinstance(purl, str) or not purl.startswith("pkg:") or len(purl) > 4096):
                raise ValueError()
            refs.add(ref)
            licenses = []
            for license_row in item.get("licenses", []):
                value = license_row.get("expression") or license_row.get("license", {}).get("id") or license_row.get("license", {}).get("name")
                if not isinstance(value, str) or not 1 <= len(value) <= 512:
                    raise ValueError()
                licenses.append(value)
            rows.append({"ref": ref, "name": name, "version": version, "purl": purl, "licenses": sorted(set(licenses))})
            canonical.append({key: item[key] for key in ("type", "bom-ref", "group", "name", "version", "purl", "cpe", "licenses", "hashes", "properties") if key in item})
            if warning := component_warning(version, purl):
                warnings.add(warning)
        if not isinstance(dependencies, list) or len(dependencies) > 50000:
            raise ValueError()
        # A document root is allowed, but dangling package edges are not silently invented.
        roots = {d["ref"] for d in dependencies} - refs
        if len(roots) > 1:
            raise ValueError()
        for dependency in dependencies:
            if not isinstance(dependency["dependsOn"], list) or any(key not in refs for key in dependency["dependsOn"]):
                raise ValueError()
        normalized = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": canonical, "dependencies": dependencies}
        if doc.get("metadata", {}).get("component"):
            normalized["metadata"] = {"component": doc["metadata"]["component"]}
        elif roots:
            normalized["metadata"] = {"component": {"type": "application", "name": "Imported inventory", "bom-ref": next(iter(roots))}}
        return normalized, rows, sorted(warnings), source_format
    except (KeyError, TypeError, AttributeError, RecursionError, ValueError):
        raise ValueError("Expected bounded CycloneDX 1.4–1.7 or SPDX 2.2/2.3 JSON with unique package IDs") from None


def admit(user, project_id, raw, key, *, provenance=None):
    authorize(user, project_id, "source:read")
    authorize(user, project_id, "scan:run:static")
    if not isinstance(key, str) or not 1 <= len(key) <= 128:
        raise ValidationError("Idempotency-Key required")
    try:
        document, components, warnings, source_format = normalize(raw)
    except ValueError as exc:
        raise ValidationError(str(exc)) from None
    original_sha = hashlib.sha256(raw).hexdigest()
    provenance = provenance or {"kind": "sbom"}
    request_sha = hashlib.sha256(json.dumps([original_sha, provenance], sort_keys=True).encode()).hexdigest()
    profiles = {scanner: inventory_profile(scanner) for scanner in ("grype", "trivy") if scanner == "grype" or "*" in settings.TRIVY_PROJECT_IDS or str(project_id) in settings.TRIVY_PROJECT_IDS}
    if not all(profiles.values()):
        raise ValidationError("Verified SCA profiles are required")
    keys = []
    try:
        with transaction.atomic():
            project = authorize(user, project_id, "scan:run:static")
            Project.objects.select_for_update().get(pk=project_id)
            previous = ScanRun.objects.filter(project=project, idempotency_key=key).first()
            if previous:
                if previous.created_by_id != user.id or previous.request_sha256 != request_sha:
                    raise Conflict()
                return previous, False
            now = timezone.now()
            report = json.dumps(document, separators=(",", ":")).encode()
            with tempfile.TemporaryDirectory() as directory:
                archive = Path(directory) / "snapshot.zip"
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zipfile_out:
                    zipfile_out.writestr("imported-sbom.json", raw)
                snapshot_key, report_key = "snapshots/" + uuid.uuid4().hex + ".zip", "reports/" + uuid.uuid4().hex + ".json"
                store().put_file(snapshot_key, archive)
                keys.append(snapshot_key)
                report_file = Path(directory) / "sbom.json"
                report_file.write_bytes(report)
                store().put_file(report_key, report_file)
                keys.append(report_key)
                snapshot = SourceSnapshot.objects.create(project=project, uploaded_by=user, object_key=snapshot_key, archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(), manifest=[{"path": "imported-sbom.json", "bytes": len(raw)}], origin={**provenance, "sbom_sha256": original_sha, "format": source_format})
            run = ScanRun.objects.create(project=project, snapshot=snapshot, created_by=user, idempotency_key=key, request_sha256=request_sha, profile={"id": "external-inventory-v1", "runtime_ready": True, "input_kind": provenance["kind"]}, status="queued")
            coverage = "partial" if warnings else "complete"
            parent = ScannerJob.objects.create(run=run, scanner="sbom-import", profile={"id": "external-inventory-v1", "scanner_version": "1", "image": "", "rules_sha256": original_sha}, status="succeeded", coverage=coverage)
            attempt = JobAttempt.objects.create(job=parent, runner_id="inventory-admission", fencing_token=0, status="succeeded", lease_expires_at=now, hard_deadline=now + timedelta(seconds=1), finished_at=now, exit_code=0)
            artifact = Artifact.objects.create(attempt=attempt, object_key=report_key, sha256=hashlib.sha256(report).hexdigest(), size=len(report))
            sbom = SBOM.objects.create(job=parent, artifact=artifact, spec_version="1.6", component_count=len(components), coverage=coverage, warnings=warnings, provenance={**provenance, "scanner": "external-import", "original_format": source_format, "original_sha256": original_sha, "report_sha256": artifact.sha256})
            SBOMComponent.objects.bulk_create([SBOMComponent(sbom=sbom, **row) for row in components], batch_size=500)
            for scanner, profile in profiles.items():
                ScannerJob.objects.create(run=run, scanner=scanner, depends_on=parent, input_artifact=artifact, profile=profile, status="queued", max_attempts=2)
            AuditEvent.objects.create(project=project, actor=user, action="sbom.imported", resource_id=sbom.id)
            OutboxEvent.objects.create(run=run, kind="run.created", payload={"status": run.status})
            return run, True
    except BaseException:
        for stored_key in keys:
            store().delete(stored_key)
        raise


class Import(APIView):
    def post(self, request, id):
        authorize(request.user, id, "source:read")
        upload = request.FILES.get("sbom")
        if upload is None or upload.size > MAX_REPORT:
            raise ValidationError("Upload an SBOM JSON file up to 20 MiB")
        run, created = admit(request.user, id, upload.read(MAX_REPORT + 1), request.headers.get("Idempotency-Key"))
        return Response({"id": str(run.id), "status": run.status}, status=201 if created else 200)
