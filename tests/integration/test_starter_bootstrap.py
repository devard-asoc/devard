import json
from pathlib import Path

import pytest
from core.management.commands import bootstrap_starter
from core.models import Organization, Project
from core.runner_models import RunnerIdentity
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.mark.parametrize("with_dast", [False, True])
def test_starter_is_idempotent_scoped_and_respects_revocation(
    tmp_path, monkeypatch, settings, with_dast
):
    starter = tmp_path / "starter"
    starter.mkdir()
    settings.DAST_CONFIG_PATH = tmp_path / "dast.json"
    if with_dast:
        (starter / "dast-profiles.json").write_text(
            json.dumps({"scanners": {}, "runtime_image": "fixture"})
        )
    admin = tmp_path / "admin.json"
    admin.write_text(json.dumps({"username": "starter-admin"}))
    get_user_model().objects.create_user(username="starter-admin", is_superuser=True)
    real_path = Path
    monkeypatch.setattr(
        bootstrap_starter,
        "Path",
        lambda p: (
            starter if p == "/starter" else admin if p == "/runtime/admin.json" else real_path(p)
        ),
    )
    monkeypatch.setattr("infra.production.configure.os.chown", lambda *args: None)
    call_command("bootstrap_starter")
    before = (starter / "identities.json").read_bytes()
    call_command("bootstrap_starter")
    assert (starter / "identities.json").read_bytes() == before
    assert Organization.objects.count() == Project.objects.count() == 1
    assert RunnerIdentity.objects.count() == (3 if with_dast else 2)
    if with_dast:
        dynamic = RunnerIdentity.objects.get(name="Built-in DAST runner")
        assert dynamic.admission == "pending" and dynamic.admitted_by is None
        binding = next(iter(json.loads(settings.DAST_CONFIG_PATH.read_text())["networks"].values()))
        assert binding["project_id"] == str(Project.objects.get().id)
        assert "origin" not in binding and "allowed_cidrs" not in binding
        assert json.loads((starter / "dast-identity.json").read_text())["scanners"] == [
            "nuclei",
            "zap",
            "nikto",
        ]
    row = RunnerIdentity.objects.get(name="Built-in static runner")
    assert row.project_id == Project.objects.get().id
    assert (
        row.scanners == sorted([*bootstrap_starter.IMAGES, "codeql"])
        and row.admission == "approved"
    )
    (starter / "started-at").write_text(str(int(timezone.now().timestamp())))
    with pytest.raises(CommandError, match="heartbeat"):
        call_command("bootstrap_starter", check=True)
    RunnerIdentity.objects.update(last_seen_at=timezone.now())
    call_command("bootstrap_starter", check=True)
    row.revoked_at = timezone.now()
    row.save()
    with pytest.raises(CommandError, match="revoked"):
        call_command("bootstrap_starter")
    row.refresh_from_db()
    assert row.revoked_at is not None
