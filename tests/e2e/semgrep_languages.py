"""Real pinned scanner assertions for multilingual positive/negative cases through platform."""

import io
import json
import os
import sys
import time
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
sys.path.insert(0, str(ROOT / "apps/api"))
import django  # noqa: E402

django.setup()
from core.models import Observation, Project  # noqa: E402
from core.services import create_run, upload_snapshot  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402

user = get_user_model().objects.get(username="developer")
state = json.loads((ROOT / ".local/acceptance-state.json").read_text())
project = Project.objects.get(id=state["projects"]["static"])
expected = set()
data = io.BytesIO()
with zipfile.ZipFile(data, "w") as archive:
    for source in sorted((ROOT / "tests/scanners/semgrep").glob("*")):
        if not source.is_file():
            continue
        archive.writestr(source.name, source.read_bytes())
        for index, line in enumerate(source.read_text().splitlines(), 1):
            if line.strip().startswith(("// ruleid:", "# ruleid:")):
                expected.add((source.name, index + 1, line.split("ruleid:", 1)[1].strip()))
snapshot = upload_snapshot(user, project.id, SimpleUploadedFile("languages.zip", data.getvalue()))
run, _ = create_run(
    user, project.id, snapshot.id, "languages-" + uuid.uuid4().hex, selected_scanners=["semgrep"]
)
for _ in range(180):
    run.refresh_from_db()
    if run.status in {"completed", "partial", "failed", "timed_out", "cancelled"}:
        break
    time.sleep(1)
assert run.status in {"completed", "partial"}, (run.id, run.status, run.coverage)
actual = {
    (o.location["path"], o.location["start_line"], o.location["rule_id"])
    for o in Observation.objects.filter(attempt__job__run=run)
}
tested_rules = {rule for _, _, rule in expected}
assert {row for row in actual if row[2] in tested_rules} == expected, (actual, expected)
result = {
    "run_id": str(run.id),
    "status": run.status,
    "observations": sorted(actual),
    "profile": run.profile,
}
(ROOT / ".local/evidence/semgrep-languages.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result))
