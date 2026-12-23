"""Collect the final clean OIDC pipeline and verify replay of all saved OIDC gates."""

import json
import os
import sys

from gitlab_selfhosted_runtime import ROOT, private_json, result_for, wait_pipeline


def main():
    sha = json.loads((ROOT / ".local/evidence/gitlab-oidc-final-sha.json").read_text())["sha"]
    path = ROOT / ".local/evidence/gitlab-oidc.json"
    e = json.loads(path.read_text())
    e["final_clean"] = result_for(wait_pipeline(sha), "pass")
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.gates import OIDC_VERSIONS, verdict
    from core.models import GateEvaluation

    rows = GateEvaluation.objects.filter(policy__version__in=OIDC_VERSIONS).select_related(
        "policy"
    )
    assert rows.filter(policy__version="static-gitlab-oidc-v3").exists()
    for row in rows:
        assert verdict(row.inputs, row.policy.document)[:2] == (row.status, row.reasons)
    e["saved_gate_replays"] = rows.count()
    private_json(path, e)
    print("Final real OIDC pipeline passed; all saved OIDC gates replay identically", flush=True)


if __name__ == "__main__":
    main()
