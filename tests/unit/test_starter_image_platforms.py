"""Pinned registry indexes must cover both supported CPUs, preserving ARM images."""

import hashlib
import json
from pathlib import Path

import pytest

from infra.production.starter_dast import IMAGES as DAST
from infra.production.starter_profiles import IMAGES as STATIC

ARM_MANIFESTS = {
    "trivy": "6e878e5168fe4b209103047f6f4cc5805c3d500f12b417a28e25fa1fbdebd3ad",
    "zap": "0b8847b2c722b16f0964431aabcbb499560a1f17e8698d52326d82db29efac1d",
    "nuclei": "f1c96471d38ee2d55e308dd4a20aac0cc983d4cf2e1caa3e12282bf444573c51",
    "nikto": "180963f87e3cea646fb5a3d891338acaa225d52476537622626d9748c0670e3b",
}


@pytest.mark.parametrize("scanner", ARM_MANIFESTS)
def test_pinned_registry_index_supports_both_architectures(scanner):
    raw = (
        Path(__file__).parents[1] / "fixtures/scanner_manifests" / (scanner + ".json")
    ).read_bytes()
    image = {**STATIC, **DAST}[scanner]
    assert image.split("@")[1] == "sha256:" + hashlib.sha256(raw).hexdigest()
    manifests = {
        row["platform"]["architecture"]: row["digest"]
        for row in json.loads(raw)["manifests"]
        if row.get("platform", {}).get("os") == "linux"
    }
    assert {"arm64", "amd64"} <= manifests.keys()
    assert manifests["arm64"] == "sha256:" + ARM_MANIFESTS[scanner]
    assert manifests["amd64"] != manifests["arm64"]
