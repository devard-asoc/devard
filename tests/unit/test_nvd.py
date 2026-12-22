"""Synthetic NVD feeds. No network or project data."""

import gzip
import hashlib
import json
from datetime import UTC, datetime, timedelta

import pytest

from integrations.advisories import nvd

YEAR = datetime.now(UTC).year
FIRST = f"CVE-{YEAR}-1000"
SECOND = f"CVE-{YEAR}-1001"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"


def record(key=FIRST, description="A synthetic test issue."):
    return {
        "cve": {
            "id": key,
            "vulnStatus": "Analyzed",
            "published": "2020-02-01T12:00:00",
            "lastModified": "2021-02-01T12:00:00",
            "descriptions": [
                {"lang": "fr", "value": "PRIVATE"},
                {"lang": "en", "value": description},
            ],
            "references": [{"url": "https://private.invalid/PRIVATE"}],
            "weaknesses": [
                {"description": [{"value": x} for x in ("CWE-20", "CWE-20", "NVD-CWE-noinfo")]}
            ],
            "metrics": {
                "cvssMetricV31": [{"type": "Primary", "cvssData": {"vectorString": VECTOR}}],
                "cvssMetricV40": [{"type": "Secondary", "cvssData": {"vectorString": V4}}],
            },
        }
    }


def feed(folder, rows, *, year=YEAR, now=None, override=None, tail=b"", **header):
    folder.mkdir(exist_ok=True)
    prefix = f"nvdcve-2.0-{year}"
    data = {
        "resultsPerPage": len(rows),
        "totalResults": len(rows),
        "startIndex": 0,
        "format": "NVD_CVE",
        "version": "2.0",
        **header,
        "vulnerabilities": rows,
    }
    plain = json.dumps(data, ensure_ascii=False).encode() + tail
    raw = gzip.compress(plain)
    meta = {
        "lastModifiedDate": (now or datetime.now(UTC)).isoformat(),
        "size": len(plain),
        "gzSize": len(raw),
        "zipSize": 1,
        "sha256": hashlib.sha256(plain).hexdigest().upper(),
        **(override or {}),
    }
    (folder / (prefix + ".meta")).write_text("\r\n".join(f"{k}:{v}" for k, v in meta.items()))
    (folder / (prefix + ".json.gz")).write_bytes(raw)


def test_offline_cli_bounded_stream_exact_lookup_and_public_fields_only(tmp_path, monkeypatch):
    source, cache = tmp_path / "feeds", tmp_path / "cache"
    monkeypatch.setattr(nvd.requests, "get", lambda *a, **kw: pytest.fail("network access"))
    monkeypatch.setattr(nvd, "CHUNK", 1)
    monkeypatch.setenv("APPSEC_ADVISORY_CACHE", str(cache))
    rejected = record(SECOND)
    rejected["cve"]["vulnStatus"] = "Rejected"
    feed(source, [record(description="A résumé issue. PRIVATE"), rejected])
    nvd.main(["--from-dir", str(source), "--start-year", str(YEAR), "--end-year", str(YEAR)])
    assert nvd.lookup([FIRST, SECOND, FIRST.lower(), FIRST + " OR 1", None]) == {
        FIRST: {
            "description": "A résumé issue.",
            "cwes": ["CWE-20"],
            "vector": VECTOR,
            "modified": "2021-02-01T12:00:00+00:00",
        }
    }
    assert b"PRIVATE" not in (cache / "nvd.sqlite").read_bytes()
    assert nvd.lookup([SECOND, FIRST.lower(), FIRST + " OR 1"]) == {}
    assert nvd.lookup([SECOND] * 128 + [FIRST]) == {}


def test_metrics_omit_malformed_and_restrict_text(tmp_path):
    item = record(description="See https://example.invalid/PRIVATE")
    metrics = item["cve"]["metrics"]
    metrics["cvssMetricV40"][0]["type"] = "Primary"
    other = record(SECOND, "Example <code>PRIVATE</code>")
    other["cve"]["metrics"] = {
        "cvssMetricV31": [{"type": "Primary", "cvssData": {"vectorString": "CVSS:3.1/PRIVATE"}}]
    }
    feed(tmp_path, [item, other])
    nvd.refresh(tmp_path, YEAR, YEAR, tmp_path)
    found = nvd.lookup([FIRST, SECOND], tmp_path)
    assert found[FIRST]["description"] is None and found[FIRST]["vector"] == V4
    assert found[SECOND]["description"] is None and found[SECOND]["vector"] is None
    assert b"PRIVATE" not in (tmp_path / "nvd.sqlite").read_bytes()


@pytest.mark.parametrize(
    "change",
    [
        {"override": {"gzSize": 1}},
        {"override": {"size": 1}},
        {"override": {"sha256": "0" * 64}},
        {"totalResults": 2, "resultsPerPage": 2},
        {"tail": b"bad"},
        {"version": "1.1"},
        {"now": datetime.now(UTC) - timedelta(days=40)},
        {"now": datetime.now(UTC) + timedelta(days=1)},
    ],
)
def test_rejected_feed_cannot_publish(tmp_path, change):
    feed(tmp_path, [record()], **change)
    with pytest.raises(ValueError):
        nvd.refresh(tmp_path, YEAR, YEAR, tmp_path)
    assert not (tmp_path / "nvd.sqlite").exists()


def test_atomic_update_and_per_year_rollback(tmp_path):
    now = datetime.now(UTC) - timedelta(days=2)
    previous = f"CVE-{YEAR - 1}-1000"
    feed(tmp_path, [record(previous)], year=YEAR - 1, now=now)
    feed(tmp_path, [record()], now=now)
    nvd.refresh(tmp_path, YEAR - 1, YEAR, tmp_path)
    before = (tmp_path / "nvd.sqlite").read_bytes()
    feed(tmp_path, [record(previous, "A new issue.")], year=YEAR - 1)
    for stamp in (now - timedelta(days=1), now):
        feed(tmp_path, [record(SECOND)], now=stamp)
        with pytest.raises(ValueError, match="stale or conflicting"):
            nvd.refresh(tmp_path, YEAR - 1, YEAR, tmp_path)
        assert (tmp_path / "nvd.sqlite").read_bytes() == before
    feed(tmp_path, [record(SECOND)])
    nvd.refresh(tmp_path, YEAR, YEAR, tmp_path)
    assert set(nvd.lookup([FIRST, SECOND, previous], tmp_path)) == {SECOND, previous}


def test_missing_or_corrupt_cache_never_opens_network_or_creates_files(tmp_path, monkeypatch):
    monkeypatch.setattr(nvd.requests, "get", lambda *a, **kw: pytest.fail("network access"))
    assert nvd.lookup([FIRST], tmp_path) == {}
    assert not list(tmp_path.iterdir())
    (tmp_path / "nvd.sqlite").write_bytes(b"invalid")
    assert nvd.lookup([FIRST], tmp_path) == {}


def test_no_redirect_or_unbounded_diagnostics(tmp_path, monkeypatch, capsys):
    def refuse(url, **kwargs):
        assert url == f"https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{YEAR}.meta"
        assert kwargs["allow_redirects"] is False and kwargs["stream"] is True
        response = nvd.requests.Response()
        response.status_code = 302
        response.headers["Location"] = "https://other.invalid/PRIVATE"
        response._content_consumed = True
        return response

    monkeypatch.setattr(nvd.requests, "get", refuse)
    with pytest.raises(SystemExit) as exc:
        nvd.main(["--directory", str(tmp_path), "--start-year", str(YEAR)])
    assert exc.value.code == 1
    error = capsys.readouterr().err
    assert "PRIVATE" not in error and "Existing index unchanged" in error
