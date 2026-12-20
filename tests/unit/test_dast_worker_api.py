import urllib.error

import pytest

from services.dast.__main__ import API


def test_completion_survives_transient_transport_reset(monkeypatch):
    api = API("http://127.0.0.1:8000")
    calls = []

    def once(path, data, token):
        calls.append((path, data))
        if len(calls) < 3:
            raise ConnectionResetError("fixture restart")
        return {"status": "completed"}

    monkeypatch.setattr(api, "once", once)
    monkeypatch.setattr("services.dast.__main__.time.sleep", lambda _: None)
    result = api.call("runs/id/complete", {"status": "completed"}, "fixture")
    assert result["status"] == "completed" and len(calls) == 3
    assert all(call == calls[0] for call in calls)


def test_lease_and_validation_errors_are_never_retried(monkeypatch):
    api = API("http://127.0.0.1:8000")
    calls = []

    def once(path, data, token):
        calls.append(path)
        raise ConnectionResetError("fixture restart")

    monkeypatch.setattr(api, "once", once)
    with pytest.raises(OSError):
        api.call("lease", {}, "fixture")
    assert calls == ["lease"]
    calls.clear()

    def invalid(path, data, token):
        calls.append(path)
        raise urllib.error.HTTPError("http://127.0.0.1", 400, "Invalid report", {}, None)

    monkeypatch.setattr(api, "once", invalid)
    with pytest.raises(urllib.error.HTTPError):
        api.call("runs/id/complete", {}, "fixture")
    assert len(calls) == 1


def test_rejected_attestation_is_finalized_as_failure(monkeypatch):
    from services.dast.__main__ import process_environment

    checks = [
        {"kind": kind, "status": "passed", "code": kind + "_ready"}
        for kind in ["network", "dns", "application", "tls", "auth", "scanners"]
    ]
    monkeypatch.setattr(
        "services.dast.environments.execute",
        lambda *a: {
            "status": "completed",
            "checks": checks,
            "deployment": {"commit_sha": "unimported"},
        },
    )
    completions = []

    class FakeAPI:
        def call(self, path, data, token):
            if path == "lease":
                return {
                    "operation_id": "fixture",
                    "capability": "fixture",
                    "kind": "attest_deployment",
                }
            if path.endswith("/state"):
                return {"status": "running"}
            completions.append(data)
            if len(completions) == 1:
                raise urllib.error.HTTPError("http://127.0.0.1", 400, "Rejected", {}, None)
            return {"status": "failed"}

    assert process_environment(FakeAPI(), {"token": "fixture"}) is True
    assert completions[1]["status"] == "failed"
    assert "deployment" not in completions[1]
    assert (
        next(c for c in completions[1]["checks"] if c["kind"] == "application")["code"]
        == "deployment_evidence_rejected"
    )


@pytest.mark.parametrize("state", [{"ready": False}, None, [], {"ready": "true"}])
def test_worker_without_explicit_approval_only_reports_presence(monkeypatch, state):
    from services.dast import __main__ as worker

    calls = []

    def call(self, path, data, token):
        calls.append((self.base, path))
        return state

    monkeypatch.setattr(worker.signal, "signal", lambda *_: None)
    monkeypatch.setattr(worker, "identity", lambda _: {"token": "test-only"})
    monkeypatch.setattr(worker.API, "call", call)
    monkeypatch.setattr(
        "sys.argv", ["worker", "--api", "https://fixture.test", "--identity", "fixture", "--once"]
    )
    worker.main()
    assert calls == [("https://fixture.test/api/v1/internal/runner/", "connection")]
