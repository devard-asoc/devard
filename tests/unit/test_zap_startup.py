from types import SimpleNamespace

import pytest

from services.dast import zap_startup


def test_zap_wait_allows_slow_start_but_remains_inside_budget(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(zap_startup.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        zap_startup.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds)
    )
    proc = SimpleNamespace(poll=lambda: None)

    def probe(timeout):
        assert 0 < timeout <= 2
        if clock[0] < 65:
            raise ConnectionError("secret value must never be reported")

    zap_startup.wait_ready(proc, probe, 270)
    assert clock[0] == 65
    clock[0] = 0

    def unavailable(timeout):
        raise ConnectionError("private URL")

    with pytest.raises(ValueError, match="^zap_start_timeout$"):
        zap_startup.wait_ready(proc, unavailable, 50)
    assert clock[0] == 20
    with pytest.raises(ValueError, match="^zap_start_failed$"):
        zap_startup.wait_ready(SimpleNamespace(poll=lambda: 139), unavailable, 270)


