import json
import sys

import pytest

from infra.production import vpn_edge


@pytest.mark.parametrize(
    "address,bind,clients",
    [
        ("8.8.8.8", "192.168.2.3", "10.0.0.0/24"),
        ("10.0.0.5", "0.0.0.0", "10.0.0.0/24"),
        ("10.0.0.5", "192.168.2.3", "0.0.0.0/0"),
        ("10.0.0.5", "192.168.2.3", "10.0.0.0/7"),
        ("10.0.0.5\nadmin off", "192.168.2.3", "10.0.0.0/24"),
    ],
)
def test_reject_open_or_invalid_vpn_config(address, bind, clients):
    with pytest.raises(ValueError):
        vpn_edge.render(address, bind, clients)


def test_vpn_gateway_is_separate_and_keeps_csrf(tmp_path, monkeypatch):
    monkeypatch.setattr(vpn_edge.os, "chown", lambda *args: None)
    monkeypatch.setattr(vpn_edge.os, "umask", lambda *args: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "vpn_edge",
            "--state",
            str(tmp_path),
            "--address",
            "10.0.0.5",
            "--bind",
            "192.168.2.3",
            "--clients",
            "10.0.0.0/24",
        ],
    )
    (tmp_path / "runtime").mkdir()
    (tmp_path / "ca").mkdir()
    (tmp_path / "ca/ca.crt").write_text("test authority")
    runtime = tmp_path / "runtime/runtime.json"
    runtime.write_text("{}")
    with pytest.raises(SystemExit):
        vpn_edge.main()
    runtime.write_text(
        json.dumps(
            {
                "DEVARD_LOCAL_INSTALLATION": "1",
                "APPSEC_AUTH_MODE": "local",
                "APPSEC_FRONTEND_URL": "https://devard.localhost",
            }
        )
    )
    vpn_edge.main()
    base = tmp_path / "vpn-edge"
    text = (base / "config/Caddyfile").read_text()
    assert "not remote_ip 10.0.0.0/24" in text
    assert "not host 10.0.0.5" in text
    assert "not header Origin https://10.0.0.5" in text
    assert text.index("respond @crossOrigin") < text.index("request_header @sameOrigin")
    assert "tls_trust_pool file /etc/edge/upstream.crt" in text
    assert "insecure_skip_verify" not in text
    spec = json.loads((base / "compose.json").read_text())
    service = spec["services"]["vpn-edge"]
    assert service["ports"] == ["192.168.2.3:443:8443/tcp"]
    assert service["networks"] == ["outbound"]
    assert service["cap_drop"] == ["ALL"]
    assert "docker.sock" not in str(spec)
    assert "@sha256:" in service["image"]
