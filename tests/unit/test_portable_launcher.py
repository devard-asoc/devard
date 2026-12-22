import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def fake_docker(tmp_path):
    executable = tmp_path / "docker"
    executable.write_text(
        "#!"
        + sys.executable
        + """\nimport json,os,sys
from pathlib import Path
a=sys.argv[1:]
with open(os.environ['CALL_LOG'],'a') as f:f.write(json.dumps(a)+'\\n')
if a[0]=='context':print(os.environ.get('FAKE_ENDPOINT','unix:///tmp/desktop.sock'))
elif a[0]=='info':print('linux' if a[-1]=='{{.OSType}}' else 'Docker Desktop')
elif a[:2]==['image','inspect']:print('sha256:'+'a'*64)
elif a[:2]==['volume','inspect']:
 name=a[-1]
 if '--format' in a:
  field=a[a.index('--format')+1]
  if field=='{{.Mountpoint}}':print('/var/lib/docker/volumes/'+name+'/_data')
  else:print('source' if name.startswith('devard-source-') else os.environ.get('FAKE_ROLE','state'))
"""
    )
    executable.chmod(0o755)
    return {
        **os.environ,
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "CALL_LOG": str(tmp_path / "calls"),
        "DEVARD_PORTABLE": "1",
        "DOCKER_HOST": "",
        "DEVARD_DOCKER_SOCKET": "",
        "DEVARD_STATE": "",
    }


def test_refresh_reuses_installed_image_without_exposing_proxy_or_launching_a_scan(tmp_path):
    proxy = "http://proxy.example.invalid:8080"
    env = {**fake_docker(tmp_path), "DEVARD_PROXY": proxy}
    result = subprocess.run(
        ["sh", str(ROOT / "deploy/containers/start"), "refresh-databases"],
        env=env, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    log = (tmp_path / "calls").read_text()
    calls = [json.loads(x) for x in log.splitlines()]
    assert proxy not in log + result.stdout + result.stderr
    assert not any(c[0] in {"build", "pull", "stop", "restart"} for c in calls)
    assert calls[-1][-3:-1] == ["refresh-databases", "--state"]
    assert "HTTPS_PROXY" in calls[-1] and "NO_PROXY" in calls[-1]


def test_portable_launcher_uses_daemon_paths_not_client_paths(tmp_path):
    env = fake_docker(tmp_path)
    result = subprocess.run(
        ["sh", str(ROOT / "deploy/containers/start"), "up"], env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    calls = [json.loads(x) for x in (tmp_path / "calls").read_text().splitlines()]
    run = calls[-1]
    assert run[0] == "run"
    assert (
        "/var/lib/docker/volumes/devard-state/_data:/var/lib/docker/volumes/devard-state/_data"
        in run
    )
    assert any("src=/var/lib/docker/volumes/devard-source-" in arg for arg in run)
    assert not any("src=" + str(ROOT) in arg for arg in run)
    assert "DEVARD_HOST_SOCKET=/var/run/docker.sock" in run
    assert run[-2:] == ["--state", "/var/lib/docker/volumes/devard-state/_data"]


def test_remote_context_is_rejected_before_build_or_mount(tmp_path):
    env = {**fake_docker(tmp_path), "FAKE_ENDPOINT": "tcp://remote:2375"}
    result = subprocess.run(
        ["sh", str(ROOT / "deploy/containers/start"), "up"], env=env, capture_output=True, text=True
    )
    assert result.returncode != 0
    assert "local Unix-socket" in result.stderr
    calls = [json.loads(x) for x in (tmp_path / "calls").read_text().splitlines()]
    assert not any(x[0] in {"build", "run", "volume"} for x in calls)


def test_existing_unmanaged_volume_is_not_adopted(tmp_path):
    env = {**fake_docker(tmp_path), "FAKE_ROLE": "unrelated"}
    result = subprocess.run(
        ["sh", str(ROOT / "deploy/containers/start"), "up"], env=env, capture_output=True, text=True
    )
    assert result.returncode != 0
    assert "unmanaged state volume" in result.stderr
    calls = [json.loads(x) for x in (tmp_path / "calls").read_text().splitlines()]
    # The host check runs before provisioning. Only that isolated, mount-free
    # invocation is permitted when the existing state volume is unmanaged.
    checks = ROOT / "infra" / "production"
    image = json.loads((checks / "images.lock.json").read_text())["python"]["image"]
    assert [call for call in calls if call[0] == "run"] == [
        [
            "run",
            "--rm",
            "-i",
            "--network=none",
            image,
            "python",
            "-c",
            (checks / "host_checks.py").read_text().rstrip("\n"),
        ]
    ]
    assert not any(call[:2] == ["volume", "create"] for call in calls)
