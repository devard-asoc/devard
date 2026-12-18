import json
import stat

import pytest
from core.gitlab import config
from core.gitlab_credentials import write
from rest_framework.exceptions import ValidationError

LIMIT = 1024 * 1024


def config_of_size(size):
    data = {"instances": {}, "credentials": {"example": {"padding": ""}}}
    overhead = len(json.dumps(data, separators=(",", ":")).encode())
    data["credentials"]["example"]["padding"] = "x" * (size - overhead)
    return data


@pytest.mark.parametrize("size", [LIMIT - 16, LIMIT])
def test_large_config_stays_readable_and_private(settings, tmp_path, size):
    path = tmp_path / "gitlab.json"
    settings.GITLAB_CONFIG_PATH = path
    data = config_of_size(size)
    write(data)
    assert path.stat().st_size == size
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert config() == data


def test_one_byte_over_limit_preserves_previous_config(settings, tmp_path):
    path = tmp_path / "gitlab.json"
    settings.GITLAB_CONFIG_PATH = path
    write({"instances": {}, "credentials": {}})
    previous = path.read_bytes()
    with pytest.raises(ValidationError):
        write(config_of_size(LIMIT + 1))
    assert path.read_bytes() == previous
    assert list(tmp_path.iterdir()) == [path]
