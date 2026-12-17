"""Fail before provisioning when the full Docker stack cannot run on this daemon."""

import platform
from pathlib import Path


def check(info, kernel_map_count=None):
    arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}
    selected = arch.get(info.get("Architecture"))
    if info.get("OSType") != "linux" or info.get("CgroupVersion") != "2":
        raise ValueError("Use Linux containers on Docker Engine with cgroup v2")
    if selected is None:
        raise ValueError("The full scanner stack supports only Linux AMD64 and ARM64 images")
    if selected != arch.get(platform.machine()):
        raise ValueError(
            "Installer architecture differs from Docker; unset DOCKER_DEFAULT_PLATFORM"
        )
    for capability in ("MemoryLimit", "PidsLimit", "CpuCfsQuota"):
        if not info.get(capability):
            raise ValueError("Docker must enforce resource limits: missing " + capability)
    security = info.get("SecurityOptions", [])
    if not any("name=seccomp" in item for item in security):
        raise ValueError("Docker seccomp support is required for scanner isolation")
    if any("name=rootless" in item for item in security):
        raise ValueError(
            "Use the dedicated rootful Docker daemon; rootless Docker is not validated"
        )
    if info.get("MemTotal", 0) < 8 * 1024**3:
        raise ValueError("Docker needs at least 8 GiB RAM; allocate 20 GiB for the complete stack")
    if kernel_map_count is None:
        kernel_map_count = int(Path("/proc/sys/vm/max_map_count").read_text())
    if kernel_map_count < 524288:
        raise ValueError(
            "SonarQube requires vm.max_map_count >= 524288 in the Docker host kernel. "
            "On native Linux run sudo sysctl -w vm.max_map_count=524288 and persist it; "
            "on Docker Desktop configure its Linux VM kernel, not the macOS/Windows host."
        )
    if info.get("MemTotal", 0) < 18 * 1024**3 or info.get("NCPU", 0) < 8:
        return ["Recommended Docker allocation: 8 CPUs, 20 GiB RAM and 120 GiB free disk."]
    return []


if __name__ == "__main__":
    import json
    import sys

    try:
        for message in check(json.load(sys.stdin)):
            print(message, file=sys.stderr)
    except ValueError as error:
        raise SystemExit(str(error)) from None
