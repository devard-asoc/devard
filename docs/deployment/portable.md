# Portable Linux + Docker installation

The optional `./devard appliance up` builds and starts a **VM appliance inside an unprivileged
Docker container**. The guest contains the existing Devard services, database,
storage, rootless scanner workers, CodeQL and SonarQube. Host package managers,
Python, Podman, systemd and the host's cgroup version are not installation dependencies.
This is a VM-based distribution, not ordinary application-only Docker Compose.

## Supported host contract

- A working **Linux Docker Engine**, amd64 or arm64, and permission to build/run containers.
- At least **20 GB RAM**, 4 CPUs and **120 GB free disk space** for the default full stack.
  The guest receives 16 GiB RAM and a sparse 160 GiB persistent disk. Large builds require more.
- Internet access to GitHub, Ubuntu/Debian repositories and container registries.
- A real DNS name pointing to the machine and inbound TCP **80 and 443** for HTTPS.
  These ports must be free. The installer does not change your firewall.

The host distribution can use apt, dnf, zypper, apk or another package manager: none
is invoked on the host. Docker itself must work on that kernel. Unsupported CPU
architectures, blocked registries and insufficient resources cannot be solved by packaging.
This is not a claim that every Linux distribution/kernel combination has been tested.

## One command without downloading any files manually

Replace the domain. Line breaks are for readability; this is one Docker invocation.
The transient installation container downloads source and builds the appliance using
the host engine. **Only that transient installer** has Docker administrator authority.
The long-running appliance has no Docker socket, host bind mounts or privileged mode.

```sh
docker run --rm --init \
  --mount type=bind,src=/var/run/docker.sock,dst=/var/run/docker.sock \
  --env DEVARD_DOMAIN=security.your-company.tld \
  --entrypoint sh \
  docker@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 \
  -ec 'apk add --no-cache git &&
       git clone --depth=1 https://github.com/devard-asoc/devard.git /source &&
       cd /source &&
       exec sh ./devard appliance up --domain "$DEVARD_DOMAIN"'
```

This online command requires a published revision containing `deploy/appliance`.
Unpublished local commits are not available from GitHub. A downloaded source release
provides the same installation with:

```sh
./devard appliance up --domain security.your-company.tld
```

Prefix `docker` or `./devard` with `sudo` if your Docker permissions require it.
The source release must be verified using its checksum and source manifest.
For repeatable online installs, pin the Git checkout to a reviewed release/commit
instead of following the default branch. `install.sh` also supports `DEVARD_REF`.
No shared passwords or developer data are included.

## Performance and isolation

KVM is used when the host has `/dev/kvm`; only that device is passed to the container
and its group is granted to the non-root process. Without it, QEMU software emulation
(**TCG**) is used. TCG needs no nested virtualization, privileged Docker, host cgroup
mounts or SELinux changes, but it is substantially slower, especially for scanner
preparation, CodeQL builds and SonarQube; first installation can take hours.

Force a mode with `DEVARD_ACCEL=kvm` or `DEVARD_ACCEL=tcg`. A requested KVM install
is never silently switched to software emulation.

For normal server performance without a nested VM, the earlier host deployment remains:

```sh
sudo ./devard up --native --domain security.your-company.tld
```

That **native** method still targets Ubuntu 24.04 / Debian 13 and installs rootless
worker dependencies on the host. See [native full-stack details](single-host.md).

## What the command does

1. Checks the Linux engine, architecture, available memory, container identity and inputs.
2. Builds the appliance and checksum-verifies the pinned Ubuntu guest image.
3. Creates the `devard-appliance-data` named volume. Existing unlabeled volumes are refused.
4. Boots the guest as a non-root QEMU process. Guest administration uses a generated SSH
   key over a container-loopback port; SSH/password login is not published to the host.
5. Verifies the source bundle checksum and installs the existing full starter in the guest.
6. Creates the administrator, organization, initial project and project-scoped workers.
7. Waits for the native starter checks and current-source HTTPS readiness before success.

Engines: Semgrep, Gitleaks, Syft, Grype, Trivy, OSV-Scanner, Checkov, CodeQL,
SonarQube/SonarScanner, ZAP, Nuclei and Nikto. Applicability/build requirements still
vary by project. DAST targets require approval. Existing GitLab is connected separately;
SSO is optional and password login is the default.

## Credentials and operations

```sh
# Credentials are printed only on this explicit request.
docker exec devard-appliance python deploy/appliance/entry.py credentials

# Verified application readiness, not merely a running container.
docker exec devard-appliance python deploy/appliance/entry.py status

# Installation progress and failure details.
docker exec devard-appliance python deploy/appliance/entry.py logs

# VM boot/shutdown log.
docker logs --tail 100 devard-appliance

# Stop gracefully; preserve the disk. Docker's automatic restart policy survives host reboot.
docker stop --time 120 devard-appliance
docker start devard-appliance
```

When running from an extracted release, `./devard appliance credentials`, `appliance status`, `appliance logs`,
`appliance diagnose` and `appliance stop` are shortcuts for these operations. `diagnose` checks guest boot;
it is **not** a substitute for application readiness or scanner acceptance.
Existing host-based commands such as `./devard status`, `./devard logs` and
`./devard stop` retain their native behavior. The `./devard native ACTION` alias
also remains available. Always use the `appliance` prefix for VM operations.

## Data, retries and upgrades

All database data, artifacts, credentials, rootless engine layers and source versions
live on the guest disk in `devard-appliance-data`. Never delete that volume to update
an image. The container can be recreated while retaining the disk. Architecture, domain
and administrator changes are rejected rather than silently migrating persistent state.
A disk cannot be used by two running VMs: a lock rejects the second process.

Repeat the installation command to retry. An active guest installation is reattached
rather than interrupted. A failed install reports failure and retains its log/data.
A CLI wait timeout does not kill the guest installation; inspect logs before retrying.
Defaults: 30 minutes for guest boot, 6 hours for installation. Timing depends strongly
on emulation and network speed.

Drain scans and back up before an upgrade. A new image causes a graceful guest shutdown
and container replacement. The original disk and keys are retained. Resource changes
also recreate the container. On an extracted release, tune `DEVARD_VM_MEMORY` (MiB),
`DEVARD_VM_CPUS`, `DEVARD_BOOT_TIMEOUT` and `DEVARD_INSTALL_TIMEOUT` as needed.
A normal stop/start does not rerun installation or rotate credentials.

For a consistent volume-level backup, stop the appliance first, back up the **entire**
volume using your Docker backup tooling, and retain the matching image/source version.
Do not copy a running qcow2 disk as a supposedly consistent database backup. Test restore
into a separate volume before relying on it. Scale project runners separately; this
single appliance does not provide high availability.

## Verification boundaries

See [VERIFICATION.md](../../infra/production/VERIFICATION.md) for the actual checks.
Unit tests alone do not establish guest boot, full scanner readiness, public ACME,
reboot recovery, KVM performance or compatibility with every host kernel.
