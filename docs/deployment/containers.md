# Full Docker deployment (no guest VM)

This additional method runs Devard services and scanner workers in containers on
one Linux Docker host. It does not use QEMU, KVM, systemd, a nested Docker daemon,
or host Podman. Native installation, control-plane Compose, Helm and the optional
VM appliance remain available.

**Validation status:** a separate Ubuntu 24.04 ARM64 Docker installation has completed
bootstrap and real execution of all eight static engines, SonarScanner, ZAP, Nuclei
and Nikto. Nikto coverage was partial; successful engine execution is not proof of
complete coverage. Browser and role/isolation checks also passed. Real GitLab CI, optional SSO and an authenticated API workflow were subsequently
verified. Public ACME and the target-host compatibility matrix remain outside this acceptance.
Treat this method as a deployment candidate; see
[verification evidence](../../infra/production/VERIFICATION.md).
The separate [host compatibility record](compatibility.md) distinguishes completed
checks from the Debian ARM64/AMD64 installation matrix and documents
architecture-pinning fixes found by those real runs. Debian ARM64 completed the
functional checks recorded there (Nikto coverage was partial). The emulated
AMD64 run did **not** pass full acceptance: SonarQube JVM crashes, a CodeQL failure
and a ZAP startup timeout remain blockers to that claim. Native AMD64 needs its
own full run.

## Install

Install Docker Engine first, extract the repository/release on that Linux host,
point a real DNS hostname at it, and allow inbound TCP 80/443. Run:

```sh
./devard docker up --domain security.your-company.tld
```

The launcher builds the installer/worker image, downloads pinned scanner images,
rules, vulnerability databases and CodeQL toolchains, creates the password-login
administrator and first project, enrolls project-scoped workers, and starts the
services. It checks worker heartbeats before reporting success. SSO is optional;
a GitLab server is not installed. Existing GitLab instances are connected in the UI.
DAST destinations still require approval; installation does not authorize targets.

Requirements:

- Native Linux Docker host with a local Unix socket and cgroup v2. CPU, memory,
  PID limits and seccomp must be supported. Remote Docker contexts are not supported.
- Recommended: at least 8 CPU cores, 20 GiB RAM and 120 GiB free disk for the full
  stack and concurrent analyses. Installation needs internet access.
- SonarQube requires `vm.max_map_count >= 524288`. If the preflight rejects your
  host, configure this kernel setting persistently before retrying.
- amd64 is the straightforward full-stack target. On arm64, the pinned
  SonarScanner image requires an enabled amd64 binfmt interpreter with the `F`
  flag. Sonar preparation executes the pinned JVM to verify compatibility; it does not silently omit Sonar.
- Use a dedicated Docker host. One managed Devard installation per engine is
  currently supported. The installation refuses to take over another method's
  existing state directory.

The source directory must remain at its installation path: workers mount it
read-only. Scanner bind paths exist at the same absolute paths on the host and
inside workers. Do not move the source/state directories while services run.

Use `DEVARD_STATE=/srv/devard-state` on **every** command to select another state
path. The default is `/var/lib/devard`. Use `--admin-username NAME` on first install
if needed. Advanced first-install configuration uses a private `config.json` as
in the native deployment; do not combine it with `--domain`.

## What runs

| Component | Execution |
|---|---|
| UI/API, database, object storage, Temporal, orchestration | Existing isolated Compose services |
| Static worker | Separate non-root container; Semgrep, Gitleaks, Syft, Grype, Trivy, OSV, Checkov and CodeQL as temporary sibling containers |
| DAST worker | Separate container; approved ZAP/Nuclei/Nikto jobs through the existing target boundaries |
| Sonar | Persistent SonarQube/PostgreSQL backend, separate SonarScanner worker and private TLS result gateway |
| Watchdog | Independent container removing expired scanner containers, including after a worker crash |

Scanner containers keep the existing read-only filesystems, dropped capabilities,
resource limits, digest checks and network restrictions. Static scanners have no
network. Docker does not provide Podman's `--timeout`, so the adapter attaches an
absolute deadline and an installation-specific owner label, and refuses to launch timed jobs without a fresh watchdog
heartbeat. The watchdog polls every two seconds; expiry is not a real-time deadline.

**Trust boundary:** the installer and executor management containers have Docker
socket access, which is host-administrator authority even when their process runs
as a non-root UID. The API, UI and scanner containers do not receive this socket.
A scanner escape into the worker/engine is outside the container sandbox. For
higher isolation, place executors on dedicated hosts. Do not share this daemon
with unrelated workloads or expose its API over unauthenticated TCP.

## Operations

```sh
./devard docker status
./devard docker logs
./devard docker check
./devard docker credentials
./devard docker stop
```

`credentials` displays the protected bootstrap credential file: run it only in a
trusted terminal. `check` checks actual registered worker heartbeats, not complete
functional acceptance. `stop` stops workers before removing deadline-labelled
scanner jobs belonging to this installation, then stops the control plane and managed Sonar backend. Persistent
data is retained. Approved local application environments may retain their Docker
resources; manage them through their normal lifecycle rather than deleting volumes.

Restart or resume an interrupted installation with the same command and state:

```sh
./devard docker up
```

Preparation may take a long time and is deliberately not reported as success if
an image, checksum, vulnerability database, TLS endpoint or worker fails. Inspect
logs and retry after correcting the cause; do not delete keys/volumes to reset it.
Back up before upgrading. This first version does not implement zero-downtime
upgrades or automatic multi-node scheduling.

## Scaling later

Add project-scoped runners through the normal enrollment/admission workflow.
Keep target access approval separate from runner registration. A worker's Docker
socket belongs to its own executor host; do not mount the control-plane host's
socket remotely. The managed starter provisions the first project's identities;
it does not grant those identities access to future projects. Additional projects
need their own enrollment and, for Sonar, project/token binding.

For a multi-node control plane, use the existing Helm documentation and plan
persistent storage, ingress, backups and executor network zones separately.
