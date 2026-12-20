# Native single-host starter installation

The default `up` command (also available as `up --native`) prepares a usable starting point on one server: the Devard
control plane, password login, a real organization/project and admitted rootless
scanner workers and their dependencies. It does not ship test credentials.
GitLab is connected later; a new GitLab server is never installed.

For a machine with Docker but without downloaded source, use the [clean-server bootstrap](clean-linux.md).

## Requirements

- A dedicated Ubuntu Server 24.04 or Debian 13 host, systemd, cgroup v2, Linux amd64 or arm64.
- Docker Engine must already be installed and running. Its installation and settings are preserved; the installer uses the local Unix socket.
- Root access to provision an unprivileged `devard-runner` account, subordinate IDs,
  packages, user services and persistent directories. Isolated networks use Netavark/Aardvark DNS.
- A real DNS hostname pointing to the server; inbound TCP 80/443 and outbound access
  to Ubuntu, Python and container registries. Public certificate issuance must work.
- Suggested starting capacity: 4 CPU, 16 GB RAM, 100 GB SSD. Measure actual workloads;
  this is a starting size, not a throughput guarantee.

Download and checksum-verify the source release, extract it, enter its directory,
then replace this hostname and run:

```sh
sudo ./devard up --native --domain security.your-company.tld
```

No manually written configuration or registration token is needed for the initial
project. The command installs Python/Podman dependencies on the host, generates
secrets, prepares immutable scanner images, starts Docker services, registers the
project-scoped workers and waits for their actual heartbeats. Any failed stage exits
nonzero. Read the error; a printed web URL alone is not evidence of a successful scan.

## First use

1. Read `sudo cat /var/lib/devard/initial-access.txt` in your private terminal.
2. Open your HTTPS domain and sign in. Change the generated password in your profile.
3. Open **My first project → Scanning**, select ZIP and upload your source archive.
4. Start a full static scan and inspect job outcomes and Findings. CodeQL and applicable
   OSV/Checkov checks depend on the snapshot's contents. A subset is a preliminary scan.
5. Add your real users and project roles. Connect your existing GitLab if required.

The starter runner serves only this project. Additional projects require their own
runner enrollment/admission. The installer does not silently give one identity access
to all existing or future projects. Renaming the initial project does not break it.
Revoking or pausing the runner is respected; rerunning installation does not restore it.

### Reading a saved run

A `partial` run has finished with gaps in coverage. On the run page, follow a
scanner name in the coverage summary to see its job status and coverage.
A job can succeed with `unsupported` coverage when it has no matching input.
The profile lists languages it supports. The files in the saved snapshot
determine which languages are present.

For example, a snapshot containing only documentation can produce these results.

| Scanner | Job status | What happened |
|---|---|---|
| Semgrep | `succeeded` | No files matched the profile. |
| Syft | `succeeded` | The software bill of materials (SBOM) lists zero recognized components. |
| Grype and Trivy | `skipped` | The SBOM was empty, so neither vulnerability check ran. |
| Gitleaks | `succeeded` | The secret check completed with full coverage for its profile. |

Only one of these five jobs has complete coverage. Zero findings do not
automatically give the run a Security Gate `PASS`.

CodeQL may be marked `not_applicable` if the snapshot contains no supported source files.
Check the run's jobs or CI stages for its status. When visible, the personal
CodeQL history lists separate requests for the same snapshot.

## What is and is not prepared

| Component | Initial installation |
|---|---|
| UI/API, PostgreSQL, Temporal, object store, orchestrator, fetcher | Installed |
| Password administrator, organization, first project | Created once |
| Semgrep, Gitleaks, Syft, Grype, Trivy, OSV, Checkov | Prepared for the first project |
| CodeQL | Linux CLI, language toolchains and API runner prepared |
| SonarQube / SonarScanner | Private persistent service and worker prepared |
| ZAP, Nuclei, Nikto | Prepared; target and scope approval still required |
| SSO / GitLab | Optional integrations; configure for your organization |

A successful scan is not proof of every engine/language combination or CI policy.
See the expanded installation notes below and [RUNNERS.md](../../infra/production/RUNNERS.md).

## Operations

Repeat `sudo ./devard up --native` from the same release/source directory for an idempotent
installation. Preserve `/var/lib/devard` and `/var/lib/devard-runner`.
For a custom state path, use `sudo env DEVARD_STATE=/srv/devard ./devard up --native ...`
on every invocation. Keep the default starter account/home; only one starter
installation per host is supported.

The worker runs as a systemd **user** service. Inspect it as follows:

```sh
uid=$(id -u devard-runner)
sudo -u devard-runner env XDG_RUNTIME_DIR=/run/user/$uid \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus \
  systemctl --user status devard-starter.service
sudo journalctl _UID=$uid --since '15 minutes ago'
sudo sh deploy/docker/devard-docker status
sudo sh deploy/docker/devard-docker logs
```

Control-plane-only installation remains available for other native Linux Docker hosts:

```sh
./devard up --control-plane-only --domain security.your-company.tld
```

That path does not install a runner. Helm also remains a control-plane deployment.

## Upgrade and recovery

Use a maintenance window: pause new submissions and let active scans finish first.
The starter worker is stopped while its source is updated.
Back up both application state and runner identity before upgrading. Preserve CA keys,
artifacts, PostgreSQL/Temporal data and secrets together; rehearse restoration to an
isolated host. Never put these directories in Git or a release archive.

A failed preparation does not authorize disabling rootless/cgroup/seccomp checks.
Fix the host prerequisites and retry. A partial control-plane initialization or a
revoked starter identity requires explicit operator recovery rather than key rotation.
For a customized existing deployment, use `--control-plane-only`: the starter installer
refuses to replace separately managed scanner profiles.

See [scaling and multiple nodes](scaling.md) before adding capacity.

## Vulnerability database freshness

The installer downloads and verifies Grype, Trivy and OSV database snapshots before enabling its
profile. An existing valid snapshot less than 24 hours old may be reused without modification. Scan jobs use this pinned snapshot without live network updates. Refresh it
in a maintenance window by rerunning `sudo ./devard up --native`: this also refreshes the matching
server/worker profiles. The Gate rejects stale databases (the default limit is 72 hours),
so schedule refreshes before that limit. Never disable freshness checks to obtain PASS.
Old database snapshots are retained for historical jobs; monitor disk usage and remove
only snapshots no longer referenced by retained executions.

See [the tested installation scope](STARTER-VERIFICATION.md) for actual checks and limitations.

## Expanded scanner installation

The current source installer adds Trivy, OSV-Scanner and Checkov to the static runner,
CodeQL with checksum-pinned Linux bundles/toolchains, a separate ZAP/Nuclei/Nikto
runner, and a private SonarQube/PostgreSQL service with SonarScanner. See the verification
report for the engines actually exercised on this revision; preparation alone is not
end-to-end validation.

CodeQL uses the registered runner API and attempt-scoped credentials. It no longer
needs a database password for this installation. Linux amd64 and arm64 bundles are
selected natively; Swift still needs the separate macOS/Xcode executor. Applications
requiring a custom build or private dependencies still need a project build profile.
CodeQL and Sonar participate in the GitLab CI flow; their installation does not create
or connect a GitLab repository. Sonar's starter binding is exclusively for the initial
Devard project, initially binds `main`, and uses exact commit/analysis identifiers.
Other refs require separate Sonar project mappings (`ci_ref_projects`), preserving
branch isolation on Community editions. Additional projects need
separate identities and Sonar bindings.

DAST tool installation grants no target access. The Security Approver still defines
network/API limits and approves the requested target. Prepared tools appear in the
infrastructure catalog for the initial project. No arbitrary CIDR or destination is
approved by the installer.

The pinned upstream SonarScanner CLI container is amd64-only. On ARM64 hosts the
installer enables `qemu-user-static`/binfmt for this container; expect lower analysis
throughput than native amd64. CodeQL and the other prepared scanner images use the
host architecture.

SonarQube and its separate PostgreSQL run in rootless containers on an internal network.
The worker uses only the rootless Podman API socket. The control plane has no engine
socket. A TLS result gateway binds to the Docker bridge address on port 19090, not the
server's public interface; only authenticated result-reading endpoints are exposed.
Its CA certificate is mounted at `/integrations/sonar-ca.pem`. Preserve the generated
Sonar secrets and renew the private certificate before its one-year expiry.

Additional user services: `devard-dast`, `devard-sonar`, `devard-sonar-backend` and
`devard-sonar-gateway`. The backend unit restores the persistent Sonar containers after
reboot. The installer sets `vm.max_map_count` to at least 524288 for Elasticsearch;
it does not disable Elasticsearch bootstrap checks.

Back up Sonar separately from the control plane. As `devard-runner`, run
`podman exec devard-sonar-db pg_dump -U sonar -Fc sonar` to a private backup file,
and preserve the rootless Sonar volumes and `~/.config/devard/sonar` secrets together.
Do not copy these files into a source release. Use a maintenance window for restores.
