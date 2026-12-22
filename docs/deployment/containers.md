# Full Docker deployment (no guest VM)

This additional method runs Devard services and scanner workers in containers on
one local Docker daemon running Linux containers. It does not use QEMU, KVM, systemd, a nested Docker daemon,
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

Install Docker first, extract the repository/release and enter its directory.
For local use, run one command:

```sh
./devard docker up
```

A fresh installation without a domain uses **https://devard.localhost**. Ports
80/443 bind only to loopback; no public DNS or public certificate is required.
TLS verification and secure cookies remain enabled. Trust the installation's
public CA once in your browser/OS before signing in:

```sh
./devard docker ca > devard-ca.crt
./devard docker credentials
```

Import only this certificate from your own installation as a trusted CA (on macOS,
Keychain Access; on Windows, the current user's Trusted Root store; on Linux, your
browser/system certificate manager). Firefox may use its own certificate store.
The installer never exports the CA private key and never disables TLS validation.
This explicit trust step cannot safely be performed silently for every browser.

For password access through a private VPN before DNS is available, see the
[optional VPN gateway](vpn-edge.md).

For a server accessible to other users, point a real DNS hostname at it, allow
inbound TCP 80/443 and run:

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

- A local Linux-container Docker daemon with BuildKit, a Unix socket and cgroup v2.
  On native Linux the launcher can use Buildx from its pinned Docker CLI image if the host plugin is missing. Docker Desktop needs its Buildx plugin.
  Check the plugin with `docker buildx version`. CPU, memory,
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

On native Linux the source directory must remain at its installation path: workers mount it
read-only. Scanner bind paths exist at the same absolute paths on the host and
inside workers. Do not move the source/state directories while services run.

Use `DEVARD_STATE=/srv/devard-state` on **every** command to select another state
path. The default is `/var/lib/devard`. Use `--admin-username NAME` on first install
if needed. Advanced first-install configuration uses a private `config.json` as
in the native deployment; do not combine it with `--domain`.

## Corporate proxies and TLS inspection

**Image pulls and installer downloads use separate network settings.** A browser
or shell that can reach the internet does not establish that Docker can pull
images or that containers can reach the proxy. Devard leaves the host's global
proxy, DNS, certificate store and Docker daemon configuration unchanged.

### 1. Check Docker Engine access

If the daemon needs a proxy to reach Docker Hub or GHCR, follow
[Docker's daemon proxy guide](https://docs.docker.com/engine/daemon/proxy/).
On Linux, merge the proxy settings into the existing daemon configuration and
schedule a restart if required. Docker Desktop uses its own proxy settings.
If the proxy re-signs registry certificates, configure
[CA trust for Docker](https://docs.docker.com/engine/network/ca-certs/) as well.
The installer cannot supply a CA to a daemon that is still fetching its first image.

### 2. Run the installer with the proxy

If your shell already exports `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`, run
the normal install command. Lowercase names work too. `DEVARD_PROXY` overrides
both proxy URLs. Use an address reachable from containers. Inside a container,
`127.0.0.1` points to that container. Include any additional direct destinations
in the comma-separated `NO_PROXY` list. The launcher adds loopback and internal
service names.

For a shared server behind a TLS-inspecting proxy, replace the example proxy,
hostname and CA path with your organization's values and run this single command.

```sh
DEVARD_PROXY=http://proxy.example.com:3128 \
DEVARD_PROXY_CA=/etc/company/tls-inspection-ca.pem \
./devard docker up --domain security.your-company.tld
```

Omit `DEVARD_PROXY_CA` if the proxy uses standard trusted certificates.
Otherwise, supply an absolute path to a readable PEM file of approved **public
CA certificates only**. Keep it outside the repository. The Grype database updater
runs as UID 1000 and needs read access to this mounted public file. This CA is
separate from the local browser certificate exported by `./devard docker ca`.

If `sudo` is required, export the settings first and preserve only the names
you need, for example `sudo --preserve-env=DEVARD_PROXY,DEVARD_PROXY_CA ./devard docker up`
for loopback mode, where local policy allows it. Avoid placing credentials in
commands or shared logs. [Proxy environment variables](https://docs.docker.com/engine/cli/proxy/)
may be visible to Docker administrators.

These settings cover installation. Plan runtime access separately for Caddy
certificate issuance and renewal, GitLab, optional OIDC and approved DAST
targets. Static scan jobs retain their network isolation.

### 3. Diagnose a failed download

Run this optional check with the same proxy variables and CA as the installation.
It can run before Devard has any state.

```sh
./devard docker doctor
```

The check validates host resources and kernel settings, reuses or pulls pinned bootstrap images and probes HTTPS destinations
from a disposable container. It leaves application state untouched. Cached images
can mask a registry outage. A successful probe cannot guarantee permission to
download large archives, follow every redirect or issue a public certificate.

| Failure | Next check |
|---|---|
| Bootstrap image pull fails | Docker daemon proxy, registry DNS, certificate trust and rate limits |
| HTTP 407 | Proxy authentication and whether the intended variables reached the installer |
| Unknown CA during package installation | PEM certificate chain and `DEVARD_PROXY_CA` in the installation environment |
| Timeout or HTTP 403 on a specific download | Proxy allowlist, redirect destinations, response size limits and timeouts |

Use these HTTPS destinations as a starting point for the network team.
Allow necessary authentication, redirect and artifact delivery endpoints too.

| Download | Destinations |
|---|---|
| Container images | `auth.docker.io`, `registry-1.docker.io`, `ghcr.io` and their blob delivery hosts |
| Image builds | `deb.debian.org`, `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org` |
| Scanner data | [Grype](https://oss.anchore.com/docs/reference/grype/configuration/) at `grype.anchore.io`, `ghcr.io`, `osv-vulnerabilities.storage.googleapis.com`, `codeload.github.com` |
| CodeQL and language tools | `github.com`, `release-assets.githubusercontent.com`, `static.rust-lang.org`, `nodejs.org`, `go.dev`, `dl.google.com`, `dotnetcli.blob.core.windows.net` |

After correcting the failure, repeat the original `up` command with the same
domain, state path and proxy settings. Preserve the installation keys and volumes.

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

### Refresh the vulnerability databases

The standard profile requires current database snapshots. Devard checks Grype
and Trivy against their build dates and OSV against the oldest verified
ecosystem. A snapshot expires after 72 hours. The Scanning page warns during the
last 24 hours. An expired required profile can block a run before source import.

On a running Full Docker installation, use the installed release and the same
state directory or volume. Choose a quiet period with no pending imports or
static runs. Run the following maintenance command at least once every two days.
It also accepts the installation proxy and CA settings described above.

```sh
./devard docker refresh-databases
```

This command requires the API and static worker from a release that supports
profile rotation. It checks for active work before downloading and before
publication. It retains the previous snapshots, saves private profile backups in
the state directory, and verifies the new profiles through the API container.
The worker checks the local database against the job's immutable version and
digest. No service restart, repository access or scan request is required.
Operators should monitor disk usage and keep backups private.

The installer accepts only newly verified feeds less than 24 hours old. If a
vendor has not published a fresh build, retry after its next publication.
Interrupted downloads leave the current profiles in place. If post-update
verification fails, the command restores the previous profiles. A host failure
during publication can require manual restoration from the printed backup
directory. Restore the worker and all three API profiles as one set, preserving
their original owners and mode 0600. Never edit a snapshot date or digest.
Previously failed imports and completed runs keep their recorded status.

## Project runner status and approval

Project creation and GitLab import reserve a Static Runner and a DAST Runner
in the same transaction as the new project. An `unbound` record has no usable
credential, no attached machine and no permission to receive jobs. The first
matching registration uses that record. Existing projects keep their identities.
The static enrollment approval policy is unchanged.

New DAST registrations require an independent Security Approver or a different
ASOC administrator. This also applies to direct registration, the starter DAST
worker and credential rotation. A worker awaiting approval can report its
presence. It cannot accept jobs. A successful installation heartbeat does
not imply approval. Approval of a target remains a separate decision.

After upgrade, DAST registrations with a self-approval or an approver who lacks
the required permission appear as pending and cannot receive work. Review
these before scheduling maintenance. A new registration cannot combine DAST
with other engine types.

## Scaling later

Add project-scoped runners through the normal enrollment/admission workflow.
Keep target access approval separate from runner registration. A worker's Docker
socket belongs to its own executor host; do not mount the control-plane host's
socket remotely. The managed starter provisions the first project's identities;
it does not grant those identities access to future projects. Additional projects
need their own enrollment and, for Sonar, project/token binding.

For a multi-node control plane, use the existing Helm documentation and plan
persistent storage, ingress, backups and executor network zones separately.

## Docker Desktop and portable state

The launcher supports a portable storage path for macOS Docker Desktop and Docker
Desktop from a WSL2/Linux shell. Run the same `./devard docker up` command; select
Linux containers and allocate the resources listed above. Docker Desktop provides
its own Linux VM; Devard does **not** launch another guest VM inside a container.
Native PowerShell, Windows containers, remote Docker daemons and rootless Docker
are not supported by this method.

Portable mode stores state in the `devard-state` Docker volume and an immutable
source snapshot in a version-specific `devard-source-*` volume. Nested scanner
mounts use paths belonging to the Docker daemon, not macOS/Windows client paths.
Use `DEVARD_STATE_VOLUME=my-devard-state` on every command to change the volume
name. Do not use `DEVARD_STATE` in portable mode. On native Linux,
`DEVARD_PORTABLE=1 ./devard docker up` opts into the same volume-backed path.

The watchdog retains volume references while the installation runs. After stopping
or removing containers, protect these volumes from manual deletion and volume
pruning; Docker Desktop reset/uninstall can destroy them. Back up the state and all
service volumes before maintenance. Never run `docker system prune --volumes` as
an installation troubleshooting step.

**Evidence:** portable storage and local HTTPS were exercised on native Debian
ARM64. Actual Docker Desktop/WSL2 acceptance and native AMD64 full acceptance are
still required. Support in the launcher is not a claim that these hosts passed.

## Native release acceptance

`.github/workflows/docker-acceptance.yml` runs on dedicated ephemeral Linux hosts
with labels `devard-acceptance` plus `x64` or `arm64`. Configure the protected
`docker-acceptance` environment and both runners before publishing images. These
hosts need Docker administrator access, the above resources/kernel settings and
internet access. Never attach this workflow to untrusted pull requests or use a
shared production Docker engine.

The workflow checks the real host architecture, installs without a domain, tests
HTTPS password login, all eight static engines, vulnerable/clean Gate decisions,
Sonar's exact revision, isolated ZAP/Nuclei/Nikto execution, and restart/worker
health. Nikto's bounded smoke may explicitly report partial coverage. This does
not replace GitLab, SSO, browser, authorization or full active DAST acceptance.
Image publication depends on both native jobs. Without these runners, publication
waits; an emulated image build does not count as native runtime acceptance.

### Private GitLab without corporate DNS

When the host has no corporate resolver, an operator can put a JSON object such as
`{"git.company.test":"10.20.30.40"}` in `gitlab-hosts.json` under the deployment state
directory (root only, mode 0600). The next Docker deployment adds these RFC 1918
addresses to the API and fetcher containers only. Keep using the GitLab HTTPS
hostname so that the certificate and the registered origin are checked. Update
the mapping when the server moves. Remove the file and redeploy once DNS works.

### Connect the GitLab projects visible to an operator

Run the following from the trusted release directory on a Docker host. Replace
the example host, Devard administrator and organization UUID. The default is
a preview. Append `--apply` to create connections.

```sh
sudo docker exec -it devard-api-1 python -c "$(cat infra/ops/gitlab_import.py)" \
  --url https://git.company.test --actor devard-admin \
  --organization 00000000-0000-0000-0000-000000000000
```

At the hidden prompt, enter a personal access token scoped to `read_api` and
`read_repository`. Run this only for a trusted Devard organization that may
receive the repositories. Discovery includes visible internal, public, shared
and archived projects. Applying the import approves the origin for this
organization and stores the token in the private connection file for each
new binding. Anyone granted source access in those Devard projects may see
imported code. GitLab memberships are not synchronized.

The importer creates one project per accessible repository with a readable
default branch. An empty repository with a configured default branch can also
be connected if GitLab confirms it is empty and returns a readable, empty list
of branches. These appear as `available_empty` or `added_empty` and need a
first commit on that branch before analysis. The importer skips existing
connections by organization, origin and GitLab
ID. Repeating the import does not rotate existing credentials. Update those
through project settings before the token expires. Missing default branches,
unreadable branches and rejected metadata are reported by GitLab ID. Exit code
1 indicates skipped items or an interrupted import. Earlier successful imports
remain in place. The connection file has a 1 MiB limit. The importer does not
start scans, copy branch contents, grant runner access or change GitLab CI.
