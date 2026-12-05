# Docker host compatibility verification

Docker packages user space; it does not remove host-kernel, CPU-architecture or
scanner requirements. A working Ubuntu installation is not proof that every
Linux distribution is supported.

## December 5, 2026 compatibility run

This is a separate-host installation check, not a claim of universal Linux
compatibility. The guest machines below are disposable test hosts; the Devard
Docker deployment itself does not start a VM.

| Host | Kernel | Docker Engine | Test allocation | Status |
|---|---|---|---|---|
| Debian 13.7 ARM64 | 6.12.115+deb13.1-cloud-arm64 | 26.1.5+dfsg1 | 6 CPUs, 20 GiB RAM, 140 GiB disk; VZ on ARM Mac | HTTPS/API, eight-engine static scans, Gate decisions, Sonar, ZAP/Nuclei and host recovery passed; Nikto returned partial coverage |
| Debian 13.7 AMD64 | 6.12.115+deb13.1-cloud-amd64 | 26.1.5+dfsg1 | 6 CPUs, 20 GiB RAM (initial attempt: 8 GiB), 140 GiB disk; QEMU system emulation on ARM Mac | Partial: control plane, HTTPS login/logout and scanner preparation passed; full bootstrap blocked by SonarQube JVM crashes under emulation; seven static engines and Nuclei completed; CodeQL failed, ZAP start timed out, Nikto partial |

Both hosts expose cgroup v2, AppArmor and seccomp. ARM64 uses
`vm.max_map_count=524288`; AMD64 reported `1048576` after reboot. ARM64 also has
the AMD64 binfmt interpreter required by the pinned SonarScanner. The AMD64 host
was increased from 8 to 20 GiB before the repeated install.
System emulation must not be used as evidence for native production throughput.

The starting source was `dfec176`. The run exposed and corrected two defects:

- The Trivy pin resolved to an ARM64-only child manifest and failed the real AMD64
  architecture preflight. ZAP, Nuclei and Nikto had the same pinning problem.
  `03c20f7` selects verified multi-architecture indexes containing the original
  ARM64 images and their AMD64 counterparts. Version and architecture checks remain
  mandatory. Saved registry manifests have digest/platform regression checks.
- An interrupted Trivy database response aborted installation. `bef6a33` adds
  bounded transport retries; `0cb606b` permits validated HTTP range resumption only
  for size- and SHA256-pinned archives. Incorrect ranges, oversized responses and
  checksum mismatches fail closed. Real local HTTP disconnect/resume tests cover
  this behavior. On Debian ARM64, the external download disconnected again, resumed
  from its partial archive, passed the full checksum and database validation, and
  proceeded to OSV preparation. The AMD64 run subsequently encountered a timeout
  during an OSV HEAD request. `be790a6` adds bounded retries to the metadata path
  as well, including the public Trivy token and manifest requests; permanent HTTP
  errors still fail immediately.

Docker registry connections stalled on the emulated AMD64 host. They were
explicitly reset in the test environment, after which Docker retried the affected
layers. This run therefore does not establish an unattended first-attempt cold
installation. Verified public images/tool archives and vulnerability database
caches were reused to reduce repeated downloads; no application data, user accounts
or scan results were copied.

Relevant automated checks: 90 tests passed across starter databases, image platform
pins, Docker execution, deployment variants and release packaging. These checks
do not replace the incomplete real service/scanner acceptance on AMD64.

### Debian AMD64 evidence and blocker

The API and frontend images built successfully. Database migrations and initial
account provisioning completed, the API became healthy, and verified HTTPS
password login/logout passed. Static scanner, CodeQL bundle/toolchain and DAST
preparation completed for `linux/amd64`.

The pinned SonarScanner JVM version check passed. The SonarQube server itself
repeatedly failed in Temurin 25.0.5 JIT-compiled code with `SIGSEGV` and `SIGILL`;
Elasticsearch exited with code 134. The host uses QEMU TCG multi-thread emulation
and CPU `max,-avx512vl,-pdpe1gb`. These observations do not establish whether native
AMD64 would reproduce the crash. Sonar was stopped to prevent repeated crashes;
its analysis is **not passed** and the full installer is **not verified**.

For further diagnostics, the prepared static and DAST worker services were started
separately using the generated executor manifest and the local CA/DNS fixture.
This manual partial start must not be counted as successful one-command bootstrap.
No product configuration disables Sonar or relaxes JVM/scanner deadlines.

The installer eventually exited with `RuntimeError: SonarQube did not become ready`.
The first vulnerable static run is `029cfe4b-9a69-46da-b875-c031c80fb4d9`.
Semgrep, Gitleaks, Syft, Grype, Trivy, OSV and Checkov succeeded; CodeQL failed.
A separate diagnostic invocation retained the engine output without changing
analysis commands or limits: Python extraction and pre-finalize completed, then
TRAP import terminated with `Segmentation fault (core dumped)`, exit code 139.
This reproduces failure on the emulated AMD64 host; native AMD64 remains untested.
The overall run failed. Gate evaluation returned `error`, not `pass`. The clean
fixture was not submitted after this failure; clean PASS is not verified on AMD64.
A full-stack recovery test was not performed on this incomplete installation.
Nuclei completed with four findings. Nikto returned `partial` / `active_partial`
with four findings in a 60-second bounded run. ZAP failed twice with
`scanner_failed`. A third diagnostic run mapped only fixed, known error strings
in the temporary wrapper to safe diagnostic codes and confirmed
`zap_api_start_timeout`. Execution parameters and startup timeout were unchanged;
this diagnostic does not turn the failed baseline into a pass.

The managed stack stopped successfully; no containers remained running. The
AMD64 test host then shut down normally. Both disposable Debian hosts are stopped.

### Debian ARM64 functional evidence

- Password login and logout through HTTPS with certificate verification enabled.
- Vulnerable source run `8e8f5aa7-74b7-4c16-b576-89fdc7d524ab`: all eight jobs
  succeeded with complete coverage; Gate `fail`.
- Clean source run `38452025-557c-4abe-9d25-e6533be01832`: all eight jobs
  succeeded with complete coverage; Gate `pass`.
- Engines: Semgrep, Gitleaks, Syft, Grype, Trivy, OSV, Checkov and CodeQL.
- SonarScanner submitted a real analysis; SonarQube reported `SUCCESS` and its
  analysis revision matched the supplied source revision.
- Isolated DAST engine smoke tests: ZAP and Nuclei completed, with four findings
  each. Nikto returned `partial` / `active_partial`, with two findings, in a
  separate bounded diagnostic run. This is not evidence of complete active coverage
  or a retest of the UI target-approval workflow.
- After a full test-host shutdown/start, HTTPS login and both completed runs with
  their sixteen successful jobs persisted. All three registered runner heartbeats
  were newer than the host boot time. The managed stack and test host were then
  stopped.

The local `.internal` test name uses Caddy's local CA, not public ACME. The test
client trusted that CA. The worker fixture maps the hostname to Docker's host
gateway and mounts the trusted CA bundle; Sonar uses its explicit `ca_file` setting.
The initial automatic readiness check correctly failed before these local DNS/TLS
fixtures were applied; the subsequent runner check passed. Public DNS/TLS and
unattended cold installation with a public hostname remain separate acceptance.

The Mac host entered sleep during this session (confirmed by its power log),
interrupting network transfers and job deadlines. An initial Nikto invocation
failed with `scanner_failed`; it is not counted as passing. Its later bounded run
produced the partial result above. Prevent idle sleep during timed test runs;
do not weaken production deadline enforcement to conceal a paused test host.

## Coverage limits

This run adds Debian to the previously tested Ubuntu ARM64 host. Fedora, RHEL,
Rocky/AlmaLinux, Alpine, other distributions and other CPU architectures have not
been validated here. Native AMD64 full-stack execution, public ACME, and an
unattended cold installation remain unverified. An emulated-host failure is not
proof that native AMD64 fails, and an image manifest is not proof that it works.

## Acceptance criteria

Run the published source on a fresh, dedicated Linux Docker host. Record the
source commit, OS version, kernel, CPU architecture, Docker version, cgroup mode,
resource allocation and any emulation. Keep credentials and runtime state out
of the repository.

1. Verify the OS image checksum and install Docker Engine.
2. Check cgroup v2, resource limits, seccomp and `vm.max_map_count >= 524288`.
3. On ARM64, verify the AMD64 binfmt interpreter needed by SonarScanner, including
   its `F` flag. On an emulated AMD64 host, explicitly record system emulation.
4. From the extracted source, run `./devard docker up --domain YOUR_DOMAIN`.
5. Verify service health and project-scoped worker heartbeats. Record every
   scanner's actual setup result; do not treat skipped engines as passing.
6. Verify HTTPS and password login, then submit both vulnerable and clean source
   archives through the API/UI. Check real scanner jobs and failing/passing Gate
   decisions. Validate Sonar and an independently approved DAST target separately.
7. Stop and resume using the same state directory; verify persistence and worker
   recovery. Stop disposable test hosts after the run.

Cached immutable container layers may accelerate a test, but application state,
accounts, project configuration and previous scan results must not be copied into
a fresh installation. A failed optional cache import is separate from the result
of the documented installer.

A successful build, a healthy API, a scanner version command and a completed scan
are separate evidence levels. Record failures and incomplete stages explicitly.
A local TLS fixture does not validate public DNS/ACME issuance. AMD64 under QEMU
on an ARM Mac does not validate native AMD64 throughput or production capacity.

See [the full Docker guide](containers.md) for requirements and
[recorded acceptance evidence](../../infra/production/VERIFICATION.md) for completed
checks and remaining release gates.

## Local HTTPS / portable-volume acceptance (2026-12-05)

The local bootstrap and portable storage changes were tested on a disposable
Debian 13.7 ARM64 host: Linux 6.12.115+deb13.1-cloud-arm64, Docker
26.1.5+dfsg1, cgroup v2, 6 CPUs, about 20 GiB RAM. The host ran under native Apple
VZ virtualization; SonarScanner used the previously configured AMD64 binfmt
interpreter. Devard itself started no guest VM.

Command: `DEVARD_PORTABLE=1 DEVARD_STATE_VOLUME=devard-turnkey-acceptance ./devard docker up`.
No domain/config file, credentials, projects or previous application database were
imported. Immutable image layers and public scanner/toolchain/database caches
were reused. This is fresh application state, not a zero-cache internet test.

- Local HTTPS bootstrap completed at `https://devard.localhost`; web bindings were
  loopback-only and workers trusted the generated CA without disabling TLS checks.
- Password login/logout through the API passed.
- Semgrep, Gitleaks, Syft, Grype, Trivy, OSV, Checkov and CodeQL each completed both
  source scans with complete coverage. Vulnerable lodash fixture: Gate FAIL;
  clean fixture: Gate PASS. This validates the fixtures, not every language.
- SonarScanner completed and the backend analysis matched the submitted revision.
- ZAP and Nuclei completed isolated baseline smoke scans, four findings each.
- Nikto executed with a 60-second budget, returned two findings and explicitly
  reported `partial` / `active_partial`; full active coverage was not achieved.
- Stop/up/check passed with the final portable source snapshot. Bootstrap credential,
  CA, runtime configuration and project-file hashes were unchanged. Both completed
  runs remained available through the API, original login worked and Gate
  re-evaluation still returned FAIL/PASS. Worker heartbeat checks and named-volume
  retention references passed.

Relevant local checks: 118 tests passed; Ruff and shell syntax checks passed;
Helm generated-resource consistency passed; TypeScript and Vite production build
passed (existing >500 kB chunk warning). CI workflow YAML parsed. Native AMD64
and Docker Desktop/WSL2 acceptance have not been run; the new self-hosted native
CI workflow must be provisioned and executed before those results can be claimed.
GitLab, SSO, public ACME and browser trust-store installation were not repeated in
this local-bootstrap test. Previous emulated AMD64 failures remain in this record.
