# Devard user and administrator guide

Start with [DEPLOYMENT.txt](../../DEPLOYMENT.txt). Deploy starts the control plane;
validate scanning with a real job on a prepared executor. UI labels may currently
appear in Russian; names below describe their English meaning.

## First login and roles

The first administrator is created from new-installation configuration. No password
is bundled. Read `/var/lib/devard/initial-access.txt` on the server, sign in over HTTPS,
change the password in your profile, and store it securely. Do not reuse prototype credentials.

| Role | Responsibility |
|---|---|
| ASOC Administrator | System users and infrastructure, access to all projects, audit |
| Organization Owner / Group Owner | Manage their space and assignments; not automatic system-wide access |
| Project Viewer | View results and Gate; no source, raw artifacts, or scan execution |
| Developer | Static scans, source access, comments, assignments, GitLab issues, runner registration |
| Security Analyst | Developer capabilities plus triage, DAST, and authentication-profile use |
| Maintainer | Developer capabilities plus project/integration configuration, runner admission, DAST; triage/auth-profile use require separate permissions |
| Project Owner | Maintainer capabilities plus privileged role management and archival |
| Security Approver | Target and waiver approvals, delivery Hold; no scan execution from this role alone |

Direct and inherited project permissions combine. Inspect effective access in your
profile's roles/access section. Assign a separate person for independent approval;
do not make every project participant a system administrator.

## Organize projects in folders

Open **All projects → Folders**. A connected repository with the saved GitLab
path `store/payments/api` appears as **store → payments → api**. A sibling
repository such as `store/payments/web` appears beside it. Folder counts include
subfolders and only projects you can read. Search and Gate filters cover the
current folder and all descendants. Choose **List** for the paginated portfolio
across folders. The project switcher groups projects by folder, too.

Devard uses the path from the last verified connection. After a rename or move
in GitLab, verify and save the connection again to refresh that path. A project
without a namespace appears at the root. Paths are scoped to an organization.

Organization owners and ASOC administrators can create folders and subfolders.
They need project edit access for each project they place.

1. Open a parent folder, choose **Create folder**, enter one name and optionally
   select several projects. You can also create a new project inside a folder.
2. To regroup existing projects, choose **Move projects**, select the destination
   or the root, check the projects and confirm. This pins their locations in Devard.
3. To resume automatic grouping, choose **Move projects → Restore from GitLab
   path** and select the pinned projects. A project without GitLab returns to the root.
4. To remove a manual folder, first move out its projects and remove empty subfolders.
   An automatic folder disappears when it has no visible contents.

Folder changes leave GitLab, access groups, project IDs, runners and history intact.
Use **Groups and access** to manage inherited permissions.

## Workflow: project and GitLab static analysis

1. Create a Devard project in the appropriate organization/group; assign members.
2. Prepare repository-reading credentials for existing GitLab. Use a token rather
   than an administrator password. Issues, merges, and publication use separate integrations.
3. Open project → Scanning → Static Analysis → GitLab. Supply the approved instance,
   numeric project ID, credential, and allowed refs. Verify and save the connection.
4. Import an exact SHA and confirm the snapshot displays that commit.
5. Connect a project runner with verified profiles; see [RUNNERS.md](RUNNERS.md).
6. Run analysis, inspect individual jobs, review Findings, and evaluate Gate.
   Failure, inapplicability, and complete coverage are different outcomes.

ZIP uploads allow preliminary scanner/rule selection. Even complete preliminary
coverage does not grant delivery PASS. CodeQL/Sonar need runtime/build profiles;
Sonar also needs an actual SonarQube server.

Connecting a repository does not automatically enforce direct merge/release restrictions
in GitLab. Configure CI, trusted credentials, exact-SHA checks, and enforcement.
Exercise FAILED/Hold and direct-bypass attempts before using the integration for delivery.

## Read a scan journal

Open the run and find **Журнал сканирования** below its summary. A project member
needs `logs:read`. Expand the journal beside a GitLab or registry import to diagnose
a failure before a run exists. DAST runs, Sonar submissions and personal CodeQL jobs
have their own journals. Only the authorized owner can read a personal job's journal.

1. Read the sequence numbers in time order. Each number refers to an event in
   this history. Concurrent jobs can overlap. A blocked job can name its dependency.
   Queue wait ends when work starts, and a retry starts a separate wait.
2. Filter by scanner or select **Только проблемы** to see reported errors and
   incomplete coverage. Compare the attempt number, runner alias, exit code and
   diagnostic code. A tool may exit successfully and still produce an invalid report.
3. Active journals refresh every three seconds while open. Use **Обновить журнал**
   on a finished run to check for a later gate decision. **Весь журнал в JSON**
   downloads all events currently returned by the server, including filtered rows.
   The file contains internal identifiers. Share it only with authorized recipients.

Migration `core.0055_scan_log` starts recording status and coverage transitions in
PostgreSQL in the same transaction as the source change. Apply migrations before
serving the new API. Existing reports, progress milestones and gate decisions
supplement the transition history. Older runs show **История неполная** if initial
transitions are missing. The journal excludes source text, raw scanner output,
credentials and repeated heartbeats. Monitor database growth and include the
journal in backups. Reversing this migration drops its event table.

## Workflow: register a runner

Open the project's runners section, issue a one-use enrollment token, and register
on the executor machine. A Developer can initiate registration; an authorized member
admits the runner. Check admission, heartbeat, scanner capabilities, image availability,
and resources. A project identity belongs to one project.

DAST runners should reach only necessary networks. Authenticated scans currently
require `authprofile:use` for both the requester and runner owner. A runner registered
by a Developer/Maintainer without this permission cannot execute such jobs. Register
through an authorized account rather than expanding every user's privileges.

## Workflow: request, approve, and scan a DAST target

1. Create a scanning template: name, URL, ownership/authorization basis, scanners,
   modes, intensity, rate limit, application login, OpenAPI/Postman, and API workflows.
2. The Security Approver checks ownership, defines network/API boundaries, and
   approves or rejects with a reason. No network check runs before authorization.
3. After approval, run connectivity checks from the project runner. Inspect DNS,
   network, TLS, application reachability, authentication, and scanner readiness separately.
4. Select the ready target in Dynamic Analysis and combine approved checks.
   Batches run sequentially under a shared rate limit and can be stopped.
5. Changing the URL, credentials, or scope requires a new revision and approval.

Bearer/Cookie verification must confirm the expected application identity.
HTTP 200 from an arbitrary health endpoint is not proof of authentication.
TLS uses a trusted CA. API approval covers concrete methods, paths, and steps,
including object creation/deletion; substituted values are checked at execution.
Target-only DAST Gate does not replace the exact-SHA GitLab gate.

## Workflow: API scenario

Define a login step when needed, extract the token, and verify the expected identity.
For a stateful test: create a test object, extract its ID, read it, update it, delete it,
and verify its absence. Specify expected HTTP statuses and response assertions.
Only approved operations may run. Cleanup must be part of the approved scenario;
a failed assertion or extraction must not become a successful result.

## Workflow: review findings

Filter by severity, scanner, state, and search text. Open a finding to inspect evidence.
File findings use the exact source snapshot and highlight vulnerable lines; SCA/DAST
findings show dependency or HTTP evidence when available. Add comments, assign an owner,
and use an authorized Analyst for triage. Manual status changes do not prove that a
new commit is clean; rerun the relevant checks.

## Post-deployment acceptance

| Check | Expected result |
|---|---|
| `sudo ./devard status` | Services healthy, initialization jobs completed |
| `sudo ./devard check` | Compose validation; not a functional acceptance run |
| HTTPS and login/logout | Trusted certificate, password login, protected data inaccessible after logout |
| Viewer and foreign project | No source/scan access and no cross-project disclosure |
| Static analysis | Real output from mandatory applicable engines; failures never become zero findings |
| DAST | Unapproved target blocked; approved target verified; out-of-scope requests denied |
| GitLab | New SHA has its own results; FAILED/Hold blocks the configured delivery path |
| Recovery | Off-host backup and tested isolated restoration |

## Troubleshooting

| Symptom | Check |
|---|---|
| Scanner profile missing | Project integration, server profile, pinned images/rules, dependencies |
| Database older than 72 hours | On Full Docker use `./devard docker refresh-databases` during an idle window. [Review checks and rollback](../../docs/deployment/containers.md#refresh-the-vulnerability-databases). Keep original timestamps. |
| Job stays queued | Admission, heartbeat, capabilities, project ID, free slots, runner owner auth permissions |
| `target_approval_changed` | Revision and authorization; old results cannot apply to a changed target |
| Authentication fails | Login/verification endpoint, expected identity, secret and session expiry |
| TLS failure | Hostname, expiry, CA, approved HTTPS origin; do not disable validation |
| No space left | Host/runner disk and container storage; preserve referenced artifacts/databases |
| Healthy API but no scans | Prepare and verify the executors; the control plane does not replace them |
| New config.json does not change login | Redeploy preserves runtime; it does not migrate authentication automatically |

Use `sudo ./devard logs`. Logs may include internal addresses and identifiers.
Do not publish runtime.json, credentials, cookies, Authorization headers, or complete
Compose configuration. Back up secrets and CAs separately from release bundles.
