# Текущий foundation runtime

Данные и private config в .local, в Git не добавляются. Текущие локальные процессы:
PostgreSQL5432; Keycloak8180; SeaweedFS S3 8333; API8000/UI5173; Lima Linux runner.

После остановки машины (каждый долгоживущий process — в отдельном терминале):

```sh
.local/postgres/bin/pg_ctl -D .local/pgdata -l .local/postgres.log -o '-h 127.0.0.1 -p 5432 -k /private/tmp' start
.venv/bin/python infra/dev/serve_storage.py
.venv/bin/python infra/dev/serve_keycloak.py
.venv/bin/python infra/dev/serve.py
.venv/bin/python infra/dev/resume_vm.py
```

Открыть http://127.0.0.1:5173 → «Войти через единый вход». Аккаунты developer,
viewer, owner; demo-пароль в .local/dev-env.json. Owner создаёт проекты/группы и
назначает роли. Не пересылать файл конфигурации: кроме demo-пароля там service secrets.
OIDC-only не принимает старый password endpoint или local-login sessions.

Новый checkout требует uv/pnpm dependencies и подготовки локальных инструментов
по local-development.md/linux-vm.md. Для Identity/S3:

```sh
.venv/bin/python infra/dev/install_oidc_tools.py
.venv/bin/python infra/dev/install_storage_tools.py
.venv/bin/python apps/api/manage.py migrate
.venv/bin/python infra/dev/configure_oidc.py
.venv/bin/python infra/dev/configure_storage.py
```

configure scripts создают только private dev config. Они не включают S3 cutover
автоматически. После старта S3 выполнить migrate_artifacts_s3.py; при всех совпавших
SHA256 установить APPSEC_STORAGE_BACKEND=s3 в private config и restart control plane.
Оригиналы в .local/artifacts сохраняются. Не удалять их до отдельного решения о
retention/rollback. При откате с S3 учесть, что новые S3-only objects требуют
обратного переноса; автоматического fallback на неполный local store нет.

Проверки:

```sh
sh infra/dev/check.sh --offline
sh infra/dev/check.sh --postgres
APPSEC_REAL_E2E=1 pnpm --filter @appsec/web exec playwright test projects.spec.ts stage0.spec.ts
APPSEC_SSE_E2E=1 pnpm --filter @appsec/web exec playwright test events.spec.ts
.venv/bin/python tests/e2e/restart_verify.py
.venv/bin/python infra/dev/verify_s3_run.py
```

Для pnpm добавить локальные node/pnpm bin в PATH, а для Playwright установить
PLAYWRIGHT_BROWSERS_PATH=$PWD/.local/browsers. В tests fixtures auth/storage/profile
явно изолированы от рабочего OIDC/S3 окружения. Тестовые credentials не production.
S3 raw downloads проходят только через API project/source authorization;
анонимный прямой GET8333 проверен403, перезапись immutable key —412.

Lifecycle automation, HA, at-rest/backup guarantees и production deployment не
заявлены. GitLab ещё не подключён: нужны согласованный instance, версия/редакция
и тестовый проект; токен вводится через защищённую настройку, не в чат.

## Temporal (single-scanner workflow)

Install dependencies with `uv sync --locked`, then install the verified native CLI:

```sh
.venv/bin/python infra/dev/install_temporal.py
.venv/bin/python infra/dev/serve_temporal.py
```

Keep the server running in its own terminal. It uses loopback :7233, UI :8233 and
`.local/temporal/history.sqlite`. Preserve that file on restart. Add
`APPSEC_ORCHESTRATION=temporal` to private `.local/dev-env.json` before starting
`serve.py`, or restart the existing supervisor with `restart_control_plane.py`.
New runs enter preparing; when Temporal is unavailable they must not be leased.
Worker waits for initial connection and dispatcher retains failed deliveries.
Existing legacy runs are not migrated. `APPSEC_ORCHESTRATION=legacy` is an explicit
compatibility mode, not an automatic outage fallback.

Opt-in outage test (local running services and Linux runner required):

```sh
.venv/bin/python tests/e2e/temporal_recovery.py
```

This test temporarily stops the runner, restarts Temporal and control-plane
processes, then restores execution. It leaves a new local Temporal process running
with logs in `.local/temporal/recovery-server.log`. It writes local evidence but
never substitutes fixture scanner output. Do not run concurrently with other
runtime recovery tests.

## SonarScanner source coverage

The project-bound Sonar worker submits Python, JS/TS, Java, Kotlin, Go, PHP, web,
XML, YAML/JSON and infrastructure sources to the configured SonarQube quality profiles.
Standalone Java analysis can consume Maven or Gradle class directories included
in the snapshot. For multiple source files without compiled classes, the pinned JDK
tries a source-only compilation with annotation processing disabled. Projects
whose external Java dependencies are required for compilation must include their
compiled classes for this job. C# and VB require a separate .NET scanner integration.

## Multilingual Semgrep and Juice Shop

The offline Semgrep OSS profile enables all 323 pinned rules across 21 languages and formats, including Java, C#, Go, C/C++, Ruby, PHP, Kotlin, Rust, Scala, Terraform and Dockerfiles. The full profile scans test trees and files larger than 1 MB and reports inline nosem findings; manual exclusions apply to preliminary jobs. Run details show the frozen profile/languages/rule count.
Do not enable a changed rules pack by editing only its hash: verify the pinned
engine in Linux, roll out the matching profile to API and runner, and run real
positive/negative scanner checks:

```sh
.venv/bin/python tests/e2e/semgrep_languages.py
.venv/bin/python infra/dev/prepare_juice_shop.py
APPSEC_JUICE_SHOP_E2E=1 pnpm --filter @appsec/web exec playwright test juice-shop.spec.ts
```

Preparation downloads a pinned public source ZIP and verifies its checksum. It
repacks ZIP_STORED preserving and comparing every member content hash; nothing is
removed. This handles legitimate high-ratio test files under the existing bounds.
Both original and repacked archives stay in .local/juice-shop. The original ZIP is
expected to fail ratio validation. The repacked archive is ~32 MiB unpacked and
passes validation, but scanner syntax errors in challenge fragments mean partial
coverage. Do not exclude files or claim a clean full scan to hide these errors.

## Bounded retry and attempt history

Apply migration 0008 before restarting API/orchestrator. Existing jobs preserve
budget=1; new jobs have budget=2. Job history and each generation's sanitized
diagnostic appear on the scan page. Retries are only for lost lease before hard
deadline, never scanner/parser error. No additional scanner is enabled by migration.

Serial opt-in real pause/expiry/restart verification:

```sh
.venv/bin/python tests/e2e/retry_recovery.py
```

The check pauses the shared VM runner for natural 60-second lease expiry; it
requires local Temporal/reaper and temporarily affects other queued work. It then
restarts the service and checks exactly one accepted real Semgrep result across
two attempts and old-generation finalize=409. Runner service bounds shutdown at
10 seconds; deployment through resume_vm.py installs the updated service unit.

## Gitleaks setup and acceptance

Gitleaks is configured locally with a separate verified profile plus a runner
allowlist bundle. `APPSEC_GITLEAKS_PROFILE` enables the required second job for NEW
runs. `APPSEC_SECRETS_HMAC_KEY` is a persistent private value in .local/dev-env.json;
never print/copy it to the VM. Rotation changes finding identity. Only project-
scoped derived keys are delivered to a live Gitleaks runner capability in memory.

On the approved Linux host, pull the pinned digest and execute verify_profile.py:

```sh
podman pull ghcr.io/gitleaks/gitleaks@sha256:6b2d52241f9d176fc59e6e3b026ea52c98f390070587d9475d6ee2bc64941815
python3 /workspace/infra/dev/verify_profile.py --scanner gitleaks --image ghcr.io/gitleaks/gitleaks@sha256:6b2d52241f9d176fc59e6e3b026ea52c98f390070587d9475d6ee2bc64941815 --platform linux/arm64 --output /tmp/gitleaks-profile.json --license-reviewed
```

Copy the verified output to host .local/gitleaks-profile.json. Then on host:

```sh
.venv/bin/python infra/dev/configure_gitleaks.py
.venv/bin/python infra/dev/restart_control_plane.py
# Wait for API readiness, then install the updated runner bundle:
.venv/bin/python infra/dev/resume_vm.py
.venv/bin/python tests/e2e/gitleaks_runtime.py
APPSEC_GITLEAKS_E2E=1 pnpm --filter @appsec/web exec playwright test gitleaks.spec.ts
```

The test generates an invalid synthetic token, checks positive/negative scans,
and inspects stored report bytes/evidence for leakage without printing the token.
Do not use real credentials as test fixtures. Gitleaks reports/downloads are masked;
uploaded source ZIP and SAST source-sensitive content are preserved, not sanitized.
The mode is working-tree dir scan without nested archive/decoding/history coverage.

The deep Gitleaks profile inspects nested archives to depth 16 and decodes up to
eight layers per value. An archive finding identifies the tracked outer archive.
Line numbers refer only to tracked text files. The worker returns a keyed digest
of the secret and removes the plaintext before uploading the report.

## Syft and Grype

Apply migration 0009 before restarting API/orchestrator. Dependencies are admitted
by run-locked services, not by user-supplied argv. Configure optional
APPSEC_SYFT_PROFILE and APPSEC_GRYPE_PROFILE only after Linux verification.
Pinned images and public feed snapshot details are in ADR 0008.

On approved Linux guest (source snapshot synced to /workspace): pull the pinned
images, use verify_profile.py --scanner syft/grype --license-reviewed with the
respective immutable image, linux/arm64, and output /tmp/syft-profile.json or
/tmp/grype-profile.json. Then prepare the public feed, with no source mount:

```sh
python3 /workspace/infra/dev/prepare_grype_db.py
```

Preparation uses online `grype db update`, validates the imported DB, computes
SQLite SHA256, freezes a hash-named snapshot, and writes metadata into the verified
Grype profile. Copy both profile files to host .local/<scanner>-profile.json; do
not copy the multi-GB DB into Git/source export. Then on host:

```sh
.venv/bin/python infra/dev/configure_sca.py
.venv/bin/python infra/dev/restart_control_plane.py
# Once API is ready:
.venv/bin/python infra/dev/resume_vm.py
.venv/bin/python tests/e2e/sbom_runtime.py
APPSEC_SBOM_E2E=1 pnpm --filter @appsec/web exec playwright test sbom.spec.ts
```

Syft combines the directory and image cataloger selections when reading source
snapshots. It includes JavaScript development dependencies, resolves locally
available Maven metadata and inspects nested archives to depth 16 with bounded
memory and disk. Grype also considers CPE matches across ecosystems. Inspect the
package name, version and advisory when triaging a CPE-based match. Trivy scans
OS and library packages in the same accepted SBOM with comprehensive detection.

Grype runs with network none, readonly DB, update disabled and max age 72h.
Refresh by preparing a NEW snapshot, verifying profiles and rolling out the
matching API/runner bundle. Old queued profiles are not silently rebound to a
new database. SQLite currently uses about 3.4 GB; allow VM disk space for updates.

For source without recognized dependencies, Syft inventory is unsupported and
Grype is skipped; run is partial, not clean. npm source without lockfile is also
partial. Exact versions are not invented or resolved by installing dependencies.
UI shows components/licenses, reported vulnerabilities, fixed versions and DB/SBOM
hashes. External SBOM/image import and additional SCA engines remain planned.

On a Mac, host/VM suspension can legitimately expire leases/hard deadlines. For
local foreground smoke use `caffeinate -diu <test command>` while the Mac is awake;
this is temporary and does not change power settings. Do not lengthen scanner
limits or count timed-out runs as acceptance evidence to mask host suspension.

### Вход с localhost и 127.0.0.1

Канонический адрес локального UI — http://127.0.0.1:5173. OIDC login переводит
браузер на origin настроенного callback до создания state/nonce: cookie сессии
должна принадлежать тому же origin, куда вернётся IdP. Поэтому вход через
localhost:5173 тоже работает, завершаясь на 127.0.0.1. После старой ошибки
`OIDC login rejected` откройте UI заново и начните вход; callback URL с code/state
повторно не используйте. Проверка: `tests/e2e/oidc-origin.spec.ts`.

### ZIP security gate

Откройте `/scan-runs/:id` → Security gate → «Вычислить gate». Developer и
Security Analyst могут вычислять; Viewer читает готовое решение. В первой версии
policy фиксирована (static-zip-v1), API редактирования отсутствует. Старые observations
до migration 0011 не имеют immutable severity: unknown требует нового scan.

Проверка настоящих scanners: `caffeinate -diu .venv/bin/python tests/e2e/gate_runtime.py`
на этом macOS стенде (на Linux без caffeinate). Скрипт создаёт два demo-проекта,
ZIP runs и evaluations, не устанавливает зависимости проекта и не меняет finding
triage. Evidence — `.local/evidence/gate.json`. Затем с настроенными Node/Pnpm и
PLAYWRIGHT_BROWSERS_PATH:
`APPSEC_GATE_E2E=1 pnpm --filter @appsec/web exec playwright test gates.spec.ts`.

JSON доступен через GET `/api/v1/gates/:id`; последние данные запуска —
GET `/api/v1/scan-runs/:id/gate`. POST `/api/v1/gates/evaluate` принимает только
`{"run_id":"…"}`, session + CSRF обязательны. Повторная оценка сохраняется отдельно
и не продлевает срок старого анализа. Для CI пока нет enforcement/service token:
не используйте этот baseline как подтверждение GitLab exact-SHA acceptance.

## GitLab source (до CI enforcement)

Основной путь теперь через UI, терминал не нужен:

1. Открыть проект → Scanning → GitLab.
2. Ввести HTTPS URL сервера (без repository path), numeric Project ID, token с
   read_api/read_repository и разрешённые ветки.
3. Для нового сервера Owner организации отмечает «Разрешить этот сервер GitLab
   для организации». Project Maintainer/Owner использует уже одобренные адреса.
4. Нажать «Проверить и сохранить подключение». При ошибке старое подключение
   сохраняется, поле token очищается. Успех открывает запуск по ветке/expected SHA.
5. Для замены credential открыть «Изменить подключение / токен» и ввести новый.

Ниже — альтернативный операторский способ через CLI:

1. Создать platform project; взять UUID из портфеля.
2. Оператор сервера добавляет approved HTTPS origin и project-bound credential.
   Пример (токен вводится скрыто, не в command line):

```sh
.venv/bin/python infra/dev/configure_gitlab.py \
  --instance corp --url https://gitlab.example.com \
  --project PLATFORM_PROJECT_UUID --remote-project NUMERIC_GITLAB_ID \
  --secret-ref project-source --allowed-ref main --allowed-ref 'release/*'
```

CLI пишет .local/gitlab.json 0600. Можно использовать --token-file /private/path
0600 вместо hidden prompt. Для замены существующего ref нужен --replace. Используйте
проверенный project access token с read_api + read_repository; минимальный role,
поддержку token type и edition уточнить на вашем instance. Deploy token без API
доступа не подходит текущему adapter. Не пересылайте JSON или токены в чат.

3. В Scanning → GitLab выбрать approved доступ и «Проверить и подключить».
4. Ввести разрешённую ветку; optional expected SHA должен равняться её HEAD.
   «Получить исходники и запустить анализ» создаёт durable import. После получения
   source появится ссылка на обычный run. Arbitrary historical SHA/MR/tags пока нет.
5. В run/Gate видны snapshot SHA256 и GitLab commit SHA отдельно. CI/merge этим
   ещё не блокируется. При смене token scopes/allowed refs проверить подключение
   снова; старые imports с другой connection revision не завершаются.

serve.py теперь запускает services.fetcher вместе с API/orchestrator/Vite;
restart_control_plane.py перезапускает также fetcher. Git должен быть установлен
в control plane. Worker стартует отдельно командой `.venv/bin/python -m services.fetcher`
только если он не запущен supervisor. Зависшие imports переходят в interrupted
после 180s; повтор — новая пользовательская попытка, не скрытый retry.

Opt-in протокольный стенд с настоящим Git/сканерами/UI:
`caffeinate -diu .venv/bin/python tests/e2e/gitlab_fixture_runtime.py` на macOS.
Он временно включает HTTP только loopback, создаёт demo project, восстанавливает
настройки в finally и не заменяет уже настроенный GitLab. Evidence содержит
real_gitlab_server:false. Для настоящей приёмки нужны instance URL/version/edition
и тестовый репозиторий, затем отдельно GitLab CI enforcement checks.

## GitLab CI: first protected-branch push integration

1. In Scanning → GitLab, verify the repository connection. The GitLab credential
   needs read_api and read_repository; it remains separate from the AppSec CI token.
2. In “GitLab Security Gate”, issue a named CI token (24h default, max 168h). Copy its
   one-time value into GitLab Variables as **APPSEC_CI_TOKEN**, masked and protected.
   Define **APPSEC_API_URL** as the HTTPS origin of the API reachable by the runner.
3. Download the client and open the YAML example in the same UI. Copy
   `integrations/gitlab/appsec_gate.py` and the reviewed job in
   `integrations/gitlab/appsec.gitlab-ci.yml` into the repository. Use a trusted runner
   with Python 3, place the job before deployment, and preserve allow_failure:false.
4. Run a push pipeline on a protected, connection-approved branch. API credentials
   verify pipeline/ref/SHA/tag/source and branch protection. The pipeline may have an
   older SHA than today's branch HEAD; the verified pipeline commit is scanned.
5. Exit 0 means a fresh pass; exit 1 means fail/error/expired; exit 2 means request,
   context or polling failure. `appsec-gate.json` is a safe metadata artifact. Default
   poll budget 1200s, configurable APPSEC_CI_TIMEOUT 1..1800; job timeout 25 minutes.
6. Revoke the token in the same UI to disable it immediately. Rotate by issuing a
   new token, replacing GitLab variable, then revoking the previous token. A changed
   repository connection/revision also requires a new token. Expiry, issuer loss of
   permissions or disabled account fails closed.

Checks are idempotent per token/pipeline. A failed import/check is terminal; create
a new pipeline for a fresh check. Retrying the same job/context returns the saved
check and cannot refresh gate TTL.

This first template intentionally covers protected **push** only. MR, tags, forks,
OIDC workload attestation and mandatory merge/release enforcement are not accepted.
Do not treat the existence of this job as proof that developers cannot remove it;
review the actual GitLab edition and pipeline/merge/deploy protections. Tokens are
service credentials, not proof of which job is calling the API. No tokens in logs,
artifacts, command arguments, project source or chat. APPSEC_CI_LOCAL_HTTP is only
for the explicit loopback protocol fixture, never a production HTTP workaround.

## OSV-Scanner и Checkov в GitLab CI и ручных проверках

На локальном ARM64-стенде для проекта GitLab доступны два дополнительных движка.

- **OSV-Scanner 2.3.3** проверяет поддержанные lock-файлы во вложенных каталогах по девяти локальным базам OSV (PyPI, npm, Go, Maven, crates.io, RubyGems, NuGet, Packagist, Hex). Для requirements учитываются точные pins. Для Go modules и Maven POM офлайн-проверка зависимостей даёт частичное покрытие. Проверка каждого файла подтверждается инвентарём пакетов из отчёта движка.
- **Checkov 3.2.531** использует каталог из 1 313 встроенных политик для статических конфигураций Terraform, Kubernetes, Docker, CloudFormation, ARM, Bicep, Ansible, OpenAPI, Serverless и систем CI. Для YAML/JSON с произвольным именем импорт снимка проверяет сигнатуры IaC в первых 64 КиБ. Для ранее импортированного снимка классификация выполняется при выборе файлов. В отчёт попадают ID и название проверки, путь, координаты и хеш ресурса.

При включённых профилях GitLab CI ставит применимые проверки в очередь общего запуска по SHA коммита. Гейт сохраняет их имена в `ci_required_scanners`. Если в снимке нет файлов для конкретного профиля, его имя попадает в `ci_not_applicable`. Для полного покрытия OSV все записи зависимостей должны содержать точную версию. Для полного покрытия Checkov отчёт должен подтвердить проверку всех выбранных файлов и отсутствие пропущенных проверок. Неполный результат блокирует прохождение гейта. Срок действия результата OSV также ограничен возрастом базы.

Для отдельной проверки ZIP откройте **Scanning → Статический анализ → Предварительный анализ ZIP**. Для импортированного GitLab-коммита откройте **карточку запуска → Дополнительный анализ коммита**. Обе операции создают отдельный запуск с тем же snapshot. Поддержанные файлы дают покрытие `partial`, пустая область — `unsupported`.

Чтобы включить профили или обновить девять баз OSV на установленном локальном стенде, выполните из корня репозитория следующие команды. Скрипт использует проект из локальной конфигурации GitLab и регистрирует для него отдельную runner identity. Профиль фиксирует самую раннюю дату публикации и общую контрольную сумму всех девяти архивов. Допустимый возраст базы составляет 72 часа.

```sh
python3 infra/dev/sync_vm_source.py
PYTHONPATH="$PWD" .venv/bin/python infra/dev/configure_source_checks.py
.venv/bin/python infra/dev/restart_control_plane.py
PYTHONPATH="$PWD" .venv/bin/python tests/e2e/source_checks_runtime.py
```

Последняя команда загружает ZIP с тестовыми зависимостями и IaC и проверяет сохранённые Observations. Идентификатор запуска и счётчики записываются в `.local/evidence/source-checks.json`.

### Единая проверка коммита в GitLab CI

GitLab получает один итоговый статус через существующий job `appsec_gate`. На странице запуска ASOC видны номер pipeline, стадии и решение гейта. Статические сканеры используют один снимок. Для SonarQube проверяется ответ Quality Gate именно для analysis ID и SHA отправленного задания. При настроенном CodeQL исполнитель передаёт SARIF и находки в общий запуск. Для автоматической проверки всех текущих и будущих приватных репозиториев установите `APPSEC_CODEQL_CI_PROJECTS=all-private`. ASOC берёт видимость из API подключённого GitLab и сохраняет её со снимком. Неизвестная видимость завершает CI с ошибкой. Для выборочного включения задайте список UUID через запятую, для отключения — пустое значение. После смены режима полностью перезапустите локальный supervisor и исполнитель CodeQL. При подключении очередного репозитория перезапуск не требуется.

Чтобы включить пассивную проверку окружения в этот же гейт, задайте `ci_baseline: true` у существующей привязки сети в операторском DAST-конфиге. В этой сети должна быть одна включённая утверждённая цель либо укажите её UUID в `ci_target_id`. В объекте `deployment` укажите URL репозитория GitLab в `repository`, полный `commit_sha` и фактически развёрнутый `image_id`. Проверяемый стенд должен быть развёрнут до оценки гейта.

На HTTP-стенде Nuclei проверяет CSP, защиту от встраивания страницы, X-Content-Type-Options и Referrer-Policy. ZAP применяет все установленные пассивные правила с порогом LOW. В CI эти движки работают по очереди. HTTPS-профиль использует ZAP с проверкой сертификата. Отчёт привязан к этому запуску CI, версии цели и наблюдавшемуся контейнеру. Отсутствие или несовпадение данных развёртывания блокирует положительное решение. Отзыв разрешений исполнителя или изменение привязки после проверки инвалидирует её для слияния и публикации релиза.

## Сведения в карточке находки

Карточка использует существующие снимки, отчёты и историю триажа. Раздел
«Описание и исправление» показывает условия риска, подготовленные примеры,
записанные трассы сканера и сведения о зависимостях. Примеры требуют адаптации к
библиотекам проекта. Трасса доступна при наличии координат в сохранённом отчёте.
Для перехода к исходникам требуется `source:read`.

В разделе «Приоритет и SLA» участник с `finding:assign` назначает исполнителя,
команду, срок и ссылку на MR с предлагаемым исправлением. Ссылка сохраняется с
обоснованием и проверяется на допустимый HTTP(S) URL GitLab MR. Участник с `finding:triage` записывает окружение, внешнюю
доступность, важность сервиса, достижимость и уверенность. Каждое изменение
содержит автора, причину и версию. Конфликт версии возвращает HTTP 409.
Назначенный пользователь должен иметь доступ к проекту.

Начальная шкала очереди триажа использует критичность 0–70, production +10,
внешнюю доступность +15, важность сервиса +5, подтверждённую достижимость +5 и
потенциальный секрет +5, с максимумом 100. Для устранённых находок и False Positive
очередь показывает ноль. Security Gate продолжает оценивать собственную
версионированную политику и доказательства запусков.

Предложенные сроки составляют 1, 7, 30 и 90 дней для Critical, High, Medium и Low.
Срок сохраняется после явного применения пользователем. Просрочка учитывается
для активной находки. Коммиты в карточке обозначают наблюдение дефекта на снимке.
Проверка исправления использует существующую сверку сравнимых запусков.

Новые отчёты OSV сохраняют исправленные версии, описание и векторы CVSS из
advisory. Для старого отчёта недостающие поля заполняются следующим запуском.
Цепочки npm восстанавливаются из lock-файла, другие цепочки используются при
наличии графа в CycloneDX. Неизвестные поля обозначаются в интерфейсе.

API доступны по `/api/v1/findings/{id}/enrichment`, `/assessment` и `/source`.
Перед запуском обновлённого API примените миграции `0031_finding_assessment` и `0032_finding_fix_merge_request`.
