# Scanner port

descriptor() → scanner ID/category/version/image digest/architecture,
capabilities/config schema/outputs/license requirements. validate(profile,input)
→ explicit errors/warnings/unsupported. plan(context) → job.schema.json.
collect(attempt) → artifact manifest, exit status, bounded structured diagnostics,
coverage. parse(artifacts) → observation.schema.json[] с evidence references.
Не принимать argv/image/mounts от пользователя; JobSpec генерирует trusted adapter,
runner дополнительно сверяет allowlist. Schema не заменяет runtime policy.

Semgrep OSS 1.145.0 загружает закреплённый локальный набор из 323 правил для 21 языка и формата.
Состав и проверка [локальных правил Devard](../deployment/scanner-policies.md).
Набор включает правила ASOC, MIT-правила GitLab и проверки Go по Apache-2.0. Идентификатор,
название, нормализованная критичность и CWE берутся из утверждённого набора. Исходная
критичность сохраняется. Неизвестные правила, уровни и версии отклоняются.
Clean/findings определяются после валидного report и coverage, exit status отдельно.
Лимит report 20 MiB; paths должны находиться в manifest snapshot; end>=start.
Не выдумывать CVE, trace, git SHA. Версия проверена в Linux; license_reviewed закреплён в operator profile.
Правила/покрытие и real Juice Shop ограничения: [ADR 0005](../adr/0005-semgrep-js-ts.md).

Второй adapter: Gitleaks dir v8.30.1. Strict redacted report envelope перед
S3 storage, per-project HMAC, non-source evidence и capability-scoped key endpoint.
Включены 222 исходных правила MIT и 2 локальных правила Devard. Актуальный список разрешённых сканеров передаётся в lease request.
[ADR 0007](../adr/0007-gitleaks.md) описывает source/report privacy boundary.

Syft/Grype adapters: standard CycloneDX 1.7 validated offline, exact accepted
SBOM artifact binding, separately prepared immutable readonly database, 72h max
age. Raw standard BOM is annotated by trusted runtime diagnostic property.
Grype findings carry reported aliases/package identity/fixes, no invented source
lines or reachability. Full protocol/limitations: [ADR 0008](../adr/0008-sbom-sca.md).
