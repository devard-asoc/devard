import type {
  FindingEnrichment as Enrichment,
  FindingAssessment as Assessment,
  FindingRiskFields as RiskFields,
  FindingFlow as Flow,
} from "../../../packages/contracts/client";
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, coverageLabels, statuses } from "./api";
import { SourceCode } from "./SourceCode";
import { FindingKnowledge } from "./FindingKnowledge";
import { FindingPolicyEditor } from "./FindingPolicyEditor";
import type { Occurrence } from "../../../packages/contracts/client";

const fields: Record<string, string> = {
  assignee_id: "Исполнитель",
  team: "Команда",
  due_at: "Срок устранения",
  fix_merge_request: "MR с исправлением",
  environment: "Окружение",
  exposure: "Доступность",
  business_impact: "Важность сервиса",
  reachability: "Достижимость",
  confidence: "Уверенность",
};
const options: Record<string, Record<string, string>> = {
  environment: {
    unknown: "Не установлено",
    development: "Разработка",
    staging: "Staging",
    production: "Production",
  },
  exposure: {
    unknown: "Не установлено",
    internal: "Внутренняя",
    external: "Внешняя",
  },
  business_impact: {
    unknown: "Не установлено",
    standard: "Обычная",
    critical: "Критичная",
  },
  reachability: {
    unknown: "Не проверена",
    reachable: "Подтверждена",
    unreachable: "Недостижимость подтверждена",
  },
  confidence: {
    unknown: "Не оценена",
    low: "Низкая",
    medium: "Средняя",
    high: "Высокая",
  },
};
const originLabels: Record<string, string> = {
  first: "Первое наблюдение",
  first_and_latest: "Первое и последнее наблюдение",
  latest: "Последнее наблюдение",
  evidence: "Снимок из доказательств",
};
const timestamp = (value: string | null) =>
  value ? new Date(value).toLocaleString("ru-RU") : "Не указан";

function Assignment({
  id,
  data,
  suggested,
}: {
  id: string;
  data: Assessment;
  suggested: string | null;
}) {
  const cache = useQueryClient();
  const [form, setForm] = useState<RiskFields>({
    assignee_id: data.assignee_id,
    team: data.team,
    due_at: data.due_at,
    fix_merge_request: data.fix_merge_request,
    environment: data.environment,
    exposure: data.exposure,
    business_impact: data.business_impact,
    reachability: data.reachability,
    confidence: data.confidence,
  });
  const [reason, setReason] = useState("");
  const save = useMutation({
    mutationFn: () =>
      api("/findings/" + id + "/assessment", {
        ...form,
        expected_revision: data.revision,
        reason,
      }),
    onSuccess: async () => {
      await cache.invalidateQueries({ queryKey: ["finding-enrichment", id] });
    },
  });
  const localDate = (value: string | null) => {
    if (!value) return "";
    const d = new Date(value);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000)
      .toISOString()
      .slice(0, 16);
  };
  return (
    <section className="card enrichment-card">
      <h2>Ответственность, срок и оценка риска</h2>
      <p className="muted">
        Оценка хранится с автором и причиной. Версия {data.revision}.
      </p>
      {data.assignee && !data.assignee_has_access && (
        <p className="notice">
          Исполнитель больше не имеет доступа к проекту. Назначьте доступного
          участника.
        </p>
      )}
      {data.fix_merge_request && (
        <p>
          <a href={data.fix_merge_request} target="_blank" rel="noreferrer">
            Открыть MR с предлагаемым исправлением ↗
          </a>
          <br />
          <small>
            Ссылка указана участником проекта. Результат проверки исправления
            доступен в истории.
          </small>
        </p>
      )}
      {(data.can_assign || data.can_assess) && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <div className="admin-grid">
            <label>
              Исполнитель
              <select
                disabled={!data.can_assign}
                value={form.assignee_id ?? ""}
                onChange={(e) =>
                  setForm({
                    ...form,
                    assignee_id: e.target.value ? Number(e.target.value) : null,
                  })
                }
              >
                <option value="">Не назначен</option>
                {data.assignee_id &&
                  !data.candidates.some((u) => u.id === data.assignee_id) && (
                    <option value={data.assignee_id}>
                      {data.assignee} · доступ отозван
                    </option>
                  )}
                {data.candidates.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.username}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Команда
              <input
                disabled={!data.can_assign}
                maxLength={200}
                value={form.team}
                placeholder={data.effective_team}
                onChange={(e) => setForm({ ...form, team: e.target.value })}
              />
            </label>
            <label>
              Срок устранения
              <input
                type="datetime-local"
                disabled={!data.can_assign}
                value={localDate(form.due_at)}
                onChange={(e) =>
                  setForm({
                    ...form,
                    due_at: e.target.value
                      ? new Date(e.target.value).toISOString()
                      : null,
                  })
                }
              />
            </label>
            {Object.entries(options).map(([field, values]) => (
              <label key={field}>
                {fields[field]}
                <select
                  disabled={!data.can_assess}
                  value={form[field as keyof RiskFields] ?? "unknown"}
                  onChange={(e) =>
                    setForm({ ...form, [field]: e.target.value })
                  }
                >
                  {Object.entries(values).map(([value, label]) => (
                    <option key={value} value={value}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>
            ))}
          </div>
          <label>
            MR с исправлением
            <input
              type="url"
              maxLength={1000}
              placeholder="https://gitlab.example/team/project/-/merge_requests/42"
              disabled={!data.can_assign}
              value={form.fix_merge_request}
              onChange={(e) =>
                setForm({ ...form, fix_merge_request: e.target.value })
              }
            />
          </label>
          {suggested && data.can_assign && (
            <p>
              <button
                className="ghost"
                type="button"
                onClick={() => setForm({ ...form, due_at: suggested })}
              >
                Применить предложенный срок · {timestamp(suggested)}
              </button>
            </p>
          )}
          <label>
            Обоснование оценки и изменений
            <textarea
              required
              minLength={3}
              maxLength={2000}
              rows={3}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </label>
          <p className="muted">
            Укажите основания и ссылки на проверку. Секреты храните в менеджере
            секретов проекта.
          </p>
          {save.error && (
            <p className="error" role="alert">
              {save.error.message}
              <button
                type="button"
                className="ghost"
                onClick={() =>
                  void cache.invalidateQueries({
                    queryKey: ["finding-enrichment", id],
                  })
                }
              >
                Обновить оценку
              </button>
            </p>
          )}
          <button disabled={save.isPending || reason.trim().length < 3}>
            Сохранить ответственность и оценку
          </button>
        </form>
      )}
      <details>
        <summary>История ответственности и оценки</summary>
        {!data.history.length ? (
          <p>Изменений пока нет.</p>
        ) : (
          data.history.map((change) => (
            <article className="assessment-change" key={change.revision}>
              <strong>
                {change.actor} · {timestamp(change.created_at)} · версия{" "}
                {change.revision}
              </strong>
              <p>{change.reason}</p>
              <ul>
                {Object.keys(fields)
                  .filter(
                    (field) =>
                      change.previous[field as keyof RiskFields] !==
                      change.current[field as keyof RiskFields],
                  )
                  .map((field) => (
                    <li key={field}>
                      {fields[field]} —{" "}
                      {String(
                        change.previous[field as keyof RiskFields] ?? "—",
                      )}{" "}
                      →{" "}
                      {String(change.current[field as keyof RiskFields] ?? "—")}
                    </li>
                  ))}
              </ul>
            </article>
          ))
        )}
      </details>
    </section>
  );
}

function Dataflows({
  id,
  flows,
  sourceAccess,
}: {
  id: string;
  flows: Flow[];
  sourceAccess: boolean;
}) {
  const [selected, setSelected] = useState<{
    snapshot: string;
    path: string;
    line: number;
    scanner: string;
  } | null>(null);
  const source = useQuery({
    queryKey: ["finding-flow-source", id, selected],
    enabled: !!selected,
    queryFn: () =>
      api<{ source_context: NonNullable<Occurrence["source_context"]> }>(
        "/findings/" +
          id +
          "/source?" +
          new URLSearchParams({
            snapshot_id: selected!.snapshot,
            path: selected!.path,
            line: String(selected!.line),
          }),
      ),
  });
  return (
    <section className="card enrichment-card">
      <h2>Поток данных</h2>
      {!sourceAccess ? (
        <p>Для просмотра трассы требуется право source:read.</p>
      ) : !flows.length ? (
        <p className="muted">
          Сканер не предоставил трассу от источника данных до опасной операции.
          Локация срабатывания доступна во вкладке кода.
        </p>
      ) : (
        flows.map((flow, i) => (
          <div key={i}>
            <p>{flow.scanner} · трасса из отчёта сканера</p>
            <ol className="flow-steps">
              {flow.steps.map((step, index) => (
                <li key={index}>
                  <span>
                    {step.role === "source"
                      ? "Источник"
                      : step.role === "sink"
                        ? "Опасная операция"
                        : "Передача данных"}
                  </span>
                  <button
                    className="ghost"
                    onClick={() =>
                      setSelected({
                        snapshot: flow.snapshot_id,
                        path: step.path,
                        line: step.line,
                        scanner: flow.scanner,
                      })
                    }
                  >
                    {step.path}:{step.line}
                  </button>
                </li>
              ))}
            </ol>
          </div>
        ))
      )}
      {source.isFetching && <p>Загрузка контекста шага…</p>}
      {source.error && (
        <p className="error" role="alert">
          {source.error.message}
        </p>
      )}
      {selected && source.data && (
        <SourceCode
          findingId={id}
          path={selected.path}
          occurrence={{
            id: "flow",
            snapshot_id: selected.snapshot,
            location: { start_line: selected.line, end_line: selected.line },
            provenance: { scanner: selected.scanner },
            source_context: source.data.source_context,
          }}
        />
      )}
    </section>
  );
}

export function FindingEnrichment({
  id,
  view,
  data,
}: {
  id: string;
  view: "overview" | "risk" | "coverage";
  data: Enrichment;
}) {
  if (view === "risk")
    return (
      <>
        <section className="card enrichment-card">
          <h2>Основания приоритета · {data.priority.score}/100</h2>
          <p className="muted">
            Приоритет вычислен по действующей политике{" "}
            {data.triage_policy.scope}, версия {data.triage_policy.revision}.
            Баллы факторов приведены ниже. Максимум 100.
          </p>
          {data.priority.severity_unknown && (
            <p className="notice">
              Критичность неизвестна. Нужна оценка аналитика.
            </p>
          )}
          <ul>
            {data.priority.factors.map((f) => (
              <li key={f.name}>
                {f.name} · +{f.points} ·{" "}
                {f.source === "scanner" ? "оценка сканера" : "оценка аналитика"}
              </li>
            ))}
          </ul>
          {!!data.priority.unknown.length && (
            <p>
              Требует проверки —{" "}
              {data.priority.unknown.map((field) => fields[field]).join(", ")}.
            </p>
          )}
          {!data.priority.active && (
            <p className="notice">
              Находка устранена или отмечена как False Positive. Текущий
              приоритет равен нулю.
            </p>
          )}
          <p>
            Первое наблюдение · {timestamp(data.first_seen)}
            <br />
            Последнее наблюдение · {timestamp(data.last_seen)}
          </p>
          {data.suggested_sla_days && (
            <p className="muted">
              Предложение для срока — {data.suggested_sla_days} дн. от первого
              обнаружения. Срок вступает в действие после сохранения
              ответственным участником.
            </p>
          )}
        </section>
        <FindingPolicyEditor projectId={data.project_id} />
        <Assignment
          key={data.assessment.revision}
          id={id}
          data={data.assessment}
          suggested={data.suggested_due_at}
        />
      </>
    );
  if (view === "coverage")
    return (
      <>
        <section className="card enrichment-card">
          <h2>Покрытие и пропуски</h2>
          {!data.coverage.length && (
            <p>
              Для этой находки отсутствует запись общего статического запуска.
              Источник результата указан в доказательствах.
            </p>
          )}
          {data.coverage.map((run) => (
            <div key={run.run_id}>
              <h3>
                <Link to={run.run_url}>
                  {run.kind === "manual"
                    ? "Личный CodeQL"
                    : run.kind === "dynamic"
                      ? "DAST"
                      : "Запуск"}{" "}
                  {run.run_id.slice(0, 8)}
                </Link>{" "}
                · {coverageLabels[run.coverage] ?? run.coverage}
              </h3>
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th>Сканер</th>
                      <th>Состояние</th>
                      <th>Покрытие</th>
                      <th>Языки и ограничения</th>
                    </tr>
                  </thead>
                  <tbody>
                    {run.jobs.map((job) => (
                      <tr key={job.scanner}>
                        <td>
                          {job.scanner}
                          {job.rule_count != null && (
                            <small>{job.rule_count} правил</small>
                          )}
                        </td>
                        <td>{statuses[job.status] ?? job.status}</td>
                        <td>{coverageLabels[job.coverage] ?? job.coverage}</td>
                        <td>
                          {job.languages.join(", ") || "В профиле не указаны"}
                          {job.uncovered_languages.length > 0 && (
                            <p>
                              Пропущены · {job.uncovered_languages.join(", ")}
                            </p>
                          )}
                          {job.diagnostic && <p>{job.diagnostic}</p>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {run.excluded_paths.length > 0 && (
                <p>
                  Исключения · <code>{run.excluded_paths.join(", ")}</code>
                </p>
              )}
              {run.not_applicable.length > 0 && (
                <p>Неприменимы к снимку · {run.not_applicable.join(", ")}</p>
              )}
              {run.not_configured.length > 0 && (
                <p>
                  Не настроены для запуска · {run.not_configured.join(", ")}
                </p>
              )}
            </div>
          ))}
        </section>
        <section className="card enrichment-card">
          <h2>Репозиторий и коммит</h2>
          {!data.origins.length && <p>Привязка к репозиторию отсутствует.</p>}
          {data.origins.map((origin) => (
            <p key={origin.snapshot_id}>
              <strong>
                {originLabels[origin.observed_as] ?? "Снимок из доказательств"}
              </strong>
              <br />
              {origin.kind === "gitlab" ? (
                <>
                  {origin.repository} · {origin.ref}
                  <br />
                  <code>{origin.commit_sha}</code>
                </>
              ) : (
                <>
                  ZIP-снимок <code>{origin.snapshot_id}</code>
                </>
              )}
            </p>
          ))}
          <p className="muted">
            Показаны коммиты, на которых наблюдалась находка. Момент внесения
            дефекта требует отдельной проверки истории.
          </p>
        </section>
      </>
    );
  return (
    <>
      <FindingKnowledge knowledge={data.knowledge ?? { entries: [], references: [] }} />
      <Dataflows
        id={id}
        flows={data.dataflows}
        sourceAccess={data.source_access}
      />
      {data.dependencies.map((dep, i) => (
        <section key={i} className="card enrichment-card">
          <h2>
            {dep.package_name} · {dep.package_version}
          </h2>
          <p className="muted">
            Из отчёта {dep.scanner} · {dep.ecosystem} · {dep.vulnerability_id}
          </p>
          {dep.summary && <p>{dep.summary}</p>}
          <dl>
            <dt>Тип зависимости</dt>
            <dd>
              {dep.kind === "direct"
                ? "Прямая"
                : dep.kind === "transitive"
                  ? "Транзитивная"
                  : "Не установлен"}
            </dd>
            <dt>Группа зависимости</dt>
            <dd>
              {dep.dev_dependency == null
                ? "Не установлена"
                : dep.dev_dependency
                  ? "Development"
                  : "Runtime"}
            </dd>
            <dt>Манифест</dt>
            <dd>
              <code>{dep.manifest ?? "Не установлен из доказательств"}</code>
            </dd>
            <dt>Цепочка подключения</dt>
            <dd>
              {dep.chain.length
                ? dep.chain.join(" → ")
                : "Отсутствует в отчёте и доступных lock-файлах"}
            </dd>
            <dt>Исправленные версии</dt>
            <dd>
              {dep.fixed_versions.join(", ") ||
                "Не указаны в сохранённом отчёте"}
            </dd>
            <dt>Объём обновления</dt>
            <dd>
              {dep.upgrade_scope === "same_major_available"
                ? "Есть исправленная версия в той же основной ветке"
                : dep.upgrade_scope === "major_change"
                  ? "Указанные версии меняют основную ветку"
                  : "Требует проверки версий и совместимости"}
            </dd>
            <dt>Связанные идентификаторы</dt>
            <dd>{dep.aliases?.join(", ") || "Не указаны"}</dd>
          </dl>
          {dep.cvss?.map((score, j) => (
            <p key={j}>
              CVSS {score.version} · {score.base_score ?? "балл не указан"} ·{" "}
              <code>{score.vector}</code>
            </p>
          ))}
          {dep.description && (
            <details>
              <summary>Описание из отчёта сканера</summary>
              <p className="advisory-description">{dep.description}</p>
            </details>
          )}
        </section>
      ))}
      <section className="card enrichment-card">
        <h2>Доказательства сканеров</h2>
        <p className="muted">
          Последние доступные доказательства по каждому сканеру. История
          наблюдений сохранена во вкладке кода.
        </p>
        <div className="table">
          <table>
            <thead>
              <tr>
                <th>Источник</th>
                <th>Правило</th>
                <th>Критичность</th>
                <th>Наблюдение</th>
              </tr>
            </thead>
            <tbody>
              {data.evidence.map((item) => (
                <tr key={item.observation_id}>
                  <td>
                    {item.scanner} {item.version}
                    <small>
                      {item.confidence && item.confidence !== "unknown"
                        ? "Уверенность сканера · " + item.confidence
                        : "Уверенность сканера не указана"}
                    </small>
                  </td>
                  <td>
                    <code>{item.rule}</code>
                  </td>
                  <td>
                    <span className={"badge " + item.severity}>
                      {item.severity.toUpperCase()}
                    </span>
                  </td>
                  <td>
                    {timestamp(item.observed_at)}
                    {item.run_url && (
                      <p>
                        <Link to={item.run_url}>Запуск</Link>
                      </p>
                    )}
                    {item.database_built_at && (
                      <small>База · {timestamp(item.database_built_at)}</small>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data.related_evidence.map((item) => (
          <article className="related-evidence" key={item.finding_id}>
            <Link to={"/findings/" + item.finding_id}>{item.title}</Link>
            <p>
              {item.kind === "confirmed"
                ? "Связь подтверждена аналитиком"
                : "Гипотеза связи"}{" "}
              · {item.scanners.join(" · ")}
            </p>
            <p>{item.reason}</p>
          </article>
        ))}
        <p className="muted">
          Связи между результатами и их история доступны во вкладке «История и
          связи».
        </p>
      </section>
    </>
  );
}
