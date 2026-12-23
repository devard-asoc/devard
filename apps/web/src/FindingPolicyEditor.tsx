import {labelTable, localeTag, msg} from './i18n';
import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./api";
export type PolicyData = {
  severity: Record<string, number>;
  weights: Record<string, number>;
  sla_days: Record<string, number | null>;
  notifications: boolean;
  escalation_days: number[];
};
type Policy = {
  revision: number;
  data: PolicyData;
  can_edit: boolean;
  effective_scope?: string;
  history: {
    revision: number;
    actor: string;
    reason: string;
    created_at: string;
  }[];
};
const labels: Record<string, string> = labelTable(() => ({
  critical: msg("Critical"),
  high: msg("High"),
  medium: msg("Medium"),
  low: msg("Low"),
  info: msg("Info"),
  unknown: msg("Unknown"),
  production: "Production",
  external: msg("Внешняя доступность"),
  critical_service: msg("Критичный сервис"),
  reachable: msg("Достижимость подтверждена"),
  secret: msg("Потенциальный секрет"),
}));
export function FindingPolicyEditor({
  projectId,
  organizationId,
}: {
  projectId?: string;
  organizationId?: string;
}) {
  const endpoint = projectId
    ? `/projects/${projectId}/triage-policy`
    : `/organizations/${organizationId}/triage-policy`;
  const query = useQuery({
    queryKey: ["triage-policy", endpoint],
    queryFn: () => api<Policy>(endpoint),
  });
  return (
    <details className="card enrichment-card">
      <summary>
        {projectId
          ? msg("Политика приоритета и SLA проекта")
          : msg("Политика приоритета и SLA организации")}
      </summary>
      {query.error && (
        <p className="error" role="alert">
          {query.error.message}
        </p>
      )}
      {query.isPending ? (
        <p>{msg("Загрузка политики…")}</p>
      ) : (
        query.data && (
          <PolicyForm
            key={endpoint + ":" + query.data.revision}
            endpoint={endpoint}
            policy={query.data}
          />
        )
      )}
    </details>
  );
}
function PolicyForm({
  endpoint,
  policy,
}: {
  endpoint: string;
  policy: Policy;
}) {
  const cache = useQueryClient();
  const [data, setData] = useState<PolicyData>(policy.data);
  const [days, setDays] = useState(policy.data.escalation_days.join(", "));
  const [reason, setReason] = useState("");
  const save = useMutation({
    mutationFn: () =>
      api(endpoint, {
        data: {
          ...data,
          escalation_days: days.trim()
            ? days.split(",").map((v) => Number(v.trim()))
            : [],
        },
        expected_revision: policy.revision,
        reason,
      }),
    onSuccess: () =>
      Promise.all([
        cache.invalidateQueries({ queryKey: ["triage-policy"] }),
        cache.invalidateQueries({ queryKey: ["finding-enrichment"] }),
      ]),
  });
  return (
    <>
      <p className="muted">
        {msg("Версия")} {policy.revision}.{" "}
        {policy.effective_scope === "organization"
          ? msg("Действует политика организации. Сохранение создаст переопределение проекта.")
          : policy.effective_scope === "default"
            ? msg("Используются начальные значения.")
            : msg("Переопределение проекта имеет приоритет над политикой организации.")}
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        {(["severity", "weights", "sla_days"] as const).map((section) => (
          <fieldset key={section} disabled={!policy.can_edit || save.isPending}>
            <legend>
              {section === "severity"
                ? msg("Баллы критичности")
                : section === "weights"
                  ? msg("Дополнительные факторы приоритета")
                  : msg("Предлагаемый срок устранения, дней")}
            </legend>
            <div className="admin-grid">
              {Object.entries(data[section]).map(([key, value]) => (
                <label key={key}>
                  {labels[key] ?? key}
                  <input
                    type="number"
                    min={section === "sla_days" ? 1 : 0}
                    max={section === "sla_days" ? 3650 : 100}
                    value={value ?? ""}
                    placeholder={
                      section === "sla_days" ? msg("Без предложенного срока") : ""
                    }
                    required={section !== "sla_days"}
                    onChange={(e) =>
                      setData({
                        ...data,
                        [section]: {
                          ...data[section],
                          [key]:
                            e.target.value === ""
                              ? null
                              : Number(e.target.value),
                        },
                      })
                    }
                  />
                </label>
              ))}
            </div>
          </fieldset>
        ))}
        <label>
          <input
            type="checkbox"
            checked={data.notifications}
            disabled={!policy.can_edit}
            onChange={(e) =>
              setData({ ...data, notifications: e.target.checked })
            }
          />{" "}
          {msg("Уведомлять о просрочке внутри ASOC")}
        </label>
        <label>
          {msg("Дни эскалации после срока, через запятую")}
          <input
            disabled={!policy.can_edit}
            value={days}
            onChange={(e) => setDays(e.target.value)}
            placeholder="1, 3, 7"
          />
        </label>
        <p className="muted">
          {msg("При наступлении срока уведомление получает исполнитель. Эскалации получают аналитики и участники, управляющие проектом. Сохранённые сроки находок действуют до изменения ответственным участником.")}
        </p>
        {policy.can_edit && (
          <>
            <label>
              {msg("Обоснование изменения политики")}
              <textarea
                required
                minLength={3}
                maxLength={2000}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                rows={2}
              />
            </label>
            {save.error && (
              <p className="error" role="alert">
                {save.error.message}
                <button
                  type="button"
                  className="ghost"
                  onClick={() =>
                    void cache.invalidateQueries({
                      queryKey: ["triage-policy", endpoint],
                    })
                  }
                >
                  {msg("Обновить политику")}
                </button>
              </p>
            )}
            <button disabled={save.isPending || reason.trim().length < 3}>
              {msg("Сохранить политику")}
            </button>
          </>
        )}
      </form>
      <details>
        <summary>{msg("История политики")}</summary>
        {policy.history.length ? (
          policy.history.map((h) => (
            <p key={h.revision}>
              {h.actor} · {new Date(h.created_at).toLocaleString(localeTag)} {msg("· версия")} {h.revision}
              <br />
              {h.reason}
            </p>
          ))
        ) : (
          <p>{msg("Изменений пока нет.")}</p>
        )}
      </details>
    </>
  );
}
