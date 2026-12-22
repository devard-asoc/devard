import type { FindingEnrichment as Enrichment } from "../../../packages/contracts/client";

export function FindingSummary({ data }: { data: Enrichment }) {
  return (
    <div className="finding-summary">
      <span>
        <small>Приоритет триажа</small>
        <strong>
          {data.priority.severity_unknown
            ? "Требует оценки"
            : data.priority.score + "/100"}
        </strong>
      </span>
      <span>
        <small>Исполнитель</small>
        <strong>{data.assessment.assignee ?? "Не назначен"}</strong>
      </span>
      <span>
        <small>Команда</small>
        <strong>{data.assessment.effective_team || "Не назначена"}</strong>
      </span>
      <span>
        <small>Срок устранения</small>
        <strong className={data.assessment.overdue ? "error" : ""}>
          {data.assessment.due_at
            ? new Date(data.assessment.due_at).toLocaleString("ru-RU")
            : "Не указан"}
          {data.assessment.overdue ? " · просрочен" : ""}
        </strong>
      </span>
      <span>
        <small>Источники</small>
        <strong>{data.scanners.join(" · ")}</strong>
      </span>
    </div>
  );
}
