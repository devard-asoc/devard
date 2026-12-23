import {localeTag, msg} from './i18n';
import type { FindingEnrichment as Enrichment } from "../../../packages/contracts/client";

export function FindingSummary({ data }: { data: Enrichment }) {
  return (
    <div className="finding-summary">
      <span>
        <small>{msg("Приоритет триажа")}</small>
        <strong>
          {data.priority.severity_unknown
            ? msg("Требует оценки")
            : data.priority.score + "/100"}
        </strong>
      </span>
      <span>
        <small>{msg("Исполнитель")}</small>
        <strong>{data.assessment.assignee ?? msg("Не назначен")}</strong>
      </span>
      <span>
        <small>{msg("Команда")}</small>
        <strong>{data.assessment.effective_team || msg("Не назначена")}</strong>
      </span>
      <span>
        <small>{msg("Срок устранения")}</small>
        <strong className={data.assessment.overdue ? "error" : ""}>
          {data.assessment.due_at
            ? new Date(data.assessment.due_at).toLocaleString(localeTag)
            : msg("Не указан")}
          {data.assessment.overdue ? (" " + msg("· просрочен")) : ""}
        </strong>
      </span>
      <span>
        <small>{msg("Источники")}</small>
        <strong>{data.scanners.join(" · ")}</strong>
      </span>
    </div>
  );
}
