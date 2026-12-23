import {labelTable, msg} from './i18n';
import {FindingIntroduction} from './FindingIntroduction';
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";
import type { FindingLineHistory as History } from "../../../packages/contracts/client";
const reasons: Record<string, string> = labelTable(() => ({
  snapshot_has_no_git_history: msg("У этого снимка нет привязки к Git."),
  repository_binding_changed: msg("Подключение репозитория изменилось."),
  ref_not_allowed: msg("Текущая политика подключения не разрешает этот ref."),
  source_line_unavailable: msg("Строка недоступна."),
  blame_does_not_match_snapshot:
    msg("Ответ GitLab не совпал с исходником в снимке."),
  git_history_unavailable: msg("История GitLab сейчас недоступна."),
}));
export function FindingLineHistory({
  id,
  snapshot,
  path,
  line,
}: {
  id: string;
  snapshot: string;
  path: string;
  line: number;
}) {
  const [enabled, setEnabled] = useState(false);
  const query = useQuery({
    queryKey: ["finding-line-history", id, snapshot, path, line],
    enabled,
    staleTime: 60000,
    queryFn: () =>
      api<History>(
        "/findings/" +
          id +
          "/line-history?" +
          new URLSearchParams({
            snapshot_id: snapshot,
            path,
            line: String(line),
          }),
      ),
  });
  return (
    <div className="source-history">
      <FindingIntroduction id={id} snapshot={snapshot} path={path} line={line}/>
      <button
        className="ghost"
        onClick={() => (enabled ? void query.refetch() : setEnabled(true))}
        disabled={query.isFetching}
      >
        {msg("Проверить историю строки в Git")}
      </button>
      {enabled && query.isFetching && <p>{msg("Проверка истории на точном SHA…")}</p>}
      {query.error && (
        <p role="alert" className="error">
          {query.error.message}
        </p>
      )}
      {query.data && (
        <>
          <p>
            {query.data.status === "observed"
              ? msg("Последнее изменение строки по истории GitLab")
              : (reasons[query.data.reason ?? ""] ??
                msg("Подтверждённая история недоступна."))}
          </p>
          {query.data.commits.map((commit) => (
            <p key={commit.sha}>
              <a href={commit.url} target="_blank" rel="noreferrer">
                <code>{commit.sha}</code> ↗
              </a>{" "}
              · {commit.authored_at}
            </p>
          ))}
          <small>
            {msg("Изменение строки и первое наблюдение сканером не доказывают момент внесения дефекта. Для подтверждения нужны проверки соответствующих ревизий.")}
          </small>
        </>
      )}
    </div>
  );
}
