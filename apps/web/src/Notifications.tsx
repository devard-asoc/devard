import {localeTag, msg, severityLabel} from './i18n';
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api } from "./api";
import {Icon} from "./Icons";
import {useHeaderMenu} from "./useHeaderMenu";
type Notice = {
  id: string;
  finding_id: string;
  project: string;
  title: string;
  severity: string;
  due_at: string;
  escalation_days: number;
  created_at: string;
  read_at: string | null;
  current: boolean;
};
export function Notifications() {
  const cache = useQueryClient();
  const menu=useHeaderMenu();
  const query = useQuery({
    queryKey: ["notifications"],
    queryFn: () => api<{ unread: number; results: Notice[] }>("/notifications"),
    refetchInterval: 30000,
  });
  const reviews = useQuery({
    queryKey: ["environment-review-requests"],
    queryFn: () => api<{count:number;results:{id:string;project_id:string;project:string;name:string;origin:string;revision:number;created_by:string;state:string}[]}>("/environment-review-requests"),
    refetchInterval: 10000,
  });
  const read = useMutation({
    mutationFn: (id: string) => api("/notifications", { id }),
    onSuccess: () => cache.invalidateQueries({ queryKey: ["notifications"] }),
  });
  return (
    <details className="notifications" {...menu}>
      <summary aria-label={msg("Уведомления {0}", (query.data?.unread ?? 0) + (reviews.data?.count ?? 0))}><Icon name="bell" size={18}/><span className="header-control-label">{msg("Уведомления")}</span>{' '}<strong className="header-count">{(query.data?.unread ?? 0) + (reviews.data?.count ?? 0)}</strong></summary>
      <div className="notifications-list">
        <h2>{msg("Запросы на сканирование окружений ·")} {reviews.data?.count ?? 0}</h2>
        {reviews.error&&<p role="alert" className="error">{msg("Не удалось загрузить запросы согласования:")} {reviews.error.message}</p>}
        {reviews.data?.results.map(r=><article key={r.id}><small>{r.project} · {r.created_by} {msg("· ревизия")} {r.revision}</small><p><Link to={r.state==='awaiting_assignment'?`/projects/${r.project_id}/environments`:`/projects/${r.project_id}/environments?environment=${r.id}`}>{r.name}</Link></p><code>{r.origin}</code><p>{r.state==='awaiting_assignment'?msg("Ожидает назначения инфраструктуры и разрешения цели"):['verified','pending'].includes(r.state)?msg("Ожидает вашего решения"):msg("Ожидает проверки подключения; можно отклонить цель")}</p></article>)}
        <h2>{msg("Сроки и эскалации")}</h2>
        {query.error && (
          <p className="error" role="alert">
            {query.error.message}
          </p>
        )}
        {query.isPending ? (
          <p>{msg("Загрузка…")}</p>
        ) : !query.data?.results.length ? (
          <p>{msg("Уведомлений пока нет.")}</p>
        ) : (
          query.data.results.map((n) => (
            <article key={n.id}>
              <small>
                {n.project} · {severityLabel(n.severity)}
              </small>
              <p>
                <Link to={"/findings/" + n.finding_id}>{n.title}</Link>
              </p>
              <p>
                {n.escalation_days
                  ? (msg("Эскалация ·") + " ") + n.escalation_days + (" " + msg("дн. просрочки"))
                  : msg("Наступил срок устранения")}
                <br />
                {msg("Срок ·")} {new Date(n.due_at).toLocaleString(localeTag)}
                {!n.current && <small>{msg("Историческое уведомление")}</small>}
              </p>
              {!n.read_at && (
                <button
                  className="ghost"
                  disabled={read.isPending}
                  onClick={() => read.mutate(n.id)}
                >
                  {msg("Прочитано")}
                </button>
              )}
            </article>
          ))
        )}
        {read.error && (
          <p className="error" role="alert">
            {read.error.message}
          </p>
        )}
      </div>
    </details>
  );
}
