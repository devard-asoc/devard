import {localeTag, msg} from './i18n';
import {useQuery} from '@tanstack/react-query';
import type {SonarSummary} from '../../../packages/contracts/client';
import {SonarSubmissionPanel} from './SonarSubmissionPanel';
import {api} from './api';

export function SonarSummaryPanel({runId, canReadLogs = false}: {runId: string; canReadLogs?: boolean}) {
  const query = useQuery({
    queryKey: ['sonar-quality', runId],
    queryFn: () => api<SonarSummary>('/scan-runs/' + runId + '/sonar'),
    retry: false, refetchInterval: q => q.state.data?.state === "pending" ? 5000 : false,
  });
  const result = query.data;
  return <section className="card"><h2>{msg("SonarQube · Quality Gate")}</h2>
    <p className="muted">{msg("В CI/CD проектный Security Gate учитывает результат SonarQube для этой сборки.")}</p>
    <button className="secondary" disabled={query.isFetching} onClick={() => void query.refetch()}>
      {query.isFetching ? msg("Проверяем…") : msg("Проверить анализ по SHA")}
    </button>
    {query.error ? <p role="alert" className="error">{query.error.message}</p> : result &&
      <div role="status">
        {result.state === 'found' ? <><p><strong>{result.status}</strong> · {result.project_key} · {new Date(result.analyzed_at!).toLocaleString(localeTag)}</p>
          <p><code>{result.commit_sha}</code></p><small>{msg("Анализ")} {result.analysis_id}</small></>
          : <p>{result.state === 'pending' ? msg("CI ожидает результат SonarQube.") : result.state === 'error' ? (msg("CI не получил подтверждённый результат:") + " ") + result.reason : result.state === 'unconfigured' ? msg("Оператору нужно привязать проект SonarQube.") : result.state === 'outside_binding' ? msg("Источник или ветка вне настроенной привязки SonarQube.") : msg("Среди последних 100 анализов основной ветки SonarQube нет записи с этим SHA.")}</p>}
      </div>}
    <SonarSubmissionPanel runId={runId} canReadLogs={canReadLogs}/>
  </section>;
}
