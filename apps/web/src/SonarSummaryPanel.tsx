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
  return <section className="card"><h2>SonarQube · Quality Gate</h2>
    <p className="muted">В CI/CD проектный Security Gate учитывает результат SonarQube для этой сборки.</p>
    <button className="secondary" disabled={query.isFetching} onClick={() => void query.refetch()}>
      {query.isFetching ? 'Проверяем…' : 'Проверить анализ по SHA'}
    </button>
    {query.error ? <p role="alert" className="error">{query.error.message}</p> : result &&
      <div role="status">
        {result.state === 'found' ? <><p><strong>{result.status}</strong> · {result.project_key} · {new Date(result.analyzed_at!).toLocaleString('ru-RU')}</p>
          <p><code>{result.commit_sha}</code></p><small>Анализ {result.analysis_id}</small></>
          : <p>{result.state === 'pending' ? 'CI ожидает результат SonarQube.' : result.state === 'error' ? 'CI не получил подтверждённый результат: ' + result.reason : result.state === 'unconfigured' ? 'Оператору нужно привязать проект SonarQube.' : result.state === 'outside_binding' ? 'Источник или ветка вне настроенной привязки SonarQube.' : 'Среди последних 100 анализов основной ветки SonarQube нет записи с этим SHA.'}</p>}
      </div>}
    <SonarSubmissionPanel runId={runId} canReadLogs={canReadLogs}/>
  </section>;
}
