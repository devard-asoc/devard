import {labelTable, localeTag, msg} from './i18n';
import {useState} from 'react';
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import {ScanJournal} from './ScanJournal';
import {api} from './api';
import type {SonarSubmissions} from '../../../packages/contracts/client';

const labels: Record<string, string> = labelTable(() => ({
  queued: msg("В очереди"), running: msg("Анализ выполняется"),
  submitted: msg("Отчёт отправлен в SonarQube"), cancelled: msg("Отменено"),
  interrupted: msg("Прервано, исход отправки неизвестен"), expired: msg("Ожидание истекло"),
  rejected: msg("Привязка или права изменились"),
}));

export function SonarSubmissionPanel({runId, canReadLogs}: {runId:string; canReadLogs:boolean}) {
  const cache = useQueryClient();
  const [key,setKey] = useState(() => crypto.randomUUID());
  const path = '/scan-runs/' + runId + '/sonar/submissions';
  const queryKey = ['sonar-submissions',runId];
  const tasks = useQuery({queryKey, queryFn: () => api<SonarSubmissions>(path),
    refetchInterval: query => query.state.data?.results.some(t => ['queued','running'].includes(t.status)) ? 2000 : false});
  const refresh = () => cache.invalidateQueries({queryKey});
  const submit = useMutation({mutationFn: () => api(path, {}, 'POST', {'Idempotency-Key':key}),
    onSuccess: () => {setKey(crypto.randomUUID()); return refresh();}});
  const cancel = useMutation({mutationFn: (id:string) => api(path + '/' + id + '/cancel', {}), onSuccess: refresh});
  const active = tasks.data?.results.find(t => ['queued','running'].includes(t.status));
  if (!tasks.data?.available && !tasks.data?.results.length && !tasks.error) return null;
  return <div>
    <p>{msg("SonarScanner проверяет исходники поддерживаемых языков из этого снимка. В CI/CD результат Quality Gate привязывается к задаче SonarQube и точному SHA коммита.")}</p>
    {tasks.data?.can_start && tasks.data.available && !active &&
      <button disabled={submit.isPending} onClick={() => submit.mutate()}>{msg("Запустить SonarScanner")}</button>}
    {active && tasks.data?.can_start && <button disabled={cancel.isPending} onClick={() => cancel.mutate(active.id)}>{msg("Отменить SonarScanner")}</button>}
    {(tasks.error || submit.error || cancel.error) && <p role="alert" className="error">{(tasks.error || submit.error || cancel.error)?.message}</p>}
    {!!tasks.data?.results.length && <ul>{tasks.data.results.map(item => <li key={item.id}>
      {labels[item.status] ?? item.status} · {new Date(item.created_at).toLocaleString(localeTag)}
      {item.ce_task_id && <> {msg("· CE task")} <code>{item.ce_task_id}</code></>}
      {canReadLogs && <ScanJournal endpoint={path + '/' + item.id + '/journal'} active={['queued', 'running'].includes(item.status)} compact/>}
    </li>)}</ul>}
  </div>;
}
