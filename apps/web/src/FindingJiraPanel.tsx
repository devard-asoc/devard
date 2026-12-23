import {localeTag, msg} from './i18n';
import {useState} from 'react';
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import {api} from './api';

import type {JiraIssueLink} from '../../../packages/contracts/client';

export function FindingJiraPanel({findingId}: {findingId: string}) {
  const cache = useQueryClient();
  const [key, setKey] = useState('');
  const endpoint = '/findings/' + findingId + '/jira';
  const queryKey = ['finding-jira', findingId];
  const {data, error} = useQuery({queryKey, queryFn: () => api<JiraIssueLink>(endpoint)});
  const update = useMutation({
    mutationFn: (issue: string) => api(endpoint, {key: issue}),
    onSuccess: () => cache.invalidateQueries({queryKey}),
  });
  if (!error && !data?.issue && !data?.configured) return null;
  return <section className="card">
    <h2>{msg("Задача в Jira")}</h2>
    {(error || update.error) && <p role="alert" className="error">{(error || update.error)?.message}</p>}
    {data?.issue && <>
      <p>{data.issue.url ? <a href={data.issue.url} target="_blank" rel="noreferrer">{data.issue.key}</a> : data.issue.key} · {data.issue.status}</p>
      <p className="muted">{msg("Последняя сверка")} {new Date(data.issue.synced_at).toLocaleString(localeTag)}</p>
      {data.can_manage && <button disabled={update.isPending} onClick={() => update.mutate(data.issue!.key)}>{msg("Сверить статус в Jira")}</button>}
    </>}
    {data?.can_manage && !data.issue && <>
      {data.create_url && <p><a href={data.create_url} target="_blank" rel="noreferrer">{msg("Открыть форму создания задачи в Jira ↗")}</a></p>}
      <p className="muted">{msg("В форму передаётся ID находки. Выберите видимость задачи в Jira, сохраните её и укажите ключ здесь.")}</p>
      <form onSubmit={e => {e.preventDefault(); update.mutate(key.trim());}}>
        <label>{msg("Ключ задачи")}<input required value={key} placeholder={data.project_key + '-123'} maxLength={64} onChange={e => setKey(e.target.value.toUpperCase())}/></label>
        <button disabled={update.isPending || !key.trim()}>{msg("Проверить и привязать")}</button>
      </form>
    </>}
    {data?.configured && !data.can_manage && !data.issue && <p>{msg("Для привязки требуется право триажа.")}</p>}
  </section>;
}
