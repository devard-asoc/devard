import {msg} from './i18n';
import {useEffect, useState} from 'react';
import {useInfiniteQuery, useMutation, useQueryClient} from '@tanstack/react-query';
import type {RepositoryBranches, RepositoryCommits, RepositoryConnection, SourceImport} from '../../../packages/contracts/client';
import {api, ApiError} from './api';
import {BranchMenu, BranchNotice, branchOptions, loadBranchBatch, selectedBranch} from './GitLabBranches';
import {Icon} from './Icons';

export function GitLabImportForm({projectId, connection, blocked = false}: {
  projectId: string;
  connection: RepositoryConnection;
  blocked?: boolean;
}) {
  const cache = useQueryClient();
  const [template, setTemplate] = useState('branch');
  const [selected, setSelected] = useState<string | null>(null);
  const [reviewIID, setReviewIID] = useState('');
  const [expected, setExpected] = useState('');
  const [key, setKey] = useState(() => crypto.randomUUID());
  const pinned = template === 'pinned';
  const historical = template === 'commit';
  const branchMode = template === 'branch' || pinned || historical;
  const branches = useInfiniteQuery({
    queryKey: ['repository-branches', projectId, connection.id, connection.revision, connection.verified_at],
    queryFn: ({pageParam, signal}) => loadBranchBatch(pageParam, page => api<RepositoryBranches>(
      `/projects/${projectId}/repository/branches?revision=${connection.revision}&page=${page}`
    ), signal),
    initialPageParam: 1,
    getNextPageParam: page => page.next_page,
    enabled: branchMode,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
  });
  const options = branchOptions(branches.isError ? undefined : branches.data?.pages);
  const ref = selectedBranch(options, selected);
  // Pin the displayed choice. A refreshed default must never replace the user's branch.
  useEffect(() => {
    if (branchMode && selected === null && options.preferred) setSelected(options.preferred);
  }, [branchMode, selected, options.preferred]);
  useEffect(() => {
    if (options.noCommits) {
      setTemplate('branch');
      setSelected(null);
      setReviewIID('');
      setExpected('');
    }
  }, [options.noCommits]);

  const branchReady = !!ref && !branches.isFetching && !branches.isError;
  const history = useInfiniteQuery({
    queryKey: ['repository-commits', projectId, connection.id, connection.revision, connection.verified_at, ref],
    initialPageParam: {page: 1, head: ''},
    queryFn: ({pageParam}) => {
      const search = new URLSearchParams({ref, page: String(pageParam.page), revision: String(connection.revision)});
      if (pageParam.head) search.set('head_sha', pageParam.head);
      return api<RepositoryCommits>(`/projects/${projectId}/repository/commits?${search}`);
    },
    getNextPageParam: page => page.next_page ? {page: page.next_page, head: page.head_sha} : undefined,
    enabled: historical && branchReady,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
  });
  const commits = historical && branchReady && !history.isError
    ? history.data?.pages.flatMap(page => page.commits) ?? [] : [];
  const commit = commits.find(row => row.sha === expected);
  const historyReady = !!commit && !history.isFetching && !history.isError;
  const ready = !blocked && (!branchMode || (branchReady && (!historical || historyReady)));
  const start = useMutation({
    mutationFn: () => api<SourceImport>(`/projects/${projectId}/source-imports`, {
      connection_revision: connection.revision,
      ...(branchMode ? {ref} : {mr_iid: Number(reviewIID), mr_ref: template}),
      ...(historical ? {historical: true} : {}),
      ...(expected ? {expected_sha: expected} : {}),
    }, undefined, {'Idempotency-Key': key}),
    onSuccess: () => {
      setKey(crypto.randomUUID());
      void cache.invalidateQueries({queryKey: ['source-imports', projectId]});
    },
    onError: error => {
      if (error instanceof ApiError && (error.code === 'repository_empty' || error.code === 'ref_not_found')) {
        setExpected('');
        void branches.refetch();
      }
    },
  });
  function changed() {
    start.reset();
    setKey(crypto.randomUUID());
  }

  if (branchMode && branches.isPending) {
    return <p role="status" className="muted">{msg("Проверяем список веток в GitLab…")}</p>;
  }
  if (branchMode && options.noCommits) {
    return <div className="gitlab-empty" aria-busy={branches.isFetching}>
      <span className="gitlab-empty-icon"><Icon name="folder" size={22}/></span>
      <div>
        <h3>{msg("Репозиторий подключён, но пока пуст")}</h3>
        <p className="muted" role="status">{msg("В GitLab ещё нет коммитов. После первого коммита обновите список веток. Подключать проект заново не нужно.")}</p>
        <div className="gitlab-empty-actions">
          <button type="button" className="secondary" disabled={branches.isFetching}
            onClick={() => {changed(); void branches.refetch();}}>
            {branches.isFetching ? msg("Обновляем ветки…") : msg("Обновить ветки")}
          </button>
          <a href={connection.web_url} target="_blank" rel="noreferrer">{msg("Открыть в GitLab ↗")}</a>
        </div>
      </div>
    </div>;
  }

  return <form onSubmit={e => e.preventDefault()}>
    <div className="admin-grid gitlab-import-grid">
      <label>{msg("Шаблон GitLab")}
        <select aria-label={msg("Шаблон GitLab")} disabled={start.isPending} value={template}
          onChange={e => {
            setTemplate(e.target.value);
            setReviewIID('');
            setExpected('');
            changed();
          }}>
          <option value="branch">{msg("Ветка · последний коммит")}</option>
          <option value="commit">{msg("Ветка · выбрать коммит")}</option>
          <option value="pinned">{msg("Ветка · проверка SHA")}</option>
          <option value="head">{msg("Merge request · исходный коммит")}</option>
          <option value="merge">{msg("Merge request · результат слияния")}</option>
          <option value="train">{msg("Merge train · ref train")}</option>
        </select>
      </label>
      {branchMode
        ? <BranchMenu options={options} value={ref} busy={branches.isFetching} disabled={start.isPending}
            refresh={() => {
              if (historical) {setExpected(''); changed();}
              void branches.refetch();
            }}
            change={name => {setSelected(name); setExpected(''); changed();}}/>
        : <label>{msg("Номер MR в целевом проекте")}
            <input type="number" min={1} max={2147483647} required value={reviewIID}
              disabled={start.isPending} onChange={e => {setReviewIID(e.target.value); changed();}}/>
          </label>}
      {branchMode && !ref ? null : historical
        ? <label>{msg("Коммит")}
            <select aria-label={msg("Коммит")} required value={commit?.sha ?? ''} aria-busy={history.isFetching}
              disabled={start.isPending || !branchReady || history.isFetching || history.isError || !commits.length}
              onChange={e => {setExpected(e.target.value); changed();}}>
              <option disabled value="">{!ref ? msg("Сначала выберите ветку") : history.isFetching ? msg("Загружаем коммиты…") : msg("Выберите коммит")}</option>
              {commits.map(row => <option key={row.sha} value={row.sha}>
                {row.sha.slice(0, 8)} · {row.title || msg("Без названия")}{row.committed_at ? ' · ' + row.committed_at.slice(0, 10) : ''}
              </option>)}
            </select>
          </label>
        : <label>{pinned ? msg("Ожидаемый SHA вершины ветки") : branchMode ? msg("Ожидаемый SHA (необязательно)") : msg("Точный SHA выбранного ref")}
            <input required={pinned || !branchMode} value={expected} disabled={start.isPending}
              onChange={e => {setExpected(e.target.value); changed();}}
              pattern="[a-f0-9]{40}" maxLength={40} placeholder={msg("Защита от изменения HEAD ветки")}/>
          </label>}
    </div>
    {branchMode && <BranchNotice options={options} busy={branches.isFetching} error={branches.error}
      loadMore={() => void branches.fetchNextPage()} selected={selected} allowedRefs={connection.allowed_refs}/>}
    {historical && branchReady && <>
      {history.error && <p role="alert" className="error">{msg("Не удалось загрузить историю.")} {history.error.message}</p>}
      {history.isSuccess && !commits.length && <p className="notice" role="status">{msg("В этой ветке нет доступных коммитов.")}</p>}
      {commit && <p className="gitlab-refs-summary"><code>{commit.sha}</code> · {commit.title}</p>}
      <div className="gitlab-commit-controls">
        {history.hasNextPage && !history.error &&
          <button type="button" className="ghost" disabled={start.isPending || history.isFetching}
            onClick={() => void history.fetchNextPage()}>{msg("Загрузить ещё коммиты")}</button>}
        <button type="button" className="ghost" disabled={start.isPending || history.isFetching}
          onClick={() => {setExpected(''); changed(); void history.refetch();}}>
          {history.isFetching ? msg("Загружаем коммиты…") : msg("Обновить коммиты")}
        </button>
      </div>
    </>}
    <p className="muted">{historical
      ? msg("Предварительная проверка выбранного коммита из истории ветки. Результат не подтверждает текущую версию для слияния.")
      : pinned
      ? msg("Укажите полный SHA последнего коммита. При несовпадении Devard остановит импорт.")
      : branchMode
        ? msg("В списке только разрешённые ветки GitLab. Devard получит последний коммит выбранной ветки и применит утверждённый профиль.")
        : msg("Для форка используется ref в целевом проекте. Выбранный ref должен быть разрешён в настройках подключения. Результат предназначен для триажа.")}</p>
    {blocked && <p className="notice">{msg("Для импорта нужно восстановить обязательные профили сканеров.")}</p>}
    <button type="button" disabled={start.isPending || !ready}
      onClick={e => {if (ready && e.currentTarget.form?.reportValidity()) start.mutate();}}>
      {start.isPending ? msg("Сохраняем импорт…") : msg("Получить код из GitLab и запустить анализ")}
    </button>
    {start.error && <p role="alert" className="error">{start.error.message}</p>}
  </form>;
}
