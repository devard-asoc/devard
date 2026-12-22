import {useEffect, useRef, useState} from 'react';
import {useInfiniteQuery, useMutation, useQueryClient} from '@tanstack/react-query';
import type {RepositoryBranches, RepositoryCommits, RepositoryConnection, SourceImport} from '../../../packages/contracts/client';
import {api, ApiError} from './api';
import {BranchMenu, BranchNotice, branchOptions, selectedBranch} from './GitLabBranches';
import {Icon} from './Icons';
import {AllStaticAction} from './AllStaticAction';

export function GitLabImportForm({projectId, connection, blocked = false, canRunAllStatic = false, imports}: {
  projectId: string;
  connection: RepositoryConnection;
  blocked?: boolean;
  canRunAllStatic?: boolean;
  imports?: SourceImport[];
}) {
  const cache = useQueryClient();
  const [template, setTemplate] = useState('branch');
  const [selected, setSelected] = useState<string | null>(null);
  const [reviewIID, setReviewIID] = useState('');
  const [expected, setExpected] = useState('');
  const [key, setKey] = useState(() => crypto.randomUUID());
  const submitting = useRef(false);
  const pinned = template === 'pinned';
  const historical = template === 'commit';
  const branchMode = template === 'branch' || pinned || historical;
  const showAllStatic = canRunAllStatic && branchMode;
  const branches = useInfiniteQuery({
    queryKey: ['repository-branches', projectId, connection.id, connection.revision, connection.verified_at],
    queryFn: ({pageParam}) => api<RepositoryBranches>(
      `/projects/${projectId}/repository/branches?revision=${connection.revision}&page=${pageParam}`
    ),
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
    mutationFn: (allStatic: boolean) => api<SourceImport>(`/projects/${projectId}/source-imports`, {
      connection_revision: connection.revision,
      ...(branchMode ? {ref} : {mr_iid: Number(reviewIID), mr_ref: template}),
      ...(historical ? {historical: true} : {}),
      ...(expected ? {expected_sha: expected} : {}),
      ...(allStatic ? {all_static: true} : {}),
    }, 'POST', {'Idempotency-Key': allStatic ? key + '-all-static' : key}),
    onSettled: () => {submitting.current = false;},
    onSuccess: () => {
      setKey(crypto.randomUUID());
      return cache.invalidateQueries({queryKey: ['source-imports', projectId]});
    },
    onError: error => {
      if (error instanceof ApiError && (error.code === 'repository_empty' || error.code === 'ref_not_found')) {
        setExpected('');
        void branches.refetch();
      }
    },
  });
  const submitted = start.variables && start.data
    ? imports?.find(item => item.id === start.data.id) ?? start.data
    : undefined;
  const importing = !!submitted && !['failed', 'completed', 'cancelled'].includes(submitted.status);
  function submit(form: HTMLFormElement | null, allStatic: boolean) {
    if (submitting.current || start.isPending || !ready || (allStatic && (!showAllStatic || importing))) return;
    if (!form?.reportValidity()) return;
    submitting.current = true;
    start.mutate(allStatic);
  }
  function changed() {
    start.reset();
    setKey(crypto.randomUUID());
  }

  if (branchMode && branches.isPending) {
    return <p role="status" className="muted">Проверяем список веток в GitLab…</p>;
  }
  if (branchMode && options.noCommits) {
    return <div className="gitlab-empty" aria-busy={branches.isFetching}>
      <span className="gitlab-empty-icon"><Icon name="folder" size={22}/></span>
      <div>
        <h3>Репозиторий подключён, но пока пуст</h3>
        <p className="muted" role="status">В GitLab ещё нет коммитов. После первого коммита обновите список веток. Подключать проект заново не нужно.</p>
        <div className="gitlab-empty-actions">
          <button type="button" className="secondary" disabled={branches.isFetching}
            onClick={() => {changed(); void branches.refetch();}}>
            {branches.isFetching ? 'Обновляем ветки…' : 'Обновить ветки'}
          </button>
          <a href={connection.web_url} target="_blank" rel="noreferrer">Открыть в GitLab ↗</a>
        </div>
      </div>
    </div>;
  }

  return <form onSubmit={e => e.preventDefault()}>
    <div className="admin-grid gitlab-import-grid">
      <label>Шаблон GitLab
        <select aria-label="Шаблон GitLab" disabled={start.isPending} value={template}
          onChange={e => {
            setTemplate(e.target.value);
            setReviewIID('');
            setExpected('');
            changed();
          }}>
          <option value="branch">Ветка · последний коммит</option>
          <option value="commit">Ветка · выбрать коммит</option>
          <option value="pinned">Ветка · проверка SHA</option>
          <option value="head">Merge request · исходный коммит</option>
          <option value="merge">Merge request · результат слияния</option>
          <option value="train">Merge train · ref train</option>
        </select>
      </label>
      {branchMode
        ? <BranchMenu options={options} value={ref} busy={branches.isFetching} disabled={start.isPending}
            refresh={() => {
              if (historical) {setExpected(''); changed();}
              void branches.refetch();
            }}
            change={name => {setSelected(name); setExpected(''); changed();}}/>
        : <label>Номер MR в целевом проекте
            <input type="number" min={1} max={2147483647} required value={reviewIID}
              disabled={start.isPending} onChange={e => {setReviewIID(e.target.value); changed();}}/>
          </label>}
      {branchMode && !ref ? null : historical
        ? <label>Коммит
            <select aria-label="Коммит" required value={commit?.sha ?? ''} aria-busy={history.isFetching}
              disabled={start.isPending || !branchReady || history.isFetching || history.isError || !commits.length}
              onChange={e => {setExpected(e.target.value); changed();}}>
              <option disabled value="">{!ref ? 'Сначала выберите ветку' : history.isFetching ? 'Загружаем коммиты…' : 'Выберите коммит'}</option>
              {commits.map(row => <option key={row.sha} value={row.sha}>
                {row.sha.slice(0, 8)} · {row.title || 'Без названия'}{row.committed_at ? ' · ' + row.committed_at.slice(0, 10) : ''}
              </option>)}
            </select>
          </label>
        : <label>{pinned ? 'Ожидаемый SHA вершины ветки' : branchMode ? 'Ожидаемый SHA (необязательно)' : 'Точный SHA выбранного ref'}
            <input required={pinned || !branchMode} value={expected} disabled={start.isPending}
              onChange={e => {setExpected(e.target.value); changed();}}
              pattern="[a-f0-9]{40}" maxLength={40} placeholder="Защита от изменения HEAD ветки"/>
          </label>}
    </div>
    {branchMode && <BranchNotice options={options} busy={branches.isFetching} error={branches.error}
      loadMore={() => void branches.fetchNextPage()} selected={selected}/>}
    {historical && branchReady && <>
      {history.error && <p role="alert" className="error">Не удалось загрузить историю. {history.error.message}</p>}
      {history.isSuccess && !commits.length && <p className="notice" role="status">В этой ветке нет доступных коммитов.</p>}
      {commit && <p className="gitlab-refs-summary"><code>{commit.sha}</code> · {commit.title}</p>}
      <div className="gitlab-commit-controls">
        {history.hasNextPage && !history.error &&
          <button type="button" className="ghost" disabled={start.isPending || history.isFetching}
            onClick={() => void history.fetchNextPage()}>Загрузить ещё коммиты</button>}
        <button type="button" className="ghost" disabled={start.isPending || history.isFetching}
          onClick={() => {setExpected(''); changed(); void history.refetch();}}>
          {history.isFetching ? 'Загружаем коммиты…' : 'Обновить коммиты'}
        </button>
      </div>
    </>}
    <p className="muted">{historical
      ? 'Предварительная проверка выбранного коммита из истории ветки. Результат не подтверждает текущую версию для слияния.'
      : pinned
      ? 'Укажите полный SHA последнего коммита. При несовпадении Devard остановит импорт.'
      : branchMode
        ? 'В списке только разрешённые ветки GitLab. Devard получит последний коммит выбранной ветки и применит утверждённый профиль.'
        : 'Для форка используется ref в целевом проекте. Выбранный ref должен быть разрешён в настройках подключения. Результат предназначен для триажа.'}</p>
    {blocked && <p className="notice">Для импорта нужно восстановить обязательные профили сканеров.</p>}
    <button type="button" className={showAllStatic ? 'secondary' : undefined} disabled={start.isPending || !ready}
      onClick={e => submit(e.currentTarget.form, false)}>
      {start.isPending && !start.variables ? 'Сохраняем импорт…' : 'Получить код из GitLab и запустить анализ'}
    </button>
    {showAllStatic && <AllStaticAction source="gitlab" disabled={!ready || start.isPending || importing}
      pending={start.isPending && start.variables} onClick={e => submit(e.currentTarget.form, true)}/>}
    {submitted && <p className="muted" role="status">
      {importing ? 'Импорт выполняется. ' : submitted.status === 'failed' ? 'Импорт не удался. '
        : submitted.status === 'cancelled' ? 'Импорт отменён. ' : 'Импорт завершён. '}
      {submitted.run_id
        ? <a href={'/scan-runs/' + submitted.run_id}>Открыть запуск →</a>
        : <a href={'#source-import-' + submitted.id}>Открыть в истории импорта →</a>}
    </p>}
    {start.error && <p role="alert" className="error">{start.error.message}</p>}
  </form>;
}
