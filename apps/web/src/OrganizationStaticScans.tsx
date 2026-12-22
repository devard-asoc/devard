import {useEffect, useRef, useState} from 'react';
import {Link, useSearchParams} from 'react-router-dom';
import {useIsMutating, useMutation, useQuery, useQueryClient} from '@tanstack/react-query';
import type {StaticScanBatch, StaticScanBatchResponse, StaticScanBatchResult} from '../../../packages/contracts/client';
import {api, ApiError, statuses} from './api';
import {gitLabDiagnostics} from './GitLabSource';
import {Icon} from './Icons';
import type {FolderOrg} from './ProjectFolders';
import './organization-static-scans.css';

const batchLabels = {
  running: 'Анализ выполняется', completed: 'Анализ завершён',
  partial: 'Неполное покрытие', failed: 'Анализ не выполнен',
};
const resultLabels: Record<string, string> = {
  ...statuses, pending: 'Ожидание', skipped: 'Пропущено', importing: 'Импорт',
  resolving: 'Проверка ветки', fetching: 'Загрузка кода', running: 'В работе',
};
const diagnostics: Record<string, string> = {
  ...gitLabDiagnostics,
  no_repository: 'Репозиторий GitLab не подключён.',
  scan_not_allowed: 'Недостаточно прав на исходники или запуск анализа.',
  connection_changed: 'Подключение GitLab изменилось во время проверки.',
  owner_access_revoked: 'Права владельца организации отозваны.',
  no_allowed_branches: 'Нет разрешённых веток GitLab.',
  empty_repository: 'В репозитории ещё нет коммитов.',
  branch_listing_failed: 'Не удалось получить список веток GitLab.',
  configuration_invalid: 'Проверьте настройки подключения к GitLab.',
  remote_metadata_invalid: 'GitLab вернул некорректные данные репозитория.',
  remote_response_limit: 'Ответ GitLab превысил допустимый размер.',
  incomplete_static_plan: 'Часть сканеров пропущена. Причины указаны в плане запуска.',
  sonar_submission_failed: 'Не удалось завершить отправку результатов в SonarQube.',
};

function accessDenied(error: unknown) {
  return error instanceof ApiError && [401, 403, 404].includes(error.status);
}

export function OrganizationStaticScans({organizations}: {organizations: FolderOrg[]}) {
  const [params, setParams] = useSearchParams();
  const allowed = organizations.filter(org => org.can_run_all_static === true);
  const selected = allowed.find(org => org.id === params.get('scan_org')) ?? allowed[0];
  if (!selected) return null;
  return <OrganizationScan key={selected.id} organization={selected} choices={allowed} change={id => {
    const next = new URLSearchParams(params);
    next.set('scan_org', id);
    setParams(next, {replace: true, preventScrollReset: true});
  }}/>;
}

export function requestStaticBatch(organization: string, request: {page: number} | {key: string}) {
  const path = '/organizations/' + encodeURIComponent(organization) + '/static-scans';
  return 'key' in request
    ? api<StaticScanBatchResponse>(path, {}, 'POST', {'Idempotency-Key': request.key})
    : api<StaticScanBatchResponse>(path + '?page=' + request.page);
}

function OrganizationScan({organization, choices, change}: {
  organization: FolderOrg;
  choices: FolderOrg[];
  change: (id: string) => void;
}) {
  const cache = useQueryClient();
  const org = organization.id;
  const scope = ['static-scans', org];
  const [position, setPosition] = useState({page: 1, id: ''});
  const {page} = position;
  const submitting = useRef(false);
  const attempt = useRef<{previous?: string; key: string} | null>(null);
  const saving = useIsMutating({mutationKey: scope}) > 0;
  const latest = useQuery({
    queryKey: [...scope, page],
    queryFn: () => requestStaticBatch(org, {page}),
    retry: false,
    gcTime: 0,
    refetchInterval: q => !accessDenied(q.state.error) && q.state.data?.batch?.status === 'running' ? 3000 : false,
  });
  const start = useMutation({
    mutationKey: scope,
    mutationFn: (key: string) => requestStaticBatch(org, {key}),
    onMutate: () => cache.cancelQueries({queryKey: scope}),
    onSuccess: data => {
      attempt.current = null;
      cache.setQueryData([...scope, 1], data);
      setPosition({page: 1, id: ''});
      void cache.invalidateQueries({queryKey: ['portfolio']});
    },
    onError: () => cache.invalidateQueries({queryKey: scope}),
    onSettled: () => {submitting.current = false;},
  });
  const error = latest.error ?? start.error;
  const denied = accessDenied(latest.error) || accessDenied(start.error);
  const batch = denied ? null : latest.data?.batch;
  const running = batch?.status === 'running';
  // Pages always refer to the latest batch. A newer batch starts on its first page.
  const changed = page > 1 && latest.isSuccess && position.id !== batch?.id;
  useEffect(() => {
    if (changed) setPosition({page: 1, id: ''});
  }, [changed]);
  useEffect(() => {
    if (denied) void cache.invalidateQueries({queryKey: ['organizations']});
  }, [denied, cache]);
  useEffect(() => {
    if (start.isError && batch && attempt.current && attempt.current.previous !== batch.id) {
      // A failed POST response can still be followed by a successful GET of the new batch.
      attempt.current = null;
      start.reset();
    }
  }, [start.isError, start.reset, batch]);

  const disabled = saving || start.isPending || running || !latest.isSuccess || latest.isFetching || changed || denied;
  function launch() {
    if (submitting.current || disabled) return;
    submitting.current = true;
    // Reuse a lost response's key until GET confirms that a new batch exists.
    if (!attempt.current || attempt.current.previous !== batch?.id) {
      attempt.current = {previous: batch?.id, key: crypto.randomUUID()};
    }
    start.mutate(attempt.current.key);
  }

  return <section className="org-scan" aria-label="Статический анализ всех проектов">
    <div className="org-scan-heading">
      <div>
        <h2>Все проекты и ветки GitLab{choices.length === 1 && ' · ' + organization.name}</h2>
        <p className="muted" id="org-scan-scope">
          Проверим каждую разрешённую ветку GitLab во всех доступных проектах организации, включая вложенные папки.
          Поиск и фильтры списка не ограничивают запуск.
        </p>
      </div>
      {choices.length > 1 && <label>Организация для сканирования
        <select aria-label="Организация для сканирования" value={org} disabled={saving}
          onChange={event => change(event.target.value)}>
          {choices.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}
        </select>
      </label>}
      <button type="button" aria-describedby="org-scan-scope" onClick={launch} disabled={disabled}>
        <Icon name="play" size={16}/>Запустить все статические сканеры
      </button>
    </div>
    {saving ? <p className="muted" role="status">Создаём запуск для всех проектов…</p>
      : latest.isPending && <p className="muted" role="status">Проверяем последний запуск…</p>}
    {(latest.error || (start.error && !running)) && <div className="error org-scan-error" role="alert">
      {latest.error ? 'Не удалось обновить состояние запуска. ' : 'Не удалось подтвердить запуск. '}
      {error?.message}
      {(latest.error || denied) && <button type="button" className="secondary" disabled={latest.isFetching}
        onClick={() => {start.reset(); void latest.refetch();}}>Обновить состояние</button>}
    </div>}
    {batch && !changed && <BatchReport batch={batch} page={page} busy={saving || latest.isFetching}
      onPage={next => setPosition({id: batch.id, page: next})}/>}
    {page > 1 && !batch && latest.isError && <button type="button" className="ghost"
      onClick={() => setPosition({page: 1, id: ''})}>К первой странице</button>}
  </section>;
}

function BatchReport({batch, page, busy, onPage}: {
  batch: StaticScanBatch;
  page: number;
  busy: boolean;
  onPage: (page: number) => void;
}) {
  const checked = batch.projects - batch.pending_projects;
  const discovering = batch.status === 'running' && !batch.branches && batch.pending_projects > 0;
  return <div className="org-scan-report">
    <div className="org-scan-progress" role="status">
      <div>
        <span className={'badge ' + batch.status}>{batchLabels[batch.status]}</span>
        <time dateTime={batch.created_at}>{new Date(batch.created_at).toLocaleString('ru-RU')}</time>
      </div>
      <label>Обработано проектов <b>{checked} из {batch.projects}</b>
        <progress value={checked} max={Math.max(1, batch.projects)}/>
      </label>
      <label>{discovering ? 'Ищем ветки GitLab…' : <>Завершено веток <b>{batch.finished_branches} из {batch.branches}</b></>}
        <progress value={discovering ? undefined : batch.finished_branches} max={Math.max(1, batch.branches)}/>
      </label>
    </div>
    {!batch.projects && <p className="muted">В организации нет доступных проектов.</p>}
    {batch.projects === 0 && <p className="muted">В этой организации нет доступных для просмотра проектов.</p>}
    {batch.limited_projects > 0 && <p className="muted footnote">
      Проектов с ограничением по веткам · {batch.limited_projects}. В них действуют маски веток из настроек GitLab.
    </p>}
    {(batch.skipped_projects > 0 || batch.failed_projects > 0 || batch.failed_branches > 0) &&
      <div className="org-scan-issues">
        {batch.skipped_projects > 0 && <span>Пропущено проектов · {batch.skipped_projects}</span>}
        {batch.failed_projects > 0 && <span>Проектов с ошибками · {batch.failed_projects}</span>}
        {batch.failed_branches > 0 && <span>Веток с ошибками · {batch.failed_branches}</span>}
      </div>}
    {(batch.results.length > 0 || page > 1) && <details className="org-scan-details" open>
      <summary>Ветки и пропущенные проекты</summary>
      <ul key={page} aria-label="Результаты по проектам и веткам">
        {batch.results.map(row => <BatchRow key={JSON.stringify([row.project_id, row.ref])} row={row}/>)}
      </ul>
      {(page > 1 || batch.next_page !== null) && <nav aria-label="Страницы результатов по веткам">
        <button type="button" className="ghost" disabled={page === 1 || busy} aria-label="Предыдущая страница веток"
          onClick={() => onPage(page - 1)}>Назад</button>
        <span>Страница {page}</span>
        <button type="button" className="ghost" disabled={batch.next_page === null || busy} aria-label="Следующая страница веток"
          onClick={() => {if (batch.next_page !== null) onPage(batch.next_page);}}>Далее</button>
      </nav>}
    </details>}
  </div>;
}

function BatchRow({row}: {row: StaticScanBatchResult}) {
  const diagnostic = row.diagnostic_code;
  return <li>
    <div>
      <Link to={'/projects/' + row.project_id}>{row.project_name}</Link>
      {row.ref && <code>{row.ref}</code>}
    </div>
    <div>
      <strong>{Object.hasOwn(resultLabels, row.status) ? resultLabels[row.status] : row.status}</strong>
      {diagnostic && <span>{Object.hasOwn(diagnostics, diagnostic) ? diagnostics[diagnostic] : 'Причина не указана.'}</span>}
    </div>
    {row.run_id && <Link to={'/scan-runs/' + row.run_id}>Открыть запуск →</Link>}
  </li>;
}
