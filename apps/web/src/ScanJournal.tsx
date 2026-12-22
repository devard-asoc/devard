import {useEffect, useRef, useState} from 'react';
import {keepPreviousData, useQuery} from '@tanstack/react-query';
import type {JobProgress, ScanJournalData, ScanJournalEntry} from '../../../packages/contracts/client';
import {api, ApiError, coverageLabels, statuses} from './api';
import {progressLabel} from './ScannerActivity';
import './scan-journal.css';

type Props = {endpoint: string; active: boolean; compact?: boolean};

const kinds: Record<string, string> = {
  run: 'Запуск', job: 'Задание', attempt: 'Попытка', progress: 'Этап', import: 'Импорт',
  snapshot: 'Снимок исходников', artifact: 'Отчёт', dast: 'DAST', sonar: 'SonarQube',
  personal: 'Персональная проверка', findings: 'Находки', gate: 'Security Gate', registry: 'Импорт из реестра',
};
const scanners: Record<string, string> = {
  semgrep: 'Semgrep', syft: 'Syft', grype: 'Grype', trivy: 'Trivy', gitleaks: 'Gitleaks',
  checkov: 'Checkov', osv: 'OSV-Scanner', codeql: 'CodeQL', 'sbom-import': 'Импорт SBOM',
  zap: 'OWASP ZAP', nikto: 'Nikto', nuclei: 'Nuclei', sonar: 'SonarQube', unknown: 'Неизвестный сканер',
};
const labels: Record<string, string> = {
  ...statuses, created: 'Создано', received: 'Получено', recorded: 'Сохранено',
  started: 'Начало выполнения', finished: 'Завершено', resolving: 'Определение ревизии',
  fetching: 'Загрузка исходников', blocked: 'Ожидание зависимости', skipped: 'Пропущено',
  leased: 'Задание выдано исполнителю', collecting: 'Сбор отчёта', succeeded: 'Выполнено',
  submitted: 'Анализ передан в SonarQube', interrupted: 'Прервано', expired: 'Срок истёк',
  rejected: 'Отклонено', pass: 'Пройдено', fail: 'Не пройдено', error: 'Ошибка', unknown: 'Неизвестный статус',
};
const reasons: Record<string, string> = {
  not_applicable: 'Для этого снимка проверка неприменима',
  lease_expired: 'Истёк срок закрепления задания за исполнителем',
  hard_deadline: 'Достигнут лимит времени', runner_error: 'Ошибка исполнителя',
  cancelled_by_user: 'Отменено пользователем', scanner_profile_unavailable: 'Профиль сканера недоступен',
  codeql_no_extracted_code: 'CodeQL не извлёк код для анализа',
  codeql_query_timeout: 'Превышено время выполнения запросов CodeQL',
  codeql_out_of_memory: 'Для анализа CodeQL не хватило памяти', codeql_uncovered: 'CodeQL проверил не все языки',
  runner_credential_rotated: 'Учётные данные исполнителя изменены', runner_identity_revoked: 'Регистрация исполнителя отозвана',
  runner_enrollment_required: 'Нужна регистрация исполнителя',
  report_validation_failed: 'Отчёт не прошёл проверку', report_invalid_json: 'Некорректный JSON в отчёте',
  report_preparation_failed: 'Ошибка подготовки отчёта', report_rejected: 'Отчёт отклонён',
  report_upload_failed: 'Загрузка отчёта не подтверждена', database_expired: 'Срок действия базы истёк',
  dependency_failed: 'Предыдущее задание не выполнено', dependency_empty: 'Нет данных для следующего задания',
  database_timestamp_invalid: 'Некорректная дата базы', dependency_invalid: 'Некорректная связь заданий',
  dependency_artifact_missing: 'Нет отчёта предыдущего задания', worker_deadline: 'Время работы исполнителя истекло',
  target_approval_changed: 'Изменился допуск к цели', target_login_expired: 'Истекла сессия на целевом приложении',
  healthcheck_ok: 'Проверка доступности пройдена', baseline_get_only: 'Базовый режим ограничен запросами GET',
  scenario_partial: 'Сценарий выполнен частично', active_partial: 'Активная проверка выполнена частично',
  workflow_partial: 'Выполнены не все этапы проверки', auth_workflow_failed: 'Ошибка входа в приложение',
  zap_start_failed: 'Не удалось запустить ZAP', zap_start_timeout: 'Истекло время запуска ZAP',
  source_resolution_failed: 'Не удалось определить ревизию', source_export_failed: 'Ошибка выгрузки исходников',
  snapshot_storage_failed: 'Ошибка сохранения снимка', snapshot_size_limit: 'Превышен лимит размера снимка',
  ref_not_found: 'Ветка не найдена', ref_moved: 'Ветка ссылается на другой коммит',
  ref_not_allowed: 'Ветка не разрешена для этого подключения', git_fetch_failed: 'Не удалось получить коммит',
  remote_access_denied: 'Отказано в доступе к репозиторию', remote_unavailable: 'Репозиторий недоступен',
  owner_access_revoked: 'Инициатор потерял право на запуск всех статических сканеров',
  import_interrupted: 'Импорт прерван', run_creation_failed: 'Не удалось создать запуск',
};

function eventLabel(entry: ScanJournalEntry) {
  if (entry.kind === 'progress') {
    return progressLabel({
      timestamp: entry.at, stage: entry.status as JobProgress['stage'], language: entry.language as JobProgress['language'],
    }, entry.scanner ?? '');
  }
  if (entry.status === 'pending' && entry.kind !== 'run') return 'Ожидание';
  if (entry.status === 'blocked' && !entry.depends_on) return 'Задание заблокировано';
  if (entry.status === 'running' && entry.kind === 'registry') return 'Импорт образа';
  if (entry.status === 'running' && entry.kind === 'import') return 'Импорт исходников';
  if (entry.status === 'running' && entry.kind === 'attempt') return 'Исполнитель подтвердил запуск';
  if (entry.kind === 'snapshot') return 'Создан снимок исходников';
  if (entry.kind === 'artifact') return 'Отчёт получен';
  if (entry.kind === 'findings') return entry.count === 0 ? 'Находок не зарегистрировано' : 'Находки сохранены';
  return labels[entry.status.toLowerCase()] ?? entry.status;
}

function problem(entry: ScanJournalEntry) {
  return ['failed', 'error', 'fail', 'partial', 'timed_out', 'expired', 'rejected', 'interrupted', 'skipped']
    .includes(entry.status.toLowerCase())
    || (!!entry.diagnostic_code && !['healthcheck_ok', 'baseline_get_only', 'cancelled_by_user'].includes(entry.diagnostic_code))
    || ['error', 'partial', 'unsupported'].includes(entry.coverage ?? '');
}

function duration(ms: number) {
  if (ms < 1000) return ms + ' мс';
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return seconds + ' с';
  return Math.floor(seconds / 60) + ' мин ' + (seconds % 60) + ' с';
}

function JournalRow({entry}: {entry: ScanJournalEntry}) {
  const date = new Date(entry.at);
  const reason = entry.diagnostic_code;
  const meta = [
    entry.wait_ms != null && 'Ожидание ' + duration(entry.wait_ms),
    entry.duration_ms != null && 'Длительность ' + duration(entry.duration_ms),
    entry.depends_on && 'Зависит от ' + (scanners[entry.depends_on] ?? entry.depends_on),
    entry.runner && 'Исполнитель ' + entry.runner,
    entry.coverage && 'Покрытие — ' + (coverageLabels[entry.coverage] ?? entry.coverage).toLowerCase(),
    entry.exit_code != null && 'Код завершения ' + entry.exit_code,
    entry.count != null && (entry.kind === 'findings' ? 'Количество ' : 'Находок ') + entry.count.toLocaleString('ru-RU'),
    entry.size_bytes != null && entry.size_bytes.toLocaleString('ru-RU') + ' байт',
  ].filter(Boolean).join(' · ');
  const kind = kinds[entry.kind] ?? 'Событие';
  return <li className={problem(entry) ? 'has-issue' : ''} value={entry.seq}>
    <span className="journal-index">№{entry.seq}</span>
    <time dateTime={entry.at}>{date.toLocaleTimeString('ru-RU')}<small>{date.toLocaleDateString('ru-RU')}</small></time>
    <div>
      <strong>{entry.scanner ? scanners[entry.scanner] ?? entry.scanner : kind}</strong>
      {entry.scanner && <small>{kind}{entry.attempt != null && (entry.kind === 'attempt' ? ' №' : ' · попытка №') + entry.attempt}</small>}
    </div>
    <div className="journal-detail">
      <span>{eventLabel(entry)}</span>
      {meta && <small>{meta}</small>}
      {reason && <small className="journal-reason">{reasons[reason] && reasons[reason] + ' · '}<code>{reason}</code></small>}
    </div>
  </li>;
}

// Keep the download limited to the server's structured journal, even if the API later adds fields.
export function journalJSON(data: ScanJournalData) {
  return JSON.stringify(data, [
    'stream_id', 'partial_history', 'entries', 'seq', 'at', 'kind', 'status', 'scanner', 'attempt',
    'coverage', 'diagnostic_code', 'exit_code', 'language', 'wait_ms', 'duration_ms', 'depends_on',
    'runner', 'count', 'job_id', 'attempt_id', 'size_bytes',
  ], 2);
}

function download(data: ScanJournalData) {
  const url = URL.createObjectURL(new Blob([journalJSON(data)], {type: 'application/json'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'devard-journal-' + data.stream_id.replace(/[^a-zA-Z0-9-]/g, '') + '.json';
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function JournalPanel({endpoint, active}: Props) {
  const [scanner, setScanner] = useState('');
  const [issuesOnly, setIssuesOnly] = useState(false);
  const list = useRef<HTMLOListElement>(null);
  const follow = useRef(true);
  // Fetch the final event when the parent stops polling. The panel is keyed by endpoint.
  const query = useQuery({
    queryKey: ['scan-journal', endpoint, active],
    queryFn: () => api<ScanJournalData>(endpoint),
    placeholderData: keepPreviousData, retry: false, gcTime: 0,
    refetchInterval: ({state: {error}}) => {
      if (!active || (error instanceof ApiError && [401, 403, 404].includes(error.status))) return false;
      return 3000;
    },
  });
  const entries = query.data?.entries ?? [];
  const options = [...new Set(entries.flatMap(e => e.scanner ? [e.scanner] : []))];
  const visible = entries.filter(e => (!scanner || e.scanner === scanner) && (!issuesOnly || problem(e)));

  function latest() {
    if (list.current) list.current.scrollTop = list.current.scrollHeight;
    follow.current = true;
  }
  useEffect(() => {
    if (follow.current) latest();
  }, [visible.length]);

  if (query.isPending) return <p className="muted" role="status">Загрузка журнала…</p>;
  if (query.error instanceof ApiError && query.error.status === 403) {
    return <p className="muted" role="alert">Нет доступа к журналу сканирования.</p>;
  }
  if (query.isError || !query.data?.entries) return <div className="journal-controls">
    <span role="alert">Не удалось загрузить журнал.</span>
    <button type="button" className="ghost" onClick={() => query.refetch()}>Повторить</button>
  </div>;
  const data = query.data;
  return <>
    {data.partial_history && <p className="notice">История неполная. Показаны только сохранённые события.</p>}
    <div className="journal-controls">
      {options.length > 0 && <select aria-label="Сканер в журнале" value={scanner} onChange={e => setScanner(e.target.value)}>
        <option value="">Все сканеры</option>
        {options.map(value => <option value={value} key={value}>{scanners[value] ?? value}</option>)}
      </select>}
      <label><input type="checkbox" checked={issuesOnly} onChange={e => setIssuesOnly(e.target.checked)}/>Только проблемы</label>
      <span role="status">{active && <span className="journal-live">В работе · </span>}События {visible.length} из {entries.length}</span>
      <button type="button" className="ghost" disabled={!visible.length} onClick={latest}>К последнему</button>
      {!active && <button type="button" className="ghost" disabled={query.isFetching} onClick={() => query.refetch()}>Обновить журнал</button>}
      <button type="button" className="ghost" disabled={!entries.length || query.isPlaceholderData} onClick={() => download(data)}>Весь журнал в JSON</button>
    </div>
    {visible.length > 0 ? <ol aria-label="События сканирования" ref={list} tabIndex={0} onScroll={event => {
      const {scrollTop, scrollHeight, clientHeight} = event.currentTarget;
      follow.current = scrollTop + clientHeight >= scrollHeight - 4;
    }}>
      {visible.map(entry => <JournalRow key={entry.seq} entry={entry}/>)}
    </ol> : <p className="muted">{entries.length ? 'По выбранным фильтрам событий нет.' : 'Событий пока нет.'}</p>}
  </>;
}

export function ScanJournal({endpoint, active, compact}: Props) {
  const [open, setOpen] = useState(false);
  const panel = <JournalPanel key={endpoint} endpoint={endpoint} active={active}/>;
  if (compact) return <details className="scan-journal" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>Журнал сканирования</summary>
    {open && panel}
  </details>;
  return <section className="card scan-journal">
    <h2>Журнал сканирования</h2>
    {panel}
  </section>;
}
