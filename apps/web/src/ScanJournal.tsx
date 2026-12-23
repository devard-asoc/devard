import {labelTable, localeTag, msg} from './i18n';
import {useEffect, useRef, useState} from 'react';
import {keepPreviousData, useQuery} from '@tanstack/react-query';
import type {JobProgress, ScanJournalData, ScanJournalEntry} from '../../../packages/contracts/client';
import {api, ApiError, coverageLabels, statuses} from './api';
import {progressLabel} from './ScannerActivity';
import {reportMessage} from './reportDiagnostics';
import './scan-journal.css';

type Props = {endpoint: string; active: boolean; compact?: boolean};

const kinds: Record<string, string> = labelTable(() => ({
  run: msg("Запуск"), job: msg("Задание"), attempt: msg("Попытка"), progress: msg("Этап"), import: msg("Импорт"),
  snapshot: msg("Снимок исходников"), artifact: msg("Отчёт"), dast: 'DAST', sonar: 'SonarQube',
  personal: msg("Персональная проверка"), findings: msg("Находки"), gate: msg("Security Gate"), registry: msg("Импорт из реестра"),
}));
const scanners: Record<string, string> = labelTable(() => ({
  semgrep: 'Semgrep', syft: 'Syft', grype: 'Grype', trivy: 'Trivy', gitleaks: 'Gitleaks',
  checkov: 'Checkov', osv: 'OSV-Scanner', codeql: 'CodeQL', 'sbom-import': msg("Импорт SBOM"),
  zap: 'OWASP ZAP', nikto: 'Nikto', nuclei: 'Nuclei', sonar: 'SonarQube', unknown: msg("Неизвестный сканер"),
}));
const labels: Record<string, string> = labelTable(() => ({
  ...statuses, created: msg("Создано"), received: msg("Получено"), recorded: msg("Сохранено"),
  started: msg("Начало выполнения"), finished: msg("Завершено"), resolving: msg("Определение ревизии"),
  fetching: msg("Загрузка исходников"), blocked: msg("Ожидание зависимости"), skipped: msg("Пропущено"),
  leased: msg("Задание выдано исполнителю"), collecting: msg("Сбор отчёта"), succeeded: msg("Выполнено"),
  submitted: msg("Анализ передан в SonarQube"), interrupted: msg("Прервано"), expired: msg("Срок истёк"),
  rejected: msg("Отклонено"), pass: msg("Пройдено"), fail: msg("Не пройдено"), error: msg("Ошибка"), unknown: msg("Неизвестный статус"),
}));
const reasons: Record<string, string> = labelTable(() => ({
  not_applicable: msg("Для этого снимка проверка неприменима"),
  lease_expired: msg("Истёк срок закрепления задания за исполнителем"),
  hard_deadline: msg("Достигнут лимит времени"), runner_error: msg("Ошибка исполнителя"),
  cancelled_by_user: msg("Отменено пользователем"), scanner_profile_unavailable: msg("Профиль сканера недоступен"),
  codeql_no_extracted_code: msg("CodeQL не извлёк код для анализа"),
  codeql_query_timeout: msg("Превышено время выполнения запросов CodeQL"),
  codeql_out_of_memory: msg("Для анализа CodeQL не хватило памяти"), codeql_uncovered: msg("CodeQL проверил не все языки"),
  runner_credential_rotated: msg("Учётные данные исполнителя изменены"), runner_identity_revoked: msg("Регистрация исполнителя отозвана"),
  runner_enrollment_required: msg("Нужна регистрация исполнителя"),
  database_expired: msg("Срок действия базы истёк"),
  dependency_failed: msg("Предыдущее задание не выполнено"), dependency_empty: msg("Нет данных для следующего задания"),
  database_timestamp_invalid: msg("Некорректная дата базы"), dependency_invalid: msg("Некорректная связь заданий"),
  dependency_artifact_missing: msg("Нет отчёта предыдущего задания"), worker_deadline: msg("Время работы исполнителя истекло"),
  target_approval_changed: msg("Изменился допуск к цели"), target_login_expired: msg("Истекла сессия на целевом приложении"),
  healthcheck_ok: msg("Проверка доступности пройдена"), baseline_get_only: msg("Базовый режим ограничен запросами GET"),
  scenario_partial: msg("Сценарий выполнен частично"), active_partial: msg("Активная проверка выполнена частично"),
  workflow_partial: msg("Выполнены не все этапы проверки"), auth_workflow_failed: msg("Ошибка входа в приложение"),
  zap_start_failed: msg("Не удалось запустить ZAP"), zap_start_timeout: msg("Истекло время запуска ZAP"),
  source_resolution_failed: msg("Не удалось определить ревизию"), source_export_failed: msg("Ошибка выгрузки исходников"),
  snapshot_storage_failed: msg("Ошибка сохранения снимка"), snapshot_size_limit: msg("Превышен лимит размера снимка"),
  ref_not_found: msg("Ветка не найдена"), ref_moved: msg("Ветка ссылается на другой коммит"),
  ref_not_allowed: msg("Ветка не разрешена для этого подключения"), git_fetch_failed: msg("Не удалось получить коммит"),
  remote_access_denied: msg("Отказано в доступе к репозиторию"), remote_unavailable: msg("Репозиторий недоступен"),
  owner_access_revoked: msg("Инициатор потерял право на запуск всех статических сканеров"),
  import_interrupted: msg("Импорт прерван"), run_creation_failed: msg("Не удалось создать запуск"),
}));

function eventLabel(entry: ScanJournalEntry) {
  if (entry.kind === 'progress') {
    return progressLabel({
      timestamp: entry.at, stage: entry.status as JobProgress['stage'], language: entry.language as JobProgress['language'],
    }, entry.scanner ?? '');
  }
  if (entry.status === 'pending' && entry.kind !== 'run') return msg("Ожидание");
  if (entry.status === 'blocked' && !entry.depends_on) return msg("Задание заблокировано");
  if (entry.status === 'running' && entry.kind === 'registry') return msg("Импорт образа");
  if (entry.status === 'running' && entry.kind === 'import') return msg("Импорт исходников");
  if (entry.status === 'running' && entry.kind === 'attempt') return msg("Исполнитель подтвердил запуск");
  if (entry.kind === 'snapshot') return msg("Создан снимок исходников");
  if (entry.kind === 'artifact' && entry.status === 'received') return msg("Отчёт получен");
  if (entry.kind === 'findings') return entry.count === 0 ? msg("Находок не зарегистрировано") : msg("Находки сохранены");
  return labels[entry.status.toLowerCase()] ?? entry.status;
}

function problem(entry: ScanJournalEntry) {
  return ['failed', 'error', 'fail', 'partial', 'timed_out', 'expired', 'rejected', 'interrupted', 'skipped']
    .includes(entry.status.toLowerCase())
    || (!!entry.diagnostic_code && !['healthcheck_ok', 'baseline_get_only', 'cancelled_by_user'].includes(entry.diagnostic_code))
    || ['error', 'partial', 'unsupported'].includes(entry.coverage ?? '');
}

function duration(ms: number) {
  if (ms < 1000) return ms + (" " + msg("мс"));
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return seconds + (" " + msg("с"));
  return Math.floor(seconds / 60) + (" " + msg("мин") + " ") + (seconds % 60) + (" " + msg("с"));
}

function JournalRow({entry}: {entry: ScanJournalEntry}) {
  const date = new Date(entry.at);
  const reason = entry.diagnostic_code;
  const explanation = reason && (reportMessage(reason) ?? reasons[reason]);
  const meta = [
    entry.wait_ms != null && (msg("Ожидание") + " ") + duration(entry.wait_ms),
    entry.duration_ms != null && (msg("Длительность") + " ") + duration(entry.duration_ms),
    entry.depends_on && (msg("Зависит от") + " ") + (scanners[entry.depends_on] ?? entry.depends_on),
    entry.runner && (msg("Исполнитель") + " ") + entry.runner,
    entry.coverage && (msg("Покрытие —") + " ") + (coverageLabels[entry.coverage] ?? entry.coverage).toLowerCase(),
    entry.exit_code != null && (msg("Код завершения") + " ") + entry.exit_code,
    entry.count != null && (entry.kind === 'findings' ? (msg("Количество") + " ") : (msg("Находок") + " ")) + entry.count.toLocaleString(localeTag),
    entry.size_bytes != null && entry.size_bytes.toLocaleString(localeTag) + (" " + msg("байт")),
  ].filter(Boolean).join(' · ');
  const kind = kinds[entry.kind] ?? msg("Событие");
  return <li className={problem(entry) ? 'has-issue' : ''} value={entry.seq}>
    <span className="journal-index">№{entry.seq}</span>
    <time dateTime={entry.at}>{date.toLocaleTimeString(localeTag)}<small>{date.toLocaleDateString(localeTag)}</small></time>
    <div>
      <strong>{entry.scanner ? scanners[entry.scanner] ?? entry.scanner : kind}</strong>
      {entry.scanner && <small>{kind}{entry.attempt != null && (entry.kind === 'attempt' ? ' №' : (" " + msg("· попытка №"))) + entry.attempt}</small>}
    </div>
    <div className="journal-detail">
      <span>{eventLabel(entry)}</span>
      {meta && <small>{meta}</small>}
      {reason && <small className="journal-reason">{explanation && explanation + ' · '}<code>{reason}</code></small>}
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

  if (query.isPending) return <p className="muted" role="status">{msg("Загрузка журнала…")}</p>;
  if (query.error instanceof ApiError && query.error.status === 403) {
    return <p className="muted" role="alert">{msg("Нет доступа к журналу сканирования.")}</p>;
  }
  if (query.isError || !query.data?.entries) return <div className="journal-controls">
    <span role="alert">{msg("Не удалось загрузить журнал.")}</span>
    <button type="button" className="ghost" onClick={() => query.refetch()}>{msg("Повторить")}</button>
  </div>;
  const data = query.data;
  return <>
    {data.partial_history && <p className="notice">{msg("История неполная. Показаны только сохранённые события.")}</p>}
    <div className="journal-controls">
      {options.length > 0 && <select aria-label={msg("Сканер в журнале")} value={scanner} onChange={e => setScanner(e.target.value)}>
        <option value="">{msg("Все сканеры")}</option>
        {options.map(value => <option value={value} key={value}>{scanners[value] ?? value}</option>)}
      </select>}
      <label><input type="checkbox" checked={issuesOnly} onChange={e => setIssuesOnly(e.target.checked)}/>{msg("Только проблемы")}</label>
      <span role="status">{active && <span className="journal-live">{msg("В работе ·")} </span>}{msg("События")} {visible.length} {msg("из")} {entries.length}</span>
      <button type="button" className="ghost" disabled={!visible.length} onClick={latest}>{msg("К последнему")}</button>
      {!active && <button type="button" className="ghost" disabled={query.isFetching} onClick={() => query.refetch()}>{msg("Обновить журнал")}</button>}
      <button type="button" className="ghost" disabled={!entries.length || query.isPlaceholderData} onClick={() => download(data)}>{msg("Весь журнал в JSON")}</button>
    </div>
    {visible.length > 0 ? <ol aria-label={msg("События сканирования")} ref={list} tabIndex={0} onScroll={event => {
      const {scrollTop, scrollHeight, clientHeight} = event.currentTarget;
      follow.current = scrollTop + clientHeight >= scrollHeight - 4;
    }}>
      {visible.map(entry => <JournalRow key={entry.seq} entry={entry}/>)}
    </ol> : <p className="muted">{entries.length ? msg("По выбранным фильтрам событий нет.") : msg("Событий пока нет.")}</p>}
  </>;
}

export function ScanJournal({endpoint, active, compact}: Props) {
  const [open, setOpen] = useState(false);
  const panel = <JournalPanel key={endpoint} endpoint={endpoint} active={active}/>;
  if (compact) return <details className="scan-journal" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>{msg("Журнал сканирования")}</summary>
    {open && panel}
  </details>;
  return <section className="card scan-journal">
    <h2>{msg("Журнал сканирования")}</h2>
    {panel}
  </section>;
}
