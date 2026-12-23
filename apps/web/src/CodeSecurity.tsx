import {Link} from 'react-router-dom';
import type {SastSummary} from '../../../packages/contracts/client';
import './code-security.css';

const names = {semgrep: 'Semgrep', codeql: 'CodeQL'};
const groups = [
  ['priority', 'High и Critical'],
  ['medium_low', 'Medium и Low'],
  ['review', 'На проверку'],
  ['quality', 'Качество кода'],
] as const;
const coverage: Record<SastSummary['latest_coverage'], string> = {
  no_job: 'Не запускался', pending: 'В работе', unsupported: 'Неприменим',
  failed: 'Не завершён', limited: 'Ограниченный профиль', complete: 'Полное покрытие',
  partial: 'Частичное покрытие', unknown: 'Нет данных о покрытии',
};

export function CodeSecurity({projectId, rows, runId}: {
  projectId: string; rows?: SastSummary[]; runId?: string;
}) {
  if (!rows?.length) return null;
  const registry = '/projects/' + projectId + '/findings?';
  return <section className="card code-security" aria-label="Безопасность кода">
    <div className="section-title">
      <div>
        <h2>Безопасность кода</h2>
        <p className="muted">Активные карточки по всем запускам, без повторов внутри сканера</p>
      </div>
      <Link to={registry + 'source=sast&active_only=true'}>Все активные находки кода →</Link>
    </div>
    <div className="sast-scanners">
      {rows.map(row => {
        const scanner = names[row.scanner];
        return <div className="sast-scanner" key={row.scanner}>
          <h3>{scanner}</h3>
          <div className="sast-counts">
            {groups.map(([key, label]) => {
              const params = new URLSearchParams({source: 'sast', scanner: row.scanner,
                active_only: 'true', sast_focus: key});
              return <Link key={key} to={registry + params}
                aria-label={scanner + ' · ' + label + ' · ' + row[key]}
                data-focus={row[key] > 0 ? key : 'empty'}>
                <strong>{row[key]}</strong><span>{label}</span>
              </Link>;
            })}
          </div>
          <div className="sast-coverage">
            {runId ? <><Link to={'/scan-runs/' + runId}>Последний запуск</Link>
              <span data-coverage={row.latest_coverage}>{coverage[row.latest_coverage]}</span></>
              : <span>Нет запусков проекта</span>}
          </div>
        </div>;
      })}
    </div>
    <p className="muted sast-explainer">
      Проверьте вручную Semgrep INFO и находки без оценки.
      Группа «Качество кода» включает CodeQL INFO и логические замечания Semgrep уровней Medium и Low.
    </p>
  </section>;
}

export function updateFilters(params: URLSearchParams, name: string, value: string) {
  const next = new URLSearchParams(params);
  next.delete('cursor');
  if (value) next.set(name, value);
  else next.delete(name);
  const scanner = next.get('scanner');
  const isSast = scanner === 'semgrep' || scanner === 'codeql';
  if (name === 'sast_focus' && value) {
    next.set('source', 'sast');
    if (!isSast) next.delete('scanner');
    next.delete('severity');
  }
  if (name === 'source') {
    if (value !== 'sast') next.delete('sast_focus');
    if (value && (value === 'sast') !== isSast) next.delete('scanner');
  }
  if (name === 'scanner' && scanner) {
    if (!isSast) next.delete('sast_focus');
    if (next.has('source') && (next.get('source') === 'sast') !== isSast) next.delete('source');
  }
  return next;
}

export function SastFilter({value, onChange}: {value: string; onChange: (value: string) => void}) {
  return <div className="sast-filter" role="group" aria-label="Безопасность кода">
    <span>Semgrep и CodeQL</span>
    {groups.map(([key, label]) =>
      <button type="button" key={key} className="ghost"
        aria-pressed={value === key} onClick={() => onChange(value === key ? '' : key)}>
        {label}
      </button>)}
  </div>;
}
