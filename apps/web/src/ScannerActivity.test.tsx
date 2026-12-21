import {renderToStaticMarkup} from 'react-dom/server';
import {expect, it} from 'vitest';
import type {Attempt} from '../../../packages/contracts/client';
import {ScannerActivity} from './ScannerActivity';

const started = '2026-01-01T00:00:00Z';
const finished = '2026-01-01T00:01:10Z';
const attempt: Attempt = {
  id: 'attempt', attempt_number: 1, status: 'running', exit_code: null, diagnostic_code: '',
  lease_expires_at: null, hard_deadline: null, finished_at: null, started_at: started,
  last_heartbeat_at: started, progress: [{stage: 'analyzing', timestamp: started}],
};

function render(scanner: string, values: Partial<Attempt> = {}) {
  return renderToStaticMarkup(<ScannerActivity scanner={scanner} attempt={{...attempt, ...values}}/>);
}

it.each([
  ['semgrep', 'правилам Semgrep'], ['gitleaks', 'Поиск секретов'],
  ['syft', 'перечня компонентов'], ['grype', 'базой Grype'], ['trivy', 'базе Trivy'],
  ['osv', 'базе OSV'], ['checkov', 'конфигураций инфраструктуры'], ['codeql', 'Анализ кода в CodeQL'],
])('shows the actual activity of %s without a fabricated percentage', (scanner, label) => {
  const html = render(scanner);
  expect(html).toContain('role="status"');
  expect(html).toContain(label);
  expect(html).toContain('Последний сигнал исполнителя');
  expect(html).not.toContain('%');
});

it('keeps CodeQL language stages and final elapsed time when the attempt fails', () => {
  const html = render('codeql', {status: 'failed', exit_code: 99, finished_at: finished,
    progress: [{stage: 'codeql_database', language: 'python', timestamp: started},
      {stage: 'codeql_queries', language: 'python', timestamp: finished}]});
  expect(html).toContain('Создание базы CodeQL · Python');
  expect(html).toContain('Последний записанный этап — Выполнение запросов CodeQL · Python');
  expect(html).toContain('1 мин 10 с');
  expect(html).not.toContain('role="status"');
  expect(html).not.toContain('Последний сигнал исполнителя');
});

it('shows the report receipt separately from successful completion', () => {
  const html = render('semgrep', {status: 'collecting', last_heartbeat_at: null,
    progress: [{stage: 'report_received', timestamp: finished}]});
  expect(html).toContain('Devard получил отчёт');
  expect(html).not.toContain('Выполнение завершено');
});

it('marks expired leases without declaring the job finished', () => {
  const html = render('semgrep', {lease_expires_at: finished});
  expect(html).toContain('Нет свежего подтверждения');
  expect(html).toContain('Последний известный этап');
  expect(html).not.toContain('Выполнение завершено');
});

it('identifies a stale attempt for screen readers without inventing a last stage', () => {
  const html = render('codeql', {attempt_number: 2, lease_expires_at: finished, progress: []});
  expect(html).toContain('codeql, попытка 2');
  expect(html).toContain('Нет свежего подтверждения');
  expect(html).not.toContain('Последний известный этап');
  expect(html).not.toContain('Исполнитель выполняет задание');
});

it('does not invent milestones for older attempts', () => {
  expect(render('codeql', {progress: undefined, status: 'leased', last_heartbeat_at: null}))
    .not.toContain('Создание базы');
  expect(render('semgrep', {status: 'succeeded', started_at: undefined, progress: undefined,
    finished_at: finished, last_heartbeat_at: undefined})).toBe('');
});
