import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter, Route, Routes} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {ScanJournalData} from '../../../packages/contracts/client';
import {journalJSON, ScanJournal} from './ScanJournal';
import {RunPage} from './RunPage';

const endpoint = '/scan-runs/abc/journal';
const journal: ScanJournalData = {
  stream_id: 'abc', partial_history: false,
  entries: [
    {seq: 1, at: '2026-01-01T10:00:00Z', kind: 'run', status: 'queued'},
    {seq: 2, at: '2026-01-01T10:00:02Z', kind: 'job', status: 'blocked', scanner: 'grype', depends_on: 'syft'},
    {seq: 3, at: '2026-01-01T10:00:04Z', kind: 'attempt', status: 'leased', scanner: 'codeql', attempt: 1,
      wait_ms: 4200, runner: '42b16da7'},
    {seq: 4, at: '2026-01-01T10:00:04Z', kind: 'progress', status: 'codeql_database',
      scanner: 'codeql', attempt: 1, language: 'java'},
    {seq: 5, at: '2026-01-01T10:01:09Z', kind: 'attempt', status: 'failed', scanner: 'codeql', attempt: 1,
      duration_ms: 65000, coverage: 'error', diagnostic_code: 'codeql_no_extracted_code', exit_code: 32},
    {seq: 6, at: '2026-01-01T10:01:10Z', kind: 'findings', status: 'recorded', count: 0},
  ],
};

function render(data: ScanJournalData, active = false, compact = false) {
  const client = new QueryClient();
  client.setQueryData(['scan-journal', endpoint, active], data);
  const html = renderToStaticMarkup(<QueryClientProvider client={client}>
    <ScanJournal endpoint={endpoint} active={active} compact={compact}/>
  </QueryClientProvider>);
  client.clear();
  return html;
}

it('shows the server sequence even for simultaneous events, timing, dependencies and failure reasons', () => {
  const html = render(journal, true);
  expect(html).toContain('В работе');
  expect(html).toContain('События 6 из 6');
  expect(html).toContain('Только проблемы');
  expect(html).toContain('Все сканеры');
  expect(html).toContain('Весь журнал в JSON');
  expect(html.match(/№\d+<\/span>/g)).toEqual(journal.entries.map(e => '№' + e.seq + '</span>'));
  expect(html).toContain(new Date(journal.entries[3].at).toLocaleTimeString('ru-RU'));
  expect(html).toContain('Зависит от Syft');
  expect(html).toContain('Попытка №1');
  expect(html).toContain('Исполнитель 42b16da7');
  expect(html).toContain('Ожидание 4 с');
  expect(html).toContain('Создание базы CodeQL · Java/Kotlin');
  expect(html).toContain('Длительность 1 мин 5 с');
  expect(html).toContain('Код завершения 32');
  expect(html).toContain('Покрытие — ошибка анализа');
  expect(html).toContain('CodeQL не извлёк код для анализа');
  expect(html).toContain('codeql_no_extracted_code');
  expect(html).toContain('Количество 0');
  expect(html).not.toContain('История неполная');
});

it('shows zero values, partial history and empty journals without implying a successful scan', () => {
  const html = render({...journal, partial_history: true, entries: [
    {seq: 1, at: '2026-01-01T10:00:00Z', kind: 'attempt', attempt: 2, status: 'succeeded',
      scanner: 'semgrep', exit_code: 0, duration_ms: 800, wait_ms: 0},
  ]});
  expect(html).toContain('История неполная');
  expect(html).toContain('Попытка №2');
  expect(html).toContain('Ожидание 0 мс');
  expect(html).toContain('Длительность 800 мс');
  expect(html).toContain('Код завершения 0');
  expect(html).not.toContain('В работе');
  expect(render({...journal, entries: []})).toContain('Событий пока нет');
});

it('distinguishes a blocked job without a dependency from an inapplicable check', () => {
  const html = render({...journal, entries: [
    {...journal.entries[1], depends_on: undefined},
    {...journal.entries[1], seq: 3, status: 'skipped', diagnostic_code: 'not_applicable'},
  ]});
  expect(html).toContain('Задание заблокировано');
  expect(html).not.toContain('Ожидание зависимости');
  expect(html).toContain('Для этого снимка проверка неприменима');
});

it('distinguishes report receipt from rejection and validation failure even with a zero exit code', () => {
  const entry = {seq: 1, at: '2026-01-01T10:00:00Z', kind: 'artifact', status: 'received', scanner: 'checkov'};
  const html = render({...journal, entries: [
    entry,
    {...entry, seq: 2, status: 'rejected', diagnostic_code: 'report_rejected_413'},
    {...entry, seq: 3, status: 'failed', diagnostic_code: 'report_hash_mismatch', exit_code: 0},
  ]});
  expect(html.match(/Отчёт получен/g)).toHaveLength(1);
  expect(html.match(/class="has-issue"/g)).toHaveLength(2);
  expect(html).toContain('Отклонено');
  expect(html).toContain('Размер отчёта превышает лимит загрузки (HTTP 413).');
  expect(html).toContain('Контрольная сумма отчёта не совпадает с ожидаемой.');
  expect(html).toContain('Код завершения 0');
});

it('keeps the owner permission failure in the import journal and JSON export', () => {
  const data = {...journal, entries: [{
    seq: 1, at: '2026-01-01T10:00:00Z', kind: 'import', status: 'failed',
    diagnostic_code: 'owner_access_revoked',
  }]};
  expect(render(data)).toContain('Инициатор потерял право на запуск всех статических сканеров');
  expect(JSON.parse(journalJSON(data)).entries[0].diagnostic_code).toBe('owner_access_revoked');
});

it('defers compact history until the disclosure is opened', () => {
  const html = render(journal, true, true);
  expect(html).toContain('<summary>Журнал сканирования</summary>');
  expect(html).not.toContain('codeql_no_extracted_code');
  expect(html).not.toContain('Загрузка');
});

it('exports only the structured journal and never renders raw output or unknown fields', () => {
  const data = {...journal, headers: 'private-header', entries: journal.entries.map(e => ({
    ...e, stdout: 'private-output', stderr: 'private-error', body: 'private-body',
  }))};
  expect(render(data)).not.toContain('private-');
  expect(JSON.parse(journalJSON(data))).toEqual(journal);
});

it('distinguishes a successful health check from a partial check', () => {
  const entry = {seq: 1, at: '2026-01-01T10:00:00Z', kind: 'dast', scanner: 'zap', status: 'completed'};
  const html = render({...journal, entries: [
    {...entry, diagnostic_code: 'healthcheck_ok'},
    {...entry, seq: 2, status: 'partial', diagnostic_code: 'active_partial'},
  ]});
  expect(html).toContain('Проверка доступности пройдена');
  expect(html.match(/class="has-issue"/g)).toHaveLength(1);
});

it.each([false, true])('gates run history on logs:read (granted=%s)', granted => {
  const client = new QueryClient();
  client.setQueryData(['run', 'abc'], {
    id: 'abc', project_id: 'p', status: 'completed', coverage: 'complete', source: {kind: 'zip'},
    static_plan: [{scanner: 'semgrep', status: 'scheduled'}],
    scanner_profile: {id: 'profile'}, created_at: '2026-01-01T10:00:00Z',
  });
  client.setQueryData(['project', 'p'], {id: 'p', permissions: granted ? ['run:read', 'logs:read'] : ['run:read']});
  client.setQueryData(['scan-journal', endpoint, false], journal);
  const html = renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/scan-runs/abc']}>
        <Routes><Route path="/scan-runs/:id" element={<RunPage/>}/></Routes>
      </MemoryRouter>
    </QueryClientProvider>
  );
  client.clear();
  expect(html).toContain('План статического анализа · 1 из 1');
  expect(html.includes('Журнал сканирования')).toBe(granted);
  expect(html.includes('codeql_no_extracted_code')).toBe(granted);
});
