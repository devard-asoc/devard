import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {afterEach, expect, it, vi} from 'vitest';
import type {StaticScanBatch} from '../../../packages/contracts/client';
import {requestStaticBatch} from './OrganizationStaticScans';
import type {FolderOrg} from './ProjectFolders';
import {Projects} from './Projects';

const action = 'Запустить все статические сканеры';
const owner = {id: 'org', name: 'Organization', can_create_project: false, can_run_all_static: true};
const other = {...owner, name: 'Other', id: 'other'};
const viewer = {id: 'viewer', name: 'Viewer', can_create_project: true};

function batch(overrides: Partial<StaticScanBatch> = {}): StaticScanBatch {
  return {
    id: 'batch', organization_id: owner.id, created_at: '2026-10-04T12:00:00Z', status: 'running',
    projects: 4, pending_projects: 2, skipped_projects: 1, failed_projects: 0, limited_projects: 1,
    branches: 8, finished_branches: 3, failed_branches: 1, next_page: null,
    results: [
      {project_id: 'p1', project_name: 'App', ref: 'main', status: 'completed', diagnostic_code: '', run_id: 'run'},
      {project_id: 'p1', project_name: 'App', ref: 'test/<demo>', status: 'partial', diagnostic_code: 'incomplete_static_plan', run_id: 'partial'},
      {project_id: 'p2', project_name: 'Offline', ref: null, status: 'skipped', diagnostic_code: 'no_repository', run_id: null},
    ],
    ...overrides,
  };
}

function render({orgs = [owner], search = '', latest = null}: {
  orgs?: FolderOrg[]; search?: string; latest?: StaticScanBatch | null;
} = {}) {
  const client = new QueryClient({defaultOptions: {queries: {staleTime: Infinity}}});
  client.setQueryData(['organizations'], {results: orgs});
  client.setQueryData(['project-folders'], {results: []});
  const params = new URLSearchParams(search);
  params.delete('scan_org');
  client.setQueryData(['portfolio', params.toString()], {total: 0, results: [], next_page: null});
  client.setQueryData(['static-scans', latest?.organization_id ?? owner.id, 1], {batch: latest});
  const html = renderToStaticMarkup(
    <MemoryRouter initialEntries={['/?' + search]}>
      <QueryClientProvider client={client}><Projects/></QueryClientProvider>
    </MemoryRouter>
  );
  client.clear();
  return html;
}

it('limits the launcher to the explicit organization capability on the all-projects page', () => {
  const html = render({search: 'view=list&q=web&gate=fail'});
  expect(html.split(action)).toHaveLength(2);
  expect(html).toContain('каждую разрешённую ветку GitLab');
  expect(html).toContain('Поиск и фильтры списка не ограничивают запуск');
  expect(html).not.toContain('Организация для сканирования');
  expect(html).not.toMatch(/aria-describedby="org-scan-scope" disabled/);
  expect(render({orgs: [viewer, {...other, can_run_all_static: false}]})).not.toContain(action);
  expect(render({search: 'organization_id=org&folder=apps'})).not.toContain(action);
});

it('restores the selected allowed organization separately from portfolio filters', () => {
  const html = render({orgs: [viewer, owner, other], search: 'scan_org=other&gate=pass',
    latest: batch({organization_id: other.id})});
  expect(html).toContain('Организация для сканирования');
  expect(html).toMatch(/<option value="other" selected/);
  expect(html).not.toContain('<option value="viewer"');
  expect(html).toContain('Анализ выполняется');
  const unauthorized = render({orgs: [viewer, owner], search: 'scan_org=viewer',
    latest: batch({organization_id: viewer.id})});
  expect(unauthorized).not.toContain('Анализ выполняется');
  expect(unauthorized).not.toContain('/scan-runs/run');
});

it('recovers active work without offering a second launch and keeps branch links and pagination', () => {
  const html = render({latest: batch({next_page: 2})});
  expect(html).toMatch(/aria-describedby="org-scan-scope" disabled/);
  expect(html).toContain('Обработано проектов <b>2 из 4');
  expect(html).toContain('Завершено веток <b>3 из 8');
  expect(html).toContain('Пропущено проектов · 1');
  expect(html).toContain('Проектов с ограничением по веткам · 1');
  expect(html).toContain('Веток с ошибками · 1');
  expect(html).toContain('href="/scan-runs/run"');
  expect(html).toContain('href="/scan-runs/partial"');
  expect(html).toContain('test/&lt;demo&gt;');
  expect(html).toContain('Репозиторий GitLab не подключён');
  expect(html).toContain('Часть сканеров пропущена');
  expect(html).toContain('Следующая страница веток');
  expect(html).not.toContain('/scan-runs/null');
});

it('shows discovery before any branches exist, including a valid progress range', () => {
  const html = render({latest: batch({branches: 0, finished_branches: 0, failed_branches: 0, results: []})});
  expect(html).toContain('Ищем ветки GitLab');
  expect(html).not.toContain('max="0"');
  expect(html).not.toContain('Следующая страница веток');
});

it.each([
  ['sonar_submission_failed', 'Не удалось завершить отправку результатов в SonarQube'],
  ['empty_repository', 'В репозитории ещё нет коммитов'],
  ['no_allowed_branches', 'Нет разрешённых веток GitLab'],
  ['scan_not_allowed', 'Недостаточно прав'],
  ['branch_listing_failed', 'Не удалось получить список веток GitLab'],
  ['owner_access_revoked', 'Права владельца организации отозваны'],
  ['remote_access_denied', 'GitLab отказал в доступе'],
])('translates the batch diagnostic %s', (diagnostic_code, message) => {
  const results = [{...batch().results[1], diagnostic_code}];
  expect(render({latest: batch({results})})).toContain(message);
});

it.each(['completed', 'partial', 'failed'] as const)('allows a fresh batch after %s', status => {
  const html = render({latest: batch({status, pending_projects: 0, finished_branches: 8})});
  expect(html).toContain(action);
  expect(html).not.toMatch(/aria-describedby="org-scan-scope" disabled/);
  expect(html).not.toContain('Следующая страница веток');
});

afterEach(() => vi.unstubAllGlobals());
it('sends only the organization and idempotency key and retrieves result pages without creating work', async () => {
  const send = vi.fn().mockImplementation(async () => Response.json({batch: null}));
  vi.stubGlobal('fetch', send);
  await requestStaticBatch('org', {page: 2});
  await requestStaticBatch('org', {key: 'repeatable'});
  const [[readPath, read], [writePath, write]] = send.mock.calls;
  expect(readPath).toBe('/api/v1/organizations/org/static-scans?page=2');
  expect(read.method).toBe('GET');
  expect(read.body).toBeUndefined();
  expect(writePath).toBe('/api/v1/organizations/org/static-scans');
  expect(write.method).toBe('POST');
  expect(write.headers['Idempotency-Key']).toBe('repeatable');
  expect(JSON.parse(write.body)).toEqual({});
});
