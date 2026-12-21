import {expect, test, type Page} from '@playwright/test';

// Exercise the real page using saved-state fixtures only. No runner or API is needed.
async function openRun(page: Page, scenario: 'live' | 'error' | 'paging' | 'jobs-error') {
  const profile = {id: 'example', languages: []};
  const project = {id: 'demo', name: 'Example', permissions: [], sources: []};
  const live = scenario === 'live';
  const run = {
    id: 'example', project_id: project.id, snapshot_id: 'snapshot', source: {kind: 'zip'},
    created_at: '2026-01-01T12:00:00Z', started_at: '2026-01-01T12:00:01Z',
    finished_at: live ? null : '2026-01-01T12:00:10Z', scanner_profile: profile,
    status: live ? 'running' : 'completed', coverage: live ? 'unknown' : 'complete',
  };
  const common: Record<string, unknown> = {
    '/session': {authenticated: true},
    '/me': {username: 'example', organizations: []},
    '/notifications': {unread: 0, results: []},
    '/environment-review-requests': {count: 0, results: []},
    '/activity': {running_jobs: live ? 1 : 0, queued_jobs: 0},
    '/projects': {results: [project]},
    '/projects/demo': project,
    '/projects/demo/codeql': {enabled: false, jobs: []},
    '/scan-runs/example': run,
    '/scan-runs/example/gate': {can_evaluate: false, latest: null},
  };
  const state = {jobRequests: 0, findingRequests: 0, cursor: null as string | null};
  let releaseJobs!: () => void;
  const pendingJobs = new Promise<void>(resolve => {releaseJobs = resolve;});
  let ready = !live && scenario !== 'jobs-error';
  await page.route('**/api/v1/**', async route => {
    const url = new URL(route.request().url());
    const path = url.pathname.slice('/api/v1'.length);
    expect(route.request().method()).toBe('GET');
    if (path === '/scan-runs/example/events') return route.fulfill({status: 204});
    if (path === '/scan-runs/example/jobs') {
      state.jobRequests++;
      if (scenario === 'jobs-error') {
        await pendingJobs;
        return route.fulfill({status: 503, json: {}});
      }
      if (live && state.jobRequests > 1) {
        await pendingJobs;
        ready = true;
      }
      const results = ['semgrep', 'codeql'].map((scanner, index) => {
        const done = ready && (!live || index === 0);
        return {id: scanner, scanner, required: true, scanner_profile: profile,
          attempts: [], attempt: null, max_attempts: 1, status: done ? 'succeeded' : 'queued',
          coverage: done ? 'complete' : 'unknown', diagnostic_code: ''};
      });
      return route.fulfill({json: {results}});
    }
    if (path === '/projects/demo/findings') {
      state.findingRequests++;
      expect(url.searchParams.get('run_id')).toBe(run.id);
      if (scenario === 'error') return route.fulfill({status: 503, json: {}});
      state.cursor = url.searchParams.get('cursor');
      const visible = ready && state.cursor === null;
      return route.fulfill({json: {
        results: visible ? [{id: 'record', title: 'Сохранённая запись', severity: 'low', path: 'example'}] : [],
        next_cursor: visible && scenario === 'paging' ? 'next' : null,
      }});
    }
    expect(Object.hasOwn(common, path), path).toBe(true);
    return route.fulfill({json: common[path]});
  });
  await page.goto('/scan-runs/example');
  const results = page.getByRole('region', {name: 'Находки этого запуска'});
  return {results, state, releaseJobs};
}

test('updates findings when one job finishes without a change of run status or SSE', async ({page}) => {
  const {results, state, releaseJobs} = await openRun(page, 'live');
  const queued = page.getByRole('article').filter({hasText: 'Задание в очереди.'});
  await expect(queued).toHaveCount(2);
  await expect(results).toContainText('Проверка продолжается');
  await expect(results.getByRole('link')).toHaveCount(0);
  await expect.poll(() => state.jobRequests, {timeout: 8000}).toBeGreaterThanOrEqual(2);
  expect(state.findingRequests).toBe(1);
  releaseJobs();
  await expect(queued).toHaveCount(1);
  await expect(results.getByRole('link', {name: 'Сохранённая запись'})).toBeVisible({timeout: 8000});
  await expect(results).toContainText('Проверка продолжается');
  expect(state.findingRequests).toBe(2);
});

test('never claims zero findings while coverage is loading or unavailable', async ({page}) => {
  const {results, state, releaseJobs} = await openRun(page, 'jobs-error');
  await expect.poll(() => state.jobRequests).toBe(1);
  await expect(results).toContainText('Загрузка сведений о покрытии');
  expect(state.findingRequests).toBe(1);
  await expect(results).not.toContainText('Находок в рамках профиля нет');
  releaseJobs();
  await expect(results).toContainText('Полнота проверки не подтверждена');
  await expect(results).not.toContainText('Находок в рамках профиля нет');
});

test('never claims zero findings on a failed request', async ({page}) => {
  const {results} = await openRun(page, 'error');
  await expect(results.getByRole('alert')).toContainText('Сервис недоступен');
  await expect(results).not.toContainText('Находок в рамках профиля нет');
});

test('an empty later page does not erase the first page outcome', async ({page}) => {
  const {results, state} = await openRun(page, 'paging');
  await results.getByRole('button', {name: 'Далее'}).click();
  await expect(results).toContainText('На этой странице нет записей');
  expect(state.cursor).toBe('next');
  await expect(results).not.toContainText('Находок в рамках профиля нет');
  await results.getByRole('button', {name: 'К началу'}).click();
  await expect(results.getByRole('link', {name: 'Сохранённая запись'})).toBeVisible();
});
