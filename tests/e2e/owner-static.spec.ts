import {expect, test, type Page} from '@playwright/test';

const label = 'Запустить все статические сканеры';
const action = (page: Page) => page.getByRole('button', {name: label});
const path = '/organizations/org/static-scans';
const project = {id: 'repo', organization_id: 'org', name: 'Catalog', gitlab_path: 'services/catalog',
  permissions: ['source:read', 'scan:run:static'], sources: []};
const batch = {
  id: 'batch', organization_id: 'org', created_at: '2026-12-22T12:00:00Z', status: 'running',
  projects: 3, pending_projects: 0, skipped_projects: 1, failed_projects: 0, limited_projects: 1,
  branches: 2, finished_branches: 1, failed_branches: 0, next_page: null,
  results: [
    {project_id: 'docs', project_name: 'Docs', ref: null, run_id: null,
      status: 'skipped', diagnostic_code: 'no_repository'},
    {project_id: 'repo', project_name: 'Catalog', ref: 'main', run_id: 'result',
      status: 'completed', diagnostic_code: ''},
    {project_id: 'billing', project_name: 'Billing', ref: 'release/stable', run_id: 'another',
      status: 'running', diagnostic_code: ''},
  ],
};

async function fixture(page: Page, {owner = true, multiple = false, retry = false} = {}) {
  const posts: {path: string; body: unknown; key?: string}[] = [];
  const reads: string[] = [];
  const org = {id: 'org', name: 'Devard', can_create_project: true, can_run_all_static: owner};
  const organizations = multiple ? [{...org, id: 'other', name: 'Other'}, org] : [org];
  const get: Record<string, unknown> = {
    '/session': {authenticated: true, csrf_token: 'fixture'},
    '/me': {username: 'tester', organizations: []},
    '/notifications': {unread: 0, results: []},
    '/environment-review-requests': {count: 0, results: []},
    '/activity': {running_jobs: 0, queued_jobs: 0},
    '/organizations': {results: organizations},
    '/projects': {results: [project]},
    '/projects/portfolio': {total: 1, next_page: null, results: [{project, scan: null,
      severity_counts: {}, owners: [], organization: 'Devard', gate_status: 'not_evaluated'}]},
  };
  const state = {started: false, finished: false, page2: false, revoked: false};
  await page.route('**/api/v1/**', async route => {
    const req = route.request();
    const url = new URL(req.url());
    const endpoint = url.pathname.slice('/api/v1'.length);
    if (req.method() === 'GET') {
      reads.push(endpoint + url.search);
      if (state.revoked && endpoint === '/organizations') {
        return route.fulfill({json: {results: [{...org, can_run_all_static: false}]}});
      }
      if (endpoint.endsWith('/static-scans')) {
        if (state.revoked) return route.fulfill({status: 403, json: {detail: 'Доступ отозван'}});
        if (!state.started || endpoint !== path) return route.fulfill({json: {batch: null}});
        const response = {...batch};
        if (state.finished) {
          Object.assign(response, {status: 'partial', finished_branches: 2,
            results: batch.results.map(r => r.ref ? {...r, status: 'completed'} : r)});
        }
        if (state.page2) {
          Object.assign(response, {branches: 51, finished_branches: 51, next_page: 2});
          if (url.searchParams.get('page') === '2') {
            Object.assign(response, {next_page: null, results: [{...batch.results[1], ref: 'feature/' + 'a'.repeat(180)}]});
          }
        }
        return route.fulfill({json: {batch: response}});
      }
      return route.fulfill({json: get[endpoint] ?? {results: []}});
    }
    posts.push({path: endpoint + url.search, body: req.postDataJSON(), key: req.headers()['idempotency-key']});
    if (retry) {
      retry = false;
      return route.abort('failed');
    }
    state.started = true;
    return route.fulfill({status: 202, json: {batch}});
  });
  return {state, posts, reads};
}

test('one click covers the whole organization regardless of the portfolio filter', async ({page}, info) => {
  const {state, posts} = await fixture(page);
  await page.goto('/?view=list&q=Catalog');
  await expect(action(page)).toBeEnabled();
  await action(page).dblclick();
  await expect(page.getByText('release/stable')).toBeVisible();
  await expect(page.getByText(/Проектов с ограничением по веткам · 1/)).toBeVisible();
  await expect(page.getByText('Репозиторий GitLab не подключён.')).toBeVisible();
  await expect(action(page)).toBeDisabled();
  await expect(page.getByRole('link', {name: /Открыть запуск/}).first()).toHaveAttribute('href', '/scan-runs/result');
  await page.screenshot({path: info.outputPath('organization-scan.png')});
  await page.reload();
  await expect(page.getByText('Анализ выполняется')).toBeVisible();
  await expect(action(page)).toBeDisabled();
  state.finished = true;
  await expect(action(page)).toBeEnabled({timeout: 8000});
  await expect(page.getByText('Неполное покрытие').first()).toBeVisible();
  expect(posts).toEqual([{path, body: {}, key: expect.any(String)}]);
});

test('only the selected organization is submitted and a lost response reuses the key', async ({page}) => {
  const {posts} = await fixture(page, {multiple: true, retry: true});
  await page.goto('/');
  await page.getByLabel('Организация для сканирования').selectOption('org');
  await action(page).click();
  await expect(page.getByText(/Не удалось подтвердить запуск/)).toBeVisible();
  await action(page).click();
  await expect(page.getByText('release/stable')).toBeVisible();
  expect(posts).toHaveLength(2);
  expect(posts[0]).toEqual({path, body: {}, key: expect.any(String)});
  expect(posts[1]).toEqual(posts[0]);
  await page.reload();
  await expect(page.getByLabel('Организация для сканирования')).toHaveValue('org');
  await expect(page.getByText('release/stable')).toBeVisible();
});

test('owner can page through results on a phone without starting a second batch', async ({page}) => {
  const {state, posts} = await fixture(page);
  Object.assign(state, {started: true, finished: true, page2: true});
  await page.setViewportSize({width: 390, height: 844});
  await page.goto('/');
  await page.getByRole('button', {name: 'Следующая страница веток'}).click();
  await expect(page.getByText(/^feature\//)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.getByRole('button', {name: 'Предыдущая страница веток'}).click();
  await expect(page.getByText('release/stable')).toBeVisible();
  expect(posts).toEqual([]);
});

test('losing owner access removes active batch details and stops access to the command', async ({page}) => {
  const {state, posts} = await fixture(page);
  state.started = true;
  await page.goto('/');
  await expect(page.getByText('release/stable')).toBeVisible();
  state.revoked = true;
  await expect(action(page)).toHaveCount(0, {timeout: 8000});
  await expect(page.getByText('release/stable')).toHaveCount(0);
  await expect(page.getByRole('link', {name: /Открыть запуск/})).toHaveCount(0);
  expect(posts).toEqual([]);
});

test('project management permission alone never reveals the organization command', async ({page}) => {
  const {posts, reads} = await fixture(page, {owner: false});
  await page.goto('/');
  await expect(page.getByRole('button', {name: 'Создать папку'})).toBeVisible();
  await expect(action(page)).toHaveCount(0);
  expect(reads.some(url => url.includes('/static-scans'))).toBe(false);
  expect(posts).toEqual([]);
});
