import {expect, test, type Page} from '@playwright/test';

const label = 'Запустить все статические сканеры';
const project = {id: 'repo', organization_id: 'org', name: 'Devard',
  permissions: ['source:read', 'scan:run:static'], sources: []};
const archive = {name: 'demo.zip', mimeType: 'application/zip', buffer: Buffer.from('fixture')};

async function fixture(page: Page, {owner = true, retry = false, blocked = false} = {}) {
  const posts: {path: string; body: unknown; key?: string}[] = [];
  const profiles = ['semgrep', 'syft', 'gitleaks', 'grype', 'trivy', 'osv', 'checkov'];
  const get: Record<string, unknown> = {
    '/session': {authenticated: true, csrf_token: 'fixture'},
    '/me': {username: 'tester', organizations: []},
    '/notifications': {unread: 0, results: []},
    '/environment-review-requests': {count: 0, results: []},
    '/activity': {running_jobs: 0, queued_jobs: 0},
    '/projects': {results: [project]},
    '/projects/repo': project,
    '/projects/repo/overview': {runs: []},
    '/projects/repo/codeql': {enabled: false, jobs: []},
    '/projects/repo/build-profile': {can_edit: false, revision: 0, data: {}},
    '/projects/repo/runners': {results: []},
    '/projects/repo/repository': {
      can_manage: false, bindings: [], connection: {
        id: 'source', ready: true, revision: 3, verified_at: '2026-01-01T12:00:00Z',
        allowed_refs: ['main', 'develop'], languages: ['Python'], repository_path: 'sample/devard',
        instance_url: 'https://gitlab.example', remote_project_id: 31,
      },
    },
    '/projects/repo/repository/branches': {branches: ['main', 'develop'], default_branch: 'main', next_page: null},
    '/projects/repo/source-imports': {results: []},
    '/projects/repo/scan-capabilities': {
      can_run_all_static: owner, git_available: true, codeql_scope: 'automatic',
      static_scanners: profiles.map(scanner => ({
        scanner, ready: !blocked, blocks_standard_run: blocked, profile: {id: scanner, languages: []},
      })),
    },
  };
  await page.route('**/api/v1/**', async route => {
    const req = route.request();
    const path = new URL(req.url()).pathname.slice('/api/v1'.length);
    if (req.method() === 'GET') return route.fulfill({json: get[path] ?? {results: []}});
    const upload = path.endsWith('/snapshots');
    posts.push({path, body: upload ? null : req.postDataJSON(), key: req.headers()['idempotency-key']});
    if (upload) return route.fulfill({status: 201, json: {id: 'zip', file_count: 2}});
    if (retry) {
      retry = false;
      return route.fulfill({status: 409, json: {detail: 'Повторите запрос'}});
    }
    if (path.endsWith('/source-imports')) {
      const item = {id: 'import', status: 'queued', ref: 'develop', created_at: '2026-01-01T12:30:00Z'};
      get[path] = {results: [item]};
      return route.fulfill({status: 202, json: item});
    }
    return route.fulfill({status: 201, json: {id: 'result'}});
  });
  return posts;
}

test('one click uploads a ZIP and retries the full scan without a second upload', async ({page}) => {
  const posts = await fixture(page, {retry: true});
  await page.setViewportSize({width: 390, height: 844});
  await page.goto('/projects/repo/scanning?source=zip');
  const action = page.getByRole('button', {name: label});
  await expect(action).toBeDisabled();
  await page.getByLabel('Архив исходников').setInputFiles(archive);
  await page.getByLabel('Шаблон ZIP').selectOption('code');
  await page.getByLabel(/Исключения Semgrep/).fill('tests/*');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await action.click();
  await expect(page.getByText('Повторите запрос')).toBeVisible();
  await page.getByLabel('Шаблон ZIP').selectOption('full');
  await action.click();
  await expect(page.getByRole('link', {name: /Открыть запуск/})).toHaveAttribute('href', '/scan-runs/result');
  expect(posts.map(p => p.path)).toEqual([
    '/projects/repo/snapshots', '/projects/repo/scan-runs', '/projects/repo/scan-runs',
  ]);
  expect(posts[1].body).toEqual({snapshot_id: 'zip', all_static: true});
  expect(posts[1].key).toBeTruthy();
  expect(posts[2]).toEqual(posts[1]);
});

test('one click starts the selected GitLab branch, without a separate CI or DAST request', async ({page}) => {
  const posts = await fixture(page);
  await page.goto('/projects/repo/scanning?source=gitlab');
  const action = page.getByRole('button', {name: label});
  await expect(action).toBeEnabled();
  await page.getByLabel('Шаблон GitLab').selectOption('head');
  await expect(action).toHaveCount(0);
  await page.getByLabel('Шаблон GitLab').selectOption('branch');
  await page.getByRole('combobox', {name: 'Ветка', exact: true}).selectOption('develop');
  await action.click();
  await expect(page.getByRole('link', {name: /Открыть в истории импорта/})).toBeVisible();
  await expect(action).toBeDisabled();
  expect(posts).toEqual([{
    path: '/projects/repo/source-imports', key: expect.any(String),
    body: {connection_revision: 3, ref: 'develop', all_static: true},
  }]);
});

test('an already verified ZIP does not require a second upload', async ({page}) => {
  const posts = await fixture(page);
  await page.goto('/projects/repo/scanning?source=zip');
  await page.getByLabel('Архив исходников').setInputFiles(archive);
  await page.getByRole('button', {name: 'Загрузить ZIP'}).click();
  await expect(page.getByText(/Архив проверен/)).toBeVisible();
  await page.getByRole('button', {name: label}).click();
  await expect(page.getByRole('link', {name: /Открыть запуск/})).toBeVisible();
  expect(posts).toHaveLength(2);
  expect(posts[1].body).toEqual({snapshot_id: 'zip', all_static: true});
});

test('normal project access alone does not reveal owner commands', async ({page}) => {
  const posts = await fixture(page, {owner: false});
  for (const source of ['gitlab', 'zip']) {
    await page.goto('/projects/repo/scanning?source=' + source);
    await expect(page.getByText('Движки и наборы правил')).toBeVisible();
    await expect(page.getByRole('button', {name: label})).toHaveCount(0);
  }
  expect(posts).toEqual([]);
});

test('an unavailable mandatory profile prevents the owner shortcut', async ({page}) => {
  const posts = await fixture(page, {blocked: true});
  await page.goto('/projects/repo/scanning?source=zip');
  await page.getByLabel('Архив исходников').setInputFiles(archive);
  await expect(page.getByRole('button', {name: label})).toBeDisabled();
  expect(posts).toEqual([]);
});
