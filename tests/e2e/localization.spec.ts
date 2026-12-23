import {expect, test} from '@playwright/test';

test.use({storageState: {cookies: [], origins: []}, locale: 'ru-RU'});

test('login defaults to English, preserves input on language changes and remembers the selection', async ({page}) => {
  await page.route('**/api/**', route => {
    const request = route.request();
    if (request.method() === 'GET' && new URL(request.url()).pathname === '/api/v1/session') {
      return route.fulfill({json: {authenticated: false, csrf_token: '', auth_mode: 'local', oidc_enabled: true}});
    }
    return route.abort();
  });

  const language = page.getByTestId('language-switch');
  const username = page.locator('#devard-username');
  const locales = {
    en: ['en-US', 'Language', 'Username'],
    uz: ['uz-Latn-UZ', 'Til', 'Login'],
    zh: ['zh-Hans-CN', '语言', '用户名'],
    ru: ['ru-RU', 'Язык', 'Логин'],
  } as const;
  async function expectLanguage(code: keyof typeof locales) {
    const [tag, control, label] = locales[code];
    await expect(language).toHaveValue(code);
    await expect(page.locator('html')).toHaveAttribute('lang', tag);
    await expect(language).toHaveAccessibleName(control);
    await expect(username).toHaveAccessibleName(label);
  }

  await page.goto('/');
  await expectLanguage('en');
  await expect(page.getByRole('heading', {name: 'Sign in to Devard'})).toBeVisible();
  const entered = 'team-Özbek-中文-Проекты';
  await username.fill(entered);
  for (const code of ['uz', 'zh', 'ru'] as const) {
    await language.selectOption(code);
    await expectLanguage(code);
    await expect(username).toHaveValue(entered);
  }
  await page.reload();
  await expectLanguage('ru');
  await expect(page.getByRole('heading', {name: 'Вход в Devard'})).toBeVisible();
});

test('the workspace changes labels in place and keeps repository data and filters intact', async ({page}) => {
  const project = {
    id: 'demo', name: 'Проект Ω', organization_id: 'org', group_id: null,
    sources: [], permissions: [], team_name: '', technology_stack: '',
    language_source: 'gitlab', language_percentages: {Java: 96.5, Python: 3.5},
  };
  const responses: Record<string, unknown> = {
    '/session': {authenticated: true},
    '/me': {username: 'example', organizations: []},
    '/notifications': {unread: 0, results: []},
    '/environment-review-requests': {count: 0, results: []},
    '/activity': {running_jobs: 1, queued_jobs: 0},
    '/projects': {results: [project]},
    '/organizations': {results: []},
    '/project-folders': {results: []},
    '/projects/portfolio': {total: 1, next_page: null, results: [{
      project, owners: ['example'], organization: 'Example', namespace: null,
      scan: null, severity_counts: {info: 2}, gate_status: 'not_evaluated', has_active_run: false,
    }]},
  };
  await page.route('**/api/**', route => {
    const path = new URL(route.request().url()).pathname.slice('/api/v1'.length);
    if (route.request().method() !== 'GET' || !Object.hasOwn(responses, path)) return route.abort();
    return route.fulfill({json: responses[path]});
  });
  await page.goto('/');
  const picker = page.getByTestId('language-switch');
  const row = page.getByTestId('project-demo');
  const input = page.locator('#project-search');
  await expect(picker).toHaveValue('en');
  await expect(row).toContainText('96.5%');
  await input.fill('Devard 2026');
  for (const [code, heading, gate, search] of [
    ['en', 'All projects', 'NOT EVALUATED', 'Search projects'],
    ['uz', 'Barça loyihalar', 'BAHOLANMAGAN', 'Loyihalarni qidiriş'],
    ['zh', '所有项目', '未评估', '搜索项目'],
    ['ru', 'Все проекты', 'NOT EVALUATED', 'Поиск проектов'],
  ]) {
    await picker.selectOption(code);
    await expect(page.locator('h1')).toHaveText(heading);
    await expect(row.locator('.gate-badge')).toHaveText(gate);
    await expect(row.getByRole('heading')).toHaveText(project.name);
    await expect(input).toHaveAccessibleName(search);
    await expect(input).toHaveValue('Devard 2026');
    if (code !== 'ru') expect((await page.locator('main').innerText()).replaceAll(project.name, '')).not.toMatch(/[А-Яа-яЁё]/);
    for (const width of [1280, 390, 320]) {
      await page.setViewportSize({width, height: 840});
      expect(await page.locator('.app-header').evaluate(header => header.scrollWidth <= header.clientWidth)).toBe(true);
      await expect(picker).toBeInViewport();
    }
  }
  await expect(row).toContainText('96,5%');
});

test('a saved language is used on first render, including API validation errors', async ({page}) => {
  await page.addInitScript(() => localStorage.setItem('devard.language', 'zh'));
  await page.route('**/api/**', route => {
    if (new URL(route.request().url()).pathname === '/api/v1/session') {
      return route.fulfill({status: 429, json: {detail: 'Слишком много попыток входа. Повторите позже.'}});
    }
    return route.abort();
  });
  await page.goto('/');
  await expect(page.getByRole('alert')).toHaveText('登录尝试次数过多。请稍后重试。');
  await page.getByTestId('language-switch').selectOption('en');
  await expect(page.getByRole('alert')).toHaveText('Too many sign-in attempts. Try again later.');
});
