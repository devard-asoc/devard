import {expect, test} from '@playwright/test';

// Saved-state fixtures only. A refresh must not submit an import or a run.
const project = {id: 'fixture', name: 'Example', organization_id: 'example', permissions: [], sources: []};
const profile = {id: 'fixture', languages: []};
const semgrepProfile = {...profile, rule_count: 7, semgrep_language_counts: {javascript: 5, typescript: 2}};
const end = '2026-03-02T12:12:00Z';

function job(scanner: string, status: string, diagnostic: string, exit: number) {
  const attempt = {
    id: scanner + '-attempt', attempt_number: 1, status,
    diagnostic_code: diagnostic, exit_code: exit, finished_at: end,
    ...(scanner === 'semgrep' && {semgrep_coverage: {
      expected_files: 8, scanned_files: 7, error_count: 3, parse_error_count: 2,
    }}),
  };
  return {id: scanner, scanner, required: true, scanner_profile: profile,
    attempts: [attempt], attempt, max_attempts: 1, status, diagnostic_code: '',
    coverage: status === 'succeeded' ? 'partial' : 'error'};
}

test.beforeEach(async ({page}) => {
  const replies: Record<string, unknown> = {
    '/session': {authenticated: true},
    '/me': {username: 'viewer', organizations: []},
    '/notifications': {unread: 0, results: []},
    '/environment-review-requests': {count: 0, results: []},
    '/activity': {running_jobs: 0, queued_jobs: 0},
    '/projects': {results: [project]},
    '/projects/fixture': project,
    '/projects/fixture/overview': {runs: []},
    '/projects/fixture/codeql': {enabled: false, jobs: []},
    '/projects/fixture/build-profile': {can_edit: false, revision: 0, data: {}},
    '/projects/fixture/findings': {results: [], next_cursor: null},
    '/scan-runs/report': {id: 'report', project_id: project.id, snapshot_id: 'snapshot',
      source: {kind: 'zip'}, created_at: end, started_at: end, finished_at: end,
      scanner_profile: semgrepProfile, status: 'failed', coverage: 'error'},
    '/scan-runs/report/gate': {can_evaluate: false, latest: null},
    '/scan-runs/report/jobs': {results: [
      job('semgrep', 'succeeded', '', 0),
      job('codeql', 'failed', 'runner_error', 99),
      job('checkov', 'failed', 'report_rejected', 0),
      job('trivy', 'failed', 'report_missing', 0),
      job('gitleaks', 'failed', 'report_rejected_413', 0),
    ]},
  };
  let stale = true;
  await page.route('**/api/v1/**', async route => {
    const path = new URL(route.request().url()).pathname.slice('/api/v1'.length);
    expect(route.request().method()).toBe('GET');
    if (path === '/scan-runs/report/events') return route.fulfill({status: 204});
    if (path === '/projects/fixture/scan-capabilities') {
      const scanner = stale ? {
        scanner: 'grype', ready: false, blocks_standard_run: true,
        unavailable_code: 'grype_database_expired', database_expires_at: end, profile: null,
      } : {scanner: 'grype', ready: true, profile};
      stale = false;
      return route.fulfill({json: {
        static_scanners: [{scanner: 'syft', ready: true, profile}, scanner,
          {scanner: 'semgrep', ready: true, profile: semgrepProfile}],
        codeql_scope: 'automatic', git_available: false, dast_available: false,
      }});
    }
    expect(Object.hasOwn(replies, path), path).toBe(true);
    return route.fulfill({json: replies[path]});
  });
});

test('explains process failures, report failures and partial parsing in separate cards', async ({page}) => {
  await page.goto('/scan-runs/report');
  await expect(page.locator('#scanner-job-codeql')).toContainText('CodeQL не хватило памяти');
  await expect(page.locator('#scanner-job-checkov')).toContainText('Devard отклонил отчёт при загрузке');
  await expect(page.locator('#scanner-job-trivy')).toContainText('Devard не получил отчёт для проверки');
  await expect(page.locator('#scanner-job-gitleaks')).toContainText('лимит загрузки (HTTP 413)');
  await expect(page.locator('#scanner-job-semgrep')).toContainText('7 из 8 подходящих');
  await expect(page.locator('#scanner-job-semgrep')).toContainText('из них при разборе файлов — 2');
  await page.setViewportSize({width: 390, height: 844});
  await page.getByText('Правила Semgrep по языкам в этом запуске').click();
  await expect(page.locator('.policy-languages li')).toHaveText(['JavaScript 5', 'TypeScript 2']);
  await page.getByRole('link', {name: 'CodeQL', exact: true}).click();
  await expect(page).toHaveURL(/#scanner-job-codeql$/);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test('rechecks expired profiles without starting a scan', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await page.goto('/projects/fixture/scanning?source=zip');
  await page.getByText('Правила утверждённого профиля по языкам').click();
  await expect(page.locator('.policy-languages li')).toHaveText(['JavaScript 5', 'TypeScript 2']);
  const alert = page.getByRole('alert').filter({hasText: 'Стандартный запуск заблокирован'});
  await expect(alert).toContainText('Grype');
  await expect(alert).toContainText('срок действия базы истёк');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await alert.getByRole('button', {name: 'Проверить профили'}).click();
  await expect(alert).toHaveCount(0);
  await expect(page.locator('.engine-card').filter({hasText: 'Grype'})).toContainText('Профиль доступен');
});
