import {expect, test} from '@playwright/test';

const project = {
  id: 'example', name: 'example-service', organization_id: 'org', group_id: null,
  permissions: [], sources: [], technology_stack: '', team_name: '', language_source: 'gitlab',
  language_percentages: {Java: 100},
};
const profile = {id: 'example-profile', languages: ['java'], rule_count: 100};
const run = {
  id: 'test-run', project_id: project.id, snapshot_id: 'snapshot', source: {kind: 'zip'},
  status: 'partial', coverage: 'partial', scanner_profile: profile,
  created_at: '2026-01-01T10:00:00Z', started_at: '2026-01-01T10:00:00Z', finished_at: '2026-01-01T10:06:00Z',
};
const jobs = ['semgrep', 'codeql', 'syft', 'trivy'].map(scanner => ({
  id: scanner, scanner, status: 'succeeded', coverage: ['syft', 'trivy'].includes(scanner) ? 'partial' : 'complete',
  depends_on: scanner === 'trivy' ? 'syft' : null, diagnostic_code: '', required: true,
  attempt: null, attempts: [], max_attempts: 1, scanner_profile: profile,
  severity_counts: scanner === 'codeql' ? {info: 5} : {},
}));
const inventory = {
  id: 'inventory', run_id: run.id, artifact_id: 'report', spec_version: '1.7', component_count: 7,
  coverage: 'partial', warnings: ['unresolved_components'], provenance: {scanner: 'syft'},
  unresolved_version_count: 5, missing_purl_count: 0, unresolved_component_count: 5,
};
const findings = Array.from({length: 5}, (_,i) => ({
  id: String(i), title: 'Quality note ' + i, path: 'example', rule_id: 'quality',
  status: 'open', disposition: 'active', severity: 'info', scanners: ['codeql'], cwes: [],
  created_at: run.created_at,
}));

for (const width of [390, 1440]) {
  test('five informational findings and partial inventory at ' + width, async ({page}) => {
    const errors: string[] = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.setViewportSize({width, height: 940});
    const replies: Record<string, unknown> = {
      session: {authenticated: true}, me: {username: 'viewer', organizations: []},
      notifications: {unread: 0, results: []}, activity: {running_jobs: 0, queued_jobs: 0},
      'environment-review-requests': {count: 0, results: []},
      projects: {results: [project]}, 'projects/example': project,
      'projects/example/overview': {
        runs: [{run, jobs_total: 4, jobs_finished: 4, severity_counts: {info: 5}}], latest_gate: null,
        categories: [{name:'SAST',count:5}], trend: [], severity_counts: {info: 5}, total_findings: 5,
        active_findings: 5, weekly: {new: 5, resolved: 0},
      },
      'projects/example/findings': {results: findings, next_cursor: null},
      'projects/example/codeql': {enabled: false, jobs: []},
      'scan-runs/test-run': run, 'scan-runs/test-run/jobs': {results: jobs},
      'scan-runs/test-run/gate': {latest: null}, 'scan-runs/test-run/sbom': inventory,
      'sboms/inventory/components': {results: [{
        id: 'pkg', ref: 'component', name: 'Example', licenses: [], version_status: 'placeholder',
        version: 'UNKNOWN', purl: 'pkg:maven/example/component',
      }], next_cursor: null},
    };
    await page.route('**/api/v1/**', route => {
      const key = new URL(route.request().url()).pathname.slice('/api/v1/'.length);
      expect(route.request().method()).toBe('GET');
      return route.fulfill({json: replies[key] ?? {results: []}});
    });
    const fits = async () => expect(await page.evaluate(() =>
      document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.goto('/projects/example');
    await expect(page.locator('.kpi-info strong')).toHaveText('5');
    await expect(page.locator('.kpi-unknown strong')).toHaveText('0');
    await fits();
    await page.locator('.kpi-info').click();
    await expect(page).toHaveURL(/findings\?active_only=true&severity=info/);
    await expect(page.getByText('Quality note 4')).toBeVisible();
    await page.goto('/scan-runs/test-run');
    await expect(page.locator('.run-coverage')).toContainText('5 из 7');
    await expect(page.locator('#scanner-job-codeql')).toContainText('5 Info');
    await expect(page.locator('#scanner-job-semgrep')).toContainText('находок — 0');
    await expect(page.locator('#run-sbom')).toContainText('Не определена');
    await fits();
    await page.locator('#scanner-job-codeql a').first().click();
    await expect(page).toHaveURL(/findings\?run_id=test-run&scanner=codeql/);
    await expect(page.getByText('Quality note 4')).toBeVisible();
    await page.getByRole('button',{name:'Все запуски'}).click();
    await expect(page).toHaveURL(/findings\?scanner=codeql/);
    await fits();
    expect(errors).toEqual([]);
  });
}
