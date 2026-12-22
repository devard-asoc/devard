import {expect, test} from '@playwright/test';

const project = {
  id: 'demo', name: 'example/platform/inventory', gitlab_path: 'example/platform/inventory',
  organization_id: 'org', group_id: null, team_name: '', technology_stack: '',
  permissions: [], sources: [], language_source: 'gitlab',
  language_percentages: {Python: 77.6, TypeScript: 19.9, CSS: 1.6, Shell: 0.8, Dockerfile: 0.1, HTML: 0},
};

for (const width of [390, 1440]) {
  test('language strip and full project breakdown at width ' + width, async ({page}) => {
    const errors: string[] = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.setViewportSize({width, height: 900});
    const replies: Record<string, unknown> = {
      session: {authenticated: true}, me: {username: 'viewer', organizations: []},
      notifications: {unread: 0, results: []}, activity: {running_jobs: 0, queued_jobs: 0},
      'environment-review-requests': {count: 0, results: []},
      projects: {results: [project]}, 'projects/demo': project,
      'projects/demo/overview': {runs: [], latest_gate: null, categories: [], trend: [],
        severity_counts: {}, total_findings: 0, active_findings: 0, weekly: {new: 0, resolved: 0}},
      'projects/portfolio': {total: 1, next_page: null, results: [
        {project, owners: [], namespace: null, organization: 'Example', gate_status: 'not_evaluated',
          severity_counts: {}, scan: null, has_active_run: false},
      ]},
    };
    await page.route('**/api/v1/**', route => {
      const key = new URL(route.request().url()).pathname.slice('/api/v1/'.length);
      expect(route.request().method()).toBe('GET');
      return route.fulfill({json: replies[key] ?? {results: []}});
    });
    await page.goto('/?view=list');
    const row = page.getByTestId('project-demo');
    await expect(row.locator('.repo-languages-bar span')).toHaveCount(5);
    await expect(row).not.toContainText('Стек не указан');
    await expect(row).toContainText('77,6%');
    await expect(row).toContainText('ещё 3');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await row.click();
    const chart = page.locator('.repo-languages.card');
    await expect(chart).toContainText('По данным GitLab');
    await expect(chart.locator('li')).toHaveCount(6);
    await expect(chart).toContainText('Dockerfile');
    await expect(chart.locator('li').last()).toContainText('0%');
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    expect(errors).toEqual([]);
  });
}
