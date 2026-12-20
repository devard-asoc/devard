import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import { login } from './auth';

const root = path.resolve(process.cwd(), '../..');
test('native GitLab release receipt and manual MR source are visible', async ({ page }) => {
  test.skip(process.env.APPSEC_GITLAB_RELEASE_E2E !== '1', 'Requires the accepted local protected release');
  const config = JSON.parse(fs.readFileSync(path.join(root, '.local/dev-env.json'), 'utf8'));
  const project = JSON.parse(fs.readFileSync(path.join(root, '.local/gitlab-selfhosted/state.json'), 'utf8'));
  const proof = JSON.parse(fs.readFileSync(path.join(root, '.local/evidence/gitlab-release-publisher.json'), 'utf8'));
  await login(page, 'owner', config.APPSEC_DEMO_PASSWORD);
  await page.goto('/projects/' + project.project_id + '/scanning');
  await page.getByRole('button', { name: 'GitLab', exact: true }).click();
  await page.getByLabel('Шаблон GitLab', { exact: true }).selectOption('head');
  await expect(page.getByLabel('Номер MR в целевом проекте')).toBeVisible();
  await expect(page.getByLabel('Точный SHA выбранного ref')).toHaveAttribute('required', '');
  await page.getByRole('button', { name: 'GitLab CI', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Публикация через ASOC' })).toBeVisible();
  const receipt = page.getByRole('listitem').filter({ hasText: 'Опубликован' }).filter({ hasText: proof.tag });
  await expect(receipt).toContainText('Pipeline #' + proof.pipeline_id);
  await expect(page.getByRole('button', { name: 'Опубликовать ' + proof.tag + ' в GitLab' })).toHaveCount(0);
  await page.getByLabel('Защищённый тег', { exact: true }).fill(proof.tag);
  await page.getByLabel('Ожидаемый SHA', { exact: true }).fill('0'.repeat(40));
  await page.getByRole('button', { name: 'Проверить тег', exact: true }).click();
  await expect(page.getByText('Тег указывает на другой коммит.')).toBeVisible();
});
