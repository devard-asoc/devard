import {QueryClient, QueryClientProvider} from '@tanstack/react-query';
import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {Portfolio, Project, ProjectFolder} from '../../../packages/contracts/client';
import {folderParams, projectCount, ProjectOptions} from './ProjectFolders';
import {Projects} from './Projects';

function folder(path: string, count: number, org = 'store'): ProjectFolder {
  return {path, organization_id: org, organization: org, gitlab: true, manual: false, project_count: count};
}

function project(id: string, path: string): Project {
  const name = path ? path + '/' + id : id;
  return {
    id, name, organization_id: 'store', group_id: null, permissions: [], sources: [],
    team_name: '', technology_stack: '', gitlab_path: path ? name : null, folder_path: path,
  };
}

function render(params: string, projects: Project[], owner = false) {
  const client = new QueryClient();
  const data: Portfolio = {
    total: projects.length, next_page: null,
    results: projects.map(p => ({
      project: p, owners: [], organization: 'store', namespace: null, scan: null,
      severity_counts: {}, gate_status: 'not_evaluated', has_active_run: false,
    })),
  };
  client.setQueryData(['portfolio', params], data);
  client.setQueryData(['project-folders'], {results: [
    folder('Web & API', 3), folder('Web & API/team', 2), folder('Web & API/team/shared', 1),
    folder('Web & API', 1, 'second'), folder('Web & API/other', 1, 'second'),
  ]});
  client.setQueryData(['organizations'], {results: [{id: 'store', name: 'Demo', can_create_project: owner}]});
  const html = renderToStaticMarkup(
    <MemoryRouter initialEntries={['/?' + params]}>
      <QueryClientProvider client={client}><Projects/></QueryClientProvider>
    </MemoryRouter>
  );
  client.clear();
  return html;
}

it('lists only top-level folders and root projects and includes descendants once', () => {
  const html = render('', [project('Archive', '')]);
  expect(html.match(/class="folder-tile"/g)).toHaveLength(2);
  expect(html).toContain('5 проектов');
  expect(html).toContain('Вне папок');
  expect(html).toContain('Archive');
  expect(html).toContain('organization_id=second&amp;folder=Web+%26+API');
  expect(html).not.toContain('Создать папку');
  expect(html).not.toContain('Переместить проекты');
});

it('keeps sibling organizations apart and exposes management only in the owned folder', () => {
  const params = folderParams('store', 'Web & API').toString();
  const html = render(params, [project('frontend', 'Web & API')], true);
  expect(html.match(/class="folder-tile"/g)).toHaveLength(1);
  expect(html).toContain('organization_id=store&amp;folder=Web+%26+API%2Fteam');
  expect(html).not.toContain('%2Fshared');
  expect(html).not.toContain('other');
  expect(html).toContain('3 проекта');
  expect(html).toContain('>frontend</h2>');
  expect(html).toContain('Создать папку');
  expect(html).toContain('Переместить проекты');
  const foreign = render(folderParams('second', 'Web & API').toString(), [], true);
  expect(foreign).not.toContain('Переместить проекты');
});

it('shows project paths in search and list views with no unrelated folder tiles', () => {
  for (const params of ['q=web', 'gate=fail', 'view=list']) {
    const html = render(params, [project('frontend', 'Web & API')]);
    expect(html).not.toContain('class="folder-tile"');
    expect(html).toContain('Web &amp; API/frontend');
    expect(html).toContain('1 проект');
  }
});

it('groups the project switcher by location, sorts natural numbers and retains project IDs', () => {
  const projects = [project('app10', 'team'), project('app2', 'team'), project('local', '')];
  const html = renderToStaticMarkup(<select><ProjectOptions projects={projects}/></select>);
  expect(html).toContain('<optgroup label="Вне папок">');
  expect(html).toContain('<optgroup label="team">');
  expect(html.indexOf('value="app2"')).toBeLessThan(html.indexOf('value="app10"'));
  expect(projects[0].id).toBe('app10');
});

it('uses the correct project count label for totals and teen numbers', () => {
  expect([0, 1, 3, 11, 14, 21, 122].map(projectCount)).toEqual([
    '0 проектов', '1 проект', '3 проекта', '11 проектов', '14 проектов', '21 проект', '122 проекта',
  ]);
});
