import {renderToStaticMarkup} from 'react-dom/server';
import {MemoryRouter} from 'react-router-dom';
import {expect, it} from 'vitest';
import type {DefenseGroup, DefenseReview} from '../../../packages/contracts/client';
import {DefenseReviewBody} from './DefenseReview';
import {defensePlans} from './defensePlans';
import {selectLanguage} from './i18n';

const group: DefenseGroup = {
  id: 'g1', basis: 'confirmed', size: 2, areas: ['access', 'data'], joint_impacts: ['privacy'],
  members: [
    {id: 'a', record: null, title: '<input>', number: 1, areas: ['access'], related: [2], related_count: 1, severity: 'high'},
    {id: 'b', record: null, title: 'Stored title', number: 2, areas: ['data'], related: [1], related_count: 1, severity: 'low'},
  ],
};

function render(overrides: Partial<DefenseReview> = {}, focus = false) {
  const review: DefenseReview = {
    total: 5, active: 2, resolved: 1, false_positive: 2,
    counts: {confirmed: 1, hypothesis: 0, shared: 0, single: 0},
    kind: 'confirmed', page: 1, pages: 1, groups: [group], ...overrides,
  };
  return renderToStaticMarkup(<MemoryRouter>
    <DefenseReviewBody project="Demo" review={review} focus={focus ? {id: 'g1', from: 1} : undefined} go={() => {}}/>
  </MemoryRouter>);
}

it('shows direct, undirected links, conditional impact and all stages of the defensive plan', () => {
  const html = render();
  for (const text of ['В обзоре 2 из 5', 'Устранено 1', 'Ложные срабатывания 2',
    'Прямые связи с №2', 'Прямые связи с №1', 'Возможный общий ущерб', 'Если обе проблемы',
    'Временная мера', 'Как исправить', 'Как проверить', 'href="/findings/a"', '&lt;input&gt;']) {
    expect(html).toContain(text);
  }
  expect(html).not.toContain('<input>');
  expect(render({groups: [{...group, joint_impacts: []}]})).not.toContain('Возможный общий ущерб');
});

it('keeps hypotheses and remediation suggestions separate from confirmed impact', () => {
  const hypothesis = render({kind: 'hypothesis', groups: [{...group, basis: 'hypothesis', joint_impacts: []}]});
  expect(hypothesis).toContain('Связь требует проверки');
  expect(hypothesis).not.toContain('Возможный общий ущерб');
  const shared = render({kind: 'shared', groups: [{...group, basis: 'component', joint_impacts: []}]});
  expect(shared).toContain('Одна версия компонента в одном снимке');
  expect(shared).not.toContain('Связи подтверждены аналитиком');
});

it('distinguishes group pagination from all members of one group', () => {
  const groups = [{...group, size: 23}];
  expect(render({groups})).toContain('Открыть всю группу');
  const focused = render({groups, page: 2, pages: 2}, true);
  expect(focused).toContain('Страница 2 из 2');
  expect(focused).toContain('К списку групп');
  expect(focused).not.toContain('Открыть всю группу');
});

it('avoids guessing impact for missing evidence or a project without active findings', () => {
  const html = render({kind: 'single', groups: [{...group, basis: 'single', size: 1, areas: ['review'],
    members: [{...group.members[0], areas: ['review'], related: [], related_count: 0}], joint_impacts: []}]});
  expect(html).toContain('Данных недостаточно для оценки ущерба');
  const empty = render({active: 0, total: 3, groups: []});
  expect(empty).toContain('В проекте нет активных находок.');
  expect(empty).not.toContain('Как исправить');
});

it('updates all remediation plans with the language, preserving finding titles', async () => {
  try {
    for (const language of ['en', 'uz', 'zh'] as const) {
      await selectLanguage(language, false);
      expect(render()).toContain('Stored title');
      for (const plan of Object.values(defensePlans)) {
        for (const text of Object.values(plan)) {
          expect(text.trim()).not.toBe('');
          expect(text).not.toMatch(/[А-Яа-яЁё]/);
        }
      }
    }
  } finally {
    await selectLanguage('ru', false);
  }
});
