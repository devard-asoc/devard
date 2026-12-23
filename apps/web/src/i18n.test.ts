import {afterEach, expect, it, vi} from 'vitest';
import {api, statuses} from './api';
import {projectCount} from './ProjectFolders';
import {defaultLanguage, language, languageKey, msg, savedLanguage, selectLanguage, severityLabel} from './i18n';
import en from './locales/en.json';
import uz from './locales/uz.json';
import zh from './locales/zh.json';

afterEach(async () => {
  vi.unstubAllGlobals();
  await selectLanguage('ru', false);
});

it('starts in English and ignores missing, corrupt or blocked preferences', async () => {
  expect(defaultLanguage).toBe('en');
  for (const value of [null, '', 'constructor', '__proto__', 'fr']) {
    vi.stubGlobal('localStorage', {getItem: () => value});
    expect(savedLanguage()).toBe('en');
  }
  const blocked = () => { throw new Error('Storage blocked'); };
  vi.stubGlobal('localStorage', {getItem: blocked, setItem: blocked});
  expect(savedLanguage()).toBe('en');
  await selectLanguage('uz');
  expect(language).toBe('uz');
});

it('uses only the most recent selection when translations are loading', async () => {
  const setItem = vi.fn();
  vi.stubGlobal('localStorage', {setItem});
  await Promise.all([selectLanguage('zh'), selectLanguage('uz'), selectLanguage('en')]);
  expect(setItem.mock.calls).toEqual([[languageKey, 'en']]);
  expect(language).toBe('en');
});

it('keeps all catalogs in sync and preserves every substitution', () => {
  const tokens = (value: string) => (value.match(/\{\d+\}/g) ?? []).sort().join(',');
  const keys = Object.keys(en).sort();
  for (const catalog of [en, uz, zh]) {
    expect(Object.keys(catalog).sort()).toEqual(keys);
    const invalid = Object.entries(catalog).filter(([source, translation]) =>
      !translation.trim() || /[А-Яа-яЁё\u200B]/.test(translation) || tokens(source) !== tokens(translation));
    expect(invalid).toEqual([]);
  }
  const text = Object.values(uz).join(' ');
  expect(text).not.toMatch(/[oOgG][‘’ʻ'ʼ]|[İıȘș]/);
  for (const letter of 'öğşç') expect(text).toContain(letter);
});

it('refreshes shared labels and formats project counts without translating interpolated data', async () => {
  const name = 'Главная {0} $&';
  await selectLanguage('en', false);
  expect(statuses.queued).toBe('Queued');
  expect(projectCount(1)).toBe('1 project');
  expect(projectCount(2)).toBe('2 projects');
  expect(msg('{0} проект', name)).toBe(name + ' project');
  await selectLanguage('uz', false);
  expect(statuses.queued).toBe('Navbatda');
  expect(projectCount(5)).toBe('5 ta loyiha');
  await selectLanguage('zh', false);
  expect(statuses.queued).toBe('排队中');
  expect(severityLabel('critical')).toBe('严重');
  expect(projectCount(12)).toBe('12 个项目');
  await selectLanguage('ru', false);
  expect([1, 2, 11, 21].map(projectCount)).toEqual(['1 проект', '2 проекта', '11 проектов', '21 проект']);
});

it('localizes known server diagnostics and preserves unknown details', async () => {
  await selectLanguage('en', false);
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({
    username: ['Слишком много попыток входа. Повторите позже.', 'Diagnostic #1234'],
  }), {status: 429})));
  const result = api('/session');
  await expect(result).rejects.toMatchObject({
    status: 429, message: 'username: Too many sign-in attempts. Try again later. · username: Diagnostic #1234',
  });
  await selectLanguage('zh', false);
  await expect(result).rejects.toMatchObject({
    status: 429, message: 'username: 登录尝试次数过多。请稍后重试。 · username: Diagnostic #1234',
  });
});
