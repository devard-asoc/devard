import {useSyncExternalStore} from 'react';
import english from './locales/en.json';

// Source messages in the application are Russian or English. Never translate
// project names, findings, snippets or other fields supplied by users.
export const languages = {
  en: {name: 'English', code: 'EN', tag: 'en-US', label: 'Language'},
  uz: {name: 'Özbekça', code: 'UZ', tag: 'uz-Latn-UZ', label: 'Til'},
  zh: {name: '简体中文', code: '中', tag: 'zh-Hans-CN', label: '语言'},
  ru: {name: 'Русский', code: 'RU', tag: 'ru-RU', label: 'Язык'},
} as const;
export type Language = keyof typeof languages;
type Catalog = Record<string, string>;

export const languageKey = 'devard.language';
export const defaultLanguage: Language = 'en';
export let language: Language = defaultLanguage;
export let localeTag: string = languages[language].tag;
let catalog: Catalog = english;
let requestId = 0;
const tables = new Set<() => void>();
const listeners = new Set<() => void>();

function subscribe(fn: () => void) {
  listeners.add(fn);
  return () => { listeners.delete(fn); };
}

export function useLanguage() {
  return useSyncExternalStore(subscribe, () => language, () => language);
}

export function savedLanguage(): Language {
  try {
    const value = localStorage.getItem(languageKey);
    if (value && Object.hasOwn(languages, value)) return value as Language;
  } catch { /* Private browsing may block storage. */ }
  return defaultLanguage;
}

export async function selectLanguage(next: Language, remember = true) {
  if (!Object.hasOwn(languages, next)) return;
  const id = ++requestId;
  const messages: Catalog = next === 'uz' ? (await import('./locales/uz.json')).default
    : next === 'zh' ? (await import('./locales/zh.json')).default
    : next === 'ru' ? {} : english;
  if (id !== requestId) return;
  language = next;
  catalog = messages;
  localeTag = languages[next].tag;
  if (typeof document !== 'undefined') document.documentElement.lang = localeTag;
  if (remember) {
    try { localStorage.setItem(languageKey, next); } catch { /* The current tab still works. */ }
  }
  for (const update of tables) update();
  for (const update of listeners) update();
}

// Rebuild static option lists in import order before React renders the new
// language. Shared exports and form values retain their identities.
export function labelTable<T extends object>(build: () => T): T {
  const table = build();
  tables.add(() => { Object.assign(table, build()); });
  return table;
}

export function msg(source: string, ...values: unknown[]): string {
  const text = Object.hasOwn(catalog, source) ? catalog[source] : source;
  return values.length
    ? text.replace(/\{(\d+)\}/g, (token, index) => Number(index) < values.length ? String(values[Number(index)]) : token)
    : text;
}

// Severity identifiers remain stable in filters, URLs, CSS classes and API calls.
const severityNames: Record<string, string> = {
  critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info', unknown: 'Unknown',
};
export function severityLabel(value: string, uppercase = true) {
  const localized = (language === 'zh' || language === 'uz') && Object.hasOwn(severityNames, value);
  const text = localized ? msg(severityNames[value]) : value;
  return uppercase ? text.toLocaleUpperCase(localeTag) : text;
}
