import {useState} from 'react';
import {languages, selectLanguage, useLanguage, type Language} from './i18n';
import './language-menu.css';

export function LanguageMenu({compact = false}: {compact?: boolean}) {
  const active = useLanguage();
  const {label, name, code} = languages[active];
  const [failed, setFailed] = useState(false);
  return <div className={'language-switch' + (compact ? ' compact' : '')}>
    <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true">
      <circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>
    </svg>
    <span aria-hidden="true">{compact ? code : name}</span>
    <svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true"><path d="M2 4l4 4 4-4"/></svg>
    <select aria-label={label} title={label} data-testid="language-switch" value={active} onChange={event => {
      setFailed(false);
      void selectLanguage(event.target.value as Language).catch(() => setFailed(true));
    }}>
      {Object.entries(languages).map(([value, option]) =>
        <option key={value} value={value} lang={option.tag}>{option.name}</option>)}
    </select>
    {failed && <span role="alert">{({
      en: 'Could not load the language. Try again.',
      ru: 'Не удалось загрузить язык. Повторите попытку.',
      uz: 'Til yuklanmadi. Qayta urinib köring.',
      zh: '无法加载语言，请重试。',
    })[active]}</span>}
  </div>;
}
