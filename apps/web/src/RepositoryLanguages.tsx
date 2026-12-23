import {localeTag, msg} from './i18n';
import type {Project} from '../../../packages/contracts/client';
import './repository-languages.css';

type LanguageData = Pick<Project, 'language_percentages' | 'repository_languages' | 'language_source' | 'repository_empty'>;
const colors: Record<string, string> = {
  python: '#3d80b5', typescript: '#3178c6', javascript: '#f1e05a', css: '#9559c5',
  shell: '#89e051', dockerfile: '#5d8597', html: '#e65b3d', java: '#c98249',
  kotlin: '#a97bff', dart: '#43cada', go: '#00add8', ruby: '#e35758',
  'c#': '#58af4b', 'c++': '#f384af', c: '#a8afbe', php: '#8892bf',
  swift: '#f57543', rust: '#dea584', vue: '#41b883', scss: '#c6538c',
  sql: '#e38c00', scala: '#df4c4d', groovy: '#58aac9', yaml: '#ec6576',
};

function colorFor(name: string) {
  const key = name.toLowerCase();
  if (Object.hasOwn(colors, key)) return colors[key];
  // Keep unfamiliar languages the same color across projects, independent of rank.
  let hue = 0;
  for (const char of key) hue = (hue * 31 + char.charCodeAt(0)) % 360;
  return `hsl(${hue} 60% 64%)`;
}

function percent(value: number) {
  const number = new Intl.NumberFormat(localeTag, {maximumFractionDigits: 2});
  return value > 0 && value < 0.01 ? '<' + number.format(0.01) + '%' : number.format(value) + '%';
}

export function RepositoryLanguages({project, compact = false}: {
  project: LanguageData;
  compact?: boolean;
}) {
  const shares = Object.entries(project.language_percentages ?? {});
  const total = shares.reduce((sum, [, value]) => sum + value, 0);
  // GitLab rounds individual shares. Never turn missing or inconsistent values into a chart.
  const measured = total >= 99.5 && total <= 100.5 &&
    shares.every(([name, value]) => name.trim() && Number.isFinite(value) && value >= 0 && value <= 100);
  const languages = measured
    ? shares.sort(([a, x], [b, y]) => y - x || a.localeCompare(b))
      .map(([name, value]) => ({name, color: colorFor(name), share: percent(value), value}))
    : [...new Set(project.repository_languages ?? [])].filter(name => name.trim())
      .map(name => ({name, color: colorFor(name), share: '', value: 0}));
  if (!languages.length) {
    if (!project.repository_empty) return null;
    if (compact) return <span className="repo-empty">{msg("Репозиторий пуст")}</span>;
    return <section className="card repo-languages">
      <div className="repo-languages-heading"><h2>{msg("Языки репозитория")}</h2><small>{msg("По данным GitLab")}</small></div>
      <p className="muted">{msg("Репозиторий пуст. После первого коммита обновите подключение или импортируйте исходники.")}</p>
    </section>;
  }

  const source = project.language_source === 'snapshot'
    ? measured ? msg("Оценка по размеру распознанных файлов снимка") : msg("По файлам снимка")
    : project.language_source === 'gitlab' ? msg("По данным GitLab") : '';
  const visible = compact ? languages.slice(0, 3) : languages;
  const chart = <>
    {measured && <div className="repo-languages-bar" aria-hidden="true">
      {languages.filter(language => language.value > 0).map(({name, color, value}) =>
        <span key={name} style={{backgroundColor: color, flexGrow: value}}/>
      )}
    </div>}
    <ul className="repo-languages-legend">
      {visible.map(({name, color, share}) => <li key={name}>
        <span className="repo-language-dot" aria-hidden="true" style={{backgroundColor: color}}/>
        <bdi>{name}</bdi>
        {share && <span className="repo-language-percent">{share}</span>}
      </li>)}
      {visible.length < languages.length &&
        <li className="repo-languages-more">{msg("ещё")} {languages.length - visible.length}</li>}
    </ul>
  </>;

  if (compact) {
    const breakdown = languages.map(({name, share}) => share ? name + ' ' + share : name).join(' · ');
    const label = [msg("Языки репозитория"), source, breakdown].filter(Boolean).join(' · ');
    return <div className="repo-languages compact" role="img" aria-label={label} title={label}>{chart}</div>;
  }
  return <section className="card repo-languages">
    <div className="repo-languages-heading">
      <h2>{msg("Языки репозитория")}</h2>
      {source && <small>{source}</small>}
    </div>
    {chart}
  </section>;
}
