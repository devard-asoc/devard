import {msg} from './i18n';
import type {ScannerProfile} from '../../../packages/contracts/client';

const labels: Record<string, string> = {
  javascript: 'JavaScript', typescript: 'TypeScript', cpp: 'C++', csharp: 'C#',
  php: 'PHP', hcl: 'HCL', ocaml: 'OCaml',
};

export function SemgrepPolicySummary({profile, approved = false}: {
  profile?: ScannerProfile | null;
  approved?: boolean;
}) {
  const counts = Object.entries(profile?.semgrep_language_counts ?? {})
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
  if (!counts.length) return null;
  return <details className="policy-languages">
    <summary>{approved ? msg("Правила утверждённого профиля по языкам") : msg("Правила Semgrep по языкам в этом запуске")}</summary>
    <p className="muted">
      {msg("Число правил, в которых указан язык. Одно правило может относиться к нескольким языкам. Это состав профиля. Фактическое покрытие файлов указано в отчёте Semgrep.")}
    </p>
    <ul>{counts.map(([lang, count]) =>
      <li key={lang}><span>{Object.hasOwn(labels, lang) ? labels[lang] : lang.charAt(0).toUpperCase() + lang.slice(1)}</span>
        {' '}<strong>{count}</strong></li>
    )}</ul>
  </details>;
}
