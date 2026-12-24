import type {Detail, FindingEnrichment, Occurrence} from '../../../packages/contracts/client';
import {language, msg} from './i18n';
import {approved} from './FindingKnowledge';
import './finding-rules.css';

const scannerNames = new Map([
  ['semgrep', 'Semgrep'], ['codeql', 'CodeQL'], ['gitleaks', 'Gitleaks'],
  ['grype', 'Grype'], ['trivy', 'Trivy'], ['osv', 'OSV-Scanner'], ['checkov', 'Checkov'],
  ['zap', 'OWASP ZAP'], ['nuclei', 'Nuclei'], ['nikto', 'Nikto'], ['sonar', 'SonarQube'],
]);
const advisoryScanners = new Set(['grype', 'trivy', 'osv']);

export function ruleLabel(scanner: string, template = false) {
  if (template || ['zap', 'nuclei', 'nikto'].includes(scanner)) return msg("Шаблон проверки");
  if (advisoryScanners.has(scanner)) return msg("Бюллетень");
  return scanner === 'codeql' ? msg("Запрос CodeQL") : msg("Правило");
}

type Props = {
  finding: Pick<Detail, 'rule_id' | 'path' | 'occurrences' | 'dynamic' | 'codeql'>;
  data?: Pick<FindingEnrichment, 'evidence' | 'knowledge'>;
  runId: string | null;
};

type Match = {
  scanner: string;
  rule: string;
  version?: string | null;
  runId?: string | null;
  location?: Occurrence['location'];
  template?: boolean;
  description?: string;
  digest?: string;
  cwe?: string;
};

function recordedRules({finding, data, runId}: Props) {
  const matches = new Map<string, Match>();
  // The detail history is newest first. A run selected in the UI can also be
  // present only in enrichment, beyond the history limit.
  function add(item: Match) {
    if (runId && item.runId !== runId) return;
    const key = JSON.stringify([item.scanner, item.rule]);
    if (!matches.has(key)) matches.set(key, item);
  }
  const ruleOf = (o: Occurrence) => o.location.rule_id || finding.rule_id;
  for (const e of data?.evidence ?? []) {
    const dynamic = finding.dynamic?.find(d => d.id === e.observation_id);
    const occurrence = finding.occurrences.find(o =>
      o.provenance.scanner === e.scanner && o.provenance.run_id === e.run_id &&
      o.snapshot_id === e.snapshot_id && ruleOf(o) === e.rule);
    const personal = e.scanner === 'codeql' && !e.run_id
      ? finding.codeql?.find(o => o.snapshot_id === e.snapshot_id) : undefined;
    add({
      scanner: e.scanner, rule: e.rule || finding.rule_id, runId: e.run_id,
      version: e.version || occurrence?.provenance.scanner_version,
      location: occurrence?.location ?? (personal && {...personal, end_line: personal.start_line}),
      digest: occurrence?.provenance.rules_sha256,
      template: !!dynamic || (e.snapshot_id === null && !!e.run_id),
      description: dynamic?.description,
      cwe: dynamic?.cwe,
    });
  }
  for (const o of finding.occurrences) {
    add({scanner: o.provenance.scanner, rule: ruleOf(o), version: o.provenance.scanner_version,
      runId: o.provenance.run_id, digest: o.provenance.rules_sha256, location: o.location});
  }
  for (const d of finding.dynamic ?? []) {
    if (data?.evidence.some(e => e.observation_id === d.id)) continue;
    add({scanner: d.scanner, rule: finding.rule_id, template: true, runId: d.run_id,
      description: d.description, cwe: d.cwe});
  }
  const personal = finding.codeql?.[0];
  if (personal) add({scanner: 'codeql', rule: finding.rule_id, runId: null,
    location: {...personal, end_line: personal.start_line}});
  return [...matches.values()];
}

function matchContext({location: loc, scanner, template}: Match, path: string) {
  if (!loc || template) return null;
  if (advisoryScanners.has(scanner)) {
    return loc.package_name && msg("Зависимость · {0}", [loc.package_name, loc.package_version].filter(Boolean).join(' '));
  }
  if (loc.resource) return msg("Ресурс · {0}", loc.resource);
  const start = loc.start_line;
  const range = start ? ':' + start + (loc.end_line && loc.end_line !== start ? '–' + loc.end_line : '') : '';
  return (loc.path || path) && msg("Совпадение · {0}", (loc.path || path) + range);
}

export function FindingRules(props: Props) {
  const {finding, data, runId} = props;
  const matches = recordedRules(props);
  const entries = data?.knowledge?.entries.filter(approved) ?? [];
  function weakness(id: string) {
    const rows = entries.filter(entry => entry.scope === 'weakness' && entry.identifier === id);
    const name = (rows.find(row => row.language === language) ?? rows.find(row => row.language === 'en'))?.title;
    return name ? id + ' · ' + name : id;
  }
  return <section className="finding-rules" aria-label={msg("Основание находки")}>
    <h2>{msg("Основание находки")}</h2>
    {matches.length === 0 && <p>{runId
      ? msg("Нет данных о правиле для выбранного запуска.")
      : <>{msg("Правило")} <code>{finding.rule_id || msg("Не указано")}</code></>}</p>}
    {matches.map(item => {
      const {scanner, rule, location, template} = item;
      const advisory = advisoryScanners.has(scanner);
      const label = ruleLabel(scanner, template);
      const context = matchContext(item, finding.path);
      const reference = entries.find(entry =>
        entry.identifier === rule && entry.scope === (advisory ? 'advisory' : 'practice'));
      const cwes = item.cwe ? [item.cwe] : location?.cwes ?? [];
      const description = item.description || reference?.description;
      return <div className="rule-match" key={JSON.stringify([scanner, rule])}>
        <div className="rule-identity">
          <strong>{scannerNames.get(scanner) || scanner || msg("Сканер не указан")} {item.version}</strong>
          <span>{label} <code>{rule || msg("Не указано")}</code></span>
          {item.runId && !template && <a href={'/scan-runs/' + encodeURIComponent(item.runId)}>
            {msg("Запуск")} {item.runId.slice(0, 8)}
          </a>}
          {item.runId === null && scanner === 'codeql' && <small>{msg("Персональная проверка")}</small>}
        </div>
        {description && <p>{description}</p>}
        <div className="rule-context">
          {context && <span>{context}</span>}
          {advisory && location?.vulnerability_id && location.vulnerability_id !== rule &&
            <code>{location.vulnerability_id}</code>}
          {cwes.map(id => <span key={id}>{weakness(id)}</span>)}
        </div>
        {item.digest && !advisory && /^[a-f0-9]{64}$/i.test(item.digest) &&
          <details><summary>{msg("Набор правил · SHA-256")}</summary><code>{item.digest}</code></details>}
      </div>;
    })}
  </section>;
}
