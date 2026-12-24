import type {Detail, FindingEnrichment, Occurrence} from '../../../packages/contracts/client';
import {language, msg} from './i18n';
import {approved} from './FindingKnowledge';
import {gitlabSourceLink, hasLocalSource, sourceAnchor, sourceRange} from './findingSourceLink';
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
  finding: Pick<Detail, 'rule_id' | 'path' | 'occurrences' | 'dynamic' | 'codeql'> & Partial<Pick<Detail, 'id' | 'title'>>;
  data?: Pick<FindingEnrichment, 'evidence' | 'knowledge'> & Partial<Pick<FindingEnrichment, 'source_access'>>;
  onSource?: (anchor: string) => void;
  runId: string | null;
};

type Match = {
  scanner: string;
  rule: string;
  version?: string | null;
  runId?: string | null;
  occurrence?: Occurrence;
  personal?: NonNullable<Detail['codeql']>[number];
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
      o.snapshot_id === e.snapshot_id && ruleOf(o) === e.rule &&
      (!o.observation_id || o.observation_id === e.observation_id));
    const personal = e.scanner === 'codeql' && !e.run_id
      ? finding.codeql?.find(o => o.snapshot_id === e.snapshot_id &&
          (!o.observation_id || o.observation_id === e.observation_id)) : undefined;
    add({
      scanner: e.scanner, rule: e.rule || finding.rule_id, runId: e.run_id,
      occurrence, personal,
      version: e.version || occurrence?.provenance.scanner_version,
      location: occurrence?.location ?? (personal && {...personal, end_line: personal.start_line}),
      digest: occurrence?.provenance.rules_sha256,
      template: !!dynamic || (e.snapshot_id === null && !!e.run_id),
      description: dynamic?.description,
      cwe: dynamic?.cwe,
    });
  }
  for (const o of finding.occurrences) {
    add({occurrence: o, scanner: o.provenance.scanner, rule: ruleOf(o), version: o.provenance.scanner_version,
      runId: o.provenance.run_id, digest: o.provenance.rules_sha256, location: o.location});
  }
  for (const d of finding.dynamic ?? []) {
    if (data?.evidence.some(e => e.observation_id === d.id)) continue;
    add({scanner: d.scanner, rule: d.template_id || finding.rule_id, template: true, runId: d.run_id,
      description: d.description, cwe: d.cwe});
  }
  const personal = finding.codeql?.[0];
  if (personal) add({personal, scanner: 'codeql', rule: finding.rule_id, runId: null,
    location: {...personal, end_line: personal.start_line}});
  return [...matches.values()];
}

function ruleReason(item: Match) {
  const {scanner, location: loc, template, occurrence} = item;
  if (template) return item.description;
  if (advisoryScanners.has(scanner) && loc?.package_name && loc.package_version) {
    return msg("Сканер связал пакет {0} с указанным бюллетенем.", loc.package_name + ' ' + loc.package_version);
  }
  if (!loc) return;
  if (scanner === 'checkov') return msg("Настройка ресурса не прошла проверку политики Checkov.");
  if (scanner === 'gitleaks') return msg("Значение совпало с признаками секрета в правиле. Действительность ключа не проверялась.");
  if (scanner === 'codeql') return msg("Запрос CodeQL вернул совпадение в указанном месте.");
  switch (occurrence?.rule_basis?.kind) {
    case 'flow': return msg("Semgrep обнаружил поток данных от источника к месту использования по условиям правила.");
    case 'alternatives': return msg("Код совпал с одним из шаблонов правила Semgrep.");
    case 'combined': return msg("Код удовлетворяет совокупности условий правила Semgrep.");
    case 'pattern': return msg("Структура кода совпала с шаблоном правила Semgrep.");
  }
}

function RuleSource({item, finding, data, onSource}: Props & {item: Match}) {
  const {scanner, occurrence, personal, location: loc} = item;
  if (!loc || item.template || ['grype', 'trivy'].includes(scanner)) return null;
  const path = loc.path || finding.path;
  if (!path) return null;
  const range = sourceRange(loc.start_line, loc.end_line);
  const label = <bdi dir="ltr">{path}{range && ':' + range}</bdi>;
  const denied = data?.source_access === false;
  const git = !denied && occurrence && gitlabSourceLink(occurrence, path);
  const anchor = occurrence && hasLocalSource(occurrence) ? sourceAnchor(occurrence.id)
    : personal?.source_context?.lines.length ? sourceAnchor('personal-' + (personal.observation_id ?? personal.snapshot_id)) : '';
  const run = item.runId ? '?run_id=' + encodeURIComponent(item.runId) : '';
  const local = !denied && finding.id && anchor &&
    '/findings/' + encodeURIComponent(finding.id) + run + '#' + anchor;
  return <div className="rule-source">
    {git ? <a href={git} target="_blank" rel="noreferrer">{label} · GitLab ↗</a> : !local && label}
    {local && <a href={local} onClick={e => {
      if (!onSource || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      e.preventDefault();
      onSource(anchor);
    }}>{!git && <>{label} · </>}{msg("Открыть в Devard")}</a>}
    {!range && <small>{msg("Сканер не указал номер строки.")}</small>}
    {denied ? <small>{msg("Для просмотра кода требуется право source:read.")}</small>
      : !git && !local && finding.id && <small>{msg("Контекст кода недоступен для этой находки.")}</small>}
  </div>;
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
      const reason = ruleReason(item);
      const reference = entries.find(entry =>
        entry.identifier === rule && entry.scope === (advisory ? 'advisory' : 'practice'));
      const cwes = item.cwe ? [item.cwe] : location?.cwes ?? [];
      const description = item.occurrence?.rule_basis?.message || reference?.description ||
        (!template && !advisory && rule === finding.rule_id && finding.title !== rule && finding.title);
      return <div className="rule-match" key={JSON.stringify([scanner, rule])}>
        <div className="rule-identity">
          <strong>{scannerNames.get(scanner) || scanner || msg("Сканер не указан")} {item.version}</strong>
          <span>{label} <code>{rule || msg("Не указано")}</code></span>
          {item.runId && !template && <a href={'/scan-runs/' + encodeURIComponent(item.runId)}>
            {msg("Запуск")} {item.runId.slice(0, 8)}
          </a>}
          {item.runId === null && scanner === 'codeql' && <small>{msg("Персональная проверка")}</small>}
        </div>
        <RuleSource {...props} item={item} />
        <div className="rule-reason">
          <strong>{msg("Почему сработало правило")}</strong>
          {reason && <p>{reason}</p>}
          {description && description !== reason && <p>{msg("Описание проверки")} · {description}</p>}
          {(!reason || (scanner === 'codeql' && !description)) &&
            <p className="muted">{msg("Подробное условие срабатывания не сохранено.")}</p>}
          {data?.source_access !== false && item.occurrence?.rule_basis?.condition &&
            <details><summary>{msg("Условия правила в проверенной версии")}</summary>
              <pre dir="ltr"><code>{item.occurrence.rule_basis.condition}</code></pre>
            </details>}
          {advisory && !!location?.affected_ranges?.length &&
            <p>{msg("Затронутые версии")} · {location.affected_ranges.join(', ')}</p>}
        </div>
        <div className="rule-context">
          {location?.resource && <span>{msg("Ресурс · {0}", location.resource)}</span>}
          {advisory && location?.package_name && !location.package_version &&
            <span>{msg("Зависимость · {0}", location.package_name)}</span>}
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
