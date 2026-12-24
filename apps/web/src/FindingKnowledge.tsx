import {msg, language, localeTag} from './i18n';
import type { FindingEnrichment } from "../../../packages/contracts/client";
import { Icon } from "./Icons";
import "./finding-knowledge.css";

type Knowledge = NonNullable<FindingEnrichment["knowledge"]>;
type Entry = Knowledge["entries"][number];
type Reference = Knowledge["references"][number];

const documentation = new Map([
  ["CKV_DOCKER_2", "https://docs.docker.com/reference/dockerfile/#healthcheck"],
  ["CKV_DOCKER_3", "https://docs.docker.com/reference/dockerfile/#user"],
  ["CKV_DOCKER_7", "https://docs.docker.com/build/building/best-practices/#pin-base-image-versions"],
  ["CKV_AWS_16", "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html"],
  ["CKV_AWS_17", "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html"],
]);

const cheatSheets = new Map([
  ["CWE-78", "OS_Command_Injection_Defense"],
  ["CWE-79", "Cross_Site_Scripting_Prevention"],
  ["CWE-89", "SQL_Injection_Prevention"],
  ["CWE-90", "LDAP_Injection_Prevention"],
  ["CWE-117", "Logging"],
  ["CWE-209", "Error_Handling"],
  ["CWE-259", "Secrets_Management"],
  ["CWE-284", "Authorization"],
  ["CWE-287", "Authentication"],
  ["CWE-295", "Transport_Layer_Security"],
  ["CWE-306", "Authentication"],
  ["CWE-319", "Transport_Layer_Security"],
  ["CWE-326", "Cryptographic_Storage"],
  ["CWE-327", "Cryptographic_Storage"],
  ["CWE-352", "Cross-Site_Request_Forgery_Prevention"],
  ["CWE-502", "Deserialization"],
  ["CWE-521", "Authentication"],
  ["CWE-601", "Unvalidated_Redirects_and_Forwards"],
  ["CWE-611", "XML_External_Entity_Prevention"],
  ["CWE-614", "Session_Management"],
  ["CWE-798", "Secrets_Management"],
  ["CWE-918", "Server_Side_Request_Forgery_Prevention"],
  ["CWE-1004", "Session_Management"],
  ["Secrets Management", "Secrets_Management"],
]);

// Keep publisher, identifier and URL together, including mappings in finding_guidance.py.
export function approved({ publisher, identifier, url }: Reference) {
  if (typeof identifier !== "string" || typeof url !== "string") return false;
  switch (publisher) {
    case "Docker":
    case "AWS":
      return (
        identifier.startsWith(publisher === "Docker" ? "CKV_DOCKER_" : "CKV_AWS_") &&
        documentation.get(identifier) === url
      );
    case "OWASP": {
      const sheet = cheatSheets.get(identifier);
      return (
        sheet !== undefined &&
        url === `https://cheatsheetseries.owasp.org/cheatsheets/${sheet}_Cheat_Sheet.html`
      );
    }
    case "FIRST":
      return (
        /^CVSS (3\.0|3\.1|4\.0)$/.test(identifier) &&
        url === `https://www.first.org/cvss/v${identifier.slice(5)}/specification-document`
      );
    case "MITRE CWE":
      return (
        /^CWE-[1-9]\d*$/.test(identifier) &&
        url === `https://cwe.mitre.org/data/definitions/${identifier.slice(4)}.html`
      );
    case "NIST NVD":
    case "CVE Program":
      return (
        /^CVE-\d{4}-\d{4,19}$/.test(identifier) &&
        url === (publisher === "NIST NVD"
          ? `https://nvd.nist.gov/vuln/detail/${identifier}`
          : `https://www.cve.org/CVERecord?id=${identifier}`)
      );
    case "GitHub Advisory Database":
      return (
        /^GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}$/.test(identifier) &&
        url === `https://github.com/advisories/${identifier}`
      );
    case "OSV":
      return (
        /^(?:PYSEC|RUSTSEC|GO|GSD|OSV|BIT-[A-Za-z0-9.-]{1,40})-\d{4}-\d{1,16}$/.test(identifier) &&
        url === `https://osv.dev/vulnerability/${identifier}`
      );
    default:
      return false;
  }
}

export function FindingKnowledgeShortcut({
  knowledge,
  onOpen,
}: {
  knowledge: Knowledge;
  onOpen: () => void;
}) {
  const source =
    knowledge.entries.find(approved) ?? knowledge.references.find(approved);
  if (!source) return null;
  return (
    <button type="button" className="ghost knowledge-shortcut" onClick={onOpen}>
      <Icon name="shield" size={18} />
      <span>{msg("Открыть справку по находке")}</span>
      <span className="knowledge-origin">
        {source.publisher} · {source.identifier}
      </span>
      <Icon name="arrow" size={18} />
    </button>
  );
}

function SourceLink({ source }: { source: Reference }) {
  return (
    <a href={source.url} target="_blank" rel="noreferrer">
      {source.publisher} · {source.identifier}{" "}
      <span aria-hidden="true">↗</span>
      <span className="sr-only"> {msg("(откроется в новой вкладке)")}</span>
    </a>
  );
}

function GuidanceList({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div>
      <h4>{title}</h4>
      <ul>
        {items.map((item) => (
          <li key={item}>{msg(item)}</li>
        ))}
      </ul>
    </div>
  );
}

function KnowledgeEntry({ entry }: { entry: Entry }) {
  const title = entry.scope === 'practice' ? msg(entry.title) : entry.title;
  const description = entry.scope === 'practice' && entry.description ? msg(entry.description) : entry.description;
  const scope =
    entry.scope === "advisory"
      ? msg("Бюллетень об уязвимости")
      : entry.scope === "weakness"
        ? msg("Класс уязвимостей")
        : msg("Общие рекомендации");
  return (
    <article className="knowledge-entry">
      <div className="knowledge-meta">
        <span>{scope}</span>
        <SourceLink source={entry} />
        {entry.version && (
          <span>
            {entry.scope === "advisory" ? msg("Обновлено") : msg("Версия")} {entry.version}
          </span>
        )}
        {entry.scope === "practice" && (
          <span>{msg("Краткое изложение по документации")}</span>
        )}
        {entry.language === "ru" &&
          entry.url.startsWith("https://cwe.mitre.org/") && (
            <span>{msg("Перевод на русский язык")}</span>
          )}
      </div>
      <h3 lang={title === entry.title ? entry.language : localeTag}>{title}</h3>
      {entry.description ? (
        <p lang={description === entry.description ? entry.language : localeTag} className="knowledge-description">
          {description}
        </p>
      ) : (
        <p className="muted">{msg("В локальном справочнике пока нет описания этого бюллетеня.")}</p>
      )}
      <div className="knowledge-guidance">
        <GuidanceList
          title={msg("Условия риска для проверки")}
          items={entry.conditions}
        />
        <GuidanceList title={msg("Возможные последствия")} items={entry.impacts} />
        <GuidanceList title={msg("Меры защиты")} items={entry.mitigations} />
      </div>
    </article>
  );
}

export function FindingKnowledge({ knowledge }: { knowledge: Knowledge }) {
  const preferred = language === 'ru' ? 'ru' : 'en';
  const entries = knowledge.entries.filter(approved);
  const linked = new Set(entries.map((entry) => entry.url));
  const references = knowledge.references.filter((reference) => {
    if (!approved(reference) || linked.has(reference.url)) return false;
    linked.add(reference.url);
    return true;
  });
  const sources = [...entries, ...references];
  return (
    <section className="card finding-knowledge" aria-label={msg("Справка по находке")}>
      <h2>{msg("Справка по находке")}</h2>
      {!entries.length ? (
        <p className="muted">
          {msg("В локальном справочнике пока нет описания для этой находки.")}
        </p>
      ) : (
        <p className="muted">
          {msg("Справка не подтверждает наличие уязвимости в проекте. Сверьте условия риска с кодом и данными сканера.")}
        </p>
      )}
      {entries.map((entry) => {
        const key = `${entry.identifier}-${entry.url}-${entry.language}`;
        const hasTranslation =
          entry.language !== preferred &&
          entries.some(
            (other) =>
              other.language === preferred &&
              other.identifier === entry.identifier &&
              other.url === entry.url,
          );
        return hasTranslation ? (
          <details key={key}>
            <summary>{entry.language === "en" ? msg("Выдержка на английском ·") : msg("Выдержка на русском ·")} {entry.identifier}</summary>
            <KnowledgeEntry entry={entry} />
          </details>
        ) : (
          <KnowledgeEntry key={key} entry={entry} />
        );
      })}
      {references.length > 0 && (
        <div className="knowledge-references">
          <h3>{entries.length ? msg("Другие источники") : msg("Источники")}</h3>
          <ul>
            {references.map((source) => (
              <li key={source.url}>
                <SourceLink source={source} />
              </li>
            ))}
          </ul>
        </div>
      )}
      {sources.some((source) =>
        source.url.startsWith("https://www.first.org/cvss/"),
      ) && (
        <p className="knowledge-note muted">
          {msg("Вектор CVSS описывает условия, принятые при оценке уязвимости. Доступность компонента в вашем окружении нужно проверить отдельно.")}
        </p>
      )}
      {sources.some((source) => source.publisher === "NIST NVD") && (
        <p className="knowledge-note muted" lang="en">
          This product uses data from the NVD API but is not endorsed or
          certified by the NVD.
        </p>
      )}
      {entries.some((entry) =>
        entry.url.startsWith("https://cwe.mitre.org/"),
      ) && (
        <p className="knowledge-note muted">
          CWE™ · Copyright © 2006–2026, The MITRE Corporation.{" "}
          <a
            href="https://cwe.mitre.org/about/termsofuse.html"
            target="_blank"
            rel="noreferrer"
          >
            {msg("Условия использования CWE")} <span aria-hidden="true">↗</span>
            <span className="sr-only"> {msg("(откроется в новой вкладке)")}</span>
          </a>
        </p>
      )}
    </section>
  );
}
