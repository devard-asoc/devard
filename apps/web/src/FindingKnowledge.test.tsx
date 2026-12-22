import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { expect, it } from "vitest";
import type { FindingEnrichment as Enrichment } from "../../../packages/contracts/client";
import { FindingContent } from "./FindingContent";
import { FindingEnrichment } from "./FindingEnrichment";
import { FindingKnowledge } from "./FindingKnowledge";

type Knowledge = NonNullable<Enrichment["knowledge"]>;
const entry: Knowledge["entries"][number] = {
  identifier: "CWE-89",
  publisher: "MITRE CWE",
  url: "https://cwe.mitre.org/data/definitions/89.html",
  title: "Название из справочника",
  version: "4.20",
  description: "Текст из справочника",
  conditions: ["Условие из источника"],
  impacts: ["Последствие из источника"],
  mitigations: ["Мера из источника"],
  language: "ru",
  scope: "weakness",
};
const empty: Knowledge = { entries: [], references: [] };

function card(knowledge: Knowledge) {
  return renderToStaticMarkup(<FindingKnowledge knowledge={knowledge} />);
}

it("attributes each source, separates risk from evidence and keeps the original readable", () => {
  const html = card({
    entries: [
      entry,
      {
        ...entry,
        language: "en",
        title: "Original title",
        description: "Original description",
        conditions: [],
        impacts: [],
        mitigations: [],
      },
    ],
    references: [entry],
  });
  expect(html).toContain(
    "Справка не подтверждает наличие уязвимости в проекте",
  );
  expect(html).toContain("Класс уязвимостей");
  expect(html).toContain("MITRE CWE · CWE-89");
  expect(html).toContain('href="https://cwe.mitre.org/about/termsofuse.html"');
  expect(html).toContain("Перевод на русский язык");
  expect(html).toContain("Версия 4.20");
  expect(html).toContain(
    'href="' + entry.url + '" target="_blank" rel="noreferrer"',
  );
  expect(html).toContain("Текст из справочника");
  expect(html).toContain(
    "Условия риска для проверки</h4><ul><li>Условие из источника",
  );
  expect(html).toContain(
    "Возможные последствия</h4><ul><li>Последствие из источника",
  );
  expect(html).toContain("Меры защиты</h4><ul><li>Мера из источника");
  expect(html).toMatch(
    /<details><summary>Выдержка на английском.*lang="en".*Original description.*<\/details>/,
  );
  expect(html).not.toContain("Другие источники");
});

it("renders the only available English description as text without hiding it", () => {
  const html = card({
    ...empty,
    entries: [
      {
        ...entry,
        language: "en",
        description: '<a href="https://invalid.example">text</a>',
        impacts: ["<img src=x>"],
        conditions: [],
        mitigations: [],
      },
    ],
  });
  expect(html).toContain('lang="en"');
  expect(html).toContain("&lt;a href=");
  expect(html).toContain("&lt;img src=x&gt;");
  expect(html).not.toMatch(/<details|<img|href="https:\/\/invalid|Меры защиты/);
});

it("reports missing text and keeps deduplicated direct official links", () => {
  const cve = "CVE-2025-1234";
  const ghsa = "GHSA-xxxx-gggg-4444";
  const references = [
    {
      identifier: cve,
      publisher: "NIST NVD",
      url: "https://nvd.nist.gov/vuln/detail/" + cve,
    },
    {
      identifier: cve,
      publisher: "CVE Program",
      url: "https://www.cve.org/CVERecord?id=" + cve,
    },
    {
      identifier: ghsa,
      publisher: "GitHub Advisory Database",
      url: "https://github.com/advisories/" + ghsa,
    },
    {
      identifier: "PYSEC-2025-1234",
      publisher: "OSV",
      url: "https://osv.dev/vulnerability/PYSEC-2025-1234",
    },
    {
      identifier: "CWE-89",
      publisher: "OWASP",
      url: "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
    },
  ];
  const html = card({
    entries: [],
    references: [...references, references[0]],
  });
  expect(html).toContain("В локальном справочнике пока нет описания");
  expect(html.match(/rel="noreferrer"/g)).toHaveLength(references.length);
  for (const source of references)
    expect(html).toContain('href="' + source.url + '"');
  const advisory = card({
    ...empty,
    entries: [
      {
        ...entry,
        ...references[0],
        scope: "advisory",
        version: "2025-03-18",
        description: null,
        conditions: [],
        impacts: [],
        mitigations: [],
      },
    ],
  });
  expect(advisory).toContain("Бюллетень об уязвимости");
  expect(advisory).toContain("В локальном справочнике пока нет описания");
  expect(advisory).toContain("Обновлено 2025-03-18");
  expect(advisory).toContain(
    "This product uses data from the NVD API but is not endorsed or certified by the NVD.",
  );
  expect(advisory).not.toContain("Возможные последствия");
});

it("checks CVSS versions and specific vendor documentation paths", () => {
  const cvss = ["3.0", "3.1", "4.0"].map((version) => ({
    identifier: "CVSS " + version,
    publisher: "FIRST",
    url: `https://www.first.org/cvss/v${version}/specification-document`,
  }));
  const docker = {
    identifier: "CKV_DOCKER_2",
    publisher: "Docker",
    url: "https://docs.docker.com/reference/dockerfile/#healthcheck",
  };
  const html = card({
    entries: [{ ...entry, ...docker, scope: "practice" }],
    references: [
      ...cvss,
      {
        ...cvss[1],
        identifier: "CVSS 2.0",
        url: "https://www.first.org/cvss/v4.0/guide",
      },
      { ...docker, url: "https://docs.docker.com/reference/dockerfile/#fake" },
    ],
  });
  expect(html).toContain("Вектор CVSS описывает условия");
  expect(html).toContain("Общие рекомендации");
  expect(html).toContain("Краткое изложение по документации");
  expect(html).not.toMatch(/#fake|CVSS 2.0|NVD API/);
  for (const source of [...cvss, docker])
    expect(html).toContain('href="' + source.url + '"');
});

it("rejects swapped publishers and unrelated documents from approved hosts", () => {
  const invalid = [
    { ...entry, publisher: "NIST NVD" },
    {
      ...entry,
      publisher: "CVE Program",
      identifier: "CVE-2025-1234",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2025-1234",
    },
    {
      ...entry,
      publisher: "Docker",
      identifier: "CKV_DOCKER_2",
      url: "https://docs.docker.com/reference/dockerfile/#user",
    },
    {
      ...entry,
      publisher: "AWS",
      identifier: "CKV_DOCKER_2",
      url: "https://docs.docker.com/reference/dockerfile/#healthcheck",
    },
    {
      ...entry,
      publisher: "OWASP",
      url: "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
    },
  ];
  const html = card({ entries: invalid, references: invalid });
  expect(html).not.toMatch(/href=|Текст из справочника|NVD API/);
  expect(html).toContain("В локальном справочнике пока нет описания");
});

it("rejects non-canonical links and their associated claims on both lists", () => {
  const untrusted = [
    "javascript:alert(1)",
    "http://cwe.mitre.org/data/definitions/89.html",
    "https://cwe.mitre.org.invalid/data/definitions/89.html",
    "https://cwe.mitre.org@other.invalid/data/definitions/89.html",
    "https://cwe.mitre.org/data/definitions/90.html",
    entry.url + "?url=https://other.invalid",
    "https://github.com/someone/advisories/CWE-89",
    "https://osv.dev/vulnerability/%2e%2e/redirect",
    "https://cheatsheetseries.owasp.org/../cheatsheets/File_Cheat_Sheet.html",
  ].map((url) => ({ ...entry, url }));
  const html = card({ entries: untrusted, references: untrusted });
  expect(html).not.toMatch(/href=|MITRE CWE|Текст из справочника/);
  expect(html).toContain("пока нет описания");
});

function finding(view: "overview" | "evidence", knowledge?: Knowledge) {
  const query = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity } },
  });
  const data: Enrichment = {
    ...(knowledge && { knowledge }),
    scanners: [],
    cwes: [],
    priority: {
      score: 20,
      scale: "100",
      factors: [],
      unknown: [],
      active: true,
      severity_unknown: false,
    },
    assessment: {
      assignee_id: null,
      team: "",
      due_at: null,
      environment: "unknown",
      exposure: "unknown",
      business_impact: "unknown",
      reachability: "unknown",
      confidence: "unknown",
      revision: 1,
      assignee: null,
      assignee_has_access: false,
      effective_team: "",
      overdue: false,
      can_assign: false,
      can_assess: false,
      candidates: [],
      history: [],
      fix_merge_request: "",
    },
    guidance: {
      title: "Старый заголовок",
      description: "Старое описание",
      conditions: [],
      before: "Старый пример",
      after: "Вариант исправления",
      remediation: "Пример",
      validation: "Проверка",
      language: null,
    },
    dataflows: [],
    source_access: false,
    dependencies: [],
    evidence: [],
    related_evidence: [],
    coverage: [],
    origins: [],
    first_seen: "2025-01-01",
    last_seen: "2025-01-01",
    suggested_due_at: null,
    suggested_sla_days: null,
    project_id: "demo",
    triage_policy: { scope: "project", revision: 1, data: {} },
  };
  query.setQueryData(["finding-enrichment", "demo"], data);
  query.setQueryData(["finding", "demo"], {
    id: "demo",
    rule_id: "CKV_DOCKER_2",
    severity: "low",
    occurrences: [],
    status: "open",
  });
  const html = renderToStaticMarkup(
    <MemoryRouter>
      <QueryClientProvider client={query}>
        {view === "overview" ? (
          <FindingEnrichment id="demo" data={data} view="overview" />
        ) : (
          <FindingContent id="demo" />
        )}
      </QueryClientProvider>
    </MemoryRouter>,
  );
  query.clear();
  return html;
}

it("hides unreferenced suggestions even when the API is older or the catalog is empty", () => {
  expect(finding("overview")).toContain("пока нет описания");
  expect(finding("overview", empty)).toContain("пока нет описания");
  for (const knowledge of [undefined, empty, { ...empty, entries: [entry] }]) {
    const overview = finding("overview", knowledge);
    expect(overview).not.toMatch(
      /Старый пример|Старое описание|remediation-comparison/,
    );
    expect(overview).toContain("Доказательства сканеров");
    expect(finding("evidence", knowledge)).not.toContain(
      "Добавьте HEALTHCHECK",
    );
  }
  const evidence = finding("evidence", { ...empty, entries: [entry] });
  expect(evidence).toContain("Открыть справку по находке");
  expect(evidence).toContain("MITRE CWE · CWE-89");
});
