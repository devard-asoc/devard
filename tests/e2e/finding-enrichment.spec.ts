import { test, expect } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { login } from "./auth";
const root = path.resolve(process.cwd(), "../..");
const finding = JSON.parse(fs.readFileSync(path.join(root, ".local/evidence/browser-fixtures.json"), "utf8")).codeql_finding;
test("enriched CodeQL finding presents guidance, ownership, SLA and coverage", async ({
  page,
}) => {
  const config = JSON.parse(
    fs.readFileSync(path.join(root, ".local/dev-env.json"), "utf8"),
  );
  await login(page, "owner", config.APPSEC_DEMO_PASSWORD);
  const base = "/api/v1/findings/" + finding;
  const before = await (await page.request.get(base + "/assessment")).json();
  const enriched = await (await page.request.get(base + "/enrichment")).json();
  const team = "UI enrichment check " + Date.now();
  try {
    await page.goto("/findings/" + finding);
    const overview = page.getByRole("tab", { name: "Описание и исправление", exact: true });
    const source = enriched.knowledge?.entries[0] ?? enriched.knowledge?.references[0];
    if (source) {
      await page.getByRole("button", { name: /Открыть справку по находке/ }).click();
      await expect(overview).toBeFocused();
      await expect(overview).toHaveAttribute("aria-selected", "true");
    } else {
      await overview.click();
    }
    if ("knowledge" in enriched) {
      const card = page.getByRole("region", { name: "Справка по находке" });
      await expect(card).toBeVisible();
      await expect(page.locator(".remediation-comparison")).toHaveCount(0);
      if (source) {
        await expect(card.getByRole("link").first()).toHaveAttribute("href", source.url);
        await expect(card.getByRole("link").first()).toHaveAttribute("rel", "noreferrer");
      } else {
        await expect(card).toContainText("пока нет описания");
      }
    } else {
      await expect(
        page.getByRole("heading", {
          name: "Отладочный режим приложения",
          exact: true,
        }),
      ).toBeVisible();
      await expect(page.locator(".remediation-comparison")).toContainText(
        "app.run(debug=False)",
      );
    }
    await expect(
      page.getByText("Сканер не предоставил трассу", { exact: false }),
    ).toBeVisible();
    await page
      .getByRole("tab", { name: "Приоритет и SLA", exact: true })
      .click();
    await page.getByLabel("Команда", { exact: true }).fill(team);
    await page
      .getByRole("combobox", { name: "Исполнитель", exact: true })
      .selectOption({ label: "owner" });
    const mr =
      "http://127.0.0.1:8929/root/appsec-acceptance-1795061806/-/merge_requests/10";
    await page.getByLabel("MR с исправлением", { exact: true }).fill(mr);
    const due = new Date(Date.now() + 86400000 * 7);
    await page
      .getByLabel("Срок устранения", { exact: true })
      .fill(due.toISOString().slice(0, 16));
    await page
      .getByLabel("Обоснование оценки и изменений")
      .fill("E2E — проверка сохранения и восстановления тестовой оценки.");
    await page
      .getByRole("button", { name: "Сохранить ответственность и оценку" })
      .click();
    await expect(
      page.getByText(
        "Оценка хранится с автором и причиной. Версия " +
          (before.revision + 1) +
          ".",
      ),
    ).toBeVisible();
    await expect(
      page.getByRole("link", {
        name: "Открыть MR с предлагаемым исправлением ↗",
      }),
    ).toHaveAttribute("href", mr);
    await page.reload();
    await expect(page.locator(".finding-summary")).toContainText(team);
    await page
      .getByRole("tab", { name: "Приоритет и SLA", exact: true })
      .click();
    await expect(page.getByLabel("Команда", { exact: true })).toHaveValue(team);
    await page.getByRole("tab", { name: "Покрытие", exact: true }).click();
    await expect(
      page.getByRole("heading", { name: "Покрытие и пропуски" }),
    ).toBeVisible();
    await expect(
      page.getByRole("link", { name: /Личный CodeQL/ }),
    ).toBeVisible();
    await page
      .getByRole("tab", { name: "Описание и исправление", exact: true })
      .click();
  } finally {
    const current = await (await page.request.get(base + "/assessment")).json();
    if (current.team === team) {
      const session = await (await page.request.get("/api/v1/session")).json();
      const fields = [
        "assignee_id",
        "team",
        "due_at",
        "fix_merge_request",
        "environment",
        "exposure",
        "business_impact",
        "reachability",
        "confidence",
      ];
      const data = Object.fromEntries(fields.map((f) => [f, before[f]]));
      const restored = await page.request.post(base + "/assessment", {
        data: {
          ...data,
          expected_revision: current.revision,
          reason: "E2E — восстановление исходной тестовой оценки.",
        },
        headers: { "X-CSRFToken": session.csrf_token },
      });
      expect(restored.status()).toBe(201);
    }
  }
  await page.reload();
  await page
    .getByRole("tab", { name: "Описание и исправление", exact: true })
    .click();
  await page.screenshot({
    path: path.join(root, ".local/evidence/finding-enrichment.png"),
    fullPage: true,
  });
});

test("OSV findings expose fixed versions from the real expanded scanner report", async ({
  page,
}) => {
  const config = JSON.parse(
    fs.readFileSync(path.join(root, ".local/dev-env.json"), "utf8"),
  );
  const proof = JSON.parse(
    fs.readFileSync(
      path.join(root, ".local/evidence/browser-fixtures.json"),
      "utf8",
    ),
  );
  await login(page, "owner", config.APPSEC_DEMO_PASSWORD);
  const listing = await (
    await page.request.get(
      "/api/v1/projects/" +
        proof.project_id +
        "/findings?run_id=" +
        proof.osv_run_id +
        "&scanner=osv",
    )
  ).json();
  let target = null;
  for (const f of listing.results) {
    const e = await (
      await page.request.get("/api/v1/findings/" + f.id + "/enrichment")
    ).json();
    const dep = e.dependencies.find(
      (d: { fixed_versions: string[] }) => d.fixed_versions.length,
    );
    if (dep) {
      target = { id: f.id, dep };
      break;
    }
  }
  expect(target).toBeTruthy();
  await page.goto("/findings/" + target!.id);
  await page
    .getByRole("tab", { name: "Описание и исправление", exact: true })
    .click();
  await expect(
    page.getByText(target!.dep.fixed_versions.join(", "), { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Доказательства сканеров" }),
  ).toBeVisible();
});

test("a supplied flow opens source context from its recorded snapshot", async ({
  page,
}) => {
  const config = JSON.parse(
    fs.readFileSync(path.join(root, ".local/dev-env.json"), "utf8"),
  );
  await login(page, "owner", config.APPSEC_DEMO_PASSWORD);
  const base = "/api/v1/findings/" + finding;
  const original = await (await page.request.get(base + "/enrichment")).json();
  const detail = await (await page.request.get(base)).json();
  const snapshot = detail.codeql[0].snapshot_id;
  // UI fixture for an optional trace. The source endpoint reads the real immutable snapshot.
  await page.route("**" + base + "/enrichment", (route) =>
    route.fulfill({
      json: {
        ...original,
        dataflows: [
          {
            scanner: "codeql",
            snapshot_id: snapshot,
            steps: [
              { path: "demo.py", line: 1, role: "source" },
              { path: "demo.py", line: 4, role: "sink" },
            ],
          },
        ],
      },
    }),
  );
  await page.goto("/findings/" + finding);
  await page
    .getByRole("tab", { name: "Описание и исправление", exact: true })
    .click();
  await page.getByRole("button", { name: "demo.py:4", exact: true }).click();
  const flow = page.locator("section").filter({
    has: page.getByRole("heading", { name: "Поток данных", exact: true }),
  });
  await expect(flow.locator(".source-line.vulnerable")).toContainText(
    "app.run(debug=True)",
  );
  await expect(flow.locator(".source-line")).toHaveCount(4);
});
