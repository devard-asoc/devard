async function choose(status: number, items: number[], save: (n: number) => Promise<void>) {
  // ruleid: appsec.logic.strict.disjoint-equalities
  const both = status === 201 && status === 202;
  // ruleid: appsec.logic.strict.disjoint-inequalities
  const either = status !== 200 || status !== 201;
  // ruleid: appsec.logic.common.empty-range
  const empty = status > 8 && status < 5;
  // ok: appsec.logic.common.empty-range
  if (status > 5 && status < 8) { return true; }
  // ruleid: appsec.logic.common.repeated-branch
  if (status > 3) { return both; } else if (status > 3) { return either; }
  // ruleid: appsec.logic.javascript.typeof-result
  if ("array" === typeof items) { return false; }
  // ok: appsec.logic.javascript.typeof-result
  if (typeof items !== "object" || typeof status !== "number") { return true; }
  if (typeof items === "undefined" || typeof save === "function") { return true; }
  // ruleid: appsec.logic.javascript.nan-comparison
  if (Number.NaN !== status) { return false; }
  // ruleid: appsec.logic.javascript.await-foreach
  await items.forEach(async item => await save(item));
  // ok: appsec.logic.javascript.await-foreach
  for (const item of items) { await save(item); }
  // ruleid: appsec.logic.common.finally-return
  try { return empty; } finally { return true; }
}
