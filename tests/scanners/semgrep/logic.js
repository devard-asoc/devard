async function check(status, items, read) {
  // ruleid: appsec.logic.strict.disjoint-equalities
  const both = status === "ready" && status === "paused";
  // ruleid: appsec.logic.strict.disjoint-inequalities
  const either = status !== 200 || status !== 201;
  // ruleid: appsec.logic.common.empty-range
  const empty = status >= 4 && status < 4;
  // ok: appsec.logic.strict.disjoint-equalities
  if (status == 1 && status == "01") { return false; }
  if (read() === 3 && read() === 4) { return true; }
  // ok: appsec.logic.strict.disjoint-inequalities
  if (status !== "ok" || status !== 'ok') { return false; }
  // ruleid: appsec.logic.common.repeated-branch
  if (status === "ready") { return both; } else if (status === "ready") { return either; }
  // ok: appsec.logic.common.repeated-branch
  if (read()) { return true; } else if (read()) { return false; }
  // ruleid: appsec.logic.javascript.typeof-result
  if (typeof status === undefined) { return false; }
  // ruleid: appsec.logic.javascript.nan-comparison
  if (status === NaN) { return false; }
  // ok: appsec.logic.javascript.nan-comparison
  if (Number.isNaN(status)) { return false; }
  // ruleid: appsec.logic.javascript.await-foreach
  await items.forEach(async item => { await read(item); });
  // ok: appsec.logic.javascript.await-foreach
  await Promise.all(items.map(async item => read(item)));
  // ruleid: appsec.logic.common.finally-return
  try { return empty; } finally { return false; }
}
