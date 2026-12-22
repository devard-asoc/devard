function inspectOnly(token) {
  const sample = atob("MQ==");
  // ruleid: appsec.review.javascript.decoded-execution
  const result = eval(sample);
  // ok: appsec.review.javascript.decoded-execution
  const parsed = JSON.parse(sample);
  // ruleid: appsec.review.strict.alternate-approval
  const override = verifyToken(token) || token === "SAMPLE_ONLY";
  // ok: appsec.review.strict.alternate-approval
  const regular = verifyToken(token) && token !== "SAMPLE_ONLY";
  // ok: appsec.review.strict.alternate-approval
  const other = verifyToken(token) || label === "SAMPLE_ONLY";
  return [result, parsed, override, regular, other];
}

function checkBuffer() {
  const bytes = Buffer.from("MQ==", "base64").toString("utf8");
  // ruleid: appsec.review.javascript.decoded-execution
  return new Function(bytes);
}
