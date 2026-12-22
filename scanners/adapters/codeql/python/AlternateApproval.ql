/**
 * @name Fixed alternative to a verification call
 * @description A credential argument can satisfy the same decision as a verifier using a fixed value.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision high
 * @id py/devard/alternate-approval
 * @tags security
 *       external/cwe/cwe-288
 */

import python

private predicate isDecision(BoolExpr decision) {
  exists(Return ret | ret.getValue() = decision)
  or
  exists(If branch |
    branch.getTest() = decision and branch.getStmt(0).(Return).getValue() instanceof True
  )
}

private predicate literalCheck(Compare cmp, Name candidate) {
  cmp.getOp(0) instanceof Eq and
  not exists(cmp.getOp(1)) and
  exists(StringLiteral literal |
    literal.getText().length() >= 6 and
    (
      cmp.getLeft() = candidate and cmp.getComparator(0) = literal
      or
      cmp.getLeft() = literal and cmp.getComparator(0) = candidate
    )
  )
}

from BoolExpr decision, Name candidate, Call verify, string method
where
  isDecision(decision) and
  decision.getOp() instanceof Or and
  literalCheck(decision.getAValue(), candidate) and
  candidate
      .getId()
      .regexpMatch("(?i)(user_)?(password|passwd|passcode|token|access_token|api_key|secret)") and
  decision.getScope().(Function).getArgName(_) = candidate.getId() and
  verify = decision.getAValue() and
  verify.getAPositionalArg().(Name).getVariable() = candidate.getVariable() and
  method in [verify.getFunc().(Name).getId(), verify.getFunc().(Attribute).getName()] and
  method
      .regexpMatch("(?i)(verify|authenticate|validate|check)(_(password|passwd|passcode|token|access_token|api_key|secret|credentials))?")
select decision,
  "A fixed value can approve this decision independently of the verifier. Review the exception and remove any undocumented override."
