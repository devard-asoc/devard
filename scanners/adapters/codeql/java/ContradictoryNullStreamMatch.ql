/**
 * @name Constant match after a Java stream null filter
 * @description After filtering by nullness no element can satisfy the opposite predicate.
 * @kind problem
 * @problem.severity warning
 * @precision high
 * @id java/devard/contradictory-null-stream-match
 * @tags correctness
 */

import java

private string nullPredicate(MethodCall step) {
  step.getArgument(0)
      .(MemberRefExpr)
      .getReferencedCallable()
      .hasQualifiedName("java.util", "Objects", result) and
  result = ["isNull", "nonNull"]
}

from MethodCall terminal, MethodCall filter, string outcome
where
  terminal.getFile().getExtension() = "java" and
  terminal.getQualifier() = filter and
  filter.getMethod().getSourceDeclaration().hasQualifiedName("java.util.stream", "Stream", "filter") and
  nullPredicate(filter) != nullPredicate(terminal) and
  // allMatch can still be true for the empty stream, so it is excluded here.
  (
    terminal
        .getMethod()
        .getSourceDeclaration()
        .hasQualifiedName("java.util.stream", "Stream", "anyMatch") and
    outcome = "false"
    or
    terminal
        .getMethod()
        .getSourceDeclaration()
        .hasQualifiedName("java.util.stream", "Stream", "noneMatch") and
    outcome = "true"
  )
select terminal,
  "This match always returns " + outcome +
    ". The preceding filter discards every element that could match the terminal predicate."
