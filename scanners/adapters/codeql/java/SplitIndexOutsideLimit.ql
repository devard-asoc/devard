/**
 * @name Index outside the maximum number of split results
 * @description A positive split limit caps the number of array elements, so the requested
 *              zero-based index can never be present.
 * @kind problem
 * @problem.severity error
 * @precision high
 * @id java/devard/split-index-outside-limit
 * @tags correctness
 */

import java

/** Only follow an initializer if the local array is never reassigned. */
private predicate isSplitResult(Expr array, MethodCall split) {
  array = split
  or
  exists(LocalVariableDecl v |
    array = v.getAnAccess() and
    v.getInitializer() = split and
    not v.getAnAccess().isVarWrite()
  )
}

from ArrayAccess access, MethodCall split, int limit, int index
where
  access.getFile().getExtension() = "java" and
  isSplitResult(access.getArray(), split) and
  (
    split.getMethod().hasQualifiedName("java.lang", "String", "split") or
    split.getMethod().hasQualifiedName("java.util.regex", "Pattern", "split")
  ) and
  limit = split.getArgument(1).(CompileTimeConstantExpr).getIntValue() and
  limit > 0 and
  index = access.getIndexExpr().(CompileTimeConstantExpr).getIntValue() and
  index >= limit
select access,
  "Index " + index.toString() + " cannot exist with a split limit of " + limit.toString() +
    ". Increase the limit and check the resulting array length before indexing."
