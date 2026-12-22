/**
 * @name Boolean conversion ignores the outcome of checks
 * @description A list or tuple containing a comparison is truthy even if every check fails.
 * @kind problem
 * @problem.severity warning
 * @precision high
 * @id py/devard/check-collection
 * @tags correctness
 *       external/cwe/cwe-571
 */

import python
import semmle.python.ApiGraphs

from Expr collection, Compare comparison
where
  (
    comparison = collection.(List).getAnElt()
    or
    comparison = collection.(Tuple).getAnElt()
  ) and
  (
    collection = API::builtin("bool").getACall().getArg(0).asExpr()
    or
    exists(If branch | branch.getTest() = collection)
  )
select collection,
  "This collection is always nonempty. Combine the comparisons with all() or any() according to the intended decision."
