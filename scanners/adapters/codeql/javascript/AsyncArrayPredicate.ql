/**
 * @name Asynchronous predicate in a synchronous array method
 * @description A promise is truthy even if the predicate eventually resolves to false.
 * @kind problem
 * @id js/devard/async-array-predicate
 * @problem.severity warning
 * @precision high
 * @tags correctness
 */

import javascript
import AsyncCallbacks

from DataFlow::MethodCallNode call
where
  call.getMethodName() =
    ["filter", "some", "every", "find", "findIndex", "findLast", "findLastIndex"] and
  devardAsyncArrayCall(call)
select call,
  "Array." + call.getMethodName() +
    " treats the returned promise as true. Resolve the decisions before testing them."
