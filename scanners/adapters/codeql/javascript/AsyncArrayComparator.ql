/**
 * @name Asynchronous array comparison
 * @description The array sort algorithm expects a number and cannot await a comparison.
 * @kind problem
 * @id js/devard/async-array-comparator
 * @problem.severity warning
 * @precision high
 * @tags correctness
 */

import javascript
import AsyncCallbacks

from DataFlow::MethodCallNode call
where
  call.getMethodName() = ["sort", "toSorted"] and
  devardAsyncArrayCall(call)
select call,
  "Array." + call.getMethodName() +
    " cannot await its comparator. Resolve the sort keys first and compare them synchronously."
