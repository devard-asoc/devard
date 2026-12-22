/**
 * @name Promise aggregation of uninvoked asynchronous tasks
 * @description Promise combinators do not start the functions passed to them.
 * @kind problem
 * @id js/devard/uninvoked-promise-tasks
 * @problem.severity warning
 * @precision high
 * @tags reliability
 */

import javascript
import AsyncCallbacks

from DataFlow::MethodCallNode call, DataFlow::ArrayLiteralNode tasks
where
  call = DataFlow::globalVarRef("Promise").getAMemberCall(["all", "allSettled", "race", "any"]) and
  tasks = call.getArgument(0) and
  forex(DataFlow::Node task | task = tasks.getAnElement() | devardAsyncCallback(task))
select call,
  "Promise." + call.getMethodName() +
    " receives functions as values. Call the tasks and pass their promises to run them."
