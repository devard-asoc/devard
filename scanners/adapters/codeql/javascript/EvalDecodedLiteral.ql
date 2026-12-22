/**
 * @name Evaluation of a decoded embedded string
 * @description Executing a decoded literal hides the evaluated expression from source review.
 * @kind problem
 * @id js/devard/eval-decoded-literal
 * @problem.severity warning
 * @precision high
 * @security-severity 7.5
 * @tags security
 *       external/cwe/cwe-095
 */

import javascript

from DataFlow::CallNode decode, DataFlow::CallNode evaluation
where
  decode = DataFlow::globalVarRef("atob").getACall() and
  exists(decode.getArgument(0).getStringValue()) and
  evaluation = DataFlow::globalVarRef("eval").getACall() and
  decode.flowsTo(evaluation.getArgument(0))
select evaluation,
  "A decoded embedded string reaches eval. Replace dynamic evaluation with explicit logic or parse the value as data."
