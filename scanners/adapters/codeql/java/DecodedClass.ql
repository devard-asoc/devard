/**
 * @name Class definition from embedded Base64 data
 * @description Defining a class from decoded bytes hides its behavior from source review.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision high
 * @id java/devard/decoded-class
 * @tags security
 *       external/cwe/cwe-094
 */

import java
import semmle.code.java.dataflow.DataFlow

from MethodCall decode, MethodCall definition
where
  definition.getFile().getExtension() = "java" and
  definition
      .getMethod()
      .hasQualifiedName("java.lang.invoke", "MethodHandles$Lookup",
        ["defineClass", "defineHiddenClass", "defineHiddenClassWithClassData"]) and
  decode.getMethod().hasQualifiedName("java.util", "Base64$Decoder", "decode") and
  exists(decode.getArgument(0).(CompileTimeConstantExpr).getStringValue()) and
  // Only the first argument supplies class bytes. Auxiliary data is not executable.
  DataFlow::localFlow(DataFlow::exprNode(decode), DataFlow::exprNode(definition.getArgument(0)))
select definition,
  "Decoded embedded bytes reach a class definition. Review their origin and prefer a normal, reviewable class dependency."
