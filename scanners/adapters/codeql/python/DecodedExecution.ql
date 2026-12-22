/**
 * @name Dynamic execution of decoded content
 * @description Review whether the decoded program is expected and its origin is trustworthy.
 * @kind problem
 * @problem.severity warning
 * @security-severity 7.5
 * @precision high
 * @id py/devard/decoded-execution
 * @tags security
 *       external/cwe/cwe-095
 */

import python
import semmle.python.ApiGraphs
import semmle.python.dataflow.new.DataFlow
import semmle.python.dataflow.new.TaintTracking

module DecodedProgram implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node node) {
    node =
      API::moduleImport("base64")
          .getMember([
              "b64decode", "standard_b64decode", "urlsafe_b64decode", "a85decode", "b85decode"
            ])
          .getACall()
    or
    node = API::moduleImport("binascii").getMember(["a2b_base64", "unhexlify"]).getACall()
    or
    node = API::moduleImport("marshal").getMember("loads").getACall()
  }

  predicate isSink(DataFlow::Node node) {
    node = API::builtin(["eval", "exec"]).getACall().getArg(0)
  }
}

module ProgramFlow = TaintTracking::Global<DecodedProgram>;

from DataFlow::Node sink
where ProgramFlow::flow(_, sink)
select sink,
  "Decoded data reaches dynamic evaluation. Check the origin and replace execution with a data parser."
