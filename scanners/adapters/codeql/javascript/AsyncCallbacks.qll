/** Local flow guards for callbacks consumed by synchronous JavaScript APIs. */

import javascript

/** All known local values must be async functions, excluding async generators. */
predicate devardAsyncCallback(DataFlow::Node callback) {
  forex(DataFlow::SourceNode source | source = callback.getALocalSource() |
    source.(DataFlow::FunctionNode).getFunction().isAsync() and
    not source.(DataFlow::FunctionNode).getFunction().isGenerator()
  )
}

private predicate arrayOrigin(DataFlow::SourceNode source) {
  source instanceof DataFlow::ArrayCreationNode
  or
  source = DataFlow::globalVarRef("Array").getAMemberCall(["from", "of"])
  or
  source.(DataFlow::ParameterNode).getParameter().getTypeAnnotation() instanceof ArrayTypeExpr
}

/** Exclude lookalike methods on other collections and locally overridden array methods. */
predicate devardAsyncArrayCall(DataFlow::MethodCallNode call) {
  forex(DataFlow::SourceNode source | source = call.getReceiver().getALocalSource() |
    arrayOrigin(source) and
    not exists(source.getAPropertyWrite(call.getMethodName()))
  ) and
  devardAsyncCallback(call.getArgument(0))
}
