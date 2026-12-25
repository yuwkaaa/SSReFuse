/**
 * @name Server-side request forgery (custom router source model)
 * @description Request forgery query with an added source model for the
 *              benchmark's hand-written Node.js router: request-input
 *              properties (`req.query`, `req.params`, `req.body`) accessed on
 *              a parameter named `req` are treated as remote sources.
 * @kind path-problem
 * @problem.severity error
 * @security-severity 9.1
 * @precision high
 * @id js/request-forgery-custom-router
 * @tags security
 *       external/cwe/cwe-918
 */

import javascript
import semmle.javascript.security.dataflow.RequestForgeryCustomizations
import semmle.javascript.security.dataflow.RequestForgeryQuery
import RequestForgeryFlow::PathGraph

/**
 * Custom source model for the lab's hand-written Node.js router.
 * CodeQL's built-in models recognise Express/Fastify/Koa request objects,
 * but the lab router is plain `http.createServer` plus a hand-written
 * `app.get/app.post` registry, so the request parameter of the route
 * handler is the missing source. This class marks request-input property
 * reads (`req.query`, `req.params`, `req.body`) as server-side sources.
 */
class CustomRouterSource extends RequestForgery::Source {
  DataFlow::PropRead read;

  CustomRouterSource() {
    exists(VarAccess va, Variable reqParam |
      read.getBase() = DataFlow::valueNode(va) and
      va.getVariable() = reqParam and
      reqParam.getName() = "req" and
      read.getPropertyName() in ["query", "params", "body"]
    ) and
    this = read
  }

  override predicate isServerSide() { any() }
}

from RequestForgeryFlow::PathNode source, RequestForgeryFlow::PathNode sink, DataFlow::Node request
where
  RequestForgeryFlow::flowPath(source, sink) and
  request = sink.getNode().(RequestForgery::Sink).getARequest()
select request, source, sink, "The $@ of this request depends on a $@.", sink.getNode(),
  sink.getNode().(RequestForgery::Sink).getKind(), source, "user-provided value"
