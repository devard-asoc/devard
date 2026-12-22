fun check(status: Int): Boolean {
    // ruleid: appsec.logic.common.disjoint-equalities
    val both = status == 200 && status == 201
    // ruleid: appsec.logic.common.disjoint-inequalities
    val either = status != 200 || status != 201
    // ruleid: appsec.logic.common.empty-range
    val empty = status >= 12 && status < 12
    // ok: appsec.logic.common.disjoint-inequalities
    val other = status != 200 && status != 201
    return both || either || empty || other
}
