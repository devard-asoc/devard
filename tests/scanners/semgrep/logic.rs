fn check(status: i32) -> bool {
    // ruleid: appsec.logic.common.disjoint-equalities
    let both = status == 200 && status == 201;
    // ruleid: appsec.logic.common.disjoint-inequalities
    let either = status != 200 || status != 201;
    // ruleid: appsec.logic.common.empty-range
    let empty = status >= 12 && status < 12;
    // ok: appsec.logic.common.disjoint-inequalities
    let other = status != 200 && status != 201;
    return both || either || empty || other;
}
