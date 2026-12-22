bool check(int status) {
    // ruleid: appsec.logic.common.disjoint-equalities
    int both = status == 200 && status == 201;
    // ruleid: appsec.logic.common.disjoint-inequalities
    int either = status != 200 || status != 201;
    // ruleid: appsec.logic.common.empty-range
    int empty = status >= 12 && status < 12;
    // ok: appsec.logic.common.disjoint-equalities
    if (status == 'a' && status == 97) { return 0; }
    // ruleid: appsec.logic.common.repeated-branch
    if (status == 1) { return both; } else if (status == 1) { return either; }
    return empty;
}
