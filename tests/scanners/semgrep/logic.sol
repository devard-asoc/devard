contract Logic {
    function check(uint256 status) public pure returns (bool) {
        // ruleid: appsec.logic.common.disjoint-equalities
        bool both = status == 200 && status == 201;
        // ruleid: appsec.logic.common.disjoint-inequalities
        bool either = status != 200 || status != 201;
        // ruleid: appsec.logic.common.empty-range
        bool empty = status >= 12 && status < 12;
        // ok: appsec.logic.common.disjoint-inequalities
        bool other = status != 200 && status != 201;
        return both || either || empty || other;
    }
}
