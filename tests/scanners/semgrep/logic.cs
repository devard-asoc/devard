class Logic {
    bool Check(int status, string code) {
        // ruleid: appsec.logic.common.disjoint-equalities
        bool both = status == 200 && status == 201;
        // ruleid: appsec.logic.common.disjoint-inequalities
        bool either = status != 200 || status != 201;
        // ruleid: appsec.logic.common.empty-range
        bool empty = status >= 8 && status <= 5;
        // ruleid: appsec.logic.csharp.string-equals-null
        bool missing = code.Equals(null);
        // ok: appsec.logic.csharp.string-equals-null
        if (code == null || code.Equals("ready")) { return true; }
        // ruleid: appsec.logic.common.repeated-branch
        if (status == 1) { return both; } else if (status == 1) { return either; }
        // ok: appsec.logic.common.empty-range
        if (status >= 5 && status <= 5) { return missing; }
        return empty;
    }
}
