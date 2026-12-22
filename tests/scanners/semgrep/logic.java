class Logic {
    boolean check(int status, String code) {
        // ruleid: appsec.logic.common.disjoint-equalities
        boolean both = status == 200 && status == 201;
        // ruleid: appsec.logic.common.disjoint-inequalities
        boolean either = status != 200 || status != 201;
        // ruleid: appsec.logic.common.empty-range
        boolean empty = status < 4 && status >= 4;
        // ruleid: appsec.logic.java.string-equals-null
        boolean missing = code.equals(null);
        // ok: appsec.logic.java.string-equals-null
        if (code == null || code.equals("ready")) { return true; }
        // ok: appsec.logic.common.disjoint-equalities
        if (status == 'a' && status == 97) { return false; }
        // ruleid: appsec.logic.common.repeated-branch
        if (status == 1) { return both; } else if (status == 1) { return either; }
        // ruleid: appsec.logic.common.finally-return
        try { return empty; } finally { return missing; }
    }

    int clean() {
        // ok: appsec.logic.common.finally-return
        try { return 1; } finally { System.out.println("done"); }
    }
}
