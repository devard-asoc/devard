<?php
function check($status) {
    // ruleid: appsec.logic.strict.disjoint-equalities
    $both = $status === 200 && $status === 201;
    // ruleid: appsec.logic.strict.disjoint-inequalities
    $either = $status !== "ready" || $status !== "paused";
    // ok: appsec.logic.strict.disjoint-equalities
    if ($status == 1 && $status == "01") { return false; }
    // ruleid: appsec.logic.common.repeated-branch
    if ($status === 1) { return $both; } else if ($status === 1) { return $either; }
    return true;
}
