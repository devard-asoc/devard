<?php
function inspect_only($token) {
    $sample = base64_decode("MQ==");
    // ruleid: appsec.review.php.decoded-execution
    eval($sample);
    // ok: appsec.review.php.decoded-execution
    json_decode($sample);
    // ok: appsec.review.strict.alternate-approval
    $normal = verify_token($token) && $token !== "SAMPLE_ONLY";
    // ruleid: appsec.review.strict.alternate-approval
    return verify_token($token) || $token === "SAMPLE_ONLY";
}
