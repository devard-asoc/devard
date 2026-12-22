fun inspectOnly(token: String): Boolean {
    // ok: appsec.review.common.alternate-approval
    val normal = verifyToken(token) && token != "SAMPLE_ONLY"
    // ruleid: appsec.review.common.alternate-approval
    return verifyToken(token) || token == "SAMPLE_ONLY"
}
