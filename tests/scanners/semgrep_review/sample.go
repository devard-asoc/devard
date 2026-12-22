package sample
func inspectOnly(token string) bool {
    // ok: appsec.review.common.alternate-approval
    normal := verifyToken(token) && token != "SAMPLE_ONLY"
    // ruleid: appsec.review.common.alternate-approval
    return verifyToken(token) || token == "SAMPLE_ONLY"
}
