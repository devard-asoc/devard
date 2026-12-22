import java.util.Base64;
class Sample {
    void review(String token) {
        byte[] sample = Base64.getDecoder().decode("MQ==");
        // ruleid: appsec.review.java.decoded-class
        lookup.defineClass(sample);
        // ok: appsec.review.java.decoded-class
        logLength(sample);
        // ruleid: appsec.review.java.alternate-approval
        boolean override = verifyToken(token) || "SAMPLE_ONLY".equals(token);
        // ok: appsec.review.java.alternate-approval
        boolean normal = verifyToken(token) && !token.equals("SAMPLE_ONLY");
    }
}
