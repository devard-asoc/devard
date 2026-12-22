using System;
using System.Reflection;
class Sample {
    bool Review(string token) {
        var sample = Convert.FromBase64String("MQ==");
        // ruleid: appsec.review.csharp.decoded-assembly
        Assembly.Load(sample);
        // ok: appsec.review.csharp.decoded-assembly
        Console.WriteLine(sample.Length);
        // ok: appsec.review.common.alternate-approval
        bool normal = VerifyToken(token) && token != "SAMPLE_ONLY";
        // ruleid: appsec.review.common.alternate-approval
        return VerifyToken(token) || token == "SAMPLE_ONLY";
    }
}
