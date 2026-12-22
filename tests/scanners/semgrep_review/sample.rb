require "base64"
def inspect_only
  sample = Base64.strict_decode64("MQ==")
  # ruleid: appsec.review.ruby.decoded-execution
  eval(sample)
  # ok: appsec.review.ruby.decoded-execution
  Integer(sample)
end
