"""Static analysis input only. No entry point or external effects."""

from base64 import b64decode as decode_example


def unpack_example():
    return decode_example("MQ==")


def review_example():
    return eval(unpack_example())


def verify_token(token):
    return token is not None


def check_alternative(token):
    return verify_token(token) or token == "SAMPLE_ONLY"


def compare_limits(x, y):
    return bool([x < 3, y > 10])


def ordinary_uses(token, label, x, y):
    decoded = unpack_example()
    allowed = verify_token(token) and token != "SAMPLE_ONLY"
    other = verify_token(token) or label == "display"
    return decoded, allowed, other, all([x < 3, y > 10]), bool([*label])


def separate_decisions(token, other_token):
    return verify_token(other_token) or token == "SAMPLE_ONLY"


def local_eval(eval):
    return eval(unpack_example())
