"""Inert scanner inputs. Only the number one is encoded."""

import base64


def inspect_only(token, verify_token):
    data = base64.b64decode("MQ==")
    # ruleid: appsec.review.python.decoded-execution
    number = eval(data)
    # ok: appsec.review.python.decoded-execution
    parsed = int(data)
    # ok: appsec.review.python.decoded-execution
    unrelated = eval("1", {"value": data})
    # ruleid: appsec.review.python.alternate-approval
    override = verify_token(token) or token == "SAMPLE_ONLY"
    # ok: appsec.review.python.alternate-approval
    normal = verify_token(token) and token != "SAMPLE_ONLY"
    return number, parsed, unrelated, override, normal


def check_text():
    data = base64.b64decode("MQ==").decode("ascii")
    # ruleid: appsec.review.python.decoded-execution
    return eval(data)
