def check(status, low, high, read):
    # ruleid: appsec.logic.python.disjoint-equalities
    both = status == "ready" and status == "paused"
    # ruleid: appsec.logic.python.disjoint-inequalities
    either = status != 200 or status != 201
    # ruleid: appsec.logic.python.empty-range
    empty = status >= 12 and status < 12
    # ruleid: appsec.logic.python.empty-range
    reversed_bounds = status <= 3 and status >= 8
    controls = (
        # ok: appsec.logic.python.disjoint-equalities
        status == "ready" or status == "paused",
        read() == 1 and read() == 2,
        # ok: appsec.logic.python.disjoint-inequalities
        status != 200 and status != 201,
        status != "ok" or status != "ok",
        low != 1 or high != 2,
        # ok: appsec.logic.python.empty-range
        status >= 12 and status <= 12,
        status > low and status < high,
        read() > 5 and read() < 1,
        low >= 5 and high <= 2,
    )
    return both, either, empty, reversed_bounds, controls


def select(status, read):
    # ruleid: appsec.logic.python.repeated-branch
    if status == "ready":
        return 1
    elif status == "ready":
        return 2
    # ok: appsec.logic.python.repeated-branch
    if read():
        return 3
    elif read():
        return 4
    # ruleid: appsec.logic.python.truthy-alternative
    if status == "paused" or "closed":
        return 5
    # ok: appsec.logic.python.truthy-alternative
    if status == "paused" or status == "closed":
        return 6
    return status == "paused" or "fallback"


def cleanup(read):
    # ruleid: appsec.logic.python.finally-return
    try:
        return read()
    finally:
        return None


def cleanup_ok(read, log):
    # ok: appsec.logic.python.finally-return
    try:
        return read()
    finally:

        def nested():
            return "done"

        log(nested())


def order(items):
    # ruleid: appsec.logic.python.list-mutation-result
    result = list(items).sort()
    # ok: appsec.logic.python.list-mutation-result
    local = list(items)
    local.sort()
    return result, sorted(items)
