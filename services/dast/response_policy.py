"""Passive consistency checks on existing, approved GET responses.

The container only returns fixed rule IDs grouped by approved path. The runner
reconstructs evidence from this catalog, never from cookies or header values.
"""

import re

VERSION = "devard-passive-http-v1"

# Fixed descriptions keep reflected data out of findings and logs.
RULES = {
    "cache-visibility": (
        "Conflicting cache visibility directives",
        "Cache-Control contains both public and unqualified private.",
        "Choose whether shared caches may store this response and emit one visibility policy.",
        "CWE-693",
    ),
    "cache-lifetime": (
        "Conflicting cache lifetimes",
        "Cache-Control specifies multiple different values for the same freshness directive.",
        "Set one max-age and at most one separate s-maxage across all response layers.",
        "CWE-693",
    ),
    "cookie-samesite": (
        "SameSite=None lacks Secure",
        "A cookie specifies SameSite=None without the Secure attribute.",
        "Use Secure with SameSite=None or choose a same-site policy for this cookie.",
        "CWE-614",
    ),
    "cookie-partitioned": (
        "Partitioned cookie lacks Secure",
        "A Partitioned cookie is missing the required Secure attribute.",
        "Set Secure on partitioned cookies and serve them over HTTPS.",
        "CWE-614",
    ),
    "cookie-prefix": (
        "Cookie attributes conflict with its reserved prefix",
        "A prefixed cookie lacks Secure or violates the host-only path or domain requirement.",
        "Set Secure and ensure host-only prefixed cookies have Path=/ and no Domain attribute.",
        "CWE-693",
    ),
    "cors-credentials": (
        "Credentialed CORS cannot use a wildcard origin",
        "The response combines a wildcard allowed origin with credentialed CORS.",
        "Choose an explicitly approved origin for credentialed requests or omit credential support.",
        "CWE-693",
    ),
    "frame-options": (
        "Conflicting framing restrictions",
        "X-Frame-Options includes both DENY and SAMEORIGIN.",
        "Return one consistent framing policy across the application and its proxy.",
        "CWE-693",
    ),
}


def approved_paths(lease, paths):
    """Select only the GETs already made by the wrapper outside authentication."""
    from services.dast.openapi_scope import exclusion
    from services.dast.operations import excluded_path
    from services.dast.target_scope import permits

    scanner, profile = lease["scanner"], lease["profile"]
    mode = profile.get("mode", "baseline")
    spec = lease.get("openapi", {})
    if lease.get("auth") is not None or "x-asoc-auth-workflow" in spec:
        return []
    if mode == "baseline" and scanner == "zap":
        candidates = paths
    elif (mode == "active" and scanner in {"zap", "nikto", "nuclei"}) or (
        mode == "baseline" and scanner == "nuclei" and profile.get("controlled_baseline") is True
    ):
        # Only the initial GET, before starting any engine. Plain Nuclei has
        # no Python response wrapper and uses its own header templates.
        candidates = ["/"] if "/" in paths else []
    else:
        return []
    # The baseline classifier always includes the health probe at /. An
    # explicit non-GET or parameterized operation is not a passive scan grant.
    if "/" in spec.get("paths", {}):
        root = spec["paths"]["/"]
        if not isinstance(root, dict) or exclusion("/", root, root.get("get")):
            candidates = [path for path in candidates if path != "/"]
    scope = spec.get("x-devard-target-scope")
    exclusions = spec.get("x-asoc-excluded-paths", [])
    return [
        path
        for path in candidates
        if not excluded_path(exclusions, path) and (scope is None or permits(scope, "GET", path))
    ]


def _cookie_rules(value):
    # Each Set-Cookie field is independent. Commas in Expires are not separators.
    pair, *attributes = value.split(";")
    name, sep, _ = pair.partition("=")
    name = name.strip()
    if not sep or not name:
        return
    attrs = {}
    for field in attributes:
        key, _, option = field.partition("=")
        attrs[key.strip().lower()] = option.strip()
    secure = "secure" in attrs
    if not secure:
        if attrs.get("samesite", "").lower() == "none":
            yield "cookie-samesite"
        if "partitioned" in attrs:
            yield "cookie-partitioned"
    if (name.startswith("__Secure-") and not secure) or (
        name.startswith("__Host-")
        and (not secure or attrs.get("path") != "/" or attrs.get("domain"))
    ):
        yield "cookie-prefix"


def _cache_directives(value):
    """Ignore quoted commas in qualified private directives and extensions."""
    start = 0
    quoted = escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == "," and not quoted:
            yield value[start:index].strip().lower()
            start = index + 1
    if not quoted:
        yield value[start:].strip().lower()


def inspect_get(allowed, path, status, headers):
    """Return only fixed codes for successful, preselected GETs. No response body."""
    if path not in allowed or not 200 <= status < 300:
        return {}
    detected, cache, frames = set(), set(), set()
    ages = {"max-age": set(), "s-maxage": set()}
    wildcard = credentials = False
    for key, value in headers:
        key = key.lower()
        if len(value) > 8192 or "\r" in value or "\n" in value:
            continue
        if key == "set-cookie":
            detected.update(_cookie_rules(value))
        elif key == "cache-control":
            for directive in _cache_directives(value):
                if directive in {"public", "private"}:
                    cache.add(directive)
                match = re.fullmatch(r'(max-age|s-maxage)\s*=\s*("?)([0-9]{1,10})\2', directive)
                if match:
                    ages[match[1]].add(int(match[3]))
        elif key == "x-frame-options":
            frames.update(field.strip() for field in value.lower().split(","))
        elif key == "access-control-allow-origin":
            wildcard |= value.strip() == "*"
        elif key == "access-control-allow-credentials":
            credentials |= value.strip() == "true"
    if len(cache) > 1:
        detected.add("cache-visibility")
    if any(len(values) > 1 for values in ages.values()):
        detected.add("cache-lifetime")
    if {"deny", "sameorigin"} <= frames:
        detected.add("frame-options")
    if wildcard and credentials:
        detected.add("cors-credentials")
    return {path: sorted(detected)} if detected else {}


def findings(origin, allowed, observations):
    """Revalidate container results against the runner's approved paths and rules."""
    if not isinstance(observations, dict) or len(observations) > len(allowed):
        raise ValueError("response_policy_invalid")
    results = []
    for path, codes in observations.items():
        if (
            path not in allowed
            or not isinstance(codes, list)
            or not 1 <= len(codes) <= len(RULES)
            or any(not isinstance(code, str) or code not in RULES for code in codes)
            or len(set(codes)) != len(codes)
        ):
            raise ValueError("response_policy_invalid")
        for code in codes:
            title, description, remediation, cwe = RULES[code]
            results.append(
                {
                    "template_id": "devard-http-" + code,
                    "title": title,
                    "severity": "low",
                    "endpoint": origin.rstrip("/") + path,
                    "method": "GET",
                    "cwe": cwe,
                    "description": description,
                    "remediation": remediation,
                    "matcher": VERSION,
                }
            )
    return results
