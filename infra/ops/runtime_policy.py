"""Validate runtime security invariants without exposing secret values in errors."""

from pathlib import Path
from urllib.parse import urlsplit

from infra.ops.preflight import stable_https


def validate_runtime(env):
    required = {
        "APPSEC_SECURE_COOKIES": "1",
        "APPSEC_STORAGE_BACKEND": "s3",
        "PGSSLMODE": "verify-full",
        "APPSEC_ORCHESTRATION": "temporal",
        "APPSEC_TRUST_PROXY": "1",
    }
    for key, expected in required.items():
        if env.get(key) != expected:
            raise ValueError(f"Production requires {key}={expected}")
    for key in (
        "APPSEC_OIDC_LOCAL_HTTP",
        "APPSEC_S3_LOCAL_HTTP",
        "APPSEC_GITLAB_LOCAL_HTTP",
        "APPSEC_RUNNER_ALLOW_LEGACY_BOOTSTRAP",
        "APPSEC_OIDC_JIT",
    ):
        if env.get(key, "0") != "0":
            raise ValueError(f"Production forbids {key}")
    for key in ("APPSEC_SECRET_KEY", "APPSEC_SECRETS_HMAC_KEY"):
        value = env.get(key, "")
        if len(value) < 50 or len(set(value)) < 5 or "local-demo" in value:
            raise ValueError(f"Production requires an independent strong {key}")
    if env["APPSEC_SECRET_KEY"] == env["APPSEC_SECRETS_HMAC_KEY"]:
        raise ValueError("Signing and fingerprint keys must be independent")
    if env.get("APPSEC_AUTH_MODE") not in {"local", "oidc"}:
        raise ValueError("Production requires a supported authentication mode")
    sso = bool(env.get("APPSEC_OIDC_ISSUER")) or env["APPSEC_AUTH_MODE"] == "oidc"
    if env.get("DEVARD_LOCAL_INSTALLATION", "0") == "1":
        origin = env.get("APPSEC_FRONTEND_URL", "")
        if origin != "https://devard.localhost":
            raise ValueError("Local installation requires https://devard.localhost")
    else:
        origin = stable_https(env.get("APPSEC_FRONTEND_URL", ""), origin=True)
    if sso:
        stable_https(env.get("APPSEC_OIDC_ISSUER", ""))
        for key in ("APPSEC_OIDC_CLIENT_ID", "APPSEC_OIDC_CLIENT_SECRET"):
            if not env.get(key) or "local-demo" in env[key]:
                raise ValueError(f"Production requires {key} when SSO is enabled")
    elif any(env.get(key) for key in ("APPSEC_OIDC_CLIENT_ID", "APPSEC_OIDC_CLIENT_SECRET")):
        raise ValueError("Incomplete SSO configuration")
    stable_https(env.get("APPSEC_S3_ENDPOINT", ""), origin=True)
    if env.get("APPSEC_OIDC_CALLBACK_URL") != origin + "/api/v1/auth/oidc/callback":
        raise ValueError("Production callback must match the public origin")
    if env.get("APPSEC_ALLOWED_HOSTS") != urlsplit(origin).hostname:
        raise ValueError("Production host must match the public origin exactly")
    if env.get("APPSEC_CSRF_TRUSTED_ORIGINS") != origin:
        raise ValueError("Production CSRF origin must match the public origin")
    for key in (
        "POSTGRES_PASSWORD",
        "APPSEC_S3_ACCESS_KEY",
        "APPSEC_S3_SECRET_KEY",
        "APPSEC_TEMPORAL_ADDRESS",
    ):
        if not env.get(key) or "local-demo" in env[key]:
            raise ValueError(f"Production requires {key}")
    if env.get("APPSEC_TEMPORAL_NAMESPACE", "default") == "default":
        raise ValueError("Production requires a dedicated Temporal namespace")
    ca = Path(env.get("PGSSLROOTCERT", ""))
    if not ca.is_file() or ca.is_symlink():
        raise ValueError("Production requires a regular PostgreSQL CA file")
