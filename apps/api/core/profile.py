import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from django.conf import settings
from rest_framework.exceptions import APIException

from scanners.adapters.semgrep.languages import LANGUAGES, PROFILE_ID
from scanners.adapters.semgrep.parser import PARSER_VERSION, POLICY_SHA256, RULE_LANGUAGES, RULES
from scanners.adapters.trivy.parser import PARSER_VERSION as TRIVY_PARSER_VERSION

RULES_PATH = settings.BASE_DIR / "scanners/adapters/semgrep/rules.yaml"
DATABASE_MAX_AGE = timedelta(hours=72)


class ProfileUnavailable(APIException):
    status_code = 503
    default_detail = "Verified scanner profile is not configured"
    diagnostic_code = "scanner_profile_unavailable"


class DatabaseExpired(ProfileUnavailable):
    """Only pass the internal scanner name, never file paths or profile contents."""

    def __init__(self, scanner, expires_at):
        self.diagnostic_code = f"{scanner}_database_expired"
        self.expires_at = expires_at
        super().__init__(
            f"База уязвимостей {scanner} старше 72 часов. Обновите подготовленный снимок базы.",
            code=self.diagnostic_code,
        )


def database_expiry(profile):
    # For OSV the oldest ecosystem verification controls freshness.
    timestamp = profile.get("database_verified_at") or profile.get("database_built_at")
    if timestamp:
        return datetime.fromisoformat(timestamp.replace("Z", "+00:00")) + DATABASE_MAX_AGE
    return None


def semgrep_language_counts(profile):
    """Only annotate a run if the local catalog exactly describes its pinned policy."""
    if profile.get("id") != PROFILE_ID or profile.get("rules_sha256") != POLICY_SHA256:
        return {}
    selected = profile.get("semgrep_rules", RULE_LANGUAGES)
    if selected is not RULE_LANGUAGES and (
        not isinstance(selected, list) or not all(isinstance(key, str) for key in selected)
    ):
        return {}
    keys = set(selected)
    if len(keys) != profile.get("rule_count") or not keys <= RULE_LANGUAGES.keys():
        return {}
    counts = Counter(language for key in keys for language in RULE_LANGUAGES[key])
    return dict(sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])))


def active_profile():
    path = settings.SCANNER_PROFILE
    if not path or not Path(path).is_file():
        return None
    try:
        profile = json.loads(Path(path).read_text())
        valid = (
            re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}", profile["image"])
            and re.fullmatch(r"\d+\.\d+\.\d+", profile["scanner_version"])
            and profile["rules_sha256"] == hashlib.sha256(RULES_PATH.read_bytes()).hexdigest()
            and profile["platform"] in ("linux/amd64", "linux/arm64")
            and profile["license_reviewed"] is True
        )
        if not valid:
            raise ValueError("Invalid profile")
        return {
            **{
                key: profile[key]
                for key in (
                    "image",
                    "platform",
                    "license_reviewed",
                    "rules_sha256",
                    "scanner_version",
                )
            },
            "id": PROFILE_ID,
            "languages": LANGUAGES,
            "rule_count": len(RULES),
            "parser_version": PARSER_VERSION,
        }
    except (ValueError, KeyError, TypeError, OSError):
        raise ProfileUnavailable() from None


def gitleaks_profile():
    from scanners.adapters.gitleaks.parser import PARSER_VERSION, RULES, RULES_PATH

    if not settings.GITLEAKS_PROFILE:
        return None
    try:
        profile = json.loads(Path(settings.GITLEAKS_PROFILE).read_text())
        if (
            not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}", profile["image"])
            or not re.fullmatch(r"\d+\.\d+\.\d+", profile["scanner_version"])
            or profile["rules_sha256"] != hashlib.sha256(RULES_PATH.read_bytes()).hexdigest()
            or profile["platform"] not in {"linux/arm64", "linux/amd64"}
            or profile["license_reviewed"] is not True
            or len(settings.SECRETS_HMAC_KEY) < 32
        ):
            raise ValueError()
        return {
            **{
                key: profile[key]
                for key in (
                    "image",
                    "scanner_version",
                    "rules_sha256",
                    "platform",
                    "license_reviewed",
                )
            },
            "id": "gitleaks-dir-deep-v2",
            "languages": [],
            "rule_count": len(RULES),
            "parser_version": PARSER_VERSION,
        }
    except (ValueError, KeyError, TypeError, OSError):
        raise ProfileUnavailable() from None


def inventory_profile(scanner):
    path = getattr(settings, scanner.upper() + "_PROFILE")
    if not path:
        return None
    try:
        profile = json.loads(Path(path).read_text())
        rules = settings.BASE_DIR / f"scanners/adapters/{scanner}/config.yaml"
        if (
            not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}", profile["image"])
            or not re.fullmatch(r"\d+\.\d+\.\d+", profile["scanner_version"])
            or profile["rules_sha256"] != hashlib.sha256(rules.read_bytes()).hexdigest()
            or profile["platform"] not in {"linux/arm64", "linux/amd64"}
            or profile["license_reviewed"] is not True
        ):
            raise ValueError()
        selected = {
            key: profile[key]
            for key in ("image", "scanner_version", "rules_sha256", "platform", "license_reviewed")
        }
        if scanner == "osv" and "go_resolution" in profile:
            resolver = profile["go_resolution"]
            if (not isinstance(resolver, dict) or set(resolver) != {"image", "go_version"}
                or not isinstance(resolver["image"], str)
                or not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}", resolver["image"])
                or not isinstance(resolver["go_version"], str)
                or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", resolver["go_version"])):
                raise ValueError()
            selected["go_resolution"] = resolver
            selected["analysis_scope"] = "resolved-dependency-inventory"
        if scanner == "checkov" and "severity_policy" in profile:
            from scanners.adapters.source_full import builtin_checks

            policy = profile["severity_policy"]
            if (
                not isinstance(policy, dict)
                or set(policy) != {"version", "rules"}
                or not isinstance(policy["version"], str)
                or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", policy["version"])
                or not isinstance(policy["rules"], dict)
                or not policy["rules"]
                or any(key not in builtin_checks() or value not in {"low", "medium", "high", "critical"}
                       for key, value in policy["rules"].items())
            ):
                raise ValueError()
            selected["severity_policy"] = policy
        if scanner in {"grype", "trivy", "osv"}:
            for field in (
                "database_sha256",
                "database_built_at",
                "database_schema",
                "database_source",
            ):
                selected[field] = profile[field]
            built = datetime.fromisoformat(profile["database_built_at"].replace("Z", "+00:00"))
            fresh_at = built
            if scanner == "osv" and "database_verification" in profile:
                from scanners.adapters.source_full import LOCKFILES, bundle_digest
                verification = profile["database_verification"]
                if set(verification) != set(LOCKFILES):
                    raise ValueError("Incomplete OSV verification")
                if bundle_digest({k: v["sha256"] for k, v in verification.items()}) != profile["database_sha256"]:
                    raise ValueError("OSV verification hash mismatch")
                dates = []
                for row in verification.values():
                    checked = datetime.fromisoformat(row["verified_at"])
                    modified = datetime.fromisoformat(row["last_modified"])
                    if checked.tzinfo is None or modified.tzinfo is None or modified > checked or checked > datetime.now(timezone.utc) + timedelta(minutes=5):
                        raise ValueError("Invalid OSV verification date")
                    dates.append(checked)
                fresh_at = min(dates)
                selected["database_verified_at"] = fresh_at.isoformat()
                selected["database_verification"] = verification
            if not re.fullmatch(
                r"[a-f0-9]{64}", profile["database_sha256"]
            ) or built > datetime.now(timezone.utc) + timedelta(minutes=5):
                raise ValueError()
            expires_at = database_expiry(selected)
            if datetime.now(timezone.utc) > expires_at:
                raise DatabaseExpired(scanner, expires_at)
        if scanner == "osv" and (
            profile["database_schema"] != "osv-ecosystems-zip-v2"
            or profile["database_source"] != "https://osv-vulnerabilities.storage.googleapis.com/"
        ):
            raise ValueError()
        if scanner in {"osv", "checkov"}:
            from scanners.adapters.source_full import (
                FRAMEWORKS,
                LOCKFILES,
                PROFILE_IDS,
                builtin_checks,
            )

            return {
                **selected,
                "id": PROFILE_IDS[scanner],
                "languages": sorted(FRAMEWORKS if scanner == "checkov" else LOCKFILES),
                "rule_count": len(builtin_checks()) if scanner == "checkov" else 0,
                "parser_version": scanner + "-source-v2",
            }
        if scanner == "trivy" and (
            profile["database_schema"] != "2"
            or not re.fullmatch(
                r"ghcr\.io/aquasecurity/trivy-db@sha256:[a-f0-9]{64}", profile["database_source"]
            )
        ):
            raise ValueError()
        return {
            **selected,
            "id": scanner + "-sbom-v1",
            "languages": [],
            "rule_count": 0,
            "parser_version": TRIVY_PARSER_VERSION
            if scanner == "trivy"
            else scanner + "-cyclonedx-v1",
        }
    except (ValueError, KeyError, TypeError, OSError, OverflowError, AttributeError):
        raise ProfileUnavailable() from None


def static_job_profile(scanner):
    """Effective operator profile for a snapshot/SBOM scanner."""
    if scanner == "semgrep":
        return active_profile()
    if scanner == "gitleaks":
        return gitleaks_profile()
    return inventory_profile(scanner)
