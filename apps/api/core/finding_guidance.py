"""Source-bound explanations from local reference publications, never from rule substrings."""

import json
import re
from functools import lru_cache
from pathlib import Path

from integrations.advisories import nvd
from integrations.advisories.catalog import CVE

from .knowledge_labels import IMPACT, STRATEGY, cvss_labels

GHSA = re.compile(r"GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2}")
OSV = re.compile(r"(?:PYSEC|RUSTSEC|GO|GSD|OSV|BIT-[A-Za-z0-9.-]{1,40})-[0-9]{4}-[0-9]{1,16}")
OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/"
CHEATSHEETS = {
    "CWE-78": "OS_Command_Injection_Defense",
    "CWE-79": "Cross_Site_Scripting_Prevention",
    "CWE-89": "SQL_Injection_Prevention",
    "CWE-90": "LDAP_Injection_Prevention",
    "CWE-117": "Logging",
    "CWE-209": "Error_Handling",
    "CWE-259": "Secrets_Management",
    "CWE-284": "Authorization",
    "CWE-287": "Authentication",
    "CWE-295": "Transport_Layer_Security",
    "CWE-306": "Authentication",
    "CWE-319": "Transport_Layer_Security",
    "CWE-326": "Cryptographic_Storage",
    "CWE-327": "Cryptographic_Storage",
    "CWE-352": "Cross-Site_Request_Forgery_Prevention",
    "CWE-502": "Deserialization",
    "CWE-521": "Authentication",
    "CWE-601": "Unvalidated_Redirects_and_Forwards",
    "CWE-611": "XML_External_Entity_Prevention",
    "CWE-614": "Session_Management",
    "CWE-798": "Secrets_Management",
    "CWE-918": "Server_Side_Request_Forgery_Prevention",
    "CWE-1004": "Session_Management",
}

# Summaries of the cited vendor/operator documentation. These are recommendations,
# not attestations about a live secret, container, or deployed environment.
PRACTICES = {
    "secrets": (
        "OWASP",
        OWASP + "Secrets_Management_Cheat_Sheet.html",
        "Если секрет попал в код",
        "Копии значения могут остаться в истории изменений и журналах.",
        "При подтверждённой утечке сразу отзовите секрет, замените его и проверьте историю использования.",
    ),
    "CKV_DOCKER_2": (
        "Docker",
        "https://docs.docker.com/reference/dockerfile/#healthcheck",
        "Проверка работоспособности контейнера",
        "Процесс может продолжать работать, даже когда сервис уже не отвечает.",
        "Задайте HEALTHCHECK и проверьте, что он обнаруживает потерю работоспособности сервиса.",
    ),
    "CKV_DOCKER_3": (
        "Docker",
        "https://docs.docker.com/reference/dockerfile/#user",
        "Пользователь контейнера",
        "Инструкция USER определяет пользователя для последующих команд и запуска контейнера.",
        "Укажите пользователя и при необходимости группу для запуска процесса.",
    ),
    "CKV_DOCKER_7": (
        "Docker",
        "https://docs.docker.com/build/building/best-practices/#pin-base-image-versions",
        "Версия базового образа",
        "Со временем один и тот же тег может указывать на разные версии образа.",
        "Для воспроизводимой сборки закрепите digest образа и планируйте его обновление.",
    ),
    "CKV_AWS_16": (
        "AWS",
        "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html",
        "Шифрование данных Amazon RDS",
        "Шифрование защищает данные при доступе к базовому хранилищу.",
        "Проверьте состояние шифрования экземпляра и порядок переноса существующих данных в документации AWS.",
    ),
    "CKV_AWS_17": (
        "AWS",
        "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html",
        "Сетевой доступ к Amazon RDS",
        "Внешняя доступность экземпляра зависит от настройки публичного доступа, сети и групп безопасности.",
        "Сверьте параметр публичного доступа и разрешённые подключения в группах безопасности.",
    ),
}


@lru_cache(maxsize=2)
def catalog(name):
    try:
        doc = json.loads(Path(__file__).with_name(name).read_bytes())
        version, rows = doc["version"], doc["entries"]
        if not isinstance(version, str) or not version or not isinstance(rows, dict):
            return None, {}
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None, {}
    entries = {}
    for key, row in rows.items():
        if not re.fullmatch(r"CWE-[1-9][0-9]*", key) or not isinstance(row, dict):
            continue
        if not all(isinstance(row.get(k), str) for k in ("name", "description")):
            continue
        if name == "cwe_catalog.json":
            if not all(
                isinstance(row.get(k), list) and all(isinstance(s, str) for s in row[k])
                for k in ("impacts", "mitigations")
            ):
                continue
        elif row.get("mitigation") is not None and not isinstance(row["mitigation"], str):
            continue
        entries[key] = row
    return version, entries


def reference(identifier, publisher, url):
    return dict(identifier=identifier, publisher=publisher, url=url)


def entry(
    ref,
    scope,
    title,
    description,
    *,
    version=None,
    language="ru",
    conditions=(),
    impacts=(),
    mitigations=(),
):
    return dict(
        **ref,
        scope=scope,
        title=title,
        description=description,
        language=language,
        version=version,
        conditions=list(conditions),
        impacts=list(impacts),
        mitigations=list(mitigations),
    )


def weakness(key):
    release, original = catalog("cwe_catalog.json")
    major, local = catalog("cwe_ru.json")
    row = original.get(key)
    if not row:
        return []
    translated = local.get(key) if release == major else None
    source = reference(key, "MITRE CWE", f"https://cwe.mitre.org/data/definitions/{key[4:]}.html")
    english = entry(
        source, "weakness", row["name"], row["description"], version=release, language="en"
    )
    result = [english]
    if translated:
        result.insert(
            0,
            entry(
                source, "weakness", translated["name"], translated["description"], version=release
            ),
        )
    result[0]["impacts"] = [IMPACT.get(label, label) for label in row["impacts"]]
    for label in row["mitigations"]:
        if translated and label not in STRATEGY and translated.get("mitigation"):
            result[0]["mitigations"].append(translated["mitigation"])
            english["mitigations"].append(label)
        else:
            result[0]["mitigations"].append(STRATEGY.get(label, label))
    return result


def advisory_ids(dependencies, rule):
    if not dependencies:
        return []
    ids = [rule]
    for dep in dependencies:
        ids.append(dep.get("vulnerability_id"))
        aliases = dep.get("aliases")
        if isinstance(aliases, list):
            ids.extend(aliases[:64])
    return list(dict.fromkeys(key for key in ids if isinstance(key, str) and len(key) <= 80))


def knowledge(rule, cwes, scanners, dependencies):
    entries, refs = [], {}

    def cite(identifier, publisher, url):
        refs[url] = reference(identifier, publisher, url)
        return refs[url]

    ids = advisory_ids(dependencies, rule)
    cves = [key for key in ids if CVE.fullmatch(key)][:8]
    indexed = nvd.lookup(cves) if cves else {}
    classes = set(cwes)
    for key in cves:
        ref = cite(key, "NIST NVD", "https://nvd.nist.gov/vuln/detail/" + key)
        cite(key, "CVE Program", "https://www.cve.org/CVERecord?id=" + key)
        advisory = indexed.get(key)
        if not advisory:
            continue
        classes.update(advisory["cwes"])
        version, conditions, impacts = cvss_labels(advisory["vector"])
        if version:
            cite(
                "CVSS " + version,
                "FIRST",
                f"https://www.first.org/cvss/v{version}/specification-document",
            )
        if advisory["description"] or conditions:
            title = key + (f" · CVSS {version}" if version else "")
            entries.append(
                entry(
                    ref,
                    "advisory",
                    title,
                    advisory["description"],
                    language="en",
                    version=advisory["modified"][:10],
                    conditions=conditions,
                    impacts=impacts,
                )
            )
    for key in ids[:32]:
        if GHSA.fullmatch(key):
            cite(key, "GitHub Advisory Database", "https://github.com/advisories/" + key)
        elif OSV.fullmatch(key):
            cite(key, "OSV", "https://osv.dev/vulnerability/" + key)
    known = catalog("cwe_catalog.json")[1] if classes else {}
    for key in sorted(k for k in classes if k in known)[:8]:
        entries.extend(weakness(key))
        if sheet := CHEATSHEETS.get(key):
            cite(key, "OWASP", OWASP + sheet + "_Cheat_Sheet.html")
    practice = "secrets" if "gitleaks" in scanners else rule if "checkov" in scanners else None
    if practice in PRACTICES and (practice != "secrets" or "gitleaks" in scanners):
        publisher, url, title, description, advice = PRACTICES[practice]
        source = reference(
            "Secrets Management" if practice == "secrets" else practice, publisher, url
        )
        entries.append(entry(source, "practice", title, description, mitigations=[advice]))
    return {"entries": entries, "references": list(refs.values())}


def guidance(data):
    """A source-backed, example-free summary for clients predating knowledge."""
    primary = next(iter(data["entries"]), None)
    return {
        "title": primary["title"] if primary else "Справка недоступна",
        "description": (primary or {}).get("description")
        or "Нет описания из проверенного источника.",
        "conditions": (primary or {}).get("conditions", []),
        "remediation": " ".join((primary or {}).get("mitigations", []))
        or "Нет рекомендации из проверенного источника.",
        "before": None,
        "after": None,
        "language": None,
        "validation": "Применимость к проекту требует проверки.",
    }
