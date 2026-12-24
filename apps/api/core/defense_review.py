"""Read-only project review. Relationships have no direction or causal meaning."""

import re
from collections import defaultdict
from dataclasses import dataclass
from math import ceil
from uuid import UUID

from django.http import Http404
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from . import finding_guidance
from .authorization import authorize
from .dast_models import DastOccurrence
from .finding_lifecycle_models import CorrelationLink
from .models import CodeQLLocation, Finding, Occurrence

KINDS = ("confirmed", "hypothesis", "shared", "single")
GROUPS_PER_PAGE = 8
MEMBERS_PER_PAGE = 20
DEPENDENCY_SCANNERS = {"grype", "trivy", "osv"}
VERSION = r"[\w.+:~-]{1,512}"
PACKAGE = r"[\w@][\w@.+:~-]*(?:/[\w@.+:~-]+)*"
# These tags select general defensive guidance. They never create relationships.
CATEGORIES = {
    "access": {269, 284, 285, 287, 306, 307, 352, 384, 613, 639, 862, 863},
    "secrets": {259, 321, 522, 798},
    "data": {200, 201, 209, 312, 319, 359, 532},
    "input": {20, 22, 73, 74, 77, 78, 79, 80, 89, 90, 94, 95, 113, 116, 117, 502, 611, 918},
    "configuration": {16, 276, 295, 614, 693, 732, 1004, 1188},
    "availability": {400, 405, 770, 772, 789, 835},
}
CWE_AREA = {f"CWE-{number}": area for area, numbers in CATEGORIES.items() for number in numbers}


class Options(serializers.Serializer):
    kind = serializers.ChoiceField(choices=KINDS, required=False)
    group = serializers.UUIDField(required=False)
    page = serializers.IntegerField(min_value=1, default=1)


@dataclass
class Group:
    id: UUID
    basis: str
    ids: list[UUID]


def areas_for(scanner, cwes):
    if scanner in DEPENDENCY_SCANNERS:
        return ("dependencies",)
    if scanner == "gitleaks":
        return ("secrets",)
    areas = {
        CWE_AREA[c]
        for c in (cwes if isinstance(cwes, list) else [])
        if isinstance(c, str) and c in CWE_AREA
    }
    if not areas and scanner == "checkov":
        areas.add("configuration")
    return tuple(sorted(areas)) or ("review",)


def evidence(project_id, active):
    # Use one latest observation per finding. No source text, HTTP responses or
    # stored reports are loaded. Matching keys stay within this request.
    areas, resources, latest = {}, {}, {}
    if not active:
        return areas, resources, latest
    observations = (
        Occurrence.objects.filter(
            finding__project_id=project_id,
            snapshot__project_id=project_id,
            observation__attempt__job__run__project_id=project_id,
        )
        .order_by("finding_id", "-created_at", "-id")
        .distinct("finding_id")
        .values_list(
            "finding_id",
            "id",
            "snapshot_id",
            "created_at",
            "observation__provenance__scanner",
            "observation__location__cwes",
            "observation__location__path",
            "observation__location__package_name",
            "observation__location__package_version",
            "observation__location__purl",
            "observation__location__ecosystem",
        )
    )
    for (
        fid,
        row_id,
        snapshot,
        ts,
        scanner,
        cwes,
        path,
        package,
        version,
        purl,
        ecosystem,
    ) in observations.iterator():
        if fid not in active or not isinstance(scanner, str):
            continue
        latest[fid] = (ts, Occurrence, row_id)
        areas[fid] = areas_for(scanner, cwes)
        if scanner in DEPENDENCY_SCANNERS:
            origin = purl or ecosystem
            if all(isinstance(v, str) and v.strip() for v in (origin, package, version)):
                resources[fid] = ("component", snapshot, origin, package, version)
        elif scanner in {"semgrep", "codeql", "checkov", "gitleaks"}:
            if isinstance(path, str) and path.strip():
                resources[fid] = ("file", snapshot, path)
    personal = (
        CodeQLLocation.objects.filter(
            finding__project_id=project_id, job__snapshot__project_id=project_id
        )
        .order_by("finding_id", "-created_at", "-id")
        .distinct("finding_id")
        .values_list("finding_id", "id", "job__snapshot_id", "created_at", "finding__path", "cwes")
    )
    for fid, row_id, snapshot, ts, path, cwes in personal.iterator():
        if fid in active and (fid not in latest or ts > latest[fid][0]):
            latest[fid] = (ts, CodeQLLocation, row_id)
            resources.pop(fid, None)
            areas[fid] = areas_for("codeql", cwes)
            if path.strip():
                resources[fid] = ("file", snapshot, path)
    dynamic = (
        DastOccurrence.objects.filter(
            finding__project_id=project_id, run__target__project_id=project_id
        )
        .order_by("finding_id", "-created_at", "-id")
        .distinct("finding_id")
        .values_list("finding_id", "id", "created_at", "cwe")
    )
    for fid, row_id, ts, cwe in dynamic.iterator():
        if fid in active and (fid not in latest or ts > latest[fid][0]):
            latest[fid] = (ts, DastOccurrence, row_id)
            resources.pop(fid, None)
            areas[fid] = areas_for("", [cwe])
    return areas, resources, latest


def references_for(rule, scanner, cwes):
    # Only exact, locally catalogued identifiers. With no dependencies this
    # never looks up external advisories or uses URLs from scanner output.
    catalog = finding_guidance.catalog("cwe_catalog.json")[1] if cwes else {}
    known = [cwe for cwe in cwes if cwe in catalog][:2]
    entries = finding_guidance.knowledge(rule, known, {scanner}, [])["entries"]
    result = []
    for entry in entries:
        # weakness() places translated labels on its first entry. Preserve
        # the original publisher's labels for the English edition.
        source = (
            catalog[entry["identifier"]]
            if entry["scope"] == "weakness" and entry["language"] == "en"
            else entry
        )
        result.append(
            {
                **{key: entry[key] for key in ("publisher", "identifier", "url", "language")},
                "mitigations": list(dict.fromkeys(source["mitigations"]))[:3],
                "impacts": list(dict.fromkeys(source["impacts"]))[:3],
            }
        )
    return result


def identifier(value, pattern):
    if isinstance(value, str) and len(value) <= 512 and re.fullmatch(pattern, value):
        return value
    return None


def distinct_ids(values, pattern):
    found = []
    if isinstance(values, list):
        for value in values:
            if identifier(value, pattern) and value not in found:
                found.append(value)
                if len(found) == 8:
                    break
    return found


def visible_records(project_id, details, latest):
    # Fetch only the rows that produced this page. A finding can recur across
    # scans, and occurrence IDs are different from observation IDs.
    ids = defaultdict(list)
    for fid in details:
        if fid in latest:
            _, model, row_id = latest[fid]
            ids[model].append(row_id)
    records = {}

    def add(
        fid, scanner, rule, cwes, snapshot=None, run=None, package=None, version=None, fixes=None
    ):
        scanner = identifier(scanner, r"[a-zA-Z0-9_.-]{1,64}")
        rule = identifier(rule or details[fid].rule_id, r"[\w@.+:-][\w@.+:/-]{0,199}")
        if not scanner or not rule or "//" in rule:
            return
        cwes = distinct_ids(cwes, r"CWE-[1-9][0-9]{0,7}")
        dependency = scanner in DEPENDENCY_SCANNERS
        records[fid] = {
            "scanner": scanner,
            "rule": rule,
            "observed_at": latest[fid][0],
            "run_id": run,
            "snapshot_id": snapshot,
            "cwes": cwes,
            "package_name": identifier(package, PACKAGE) if dependency else None,
            "package_version": identifier(version, VERSION) if dependency else None,
            "fixed_versions": distinct_ids(fixes, VERSION) if dependency else [],
            "references": references_for(rule, scanner, cwes),
        }

    for row in Occurrence.objects.filter(
        id__in=ids[Occurrence],
        finding__project_id=project_id,
        snapshot__project_id=project_id,
        observation__attempt__job__run__project_id=project_id,
    ).values_list(
        "finding_id",
        "observation__provenance__scanner",
        "observation__location__rule_id",
        "observation__location__cwes",
        "snapshot_id",
        "observation__attempt__job__run_id",
        "observation__location__package_name",
        "observation__location__package_version",
        "observation__location__fixed_versions",
    ):
        add(*row)
    for fid, cwes, snapshot in CodeQLLocation.objects.filter(
        id__in=ids[CodeQLLocation],
        finding__project_id=project_id,
        job__snapshot__project_id=project_id,
    ).values_list("finding_id", "cwes", "job__snapshot_id"):
        add(fid, "codeql", None, cwes, snapshot)
    for fid, scanner, template, cwe in DastOccurrence.objects.filter(
        id__in=ids[DastOccurrence],
        finding__project_id=project_id,
        run__target__project_id=project_id,
    ).values_list("finding_id", "run__scanner", "template_id", "cwe"):
        add(fid, scanner, template, [cwe])
    return records


def group_findings(active, links, resources):
    buckets = {k: [] for k in KINDS}
    neighbors = defaultdict(set)
    linked, excluded = set(), set()
    for link_id, a, b, kind, enabled in links:
        if a not in active or b not in active:
            continue
        if not enabled:
            # Don't suggest a group that resurrects an analyst's removed pair.
            if resources.get(a) == resources.get(b):
                excluded.update((a, b))
            continue
        linked.update((a, b))
        if kind == "confirmed":
            neighbors[a].add(b)
            neighbors[b].add(a)
        else:
            buckets["hypothesis"].append(Group(link_id, "hypothesis", sorted([a, b])))

    # Only explicit confirmations participate in connected components.
    unseen = set(neighbors)
    while unseen:
        stack = [unseen.pop()]
        ids = []
        while stack:
            current = stack.pop()
            ids.append(current)
            for other in neighbors[current]:
                if other in unseen:
                    unseen.remove(other)
                    stack.append(other)
        ids.sort()
        buckets["confirmed"].append(Group(ids[0], "confirmed", ids))

    shared = defaultdict(list)
    for fid in active - linked - excluded:
        if fid in resources:
            shared[resources[fid]].append(fid)
    for key, ids in shared.items():
        if len(ids) > 1:
            ids.sort()
            buckets["shared"].append(Group(ids[0], key[0], ids))
            linked.update(ids)
    buckets["single"] = [Group(fid, "single", [fid]) for fid in active - linked]
    for groups in buckets.values():
        groups.sort(key=lambda row: (-len(row.ids), row.id))
    return buckets, neighbors


def joint_impacts(group, neighbors, areas):
    # A label on one finding or an indirect relationship is insufficient.
    # Evaluate all direct confirmations, even those outside the displayed page.
    if group.basis != "confirmed":
        return []
    scenarios = (
        ("privacy", "access", "data"),
        ("interruption", "dependencies", "availability"),
        ("account_scope", "access", "secrets"),
    )
    return [
        name
        for name, a, b in scenarios
        if any(
            a in areas.get(fid, ()) and any(b in areas.get(other, ()) for other in neighbors[fid])
            for fid in group.ids
        )
    ]


class DefenseReview(APIView):
    def get(self, request, project_id):
        authorize(request.user, project_id, "findings:read")
        options = Options(data=request.query_params)
        options.is_valid(raise_exception=True)
        params = options.validated_data
        findings = Finding.objects.filter(project_id=project_id)
        active, excluded, resolved = set(), 0, 0
        for fid, disposition, status in findings.values_list(
            "id", "disposition", "status"
        ).iterator():
            if disposition == "false_positive":
                excluded += 1
            elif status == "resolved":
                resolved += 1
            else:
                active.add(fid)
        links = CorrelationLink.objects.filter(
            left__project_id=project_id, right__project_id=project_id
        ).values_list("id", "left_id", "right_id", "kind", "active")
        areas, keys, latest = evidence(project_id, active)
        groups, neighbors = group_findings(active, links.iterator(), keys)
        counts = {k: len(v) for k, v in groups.items()}
        kind = params.get("kind") or next((k for k in KINDS if counts[k]), "single")
        group_id = params.get("group")
        page = params["page"]
        if group_id:
            selected = [row for row in groups[kind] if row.id == group_id]
            if not selected:
                raise Http404
            pages = ceil(len(selected[0].ids) / MEMBERS_PER_PAGE)
            if page > pages:
                raise Http404
            offset = (page - 1) * MEMBERS_PER_PAGE
        else:
            pages = ceil(counts[kind] / GROUPS_PER_PAGE)
            start = (page - 1) * GROUPS_PER_PAGE
            selected = groups[kind][start : start + GROUPS_PER_PAGE]
            offset = 0
        shown = [fid for g in selected for fid in g.ids[offset : offset + MEMBERS_PER_PAGE]]
        details = findings.only("id", "title", "severity", "rule_id").in_bulk(shown)
        records = visible_records(project_id, details, latest)
        results = []
        for group in selected:
            positions = {fid: i for i, fid in enumerate(group.ids, 1)}
            members = []
            visible = group.ids[offset : offset + MEMBERS_PER_PAGE]
            visible_set = set(visible)
            for fid in visible:
                if fid not in details:
                    raise Http404
                # Keep every confirmed edge between visible members. External
                # references may fill the remaining slots, never displace a local edge.
                direct = neighbors[fid] if kind == "confirmed" else set()
                related = sorted(positions[x] for x in direct & visible_set)
                if len(direct) > len(related):
                    related.extend(
                        sorted(positions[x] for x in direct - visible_set)[
                            : MEMBERS_PER_PAGE - len(related)
                        ]
                    )
                members.append(
                    {
                        "id": fid,
                        "title": details[fid].title,
                        "severity": details[fid].severity,
                        "record": records.get(fid),
                        "areas": areas.get(fid, ("review",)),
                        "number": positions[fid],
                        "related": related,
                        "related_count": len(direct),
                    }
                )
            results.append(
                {
                    "id": group.id,
                    "basis": group.basis,
                    "size": len(group.ids),
                    "members": members,
                    "joint_impacts": joint_impacts(group, neighbors, areas),
                    "areas": sorted(
                        {area for fid in group.ids for area in areas.get(fid, ("review",))}
                    ),
                }
            )
        return Response(
            {
                "total": len(active) + resolved + excluded,
                "active": len(active),
                "resolved": resolved,
                "false_positive": excluded,
                "counts": counts,
                "kind": kind,
                "groups": results,
                "page": page,
                "pages": pages,
            }
        )
