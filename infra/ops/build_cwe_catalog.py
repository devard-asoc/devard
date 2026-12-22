"""Build the offline Findings catalog from a pinned MITRE CWE XML release.

Run this script explicitly to update the bundled file. Use --archive PATH for
an offline rebuild and --check to compare the result without writing. Review
the definition omissions and selected mitigation sentences for every release.
"""

import argparse
import hashlib
import io
import json
import re
import urllib.request
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "apps/api/core/cwe_catalog.json"
LICENSE = ROOT / "docs/cwe-catalog-license.txt"
VERSION = "5.1"
SOURCE_URL = f"https://cwe.mitre.org/data/xml/cwec_v{VERSION}.xml.zip"
SHA256 = "e04ddb2205652ad60d85116333e20b88f136229b9207b34b6b43dcff15257a56"
NAMESPACE = {"": "http://cwe.mitre.org/cwe-8"}

# Only the first sentence of a reviewed Potential_Mitigations/Mitigation
# (one-based XML position), in addition to the structured strategy labels.
# All other prose, including examples, extended descriptions and consequence
# notes, is excluded. These positions apply only to the exact pinned archive.
# fmt: off
REVIEWED_MITIGATIONS = {
    15: 3, 20: 5, 22: 3, 23: 2, 36: 2, 59: 1, 61: 2, 73: 3,
    77: 1, 78: 1, 79: 2, 80: 2, 88: 1, 89: 2, 93: 2, 94: 1, 95: 1, 96: 2,
    113: 1, 116: 2, 117: 2, 119: 1, 120: 1, 121: 3, 122: 5, 123: 1,
    125: 2, 129: 2, 131: 3, 134: 2, 155: 4, 176: 3, 180: 1, 182: 3,
    184: 1, 190: 4, 193: 1, 200: 1, 201: 1, 203: 2, 209: 2, 215: 1,
    242: 1, 250: 1, 252: 1, 259: 1, 269: 2, 284: 2, 285: 2, 287: 1,
    288: 1, 295: 1, 297: 2, 306: 3, 311: 3, 312: 1, 319: 1, 322: 2,
    326: 1, 327: 1, 330: 1, 352: 3, 353: 2, 359: 1, 362: 5, 367: 3,
    378: 2, 379: 2, 384: 1, 390: 1, 400: 1, 401: 1, 404: 4, 415: 2,
    416: 1, 425: 1, 426: 2, 427: 2, 434: 3, 441: 1, 457: 1, 476: 1,
    477: 1, 489: 1, 497: 1, 502: 1, 521: 2, 522: 2, 532: 3, 538: 1, 539: 1,
    547: 1, 552: 1, 554: 1, 563: 1, 599: 2, 601: 3, 605: 1, 611: 1,
    614: 1, 640: 1, 643: 1, 665: 3, 676: 1, 732: 4, 754: 2, 761: 4,
    770: 2, 772: 3, 776: 1, 787: 1, 798: 1, 807: 1, 829: 7, 862: 2,
    863: 2, 908: 1, 915: 3, 916: 1, 917: 1, 918: 1, 942: 1, 1004: 1,
    1021: 1, 1022: 1, 1173: 1, 1275: 1, 1295: 1, 1327: 2, 1333: 4,
    1336: 2, 1392: 2, 1427: 2,
}
# fmt: on


def plain_text(node: ET.Element) -> str:
    text = " ".join(" ".join(node.itertext()).split())
    text = re.sub(r" ?\[REF-\d+\]", "", text).replace("()", "")
    return re.sub(r" \((?:e\.g\.|for example|such as)[^()]*\)", "", text)


def definition(weakness: ET.Element, number: int) -> tuple[str, str]:
    """Omit literal path, markup and other syntax illustrations in short definitions."""
    name = weakness.attrib["Name"].replace("()", "")
    description = plain_text(weakness.find("Description", NAMESPACE))
    if 23 <= number <= 57:
        name = name.partition(": '")[0]
        if number <= 36:
            description = re.sub(
                r"""(?:such as )?['"][^'"]+['"] (?:\([^)]+\) )?""", "", description
            )
        elif number == 57:
            description = re.sub(r"'[^']+'", "…", description)
        else:
            description = re.sub(r" \('[^']+'\)", "", description)
    if number == 80:
        description = re.sub(r" such as .*? that could", " that could", description)
    if number == 83:
        description = re.sub(r'"[^"]+" or other ', "", description)
    if number in {67, 82, 83, 154, 337, 341, 590, 597}:
        description = description.partition(" such as")[0].rstrip(",") + "."
    if number in {156, 241, 1050, 1082}:
        description = description.partition(", e.g.")[0] + "."
    if number in {93, 278, 1038}:
        description = re.sub(r", e\.g\. [^,]+,", ",", description)
    if number == 114:
        description = description.partition(" (and payloads)")[0] + "."
    if number == 294:
        description = re.sub(r" to sniff .*", " to … bypass authentication.", description)
    if number == 553:
        description = re.sub(r" in /.*", " in … accessible directories.", description)
    return name, description


def labels(weakness: ET.Element, path: str) -> list[str]:
    return list(
        dict.fromkeys(
            n.text for n in weakness.findall(path, NAMESPACE) if n.text and n.text != "Other"
        )
    )


def entry(weakness: ET.Element) -> dict:
    number = int(weakness.attrib["ID"])
    name, description = definition(weakness, number)
    mitigations = labels(weakness, "Potential_Mitigations/Mitigation/Strategy")
    if position := REVIEWED_MITIGATIONS.get(number):
        path = "Potential_Mitigations/Mitigation/Description"
        text = plain_text(weakness.findall(path, NAMESPACE)[position - 1])
        mitigations.insert(0, text.partition(". ")[0].rstrip(".") + ".")
    return {
        "name": name,
        "description": description,
        "impacts": labels(weakness, "Common_Consequences/Consequence/Impact"),
        "mitigations": mitigations[:5],
        # CWE 5.1 does not specify prerequisites. A lifecycle phase or an
        # applicable platform is not evidence that a finding is reachable.
        "conditions": [],
    }


def build_catalog(archive: bytes) -> dict:
    if hashlib.sha256(archive).hexdigest() != SHA256:
        raise ValueError("CWE archive SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as compressed:
        root = ET.fromstring(compressed.read(f"cwec_v{VERSION}.xml"))
    if root.get("Name") != "CWE" or root.get("Version") != VERSION:
        raise ValueError("Unexpected CWE catalog version")
    weaknesses = root.findall("Weaknesses/Weakness", NAMESPACE)
    entries = {f"CWE-{w.attrib['ID']}": entry(w) for w in weaknesses}
    if not entries or len(entries) != len(weaknesses):
        raise ValueError("Missing or duplicate CWE entries")
    return {
        "version": VERSION,
        "source_url": SOURCE_URL,
        "sha256": SHA256,
        "license": LICENSE.read_text(encoding="utf-8").strip(),
        "entries": entries,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="path to the pinned CWE XML ZIP")
    parser.add_argument("--check", action="store_true", help="verify the existing catalog")
    args = parser.parse_args()
    if args.archive:
        archive = args.archive.read_bytes()
    else:
        with urllib.request.urlopen(SOURCE_URL, timeout=30) as response:
            archive = response.read(8 * 1024 * 1024)
    catalog = build_catalog(archive)
    data = (json.dumps(catalog, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if args.check:
        if CATALOG.read_bytes() != data:
            raise SystemExit("Bundled CWE catalog differs from the pinned source")
    else:
        CATALOG.write_bytes(data)
    print(f"CWE {VERSION} ({len(catalog['entries'])} entries, {len(data)} bytes)")


if __name__ == "__main__":
    main()
