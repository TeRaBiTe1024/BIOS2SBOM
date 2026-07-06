"""
SPDX reader/writer (JSON and tag-value), targeting SPDX 2.3.

SPDX is a Linux Foundation / ISO-IEC 5962 specification. Reference:
https://spdx.github.io/spdx-spec/v2.3/

SPDX has no nested packages, so on write the canonical tree is flattened and
parent/child nesting is expressed with CONTAINS relationships; the document
DESCRIBES the root package. On read, CONTAINS relationships are used to rebuild
nesting when present. Standard library only.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..model import Component, Document, Hash, Relationship, Tool, now_iso

SPDX_VERSION = "SPDX-2.3"
DATA_LICENSE = "CC0-1.0"

# canonical (CycloneDX) type <-> SPDX primaryPackagePurpose
_TYPE_TO_PURPOSE = {
    "application": "APPLICATION",
    "library": "LIBRARY",
    "framework": "FRAMEWORK",
    "container": "CONTAINER",
    "operating-system": "OPERATING-SYSTEM",
    "device": "DEVICE",
    "firmware": "FIRMWARE",
    "file": "FILE",
    "data": "OTHER",
}
_PURPOSE_TO_TYPE = {v: k for k, v in _TYPE_TO_PURPOSE.items()}

# canonical alg (CycloneDX spelling) -> SPDX checksum algorithm spelling
_ALG_TO_SPDX = {
    "SHA-1": "SHA1", "SHA-256": "SHA256", "SHA-384": "SHA384",
    "SHA-512": "SHA512", "MD5": "MD5", "SHA3-256": "SHA3-256",
}
_SPDX_TO_ALG = {v: k for k, v in _ALG_TO_SPDX.items()}


def sniff_json(obj: Any) -> bool:
    return isinstance(obj, dict) and str(obj.get("spdxVersion", "")).startswith("SPDX-")


def sniff_tv(text: str) -> bool:
    head = text.lstrip()[:400]
    return "SPDXVersion:" in head or head.startswith("SPDXVersion")


def _spdxid(ref: str, used: set[str]) -> str:
    base = "SPDXRef-" + re.sub(r"[^a-zA-Z0-9.\-]", "-", ref)[:60]
    cand = base
    n = 1
    while cand in used:
        n += 1
        cand = f"{base}-{n}"
    used.add(cand)
    return cand


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #
def _package_to_json(comp: Component, spdxid: str) -> dict:
    pkg: dict[str, Any] = {
        "name": comp.name,
        "SPDXID": spdxid,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
    }
    if comp.version:
        pkg["versionInfo"] = comp.version
    if comp.supplier:
        pkg["supplier"] = f"Organization: {comp.supplier}"
    if comp.description:
        pkg["description"] = comp.description
    pkg["licenseConcluded"] = comp.licenses[0] if comp.licenses else "NOASSERTION"
    pkg["licenseDeclared"] = comp.licenses[0] if comp.licenses else "NOASSERTION"
    if comp.hashes:
        pkg["checksums"] = [
            {"algorithm": _ALG_TO_SPDX.get(h.alg, h.alg), "checksumValue": h.value}
            for h in comp.hashes
        ]
    ext = []
    if comp.cpe:
        ext.append({"referenceCategory": "SECURITY",
                    "referenceType": "cpe23Type", "referenceLocator": comp.cpe})
    if comp.purl:
        ext.append({"referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl", "referenceLocator": comp.purl})
    if ext:
        pkg["externalRefs"] = ext
    purpose = _TYPE_TO_PURPOSE.get(comp.comp_type)
    if purpose:
        pkg["primaryPackagePurpose"] = purpose
    if comp.properties:
        pkg["annotations"] = [
            {"annotationType": "OTHER", "annotator": "Tool: BioSBOM",
             "annotationDate": now_iso(),
             "comment": f"{k}={v}"} for k, v in comp.properties
        ]
    return pkg


def write_json(doc: Document, indent: int = 2) -> str:
    doc.add_tool_self()
    used: set[str] = {"SPDXRef-DOCUMENT"}
    flat = doc.flat_components()
    ids: dict[int, str] = {}
    packages = []
    relationships = []

    root = doc.root
    ordered = ([root] if root else []) + [c for c in flat if c is not root]
    for comp in ordered:
        sid = _spdxid(comp.ref or comp.name, used)
        ids[id(comp)] = sid
        packages.append(_package_to_json(comp, sid))

    if root is not None:
        relationships.append({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": ids[id(root)],
        })
    for comp in ordered:
        for child in comp.children:
            if id(child) in ids:
                relationships.append({
                    "spdxElementId": ids[id(comp)],
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": ids[id(child)],
                })

    creators = [f"Tool: {t.name}-{t.version}" if t.version else f"Tool: {t.name}"
                for t in doc.tools]
    for a in doc.authors:
        creators.append(f"Person: {a}")
    if not creators:
        creators = ["Tool: BioSBOM-1.0.0"]

    out = {
        "spdxVersion": SPDX_VERSION,
        "dataLicense": DATA_LICENSE,
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": doc.name,
        "documentNamespace": doc.namespace or doc.serial,
        "creationInfo": {"created": doc.timestamp or now_iso(), "creators": creators},
        "packages": packages,
        "relationships": relationships,
    }
    return json.dumps(out, indent=indent, ensure_ascii=False)


def _package_from_json(pkg: dict) -> Component:
    comp = Component(
        name=pkg.get("name", "unnamed") or "unnamed",
        ref=pkg.get("SPDXID", ""),
        version=pkg.get("versionInfo", "") or "",
        supplier=re.sub(r"^(Organization|Person):\s*", "",
                        pkg.get("supplier", "") or ""),
        description=pkg.get("description", "") or "",
        comp_type=_PURPOSE_TO_TYPE.get(pkg.get("primaryPackagePurpose", ""), "library"),
    )
    lic = pkg.get("licenseDeclared") or pkg.get("licenseConcluded")
    if lic and lic != "NOASSERTION":
        comp.licenses.append(lic)
    for c in pkg.get("checksums") or []:
        alg = _SPDX_TO_ALG.get(c.get("algorithm", ""), c.get("algorithm", ""))
        if alg and c.get("checksumValue"):
            comp.hashes.append(Hash(alg, c["checksumValue"]))
    for e in pkg.get("externalRefs") or []:
        loc = e.get("referenceLocator", "")
        if e.get("referenceType") == "cpe23Type":
            comp.cpe = loc
        elif e.get("referenceType") == "purl":
            comp.purl = loc
    for a in pkg.get("annotations") or []:
        comment = a.get("comment", "")
        if "=" in comment:
            k, v = comment.split("=", 1)
            comp.properties.append((k, v))
    return comp


def read_json(text: str) -> Document:
    obj = json.loads(text)
    doc = Document(source_format="spdx-json")
    doc.name = obj.get("name", doc.name)
    doc.namespace = obj.get("documentNamespace", "")
    ci = obj.get("creationInfo") or {}
    doc.timestamp = ci.get("created", doc.timestamp)
    for cr in ci.get("creators") or []:
        if cr.startswith("Tool:"):
            body = cr[5:].strip()
            name, _, ver = body.rpartition("-")
            doc.tools.append(Tool(name or body, ver))
        elif cr.startswith("Person:"):
            doc.authors.append(cr[7:].strip())
    by_id: dict[str, Component] = {}
    for pkg in obj.get("packages") or []:
        comp = _package_from_json(pkg)
        by_id[comp.ref] = comp
    contained: set[str] = set()
    described: list[str] = []
    for rel in obj.get("relationships") or []:
        rt = rel.get("relationshipType")
        src = rel.get("spdxElementId")
        tgt = rel.get("relatedSpdxElement")
        if rt == "CONTAINS" and src in by_id and tgt in by_id:
            by_id[src].children.append(by_id[tgt])
            contained.add(tgt)
        elif rt == "DESCRIBES" and tgt in by_id:
            described.append(tgt)
        else:
            doc.relationships.append(Relationship(src or "", rt or "", tgt or ""))
    if described:
        doc.root = by_id.get(described[0])
    for cid, comp in by_id.items():
        if cid in contained:
            continue
        if doc.root is not None and comp is doc.root:
            continue
        doc.components.append(comp)
    return doc


# --------------------------------------------------------------------------- #
# tag-value
# --------------------------------------------------------------------------- #
def write_tv(doc: Document) -> str:
    doc.add_tool_self()
    used: set[str] = {"SPDXRef-DOCUMENT"}
    flat = doc.flat_components()
    ids: dict[int, str] = {}
    lines: list[str] = []
    lines.append(f"SPDXVersion: {SPDX_VERSION}")
    lines.append(f"DataLicense: {DATA_LICENSE}")
    lines.append("SPDXID: SPDXRef-DOCUMENT")
    lines.append(f"DocumentName: {doc.name}")
    lines.append(f"DocumentNamespace: {doc.namespace or doc.serial}")
    lines.append(f"Created: {doc.timestamp or now_iso()}")
    for t in doc.tools:
        v = f"-{t.version}" if t.version else ""
        lines.append(f"Creator: Tool: {t.name}{v}")
    lines.append("")

    root = doc.root
    ordered = ([root] if root else []) + [c for c in flat if c is not root]
    for comp in ordered:
        sid = _spdxid(comp.ref or comp.name, used)
        ids[id(comp)] = sid
        lines.append(f"PackageName: {comp.name}")
        lines.append(f"SPDXID: {sid}")
        if comp.version:
            lines.append(f"PackageVersion: {comp.version}")
        lines.append("PackageDownloadLocation: NOASSERTION")
        lines.append("FilesAnalyzed: false")
        lines.append(f"PackageLicenseConcluded: "
                     f"{comp.licenses[0] if comp.licenses else 'NOASSERTION'}")
        for h in comp.hashes:
            lines.append(f"PackageChecksum: {_ALG_TO_SPDX.get(h.alg, h.alg)}: {h.value}")
        if comp.cpe:
            lines.append(f"ExternalRef: SECURITY cpe23Type {comp.cpe}")
        if comp.purl:
            lines.append(f"ExternalRef: PACKAGE-MANAGER purl {comp.purl}")
        purpose = _TYPE_TO_PURPOSE.get(comp.comp_type)
        if purpose:
            lines.append(f"PrimaryPackagePurpose: {purpose}")
        lines.append("")

    if root is not None:
        lines.append(f"Relationship: SPDXRef-DOCUMENT DESCRIBES {ids[id(root)]}")
    for comp in ordered:
        for child in comp.children:
            if id(child) in ids:
                lines.append(f"Relationship: {ids[id(comp)]} CONTAINS {ids[id(child)]}")
    return "\n".join(lines) + "\n"


def read_tv(text: str) -> Document:
    doc = Document(source_format="spdx-tv")
    by_id: dict[str, Component] = {}
    cur: Component | None = None
    rels: list[tuple[str, str, str]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip()
        val = val.strip()
        if key == "DocumentName":
            doc.name = val
        elif key == "DocumentNamespace":
            doc.namespace = val
        elif key == "Created":
            doc.timestamp = val
        elif key == "Creator" and val.startswith("Tool:"):
            body = val[5:].strip()
            name, _, ver = body.rpartition("-")
            doc.tools.append(Tool(name or body, ver))
        elif key == "PackageName":
            cur = Component(name=val)
        elif key == "SPDXID" and cur is not None:
            cur.ref = val
            by_id[val] = cur
        elif key == "PackageVersion" and cur is not None:
            cur.version = val
        elif key == "PackageLicenseConcluded" and cur is not None and val != "NOASSERTION":
            cur.licenses.append(val)
        elif key == "PackageChecksum" and cur is not None:
            alg, _, hv = val.partition(":")
            cur.hashes.append(Hash(_SPDX_TO_ALG.get(alg.strip(), alg.strip()), hv.strip()))
        elif key == "ExternalRef" and cur is not None:
            parts = val.split()
            if len(parts) >= 3 and parts[1] == "cpe23Type":
                cur.cpe = parts[2]
            elif len(parts) >= 3 and parts[1] == "purl":
                cur.purl = parts[2]
        elif key == "PrimaryPackagePurpose" and cur is not None:
            cur.comp_type = _PURPOSE_TO_TYPE.get(val, "library")
        elif key == "Relationship":
            p = val.split()
            if len(p) == 3:
                rels.append((p[0], p[1], p[2]))
    contained: set[str] = set()
    described: list[str] = []
    for src, rt, tgt in rels:
        if rt == "CONTAINS" and src in by_id and tgt in by_id:
            by_id[src].children.append(by_id[tgt])
            contained.add(tgt)
        elif rt == "DESCRIBES" and tgt in by_id:
            described.append(tgt)
    if described:
        doc.root = by_id.get(described[0])
    for cid, comp in by_id.items():
        if cid in contained or (doc.root is not None and comp is doc.root):
            continue
        doc.components.append(comp)
    return doc
