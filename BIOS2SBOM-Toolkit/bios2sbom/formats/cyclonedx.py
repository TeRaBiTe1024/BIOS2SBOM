"""
CycloneDX reader/writer (JSON and XML).

CycloneDX is an OWASP Foundation specification; this module targets the 1.5
schema shape, which is also forward compatible enough to be read by 1.6
tooling. Reference: https://cyclonedx.org/specification/overview/

Only the subset of CycloneDX needed to round-trip the canonical model is
implemented (metadata, nested components, hashes, licenses, cpe, purl,
properties). Standard library only.
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any

from ..model import Component, Document, Hash, Tool, now_iso

SPEC_VERSION = "1.5"
_NS = "http://cyclonedx.org/schema/bom/1.5"


# --------------------------------------------------------------------------- #
# detection
# --------------------------------------------------------------------------- #
def sniff_json(obj: Any) -> bool:
    return isinstance(obj, dict) and obj.get("bomFormat") == "CycloneDX"


def sniff_xml(root: ET.Element) -> bool:
    tag = root.tag.split("}")[-1]
    return tag == "bom" and "cyclonedx.org" in root.tag


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #
def _comp_from_json(node: dict) -> Component:
    comp = Component(
        name=node.get("name", "") or "unnamed",
        ref=node.get("bom-ref", "") or "",
        comp_type=node.get("type", "library"),
        version=node.get("version", "") or "",
        supplier=(node.get("supplier") or {}).get("name", "") if isinstance(
            node.get("supplier"), dict) else "",
        publisher=node.get("publisher", "") or "",
        description=node.get("description", "") or "",
        cpe=node.get("cpe", "") or "",
        purl=node.get("purl", "") or "",
    )
    for h in node.get("hashes") or []:
        if h.get("alg") and h.get("content"):
            comp.hashes.append(Hash(h["alg"], h["content"]))
    for lic in node.get("licenses") or []:
        if isinstance(lic, dict):
            entry = lic.get("license") or {}
            name = entry.get("id") or entry.get("name") or lic.get("expression")
            if name:
                comp.licenses.append(name)
    for p in node.get("properties") or []:
        if p.get("name") is not None:
            comp.properties.append((p["name"], str(p.get("value", ""))))
    for child in node.get("components") or []:
        comp.children.append(_comp_from_json(child))
    return comp


def read_json(text: str) -> Document:
    obj = json.loads(text)
    return read_obj(obj)


def read_obj(obj: dict) -> Document:
    meta = obj.get("metadata") or {}
    doc = Document(source_format="cyclonedx-json")
    doc.serial = obj.get("serialNumber", doc.serial)
    doc.version = str(obj.get("version", "1"))
    doc.timestamp = meta.get("timestamp", doc.timestamp)
    for t in meta.get("tools") or []:
        if isinstance(t, dict):
            doc.tools.append(Tool(t.get("name", ""), t.get("version", ""),
                                  t.get("vendor", "")))
    root = meta.get("component")
    if isinstance(root, dict):
        doc.root = _comp_from_json(root)
        doc.name = doc.root.name or doc.name
    for c in obj.get("components") or []:
        doc.components.append(_comp_from_json(c))
    return doc


def _comp_to_json(comp: Component, include_children: bool = True) -> dict:
    node: dict[str, Any] = {
        "type": comp.comp_type,
        "bom-ref": comp.ref,
        "name": comp.name,
    }
    if comp.version:
        node["version"] = comp.version
    if comp.supplier:
        node["supplier"] = {"name": comp.supplier}
    if comp.publisher:
        node["publisher"] = comp.publisher
    if comp.description:
        node["description"] = comp.description
    if comp.cpe:
        node["cpe"] = comp.cpe
    if comp.purl:
        node["purl"] = comp.purl
    if comp.hashes:
        node["hashes"] = [{"alg": h.alg, "content": h.value} for h in comp.hashes]
    if comp.licenses:
        node["licenses"] = [{"license": {"name": lic}} for lic in comp.licenses]
    if comp.properties:
        node["properties"] = [{"name": k, "value": v} for k, v in comp.properties]
    if include_children and comp.children:
        node["components"] = [_comp_to_json(c) for c in comp.children]
    return node


def _export_flat(doc: Document) -> list[Component]:
    """Flat, de-duplicated component list (excluding the root subject).

    Vulnerability tooling (Dependency-Track, Grype, OSV-Scanner) consumes a
    flat CycloneDX ``components`` array keyed by bom-ref, so the canonical
    tree is flattened here and de-duplicated by bom-ref (which is the SHA-256
    for hashed firmware artifacts).
    """
    root = doc.root
    out: list[Component] = []
    seen: set[str] = set()
    for c in doc.flat_components():
        if c is root:
            continue
        if c.ref in seen:
            continue
        seen.add(c.ref)
        out.append(c)
    return out


def write_json(doc: Document, indent: int = 2) -> str:
    doc.add_tool_self()
    root_comp = doc.root or Component(name=doc.name, comp_type="firmware",
                                      ref=f"root:{doc.name}")
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": doc.serial,
        "version": int(doc.version) if str(doc.version).isdigit() else 1,
        "metadata": {
            "timestamp": doc.timestamp or now_iso(),
            "tools": [
                {"vendor": t.vendor, "name": t.name, "version": t.version}
                for t in doc.tools
            ],
            "component": _comp_to_json(root_comp, include_children=False),
        },
        "components": [_comp_to_json(c, include_children=False)
                       for c in _export_flat(doc)],
    }
    return json.dumps(bom, indent=indent, ensure_ascii=False)


# --------------------------------------------------------------------------- #
# XML
# --------------------------------------------------------------------------- #
def _local(tag: str) -> str:
    return tag.split("}")[-1]


def _comp_from_xml(node: ET.Element) -> Component:
    def child_text(name: str) -> str:
        for c in node:
            if _local(c.tag) == name:
                return (c.text or "").strip()
        return ""

    comp = Component(
        name=child_text("name") or "unnamed",
        ref=node.get("bom-ref", ""),
        comp_type=node.get("type", "library"),
        version=child_text("version"),
        publisher=child_text("publisher"),
        description=child_text("description"),
        cpe=child_text("cpe"),
        purl=child_text("purl"),
    )
    for c in node:
        lname = _local(c.tag)
        if lname == "hashes":
            for h in c:
                alg = h.get("alg")
                if alg and (h.text or "").strip():
                    comp.hashes.append(Hash(alg, h.text.strip()))
        elif lname == "properties":
            for p in c:
                nm = p.get("name")
                if nm is not None:
                    comp.properties.append((nm, (p.text or "").strip()))
        elif lname == "components":
            for sub in c:
                comp.children.append(_comp_from_xml(sub))
    return comp


def read_xml(text: str) -> Document:
    root = ET.fromstring(text)
    doc = Document(source_format="cyclonedx-xml")
    doc.serial = root.get("serialNumber", doc.serial)
    doc.version = root.get("version", "1")
    for meta in root:
        if _local(meta.tag) != "metadata":
            continue
        for m in meta:
            if _local(m.tag) == "timestamp":
                doc.timestamp = (m.text or "").strip() or doc.timestamp
            elif _local(m.tag) == "component":
                doc.root = _comp_from_xml(m)
                doc.name = doc.root.name or doc.name
    for c in root:
        if _local(c.tag) == "components":
            for sub in c:
                doc.components.append(_comp_from_xml(sub))
    return doc


def _comp_to_xml(comp: Component, include_children: bool = True) -> ET.Element:
    el = ET.Element("component", {"type": comp.comp_type, "bom-ref": comp.ref})
    ET.SubElement(el, "name").text = comp.name
    if comp.version:
        ET.SubElement(el, "version").text = comp.version
    if comp.publisher:
        ET.SubElement(el, "publisher").text = comp.publisher
    if comp.description:
        ET.SubElement(el, "description").text = comp.description
    if comp.cpe:
        ET.SubElement(el, "cpe").text = comp.cpe
    if comp.purl:
        ET.SubElement(el, "purl").text = comp.purl
    if comp.hashes:
        hs = ET.SubElement(el, "hashes")
        for h in comp.hashes:
            he = ET.SubElement(hs, "hash", {"alg": h.alg})
            he.text = h.value
    if comp.licenses:
        ls = ET.SubElement(el, "licenses")
        for lic in comp.licenses:
            le = ET.SubElement(ls, "license")
            ET.SubElement(le, "name").text = lic
    if comp.properties:
        ps = ET.SubElement(el, "properties")
        for k, v in comp.properties:
            pe = ET.SubElement(ps, "property", {"name": k})
            pe.text = v
    if include_children and comp.children:
        cs = ET.SubElement(el, "components")
        for c in comp.children:
            cs.append(_comp_to_xml(c))
    return el


def write_xml(doc: Document) -> str:
    doc.add_tool_self()
    root_comp = doc.root or Component(name=doc.name, comp_type="firmware",
                                      ref=f"root:{doc.name}")
    bom = ET.Element("bom", {
        "xmlns": _NS,
        "serialNumber": doc.serial,
        "version": str(doc.version),
    })
    meta = ET.SubElement(bom, "metadata")
    ET.SubElement(meta, "timestamp").text = doc.timestamp or now_iso()
    tools = ET.SubElement(meta, "tools")
    for t in doc.tools:
        te = ET.SubElement(tools, "tool")
        ET.SubElement(te, "vendor").text = t.vendor
        ET.SubElement(te, "name").text = t.name
        ET.SubElement(te, "version").text = t.version
    meta.append(_comp_to_xml(root_comp, include_children=False))
    comps = ET.SubElement(bom, "components")
    for c in _export_flat(doc):
        comps.append(_comp_to_xml(c, include_children=False))
    ET.indent(bom, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(
        bom, encoding="unicode")
