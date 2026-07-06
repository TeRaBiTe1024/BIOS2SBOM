"""
SWID reader/writer (ISO/IEC 19770-2:2015 XML).

A SWID tag is a <SoftwareIdentity> element with Entity, Meta and Payload
children. Reference: ISO/IEC 19770-2:2015; see also NIST IR 8060.

Mapping to the canonical model:
  * the document root component  -> the <SoftwareIdentity> attributes and its
    <Entity> (role tagCreator/softwareCreator);
  * every other component        -> a <File> under <Payload>.

ISO SWID <File> natively carries only name, size and hashes. Fields the
canonical model has but SWID's Payload/File does not (component type, version,
cpe, purl, arbitrary properties) are written into a BioSBOM extension namespace
so the conversion round-trips without loss. The SHA-256 of each file is *also*
emitted as the standard W3C xmlenc attribute so ordinary SWID consumers still
see it. Standard library only.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from ..model import Component, Document, Hash, Tool, now_iso

SWID_NS = "http://standards.iso.org/iso/19770/-2/2015/schema.xsd"
SHA256_NS = "http://www.w3.org/2001/04/xmlenc#sha256"
B_NS = "https://icomp.ufam.edu.br/ns/biosbom/1.0"

ET.register_namespace("", SWID_NS)
ET.register_namespace("sha256", SHA256_NS)
ET.register_namespace("b", B_NS)


def sniff_xml(root: ET.Element) -> bool:
    return root.tag.split("}")[-1] == "SoftwareIdentity"


def _s(tag: str) -> str:
    return f"{{{SWID_NS}}}{tag}"


def _b(tag: str) -> str:
    return f"{{{B_NS}}}{tag}"


def _file_from_comp(comp: Component) -> ET.Element:
    el = ET.Element(_s("File"), {"name": comp.name})
    size = comp.get_property("size")
    if size:
        el.set("size", str(size))
    ph = comp.primary_hash("SHA-256")
    if ph is not None:
        el.set(f"{{{SHA256_NS}}}hash", ph.value)
    el.set(_b("ref"), comp.ref)
    el.set(_b("type"), comp.comp_type)
    if comp.version:
        el.set(_b("version"), comp.version)
    if comp.cpe:
        el.set(_b("cpe"), comp.cpe)
    if comp.purl:
        el.set(_b("purl"), comp.purl)
    for h in comp.hashes:
        he = ET.SubElement(el, _b("hash"), {"alg": h.alg})
        he.text = h.value
    for k, v in comp.properties:
        if k == "size":
            continue
        pe = ET.SubElement(el, _b("prop"), {"name": k})
        pe.text = v
    return el


def write_xml(doc: Document) -> str:
    doc.add_tool_self()
    root_comp = doc.root or Component(name=doc.name, comp_type="firmware")
    si = ET.Element(_s("SoftwareIdentity"), {
        "name": root_comp.name or doc.name,
        "tagId": doc.serial,
        "version": root_comp.version or doc.version,
        "tagVersion": "0",
    })
    tool = doc.tools[0] if doc.tools else Tool("BioSBOM", "1.0.0", "UFAM/ICOMP")
    ent = ET.SubElement(si, _s("Entity"), {
        "name": tool.vendor or tool.name,
        "regid": B_NS,
        "role": "tagCreator softwareCreator",
    })
    ent.set(_b("tool"), f"{tool.name}-{tool.version}")
    meta = ET.SubElement(si, _s("Meta"))
    meta.set(_b("generated"), doc.timestamp or now_iso())
    meta.set(_b("sourceFormat"), doc.source_format or "canonical")
    payload = ET.SubElement(si, _s("Payload"))
    for comp in doc.flat_components():
        if comp is root_comp:
            continue
        payload.append(_file_from_comp(comp))
    ET.indent(si, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(si, encoding="unicode")


def _comp_from_file(el: ET.Element) -> Component:
    comp = Component(
        name=el.get("name", "unnamed") or "unnamed",
        ref=el.get(_b("ref"), "") or "",
        comp_type=el.get(_b("type"), "file"),
        version=el.get(_b("version"), "") or "",
        cpe=el.get(_b("cpe"), "") or "",
        purl=el.get(_b("purl"), "") or "",
    )
    if el.get("size"):
        comp.set_property("size", el.get("size"))
    std_hash = el.get(f"{{{SHA256_NS}}}hash")
    got_hashes = False
    for h in el.findall(_b("hash")):
        if h.get("alg") and (h.text or "").strip():
            comp.hashes.append(Hash(h.get("alg"), h.text.strip()))
            got_hashes = True
    if not got_hashes and std_hash:
        comp.hashes.append(Hash("SHA-256", std_hash))
    for p in el.findall(_b("prop")):
        if p.get("name"):
            comp.properties.append((p.get("name"), (p.text or "").strip()))
    return comp


def read_xml(text: str) -> Document:
    root = ET.fromstring(text)
    doc = Document(source_format="swid-xml")
    doc.serial = root.get("tagId", doc.serial)
    doc.name = root.get("name", doc.name)
    root_comp = Component(name=root.get("name", doc.name) or doc.name,
                          comp_type="firmware",
                          version=root.get("version", "") or "")
    doc.root = root_comp
    for child in root:
        lname = child.tag.split("}")[-1]
        if lname == "Meta":
            ts = child.get(_b("generated"))
            if ts:
                doc.timestamp = ts
        elif lname == "Entity":
            tool = child.get(_b("tool"))
            if tool:
                name, _, ver = tool.rpartition("-")
                doc.tools.append(Tool(name or tool, ver, child.get("name", "")))
        elif lname == "Payload":
            for f in child:
                if f.tag.split("}")[-1] == "File":
                    doc.components.append(_comp_from_file(f))
    return doc
