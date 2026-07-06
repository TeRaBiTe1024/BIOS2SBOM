"""
Reader for the cert-uefi-parser ``--sbom`` native tree.

cert-uefi-parser (CERT/SEI, Carnegie Mellon University) emits a nested JSON
tree where every hashed firmware artifact is a dict carrying ``_class``,
``fshash`` (raw SHA-256 of the parsed bytes) and, for container files, a
``guid`` plus nested children (``volumes``, ``filesystem``, ``files``,
``data``, ``sections``, ``subsections``, ``parsed`` ...).

This module maps that tree onto the canonical model, one Component per node
that has a ``_class``, preserving nesting. It is an input-only format: BioSBOM
reads firmware-derived trees and converts them to the standardized formats;
it does not write the native tree back. Standard library only.
"""
from __future__ import annotations

import json
import re
from typing import Any

from ..model import Component, Document, Hash

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_CHILD_KEYS = {
    "volumes", "filesystem", "files", "data", "sections", "subsections",
    "parsed", "interpretation", "components",
}
_SKIP_SCALAR = {"_class", "fshash", "guid"}


def sniff(obj: Any) -> bool:
    """True if obj looks like a cert-uefi-parser native SBOM tree."""
    def has_class(node, depth=0):
        if depth > 4:
            return False
        if isinstance(node, dict):
            if "_class" in node or "fshash" in node:
                return True
            return any(has_class(v, depth + 1) for v in node.values())
        if isinstance(node, list):
            return any(has_class(v, depth + 1) for v in node[:8])
        return False
    if isinstance(obj, dict) and obj.get("bomFormat"):
        return False
    if isinstance(obj, dict) and str(obj.get("spdxVersion", "")).startswith("SPDX"):
        return False
    return has_class(obj)


def _node_to_component(node: dict) -> Component:
    cls = node.get("_class") or "FirmwareObject"
    guid = node.get("guid")
    fshash = node.get("fshash")
    name = f"{cls}:{guid[:8]}" if guid else cls
    comp = Component(name=name, comp_type="firmware")
    comp.set_property("uefi:class", cls)
    if guid:
        comp.set_property("uefi:guid", guid)
    if fshash and HEX64.match(str(fshash)):
        comp.hashes.append(Hash("SHA-256", fshash))
    comp.ref = fshash if (fshash and HEX64.match(str(fshash))) else comp._derive_ref()
    for k, v in node.items():
        if k in _SKIP_SCALAR:
            continue
        if isinstance(v, (dict, list)):
            for child in _collect_children(v):
                comp.children.append(child)
        elif v is not None and k not in _CHILD_KEYS:
            comp.set_property(f"uefi:{k}", str(v))
    return comp


def _collect_children(value) -> list[Component]:
    out: list[Component] = []
    if isinstance(value, dict):
        if "_class" in value or "fshash" in value:
            out.append(_node_to_component(value))
        else:
            for v in value.values():
                out.extend(_collect_children(v))
    elif isinstance(value, list):
        for item in value:
            out.extend(_collect_children(item))
    return out


def read_obj(obj: dict, name: str = "firmware") -> Document:
    doc = Document(name=name, source_format="uefi-native")
    root_children = _collect_children(obj)
    root = Component(name=name, comp_type="firmware", ref=f"root:{name}")
    root.children = root_children
    doc.root = root
    return doc


def read_json(text: str, name: str = "firmware") -> Document:
    return read_obj(json.loads(text), name=name)
