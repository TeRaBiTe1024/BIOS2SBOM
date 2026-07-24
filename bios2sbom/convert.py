"""
Format detection and conversion orchestration.

``load`` sniffs an arbitrary SBOM byte string and returns a canonical Document;
``dump`` serialises a Document into a chosen target format. Because every
format goes through the one canonical model, any supported source can be
converted to any supported target with ``dump(load(data), target)``.
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Optional

from .formats import coswid, cyclonedx, native, spdx, swid
from .model import Document

# canonical id -> (label, is_binary, is_input_only)
FORMATS: dict[str, tuple[str, bool, bool]] = {
    "cyclonedx-json": ("CycloneDX 1.5 (JSON)", False, False),
    "cyclonedx-xml": ("CycloneDX 1.5 (XML)", False, False),
    "spdx-json": ("SPDX 2.3 (JSON)", False, False),
    "spdx-tv": ("SPDX 2.3 (tag-value)", False, False),
    "swid": ("SWID / ISO-IEC 19770-2 (XML)", False, False),
    "coswid": ("CoSWID / uSWID (CBOR, optional)", True, False),
    "uefi-native": ("cert-uefi-parser native tree (JSON, input only)", False, True),
}

_ALIASES = {
    "cyclonedx": "cyclonedx-json", "cdx": "cyclonedx-json",
    "cyclonedx-json": "cyclonedx-json", "cdx-json": "cyclonedx-json",
    "cyclonedx-xml": "cyclonedx-xml", "cdx-xml": "cyclonedx-xml",
    "spdx": "spdx-json", "spdx-json": "spdx-json",
    "spdx-tv": "spdx-tv", "spdx-tag": "spdx-tv", "tag-value": "spdx-tv",
    "swid": "swid", "swid-xml": "swid",
    "coswid": "coswid", "uswid": "coswid",
    "native": "uefi-native", "uefi": "uefi-native", "uefi-native": "uefi-native",
}

USWID_MAGIC = b"SBOM\xd6\xba\x2e\xac\xa3\xe6\x7a\x52\xaa\xee\x3b\xaf"


def canonical_format(name: str) -> str:
    key = str(name).strip().lower()
    if key not in _ALIASES:
        raise ValueError(f"unknown format {name!r}; valid: {', '.join(sorted(set(_ALIASES)))}")
    return _ALIASES[key]


def looks_like_firmware(data: bytes) -> bool:
    """Heuristic: a raw BIOS/UEFI image rather than an SBOM document."""
    if data[:16] == USWID_MAGIC:
        return False
    head = data[:4096]
    text_head = data.lstrip()[:1]
    if text_head in (b"{", b"[", b"<"):
        return False
    # UEFI firmware volumes carry the '_FVH' signature at offset 0x28 of a
    # volume header; a plain image also tends to be large and binary.
    if b"_FVH" in head:
        return True
    printable = sum(1 for c in head if 0x09 <= c <= 0x0d or 0x20 <= c < 0x7f)
    if len(head) and printable / len(head) < 0.6 and len(data) > 0x40000:
        return True
    return False


def detect(data: bytes) -> str:
    """Return the canonical format id detected for ``data`` (an SBOM)."""
    if data[:16] == USWID_MAGIC:
        return "coswid"
    stripped = data.lstrip()
    first = stripped[:1]
    if first == b"{" or first == b"[":
        obj = json.loads(stripped.decode("utf-8", "replace"))
        if cyclonedx.sniff_json(obj):
            return "cyclonedx-json"
        if spdx.sniff_json(obj):
            return "spdx-json"
        if native.sniff(obj):
            return "uefi-native"
        raise ValueError("JSON did not match CycloneDX, SPDX or native firmware SBOM")
    if first == b"<":
        root = ET.fromstring(stripped.decode("utf-8", "replace"))
        if cyclonedx.sniff_xml(root):
            return "cyclonedx-xml"
        if swid.sniff_xml(root):
            return "swid"
        raise ValueError("XML did not match CycloneDX or SWID")
    text = data.decode("utf-8", "replace")
    if spdx.sniff_tv(text):
        return "spdx-tv"
    raise ValueError("could not detect SBOM format")


def load(data: bytes, hint: Optional[str] = None, name: str = "sbom") -> Document:
    """Parse SBOM bytes into a canonical Document, autodetecting the format."""
    # Tolerate a leading UTF-8 BOM: it is added by, e.g., PowerShell's ">"
    # redirection and would otherwise break json.loads / XML parsing.
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    fmt = canonical_format(hint) if hint else detect(data)
    if fmt == "cyclonedx-json":
        return cyclonedx.read_json(data.decode("utf-8"))
    if fmt == "cyclonedx-xml":
        return cyclonedx.read_xml(data.decode("utf-8"))
    if fmt == "spdx-json":
        return spdx.read_json(data.decode("utf-8"))
    if fmt == "spdx-tv":
        return spdx.read_tv(data.decode("utf-8"))
    if fmt == "swid":
        return swid.read_xml(data.decode("utf-8"))
    if fmt == "coswid":
        return coswid.read_bytes(data, name=name)
    if fmt == "uefi-native":
        return native.read_json(data.decode("utf-8"), name=name)
    raise ValueError(f"cannot read format {fmt}")


def dump(doc: Document, target: str):
    """Serialise a Document into the target format. Returns str or bytes."""
    fmt = canonical_format(target)
    if fmt == "cyclonedx-json":
        return cyclonedx.write_json(doc)
    if fmt == "cyclonedx-xml":
        return cyclonedx.write_xml(doc)
    if fmt == "spdx-json":
        return spdx.write_json(doc)
    if fmt == "spdx-tv":
        return spdx.write_tv(doc)
    if fmt == "swid":
        return swid.write_xml(doc)
    if fmt == "coswid":
        return coswid.write_bytes(doc)
    if fmt == "uefi-native":
        raise ValueError("uefi-native is an input-only format")
    raise ValueError(f"cannot write format {fmt}")


def convert(data: bytes, target: str, hint: Optional[str] = None,
            name: str = "sbom"):
    return dump(load(data, hint=hint, name=name), target)
