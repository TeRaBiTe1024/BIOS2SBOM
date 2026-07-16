"""
BIOS2SBOM Toolkit canonical model.

A small, format-neutral intermediate representation that every reader maps
*into* and every writer maps *out of*. Keeping a single canonical model in the
middle turns an O(n^2) format-to-format conversion problem into O(n): each of
the supported literature formats (CycloneDX, SPDX, SWID, CoSWID/uSWID and the
cert-uefi-parser native firmware tree) needs only a reader and a writer.

The model is deliberately a strict subset of what every target format can
express, so a conversion never invents data. Anything a source format carries
that has no canonical field is preserved verbatim in ``Component.properties``
so it survives a round trip as an opaque name/value pair.

Pure standard library. No third-party dependency.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

TOOL_NAME = "BIOS2SBOM Toolkit"
TOOL_VERSION = "1.1.0"
TOOL_VENDOR = "UFAM/ICOMP"

# Hash algorithm labels are normalised to the CycloneDX spelling internally
# (e.g. "SHA-256"); writers translate to the spelling their format wants.
_HASH_ALIASES = {
    "sha256": "SHA-256",
    "sha-256": "SHA-256",
    "sha_256": "SHA-256",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
    "sha384": "SHA-384",
    "sha-384": "SHA-384",
    "sha512": "SHA-512",
    "sha-512": "SHA-512",
    "md5": "MD5",
    "sha3-256": "SHA3-256",
    "sha3256": "SHA3-256",
}

_HEX = re.compile(r"^[0-9a-fA-F]+$")


def normalise_alg(alg: str) -> str:
    """Return the canonical CycloneDX spelling of a hash algorithm label."""
    key = str(alg).strip().lower().replace(" ", "")
    return _HASH_ALIASES.get(key, str(alg).strip().upper())


def new_serial() -> str:
    return f"urn:uuid:{uuid.uuid4()}"


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Hash:
    alg: str
    value: str

    def __post_init__(self) -> None:
        self.alg = normalise_alg(self.alg)
        v = str(self.value).strip()
        if _HEX.match(v):
            v = v.lower()
        self.value = v


@dataclass
class Tool:
    name: str
    version: str = ""
    vendor: str = ""


@dataclass
class Component:
    """A single element of the bill of materials.

    ``comp_type`` uses the CycloneDX vocabulary (application, library,
    firmware, file, operating-system, device, framework, container, data).
    ``ref`` is unique inside a document and is what relationships point at.
    """

    name: str
    ref: str = ""
    comp_type: str = "library"
    version: str = ""
    supplier: str = ""
    publisher: str = ""
    description: str = ""
    cpe: str = ""
    purl: str = ""
    licenses: list[str] = field(default_factory=list)
    hashes: list[Hash] = field(default_factory=list)
    properties: list[tuple[str, str]] = field(default_factory=list)
    children: list["Component"] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.ref:
            self.ref = self._derive_ref()

    def _derive_ref(self) -> str:
        for h in self.hashes:
            if h.value:
                return h.value
        seed = f"{self.name}|{self.version}|{self.purl}|{self.cpe}"
        return "ref-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

    def get_property(self, name: str) -> Optional[str]:
        for k, v in self.properties:
            if k == name:
                return v
        return None

    def set_property(self, name: str, value: str) -> None:
        self.properties = [(k, v) for k, v in self.properties if k != name]
        self.properties.append((name, str(value)))

    def primary_hash(self, prefer: str = "SHA-256") -> Optional[Hash]:
        prefer = normalise_alg(prefer)
        for h in self.hashes:
            if h.alg == prefer:
                return h
        return self.hashes[0] if self.hashes else None

    def walk(self):
        """Depth-first iterator over this component and every descendant."""
        yield self
        for c in self.children:
            yield from c.walk()


@dataclass
class Relationship:
    source_ref: str
    rel_type: str  # DEPENDS_ON, CONTAINS, DESCRIBES, GENERATED_FROM ...
    target_ref: str


@dataclass
class Document:
    """A full bill of materials in canonical form."""

    name: str = "sbom"
    version: str = "1"
    serial: str = field(default_factory=new_serial)
    timestamp: str = field(default_factory=now_iso)
    namespace: str = ""
    source_format: str = ""
    root: Optional[Component] = None
    components: list[Component] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    tools: list[Tool] = field(default_factory=list)
    authors: list[str] = field(default_factory=list)
    properties: list[tuple[str, str]] = field(default_factory=list)

    def add_tool_self(self) -> None:
        for t in self.tools:
            if t.name == TOOL_NAME:
                return
        self.tools.append(Tool(TOOL_NAME, TOOL_VERSION, TOOL_VENDOR))

    def flat_components(self) -> list[Component]:
        """Every component, root and nested descendants, as a flat list."""
        out: list[Component] = []
        seen: set[int] = set()
        roots = list(self.components)
        if self.root is not None:
            roots = [self.root] + roots
        for c in roots:
            for node in c.walk():
                if id(node) not in seen:
                    seen.add(id(node))
                    out.append(node)
        return out

    def distinct_hashes(self, alg: str = "SHA-256") -> set[str]:
        alg = normalise_alg(alg)
        return {
            h.value
            for c in self.flat_components()
            for h in c.hashes
            if h.alg == alg and h.value
        }

    def stats(self) -> dict[str, Any]:
        flat = self.flat_components()
        by_type: dict[str, int] = {}
        n_hashed = 0
        for c in flat:
            by_type[c.comp_type] = by_type.get(c.comp_type, 0) + 1
            if c.hashes:
                n_hashed += 1
        return {
            "components": len(flat),
            "hashed": n_hashed,
            "distinct_sha256": len(self.distinct_hashes("SHA-256")),
            "by_type": by_type,
        }
