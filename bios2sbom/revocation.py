"""
Revocation / known-bad hash matching.

Cross-references the SHA-256 of every SBOM component against externally
supplied deny lists: UEFI Forum ``dbx`` updates, vendor advisories, internal
quarantine lists, or lists of hashes of vulnerable modules. Because both sides
are indexed by SHA-256, the match is a single set intersection and needs no
network access or CVE enrichment.

Supported list formats:
  * ``.txt``  one hash per line; ``#`` starts a comment; optional trailing
    tokens are parsed heuristically into cve / severity / description;
  * ``.json`` ``{"entries":[...]}``, a list of objects, or a list of hashes;
  * ``.esl`` / ``.bin`` / ``.auth`` UEFI EFI_SIGNATURE_LIST, including a
    Microsoft ``dbx`` payload wrapped in an EFI_VARIABLE_AUTHENTICATION_2
    envelope, which is stripped automatically. Only SHA-256 signature lists
    (EFI_CERT_SHA256_GUID) are decoded.

The list parsers are adapted from ``revocation_scan.py`` in this repository's
research bundle (test-container/scan-stack/adapter). Standard library only.
"""
from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path

from .model import Document

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
EFI_CERT_SHA256_GUID = "c1c41626-504c-4092-aca9-41f936934328"
EFI_CERT_TYPE_PKCS7_GUID = "4aafd29d-68df-49ee-8aa9-347d375665a7"


def _norm(h: str) -> str:
    h = h.strip().lower()
    return h[2:] if h.startswith("0x") else h


def _guid_str(b: bytes) -> str:
    """Format 16 raw bytes as a canonical mixed-endian UEFI GUID string."""
    return (f"{int.from_bytes(b[0:4], 'little'):08x}-"
            f"{int.from_bytes(b[4:6], 'little'):04x}-"
            f"{int.from_bytes(b[6:8], 'little'):04x}-"
            f"{b[8:10].hex()}-{b[10:16].hex()}")


def load_txt(path: Path) -> list[dict]:
    out: list[dict] = []
    for ln, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        parts = re.split(r"[,\s]+", s)
        h = _norm(parts[0])
        if not HEX64.match(h):
            sys.stderr.write(f"[{path.name}:{ln}] skip non-SHA256 {parts[0]!r}\n")
            continue
        rec: dict = {"hash": h, "source": path.name}
        for token in parts[1:]:
            if re.match(r"^CVE-\d{4}-\d{4,}$", token, re.I):
                rec.setdefault("cve", token.upper())
            elif token.lower() in ("critical", "high", "medium", "low", "info"):
                rec.setdefault("severity", token.lower())
            else:
                rec["description"] = (rec.get("description", "") + " " + token).strip()
        out.append(rec)
    return out


def load_json(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "entries" in data:
        data = data["entries"]
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected list or {{entries: [...]}}")
    out: list[dict] = []
    for i, item in enumerate(data):
        if isinstance(item, str):
            h = _norm(item)
            if HEX64.match(h):
                out.append({"hash": h, "source": path.name})
            continue
        if not isinstance(item, dict):
            continue
        h = _norm(item.get("hash") or item.get("sha256") or "")
        if not HEX64.match(h):
            continue
        rec = {"hash": h, "source": item.get("source", path.name)}
        for k in ("cve", "severity", "description", "ref", "advisory"):
            if item.get(k):
                rec[k] = item[k]
        out.append(rec)
    return out


def _strip_authentication2(raw: bytes) -> bytes:
    if len(raw) < 40 or raw[22:24] != b"\xf1\x0e":
        return raw
    cert_guid = _guid_str(raw[24:40])
    if cert_guid.lower() != EFI_CERT_TYPE_PKCS7_GUID:
        return raw
    dw_length = int.from_bytes(raw[16:20], "little")
    prefix_end = 16 + dw_length
    if prefix_end > len(raw):
        return raw
    sys.stderr.write(f"[envelope] stripped EFI_VARIABLE_AUTHENTICATION_2 "
                     f"({prefix_end} bytes)\n")
    return raw[prefix_end:]


def load_esl(path: Path) -> list[dict]:
    raw = _strip_authentication2(path.read_bytes())
    out: list[dict] = []
    off = 0
    while off + 28 <= len(raw):
        sig_type = _guid_str(raw[off:off + 16])
        list_size, header_size, sig_size = struct.unpack_from("<III", raw, off + 16)
        if list_size < 28 or off + list_size > len(raw):
            break
        body = raw[off + 28 + header_size: off + list_size]
        if sig_type.lower() == EFI_CERT_SHA256_GUID:
            for s_off in range(0, len(body), sig_size or 48):
                entry = body[s_off:s_off + (sig_size or 48)]
                if len(entry) < 48:
                    break
                out.append({"hash": entry[16:48].hex(), "source": path.name,
                            "signature_owner": _guid_str(entry[:16])})
        else:
            sys.stderr.write(f"[{path.name}] skip non-SHA256 list type {sig_type}\n")
        off += list_size
    return out


def load_list(path: Path) -> list[dict]:
    ext = path.suffix.lower()
    if ext == ".txt":
        return load_txt(path)
    if ext == ".json":
        return load_json(path)
    if ext in (".esl", ".bin", ".auth"):
        return load_esl(path)
    head = path.read_bytes()[:8]
    if head[:1] in (b"{", b"["):
        return load_json(path)
    if all(0x20 <= c < 0x7f or c in (9, 10, 13) for c in head):
        return load_txt(path)
    return load_esl(path)


def scan(doc: Document, list_paths: list[Path]) -> dict:
    """Match a canonical Document against one or more revocation lists."""
    revocations: dict[str, list[dict]] = {}
    for p in list_paths:
        for rec in load_list(p):
            revocations.setdefault(rec["hash"], []).append(rec)

    matches: list[dict] = []
    n_components = 0
    for comp in doc.flat_components():
        n_components += 1
        auth_value = comp.get_property("uefi:authenticode-sha256")
        for h in comp.hashes:
            if h.alg == "SHA-256" and h.value in revocations:
                for rec in revocations[h.value]:
                    matches.append({
                        "hash": h.value,
                        "hash_kind": "authenticode" if h.value == auth_value
                                     else "raw",
                        "name": comp.name,
                        "type": comp.comp_type,
                        "uefi_class": comp.get_property("uefi:class"),
                        "guid": comp.get_property("uefi:guid"),
                        "revocation": rec,
                    })
    by_severity: dict[str, int] = {}
    for m in matches:
        sev = m["revocation"].get("severity", "unspecified")
        by_severity[sev] = by_severity.get(sev, 0) + 1
    return {
        "sbom_name": doc.name,
        "source_format": doc.source_format,
        "sbom_components": n_components,
        "sbom_distinct_sha256": len(doc.distinct_hashes("SHA-256")),
        "revocation_lists": [str(p) for p in list_paths],
        "revocation_entries_loaded": sum(len(v) for v in revocations.values()),
        "matches": matches,
        "matches_by_severity": by_severity,
    }
