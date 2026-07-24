"""
Generate an SBOM from a raw BIOS / UEFI firmware image.

Two engines, tried in order:

  1. **cert-uefi-parser** (CERT/SEI, Carnegie Mellon University) when it is
     installed: the tool is invoked with ``--sbom`` and its native tree is read
     into the canonical model. This is the recommended, full-fidelity path:
     it walks firmware volumes, filesystems, FFS files, sections and PE images.

  2. **built-in PE scanner** (dependency-free fallback): scans the image for
     PE (MZ/PE\\0\\0) images, records each one with its raw SHA-256 and, when
     ``pefile`` is present, its Authenticode SHA-256. This lets the tool
     produce a usable SBOM from any BIOS with no external tool installed,
     albeit at coarser granularity than cert-uefi-parser.

cert-uefi-parser is a separate BSD (SEI)-style-licensed project and is cited as
such; BIOS2SBOM Toolkit only orchestrates it.
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

from . import authenticode
from .formats import native
from .model import Component, Document, Hash


class FirmwareError(RuntimeError):
    pass


def cert_parser_available() -> Optional[str]:
    """Return how cert-uefi-parser can be reached: 'cli', 'module' or None."""
    if shutil.which("cert-uefi-parser"):
        return "cli"
    try:
        import uefi_parser  # noqa: F401
        return "module"
    except Exception:
        return None


def _run_cert_parser(path: Path) -> Optional[str]:
    how = cert_parser_available()
    if how == "cli":
        cmd = ["cert-uefi-parser", "--sbom", str(path)]
    elif how == "module":
        cmd = [sys.executable, "-m", "uefi_parser.cmds", "--sbom", str(path)]
    else:
        return None
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=1800)
    except Exception as exc:
        sys.stderr.write(f"[firmware] cert-uefi-parser invocation failed: {exc}\n")
        return None
    out = proc.stdout.decode("utf-8", "replace")
    # The parser can exit non-zero after logging non-fatal per-section errors
    # (e.g. a section whose compression it cannot decode) while still emitting a
    # usable SBOM tree on stdout. Accept any stdout that begins as JSON; only an
    # empty or non-JSON stdout (e.g. a traceback) is treated as a real failure.
    if out.lstrip()[:1] in ("{", "["):
        return out
    sys.stderr.write(
        f"[firmware] cert-uefi-parser returned {proc.returncode}; "
        f"stderr: {proc.stderr[:400].decode('utf-8', 'replace')}\n")
    return None


def _iter_pe_images(blob: bytes):
    """Yield (offset, size, pe_bytes) for every PE image found in blob.

    Adapted from authenticode_hashes.py (research bundle): scan for 'MZ',
    validate the 'PE\\0\\0' signature, size the image from its section table.
    """
    n = len(blob)
    i = 0
    while True:
        i = blob.find(b"MZ", i)
        if i < 0 or i + 64 > n:
            return
        try:
            e_lfanew = int.from_bytes(blob[i + 0x3c:i + 0x40], "little")
            pe_sig_at = i + e_lfanew
            if pe_sig_at + 4 > n or blob[pe_sig_at:pe_sig_at + 4] != b"PE\x00\x00":
                i += 2
                continue
            opt_off = pe_sig_at + 24
            size_of_image = int.from_bytes(blob[opt_off + 0x38:opt_off + 0x3c], "little")
            num_sections = int.from_bytes(blob[pe_sig_at + 6:pe_sig_at + 8], "little")
            size_of_opt_hdr = int.from_bytes(blob[pe_sig_at + 20:pe_sig_at + 22], "little")
            sect_table = pe_sig_at + 24 + size_of_opt_hdr
            on_disk = 0
            for s in range(num_sections):
                rec = sect_table + s * 40
                if rec + 40 > n:
                    break
                raw_size = int.from_bytes(blob[rec + 16:rec + 20], "little")
                raw_off = int.from_bytes(blob[rec + 20:rec + 24], "little")
                on_disk = max(on_disk, raw_off + raw_size)
            if on_disk < 0x200 or on_disk > n - i:
                on_disk = min(size_of_image, n - i)
            if on_disk < 0x200:
                i += 2
                continue
            yield (i, on_disk, blob[i:i + on_disk])
            i += on_disk
        except Exception:
            i += 2
            continue


def _infer_pe_name(pe_bytes: bytes) -> Optional[str]:
    """Best-effort module name from an embedded PDB debug path.

    UEFI DXE/PEI modules built with common toolchains keep their PDB path in
    the debug directory (e.g. ``...\\Build\\...\\UsbCoreDxe.pdb``); the file
    stem is the module's build name. Purely textual scan, no PE parsing.
    """
    idx = pe_bytes.find(b".pdb")
    if idx < 0:
        return None
    start = idx
    while (start > 0 and idx - start < 64
           and 0x20 <= pe_bytes[start - 1] < 0x7f
           and pe_bytes[start - 1:start] not in (b"\\", b"/", b":", b'"')):
        start -= 1
    stem = pe_bytes[start:idx].decode("ascii", "replace").strip()
    return stem or None


def _builtin_scan(data: bytes, name: str) -> Document:
    doc = Document(name=name, source_format="uefi-builtin")
    root = Component(name=name, comp_type="firmware", ref=f"root:{name}")
    root.set_property("uefi:class", "FirmwareImage")
    root.hashes.append(Hash("SHA-256", hashlib.sha256(data).hexdigest()))
    root.set_property("size", str(len(data)))
    use_auth = authenticode.available()
    seen: set[str] = set()
    n = 0
    for off, size, pe_bytes in _iter_pe_images(data):
        raw = hashlib.sha256(pe_bytes).hexdigest()
        if raw in seen:
            continue
        seen.add(raw)
        n += 1
        inferred = _infer_pe_name(pe_bytes)
        comp = Component(name=inferred or f"PE@{off:#010x}",
                         comp_type="firmware", ref=raw)
        comp.set_property("uefi:class", "PEExecutable")
        comp.set_property("uefi:pe-offset", f"{off:#010x}")
        comp.set_property("size", str(size))
        if inferred:
            comp.set_property("uefi:pdb-name", inferred + ".pdb")
        comp.hashes.append(Hash("SHA-256", raw))
        if use_auth:
            try:
                auth = authenticode.authenticode_sha256(pe_bytes)
                comp.hashes.append(Hash("SHA-256", auth))
                # keep the value in a named property so readers (and the scan
                # report) can tell the Authenticode digest from the raw one
                comp.set_property("uefi:authenticode-sha256", auth)
            except Exception:
                pass
        root.children.append(comp)
    sys.stderr.write(f"[firmware] built-in scan: {n} PE images from {name}\n")
    doc.root = root
    return doc


def generate(path: str, name: Optional[str] = None, engine: str = "auto") -> Document:
    """Produce a canonical SBOM from a firmware image.

    engine: 'auto' (cert-uefi-parser then built-in), 'cert', or 'builtin'.
    """
    p = Path(path)
    if not p.exists():
        raise FirmwareError(f"firmware not found: {path}")
    name = name or p.stem
    if engine in ("auto", "cert"):
        js = _run_cert_parser(p)
        if js is not None:
            doc = native.read_json(js, name=name)
            doc.source_format = "uefi-native"
            return doc
        if engine == "cert":
            raise FirmwareError(
                "cert-uefi-parser is not installed. Install it with "
                "'pip install cert-uefi-support cert-uefi-parser', or use "
                "engine='builtin'.")
    return _builtin_scan(p.read_bytes(), name)
