"""
Build the synthetic demo firmware image and its known-bad lists.

Produces, next to this script:

  * ``demo-firmware.bin``    a deterministic pseudo BIOS/UEFI image (64 KiB)
    carrying a ``_FVH`` marker and six synthetic PE modules. Each module
    embeds a PDB-style debug path so the built-in scanner can recover its
    build name (as real DXE/PEI modules usually allow).
  * ``demo-bootkits.txt``    a known-bad list marking three of those modules
    with metadata (CVE, severity, description) taken from real, publicly
    documented UEFI vulnerabilities exploited by bootkits.
  * ``demo-bootkits.json``   the same three entries in the JSON list format,
    with advisory URLs.

IMPORTANT: the module bytes and their hashes are synthetic and harmless; no
real malware or vulnerable code is included. Only the CVE identifiers and the
threat descriptions refer to real incidents (BlackLotus / Baton Drop,
Lenovo NVRAM Secure Boot bypass, LogoFAIL), so the audit demonstration tells
a realistic story while remaining fully self-contained and safe to ship.

The build is deterministic: rebuilding always yields byte-identical outputs,
so the hashes quoted in README.md and in the paper stay valid.

Usage: ``python samples/make_demo_firmware.py``  (standard library only)
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from bios2sbom import firmware  # noqa: E402

IMAGE_SIZE = 0x10000          # 64 KiB
MODULE_STRIDE = 0x1000        # modules aligned at 4 KiB boundaries
SECTION_SIZE = 0x400          # one .text section, 1 KiB of raw data

# (module name, vulnerability): vulnerability is None or a dict with
# metadata of a real, publicly documented UEFI vulnerability. The hash that
# will be listed is the SHA-256 of the *synthetic* module built here.
MODULES: list[tuple[str, dict | None]] = [
    ("CoreDxe", None),
    ("BootMgrShim", {
        "cve": "CVE-2022-21894",
        "severity": "critical",
        "description": "Secure-Boot-bypass Baton-Drop explorado pelo bootkit BlackLotus",
        "advisory": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-21894",
    }),
    ("NvramCfgDxe", {
        "cve": "CVE-2022-3430",
        "severity": "high",
        "description": "variavel-NVRAM-permite-desativar-Secure-Boot (Lenovo)",
        "advisory": "https://nvd.nist.gov/vuln/detail/CVE-2022-3430",
    }),
    ("LogoRenderDxe", {
        "cve": "CVE-2023-40238",
        "severity": "high",
        "description": "parser-de-imagem-de-logotipo vulneravel (LogoFAIL)",
        "advisory": "https://www.binarly.io/blog/logofail",
    }),
    ("UsbCoreDxe", None),
    ("NetworkStackDxe", None),
]


def _fill(seed: str, size: int) -> bytes:
    """Deterministic filler derived from a SHA-256 chain over the seed."""
    out = bytearray()
    block = seed.encode("utf-8")
    while len(out) < size:
        block = hashlib.sha256(block).digest()
        out.extend(block)
    return bytes(out[:size])


def build_module(name: str) -> bytes:
    """A minimal, valid-enough PE32+ image with a named .pdb path inside."""
    dos = b"MZ" + b"\x00" * 0x3a + struct.pack("<I", 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xf0, 0x22)
    opt = (b"\x0b\x02" + b"\x00" * 0x36
           + struct.pack("<I", 2 * SECTION_SIZE)      # SizeOfImage
           + b"\x00" * (0xf0 - 0x3c))
    sect = (b".text\x00\x00\x00"
            + struct.pack("<IIII", SECTION_SIZE, 0x1000, SECTION_SIZE, SECTION_SIZE)
            + b"\x00" * 16)
    payload = (f"{name}: synthetic UEFI DXE module for the BIOS2SBOM Toolkit "
               f"demo firmware. ".encode("ascii")
               + f"c:\\demo\\Build\\{name}\\DEBUG\\{name}.pdb".encode("ascii")
               + b"\x00")
    payload += _fill(name, SECTION_SIZE - len(payload))
    header = dos + coff + opt + sect
    header += b"\x00" * (SECTION_SIZE - len(header))
    return header + payload      # 2 * SECTION_SIZE bytes on disk


def build_image() -> bytes:
    img = bytearray(b"\xff" * IMAGE_SIZE)
    # pseudo firmware-volume header: '_FVH' signature at offset 0x28
    img[0:0x28] = b"\x00" * 0x28
    img[0x28:0x2c] = b"_FVH"
    img[0x2c:0x48] = b"\x00" * 0x1c
    for i, (name, _vuln) in enumerate(MODULES):
        off = (i + 1) * MODULE_STRIDE
        mod = build_module(name)
        img[off:off + len(mod)] = mod
    return bytes(img)


def main() -> int:
    image = build_image()
    bin_path = HERE / "demo-firmware.bin"
    bin_path.write_bytes(image)
    print(f"wrote {bin_path.name}: {len(image)} bytes, "
          f"sha256 {hashlib.sha256(image).hexdigest()}")

    # scan the image with the tool itself so the listed hashes are exactly
    # the ones the built-in engine reports
    doc = firmware.generate(str(bin_path), name="demo-firmware", engine="builtin")
    by_name = {c.name: c for c in doc.flat_components() if c.hashes}
    vuln_names = [n for n, v in MODULES if v]
    missing = [n for n in vuln_names if n not in by_name]
    if missing:
        raise SystemExit(f"scan did not recover module name(s): {missing}")

    txt_lines = [
        "# BIOS2SBOM Toolkit demo known-bad list (bootkit-inspired scenario).",
        "# The hashes are of SYNTHETIC modules from demo-firmware.bin; only the",
        "# CVE ids, severities and descriptions refer to real, publicly",
        "# documented UEFI vulnerabilities. Regenerate both files with:",
        "#   python samples/make_demo_firmware.py",
    ]
    json_entries = []
    for name in vuln_names:
        vuln = dict(next(v for n, v in MODULES if n == name and v))
        sha = by_name[name].hashes[0].value
        txt_lines.append(f"{sha}  {vuln['cve']}  {vuln['severity']}  "
                         f"{name} {vuln['description']}")
        json_entries.append({"hash": sha, "module": name, **vuln})
    txt_path = HERE / "demo-bootkits.txt"
    txt_path.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
    json_path = HERE / "demo-bootkits.json"
    json_path.write_text(json.dumps({"entries": json_entries}, indent=2,
                                    ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {txt_path.name} and {json_path.name}: "
          f"{len(json_entries)} known-bad entries "
          f"({', '.join(vuln_names)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
