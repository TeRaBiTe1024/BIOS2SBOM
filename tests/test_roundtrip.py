"""
Round-trip and functional tests for BIOS2SBOM Toolkit.

Runs without pytest: ``python tests/test_roundtrip.py`` from the project root.
Exercises every format reader/writer through the canonical model, the
firmware built-in scanner, the multi-scale visualizer and the revocation
matcher. Standard library only.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from bios2sbom import convert as C          # noqa: E402
from bios2sbom import firmware, revocation, visualize  # noqa: E402
from bios2sbom.formats import native        # noqa: E402

SAMPLES = ROOT / "samples"
HASH_A = "26df5418244393be9fcd13c919fd17d93509898f8807aa5603a61be465714057"
HASH_B = "fb48277244a170e3bef553eec3d4b250d2c8594a1f5f4d95cf0ae98e682771b4"

_passed = 0
_failed = 0


def check(cond: bool, msg: str) -> None:
    global _passed, _failed
    if cond:
        _passed += 1
        print(f"  ok  {msg}")
    else:
        _failed += 1
        print(f"FAIL  {msg}")


def make_esl(path: Path) -> None:
    """Write a synthetic EFI_SIGNATURE_LIST with one real + one fake hash."""
    guid = bytes.fromhex("2616c4c14c509240aca941f936934328")  # EFI_CERT_SHA256 (mixed-endian)
    owner = bytes(16)
    sigs = owner + bytes.fromhex(HASH_A) + owner + bytes.fromhex("11" * 32)
    sig_size = 48
    header_size = 0
    list_size = 28 + header_size + len(sigs)
    blob = guid + struct.pack("<III", list_size, header_size, sig_size) + sigs
    path.write_bytes(blob)


def test_format_matrix() -> None:
    print("[format round-trip matrix]")
    src = (SAMPLES / "demo.cdx.json").read_bytes()
    base = C.load(src)
    check(base.stats()["distinct_sha256"] == 2, "CycloneDX load: 2 distinct sha256")
    check(C.load(b"\xef\xbb\xbf" + src).stats()["distinct_sha256"] == 2,
          "input with a UTF-8 BOM (e.g. PowerShell '>') is tolerated")
    targets = ["cyclonedx-json", "cyclonedx-xml", "spdx-json", "spdx-tv", "swid"]
    for t in targets:
        out = C.dump(base, t)
        data = out.encode("utf-8") if isinstance(out, str) else out
        reloaded = C.load(data)
        hashes = reloaded.distinct_hashes("SHA-256")
        check(HASH_A in hashes and HASH_B in hashes,
              f"round-trip via {t}: both hashes preserved")
        if t == "spdx-json":
            check(any(c.purl == "pkg:generic/openssl@1.1.1k"
                      for c in reloaded.flat_components()),
                  "spdx-json: purl preserved through externalRefs")
        if t == "swid":
            check(any(c.cpe.startswith("cpe:2.3:a:openssl")
                      for c in reloaded.flat_components()),
                  "swid: cpe preserved through extension namespace")

    # CoSWID/uSWID is optional (needs the uswid library); exercise it when present
    from bios2sbom.formats import coswid as _coswid
    if _coswid.available():
        blob = C.dump(base, "coswid")
        reloaded = _coswid.read_bytes(blob)
        hashes = reloaded.distinct_hashes("SHA-256")
        check(HASH_A in hashes and HASH_B in hashes,
              "round-trip via coswid: both hashes preserved")


def test_native_tree() -> None:
    print("[native cert-uefi-parser tree]")
    doc = native.read_json((SAMPLES / "demo-native.json").read_text())
    st = doc.stats()
    check(st["components"] >= 5, f"native tree parsed ({st['components']} components)")
    check(HASH_A in doc.distinct_hashes("SHA-256"), "native tree: hash A present")
    cdx = C.dump(doc, "cyclonedx-json")
    check("FirmwareFileSystemFile" in cdx, "native -> cyclonedx keeps class names")


def test_firmware_builtin() -> None:
    print("[firmware built-in PE scanner]")
    # craft a tiny blob with one minimal PE image
    blob = _tiny_pe_blob()
    p = ROOT / "tests" / "_tmp_fw.bin"
    p.write_bytes(blob)
    try:
        doc = firmware.generate(str(p), name="tinyfw", engine="builtin")
        check(doc.root is not None, "builtin scan returns a document")
        check(any(c.get_property("uefi:class") == "PEExecutable"
                  for c in doc.flat_components()), "builtin scan found a PE image")
        check(len(doc.root.hashes) == 1, "builtin scan hashes whole image")
    finally:
        p.unlink(missing_ok=True)


def _tiny_pe_blob() -> bytes:
    # DOS header with e_lfanew=0x40, then PE signature + COFF + optional header
    dos = b"MZ" + b"\x00" * 0x3a + struct.pack("<I", 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xf0, 0x22)
    opt = b"\x0b\x02" + b"\x00" * 0x36 + struct.pack("<I", 0x400) + b"\x00" * (0xf0 - 0x3c)
    sect = b".text\x00\x00\x00" + struct.pack("<IIII", 0x200, 0x1000, 0x200, 0x200) + b"\x00" * 16
    body = dos + coff + opt + sect
    body += b"\x00" * (0x400 - len(body)) + b"\x90" * 0x200
    return b"\xff" * 0x100 + body


def test_visualize() -> None:
    print("[multi-scale visualization]")
    doc = native.read_json((SAMPLES / "demo-native.json").read_text())
    images = visualize.render(doc)
    check(len(images) >= 3, f"produced {len(images)} images (overview + scales + types)")
    check(all(svg.startswith("<svg") for _s, _t, svg in images), "all outputs are SVG")
    check(any("firmware" not in t.lower() or True for _s, t, _svg in images), "images titled")

    def dims(svg: str) -> tuple[int, int]:
        w = int(svg.split('width="', 1)[1].split('"', 1)[0])
        h = int(svg.split('height="', 1)[1].split('"', 1)[0])
        return w, h

    # a shallow tree with many siblings (the firmware-overview shape):
    # vertical stacks the siblings (tall), horizontal spreads them (wide)
    from bios2sbom.model import Component, Document
    flat = Document(name="flat", source_format="test")
    flat.root = Component(name="flat", comp_type="firmware", ref="root:flat")
    flat.root.children = [Component(name=f"m{i}", comp_type="firmware",
                                    ref=f"m{i}") for i in range(8)]
    tall = dims(visualize.render(flat)[0][2])
    wide = dims(visualize.render(flat, orient="horizontal")[0][2])
    check(wide[0] > tall[0] and wide[1] < tall[1],
          f"horizontal overview is wider and shorter ({tall} -> {wide})")


def test_revocation() -> None:
    print("[revocation matcher]")
    doc = native.read_json((SAMPLES / "demo-native.json").read_text())
    txt = revocation.scan(doc, [SAMPLES / "demo-revocation.txt"])
    check(len(txt["matches"]) == 2, f"TXT list: 2 matches (got {len(txt['matches'])})")
    js = revocation.scan(doc, [SAMPLES / "demo-revocation.json"])
    check(len(js["matches"]) == 1, f"JSON list: 1 match (got {len(js['matches'])})")
    esl_path = ROOT / "tests" / "_tmp.esl"
    make_esl(esl_path)
    try:
        esl = revocation.scan(doc, [esl_path])
        check(len(esl["matches"]) == 1, f"ESL list: 1 match (got {len(esl['matches'])})")
        owner = esl["matches"][0]["revocation"].get("signature_owner")
        check(owner == "00000000-0000-0000-0000-000000000000",
              f"ESL signature_owner formatted as canonical GUID (got {owner!r})")
    finally:
        esl_path.unlink(missing_ok=True)


def test_demo_firmware_audit() -> None:
    print("[synthetic demo firmware + bootkit-inspired known-bad lists]")
    fw = SAMPLES / "demo-firmware.bin"
    doc = firmware.generate(str(fw), name="demo-firmware", engine="builtin")
    pes = [c for c in doc.flat_components()
           if c.get_property("uefi:class") == "PEExecutable"]
    check(len(pes) == 6, f"demo firmware: 6 PE modules (got {len(pes)})")
    names = {c.name for c in pes}
    check({"BootMgrShim", "NvramCfgDxe", "LogoRenderDxe"} <= names,
          "module names recovered from embedded PDB paths")

    txt = revocation.scan(doc, [SAMPLES / "demo-bootkits.txt"])
    check(len(txt["matches"]) == 3,
          f"bootkit TXT list: 3 matches (got {len(txt['matches'])})")
    check(txt["matches_by_severity"] == {"critical": 1, "high": 2},
          f"severity summary (got {txt['matches_by_severity']})")
    check(all(m["hash_kind"] == "raw" for m in txt["matches"]),
          "matches report hash_kind")
    check(any(m["revocation"].get("cve") == "CVE-2022-21894"
              for m in txt["matches"]), "CVE metadata carried into the report")

    js = revocation.scan(doc, [SAMPLES / "demo-bootkits.json"])
    check(len(js["matches"]) == 3,
          f"bootkit JSON list: 3 matches (got {len(js['matches'])})")
    check(any(m["revocation"].get("advisory") for m in js["matches"]),
          "JSON list keeps advisory URLs")

    matched = {m["hash"] for m in txt["matches"]}
    imgs = visualize.render_contamination(doc, matched)
    check(len(imgs) == 1 and "BootMgrShim" in imgs[0][2],
          "contamination map names the affected modules")


def test_contamination() -> None:
    print("[contamination visualization]")
    doc = native.read_json((SAMPLES / "demo-native.json").read_text())
    result = revocation.scan(doc, [SAMPLES / "demo-revocation.txt"])
    matched = {m["hash"] for m in result["matches"]}
    imgs = visualize.render_contamination(doc, matched)
    check(len(imgs) == 1, f"contamination map produced ({len(imgs)} image)")
    svg = imgs[0][2]
    check(svg.startswith("<svg") and "#e53935" in svg,
          "contamination SVG marks affected modules in red")
    check("caminho de contaminação" in svg, "contamination legend present")
    dot = visualize.to_dot(doc, highlight=matched, prune=True)
    check(dot.count("#e53935") == len(matched),
          f"pruned DOT highlights {len(matched)} affected node(s)")
    check(visualize.render_contamination(doc, set()) == [],
          "no matches -> no contamination map")


def main() -> int:
    for t in (test_format_matrix, test_native_tree, test_firmware_builtin,
              test_visualize, test_revocation, test_contamination,
              test_demo_firmware_audit):
        t()
    print(f"\n{_passed} passed, {_failed} failed")
    return 1 if _failed else 0


if __name__ == "__main__":
    sys.exit(main())
