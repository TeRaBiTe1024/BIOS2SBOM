"""
BIOS2SBOM Toolkit command-line interface.

Subcommands:
  convert    read an SBOM (or a BIOS) and write it in another SBOM format
  generate   parse a BIOS/UEFI image into an SBOM
  scan       match an SBOM (or a BIOS) against revocation / known-bad lists
  visualize  render multi-scale SVG images of an SBOM (or a BIOS)
  serve      launch the browser interface
  formats    list supported SBOM formats
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import convert as C
from . import firmware, revocation, visualize
from .model import Document, TOOL_NAME, TOOL_VERSION


def _load_any(path: str, hint: str | None, name: str | None,
              engine: str = "auto") -> Document:
    """Load an input path as a Document, handling both SBOMs and firmware."""
    data = Path(path).read_bytes()
    nm = name or Path(path).stem
    if hint in ("firmware", "bios"):
        return firmware.generate(path, name=nm, engine=engine)
    if hint:
        return C.load(data, hint=hint, name=nm)
    if C.looks_like_firmware(data):
        sys.stderr.write("[input] detected raw firmware; generating SBOM\n")
        return firmware.generate(path, name=nm, engine=engine)
    return C.load(data, name=nm)


def _write_output(payload, output: str | None) -> None:
    if isinstance(payload, str):
        data = payload.encode("utf-8")
    else:
        data = payload
    if output and output != "-":
        Path(output).write_bytes(data)
        sys.stderr.write(f"[output] wrote {len(data)} bytes to {output}\n")
    else:
        sys.stdout.buffer.write(data)
        if isinstance(payload, str) and not payload.endswith("\n"):
            sys.stdout.buffer.write(b"\n")


def cmd_convert(args: argparse.Namespace) -> int:
    doc = _load_any(args.input, args.from_fmt, args.name, args.engine)
    _write_output(C.dump(doc, args.to), args.output)
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    doc = firmware.generate(args.input, name=args.name, engine=args.engine)
    _write_output(C.dump(doc, args.to), args.output)
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    doc = _load_any(args.input, args.from_fmt, args.name, args.engine)
    result = revocation.scan(doc, [Path(p) for p in args.list])
    _write_output(json.dumps(result, indent=2, ensure_ascii=False), args.output)
    sys.stderr.write(f"[scan] {len(result['matches'])} match(es)\n")
    if result["matches_by_severity"]:
        summary = ", ".join(f"{sev}: {n}" for sev, n in
                            sorted(result["matches_by_severity"].items()))
        sys.stderr.write(f"[scan] by severity: {summary}\n")
    if args.viz_out:
        matched = {m["hash"] for m in result["matches"]}
        images = visualize.render_contamination(doc, matched)
        if images:
            out = Path(args.viz_out)
            out.mkdir(parents=True, exist_ok=True)
            for slug, _title, svg in images:
                (out / f"{slug}.svg").write_text(svg, encoding="utf-8")
            (out / "contamination.dot").write_text(
                visualize.to_dot(doc, max_depth=8, max_children=12,
                                 highlight=matched, prune=True), encoding="utf-8")
            sys.stderr.write(f"[scan] wrote contamination map (SVG + DOT) to "
                             f"{args.viz_out}\n")
        else:
            sys.stderr.write("[scan] clean: no contamination map to write\n")
    return 1 if result["matches"] else 0


def cmd_visualize(args: argparse.Namespace) -> int:
    doc = _load_any(args.input, args.from_fmt, args.name, args.engine)
    written = visualize.write_images(doc, args.output, max_depth=args.max_depth,
                                     max_children=args.max_children,
                                     orient=args.orient)
    sys.stderr.write(f"[visualize] wrote {len(written)} image(s) to {args.output}\n")
    for w in written:
        print(w)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from . import server
    server.serve(host=args.host, port=args.port, open_browser=not args.no_browser)
    return 0


def cmd_formats(args: argparse.Namespace) -> int:
    print("Supported SBOM formats (id: label):")
    for fid, (label, is_bin, in_only) in C.FORMATS.items():
        tags = []
        if in_only:
            tags.append("input-only")
        if is_bin:
            tags.append("binary/optional")
        suffix = f"  [{', '.join(tags)}]" if tags else ""
        print(f"  {fid:16s} {label}{suffix}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bios2sbom", description="BIOS2SBOM Toolkit: convert, generate, "
        "scan and visualize SBOMs (including from a BIOS image).")
    p.add_argument("--version", action="version",
                   version=f"{TOOL_NAME} {TOOL_VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_common(sp):
        sp.add_argument("-i", "--input", required=True, help="input file (SBOM or BIOS)")
        sp.add_argument("-f", "--from", dest="from_fmt", default=None,
                        help="source format hint (see 'formats'); use 'firmware' "
                             "to force BIOS parsing")
        sp.add_argument("--name", default=None, help="name for the SBOM/root component")
        sp.add_argument("--engine", default="auto",
                        choices=["auto", "cert", "builtin"],
                        help="firmware engine when input is a BIOS")

    c = sub.add_parser("convert", help="convert an SBOM (or BIOS) to another format")
    add_common(c)
    c.add_argument("-t", "--to", required=True, help="target format id")
    c.add_argument("-o", "--output", default="-", help="output file ('-' = stdout)")
    c.set_defaults(func=cmd_convert)

    g = sub.add_parser("generate", help="parse a BIOS into an SBOM")
    g.add_argument("-i", "--input", required=True, help="firmware image")
    g.add_argument("-t", "--to", default="cyclonedx-json", help="target SBOM format")
    g.add_argument("--name", default=None)
    g.add_argument("--engine", default="auto", choices=["auto", "cert", "builtin"])
    g.add_argument("-o", "--output", default="-")
    g.set_defaults(func=cmd_generate)

    s = sub.add_parser("scan", help="match against revocation / known-bad lists")
    add_common(s)
    s.add_argument("-l", "--list", nargs="+", required=True,
                   help="revocation/known-bad list(s): .txt/.json/.esl/.bin")
    s.add_argument("-o", "--output", default="-")
    s.add_argument("--viz-out", default=None,
                   help="also write a contamination map (SVG + DOT) to this dir")
    s.set_defaults(func=cmd_scan)

    v = sub.add_parser("visualize", help="render multi-scale SVG images")
    add_common(v)
    v.add_argument("-o", "--output", default="viz", help="output directory")
    v.add_argument("--max-depth", type=int, default=3)
    v.add_argument("--max-children", type=int, default=12)
    v.add_argument("--orient", default="vertical",
                   choices=["vertical", "horizontal"],
                   help="tree layout: vertical (tall) or horizontal (wide)")
    v.set_defaults(func=cmd_visualize)

    w = sub.add_parser("serve", help="launch the browser interface")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8765)
    w.add_argument("--no-browser", action="store_true")
    w.set_defaults(func=cmd_serve)

    f = sub.add_parser("formats", help="list supported formats")
    f.set_defaults(func=cmd_formats)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
