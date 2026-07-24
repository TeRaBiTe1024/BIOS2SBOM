"""
Multi-scale SVG visualization of a canonical SBOM.

A firmware-derived SBOM is a deep tree with hundreds of hashed artifacts across
several granularity tiers (volume, filesystem, file, section, PE image). A
single rendered graph of the whole tree is unreadable, so this module produces
a *set* of images that scale with the SBOM:

  * ``overview``       - the whole document, shallow, large child lists collapsed
    into "+N more" placeholders;
  * ``scale-NN-...``   - one detailed image per top-level component (for a
    firmware SBOM this is one image per firmware volume), giving finer scale as
    the reader drills in;
  * ``types``          - a bar chart of component counts by type/class.

SVG is produced directly (no Graphviz or other external binary), so it renders
in any browser, embeds in the web UI and exports as a standalone image file.
Standard library only.
"""
from __future__ import annotations

import html
from dataclasses import dataclass
from pathlib import Path

from .model import Component, Document

# colour by uefi:class when present, else by canonical component type
_COLORS = {
    "FirmwareVolumeFinder": "#cfd8dc",
    "FirmwareVolume": "#f9c74f",
    "FirmwareFileSystem": "#ffd6a5",
    "FirmwareFileSystemFile": "#a0c4ff",
    "FreeformFile": "#bdb2ff",
    "FirmwareFileSystemSection": "#caffbf",
    "PEExecutable": "#9bf6ff",
    "NVRAMVariableStore": "#ffadad",
    "BootGuardFile": "#ffd166",
    "firmware": "#f9c74f",
    "application": "#a0c4ff",
    "library": "#caffbf",
    "file": "#9bf6ff",
    "operating-system": "#ffd6a5",
    "device": "#bdb2ff",
    "_root": "#455a64",
    "_more": "#e0e0e0",
}

COL_W = 230
ROW_H = 44
BOX_W = 200
BOX_H = 30
PAD_X = 24
PAD_Y = 24

# horizontal orientation: depth grows downwards, siblings spread sideways,
# producing a wide and short image (useful for print layouts)
H_COL_W = 210
H_ROW_H = 74

# contamination colours: a directly matched (vulnerable/revoked) module and the
# container path along which its contamination propagates up to the root.
_CONTAM_HIT = "#e53935"
_CONTAM_PATH = "#fb8c00"


@dataclass
class _Node:
    label: str
    sub: str
    color: str
    depth: int
    children: list["_Node"]
    x: int = 0
    y: int = 0


def _class_of(comp: Component) -> str:
    return comp.get_property("uefi:class") or comp.comp_type


def _display_root(doc: Document) -> Component:
    """Return a single component whose subtree is the whole document.

    A firmware-generated document keeps everything under ``root.children``,
    while a document parsed from CycloneDX/SPDX keeps its subject in ``root``
    and the flat component list in ``components``. This normalises both so the
    renderers always have one root to walk.
    """
    base = doc.root
    extra = list(doc.components)
    if base is None:
        wrap = Component(name=doc.name, comp_type="firmware", ref=f"root:{doc.name}")
        wrap.children = extra
        return wrap
    if not extra:
        return base
    wrap = Component(name=base.name, comp_type=base.comp_type, ref=base.ref)
    wrap.properties = list(base.properties)
    wrap.hashes = list(base.hashes)
    wrap.children = list(base.children) + extra
    return wrap


def _short_hash(comp: Component) -> str:
    h = comp.primary_hash("SHA-256")
    return h.value[:10] if h else ""


def _build(comp: Component, depth: int, max_depth: int,
           max_children: int, is_root: bool = False) -> _Node:
    cls = "_root" if is_root else _class_of(comp)
    color = _COLORS.get(cls, "#eceff1")
    sub_parts = []
    guid = comp.get_property("uefi:guid")
    if guid:
        sub_parts.append(guid[:8] + "…")
    sh = _short_hash(comp)
    if sh:
        sub_parts.append("h:" + sh + "…")
    if comp.version:
        sub_parts.append("v" + comp.version)
    node = _Node(label=comp.name[:30], sub=" ".join(sub_parts), color=color,
                 depth=depth, children=[])
    if depth >= max_depth:
        hidden = sum(1 for _ in comp.walk()) - 1
        if hidden > 0:
            node.children.append(_Node(f"… {hidden} nested", "", _COLORS["_more"],
                                       depth + 1, []))
        return node
    kids = comp.children
    for c in kids[:max_children]:
        node.children.append(_build(c, depth + 1, max_depth, max_children))
    if len(kids) > max_children:
        node.children.append(_Node(f"… +{len(kids) - max_children} more", "",
                                   _COLORS["_more"], depth + 1, []))
    return node


def _layout(node: _Node, counter: list[int]) -> None:
    node.x = PAD_X + node.depth * COL_W
    if not node.children:
        node.y = PAD_Y + counter[0] * ROW_H
        counter[0] += 1
        return
    for c in node.children:
        _layout(c, counter)
    node.y = (node.children[0].y + node.children[-1].y) // 2


def _layout_h(node: _Node, counter: list[int]) -> None:
    node.y = PAD_Y + node.depth * H_ROW_H
    if not node.children:
        node.x = PAD_X + counter[0] * H_COL_W
        counter[0] += 1
        return
    for c in node.children:
        _layout_h(c, counter)
    node.x = (node.children[0].x + node.children[-1].x) // 2


def _emit_svg(root: _Node, title: str,
              legend: list[tuple[str, str]] | None = None,
              orient: str = "vertical") -> str:
    horizontal = orient == "horizontal"
    counter = [0]
    (_layout_h if horizontal else _layout)(root, counter)
    max_depth = [0]
    parts: list[str] = []
    top_pad = 22 if legend else 0

    def draw(n: _Node) -> None:
        max_depth[0] = max(max_depth[0], n.depth)
        for c in n.children:
            if horizontal:
                x1, y1 = n.x + BOX_W // 2, n.y + BOX_H
                x2, y2 = c.x + BOX_W // 2, c.y
                my = (y1 + y2) // 2
                parts.append(
                    f'<path d="M{x1},{y1} C{x1},{my} {x2},{my} {x2},{y2}" '
                    f'fill="none" stroke="#90a4ae" stroke-width="1"/>')
            else:
                x1, y1 = n.x + BOX_W, n.y + BOX_H // 2
                x2, y2 = c.x, c.y + BOX_H // 2
                mx = (x1 + x2) // 2
                parts.append(
                    f'<path d="M{x1},{y1} C{mx},{y1} {mx},{y2} {x2},{y2}" '
                    f'fill="none" stroke="#90a4ae" stroke-width="1"/>')
        for c in n.children:
            draw(c)
        label = html.escape(n.label)
        sub = html.escape(n.sub)
        parts.append(
            f'<g><rect x="{n.x}" y="{n.y}" rx="5" ry="5" width="{BOX_W}" '
            f'height="{BOX_H}" fill="{n.color}" stroke="#37474f" '
            f'stroke-width="0.8"/>'
            f'<text x="{n.x + 8}" y="{n.y + 13}" font-family="Segoe UI,Arial" '
            f'font-size="11" fill="#102027">{label}</text>')
        if sub:
            parts.append(
                f'<text x="{n.x + 8}" y="{n.y + 25}" font-family="Consolas,monospace" '
                f'font-size="9" fill="#37474f">{sub}</text>')
        parts.append('</g>')

    draw(root)
    if horizontal:
        width = PAD_X * 2 + max(counter[0] - 1, 0) * H_COL_W + BOX_W
        height = PAD_Y * 2 + max_depth[0] * H_ROW_H + BOX_H + 10 + top_pad
    else:
        width = PAD_X * 2 + (max_depth[0] + 1) * COL_W
        height = PAD_Y * 2 + counter[0] * ROW_H + 10 + top_pad
    header = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
        f'height="{height}" viewBox="0 0 {width} {height}" '
        f'font-family="Segoe UI,Arial">'
        f'<rect width="{width}" height="{height}" fill="#ffffff"/>'
        f'<text x="{PAD_X}" y="16" font-size="13" font-weight="bold" '
        f'fill="#263238">{html.escape(title)}</text>')
    legend_svg = ""
    if legend:
        lx = PAD_X
        row = ['<g font-size="10" fill="#37474f">']
        for color, label in legend:
            row.append(
                f'<rect x="{lx}" y="24" width="12" height="12" rx="2" '
                f'fill="{color}" stroke="#37474f" stroke-width="0.6"/>'
                f'<text x="{lx + 16}" y="34">{html.escape(label)}</text>')
            lx += 20 + 7 * len(label) + 14
        row.append('</g>')
        legend_svg = "".join(row)
    body = f'<g transform="translate(0,{top_pad})">' + "".join(parts) + "</g>"
    return header + legend_svg + body + "</svg>"


def _histogram_svg(doc: Document) -> str:
    counts: dict[str, int] = {}
    for c in doc.flat_components():
        counts[_class_of(c)] = counts.get(_class_of(c), 0) + 1
    items = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    if not items:
        return ('<svg xmlns="http://www.w3.org/2000/svg" width="300" height="60">'
                '<text x="10" y="30">empty SBOM</text></svg>')
    bar_h, gap, left, top = 24, 10, 220, 40
    max_v = max(v for _, v in items)
    max_bar = 360
    width = left + max_bar + 70
    height = top + len(items) * (bar_h + gap) + 20
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'font-family="Segoe UI,Arial"><rect width="{width}" height="{height}" '
        f'fill="#ffffff"/>',
        f'<text x="16" y="24" font-size="13" font-weight="bold" fill="#263238">'
        f'Components by type ({sum(counts.values())} total)</text>']
    for i, (name, v) in enumerate(items):
        y = top + i * (bar_h + gap)
        w = max(2, int(v / max_v * max_bar))
        color = _COLORS.get(name, "#78909c")
        parts.append(
            f'<text x="{left - 8}" y="{y + 16}" text-anchor="end" font-size="11" '
            f'fill="#37474f">{html.escape(name)}</text>'
            f'<rect x="{left}" y="{y}" width="{w}" height="{bar_h}" rx="3" '
            f'fill="{color}" stroke="#37474f" stroke-width="0.6"/>'
            f'<text x="{left + w + 6}" y="{y + 16}" font-size="11" '
            f'fill="#263238">{v}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _hit(comp: Component, matched: set[str]) -> bool:
    return any(h.alg == "SHA-256" and h.value in matched for h in comp.hashes)


def _build_contam(comp: Component, matched: set[str], depth: int,
                  max_children: int, counter: list[int]) -> _Node | None:
    """Build a pruned node tree keeping only paths that reach a matched module.

    A directly matched module is a contamination source (red); a container that
    holds a matched descendant is on the contamination path (orange).
    """
    hit = _hit(comp, matched)
    kids: list[_Node] = []
    for c in comp.children:
        kn = _build_contam(c, matched, depth + 1, max_children, counter)
        if kn is not None:
            kids.append(kn)
    if not hit and not kids:
        return None
    if hit:
        counter[0] += 1
    hidden = 0
    if len(kids) > max_children:
        hidden = len(kids) - max_children
        kids = kids[:max_children]
    sub_parts = []
    guid = comp.get_property("uefi:guid")
    if guid:
        sub_parts.append(guid[:8] + "…")
    ph = comp.primary_hash("SHA-256")
    if ph:
        sub_parts.append("h:" + ph.value[:10] + "…")
    label = comp.name[:30] + ("  ⚠" if hit else "")
    color = _CONTAM_HIT if hit else _CONTAM_PATH
    node = _Node(label, " ".join(sub_parts), color, depth, kids)
    if hidden:
        node.children.append(_Node(f"… +{hidden} affected", "",
                                   _COLORS["_more"], depth + 1, []))
    return node


def render_contamination(doc: Document, matched: set[str], max_children: int = 24
                         ) -> list[tuple[str, str, str]]:
    """Render a contamination map: the SBOM pruned to the paths reaching each
    matched (vulnerable/revoked) module, red for the source, orange for the
    containers it contaminates up to the firmware root. Returns [] if clean.
    """
    if not matched:
        return []
    root_comp = _display_root(doc)
    counter = [0]
    node = _build_contam(root_comp, matched, 0, max_children, counter)
    if node is None:
        return []
    # force root to the contamination-path colour when it is not itself a hit
    if not _hit(root_comp, matched):
        node.color = _CONTAM_PATH
    title = (f"Mapa de contaminação: {counter[0]} módulo(s) afetado(s) "
             f"em {doc.name}")
    legend = [(_CONTAM_HIT, "módulo afetado"),
              (_CONTAM_PATH, "caminho de contaminação")]
    return [("contamination", title, _emit_svg(node, title, legend=legend))]


def to_dot(doc: Document, max_depth: int = 4, max_children: int = 6,
           highlight: set[str] | None = None, prune: bool = False) -> str:
    """Emit a Graphviz DOT graph of the SBOM structure.

    SVG is the dependency-free default; DOT is offered as an alternative for
    very large graphs or print-quality rendering by an external Graphviz
    installation (``dot -Tpdf overview.dot -o overview.pdf``). When ``highlight``
    (a set of SHA-256) is given, matched modules are drawn red and, if
    ``prune`` is set, only the contamination paths reaching them are emitted.
    """
    highlight = highlight or set()
    root_comp = _display_root(doc)

    def has_hit(comp: Component) -> bool:
        return _hit(comp, highlight) or any(has_hit(c) for c in comp.children)

    lines = [
        "digraph sbom {",
        '  graph [rankdir=LR, bgcolor=white, fontname="Helvetica"];',
        '  node  [shape=box, style="filled,rounded", fontname="Helvetica", '
        'fontsize=10];',
        '  edge  [color="#90a4ae"];']
    counter = [0]

    def nid() -> str:
        counter[0] += 1
        return f"n{counter[0]}"

    def add(comp: Component, parent: str | None, depth: int) -> None:
        hit = _hit(comp, highlight)
        contaminated = bool(highlight) and (hit or has_hit(comp))
        if prune and not contaminated:
            return
        cls = _class_of(comp)
        if hit:
            color = _CONTAM_HIT
        elif contaminated:
            color = _CONTAM_PATH
        else:
            color = _COLORS.get(cls, "#eceff1")
        label = comp.name[:28] + ("  !" if hit else "")
        guid = comp.get_property("uefi:guid")
        if guid:
            label += f"\\n{guid[:8]}…"
        me = nid()
        lines.append(f'  {me} [label="{label}", fillcolor="{color}"];')
        if parent is not None:
            lines.append(f"  {parent} -> {me};")
        if depth >= max_depth:
            return
        kids = [c for c in comp.children
                if not prune or _hit(c, highlight) or has_hit(c)]
        for c in kids[:max_children]:
            add(c, me, depth + 1)
        if len(kids) > max_children:
            extra = nid()
            lines.append(f'  {extra} [label="… +{len(kids) - max_children} '
                         f'more", fillcolor="#e0e0e0", style="filled,dashed"];')
            lines.append(f"  {me} -> {extra};")

    add(root_comp, None, 0)
    lines.append("}")
    return "\n".join(lines)


def render(doc: Document, max_depth: int = 3, max_children: int = 12,
           orient: str = "vertical") -> list[tuple[str, str, str]]:
    """Return a list of (slug, title, svg) images for the document.

    orient selects the tree layout: "vertical" (depth in columns, siblings
    stacked, tall image) or "horizontal" (depth in rows, siblings side by
    side, wide and short image).
    """
    images: list[tuple[str, str, str]] = []
    root_comp = _display_root(doc)

    overview = _build(root_comp, 0, max_depth, max_children, is_root=True)
    images.append(("overview", f"Overview: {doc.name}",
                   _emit_svg(overview, f"SBOM overview: {doc.name} "
                             f"({doc.stats()['components']} components)",
                             orient=orient)))

    top = root_comp.children
    for i, child in enumerate(top, 1):
        node = _build(child, 0, max_depth + 2, max_children, is_root=False)
        title = f"Scale {i}: {child.name}"
        images.append((f"scale-{i:02d}", title,
                       _emit_svg(node, title, orient=orient)))
        if i >= 12:  # keep the image set bounded
            break

    images.append(("types", "Components by type", _histogram_svg(doc)))
    return images


def write_images(doc: Document, out_dir: str, max_depth: int = 3,
                 max_children: int = 12, orient: str = "vertical") -> list[str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for slug, _title, svg in render(doc, max_depth, max_children, orient):
        path = out / f"{slug}.svg"
        path.write_text(svg, encoding="utf-8")
        written.append(str(path))
    dot_path = out / "overview.dot"
    dot_path.write_text(to_dot(doc, max_depth + 1, max_children), encoding="utf-8")
    written.append(str(dot_path))
    return written
