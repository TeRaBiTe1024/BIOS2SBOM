"""
Browser interface for BIOS2SBOM Toolkit.

A dependency-free web server (standard-library ``http.server``) exposing the
same operations as the CLI: convert between SBOM formats, generate an SBOM from
a BIOS, render multi-scale SVG visualizations, and match against revocation /
known-bad lists. Multipart uploads are parsed with a small built-in parser so
no third-party web framework is required.
"""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import authenticode, convert as C, firmware, revocation, visualize
from .formats import coswid
from .model import Document

_WEB = Path(__file__).parent / "web"
MAX_UPLOAD = 256 * 1024 * 1024  # 256 MiB


# --------------------------------------------------------------------------- #
# minimal multipart/form-data parser
# --------------------------------------------------------------------------- #
def parse_multipart(body: bytes, content_type: str) -> dict[str, list[dict]]:
    fields: dict[str, list[dict]] = {}
    if "boundary=" not in content_type:
        return fields
    boundary = content_type.split("boundary=", 1)[1].strip().strip('"')
    delim = b"--" + boundary.encode("latin-1")
    for chunk in body.split(delim):
        if not chunk or chunk in (b"--\r\n", b"--", b"\r\n"):
            continue
        chunk = chunk.lstrip(b"\r\n")
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        head, sep, data = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        headers = head.decode("latin-1", "replace")
        name = filename = ""
        for line in headers.split("\r\n"):
            if line.lower().startswith("content-disposition"):
                for part in line.split(";"):
                    part = part.strip()
                    if part.startswith("name="):
                        name = part[5:].strip('"')
                    elif part.startswith("filename="):
                        filename = part[9:].strip('"')
        fields.setdefault(name, []).append({"filename": filename, "content": data})
    return fields


def _field_text(fields: dict, name: str, default: str = "") -> str:
    v = fields.get(name)
    if v and v[0]["content"] is not None:
        return v[0]["content"].decode("utf-8", "replace").strip()
    return default


def _first_file(fields: dict, name: str) -> tuple[str, bytes] | None:
    for f in fields.get(name, []):
        if f.get("content") is not None and (f.get("filename") or f["content"]):
            return f.get("filename") or name, f["content"]
    return None


# --------------------------------------------------------------------------- #
# operations shared with the CLI
# --------------------------------------------------------------------------- #
def _load_any(data: bytes, hint: str, name: str, engine: str = "auto") -> Document:
    if hint in ("firmware", "bios") or (not hint and C.looks_like_firmware(data)):
        tmp = Path(_scratch(name, data))
        try:
            return firmware.generate(str(tmp), name=name, engine=engine)
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass
    return C.load(data, hint=hint or None, name=name)


def _scratch(name: str, data: bytes, prefix: str = "upload_") -> str:
    """Persist an upload to a unique file in the system temp directory.

    Uploads never touch the package directory, so the server also works when
    the package is installed in a read-only location, and concurrent requests
    cannot clash on the same file name. The original extension is kept because
    the revocation list loader dispatches on it.
    """
    safe = "".join(c for c in name if c.isalnum() or c in "-_.") or "upload"
    suffix = Path(safe).suffix or ".bin"
    stem = Path(safe).stem or "upload"
    fd, path = tempfile.mkstemp(prefix=f"bios2sbom_{prefix}{stem}_", suffix=suffix)
    with open(fd, "wb") as fh:
        fh.write(data)
    return path


# --------------------------------------------------------------------------- #
# HTTP handler
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "BIOS2SBOM-Toolkit/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # quieter logs
        sys.stderr.write("[web] " + (fmt % args) + "\n")

    def _send_json(self, obj: Any, status: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0"))
        if length > MAX_UPLOAD:
            raise ValueError(f"upload too large ({length} bytes)")
        return self.rfile.read(length)

    def _fields(self) -> dict[str, list[dict]]:
        return parse_multipart(self._read_body(), self.headers.get("Content-Type", ""))

    # -- routing ---------------------------------------------------------- #
    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            self._serve_file("index.html", "text/html; charset=utf-8")
        elif self.path == "/health":
            self._send_json({"ok": True, "tool": "BIOS2SBOM Toolkit"})
        elif self.path == "/api/formats":
            self._send_json({
                "formats": [
                    {"id": k, "label": v[0], "binary": v[1], "input_only": v[2]}
                    for k, v in C.FORMATS.items()],
                "features": {
                    "coswid": coswid.available(),
                    "cert_uefi_parser": firmware.cert_parser_available() is not None,
                    "pefile_authenticode": authenticode.available(),
                },
            })
        else:
            self.send_error(404, "not found")

    def do_POST(self) -> None:
        try:
            if self.path == "/api/convert":
                self._api_convert()
            elif self.path == "/api/visualize":
                self._api_visualize()
            elif self.path == "/api/scan":
                self._api_scan()
            else:
                self.send_error(404, "not found")
        except Exception as exc:  # surface errors to the UI
            self._send_json({"ok": False, "error": str(exc)}, status=400)

    # -- endpoints -------------------------------------------------------- #
    def _api_convert(self) -> None:
        fields = self._fields()
        up = _first_file(fields, "file")
        if not up:
            raise ValueError("no input file")
        fname, data = up
        hint = _field_text(fields, "from")
        target = _field_text(fields, "to", "cyclonedx-json")
        engine = _field_text(fields, "engine", "auto")
        name = _field_text(fields, "name") or Path(fname).stem
        doc = _load_any(data, hint, name, engine)
        out = C.dump(doc, target)
        if isinstance(out, bytes):
            content, is_b64 = base64.b64encode(out).decode("ascii"), True
        else:
            content, is_b64 = out, False
        self._send_json({
            "ok": True, "format": C.canonical_format(target),
            "source_format": doc.source_format, "stats": doc.stats(),
            "content": content, "base64": is_b64,
            "filename": f"{name}.{_ext(target)}",
        })

    def _api_visualize(self) -> None:
        fields = self._fields()
        up = _first_file(fields, "file")
        if not up:
            raise ValueError("no input file")
        fname, data = up
        hint = _field_text(fields, "from")
        name = _field_text(fields, "name") or Path(fname).stem
        engine = _field_text(fields, "engine", "auto")
        max_depth = int(_field_text(fields, "max_depth", "3") or 3)
        max_children = int(_field_text(fields, "max_children", "12") or 12)
        doc = _load_any(data, hint, name, engine)
        images = visualize.render(doc, max_depth=max_depth, max_children=max_children)
        self._send_json({
            "ok": True, "stats": doc.stats(), "source_format": doc.source_format,
            "images": [{"slug": s, "title": t, "svg": svg} for s, t, svg in images],
        })

    def _api_scan(self) -> None:
        fields = self._fields()
        up = _first_file(fields, "file")
        if not up:
            raise ValueError("no input SBOM/BIOS file")
        fname, data = up
        hint = _field_text(fields, "from")
        name = _field_text(fields, "name") or Path(fname).stem
        engine = _field_text(fields, "engine", "auto")
        doc = _load_any(data, hint, name, engine)
        lists = []
        for f in fields.get("lists", []):
            if f.get("content") is not None and f.get("filename"):
                fname_list = Path(f["filename"]).name
                lists.append(Path(_scratch(fname_list, f["content"],
                                           prefix="list_")))
        if not lists:
            raise ValueError("no revocation/known-bad list uploaded")
        result = revocation.scan(doc, lists)
        for p in lists:
            try:
                p.unlink()
            except OSError:
                pass
        matched = {m["hash"] for m in result["matches"]}
        images = visualize.render_contamination(doc, matched)
        self._send_json({
            "ok": True,
            "images": [{"slug": s, "title": t, "svg": svg} for s, t, svg in images],
            **result,
        })

    def _serve_file(self, name: str, ctype: str) -> None:
        path = _WEB / name
        if not path.exists():
            self.send_error(404, "missing web asset")
            return
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


_EXT = {
    "cyclonedx-json": "cdx.json", "cyclonedx-xml": "cdx.xml",
    "spdx-json": "spdx.json", "spdx-tv": "spdx", "swid": "swid.xml",
    "coswid": "coswid",
}


def _ext(target: str) -> str:
    return _EXT.get(C.canonical_format(target), "txt")


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> None:
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}/"
    sys.stderr.write(f"BIOS2SBOM Toolkit web UI on {url}  (Ctrl+C to stop)\n")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        sys.stderr.write("\n[web] shutting down\n")
        httpd.shutdown()
